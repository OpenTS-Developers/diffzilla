#include "compiler_fill.hpp"
#include "portable_path.hpp"
#include "diffzilla/image.hpp"
#include "sha256.hpp"

#include "picosha2.h"
#if defined(_MSC_VER) && defined(_M_X64)
#include <immintrin.h>
#include <intrin.h>
#endif

#include <algorithm>
#include <array>
#include <bit>
#include <fstream>
#include <limits>
#include <utility>

namespace diffzilla {
namespace {

constexpr std::uint64_t address_space_size = std::uint64_t{1} << 32;

[[noreturn]] void invalid(std::string_view message)
{
    throw ValidationError("PE32 image: " + std::string(message));
}

std::string path_text(const std::filesystem::path& path)
{
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}

void require_bytes(std::span<const std::byte> bytes, std::uint64_t offset,
                   std::uint64_t size)
{
    if (offset > bytes.size() || size > bytes.size() - offset) {
        invalid("truncated header or section data");
    }
}

std::uint16_t u16(std::span<const std::byte> bytes, std::uint64_t offset)
{
    require_bytes(bytes, offset, 2);
    const auto position = static_cast<std::size_t>(offset);
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(bytes[position])
        | (std::to_integer<unsigned>(bytes[position + 1]) << 8));
}

std::uint32_t u32(std::span<const std::byte> bytes, std::uint64_t offset)
{
    require_bytes(bytes, offset, 4);
    const auto position = static_cast<std::size_t>(offset);
    std::uint32_t result = 0;
    for (unsigned index = 0; index < 4; ++index) {
        result |= std::to_integer<std::uint32_t>(bytes[position + index]) << (index * 8);
    }
    return result;
}

struct Range {
    std::uint64_t start;
    std::uint64_t end;
};

void reject_overlap(std::vector<Range> ranges, std::string_view message)
{
    std::ranges::sort(ranges, {}, &Range::start);
    for (std::size_t index = 1; index < ranges.size(); ++index) {
        if (ranges[index].start < ranges[index - 1].end) {
            invalid(message);
        }
    }
}

} // namespace

std::vector<std::byte> read_binary(const std::filesystem::path& path)
{
    // Opened through the extended-length form; messages keep the caller's path.
    std::ifstream stream(detail::physical_path(path), std::ios::binary | std::ios::ate);
    if (!stream) {
        throw ValidationError("Cannot open binary file: " + path_text(path));
    }
    const auto end = stream.tellg();
    if (end < std::streampos{0}) {
        throw ValidationError("Cannot determine binary file size: " + path_text(path));
    }
    const auto size = static_cast<std::uint64_t>(end);
    std::vector<std::byte> bytes;
    if (size > bytes.max_size()
        || size > static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max())) {
        throw ValidationError("Binary file exceeds this host's buffer limit: " + path_text(path));
    }
    bytes.resize(static_cast<std::size_t>(size));
    stream.seekg(0);
    if (!bytes.empty()) {
        stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size));
    }
    if (!stream) {
        throw ValidationError("Cannot read complete binary file: " + path_text(path));
    }
    return bytes;
}

namespace {
#if defined(_MSC_VER) && defined(_M_X64)
// The x86 SHA extensions compress the same blocks to the same state as picosha2, several times faster. Used
// only where the processor has them (and SSSE3 and SSE4.1 for the shuffles), checked once.
bool has_sha_extensions()
{
    static const bool present = [] {
        int registers[4]{};
        __cpuid(registers, 0);
        if (registers[0] < 7) return false;
        __cpuid(registers, 1);
        const bool ssse3 = registers[2] & (1 << 9), sse41 = registers[2] & (1 << 19);
        __cpuidex(registers, 7, 0);
        return ssse3 && sse41 && (registers[1] & (1 << 29));
    }();
    return present;
}
constexpr std::uint32_t round_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
void compress_with_extensions(std::uint32_t* state, const unsigned char* data, std::size_t blocks)
{
    const __m128i byte_swap = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    // The rounds keep the state as ABEF and CDGH.
    __m128i low = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(state)), 0xB1);
    __m128i high = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(state + 4)), 0x1B);
    __m128i abef = _mm_alignr_epi8(low, high, 8);
    __m128i cdgh = _mm_blend_epi16(high, low, 0xF0);
    for (; blocks; --blocks, data += 64) {
        const __m128i abef_before = abef, cdgh_before = cdgh;
        __m128i words[4];
        for (int group = 0; group < 16; ++group) {
            auto& w = words[group & 3];
            if (group < 4) {
                w = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 16 * group)), byte_swap);
            } else {
                // W[i..i+3] from W[i-16..i-13], W[i-15..i-12], W[i-7..i-4] and W[i-2..i-1].
                const auto& previous = words[(group - 1) & 3];
                w = _mm_sha256msg1_epu32(w, words[(group - 3) & 3]);
                w = _mm_add_epi32(w, _mm_alignr_epi8(previous, words[(group - 2) & 3], 4));
                w = _mm_sha256msg2_epu32(w, previous);
            }
            __m128i message = _mm_add_epi32(w, _mm_loadu_si128(reinterpret_cast<const __m128i*>(round_constants + 4 * group)));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, message);
            message = _mm_shuffle_epi32(message, 0x0E);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, message);
        }
        abef = _mm_add_epi32(abef, abef_before);
        cdgh = _mm_add_epi32(cdgh, cdgh_before);
    }
    const __m128i feba = _mm_shuffle_epi32(abef, 0x1B);
    const __m128i dchg = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state), _mm_blend_epi16(feba, dchg, 0xF0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state + 4), _mm_alignr_epi8(dchg, feba, 8));
}
#endif
// Compresses whole 64-byte blocks into the state.
void compress_blocks(std::array<unsigned long, 8>& state, const unsigned char* data, std::size_t blocks)
{
#if defined(_MSC_VER) && defined(_M_X64)
    static_assert(sizeof(unsigned long) == sizeof(std::uint32_t));
    if (blocks && has_sha_extensions()) {
        compress_with_extensions(reinterpret_cast<std::uint32_t*>(state.data()), data, blocks);
        return;
    }
#endif
    for (; blocks; --blocks, data += 64)
        picosha2::detail::hash256_block(state.data(), data, data + 64);
}
} // namespace

detail::Sha256::Sha256()
{
    std::copy_n(picosha2::detail::initial_message_digest, state_.size(), state_.data());
}

void detail::Sha256::update(std::span<const std::byte> bytes)
{
    if (bytes.empty()) return;
    bytes_ += bytes.size();
    const auto* first = reinterpret_cast<const unsigned char*>(bytes.data());
    auto remaining = bytes.size();
    if (buffered_size_) {
        const auto take = std::min(remaining, buffered_.size() - buffered_size_);
        std::copy_n(first, take, buffered_.data() + buffered_size_);
        buffered_size_ += take; first += take; remaining -= take;
        if (buffered_size_ == buffered_.size()) {
            compress_blocks(state_, buffered_.data(), 1);
            buffered_size_ = 0;
        }
    }
    // Complete blocks are compressed straight from the input.
    const auto blocks = remaining / 64;
    compress_blocks(state_, first, blocks);
    first += blocks * 64; remaining -= blocks * 64;
    if (remaining) {
        std::copy_n(first, remaining, buffered_.data()); buffered_size_ = remaining;
    }
}

std::string detail::Sha256::finish() const
{
    auto state = state_;
    std::array<unsigned char, 128> tail{};
    if (buffered_size_) std::copy_n(buffered_.data(), buffered_size_, tail.data());
    tail[buffered_size_] = 0x80;
    const std::size_t padded = buffered_size_ < 56 ? 64 : 128;
    const auto bit_length = bytes_ << 3;
    for (unsigned index = 0; index < 8; ++index)
        tail[padded - index - 1] = static_cast<unsigned char>(bit_length >> (index * 8));
    compress_blocks(state, tail.data(), padded / 64);
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result(64, '0');
    for (std::size_t index = 0; index < state.size(); ++index)
        for (unsigned nibble = 0; nibble < 8; ++nibble)
            result[index * 8 + nibble] = digits[(state[index] >> ((7 - nibble) * 4)) & 15];
    return result;
}

std::string sha256(std::span<const std::byte> bytes)
{
    detail::Sha256 hash; hash.update(bytes); return hash.finish();
}

std::string sha256(std::string_view text)
{
    return sha256(std::as_bytes(std::span{text.data(), text.size()}));
}

PeImage& PeImage::operator=(PeImage other) noexcept
{
    bytes_.swap(other.bytes_);
    sha256_.swap(other.sha256_);
    std::swap(image_base_, other.image_base_);
    std::swap(image_size_, other.image_size_);
    std::swap(header_size_, other.header_size_);
    std::swap(entry_point_, other.entry_point_);
    directories_.swap(other.directories_);
    sections_.swap(other.sections_);
    return *this;
}

DataDirectory PeImage::directory(ImageDirectory index) const noexcept
{
    const auto slot = static_cast<std::size_t>(index);
    return slot < directories_.size() ? directories_[slot] : DataDirectory{};
}

std::optional<std::uint32_t> PeImage::file_offset(Rva start, std::uint64_t size) const
{
    if (start.value > image_size_ || size > std::uint64_t{image_size_} - start.value) {
        return std::nullopt;
    }
    const auto mapped = [&](std::uint32_t rva, std::uint32_t raw,
                            std::uint32_t length) -> std::optional<std::uint32_t> {
        if (start.value < rva) {
            return std::nullopt;
        }
        const auto delta = std::uint64_t{start.value} - rva;
        if (delta >= length || size > std::uint64_t{length} - delta) {
            return std::nullopt;
        }
        const auto offset = std::uint64_t{raw} + delta;
        if (offset > std::numeric_limits<std::uint32_t>::max()
            || offset > bytes_.size() || size > bytes_.size() - offset) {
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(offset);
    };
    if (const auto offset = mapped(0, 0, header_size_)) {
        return offset;
    }
    for (const auto& section : sections_) {
        if (const auto offset = mapped(section.rva, section.raw_offset, section.raw_size)) {
            return offset;
        }
    }
    return std::nullopt;
}

std::vector<std::byte> PeImage::read(Rva start, std::uint64_t size) const
{
    if (size == 0 && start.value <= image_size_) {
        return {};
    }
    const auto offset = file_offset(start, size);
    if (!offset) {
        invalid("requested RVA range has no contiguous file backing");
    }
    const auto first = bytes_.begin() + *offset;
    return {first, first + static_cast<std::size_t>(size)};
}

PeImage parse_pe(std::vector<std::byte> input)
{
    PeImage image;
    image.bytes_ = std::move(input);
    const std::span<const std::byte> bytes{image.bytes_};
    require_bytes(bytes, 0, 64);
    if (u16(bytes, 0) != 0x5a4d) {
        invalid("missing DOS signature");
    }
    const auto pe = std::uint64_t{u32(bytes, 0x3c)};
    if (pe < 64) {
        invalid("PE header overlaps the DOS header");
    }
    require_bytes(bytes, pe, 24);
    if (u32(bytes, pe) != 0x00004550) {
        invalid("missing PE signature");
    }
    if (u16(bytes, pe + 4) != 0x014c) {
        invalid("only i386 images are supported");
    }
    const auto count = u16(bytes, pe + 6);
    if (count == 0 || (u16(bytes, pe + 22) & 0x0002) == 0) {
        invalid("missing executable image sections or characteristics");
    }
    const auto optional_size = u16(bytes, pe + 20);
    const auto optional = pe + 24;
    require_bytes(bytes, optional, optional_size);
    if (optional_size < 96) {
        invalid("truncated PE32 optional header");
    }
    if (u16(bytes, optional) != 0x010b) {
        invalid("only the PE32 optional header is supported");
    }
    const auto directories = u32(bytes, optional + 92);
    if (directories > (optional_size - 96u) / 8u) {
        invalid("data directory declarations exceed the optional header");
    }
    image.entry_point_ = Rva{u32(bytes, optional + 16)};
    image.directories_.reserve(directories);
    for (std::uint32_t index = 0; index < directories; ++index) {
        const auto record = optional + 96 + std::uint64_t{index} * 8;
        image.directories_.push_back({u32(bytes, record), u32(bytes, record + 4)});
    }
    image.image_base_ = u32(bytes, optional + 28);
    const auto section_alignment = u32(bytes, optional + 32);
    const auto file_alignment = u32(bytes, optional + 36);
    image.image_size_ = u32(bytes, optional + 56);
    image.header_size_ = u32(bytes, optional + 60);
    if (!std::has_single_bit(section_alignment) || !std::has_single_bit(file_alignment)
        || file_alignment > 65536 || section_alignment < file_alignment
        || (section_alignment < 4096 && section_alignment != file_alignment)
        || (section_alignment >= 4096 && file_alignment < 512)) {
        invalid("unsupported or inconsistent PE alignment");
    }
    if (image.image_size_ == 0 || image.header_size_ == 0
        || image.image_size_ % section_alignment != 0
        || image.header_size_ % file_alignment != 0
        || image.header_size_ > image.image_size_
        || std::uint64_t{image.image_base_} + image.image_size_ > address_space_size) {
        invalid("invalid image or header extent");
    }
    require_bytes(bytes, 0, image.header_size_);
    const auto section_table = optional + optional_size;
    const auto section_table_size = std::uint64_t{count} * 40;
    require_bytes(bytes, section_table, section_table_size);
    if (section_table > image.header_size_
        || section_table_size > std::uint64_t{image.header_size_} - section_table) {
        invalid("section table exceeds SizeOfHeaders");
    }
    std::vector<Range> virtual_ranges{{0, image.header_size_}};
    std::vector<Range> raw_ranges{{0, image.header_size_}};
    image.sections_.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        const auto record = section_table + std::uint64_t{index} * 40;
        ImageSection section;
        for (unsigned letter = 0; letter < 8; ++letter) {
            const auto value = std::to_integer<unsigned char>(bytes[static_cast<std::size_t>(record + letter)]);
            if (value == 0) {
                break;
            }
            section.name += static_cast<char>(value);
        }
        section.virtual_size = u32(bytes, record + 8);
        section.rva = u32(bytes, record + 12);
        section.raw_size = u32(bytes, record + 16);
        section.raw_offset = u32(bytes, record + 20);
        section.characteristics = u32(bytes, record + 36);
        if (section.virtual_size == 0) section.virtual_size = section.raw_size;
        constexpr std::uint32_t uninitialized = 0x00000080;
        // Windows refuses this below page alignment, where each section's file offset has to equal its RVA.
        if (section_alignment >= 4096 && section.raw_offset == 0 && section.characteristics & uninitialized)
            section.raw_size = 0;
        const auto extent = std::max(section.virtual_size, section.raw_size);
        if (section.rva % section_alignment != 0
            || std::uint64_t{section.rva} + extent > image.image_size_) {
            invalid("section RVA or extent is outside the image");
        }
        if (extent != 0) {
            virtual_ranges.push_back({section.rva, std::uint64_t{section.rva} + extent});
        }
        if (section.raw_size != 0) {
            if ((section_alignment < 4096 && section.raw_offset != section.rva)
                || section.raw_offset % file_alignment != 0
                || section.raw_size % file_alignment != 0
                || std::uint64_t{section.raw_offset} + section.raw_size > address_space_size) {
                invalid("invalid section file backing");
            }
            require_bytes(bytes, section.raw_offset, section.raw_size);
            raw_ranges.push_back({section.raw_offset, std::uint64_t{section.raw_offset} + section.raw_size});
        }
        image.sections_.push_back(std::move(section));
    }
    reject_overlap(virtual_ranges, "overlapping section image ranges or headers");
    reject_overlap(raw_ranges, "overlapping section file backing or headers");
    image.sha256_ = diffzilla::sha256(bytes);
    return image;
}

PeImage load_pe(const std::filesystem::path& path)
{
    return parse_pe(read_binary(path));
}

bool image_alignment_fill(const PeImage& image, std::uint64_t start, std::uint64_t end, std::string_view toolchain)
{
    const auto code = [&] {
        return std::ranges::any_of(image.sections(), [&](const ImageSection& section) {
            return (section.characteristics & 0x20000020u) && start >= section.rva && end <= std::uint64_t{section.rva} + loaded_section_size(section);
        });
    };
    if (const auto profile = toolchain_profile(toolchain); profile.function_fill.alignment && end > start && end - start <= 32 && code()
        && image.file_offset(Rva{static_cast<std::uint32_t>(start)}, static_cast<std::size_t>(end - start))
        && detail::compiler_fill(image.read(Rva{static_cast<std::uint32_t>(start)}, static_cast<std::size_t>(end - start)), start, profile, true))
        return true;
    if (end <= start || end - start >= 16 || end % 16) return false;
    for (auto address = start; address != end; ++address) {
        const auto offset = image.file_offset(Rva{static_cast<std::uint32_t>(address)}, 1);
        if (!offset) continue;
        const auto value = image.bytes()[static_cast<std::size_t>(*offset)];
        if (value != std::byte{0} && value != std::byte{0xcc} && value != std::byte{0x90}) return false;
    }
    return true;
}

SectionFill section_fill(const PeImage& image, std::uint64_t begin, std::uint64_t end)
{
    if (end <= begin) end = begin + 1;
    for (const auto& section : image.sections()) {
        const std::uint64_t start = section.rva, loaded = start + loaded_section_size(section);
        if (begin < start || end > loaded) continue;
        const auto stored = start + std::min(section.raw_size, loaded_section_size(section));
        return end <= stored ? SectionFill::Stored : begin >= stored ? SectionFill::ZeroFilled : SectionFill::Both;
    }
    return SectionFill::Outside;
}

} // namespace diffzilla
