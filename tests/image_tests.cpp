#include "diffzilla/image.hpp"
#include "../src/sha256.hpp"

#include "synthetic_pe.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <type_traits>
#include <utility>
#include "test_case.hpp"

namespace {

using namespace diffzilla;

static_assert(!std::is_default_constructible_v<PeImage>);
static_assert(std::is_nothrow_move_assignable_v<PeImage>);
static_assert(std::is_same_v<decltype(std::declval<PeImage&>().bytes()), std::span<const std::byte>>);
static_assert(std::is_same_v<decltype(std::declval<PeImage&>().sections()), std::span<const ImageSection>>);
static_assert(std::is_same_v<decltype(std::declval<PeImage&>().sha256()), const std::string&>);

using ::diffzilla::test::require;

template<typename Operation>
void rejects(Operation operation, std::string_view expected)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        operation();
    } catch (const ValidationError& error) {
        if (std::string_view(error.what()).find(expected) == std::string_view::npos) {
            throw std::runtime_error("Unexpected diagnostic: " + std::string(error.what()));
        }
        return;
    }
    throw std::runtime_error("Invalid image operation was accepted");
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-image-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) {
                path = std::move(candidate);
                return;
            }
        }
        throw std::runtime_error("Cannot create temporary image test directory");
    }

    ~TemporaryDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }

    std::filesystem::path path;
};

void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned index = 0; index < 2; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
    }
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned index = 0; index < 4; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
    }
}

constexpr std::size_t pe = 0x80;
constexpr std::size_t optional = pe + 24;
constexpr std::size_t sections = optional + 224;

void section(std::vector<std::byte>& bytes, unsigned index, std::string_view name,
             std::uint32_t rva, std::uint32_t virtual_size, std::uint32_t raw,
             std::uint32_t raw_size, std::uint32_t flags)
{
    const auto record = sections + index * 40;
    for (std::size_t letter = 0; letter < name.size(); ++letter) {
        bytes.at(record + letter) = static_cast<std::byte>(name[letter]);
    }
    put32(bytes, record + 8, virtual_size);
    put32(bytes, record + 12, rva);
    put32(bytes, record + 16, raw_size);
    put32(bytes, record + 20, raw);
    put32(bytes, record + 36, flags);
}

std::vector<std::byte> fixture()
{
    std::vector<std::byte> bytes(0x620);
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 3);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, 0x4000);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    section(bytes, 0, ".text", 0x1000, 0x150, 0x200, 0x200, 0x60000020);
    section(bytes, 1, ".data", 0x2000, 0x380, 0x400, 0x200, 0xc0000040);
    section(bytes, 2, ".bss", 0x3000, 0x80, 0, 0, 0xc0000080);
    for (std::size_t index = 0x200; index < 0x600; ++index) {
        bytes[index] = static_cast<std::byte>(index & 0xff);
    }
    std::fill(bytes.begin() + 0x600, bytes.end(), std::byte{0xef});
    return bytes;
}

std::filesystem::path write_fixture(const TemporaryDirectory& temporary,
                                    std::span<const std::byte> bytes)
{
    const auto path = temporary.path / "input.bin";
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!bytes.empty()) {
        stream.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    stream.close();
    require(static_cast<bool>(stream), "Cannot write synthetic image fixture");
    return path;
}

void hash_vectors()
{
    require(sha256(std::string_view{}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "Empty SHA-256 differs from the standard vector");
    require(sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA-256 abc differs from the standard vector");
    const std::array bytes{std::byte{0}, std::byte{255}, std::byte{1}, std::byte{127}, std::byte{128}};
    require(sha256(bytes) == "2ac7690cb7795429851a7e361d86fc0f194ff87fa2b3aa447708d7798d84f5c0",
            "Binary SHA-256 differs from hashlib");
    require(sha256(std::string(65537, 'a')) == "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430",
            "SHA-256 streaming boundary differs from hashlib");
    require(sha256(std::string(1'000'000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "SHA-256 million-byte standard vector differs");
    const std::array<std::pair<std::size_t, std::string_view>, 13> boundaries{{
        {55, "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"},
        {56, "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"},
        {63, "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488"},
        {64, "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"},
        {65, "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781"},
        {119, "da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6"},
        {120, "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c"},
        {127, "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976"},
        {128, "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5"},
        {129, "5099c6a56203f9687f7d33f4bfdf576d31dc91f6b695ecea38b2770c87631135"},
        {65535, "dda402a2c028f0cbbdbc5c6ebae965eed9c75f71236e7022b0386d3455d5ae2f"},
        {65536, "4b640d85ab3ba30fd02c9fc9db4a8928f416322ad27022ea58a65aaee68a4df2"},
        {65537, "237356e18b503616912abb8ffaed3a72591e397d4ac294c4637917d48a3f529d"},
    }};
    for (const auto& [size, expected] : boundaries) {
        std::vector<std::byte> storage(size + 2, std::byte{0xff});
        for (std::size_t index = 0; index < size; ++index) {
            storage[index + 1] = static_cast<std::byte>(index % 251);
        }
        require(sha256(std::span<const std::byte>{storage}.subspan(1, size)) == expected,
                "SHA-256 padding or unaligned span boundary differs from hashlib");
        for (const auto chunk : {std::size_t{1}, std::size_t{7}, std::size_t{63}, std::size_t{64}, std::size_t{65}, std::size_t{4096}}) {
            detail::Sha256 hash; hash.update(std::span<const std::byte>{});
            auto input = std::span<const std::byte>{storage}.subspan(1, size);
            while (!input.empty()) {
                const auto count = std::min(chunk, input.size()); hash.update(input.first(count)); input = input.subspan(count);
            }
            require(hash.finish() == expected && hash.finish() == expected, "Incremental SHA-256 segmentation/finalization changed bytes");
        }
    }
}

void hash_prefix_observation()
{
    detail::Sha256 hash;
    require(hash.finish() == sha256(std::string_view{}), "Incremental empty digest changed");
    hash.update(std::string_view{"a"}); require(hash.finish() == sha256("a"), "Prefix observation changed digest");
    auto copy = hash; hash.update(std::string_view{"bc"}); copy.update(std::string_view{"d"});
    require(hash.finish() == sha256("abc") && copy.finish() == sha256("ad"), "Hasher copy or post-finish update changed state");
}

void image_backing()
{
    TemporaryDirectory temporary;
    const auto bytes = fixture();
    auto image = load_pe(write_fixture(temporary, bytes));
    require(std::ranges::equal(image.bytes(), bytes) && image.sha256() == sha256(bytes), "Input snapshot or digest changed");
    require(image.image_base() == 0x400000 && image.image_size() == 0x4000
            && image.header_size() == 0x200u, "Wrong PE32 header fields");
    require(image.sections().size() == 3 && image.sections()[0].name == ".text"
            && image.sections()[1].virtual_size == 0x380u, "Wrong image section metadata");
    require(image.file_offset(Rva{0x3c}, 4) == 0x3cu, "Headers are not file-backed at their RVA");
    require(image.file_offset(Rva{0x1000}, 8) == 0x200u, "RVA was mistaken for file offset");
    require(image.file_offset(Rva{0x11ff}) == 0x3ffu, "Raw alignment bytes were discarded");
    require(image.file_offset(Rva{0x2000}, 8) == 0x400u, "Data mapping is wrong");
    require(image.file_offset(Rva{0x21fc}, 4) == 0x5fcu, "Exact backing boundary was rejected");
    require(!image.file_offset(Rva{0x21fd}, 4), "Read crossed from backing into a virtual tail");
    require(!image.file_offset(Rva{0x2200}), "Virtual tail was mapped to overlay bytes");
    require(!image.file_offset(Rva{0x3000}), "Pure BSS has fabricated file backing");
    require(!image.file_offset(Rva{0x0200}), "Header gap has fabricated file backing");
    require(!image.file_offset(Rva{0x2400}), "Section gap has fabricated file backing");
    require(!image.file_offset(Rva{0xffffffff}, 2), "RVA arithmetic wrapped");
    require(!image.file_offset(Rva{0x1000}, std::numeric_limits<std::uint64_t>::max()),
            "Range-size arithmetic wrapped");
    require(image.read(Rva{0x2000}, 8) == std::vector<std::byte>(bytes.begin() + 0x400, bytes.begin() + 0x408),
            "Read returned wrong initialized bytes");
    require(image.read(Rva{0x4000}, 0).empty(), "Empty read at image end failed");
    require(image.read(Rva{0x3000}, 0).empty(), "Empty BSS read fabricated content");
    rejects([&] { (void)image.read(Rva{0x2200}, 1); }, "file backing");
    rejects([&] { (void)image.read(Rva{0x3000}, 4); }, "file backing");
    rejects([&] { (void)image.read(Rva{0x4001}, 0); }, "file backing");
}

void parsed_snapshot_ownership()
{
    auto input = fixture();
    const auto original = input;
    const auto copied = parse_pe(input);
    input[0x200] = std::byte{0x7f};
    require(std::ranges::equal(copied.bytes(), original), "Parser retained mutable caller storage");
    require(copied.sha256() == sha256(original), "Copied snapshot identity changed with its source");

    const auto changed = input;
    const auto moved = parse_pe(std::move(input));
    input.assign(32, std::byte{0});
    require(std::ranges::equal(moved.bytes(), changed), "Moved input no longer owns a stable snapshot");
    require(moved.sha256() == sha256(changed), "Moved snapshot identity does not match its bytes");
    require(moved.file_offset(Rva{0x1000}) == 0x200u, "Parsed snapshot lost its file mapping");

    auto relocated = fixture();
    put32(relocated, sections + 12, 0x2000);
    put32(relocated, sections + 40 + 12, 0x1000);
    auto replacement = parse_pe(relocated);
    auto assigned = copied;
    assigned = replacement;
    require(std::ranges::equal(assigned.bytes(), relocated) && assigned.sha256() == sha256(relocated),
            "Copy assignment did not replace complete snapshot identity");
    require(assigned.file_offset(Rva{0x1000}) == 0x400u,
            "Copy assignment kept stale section mappings");
    assigned = copied;
    assigned = std::move(replacement);
    require(std::ranges::equal(assigned.bytes(), relocated) && assigned.file_offset(Rva{0x2000}) == 0x200u,
            "Move assignment did not replace complete snapshot backing");
}

void invalid_headers()
{
    TemporaryDirectory temporary;
    const auto check = [&](std::vector<std::byte> bytes, std::string_view message) {
        const auto path = write_fixture(temporary, bytes);
        rejects([&] { (void)load_pe(path); }, message);
    };
    check(std::vector<std::byte>(63), "truncated");
    auto bytes = fixture();
    put16(bytes, 0, 0);
    check(bytes, "DOS signature");
    bytes = fixture();
    put32(bytes, 0x3c, 0xfffffff0);
    check(bytes, "truncated");
    bytes = fixture();
    put32(bytes, 0x3c, 16);
    check(bytes, "DOS header");
    bytes = fixture();
    put32(bytes, pe, 0);
    check(bytes, "PE signature");
    bytes = fixture();
    put16(bytes, pe + 4, 0x8664);
    check(bytes, "i386");
    bytes = fixture();
    put16(bytes, optional, 0x020b);
    check(bytes, "PE32 optional");
    bytes = fixture();
    put16(bytes, pe + 20, 95);
    check(bytes, "optional header");
    bytes = fixture();
    put32(bytes, optional + 92, 17);
    check(bytes, "data directory");
    bytes = fixture();
    put16(bytes, pe + 6, 4);
    check(bytes, "SizeOfHeaders");
    bytes = fixture();
    put16(bytes, pe + 6, 65535);
    check(bytes, "truncated");
    bytes = fixture();
    put16(bytes, pe + 22, 0);
    check(bytes, "executable");
}

void invalid_ranges()
{
    TemporaryDirectory temporary;
    const auto check = [&](std::vector<std::byte> bytes, std::string_view message) {
        const auto path = write_fixture(temporary, bytes);
        rejects([&] { (void)load_pe(path); }, message);
    };
    auto bytes = fixture();
    bytes.resize(0x5ff);
    check(bytes, "truncated");
    bytes = fixture();
    put32(bytes, sections + 40 + 20, 0x200);
    check(bytes, "overlapping section file");
    bytes = fixture();
    put32(bytes, sections + 40 + 12, 0x1000);
    check(bytes, "overlapping section image");
    bytes = fixture();
    put32(bytes, sections + 20, 0);
    check(bytes, "overlapping section file");
    bytes = fixture();
    put32(bytes, sections + 12, 0);
    check(bytes, "overlapping section image");
    bytes = fixture();
    put32(bytes, sections + 80 + 8, 0x2000);
    check(bytes, "outside the image");
    bytes = fixture();
    put32(bytes, optional + 36, 3);
    check(bytes, "alignment");
    bytes = fixture();
    put32(bytes, optional + 32, 0);
    check(bytes, "alignment");
    bytes = fixture();
    put32(bytes, optional + 56, 0x4001);
    check(bytes, "extent");
    bytes = fixture();
    put32(bytes, optional + 60, 0x1000);
    check(bytes, "truncated");
    bytes = fixture();
    put32(bytes, optional + 28, 0xffffe000);
    check(bytes, "extent");
    bytes = fixture();
    put32(bytes, sections + 16, 0x1ff);
    check(bytes, "file backing");
    bytes = fixture();
    put32(bytes, sections + 20, 0xfffffe00);
    check(bytes, "truncated");
}

namespace synth = diffzilla::testing;
using Pe = synth::SyntheticPe;

void entry_point_and_directories()
{
    auto image = parse_pe(Pe{}.build());
    require(image.entry_point() == Rva{Pe::entry_point}, "Entry point was not parsed");
    require(image.directory(ImageDirectory::Import) == DataDirectory{Pe::descriptors_rva, Pe::descriptors_size},
            "Import directory was not parsed");
    require(image.directory(ImageDirectory::ImportAddressTable) == DataDirectory{Pe::table_rva, Pe::table_size},
            "Import address table directory was not parsed");
    require(image.directory(ImageDirectory::Export) == DataDirectory{}, "Empty directory is not empty");
    require(image.directory(ImageDirectory::BaseRelocation) == DataDirectory{}, "Empty directory is not empty");

    auto fewer = Pe{}.build();
    synth::put32(fewer, Pe::optional + 92, 2);
    const auto limited = parse_pe(fewer);
    require(limited.directory(ImageDirectory::Import) == DataDirectory{Pe::descriptors_rva, Pe::descriptors_size},
            "Declared directory below the count was dropped");
    require(limited.directory(ImageDirectory::ImportAddressTable) == DataDirectory{},
            "Undeclared directory was read anyway");

    auto assigned = parse_pe(fixture());
    require(assigned.entry_point() == Rva{}, "Unset entry point is not zero");
    assigned = image;
    require(assigned.entry_point() == Rva{Pe::entry_point}
            && assigned.directory(ImageDirectory::Import).size == Pe::descriptors_size,
            "Assignment kept a stale entry point or directory table");
}

void imports_named_and_ordinal()
{
    const auto image = parse_pe(Pe{}.build());
    const auto entries = read_imports(image);
    require(entries.size() == 3, "Wrong import count");
    require(entries[0].library == "KERNEL32.dll" && entries[0].name == "GetStdHandle"
            && !entries[0].ordinal && entries[0].hint == 0
            && entries[0].slot == Rva{Pe::kernel_slots_rva}, "Wrong first named import");
    require(entries[1].name == "ExitProcess" && entries[1].hint == 1
            && entries[1].slot == Rva{Pe::kernel_slots_rva + 4}, "Wrong second named import");
    require(entries[2].library == "WSOCK32.dll" && entries[2].name.empty()
            && entries[2].ordinal == Pe::socket_ordinal
            && entries[2].slot == Rva{Pe::socket_slots_rva}, "Wrong ordinal import");
    require(import_address_table(image) == ImageRange{Rva{Pe::table_rva}, Pe::table_rva + Pe::table_size},
            "Declared import address table was not returned");

    const auto undeclared = parse_pe(Pe{.declare_table = false}.build());
    require(import_address_table(undeclared) == ImageRange{Rva{Pe::table_rva}, Pe::table_rva + Pe::table_size},
            "Thunk arrays did not reproduce the table extent");
    require(read_imports(undeclared).size() == 3, "Undeclared table changed the import list");

    const auto bound = parse_pe(Pe{.lookup_table = false}.build());
    const auto rebound = read_imports(bound);
    require(rebound.size() == 3 && rebound[0].name == "GetStdHandle" && rebound[2].ordinal == Pe::socket_ordinal,
            "Address table alone did not resolve the same imports");

    const auto bare = parse_pe(Pe{.imports = false}.build());
    require(read_imports(bare).empty() && !import_address_table(bare), "An image without imports reported some");
}

void import_identities_require_lookup_evidence()
{
    auto bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor, Pe::kernel_slots_rva);
    synth::put32(bytes, Pe::kernel_descriptor + 4, 1);
    synth::put32(bytes, Pe::kernel_slots + 4, 0x80000017u);
    const auto aliased = parse_pe(bytes);
    rejects([&] { (void)read_imports(aliased); }, "identities are unavailable");

    synth::put32(bytes, Pe::kernel_descriptor, 0);
    const auto fallback = parse_pe(bytes);
    rejects([&] { (void)read_imports(fallback); }, "identities are unavailable");

    bytes = Pe{}.build();
    std::copy_n(bytes.begin() + Pe::kernel_descriptor, 20, bytes.begin() + Pe::socket_descriptor);
    synth::put32(bytes, Pe::socket_descriptor + 12, Pe::socket_library_rva);
    const auto duplicate = parse_pe(bytes);
    rejects([&] { (void)read_imports(duplicate); }, "conflicting IAT");

    bytes = Pe{}.build();
    synth::put32(bytes, Pe::import_directory + 4, 20);
    const auto unterminated = parse_pe(bytes);
    rejects([&] { (void)read_imports(unterminated); }, "terminator");
}
void invalid_imports()
{
    const auto check = [&](std::vector<std::byte> bytes, std::string_view message) {
        const auto image = parse_pe(std::move(bytes));
        rejects([&] { (void)read_imports(image); }, message);
    };
    auto bytes = Pe{}.build();
    synth::put32(bytes, Pe::import_directory, 0x3f00);
    check(bytes, "initialized backing");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor + 12, 0);
    check(bytes, "omits its library name");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor + 16, 0);
    check(bytes, "omits its library name");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_lookup, 0x800a0001);
    check(bytes, "reserved bits");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor, 0x23f8);
    synth::put32(bytes, Pe::at(0x23f8), Pe::handle_name_rva);
    synth::put32(bytes, Pe::at(0x23fc), Pe::exit_name_rva);
    check(bytes, "initialized backing");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_lookup, 0x3f00);
    check(bytes, "initialized backing");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_lookup, 0x23fc);
    synth::put_text(bytes, Pe::at(0x23fe), "AA");
    check(bytes, "initialized backing");
    bytes = Pe{}.build();
    synth::put_text(bytes, Pe::handle_name + 2, std::string(4, '\x7f'));
    check(bytes, "unsupported characters");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_lookup, 0x2300);
    check(bytes, "name is empty");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_lookup, 0x2100);
    synth::put_text(bytes, Pe::at(0x2102), std::string(600, 'A'));
    check(bytes, "name length limit");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor + 16, 0x3ffe); // IAT outside every section
    check(bytes, "no allocated image storage");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::table_directory, 0x3ff0);
    synth::put32(bytes, Pe::table_directory + 4, 0x20);
    const auto outside = parse_pe(std::move(bytes));
    rejects([&] { (void)import_address_table(outside); }, "declared import address table is outside");
}

void small_alignment_and_empty_sections()
{
    TemporaryDirectory temporary;
    auto bytes = fixture();
    put32(bytes, optional + 32, 0x200);
    put32(bytes, optional + 56, 0xa00);
    put32(bytes, sections + 12, 0x200);
    put32(bytes, sections + 40 + 12, 0x400);
    put32(bytes, sections + 80 + 12, 0x800);
    auto image = load_pe(write_fixture(temporary, bytes));
    require(image.file_offset(Rva{0x400}) == 0x400u, "Valid small section alignment rejected");
    require(!image.file_offset(Rva{0x600}), "Small-alignment virtual tail consumed overlay");
    put32(bytes, sections + 12, 0x400);
    put32(bytes, sections + 40 + 12, 0x600);
    put32(bytes, sections + 80 + 12, 0xa00);
    put32(bytes, optional + 56, 0xc00);
    rejects([&] { (void)parse_pe(bytes); }, "file backing");
    bytes = fixture();
    put32(bytes, sections + 8, 0);
    put32(bytes, sections + 16, 0);
    const std::string_view exact_name = "eight888";
    for (std::size_t index = 0; index < exact_name.size(); ++index) {
        bytes[sections + index] = static_cast<std::byte>(exact_name[index]);
    }
    image = load_pe(write_fixture(temporary, bytes));
    require(image.sections()[0].name == exact_name, "Eight-byte section name overread");
    require(!image.file_offset(Rva{0x1000}), "Empty section has file backing");
}

// WLINK writes 0 for every VirtualSize, and gives .bss a SizeOfRawData without a PointerToRawData.
void watcom_section_sizes()
{
    auto bytes = fixture();
    section(bytes, 0, "BEGTEXT", 0x1000, 0, 0x200, 0x200, 0x60000020);
    section(bytes, 1, "DGROUP", 0x2000, 0, 0x400, 0x200, 0xc0000040);
    section(bytes, 2, ".bss", 0x3000, 0, 0, 0x600, 0xc0000080);
    const auto image = parse_pe(bytes);
    const auto sections_read = image.sections();
    require(sections_read[0].virtual_size == 0x200 && sections_read[0].raw_size == 0x200, "Code section has the wrong size");
    require(sections_read[1].virtual_size == 0x200 && sections_read[1].raw_size == 0x200, "Data section has the wrong size");
    require(sections_read[2].virtual_size == 0x600 && sections_read[2].raw_size == 0, "BSS does not have only a loaded size");
    require(std::ranges::equal(image.bytes(), bytes), "Reading the sizes changed the input bytes");
    require(image.file_offset(Rva{0x11ff}) == 0x3ffu && !image.file_offset(Rva{0x1200}), "Code section backing is wrong");
    require(!image.file_offset(Rva{0x3000}), "BSS was mapped to the file header");
    require(section_fill(image, 0x2000, 0x2200) == SectionFill::Stored, "Data section is not stored");
    require(section_fill(image, 0x3000, 0x3600) == SectionFill::ZeroFilled, "BSS is not zero-filled");
    require(section_fill(image, 0x3000, 0x3601) == SectionFill::Outside, "BSS runs past its size");

    // A recorded VirtualSize stays, whatever the raw size says.
    put32(bytes, sections + 80 + 8, 0x80);
    const auto sized = parse_pe(bytes);
    require(sized.sections()[2].virtual_size == 0x80 && sized.sections()[2].raw_size == 0, "BSS lost its recorded size");

    // Only an uninitialized section may leave out its file offset.
    put32(bytes, sections + 80 + 36, 0xc0000040);
    rejects([&] { (void)parse_pe(bytes); }, "overlapping section file backing");
    // Its size still has to fit in the image.
    section(bytes, 2, ".bss", 0x3000, 0, 0, 0x1200, 0xc0000080);
    rejects([&] { (void)parse_pe(bytes); }, "outside the image");

    // Below page alignment the file offset has to equal the RVA, for BSS too.
    bytes = fixture();
    put32(bytes, optional + 32, 0x200);
    put32(bytes, optional + 56, 0xa00);
    put32(bytes, sections + 12, 0x200);
    put32(bytes, sections + 40 + 12, 0x400);
    section(bytes, 2, ".bss", 0x800, 0, 0, 0x200, 0xc0000080);
    rejects([&] { (void)parse_pe(bytes); }, "file backing");
}

void binary_io()
{
    TemporaryDirectory temporary;
    const auto path = write_fixture(temporary, {});
    require(read_binary(path).empty(), "Empty binary read failed");
    rejects([&] { (void)load_pe(path); }, "truncated");
    rejects([&] { (void)read_binary(temporary.path / "missing"); }, "Cannot open");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"hash_vectors", hash_vectors},
        {"hash_prefix_observation", hash_prefix_observation},
        {"image_backing", image_backing},
        {"parsed_snapshot_ownership", parsed_snapshot_ownership},
        {"invalid_headers", invalid_headers},
        {"invalid_ranges", invalid_ranges},
        {"entry_point_and_directories", entry_point_and_directories},
        {"imports_named_and_ordinal", imports_named_and_ordinal},
        {"import_identities_require_lookup_evidence", import_identities_require_lookup_evidence},
        {"invalid_imports", invalid_imports},
        {"small_alignment_and_empty_sections", small_alignment_and_empty_sections},
        {"watcom_section_sizes", watcom_section_sizes},
        {"binary_io", binary_io},
    });
}
