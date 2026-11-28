#include "diff_shared_input_limit.hpp"
#include "diffzilla/resource_file.hpp"
#include "input_read.hpp"
#include "input_path.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <map>
namespace diffzilla
{
struct ResourceFileData {
    std::vector<std::byte> bytes;
    std::vector<ResourceFileRecord> records;
    ResourceFileStatistics statistics;
    std::string hash;
    std::size_t retained = 0;
};
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Win32 RES input: ") + message);
}
struct Reader {
    ResourceFileData& data;
    const ResourceFileLimits& limits;
    const NativeTaskControl* control;
    std::size_t used = 0, charged = 4096;
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - charged)
            throw ExportLimitError("Win32 RES input: memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - used)
            throw ExportLimitError("Win32 RES input: work limit exceeded");
        used += n;
        detail::task_checkpoint(control);
    }
    std::uint32_t number(std::size_t at, unsigned width, std::size_t end) const
    {
        need(at <= end && width <= end - at, "truncated header field");
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n)
            value |= std::to_integer<std::uint32_t>(data.bytes[at + n]) << (8 * n);
        return value;
    }
    PeResourceName identifier(std::size_t& at, std::size_t end)
    {
        PeResourceName out;
        const auto word = [&] {
            const auto n = number(at, 2, end);
            at += 2;
            step();
            return n;
        };
        auto first = word();
        if (first == 0xffff) {
            out.id = word();
            return out;
        }
        out.named = true;
        while (first) {
            if (out.text.size() == limits.name_units)
                throw ExportLimitError("Win32 RES input: name-unit limit exceeded");
            charge(6); // Retained code units and peak old/new string buffers.
            out.text += static_cast<char16_t>(first);
            first = word();
        }
        return out;
    }
    bool padding(std::size_t begin, std::size_t end)
    {
        need(begin <= end && end <= data.bytes.size(), "truncated alignment padding");
        data.statistics.alignment_padding_bytes += end - begin;
        bool zero = true;
        for (auto at = begin; at < end; ++at)
            if (data.bytes[at] != std::byte{}) {
                zero = false;
                ++data.statistics.nonzero_padding_bytes;
            }
        return zero;
    }
    void key_number(std::string& out, std::uint32_t value)
    {
        for (unsigned n = 0; n < 4; ++n)
            out += static_cast<char>((value >> (n * 8)) & 255);
    }
    void key_name(std::string& out, const PeResourceName& name)
    {
        out += name.named ? 'N' : 'I';
        key_number(out, name.named ? static_cast<std::uint32_t>(name.text.size()) : name.id);
        if (name.named)
            for (const auto c : name.text) {
                out += static_cast<char>(c & 255);
                out += static_cast<char>(c >> 8);
            }
    }
    std::string hash(std::span<const std::byte> bytes)
    {
        detail::Sha256 h;
        for (std::size_t at = 0; at < bytes.size(); at += 65536) {
            step();
            h.update(bytes.subspan(at, std::min(std::size_t{65536}, bytes.size() - at)));
        }
        return h.finish();
    }
};
struct Less {
    Reader* reader;
    bool operator()(const std::string& a, const std::string& b) const
    {
        reader->step(std::min(a.size(), b.size()) + 1);
        return a < b;
    }
};
constexpr std::size_t align4(std::size_t n) { return (n + 3) & ~std::size_t{3}; }
constexpr std::array<unsigned char, 32> marker{0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0};
} // namespace
void validate_resource_file_limits(const ResourceFileLimits& l)
{
    need(l.input_bytes >= 32 && l.input_bytes <= 256ull * 1024 * 1024 && l.retained_bytes >= 4096 &&
             l.retained_bytes <= 512ull * 1024 * 1024 && l.records <= 1000000 && l.name_units <= 65536 && l.work &&
             l.work <= 128000000,
         "invalid limits");
}
ResourceFile parse_resource_file(std::span<const std::byte> public_bytes, const ResourceFileLimits& public_limits,
                                 const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_resource_file_limits(limits);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    if (public_bytes.size() > limits.input_bytes)
        throw ExportLimitError("Win32 RES input: input-byte limit exceeded");
    need(public_bytes.size() >= marker.size(), "The Win32 format marker is missing");
    auto data = std::make_shared<ResourceFileData>();
    Reader r{*data, limits, control};
    r.charge(public_bytes.size());
    data->bytes.assign(public_bytes.begin(), public_bytes.end());
    need(data->bytes.size() >= marker.size() &&
             std::equal(marker.begin(), marker.end(), data->bytes.begin(),
                        [](auto a, auto b) { return a == std::to_integer<unsigned char>(b); }),
         "The Win32 format marker is missing. 16-bit or headerless RES, PE and COFF inputs are unsupported");
    data->hash = r.hash(data->bytes);
    detail::task_progress(control, "resource-file-owned", 0, data->bytes.size());
    std::map<std::string, std::size_t, Less> keys{Less{&r}};
    for (std::size_t at = 32; at < data->bytes.size();) {
        r.step();
        if (data->records.size() == limits.records)
            throw ExportLimitError("Win32 RES input: record limit exceeded");
        r.charge(3 * sizeof(ResourceFileRecord) + 256);
        ResourceFileRecord entry;
        entry.offset = static_cast<std::uint32_t>(at);
        entry.size = r.number(at, 4, data->bytes.size());
        entry.header_size = r.number(at + 4, 4, data->bytes.size());
        need(entry.header_size >= 28 && (entry.header_size & 3) == 0 && entry.header_size <= data->bytes.size() - at,
             "invalid resource header extent/alignment");
        const auto header_end = at + entry.header_size;
        auto cursor = at + 8;
        entry.type = r.identifier(cursor, header_end);
        entry.name = r.identifier(cursor, header_end);
        const auto aligned = align4(cursor);
        need(aligned <= header_end && 16 <= header_end - aligned, "missing fixed resource header fields");
        entry.name_padding_zero = r.padding(cursor, aligned);
        entry.data_version = r.number(aligned, 4, header_end);
        entry.memory_flags = static_cast<std::uint16_t>(r.number(aligned + 4, 2, header_end));
        entry.language = static_cast<std::uint16_t>(r.number(aligned + 6, 2, header_end));
        entry.version = r.number(aligned + 8, 4, header_end);
        entry.characteristics = r.number(aligned + 12, 4, header_end);
        entry.header_extension_offset = static_cast<std::uint32_t>(aligned + 16);
        entry.header_extension_size = static_cast<std::uint32_t>(header_end - aligned - 16);
        entry.payload_offset = static_cast<std::uint32_t>(header_end);
        need(entry.size <= data->bytes.size() - header_end, "truncated resource payload");
        const auto payload_end = header_end + entry.size, next = align4(payload_end);
        // Final file padding is optional; present padding and its raw bytes remain visible.
        const auto padded_end = std::min(next, data->bytes.size());
        entry.data_padding_zero = r.padding(payload_end, padded_end);
        entry.payload_sha256 = r.hash(std::span(data->bytes).subspan(header_end, entry.size));
        const auto key_bytes = 15 + 2 * (entry.type.text.size() + entry.name.text.size());
        r.charge(4 * key_bytes + 128);
        r.key_name(entry.key, entry.type);
        r.key_name(entry.key, entry.name);
        entry.key += 'I';
        r.key_number(entry.key, entry.language);
        const auto [found, inserted] = keys.emplace(entry.key, data->records.size());
        if (!inserted) {
            auto& first = data->records[found->second];
            if (!first.duplicate_key) {
                first.duplicate_key = true;
                ++data->statistics.duplicate_keys;
                ++data->statistics.duplicate_records;
            }
            entry.duplicate_key = true;
            ++data->statistics.duplicate_records;
        }
        data->statistics.payload_bytes += entry.size;
        data->statistics.header_bytes += entry.header_size;
        data->statistics.header_extension_bytes += entry.header_extension_size;
        data->records.push_back(std::move(entry));
        at = padded_end;
        detail::task_progress(control, "resource-file-record", at, data->bytes.size());
    }
    data->statistics.records = data->records.size();
    data->retained = r.charged;
    detail::task_progress(control, "resource-file-ready", data->bytes.size(), data->bytes.size());
    return ResourceFile(std::move(data));
}
ResourceFile load_resource_file(const std::filesystem::path& public_path, const ResourceFileLimits& public_limits,
                                const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_resource_file_limits(limits);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    const auto path = detail::ordered_input_path(public_path, observer.stop_token);
    std::error_code error;
    need(std::filesystem::is_regular_file(detail::physical_path(path), error) && !error,
         "input must be a regular file");
    const auto bytes = detail::read_whole_input<std::vector<std::byte>>(
        detail::physical_path(path),
        {"cannot open resource file", "cannot measure resource file", "incomplete resource file read",
         "resource file changed while being read"},
        [](const char* message) { need(false, message); },
        [&](std::uint64_t size) {
            if (size > limits.input_bytes)
                throw ExportLimitError("Win32 RES input: input-byte limit exceeded");
            if (size > limits.retained_bytes || size + 4096 > limits.retained_bytes - size)
                throw ExportLimitError("Win32 RES input: reading the file exceeded the memory limit");
        },
        control);
    auto parse_limits = limits;
    parse_limits.retained_bytes -= bytes.size();
    return parse_resource_file(bytes, parse_limits, control);
}
const std::string& ResourceFile::sha256() const noexcept { return data_->hash; }
std::span<const std::byte> ResourceFile::raw_bytes() const noexcept { return data_->bytes; }
std::span<const ResourceFileRecord> ResourceFile::records() const noexcept { return data_->records; }
const ResourceFileStatistics& ResourceFile::statistics() const noexcept { return data_->statistics; }
std::size_t ResourceFile::retained_bytes() const noexcept { return data_->retained; }
std::span<const std::byte> ResourceFile::payload(std::size_t index) const
{
    need(index < data_->records.size(), "payload record index out of range");
    const auto& record = data_->records[index];
    return std::span(data_->bytes).subspan(record.payload_offset, record.size);
}
std::span<const std::byte> ResourceFile::header_extension(std::size_t index) const
{
    need(index < data_->records.size(), "header extension record index out of range");
    const auto& record = data_->records[index];
    return std::span(data_->bytes).subspan(record.header_extension_offset, record.header_extension_size);
}
} // namespace diffzilla
