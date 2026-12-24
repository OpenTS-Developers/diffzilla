#include "native_project_input.hpp"
#include "project_read_access.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "project_transaction.hpp"
#include "project_origin.hpp"
#include "project_rows.hpp"

#include "portable_path.hpp"

#include "toml.hpp"

#include <cstring>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <format>
#include <thread>
#include <fstream>
#include <limits>
#include <new>
#include <set>
#include <unordered_set>
#include <sstream>
#include <system_error>
#include <tuple>
#include <unordered_map>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__linux__)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "path_inspection.hpp"
#include "text_format.hpp"

namespace diffzilla {
namespace {

namespace fs = std::filesystem;
using Rows = std::vector<std::vector<std::string>>;
using Files = ProjectOriginFiles::Map;
constexpr std::size_t file_budget = 512 * 1024;
// One record on one line. This guards against a file that isn't metadata; a large proof is a long line.
constexpr std::size_t line_budget = 64 * 1024;
constexpr std::size_t row_budget = 4096;
constexpr std::uint64_t dense_partition_size = 256 * 1024;
constexpr std::uint64_t address_limit = std::uint64_t{1} << 32;
constexpr auto relocation_targets_key = "relocation_targets_version";
constexpr unsigned relocation_targets_version = 1;

[[noreturn]] void fail(std::string_view message)
{
    throw ValidationError(std::string(message));
}

std::string path_text(const fs::path& path)
{
    const auto text = path.generic_u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

fs::path path_from(std::string_view text)
{
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

// True when none of the 8 bytes is zero.
constexpr bool no_zero_byte(std::uint64_t word) noexcept
{
    return ((word - 0x0101010101010101ull) & ~word & 0x8080808080808080ull) == 0;
}
void utf8(std::string_view text, bool allow_lf)
{
    for (std::size_t index = 0; index < text.size();) {
        // Most metadata is ASCII: eight bytes at a time with no high bit, NUL, CR or (where refused) LF pass at once.
        if (text.size() - index >= 8) {
            std::uint64_t word;
            std::memcpy(&word, text.data() + index, 8);
            if ((word & 0x8080808080808080ull) == 0 && no_zero_byte(word) && no_zero_byte(word ^ 0x0d0d0d0d0d0d0d0dull)
                && (allow_lf || no_zero_byte(word ^ 0x0a0a0a0a0a0a0a0aull))) {
                index += 8;
                continue;
            }
        }
        const auto first = static_cast<unsigned char>(text[index++]);
        if (first == 0 || first == '\r' || (!allow_lf && first == '\n')) {
            fail("metadata contains NUL or an unsupported line break");
        }
        if (first < 0x80) continue;
        unsigned count = 0;
        std::uint32_t value = 0, minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            count = 1; value = first & 0x1fu; minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            count = 2; value = first & 0x0fu; minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            count = 3; value = first & 0x07u; minimum = 0x10000;
        } else fail("metadata is not valid UTF-8");
        if (text.size() - index < count) fail("truncated UTF-8 sequence");
        for (unsigned part = 0; part < count; ++part) {
            const auto next = static_cast<unsigned char>(text[index++]);
            if ((next & 0xc0u) != 0x80u) fail("invalid UTF-8 continuation");
            value = (value << 6) | (next & 0x3fu);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)
            || value == 0xfeff) fail("unsupported UTF-8 encoding");
    }
}

// Every other table splits into more files as it grows. Sources are one list, read whole and rarely changed,
// diff.toml holds a row per unit, and project.toml lists every other file.
bool one_file_of_any_size(std::string_view path)
{
    return path == "sources.csv" || path == "diff.toml" || path == "project.toml";
}
Rows parse_rows(std::string_view text, bool limited);

std::string normalized_diff_text(std::string_view bytes)
{
    if (bytes.starts_with("\xef\xbb\xbf")) bytes.remove_prefix(3);
    std::string result;
    result.reserve(bytes.size());
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] == '\r' && i + 1 < bytes.size() && bytes[i + 1] == '\n') continue;
        result += bytes[i];
    }
    return result;
}
void text_limits(std::string_view text, bool limit_file = true)
{
    utf8(text, true);
    if (limit_file && text.size() > file_budget) fail("metadata file exceeds 512 KiB");
    for (std::size_t start = 0;;) {
        const auto* found = start < text.size()
            ? static_cast<const char*>(std::memchr(text.data() + start, '\n', text.size() - start)) : nullptr;
        const auto end = found ? static_cast<std::size_t>(found - text.data()) : text.size();
        if (end - start > line_budget) fail("metadata line exceeds 64 KiB");
        if (!found) break;
        start = end + 1;
    }
}

std::string hex(std::uint64_t value, bool prefix = true)
{
    char buffer[32]{};
    const auto result = std::to_chars(std::begin(buffer), std::end(buffer), value, 16);
    return (prefix ? "0x" : "") + std::string(buffer, result.ptr);
}

std::string signed_hex(std::int64_t value)
{
    if (value < 0) return "-" + hex(static_cast<std::uint64_t>(-(value + 1)) + 1);
    return hex(static_cast<std::uint64_t>(value));
}

std::uint64_t unsigned_number(std::string_view value)
{
    if (value.empty()) fail("missing numeric field");
    int base = 10;
    if (value.starts_with("0x") || value.starts_with("0X")) { value.remove_prefix(2); base = 16; }
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, base);
    if (value.empty() || parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
        fail("invalid unsigned numeric field");
    }
    return result;
}

std::int64_t signed_number(std::string_view value)
{
    bool negative = false;
    if (value.starts_with('-') || value.starts_with('+')) {
        negative = value.front() == '-'; value.remove_prefix(1);
    }
    const auto magnitude = unsigned_number(value);
    const auto limit = std::uint64_t{1} << 63;
    if (magnitude > limit || (!negative && magnitude == limit)) fail("signed numeric field exceeds 64 bits");
    if (negative && magnitude == limit) return std::numeric_limits<std::int64_t>::min();
    return negative ? -static_cast<std::int64_t>(magnitude) : static_cast<std::int64_t>(magnitude);
}

std::uint32_t number32(std::string_view value)
{
    const auto number = unsigned_number(value);
    if (number > std::numeric_limits<std::uint32_t>::max()) fail("numeric field exceeds 32 bits");
    return static_cast<std::uint32_t>(number);
}

bool boolean(std::string_view value)
{
    if (value == "true") return true;
    if (value == "false") return false;
    fail("boolean field must be true or false");
}

template<typename Value, typename Parse>
std::optional<Value> optional_value(const std::string& value, Parse parse)
{
    if (value.empty()) return std::nullopt;
    return parse(value);
}

std::string csv_row(const std::vector<std::string>& row)
{
    std::string output;
    for (std::size_t index = 0; index < row.size(); ++index) {
        const auto& value = row[index];
        utf8(value, false);
        if (index != 0) output += ',';
        if (value.find_first_of(",\"") == std::string::npos) output += value;
        else {
            output += '"';
            for (const auto character : value) {
                output += character;
                if (character == '"') output += '"';
            }
            output += '"';
        }
    }
    if (output.size() > line_budget) fail("metadata line exceeds 64 KiB");
    return output + '\n';
}

const std::map<std::string, std::vector<std::string>>& headers()
{
    static const auto value = [] {
    std::map<std::string, std::vector<std::string>> result{
        {"sections", {"id","name","start","end"}},
        {"contribs", {"id","module","section","rva","size","kind","alignment","comdat","provenance"}},
        {"symbols", {"id","name","display_name","contribution","rva","binding","kind","size","type","catalog","provenance"}},
        {"relocs", {"id","contribution","source","kind","target","addend","observed_target","state","provenance"}},
        {"diagnostics", {"severity","code","entity","module","message"}},
        {"sources", {"id","label","sha256","records"}},
        {"aliases", {"id","symbol","name","source","record"}},
        {"evidence", {"id","kind","entity","source","record","detail"}},
        {"ranges", {"id","module","section","start","end","locked","source","record"}},
    };
    for (const auto kind : annotation_kinds) {
        const auto& schema = metadata_schema(kind);
        result.emplace(schema.family, schema.header);
    }
    result.insert(detail::fold_headers().begin(), detail::fold_headers().end());
    return result;
    }();
    return value;
}

std::vector<std::string> absolute_header(const std::string& kind)
{
    auto header = headers().at(kind);
    if (kind == "symbols") header.push_back("absolute_value");
    if (kind == "relocs") header.push_back("observed_absolute_value");
    if (kind == "contribs") header.push_back(common_allocation_column);
    return header;
}

// The header of a contribution partition with a COMMON allocation is the only one with that column.
bool common_header_row(const std::vector<std::string>& header)
{
    return !header.empty() && header.back() == common_allocation_column;
}

// Whether project.toml needs common_allocation_version.
bool common_allocations(const Project& project)
{
    return std::ranges::any_of(project.contributions, &Contribution::common);
}

std::vector<std::string> lead_header(bool absolute = true)
{
    auto header = absolute ? absolute_header("symbols") : headers().at("symbols");
    header.push_back("lead");
    return header;
}

// The header of a symbol partition with an absolute symbol's defining module: the lead header and the module.
std::vector<std::string> module_header()
{
    auto header = lead_header();
    header.push_back(absolute_module_column);
    return header;
}

bool module_header_row(const std::vector<std::string>& header)
{
    return !header.empty() && header.back() == absolute_module_column;
}

// The header of a relocation partition with a library alias: the absolute header and the alias.
std::vector<std::string> alias_header()
{
    auto header = absolute_header("relocs");
    header.push_back(reference_alias_column);
    return header;
}

bool alias_header_row(const std::vector<std::string>& header)
{
    return !header.empty() && header.back() == reference_alias_column;
}

// Whether project.toml needs reference_alias_version.
bool reference_aliases(const Project& project)
{
    return std::ranges::any_of(project.references, [](const ProjectReference& reference) { return !reference.alias_id.empty(); });
}

// Whether project.toml needs absolute_symbol_module_version.
bool absolute_modules(const Project& project)
{
    return std::ranges::any_of(project.symbols, [](const ProjectSymbol& symbol) { return !symbol.absolute_module_id.empty(); });
}

bool valid_header(const std::string& kind, const std::vector<std::string>& header)
{
    return header == headers().at(kind) || header == absolute_header(kind)
        || (kind == "symbols" && (header == lead_header() || header == lead_header(false) || header == module_header()))
        || (kind == "relocs" && header == alias_header());
}

void portable_path(std::string_view path)
{
    utf8(path, false);
    const auto error = detail::portable_path_error(path);
    if (!error.empty()) fail(error);
}

std::string family(std::string_view path)
{
    if (path == "project.toml") return "project";
    if (path == "sections.csv") return "sections";
    if (path == "sources.csv") return "sources";
    if (is_diff_configuration_path(path)) return "diff";
    portable_path(path);
    const auto slash = path.find('/');
    if (slash == path.npos || path.find('/', slash + 1) != path.npos) fail("unrecognized metadata path");
    const auto first = std::string(path.substr(0, slash));
    const bool toml = first == "modules" || first == "types";
    if ((toml && !path.ends_with(".toml"))
        || (!toml && (!headers().contains(first) || !path.ends_with(".csv")))
        || first == "sections" || first == "sources") fail("unrecognized metadata path");
    return first;
}

void no_link(const fs::path& path)
{
#ifdef _WIN32
    if (detail::has_non_reparse_attributes(path)) return;
#endif
    if (fs::is_symlink(fs::symlink_status(path))) fail("metadata symlinks are not supported");
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fail("metadata reparse points are not supported");
    }
#endif
}

class OptionalPhaseTimer {
public:
    explicit OptionalPhaseTimer(double* total) : total_(total)
    { if (total_) started_ = std::chrono::steady_clock::now(); }
    ~OptionalPhaseTimer()
    { if (total_) *total_ += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started_).count(); }
    OptionalPhaseTimer(const OptionalPhaseTimer&) = delete;
    OptionalPhaseTimer& operator=(const OptionalPhaseTimer&) = delete;
private:
    double* total_;
    std::chrono::steady_clock::time_point started_;
};

std::string read_file(const fs::path& path, SnapshotRefreshStats* statistics = nullptr,
                      const std::string* validated_text = nullptr, const NativeTaskControl* control = nullptr,
                      bool settings_text = false)
{
    detail::task_checkpoint(control);
    std::string result;
    {
        const OptionalPhaseTimer timer(statistics ? &statistics->read_ms : nullptr);
        no_link(path);
        const auto size = fs::file_size(path);
        const bool any_size = one_file_of_any_size(path_text(path.filename()));
        if (!any_size && size > file_budget) fail("metadata file exceeds 512 KiB");
        std::ifstream input(path, std::ios::binary);
        if (!input) fail("cannot open metadata file");
        result.resize(static_cast<std::size_t>(size));
        if (control) {
            for (std::size_t offset = 0; offset < result.size();) {
                detail::task_checkpoint(control);
                const auto count = std::min(result.size() - offset, std::size_t{65536});
                if (!input.read(result.data() + offset, static_cast<std::streamsize>(count))) fail("cannot read complete metadata file");
                offset += count;
            }
        } else if (size && !input.read(result.data(), static_cast<std::streamsize>(size))) fail("cannot read complete metadata file");
        if (input.peek() != std::char_traits<char>::eof()) fail("metadata changed while reading");
        if (statistics) { ++statistics->files_read; statistics->bytes_read += result.size(); }
    }
    detail::task_checkpoint(control);
    // Identity, size and complete-read checks still run for every file. Only
    // exact bytes from a validated snapshot can reuse their text validation.
    if (validated_text && result == *validated_text) {
        if (statistics) statistics->reused_text_bytes += result.size();
        return result;
    }
    {
        const OptionalPhaseTimer timer(statistics ? &statistics->text_validation_ms : nullptr);
        if (statistics) statistics->text_validation_input_bytes += result.size();
        if (settings_text) text_limits(normalized_diff_text(result), false);
        else text_limits(result, !one_file_of_any_size(path_text(path.filename())));
    }
    return result;
}

void unique_paths(const Files& files, const NativeTaskControl* control = nullptr)
{
    std::set<std::string, detail::PortablePathLess> paths;
    for (const auto& [path, bytes] : files) {
        detail::task_checkpoint(control);
        (void)bytes;
        if (!paths.insert(path).second) fail("metadata paths collide on Windows");
    }
}

void parse_metadata_file(Project& project, const std::string& path, const std::string& bytes, bool checked_text,
                         const NativeTaskControl* control);

Files metadata_files(const fs::path& directory, const NativeTaskControl* control = nullptr,
                     SnapshotRefreshStats* statistics = nullptr, const Files* validated_contents = nullptr,
                     bool manifest_first = false)
{
    detail::task_progress(control, "metadata-read", 0);
    std::size_t completed = 0;
    const auto physical = detail::physical_path(directory);
    no_link(physical);
    if (!fs::is_directory(physical)) fail("project directory does not exist");
    Files result;
    if (manifest_first) {
        no_link(physical / "project.toml");
        if (!fs::exists(physical / "project.toml")) fail("project.toml and sections.csv are required");
        const std::string* previous = nullptr;
        if (validated_contents) {
            const auto at = validated_contents->find("project.toml");
            if (at != validated_contents->end()) previous = &at->second;
        }
        auto bytes = read_file(physical / "project.toml", statistics, previous, control);
        if (!previous || bytes != *previous) {
            Project header;
            parse_metadata_file(header, "project.toml", bytes, true, control);
        }
        result.emplace("project.toml", std::move(bytes));
        detail::task_progress(control, "metadata-read", ++completed);
    }
    for (fs::recursive_directory_iterator iterator(physical), end; iterator != end; ++iterator) {
        detail::task_checkpoint(control);
        const auto relative = path_text(iterator->path().lexically_relative(physical));
        const auto component = relative.substr(0, relative.find('/'));
        if (component == ".git" || component == "out" || component == ".local") {
            if (iterator->is_directory()) iterator.disable_recursion_pending();
            continue;
        }
        no_link(iterator->path());
        if (statistics) ++statistics->metadata_paths_visited;
        if (!iterator->is_regular_file()) continue;
        if (!relative.ends_with(".toml") && !relative.ends_with(".csv")) continue;
        family(relative);
        if (manifest_first && relative == "project.toml") continue;
        const std::string* validated_text = nullptr;
        if (validated_contents) {
            const auto found = validated_contents->find(relative);
            if (found != validated_contents->end()) validated_text = &found->second;
        }
        try { result.emplace(relative, read_file(iterator->path(), statistics, validated_text, control, relative == "diff.toml")); }
        catch (const ValidationError& error) { fail(relative + ": " + error.what()); }
        detail::task_progress(control, "metadata-read", ++completed);
    }
    if (!result.contains("project.toml") || !result.contains("sections.csv")) {
        fail("project.toml and sections.csv are required");
    }
    unique_paths(result, control);
    return result;
}

std::string file_digest(const Files& files, const NativeTaskControl* control = nullptr)
{
    return detail::project_files_digest(files, control);
}

void keys(const toml::table& table, std::initializer_list<std::string_view> allowed)
{
    for (const auto& [key, value] : table) {
        (void)value;
        if (std::ranges::find(allowed, key.str()) == allowed.end()) fail("unknown TOML field: " + std::string(key.str()));
    }
}

std::string string_field(const toml::table& table, std::string_view key, bool required = true)
{
    const auto* node = table.get(key);
    if (!node && !required) return {};
    if (!node || !node->is_string()) fail("missing or non-string TOML field: " + std::string(key));
    auto value = *node->value<std::string>();
    utf8(value, false);
    return value;
}

std::optional<std::uint64_t> integer_field(const toml::table& table, std::string_view key, bool required = true)
{
    const auto* node = table.get(key);
    if (!node && !required) return std::nullopt;
    if (!node || !node->is_integer()) fail("missing or non-integer TOML field: " + std::string(key));
    const auto value = *node->value<std::int64_t>();
    if (value < 0) fail("negative TOML field: " + std::string(key));
    return static_cast<std::uint64_t>(value);
}

std::uint32_t integer32(const toml::table& table, std::string_view key)
{
    const auto value = *integer_field(table, key);
    if (value > std::numeric_limits<std::uint32_t>::max()) fail("TOML integer exceeds 32 bits");
    return static_cast<std::uint32_t>(value);
}

SectionKind section_kind(std::string_view value)
{
    if (value == "code") return SectionKind::Code;
    if (value == "rodata") return SectionKind::ReadOnlyData;
    if (value == "data") return SectionKind::Data;
    if (value == "bss") return SectionKind::Bss;
    fail("invalid contribution kind");
}

std::string section_kind(SectionKind value)
{
    switch (value) {
    case SectionKind::Code: return "code";
    case SectionKind::ReadOnlyData: return "rodata";
    case SectionKind::Data: return "data";
    case SectionKind::Bss: return "bss";
    }
    fail("invalid contribution kind");
}

SymbolBinding binding(std::string_view value)
{
    if (value == "external") return SymbolBinding::External;
    if (value == "local") return SymbolBinding::Local;
    fail("invalid symbol binding");
}

SymbolKind symbol_kind(std::string_view value)
{
    if (value == "function") return SymbolKind::Function;
    if (value == "data") return SymbolKind::Data;
    fail("invalid symbol kind");
}

RelocationKind relocation_kind(std::string_view value)
{
    if (value == "dir32") return RelocationKind::Dir32;
    if (value == "rel32") return RelocationKind::Rel32;
    fail("invalid relocation kind");
}

ReferenceState reference_state(std::string_view value)
{
    if (value == "accepted") return ReferenceState::Accepted;
    if (value == "unresolved") return ReferenceState::Unresolved;
    if (value == "rejected") return ReferenceState::Rejected;
    fail("invalid reference state");
}

std::string reference_state(ReferenceState value)
{
    switch (value) {
    case ReferenceState::Accepted: return "accepted";
    case ReferenceState::Unresolved: return "unresolved";
    case ReferenceState::Rejected: return "rejected";
    }
    fail("invalid reference state");
}

Severity severity(std::string_view value)
{
    if (value == "warning") return Severity::Warning;
    if (value == "error") return Severity::Error;
    fail("invalid diagnostic severity");
}

struct Interval {
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::string path;
};

std::optional<Interval> parse_interval(std::string_view path, bool hash_range)
{
    auto leaf = path.substr(path.find('/') + 1);
    if (hash_range) {
        if (!leaf.starts_with("idrange-")) return std::nullopt;
        leaf.remove_prefix(8);
    } else if (leaf.starts_with("ids-") || leaf.starts_with("idrange-")) return std::nullopt;
    const auto dash = leaf.find('-');
    if (dash == leaf.npos || !leaf.ends_with(".csv")) fail("invalid partition filename");
    const auto start_text = leaf.substr(0, dash);
    const auto end_text = leaf.substr(dash + 1, leaf.size() - dash - 5);
    if (hash_range && (start_text.size() != 8 || (end_text.size() != 8 && end_text.size() != 9))) {
        fail("hash interval bounds need eight hexadecimal digits, or nine for the exclusive end");
    }
    const auto parse_hex = [](std::string_view value) {
        if (value.empty() || value.starts_with("0x") || value.starts_with("0X")) fail("invalid partition bound");
        std::uint64_t result = 0;
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) fail("invalid partition bound");
        return result;
    };
    const auto start = parse_hex(start_text), end = parse_hex(end_text);
    const auto width = end - start;
    const auto maximum_width = hash_range ? address_limit : dense_partition_size;
    if (start >= end || end > address_limit || width > maximum_width
        || (width & (width - 1)) != 0 || start % width != 0) fail("invalid partition interval");
    return Interval{start, end, std::string(path)};
}

std::optional<Interval> interval(std::string_view path)
{
    return parse_interval(path, false);
}

std::optional<Interval> hash_interval(std::string_view path)
{
    return parse_interval(path, true);
}

std::string hash_bound(std::uint64_t value)
{
    auto result = hex(value, false);
    if (result.size() < 8) result.insert(0, 8 - result.size(), '0');
    return result;
}

std::string hash_path(std::string_view kind, std::uint64_t start, std::uint64_t end)
{
    return std::string(kind) + "/idrange-" + hash_bound(start) + "-" + hash_bound(end) + ".csv";
}

std::uint64_t hash_value(std::string_view key)
{
    return unsigned_number("0x" + sha256(key).substr(0, 8));
}


// A partition that is neither an address range nor a hash range. Revision 1 reads
// no ID-prefix shards ("ids-PREFIX.csv"); no project written since hash ranges has them.
[[noreturn]] void unread_partition(std::string_view path)
{
    const auto leaf = path.substr(path.find('/') + 1);
    if (leaf.starts_with("ids-")) fail(std::string(path) + " is an old ID-prefix shard, which revision " + std::to_string(project_format_revision) + " does not read");
    fail("invalid partition filename");
}

std::optional<std::uint64_t> row_address(std::string_view kind, const std::vector<std::string>& row)
{
    if (kind == "contribs") return unsigned_number(row[3]);
    if (kind == "relocs") return unsigned_number(row[2]);
    if (kind == "symbols" && !row[4].empty()) return unsigned_number(row[4]);
    return std::nullopt;
}

std::string row_key(std::string_view kind, const std::vector<std::string>& row)
{
    return kind == "diagnostics" ? csv_row(row) : row[0];
}

void normalized_row(std::string_view kind, std::vector<std::string>& row)
{
    const auto numeric = [&](std::size_t index) {
        if (!row[index].empty()) row[index] = hex(unsigned_number(row[index]));
    };
    if (kind == "sections") { numeric(2); numeric(3); }
    if (kind == "contribs") {
        numeric(3); numeric(4); numeric(6); boolean(row[7]);
        if (row.size() > 9 && !row[9].empty()) row[9] = boolean(row[9]) ? "true" : "";
    }
    if (kind == "symbols") { numeric(4); numeric(7); if (row.size() > 11) numeric(11); if (row.size() > 12) numeric(12); }
    if (kind == "relocs") { numeric(2); row[5] = signed_hex(signed_number(row[5])); numeric(6); if (row.size() > 9) numeric(9); }
    if (kind == "sources") {
        if (row[2].size() != 64 || !std::ranges::all_of(row[2], [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) fail("invalid source SHA-256");
        row[3] = std::to_string(unsigned_number(row[3]));
    }
    if (kind == "aliases") row[4] = std::to_string(unsigned_number(row[4]));
    if (kind == "evidence") row[4] = std::to_string(unsigned_number(row[4]));
    if (kind == "claims") { numeric(2); numeric(3); }
    if (kind == "claim-groups") row[2] = std::to_string(unsigned_number(row[2]));
    if (kind == "grades") { numeric(8); numeric(9); }
    if (kind == "claim-origins") { numeric(3); numeric(4); }
    if (kind == "ranges") {
        numeric(3); numeric(4); boolean(row[5]); row[7] = std::to_string(unsigned_number(row[7]));
    }
}

CsvDocument document(const std::string& path, const std::string& bytes, const NativeTaskControl* control = nullptr, bool limited = true)
{
    detail::task_checkpoint(control);
    auto parsed = parse_rows(bytes, limited && !one_file_of_any_size(path));
    const auto kind = family(path);
    if (parsed.empty() || !valid_header(kind, parsed.front())) fail("unexpected CSV header");
    CsvDocument result{path, parsed.front(), {}};
    parsed.erase(parsed.begin());
    for (auto& row : parsed) {
        detail::task_checkpoint(control);
        if (row.size() != result.header.size()) fail("wrong CSV column count");
        auto checked = row; normalized_row(kind, checked);
        result.rows.push_back(std::move(row));
    }
    return result;
}

void check_document_placement(const CsvDocument& table, const NativeTaskControl* control = nullptr)
{
    const auto kind = family(table.path);
    if (kind == "sections" || kind == "sources") return;
    const bool dense = kind == "contribs" || kind == "symbols" || kind == "relocs";
    const auto hashed = hash_interval(table.path);
    const auto range = !hashed && dense ? interval(table.path) : std::nullopt;
    if (!range && !hashed) unread_partition(table.path);
    for (const auto& row : table.rows) {
        detail::task_checkpoint(control);
        const auto address = row_address(kind, row);
        if (range) {
            if (!address || *address < range->start || *address >= range->end)
                fail("record is outside its address partition");
        } else {
            if (address) fail("record is outside its hash interval");
            if (hashed->start == 0 && hashed->end == address_limit) continue;
            const auto value = hash_value(row_key(kind, row));
            if (value < hashed->start || value >= hashed->end) fail("record is outside its hash interval");
        }
    }
}

void check_placement(const Files& files, bool check_rows = true, const NativeTaskControl* control = nullptr)
{
    for (const auto& [kind, header] : headers()) {
        detail::task_checkpoint(control);
        (void)header;
        if (kind == "sections" || kind == "sources") continue;
        std::vector<Interval> intervals, hashes;
        for (const auto& [path, bytes] : files) {
            detail::task_checkpoint(control);
            if (!path.starts_with(kind + "/")) continue;
            const bool dense = kind == "contribs" || kind == "symbols" || kind == "relocs";
            const auto hashed = hash_interval(path);
            const auto range = !hashed && dense ? interval(path) : std::nullopt;
            if (range) intervals.push_back(*range);
            else if (hashed) hashes.push_back(*hashed);
            else unread_partition(path);
            if (check_rows) check_document_placement(document(path, bytes, control), control);
        }
        const auto nonoverlapping = [control](std::vector<Interval>& ranges) {
            std::ranges::sort(ranges, {}, &Interval::start);
            for (std::size_t index = 1; index < ranges.size(); ++index) {
                detail::task_checkpoint(control);
                if (ranges[index].start < ranges[index - 1].end) fail("overlapping partition intervals");
            }
        };
        nonoverlapping(intervals);
        nonoverlapping(hashes);
    }
}


void toml_text(const toml::node& node)
{
    if (const auto* value = node.as_string()) utf8(value->get(), false);
    if (const auto* table = node.as_table()) {
        for (const auto& [key, value] : *table) {
            utf8(key.str(), false);
            toml_text(value);
        }
    }
    if (const auto* array = node.as_array()) {
        for (const auto& value : *array) toml_text(value);
    }
}

std::string format_toml(const toml::table& table)
{
    toml_text(table);
    std::ostringstream output;
    output << toml::toml_formatter{table};
    // Stream insertion can catch allocation failure and leave a valid-looking
    // prefix. Never parse or publish that prefix as the requested model.
    if (!output) throw std::bad_alloc{};
    auto text = output.str();
    if (text.empty() || text.back() != '\n') text += '\n';
    text_limits(text, false);
    return text;
}

std::int64_t toml_integer(std::uint64_t value)
{
    if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) fail("value cannot be represented as a TOML integer");
    return static_cast<std::int64_t>(value);
}

bool equivalent(std::string_view path, const std::string& left, const std::string& right,
                const NativeTaskControl* control = nullptr)
{
    detail::task_checkpoint(control);
    if (left == right) return true;
    if (path.ends_with(".toml")) {
        auto a = toml::parse(left), b = toml::parse(right);
        const auto normalize_types = [control](toml::table& table) {
            if (auto* types = table["types"].as_table()) {
                for (auto& [id, node] : *types) {
                    detail::task_checkpoint(control);
                    (void)id;
                    if (auto* type = node.as_table()) {
                        if ((*type)["name"].value<std::string>() == std::optional<std::string>{""}) type->erase("name");
                    }
                }
            }
        };
        normalize_types(a); normalize_types(b);
        return a == b;
    }
    auto a = document(std::string(path), left, control), b = document(std::string(path), right, control);
    for (auto& row : a.rows) { detail::task_checkpoint(control); normalized_row(family(path), row); }
    for (auto& row : b.rows) { detail::task_checkpoint(control); normalized_row(family(path), row); }
    std::ranges::sort(a.rows); std::ranges::sort(b.rows);
    return a.header == b.header && a.rows == b.rows;
}

std::string relocation_targets_marker()
{
    return std::format("{} = {}", relocation_targets_key, relocation_targets_version);
}

std::string edit_relocation_targets_marker(std::string text, const toml::table& manifest, bool add)
{
    // The parser identifies the root assignment. An apparent key in a string,
    // a comment or another table must not enter the edit.
    const auto line = manifest.get(add ? "revision" : relocation_targets_key)->source().begin.line;
    std::size_t begin = 0;
    for (std::size_t index = 1; index < line; ++index) begin = text.find('\n', begin) + 1;
    const auto end = text.find('\n', begin);
    if (add) {
        const auto marker = relocation_targets_marker();
        if (end == text.npos) text += '\n' + marker;
        else text.insert(end + 1, marker + '\n');
    } else if (const auto comment = text.find('#', begin); comment < end) {
        // The root key and its integer value cannot contain a literal '#'.
        // Remove the assignment, not the comment or surrounding whitespace.
        const auto key_begin = text.find_first_not_of(" \t", begin);
        const auto value_end = text.find_last_not_of(" \t", comment - 1) + 1;
        text.erase(key_begin, value_end - key_begin);
    } else if (end == text.npos) {
        // Removing an unterminated final line also removes its separator.
        text.erase(begin ? begin - 1 : 0);
    } else text.erase(begin, end - begin + 1);
    return text;
}

std::string preserve_project_manifest(const std::string& original, std::string written)
{
    if (original == written) return written;
    const auto before = toml::parse(original), after = toml::parse(written);
    if (before == after) return original;
    const bool marked = after.contains(relocation_targets_key);
    if (before.contains(relocation_targets_key) != marked && before.contains("revision")) {
        auto edited = edit_relocation_targets_marker(original, before, marked);
        if (toml::parse(edited) == after) return edited;
    }
    return written;
}

void put_file(Files& output, const Files& old, const std::string& path, std::string bytes,
              const NativeTaskControl* control = nullptr)
{
    detail::task_checkpoint(control);
    family(path); text_limits(path == "diff.toml" ? normalized_diff_text(bytes) : bytes, !one_file_of_any_size(path));
    if (const auto found = old.find(path); found != old.end()) {
        if (path == "project.toml") bytes = preserve_project_manifest(found->second, std::move(bytes));
        else if (equivalent(path, found->second, bytes, control)) bytes = found->second;
    }
    if (!output.emplace(path, std::move(bytes)).second) fail("duplicate metadata output path");
}

std::string unchecked_csv(const std::vector<std::string>& header, const Rows& rows,
                          const NativeTaskControl* control = nullptr)
{
    auto output = csv_row(header);
    for (const auto& row : rows) {
        detail::task_checkpoint(control);
        if (row.size() != header.size()) fail("wrong CSV column count");
        output += csv_row(row);
    }
    return output;
}

std::vector<std::string_view> raw_fields(std::string_view line)
{
    if (line.ends_with('\n')) line.remove_suffix(1);
    std::vector<std::string_view> fields;
    std::size_t start = 0;
    bool quoted = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '"') quoted = !quoted;
        else if (line[i] == ',' && !quoted) {
            fields.push_back(line.substr(start, i - start)); start = i + 1;
        }
    }
    fields.push_back(line.substr(start));
    return fields;
}

bool numeric_column(std::string_view kind, std::size_t column)
{
    if (kind == "sections") return column == 2 || column == 3;
    if (kind == "contribs") return column == 3 || column == 4 || column == 6;
    if (kind == "symbols") return column == 4 || column == 7;
    if (kind == "relocs") return column == 2 || column == 5 || column == 6;
    if (kind == "sources") return column == 3;
    if (kind == "aliases" || kind == "evidence") return column == 4;
    if (kind == "ranges") return column == 3 || column == 4 || column == 7;
    return false;
}

std::string changed_field(std::string_view kind, std::size_t column, std::string_view old_value,
                           std::string_view old_field, const std::string& value)
{
    auto formatted = value;
    if (!old_value.empty() && !value.empty() && numeric_column(kind, column)) {
        auto magnitude = old_value;
        if (magnitude.starts_with('-') || magnitude.starts_with('+')) magnitude.remove_prefix(1);
        if (!magnitude.starts_with("0x") && !magnitude.starts_with("0X")) {
            formatted = kind == "relocs" && column == 5 ? std::to_string(signed_number(value))
                : std::to_string(unsigned_number(value));
        } else {
            formatted = kind == "relocs" && column == 5 ? signed_hex(signed_number(value)) : hex(unsigned_number(value));
            if (magnitude.starts_with("0X")) {
                for (auto& c : formatted) {
                    if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
                    else if (c == 'x') c = 'X';
                }
            }
        }
        if (old_value.starts_with('+') && !formatted.starts_with('-')) formatted.insert(formatted.begin(), '+');
    }
    if (!old_field.starts_with('"') && formatted.find_first_of(",\"") == std::string::npos) return formatted;
    std::string result = "\"";
    for (const auto c : formatted) { result += c; if (c == '"') result += '"'; }
    return result + '"';
}

std::string preserved_csv(const std::string& path, const std::string& bytes, const Rows& rows,
                          const NativeTaskControl* control, bool limited = true)
{
    const auto kind = family(path);
    const auto old = document(path, bytes, control, limited);
    std::multimap<std::string, const std::vector<std::string>*> remaining;
    for (const auto& row : rows) { detail::task_checkpoint(control); remaining.emplace(row_key(kind, row), &row); }
    std::size_t position = 0;
    const auto next_line = [&]() {
        const auto start = position, end = bytes.find('\n', start);
        position = end == bytes.npos ? bytes.size() : end + 1;
        return std::string_view(bytes).substr(start, position - start);
    };
    std::string result(next_line());
    const auto append = [&](std::string_view line) {
        if (!result.empty() && result.back() != '\n') result += '\n';
        result += line;
    };
    for (const auto& row : old.rows) {
        detail::task_checkpoint(control);
        const auto line = next_line();
        auto normalized = row;
        normalized_row(kind, normalized);
        const auto found = remaining.find(row_key(kind, normalized));
        if (found == remaining.end()) continue;
        const auto& replacement = *found->second;
        if (normalized == replacement) append(line);
        else {
            const auto fields = raw_fields(line);
            std::string changed;
            for (std::size_t column = 0; column < replacement.size(); ++column) {
                if (column) changed += ',';
                if (normalized[column] == replacement[column]) changed += fields[column];
                else changed += changed_field(kind, column, row[column], fields[column], replacement[column]);
            }
            if (line.ends_with('\n')) changed += '\n';
            append(changed);
        }
        remaining.erase(found);
    }
    for (const auto& [key, row] : remaining) { detail::task_checkpoint(control); (void)key; append(csv_row(*row)); }
    return result;
}

// The partition with another number of columns at the end, and otherwise the same bytes. The first or last alias
// of a relocation partition, or COMMON allocation of a contribution partition, changes the header, and the rows
// still keep their order and spelling. It can be larger than a file may be: the partition is then split.
std::string with_columns(const std::string& bytes, const std::vector<std::string>& header, const NativeTaskControl* control)
{
    std::string result = csv_row(header);
    result.reserve(bytes.size());
    auto position = bytes.find('\n');
    while (position != bytes.npos && ++position < bytes.size()) {
        detail::task_checkpoint(control);
        const auto end = bytes.find('\n', position);
        auto fields = raw_fields(std::string_view(bytes).substr(position, end == bytes.npos ? bytes.npos : end - position));
        fields.resize(header.size());
        for (std::size_t column = 0; column < fields.size(); ++column) {
            if (column) result += ',';
            result += fields[column];
        }
        if (end != bytes.npos) result += '\n';
        position = end;
    }
    return result;
}

bool put_csv_if_fits(Files& output, const Files& old, const std::string& path, const Rows& rows,
                     const std::string* inherited = nullptr, const NativeTaskControl* control = nullptr)
{
    detail::task_checkpoint(control);
    const bool any_size = one_file_of_any_size(path);
    if (!any_size && rows.size() > row_budget) return false;
    const auto found = old.find(path);
    const auto* source = found == old.end() ? inherited : &found->second;
    const auto kind = family(path);
    auto header = headers().at(kind);
    std::vector<std::string> source_header;
    if (source) {
        const auto newline = source->find('\n');
        auto parsed = parse_csv(std::string_view(*source).substr(0, newline == std::string::npos ? source->size() : newline + 1));
        if (parsed.empty()) fail("unexpected CSV header");
        source_header = std::move(parsed.front());
        if (!valid_header(kind, source_header)) fail("unexpected CSV header");
    }
    if (!source) {
        // A CSV row is at least its fields plus one separator or newline each,
        // so a group that cannot fit is split without serializing it first.
        std::size_t least = 0;
        for (const auto& row : rows)
            for (const auto& field : row)
                if ((least += field.size() + 1) > file_budget && !any_size) return false;
    }
    const bool with_lead = kind == "symbols" && !rows.empty() && rows.front().size() == 13;
    // A row with a defining module has every symbol column, so its partition takes the module header.
    const auto module_columns = module_header().size();
    const bool with_module = kind == "symbols"
        && std::ranges::any_of(rows, [&](const auto& row) { return row.size() == module_columns; });
    const bool source_lead = kind == "symbols" && !source_header.empty()
        && (source_header.back() == "lead" || module_header_row(source_header));
    // A row with an alias has every relocation column, so its partition takes the alias header.
    const auto alias_columns = alias_header().size();
    const bool with_alias = kind == "relocs"
        && std::ranges::any_of(rows, [&](const auto& row) { return row.size() == alias_columns; });
    const bool source_alias = kind == "relocs" && alias_header_row(source_header);
    const bool source_common = kind == "contribs" && common_header_row(source_header);
    bool extended = source && !source_lead && !source_alias && !source_common && source_header.size() > header.size();
    for (const auto& row : rows) extended = extended || row.size() > header.size();
    if (!extended) {
        auto bytes = source_alias || source_common ? preserved_csv(path, with_columns(*source, header, control), rows, control, false)
            : source && !source_lead ? preserved_csv(path, *source, rows, control) : unchecked_csv(header, rows, control);
        if (!any_size && bytes.size() > file_budget) return false;
        text_limits(bytes, !any_size);
        if (!output.emplace(path, std::move(bytes)).second) fail("duplicate metadata output path");
        return true;
    }
    header = with_module ? module_header() : with_lead ? lead_header() : with_alias ? alias_header() : absolute_header(kind);
    Rows padded = rows;
    for (auto& row : padded) row.resize(header.size());
    const bool same_header = source && source_header == header;
    auto bytes = same_header ? preserved_csv(path, *source, padded, control)
        : source && (source_alias || with_alias || kind == "contribs") ? preserved_csv(path, with_columns(*source, header, control), padded, control, false)
        : unchecked_csv(header, padded, control);
    if (!any_size && bytes.size() > file_budget) return false;
    text_limits(bytes, !any_size);
    if (!output.emplace(path, std::move(bytes)).second) fail("duplicate metadata output path");
    return true;
}

void put_csv(Files& output, const Files& old, const std::string& path, const Rows& rows,
             const NativeTaskControl* control = nullptr)
{
    if (!put_csv_if_fits(output, old, path, rows, nullptr, control)) fail("metadata file exceeds CSV byte or row budget");
}

void address_shard(Files& output, const Files& old, const std::string& kind, Interval range, Rows rows,
                   const std::string* inherited = nullptr, const NativeTaskControl* control = nullptr)
{
    detail::task_checkpoint(control);
    std::ranges::sort(rows, {}, [](const auto& row) -> const std::string& { return row[0]; });
    if (const auto found = old.find(range.path); found != old.end()) {
        inherited = &found->second;
        if (rows.empty() && !document(range.path, *inherited, control).rows.empty()) return;
    }
    if (put_csv_if_fits(output, old, range.path, rows, inherited, control)) return;
    if (range.end - range.start <= 1) fail("unsplittable address partition");
    const auto middle = range.start + (range.end - range.start) / 2;
    Rows lower, upper;
    for (auto& row : rows) {
        detail::task_checkpoint(control);
        (*row_address(kind, row) < middle ? lower : upper).push_back(std::move(row));
    }
    const auto child = [&](std::uint64_t start, std::uint64_t end, Rows child_rows) {
        if (!child_rows.empty()) address_shard(output, old, kind,
            {start, end, kind + "/" + hex(start, false) + "-" + hex(end, false) + ".csv"}, std::move(child_rows), inherited, control);
    };
    child(range.start, middle, std::move(lower)); child(middle, range.end, std::move(upper));
}

// Orders rows by row_key without copying a key per comparison; values, when
// given, stay with their rows.
void sort_rows(const std::string& kind, Rows& rows, std::vector<std::uint64_t>* values = nullptr)
{
    std::vector<std::size_t> order(rows.size());
    for (std::size_t n = 0; n < order.size(); ++n) order[n] = n;
    if (kind == "diagnostics") {
        std::vector<std::string> keys;
        keys.reserve(rows.size());
        for (const auto& row : rows) keys.push_back(row_key(kind, row));
        std::ranges::sort(order, [&](std::size_t a, std::size_t b) { return keys[a] < keys[b]; });
    } else
        std::ranges::sort(order, [&](std::size_t a, std::size_t b) { return rows[a][0] < rows[b][0]; });
    if (std::ranges::is_sorted(order)) return;
    Rows sorted;
    sorted.reserve(rows.size());
    for (const auto n : order) sorted.push_back(std::move(rows[n]));
    rows = std::move(sorted);
    if (!values) return;
    std::vector<std::uint64_t> moved;
    moved.reserve(values->size());
    for (const auto n : order) moved.push_back((*values)[n]);
    *values = std::move(moved);
}

// values[n] is hash_value(row_key(kind, rows[n])), computed once by the caller.
void hashed_shard(Files& output, const Files& old, const std::string& kind, Interval range, Rows rows,
                  std::vector<std::uint64_t> values, const std::string* inherited, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (values.size() != rows.size()) fail("hash shard values do not match its rows");
    sort_rows(kind, rows, &values);
    if (const auto found = old.find(range.path); found != old.end()) {
        inherited = &found->second;
        if (rows.empty() && !document(range.path, *inherited, control).rows.empty()) return;
    }
    if (put_csv_if_fits(output, old, range.path, rows, inherited, control)) return;
    if (range.end - range.start <= 1) fail("unsplittable hash interval");
    const auto middle = range.start + (range.end - range.start) / 2;
    Rows lower, upper;
    std::vector<std::uint64_t> lower_values, upper_values;
    for (std::size_t n = 0; n < rows.size(); ++n) {
        detail::task_checkpoint(control);
        const bool low = values[n] < middle;
        (low ? lower : upper).push_back(std::move(rows[n]));
        (low ? lower_values : upper_values).push_back(values[n]);
    }
    const auto child = [&](std::uint64_t start, std::uint64_t end, Rows group, std::vector<std::uint64_t> group_values) {
        if (!group.empty()) hashed_shard(output, old, kind,
            {start, end, hash_path(kind, start, end)}, std::move(group), std::move(group_values), inherited, control);
    };
    child(range.start, middle, std::move(lower), std::move(lower_values));
    child(middle, range.end, std::move(upper), std::move(upper_values));
}

void hash_shard(Files& output, const Files& old, const std::string& kind, Interval range, Rows rows,
                const std::string* inherited = nullptr, const NativeTaskControl* control = nullptr)
{
    std::vector<std::uint64_t> values;
    values.reserve(rows.size());
    for (const auto& row : rows) {
        detail::task_checkpoint(control);
        values.push_back(hash_value(row_key(kind, row)));
    }
    hashed_shard(output, old, kind, std::move(range), std::move(rows), std::move(values), inherited, control);
}

const Interval& locate_interval(std::vector<Interval>& intervals, std::uint64_t value,
                                std::uint64_t initial_size, const std::string& kind, bool hash_range, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto found = std::ranges::find_if(intervals, [&](const auto& item) {
        detail::task_checkpoint(control);
        return item.start <= value && value < item.end;
    });
    if (found != intervals.end()) return *found;
    const auto start = value & ~(initial_size - 1);
    Interval candidate{start, start + initial_size, {}};
    while (std::ranges::any_of(intervals, [&](const auto& item) {
        detail::task_checkpoint(control);
        return candidate.start < item.end && item.start < candidate.end;
    })) {
        const auto middle = candidate.start + (candidate.end - candidate.start) / 2;
        if (value < middle) candidate.end = middle;
        else candidate.start = middle;
    }
    candidate.path = hash_range ? hash_path(kind, candidate.start, candidate.end)
        : kind + "/" + hex(candidate.start, false) + "-" + hex(candidate.end, false) + ".csv";
    intervals.push_back(candidate);
    return intervals.back();
}

void sharded(Files& output, const Files& old, const std::string& kind, Rows rows,
             const NativeTaskControl* control = nullptr)
{
    const auto phase = "repack-" + kind + "-rows";
    detail::task_progress(control, phase, 0, rows.size());
    std::vector<Interval> intervals, hashes;
    std::map<std::string, Rows> address_groups, hash_groups;
    std::map<std::string, std::vector<std::uint64_t>> hash_values;
    for (const auto& [path, bytes] : old) {
        detail::task_checkpoint(control);
        (void)bytes;
        if (!path.starts_with(kind + "/")) continue;
        const bool dense = kind == "contribs" || kind == "symbols" || kind == "relocs";
        if (const auto hashed = hash_interval(path)) {
            hashes.push_back(*hashed);
            hash_groups.emplace(path, Rows{});
        } else if (const auto range = dense ? interval(path) : std::nullopt) {
            intervals.push_back(*range);
            address_groups.emplace(path, Rows{});
        } else unread_partition(path);
    }
    std::size_t grouped = 0;
    for (auto& row : rows) {
        detail::task_checkpoint(control);
        if (grouped % 256 == 0) detail::task_progress(control, phase, grouped, rows.size());
        ++grouped;
        if (const auto address = row_address(kind, row)) {
            if (*address >= address_limit) fail("partition address exceeds 32 bits");
            const auto& range = locate_interval(intervals, *address, dense_partition_size, kind, false, control);
            address_groups[range.path].push_back(std::move(row));
        } else {
            const auto value = hash_value(row_key(kind, row));
            const auto& range = locate_interval(hashes, value, address_limit, kind, true, control);
            hash_groups[range.path].push_back(std::move(row));
            hash_values[range.path].push_back(value);
        }
    }
    detail::task_progress(control, phase, grouped, rows.size());
    for (const auto& range : intervals) address_shard(output, old, kind, range, std::move(address_groups.at(range.path)), nullptr, control);
    for (const auto& range : hashes)
        hashed_shard(output, old, kind, range, std::move(hash_groups.at(range.path)), std::move(hash_values[range.path]),
                   nullptr, control);
}


std::string optional_hex(const std::optional<std::uint64_t>& value)
{
    return value ? hex(*value) : "";
}

std::string optional_rva(const std::optional<Rva>& value)
{
    return value ? hex(value->value) : "";
}

std::vector<std::string> reference_row(const ProjectReference& value)
{
    if (value.kind != RelocationKind::Dir32 && value.kind != RelocationKind::Rel32) fail("invalid relocation kind");
    std::vector<std::string> row{value.id, value.contribution_id, hex(value.source.value),
            value.kind == RelocationKind::Dir32 ? "dir32" : "rel32", value.target_id,
            signed_hex(value.addend), optional_rva(value.observed_target), reference_state(value.state), value.provenance};
    if (value.observed_absolute_value) row.push_back(hex(*value.observed_absolute_value));
    if (!value.alias_id.empty()) {
        row.resize(alias_header().size() - 1);
        row.push_back(value.alias_id);
    }
    return row;
}

std::vector<std::string> contribution_row(const Contribution& value)
{
    std::vector<std::string> row{value.id, value.module_id, value.section_id, hex(value.rva.value),
        hex(value.size), section_kind(value.kind), value.alignment ? hex(*value.alignment) : "",
        value.comdat ? "true" : "false", value.provenance};
    if (value.common) row.push_back("true");
    return row;
}

std::vector<std::string> symbol_row(const ProjectSymbol& value)
{
    if (value.binding != SymbolBinding::Local && value.binding != SymbolBinding::External) fail("invalid symbol binding");
    if (value.kind != SymbolKind::Function && value.kind != SymbolKind::Data) fail("invalid symbol kind");
    std::vector<std::string> row{value.id, value.name, value.display_name, value.contribution_id,
        optional_rva(value.rva), value.binding == SymbolBinding::Local ? "local" : "external",
        value.kind == SymbolKind::Function ? "function" : "data", optional_hex(value.size),
        value.type_id, value.catalog_id, value.provenance};
    if (value.absolute_value || value.lead) row.push_back(value.absolute_value ? hex(*value.absolute_value) : "");
    if (value.lead) row.push_back(hex(value.lead));
    if (!value.absolute_module_id.empty()) {
        row.resize(module_header().size() - 1);
        row.push_back(value.absolute_module_id);
    }
    return row;
}

// Equality over the serialized columns. A reference's file and line record
// where it was loaded from; they are not columns.
bool same_row(const Contribution& a, const Contribution& b)
{
    return std::tie(a.id, a.module_id, a.section_id, a.rva, a.size, a.kind, a.alignment, a.comdat, a.provenance, a.common)
        == std::tie(b.id, b.module_id, b.section_id, b.rva, b.size, b.kind, b.alignment, b.comdat, b.provenance, b.common);
}

bool same_row(const ProjectSymbol& a, const ProjectSymbol& b)
{
    return std::tie(a.id, a.name, a.display_name, a.contribution_id, a.rva, a.binding, a.kind, a.size,
                    a.type_id, a.catalog_id, a.provenance, a.absolute_value, a.lead, a.absolute_module_id)
        == std::tie(b.id, b.name, b.display_name, b.contribution_id, b.rva, b.binding, b.kind, b.size,
                    b.type_id, b.catalog_id, b.provenance, b.absolute_value, b.lead, b.absolute_module_id);
}

bool same_row(const ProjectReference& a, const ProjectReference& b)
{
    return std::tie(a.id, a.contribution_id, a.source, a.kind, a.target_id, a.addend, a.observed_target, a.state, a.provenance,
                    a.observed_absolute_value, a.alias_id)
        == std::tie(b.id, b.contribution_id, b.source, b.kind, b.target_id, b.addend, b.observed_target, b.state, b.provenance,
                    b.observed_absolute_value, b.alias_id);
}

bool same_row(const Diagnostic& a, const Diagnostic& b)
{
    return std::tie(a.severity, a.code, a.entity_id, a.module_id, a.message)
        == std::tie(b.severity, b.code, b.entity_id, b.module_id, b.message);
}

template<class Record>
bool same_rows(const std::vector<Record>& a, const std::vector<Record>& b, const NativeTaskControl* control)
{
    if (a.size() != b.size()) return false;
    for (std::size_t index = 0; index < a.size(); ++index) {
        if ((index & 1023) == 0) detail::task_checkpoint(control);
        if (!same_row(a[index], b[index])) return false;
    }
    return true;
}

struct RowChange {
    std::string key;
    std::optional<std::vector<std::string>> before, after;
};

// Rows that differ by ID between two record tables, or nullopt when the
// serialized rows are equal in order. Additions and modifications follow
// after's order, then removals follow before's order.
template<class Record, class Format>
std::optional<std::vector<RowChange>> record_changes(const std::vector<Record>& before, const std::vector<Record>& after,
                                                     Format format, const NativeTaskControl* control)
{
    if (same_rows(before, after, control)) return std::nullopt;
    std::unordered_map<std::string_view, const Record*> remaining;
    remaining.reserve(before.size());
    for (std::size_t index = 0; index < before.size(); ++index) {
        if ((index & 1023) == 0) detail::task_checkpoint(control);
        remaining.emplace(before[index].id, &before[index]);
    }
    std::vector<RowChange> changes;
    for (std::size_t index = 0; index < after.size(); ++index) {
        if ((index & 1023) == 0) detail::task_checkpoint(control);
        const auto& record = after[index];
        const auto found = remaining.find(record.id);
        if (found == remaining.end()) changes.push_back({record.id, std::nullopt, format(record)});
        else {
            if (!same_row(*found->second, record)) changes.push_back({record.id, format(*found->second), format(record)});
            remaining.erase(found);
        }
    }
    for (const auto& record : before) {
        detail::task_checkpoint(control);
        if (remaining.contains(record.id)) changes.push_back({record.id, format(record), std::nullopt});
    }
    return changes;
}

// Writes kind's partitions as sharded() writes them for the complete draft,
// where the draft differs from the old files only by changes (rows with after
// values in draft order, which decides any partition they create). Every other
// row stays in its old partition: a partition without changed rows keeps its
// old bytes, as preserved_csv reproduces them, and a partition with changed rows
// is written again from its old rows and the rows placed in it.
void sharded_changes(Files& output, const Files& old, const std::string& kind, const std::vector<RowChange>& changes,
                     const NativeTaskControl* control = nullptr)
{
    const bool dense = kind == "contribs" || kind == "symbols" || kind == "relocs";
    std::vector<Interval> intervals, hashes;
    std::map<std::string, Rows> address_groups, hash_groups;
    for (const auto& [path, bytes] : old) {
        detail::task_checkpoint(control);
        (void)bytes;
        if (!path.starts_with(kind + "/")) continue;
        if (const auto hashed = hash_interval(path)) {
            hashes.push_back(*hashed);
            hash_groups.emplace(path, Rows{});
        } else if (const auto range = dense ? interval(path) : std::nullopt) {
            intervals.push_back(*range);
            address_groups.emplace(path, Rows{});
        } else unread_partition(path);
    }
    auto old_intervals = intervals, old_hashes = hashes;
    std::ranges::sort(old_intervals, {}, &Interval::start);
    std::ranges::sort(old_hashes, {}, &Interval::start);
    const auto containing = [](const std::vector<Interval>& ranges, std::uint64_t value) -> const Interval* {
        auto next = std::ranges::upper_bound(ranges, value, {}, &Interval::start);
        if (next == ranges.begin()) return nullptr;
        --next;
        return value < next->end ? &*next : nullptr;
    };
    std::set<std::string> affected, changed;
    for (const auto& change : changes) {
        detail::task_checkpoint(control);
        changed.insert(change.key);
        if (!change.before) continue;
        const auto& row = *change.before;
        std::optional<std::string> path;
        if (const auto address = row_address(kind, row)) {
            if (const auto* range = containing(old_intervals, *address)) path = range->path;
        } else if (const auto* range = containing(old_hashes, hash_value(row_key(kind, row)))) path = range->path;
        if (!path) fail("changed " + kind + " row is outside the saved partitions");
        affected.insert(*path);
    }
    for (const auto& change : changes) {
        detail::task_checkpoint(control);
        if (!change.after) continue;
        auto row = *change.after;
        if (const auto address = row_address(kind, row)) {
            if (*address >= address_limit) fail("partition address exceeds 32 bits");
            const auto& range = locate_interval(intervals, *address, dense_partition_size, kind, false, control);
            affected.insert(range.path);
            address_groups[range.path].push_back(std::move(row));
        } else {
            const auto value = hash_value(row_key(kind, row));
            const auto& range = locate_interval(hashes, value, address_limit, kind, true, control);
            affected.insert(range.path);
            hash_groups[range.path].push_back(std::move(row));
        }
    }
    // Returns false when the partition keeps its old bytes.
    const auto gather = [&](const std::string& path, Rows& group) {
        const auto found = old.find(path);
        if (!affected.contains(path)) {
            if (found != old.end() && !output.emplace(path, found->second).second) fail("duplicate metadata output path");
            return false;
        }
        if (found != old.end()) {
            auto table = document(path, found->second, control);
            const bool module_columns = kind == "symbols" && module_header_row(table.header);
            const bool alias_columns = kind == "relocs" && alias_header_row(table.header);
            const bool common_column = kind == "contribs" && common_header_row(table.header);
            for (auto& row : table.rows) {
                detail::task_checkpoint(control);
                normalized_row(kind, row);
                // A row without a defining module drops the empty columns, so the partition loses the
                // module header once no row in it needs it. A row with a lead still has its lead column.
                if (module_columns && row.back().empty()) row.resize(row[12].empty() ? 12 : 13);
                // The same for an alias. A row with an absolute observation still has that column.
                if (alias_columns && row.back().empty()) row.resize(row[9].empty() ? 9 : 10);
                // The same for an allocation that is not COMMON.
                if (common_column && row.back().empty()) row.pop_back();
                if (!changed.contains(row_key(kind, row))) group.push_back(std::move(row));
            }
        }
        return true;
    };
    for (const auto& range : intervals) {
        auto& group = address_groups.at(range.path);
        if (gather(range.path, group)) address_shard(output, old, kind, range, std::move(group), nullptr, control);
    }
    for (const auto& range : hashes) {
        auto& group = hash_groups.at(range.path);
        if (gather(range.path, group)) hash_shard(output, old, kind, range, std::move(group), nullptr, control);
    }
}

// Copies kind's old files, as sharded() reproduces them for unchanged rows.
void unchanged_family(Files& output, const Files& old, const std::string& kind, const NativeTaskControl* control = nullptr)
{
    for (const auto& [path, bytes] : old) {
        detail::task_checkpoint(control);
        if (path.starts_with(kind + "/") && !output.emplace(path, bytes).second) fail("duplicate metadata output path");
    }
}

void type_bundle(Files& output, const Files& old, const std::string& path,
                 std::vector<const OpaqueType*> types, const std::set<std::string>& reserved,
                 const NativeTaskControl* control = nullptr)
{
    detail::task_checkpoint(control);
    std::ranges::sort(types, {}, [](const auto* type) -> const StableId& { return type->id; });
    toml::table items;
    for (const auto* type : types) {
        detail::task_checkpoint(control);
        toml::table fields{{"kind", "opaque"}};
        if (!type->name.empty()) fields.insert("name", type->name);
        if (type->size) fields.insert("size", toml_integer(*type->size));
        if (type->alignment) fields.insert("alignment", static_cast<std::int64_t>(*type->alignment));
        if (!items.insert(type->id, std::move(fields)).second) fail("duplicate opaque type ID");
    }
    const auto bytes = format_toml(toml::table{{"types", std::move(items)}});
    if (bytes.size() <= file_budget) {
        put_file(output, old, path, bytes, control);
        return;
    }
    if (types.size() < 2) fail("unsplittable type bundle");
    const auto middle = types.size() / 2;
    const auto child_path = path.substr(0, path.size() - 5) + "-" + sha256(types[middle]->id).substr(0, 16) + ".toml";
    if (reserved.contains(child_path) || output.contains(child_path)) fail("type subdivision path collision");
    type_bundle(output, old, path, {types.begin(), types.begin() + middle}, reserved, control);
    type_bundle(output, old, child_path, {types.begin() + middle, types.end()}, reserved, control);
}

// With base, project is base edited in memory and keeps base's files. Base must
// be a snapshot's project: its records are its files parsed in path order, and
// the loader checked their placement. Only partitions holding changed rows are
// written again; the result equals the complete serialization.
// check_written_rows = false is for callers that load every changed file,
// whose rows the loader places.
Files serialize(const Project& project, bool repartition, const NativeTaskControl* control = nullptr,
                const Project* base = nullptr, bool validated = false, bool check_written_rows = true)
{
    if (base && (repartition || !(project.files == base->files))) fail("incremental serialization needs the base snapshot files");
    if (!validated) detail::validate_structure(project, control);
    if (!base) check_placement(project.files.view(), true, control);
    std::optional<Files> repartitioned;
    if (repartition) {
        repartitioned = project.files.materialize();
        std::erase_if(*repartitioned, [control](const auto& entry) {
            detail::task_checkpoint(control);
            const auto kind = family(entry.first);
            return kind == "contribs" || kind == "symbols" || kind == "relocs"
                || kind == "diagnostics" || kind == "aliases" || kind == "evidence" || kind == "ranges"
                || annotation_table(kind) || detail::fold_headers().contains(kind);
        });
    }
    const Files& layout = repartitioned ? *repartitioned : project.files.view();
    Files output;
    toml::table image{{"id", project.image.id}, {"name", project.image.name},
                      {"sha256", project.image.sha256}, {"format", "pe32"}, {"machine", "i386"},
                      {"image_base", static_cast<std::int64_t>(project.image.image_base)},
                      {"image_size", static_cast<std::int64_t>(project.image.image_size)}};
    toml::table manifest_tables{{"image", std::move(image)}};
    if (!project.toolchain.empty()) manifest_tables.insert("toolchain", toml::table{{"compiler", project.toolchain}});
    for (const auto& [path, bytes] : project.diff_configuration.files()) {
        detail::task_checkpoint(control);
        if (!is_diff_configuration_path(path) || !output.emplace(path, bytes).second) fail("invalid diff settings output");
    }
    Rows sections;
    for (const auto& value : project.sections) {
        detail::task_checkpoint(control);
        sections.push_back({value.id, value.name, hex(value.start.value), hex(value.end)});
    }
    std::ranges::sort(sections);
    put_csv(output, project.files.view(), "sections.csv", sections, control);
    for (const auto& value : project.modules) {
        detail::task_checkpoint(control);
        portable_path(value.object_path);
        const auto path = value.file.empty() ? "modules/" + sha256(value.id) + ".toml" : value.file;
        if (family(path) != "modules") fail("invalid module placement");
        toml::table module{{"id", value.id}, {"name", value.name}, {"object_path", value.object_path}};
        // Absent means an object, so a project that never sets it keeps its files.
        if (value.origin != ModuleOrigin::Object) module.insert("origin", std::string(module_origin_name(value.origin)));
        put_file(output, project.files.view(), path, format_toml(module), control);
    }
    const auto records = [&](const std::string& kind, const auto& before, const auto& after, auto format) {
        if (base) {
            if (auto changes = record_changes(before, after, format, control)) sharded_changes(output, layout, kind, *changes, control);
            else unchanged_family(output, layout, kind, control);
            return;
        }
        Rows rows;
        for (const auto& value : after) {
            detail::task_checkpoint(control);
            rows.push_back(format(value));
        }
        sharded(output, layout, kind, std::move(rows), control);
    };
    records("contribs", base ? base->contributions : project.contributions, project.contributions, contribution_row);
    const auto required_features = derived_required_features(project);
    const bool with_lead = required_features.contains(symbol_lead_feature);
    if (with_lead || (base && base->required_features.contains(symbol_lead_feature))) {
        Rows rows;
        for (const auto& symbol : project.symbols) {
            detail::task_checkpoint(control);
            auto row = symbol_row(symbol);
            if (with_lead) row.resize(std::max(row.size(), lead_header().size()));
            rows.push_back(std::move(row));
        }
        sharded(output, layout, "symbols", std::move(rows), control);
    } else {
        records("symbols", base ? base->symbols : project.symbols, project.symbols, symbol_row);
    }
    records("relocs", base ? base->references : project.references, project.references, reference_row);
    if (base && same_rows(base->diagnostics, project.diagnostics, control)) unchanged_family(output, layout, "diagnostics", control);
    else {
        Rows diagnostics;
        for (const auto& value : project.diagnostics) {
            detail::task_checkpoint(control);
            if (value.severity != Severity::Warning && value.severity != Severity::Error) fail("invalid diagnostic severity");
            diagnostics.push_back({value.severity == Severity::Warning ? "warning" : "error",
                                   value.code, value.entity_id, value.module_id, value.message});
        }
        sharded(output, layout, "diagnostics", std::move(diagnostics), control);
    }
    if (derived_schema_version(project, required_features) >= 2) {
        auto folds = detail::fold_rows(project);
        for (const auto& [kind, header] : detail::fold_headers()) {
            (void)header;
            sharded(output, layout, kind, std::move(folds[kind]), control);
        }
    }
    std::map<std::string, Rows> extras{{"sources", {}}, {"aliases", {}}, {"evidence", {}}, {"ranges", {}}};
    for (const auto kind : annotation_kinds) extras.try_emplace(std::string(metadata_schema(kind).family));
    std::set<std::string> extra_paths;
    for (const auto& table : project.extra_tables) {
        detail::task_checkpoint(control);
        const auto kind = family(table.path);
        if (!extras.contains(kind) || table.header != headers().at(kind) || !extra_paths.insert(table.path).second) fail("invalid extra table");
        for (auto row : table.rows) {
            detail::task_checkpoint(control);
            if (row.size() != table.header.size()) fail("wrong CSV column count");
            normalized_row(kind, row);
            extras[kind].push_back(std::move(row));
        }
    }
    const auto same_tables = [&](const std::string& kind) {
        std::vector<const CsvDocument*> before, after;
        for (const auto& table : base->extra_tables) if (family(table.path) == kind) before.push_back(&table);
        for (const auto& table : project.extra_tables) if (family(table.path) == kind) after.push_back(&table);
        return std::ranges::equal(before, after, [](const auto* a, const auto* b) {
            return a->path == b->path && a->header == b->header && a->rows == b->rows;
        });
    };
    for (auto& [kind, rows] : extras) {
        detail::task_checkpoint(control);
        const bool existed = base
            ? std::ranges::any_of(base->extra_tables, [&](const auto& t) { return family(t.path) == kind; })
            : std::ranges::any_of(project.files, [&](const auto& entry) { return family(entry.first) == kind; });
        const bool removed = existed
            && std::ranges::none_of(project.extra_tables, [&](const auto& t) { return family(t.path) == kind; });
        if (removed || (annotation_table(kind) && rows.empty())) continue;
        if (base && kind != "sources" && same_tables(kind)) unchanged_family(output, layout, kind, control);
        else if (kind == "sources") {
            const bool preserve_absence = rows.empty() && project.files.contains("project.toml")
                && !project.files.contains("sources.csv");
            if (!preserve_absence) {
                std::ranges::sort(rows);
                put_csv(output, project.files.view(), "sources.csv", rows, control);
            }
        } else sharded(output, layout, kind, std::move(rows), control);
    }
    std::map<std::string, std::vector<const OpaqueType*>> bundles;
    for (const auto& [path, bytes] : project.files) {
        detail::task_checkpoint(control);
        (void)bytes;
        if (path.starts_with("types/")) bundles.emplace(path, std::vector<const OpaqueType*>{});
    }
    for (const auto& type : project.types) {
        detail::task_checkpoint(control);
        const auto path = type.bundle.empty() ? "types/opaque.toml" : type.bundle;
        if (family(path) != "types") fail("invalid type bundle placement");
        bundles[path].push_back(&type);
    }
    std::set<std::string> reserved;
    for (const auto& [path, group] : bundles) { detail::task_checkpoint(control); (void)group; reserved.insert(path); }
    for (const auto& [path, group] : bundles) type_bundle(output, project.files.view(), path, group, reserved, control);
    // Written last, because it lists every other mapping file. Comparison settings
    // are not listed, so changing them never changes the mapping digest. The
    // formatter sorts keys, and a reader should see what the file is first.
    std::string listed = "files = [\n";
    for (const auto& [path, bytes] : output) {
        detail::task_checkpoint(control);
        (void)bytes;
        if (!is_diff_configuration_path(path)) listed += "    " + detail::quote_toml_string(path) + ",\n";
    }
    listed += "]\n";
    std::string versions;
    if (with_lead) versions += std::string(symbol_lead_marker) + " = 1\n";
    if (required_features.contains(annotation_feature)) versions += std::string(annotation_marker) + " = 1\n";
    if (required_features.contains("create-module")) versions += "create_module_version = 1\n";
    if (required_features.contains(comparison_calls_feature)) versions += std::string(comparison_calls_marker) + " = 1\n";
    if (absolute_modules(project)) versions += std::string(absolute_module_marker) + " = 1\n";
    if (reference_aliases(project)) versions += std::string(reference_alias_marker) + " = 1\n";
    if (common_allocations(project)) versions += std::string(common_allocation_marker) + " = 1\n";
    if (const auto toolchain = required_features.find(toolchain_feature); toolchain != required_features.end() && toolchain->second > 1)
        versions += std::string(toolchain_marker) + " = " + std::to_string(toolchain->second) + "\n";
    if (detail::needs_relocation_targets_version(project, control)) versions += relocation_targets_marker() + '\n';
    put_file(output, project.files.view(), "project.toml",
             "format = \"" + std::string(project_format_name) + "\"\nrevision = " + std::to_string(project_format_revision) + "\n"
                 + versions + format_toml(toml::table{{"id", project.id}, {"name", project.name}}) + listed + "\n"
                 + format_toml(manifest_tables), control);
    unique_paths(output, control);
    if (!base) check_placement(output, true, control);
    else {
        // Unchanged files are the snapshot's own, whose rows the loader placed.
        check_placement(output, false, control);
        for (const auto& [path, bytes] : output) {
            if (!check_written_rows) break;
            const auto found = layout.find(path);
            if (!is_diff_configuration_path(path) && path.ends_with(".csv") && (found == layout.end() || found->second != bytes))
                check_document_placement(document(path, bytes, control), control);
        }
    }
    detail::task_checkpoint(control);
    return output;
}

std::string nonce()
{
    static std::atomic<std::uint64_t> counter{0};
    return hex(static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()), false)
        + "-" + hex(counter.fetch_add(1), false);
}

void write_file(const fs::path& path, const std::string& bytes)
{
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output || !output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()))) fail("cannot write metadata file");
    output.flush();
    if (!output) fail("cannot flush metadata file");
    output.close();
    if (!output) fail("cannot close metadata file");
}

void atomic_move(const fs::path& source, const fs::path& target, bool replace)
{
#ifdef _WIN32
    if (!MoveFileExW(source.c_str(), target.c_str(),
                     MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0))) {
        fail("atomic metadata publication failed: " + std::to_string(GetLastError()));
    }
#elif defined(__linux__)
    if (replace) fs::rename(source, target);
    else if (syscall(SYS_renameat2, AT_FDCWD, source.c_str(), AT_FDCWD, target.c_str(), 1u) != 0) {
        fail("atomic new-directory publication failed");
    }
#else
    if (replace) fs::rename(source, target);
    else fail("atomic new-directory publication is unsupported on this host");
#endif
}

// Cleanup must not follow a staging parent replaced with a symlink or junction.
bool cleanup_path_safe(const fs::path& path) noexcept
{
    try {
        if (!path.is_absolute()) return false;
        // Walk the ordinary ancestors; check each through its extended-length form.
        const auto start = detail::logical_path(path);
        for (auto ancestor = start;;) {
            const auto physical = detail::physical_path(ancestor);
            no_link(physical);
            const auto status = fs::symlink_status(physical);
            if (!fs::exists(status) || (ancestor != start && !fs::is_directory(status))) return false;
#ifdef _WIN32
            if (GetFileAttributesW(physical.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
#endif
            const auto parent = ancestor.parent_path();
            if (parent == ancestor) return true;
            if (parent.empty()) return false;
            ancestor = parent;
        }
    } catch (...) { return false; }
}

struct OwnedTemporary {
    fs::path path;
    bool directory = false;
    ~OwnedTemporary()
    {
        try {
            if (!path.empty() && cleanup_path_safe(path)) {
                std::error_code ignored;
                if (directory) fs::remove_all(path, ignored);
                else fs::remove(path, ignored);
            }
        } catch (...) {}
    }
};

} // namespace

Rows parse_csv(std::string_view text) { return parse_rows(text, true); }

namespace {
Rows parse_rows(std::string_view text, bool limited)
{
    text_limits(text, limited);
    Rows result;
    std::size_t position = 0;
    while (position < text.size()) {
        std::vector<std::string> row;
        while (true) {
            std::string field;
            if (position < text.size() && text[position] == '"') {
                ++position;
                bool closed = false;
                while (position < text.size()) {
                    const auto character = text[position++];
                    if (character == '\n') fail("embedded CSV line break");
                    if (character == '"') {
                        if (position < text.size() && text[position] == '"') { field += '"'; ++position; }
                        else { closed = true; break; }
                    } else field += character;
                }
                if (!closed) fail("unterminated quoted CSV field");
                if (position < text.size() && text[position] != ',' && text[position] != '\n') fail("unexpected character after quoted CSV field");
            } else {
                const auto start = position;
                while (position < text.size() && text[position] != ',' && text[position] != '\n') {
                    if (text[position] == '"') fail("quote inside unquoted CSV field");
                    ++position;
                }
                field.assign(text.substr(start, position - start));
            }
            row.push_back(std::move(field));
            if (position == text.size()) break;
            if (text[position++] == '\n') break;
        }
        result.push_back(std::move(row));
        if (limited && result.size() > row_budget + 1) fail("CSV table exceeds 4096 data records");
    }
    return result;
}
} // namespace

std::string write_csv(const std::vector<std::string>& header, const Rows& rows)
{
    if (header.empty()) fail("CSV header is required");
    if (rows.size() > row_budget) fail("CSV table exceeds 4096 data records");
    const auto output = unchecked_csv(header, rows);
    text_limits(output);
    return output;
}

namespace {

// The mapping files project.toml says the project has: every file but project.toml
// and the comparison settings, in path order.
std::vector<std::string> listed_files(const toml::table& manifest, const NativeTaskControl* control)
{
    const auto* list = manifest.get("files");
    if (!list) fail("project.toml has no files list");
    const auto* array = list->as_array();
    if (!array) fail("files must be a list of paths");
    std::vector<std::string> result;
    result.reserve(array->size());
    for (const auto& node : *array) {
        detail::task_checkpoint(control);
        const auto value = node.value<std::string>();
        if (!value) fail("files must be a list of paths");
        if (*value == "project.toml") fail("files lists project.toml, which does not list itself");
        if (family(*value) == "diff") fail("files lists comparison settings, which are not mapping files: " + *value);
        if (!result.empty() && *value <= result.back()) fail("files must be in path order with no repeats: " + *value);
        result.push_back(*value);
    }
    return result;
}

std::string named(const std::vector<std::string_view>& paths)
{
    std::string result;
    for (std::size_t index = 0; index < paths.size() && index < 8; ++index) result += (index ? ", " : "") + std::string(paths[index]);
    if (paths.size() > 8) result += " and " + std::to_string(paths.size() - 8) + " more";
    return result;
}

// A file project.toml lists must be there: a missing partition is never read as
// an empty one. A mapping file the list does not name is read like any other,
// since its name, placement and IDs are checked, and the next save lists it, so a
// merge that kept only one side's list loses nothing.
void check_file_list(const Files& files, const NativeTaskControl* control)
{
    std::vector<std::string> listed;
    try {
        listed = listed_files(toml::parse(std::string_view(files.at("project.toml")), std::string_view("project.toml")), control);
    } catch (const toml::parse_error& error) {
        fail("project.toml: " + std::string(error.description()));
    } catch (const ValidationError& error) {
        fail("project.toml: " + std::string(error.what()));
    }
    std::vector<std::string_view> missing;
    for (const auto& path : listed) {
        detail::task_checkpoint(control);
        if (!files.contains(path)) missing.push_back(path);
    }
    if (!missing.empty())
        fail(std::to_string(missing.size()) + (missing.size() == 1 ? " file project.toml lists is missing: " : " files project.toml lists are missing: ")
             + named(missing));
}

// Adds one metadata file's records to project, as the loader reads them.
void parse_metadata_file(Project& project, const std::string& path, const std::string& bytes, bool checked_text,
                         const NativeTaskControl* control)
{
    try {
        if (!checked_text) text_limits(path == "diff.toml" ? normalized_diff_text(bytes) : bytes, !one_file_of_any_size(path));
        const auto kind = family(path);
        if (path.ends_with(".toml")) {
            const auto table = toml::parse(bytes, path);
            toml_text(table);
            if (kind == "project") {
                if (const auto* old = table.get("schema_version"); old && !table.contains("format")) {
                    const auto version = old->value<std::int64_t>();
                    fail("this project was saved in an older project format (schema " + (version ? std::to_string(*version) : std::string("unknown"))
                         + ") that this program no longer reads");
                }
                const std::initializer_list<std::string_view> manifest_keys{"format", "revision", "id", "name", "files", "image",
                    "toolchain", "create_module_version", relocation_targets_key, annotation_marker, symbol_lead_marker,
                    comparison_calls_marker, absolute_module_marker, reference_alias_marker, common_allocation_marker, toolchain_marker};
                // A later build marks records this one cannot read with a new version key. schema_version
                // belongs to the older format, which is refused as unknown below.
                for (const auto& [key, value] : table) {
                    (void)value;
                    if (key.str().ends_with("_version") && key.str() != "schema_version"
                        && std::ranges::find(manifest_keys, key.str()) == manifest_keys.end())
                        fail("project.toml has " + std::string(key.str()) + ": the project uses records that need a newer diffzilla");
                }
                keys(table, manifest_keys);
                if (string_field(table, "format") != project_format_name) fail("project.toml is not a diffzilla project");
                if (table.contains(symbol_lead_marker) && integer_field(table, symbol_lead_marker) != 1)
                    fail("Symbol leads need a newer diffzilla");
                if (table.contains(annotation_marker) && integer_field(table, annotation_marker) != 1)
                    fail("Claims and grades need a newer diffzilla");
                if (table.contains("create_module_version") && integer_field(table,"create_module_version") != 1)
                    fail("Create module records need a newer diffzilla");
                if (table.contains(comparison_calls_marker) && integer_field(table, comparison_calls_marker) != 1)
                    fail("Comparison storage with more than 64 indirect calls needs a newer diffzilla");
                if (table.contains(absolute_module_marker) && integer_field(table, absolute_module_marker) != 1)
                    fail("Modules of absolute symbols need a newer diffzilla");
                if (table.contains(reference_alias_marker) && integer_field(table, reference_alias_marker) != 1)
                    fail("Library aliases of relocations need a newer diffzilla");
                if (table.contains(common_allocation_marker) && integer_field(table, common_allocation_marker) != 1)
                    fail("COMMON allocations need a newer diffzilla");
                if (table.contains(toolchain_marker) && integer_field(table, toolchain_marker) != 2)
                    fail(integer_field(table, toolchain_marker) < 2 ? "toolchain_version must be 2"
                                                                   : "The compiler of this project needs a newer diffzilla");
                if (table.contains(relocation_targets_key) && integer_field(table, relocation_targets_key) != relocation_targets_version)
                    fail("Relocations without targets need a newer diffzilla");
                const auto revision = *integer_field(table, "revision");
                if (revision >= 1 && revision < project_format_revision)
                    fail("this project was saved in an older project format (revision " + std::to_string(revision)
                         + ") that this program no longer reads");
                if (revision != project_format_revision)
                    fail("project revision " + std::to_string(revision) + (revision > project_format_revision ? " needs a newer diffzilla" : " is not known")
                         + "; this program reads revision " + std::to_string(project_format_revision));
                if (const auto* node = table.get("toolchain")) {
                    const auto* compiler = node->as_table();
                    if (!compiler) fail("toolchain must be a table");
                    if (compiler->contains(toolchain_marker)) fail("toolchain_version belongs at the start of project.toml, before [image]");
                    keys(*compiler, {"compiler"}); project.toolchain = string_field(*compiler, "compiler");
                }
                project.id = string_field(table, "id"); project.name = string_field(table, "name");
                (void)listed_files(table, control);
                const auto* image = table["image"].as_table();
                if (!image) fail("missing image table");
                keys(*image, {"id","name","sha256","image_base","image_size","format","machine"});
                if (string_field(*image, "format") != "pe32" || string_field(*image, "machine") != "i386") fail("unsupported image format or machine");
                project.image = {string_field(*image, "id"), string_field(*image, "name"),
                    string_field(*image, "sha256"), integer32(*image, "image_base"), integer32(*image, "image_size")};
            } else if (kind == "modules") {
                keys(table, {"id","name","object_path","origin"});
                auto output = string_field(table, "object_path"); portable_path(output);
                auto origin = ModuleOrigin::Object;
                if (table.contains("origin")) {
                    const auto named = parse_module_origin(string_field(table, "origin"));
                    if (!named) fail("unknown module origin");
                    origin = *named;
                }
                project.modules.push_back({string_field(table, "id"), string_field(table, "name"), output, path, origin});
            } else {
                keys(table, {"types"});
                const auto* types = table["types"].as_table();
                if (!types) fail("missing types table");
                for (const auto& [id, node] : *types) {
                    detail::task_checkpoint(control);
                    const auto* type = node.as_table();
                    if (!type) fail("type definition must be a table");
                    keys(*type, {"kind","name","size","alignment"});
                    if (string_field(*type, "kind") != "opaque") fail("unsupported type kind");
                    const auto alignment = integer_field(*type, "alignment", false);
                    if (alignment && *alignment > std::numeric_limits<std::uint32_t>::max()) fail("type alignment exceeds 32 bits");
                    project.types.push_back({std::string(id.str()), string_field(*type, "name", false),
                        integer_field(*type, "size", false),
                        alignment ? std::optional<std::uint32_t>{static_cast<std::uint32_t>(*alignment)} : std::nullopt, path});
                }
            }
            return;
        }
        auto table = document(path, bytes, control);
        check_document_placement(table, control);
        for (std::size_t index = 0; index < table.rows.size(); ++index) {
            if ((index & 255) == 0) detail::task_checkpoint(control);
            const auto& row = table.rows[index];
            if (kind == "sections") project.sections.push_back({row[0], row[1], Rva{number32(row[2])}, unsigned_number(row[3])});
            else if (kind == "contribs") project.contributions.push_back({row[0],row[1],row[2],Rva{number32(row[3])},
                unsigned_number(row[4]),section_kind(row[5]),optional_value<std::uint32_t>(row[6],number32),boolean(row[7]),row[8],
                row.size() > 9 && !row[9].empty() && boolean(row[9])});
            else if (kind == "symbols") {
                // The lead column is last, or next to last before the defining module.
                const bool with_module = module_header_row(table.header);
                const auto lead = with_module ? 12 : table.header.size() - 1;
                project.symbols.push_back({row[0],row[1],row[2],row[3],
                    optional_value<Rva>(row[4],[](const auto& value) { return Rva{number32(value)}; }),
                    binding(row[5]),symbol_kind(row[6]),optional_value<std::uint64_t>(row[7],unsigned_number),row[8],row[9],row[10],
                    table.header.size() > 11 && table.header[11] == "absolute_value"
                        ? optional_value<std::uint32_t>(row[11],number32) : std::nullopt,
                    table.header[lead] == "lead" && !row[lead].empty() ? number32(row[lead]) : 0,
                    with_module ? row.back() : StableId{}});
            }
            else if (kind == "relocs") project.references.push_back({row[0],row[1],Rva{number32(row[2])},
                relocation_kind(row[3]),row[4],signed_number(row[5]),
                optional_value<Rva>(row[6],[](const auto& value) { return Rva{number32(value)}; }),
                reference_state(row[7]),row[8],path,index + 2,
                row.size() > 9 ? optional_value<std::uint32_t>(row[9],number32) : std::nullopt,
                row.size() > 10 ? row[10] : StableId{}});
            else if (detail::fold_headers().contains(kind)) detail::read_fold_row(project, kind, row);
            else if (kind == "diagnostics") project.diagnostics.push_back({severity(row[0]),row[1],row[2],row[3],row[4]});
        }
        if (kind == "sources" || kind == "aliases" || kind == "evidence" || kind == "ranges" || annotation_table(kind)) project.extra_tables.push_back(std::move(table));
    } catch (const toml::parse_error& error) {
        fail(path + ": " + std::string(error.description()));
    } catch (const ValidationError& error) {
        fail(path + ": " + error.what());
    }
}

void refuse_merge_conflicts(const Files& files, const NativeTaskControl* control)
{
    std::string found;
    std::size_t places = 0;
    for (const auto& [path, bytes] : files) {
        detail::task_checkpoint(control);
        for (auto at = bytes.starts_with("<<<<<<< ") ? std::size_t{0} : bytes.find("\n<<<<<<< "); at != std::string::npos;
             at = bytes.find("\n<<<<<<< ", at + 1)) {
            const auto start = at == 0 && bytes[0] == '<' ? 0 : at + 1;
            const auto line = 1 + std::count(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(start), '\n');
            ++places;
            found += "\n  unresolved git merge conflict: " + path + ":" + std::to_string(line);
        }
    }
    if (places) fail(std::to_string(places) + " unresolved git merge conflict" + (places > 1 ? "s" : "") + " in the project's files:" + found);
}

// How many records of each kind a project holds after a file is parsed. The
// records one file adds are those between its counts and the previous file's.
struct RecordCounts {
    std::size_t sections = 0, modules = 0, types = 0, contributions = 0, symbols = 0, references = 0,
        fold_groups = 0, fold_members = 0, comparison_units = 0, fold_emissions = 0, fold_choices = 0, extra_tables = 0;
};

RecordCounts record_counts(const Project& project)
{
    return {project.sections.size(), project.modules.size(), project.types.size(), project.contributions.size(),
            project.symbols.size(), project.references.size(), project.fold_groups.size(), project.fold_members.size(),
            project.comparison_units.size(), project.fold_emissions.size(), project.fold_choices.size(),
            project.extra_tables.size()};
}

// A record ID is in one file only. A stray copy of a partition repeats every
// record in it, and the error gives both files while the loader still knows
// which file each record came from. Structure validation checks the same IDs again.
void refuse_duplicate_records(const Project& project, const std::vector<std::pair<std::string_view, RecordCounts>>& parsed,
                              const NativeTaskControl* control)
{
    std::unordered_map<std::string_view, std::string_view> owners;
    owners.reserve(project.sections.size() + project.contributions.size() + project.symbols.size() + project.references.size());
    const auto note = [&](std::string_view id, std::string_view path) {
        if (id.empty()) return;
        const auto [found, added] = owners.emplace(id, path);
        if (added) return;
        fail("'" + std::string(id) + "': duplicate stable ID in " + std::string(found->second)
             + (found->second == path ? std::string() : " and " + std::string(path)));
    };
    note(project.id, "project.toml");
    note(project.image.id, "project.toml");
    RecordCounts from;
    for (const auto& [path, to] : parsed) {
        detail::task_checkpoint(control);
        const auto ids = [&](const auto& records, std::size_t first, std::size_t last) {
            for (auto index = first; index < last; ++index) note(records[index].id, path);
        };
        ids(project.sections, from.sections, to.sections);
        ids(project.modules, from.modules, to.modules);
        ids(project.types, from.types, to.types);
        ids(project.contributions, from.contributions, to.contributions);
        ids(project.symbols, from.symbols, to.symbols);
        ids(project.references, from.references, to.references);
        ids(project.fold_groups, from.fold_groups, to.fold_groups);
        ids(project.fold_members, from.fold_members, to.fold_members);
        ids(project.comparison_units, from.comparison_units, to.comparison_units);
        ids(project.fold_emissions, from.fold_emissions, to.fold_emissions);
        ids(project.fold_choices, from.fold_choices, to.fold_choices);
        for (auto index = from.extra_tables; index < to.extra_tables; ++index)
            for (const auto& row : project.extra_tables[index].rows) if (!row.empty()) note(row[0], path);
        from = to;
    }
}

Project project_from_files(Files files, const fs::path& root, bool checked_text = false,
                           const NativeTaskControl* control = nullptr, std::string_view local = {},
                           const DiffConfiguration* previous = nullptr)
{
    if (!files.contains("project.toml") || !files.contains("sections.csv"))
        fail("project.toml and sections.csv are required");
    refuse_merge_conflicts(files, control);
    unique_paths(files, control);
    Project project;
    project.root = root;
    project.files = detail::ProjectOriginFilesAccess::adopt(std::move(files));
    project.digest = file_digest(project.files.view(), control);
    std::size_t parsed_files = 0;
    detail::task_progress(control, "metadata-parse", 0, project.files.size());
    parse_metadata_file(project, "project.toml", project.files.at("project.toml"), checked_text, control);
    check_file_list(project.files.view(), control);
    ++parsed_files;
    DiffConfiguration::Files diff_files;
    std::vector<std::pair<std::string_view, RecordCounts>> parsed{{"project.toml", record_counts(project)}};
    for (const auto& [path, bytes] : project.files) {
        if (path == "project.toml") continue;
        detail::task_progress(control, "metadata-parse", parsed_files++, project.files.size());
        if (family(path) == "diff") { diff_files.emplace(path, bytes); continue; }
        parse_metadata_file(project, path, bytes, checked_text, control);
        parsed.emplace_back(path, record_counts(project));
    }
    refuse_duplicate_records(project, parsed, control);
    project.diff_configuration = parse_diff_configuration(diff_files, local, control, previous);
    project.mapping_digest = project.diff_configuration.has_shared_files() ? detail::mapping_files_digest(project.files.view(), control) : project.digest;
    detail::task_progress(control, "metadata-parse", project.files.size(), project.files.size());
    check_placement(project.files.view(), false, control);
    derive_format_state(project);
    const auto annotation_manifest = toml::parse(project.files.at("project.toml"));
    const bool with_lead = annotation_manifest.contains(symbol_lead_marker);
    if (with_lead != project.required_features.contains(symbol_lead_feature))
        fail("Symbol leads must agree with symbol_lead_version in project.toml");
    for (const auto& [path, bytes] : project.files.view()) {
        if (!path.starts_with("symbols/")) continue;
        const auto first = bytes.find('\n');
        const auto header = parse_csv(std::string_view(bytes).substr(0, first));
        // The module header always has a lead column; leads themselves must agree with the key above.
        if (header.empty() || (!module_header_row(header.front()) && (header.front().back() == "lead") != with_lead))
            fail(path + ": Symbol header must agree with symbol_lead_version in project.toml");
    }
    if (annotation_manifest.contains(absolute_module_marker) != absolute_modules(project))
        fail("Modules of absolute symbols must agree with " + std::string(absolute_module_marker) + " in project.toml");
    if (annotation_manifest.contains(reference_alias_marker) != reference_aliases(project))
        fail("Library aliases of relocations must agree with " + std::string(reference_alias_marker) + " in project.toml");
    if (annotation_manifest.contains(common_allocation_marker) != common_allocations(project))
        fail("COMMON allocations must agree with " + std::string(common_allocation_marker) + " in project.toml");
    const bool versioned_toolchain = toolchain_profile(project.toolchain).feature_version > 1;
    if (versioned_toolchain && !annotation_manifest.contains(toolchain_marker))
        fail("The compiler " + project.toolchain + " needs the line " + toolchain_marker + " = 2 near the start of project.toml, before [image]");
    if (!versioned_toolchain && annotation_manifest.contains(toolchain_marker))
        fail(std::string(toolchain_marker) + " in project.toml is only for the compilers watcom10.5 and watcom10.6");
    if (annotation_manifest.contains(annotation_marker) != project.required_features.contains(annotation_feature))
        fail("Claims and grades records must agree with claims_and_grades_version in project.toml");
    if (project.required_features.contains("create-module")) {
        const auto manifest = toml::parse(project.files.at("project.toml"));
        if (!manifest.contains("create_module_version")) fail("Create module records need create_module_version = 1 in project.toml");
    }
    if (project.required_features.contains(comparison_calls_feature) && !annotation_manifest.contains(comparison_calls_marker))
        fail("Comparison storage with more than 64 indirect calls needs " + std::string(comparison_calls_marker)
             + " = 1 in project.toml");
    detail::validate_structure(project, control);
    return project;
}

// Rows of a loadable CSV file: its lines after the header. The loader accepts
// no empty lines or embedded line breaks.
std::size_t csv_records(const std::string& bytes)
{
    const auto lines = static_cast<std::size_t>(std::ranges::count(bytes, '\n')) + (!bytes.empty() && bytes.back() != '\n');
    return lines ? lines - 1 : 0;
}

// A snapshot's records are its files parsed in path order. A changed family is
// rebuilt from the base rows of its unchanged files and the parsed rows of its
// changed files, in path order, which equals loading every file. Returns nullopt
// when a changed family needs the complete loader.
// after is moved from only when a project is returned.
std::optional<Project> project_with_changed_files(const Project& base, Files&& after, const std::set<std::string>& changed,
                                                  const NativeTaskControl* control = nullptr)
{
    static const std::set<std::string> rebuilt{"contribs", "symbols", "relocs", "diagnostics", "modules",
                                               "sources", "aliases", "evidence", "ranges"};
    std::set<std::string> kinds;
    for (const auto& path : changed) {
        auto kind = family(path);
        if (!rebuilt.contains(kind)) return std::nullopt;
        kinds.insert(std::move(kind));
    }
    if (!after.contains("project.toml") || !after.contains("sections.csv"))
        fail("project.toml and sections.csv are required");
    unique_paths(after, control);
    const auto& before = base.files.view();
    if (!std::ranges::equal(before, after, {}, [](const auto& entry) -> const std::string& { return entry.first; },
                            [](const auto& entry) -> const std::string& { return entry.first; }))
        check_file_list(after, control);
    const auto parsed = [&](const std::string& path, const std::string& bytes) {
        Project file;
        parse_metadata_file(file, path, bytes, false, control);
        return file;
    };
    const auto rows = [&](const std::string& kind, auto member, auto& target) {
        const auto& source = base.*member;
        std::map<std::string_view, std::pair<std::size_t, std::size_t>> slices;
        std::size_t position = 0;
        for (const auto& [path, bytes] : before) {
            detail::task_checkpoint(control);
            if (!path.starts_with(kind + "/")) continue;
            const auto count = csv_records(bytes);
            slices.emplace(path, std::pair{position, count});
            position += count;
        }
        if (position != source.size()) fail("snapshot " + kind + " rows do not match their files");
        target.clear();
        target.reserve(source.size());
        for (const auto& [path, bytes] : after) {
            detail::task_checkpoint(control);
            if (!path.starts_with(kind + "/")) continue;
            if (changed.contains(path)) {
                auto file = parsed(path, bytes);
                auto& values = file.*member;
                target.insert(target.end(), std::make_move_iterator(values.begin()), std::make_move_iterator(values.end()));
            } else {
                const auto [first, count] = slices.at(path);
                target.insert(target.end(), source.begin() + static_cast<std::ptrdiff_t>(first),
                              source.begin() + static_cast<std::ptrdiff_t>(first + count));
            }
        }
    };
    auto project = base;
    if (kinds.contains("contribs")) rows("contribs", &Project::contributions, project.contributions);
    if (kinds.contains("symbols")) rows("symbols", &Project::symbols, project.symbols);
    if (kinds.contains("relocs")) rows("relocs", &Project::references, project.references);
    if (kinds.contains("diagnostics")) rows("diagnostics", &Project::diagnostics, project.diagnostics);
    if (kinds.contains("modules")) {
        std::map<std::string_view, const Module*> modules;
        for (const auto& module : base.modules) modules.emplace(module.file, &module);
        project.modules.clear();
        for (const auto& [path, bytes] : after) {
            detail::task_checkpoint(control);
            if (!path.starts_with("modules/")) continue;
            if (changed.contains(path)) {
                auto file = parsed(path, bytes);
                for (auto& module : file.modules) project.modules.push_back(std::move(module));
            } else project.modules.push_back(*modules.at(path));
        }
    }
    if (kinds.contains("sources") || kinds.contains("aliases") || kinds.contains("evidence") || kinds.contains("ranges")) {
        std::map<std::string_view, const CsvDocument*> tables;
        for (const auto& table : base.extra_tables) tables.emplace(table.path, &table);
        project.extra_tables.clear();
        for (const auto& [path, bytes] : after) {
            detail::task_checkpoint(control);
            const auto kind = family(path);
            if (kind != "sources" && kind != "aliases" && kind != "evidence" && kind != "ranges") continue;
            if (changed.contains(path)) {
                auto file = parsed(path, bytes);
                for (auto& table : file.extra_tables) project.extra_tables.push_back(std::move(table));
            } else project.extra_tables.push_back(*tables.at(path));
        }
    }
    project.files = detail::ProjectOriginFilesAccess::adopt(std::move(after));
    project.digest = file_digest(project.files.view(), control);
    project.mapping_digest = project.diff_configuration.has_shared_files() ? detail::mapping_files_digest(project.files.view(), control) : project.digest;
    check_placement(project.files.view(), false, control);
    derive_format_state(project);
    detail::validate_structure(project, control);
    return project;
}

#ifndef NDEBUG
// Debug cross-checks run the complete writer and loader on small projects.
bool small_files(const Files& files)
{
    std::size_t bytes = 0;
    for (const auto& [path, text] : files) bytes += path.size() + text.size();
    return bytes <= 4 * 1024 * 1024;
}

bool small_project(const Project& project) { return small_files(project.files.view()); }

bool same_project(const Project& a, const Project& b)
{
    const auto modules = [](const Module& x, const Module& y) {
        return std::tie(x.id, x.name, x.object_path, x.file, x.origin) == std::tie(y.id, y.name, y.object_path, y.file, y.origin);
    };
    const auto references = [](const ProjectReference& x, const ProjectReference& y) {
        return same_row(x, y) && x.file == y.file && x.line == y.line;
    };
    const auto types = [](const OpaqueType& x, const OpaqueType& y) {
        return std::tie(x.id, x.name, x.size, x.alignment, x.bundle) == std::tie(y.id, y.name, y.size, y.alignment, y.bundle);
    };
    const auto sections = [](const LogicalSection& x, const LogicalSection& y) {
        return std::tie(x.id, x.name, x.start, x.end) == std::tie(y.id, y.name, y.start, y.end);
    };
    const auto tables = [](const CsvDocument& x, const CsvDocument& y) {
        return std::tie(x.path, x.header, x.rows) == std::tie(y.path, y.header, y.rows);
    };
    const auto rows = [](const auto& x, const auto& y) { return same_row(x, y); };
    return std::tie(a.id, a.name, a.image.id, a.image.name, a.image.sha256, a.image.image_base, a.image.image_size,
                    a.root, a.digest, a.schema_version, a.required_features, a.toolchain, a.diff_configuration, a.mapping_digest)
            == std::tie(b.id, b.name, b.image.id, b.image.name, b.image.sha256, b.image.image_base, b.image.image_size,
                        b.root, b.digest, b.schema_version, b.required_features, b.toolchain, b.diff_configuration, b.mapping_digest)
        && a.files == b.files
        && std::ranges::equal(a.sections, b.sections, sections) && std::ranges::equal(a.modules, b.modules, modules)
        && std::ranges::equal(a.contributions, b.contributions, rows) && std::ranges::equal(a.symbols, b.symbols, rows)
        && std::ranges::equal(a.references, b.references, references) && std::ranges::equal(a.types, b.types, types)
        && std::ranges::equal(a.diagnostics, b.diagnostics, rows) && std::ranges::equal(a.extra_tables, b.extra_tables, tables)
        && a.fold_groups == b.fold_groups && a.fold_members == b.fold_members && a.comparison_units == b.comparison_units
        && a.fold_emissions == b.fold_emissions && a.fold_choices == b.fold_choices;
}
#endif

Project project_with_changes(const Project& project, const ProjectChanges& changes)
{
    if (project.digest != changes.before_digest()) fail("stale changeset; reload and prepare against the current snapshot");
    auto after = project.files.materialize();
    for (const auto& file : changes.files()) {
        const auto found = after.find(file.path);
        const auto before = found == after.end() ? std::nullopt : std::optional<std::string>{found->second};
        if (before != file.before) fail("stale changeset before bytes do not match the loaded snapshot");
        if (file.after) after[file.path] = *file.after;
        else after.erase(file.path);
    }
    std::set<std::string> changed;
    for (const auto& file : changes.files()) changed.insert(file.path);
#ifndef NDEBUG
    std::optional<Project> loaded;
    // The complete reload is bounded by both sides: a small base can gain a
    // bulk import.
    if (small_project(project) && small_files(after)) loaded = project_from_files(after, project.root, false, nullptr, project.diff_configuration.local_text(), &project.diff_configuration);
#endif
    auto rebuilt = project_with_changed_files(project, std::move(after), changed);
    auto target = rebuilt ? std::move(*rebuilt) : project_from_files(std::move(after), project.root, false, nullptr, project.diff_configuration.local_text(), &project.diff_configuration);
    target.diff_configuration = with_local_text(target.diff_configuration, project.diff_configuration.local_text(), project.diff_configuration.local_problem());
#ifndef NDEBUG
    if (loaded && !same_project(*loaded, target)) fail("incremental snapshot differs from the loaded metadata");
#endif
    if (target.digest != changes.after_digest()) fail("changeset after digest does not match its metadata");
    if (target.id != project.id
        || std::tie(target.image.id, target.image.name, target.image.sha256, target.image.image_base, target.image.image_size)
            != std::tie(project.image.id, project.image.name, project.image.sha256,
                        project.image.image_base, project.image.image_size))
        fail("changeset cannot change project/image identity");
    return target;
}

struct MetadataReadContext {
    SnapshotRefreshStats* statistics = nullptr;
    // Supplied only by refresh from its validated immutable snapshot.
    const Files* validated_contents = nullptr;
};

detail::ProjectTransaction project_transaction(const fs::path& root,
                                                const Files* trusted_before = nullptr,
                                                const Files* trusted_after = nullptr,
                                                MetadataReadContext read = {},
                                                const NativeTaskControl* admission = nullptr,
                                                const SnapshotRefreshObserver* observer = nullptr,
                                                detail::TransactionOpen open = detail::TransactionOpen::Recover)
{
    no_link(root);
    if (!fs::is_directory(root)) fail("project directory does not exist");
    // Init-captures: an MSVC Release build terminates instead of throwing when
    // copying a reference parameter into a plain by-copy capture fails to allocate.
    return detail::ProjectTransaction(root,
        [root = root, read] { return metadata_files(root, nullptr, read.statistics, read.validated_contents); },
        [root = root, trusted_before, trusted_after](const Files& files) {
            if ((trusted_before && files == *trusted_before) || (trusted_after && files == *trusted_after)) return;
            (void)project_from_files(files, root);
        }, {}, admission, observer, open);
}

std::vector<StableId> affected_entities(std::span<const ProjectFileChange> changes)
{
    std::set<StableId> ids;
    // Records compare one changed file at a time, and a row compares with every cell it has. A file that gains or
    // loses a column, such as absolute_value or lead, therefore lists all its records. Compact operation journals
    // store a count and digest of these identities, and releases up to 0.4.3 compute them this way, so the result
    // must stay the same for every change those releases can have saved. They cannot have saved a symbol file with
    // a module column, a relocation file with an alias column or a contribution file with a common column. Only a
    // file that has that column before or after the change compares without the empty cells at the end of a row, so
    // the first defining module, alias or COMMON allocation does not list every record in the file.
    for (const auto& change : changes) {
        if (is_diff_configuration_path(change.path)) continue; // No canonical mapping entity was changed.
        if (change.path.ends_with(".csv") && change.before.has_value() != change.after.has_value()) {
            // An added or removed file changes every record it holds.
            const auto& bytes = change.before ? *change.before : *change.after;
            text_limits(bytes, !one_file_of_any_size(change.path));
            const bool diagnostics = family(change.path) == "diagnostics";
            for (const auto& row : document(change.path, bytes).rows) {
                const auto& id = diagnostics ? row[2] : row[0];
                if (!id.empty()) ids.insert(id);
            }
            continue;
        }
        const auto new_column = [&](const std::optional<std::string>& bytes) {
            const auto kind = family(change.path);
            if (!bytes || (kind != "symbols" && kind != "relocs" && kind != "contribs")) return false;
            const auto header = parse_csv(std::string_view(*bytes).substr(0, bytes->find('\n')));
            if (header.empty()) return false;
            return kind == "symbols" ? module_header_row(header.front())
                : kind == "relocs" ? alias_header_row(header.front()) : common_header_row(header.front());
        };
        const bool ignore_empty_tail = new_column(change.before) || new_column(change.after);
        const auto records = [&](const std::optional<std::string>& bytes) {
            std::map<std::string, std::string> rows;
            if (!bytes) return rows;
            text_limits(*bytes, !one_file_of_any_size(change.path));
            const auto kind = family(change.path);
            if (change.path.ends_with(".csv")) {
                const auto table = document(change.path, *bytes);
                for (auto row : table.rows) {
                    normalized_row(kind, row);
                    const auto id = kind == "diagnostics" ? row[2] : row[0];
                    if (ignore_empty_tail) while (row.size() > 1 && row.back().empty()) row.pop_back();
                    if (!id.empty()) rows[id] += csv_row(row);
                }
            } else {
                auto table = toml::parse(*bytes);
                // The file list is layout: a new partition does not change the project itself.
                if (kind == "project") table.erase("files");
                if (kind == "types") {
                    const auto* types = table["types"].as_table();
                    if (!types) fail("receipt type bundle is missing its types table");
                    for (const auto& [id, type] : *types) {
                        if (!type.is_table()) fail("receipt type definition is not a table");
                        rows[std::string(id.str())] = format_toml(*type.as_table());
                    }
                } else rows[string_field(table, "id")] = format_toml(table);
            }
            return rows;
        };
        const auto before = records(change.before), after = records(change.after);
        for (const auto& [id, bytes] : before) {
            const auto found = after.find(id);
            if (found == after.end() || found->second != bytes) ids.insert(id);
        }
        for (const auto& [id, bytes] : after) {
            const auto found = before.find(id);
            if (found == before.end() || found->second != bytes) ids.insert(id);
        }
    }
    return {ids.begin(), ids.end()};
}

std::atomic<std::int64_t> project_read_wait_ms{0};
// Every read takes the project's one lock for a moment, because it may have to finish an interrupted write first.
template<class Read> auto take_turn_reading(const Read& read, const NativeTaskControl* control = nullptr)
{
    const auto limit = project_read_wait_ms.load(std::memory_order_relaxed);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(limit);
    auto pause = std::chrono::milliseconds(2);
    for (;;) {
        try { return read(); }
        catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline) throw;
        }
        detail::task_checkpoint(control);
        std::this_thread::sleep_for(pause);
        pause = std::min(pause * 2, std::chrono::milliseconds(50));
    }
}
} // namespace

void set_project_read_wait(std::chrono::milliseconds wait) noexcept
{
    project_read_wait_ms.store(wait.count(), std::memory_order_relaxed);
}

Project load_project(const fs::path& directory)
{
    const auto root = fs::absolute(directory).lexically_normal();
    std::pair<std::string, std::string> local;
    Files files = take_turn_reading([&] {
        // Reading writes nothing: an interrupted save is read as it will be finished, and the next save finishes it.
        auto transaction = project_transaction(root, nullptr, nullptr, {}, nullptr, nullptr, detail::TransactionOpen::ReadOnly);
        local = transaction.read_local_settings();
        return transaction.read_current([&] { return metadata_files(root, nullptr, nullptr, nullptr, true); });
    });
    auto project = project_from_files(std::move(files), root, true, nullptr, local.first);
    project.diff_configuration = with_local_text(project.diff_configuration, local.first, local.second);
    return project;
}

ProjectSnapshot::ProjectSnapshot(Project project)
    : project_(std::make_shared<const Project>(std::move(project))) {}

const Project& ProjectSnapshot::project() const
{
    if (!project_) fail("moved-from project snapshot");
    return *project_;
}

namespace detail {
struct ProjectLoaderAccess {
    static ParsedProjectInput validated(Project project) { return ParsedProjectInput(std::move(project)); }
};
}
ProjectReadView load_project_read_view(const fs::path& directory, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto root = fs::absolute(directory).lexically_normal();
    std::pair<std::string, std::string> local;
    Files files = take_turn_reading([&] {
        auto transaction = project_transaction(root, nullptr, nullptr, {}, control, nullptr, detail::TransactionOpen::ReadOnly);
        local = transaction.read_local_settings();
        return transaction.read_current([&] { return metadata_files(root, control, nullptr, nullptr, true); });
    }, control);
    auto project = project_from_files(std::move(files), root, true, control, local.first);
    project.diff_configuration = with_local_text(project.diff_configuration, local.first, local.second);
    auto input = detail::ProjectLoaderAccess::validated(std::move(project));
    return detail::ProjectReadAccess::adopt(std::move(input), control);
}

ProjectSnapshot load_project_snapshot(const fs::path& directory)
{
    return ProjectSnapshot(load_project(directory));
}

ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot& previous, SnapshotRefreshStats* statistics,
                                         const NativeTaskControl* control)
{
    return refresh_project_snapshot(previous, statistics, control, SnapshotRefreshObserver{});
}

ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot& previous, SnapshotRefreshStats* statistics,
                                         const NativeTaskControl* control, const SnapshotRefreshObserver& observer)
{
    if (statistics) *statistics = {};
    SnapshotRefreshObserver observed;
    if (statistics || observer.entry) observed.entry = [&](const fs::directory_entry& entry) {
        if (statistics) ++statistics->preflight_paths_visited;
        if (observer.entry) observer.entry(entry);
    };
    observed.complete = observer.complete;
    detail::task_checkpoint(control);
    const auto& known = previous.project();
    Files files;
    std::pair<std::string, std::string> local;
    {
        const OptionalPhaseTimer timer(statistics ? &statistics->metadata_ms : nullptr);
        // A pending interrupted save is read as it will be finished; nothing is written.
        auto transaction = project_transaction(known.root, &known.files.view(), nullptr, {statistics, &known.files.view()}, control, &observed,
                                               detail::TransactionOpen::ReadOnly);
        local = transaction.read_local_settings();
        files = transaction.read_current([&] { return metadata_files(known.root, control, statistics, &known.files.view(), true); });
    }
    detail::task_checkpoint(control);
    bool same;
    {
        const OptionalPhaseTimer timer(statistics ? &statistics->compare_ms : nullptr);
        const bool same_local_problem = local.second.empty()
            ? !(local.first.empty() && !known.diff_configuration.local_problem().empty())
            : local.second == known.diff_configuration.local_problem();
        same = files == known.files && local.first == known.diff_configuration.local_text() && same_local_problem;
    }
    detail::task_checkpoint(control);
    if (same) {
        if (statistics) statistics->model_reused = true;
        return previous;
    }
    const OptionalPhaseTimer timer(statistics ? &statistics->parse_ms : nullptr);
    // A local-only edit reuses the mapping; unchanged local bytes are never parsed again.
    auto project = files == known.files ? known : project_from_files(std::move(files), known.root, true, control, local.first, &known.diff_configuration);
    project.diff_configuration = with_local_text(project.diff_configuration, local.first, local.second);
    return ProjectSnapshot(std::move(project));
}

void save_project_new(const Project& project, const fs::path& directory, bool repartition,
                      const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto files = serialize(project, repartition, control);
    const auto target = detail::physical_path(directory);
    const auto parent = target.parent_path();
    no_link(parent);
    if (!fs::is_directory(parent) || fs::exists(fs::symlink_status(target))) fail("new project destination must not exist and its parent must exist");
    const auto temporary = parent / path_from(".diffzilla-project-" + nonce());
    if (!fs::create_directory(temporary)) fail("cannot create staging directory");
    OwnedTemporary cleanup{temporary, true};
    std::size_t written = 0;
    for (const auto& [relative, bytes] : files) {
        detail::task_progress(control, "repack-files", written, files.size());
        auto path = temporary / path_from(relative);
        path.make_preferred();
        fs::create_directories(path.parent_path());
        write_file(path, bytes);
        ++written;
    }
    detail::task_progress(control, "repack-files", written, files.size());
    detail::task_progress(control, "repack-verification", 0, 1);
    if (metadata_files(temporary, control) != files) fail("staged metadata differs from the complete project; check filename collisions");
    detail::task_progress(control, "repack-verification", 1, 1);
    detail::task_publishing(control);
    atomic_move(temporary, target, false);
    cleanup.path.clear();
}

std::string save_reference(const ProjectSnapshot& loaded, const ProjectReference& reference, const PeImage* image)
{
    const auto& snapshot = loaded.project();
    if (snapshot.root.empty() || snapshot.digest.empty()) fail("reference edit requires a loaded snapshot");
    const auto original = std::ranges::find(snapshot.references, reference.id, &ProjectReference::id);
    if (original == snapshot.references.end()) fail("reference ID does not exist");
    if (original->contribution_id != reference.contribution_id || original->source != reference.source
        || original->kind != reference.kind || original->observed_target != reference.observed_target || original->observed_absolute_value != reference.observed_absolute_value
        || original->state != reference.state || original->provenance != reference.provenance
        || original->file != reference.file || original->line != reference.line) {
        fail("reference edit may only change target, addend and alias");
    }
    if (original->target_id != reference.target_id || original->addend != reference.addend) {
        const auto expected = rebind_project_reference(snapshot, reference.id, reference.target_id);
        if (reference.target_id != expected.target_id || reference.addend != expected.addend)
            fail("Editing the relocation must leave the destination address unchanged");
    }
    const auto through_grouped_edit = [&] {
        ProjectEditor editor(loaded);
        editor.apply("Change relocation target", [&](Project& draft) {
            *std::ranges::find(draft.references, reference.id, &ProjectReference::id) = reference;
        }, nullptr, image);
        return commit_project_changes(loaded, prepare_project_changes(loaded, editor.draft(), "Change relocation target")).change_id;
    };
    if (!snapshot.fold_groups.empty()) return through_grouped_edit();
    // An alias can change the columns of the partition and the key in project.toml.
    if (!original->alias_id.empty() || !reference.alias_id.empty()) return through_grouped_edit();
    // Publish any change to the version key with the row, including a key-only save.
    const auto manifest = toml::parse(snapshot.files.at("project.toml"));
    if (manifest.contains(relocation_targets_key) != detail::needs_relocation_targets_version(snapshot, nullptr, &reference))
        return through_grouped_edit();
    const auto file = snapshot.files.find(original->file);
    if (file == snapshot.files.end() || family(original->file) != "relocs") fail("reference snapshot file is missing");
    const auto table = document(original->file, file->second);
    const auto index = original->line - 2;
    if (original->line < 2 || index >= table.rows.size() || table.rows[index][0] != reference.id) fail("reference snapshot row does not match");
    auto old_row = table.rows[index], replacement_row = reference_row(reference);
    replacement_row.resize(table.header.size());
    normalized_row("relocs", old_row); normalized_row("relocs", replacement_row);
    if (old_row == replacement_row) {
        auto transaction = project_transaction(snapshot.root, &snapshot.files.view());
        if (file_digest(transaction.read_current()) != snapshot.digest) fail("stale project snapshot; reload before editing");
        return {};
    }
    auto replacement = csv_row(replacement_row);
    std::size_t start = 0;
    for (std::size_t line = 1; line < original->line; ++line) {
        const auto newline = file->second.find('\n', start);
        if (newline == std::string::npos) fail("reference snapshot line is missing");
        start = newline + 1;
    }
    const auto newline = file->second.find('\n', start);
    const auto end = newline == std::string::npos ? file->second.size() : newline + 1;
    if (newline == std::string::npos) replacement.pop_back();
    const auto bytes = file->second.substr(0, start) + replacement + file->second.substr(end);
    // A row that outgrows its full file needs another partition, and a grouped edit makes one.
    if (bytes.size() > file_budget) return through_grouped_edit();
    text_limits(bytes);
    auto after = snapshot.files.materialize();
    after[original->file] = bytes;
    const auto validated = project_from_files(std::move(after), snapshot.root, false, nullptr, snapshot.diff_configuration.local_text(), &snapshot.diff_configuration);
    const detail::FileChange change{original->file, file->second, bytes};
    auto transaction = project_transaction(snapshot.root, &snapshot.files.view(), &validated.files.view());
    return transaction.commit(snapshot.digest, validated.digest, std::span(&change, 1)).id;
}

ProjectChanges prepare_project_changes(const ProjectSnapshot& base, const Project& draft, std::string description)
{
    return detail::prepare_project_changes(base, draft, std::move(description), false);
}

ProjectChanges detail::prepare_project_changes(const ProjectSnapshot& base, const Project& draft, std::string description,
                                               bool draft_validated)
{
    const auto& original = base.project();
    if (description.empty()) fail("change description is required");
    utf8(description, false);
    if (draft.id != original.id || draft.root != original.root || draft.digest != original.digest
        || draft.mapping_digest != original.mapping_digest
        || draft.files != original.files
        || std::tie(draft.image.id, draft.image.name, draft.image.sha256, draft.image.image_base, draft.image.image_size)
            != std::tie(original.image.id, original.image.name, original.image.sha256,
                        original.image.image_base, original.image.image_size))
        fail("grouped edits cannot change project/image identity or snapshot bookkeeping");
    // The draft keeps the snapshot's files, so only partitions with changed rows
    // are written again. serialize validated the draft; every changed file must
    // load as the loader reads it.
    // Every changed file is parsed below, as the loader parses it.
    auto after = serialize(draft, false, nullptr, &original, draft_validated, false);
#ifndef NDEBUG
    // The complete writer and reload are bounded by both sides: a small base
    // can gain a bulk import.
    const bool cross_check = small_project(original) && small_files(after);
    if (cross_check && serialize(draft, false) != after) fail("incremental serialization differs from the complete writer");
    const auto written = cross_check ? std::optional<Files>{after} : std::nullopt;
#endif
    ProjectChanges result;
    result.local_before_ = original.diff_configuration.local_text();
    result.local_after_ = draft.diff_configuration.local_text();
    result.description_ = std::move(description);
    for (const auto& [path, bytes] : original.files) {
        const auto found = after.find(path);
        if (found == after.end()) result.files_.push_back({path, bytes, std::nullopt});
        else if (bytes != found->second) result.files_.push_back({path, bytes, found->second});
    }
    for (const auto& [path, bytes] : after) {
        if (!original.files.contains(path)) result.files_.push_back({path, std::nullopt, bytes});
    }
    std::ranges::sort(result.files_, {}, &ProjectFileChange::path);
    // Validate the after model as loading the after files yields it, in file
    // order, rebuilding only the families whose files changed.
    std::set<std::string> changed;
    for (const auto& file : result.files_) changed.insert(file.path);
    auto rebuilt = project_with_changed_files(original, std::move(after), changed);
    auto planned = rebuilt ? std::move(*rebuilt) : project_from_files(std::move(after), original.root, false, nullptr, draft.diff_configuration.local_text(), &draft.diff_configuration);
    planned.diff_configuration = with_local_text(planned.diff_configuration, draft.diff_configuration.local_text(), draft.diff_configuration.local_problem());
#ifndef NDEBUG
    if (written && !same_project(project_from_files(*written, original.root, false, nullptr, draft.diff_configuration.local_text(), &draft.diff_configuration), planned))
        fail("incremental after model differs from the loaded metadata");
#endif
    result.before_digest_ = original.digest;
    result.after_digest_ = planned.digest;
    result.entities_ = affected_entities(result.files_);
    result.planned_ = std::make_shared<const Project>(std::move(planned));
    return result;
}

bool detail::same_scan_mapping(const ProjectChanges& changes)
{
    const auto files = changes.files();
    if (files.empty()) return true;
    if (files.size() != 1 || files.front().path != "project.toml" || !files.front().before || !files.front().after)
        return false;
    const auto before = toml::parse(*files.front().before), after = toml::parse(*files.front().after);
    const bool had_version = before.contains(relocation_targets_key);
    const bool has_version = after.contains(relocation_targets_key);
    if (had_version == has_version) return false;
    if (had_version) return edit_relocation_targets_marker(*files.front().before, before, false) == *files.front().after;
    return edit_relocation_targets_marker(*files.front().after, after, false) == *files.front().before;
}

std::string detail::draft_content_digest(const ProjectSnapshot& base, const ProjectReadView& draft,
                                         const NativeTaskControl* control)
{
    const auto& original = base.project();
    if (draft.id() != original.id || draft.digest() != original.digest || !(draft.files() == original.files))
        fail("draft digest needs the draft's base snapshot");
    const auto flat = draft.materialize();
    return file_digest(serialize(flat, false, control, &original, true), control);
}

std::string detail::draft_layout_free_digest(const ProjectSnapshot& base, const ProjectReadView& draft,
                                             const NativeTaskControl* control)
{
    const auto& original = base.project();
    if (draft.id() != original.id || draft.digest() != original.digest || !(draft.files() == original.files))
        fail("draft digest needs the draft's base snapshot");
    const auto flat = draft.materialize();
    return layout_free_digest(serialize(flat, false, control, &original, true), control);
}

std::vector<std::string> detail::saved_row(const Contribution& value) { return contribution_row(value); }
std::vector<std::string> detail::saved_row(const ProjectSymbol& value) { return symbol_row(value); }
std::vector<std::string> detail::saved_row(const ProjectReference& value) { return reference_row(value); }

bool detail::layout_file(std::string_view path)
{
    return path.starts_with("contribs/") || path.starts_with("symbols/") || path.starts_with("relocs/");
}

namespace {
std::string annotation_free_manifest(std::string text, const toml::table& manifest)
{
    if (manifest.contains(annotation_marker)) {
        // Project writes use a top-level marker and one manifest entry per line.
        // Erase only the annotation tokens so unrelated formatting remains significant.
        const auto clean = toml::parse(text);
        const auto erase_line = [&](const auto& node) {
            return static_cast<std::size_t>(node.source().begin.line);
        };
        std::set<std::size_t> excluded{erase_line(*clean.get(annotation_marker))};
        const auto* listed = clean["files"].as_array();
        bool shared_line = false;
        if (listed) for (const auto& entry : *listed) {
            if (!annotation_table(entry.value_or(std::string{}))) continue;
            const auto line = erase_line(entry);
            for (const auto& other : *listed)
                if (&other != &entry && erase_line(other) == line) shared_line = true;
            if (line == listed->source().begin.line || line == listed->source().end.line) shared_line = true;
            excluded.insert(line);
        }
        if (shared_line) {
            auto canonical = toml::parse(text);
            canonical.erase(annotation_marker);
            auto& paths = *canonical["files"].as_array();
            for (std::size_t i = paths.size(); i > 0; --i)
                if (annotation_table(paths[i - 1].value_or(std::string{}))) paths.erase(paths.cbegin() + (i - 1));
            text = format_toml(canonical);
        } else {
            std::string projected;
            std::size_t offset = 0, line = 1;
            while (offset < text.size()) {
                const auto end = text.find('\n', offset);
                const auto next = end == text.npos ? text.size() : end + 1;
                if (!excluded.contains(line++)) projected.append(text, offset, next - offset);
                offset = next;
            }
            text = std::move(projected);
        }
    }
    return text;
}
} // namespace

std::string detail::annotation_free_files_digest(const ProjectOriginFiles::Map& files, const NativeTaskControl* control)
{
    Files kept;
    for (const auto& [path, content] : files) {
        task_checkpoint(control);
        if (annotation_table(path)) continue;
        kept.emplace(path, path == "project.toml" ? annotation_free_manifest(content, toml::parse(content)) : content);
    }
    return file_digest(kept, control);
}

std::string detail::layout_free_digest(const ProjectOriginFiles::Map& files, const NativeTaskControl* control)
{
    Files kept;
    for (const auto& [path, content] : files) {
        detail::task_checkpoint(control);
        if (layout_file(path) || annotation_table(path)) continue;
        if (path == "project.toml") {
            // This key is derived from the relocation rows excluded above. It
            // must not invalidate units that did not read the changed rows.
            const auto manifest = toml::parse(content);
            auto text = manifest.contains(relocation_targets_key)
                ? edit_relocation_targets_marker(content, manifest, false) : content;
            text = annotation_free_manifest(std::move(text), manifest);
            kept.emplace(path, std::move(text));
            continue;
        }
        kept.emplace(path, content);
    }
    return file_digest(kept, control);
}

ProjectChanges reverse_project_changes(const ProjectChanges& changes)
{
    auto result = changes;
    result.planned_.reset();
    result.before_digest_.swap(result.after_digest_);
    result.local_before_.swap(result.local_after_);
    for (auto& file : result.files_) file.before.swap(file.after);
    result.description_ = "Undo: " + changes.description_;
    return result;
}

ProjectChanges read_project_changes(const ProjectSnapshot& snapshot, std::string_view change_id)
{
    auto transaction = project_transaction(snapshot.project().root);
    const auto receipt = transaction.read_receipt(change_id);
    ProjectChanges result;
    result.local_before_ = snapshot.project().diff_configuration.local_text();
    result.local_after_ = result.local_before_;
    result.before_digest_ = receipt.before_digest;
    result.after_digest_ = receipt.after_digest;
    result.description_ = "Saved change " + receipt.id;
    for (const auto& file : receipt.changes) result.files_.push_back({file.path, file.before, file.after});
    result.entities_ = affected_entities(result.files_);
    return result;
}

struct SavedChangeFences::State {
    detail::ProjectTransaction transaction;
    explicit State(const fs::path& root) : transaction(project_transaction(root)) {}
};
SavedChangeFences::SavedChangeFences(const fs::path& root) : state_(std::make_unique<State>(root)) {}
SavedChangeFences::~SavedChangeFences() = default;
std::optional<SavedChangeFence> SavedChangeFences::read(std::string_view change_id)
{
    auto receipt = state_->transaction.read_receipt_manifest(change_id);
    if (!receipt) return std::nullopt;
    return SavedChangeFence{std::move(receipt->before_digest), std::move(receipt->after_digest)};
}

Project materialize_project_changes(const ProjectSnapshot& current, const ProjectChanges& changes)
{
    const auto& project = current.project();
    auto draft = project_with_changes(project, changes);
    draft.diff_configuration = with_local_text(draft.diff_configuration,
        changes.local_before() == changes.local_after() ? project.diff_configuration.local_text() : changes.local_after(),
        changes.local_before() == changes.local_after() ? project.diff_configuration.local_problem() : std::string{});
    draft.files = project.files;
    draft.digest = project.digest;
    draft.mapping_digest = project.mapping_digest;
    return draft;
}

ProjectCommit commit_project_changes(const ProjectSnapshot& base, const ProjectChanges& changes)
{
    const auto& project = base.project();
    const auto planned = [&] {
        if (!changes.planned_ || project.digest != changes.before_digest()) {
            auto target = project_with_changes(project, changes);
            target.diff_configuration = with_local_text(target.diff_configuration,
                changes.local_before() == changes.local_after() ? project.diff_configuration.local_text() : changes.local_after(),
                changes.local_before() == changes.local_after() ? project.diff_configuration.local_problem() : std::string{});
            return ProjectSnapshot(std::move(target));
        }
        for (const auto& file : changes.files()) {
            const auto found = project.files.find(file.path);
            const auto before = found == project.files.end() ? std::nullopt : std::optional<std::string>{found->second};
            if (before != file.before) fail("stale changeset before bytes do not match the loaded snapshot");
        }
        if (changes.local_before() == changes.local_after()
            && (changes.planned_->diff_configuration.local_text() != project.diff_configuration.local_text()
                || changes.planned_->diff_configuration.local_problem() != project.diff_configuration.local_problem())) {
            auto target = *changes.planned_;
            target.diff_configuration = with_local_text(target.diff_configuration, project.diff_configuration.local_text(),
                project.diff_configuration.local_problem());
            return ProjectSnapshot(std::move(target));
        }
        return ProjectSnapshot(changes.planned_);
    }();
    const auto& target = planned.project();
    std::vector<detail::FileChange> files;
    for (const auto& file : changes.files()) files.push_back({file.path, file.before, file.after});
    // The files on disk are read again to check nobody changed them. Bytes equal to the loaded snapshot's
    // were validated when it was read, so only the others have their text checked again.
    auto transaction = project_transaction(project.root, &project.files.view(), &target.files.view(),
                                           MetadataReadContext{nullptr, &project.files.view()});
    auto receipt = transaction.commit_with_local_settings(changes.before_digest(), changes.after_digest(), files,
        changes.local_before(), changes.local_after());
    return {std::move(planned), std::move(receipt.id)};
}

std::optional<ProjectCommit> recover_project_commit(const ProjectSnapshot& base, const ProjectChanges& changes)
{
    const auto& original = base.project();
    if (original.digest != changes.before_digest()) fail("stale changeset base for save reconciliation");
    auto after = original.files.materialize();
    detail::TransactionReceipt expected{{}, changes.before_digest(), changes.after_digest(), {}};
    for (const auto& file : changes.files()) {
        const auto found = after.find(file.path);
        const auto before = found == after.end() ? std::nullopt : std::optional<std::string>{found->second};
        if (before != file.before) fail("save reconciliation before bytes do not match the loaded snapshot");
        if (file.after) after[file.path] = *file.after;
        else after.erase(file.path);
        expected.changes.push_back({file.path, file.before, file.after});
    }
    if (detail::project_files_digest(after) != expected.after_digest)
        fail("save reconciliation after digest does not match its metadata");
    std::ranges::sort(expected.changes, {}, &detail::FileChange::path);
    auto transaction = project_transaction(original.root, &original.files.view());
    auto current = transaction.read_current();
    const auto local = transaction.read_local_settings();
    const bool local_changed = changes.local_before() != changes.local_after();
    if (local_changed && !local.second.empty()) fail(local.second);
    if (local_changed && local.first == changes.local_after())
        transaction.write_local_settings(changes.local_before(), changes.local_after());
    if (changes.files().empty() && current == original.files && local.first == changes.local_after()
        && changes.local_before() != changes.local_after()) {
        auto target = original;
        target.diff_configuration = with_local_text(target.diff_configuration, changes.local_after());
        return ProjectCommit{ProjectSnapshot(std::move(target)), {}};
    }
    if (current == original.files) return std::nullopt;
    if (changes.local_before() != changes.local_after() && local.first != changes.local_after())
        fail("This machine's settings changed on disk. Reload them before saving.");
    if (current != after) fail("save reconciliation conflicts with external changes");
    expected.id = detail::transaction_receipt_id(expected);
    const auto receipt = transaction.read_receipt(expected.id);
    if (receipt.before_digest != expected.before_digest || receipt.after_digest != expected.after_digest
        || receipt.changes != expected.changes)
        fail("save reconciliation receipt differs from the prepared changes");
    const auto& recovered_local = local_changed ? changes.local_after() : original.diff_configuration.local_text();
    auto recovered = project_from_files(std::move(current), original.root, false, nullptr, recovered_local);
    if (!local_changed)
        recovered.diff_configuration = with_local_text(recovered.diff_configuration, recovered_local,
            local.second.empty() ? original.diff_configuration.local_problem() : local.second);
    ProjectSnapshot snapshot(std::move(recovered));
    const auto& target = snapshot.project();
    if (target.id != original.id
        || std::tie(target.image.id, target.image.name, target.image.sha256, target.image.image_base, target.image.image_size)
            != std::tie(original.image.id, original.image.name, original.image.sha256,
                        original.image.image_base, original.image.image_size))
        fail("save reconciliation cannot change project/image identity");
    return ProjectCommit{std::move(snapshot), receipt.id};
}

std::optional<std::string> interrupted_save_time(const fs::path& directory)
{
    const auto pending = detail::physical_path(fs::absolute(directory).lexically_normal()) / ".local" / "diffzilla" / "pending";
    std::error_code error;
    if (!fs::is_directory(pending, error) || error) return std::nullopt;
    const auto written = fs::last_write_time(pending, error);
    if (error) return std::string("an unknown time");
    const auto seconds = std::chrono::floor<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(written));
    return std::format("{:%Y-%m-%d %H:%M:%S} UTC", seconds);
}
std::optional<std::string> unfinished_save_time(const fs::path& directory)
{
    const auto state = detail::physical_path(fs::absolute(directory).lexically_normal()) / ".local" / "diffzilla";
    std::error_code error;
    std::optional<fs::file_time_type> earliest;
    for (fs::directory_iterator it(state, error), end; !error && it != end; it.increment(error)) {
        const auto name = it->path().filename().string();
        // A save's staging folder, also one a kill left empty or with its owner marker cut short: the next save
        // discards each of them.
        if (!name.starts_with("staging-") || name.size() != 72 || !fs::is_directory(it->path(), error)) continue;
        const auto written = fs::last_write_time(it->path(), error);
        if (!error && (!earliest || written < *earliest)) earliest = written;
        error.clear();
    }
    if (!earliest) return std::nullopt;
    const auto seconds = std::chrono::floor<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(*earliest));
    return std::format("{:%Y-%m-%d %H:%M:%S} UTC", seconds);
}
std::string recover_project(const fs::path& directory)
{
    const auto root = fs::absolute(directory).lexically_normal();
    auto transaction = project_transaction(root);
    (void)project_from_files(transaction.read_current(), root, true);
    switch (transaction.recovery_status()) {
    case detail::RecoveryStatus::RolledForward: return "Recovered interrupted save";
    case detail::RecoveryStatus::RolledBack: return "Recovered interrupted rollback";
    case detail::RecoveryStatus::None: return "No recovery needed";
    }
    fail("unknown recovery state");
}

} // namespace diffzilla
