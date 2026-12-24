#include "diffzilla/names_list.hpp"
#include "annotation_edits.hpp"
#include "compiler_proof_bytes.hpp"
#include "data_view.hpp"
#include "image_table_leads.hpp"
#include "diffzilla/metadata.hpp"
#include "name_rename_decisions.hpp"
#include "operations_execution.hpp"
#include "startup_name.hpp"
#include "static_users.hpp"
#include "name_mapping_guard.hpp"
#include "json.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "watcom_debug.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {

constexpr std::size_t shown_additions = 20;

std::string hex(std::uint64_t value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    do { out.insert(out.begin(), digits[value & 15]); value >>= 4; } while (value);
    return "0x" + out;
}

std::string_view trim(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

std::string lower(std::string_view text)
{
    std::string out(text);
    for (auto& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

// What a reason quotes from the file: short, so one bad line cannot flood the report.
std::string excerpt(std::string_view text)
{
    if (text.size() > 40) return "\"" + std::string(text.substr(0, 37)) + "...\"";
    return "\"" + std::string(text) + "\"";
}

bool valid_utf8(std::string_view text)
{
    for (std::size_t i = 0; i < text.size();) {
        const auto c = static_cast<unsigned char>(text[i]);
        std::size_t extra = 0;
        std::uint32_t value = 0;
        if (c < 0x80) { ++i; continue; }
        if ((c & 0xe0) == 0xc0) { extra = 1; value = c & 0x1f; }
        else if ((c & 0xf0) == 0xe0) { extra = 2; value = c & 0x0f; }
        else if ((c & 0xf8) == 0xf0) { extra = 3; value = c & 0x07; }
        else return false;
        for (std::size_t k = 1; k <= extra; ++k) {
            if (i + k >= text.size()) return false;
            const auto next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xc0) != 0x80) return false;
            value = (value << 6) | (next & 0x3f);
        }
        if ((extra == 1 && value < 0x80) || (extra == 2 && value < 0x800) || (extra == 3 && value < 0x10000)
            || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            return false;
        i += extra + 1;
    }
    return true;
}

struct Fields {
    std::vector<std::string> values;
    std::string error;
};

// One line is one row: a name cannot hold a line break, so a quote must close on its own line.
Fields split(std::string_view line)
{
    Fields out;
    std::size_t i = 0;
    const auto blank = [&] { while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i; };
    for (;;) {
        blank();
        std::string field;
        if (i < line.size() && line[i] == '"') {
            ++i;
            bool closed = false;
            while (i < line.size()) {
                if (line[i] == '"') {
                    if (i + 1 < line.size() && line[i + 1] == '"') { field += '"'; i += 2; continue; }
                    ++i;
                    closed = true;
                    break;
                }
                field += line[i++];
            }
            if (!closed) {
                out.error = "a quote is not closed on this line (a name cannot contain a line break)";
                return out;
            }
            blank();
            if (i < line.size() && line[i] != ',') {
                out.error = "there is text after a closing quote; put the whole field in quotes";
                return out;
            }
        } else {
            const auto end = line.find(',', i);
            field = std::string(trim(line.substr(i, end == std::string_view::npos ? std::string_view::npos : end - i)));
            i = end == std::string_view::npos ? line.size() : end;
        }
        out.values.push_back(std::move(field));
        if (i >= line.size()) break;
        ++i;
        if (i == line.size()) { out.values.emplace_back(); break; }
    }
    return out;
}

enum class Number { Ok, Bad, Large };
Number read_number(std::string_view text, int base, std::uint64_t& value)
{
    if (text.empty()) return Number::Bad;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (parsed.ec == std::errc::result_out_of_range && parsed.ptr == text.data() + text.size()) return Number::Large;
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) return Number::Bad;
    return Number::Ok;
}

// The columns a row holds, in order: from the header, or address,name,size,kind without one. A header column
// with another name is not read.
enum class Column : std::size_t { Address, Name, Size, Kind, Current, Ticked, Object, ObjectSize, ObjectTime, Selectable, Reason, Objects, ProposalRecord, MappingGuard, IdentityGrade, IdentityBasis, ExtentGrade, ExtentBasis, ExtentSize, Binding, SecondNameOf, Ignored };
constexpr std::array<std::string_view, static_cast<std::size_t>(Column::Ignored)> column_names{"address", "name", "size", "kind", "current", "ticked", "object", "object_size", "object_time", "selectable", "reason", "objects", "proposal_record", "mapping_guard",
    "identity_grade", "identity_basis", "extent_grade", "extent_basis", "extent_size", "binding", "second_name_of"};

std::optional<Column> column(std::string_view text)
{
    const auto name = lower(text);
    for (std::size_t i = 0; i < column_names.size(); ++i)
        if (name == column_names[i]) return static_cast<Column>(i);
    return std::nullopt;
}

// A header starts with a known column, or names both address and name further on.
bool header_row(const std::vector<std::string>& values)
{
    if (column(values[0])) return true;
    const auto has = [&](Column wanted) { return std::ranges::any_of(values, [&](const auto& v) { return column(v) == wanted; }); };
    return has(Column::Address) && has(Column::Name);
}

std::vector<Column> header_columns(const std::vector<std::string>& values, std::size_t line, NamesListFile& file)
{
    const auto refuse = [&](const std::string& why) {
        throw ValidationError("Names list line " + std::to_string(line) + ": " + why);
    };
    std::vector<Column> out;
    for (const auto& value : values) {
        const auto found = column(value);
        if (!found && value.empty()) refuse("the header has a column with no name; give it a name or remove it");
        if (!found) {
            // The first few names, so a header of any width costs its width.
            if (file.ignored_columns.size() < 5) file.ignored_columns.push_back(excerpt(value));
            ++file.ignored_column_count;
            out.push_back(Column::Ignored);
            continue;
        }
        if (std::ranges::find(out, *found) != out.end()) refuse("the header lists the column " + excerpt(value) + " twice");
        out.push_back(*found);
    }
    if (std::ranges::find(out, Column::Address) == out.end() || std::ranges::find(out, Column::Name) == out.end())
        refuse("the header must include the address and name columns. The size and kind columns are optional");
    return out;
}

std::string row_reason(const std::vector<std::string>& v, const std::vector<Column>& columns, bool header, NamesListRow& row)
{
    if (v.size() > columns.size())
        return header ? "the row has " + std::to_string(v.size()) + " fields, but the header lists "
                            + std::to_string(columns.size()) + " columns; put quotes around a name that has commas"
                      : "the row has " + std::to_string(v.size())
                            + " fields, at most 4 (address,name,size,kind); put quotes around a name that has commas";
    std::array<std::string_view, column_names.size()> field{};
    for (std::size_t i = 0; i < v.size(); ++i)
        if (columns[i] != Column::Ignored) field[static_cast<std::size_t>(columns[i])] = v[i];
    const auto address = field[0], name = field[1], size_text = field[2], kind_text = field[3];
    if (address.empty()) return "the row has no address";
    std::string_view digits = address;
    const bool prefixed = digits.starts_with("0x") || digits.starts_with("0X");
    if (prefixed) digits.remove_prefix(2);
    if (digits.starts_with("+") || digits.starts_with("-")) return "the address " + excerpt(address) + " is not a hex number";
    switch (read_number(digits, 16, row.address)) {
    case Number::Bad: return "the address " + excerpt(address) + " is not a hex number";
    case Number::Large: return "the address " + excerpt(address) + " is too large";
    case Number::Ok: break;
    }
    if (std::uint64_t decimal = 0; !prefixed && read_number(digits, 10, decimal) == Number::Ok) row.decimal = decimal;
    if (name.empty()) return "the row has no name";
    if (name.find('\r') != std::string::npos) return "the name contains a line break";
    if (!valid_utf8(name)) return "the name is not valid UTF-8 text";
    row.name = std::string(name);
    if (std::ranges::find(columns, Column::Current) != columns.end()) row.current = std::string(field[4]);
    if (!field[5].empty()) {
        if (field[5] != "0" && field[5] != "1") return "ticked must be 0 or 1";
        row.ticked = field[5] == "1";
    }
    row.object_path = field[6]; row.object_size = field[7]; row.object_time = field[8];
    if (!field[9].empty()) {
        if (field[9] != "0" && field[9] != "1") return "selectable must be 0 or 1";
        row.selectable = field[9] == "1";
    }
    row.reason = field[10];
    if (!field[11].empty()) {
        const auto objects = nlohmann::json::parse(field[11], nullptr, false);
        if (!objects.is_array()) return "objects must list the compared files; export the name proposals again";
        for (const auto& object : objects) {
            if (!object.is_object() || !object.contains("path") || !object["path"].is_string()
                || !object.contains("size") || !object["size"].is_string() || !object.contains("time") || !object["time"].is_string())
                return "objects must retain each file's path, size and time; export the name proposals again";
            row.objects.push_back({object["path"].get<std::string>(),object["size"].get<std::string>(),object["time"].get<std::string>()});
        }
    }
    for (std::size_t axis = 0; axis < row.grade_values.size(); ++axis) {
        const auto value = field[static_cast<std::size_t>(Column::IdentityGrade) + 2 * axis];
        const auto basis = field[static_cast<std::size_t>(Column::IdentityBasis) + 2 * axis];
        if (value.empty() && basis.empty()) continue;
        if (value == "clear" ? !basis.empty() :
            (value != "attested" && value != "inferred") || basis.empty())
            return "Use attested or inferred with a grade basis, or clear with an empty basis";
        if (basis.size() > 1024) return "A grade basis is limited to 1024 UTF-8 bytes";
        try { validate_metadata_text(basis); }
        catch (const ValidationError&) { return "A grade basis must be single-line UTF-8 text"; }
        row.grade_values[axis] = value;
        row.grade_bases[axis] = basis;
    }
    if (auto size = field[static_cast<std::size_t>(Column::ExtentSize)]; !size.empty()) {
        const auto base = size.starts_with("0x") || size.starts_with("0X") ? 16 : 10;
        if (base == 16) size.remove_prefix(2);
        std::uint64_t value = 0;
        if (read_number(size, base, value) != Number::Ok || !value) return "extent_size must be a positive number";
        if (row.grade_values[1].empty() || row.grade_values[1] == "clear")
            return "extent_size requires an extent grade";
        row.extent_size = value;
    }
    if (!size_text.empty()) {
        std::string_view size = size_text;
        const int base = size.starts_with("0x") || size.starts_with("0X") ? 16 : 10;
        if (base == 16) size.remove_prefix(2);
        std::uint64_t value = 0;
        if (size.starts_with("+") || size.starts_with("-")) return "the size " + excerpt(size_text) + " is not a number";
        switch (read_number(size, base, value)) {
        case Number::Bad:
            if (const auto word = lower(size_text); word == "function" || word == "data")
                return "the size " + excerpt(size_text)
                    + " is not a number; leave the size empty (address,name,,kind) or add a header row with the column names";
            return "the size " + excerpt(size_text) + " is not a number";
        case Number::Large: return "the size " + excerpt(size_text) + " is too large";
        case Number::Ok: break;
        }
        if (value == 0) return "the size must be more than 0";
        row.size = value;
    }
    if (!kind_text.empty()) {
        const auto kind = lower(kind_text);
        if (kind == "function") row.kind = SymbolKind::Function;
        else if (kind == "data") row.kind = SymbolKind::Data;
        else return "the kind " + excerpt(kind_text) + " is not function or data";
    }
    if (const auto text = field[static_cast<std::size_t>(Column::Binding)]; !text.empty()) {
        const auto binding = lower(text);
        if (binding == "external") row.binding = SymbolBinding::External;
        else if (binding == "local") row.binding = SymbolBinding::Local;
        else return "the binding " + excerpt(text) + " is not external or local";
    }
    row.second_name_of = field[static_cast<std::size_t>(Column::SecondNameOf)];
    if (!row.second_name_of.empty() && row.binding == SymbolBinding::Local) return "a second name is always external";
    return {};
}

// "line 4", "lines 2 and 7", "lines 2, 3, 4, 5, 6 and 20 more": at most five lines, then how many more.
std::string lines_text(const std::vector<std::size_t>& lines, std::size_t total)
{
    std::string out = total == 1 ? "line " : "lines ";
    const auto shown = std::min<std::size_t>({lines.size(), total, 5});
    for (std::size_t i = 0; i < shown; ++i) {
        if (i) out += i + 1 == shown && shown == total ? " and " : ", ";
        out += std::to_string(lines[i]);
    }
    if (shown < total) out += " and " + std::to_string(total - shown) + " more";
    return out;
}

std::string kind_name(SymbolKind kind) { return kind == SymbolKind::Function ? "function" : "data"; }

bool executable(const ImageSection& section) { return (section.characteristics & 0x20000020u) != 0; }

// Rows whose sized extent may hold a later address: [start, end) by start, with the largest end so far.
struct Extents {
    struct Item { std::uint64_t start, end; std::size_t index; bool lead = false; };
    std::vector<Item> items;
    std::vector<std::size_t> widest; // position in items with the largest end among items[0..i]
    void seal()
    {
        std::ranges::sort(items, {}, &Item::start);
        widest.resize(items.size());
        for (std::size_t i = 0; i < items.size(); ++i)
            widest[i] = i && items[widest[i - 1]].end >= items[i].end ? widest[i - 1] : i;
    }
    // An item that starts before address and ends after it. One with a lead can also start at address: that is no name of it.
    const Item* around(std::uint64_t address) const
    {
        const auto after = std::ranges::lower_bound(items, address, {}, &Item::start);
        if (after != items.end() && after->start == address && after->lead) return &*after;
        if (after == items.begin()) return nullptr;
        const auto& best = items[widest[static_cast<std::size_t>(after - items.begin()) - 1]];
        return best.end > address ? &best : nullptr;
    }
};

std::unordered_set<std::string> record_ids(const Project& project)
{
    std::unordered_set<std::string> ids{project.id, project.image.id};
    const auto add = [&](const auto& records) { for (const auto& record : records) ids.insert(record.id); };
    add(project.sections); add(project.modules); add(project.contributions); add(project.symbols);
    add(project.references); add(project.types); add(project.fold_groups); add(project.fold_members);
    add(project.comparison_units); add(project.fold_emissions); add(project.fold_choices);
    for (const auto& table : project.extra_tables)
        for (const auto& row : table.rows) if (!row.empty()) ids.insert(row[0]);
    return ids;
}

std::uint32_t read32(std::span<const std::byte> bytes, std::size_t at)
{
    return std::to_integer<std::uint32_t>(bytes[at]) | std::to_integer<std::uint32_t>(bytes[at + 1]) << 8
        | std::to_integer<std::uint32_t>(bytes[at + 2]) << 16 | std::to_integer<std::uint32_t>(bytes[at + 3]) << 24;
}

// The RVAs in the export address table. The count is bounded by the bytes the file holds.
std::vector<std::uint32_t> exported_rvas(const PeImage& image)
{
    std::vector<std::uint32_t> out;
    const auto directory = image.directory(ImageDirectory::Export);
    if (!directory.rva || directory.size < 40) return out;
    const auto bytes = image.bytes();
    const auto header = image.file_offset(Rva{directory.rva}, 40);
    if (!header) return out;
    const auto count = read32(bytes, *header + 20), table = read32(bytes, *header + 28);
    const auto at = count ? image.file_offset(Rva{table}, std::uint64_t{count} * 4) : std::nullopt;
    if (!at) return out;
    out.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) out.push_back(read32(bytes, *at + 4 * std::size_t{i}));
    return out;
}

// The rows of an executable that Watcom's linker wrote with debug information, one per symbol.
NamesListFile executable_names(std::string_view text, const NamesListLimits& limits, const NativeTaskControl* control)
{
    const auto bytes = std::as_bytes(std::span(text));
    // A DOS file has no PE header, or another header at the same place.
    const auto header = text.size() < 64 ? text.size() : std::size_t{read32(bytes, 60)};
    if (header >= text.size() || !text.substr(header).starts_with(std::string_view("PE\0\0", 4)))
        throw ValidationError("DOS and 16-bit executables are not supported. Choose a 32-bit Windows executable or a CSV names list.");
    if (!watcom::has_debug_info(bytes))
        throw ValidationError("This executable has no Watcom debug information to read names from. Choose a CSV names list.");
    const auto info = watcom::read_debug_info(bytes, limits.rows, control);
    const auto image = parse_pe({bytes.begin(), bytes.end()});
    NamesListFile file;
    file.sha256 = file.image_sha256 = image.sha256();
    file.lines = info.symbols.size();
    // The linker's segments are the sections in order. The uninitialized data of a segment gets a section of its
    // own, .bss, at the same distance from the segment's start.
    struct Segment { std::uint32_t start; std::uint64_t end; };
    std::vector<Segment> segments;
    for (const auto& section : image.sections()) {
        const auto end = std::uint64_t{section.rva} + std::max(section.raw_size, section.virtual_size);
        if (section.name == ".bss" && !segments.empty()) segments.back().end = end;
        else segments.push_back({section.rva, end});
    }
    const auto executable = [&](std::uint64_t rva) {
        return std::ranges::any_of(image.sections(), [&](const ImageSection& s) {
            return s.characteristics & 0x20000000 && rva >= s.rva && rva - s.rva < std::max(s.raw_size, s.virtual_size);
        });
    };
    for (std::size_t i = 0; i < info.symbols.size(); ++i) {
        if (!(i & 4095)) detail::task_checkpoint(control);
        const auto& symbol = info.symbols[i];
        const auto reject = [&](std::string reason) { file.rejected.push_back({i + 1, std::move(reason)}); };
        const auto flat = info.flat && !segments.empty() ? std::uint64_t{segments.front().start} + symbol.offset : 0;
        const auto segment = info.flat ? std::ranges::find_if(segments, [&](const Segment& s) { return flat >= s.start && flat < s.end; })
            : symbol.segment && symbol.segment <= segments.size() ? segments.begin() + (symbol.segment - 1) : segments.end();
        const auto known = segment != segments.end();
        const auto rva = info.flat ? flat : known ? std::uint64_t{segment->start} + symbol.offset : 0;
        if (symbol.name.empty()) reject("the symbol has no name");
        else if (!valid_utf8(symbol.name) || std::ranges::any_of(symbol.name, [](unsigned char c) { return c < 32 || c == 127; }))
            reject("the name is not printable text");
        else if (!known || rva >= segment->end)
            reject(excerpt(symbol.name) + " is in no section: " + (info.flat ? std::string() : "segment " + std::to_string(symbol.segment) + ", ")
                   + "offset " + hex(symbol.offset));
        else {
            NamesListRow row;
            row.line = i + 1;
            row.address = image.image_base() + rva;
            row.name = symbol.name;
            if (symbol.is_static) row.binding = SymbolBinding::Local;
            if (symbol.code) row.kind = SymbolKind::Function;
            // The linker marks its import jumps as data, so in code the section decides.
            else if (symbol.data && !executable(rva)) row.kind = SymbolKind::Data;
            file.rows.push_back(std::move(row));
        }
    }
    if (file.rows.empty()) throw ValidationError("The Watcom debug information of this executable gives no name with an address.");
    return file;
}

} // namespace

std::string_view names_list_outcome_name(NamesListOutcome outcome) noexcept
{
    switch (outcome) {
    case NamesListOutcome::Add: return "add";
    case NamesListOutcome::Rename: return "rename";
    case NamesListOutcome::Unchanged: return "unchanged";
    case NamesListOutcome::AddSize: return "add_size";
    case NamesListOutcome::Skip: return "skip";
    case NamesListOutcome::Grade: return "grade";
    case NamesListOutcome::SetBinding: return "set_binding";
    }
    return "skip";
}

NamesListFile parse_names_list(std::string_view bytes, NamesListLimits limits, const NativeTaskControl* control)
{
    if (bytes.size() > limits.input_bytes)
        throw ValidationError("The names list is larger than " + std::to_string(limits.input_bytes) + " bytes");
    if (bytes.starts_with("MZ") && bytes.find('\0') != std::string_view::npos) return executable_names(bytes, limits, control);
    // A file that is not UTF-8 text with LF or CRLF line ends reads as one bad row per line, or as one long line.
    if (bytes.starts_with("\xff\xfe") || bytes.starts_with("\xfe\xff"))
        throw ValidationError("The names list is UTF-16 text. Save it as UTF-8 text, with commas between the fields.");
    if (bytes.find('\0') != std::string_view::npos)
        throw ValidationError("The names list contains NUL bytes. It may be UTF-16 text or another file type. Save it as "
                              "UTF-8 text with commas between the fields.");
    if (const auto cr = bytes.find('\r'); cr != std::string_view::npos && cr + 1 < bytes.size()
        && bytes.find('\n') == std::string_view::npos)
        throw ValidationError("The names list ends its lines with CR alone, as old Mac files do. Save it with LF or CRLF "
                              "line ends.");
    NamesListFile file;
    file.sha256 = sha256(bytes);
    if (bytes.starts_with("\xef\xbb\xbf")) bytes.remove_prefix(3);
    std::vector<Column> columns{Column::Address, Column::Name, Column::Size, Column::Kind};
    std::string_view first_rejected;
    bool first = true;
    std::size_t line = 0;
    for (std::size_t at = 0; at < bytes.size();) {
        const auto end = bytes.find('\n', at);
        auto text = bytes.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at);
        at = end == std::string_view::npos ? bytes.size() : end + 1;
        ++line;
        if (text.ends_with('\r')) text.remove_suffix(1);
        const auto content = trim(text);
        constexpr std::string_view object_guard="# name-proposals-object ",folder_guard="# name-proposals-folder ";
        const auto bad_guard=[] {throw ValidationError("The name proposals have unreadable comparison guards. Export name proposals again before applying names.");};
        if(content.starts_with(object_guard)) {
            const auto object=nlohmann::json::parse(content.substr(object_guard.size()),nullptr,false);
            if(!object.is_object() || !object.contains("path") || !object["path"].is_string() || !object.contains("size")
                || !object["size"].is_string() || !object.contains("time") || !object["time"].is_string())bad_guard();
            file.comparison_objects.push_back({object["path"].get<std::string>(),object["size"].get<std::string>(),object["time"].get<std::string>()});continue;
        }
        if(content.starts_with(folder_guard)) {
            const auto folder=nlohmann::json::parse(content.substr(folder_guard.size()),nullptr,false);
            if(!folder.is_string() || !file.comparison_root.empty())bad_guard();
            file.comparison_root=folder.get<std::string>();continue;
        }
        if (content.empty() || content.starts_with('#')) continue;
        if (file.rows.size() + file.rejected.size() >= limits.rows)
            throw ValidationError("The names list has more than " + std::to_string(limits.rows) + " rows");
        auto fields = split(text);
        if (first && fields.error.empty() && header_row(fields.values)) {
            columns = header_columns(fields.values, line, file);
            file.header = true;
            first = false;
            continue;
        }
        first = false;
        const auto field=[&](Column wanted)->std::string_view {
            for(std::size_t n=0;n<columns.size() && n<fields.values.size();++n)if(columns[n]==wanted)return fields.values[n];
            return {};
        };
        const auto record=lower(field(Column::ProposalRecord));
        if(std::ranges::find(columns,Column::ProposalRecord)!=columns.end() && record.empty())
            throw ValidationError("A name proposals row has no record kind. Export name proposals again before applying names.");
        if(fields.error.empty() && (record=="comparison-object" || record=="comparison-folder")) {
            const auto path=field(Column::Object);
            if(path.empty())throw ValidationError("The name proposals have a comparison guard without an object path. Export name proposals again before applying names.");
            if(record=="comparison-object") {
                if(field(Column::ObjectSize).empty() || field(Column::ObjectTime).empty())
                    throw ValidationError("The name proposals have an incomplete object stamp. Export name proposals again before applying names.");
                file.comparison_objects.push_back({std::string(path),std::string(field(Column::ObjectSize)),std::string(field(Column::ObjectTime))});
            } else {
                if(!file.comparison_root.empty())throw ValidationError("The name proposals have two comparison folders. Export name proposals again before applying names.");
                file.comparison_root=path;
            }
            continue;
        }
        const bool name_record=record=="name" || record==name_record_with_binding;
        if(!record.empty() && !name_record)throw ValidationError("The names list has an unknown proposal record. Export name proposals again before applying names.");
        if(name_record) {
            const auto guard=field(Column::MappingGuard);
            if(guard.size()!=64 || !std::ranges::all_of(guard,[](char c){return (c>='0' && c<='9') || (c>='a' && c<='f');}))
                throw ValidationError("The name proposals have no readable mapping guard. Export name proposals again before applying names.");
            if(!file.comparison_mapping_guard.empty() && file.comparison_mapping_guard!=guard)
                throw ValidationError("The name proposals come from different versions of the mapping. Export one names list for the current mapping.");
            file.comparison_mapping_guard=guard;
        }
        NamesListRow row;
        row.line = line;
        auto reason = fields.error.empty() ? row_reason(fields.values, columns, file.header, row) : std::move(fields.error);
        if (!reason.empty()) {
            if (file.rejected.empty()) first_rejected = content;
            file.rejected.push_back({line, std::move(reason)});
            continue;
        }
        file.rows.push_back(std::move(row));
    }
    if (file.rows.empty() && !file.rejected.empty()) {
        const auto& r = file.rejected.front();
        const auto where = "line " + std::to_string(r.line);
        const bool commas = first_rejected.find(',') != std::string_view::npos;
        if (!commas && first_rejected.find(';') != std::string_view::npos)
            throw ValidationError("No row of the names list could be read: " + where
                                  + " has semicolons between the fields. Separate the fields with commas: address,name,size,kind.");
        if (!commas && first_rejected.find('\t') != std::string_view::npos)
            throw ValidationError("No row of the names list could be read: " + where
                                  + " has tabs between the fields. Separate the fields with commas: address,name,size,kind.");
        throw ValidationError("No row of the names list could be read. On " + where + ", " + r.reason + ".");
    }
    file.lines = line;
    return file;
}

namespace {
ProjectSymbol added_symbol(const NamesListPlan& plan, const NamesListEntry& entry)
{
    ProjectSymbol symbol;
    symbol.id = entry.symbol;
    symbol.name = entry.name;
    symbol.rva = Rva{static_cast<std::uint32_t>(*entry.address - plan.image_base)};
    symbol.binding = entry.binding.value_or(SymbolBinding::External);
    symbol.kind = *entry.kind;
    if (symbol.kind == SymbolKind::Data) symbol.size = entry.size;
    symbol.provenance = plan.source_id + ":" + std::to_string(entry.line);
    return symbol;
}
enum class RenameMode { Skip, Ticked, Review };
std::string_view binding_name(SymbolBinding binding) { return binding == SymbolBinding::Local ? "local" : "external"; }

NamesListPlan plan_names_list_impl(const Project& mapping, const PeImage& image, const NamesListFile& file,
                                   std::string label, const NativeTaskControl* control, RenameMode rename_mode)
{
    if (mapping.image.sha256 != image.sha256())
        throw ValidationError("The names list needs the original this mapping was made from");
    if (!file.image_sha256.empty() && file.image_sha256 != image.sha256())
        throw ValidationError("The debug information is in another executable than the original, so its addresses are for that one");
    NamesListPlan plan;
    plan.replacement_review = rename_mode == RenameMode::Review;
    plan.label = std::move(label);
    plan.file_sha256 = file.sha256;
    plan.image_sha256 = image.sha256();
    plan.image_base = image.image_base();
    plan.image_size = image.image_size();
    plan.lines = file.lines;
    plan.source_id = derived_id(image.sha256(), "source", "names-list:" + file.sha256);

    // Every row and rejected line, by line. Rows keep their position so later steps can find them.
    plan.entries.reserve(file.rows.size() + file.rejected.size());
    for (const auto& r : file.rejected) {
        NamesListEntry entry;
        entry.line = r.line;
        entry.reason = r.reason;
        plan.entries.push_back(std::move(entry));
    }
    const auto base = std::uint64_t{image.image_base()}, end = base + image.image_size();
    std::unordered_map<std::size_t, std::uint64_t> decimal; // by line: a decimal reading that lies in the image
    std::unordered_map<std::size_t, const NamesListRow*> source_rows;
    for (const auto& row : file.rows) {
        source_rows.emplace(row.line, &row);
        NamesListEntry entry;
        entry.line = row.line;
        entry.address = row.address;
        entry.name = row.name;
        entry.kind = row.kind;
        entry.size = row.size;
        entry.binding = row.binding;
        entry.second_name_of = row.second_name_of;
        entry.outcome = NamesListOutcome::Add;
        plan.entries.push_back(std::move(entry));
        if (row.decimal && *row.decimal >= base && *row.decimal < end) decimal.emplace(row.line, *row.decimal);
    }
    std::ranges::stable_sort(plan.entries, {}, &NamesListEntry::line);
    if (const auto count = file.ignored_column_count) {
        std::string names;
        const auto shown = file.ignored_columns.size();
        for (std::size_t i = 0; i < shown; ++i) {
            if (i) names += i + 1 == shown && shown == count ? " and " : ", ";
            names += file.ignored_columns[i];
        }
        if (shown < count) names += " and " + std::to_string(count - shown) + " more";
        plan.warnings.push_back("The header lists " + std::to_string(count)
                                + (count == 1 ? " column that is not read, so it is ignored: " : " columns that are not read, so they are ignored: ")
                                + names + ". The columns read are address, name, size and kind.");
    }

    // The review needs the real geometry of occupied addresses before considering CSV sizes.
    std::unordered_map<std::uint32_t, std::vector<const ProjectSymbol*>> at;
    std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> named;
    Extents mapped, listed;
    for (std::size_t i = 0; i < mapping.symbols.size(); ++i) {
        const auto& symbol = mapping.symbols[i];
        if ((i & 4095) == 0) detail::task_checkpoint(control);
        named[symbol.name].push_back(&symbol);
        if (!symbol.rva) continue;
        at[symbol.rva->value].push_back(&symbol);
        if (symbol.extent_size() > 1 || symbol.lead)
            mapped.items.push_back({symbol.extent_start().value, symbol.extent_end(), i, symbol.lead != 0});
    }

    std::unordered_map<std::uint32_t, std::unordered_set<std::string_view>> ambiguous_names;
    if (plan.replacement_review)
        for (const auto& [rva, symbols] : at)
            if (symbols.size() > 1) {
                auto& names = ambiguous_names[rva];
                for (const auto* symbol : symbols) names.insert(symbol->name);
            }

    // Each row against the original: inside the image, inside a section, a function in code. A row that
    // does not fit is skipped; tool exports often hold a few, such as a header label or an extern segment.
    std::vector<std::uint32_t> rvas(plan.entries.size());
    std::vector<bool> placed(plan.entries.size()), explicit_kind(plan.entries.size()), replacement_address(plan.entries.size());
    const auto skip = [](NamesListEntry& entry, std::string reason) {
        entry.outcome = NamesListOutcome::Skip;
        entry.reason = std::move(reason);
    };
    const auto decimal_hint = [&](const NamesListEntry& entry) {
        const auto found = decimal.find(entry.line);
        return found == decimal.end() ? std::string()
                                      : "; " + std::to_string(found->second) + " may be a decimal number (" + hex(found->second) + ")";
    };
    const auto native_path=[](const std::string& path){return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()),path.size()));};
    const auto path_key=[](const std::filesystem::path& path){
        const auto u8=std::filesystem::absolute(path).lexically_normal().generic_u8string();
        std::string key(reinterpret_cast<const char*>(u8.data()),u8.size());
#ifdef _WIN32
        for(auto& c:key)if(c>='A' && c<='Z')c+=('a'-'A');
#endif
        return key;
    };
    const auto stamp_key=[](const NamesListObjectStamp& object){return object.path+'\0'+object.size+'\0'+object.time;};
    std::unordered_set<std::string> checked_objects,compared_paths;
    std::string comparison_issue;
    std::string mapping_guard;
    if (!file.comparison_mapping_guard.empty()) {
        mapping_guard = detail::names_mapping_guard(detail::ProjectReadAccess::borrow(mapping));
        if (file.comparison_mapping_guard != mapping_guard)
            comparison_issue = "the mapping changed after the name proposals were made. Export name proposals again for this mapping.";
    }
    for(const auto& object:file.comparison_objects) {
        if(!comparison_issue.empty())break;
        detail::task_checkpoint(control);std::error_code error;const auto path=native_path(object.path);
        compared_paths.insert(path_key(path));
        if(checked_objects.contains(stamp_key(object)))continue;
        const auto size=std::filesystem::file_size(path,error);const auto time=std::filesystem::last_write_time(path,error);
        if(error || object.size!=std::to_string(size) || object.time!=std::to_string(time.time_since_epoch().count())) {
            comparison_issue=object.path+" changed or moved. Compare every object at its current path and export name proposals again.";break;
        }
        checked_objects.insert(stamp_key(object));
    }
    if(comparison_issue.empty() && !file.comparison_root.empty()) {
        std::error_code error;
        for(std::filesystem::recursive_directory_iterator it(native_path(file.comparison_root),error),iterator_end;!error && it!=iterator_end;it.increment(error)) {
            detail::task_checkpoint(control);
            if(!it->is_regular_file(error))continue;
            const auto extension=lower(it->path().extension().string());
            if(extension!=".obj" && extension!=".lib" && extension!=".a")continue;
            if(compared_paths.contains(path_key(it->path())))continue;
            const auto name=it->path().generic_u8string();
            comparison_issue=std::string(reinterpret_cast<const char*>(name.data()),name.size())+" was added after the comparison. Compare every object and export name proposals again.";break;
        }
        if(error)comparison_issue=file.comparison_root+" has no readable object list. Restore access to that folder and export name proposals again.";
    }
    // Name proposals leave every replacement unticked. A review has its own choice for each, so it shows them all the
    // same, unless another row wants the address or the name.
    std::unordered_map<std::uint64_t, std::size_t> address_rows;
    std::unordered_map<std::string_view, std::size_t> name_rows;
    if (plan.replacement_review)
        for (const auto& row : file.rows) {
            ++address_rows[row.address];
            ++name_rows[row.name];
        }
    const auto reviewable = [&](const NamesListRow& row) {
        return plan.replacement_review && !file.comparison_mapping_guard.empty() && row.second_name_of.empty() && row.current && !row.current->empty() && *row.current != row.name
            && address_rows[row.address] == 1 && name_rows[row.name] == 1;
    };
    std::size_t function_rows = 0, outside = 0, both = 0;
    std::vector<std::string> both_shown;
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        if ((i & 4095) == 0) detail::task_checkpoint(control);
        auto& entry = plan.entries[i];
        if (entry.outcome != NamesListOutcome::Add) continue;
        const auto& source = *source_rows.at(entry.line);
        if (!source.selectable) {
            skip(entry, source.reason.empty() ? entry.name + " cannot be applied from this list. Export the name proposals again." : source.reason); continue;
        }
        if (!source.ticked && !reviewable(source)) { skip(entry, "Not ticked."); continue; }
        if(!comparison_issue.empty()){skip(entry,"For "+entry.name+", "+comparison_issue);continue;}
        bool stale = false;
        for (const auto& object : source.objects) {
            if(checked_objects.contains(stamp_key(object)))continue;
            std::error_code error;
            const auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(object.path.data()),object.path.size()));
            const auto size = std::filesystem::file_size(path, error);
            const auto time = std::filesystem::last_write_time(path, error);
            if (error || object.size != std::to_string(size) || object.time != std::to_string(time.time_since_epoch().count())) {
                skip(entry, "For " + entry.name + ", " + object.path + " changed or moved. Compare that object at its current path and export the name proposals again.");
                stale = true; break;
            }
            checked_objects.insert(stamp_key(object));
        }
        if (stale) continue;
        if (!source.object_path.empty() && source.objects.empty()) {
            std::error_code error;
            const auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(source.object_path.data()), source.object_path.size()));
            const auto size = std::filesystem::file_size(path, error);
            const auto time = std::filesystem::last_write_time(path, error);
            if (error || source.object_size != std::to_string(size) || source.object_time != std::to_string(time.time_since_epoch().count())) {
                skip(entry, "For "+entry.name+", "+source.object_path+" changed or moved. Compare that object at its current path and export the name proposals again."); continue;
            }
        }
        explicit_kind[i] = entry.kind.has_value();
        if (plan.replacement_review) {
            try { validate_metadata_text(entry.name); }
            catch (const ValidationError& error) {
                skip(entry, "The CSV name cannot be stored in the mapping: " + std::string(error.what()) + ".");
                continue;
            }
        }
        const auto address = *entry.address;
        if (address < base) {
            ++outside;
            skip(entry, hex(address) + " is below the image base " + hex(base) + decimal_hint(entry));
            continue;
        }
        if (address >= end) {
            ++outside;
            skip(entry, "the address is past the end of the original, which ends at " + hex(end - 1) + decimal_hint(entry));
            continue;
        }
        // Both readings are in the original, so the list may be decimal without any row failing. Hex stays.
        if (const auto found = decimal.find(entry.line); found != decimal.end() && found->second != address
            && ++both <= 5)
            both_shown.push_back("line " + std::to_string(entry.line) + " reads " + hex(address).substr(2) + " as "
                                 + hex(address) + ", not " + hex(found->second));
        const auto rva = static_cast<std::uint32_t>(address - base);
        rvas[i] = rva;
        const auto section = std::ranges::find_if(image.sections(), [&](const ImageSection& s) {
            return rva >= s.rva && std::uint64_t{rva} < std::uint64_t{s.rva} + loaded_section_size(s);
        });
        if (section == image.sections().end()) {
            skip(entry, "the address is in no section of the original");
            continue;
        }
        placed[i] = true;
        const bool code = executable(*section);
        const ProjectSymbol* existing = nullptr;
        if (plan.replacement_review && entry.second_name_of.empty()) {
            const auto found = at.find(rva);
            if (found != at.end()) {
                const bool unique = found->second.size() == 1;
                const bool same_name = unique ? found->second.front()->name == entry.name
                                              : ambiguous_names.at(rva).contains(entry.name);
                if (!same_name) {
                    replacement_address[i] = true;
                    if (unique) existing = found->second.front();
                    entry.size = existing ? existing->size : std::nullopt;
                }
            }
        }
        if (!entry.kind) entry.kind = existing ? existing->kind : code ? SymbolKind::Function : SymbolKind::Data;
        if (*entry.kind == SymbolKind::Function && !code) {
            skip(entry, "the row says function, but " + section->name + " is not an executable section");
            continue;
        }
        const auto section_end = std::uint64_t{section->rva} + loaded_section_size(*section);
        if (*entry.kind == SymbolKind::Function) {
            ++function_rows;
            if (entry.size && !replacement_address[i]) { ++plan.counts.function_sizes_ignored; entry.size.reset(); }
        } else if (!replacement_address[i] && entry.size && *entry.size > section_end - rva) {
            skip(entry, "the size " + hex(*entry.size) + " runs past the end of " + section->name);
        }
    }
    if (outside)
        plan.warnings.push_back(std::to_string(outside) + (outside == 1 ? " row is" : " rows are")
                                + " outside the original. Addresses are virtual addresses in hex: add the image base "
                                + hex(base) + " to an RVA, and write a decimal number in hex.");
    if (both) {
        std::string shown;
        for (const auto& text : both_shown) shown += (shown.empty() ? "" : "; ") + text;
        if (both > both_shown.size()) shown += "; and " + std::to_string(both - both_shown.size()) + " more";
        plan.warnings.push_back(std::to_string(both)
                                + (both == 1 ? " row has an address that is also in the original when read as a decimal number"
                                             : " rows have addresses that are also in the original when read as decimal numbers")
                                + ". Addresses are read as hex: " + shown
                                + ". If the list contains decimal numbers, write them in hex.");
    }

    // A list for another executable names addresses that nothing calls, stores or exports. One pass over the image.
    if (function_rows >= 20) {
        const auto wanted_row = [&](std::size_t i) {
            return plan.entries[i].outcome == NamesListOutcome::Add && plan.entries[i].kind == SymbolKind::Function;
        };
        std::unordered_set<std::uint32_t> wanted, found;
        for (std::size_t i = 0; i < plan.entries.size(); ++i) if (wanted_row(i)) wanted.insert(rvas[i]);
        const auto note = [&](std::uint32_t rva) { if (wanted.contains(rva)) found.insert(rva); };
        note(image.entry_point().value);
        for (const auto rva : exported_rvas(image)) note(rva);
        const auto bytes = image.bytes();
        for (const auto& section : image.sections()) {
            detail::task_checkpoint(control);
            if (section.raw_offset >= bytes.size()) continue;
            const auto length = std::min<std::uint64_t>({section.raw_size, loaded_section_size(section),
                                                         bytes.size() - section.raw_offset});
            const auto data = bytes.subspan(section.raw_offset, static_cast<std::size_t>(length));
            const bool code = executable(section);
            for (std::size_t at = 0; at + 4 <= data.size(); ++at) {
                // In code: a call or jump, and an address as an immediate operand (push offset f) at any offset.
                if (code && at + 5 <= data.size() && (data[at] == std::byte{0xe8} || data[at] == std::byte{0xe9}))
                    note(static_cast<std::uint32_t>(section.rva + at + 5 + read32(data, at + 1)));
                if (code || ((section.rva + at) & 3) == 0) {
                    const auto value = read32(data, at);
                    if (value >= base && value < end) note(static_cast<std::uint32_t>(value - base));
                }
            }
        }
        std::size_t called = 0, missing = 0;
        std::vector<std::size_t> missing_lines;
        for (std::size_t i = 0; i < plan.entries.size(); ++i) {
            if (!wanted_row(i)) continue;
            if (found.contains(rvas[i])) { ++called; continue; }
            if (++missing <= 5) missing_lines.push_back(plan.entries[i].line);
        }
        const auto share = "only " + std::to_string(called) + " of " + std::to_string(function_rows)
            + " function addresses (" + std::to_string(called * 100 / function_rows)
            + "%) are called, stored or exported anywhere in the original. Not found: " + lines_text(missing_lines, missing) + ".";
        if (called * 5 < function_rows) {
            plan.needs_confirmation = true;
            plan.warnings.insert(plan.warnings.begin(), "The names list may be for another executable: " + share);
        } else if (called * 2 < function_rows) {
            plan.warnings.insert(plan.warnings.begin(), "Check that the names list is for this executable: " + share);
        }
    }

    // Rows that are the same in every field are one row: the first is read. Rows that collide inside the list,
    // one address twice or one name at two addresses, are all skipped.
    std::vector<bool> grouped(plan.entries.size());
    {
        std::unordered_map<std::string, std::size_t> first_row;
        for (std::size_t i = 0; i < plan.entries.size(); ++i) {
            auto& entry = plan.entries[i];
            if (!placed[i]) continue;
            grouped[i] = true;
            if (entry.outcome != NamesListOutcome::Add) continue;
            auto key = hex(rvas[i]) + (*entry.kind == SymbolKind::Function ? "\tf\t" : "\td\t")
                + (entry.size ? hex(*entry.size) : std::string("-")) + '\t'
                + (entry.binding ? std::string(binding_name(*entry.binding)) : std::string("-")) + '\t'
                + std::to_string(entry.second_name_of.size()) + ':' + entry.second_name_of + '\t';
            if (plan.replacement_review) {
                if (replacement_address[i]) {
                    const auto& expected = source_rows.at(entry.line)->current;
                    key += expected ? "r" + std::to_string(expected->size()) + ':' + *expected + '\t' : "r-\t";
                } else {
                    key += "n\t";
                }
            }
            key += entry.name;
            const auto [it, fresh] = first_row.try_emplace(std::move(key), i);
            if (fresh) continue;
            grouped[i] = false;
            skip(entry, "the same row as line " + std::to_string(plan.entries[it->second].line) + "; it is read once");
        }
    }
    std::unordered_map<std::uint32_t, std::vector<std::size_t>> by_address;
    std::unordered_map<std::string_view, std::vector<std::size_t>> by_name;
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        if (!grouped[i]) continue;
        if (plan.entries[i].second_name_of.empty()) by_address[rvas[i]].push_back(i);
        by_name[plan.entries[i].name].push_back(i);
    }
    // The other lines of a group, at most five and a count, so a group of any size costs its size.
    const auto others = [&](const std::vector<std::size_t>& group, std::size_t self) {
        std::vector<std::size_t> lines;
        for (std::size_t k = 0; k < group.size() && lines.size() < 5; ++k)
            if (group[k] != self) lines.push_back(plan.entries[group[k]].line);
        return lines_text(lines, group.size() - 1);
    };
    for (const auto& [rva, group] : by_address) {
        if (group.size() < 2) continue;
        for (const auto index : group)
            skip(plan.entries[index], "the same address is also on " + others(group, index) + "; "
                                          + (group.size() == 2 ? "neither row is added" : "none of these rows is added"));
    }
    // Every object can have a static initializer, but only one.
    const auto own_initializers = [&](std::string_view name, const std::vector<std::size_t>& group) {
        if (!detail::static_initializer_name(name)) return false;
        std::set<std::string_view> objects;
        return std::ranges::all_of(group, [&](std::size_t index) {
            const auto& entry = plan.entries[index];
            const auto& stamps = source_rows.at(entry.line)->objects;
            return entry.binding == SymbolBinding::Local && !stamps.empty() && objects.insert(stamps.front().path).second;
        });
    };
    for (const auto& [name, group] : by_name) {
        if (group.size() < 2 || own_initializers(name, group)) continue;
        std::unordered_set<std::uint32_t> addresses;
        for (const auto index : group) addresses.insert(rvas[index]);
        if (addresses.size() < 2) continue;
        for (const auto index : group) {
            if (const auto shared = by_address.find(rvas[index]); shared != by_address.end() && shared->second.size() > 1
                && plan.entries[index].second_name_of.empty()) continue;
            skip(plan.entries[index], "the same name is also on " + others(group, index) + " at another address; "
                                          + (group.size() == 2 ? "neither row is added" : "none of these rows is added"));
        }
    }

    // A replacement doesn't use the CSV size, even when it is not selected.
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        const auto& entry = plan.entries[i];
        if (!replacement_address[i] && entry.outcome == NamesListOutcome::Add
            && entry.kind == SymbolKind::Data && entry.size && *entry.size > 1 && entry.second_name_of.empty())
            listed.items.push_back({rvas[i], rvas[i] + *entry.size, i});
    }
    mapped.seal();
    listed.seal();
    auto ids = record_ids(mapping);
    const auto new_id = [&](std::uint32_t rva, const std::string& name) {
        const auto key = hex(rva).substr(2) + ":" + name;
        auto id = derived_id(image.sha256(), "names-list", key);
        for (unsigned attempt = 2; ids.contains(id); ++attempt)
            id = derived_id(image.sha256(), "names-list", key + "#" + std::to_string(attempt));
        ids.insert(id);
        return id;
    };
    const detail::NameRenameDecisions reviewed_names(mapping);
    std::unordered_multimap<std::string_view, const ProjectSymbol*> observed_aliases;
    bool needs_compiler_revalidation = false;
    std::set<StableId, std::less<>> data_view_dependencies;
    if (std::ranges::any_of(replacement_address, [](bool value) { return value; })) {
        std::unordered_map<std::string_view, const ProjectSymbol*> by_id;
        for (const auto& symbol : mapping.symbols) {
            detail::task_checkpoint(control);
            by_id.emplace(symbol.id, &symbol);
        }
        bool has_data_view = false, has_storage_proof = false;
        for (const auto& table : mapping.extra_tables) {
            const auto kind = metadata_kind(table.path);
            if (kind == MetadataKind::Alias) {
                for (const auto& row : table.rows) {
                    detail::task_checkpoint(control);
                    if (row.size() != 5) continue;
                    if (const auto found = by_id.find(row[1]); found != by_id.end()) observed_aliases.emplace(row[2], found->second);
                }
            } else if (kind == MetadataKind::Evidence) {
                for (const auto& row : table.rows) {
                    detail::task_checkpoint(control);
                    if (row.size() < 2) continue;
                    has_data_view |= row[1].starts_with("ordinary-data-view-v");
                    has_storage_proof |= row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1"
                        || row[1] == "reference-source-classification-v1";
                }
            }
        }
        needs_compiler_revalidation = (has_data_view || has_storage_proof)
            && !detail::compiler_proof_declaration_digest(mapping, control).empty();
        if (has_data_view && !needs_compiler_revalidation)
            data_view_dependencies = detail::ordinary_data_view_symbol_dependencies(mapping, control);
    }
    std::unordered_map<std::string_view, std::set<std::string_view>> users;      // Of a symbol.
    std::unordered_map<std::uint32_t, std::set<std::string_view>> address_users; // Of an address that gets a static.
    bool have_users = false;
    const auto no_static = [&](std::size_t row, std::uint32_t rva, const ProjectSymbol* symbol) -> std::string {
        if (!have_users) {
            have_users = true;
            for (std::size_t i = 0; i < plan.entries.size(); ++i)
                if (plan.entries[i].binding == SymbolBinding::Local && plan.entries[i].outcome != NamesListOutcome::Skip) address_users[rvas[i]];
            std::unordered_map<std::string_view, std::string_view> owners;
            for (const auto& c : mapping.contributions) owners.emplace(c.id, c.module_id);
            const Listing listing(mapping, &image);
            for (const auto& reference : mapping.references) {
                const auto owner = owners.find(reference.contribution_id);
                if (owner == owners.end() || reference.state != ReferenceState::Accepted) continue;
                users[reference.target_id].insert(owner->second);
                const auto info = listing.reference(reference.id);
                const auto destination = info && info->intended_target ? info->intended_target : reference.observed_target;
                if (!destination) continue;
                if (const auto found = address_users.find(destination->value); found != address_users.end()) found->second.insert(owner->second);
            }
        }
        auto modules = address_users[rva];
        if (symbol) if (const auto found = users.find(symbol->id); found != users.end()) modules.insert(found->second.begin(), found->second.end());
        return detail::static_refusal(plan.entries[row].name, modules, mapping.modules, source_rows.at(plan.entries[row].line)->objects);
    };
    // The symbol of the mapping that stands in the way of a row's name, or null. The static initializers of other objects
    // don't. Their modules say whose they are.
    std::unordered_map<std::string_view, std::string_view> object_paths; // Of an allocation.
    const auto name_user = [&](const NamesListEntry& entry) -> const ProjectSymbol* {
        const auto found = named.find(entry.name);
        if (found == named.end() || found->second.empty()) return nullptr;
        const auto& stamps = source_rows.at(entry.line)->objects;
        if (entry.binding != SymbolBinding::Local || stamps.empty() || !detail::static_initializer_name(entry.name)) return found->second.front();
        if (object_paths.empty()) {
            std::unordered_map<std::string_view, std::string_view> paths;
            for (const auto& module : mapping.modules) paths.emplace(module.id, module.object_path);
            for (const auto& c : mapping.contributions) object_paths.emplace(c.id, paths[c.module_id]);
        }
        for (const auto* symbol : found->second) {
            const auto owner = object_paths.find(symbol->contribution_id);
            if (symbol->binding != SymbolBinding::Local || (owner != object_paths.end() && !owner->second.empty()
                && detail::same_object_path(owner->second, stamps.front().path))) return symbol;
        }
        return nullptr;
    };
    bool has_replacements = false;
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        if ((i & 4095) == 0) detail::task_checkpoint(control);
        auto& entry = plan.entries[i];
        if (plan.replacement_review && entry.second_name_of.empty() && entry.address && *entry.address >= base && *entry.address < end) {
            const auto found = at.find(static_cast<std::uint32_t>(*entry.address - base));
            if (found != at.end() && found->second.size() == 1 && found->second.front()->name != entry.name)
                entry.current_name = found->second.front()->name;
        }
        if (entry.outcome != NamesListOutcome::Add) continue;
        const auto rva = rvas[i];
        const ProjectSymbol *same = nullptr, *other = nullptr;
        if (const auto found = at.find(rva); found != at.end()) {
            for (const auto* symbol : found->second) {
                if (symbol->name == entry.name) { same = symbol; break; }
                if (!other) other = symbol;
            }
        }
        if (same) {
            entry.symbol = same->id;
            if (explicit_kind[i] && same->kind != *entry.kind) {
                skip(entry, "the mapping has " + same->name + " as " + kind_name(same->kind) + "; the list says "
                                + kind_name(*entry.kind));
                continue;
            }
            entry.kind = same->kind;
            if (entry.binding && *entry.binding != same->binding) {
                // The relocations of a module and its export depend on the binding of what the module has.
                if (!same->contribution_id.empty()) {
                    skip(entry, "the mapping has " + same->name + " as " + std::string(binding_name(same->binding)) + "; the list says "
                                    + std::string(binding_name(*entry.binding)) + ". It is in an allocation, so change its binding in the mapper");
                    continue;
                }
                if (same->absolute_value || at[rva].size() != 1) {
                    skip(entry, "the list gives " + same->name + " another binding, but several symbols have this address");
                    continue;
                }
                if (*entry.binding == SymbolBinding::Local)
                    if (const auto reason = no_static(i, rva, same); !reason.empty()) { skip(entry, reason); continue; }
                if (same->kind == SymbolKind::Function || same->size) entry.size.reset();
                entry.outcome = NamesListOutcome::SetBinding;
                continue;
            }
            entry.binding = same->binding;
            if (same->kind == SymbolKind::Function) {
                entry.size.reset();
                entry.outcome = NamesListOutcome::Unchanged;
            } else if (entry.size && !same->size) {
                entry.outcome = NamesListOutcome::AddSize;
            } else if (entry.size && *same->size != *entry.size) {
                skip(entry, "the mapping gives " + same->name + " the size " + std::to_string(*same->size)
                                + "; the list says " + std::to_string(*entry.size));
            } else {
                entry.size = same->size;
                entry.outcome = NamesListOutcome::Unchanged;
            }
            continue;
        }
        if (!entry.second_name_of.empty()) continue; // After the rows that can add its first name.
        if (!same && !other && source_rows.at(entry.line)->current && !source_rows.at(entry.line)->current->empty()) {
            skip(entry, "The mapping changed. Compare again before applying names."); continue;
        }
        if (other && rename_mode != RenameMode::Skip) {
            const auto& source = *source_rows.at(entry.line);
            const auto* used = name_user(entry);
            if (at[rva].size() != 1) {
                skip(entry, plan.replacement_review ? "Several symbols in the mapping have this address."
                    : "Several original symbols have this address. Open Pair with for the rebuilt symbol and choose its original symbol.");
                continue;
            }
            if (used) {
                skip(entry, plan.replacement_review ? "The mapping already uses this name for another symbol."
                    : "The mapping already uses this name at another address. Open Pair with for the rebuilt symbol and choose its original symbol.");
                continue;
            }
            if (source.current && *source.current != other->name) { skip(entry, "The mapping changed. Compare again before applying names."); continue; }
            if (explicit_kind[i] && other->kind != *entry.kind) {
                skip(entry, plan.replacement_review ? "The mapping has " + other->name + " as " + kind_name(other->kind)
                    + "; the list says " + kind_name(*entry.kind)
                    : "The symbol kind differs. Open the original symbol and correct its kind before exporting the name proposals again.");
                continue;
            }
            if (const auto reason = reviewed_names.refusal(other->id, other->name, entry.name, source.objects.empty()?std::string_view(source.object_path):std::string_view(source.objects.front().path)); !reason.empty()) {
                skip(entry, reason); continue;
            }
            if (plan.replacement_review) {
                // Reference lookup checks observed aliases even when the symbol has no module.
                const auto [first, last] = observed_aliases.equal_range(entry.name);
                const auto clash = std::find_if(first, last, [&](const auto& item) { return item.second->id != other->id; });
                if (clash != last) {
                    skip(entry, "Another mapped symbol, " + clash->second->name + ", uses this spelling as an observed alias. Choose a different name or review that alias first.");
                    continue;
                }
                if (needs_compiler_revalidation) {
                    skip(entry, "This mapping has compiler-backed verification that must be checked with the rename. Review the name and proof outside the names list.");
                    continue;
                }
                if (data_view_dependencies.contains(other->id)) {
                    skip(entry, "A verified data view depends on this name. Review the rename and update the data-view proof together outside the names list.");
                    continue;
                }
            }
            entry.symbol = other->id; entry.current_name = other->name; entry.kind = other->kind;
            // The module of an owned symbol depends on its binding, so a rename leaves that as it is.
            if (!entry.binding || !other->contribution_id.empty()) entry.binding = other->binding;
            else if (*entry.binding == SymbolBinding::Local && other->binding != SymbolBinding::Local)
                if (const auto reason = no_static(i, rva, other); !reason.empty()) { skip(entry, reason); continue; }
            if (plan.replacement_review) {
                has_replacements = entry.replacement_available = true;
                // A proposal that is not certain says why.
                const auto& source = *source_rows.at(entry.line);
                const bool uncertain = !source.ticked && !source.reason.empty() && !source.reason.ends_with(rename_is_your_choice);
                skip(entry, "Existing name left unchanged unless you select this replacement." + (uncertain ? " " + source.reason : std::string{}));
            } else {
                entry.outcome = NamesListOutcome::Rename;
            }
            continue;
        }
        if (other) {
            entry.symbol = other->id;
            skip(entry, "this address already has a name in the mapping: " + other->name);
            continue;
        }
        if (const auto* symbol = name_user(entry)) {
            entry.symbol = symbol->id;
            skip(entry, symbol->rva ? "the mapping already uses this name at " + hex(base + symbol->rva->value)
                                    : std::string("the mapping already uses this name for a symbol with no address"));
            continue;
        }
        if (const auto* item = mapped.around(rva)) {
            const auto& symbol = mapping.symbols[item->index];
            entry.symbol = symbol.id;
            skip(entry, "the address is inside " + symbol.name + " (" + hex(base + item->start) + "), "
                            + std::to_string(rva - item->start) + " bytes from its start");
            continue;
        }
        if (const auto* item = listed.around(rva); item && item->index != i) {
            const auto& outer = plan.entries[item->index];
            skip(entry, "the address is inside " + outer.name + " from line " + std::to_string(outer.line) + ", "
                            + std::to_string(rva - item->start) + " bytes from its start");
            continue;
        }
        if (entry.binding == SymbolBinding::Local)
            if (const auto reason = no_static(i, rva, nullptr); !reason.empty()) { skip(entry, reason); continue; }
        entry.symbol = new_id(rva, entry.name);
    }
    // A second name takes everything but its name from the symbol that it is a second name of.
    std::unordered_map<std::string_view, const Contribution*> contributions;
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        auto& entry = plan.entries[i];
        if (entry.outcome != NamesListOutcome::Add || entry.second_name_of.empty()) continue;
        const auto rva = rvas[i];
        if (const auto used = named.find(entry.name); used != named.end()) {
            entry.symbol = used->second.front()->id;
            skip(entry, "the mapping already uses this name for another symbol");
            continue;
        }
        const ProjectSymbol* first = nullptr;
        if (const auto found = at.find(rva); found != at.end())
            for (const auto* symbol : found->second) if (symbol->name == entry.second_name_of) first = symbol;
        const auto beside = by_address.find(rva);
        const NamesListEntry* listed_first = nullptr;
        if (!first && beside != by_address.end())
            for (const auto index : beside->second)
                if (plan.entries[index].outcome == NamesListOutcome::Add && plan.entries[index].name == entry.second_name_of) listed_first = &plan.entries[index];
        if (!first && !listed_first) {
            skip(entry, "the mapping has no symbol with the name " + entry.second_name_of + " at this address, so this can't be its second name");
            continue;
        }
        entry.symbol = first ? first->id : listed_first->symbol;
        const auto kind = first ? first->kind : *listed_first->kind;
        if ((first ? first->binding : listed_first->binding.value_or(SymbolBinding::External)) != SymbolBinding::External) {
            skip(entry, entry.second_name_of + " is a static, and only an external name can have a second one here");
            continue;
        }
        if (explicit_kind[i] && kind != *entry.kind) {
            skip(entry, "the mapping has " + entry.second_name_of + " as " + kind_name(kind) + "; the list says " + kind_name(*entry.kind));
            continue;
        }
        if (first && !first->contribution_id.empty()) {
            if (contributions.empty()) for (const auto& c : mapping.contributions) contributions.emplace(c.id, &c);
            if (const auto owner = contributions.find(first->contribution_id); owner != contributions.end() && owner->second->comdat) {
                skip(entry, entry.second_name_of + " is in a COMDAT allocation, which can have only one external name. Turn off COMDAT on the allocation first");
                continue;
            }
        }
        entry.kind = kind;
        entry.size = first ? first->size : listed_first->size;
        entry.binding = SymbolBinding::External;
        entry.symbol = new_id(rva, entry.name);
    }

    auto claims = project_claims(mapping);
    std::ranges::sort(claims, {}, &Claim::end);
    for (std::size_t i = 0; i < plan.entries.size() && !claims.empty(); ++i) {
        auto& entry = plan.entries[i];
        const bool sized = entry.outcome == NamesListOutcome::SetBinding && entry.size;
        if (entry.outcome != NamesListOutcome::Add && entry.outcome != NamesListOutcome::AddSize && !sized) continue;
        const auto found = std::ranges::upper_bound(claims, rvas[i], {}, &Claim::end);
        if (found != claims.end() && found->start.value < rvas[i] + std::max<std::uint64_t>(1, entry.size.value_or(0)))
            skip(entry, "The range overlaps claim " + found->id + ". Use split-claim to assign its bytes.");
    }

    // A size must not cover a symbol that starts inside it: one in the mapping or one this list adds.
    // Every size is checked against the same starts, so the result does not depend on the order of rows.
    {
        struct Start { std::uint32_t rva; const ProjectSymbol* symbol; std::size_t entry; };
        std::vector<Start> starts;
        for (const auto& symbol : mapping.symbols) if (symbol.rva) starts.push_back({symbol.extent_start().value, &symbol, 0});
        for (std::size_t i = 0; i < plan.entries.size(); ++i)
            if (plan.entries[i].outcome == NamesListOutcome::Add) starts.push_back({rvas[i], nullptr, i});
        std::ranges::sort(starts, {}, &Start::rva);
        std::vector<std::pair<std::size_t, std::string>> covering;
        for (std::size_t i = 0; i < plan.entries.size(); ++i) {
            const auto& entry = plan.entries[i];
            if ((entry.outcome != NamesListOutcome::Add && entry.outcome != NamesListOutcome::AddSize
                 && entry.outcome != NamesListOutcome::SetBinding) || !entry.size || *entry.size < 2)
                continue;
            const auto inside = std::ranges::upper_bound(starts, rvas[i], {}, &Start::rva);
            if (inside == starts.end() || inside->rva >= std::uint64_t{rvas[i]} + *entry.size) continue;
            covering.emplace_back(i, "the size " + std::to_string(*entry.size) + " would cover "
                                         + (inside->symbol ? inside->symbol->name + " at " + hex(base + inside->rva)
                                                           : plan.entries[inside->entry].name + " from line "
                                                                 + std::to_string(plan.entries[inside->entry].line)));
        }
        for (auto& [index, reason] : covering) skip(plan.entries[index], std::move(reason));
    }
    // The steps above can skip the row that adds the first name.
    for (auto& entry : plan.entries) {
        if (entry.outcome != NamesListOutcome::Add || entry.second_name_of.empty()) continue;
        const auto rva = static_cast<std::uint32_t>(*entry.address - base);
        const auto known = at.find(rva);
        bool first = known != at.end() && std::ranges::any_of(known->second, [&](const auto* symbol) { return symbol->name == entry.second_name_of; });
        if (const auto beside = by_address.find(rva); !first && beside != by_address.end())
            first = std::ranges::any_of(beside->second, [&](std::size_t i) {
                return plan.entries[i].outcome == NamesListOutcome::Add && plan.entries[i].name == entry.second_name_of;
            });
        if (!first) skip(entry, "its first name " + entry.second_name_of + " is not added");
    }

    const auto stored_grades = project_grades(mapping);
    std::map<std::pair<StableId, GradeAxis>, const Grade*> old_grades;
    for (const auto& grade : stored_grades)
        if (grade.subject_kind == GradeSubject::Symbol) old_grades.emplace(std::pair{grade.subject, grade.axis}, &grade);
    std::map<std::string_view, const ProjectSymbol*> symbols;
    for (const auto& symbol : mapping.symbols) symbols.emplace(symbol.id, &symbol);
    for (std::size_t i = 0; i < plan.entries.size(); ++i) {
        auto& entry = plan.entries[i];
        if (entry.outcome == NamesListOutcome::Skip && !entry.replacement_available) continue;
        const auto& row = *source_rows.at(entry.line);
        if (row.grade_values[0].empty() && row.grade_values[1].empty()) continue;
        const auto found = symbols.find(entry.symbol);
        const auto* symbol = found == symbols.end() ? nullptr : found->second;
        for (std::size_t axis = 0; axis < row.grade_values.size(); ++axis) {
            if (row.grade_values[axis].empty()) continue;
            NamesListGradeChange change;
            auto& assertion = change.assertion;
            assertion.subject = entry.symbol;
            assertion.axis = static_cast<GradeAxis>(axis);
            const auto prior = old_grades.find({entry.symbol, assertion.axis});
            if (prior != old_grades.end()) change.previous = grade_row(*prior->second);
            change.clear = row.grade_values[axis] == "clear";
            if (change.clear) {
                if (!change.previous.empty()) entry.grades.push_back(std::move(change));
                continue;
            }
            assertion.value = parse_evidence_grade(row.grade_values[axis]);
            assertion.basis = row.grade_bases[axis];
            if (assertion.axis == GradeAxis::Identity) {
                assertion.asserted_owner = symbol ? symbol_annotation_owner(mapping, *symbol) : std::string{};
                assertion.asserted_name = entry.name;
                if (assertion.value == EvidenceGrade::Attested && assertion.asserted_owner.empty()) {
                    skip(entry, "Attested identity requires a confirmed owner.");
                    entry.replacement_available = false;
                    entry.grades.clear();
                    break;
                }
            } else {
                auto size = symbol && symbol->size ? symbol->size : entry.size;
                if (!size) size = row.extent_size;
                if (!size || (row.extent_size && size != row.extent_size) ||
                    *size > image.image_size() - rvas[i]) {
                    skip(entry, "The extent grade needs a matching stored size or a valid extent_size.");
                    entry.replacement_available = false;
                    entry.grades.clear();
                    break;
                }
                assertion.start = symbol && symbol->rva ? symbol->extent_start().value : rvas[i];
                assertion.end = rvas[i] + *size;
            }
            if (prior != old_grades.end()) {
                assertion.id = prior->second->id;
                if (grade_row(assertion) == change.previous) continue;
            }
            entry.grades.push_back(std::move(change));
        }
        if (!entry.grades.empty() && entry.outcome == NamesListOutcome::Unchanged) entry.outcome = NamesListOutcome::Grade;
    }

    if (toolchain_profile(mapping.toolchain).jump_tables == JumpTables::BeforeFunction) {
        std::unordered_map<std::string_view, const ProjectSymbol*> existing;
        for (const auto& symbol : mapping.symbols) existing.emplace(symbol.id, &symbol);
        const auto propose = [&](const std::unordered_set<std::size_t>& without) {
            std::vector<ProjectSymbol> changed;
            for (std::size_t i = 0; i < plan.entries.size(); ++i) {
                const auto& entry = plan.entries[i];
                if (entry.outcome == NamesListOutcome::Add && !without.contains(i)) {
                    if (entry.second_name_of.empty()) changed.push_back(added_symbol(plan, entry));
                } else if (entry.outcome == NamesListOutcome::AddSize) {
                    changed.push_back(*existing.at(entry.symbol));
                    changed.back().size = entry.size;
                }
            }
            return detail::propose_table_leads(mapping, image, changed, control);
        };
        auto found = propose({});
        // Other tools can name a table itself, which hides whose it is. Without that name the proof decides.
        std::unordered_set<std::size_t> on_table;
        {
            std::unordered_set<std::uint32_t> tables;
            for (const auto& table : found.unproven) tables.insert(table.table);
            for (std::size_t i = 0; i < plan.entries.size(); ++i)
                if (plan.entries[i].outcome == NamesListOutcome::Add && tables.contains(rvas[i])) on_table.insert(i);
        }
        if (!on_table.empty()) {
            const auto proven = propose(on_table);
            bool skipped = false;
            for (const auto i : on_table)
                for (const auto& row : proven.rows)
                    if (rvas[i] >= row.entry - row.lead && rvas[i] < row.entry) {
                        skip(plan.entries[i], "the address is a jump table in front of " + row.name + " (" + hex(base + row.entry) + ")");
                        skipped = true;
                    }
            if (skipped) found = propose({});
        }
        for (const auto& row : found.rows) {
            plan.leads.push_back({row.symbol, row.name, base + row.entry, row.lead, row.blocked});
            if (!row.blocked.empty()) continue;
            ++plan.counts.leads;
            for (const auto& reference : row.rebinds) plan.rebinds.emplace_back(reference, row.symbol);
        }
        if (!found.unproven.empty())
            plan.warnings.push_back(std::to_string(found.unproven.size())
                + (found.unproven.size() == 1 ? " jump table in the original is" : " jump tables in the original are")
                + " not proven to belong to one function. symbol-leads --preview gives the reasons.");
        plan.counts.rebound = plan.rebinds.size();
    }
    if (!plan.empty() || std::ranges::any_of(plan.entries, [](const auto& e) {
            return e.outcome == NamesListOutcome::Add || e.outcome == NamesListOutcome::Rename;
        })) {
        std::unordered_map<std::uint32_t, StableId> destinations;
        for (const auto& entry : plan.entries)
            if ((entry.outcome == NamesListOutcome::Add && entry.second_name_of.empty()) || entry.outcome == NamesListOutcome::Rename)
                destinations.emplace(static_cast<std::uint32_t>(*entry.address - base), entry.symbol);
        const Listing listing(mapping, &image);
        for (const auto& reference : mapping.references) {
            if (reference.state != ReferenceState::Accepted) continue;
            const auto info = listing.reference(reference.id);
            if (!info) continue;
            const auto destination = info->intended_target ? info->intended_target
                : !info->absolute_anchor && !reference.observed_absolute_value ? reference.observed_target : std::nullopt;
            if (!destination) continue;
            const auto found = destinations.find(destination->value);
            if (found != destinations.end() && (reference.target_id != found->second || reference.addend != 0))
                plan.rebinds.emplace_back(reference.id, found->second);
        }
        plan.counts.rebound = plan.rebinds.size();
    }
    // Count and seal.
    std::ostringstream digest;
    digest << "diffzilla names list plan 3\n" << plan.file_sha256 << '\n' << plan.image_sha256 << '\n';
    if (has_replacements) {
        if (mapping_guard.empty())
            mapping_guard = detail::names_mapping_guard(detail::ProjectReadAccess::borrow(mapping));
        plan.replacement_mapping_guard = std::move(mapping_guard);
        digest << "replacement review " << plan.replacement_mapping_guard << '\n';
    }
    for (const auto& entry : plan.entries) {
        switch (entry.outcome) {
        case NamesListOutcome::Add: ++plan.counts.added; break;
        case NamesListOutcome::Rename: ++plan.counts.renamed; break;
        case NamesListOutcome::Unchanged: ++plan.counts.unchanged; break;
        case NamesListOutcome::AddSize: ++plan.counts.sizes_added; break;
        case NamesListOutcome::Skip: ++plan.counts.skipped; break;
        case NamesListOutcome::Grade: break;
        case NamesListOutcome::SetBinding: ++plan.counts.bindings_changed; break;
        }
        digest << entry.line << '\t' << names_list_outcome_name(entry.outcome) << '\t'
               << (entry.address ? hex(*entry.address) : "-") << '\t' << (entry.kind ? kind_name(*entry.kind) : "-")
               << '\t' << (entry.size ? hex(*entry.size) : "-") << '\t' << entry.symbol << '\t' << entry.name.size()
               << ':' << entry.name << '\t' << entry.reason << '\n';
        if (entry.outcome == NamesListOutcome::SetBinding || entry.binding == SymbolBinding::Local || !entry.second_name_of.empty())
            digest << "binding " << binding_name(entry.binding.value_or(SymbolBinding::External)) << ' ' << entry.second_name_of.size() << ':'
                   << entry.second_name_of << '\n';
        if (entry.outcome != NamesListOutcome::Skip) plan.counts.grades_changed += entry.grades.size();
        for (const auto& change : entry.grades)
            digest << nlohmann::json{change.clear, grade_row(change.assertion), change.previous}.dump() << '\n';
        if (entry.replacement_available)
            digest << "replace " << entry.line << ' ' << entry.current_name.size() << ':' << entry.current_name << '\n';
    }
    if (plan.replacement_review)
        for (const auto& [reference, target] : plan.rebinds)
            digest << "rebind " << reference << ' ' << target << '\n';
    for (const auto& lead : plan.leads) digest << "lead " << lead.symbol << ' ' << lead.lead << ' ' << lead.reason << '\n';
    if (!plan.leads.empty())
        for (const auto& [reference, target] : plan.rebinds) digest << "rebind " << reference << ' ' << target << '\n';
    plan.counts.rows = plan.entries.size();
    if (plan.counts.function_sizes_ignored)
        plan.warnings.push_back(std::to_string(plan.counts.function_sizes_ignored)
                                + (plan.counts.function_sizes_ignored == 1 ? " function row has a size" : " function rows have a size")
                                + ". A function's size is not stored, so it is ignored.");
    digest << (plan.needs_confirmation ? "needs confirmation" : "fits") << '\n';
    plan.digest = sha256(digest.str());
    return plan;
}
} // namespace

NamesListPlan plan_names_list(const Project& mapping, const PeImage& image, const NamesListFile& file,
                              std::string label, const NativeTaskControl* control, bool rename_ticked)
{
    return plan_names_list_impl(mapping, image, file, std::move(label), control,
                                rename_ticked ? RenameMode::Ticked : RenameMode::Skip);
}

NamesListPlan review_names_list(const Project& mapping, const PeImage& image, const NamesListFile& file,
                                std::string label, const NativeTaskControl* control)
{
    return plan_names_list_impl(mapping, image, file, std::move(label), control, RenameMode::Review);
}

NamesListPlan select_names_list_replacements(NamesListPlan review, std::span<const std::size_t> lines)
{
    if (lines.empty()) return review;
    if (!review.replacement_review)
        throw ValidationError("Preview the names list before selecting replacements.");
    std::vector<std::size_t> ordered(lines.begin(), lines.end());
    std::ranges::sort(ordered);
    if (std::ranges::adjacent_find(ordered) != ordered.end())
        throw ValidationError("Select each names list line only once.");
    std::ostringstream digest;
    digest << review.digest << "\nNames list replacements\n";
    for (const auto line : ordered) {
        const auto row = std::ranges::lower_bound(review.entries, line, {}, &NamesListEntry::line);
        if (row == review.entries.end() || row->line != line)
            throw ValidationError("The names list has no row on line " + std::to_string(line) + ".");
        if (!row->replacement_available || row->outcome != NamesListOutcome::Skip)
            throw ValidationError("Cannot replace the name on line " + std::to_string(line)
                + (row->reason.empty() ? ": this row has no replacement." : ": " + row->reason));
        row->outcome = NamesListOutcome::Rename;
        row->reason.clear();
        --review.counts.skipped;
        ++review.counts.renamed;
        review.counts.grades_changed += row->grades.size();
        digest << line << '\n';
    }
    review.digest = sha256(digest.str());
    return review;
}

namespace {
void need_confirmation(const NamesListPlan& plan)
{
    if (plan.needs_confirmation && !plan.confirmed)
        throw ValidationError("The names list may be for another executable, so nothing from it is added until you "
                              "confirm that it is for this one");
}
} // namespace

void apply_names_list(Project& draft, const NamesListPlan& plan, const NativeTaskControl* control, const PeImage* image)
{
    require_converted_relocations(draft);
    if (draft.image.sha256 != plan.image_sha256 || (image && image->sha256() != plan.image_sha256))
        throw ValidationError("The names list was planned for another original");
    if (plan.empty()) return;
    need_confirmation(plan);
    if (plan.replacement_review && plan.counts.renamed && (plan.replacement_mapping_guard.empty()
        || plan.replacement_mapping_guard != detail::names_mapping_guard(detail::ProjectReadAccess::borrow(draft))))
        throw ValidationError("The mapping changed since the names list preview; preview it again");
    const auto changed = [](const NamesListEntry& entry) {
        return ValidationError("The mapping changed since the names list preview (line " + std::to_string(entry.line)
                               + "); preview it again");
    };
    const auto lists = [&](NamesListOutcome outcome) {
        return std::ranges::any_of(plan.entries, [&](const auto& entry) { return entry.outcome == outcome; });
    };
    const bool claims = !project_claims(draft).empty(), renamed = lists(NamesListOutcome::Rename) || lists(NamesListOutcome::SetBinding);
    const bool sizes_may_reach_proofs = lists(NamesListOutcome::AddSize) && detail::has_storage_proofs(draft);
    std::optional<Project> before;
    if (claims || renamed || sizes_may_reach_proofs) before = draft;
    const auto stored_grades = plan.counts.grades_changed ? project_grades(draft) : std::vector<Grade>{};
    std::map<std::pair<StableId, GradeAxis>, std::vector<std::string>> existing_grades;
    for (const auto& grade : stored_grades)
        if (grade.subject_kind == GradeSubject::Symbol) existing_grades.emplace(std::pair{grade.subject, grade.axis}, grade_row(grade));
    // Check everything first, so a stale plan changes nothing.
    std::unordered_map<std::string_view, std::size_t> position;
    for (std::size_t i = 0; i < draft.symbols.size(); ++i) position.emplace(draft.symbols[i].id, i);
    {
        const auto ids = record_ids(draft);
        for (const auto& entry : plan.entries) {
            if (entry.outcome == NamesListOutcome::Add && ids.contains(entry.symbol)) throw changed(entry);
            if (!entry.grades.empty() && entry.outcome != NamesListOutcome::Skip) {
                const auto found = position.find(entry.symbol);
                if (entry.outcome != NamesListOutcome::Add) {
                    if (found == position.end()) throw changed(entry);
                    const auto& symbol = draft.symbols[found->second];
                    const auto& name = entry.outcome == NamesListOutcome::Rename ? entry.current_name : entry.name;
                    if (!symbol.rva || entry.address != std::uint64_t{plan.image_base} + symbol.rva->value ||
                        symbol.name != name || symbol.kind != entry.kind) throw changed(entry);
                    for (const auto& grade : entry.grades) if (!grade.clear) {
                        const auto& assertion = grade.assertion;
                        if (assertion.axis == GradeAxis::Identity && assertion.asserted_owner != symbol_annotation_owner(draft, symbol))
                            throw changed(entry);
                        if (assertion.axis == GradeAxis::Extent && symbol.size &&
                            assertion.end != symbol.rva->value + *symbol.size)
                            throw changed(entry);
                    }
                }
                for (const auto& grade : entry.grades)
                    if (existing_grades[{entry.symbol, grade.assertion.axis}] != grade.previous) throw changed(entry);
            }
            if (entry.outcome == NamesListOutcome::Rename) {
                const auto found = position.find(entry.symbol);
                if (found == position.end()) throw changed(entry);
                const auto& symbol = draft.symbols[found->second];
                if (symbol.name != entry.current_name || symbol.kind != entry.kind || !symbol.rva
                    || entry.address != std::uint64_t{plan.image_base} + symbol.rva->value)
                    throw changed(entry);
            }
            if (entry.outcome == NamesListOutcome::SetBinding) {
                const auto found = position.find(entry.symbol);
                if (found == position.end()) throw changed(entry);
                const auto& symbol = draft.symbols[found->second];
                if (symbol.name != entry.name || symbol.binding == *entry.binding || !symbol.contribution_id.empty()
                    || (entry.size && symbol.size)) throw changed(entry);
            }
            if (entry.outcome == NamesListOutcome::AddSize) {
                const auto found = position.find(entry.symbol);
                if (found == position.end()) throw changed(entry);
                const auto& symbol = draft.symbols[found->second];
                if (symbol.name != entry.name || symbol.size || symbol.kind != SymbolKind::Data) throw changed(entry);
            }
        }
    }
    detail::task_checkpoint(control);
    for (const auto& entry : plan.entries)
        if (entry.outcome == NamesListOutcome::AddSize) draft.symbols[position.at(entry.symbol)].size = entry.size;
    std::vector<Operation> renames;
    for (const auto& entry : plan.entries) if (entry.outcome == NamesListOutcome::Rename) {
        SymbolPatch patch;
        patch.name = entry.name;
        if (!plan.replacement_review) patch.display_name = "";
        if (entry.binding && *entry.binding != draft.symbols[position.at(entry.symbol)].binding) patch.binding = entry.binding;
        renames.emplace_back(SymbolOperation{entry.symbol, EditMode::Update, std::move(patch)});
    } else if (entry.outcome == NamesListOutcome::SetBinding) {
        SymbolPatch patch;
        patch.binding = entry.binding;
        if (entry.size) patch.size = *entry.size;
        renames.emplace_back(SymbolOperation{entry.symbol, EditMode::Update, std::move(patch)});
    }
    // Also renews the storage proofs that depend on the new names and sizes.
    if (renamed || (sizes_may_reach_proofs && detail::storage_proofs_may_change(*before, draft, control)))
        detail::execute_typed_candidate(*before, draft, renames, image, control, true);
    position.clear();
    if (plan.counts.added) {
        auto sources = std::ranges::find(draft.extra_tables, std::string_view("sources.csv"), &CsvDocument::path);
        if (sources == draft.extra_tables.end()) {
            draft.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"}, {}});
            sources = std::prev(draft.extra_tables.end());
        }
        const auto row = std::ranges::find_if(sources->rows, [&](const auto& r) { return !r.empty() && r[0] == plan.source_id; });
        if (row == sources->rows.end())
            sources->rows.push_back({plan.source_id, "names list " + (plan.label.empty() ? std::string("(no file name)") : plan.label),
                                     plan.file_sha256, std::to_string(plan.lines)});
        else if (row->size() != 4 || (*row)[2] != plan.file_sha256)
            throw ValidationError("The mapping records another names list under this list's source");
        draft.symbols.reserve(draft.symbols.size() + plan.counts.added);
        for (const auto& entry : plan.entries) {
            if (entry.outcome != NamesListOutcome::Add) continue;
            draft.symbols.push_back(added_symbol(plan, entry));
        }
    }
    if (plan.counts.leads) {
        std::unordered_map<std::string_view, ProjectSymbol*> symbols;
        for (auto& symbol : draft.symbols) symbols.emplace(symbol.id, &symbol);
        for (const auto& row : plan.leads) {
            if (!row.reason.empty()) continue;
            const auto found = symbols.find(row.symbol);
            if (found == symbols.end() || !found->second->rva || plan.image_base + std::uint64_t{found->second->rva->value} != row.address
                || found->second->kind != SymbolKind::Function || found->second->lead)
                throw ValidationError("The mapping changed since the names list preview (" + row.name + "); preview it again");
            found->second->lead = row.lead;
        }
    }
    // After the leads, because a second name has the lead of the first.
    if (std::ranges::any_of(plan.entries, [](const auto& entry) { return entry.outcome == NamesListOutcome::Add && !entry.second_name_of.empty(); })) {
        std::map<std::pair<std::uint32_t, std::string_view>, const ProjectSymbol*> placed;
        for (const auto& symbol : draft.symbols) if (symbol.rva) placed.emplace(std::pair{symbol.rva->value, std::string_view(symbol.name)}, &symbol);
        for (auto& symbol : draft.symbols) position.emplace(symbol.id, &symbol - draft.symbols.data());
        for (const auto& entry : plan.entries) {
            if (entry.outcome != NamesListOutcome::Add || entry.second_name_of.empty()) continue;
            auto& second = draft.symbols[position.at(entry.symbol)];
            const auto first = placed.find({second.rva->value, entry.second_name_of});
            if (first == placed.end() || first->second->binding != SymbolBinding::External || first->second->kind != second.kind) throw changed(entry);
            second.contribution_id = first->second->contribution_id;
            second.size = first->second->size;
            second.lead = first->second->lead;
        }
    }
    if (!plan.rebinds.empty()) {
        const Listing listing(draft);
        // The keys are copies, because each assignment below replaces the ID text of a relocation in the draft.
        std::unordered_map<std::string, std::size_t> positions;
        for (std::size_t i = 0; i < draft.references.size(); ++i) positions.emplace(draft.references[i].id, i);
        for (const auto& [reference, target] : plan.rebinds)
            draft.references.at(positions.at(reference)) = rebound_project_reference(listing, reference, target);
    }
    for (const auto& entry : plan.entries) {
        if (entry.outcome == NamesListOutcome::Skip) continue;
        for (const auto& change : entry.grades) {
            detail::task_checkpoint(control);
            const auto& grade = change.assertion;
            GradeOperation operation;
            operation.subject = grade.subject;
            operation.axis = grade.axis;
            if (!change.clear) {
                operation.grade = grade.value;
                operation.basis = grade.basis;
                operation.asserted_owner = grade.asserted_owner;
                operation.asserted_name = grade.asserted_name;
                operation.start = grade.start;
                operation.end = grade.end;
            }
            (void)detail::apply_grade(draft, operation);
        }
    }
    if (plan.counts.grades_changed || plan.counts.leads) derive_format_state(draft);
    if (claims) detail::validate_claim_edit(*before, draft, image, control);
}

bool apply_names_list(ProjectEditor& editor, const NamesListPlan& plan, std::string description,
                      const NativeTaskControl* control, const PeImage* image)
{
    if (plan.empty()) return false;
    need_confirmation(plan);
    return editor.apply(std::move(description), [&](Project& draft) { apply_names_list(draft, plan, control, image); }, control, image);
}

std::string names_list_report(const NamesListPlan& plan)
{
    std::ostringstream out;
    const auto& c = plan.counts;
    const auto where = [](const NamesListEntry& e) {
        std::string text = "  line " + std::to_string(e.line);
        if (e.address) text += "  " + hex(*e.address);
        if (!e.name.empty()) text += "  " + e.name;
        return text;
    };
    out << "Names list " << (plan.label.empty() ? std::string("(no file name)") : plan.label) << ": " << c.rows
        << (c.rows == 1 ? " row" : " rows") << ". Addresses are virtual addresses; the original's image base is "
        << hex(plan.image_base) << ".\n";
    out << c.added << " to add, " << c.unchanged << " already in the mapping, " << c.sizes_added
        << (c.sizes_added == 1 ? " size" : " sizes") << " to add, " << c.skipped << " skipped\n";
    for (std::size_t i = 0; i < plan.warnings.size(); ++i)
        out << (i == 0 && plan.needs_confirmation ? "Warning: " : "Note: ") << plan.warnings[i] << '\n';
    if (c.bindings_changed) out << c.bindings_changed << (c.bindings_changed == 1 ? " binding" : " bindings") << " to change\n";
    if (c.renamed || c.rebound) out << c.renamed << " names to change, " << c.rebound << " relocations to re-point in the mapping\n";
    if (c.grades_changed) {
        out << c.grades_changed << " grade changes\n";
        for (const auto& entry : plan.entries) if (entry.outcome != NamesListOutcome::Skip)
            for (const auto& change : entry.grades) {
                const auto& grade = change.assertion;
                out << where(entry) << "  " << grade_axis_name(grade.axis) << ' ';
                if (change.clear) out << "clear";
                else {
                    out << evidence_grade_name(grade.value) << " (" << grade.basis << ')';
                    if (grade.start && grade.end) out << " RVA " << hex(*grade.start) << ".." << hex(*grade.end);
                }
                out << '\n';
            }
    }
    if (c.skipped) {
        out << "Skipped (nothing is written for these rows):\n";
        for (const auto& e : plan.entries)
            if (e.outcome == NamesListOutcome::Skip)
                out << where(e) << (e.current_name.empty() ? "" : " (current name: " + e.current_name + ")")
                    << ": " << e.reason << '\n';
    }
    if (c.renamed) {
        out << "Names to change in the mapping:\n";
        for (const auto& entry : plan.entries) if (entry.outcome == NamesListOutcome::Rename)
            out << where(entry) << " (was " << entry.current_name << ")\n";
    }
    if (c.bindings_changed) {
        out << "Bindings to change for names already in the mapping:\n";
        for (const auto& e : plan.entries)
            if (e.outcome == NamesListOutcome::SetBinding) out << where(e) << "  " << binding_name(*e.binding) << '\n';
    }
    if (c.sizes_added) {
        out << "Sizes to add to names already in the mapping:\n";
        for (const auto& e : plan.entries)
            if (e.outcome == NamesListOutcome::AddSize) out << where(e) << "  size " << *e.size << '\n';
    }
    if (!plan.leads.empty()) {
        out << "Jump tables in front of functions, recorded as the function's lead:\n";
        for (const auto& lead : plan.leads) {
            out << "  " << hex(lead.address) << "  " << lead.name << "  " << lead.lead << " bytes";
            if (!lead.reason.empty()) out << "  not recorded: " << lead.reason;
            out << '\n';
        }
    }
    if (c.added) {
        out << "To add:\n";
        std::size_t shown = 0;
        for (const auto& e : plan.entries) {
            if (e.outcome != NamesListOutcome::Add) continue;
            if (shown++ == shown_additions) break;
            out << "  line " << e.line << "  " << hex(*e.address) << "  " << kind_name(*e.kind);
            if (e.size) out << "  size " << *e.size;
            if (e.binding == SymbolBinding::Local) out << "  local";
            out << "  " << e.name;
            if (!e.second_name_of.empty()) out << "  (second name of " << e.second_name_of << ')';
            out << '\n';
        }
        if (c.added > shown_additions) out << "  and " << c.added - shown_additions << " more\n";
    }
    return out.str();
}

} // namespace diffzilla
