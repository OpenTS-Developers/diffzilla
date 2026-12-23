#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_link_map.hpp"
#include "input_read.hpp"
#include "diffzilla/diff_linked.hpp"
#include "input_path.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
namespace diffzilla::diff
{
struct LinkMapData {
    std::string text, hash, module;
    LinkMapFormat format = LinkMapFormat::Microsoft;
    std::optional<std::uint32_t> timestamp, base;
    std::optional<std::int64_t> created;
    std::optional<std::uint32_t> link_seconds;
    std::vector<LinkMapSegment> segments;
    std::string placed_image; // the image a WLINK map's symbol values are for
    std::optional<LinkMapAddress> entry;
    std::vector<LinkMapGroup> groups;
    std::vector<LinkMapSymbol> symbols;
    std::vector<LinkMapDiagnostic> diagnostics;
    std::size_t unknown_lines = 0, readable_names = 0, retained = 0;
};
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw ValidationError(std::string("Link MAP: ") + reason);
}
// The clocks of a WLINK map and its executable count whole seconds, so together they can be 2 seconds apart from
// the link's duration. Time zones differ by whole quarter hours.
constexpr std::int64_t clock_slack = 2, quarter_hour = 15 * 60;
void limit(bool value, const char* reason)
{
    if (!value)
        throw ExportLimitError(std::string("Link MAP: ") + reason);
}
void validate(const LinkMapLimits& l)
{
    need(l.input_bytes && l.retained_bytes && l.lines && l.line_bytes && l.line_bytes <= 65536 && l.name_bytes &&
             l.name_bytes <= l.line_bytes && l.groups && l.groups <= 65535 && l.symbols && l.diagnostics <= 4096 &&
             l.placement_work,
         "invalid resource limits");
}
std::string_view trim(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}
std::string_view take(std::string_view& text)
{
    text = trim(text);
    const auto n = text.find_first_of(" \t");
    if (n == text.npos) {
        const auto result = text;
        text = {};
        return result;
    }
    const auto result = text.substr(0, n);
    text.remove_prefix(n);
    text = trim(text);
    return result;
}
bool words(std::string_view text, std::initializer_list<std::string_view> expected)
{
    for (const auto word : expected)
        if (take(text) != word)
            return false;
    return text.empty();
}
std::uint32_t hex(std::string_view text, std::size_t digits = 8)
{
    need(text.size() == digits, "invalid hexadecimal field width");
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, 16);
    need(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), "invalid hexadecimal field");
    return value;
}
LinkMapAddress address(std::string_view text)
{
    need(text.size() == 13 && text[4] == ':', "invalid section:offset address");
    return {static_cast<std::uint16_t>(hex(text.substr(0, 4), 4)), hex(text.substr(5))};
}
bool address_like(std::string_view text)
{
    const auto n = text.find_first_of(" \t");
    const auto token = text.substr(0, n);
    // VC5 can append a FIXUPS: footer while the static table is active.
    // Only section-shaped tokens enter the strict address parser.
    return token.size() >= 5 && token[4] == ':';
}
void unknown_line(LinkMapData& data, const LinkMapLimits& bounds, std::string_view line, std::size_t number)
{
    ++data.unknown_lines;
    if (data.diagnostics.size() >= bounds.diagnostics)
        return;
    const auto size = 2 * sizeof(LinkMapDiagnostic) + 2 * line.size() + 64;
    limit(size <= bounds.retained_bytes - data.retained, "The MAP exceeded the memory limit");
    data.retained += size;
    data.diagnostics.push_back({number, std::string(line)});
}
// A map that WLINK 10.x writes. A box, "|   Segments   |", starts each table, so an unknown line ends none.
class WlinkReader
{
  public:
    WlinkReader(LinkMapData& data, const LinkMapLimits& bounds) : data_(data), bounds_(bounds)
    {
        data_.format = LinkMapFormat::Wlink;
        data_.module.clear();
    }
    static bool banner(std::string_view line)
    {
        return line.starts_with("WATCOM Linker Version ") || line.starts_with("Open Watcom Linker Version ");
    }
    // The line as written: the columns of a table say where a name ends.
    void line(std::string_view raw, std::size_t number)
    {
        const auto text = trim(raw);
        if (text.starts_with("+--") && text.find_first_not_of("+-") == text.npos)
            return;
        if (text.size() > 2 && text.front() == '|' && text.back() == '|') {
            const auto title = trim(text.substr(1, text.size() - 2));
            table_ = Table::Other;
            for (const auto& [known, name] : {std::pair{Table::Groups, "Groups"}, {Table::Segments, "Segments"},
                                             {Table::Symbols, "Memory Map"}, {Table::Skipped, "Imported Symbols"},
                                             {Table::Skipped, "Libraries Used"}, {Table::Statistics, "Linker Statistics"}})
                if (title == name)
                    table_ = known;
            if (table_ == Table::Other)
                unknown_line(data_, bounds_, text, number);
            else if (table_ != Table::Skipped)
                need(seen_.insert(table_).second, "duplicate WLINK table");
            return;
        }
        // The rules under the column titles.
        if (text.find_first_not_of("= ") == text.npos)
            return;
        switch (table_) {
        case Table::Header:
            header(text);
            return;
        case Table::Groups:
            if (!words(text, {"Group", "Address", "Size"}))
                group(raw);
            return;
        case Table::Segments:
            if (!words(text, {"Segment", "Class", "Group", "Address", "Size"}))
                segment(raw, number);
            return;
        case Table::Symbols:
            symbol(raw, text, number);
            return;
        case Table::Statistics:
            if (constexpr std::string_view entry = "Entry point address:"; text.starts_with(entry)) {
                need(!data_.entry, "duplicate entry point");
                data_.entry = location(trim(text.substr(entry.size())));
            } else if (constexpr std::string_view time = "Link time:"; text.starts_with(time)) {
                need(!data_.link_seconds, "duplicate link duration");
                duration(trim(text.substr(time.size())));
            }
            return;
        case Table::Skipped:
            return;
        case Table::Other:
            unknown_line(data_, bounds_, text, number);
            return;
        }
    }
    void finish()
    {
        need(data_.created && seen_.contains(Table::Segments) && seen_.contains(Table::Symbols),
             "the WLINK map has no link time, no Segments table or no Memory Map table");
        need(seen_.contains(Table::Statistics), "the WLINK map ends before its Linker Statistics table");
        for (auto& [number, segment] : segments_) {
            segment.number = number;
            data_.segments.push_back(std::move(segment));
        }
    }

  private:
    enum class Table { Header, Groups, Segments, Symbols, Statistics, Skipped, Other };
    void charge(std::size_t n)
    {
        limit(n <= bounds_.retained_bytes - data_.retained, "The MAP exceeded the memory limit");
        data_.retained += n;
    }
    std::string name(std::string_view value) const
    {
        limit(value.size() <= bounds_.name_bytes, "name limit exceeded");
        return std::string(value);
    }
    static LinkMapAddress location(std::string_view text)
    {
        need(text.size() != 8, "this WLINK map gives linear addresses, as version 11 writes them. diffzilla reads the "
                               "segment:offset maps of versions 10.x");
        return address(text);
    }
    void header(std::string_view text)
    {
        constexpr std::string_view time = "Created on:", module = "Executable Image:";
        if (text.starts_with(time)) {
            need(!data_.created, "duplicate link time");
            created(trim(text.substr(time.size())));
        } else if (text.starts_with(module)) {
            need(data_.module.empty(), "duplicate executable name");
            const auto value = trim(text.substr(module.size()));
            charge(2 * value.size() + 64);
            data_.module = name(value);
        }
    }
    // MM:SS.hh
    void duration(std::string_view text)
    {
        unsigned value[3]{};
        const auto part = [&](std::string_view digits, unsigned& out) {
            const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), out);
            need(!digits.empty() && digits.size() <= 4 && parsed.ec == std::errc{} && parsed.ptr == digits.data() + digits.size(),
                 "invalid WLINK link duration");
        };
        const auto colon = text.find(':'), dot = text.find('.');
        need(colon != text.npos && dot != text.npos && colon < dot, "invalid WLINK link duration");
        part(text.substr(0, colon), value[0]);
        part(text.substr(colon + 1, dot - colon - 1), value[1]);
        part(text.substr(dot + 1), value[2]);
        const auto seconds = value[0] * 60 + value[1] + (value[2] ? 1 : 0);
        // A longer link fits every time stamp in one zone or the next, so it shows nothing about the executable.
        need(seconds + clock_slack < quarter_hour - 1, "the link took about 15 minutes or more, by its WLINK link duration, so the time "
                                                       "stamp of the executable cannot be checked");
        data_.link_seconds = seconds;
    }
    // YY/MM/DD HH:MM:SS
    void created(std::string_view text)
    {
        const auto part = [&](std::size_t at, unsigned first, unsigned last) {
            unsigned value = 0;
            const auto end = text.data() + at + 2;
            const auto parsed = std::from_chars(text.data() + at, end, value);
            need(parsed.ec == std::errc{} && parsed.ptr == end && value >= first && value <= last, "invalid WLINK link time");
            return value;
        };
        need(text.size() == 17 && text[2] == '/' && text[5] == '/' && text[8] == ' ' && text[11] == ':' && text[14] == ':',
             "invalid WLINK link time");
        const auto year = part(0, 0, 99);
        const std::chrono::year_month_day day{std::chrono::year(int(year + (year < 70 ? 2000 : 1900))),
                                              std::chrono::month(part(3, 1, 12)), std::chrono::day(part(6, 1, 31))};
        need(day.ok(), "invalid WLINK link time");
        data_.created = std::int64_t{std::chrono::sys_days(day).time_since_epoch().count()} * 86400 +
                        part(9, 0, 23) * 3600 + part(12, 0, 59) * 60 + part(15, 0, 59);
    }
    // The last two fields of a Groups or Segments row. The names before them can contain spaces.
    static std::pair<LinkMapAddress, std::uint32_t> range(std::string_view& row)
    {
        const auto last = [&] {
            row = row.substr(0, row.find_last_not_of(" \t") + 1);
            const auto at = row.find_last_of(" \t");
            need(at != row.npos, "malformed WLINK row");
            const auto field = row.substr(at + 1);
            row = row.substr(0, at + 1);
            return field;
        };
        const auto size = hex(last());
        const auto at = location(last());
        need(std::uint64_t{at.offset} + size <= (1ull << 32), "group offset overflow");
        return {at, size};
    }
    void group(std::string_view row)
    {
        const auto at = range(row).first;
        limit(group_names_.size() < bounds_.groups, "group count limit exceeded");
        charge(2 * row.size() + 128);
        need(group_names_.emplace(at.segment, name(trim(row))).second, "two groups have the same segment number");
    }
    void segment(std::string_view row, std::size_t number)
    {
        const auto [at, size] = range(row);
        // A field starts at its column, or one space after a longer field before it.
        std::size_t begin = 0;
        const auto field = [&](std::size_t next) {
            auto end = next - 1;
            if (begin >= next || (end < row.size() && row[end] != ' '))
                end = row.find(' ', std::max(begin, end));
            const auto value = trim(row.substr(std::min(begin, row.size()), end == row.npos ? end : end - std::min(begin, end)));
            begin = end == row.npos ? row.size() : std::max(next, end + 1);
            return value;
        };
        const auto segment_name = field(23), classification = field(38);
        const auto group_name = trim(row.substr(std::min(begin, row.size())));
        need(!segment_name.empty() && at.segment, "malformed WLINK segment row");
        limit(data_.groups.size() < bounds_.groups, "group count limit exceeded");
        charge(2 * sizeof(LinkMapGroup) + 2 * (segment_name.size() + classification.size()) + 128);
        data_.groups.push_back({at, size, name(segment_name), name(classification), number});
        auto [found, fresh] = segments_.try_emplace(at.segment);
        if (fresh) {
            const auto group = group_names_.find(at.segment);
            charge(256 + 2 * segment_name.size());
            found->second.name = group == group_names_.end() ? name(segment_name) : group->second;
        }
        need(group_name.empty() || group_name == found->second.name, "a WLINK segment is in another group than its number");
        if (classification != "STACK")
            found->second.size = std::max(found->second.size, std::uint64_t{at.offset} + size);
    }
    void symbol(std::string_view row, std::string_view text, std::size_t number)
    {
        constexpr std::string_view module = "Module: ";
        if (row.starts_with(module)) {
            const auto value = trim(row.substr(module.size()));
            module_ = name(value);
            return;
        }
        if (words(text, {"Address", "Symbol"}) || text == "* = unreferenced symbol" ||
            text == "+ = symbol only referenced locally" || text == "s = symbol is static")
            return;
        const auto token = row.substr(0, row.find_first_of(" \t*+s"));
        if (!address_like(token) && !(token.size() == 8 && token.find_first_not_of("0123456789abcdef") == token.npos)) {
            unknown_line(data_, bounds_, text, number);
            return;
        }
        const auto at = location(token);
        limit(data_.symbols.size() < bounds_.symbols, "symbol count limit exceeded");
        need(row.size() > 15 && std::string_view(" *+s").find(row[13]) != std::string_view::npos && row[14] == ' ',
             "malformed WLINK symbol row");
        const auto symbol_name = trim(row.substr(15));
        need(!symbol_name.empty(), "malformed WLINK symbol row");
        charge(2 * sizeof(LinkMapSymbol) + 2 * (symbol_name.size() + module_.size()) + 128);
        LinkMapSymbol s;
        s.address = at;
        s.local = row[13] == 's';
        s.line = number;
        s.name = name(symbol_name);
        s.object = module_;
        // An absolute symbol has segment 0 and its value as the offset.
        if (!at.segment)
            s.value = at.offset;
        if (s.name.find(' ') != std::string::npos)
            ++data_.readable_names;
        data_.symbols.push_back(std::move(s));
    }
    LinkMapData& data_;
    const LinkMapLimits& bounds_;
    Table table_ = Table::Header;
    std::set<Table> seen_;
    std::map<std::uint16_t, std::string> group_names_;
    std::map<std::uint16_t, LinkMapSegment> segments_;
    std::string module_;
};
std::uint32_t u32(const PeImage& image, std::size_t at)
{
    need(at <= image.bytes().size() && image.bytes().size() - at >= 4, "PE header backing is unavailable");
    std::uint32_t out = 0;
    for (unsigned n = 0; n != 4; ++n)
        out |= std::to_integer<std::uint32_t>(image.bytes()[at + n]) << (8 * n);
    return out;
}
struct Region {
    std::uint64_t begin, end;
    std::optional<std::uint32_t> file;
};
std::vector<Region> regions(const PeImage& image)
{
    std::vector<Region> out{{0, image.header_size(), 0}};
    for (const auto& s : image.sections()) {
        if (s.raw_size)
            out.push_back({s.rva, std::uint64_t{s.rva} + s.raw_size, s.raw_offset});
        if (s.virtual_size > s.raw_size)
            out.push_back({std::uint64_t{s.rva} + s.raw_size, std::uint64_t{s.rva} + s.virtual_size, {}});
    }
    std::ranges::sort(out, {}, &Region::begin);
    return out;
}
// WLINK writes its map first, in local time, and the PE header when the link is done, in UTC. Its runtime takes
// the zone from TZ, so only the whole quarter hours between them are free. The map also says how long the link
// took; both clocks count whole seconds, so that can be 2 seconds short.
bool same_wlink_time(const LinkMap& map, std::uint32_t timestamp)
{
    constexpr std::int64_t hour = 3600;
    const std::int64_t link = map.link_seconds() ? *map.link_seconds() + clock_slack : 60;
    const auto shift = std::int64_t{timestamp} - *map.created() + 14 * hour;
    return shift >= 0 && shift <= 26 * hour + link && shift % quarter_hour <= link;
}
// Where each segment of a WLINK map starts. Segments and sections are in the same order, but the numbers differ
// after a group with uninitialized data: WLINK gives that data a section of its own, .bss, at the same distance
// from the group's start. A section has the name of its group, or of its first segment when it has no group.
std::map<std::uint16_t, std::uint32_t> wlink_segments(const LinkMap& map, const PeImage& image)
{
    std::map<std::uint16_t, std::uint32_t> out;
    const auto sections = image.sections();
    const auto file_alignment = u32(image, u32(image, 60) + 60);
    std::size_t next = 0;
    for (const auto& segment : map.segments()) {
        const bool found = next < sections.size() && sections[next].name == std::string_view(segment.name).substr(0, 8);
        if (!found && !segment.size)
            continue;
        need(found, "the executable's sections are not the ones the WLINK map lists");
        const auto start = sections[next].rva;
        const auto end = std::uint64_t{start} + segment.size;
        auto covered = std::uint64_t{start};
        do {
            covered = std::uint64_t{sections[next].rva} + std::max(sections[next].raw_size, sections[next].virtual_size);
            ++next;
        } while (next < sections.size() && sections[next].rva < end);
        need(covered >= end, "a segment of the WLINK map is larger than its section in the executable");
        // WLINK only pads a section to the file alignment.
        need(covered - end < file_alignment, "a section of the executable is larger than its segment in the WLINK map");
        out.emplace(segment.number, start);
    }
    return out;
}
std::uint64_t union_bytes(std::vector<std::pair<std::uint64_t, std::uint64_t>> spans)
{
    std::ranges::sort(spans);
    std::uint64_t total = 0, end = 0;
    for (const auto& [a, b] : spans) {
        if (b > end)
            total += b - std::max(a, end);
        end = std::max(end, b);
    }
    return total;
}
} // namespace
const std::string& LinkMap::sha256() const noexcept { return data_->hash; }
const std::string& LinkMap::module() const noexcept { return data_->module; }
LinkMapFormat LinkMap::format() const noexcept { return data_->format; }
std::optional<std::uint32_t> LinkMap::timestamp() const noexcept { return data_->timestamp; }
std::optional<std::uint32_t> LinkMap::preferred_base() const noexcept { return data_->base; }
std::optional<std::int64_t> LinkMap::created() const noexcept { return data_->created; }
std::optional<std::uint32_t> LinkMap::link_seconds() const noexcept { return data_->link_seconds; }
std::span<const LinkMapSegment> LinkMap::segments() const noexcept { return data_->segments; }
std::size_t LinkMap::readable_names() const noexcept { return data_->readable_names; }
std::optional<LinkMapAddress> LinkMap::entry_point() const noexcept { return data_->entry; }
std::span<const LinkMapGroup> LinkMap::groups() const noexcept { return data_->groups; }
std::span<const LinkMapSymbol> LinkMap::symbols() const noexcept { return data_->symbols; }
std::span<const LinkMapDiagnostic> LinkMap::diagnostics() const noexcept { return data_->diagnostics; }
std::size_t LinkMap::unknown_lines() const noexcept { return data_->unknown_lines; }
std::size_t LinkMap::retained_bytes() const noexcept { return data_->retained; }
LinkMap parse_link_map(std::string_view input, LinkMapLimits bounds, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    validate(bounds);
    limit(input.size() <= bounds.input_bytes && 4ull * input.size() + 131072 <= bounds.retained_bytes,
          "The MAP input or the memory to read it exceeded the limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    auto data = std::make_shared<LinkMapData>();
    data->text = std::string(input);
    data->hash = diffzilla::sha256(data->text);
    data->retained = 3 * data->text.size() + 131072;
    const auto charge = [&](std::size_t n) {
        limit(n <= bounds.retained_bytes - data->retained, "The MAP exceeded the memory limit");
        data->retained += n;
    };
    const auto name = [&](std::string_view value) {
        limit(value.size() <= bounds.name_bytes, "name limit exceeded");
        return std::string(value);
    };
    detail::task_progress(control, "link-map-sealed", 0, data->text.size());
    bool group_header = false, public_header = false, title = false;
    std::optional<WlinkReader> wlink;
    enum class State { Header, Groups, Publics, Statics, Other };
    State state = State::Header;
    std::size_t line_number = 0;
    std::string_view remaining = data->text;
    if (remaining.starts_with("\xef\xbb\xbf"))
        remaining.remove_prefix(3);
    while (!remaining.empty()) {
        detail::task_checkpoint(control);
        limit(++line_number <= bounds.lines, "line count limit exceeded");
        const auto end = remaining.find('\n');
        auto line = remaining.substr(0, end);
        if (end == remaining.npos)
            remaining = {};
        else
            remaining.remove_prefix(end + 1);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        limit(line.size() <= bounds.line_bytes, "physical line limit exceeded");
        need(std::ranges::none_of(line, [](unsigned char c) { return (c < 32 && c != '\t') || c == 127; }),
             "control byte in MAP text");
        const auto raw = line;
        line = trim(line);
        if (line.empty())
            continue;
        if (wlink) {
            wlink->line(raw, line_number);
            if (!(line_number & 255))
                detail::task_progress(control, "link-map-lines", line_number, {});
            continue;
        }
        if (!title && WlinkReader::banner(line)) {
            wlink.emplace(*data, bounds);
            continue;
        }
        if (!title) {
            charge(2 * line.size() + 64);
            data->module = name(line);
            title = true;
            continue;
        }
        constexpr std::string_view timestamp = "Timestamp is ", preferred = "Preferred load address is ",
                                   entry = "entry point at";
        if (line.starts_with(timestamp)) {
            need(!data->timestamp, "duplicate timestamp");
            auto rest = trim(line.substr(timestamp.size()));
            data->timestamp = hex(take(rest));
            need(rest.empty() || (rest.front() == '(' && rest.back() == ')'), "malformed timestamp suffix");
            continue;
        }
        if (line.starts_with(preferred)) {
            need(!data->base, "duplicate preferred base");
            data->base = hex(trim(line.substr(preferred.size())));
            continue;
        }
        if (words(line, {"Start", "Length", "Name", "Class"})) {
            need(!group_header, "duplicate group table");
            group_header = true;
            state = State::Groups;
            continue;
        }
        if (words(line, {"Address", "Publics", "by", "Value", "Rva+Base", "Lib:Object"})) {
            need(!public_header, "duplicate public table");
            public_header = true;
            state = State::Publics;
            continue;
        }
        if (words(line, {"Static", "symbols"})) {
            state = State::Statics;
            continue;
        }
        if (line.starts_with(entry)) {
            need(!data->entry, "duplicate entry point");
            data->entry = address(trim(line.substr(entry.size())));
            state = State::Other;
            continue;
        }
        if (address_like(line) && (state == State::Groups || state == State::Publics || state == State::Statics)) {
            auto rest = line;
            const auto location = address(take(rest));
            if (state == State::Groups) {
                limit(data->groups.size() < bounds.groups, "group count limit exceeded");
                auto size = take(rest);
                need(size.size() == 9 && (size.back() == 'H' || size.back() == 'h'), "invalid group length");
                size.remove_suffix(1);
                const auto length = hex(size);
                need(std::uint64_t{location.offset} + length <= (1ull << 32), "group offset overflow");
                const auto group_name = take(rest), classification = take(rest);
                need(!group_name.empty() && !classification.empty() && rest.empty(), "malformed group row");
                charge(2 * sizeof(LinkMapGroup) + 2 * (group_name.size() + classification.size()) + 128);
                data->groups.push_back({location, length, name(group_name), name(classification), line_number});
            } else {
                limit(data->symbols.size() < bounds.symbols, "symbol count limit exceeded");
                const auto symbol_name = take(rest), value = take(rest);
                need(!symbol_name.empty() && !value.empty(), "malformed symbol row");
                LinkMapSymbol s;
                s.address = location;
                s.value = hex(value);
                s.line = line_number;
                s.local = state == State::Statics;
                for (;;) {
                    auto look = rest;
                    const auto flag = take(look);
                    if (flag != "f" && flag != "i")
                        break;
                    if (flag == "f") {
                        need(!s.function, "duplicate function flag");
                        s.function = true;
                    } else {
                        need(!s.indirect, "duplicate indirect flag");
                        s.indirect = true;
                    }
                    rest = look;
                }
                charge(2 * sizeof(LinkMapSymbol) + 2 * (symbol_name.size() + rest.size()) + 128);
                s.name = name(symbol_name);
                s.object = name(rest);
                data->symbols.push_back(std::move(s));
            }
        } else {
            unknown_line(*data, bounds, line, line_number);
            // Unknown headings terminate the active table. Later address rows
            // are reported, never reinterpreted as public/group records.
            state = State::Other;
        }
        if (!(line_number & 255))
            detail::task_progress(control, "link-map-lines", line_number, {});
    }
    if (wlink)
        wlink->finish();
    else
        need(title && data->timestamp && data->base && group_header && public_header,
             "required MS linker MAP header/table is missing");
    detail::task_progress(control, "link-map-complete", line_number, line_number);
    return LinkMap(std::move(data));
}
LinkMap load_link_map(const std::filesystem::path& public_path, LinkMapLimits bounds, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    validate(bounds);
    const auto file = detail::ordered_input_path(public_path, control ? control->stop_token : std::stop_token{});
    std::error_code error;
    need(std::filesystem::is_regular_file(detail::physical_path(file), error) && !error,
         "input must be a regular file");
    const auto bytes = detail::read_whole_input<std::string>(
        detail::physical_path(file),
        {"cannot open MAP input", "cannot determine MAP size", "could not read the whole MAP", "MAP changed while being read"},
        [](const char* message) { need(false, message); },
        [&](std::uint64_t size) {
            limit(size <= bounds.input_bytes && 4 * size + 131072 <= bounds.retained_bytes,
                  "Reading the input files exceeded the limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        },
        control);
    return parse_link_map(bytes, bounds, control);
}
std::string_view link_map_storage_name(LinkMapStorage value) noexcept
{
    switch (value) {
    case LinkMapStorage::Initialized:
        return "initialized";
    case LinkMapStorage::Reserved:
        return "reserved";
    case LinkMapStorage::Boundary:
        return "boundary";
    case LinkMapStorage::Absolute:
        return "absolute";
    case LinkMapStorage::Unmapped:
        return "unmapped";
    case LinkMapStorage::Unlocated:
        return "unlocated";
    }
    return {};
}
LinkMapVariant prove_link_map_variant(const PeImage& real, const PeImage& variant, const DiffMaskRules& rules,
                                      const LinkedLimits& limits, const NativeTaskControl* control)
{
    validate_diff_mask_rules(rules);
    LinkedOptions options;
    options.limits = limits;
    options.row_limit = 0;
    options.rules = rules;
    options.masks_enabled = true;
    const auto report = compare_linked_images(real, variant, options, control);
    need(report.raw_image.geometry_equal && report.masked_file.geometry_equal,
         "variant link image geometry differs from the real executable");
    need(report.target_masks.file_spans == report.base_masks.file_spans,
         "PE rule masks cover different bytes in the variant link image");
    need(report.masked_file.identical.value_or(false),
         "variant link image differs from the real executable outside the PE rule masks");
    LinkMapVariant out;
    out.image_sha256_ = variant.sha256();
    out.real_image_sha256_ = real.sha256();
    out.timestamp_ = u32(variant, u32(variant, 60) + 8);
    out.rules_ = rules;
    out.excluded_bytes_ = report.target_masks.masked_bytes;
    return out;
}
LinkMap place_wlink_symbols(const LinkMap& map, const PeImage& image, const std::map<std::uint16_t, std::uint32_t>& segments)
{
    if (map.data_->placed_image == image.sha256())
        return map;
    auto data = std::make_shared<LinkMapData>(*map.data_);
    data->placed_image = image.sha256();
    for (auto& s : data->symbols) {
        if (!s.address.segment)
            continue;
        const auto start = segments.find(s.address.segment);
        const auto rva = start == segments.end() ? std::uint64_t{image.image_size()} + 1
                                                 : std::uint64_t{start->second} + s.address.offset;
        s.value = rva <= image.image_size() ? static_cast<std::uint32_t>(image.image_base() + rva) : 0;
    }
    return LinkMap(std::move(data));
}
LinkMapEvidence bind_link_map(const LinkMap& public_map, const PeImage& public_image, LinkMapLimits bounds,
                              const NativeTaskControl* control, const LinkMapVariant* variant)
{
    detail::task_checkpoint(control);
    validate(bounds);
    need(public_image.header_size() && public_image.header_size() <= public_image.bytes().size(),
         "PE header backing is unavailable");
    const auto records = public_map.groups().size() + public_map.symbols().size();
    limit(public_map.groups().size() <= bounds.groups && public_map.symbols().size() <= bounds.symbols &&
              public_image.sections().size() <= 65535,
          "binding record limit exceeded");
    const std::uint64_t metadata = 131072 + records * 256ull + public_image.sections().size() * 256ull;
    const bool wlink = public_map.format() == LinkMapFormat::Wlink;
    // Placing a WLINK map's symbols makes a second copy of the map.
    limit((wlink ? 2ull : 1ull) * public_map.retained_bytes() + 2ull * public_image.bytes().size() + metadata <=
              bounds.retained_bytes,
          "binding budget exceeded");
    LinkMap map = public_map;
    const PeImage image = public_image;
    const auto same_time = [&](std::uint32_t timestamp) {
        return wlink ? same_wlink_time(map, timestamp) : map.timestamp() == timestamp;
    };
    if (variant) {
        need(variant->real_image_sha256() == image.sha256(), "Verification for the variant identifies a different executable");
        need(same_time(variant->timestamp()), "timestamp does not match the variant link");
    } else
        need(same_time(u32(image, u32(image, 60) + 8)), "timestamp does not match the executable");
    need(wlink || map.preferred_base() == image.image_base(), "preferred base does not match the executable");
    std::map<std::uint16_t, std::uint32_t> segments;
    if (wlink) {
        segments = wlink_segments(map, image);
        map = place_wlink_symbols(map, image, segments);
    }
    const auto absolute = [&](const LinkMapSymbol& s) {
        return s.object == "<absolute>" || (wlink && !s.address.segment);
    };
    detail::task_progress(control, "link-map-bind-sealed", 0, records);
    LinkMapEvidence out(map);
    out.image_sha256 = image.sha256();
    if (variant)
        out.variant = *variant;
    // Each segment starts where most of its lines put it. A line whose address does not add up (outside the image,
    // before its segment, or another start than the rest agree on) is named and its symbol left unplaced (A33).
    if (!wlink) {
        std::map<std::uint16_t, std::map<std::uint32_t, std::size_t>> votes;
        for (const auto& s : map.symbols()) {
            detail::task_checkpoint(control);
            if (!s.address.segment || s.object == "<absolute>" || s.value < image.image_base()
                || std::uint64_t{s.value} - image.image_base() > image.image_size()
                || s.value - image.image_base() < s.address.offset)
                continue;
            ++votes[s.address.segment][s.value - image.image_base() - s.address.offset];
        }
        for (const auto& [segment, starts] : votes)
            segments.emplace(segment, std::ranges::max_element(starts, {}, [](const auto& v) { return v.second; })->first);
    }
    std::map<std::uint16_t, std::uint64_t> segment_sizes;
    for (const auto& segment : map.segments())
        segment_sizes.emplace(segment.number, segment.size);
    std::vector<bool> inconsistent(map.symbols().size());
    for (std::size_t i = 0; i < map.symbols().size(); ++i) {
        if (!(i & 4095))
            detail::task_checkpoint(control);
        const auto& s = map.symbols()[i];
        if (!s.address.segment || absolute(s))
            continue;
        const auto segment = segments.find(s.address.segment);
        const auto expected = segment == segments.end() ? std::uint64_t{0}
                                                        : image.image_base() + std::uint64_t{segment->second} + s.address.offset;
        if (wlink) {
            if (segment != segments.end() && s.address.offset <= segment_sizes.at(s.address.segment))
                continue;
        } else if (segment != segments.end() && s.value == expected)
            continue;
        inconsistent[i] = true;
        char text[160];
        if (wlink)
            std::snprintf(text, sizeof text, "%04X:%08X is outside the segments that the map lists; not placed",
                          unsigned(s.address.segment), unsigned(s.address.offset));
        else if (segment == segments.end())
            std::snprintf(text, sizeof text, "%04X:%08X says %08X, which is outside the image; not placed",
                          unsigned(s.address.segment), unsigned(s.address.offset), unsigned(s.value));
        else
            std::snprintf(text, sizeof text, "%04X:%08X says %08X, but the other lines put it at %08X; not placed",
                          unsigned(s.address.segment), unsigned(s.address.offset), unsigned(s.value), unsigned(expected));
        out.inconsistent_lines.push_back({s.line, s.name + " at " + text});
    }
    if (const auto entry = map.entry_point()) {
        if (!entry->segment) {
            need(!entry->offset && !image.entry_point().value, "MAP entry disagrees with the executable");
            out.entry_rva = 0;
            out.entry_checked = true;
        } else {
            need(image.entry_point().value != 0, "MAP entry disagrees with an entryless image");
            const auto segment = segments.find(entry->segment);
            // An entry trampoline makes the PE entry insufficient to derive an
            // otherwise unknown segment base. Keep that entry unlocated.
            if (segment != segments.end()) {
                const auto expected = std::uint64_t{segment->second} + entry->offset;
                need(expected < image.image_size(), "MAP entry exceeds the image");
                out.entry_rva = static_cast<std::uint32_t>(expected);
                auto pc = image.entry_point().value;
                const auto executable = [&](std::uint32_t rva, std::uint32_t width) {
                    return std::ranges::any_of(image.sections(), [&](const auto& section) {
                        return (section.characteristics & 0x20000000) && rva >= section.rva &&
                               std::uint64_t{rva} + width <= std::uint64_t{section.rva} + section.raw_size;
                    });
                };
                for (unsigned hops = 0; pc != expected; ++hops) {
                    detail::task_checkpoint(control);
                    need(hops < 16 && executable(pc, 1), "unsupported or unbacked entry thunk");
                    const auto at = image.file_offset(Rva{pc});
                    need(at.has_value(), "entry thunk has no file backing");
                    const auto opcode = std::to_integer<unsigned>(image.bytes()[*at]);
                    need(opcode == 0xe9 || opcode == 0xeb,
                         "MAP entry disagrees with the executable; unsupported entry thunk");
                    const std::uint32_t width = opcode == 0xe9 ? 5 : 2;
                    need(executable(pc, width) && image.file_offset(Rva{pc}, width).has_value(),
                         "entry thunk crosses file backing");
                    const std::uint32_t raw =
                        opcode == 0xe9 ? u32(image, *at + 1) : std::to_integer<unsigned>(image.bytes()[*at + 1]);
                    const std::int64_t displacement = opcode == 0xe9
                                                          ? std::int64_t{raw} - ((raw & 0x80000000u) ? (1ll << 32) : 0)
                                                          : std::int64_t{raw} - ((raw & 0x80u) ? 256 : 0);
                    const auto next = std::int64_t{pc} + width + displacement;
                    need(next >= 0 && next < image.image_size() && executable(static_cast<std::uint32_t>(next), 1),
                         "entry thunk target is outside initialized executable storage");
                    const auto target = static_cast<std::uint32_t>(next);
                    need(target != pc &&
                             std::ranges::none_of(out.entry_jumps,
                                                  [&](const auto& jump) { return jump.source_rva == target; }),
                         "cyclic entry thunk");
                    out.entry_jumps.push_back({pc, target, static_cast<std::uint8_t>(width)});
                    pc = target;
                }
                out.entry_checked = true;
            }
        }
    }
    const auto storage = regions(image);
    const auto region_at = [&](std::uint32_t rva) {
        auto at = std::upper_bound(storage.begin(), storage.end(), rva,
                                   [](auto value, const auto& region) { return value < region.begin; });
        if (at != storage.begin() && rva < std::prev(at)->end)
            return std::prev(at);
        return storage.end();
    };
    std::size_t work = 0;
    const auto checkpoint = [&] {
        detail::task_checkpoint(control);
        limit(++work <= bounds.placement_work, "placement work limit exceeded");
    };
    std::vector<std::pair<std::uint64_t, std::uint64_t>> initialized, reserved;
    std::uint64_t span_bytes = 0;
    const auto span_charge = [&] {
        span_bytes += 64;
        limit(map.retained_bytes() + 2ull * image.bytes().size() + metadata + span_bytes <= bounds.retained_bytes,
              "group coverage budget exceeded");
    };
    for (const auto& g : map.groups()) {
        checkpoint();
        LinkMapGroupPlacement placed;
        const auto at = segments.find(g.address.segment);
        // The loader makes the stack. WLINK gives it an address, where other sections can be.
        if (at == segments.end() || !g.address.segment || (wlink && g.classification == "STACK"))
            out.unlocated_group_bytes += g.size;
        else {
            const auto begin = std::uint64_t{at->second} + g.address.offset, end = begin + g.size;
            need(begin <= image.image_size() && end <= image.image_size(), "group exceeds the image");
            placed.rva = static_cast<std::uint32_t>(begin);
            ++out.located_groups;
            auto region = std::lower_bound(storage.begin(), storage.end(), begin,
                                           [](const auto& r, auto value) { return r.end <= value; });
            for (; region != storage.end() && region->begin < end; ++region) {
                checkpoint();
                const auto first = std::max(begin, region->begin), last = std::min(end, region->end);
                if (first >= last)
                    continue;
                if (region->file) {
                    span_charge();
                    placed.initialized_bytes += last - first;
                    initialized.emplace_back(first, last);
                } else {
                    span_charge();
                    placed.reserved_bytes += last - first;
                    reserved.emplace_back(first, last);
                }
            }
            placed.unmapped_bytes = g.size - placed.initialized_bytes - placed.reserved_bytes;
        }
        out.groups.push_back(placed);
    }
    for (std::size_t i = 0; i < map.symbols().size(); ++i) {
        const auto& s = map.symbols()[i];
        checkpoint();
        LinkMapSymbolPlacement placed;
        if (inconsistent[i]) {
            ++out.unlocated_symbols;
        } else if (absolute(s)) {
            need(!s.address.segment, "absolute public has a nonzero segment");
            placed.storage = LinkMapStorage::Absolute;
            ++out.absolute_symbols;
        } else if (!s.address.segment) {
            ++out.unlocated_symbols;
        } else {
            const auto rva = s.value - image.image_base();
            placed.rva = rva;
            const auto at = region_at(rva);
            if (at != storage.end()) {
                if (at->file) {
                    placed.storage = LinkMapStorage::Initialized;
                    placed.file_offset = static_cast<std::uint32_t>(std::uint64_t{*at->file} + rva - at->begin);
                    ++out.initialized_symbols;
                } else {
                    placed.storage = LinkMapStorage::Reserved;
                    ++out.reserved_symbols;
                }
            } else {
                const auto end = std::lower_bound(storage.begin(), storage.end(), rva,
                                                  [](const auto& region, auto value) { return region.end < value; });
                if (end != storage.end() && end->end == rva) {
                    placed.storage = LinkMapStorage::Boundary;
                    ++out.boundary_symbols;
                } else {
                    placed.storage = LinkMapStorage::Unmapped;
                    ++out.unmapped_symbols;
                }
            }
        }
        out.symbols.push_back(placed);
    }
    out.initialized_group_bytes = union_bytes(std::move(initialized));
    out.reserved_group_bytes = union_bytes(std::move(reserved));
    detail::task_progress(control, "link-map-bound", records, records);
    return out;
}
} // namespace diffzilla::diff
