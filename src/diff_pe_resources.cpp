#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <tuple>
namespace diffzilla::diff
{
namespace
{
struct Limit {
    const char* message;
};
struct Work {
    const PeResourceCompareLimits& limits;
    const NativeTaskControl* control;
    std::size_t bytes = 4096, used = 0, paths = 0;
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - bytes)
            throw Limit{"Resource comparison retention limit reached" DIFFZILLA_SHARED_INPUT_LIMIT};
        bytes += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - used)
            throw Limit{"Resource comparison work limit reached"};
        const auto before = used;
        used += n;
        if ((before >> 10) != (used >> 10))
            detail::task_checkpoint(control);
    }
    bool equal(std::string_view a, std::string_view b)
    {
        step(a.size() == b.size() ? a.size() + 1 : 1);
        return a == b;
    }
    bool equal(std::u16string_view a, std::u16string_view b)
    {
        step(a.size() == b.size() ? a.size() + 1 : 1);
        return a == b;
    }
};
struct Less {
    Work* work;
    bool operator()(std::string_view a, std::string_view b) const
    {
        work->step(std::min(a.size(), b.size()) + 1);
        return a < b;
    }
};
void number(std::string& key, std::uint32_t n)
{
    for (unsigned b = 0; b < 4; ++b)
        key += static_cast<char>((n >> (8 * b)) & 255);
}
void append(std::string& key, const PeResourceName& name, Work& work)
{
    work.step(name.named ? name.text.size() + 1 : 1);
    key += name.named ? 'N' : 'I';
    if (!name.named)
        number(key, name.id);
    else {
        number(key, static_cast<std::uint32_t>(name.text.size()));
        for (const auto c : name.text) {
            key += static_cast<char>(c & 255);
            key += static_cast<char>(c >> 8);
        }
    }
}
struct Item {
    std::size_t count = 0, index = 0;
    bool tainted = false;
};
struct Event {
    std::string key;
    bool directory;
};
struct Inventory {
    std::map<std::string, Item, Less> directories, resources;
    std::vector<Event> order;
    Inventory(Work& work) : directories(Less{&work}), resources(Less{&work}) {}
};
void add(Inventory& out, std::string_view key, bool directory, std::size_t index, bool tainted, Work& work)
{
    if (work.paths == work.limits.paths)
        throw Limit{"Resource logical path expansion limit reached"};
    ++work.paths;
    work.charge(1024 + 4 * key.size());
    out.order.push_back({std::string(key), directory});
    auto& map = directory ? out.directories : out.resources;
    const auto [at, inserted] = map.try_emplace(std::string(key));
    (void)inserted;
    auto& value = at->second;
    ++value.count;
    value.index = index;
    value.tainted |= tainted;
}
Inventory inventory(const PeResourceLayout& layout, Work& work)
{
    Inventory out(work);
    if (layout.state() == PeResourceState::NotPresent)
        return out;
    std::string key;
    const auto visit = [&](auto&& self, std::size_t node, bool tainted, std::size_t depth) -> void {
        work.step();
        if (depth > 128)
            throw Limit{"Resource logical path depth limit reached"};
        add(out, key, true, node, tainted, work);
        for (const auto& entry : layout.directories()[node].entries) {
            work.step();
            const auto before = key.size();
            const auto extra = 5 + entry.name.text.size() * 2;
            // A path buffer can grow before it becomes a retained map/event key.
            work.charge(extra * 2);
            append(key, entry.name, work);
            if (entry.subdirectory)
                self(self, entry.target, tainted || entry.duplicate_key, depth + 1);
            else
                add(out, key, false, entry.target, tainted || entry.duplicate_key, work);
            key.resize(before);
        }
    };
    visit(visit, 0, false, 1);
    return out;
}
bool records(const PeResourceLayout& a, const PeResourceLayout& b, Work& work)
{
    if (a.directory() != b.directory() || a.directories().size() != b.directories().size() ||
        a.data_entries().size() != b.data_entries().size())
        return false;
    for (std::size_t n = 0; n < a.directories().size(); ++n) {
        work.step();
        const auto& x = a.directories()[n];
        const auto& y = b.directories()[n];
        if (std::tie(x.offset, x.characteristics, x.timestamp, x.major, x.minor, x.named_count, x.id_count) !=
                std::tie(y.offset, y.characteristics, y.timestamp, y.major, y.minor, y.named_count, y.id_count) ||
            x.entries.size() != y.entries.size())
            return false;
        for (std::size_t e = 0; e < x.entries.size(); ++e) {
            work.step();
            const auto& p = x.entries[e];
            const auto& q = y.entries[e];
            if (p.offset != q.offset || p.raw_name != q.raw_name || p.raw_target != q.raw_target ||
                !work.equal(p.name.text, q.name.text))
                return false;
        }
    }
    for (std::size_t n = 0; n < a.data_entries().size(); ++n) {
        work.step();
        const auto& x = a.data_entries()[n];
        const auto& y = b.data_entries()[n];
        if (std::tie(x.offset, x.data_rva, x.size, x.codepage, x.reserved) !=
            std::tie(y.offset, y.data_rva, y.size, y.codepage, y.reserved))
            return false;
    }
    return true;
}
struct Verdict {
    bool different = false, unknown = false;
    void add(std::optional<bool> value)
    {
        different |= value == false;
        unknown |= !value.has_value();
    }
    std::optional<bool> get() const
    {
        return different ? std::optional(false) : unknown ? std::nullopt : std::optional(true);
    }
};
template <class Map, class F> void join(const Map& a, const Map& b, Work& work, F use)
{
    auto x = a.begin(), y = b.begin();
    const auto less = a.key_comp();
    while (x != a.end() || y != b.end()) {
        work.step();
        if (y == b.end() || (x != a.end() && less(x->first, y->first))) {
            use(x->first, &x->second, nullptr);
            ++x;
        } else if (x == a.end() || less(y->first, x->first)) {
            use(y->first, nullptr, &y->second);
            ++y;
        } else {
            use(x->first, &x->second, &y->second);
            ++x;
            ++y;
        }
    }
}
std::optional<bool> content(const PeResourceData& a, const PeResourceData& b, Work& work)
{
    if (a.size != b.size)
        return false;
    if (!a.payload_sha256 || !b.payload_sha256)
        return {};
    return work.equal(*a.payload_sha256, *b.payload_sha256);
}
struct Slot {
    std::uint32_t rva;
    std::string_view key;
};
std::optional<bool> start_order(const Inventory& a, const Inventory& b, const PeResourceLayout& target,
                                const PeResourceLayout& base, Work& work)
{
    for (const auto* items : {&a.resources, &b.resources})
        for (const auto& [key, item] : *items) {
            (void)key;
            work.step();
            if (item.count != 1 || item.tainted)
                return {};
        }
    if (a.resources.size() != b.resources.size())
        return false;
    work.charge((a.resources.size() + b.resources.size()) * 3 * sizeof(Slot));
    std::vector<Slot> x, y;
    for (const auto& [key, item] : a.resources) {
        const auto& data = target.data_entries()[item.index];
        if (data.payload_state == PeResourceState::Malformed)
            return {};
        if (data.size)
            x.push_back({data.data_rva, key});
    }
    for (const auto& [key, item] : b.resources) {
        const auto& data = base.data_entries()[item.index];
        if (data.payload_state == PeResourceState::Malformed)
            return {};
        if (data.size)
            y.push_back({data.data_rva, key});
    }
    if (x.size() != y.size())
        return false;
    const auto sort = [&](auto& slots) {
        std::sort(slots.begin(), slots.end(), [&](auto p, auto q) {
            work.step();
            if (p.rva != q.rva)
                return p.rva < q.rva;
            work.step(std::min(p.key.size(), q.key.size()) + 1);
            return p.key < q.key;
        });
    };
    sort(x);
    sort(y);
    for (std::size_t n = 0; n < x.size(); ++n) {
        work.step();
        if (!work.equal(x[n].key, y[n].key) || (n && ((x[n].rva == x[n - 1].rva) != (y[n].rva == y[n - 1].rva))))
            return false;
    }
    return true;
}
void logical(PeResourceComparison& out, const PeResourceLayout& target, const PeResourceLayout& base, Work& work)
{
    const auto a = inventory(target, work), b = inventory(base, work);
    bool order = a.order.size() == b.order.size();
    for (std::size_t n = 0; order && n < a.order.size(); ++n) {
        work.step();
        order = a.order[n].directory == b.order[n].directory && work.equal(a.order[n].key, b.order[n].key);
    }
    Verdict fields, timestamps;
    join(a.directories, b.directories, work, [&](auto, const Item* x, const Item* y) {
        if (!x || !y) {
            fields.add(false);
            timestamps.add(false);
            return;
        }
        if (x->count != 1 || y->count != 1 || x->tainted || y->tainted) {
            fields.add({});
            timestamps.add({});
            return;
        }
        const auto& p = target.directories()[x->index];
        const auto& q = base.directories()[y->index];
        fields.add(std::tie(p.characteristics, p.major, p.minor, p.named_count, p.id_count) ==
                   std::tie(q.characteristics, q.major, q.minor, q.named_count, q.id_count));
        timestamps.add(p.timestamp == q.timestamp);
    });
    PeResourceComparison result;
    result.target_sha256 = out.target_sha256;
    result.base_sha256 = out.base_sha256;
    result.tree_order_equal = order;
    result.directory_fields_equal = fields.get();
    result.timestamps_equal = timestamps.get();
    std::uint64_t matched = 0, left = 0, right = 0, ambiguous = 0, equal = 0, different = 0, unknown = 0;
    Verdict bytes, layout, codepages, reserved;
    bool same_set = true;
    join(a.resources, b.resources, work, [&](std::string_view key, const Item* x, const Item* y) {
        work.charge(512 + 2 * key.size());
        PeResourceMatch row;
        row.key = key;
        row.target_occurrences = x ? x->count : 0;
        row.base_occurrences = y ? y->count : 0;
        const auto common = std::min(row.target_occurrences, row.base_occurrences);
        matched += common;
        left += row.target_occurrences - common;
        right += row.base_occurrences - common;
        same_set &= row.target_occurrences == row.base_occurrences;
        if (x && x->count == 1)
            row.target = x->index;
        if (y && y->count == 1)
            row.base = y->index;
        row.ambiguous = (x && (x->count != 1 || x->tainted)) || (y && (y->count != 1 || y->tainted));
        if (!x || !y) {
            row.content_equal = false;
            row.declared_layout_equal = false;
            row.codepage_equal = false;
            row.reserved_equal = false;
        } else if (row.ambiguous) {
            ambiguous += common;
            unknown += common;
        } else {
            const auto& p = target.data_entries()[x->index];
            const auto& q = base.data_entries()[y->index];
            row.content_equal = content(p, q, work);
            row.declared_layout_equal = p.data_rva == q.data_rva && p.size == q.size;
            row.codepage_equal = p.codepage == q.codepage;
            row.reserved_equal = p.reserved == q.reserved;
            if (row.content_equal == true)
                ++equal;
            else if (row.content_equal == false)
                ++different;
            else
                ++unknown;
        }
        if (row.target_occurrences != row.base_occurrences) {
            bytes.add(false);
            layout.add(false);
            codepages.add(false);
            reserved.add(false);
        }
        bytes.add(row.content_equal);
        layout.add(row.declared_layout_equal);
        codepages.add(row.codepage_equal);
        reserved.add(row.reserved_equal);
        result.rows.push_back(std::move(row));
    });
    result.resource_set_equal = same_set;
    result.payload_content_equal = bytes.get();
    result.declared_payload_layout_equal = layout.get();
    result.codepages_equal = codepages.get();
    result.reserved_fields_equal = reserved.get();
    result.declared_payload_start_order_equal = start_order(a, b, target, base, work);
    result.matched_resources = matched;
    result.target_only_resources = left;
    result.base_only_resources = right;
    result.ambiguous_resources = ambiguous;
    result.equal_payloads = equal;
    result.different_payloads = different;
    result.unknown_payloads = unknown;
    result.inventory_complete = true;
    result.raw_records_equal = out.raw_records_equal;
    out = std::move(result);
}
} // namespace
void validate_pe_resource_compare_limits(const PeResourceCompareLimits& l)
{
    if (l.retained_bytes < 4096 || l.retained_bytes > 256ull * 1024 * 1024 || !l.work || l.work > 128000000 ||
        !l.paths || l.paths > 1000000)
        throw ValidationError("Invalid PE resource comparison limits");
}
PeResourceComparison compare_pe_resources(const PeResourceLayout& public_target, const PeResourceLayout& public_base,
                                          const PeResourceCompareLimits& public_limits,
                                          const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_pe_resource_compare_limits(limits);
    const auto target = public_target, base = public_base;
    NativeTaskControl owned;
    if (public_control) {
        owned.stop_token = public_control->stop_token;
        owned.progress = public_control->progress;
    }
    const auto* control = &owned;
    PeResourceComparison out;
    out.target_sha256 = target.sha256();
    out.base_sha256 = base.sha256();
    detail::task_progress(control, "pe-resource-comparison-owned", 0, 1);
    const auto known = [](PeResourceState s) {
        return s == PeResourceState::NotPresent || s == PeResourceState::Complete;
    };
    if (!known(target.state()) || !known(base.state())) {
        out.problem = "Both resource graphs must be complete for logical comparison";
        detail::task_progress(control, "pe-resource-comparison-ready", 1, 1);
        return out;
    }
    Work work{limits, control};
    try {
        out.raw_records_equal = records(target, base, work);
        logical(out, target, base, work);
    } catch (const Limit& error) {
        out.limited = true;
        out.problem = error.message;
    }
    out.retained_bytes = work.bytes;
    detail::task_progress(control, "pe-resource-comparison-ready", 1, 1);
    return out;
}
std::string escaped_resource_path(std::string_view key)
{
    if (key.size() > 1024 * 1024)
        throw ExportLimitError("Resource path presentation limit reached");
    std::string out;
    std::size_t at = 0;
    constexpr char hex[] = "0123456789abcdef";
    const auto number = [&]() {
        if (key.size() - at < 4)
            throw ValidationError("Invalid framed resource path");
        std::uint32_t n = 0;
        for (unsigned b = 0; b < 4; ++b)
            n |= std::uint32_t{static_cast<unsigned char>(key[at++])} << (8 * b);
        return n;
    };
    if (key.empty())
        return "root";
    while (at < key.size()) {
        if (!out.empty())
            out += '/';
        const auto kind = key[at++];
        const auto value = number();
        if (kind == 'I') {
            char buffer[16];
            const auto text = std::to_chars(buffer, buffer + sizeof(buffer), value);
            out += '#';
            out.append(buffer, text.ptr);
        } else if (kind == 'N') {
            if (value > (key.size() - at) / 2)
                throw ValidationError("Invalid framed resource name");
            out += "name:\"";
            for (std::uint32_t n = 0; n < value; ++n) {
                const auto unit =
                    static_cast<std::uint16_t>(static_cast<unsigned char>(key[at]) |
                                               (std::uint32_t{static_cast<unsigned char>(key[at + 1])} << 8));
                at += 2;
                if (unit >= 32 && unit <= 126 && unit != '\\' && unit != '\"' && unit != '/')
                    out += static_cast<char>(unit);
                else {
                    out += "\\u";
                    for (int shift = 12; shift >= 0; shift -= 4)
                        out += hex[(unit >> shift) & 15];
                }
            }
            out += '\"';
        } else
            throw ValidationError("Invalid framed resource path tag");
    }
    return out;
}
} // namespace diffzilla::diff
