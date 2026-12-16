#include "diff_object_order.hpp"
#include "order_runs.hpp"
#include <algorithm>
#include <array>
#include <unordered_map>
#include <unordered_set>
namespace diffzilla::diff
{
namespace
{
using Json = nlohmann::json;
thread_local std::uint64_t order_work = 0;
std::string text(const Json &row, const char *field)
{
    const auto it = row.find(field);
    return it != row.end() && it->is_string() ? it->get<std::string>() : std::string{};
}
std::string object_id(const Json &row, bool input = false)
{
    return text(row, input ? "path" : "input") + '\0' + text(row, "member_identity");
}
struct Original
{
    const ProjectSymbol *symbol;
    std::size_t section;
    bool eligible;
};
struct Anchor
{
    std::size_t row;
    std::uint32_t rva;
    std::uint64_t object;
    std::uint64_t end;
    bool comdat;
};
struct Key
{
    std::size_t object, section;
    bool operator==(const Key &) const = default;
};
struct Hash
{
    std::size_t operator()(const Key &key) const noexcept
    {
        return key.object * 1315423911u + key.section;
    }
};
template <class T, class Value> void address_sort(std::vector<T> &values, Value value,unsigned bits=32)
{
    if (values.size() < 2)
        return;
    std::vector<T> other(values.size());
    for (unsigned shift = 0; shift < bits; shift += 8)
    {
        std::array<std::size_t, 256> starts{};
        for (const auto &item : values)
        {
            ++order_work;
            ++starts[(value(item) >> shift) & 255];
        }
        std::size_t total = 0;
        for (auto &start : starts)
        {
            const auto count = start;
            start = total;
            total += count;
        }
        for (const auto &item : values)
        {
            ++order_work;
            other[starts[(value(item) >> shift) & 255]++] = item;
        }
        values.swap(other);
    }
}
} // namespace
struct ImageOrderModelData
{
    std::unordered_map<std::string_view, std::string_view> symbol_modules;
    std::unordered_map<std::string_view, Original> originals;
    std::vector<std::vector<const ProjectSymbol *>> named;
    std::unordered_set<std::string_view> overlapping;
};
std::shared_ptr<const ImageOrderModelData> image_order_model(
    const ProjectReadView &model, const ImageOrderPositions &positions_index,
    const std::function<bool(const ProjectSymbol &)> &excluded, const NativeTaskControl *control)
{
    auto data = std::make_shared<ImageOrderModelData>();
    std::unordered_map<std::string, std::string_view> allocation_modules;
    for (const auto &allocation : model.contributions())
        allocation_modules.emplace(allocation.id, allocation.module_id);
    for (const auto &symbol : model.symbols())
        if (const auto owner = allocation_modules.find(symbol.contribution_id); owner != allocation_modules.end())
            data->symbol_modules.emplace(std::string_view(symbol.id), owner->second);
    data->named.resize(model.sections().size());
    for (const auto &symbol : model.symbols())
    {
        ++order_work;
        detail::task_checkpoint(control);
        if (!symbol.rva)
            continue;
        const auto section = positions_index.original_section(symbol.id);
        if (!section)
            continue;
        const bool eligible = !symbol.name.empty() && !excluded(symbol);
        data->originals.emplace(std::string_view(symbol.id), Original{&symbol, *section, eligible});
        if (eligible)
            data->named[*section].push_back(&symbol);
    }
    for (auto &symbols : data->named)
        address_sort(symbols, [](const auto *s) { return s->extent_start().value; });
    for (const auto &section : data->named)
    {
        std::uint64_t end = 0;
        const ProjectSymbol *widest = nullptr;
        for (const auto *symbol : section)
        {
            ++order_work;
            if (widest && symbol->extent_start().value < end)
            {
                data->overlapping.insert(widest->id);
                data->overlapping.insert(symbol->id);
            }
            const auto next_end = std::uint64_t(symbol->rva->value) + symbol->size.value_or(1);
            if (next_end > end)
            {
                end = next_end;
                widest = symbol;
            }
        }
    }
    return data;
}
std::size_t image_order_model_bytes(const ImageOrderModelData &data) noexcept
{
    constexpr std::size_t node = 2 * sizeof(void *);
    std::size_t bytes = sizeof(data);
    bytes += data.symbol_modules.size() * (node + sizeof(std::pair<const std::string_view, std::string_view>));
    bytes += data.originals.size() * (node + sizeof(std::pair<const std::string_view, Original>));
    bytes += data.overlapping.size() * (node + sizeof(std::string_view));
    bytes += (data.symbol_modules.bucket_count() + data.originals.bucket_count() + data.overlapping.bucket_count()) *
             sizeof(void *);
    bytes += data.named.capacity() * sizeof(data.named.front());
    for (const auto &section : data.named)
        bytes += section.capacity() * sizeof(const ProjectSymbol *);
    return bytes;
}
bool ImageOrderPositions::better(std::size_t a, std::size_t b) const
{
    return a != none && (b == none || widths_[a] < widths_[b] || (widths_[a] == widths_[b] && a < b));
}
void ImageOrderPositions::insert(std::size_t node, std::uint64_t lo, std::uint64_t hi, std::uint64_t begin,
                                 std::uint64_t end, std::size_t section)
{
    ++order_work;
    if (begin <= lo && hi <= end)
    {
        if (better(section, nodes_[node].best))
            nodes_[node].best = section;
        return;
    }
    const auto mid = lo + (hi - lo) / 2;
    for (unsigned side = 0; side < 2; ++side)
    {
        const auto first = side ? mid : lo, last = side ? hi : mid;
        if (begin >= last || end <= first)
            continue;
        if (nodes_[node].child[side] == none)
        {
            const auto next = nodes_.size();
            nodes_.emplace_back();
            nodes_[node].child[side] = next;
        }
        insert(nodes_[node].child[side], first, last, begin, end, section);
    }
}
ImageOrderPositions::ImageOrderPositions(ProjectReadView model, const NativeTaskControl *control)
    : model_(std::move(model)), nodes_(1)
{
    order_work = 0;
    std::unordered_map<StableId, std::size_t> sections, allocations;
    for (std::size_t n = 0; n < model_.sections().size(); ++n)
    {
        detail::task_checkpoint(control);
        const auto &s = model_.sections()[n];
        widths_.push_back(s.end - s.start.value);
        sections.emplace(s.id, n);
        if (s.end > s.start.value)
            insert(0, 0, std::uint64_t{1} << 32, s.start.value, s.end, n);
    }
    for (const auto &allocation : model_.contributions())
    {
        ++order_work;
        allocations.emplace(allocation.id, sections.at(allocation.section_id));
    }
    for (const auto &symbol : model_.symbols())
        if (symbol.rva)
        {
            ++order_work;
            detail::task_checkpoint(control);
            std::optional<std::size_t> at;
            if (const auto owner = allocations.find(symbol.contribution_id); owner != allocations.end())
                at = owner->second;
            else
                at = section(*symbol.rva);
            if (at)
                originals_.emplace(symbol.id, Position{symbol.rva->value, *at});
        }
}
std::optional<std::size_t> ImageOrderPositions::section(Rva rva) const
{
    std::size_t node = 0, best = none;
    for (int bit = 31; bit >= -1; --bit)
    {
        ++order_work;
        if (better(nodes_[node].best, best))
            best = nodes_[node].best;
        if (bit < 0)
            break;
        const auto child = nodes_[node].child[(rva.value >> bit) & 1];
        if (child == none)
            break;
        node = child;
    }
    return best == none ? std::nullopt : std::optional(best);
}
std::optional<std::size_t> ImageOrderPositions::original_section(const StableId &id) const
{
    const auto at = originals_.find(id);
    return at == originals_.end() ? std::nullopt : std::optional(at->second.section);
}
void ImageOrderPositions::add(Json &row, const Object &object, std::size_t index) const
{
    ++order_work;
    if (index >= object.symbols().size())
        return;
    const auto &symbol = object.symbols()[index];
    if (!symbol.section)
        return;
    std::optional<std::uint32_t> rva;
    std::optional<std::size_t> at;
    if (const auto found = originals_.find(text(row, "symbol_id")); found != originals_.end())
    {
        rva = found->second.rva;
        at = found->second.section;
    }
    else if (text(row, "pairing_rule") == "link" && row.contains("captured_target_rva"))
    {
        rva = row.at("captured_target_rva").get<std::uint32_t>();
        at = section(Rva{*rva});
    }
    if (!rva || !at)
        return;
    row["position_in_object"] = {{"section", *symbol.section}, {"offset", symbol.value}};
    row["position_in_original"] = {{"section", model_.sections()[*at].id}, {"rva", *rva}};
}

std::uint64_t image_order_work() noexcept
{
    return order_work;
}
void add_object_order(const ProjectReadView &model, const std::function<const detail::NamedSymbolIndex &()> &names,
                      std::span<const Object *const> objects, Json &rows, Json &inputs,
                      const std::function<bool(const ProjectSymbol &)> &excluded, const NativeTaskControl *control,
                      const ImageOrderPositions *positions_index,
                      std::shared_ptr<const ImageOrderModelData> model_data)
{
    (void)names;
    std::optional<ImageOrderPositions> local_positions;
    if (!positions_index)
    {
        local_positions.emplace(model, control);
        positions_index = &*local_positions;
    }
    if (!model_data)
        model_data = image_order_model(model, *positions_index, excluded, control);
    const auto &symbol_modules = model_data->symbol_modules;
    const auto &originals = model_data->originals;
    const auto &named = model_data->named;
    const auto &overlapping = model_data->overlapping;
    std::unordered_map<std::string_view, std::size_t> contributed_by;
    std::unordered_map<std::string, std::size_t> positions;
    std::vector<std::unordered_set<std::string_view>> defined(inputs.size());
    for (std::size_t n = 0; n < inputs.size(); ++n)
    {
        ++order_work;
        positions.emplace(object_id(inputs[n], true), n);
        inputs[n]["order"] = {{"out_of_order", Json::array()},
                              {"not_one_block", Json::array()},
                              {"complete", !inputs[n].contains("definitions_out_of_date") && n < objects.size() &&
                                               objects[n] != nullptr}};
    }
    std::unordered_map<Key, std::vector<Anchor>, Hash> groups;
    std::vector<Key> group_order;
    for (std::size_t n = 0; n < rows.size(); ++n)
    {
        ++order_work;
        auto &row = rows[n];
        if (row.value("own", false) || !row.contains("base_symbol_index"))
            continue;
        const auto input = positions.find(object_id(row));
        if (input == positions.end() || input->second >= objects.size() || !objects[input->second])
            continue;
        if (!row.value("comdat_representative", true) ||
            (row.contains("ownership") && row.at("ownership").value("finding", std::string{}) == "defined-elsewhere"))
            continue;
        const auto id = text(row, "symbol_id");
        if (const auto owner = symbol_modules.find(std::string_view(id));
            owner != symbol_modules.end() && owner->second != text(inputs[input->second], "module_id"))
            continue;
        if (overlapping.contains(std::string_view(id)))
        {
            inputs[input->second]["order"]["complete"] = false;
            continue;
        }
        const auto &object = *objects[input->second];
        const auto index = row.at("base_symbol_index").get<std::size_t>();
        if (index >= object.symbols().size())
            continue;
        const auto &symbol = object.symbols()[index];
        if (!symbol.section)
            continue;
        const auto original = originals.find(std::string_view(text(row, "symbol_id")));
        std::optional<std::uint32_t> rva;
        std::optional<std::size_t> section;
        bool eligible = true;
        if (original != originals.end())
        {
            rva = original->second.symbol->rva->value;
            section = original->second.section;
            eligible = original->second.eligible;
            defined[input->second].insert(original->first);
            contributed_by.try_emplace(original->first, input->second);
        }
        else if (text(row, "pairing_rule") == "link" && row.contains("captured_target_rva"))
        {
            rva = row.at("captured_target_rva").get<std::uint32_t>();
            section = positions_index->section(Rva{*rva});
        }
        if (!rva || !section)
            continue;
        positions_index->add(row, object, index);
        if (!eligible)
            continue;
        const auto key = (std::uint64_t(*symbol.section) << 32) | symbol.value;
        const auto length = row.value("target_bytes", std::uint64_t{1});
        const bool comdat = (object.sections()[*symbol.section].characteristics & 0x1000) != 0 ||
                            object.sections()[*symbol.section].selection != 0;
        const Key group_key{input->second, *section};
        auto [group, inserted] = groups.try_emplace(group_key);
        if (inserted)
            group_order.push_back(group_key);
        group->second.push_back({n, *rva, key, std::uint64_t(*rva) + std::max<std::uint64_t>(1, length), comdat});
    }
    for (const auto &key : group_order)
    {
        auto &anchors = groups.at(key);
        detail::task_checkpoint(control);
        address_sort(anchors, [](const auto &a) { return a.rva; });
        auto object_order=anchors;address_sort(object_order,[](const auto& a){return a.object;},64);
        std::unordered_map<std::size_t,std::size_t> object_positions;
        for(std::size_t n=0;n<object_order.size();++n){++order_work;object_positions.emplace(object_order[n].row,n+1);}
        for(std::size_t n=0;n<anchors.size();++n){++order_work;rows[anchors[n].row]["order_positions"]={{"object",object_positions.at(anchors[n].row)},{"original",n+1},{"total",anchors.size()}};}
        std::vector<std::uint64_t> keys;
        keys.reserve(anchors.size());
        bool comdat = false;
        std::uint64_t end = 0;
        for (const auto &a : anchors)
        {
            ++order_work;
            keys.push_back(a.object);
            comdat = comdat || a.comdat;
            end = std::max(end, a.end);
        }
        const auto ordered = longest_increasing_run(keys, &order_work, [&] { detail::task_checkpoint(control); });
        const auto runs = displaced_runs(
            anchors.size(), [&](auto n) { return ordered[n]; }, [](auto, auto) { return true; }, &order_work);

        for (const auto &run : runs)
            for (auto n = run.begin; n < run.end; ++n)
            {
                ++order_work;
                auto &row = rows[anchors[n].row];
                row["out_of_order"] = true;
                const auto basis = (anchors[n].comdat || (run.before < anchors.size() && anchors[run.before].comdat))
                                       ? "section-order"
                                       : "object-order";
                Json item{{"symbol", row.value("symbol_id", Json(nullptr))},
                          {"name", row.at("name")},
                          {"rva", anchors[n].rva},
                          {"basis", basis}};
                if (run.before < anchors.size())
                    item["should_come_before"] = rows[anchors[run.before].row].at("name");
                row["order"] = item;
                inputs[key.object]["order"]["out_of_order"].push_back(std::move(item));
            }
        if (anchors.empty())
            continue;
        auto &intruders = inputs[key.object]["order"]["not_one_block"];
        const auto &all = named[key.section];
        auto at = std::ranges::lower_bound(all, anchors.front().rva, {}, [](const auto *s) { return s->extent_start().value; });
        for (; at != all.end() && (*at)->extent_start().value < end; ++at)
        {
            ++order_work;
            const auto owner = symbol_modules.find(std::string_view((*at)->id));
            const auto supplied = contributed_by.find(std::string_view((*at)->id));
            if (overlapping.contains(std::string_view((*at)->id)) ||
                (owner != symbol_modules.end() && owner->second != text(inputs[key.object], "module_id")) ||
                (supplied != contributed_by.end() && supplied->second != key.object))
                continue;
            if (defined[key.object].contains(std::string_view((*at)->id)))
                continue;
            if (intruders.size() == 32)
            {
                inputs[key.object]["order"]["intruders_complete"] = false;
                break;
            }
            intruders.push_back({{"symbol", (*at)->id}, {"name", (*at)->name}, {"rva", (*at)->rva->value}});
        }
    }
}
std::string object_order_text(const Json &inputs)
{
    std::string result;
    for (const auto &input : inputs)
        if (input.contains("order"))
        {
            for (const auto &item : input.at("order").at("out_of_order"))
            {
                result += input.at("path").get<std::string>() + ": " + item.at("name").get<std::string>() +
                          " is out of order";
                if (item.contains("should_come_before"))
                    result += ": should come before " + item.at("should_come_before").get<std::string>();
                if (item.at("basis") == "section-order")
                    result += " by COMDAT section order";
                result += ".\n";
            }
            for (const auto &item : input.at("order").at("not_one_block"))
                result += input.at("path").get<std::string>() + ": Not one block. " +
                          item.at("name").get<std::string>() + " is between its symbols in the original.\n";
        }
    return result;
}
} // namespace diffzilla::diff
