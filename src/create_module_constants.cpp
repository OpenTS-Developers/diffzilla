#include "create_module_constants.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>

namespace diffzilla::diff
{
namespace
{
// Where a field of the original leads, if no symbol of the mapping is its target.
std::optional<std::uint32_t> unnamed_target(const Reference& field, const PeImage& image)
{
    if (field.target_absolute_value || (!field.native_target.empty() && !field.native_target.starts_with("anchor:"))) return {};
    const auto address = field.observed_address ? std::int64_t(*field.observed_address)
        : field.target_address ? std::int64_t(*field.target_address) + field.addend : std::int64_t{};
    if (address < image.image_base() || address - image.image_base() >= image.image_size()) return {};
    return static_cast<std::uint32_t>(address - image.image_base());
}
} // namespace

CreateModuleConstants::CreateModuleConstants(const ProjectReadView& model, const PeImage& image, const CreateModuleCapture& capture,
                                             const std::function<StableId(const CreateModuleInput&)>& module_of,
                                             const NativeTaskControl* control)
    : image_(image)
{
    std::unordered_map<std::string_view, const Module*> modules;
    for (const auto& module : model.modules()) modules.emplace(module.id, &module);
    const auto module_name = [&](const std::string& id) {
        const auto at = modules.find(id);
        return at == modules.end() ? id : at->second->name;
    };
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        ids_.emplace(symbol.id, &symbol);
        if (const auto [at, added] = names_.emplace(symbol.name, &symbol); !added) at->second = nullptr;
    }
    std::unordered_map<std::string_view, const std::string*> owners;
    for (const auto& contribution : model.contributions()) {
        detail::task_checkpoint(control);
        const auto& owner = *module_ids_.insert(contribution.module_id).first;
        owners.emplace(contribution.id, &owner);
        const auto end = std::uint64_t{contribution.rva.value} + contribution.size;
        taken_.push_back({contribution.rva.value, end, &owner, {contribution.rva.value, end, "constants-overlap",
            "Module " + module_name(owner) + " owns bytes here."}});
    }
    for (const auto& section : model.sections()) {
        starts_.emplace(section.start.value, nullptr);
        starts_.emplace(section.end, nullptr);
    }
    for (const auto& symbol : model.symbols()) {
        if (!symbol.rva) continue;
        const auto at = owners.find(symbol.contribution_id);
        const std::uint64_t begin = symbol.extent_start().value, end = std::max(symbol.extent_end(), std::uint64_t{symbol.rva->value} + 1);
        // The allocation of the same module already leaves out a symbol that the module owns.
        taken_.push_back({begin, end, at == owners.end() ? nullptr : at->second, {begin, end, "constants-with-a-name",
            "The mapping has " + (symbol.display_name.empty() ? symbol.name : symbol.display_name) + " here, and your object has no name for it."}});
        // An allocation shows where its last variable ends.
        if (!symbol.size && symbol.kind != SymbolKind::Function && at == owners.end()) open_names_.emplace(symbol.rva->value, &symbol);
    }
    for (const auto& reference : model.references()) {
        if (reference.state == diffzilla::ReferenceState::Rejected || !reference.observed_target
            || (!reference.target_id.empty() && !reference.target_id.starts_with("anchor:"))) continue;
        if (const auto at = owners.find(reference.contribution_id); at != owners.end())
            uses_.push_back({reference.observed_target->value, at->second, "module " + module_name(*at->second)});
    }
    for (const auto& input : capture.objects) {
        detail::task_checkpoint(control);
        auto module = module_of(input);
        const auto& owner = owners_.emplace(input.key, module.empty() ? input.key : std::move(module)).first->second;
        const auto shown = modules.contains(owner) ? "module " + module_name(owner) : input.path;
        for (const auto& symbol : input.symbols()) {
            if (symbol.symbol.empty() || !symbol.captured) continue;
            // The mapping can lack the size that the comparison knows.
            if (const auto end = std::uint64_t{symbol.start.value} + symbol.size; symbol.size) {
                open_names_.erase(symbol.entry().value);
                taken_.push_back({symbol.start.value, end, nullptr, {symbol.start.value, end, "constants-with-a-name",
                    "The mapping has " + symbol.name + " here, and your object has no name for it."}});
            }
            for (const auto& field : symbol.data_fields)
                if (field.own_section && field.original_is_address) uses_.push_back({field.original_value - image.image_base(), &owner, shown});
            for (const auto& field : symbol.fields)
                if (const auto rva = unnamed_target(field, image)) uses_.push_back({*rva, &owner, shown});
        }
        if (!input.constants) continue;
        // Everything between two places at one distance is in this object's segment.
        struct Reach { std::uint32_t begin = UINT32_MAX, end = 0; bool identical = false; std::set<std::uint32_t> offsets; };
        std::map<std::pair<std::uint32_t, std::int64_t>, Reach> reached;
        for (const auto& place : *input.constants) {
            auto& reach = reached[{place.section, std::int64_t{place.rva} - place.offset}];
            reach.begin = std::min(reach.begin, place.rva);
            reach.end = std::max(reach.end, place.rva);
            reach.identical |= place.identical;
            reach.offsets.insert(place.offset);
        }
        const auto several = [&](std::uint32_t section) {
            return std::ranges::any_of(reached, [&](const auto& entry) { return entry.first.first == section && entry.second.offsets.size() > 1; });
        };
        for (const auto& [key, reach] : reached)
            if (reach.offsets.size() > 1 || (reach.identical && !several(key.first)))
                taken_.push_back({reach.begin, std::uint64_t{reach.end} + 1, &owner, {reach.begin, std::uint64_t{reach.end} + 1, "constants-in-several-objects",
                    "The constants of " + input.path + " are here too. Compare without the object that is not in the original."}});
    }
    std::ranges::sort(uses_, [](const auto& a, const auto& b) { return std::tie(a.rva, a.shown) < std::tie(b.rva, b.shown); });
    for (const auto& entry : taken_) starts_.emplace(entry.begin, entry.obstacle.code == "constants-in-several-objects" ? entry.owner : nullptr);
    std::ranges::sort(taken_, [](const auto& a, const auto& b) {
        return std::tie(a.begin, a.end, a.obstacle.code, a.obstacle.reason) < std::tie(b.begin, b.end, b.obstacle.code, b.obstacle.reason);
    });
    for (const auto& entry : taken_) reach_.push_back(std::max(entry.end, reach_.empty() ? 0 : reach_.back()));
}

std::vector<ConstantRange> CreateModuleConstants::find(const CreateModuleInput& input, const Object& object, const NativeTaskControl* control) const
{
    const auto& owner = owner_of(input);
    std::unordered_map<std::size_t, const CreateModuleSymbol*> paired;
    auto places = input.constants ? *input.constants : std::vector<ConstantPlace>{};
    for (const auto& symbol : input.symbols()) {
        if (symbol.symbol.empty() || !symbol.captured || !symbol.ordinary || symbol.definition >= object.symbols().size()) continue;
        paired.emplace(symbol.definition, &symbol);
        const auto& record = object.symbols()[symbol.definition];
        if (symbol.code || symbol.comdat || symbol.storage == Storage::Bss || !record.section) continue;
        // A named variable is in the segment too.
        places.push_back({static_cast<std::uint32_t>(*record.section), record.value, symbol.entry().value, symbol.score.percentages[0] == 100});
        // Its pointers, such as those of a table of texts, show where constants are.
        for (const auto& field : object.sections()[*record.section].relocations) {
            if (field.raw_type != 6 || field.offset < record.value || field.offset - record.value + 4ull > symbol.size) continue;
            const auto& target = object.symbols()[field.target];
            if (!target.section_symbol || !target.section || field.addend < 0 || target.value + field.addend > UINT32_MAX) continue;
            const Rva source{symbol.entry().value + (field.offset - record.value)};
            if (!image_.file_offset(source, 4)) continue;
            const auto bytes = image_.read(source, 4);
            std::uint32_t value = 0;
            for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
            if (value >= image_.image_base() && value - image_.image_base() < image_.image_size())
                places.push_back({static_cast<std::uint32_t>(*target.section), static_cast<std::uint32_t>(target.value + field.addend),
                                  value - image_.image_base(), false, true});
        }
    }
    const auto mapped = [&](std::size_t index) -> const ProjectSymbol* {
        const auto& symbol = object.symbols()[index];
        if (symbol.section_symbol) return nullptr;
        if (const auto at = paired.find(index); at != paired.end()) return ids_.at(at->second->symbol);
        const auto at = names_.find(symbol.name);
        return at == names_.end() ? nullptr : at->second;
    };
    const auto uses = [&](std::uint64_t begin, std::uint64_t end) {
        const auto first = std::ranges::lower_bound(uses_, begin, {}, &Use::rva);
        return std::ranges::subrange(first, std::ranges::lower_bound(first, uses_.end(), end, {}, &Use::rva));
    };
    ConstantSurroundings around;
    around.place_of = [&](std::size_t index) -> std::optional<std::uint32_t> {
        const auto* symbol = mapped(index);
        return symbol && symbol->rva ? std::optional(symbol->rva->value) : std::nullopt;
    };
    around.referenced = [&](std::uint64_t begin, std::uint64_t end) {
        return std::ranges::any_of(uses(begin, end), [&](const Use& use) { return *use.owner == owner; });
    };
    around.obstacles = [&](std::uint64_t begin, std::uint64_t end) {
        std::vector<ConstantObstacle> out;
        const auto last = std::ranges::lower_bound(taken_, end, {}, &Taken::begin);
        for (auto n = static_cast<std::size_t>(last - taken_.begin()); n-- && reach_[n] > begin;) {
            const auto& entry = taken_[n];
            if (entry.end <= begin) continue;
            const bool own = entry.owner && *entry.owner == owner;
            // The object's own constants are what this looks for, and its named symbols are in an allocation.
            if (own && entry.obstacle.code != "constants-overlap") continue;
            out.push_back(entry.obstacle);
            out.back().own = own;
        }
        // A variable without a size can be an array that goes on up to the next thing that is known. The constants of this
        // module are not known yet.
        if (auto open = open_names_.lower_bound(static_cast<std::uint32_t>(begin)); open != open_names_.begin()) {
            const auto& [rva, name] = *--open;
            auto next = starts_.lower_bound({std::uint64_t{rva} + 1, nullptr});
            while (next != starts_.end() && next->second && *next->second == owner) ++next;
            if (next != starts_.end() && next->first > begin)
                out.push_back({begin, begin + 1, "constants-with-a-name", "The mapping has " +
                    (name->display_name.empty() ? name->name : name->display_name) +
                    " in front of these bytes without its size, so it can be an array that has them.", false, true});
        }
        std::string previous;
        for (const auto& use : uses(begin, end))
            if (*use.owner != owner && use.shown != previous) {
                previous = use.shown;
                out.push_back({use.rva, std::uint64_t{use.rva} + 1, "constants-used-elsewhere",
                    "In the original, " + use.shown + " also leads to these bytes, and a constant without a name belongs to one module.", false, true});
            }
        return out;
    };
    auto ranges = find_constant_ranges(object, image_, std::move(places), around, control);
    for (auto& range : ranges)
        for (auto& field : range.fields)
            if (const auto* symbol = mapped(field.target)) field.symbol = symbol->id;
    return ranges;
}
} // namespace diffzilla::diff
