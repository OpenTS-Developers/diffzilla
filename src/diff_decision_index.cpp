#include "diff_decision_index.hpp"
#include "diff_project.hpp"
#include "diff_image_masks.hpp"
#include <mutex>
#include <array>
#include <set>
#include <tuple>
#include "project_read_access.hpp"
#include "project_transaction.hpp"
#include <algorithm>
namespace diffzilla::diff
{
namespace {
struct MaskRangeIndex {
    struct Range { std::uint64_t begin, end; const DiffMask* mask; };
    std::vector<Range> ranges;
    std::vector<std::uint64_t> maximum;
    void add(const DiffMask* mask, std::uint64_t begin) {
        if (mask->offset > UINT64_MAX - begin || mask->size > UINT64_MAX - begin - mask->offset) return;
        ranges.push_back({begin + mask->offset, begin + mask->offset + mask->size, mask});
    }
    std::uint64_t build(std::size_t node, std::size_t first, std::size_t last) {
        if (last - first == 1) return maximum[node] = ranges[first].end;
        const auto mid = first + (last - first) / 2;
        return maximum[node] = std::max(build(node * 2, first, mid), build(node * 2 + 1, mid, last));
    }
    void seal() {
        std::ranges::sort(ranges, {}, &Range::begin);
        maximum.resize(ranges.size() * 4);
        if (!ranges.empty()) build(1, 0, ranges.size());
    }
    void visit(std::size_t node, std::size_t first, std::size_t last, std::uint64_t begin, std::uint64_t end,
               std::vector<const DiffMask*>& out) const {
        if (maximum[node] <= begin || ranges[first].begin >= end) return;
        if (last - first == 1) { out.push_back(ranges[first].mask); return; }
        const auto mid = first + (last - first) / 2;
        visit(node * 2, first, mid, begin, end, out);
        visit(node * 2 + 1, mid, last, begin, end, out);
    }
    void query(std::uint64_t begin, std::uint64_t size, std::vector<const DiffMask*>& out) const {
        if (!ranges.empty() && size) visit(1, 0, ranges.size(), begin, begin + size, out);
    }
};
std::size_t domain(const Symbol& symbol) { return symbol.section ? *symbol.section * 2 : symbol.raw_index * 2 + 1; }
}
struct GlobalMaskCache {
    std::map<std::string_view, std::vector<const DiffMask*>, std::less<>> anchors;
    std::map<std::string_view, std::vector<const DiffMask*>, std::less<>> names;
    std::map<std::pair<std::string_view, std::string_view>, std::vector<const DiffMask*>> renamed;
    std::array<MaskRangeIndex, 2> file, rva;
    std::map<std::string_view, const ProjectSymbol*, std::less<>> symbols;
    MaskRangeIndex original;
    using Rebuilt = std::map<std::size_t, MaskRangeIndex>;
    mutable std::mutex mutex;
    std::map<std::tuple<std::string, std::string, bool, std::shared_ptr<const void>>, std::shared_ptr<const Rebuilt>> rebuilt;
};
namespace {
const ProjectSymbol* mask_symbol(const ProjectReadView& model, const GlobalMaskCache& cache, std::string_view id)
{
    if (model.symbols().has_id_index()) return model.symbols().find_id(id);
    const auto found = cache.symbols.find(id);
    return found == cache.symbols.end() ? nullptr : found->second;
}
}
using Access = diffzilla::detail::ProjectReadAccess;
ImageDecisionIndex::ImageDecisionIndex(const ProjectReadView& model, const NativeTaskControl* control) : source_(model)
{
    for (const auto& pair : source_.diff_configuration().pairs()) {
        detail::task_checkpoint(control);
        add_object_decision_work(1);
        pairs_[pair.unit].push_back(&pair);
        definitions_[{pair.unit, pair.base_symbol}].push_back(&pair);
        targets_.emplace(std::pair{std::string_view(pair.unit), std::string_view(pair.target)}, &pair);
    }
    global_masks_ = std::make_shared<GlobalMaskCache>();
    if (!source_.symbols().has_id_index() && !source_.diff_configuration().masks().empty())
        for (const auto& symbol : source_.symbols()) {
            detail::task_checkpoint(control);
            add_object_decision_work(1);
            global_masks_->symbols.emplace(symbol.id, &symbol);
        }
    std::set<std::string_view> units;
    if (!source_.diff_configuration().masks().empty()) {
        for (const auto& unit : source_.comparison_units()) { detail::task_checkpoint(control); units.insert(unit.id); }
        for (const auto& module : source_.modules()) { detail::task_checkpoint(control); units.insert(module.id); }
    }
    for (const auto& mask : source_.diff_configuration().masks()) {
        detail::task_checkpoint(control);
        add_object_decision_work(1);
        masks_[mask.unit].push_back(&mask);
        if (!mask.unit.empty() && !mask.unit.starts_with("object:") && !units.contains(mask.unit))
            warnings_.push_back("Mask \"" + mask.id + "\" refers to unknown object \"" + mask.unit +
                                "\". Correct the mask's object in settings.");
        if (!mask.unit.empty()) continue;
        if (mask.location != DiffMaskLocation::Symbol) {
            auto& ranges = mask.location == DiffMaskLocation::File ? global_masks_->file : global_masks_->rva;
            if (mask.side != DiffMaskSide::Base) ranges[0].add(&mask, 0);
            if (mask.side != DiffMaskSide::Target) ranges[1].add(&mask, 0);
            continue;
        }
        global_masks_->anchors[mask.symbol].push_back(&mask);
        if (mask.image_sha256 != source_.image().sha256 || mask.side == DiffMaskSide::Base) continue;
        const auto* symbol = mask_symbol(source_, *global_masks_, mask.symbol);
        if (symbol && symbol->rva)
            global_masks_->original.add(&mask, std::uint64_t(source_.image().image_base) + symbol->rva->value);
    }
    global_masks_->original.seal();
    for (auto& ranges : global_masks_->file) ranges.seal();
    for (auto& ranges : global_masks_->rva) ranges.seal();
    for (const auto& [id, masks] : global_masks_->anchors) {
        detail::task_checkpoint(control);
        add_object_decision_work(1);
        if (const auto* symbol = mask_symbol(source_, *global_masks_, id))
            global_masks_->names[symbol->name].insert(global_masks_->names[symbol->name].end(), masks.begin(), masks.end());
    }
    for (const auto& [key, pair] : targets_) {
        detail::task_checkpoint(control);
        add_object_decision_work(1);
        const auto found = global_masks_->anchors.find(pair->target);
        const auto* symbol = mask_symbol(source_, *global_masks_, pair->target);
        if (found != global_masks_->anchors.end() && symbol && symbol->name != pair->base_symbol) {
            auto& renamed = global_masks_->renamed[{pair->unit, pair->base_symbol}];
            renamed.insert(renamed.end(), found->second.begin(), found->second.end());
        }
    }
    configuration_digest_ = source_.diff_configuration().digest();
    if (!masks_.empty()) {
        struct Event { std::uint64_t rva; std::string_view module; bool begin; };
        std::vector<Event> events;
        for (const auto& contribution : source_.contributions()) {
            detail::task_checkpoint(control);
            add_object_decision_work(1);
            contribution_modules_.emplace(contribution.id, contribution.module_id);
            if (!contribution.size) continue;
            events.push_back({contribution.rva.value, contribution.module_id, true});
            events.push_back({std::uint64_t(contribution.rva.value) + contribution.size, contribution.module_id, false});
        }
        std::ranges::sort(events, {}, &Event::rva);
        std::map<std::string_view, std::size_t> modules;
        for (std::size_t n = 0; n < events.size();) {
            const auto rva = events[n].rva;
            do {
                const auto& event = events[n++];
                if (event.begin) ++modules[event.module];
                else if (--modules.at(event.module) == 0) modules.erase(event.module);
            } while (n < events.size() && events[n].rva == rva);
            anchor_modules_.emplace_back(rva, modules.size() == 1 ? modules.begin()->first : std::string_view{});
        }
    }
}
bool ImageDecisionIndex::matches(const ProjectReadView& model) const { return Access::same_source(source_, model); }
bool ImageDecisionIndex::local_anchor(const ProjectSymbol& symbol, std::string_view module, bool owns_layout) const
{
    add_object_decision_work(1);
    if (!owns_layout) return false;
    if (!symbol.contribution_id.empty()) {
        const auto owner = contribution_modules_.find(symbol.contribution_id);
        return owner != contribution_modules_.end() && owner->second == module;
    }
    if (!symbol.rva) return false;
    const auto at = std::ranges::upper_bound(anchor_modules_, symbol.rva->value, {}, [](const auto& entry) { return entry.first; });
    return at != anchor_modules_.begin() && !std::prev(at)->second.empty() && std::prev(at)->second == module;
}
const DiffPair* ImageDecisionIndex::pair_for_target(std::string_view key, std::string_view target) const
{
    add_object_decision_work(1);
    const auto at = targets_.find({key, target});
    return at == targets_.end() ? nullptr : at->second;
}
std::span<const DiffPair* const> ImageDecisionIndex::pairs(std::string_view key, std::optional<std::string_view> name) const
{
    if (name) {
        const auto at = definitions_.find({key, *name});
        return at == definitions_.end() ? std::span<const DiffPair* const>{} : at->second;
    }
    const auto at = pairs_.find(key);
    return at == pairs_.end() ? std::span<const DiffPair* const>{} : at->second;
}
std::span<const DiffMask* const> ImageDecisionIndex::masks(std::string_view key) const
{
    const auto at = masks_.find(key);
    return at == masks_.end() ? std::span<const DiffMask* const>{} : at->second;
}
std::vector<const DiffMask*> ImageDecisionIndex::global_masks(const SymbolInput& target, const Object* object,
    std::optional<std::size_t> selected, const SymbolInput& base, std::string_view unit,
    const ImageMaskContext* context, const NativeTaskControl* control, const MaskScope& left, const MaskScope& right) const
{
    auto& cache = *global_masks_;
    std::vector<const DiffMask*> out;
    const std::array scopes{&left, &right};
    for (std::size_t side = 0; side < scopes.size(); ++side) {
        if (scopes[side]->file_offset) cache.file[side].query(*scopes[side]->file_offset, scopes[side]->size, out);
        if (scopes[side]->rva) cache.rva[side].query(*scopes[side]->rva, scopes[side]->size, out);
    }
    cache.original.query(target.address, target.size, out);
    // Keep invalid decisions on the selected anchor visible as well as overlapping aliases.
    for (const auto* id : {&target.native_symbol, &target.native_member, &target.native_emission})
        if (const auto found = cache.anchors.find(*id); found != cache.anchors.end())
            out.insert(out.end(), found->second.begin(), found->second.end());
    if (object && selected && !cache.anchors.empty()) {
        const auto key = std::tuple{object->sha256(), std::string(unit), context != nullptr,
            context ? std::shared_ptr<const void>(context->anchors) : std::shared_ptr<const void>{}};
        std::shared_ptr<const GlobalMaskCache::Rebuilt> rebuilt;
        {
            std::lock_guard lock(cache.mutex);
            const auto kept = cache.rebuilt.find(key);
            if (kept != cache.rebuilt.end()) rebuilt = kept->second;
            else {
                auto staged = std::make_shared<GlobalMaskCache::Rebuilt>();
                const auto add = [&](const Symbol& raw, const auto& masks, bool fallback = false) {
                    for (const auto* mask : masks) {
                        detail::task_checkpoint(control);
                        add_object_decision_work(1);
                        if (fallback)
                            if (const auto* pair = pair_for_target(unit, mask->symbol); pair && pair->base_symbol != raw.name)
                                continue;
                        if (mask->side != DiffMaskSide::Target && mask->image_sha256 == source_.image().sha256)
                            (*staged)[domain(raw)].add(mask, raw.location == Location::Common ? 0 : raw.value);
                    }
                };
                if (context) {
                    if (context->anchors)
                        for (const auto& [id, pairs] : *context->anchors) {
                            detail::task_checkpoint(control);
                            add_object_decision_work(1);
                            if (const auto at = cache.anchors.find(id); at != cache.anchors.end())
                                for (const auto& pair : pairs) {
                                    if (pair.base_index >= object->symbols().size())
                                        throw ValidationError("Mask binding: image pairing requires a defined rebuilt symbol");
                                    add(object->symbols()[pair.base_index], at->second);
                                }
                        }
                } else
                    for (const auto& raw : object->symbols()) {
                        detail::task_checkpoint(control);
                        add_object_decision_work(1);
                        if (raw.section_symbol || raw.marker() || (!raw.section && raw.location != Location::Common)) continue;
                        if (const auto at = cache.names.find(raw.name); at != cache.names.end()) add(raw, at->second, true);
                        if (const auto at = cache.renamed.find({unit, raw.name}); at != cache.renamed.end()) add(raw, at->second);
                    }
                for (auto& [space, ranges] : *staged) ranges.seal();
                cache.rebuilt.emplace(key, staged);
                rebuilt = std::move(staged);
            }
        }
        if (const auto found = rebuilt->find(domain(object->symbols()[*selected])); found != rebuilt->end())
            found->second.query(base.address, base.size, out);
        if (context)
            for (const auto& pair : context->pairs) {
                if (pair.base_index >= object->symbols().size())
                    throw ValidationError("Mask binding: image pairing requires a defined rebuilt symbol");
                const auto& raw = object->symbols()[pair.base_index];
                if (domain(raw) != domain(object->symbols()[*selected])) continue;
                if (const auto found = cache.anchors.find(pair.target); found != cache.anchors.end())
                    for (const auto* mask : found->second) {
                        add_object_decision_work(1);
                        const auto start = std::uint64_t(raw.location == Location::Common ? 0 : raw.value) + mask->offset;
                        if (mask->size <= UINT64_MAX - start && start < base.address + base.size && start + mask->size > base.address)
                            out.push_back(mask);
                    }
            }
    }
    std::ranges::sort(out, {}, &DiffMask::id);
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
} // namespace diffzilla::diff
