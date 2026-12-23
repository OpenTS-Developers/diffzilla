#include "diff_missing_references.hpp"

#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_rebuilt_input.hpp"
#include "text_format.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/task.hpp"

#include <algorithm>
#include <array>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff
{
namespace
{
// The allocation that has the symbol your reference was resolved to, or none when the mapping has no such symbol.
std::string_view resolved_allocation(const ObservedTargets& targets, const Reference& field, std::uint64_t image_base)
{
    constexpr std::string_view anchor = "anchor:";
    if (field.native_target.starts_with(anchor)) return std::string_view(field.native_target).substr(anchor.size());
    if (!field.target_address || *field.target_address < image_base) return {};
    const auto there = std::ranges::equal_range(targets.symbols, *field.target_address - image_base, {},
                                                [](const ObservedTargets::SymbolAt& s) { return std::uint64_t(s.rva); });
    if (there.empty()) return {};
    // A fold member is no symbol of its own, so the symbol of the folded body gives the allocation.
    const auto own = std::ranges::find(there, field.native_target, [](const ObservedTargets::SymbolAt& s) { return s.symbol->id; });
    return own != there.end() ? own->contribution : there.front().contribution;
}
} // namespace

ObservedTargets::ObservedTargets(const ProjectReadView& model)
{
    for (const auto& c : model.contributions()) {
        extents.emplace(c.id, std::pair{c.rva.value, c.size});
        kinds.emplace(c.id, c.kind);
        modules.emplace(c.id, c.module_id);
    }
    for (const auto& s : model.symbols())
        if (s.rva && !s.contribution_id.empty()) symbols.push_back({s.rva->value, &s, s.contribution_id});
    std::ranges::stable_sort(symbols, {}, &SymbolAt::rva);
}

std::size_t observe_references(SymbolInput& target, const SymbolInput& base, const PeImage& image,
                               const ObservedTargets& targets, std::vector<ObservedField>* listed)
{
    // Only where the layouts agree: equal sizes and equal bytes outside every
    // relocated field. Elsewhere base offsets need not line up with the original.
    if (target.size != base.size || target.bytes.size() != base.bytes.size() || base.bytes.size() != base.size) return 0;
    std::vector<bool> field_bytes(base.size);
    const std::array<const std::vector<Reference>*, 2> sides{&target.references, &base.references};
    for (const auto* side : sides)
        for (const auto& r : *side)
            for (std::uint32_t n = 0; !r.assembled_branch && n < r.width && r.offset + n < base.size; ++n) field_bytes[r.offset + n] = true;
    for (std::size_t n = 0; n < base.size; ++n)
        if (!field_bytes[n] && target.bytes[n] != base.bytes[n]) return 0;
    const auto& symbols = targets.symbols;
    const auto home = targets.modules.find(target.native_owner); // None when no module owns the original.
    std::size_t added = 0;
    for (const auto& field : base.references) {
        // A call or jump read as the symbol it lands on has no relocation in your object, so it proves nothing here.
        if (field.assembled_branch) continue;
        if ((field.type != 6 && field.type != 20) || field.width != 4 || field.offset + 4ull > target.bytes.size() ||
            field.offset + 4ull > target.size)
            continue;
        if (std::ranges::any_of(target.references, [&](const Reference& r) {
                return r.offset < field.offset + 4u && field.offset < r.offset + r.width;
            }))
            continue;
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(target.bytes[field.offset + n]) << (8 * n);
        const auto va = field.type == 6 ? std::uint64_t(value)
                                        : target.address + field.offset + 4 + std::int64_t(std::int32_t(value));
        if (va < image.image_base() || va >= std::uint64_t(image.image_base()) + image.image_size()) continue;
        const auto rva = static_cast<std::uint32_t>(va - image.image_base());
        auto at = std::ranges::upper_bound(symbols, rva, {}, &ObservedTargets::SymbolAt::rva);
        if (at == symbols.begin()) continue;
        --at;
        const auto extent = targets.extents.find(at->contribution);
        if (extent == targets.extents.end() || rva >= extent->second.first + extent->second.second) continue;
        // A branch lands on a symbol start; an absolute operand lands inside a
        // symbol of known size or on its start. Anything else is a guess.
        const auto offset = rva - at->rva;
        if (offset && (field.type == 20 || !at->symbol->size || offset >= *at->symbol->size)) continue;
        Reference observed;
        observed.offset = field.offset;
        observed.type = field.type;
        observed.width = 4;
        observed.target_name = at->symbol->name;
        observed.addend = std::int64_t(rva) - at->rva;
        observed.target_address = std::uint64_t(image.image_base()) + at->rva; // Without the addend, as in every reference.
        observed.state = ReferenceState::Observed;
        // As for a reference in the mapping: a static of your object is not a symbol of another module. The symbol read here
        // is only the nearest one, though. When your static has an address in the mapping (its own module's symbol, or this
        // unit's verified copy of a folded body that another module stores) and that address plus the addend is the
        // original's value, your reference is the right one, whatever module the bytes there belong to. Its storage is
        // then the one a reference to your static in the mapping would have: that of the address when it is inside the
        // static's allocation, and otherwise that of the static.
        const bool reached = field.coff_target_own_static && field.target_address
            && std::int64_t(*field.target_address) + field.addend == std::int64_t(va);
        auto allocation = at->contribution;
        auto stored = at->rva;
        if (const auto own = reached ? resolved_allocation(targets, field, image.image_base()) : std::string_view{}; !own.empty())
            if (const auto reach = targets.extents.find(own); reach != targets.extents.end()) {
                allocation = own;
                const auto [first, size] = reach->second;
                stored = rva >= first && rva < first + size ? rva : static_cast<std::uint32_t>(*field.target_address - image.image_base());
            }
        if (const auto kind = targets.kinds.find(allocation); kind != targets.kinds.end())
            observed.target_storage = kind->second == SectionKind::Code ? Storage::Code
                                      : kind->second == SectionKind::Bss ? Storage::Bss
                                      // Past the section's stored bytes the original is uninitialized, as for symbols.
                                      : section_fill(image, stored, std::uint64_t(stored) + 1) == SectionFill::ZeroFilled ? Storage::Bss
                                      : kind->second == SectionKind::ReadOnlyData ? Storage::ReadOnlyData
                                                                                  : Storage::Data;
        if (const auto module = targets.modules.find(at->contribution); !reached && home != targets.modules.end() && module != targets.modules.end())
            observed.mapped_in_another_module = module->second != home->second;
        if (field.type == 6 && va >= target.address && va < target.address + target.size)
            observed.local_target_offset = static_cast<std::uint32_t>(va - target.address);
        if (listed) listed->push_back({field.offset, field.type, at->symbol->id, at->symbol->name, observed.addend});
        target.references.push_back(std::move(observed));
        ++added;
    }
    std::ranges::sort(target.references, {}, &Reference::offset);
    return added;
}

namespace
{
std::string pointed_at(const Reference& field)
{
    if (field.no_name || field.target_name.empty()) return "(no name)";
    if (!field.addend) return field.target_name;
    return field.target_name + (field.addend < 0 ? " - " : " + ") +
           detail::hex(field.addend < 0 ? std::uint64_t{0} - static_cast<std::uint64_t>(field.addend)
                                        : static_cast<std::uint64_t>(field.addend));
}
} // namespace

MissingReferencePlan plan_missing_references(const ProjectReadView& model, const PeImage& image,
                                             const SymbolInput& original, const SymbolInput& rebuilt,
                                             const NativeTaskControl* control)
{
    MissingReferencePlan plan;
    plan.symbol = original.native_symbol;
    plan.symbol_name = original.name;
    plan.observed = static_cast<std::size_t>(std::ranges::count(original.references, ReferenceState::Observed, &Reference::state));
    if (!plan.observed) return plan;
    if (model.image().sha256 != image.sha256()) throw ValidationError("Adding references needs the mapping's original image");
    const auto* symbol = plan.symbol.empty() ? nullptr : find_by_id(nullptr, model.symbols(), plan.symbol);
    if (!symbol) {
        plan.refusal = "The comparison is not of a symbol in the mapping.";
        return plan;
    }
    if (!original.native_emission.empty() || !original.native_member.empty()) {
        plan.refusal = "The symbol is a copy in a fold group. Add its references with an edit request.";
        return plan;
    }
    const auto* owner = symbol->contribution_id.empty() ? nullptr : find_by_id(nullptr, model.contributions(), symbol->contribution_id);
    const auto base = std::uint64_t(image.image_base());
    if (!owner || original.address < base) {
        plan.refusal = "The symbol has no allocation in the mapping, so a reference has nowhere to be stored.";
        return plan;
    }
    const auto start = original.address - base;
    // Every reference field in or next to the symbol, whatever its state or owner.
    std::vector<std::uint32_t> taken;
    std::size_t visited = 0;
    for (const auto& reference : model.references()) {
        if ((++visited & 4095) == 0) detail::task_checkpoint(control);
        if (std::uint64_t(reference.source.value) + 4 > start && reference.source.value < start + original.size + 4)
            taken.push_back(reference.source.value);
    }
    const auto fixed = model.fixed_name_index();
    const auto module_of = [&](std::string_view contribution) -> std::string_view {
        const auto* found = contribution.empty() ? nullptr : find_by_id(fixed.get(), model.contributions(), contribution);
        return found ? std::string_view(found->module_id) : std::string_view{};
    };
    // Whether this module has a symbol of the name, looked up once for each name.
    std::unordered_map<std::string_view, bool> in_this_module;
    std::optional<ProjectNameIndex> borrowed;
    const auto this_module_has = [&](const std::string& name) {
        const auto [answer, fresh] = in_this_module.try_emplace(name, false);
        if (!fresh) return answer->second;
        if (!fixed && !borrowed) {
            std::unordered_set<std::string_view> statics;
            for (const auto& r : rebuilt.references)
                if (r.coff_target_own_static) statics.insert(r.target_name);
            borrowed = model.name_index_where([&](std::string_view spelling) { return statics.contains(spelling); });
        }
        for (const auto& [unused, row] : rows_named((fixed ? *fixed : *borrowed).symbols, name)) {
            detail::task_checkpoint(control);
            if (module_of(row->contribution_id) != owner->module_id) continue;
            answer->second = true;
            break;
        }
        return answer->second;
    };
    std::unordered_set<StableId> minted;
    for (const auto& field : original.references) {
        detail::task_checkpoint(control);
        if (field.state != ReferenceState::Observed) continue;
        LeftOutReference out{field.offset, pointed_at(field), {}, {}};
        const auto leave = [&](std::string reason) {
            out.reason = std::move(reason);
            plan.left_out.push_back(std::move(out));
        };
        const auto yours = std::ranges::find_if(rebuilt.references, [&](const Reference& r) {
            return r.offset == field.offset && r.state != ReferenceState::Rejected;
        });
        if (yours == rebuilt.references.end() || yours->assembled_branch) { leave("Your object has no relocation here."); continue; }
        out.rebuilt = pointed_at(*yours);
        if (yours->width != 4 || (yours->type != 6 && yours->type != 20) || yours->type != field.type) {
            leave("Your relocation is not of the same kind.");
            continue;
        }
        if (field.offset + 4ull > original.bytes.size()) { leave("The original has no bytes here."); continue; }
        if (yours->weak_target) { leave("Your relocation is weak. Record it as weak instead."); continue; }
        if (yours->target_absolute_value) { leave("Your relocation is a fixed value, not a symbol."); continue; }
        if (yours->native_target.empty()) {
            if (yours->coff_target_own_static && !yours->target_name.empty() && !this_module_has(yours->target_name)) {
                leave("Your relocation points at a static of your object, and the mapping has no " + yours->target_name + " in this module.");
                continue;
            }
            leave(yours->target_name.empty() ? "Your relocation points at no name."
                                             : "The mapping has no single symbol called " + yours->target_name + ".");
            continue;
        }
        // Where your relocation points, through the mapping.
        const auto& target_id = yours->native_target;
        std::optional<std::uint32_t> address;
        std::string_view target_module;
        bool local = false;
        if (target_id.starts_with("anchor:")) {
            if (const auto* allocation = find_by_id(nullptr, model.contributions(), std::string_view(target_id).substr(7))) {
                address = allocation->rva.value;
                target_module = allocation->module_id;
            }
        } else if (const auto* target = find_by_id(nullptr, model.symbols(), target_id)) {
            if (target->rva && !target->absolute_value) address = target->rva->value;
            target_module = module_of(target->contribution_id);
            local = target->binding == SymbolBinding::Local;
        } else {
            leave("Your relocation points at a folded function, which this does not record.");
            continue;
        }
        if (!address) { leave("What your relocation points at has no address in the original."); continue; }
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(original.bytes[field.offset + n]) << (8 * n);
        const auto destination = field.type == 6 ? std::int64_t(value)
            : std::int64_t(original.address) + field.offset + 4 + std::int64_t(std::int32_t(value));
        if (destination != std::int64_t(base) + *address + yours->addend) {
            leave("The original's bytes point at " + out.original + ", and your relocation at " + out.rebuilt + ".");
            continue;
        }
        if (local && target_module != owner->module_id) {
            leave("Your relocation points at a static of another module.");
            continue;
        }
        const auto source = start + field.offset;
        if (source < owner->rva.value || source + 4 > std::uint64_t(owner->rva.value) + owner->size) {
            leave("The field lies outside the symbol's allocation.");
            continue;
        }
        if (std::ranges::any_of(taken, [&](std::uint32_t other) { return other < source + 4 && source < std::uint64_t(other) + 4; })) {
            leave("The mapping already has a reference in these bytes.");
            continue;
        }
        if (yours->addend < INT32_MIN || yours->addend > INT32_MAX) { leave("The addend does not fit a relocation."); continue; }
        const auto key = owner->id + ":" + std::to_string(source);
        auto id = derived_id(model.image().sha256, "missing-reference", key);
        for (unsigned suffix = 2; find_by_id(nullptr, model.references(), id) || minted.contains(id); ++suffix)
            id = derived_id(model.image().sha256, "missing-reference", key + "#" + std::to_string(suffix));
        minted.insert(id);
        MissingReference add;
        add.offset = field.offset;
        add.kind = field.type == 6 ? RelocationKind::Dir32 : RelocationKind::Rel32;
        add.source = Rva{static_cast<std::uint32_t>(source)};
        add.destination = Rva{static_cast<std::uint32_t>(destination - std::int64_t(base))};
        add.id = id;
        add.target_id = target_id;
        add.target = out.rebuilt;
        RelocationPatch patch;
        patch.contribution_id = owner->id;
        patch.source = add.source;
        patch.kind = add.kind;
        patch.target_id = add.target_id;
        patch.addend = yours->addend;
        patch.observed_target = add.destination;
        patch.state = diffzilla::ReferenceState::Accepted;
        plan.operations.emplace_back(RelocationOperation{add.id, EditMode::Add, std::move(patch)});
        plan.added.push_back(std::move(add));
    }
    return plan;
}

std::string missing_references_label(const MissingReferencePlan& plan)
{
    const auto count = plan.added.size();
    return "Add " + std::to_string(count) + (count == 1 ? " missing reference" : " missing references") + " to " +
           plan.symbol_name;
}

MissingReferenceReview review_missing_references(const ProjectReadView& model, const PeImage& image,
                                                 std::string_view selector,
                                                 const std::optional<std::filesystem::path>& rebuilt_object,
                                                 const std::optional<std::filesystem::path>& rebuilt_root,
                                                 const NativeTaskControl* control)
{
    if (model.image().sha256 != image.sha256()) throw ValidationError("Adding references needs the mapping's original image");
    Listing listing(model, &image);
    auto target = project_symbol_input(model, image, listing, selector, {}, control, true);
    MissingReferenceReview review;
    const auto unit = symbol_unit(model, target);
    const auto object = rebuilt_object ? rebuilt_object : configured_object_path(model, unit, rebuilt_root);
    if (!object) throw ValidationError("Give --rebuilt-object or --rebuilt-root, or set this unit's rebuilt path in diff.toml");
    review.object = *object;
    const auto input = capture_rebuilt_input(*object, {}, control, {.object = object_limits(model.toolchain())});
    // The pair the image result makes, so the fields are the ones the Symbol page shows.
    const auto pair = image_symbol_pair(model, input.object, target, *object, control);
    if (!pair) {
        const auto bytes = object->generic_u8string();
        throw ValidationError("No single definition in " + std::string(bytes.begin(), bytes.end()) + " pairs with " + target.name);
    }
    auto base = read_paired_rebuilt_symbol(input.object, pair->index, target, control);
    annotate_generated_symbol(base, model.toolchain(), control);
    resolve_reference_addresses(base, model, control, reference_unit(model, target));
    (void)trim_fill(target, base, function_symbol(model, target.native_symbol), model.toolchain(), control);
    (void)observe_references(target, base, image, ObservedTargets(model));
    review.plan = plan_missing_references(model, image, target, base, control);
    return review;
}

std::string missing_references_report(const MissingReferencePlan& plan)
{
    std::ostringstream out;
    const auto field = [](std::uint32_t offset) { return "+" + detail::hex(offset); };
    out << "symbol " << plan.symbol << ' ' << plan.symbol_name << ": " << plan.observed
        << (plan.observed == 1 ? " reference" : " references") << " read from the original's bytes "
        << (plan.observed == 1 ? "is" : "are") << " not in the mapping\n";
    if (!plan.refusal.empty()) {
        out << "refused: " << plan.refusal << '\n';
        return out.str();
    }
    for (const auto& add : plan.added)
        out << "add " << field(add.offset) << ' ' << (add.kind == RelocationKind::Dir32 ? "dir32" : "rel32") << " -> "
            << add.target << '\n';
    for (const auto& left : plan.left_out)
        out << "left out " << field(left.offset) << ": " << left.reason << '\n';
    out << plan.added.size() << " to add, " << plan.left_out.size() << " left out\n";
    return out.str();
}
} // namespace diffzilla::diff
