#include "diff_ownership_range.hpp"
#include "review_work.hpp"
#include "diffzilla/allocation.hpp"
#include "operations_execution.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <format>
#include <limits>
#include <tuple>
#include <unordered_map>
namespace diffzilla::diff
{
struct OwnershipRangeData {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    OwnershipRangeSummary summary;
    std::vector<Operation> operations;
};
namespace
{
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Ownership range: " + std::string(why));
}
struct Budget {
    const NativeTaskControl* control;
    std::size_t work = 0, bytes = 0, work_limit = 4000000;
    void step()
    {
        detail::task_checkpoint(control);
        need(++work <= work_limit, "review work limit exceeded");
    }
    void charge(std::size_t n)
    {
        constexpr std::size_t limit = 32ull * 1024 * 1024;
        need(n <= limit && bytes <= limit - n, "The review exceeded its memory limit");
        bytes += n;
    }
};
template <class T> const T& get(const std::vector<T>& rows, std::string_view id)
{
    const auto at = std::ranges::find(rows, id, &T::id);
    if (at == rows.end())
        throw ValidationError("Ownership range: no record has this ID: " + std::string(id));
    return *at;
}
std::size_t part_for(const std::vector<Contribution>& parts, std::uint64_t rva)
{
    for (std::size_t n = 1; n < parts.size(); ++n)
        if (rva < parts[n].rva.value)
            return n - 1;
    return parts.size() - 1;
}
std::uint64_t end_of(const Contribution& c) { return std::uint64_t(c.rva.value) + c.size; }
} // namespace
const OwnershipRangeSummary& OwnershipRangeReview::summary() const noexcept { return data_->summary; }
OwnershipRangeReview prepare_ownership_range(ProjectReadView model, std::shared_ptr<const PeImage> public_image,
                                             OwnershipRangeRequest request, const NativeTaskControl* control)
{
    // Capture every public input before callbacks can replace caller handles.
    need(model.structurally_validated() && public_image, "Open the mapping and attach the matching original image");
    need(request.symbol.size() <= 4096 && request.module.size() <= 4096, "The ID exceeds the review length limit");
    need(public_image->bytes().size() <= 128ull * 1024 * 1024, "original image exceeds review memory limit");
    auto image = std::make_shared<const PeImage>(*public_image);
    need(model.image().sha256 == image->sha256() && model.image().image_base == image->image_base() &&
             model.image().image_size == image->image_size(),
         "original image does not match the mapping");
    Budget budget{control};
    budget.work_limit = detail::review_work_limit(model);
    budget.step();
    auto data = std::make_shared<OwnershipRangeData>();
    data->before = model;
    data->image = image;
    auto& s = data->summary;
    s.request = std::move(request);
    budget.charge(sizeof(OwnershipRangeData) + sizeof(Operation) * 6 + s.request.symbol.size() +
                  s.request.module.size());
    Project before = model.materialize();
    const auto& selected = get(before.symbols, s.request.symbol);
    need(selected.rva && !selected.contribution_id.empty(), "selected symbol has no owned original address");
    s.original = get(before.contributions, selected.contribution_id);
    budget.charge(sizeof(Contribution) + s.original.id.size() + s.original.module_id.size() +
                  s.original.section_id.size() + s.original.provenance.size());
    const auto& owner = s.original;
    need(end_of(owner) <= model.image().image_size, "original allocation extends outside the verified image");
    (void)get(before.modules, s.request.module);
    need(owner.module_id != s.request.module, "module is already the allocation owner");
    need(!owner.comdat, "COMDAT ownership requires its emission review");
    need(s.request.begin.value >= owner.rva.value && s.request.begin.value < s.request.end &&
             s.request.end <= end_of(owner),
         "range must be nonempty and contained in the original allocation");
    need(s.request.begin.value <= selected.extent_start().value && selected.rva->value < s.request.end
             && (!selected.lead || selected.extent_end() <= s.request.end),
         "range must contain the selected symbol range");
    need(s.request.begin.value != owner.rva.value || s.request.end != end_of(owner),
         "use whole-allocation review when no split is needed");
    const auto cuts = std::vector<std::uint64_t>{s.request.begin.value, s.request.end};
    bool symbol_before = false, symbol_after = false;
    for (const auto& symbol : before.symbols) {
        budget.step();
        if (symbol.contribution_id != owner.id || !symbol.rva)
            continue;
        symbol_before |= symbol.rva->value < s.request.begin.value;
        symbol_after |= symbol.rva->value >= s.request.end;
        if (symbol.size && *symbol.size) {
            const auto end = std::uint64_t(symbol.rva->value) + *symbol.size;
            need(end >= symbol.rva->value, "known symbol extent overflows");
            for (auto cut : cuts)
                if (cut > owner.rva.value && cut < end_of(owner))
                    need(!(symbol.extent_start().value < cut && cut < end), "cut crosses a known symbol extent: " + symbol.id);
        }
    }
    if (owner.common) {
        const auto base = std::uint64_t{image->image_base()};
        if (s.request.begin.value > owner.rva.value && !symbol_before)
            throw ValidationError(std::format("Extend the start to 0x{:08X}. The COMMON part before the range would have no symbol.", base + owner.rva.value));
        if (s.request.end < end_of(owner) && !symbol_after)
            throw ValidationError(std::format("Extend the end to 0x{:08X}. The COMMON part after the range would have no symbol.", base + end_of(owner)));
    }
    Project after = before;
    std::vector<StableId> part_ids{owner.id};
    auto moving = owner.id;
    const auto split = [&](const StableId& id, std::uint64_t at) {
        const auto tail = fresh_id(after, "contribution", id + ":ownership-range:" + std::to_string(at));
        Operation op = SplitOperation{{id, Rva{static_cast<std::uint32_t>(at)}, tail, owner.section_id}};
        (void)detail::execute_operation_sequence(after, {&op, 1}, image.get(), control);
        data->operations.push_back(std::move(op));
        part_ids.push_back(tail);
        return tail;
    };
    if (s.request.begin.value > owner.rva.value)
        moving = split(owner.id, s.request.begin.value);
    if (s.request.end < end_of(owner))
        (void)split(moving, s.request.end);
    s.moved_owner = moving;
    ContributionPatch move;
    move.module_id = s.request.module;
    Operation op = ContributionOperation{moving, EditMode::Update, std::move(move)};
    (void)detail::execute_operation_sequence(after, {&op, 1}, image.get(), control);
    data->operations.push_back(std::move(op));
    for (const auto& id : part_ids) {
        budget.step();
        const auto& part = get(after.contributions, id);
        budget.charge(2 * (sizeof(Contribution) + part.id.size() + part.module_id.size() + part.section_id.size() +
                           part.provenance.size()));
        s.parts.push_back(part);
    }
    std::ranges::sort(s.parts, {}, [](const auto& part) { return part.rva.value; });
    need(s.parts.size() >= 2 && s.parts.size() <= 3, "split did not produce the reviewed allocation parts");
    std::unordered_map<std::string_view, const ProjectSymbol*> targets;
    for (const auto& symbol : before.symbols) {
        budget.step();
        if (symbol.contribution_id == owner.id && symbol.rva)
            targets.emplace(symbol.id, &symbol);
    }
    for (const auto& ref : before.references) {
        budget.step();
        if (ref.state != diffzilla::ReferenceState::Accepted)
            continue; // Numeric rejections and unresolved intent survive.
        std::optional<std::uint32_t> anchor;
        const ProjectSymbol* named = nullptr;
        if (ref.target_id == anchor_id(owner.id))
            anchor = owner.rva.value;
        else if (const auto at = targets.find(ref.target_id); at != targets.end()) {
            named = at->second;
            anchor = named->rva->value;
        }
        if (!anchor)
            continue;
        const auto intended = std::int64_t(*anchor) + ref.addend;
        if (intended < owner.rva.value || intended > static_cast<std::int64_t>(end_of(owner))) {
            ++s.outside_expressions;
            continue;
        }
        const auto target_part = part_for(s.parts, *anchor),
                   destination_part = part_for(s.parts, static_cast<std::uint64_t>(intended));
        if (target_part == destination_part)
            continue;
        // Preserve a saved named whole-record end, rather than choosing the
        // next record solely because it shares that original boundary address.
        if (named && named->size && ref.addend >= 0 && std::uint64_t(ref.addend) == *named->size &&
            std::uint64_t(intended) == end_of(s.parts[target_part])) {
            budget.charge(2 * (sizeof(OwnershipExpressionChange) + ref.id.size() + 2 * ref.target_id.size()));
            s.preserved_one_past.push_back({ref.id, ref.target_id, ref.target_id, ref.addend, ref.addend,
                                            Rva{static_cast<std::uint32_t>(intended)}});
            continue;
        }
        const auto& destination = s.parts[destination_part];
        // An object can refer to COMMON storage only by a symbol: the last one at or before the address, or the first.
        const ProjectSymbol* common = nullptr;
        if (destination.common) {
            for (const auto& [id, symbol] : targets) {
                budget.step();
                if (symbol->binding != SymbolBinding::External || part_for(s.parts, symbol->rva->value) != destination_part)
                    continue;
                const auto rank = [&](const ProjectSymbol& value) {
                    const bool past = value.rva->value > intended;
                    const auto distance = past ? std::int64_t(value.rva->value) - intended : intended - std::int64_t(value.rva->value);
                    return std::tuple(past, distance, std::string_view(value.id));
                };
                if (!common || rank(*symbol) < rank(*common))
                    common = symbol;
            }
            need(common, "Relocation " + ref.id + " would point to COMMON storage that has no external symbol. Choose a range"
                         " that leaves a symbol there, or change the relocation first");
        }
        const auto target = common ? common->id : anchor_id(destination.id);
        const auto addend = intended - std::int64_t(common ? common->rva->value : destination.rva.value);
        need(addend >= std::numeric_limits<std::int32_t>::min() && addend <= std::numeric_limits<std::int32_t>::max(),
             "The rebased addend exceeds the signed 32-bit range. Choose a relocation target by ID first");
        s.expressions.push_back({ref.id, ref.target_id, target, ref.addend, addend,
                                 Rva{static_cast<std::uint32_t>(intended)}});
        budget.charge(2 * (sizeof(Operation) + sizeof(OwnershipExpressionChange) + 2 * ref.id.size() +
                           ref.target_id.size() + 2 * target.size()));
        RelocationPatch patch;
        patch.target_id = target;
        patch.addend = addend;
        data->operations.emplace_back(RelocationOperation{ref.id, EditMode::Update, std::move(patch)});
    }
    // Validate the exact atomic typed batch through ordinary source/proof gates.
    after = before;
    (void)detail::execute_typed_candidate(before, after, data->operations, image.get(), control, true);
    detail::validate_structure(after, control);
    invalidate_fold_verification(after);
    for (const auto& fold : before.fold_groups)
        if (!fold.verification_digest.empty()) {
            budget.step();
            if (get(after.fold_groups, fold.id).verification_digest != fold.verification_digest) {
                budget.charge(2 * (sizeof(StableId) + fold.id.size()));
                s.cleared_fold_seals.push_back(fold.id);
            }
        }
    for (const auto& symbol : after.symbols) {
        budget.step();
        if (symbol.contribution_id != moving)
            continue;
        budget.charge(2 * (sizeof(ProjectSymbol) + symbol.id.size() + symbol.name.size() + symbol.display_name.size() +
                           symbol.contribution_id.size() + symbol.type_id.size() + symbol.catalog_id.size() +
                           symbol.provenance.size()));
        s.moved_symbols.push_back(symbol);
        if (!symbol.size)
            ++s.unknown_symbol_extents;
    }
    for (const auto& ref : after.references) {
        budget.step();
        if (ref.contribution_id != moving)
            continue;
        budget.charge(2 * (sizeof(StableId) + ref.id.size()));
        s.moved_references.push_back(ref.id);
        budget.charge(2 * (sizeof(OwnershipMovedField) + ref.id.size()));
        s.moved_fields.push_back({ref.id, ref.source, ref.kind, ref.state});
    }
    const auto diagnostics = check_project(after, {}, image.get(), control);
    s.diagnostic_count = diagnostics.size();
    for (const auto& diag : diagnostics) {
        budget.step();
        if (diag.severity == Severity::Error)
            ++s.error_count;
        if (s.diagnostic_sample.size() < 128) {
            budget.charge(sizeof(Diagnostic) + diag.code.size() + diag.entity_id.size() + diag.module_id.size() +
                          diag.message.size());
            s.diagnostic_sample.push_back(diag);
        }
    }
    s.retained_bytes = budget.bytes;
    detail::task_progress(control, "ownership-range-ready", 1, 1);
    return OwnershipRangeReview(std::move(data));
}
bool apply_ownership_range(detail::RevisionEditor& editor, const OwnershipRangeReview& review,
                           std::shared_ptr<const PeImage> public_image, bool reviewed_expressions,
                           const NativeTaskControl* control)
{
    const auto data = review.data_;
    need(bool(public_image), "requires the reviewed original image");
    need(public_image->bytes().size() <= 128ull * 1024 * 1024, "original image exceeds review memory limit");
    auto image = std::make_shared<const PeImage>(*public_image);
    detail::task_checkpoint(control);
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; review again");
    need(editor.draft().image().sha256 == image->sha256() && editor.draft().image().image_base == image->image_base() &&
             editor.draft().image().image_size == image->image_size(),
         "original image does not match the mapping");
    need(image->sha256() == data->image->sha256(), "reviewed original image changed");
    need(data->summary.expressions.empty() || reviewed_expressions,
         "review every proposed target/addend rebase before Apply");
    return editor.apply(data->operations, "Move reviewed allocation range", std::nullopt, image.get(), control).changed;
}
} // namespace diffzilla::diff
