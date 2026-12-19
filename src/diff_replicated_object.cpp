#include "diff_replica_group_store.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/diff_literals.hpp"
#include "export_context.hpp"
#include "project_read_access.hpp"
#include "replicated_export_projection.hpp"
#include "review_work.hpp"
#include <algorithm>
#include <optional>
#include <set>
namespace diffzilla::diff
{
struct ReplicatedSourceData {
    ProjectReadView model;
    std::shared_ptr<const PeImage> image;
    std::shared_ptr<const detail::ReplicatedExportProjection> projection;
    detail::ExportContext indexes;
    ReplicatedObjectSummary summary;
    ReplicatedSourceData(ProjectReadView m, std::shared_ptr<const PeImage> i,
                         std::shared_ptr<const detail::ReplicatedExportProjection> p, detail::ExportContext c,
                         ReplicatedObjectSummary s)
        : model(std::move(m)), image(std::move(i)), projection(std::move(p)), indexes(std::move(c)),
          summary(std::move(s))
    {
    }
};
struct ReplicatedObjectData {
    ReplicatedObjectSource source;
    PreparedModuleExport prepared;
    ReplicatedObjectSummary summary;
    ReplicatedObjectData(ReplicatedObjectSource s, PreparedModuleExport p, ReplicatedObjectSummary facts)
        : source(std::move(s)), prepared(std::move(p)), summary(std::move(facts))
    {
    }
};
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Replicated object: " + std::string(why));
}
struct Budget {
    ReplicatedObjectSummary& summary;
    ReplicatedObjectLimits limits;
    const NativeTaskControl* control;
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > limits.visits - summary.visits)
            throw ExportLimitError("Replicated object review work limit exceeded");
        summary.visits += n;
    }
    std::size_t remaining() const { return limits.visits - summary.visits; }
};
// One lookup is one step: the project's fixed index finds rows a retained view keeps without their own index.
template <class T> const T& get(const ProjectNameIndex* index, const ProjectRecords<T>& rows, std::string_view id, Budget& b)
{
    b.step();
    if (rows.has_id_index() || (name_indexed_by_id<T> && index)) {
        if (const auto* r = find_by_id(index, rows, id))
            return *r;
    } else
        for (const auto& r : rows) {
            b.step();
            if (r.id == id)
                return r;
        }
    throw ValidationError("Replicated object: missing mapping dependency: " + std::string(id));
}
ComparisonUnit unit_for(const ProjectReadView& m, const StableId& id, ExportMode mode)
{
    if (mode == ExportMode::Physical) {
        const auto modules = m.modules();
        const auto at = std::ranges::find(modules, id, &Module::id);
        if (at != modules.end())
            return {at->id, at->id, at->name, at->object_path, {}, {}, {}};
        const auto u = resolve_comparison_unit(m, id);
        const auto& module = resolve_module(m, u.module_id);
        return {module.id, module.id, module.name, module.object_path, {}, {}, {}};
    }
    const auto u = resolve_comparison_unit(m, id);
    need(u.id == id, "Select the object or module by ID");
    return u;
}
} // namespace
const PreparedModuleExport& ReplicatedObjectPreparation::prepared() const noexcept { return data_->prepared; }
const ReplicatedObjectSummary& ReplicatedObjectPreparation::summary() const noexcept { return data_->summary; }
bool ReplicatedObjectPreparation::is_current(const ProjectReadView& m, const PeImage& image) const noexcept
{
    return data_->source.is_current(m, image);
}
const ReplicatedObjectSummary& ReplicatedObjectSource::summary() const noexcept { return data_->summary; }
const detail::ExportContext& ReplicatedObjectSource::indexes() const noexcept { return data_->indexes; }
const detail::ReplicatedExportRules& ReplicatedObjectSource::rules() const noexcept
{
    return data_->projection->rules();
}
bool ReplicatedObjectSource::is_current(const ProjectReadView& m, const PeImage& image) const noexcept
{
    return detail::ProjectReadAccess::same_source(m, data_->model) && image.sha256() == data_->summary.image_sha256 &&
           image.image_base() == m.image().image_base && image.image_size() == m.image().image_size;
}
ReplicatedObjectSource::ReplicatedObjectSource(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                               std::shared_ptr<const Project> project,
                                               detail::ReplicatedExportRules rules, ReplicatedObjectSummary summary,
                                               ReplicatedObjectLimits limits, const NativeTaskControl* control)
{
    auto projection = std::shared_ptr<const detail::ReplicatedExportProjection>(
        new detail::ReplicatedExportProjection(std::move(project), std::move(rules)));
    const auto& p = projection->project();
    const std::uint64_t index_rows = p.contributions.size() + p.symbols.size() + p.references.size() +
                                     p.fold_groups.size() + p.fold_members.size() + p.fold_emissions.size() +
                                     p.fold_choices.size() + p.comparison_units.size() + p.types.size();
    const std::uint64_t outside = summary.project_bytes + summary.projection_bytes + 64ull * index_rows;
    const std::uint64_t base =
        2ull * summary.project_bytes + image->bytes().size() + summary.projection_bytes + 256ull * index_rows;
    // The default bounds what the indexes add; the project and image it holds are as large as they are. A caller's
    // lower limit still bounds the whole.
    if (limits.retained_bytes == ReplicatedObjectLimits{}.retained_bytes &&
        base <= std::numeric_limits<std::size_t>::max() - limits.retained_bytes)
        limits.retained_bytes += static_cast<std::size_t>(base);
    if (base >= limits.retained_bytes)
        throw ExportLimitError("The replicated source exceeded its memory limit");
    auto indexes = [&] {
        try {
            return detail::make_replicated_export_context(*projection, *image, limits.retained_bytes - outside,
                                                          control);
        } catch (const ExportLimitError& error) {
            throw ExportLimitError("The replicated source could not fit within the memory limit: " + std::string(error.what()));
        }
    }();
    const std::uint64_t held =
        base + indexes.weak_charge + indexes.replicated_charge + indexes.post_link_charge + indexes.data_proof_charge;
    if (held > limits.retained_bytes)
        throw ExportLimitError("The replicated source exceeded its memory limit");
    summary.retained_bytes = held;
    data_ = std::make_shared<const ReplicatedSourceData>(std::move(model), std::move(image), std::move(projection),
                                                         std::move(indexes), std::move(summary));
}
PreparedModuleExport ReplicatedObjectSource::prepare_unit(StableId selector, const ExportOptions& options,
                                                          const NativeTaskControl* control) const
{
    const auto source = *this;
    NativeTaskControl task;
    if (control)
        task = *control;
    control = control ? &task : nullptr;
    detail::task_checkpoint(control);
    need(options.mode == source.data_->summary.mode, "unit mode differs from reviewed source");
    need(source.is_current(source.data_->model, *source.data_->image),
         "original image changed before unit preparation");
    const auto unit = unit_for(source.data_->model, selector, options.mode);
    // Comparison routes leave omitted initializers and slots out; an exported object does not yet cut them.
    for (const auto& cut : source.data_->summary.role_omissions)
        need(cut.unit != unit.id,
             "replicated-export-unavailable: an exported object cannot yet leave out omitted initializers and slots");
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    auto prepared = detail::prepare_replicated_unit_export(*source.data_->projection, unit.id, *source.data_->image,
                                                           options, &quiet, source.data_->indexes);
    detail::task_progress(control, "replicated-unit-ready", 1, 1);
    detail::task_checkpoint(control);
    need(source.is_current(source.data_->model, *source.data_->image),
         "original image changed during unit preparation");
    return prepared;
}
ReplicatedObjectPreparation ReplicatedObjectSource::object(StableId selector, const ExportOptions& options,
                                                           const NativeTaskControl* control) const
{
    const auto source = *this;
    NativeTaskControl task;
    if (control)
        task = *control;
    control = control ? &task : nullptr;
    auto prepared = source.prepare_unit(std::move(selector), options, control);
    auto summary = source.data_->summary;
    summary.unit = prepared.unit.id;
    std::erase_if(summary.omissions, [&](const auto& cut) { return cut.unit != summary.unit; });
    ReplicatedObjectPreparation result(
        std::make_shared<const ReplicatedObjectData>(source, std::move(prepared), std::move(summary)));
    detail::task_checkpoint(control);
    need(result.is_current(source.data_->model, *source.data_->image), "original image changed during object delivery");
    return result;
}
ReplicatedObjectSummary prepare_replicated_rules(const ProjectReadView& model, const std::shared_ptr<const PeImage>& image,
                                                ExportMode mode, ReplicatedObjectLimits limits,
                                                detail::ReplicatedExportRules& rules,
                                                const NativeTaskControl* control,
                                                ReplicatedRouteReads* reads, ReplicaGroupStore* store)
{
    detail::task_checkpoint(control);
    need(model.structurally_validated() && image && model.image().sha256 == image->sha256() &&
             model.image().image_base == image->image_base() && model.image().image_size == image->image_size(),
         "original image/revision is unavailable or stale");
    need(mode == ExportMode::Physical || mode == ExportMode::Unfolded, "unknown mode");
    const ReplicatedObjectLimits defaults;
    limits.groups = std::min(limits.groups, defaults.groups);
    limits.visits = std::min(limits.visits, defaults.visits);
    limits.project_bytes = std::min(limits.project_bytes, defaults.project_bytes);
    limits.retained_bytes = std::min(limits.retained_bytes, defaults.retained_bytes);
    limits.projection_bytes = detail::scaled_byte_limit(limits.projection_bytes, defaults.projection_bytes,
                                                        detail::mapping_rows(detail::ProjectReadFields(model)));
    ReplicatedObjectSummary summary;
    summary.mode = mode;
    summary.image_sha256 = image->sha256();
    Budget budget{summary, limits, control};
    const auto names = model.fixed_name_index();
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    // Each group's reviews below read the records of this revision again; they are read once.
    const ReplicatedDefinitionsReuse reuse;
    ReplicatedLimits record_limits;
    record_limits.groups = std::min(record_limits.groups, limits.groups);
    record_limits.visited_records = std::min(record_limits.visited_records, budget.remaining());
    const auto records = replicated_definitions(model, record_limits, &quiet);
    if (reads) {
        for (const auto& copy : records.copies) reads->symbol_names.insert(copy.symbol);
        for (const auto& role : records.roles)
            if (role.entity_kind == ReplicatedEntityKind::Symbol) reads->symbol_names.insert(role.entity);
    }
    budget.step(records.visited_records);
    need(!records.groups.empty(), "project has no replicated definitions");
    if (store) store->prepare(records);
    rules.mode = mode;
    rules.image_sha256 = summary.image_sha256;
    std::uint64_t projection_charge = 0;
    const auto charge = [&](std::uint64_t n) {
        if (n > limits.projection_bytes || projection_charge > limits.projection_bytes - n)
            throw ExportLimitError("Replicated object projection memory limit exceeded");
        projection_charge += n;
    };
    // Role comparisons may ask several times for the same other group's data digests.
    ReplicatedReviewDataMemo same_revision_data;
    const auto prepare_group = [&](const ReplicatedDefinition& group, const ReplicatedPolicyRecord* saved,
                                   ReplicatedObjectSummary& summary, detail::ReplicatedExportRules& rules,
                                   ReplicatedRouteReads* reads,
                                   PreparedReplicaGroup* cached_group) {
        using Clock = std::chrono::steady_clock;
        const auto start = Clock::now();
        ReplicatedPolicyRequest request;
        request.policy = saved->policy;
        for (const auto& pair : records.correspondences) {
            budget.step();
            if (pair.review == saved->id)
                request.pairs.push_back({pair.home, pair.member});
        }
        // Each review has its own budget, which grows with the mapping; here each is one step.
        const auto data = review_replicated_data(model, image, group.id, {}, &quiet,
                                                reads ? &reads->symbol_names : nullptr);
        if (reads)
            for (const auto& alias : data.summary().aliases) reads->symbol_names.insert(alias.symbol.id);
        budget.step();
        const auto data_end = Clock::now();
        if (store) record_replica_group_stage(ReplicaGroupStage::Data, data_end - start);
        const auto life = review_replicated_lifecycle(model, image, data, {}, &quiet,
                                                      reads ? &reads->switch_symbols : nullptr);
        budget.step();
        const auto life_end = Clock::now();
        if (cached_group) {
            auto& other_inputs = cached_group->other_inputs;
            // A policy can run a data review for another group reached by an original field.
            std::set<std::string_view, std::less<>> targets;
            for (const auto& edge : life.summary().edges)
                if (edge.original && !edge.original->target_id.empty())
                    targets.insert(edge.original->target_id);
            for (const auto& copy : records.copies)
                if (copy.group != group.id && targets.contains(copy.symbol) && !other_inputs.contains(copy.group))
                    other_inputs.emplace(copy.group, store->key(records, copy.group));
        }
        if (store) record_replica_group_stage(ReplicaGroupStage::Lifecycle, life_end - data_end);
        // The stored pairs may no longer fit the group (its home moved): the policy is then stale, not an error.
        std::optional<ReplicatedPolicyReview> reviewed;
        std::string unfit;
        try {
            reviewed.emplace(review_replicated_policy(model, image, data, life, request, {}, &quiet,
                                                       reads ? &reads->switch_symbols : nullptr,
                                                       store ? &same_revision_data : nullptr));
        } catch (const ExportLimitError&) {
            throw;
        } catch (const ValidationError& e) {
            unfit = saved->home_copy != group.home_copy ? "the home changed since review"
                                                        : "its recorded pairs no longer fit the group (" +
                                                              std::string(e.what()) + ")";
        }
        budget.step();
        ReplicatedWeakDataSummary weak_data;
        // A stale policy is not applied: its copies and roles compare as recorded, and their rows say why.
        const auto generation =
            reviewed ? stored_replicated_policy_generation(model, image, *reviewed, &quiet, &weak_data, {}) : 0;
        if (store) record_replica_group_stage(ReplicaGroupStage::Policy, Clock::now() - life_end);
        const auto stale_group = [&](std::string reason) {
            ReplicatedStaleGroup stale{group.id, group.linkage_name, std::move(reason), {}};
            for (const auto& copy : records.copies)
                if (copy.group == group.id) {
                    budget.step();
                    stale.members.push_back(copy.symbol);
                    for (const auto& role : records.roles)
                        if (role.copy == copy.id) stale.members.push_back(role.entity);
                }
            return stale;
        };
        if (!generation) {
            auto stale = stale_group(reviewed ? replicated_policy_stale_reason(model, *reviewed, records,
                reads ? &reads->review_facts : nullptr) : unfit);
            charge(256 * (stale.members.size() + 1));
            summary.stale.push_back(std::move(stale));
            return;
        }
        if (cached_group && store->has_scoped_scan()) {
            const auto scoped = store->scoped_instructions();
            if (life.summary().instructions >= scoped) {
                cached_group->unscoped_instructions = life.summary().instructions - scoped;
                cached_group->changed_scan = stale_group(replicated_policy_stale_reason(
                    model, *reviewed, records, &cached_group->changed_scan_facts, true));
            }
        }
        budget.step();
        // Only the rows it returns stay; the weak model the review read is dropped, and would count once per group.
        charge(1024 * (weak_data.declarations.size() + weak_data.references.size() + weak_data.sources.size() +
                       weak_data.contexts.size()));
        summary.weak.visits += weak_data.visits;
        summary.weak.retained_bytes += weak_data.retained_bytes;
        summary.weak.declarations.insert(summary.weak.declarations.end(), weak_data.declarations.begin(),
                                         weak_data.declarations.end());
        summary.weak.references.insert(summary.weak.references.end(), weak_data.references.begin(),
                                       weak_data.references.end());
        summary.weak.sources.insert(summary.weak.sources.end(), weak_data.sources.begin(), weak_data.sources.end());
        summary.weak.contexts.insert(summary.weak.contexts.end(), weak_data.contexts.begin(), weak_data.contexts.end());
        // The digests of the generation the record was written with, which the package check compares to it.
        auto digests = replicated_review_digests(*reviewed, generation);
        summary.groups.push_back({group.id, saved->id, saved->policy, std::move(digests.data),
                                  std::move(digests.lifecycle), std::move(digests.comparison), generation});
        const auto home =
            std::ranges::find(data.summary().copies, group.home_copy, [](const auto& c) { return c.original.id; });
        need(home != data.summary().copies.end(), "home copy disappeared");
        if (saved->policy == ReplicatedPolicy::Single) {
            need(home->size && home->original.size && home->size == home->original.size && home->payload_valid &&
                     home->unique_owner,
                 "The home symbol needs a confirmed size in the mapping and one backing allocation");
            need(!group.linkage_name.starts_with("??_C@"),
                 "pooled-string linkage needs content-addressed emission support");
            if (group.linkage_name.starts_with("__real@")) {
                need(std::ranges::all_of(data.summary().copies,
                                         [](const auto& copy) { return copy.symbolic_fields == 0; }),
                     "compiler float storage cannot contain symbolic relocation fields");
                const auto named = parse_real_literal_name(group.linkage_name);
                const auto original = parse_real_literal_name(home->original.raw_name);
                need(named.status == RealNameStatus::Value && original.status == RealNameStatus::Value &&
                         named.width == original.width && *home->size == named.width &&
                         home->original.storage != SectionKind::Bss &&
                         std::equal(named.bytes().begin(), named.bytes().end(), original.bytes().begin()),
                     "compiler value linkage disagrees with the confirmed literal domain");
                const auto bytes = image->read(home->original.start, named.width);
                need(std::equal(named.bytes().begin(), named.bytes().end(), bytes.begin()),
                     "compiler value linkage disagrees with original bytes");
            }
        }
        const auto home_unit = mode == ExportMode::Physical ? home->original.module : home->original.unit;
        for (const auto& copy : data.summary().copies) {
            budget.step();
            const auto& original = copy.original;
            charge(8 * (sizeof(ReplicatedCopy) + original.id.size() + original.group.size() + original.symbol.size() +
                        original.unit.size() + original.module.size() + original.owner.size() +
                        original.raw_name.size() + original.provenance.size() + 128));
            summary.copies.push_back(original);
            const auto effective = mode == ExportMode::Physical ? original.module : original.unit;
            if (mode == ExportMode::Unfolded) {
                const auto u = unit_for(model, effective, mode);
                need(comparison_unit_owns_layout(model, u),
                     "logical data-copy allocations need contextual emission support");
            }
            if (saved->policy == ReplicatedPolicy::PerUnit)
                continue;
            need(copy.payload_valid && copy.unique_owner && original.size && copy.size == original.size,
                 "Exporting the object needs a confirmed symbol size in the mapping and one backing allocation");
            need(original.storage != SectionKind::Code,
                 "data inside executable allocations needs a source disposition");
            const auto& owner = get(names.get(), model.contributions(), original.owner, budget);
            need(!owner.comdat, "COMDAT data allocation selection is not implemented");
            need(!owner.common, "COMMON data allocation selection is not implemented");
            const auto& h = home->original;
            need(original.storage == h.storage, "Review how the storage kinds of the copies will be handled");
            charge(8 * (sizeof(detail::ReplicatedExportDefinition) + group.id.size() + h.symbol.size() +
                        h.owner.size() + home_unit.size() + group.linkage_name.size() + original.symbol.size() + 128));
            detail::ReplicatedExportDefinition definition{group.id,           h.symbol, h.owner,    home_unit,
                                                          group.linkage_name, h.start,  *home->size};
            auto [at, added] = rules.definitions.emplace(original.symbol, definition);
            need(added || (at->second.group == group.id && at->second.home_symbol == h.symbol),
                 "One definition in the mapping belongs to conflicting groups");
            if (original.id != group.home_copy) {
                const auto begin = std::uint64_t(original.start.value), end = begin + *copy.size;
                const auto hb = std::uint64_t(h.start.value), he = hb + *home->size;
                need(end <= hb || begin >= he, "shared physical copies need contextual allocation support");
                charge(8 * (sizeof(detail::ReplicatedExportCut) + group.id.size() + original.id.size() +
                            original.symbol.size() + original.owner.size() + effective.size() + 128));
                detail::ReplicatedExportCut cut{group.id,  original.id,    original.symbol, original.owner,
                                                effective, original.start, *copy.size};
                rules.cuts.push_back(cut);
                summary.omissions.push_back(
                    {cut.group, cut.copy, cut.symbol, cut.owner, cut.unit, cut.start, cut.size});
            }
        }
        // Under a Single policy the roles of every other copy have no rebuilt counterpart: their initializers,
        // destructors and slots are omitted with the copy. Only roles the lifecycle review proved separable are.
        if (saved->policy == ReplicatedPolicy::Single)
            for (const auto& fact : life.summary().roles) {
                budget.step();
                const auto& role = fact.original;
                if (role.copy == group.home_copy || !role.enabled)
                    continue;
                need(fact.node < life.summary().nodes.size(), "lifecycle role node is missing");
                const auto& node = life.summary().nodes[fact.node];
                need(node.extent_confirmed && node.backed && node.unique_owner && node.nonhome_candidate &&
                         (node.kind != ReplicatedLifecycleNodeKind::Function || node.decoded),
                     "For an omitted lifecycle role, confirm its size and one owner, and decode the full range");
                need(role.entity_kind != ReplicatedEntityKind::Emission,
                     "emission lifecycle roles need contextual emission support");
                const auto& owner = get(names.get(), model.contributions(), node.owner, budget);
                need(!owner.comdat, "COMDAT lifecycle selection is not implemented");
                need(!owner.common, "COMMON lifecycle selection is not implemented");
                const auto copy = std::ranges::find(data.summary().copies, role.copy,
                                                    [](const auto& c) { return c.original.id; });
                need(copy != data.summary().copies.end(), "lifecycle role refers to a copy outside its group");
                const auto& unit = mode == ExportMode::Physical ? copy->original.module : copy->original.unit;
                charge(8 * (sizeof(detail::ReplicatedExportRoleCut) + sizeof(ReplicatedObjectRoleOmission) +
                            group.id.size() + role.id.size() + role.copy.size() + role.entity.size() +
                            node.owner.size() + unit.size() + 128));
                detail::ReplicatedExportRoleCut cut{group.id,  role.id,   role.copy, role.entity,    node.owner,
                                                    unit,      role.role, role.entity_kind, node.start, node.size};
                rules.role_cuts.push_back(cut);
                summary.role_omissions.push_back({cut.group, cut.role, cut.copy, cut.entity, cut.owner, cut.unit,
                                                  cut.kind, cut.entity_kind, cut.start, cut.size});
            }
        if (saved->policy == ReplicatedPolicy::Single)
            for (const auto& placement : records.aliases) {
                budget.step();
                if (placement.review != saved->id)
                    continue;
                need(rules.aliases.size() < 65536, "alias output limit exceeded");
                const auto alias = std::ranges::find(data.summary().aliases, placement.alias,
                                                     [](const auto& a) { return a.symbol.id; });
                const auto source = std::ranges::find(data.summary().copies, placement.copy,
                                                      [](const auto& c) { return c.original.id; });
                need(alias != data.summary().aliases.end() && source != data.summary().copies.end(),
                     "reviewed alias or copy disappeared");
                const auto& symbol = alias->symbol;
                need(symbol.rva && symbol.size && source->size && home->size &&
                         symbol.rva->value >= source->original.start.value,
                     "alias original extent is unavailable");
                const auto delta = std::uint64_t(symbol.rva->value) - source->original.start.value;
                need(delta <= *source->size && *symbol.size <= *source->size - delta && delta <= *home->size &&
                         *symbol.size <= *home->size - delta,
                     "alias exceeds its original or home extent");
                const auto projected = std::uint64_t(home->original.start.value) + delta;
                need(projected <= UINT32_MAX, "alias home address overflows");
                charge(16 *
                       (sizeof(detail::ReplicatedExportAlias) + sizeof(ReplicatedObjectAlias) + placement.id.size() +
                        group.id.size() + placement.copy.size() + source->original.symbol.size() + symbol.id.size() +
                        symbol.contribution_id.size() + home->original.symbol.size() + home->original.owner.size() +
                        home_unit.size() + placement.linkage.size() + 256));
                detail::ReplicatedExportAlias rule{group.id,
                                                   placement.id,
                                                   placement.copy,
                                                   source->original.symbol,
                                                   symbol.id,
                                                   "replicated-alias:" + placement.id,
                                                   home->original.symbol,
                                                   home->original.owner,
                                                   home_unit,
                                                   placement.linkage,
                                                   *symbol.rva,
                                                   Rva{static_cast<std::uint32_t>(projected)},
                                                   *symbol.size};
                need(rules.aliases.emplace(symbol.id, rule).second,
                     "One alias in the mapping has conflicting group placements");
                summary.aliases.push_back({rule.group, rule.placement, rule.copy, rule.symbol, rule.output_symbol,
                                           symbol.contribution_id, rule.home_symbol, rule.home_owner, rule.home_unit,
                                           rule.name, rule.original_start, rule.home_start, rule.size});
            }
    };
    const auto append = [](auto& dst, auto& src) {
        for (auto& row : src)
            dst.push_back(std::move(row));
    };
    for (const auto& group : records.groups) {
        budget.step();
        const auto saved = std::ranges::find(records.reviews, group.id, &ReplicatedPolicyRecord::group);
        if (saved == records.reviews.end())
            continue;
        if (!store) {
            prepare_group(group, &*saved, summary, rules, reads, nullptr);
            continue;
        }
        const auto key = store->key(records, group.id);
        auto prepared = store->load(key, records);
        record_replica_group_preparation(prepared.has_value());
        if (prepared) {
            budget.step(prepared->summary.visits);
            charge(prepared->summary.projection_bytes);
        } else {
            prepared.emplace();
            const auto before_visits = summary.visits;
            const auto before_charge = projection_charge;
            prepare_group(group, &*saved, prepared->summary, prepared->rules, &prepared->reads,
                          key.empty() ? nullptr : &*prepared);
            prepared->summary.visits = summary.visits - before_visits;
            prepared->summary.projection_bytes = projection_charge - before_charge;
            store->save(key, *prepared);
        }
        auto& part = prepared->summary;
        auto& part_rules = prepared->rules;
        rules.definitions.merge(part_rules.definitions);
        need(part_rules.definitions.empty(), "One definition in the mapping belongs to conflicting groups");
        need(part_rules.aliases.size() <= 65536 - rules.aliases.size(), "alias output limit exceeded");
        rules.aliases.merge(part_rules.aliases);
        need(part_rules.aliases.empty(), "One alias in the mapping has conflicting group placements");
        append(rules.cuts, part_rules.cuts);
        append(rules.role_cuts, part_rules.role_cuts);
        append(summary.groups, part.groups);
        append(summary.stale, part.stale);
        append(summary.copies, part.copies);
        append(summary.omissions, part.omissions);
        append(summary.role_omissions, part.role_omissions);
        append(summary.aliases, part.aliases);
        append(summary.weak.declarations, part.weak.declarations);
        append(summary.weak.references, part.weak.references);
        append(summary.weak.sources, part.weak.sources);
        append(summary.weak.contexts, part.weak.contexts);
        summary.weak.visits += part.weak.visits;
        summary.weak.retained_bytes += part.weak.retained_bytes;
        reads->symbol_names.merge(prepared->reads.symbol_names);
        reads->switch_symbols.merge(prepared->reads.switch_symbols);
        reads->review_facts.merge(prepared->reads.review_facts);
    }
    using AliasKey = std::pair<std::string_view, std::string_view>;
    std::map<AliasKey, const detail::ReplicatedExportAlias*> representatives;
    for (const auto& [id, a] : rules.aliases) {
        budget.step();
        const auto& definition = rules.definitions.at(a.home_symbol);
        if (a.name == definition.name) {
            need(a.home_start == definition.home_start && a.size == definition.size,
                 "alias output linkage conflicts with the data home extent");
            continue;
        }
        auto [at, added] = representatives.emplace(AliasKey{a.group, a.name}, &a);
        if (!added) {
            const auto& previous = *at->second;
            need(a.home_start == previous.home_start && a.size == previous.size &&
                     a.home_symbol == previous.home_symbol && a.home_unit == previous.home_unit,
                 "same alias name requires equal home offset and extent");
            const bool here = a.source_symbol == a.home_symbol;
            const bool there = previous.source_symbol == previous.home_symbol;
            if ((here && !there) || (here == there && id < previous.symbol))
                at->second = &a;
        }
    }
    for (auto& [id, a] : rules.aliases) {
        budget.step();
        (void)id;
        const auto& definition = rules.definitions.at(a.home_symbol);
        const bool root = a.name == definition.name;
        const auto* selected = root ? nullptr : representatives.at(AliasKey{a.group, a.name});
        const auto& representative = root ? a.home_symbol : selected->symbol;
        charge(16 * representative.size());
        a.representative = representative;
        a.output_symbol = root ? a.home_symbol : "replicated-alias:" + selected->placement;
    }
    for (auto& a : summary.aliases) {
        budget.step();
        const auto& rule = rules.aliases.at(a.symbol);
        a.output_symbol = rule.output_symbol;
        a.representative = rule.representative;
    }
    for (const auto& reviewed : summary.weak.declarations) {
        budget.step();
        const auto& d = reviewed.original;
        StableId output;
        std::string name;
        Rva home;
        if (const auto alias = rules.aliases.find(d.fallback_id); alias != rules.aliases.end()) {
            output = alias->second.output_symbol;
            name = alias->second.name;
            home = alias->second.home_start;
        } else {
            const auto definition = rules.definitions.find(d.fallback_id);
            need(definition != rules.definitions.end(), "reviewed weak fallback has no data output");
            output = definition->second.home_symbol;
            name = definition->second.name;
            home = definition->second.home_start;
        }
        need(name == d.fallback_name && reviewed.projected.name == name &&
                 reviewed.projected.original_anchor == TargetValue{home},
             "reviewed weak fallback differs from placed data definition");
        charge(16 * (sizeof(detail::ReplicatedExportWeak) + d.id.size() + d.fallback_id.size() + output.size() +
                     d.unit_id.size() + d.name.size() + name.size() + reviewed.group.size() + 256));
        need(rules.weak
                 .emplace(d.id, detail::ReplicatedExportWeak{reviewed.group, d.id, d.fallback_id, output, d.unit_id,
                                                             d.unit_kind, d.name, name, d.search, home})
                 .second,
             "one weak declaration belongs to conflicting data groups");
    }
    if ((!rules.definitions.empty() || !rules.aliases.empty()) && model.required_features().contains("weak-externals")) {
        const auto weak = detail::weak_externals_for_context(model, *image, {}, limits.retained_bytes, &quiet);
        budget.step(weak.visited_records);
        for (const auto& d : weak.declarations)
            need(d.fallback_kind != WeakFallbackKind::Symbol || (!rules.definitions.contains(d.fallback_id) && !rules.aliases.contains(d.fallback_id)) ||
                     rules.weak.contains(d.id),
                 "affected weak declaration lacks a reviewed fallback contract");
    }
    detail::task_checkpoint(control);
    summary.projection_bytes = projection_charge;
    return summary;
}

ReplicatedObjectSource prepare_replicated_source(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                 ExportMode mode, ReplicatedObjectLimits limits,
                                                 const NativeTaskControl* control)
{
    need(bool(image), "original image/revision is unavailable or stale");
    const ReplicatedObjectLimits defaults;
    limits.project_bytes = std::min(limits.project_bytes, defaults.project_bytes);
    limits.retained_bytes = std::min(limits.retained_bytes, defaults.retained_bytes);
    detail::ReplicatedExportRules rules;
    auto summary = prepare_replicated_rules(model, image, mode, limits, rules, control);
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    auto owned = detail::ProjectReadAccess::revision_project(model);
    if (!owned)
        owned = std::make_shared<const Project>(model.materialize());
    const auto project_bytes = project_model_bytes(*owned);
    if (project_bytes > limits.project_bytes)
        throw ExportLimitError("Replicated object private project limit exceeded");
    summary.project_bytes = static_cast<std::size_t>(project_bytes);
    ReplicatedObjectSource result(model, image, std::move(owned), std::move(rules), std::move(summary), limits, &quiet);
    detail::task_progress(control, "replicated-source-ready", 1, 1);
    detail::task_checkpoint(control);
    need(result.is_current(model, *image), "original image changed during source delivery");
    return result;
}
ReplicatedObjectPreparation prepare_replicated_object(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                      StableId selector, ExportOptions options,
                                                      ReplicatedObjectLimits limits, const NativeTaskControl* control)
{
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    auto source = prepare_replicated_source(model, image, options.mode, limits, &quiet);
    auto result = source.object(std::move(selector), options, &quiet);
    detail::task_progress(control, "replicated-object-ready", 1, 1);
    detail::task_checkpoint(control);
    need(result.is_current(model, *image), "original image changed during delivery");
    return result;
}
} // namespace diffzilla::diff
