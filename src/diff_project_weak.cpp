#include "diff_project_weak.hpp"
#include "diff_replica_routes.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/weak.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include "weak_decision_index.hpp"
#include "project_read_access.hpp"
#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
namespace
{
struct Capture {
    const ProjectReadView model;
    const PeImage& image;
    const Listing& listing;
    const ComparisonUnit unit;
    const FoldEmission* emission;
    const FoldGroup* source;
    const NativeTaskControl* control;
    std::size_t work = 0;
    std::map<StableId, const FoldGroup*> active;
    std::set<StableId> defined;
    std::map<StableId, bool> verified;
    std::set<StableId> checked_owners;
    bool owns_layout;
    std::optional<detail::WeakDecisionIndex> owned_decisions{};
    std::map<std::string_view, const WeakExternalDeclaration*> declarations{};
    std::set<std::string_view> weak_names{};
    WeakUnitKind scope_kind = WeakUnitKind::Module;
    const ProjectReplicaRoutes* replicas = nullptr;
    std::shared_ptr<const PostLinkPatchSet> compiler_bytes{};
    ReplicaRouteReads* replica_reads = nullptr;
    detail::FunctionStorageReads* storage_reads = nullptr; // the run's indexed storage reads, when it has them
    // A retained view's rows keep no ID index; the project's fixed index finds them instead of a scan.
    std::shared_ptr<const ProjectNameIndex> names = model.fixed_name_index();

    std::vector<std::byte> read(Rva start, std::uint64_t size)
    {
        return detail::export_bytes(image, compiler_bytes, start, size, control);
    }
    std::int64_t observed(const ProjectReference& ref, bool absolute = false)
    {
        const auto bytes = image.read(ref.source, 4);
        std::uint32_t word = 0;
        for (unsigned n = 0; n < 4; ++n)
            word |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
        return ref.kind == RelocationKind::Dir32
            ? std::int64_t(word) - (absolute ? 0 : image.image_base())
            : std::int64_t(ref.source.value) + 4 + static_cast<std::int32_t>(word);
    }

    void charge(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > 4000000 - work)
            throw ValidationError("Live weak routing work limit exceeded");
        work += n;
    }
    template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
    {
        bool indexed = rows.has_id_index();
        if constexpr (name_indexed_by_id<T>)
            indexed = indexed || names != nullptr;
        charge(indexed ? 1 : rows.size());
        const T* result = nullptr;
        if (indexed) {
            if constexpr (name_indexed_by_id<T>)
                result = find_by_id(names.get(), rows, id);
            else
                result = rows.find_id(id);
        } else {
            const auto at = std::ranges::find(rows, id, &T::id);
            if (at != rows.end())
                result = &*at;
        }
        if (!result)
            throw ValidationError("Live weak dependency is missing: " + std::string(id));
        return *result;
    }
    [[noreturn]] void fail(std::string_view id, std::string_view reason)
    {
        throw ValidationError("Live weak projection " + std::string(id) + ": " + std::string(reason));
    }
    Storage storage(SectionKind kind)
    {
        switch (kind) {
        case SectionKind::Code:
            return Storage::Code;
        case SectionKind::ReadOnlyData:
            return Storage::ReadOnlyData;
        case SectionKind::Data:
            return Storage::Data;
        case SectionKind::Bss:
            return Storage::Bss;
        }
        throw ValidationError("Unknown live weak fallback storage");
    }
    void owner(const Contribution& c)
    {
        if (!checked_owners.insert(c.id).second)
            return;
        const auto& section = get(model.sections(), c.section_id);
        const auto end = std::uint64_t(c.rva.value) + c.size;
        if (c.rva.value < section.start.value || end > section.end || end > image.image_size() || c.comdat)
            fail(c.id, "fallback owner has unsupported image/logical geometry");
        if (const auto inspection = listing.contribution(c.id);
            !inspection || inspection->overlapping_contribution_count)
            fail(c.id, "fallback owner has competing storage");
        if (c.kind != SectionKind::Bss) {
            if (c.size && !image.file_offset(c.rva, static_cast<std::size_t>(c.size)))
                fail(c.id, "initialized fallback owner has incomplete backing");
        } else {
            const auto zero = [&](std::uint32_t rva, std::uint32_t raw, std::uint32_t size) {
                const auto first = std::max<std::uint64_t>(c.rva.value, rva);
                const auto last = std::min(end, std::uint64_t(rva) + size);
                if (first >= last)
                    return;
                const auto at = std::uint64_t(raw) + first - rva, count = last - first;
                if (at > image.bytes().size() || count > image.bytes().size() - at)
                    fail(c.id, "invalid BSS backing");
                for (std::uint64_t n = 0; n < count; n += 4096) {
                    charge();
                    const auto chunk = read(Rva{static_cast<std::uint32_t>(first + n)},
                                            std::min<std::uint64_t>(4096, count - n));
                    if (std::ranges::any_of(chunk, [](std::byte b) { return b != std::byte{0}; }))
                        fail(c.id, compiler_bytes ? "BSS fallback would discard nonzero compiler bytes"
                                                 : "BSS fallback would discard nonzero original bytes");
                }
            };
            zero(0, 0, image.header_size());
            for (const auto& physical : image.sections()) {
                charge();
                zero(physical.rva, physical.raw_offset, physical.raw_size);
            }
        }
    }
    void proof(const FoldGroup& group)
    {
        if (verified.contains(group.id))
            return;
        if (verified.size() >= 64)
            fail(group.id, "target verification record limit exceeded");
        const auto p = preview_fold_verification(model, image, group.id, control);
        if (!p.valid || group.verification_digest.empty() || p.dependency_digest != group.verification_digest)
            fail(group.id, "fallback requires a current fold verification record");
        verified.emplace(group.id, true);
    }

    void literal(const WeakExternalDeclaration& d)
    {
        if (parse_real_literal_name(d.name).status != RealNameStatus::Ordinary)
            fail(d.id, "value-named weak primary requires link-context value information");
        const auto value = parse_real_literal_name(d.fallback_name);
        if (value.status == RealNameStatus::Ordinary)
            return;
        if (value.status == RealNameStatus::Unsupported)
            fail(d.id, "unsupported compiler literal name; value identity requires review");
        if (d.kind != SymbolKind::Data)
            fail(d.id, "compiler literal fallback is not recorded as data");
        if (d.fallback_kind == WeakFallbackKind::Symbol) {
            const auto& symbol = get(model.symbols(), d.fallback_id);
            if (symbol.lead)
                fail(d.id, "compiler literal fallback cannot have a symbol lead");
            if (symbol.size && *symbol.size < value.width)
                fail(d.id, "The compiler literal exceeds the confirmed symbol size");
            if (!symbol.contribution_id.empty()) {
                const auto& c = get(model.contributions(), symbol.contribution_id);
                if (c.kind == SectionKind::Bss)
                    fail(d.id, "compiler literal fallback needs initialized storage");
                if (std::uint64_t(d.fallback_rva.value) + value.width > std::uint64_t(c.rva.value) + c.size)
                    fail(d.id, "compiler literal exceeds its declared owner");
            }
        }
        if (!image.file_offset(d.fallback_rva, value.width))
            fail(d.id, "compiler literal fallback lacks initialized value information");
        if (!std::ranges::equal(read(d.fallback_rva, value.width), value.bytes()))
            fail(d.id, compiler_bytes ? "compiler literal fallback name does not match compiler stored bytes"
                                      : "compiler literal fallback name does not match original stored bytes");
        ReferenceQuery query;
        query.mode = ReferenceQueryMode::SourceFieldsTouching;
        query.begin = d.fallback_rva;
        query.end = std::uint64_t(d.fallback_rva.value) + value.width;
        const auto handle = listing.query_references(query);
        if (handle.total() > 128)
            fail(d.id, "compiler literal fallback has excessive competing fields");
        charge(handle.total() + 1);
        const auto page = listing.reference_page(handle, 0, 128);
        if (std::ranges::any_of(page.entries, [](const auto& entry) {
                return entry.reference.state == diffzilla::ReferenceState::Accepted;
            }))
            fail(d.id, "compiler literal fallback contains a symbolic field");
    }
    WeakReferenceContract contract(const WeakExternalDeclaration& d)
    {
        WeakReferenceContract out;
        out.fallback_name = d.fallback_name;
        out.search = d.search;
        out.fallback_type = d.kind == SymbolKind::Function ? 0x20 : 0;
        out.fallback_location = Location::Undefined;
        if (d.fallback_kind == WeakFallbackKind::Member) {
            const auto& member = get(model.fold_members(), d.fallback_id);
            const auto& group = get(model.fold_groups(), member.group_id);
            proof(group);
            owner(get(model.contributions(), group.contribution_id));
            if (member.declaration != DeclarationStatus::Verified)
                fail(d.id, "fallback declaration requires review");
            if (defined.contains(member.id)) {
                out.fallback_location = Location::Defined;
                out.fallback_storage = Storage::Code;
            }
        } else {
            const auto& symbol = get(model.symbols(), d.fallback_id);
            if (!symbol.rva || symbol.absolute_value || symbol.rva->value >= image.image_size())
                fail(d.id, "fallback is outside original image coordinates");
            for (const auto& [id, group] : active) {
                (void)id;
                charge();
                if (symbol.rva->value >= group->start.value &&
                    symbol.rva->value < std::uint64_t(group->start.value) + group->size)
                    fail(d.id, "Choose the logical member for the folded fallback by ID");
            }
            if (!symbol.contribution_id.empty()) {
                const auto& c = get(model.contributions(), symbol.contribution_id);
                owner(c);
                if (c.kind == SectionKind::Code &&
                    (storage_reads ? storage_reads->member(symbol.id, control)
                             : detail::function_storage_member_layout(model, image, symbol.id, control)))
                    fail(d.id, "internal function storage cannot be a weak fallback");
                const auto end = std::uint64_t(c.rva.value) + c.size;
                if (symbol.rva->value < c.rva.value || symbol.rva->value > end)
                    fail(d.id, "fallback is outside its declared owner");
                bool physical = owns_layout && c.module_id == unit.module_id && c.size;
                // Export permits an end symbol on a nonempty residual slice.
                // A cut that consumes the tail leaves no section there.
                if (physical && symbol.rva->value == end)
                    for (const auto& [id, group] : active) {
                        (void)id;
                        charge();
                        if (group->contribution_id == c.id && std::uint64_t(group->start.value) + group->size == end) {
                            physical = false;
                            break;
                        }
                    }
                if (physical) {
                    out.fallback_location = Location::Defined;
                    out.fallback_storage = storage(c.kind);
                }
            }
        }
        literal(d);
        return out;
    }
    void initialize(const WeakExternalModel& weak, std::string_view only = {},
                    std::set<std::tuple<WeakUnitKind, std::string, bool>>* checked = nullptr)
    {
        if (weak.byte_basis == WeakByteBasis::CompilerPending)
            fail(unit.id, "compiler-pending weak metadata requires an image-backed audit");
        const auto units = model.comparison_units();
        charge(units.has_id_index() ? 1 : units.size());
        const bool explicit_unit = units.has_id_index()
                                       ? units.find_id(unit.id) != nullptr
                                       : std::ranges::find(units, unit.id, &ComparisonUnit::id) != units.end();
        const auto kind = explicit_unit ? WeakUnitKind::Unit : WeakUnitKind::Module;
        scope_kind = kind;
        for (const auto& d : weak.declarations) {
            charge();
            if (d.unit_kind == kind && d.unit_id == unit.id && (only.empty() || d.id == only))
                declarations.emplace(d.id, &d);
        }
        if (declarations.empty())
            return;
        for (const auto& copy : model.fold_emissions()) {
            charge();
            if (!copy.enabled)
                continue;
            const auto& member = get(model.fold_members(), copy.member_id);
            const auto& group = get(model.fold_groups(), member.group_id);
            active.emplace(group.id, &group);
            if (copy.unit_id == unit.id)
                defined.insert(member.id);
            if (active.size() > 65536 || defined.size() > 65536)
                fail(unit.id, "routing index limit exceeded");
        }
        if (source)
            verified.emplace(source->id, true); // Caller verified this exact occurrence.
        std::set<std::string> weak_ids;
        for (const auto& [id, d] : declarations) {
            weak_ids.insert("weak:" + std::string(id));
            weak_names.insert(d->name);
        }
        // The checks below read the whole mapping for this unit; a run that already passed them for it skips them.
        const auto unit_key = std::tuple<WeakUnitKind, std::string, bool>{kind, std::string(unit.id), owns_layout};
        if (checked && only.empty() && checked->contains(unit_key))
            return;
        for (const auto& symbol : model.symbols()) {
            charge();
            if (weak_ids.contains(symbol.id))
                fail(symbol.id, "derived weak identity collides with a mapping symbol");
            if (!owns_layout || !symbol.rva || symbol.contribution_id.empty() || !weak_names.contains(symbol.name))
                continue;
            const auto& c = get(model.contributions(), symbol.contribution_id);
            if (c.module_id != unit.module_id)
                continue;
            bool withdrawn = false;
            for (const auto& [id, g] : active) {
                (void)id;
                charge();
                if (g->contribution_id == c.id && symbol.rva->value >= g->start.value &&
                    symbol.rva->value < std::uint64_t(g->start.value) + g->size) {
                    withdrawn = true;
                    break;
                }
            }
            if (!withdrawn)
                fail(symbol.id, "weak name collides with an emitted non-weak definition");
        }
        for (const auto& id : defined) {
            const auto& member = get(model.fold_members(), id);
            if (weak_names.contains(member.name))
                fail(member.id, "weak name collides with an emitted logical definition");
        }
        if (checked && only.empty())
            checked->insert(unit_key);
    }
    // Reads the image-checked weak model, or takes the one this run already read for the same revision and image.
    void load(ProjectWeakReads* reads)
    {
        if (reads && reads->decisions && reads->image_sha256 == image.sha256() &&
            detail::ProjectReadAccess::same_retained_header(reads->model, model) &&
            detail::ProjectReadAccess::same_source(reads->model, model)) {
            compiler_bytes = reads->bytes;
            owned_decisions = reads->decisions;
        } else {
            auto context = detail::capture_weak_context(model, image, {}, 128u * 1024 * 1024, control);
            compiler_bytes = std::move(context.bytes);
            owned_decisions.emplace(std::move(context.model), control);
            if (reads) {
                ++reads->captures;
                reads->model = model;
                reads->image_sha256 = image.sha256();
                reads->bytes = compiler_bytes;
                reads->decisions = owned_decisions;
                reads->checked_units.clear();
            }
        }
    }
    void run(SymbolInput& input, ProjectWeakReads* reads)
    {
        load(reads);
        const auto& weak = owned_decisions->model();
        // The capture gives each alias as a record ID. Library aliases are declarations of other units.
        for (auto& field : input.references) {
            if (field.recorded_alias.empty())
                continue;
            std::string name;
            for (const auto& declaration : weak.declarations) {
                charge();
                if (declaration.id == field.recorded_alias)
                    name = declaration.name;
            }
            field.recorded_alias = std::move(name);
        }
        initialize(weak, {}, reads ? &reads->checked_units : nullptr);
        if (declarations.empty() && weak.ordinary_overrides.empty())
            return;
        std::map<std::string_view, const WeakReferenceProjection*> projections;
        std::map<std::string_view, const WeakOrdinaryOverride*> ordinary;
        const auto rank = [&](FoldSourceContext context, std::string_view id) {
            if (emission) {
                if (context == FoldSourceContext::Emission && id == emission->id)
                    return 2;
                if (context == FoldSourceContext::Member && id == emission->member_id)
                    return 1;
            } else if (context == FoldSourceContext::Canonical)
                return 0;
            return -1;
        };
        for (const auto& field : input.references) {
            charge();
            const auto selected = owned_decisions->select(scope_kind, unit.id, field.native_id, emission);
            if (selected.weak)
                projections.emplace(field.native_id, selected.weak);
            if (selected.ordinary)
                ordinary.emplace(field.native_id, selected.ordinary);
        }
        // A symbol capture proves only its effective expressions. Unused
        // declarations belong to unit-level validation, not this preview.
        std::map<std::string_view, WeakReferenceContract> contracts;
        for (const auto& [id, p] : projections) {
            (void)id;
            charge();
            if (!contracts.contains(p->declaration_id))
                contracts.emplace(p->declaration_id, contract(*declarations.at(p->declaration_id)));
        }
        std::map<std::string_view, const FoldReferenceChoice*> choices;
        for (const auto& choice : model.fold_choices()) {
            charge();
            if (choice.unit_id != unit.id || rank(choice.context, choice.source_id) < 0)
                continue;
            const auto at = choices.find(choice.reference_id);
            if (at == choices.end() ||
                rank(choice.context, choice.source_id) > rank(at->second->context, at->second->source_id))
                choices[choice.reference_id] = &choice;
        }
        std::set<StableId> protected_fields;
        std::optional<FunctionSwitchStorage> layout;
        if (!projections.empty()) {
            layout = storage_reads ? storage_reads->owner(input.native_symbol, control)
                             : detail::function_storage_layout(model, image, input.native_symbol, control);
            if (!layout)
                layout = storage_reads ? storage_reads->member(input.native_symbol, control)
                                 : detail::function_storage_member_layout(model, image, input.native_symbol, control);
        }
        if (layout) {
            for (const auto& table : layout->tables) {
                protected_fields.insert(table.dispatch_ids.begin(), table.dispatch_ids.end());
                protected_fields.insert(table.entry_ids.begin(), table.entry_ids.end());
            }
            for (const auto& range : layout->ranges)
                protected_fields.insert(range.reference_ids.begin(), range.reference_ids.end());
        }
        for (auto& field : input.references) {
            charge();
            if (const auto chosen = ordinary.find(field.native_id); chosen != ordinary.end()) {
                const auto& marker = *chosen->second;
                const auto& original = get(model.references(), field.native_id);
                if (field.state != ReferenceState::Accepted || field.width != 4 ||
                    field.type != (original.kind == RelocationKind::Dir32 ? 6 : 20) ||
                    field.offset > input.bytes.size() || 4 > input.bytes.size() - field.offset ||
                    input.address + field.offset != std::uint64_t(image.image_base()) + original.source.value)
                    fail(marker.id, "The source of a relocation marked not weak differs from the accepted original field");
                std::uint32_t anchor = 0;
                bool absolute = false;
                if (original.target_id.starts_with("anchor:"))
                    anchor = get(model.contributions(), std::string_view(original.target_id).substr(7)).rva.value;
                else {
                    const auto& target = get(model.symbols(), original.target_id);
                    if (bool(target.rva) == bool(target.absolute_value))
                        fail(marker.id, "The saved target of a relocation marked not weak has no unique coordinate domain");
                    absolute = target.absolute_value.has_value();
                    anchor = absolute ? *target.absolute_value : target.rva->value;
                }
                if (original.addend < -std::int64_t(anchor) || original.addend > std::int64_t(UINT32_MAX) - anchor)
                    fail(marker.id, "The saved destination of a relocation marked not weak is outside i386 coordinates");
                const auto destination = std::int64_t(anchor) + original.addend;
                std::uint32_t raw = 0;
                for (unsigned n = 0; n < 4; ++n)
                    raw |= std::to_integer<std::uint32_t>(input.bytes[field.offset + n]) << (8 * n);
                const auto actual = field.type == 6
                                        ? std::int64_t(raw) - (absolute ? 0 : image.image_base())
                                        : std::int64_t(original.source.value) + 4 + static_cast<std::int32_t>(raw);
                const auto raw_observation = observed(original, absolute);
                if (actual != destination ||
                    (original.observed_target && (absolute || original.observed_target->value != raw_observation)) ||
                    (original.observed_absolute_value &&
                     (!absolute || *original.observed_absolute_value != raw_observation)) ||
                    (absolute && field.type != 6))
                    fail(marker.id, "The original field of a relocation marked not weak differs from its recorded observations");
                if (weak_names.contains(field.target_name))
                    fail(marker.id, "non-weak reference collides with a weak primary");
                field.native_ordinary_override = marker.id;
                continue; // Keep the caller's canonical/folded expression, intrinsic facts and branch target.
            }
            const auto at = projections.find(field.native_id);
            if (at == projections.end()) {
                if (field.state == ReferenceState::Accepted && weak_names.contains(field.target_name))
                    fail(field.native_id, "non-weak reference collides with a weak primary");
                continue;
            }
            const auto& p = *at->second;
            const auto& d = *declarations.at(p.declaration_id);
            if (protected_fields.contains(field.native_id))
                fail(p.id, "cannot replace a function-owned storage field");
            const auto& original = get(model.references(), field.native_id);
            if (replica_reads && replicas) {
                replica_reads->insert({ReplicaRouteRead::Kind::Weak, d.id, {}});
                replica_reads->insert({ReplicaRouteRead::Kind::Target, original.target_id, {}});
            }
            if (field.state != ReferenceState::Accepted || field.width != 4 ||
                field.type != (original.kind == RelocationKind::Dir32 ? 6 : 20) || field.offset > input.bytes.size() ||
                4 > input.bytes.size() - field.offset ||
                input.address + field.offset != std::uint64_t(image.image_base()) + original.source.value)
                fail(p.id, "The source differs from the accepted original field");
            std::optional<Rva> anchor;
            if (original.target_id.starts_with("anchor:"))
                anchor = get(model.contributions(), std::string_view(original.target_id).substr(7)).rva;
            else {
                const auto& target = get(model.symbols(), original.target_id);
                anchor = target.rva;
                // A reviewed replica weak context routes its copy to the home
                // output, so its canonical local target may lie in another module.
                if (target.binding == SymbolBinding::Local &&
                    !(replicas && replica_weak_context(*replicas, d.id, original.target_id))) {
                    const auto& source_owner = get(model.contributions(), original.contribution_id);
                    if (target.contribution_id.empty() ||
                        get(model.contributions(), target.contribution_id).module_id != source_owner.module_id)
                        fail(p.id, "The mapped local destination lies outside its source module");
                }
            }
            if (!anchor || original.observed_absolute_value)
                fail(p.id, "source requires an original image target");
            if (original.addend < -std::int64_t(anchor->value) ||
                original.addend > std::int64_t(UINT32_MAX) - anchor->value)
                fail(p.id, "mapped destination is outside i386 coordinates");
            const auto destination = std::int64_t(anchor->value) + original.addend;
            std::uint32_t raw = 0;
            for (unsigned n = 0; n < 4; ++n)
                raw |= std::to_integer<std::uint32_t>(input.bytes[field.offset + n]) << (8 * n);
            const auto actual = field.type == 6
                                    ? std::int64_t(raw) - image.image_base()
                                    : std::int64_t(original.source.value) + 4 + static_cast<std::int32_t>(raw);
            if (actual != destination || std::int64_t(d.fallback_rva.value) + p.addend != destination ||
                (original.observed_target && original.observed_target->value != observed(original)))
                fail(p.id, "original field, observation and projected arithmetic disagree");
            if (const auto choice = choices.find(field.native_id);
                choice != choices.end() &&
                (d.fallback_kind != WeakFallbackKind::Member || d.fallback_id != choice->second->target_member_id))
                fail(p.id, "fallback conflicts with the effective fold choice");
            if (emission && source && field.type == 20 && destination >= source->start.value &&
                destination < std::int64_t(source->start.value) + static_cast<std::int64_t>(source->size) &&
                (!field.offset || input.bytes[field.offset - 1] != std::byte{0xe8}))
                fail(p.id, "A branch within a copy must still point to the same offset in its section");
            field.target_name = d.name;
            field.native_target = "weak:" + d.id;
            field.addend = p.addend;
            field.weak_target = contracts.at(d.id);
            field.recorded_alias.clear();
            field.target_address.reset();
            field.target_absolute_value.reset();
            field.target_storage.reset();
            field.target_value_hash.reset();
            field.local_target_offset.reset();
            field.coff_target_location = Location::Undefined;
            field.coff_undefined_external = false;
        }
    }
};
} // namespace
void apply_project_weak_projections(SymbolInput& input, const ProjectReadView& model, const PeImage& image,
                                    const Listing& listing, const ComparisonUnit& unit, const FoldEmission* emission,
                                    const FoldGroup* source, const NativeTaskControl* control,
                                    const ProjectReplicaRoutes* replicas, ProjectWeakReads* reads,
                                    detail::FunctionStorageReads* storage, ReplicaRouteReads* replica_reads)
{
    if (!model.required_features().contains("weak-externals"))
        return;
    detail::SwitchProofBudget local;
    auto& budget = detail::acquire_switch_proof_budget(local, control);
    detail::ScopedSwitchProofBudget proof_scope(budget);
    Capture capture{model,
                    image,
                    listing,
                    unit,
                    emission,
                    source,
                    budget.control,
                    0,
                    {},
                    {},
                    {},
                    {},
                    comparison_unit_owns_layout(model, unit)};
    capture.replicas = replicas;
    capture.storage_reads = storage;
    capture.replica_reads = replica_reads;
    capture.run(input, reads);
}

struct ProjectWeakDeclarationsData {
    ProjectReadView model;
    WeakExternalModel weak;
};
namespace
{
ComparisonUnit exact_weak_unit(const ProjectReadView& model, std::string_view id, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    for (const auto& u : model.comparison_units()) {
        detail::task_checkpoint(control);
        if (u.id == id)
            return u;
    }
    const Module* module = nullptr;
    for (const auto& m : model.modules()) {
        detail::task_checkpoint(control);
        if (m.id == id) {
            module = &m;
            break;
        }
    }
    if (!module)
        throw ValidationError("Weak declaration unit is missing: " + std::string(id));
    const ComparisonUnit* selected = nullptr;
    for (const auto& u : model.comparison_units()) {
        detail::task_checkpoint(control);
        if (u.module_id != id)
            continue;
        if (selected)
            throw ValidationError("The module has several objects. Select one by ID");
        selected = &u;
    }
    return selected ? *selected : ComparisonUnit{module->id, module->id, module->name, module->object_path, {}, {}, {}};
}
WeakUnitKind weak_scope_kind(const ProjectReadView& model, const ComparisonUnit& unit)
{
    for (const auto& u : model.comparison_units())
        if (u.id == unit.id)
            return WeakUnitKind::Unit;
    return WeakUnitKind::Module;
}
} // namespace
ProjectWeakDeclarations ProjectWeakDeclarations::prepare(const ProjectReadView& public_model,
                                                         const NativeTaskControl* control)
{
    const auto model = public_model;
    detail::task_checkpoint(control);
    if (!model.structurally_validated())
        throw ValidationError("Reading weak records for this object requires a validated mapping");
    WeakExternalModel weak;
    if (model.required_features().contains("weak-externals"))
        weak = weak_externals(model, {}, control);
    return ProjectWeakDeclarations(
        std::make_shared<const ProjectWeakDeclarationsData>(ProjectWeakDeclarationsData{model, std::move(weak)}));
}
std::span<const WeakExternalDeclaration> ProjectWeakDeclarations::known() const noexcept
{
    return data_->weak.declarations;
}
std::size_t ProjectWeakDeclarations::recorded_count(std::string_view id, const NativeTaskControl* control) const
{
    const auto data = data_;
    const auto unit = exact_weak_unit(data->model, id, control);
    const auto kind = weak_scope_kind(data->model, unit);
    std::size_t count = 0;
    for (const auto& d : data->weak.declarations) {
        detail::task_checkpoint(control);
        count += d.unit_id == unit.id && d.unit_kind == kind;
    }
    return count;
}
WeakDeclaration ProjectWeakDeclarations::declaration(std::string_view id, const PeImage& image, const Listing& listing,
                                                     const NativeTaskControl* control) const
{
    const auto data = data_;
    detail::task_checkpoint(control);
    if (image.sha256() != data->model.image().sha256 || image.image_base() != data->model.image().image_base ||
        image.image_size() != data->model.image().image_size)
        throw ValidationError("Reading weak declarations requires the mapping's verified original image");
    const auto at = std::ranges::find(data->weak.declarations, id, &WeakExternalDeclaration::id);
    if (at == data->weak.declarations.end())
        throw ValidationError("Weak declaration is missing: " + std::string(id));
    const auto unit = exact_weak_unit(data->model, at->unit_id, control);
    detail::SwitchProofBudget local;
    auto& budget = detail::acquire_switch_proof_budget(local, control);
    detail::ScopedSwitchProofBudget scope(budget);
    Capture capture{data->model,
                    image,
                    listing,
                    unit,
                    nullptr,
                    nullptr,
                    budget.control,
                    0,
                    {},
                    {},
                    {},
                    {},
                    comparison_unit_owns_layout(data->model, unit)};
    auto checked = detail::capture_weak_context(data->model, image, {}, 128u * 1024 * 1024, budget.control);
    capture.compiler_bytes = checked.bytes;
    capture.initialize(checked.model, id);
    WeakDeclaration result;
    result.id = at->id;
    result.name = at->name;
    result.contract = capture.contract(*at);
    detail::task_checkpoint(control);
    return result;
}
std::vector<WeakDeclaration> ProjectWeakDeclarations::unit(std::string_view id, const PeImage& image,
                                                           const Listing& listing,
                                                           const NativeTaskControl* control, ProjectWeakReads* reads,
                                                           detail::FunctionStorageReads* storage) const
{
    const auto data = data_;
    detail::task_checkpoint(control);
    if (image.sha256() != data->model.image().sha256 || image.image_base() != data->model.image().image_base ||
        image.image_size() != data->model.image().image_size)
        throw ValidationError("Reading weak records for this object requires the mapping's verified original image");
    const auto unit = exact_weak_unit(data->model, id, control);
    detail::SwitchProofBudget local;
    auto& budget = detail::acquire_switch_proof_budget(local, control);
    detail::ScopedSwitchProofBudget scope(budget);
    Capture capture{data->model,
                    image,
                    listing,
                    unit,
                    nullptr,
                    nullptr,
                    budget.control,
                    0,
                    {},
                    {},
                    {},
                    {},
                    comparison_unit_owns_layout(data->model, unit)};
    detail::task_progress(budget.control, "capture-unit-weak-declarations", 0, 1);
    capture.storage_reads = storage;
    capture.load(reads);
    capture.initialize(capture.owned_decisions->model(), {}, reads ? &reads->checked_units : nullptr);
    std::vector<WeakDeclaration> result;
    result.reserve(capture.declarations.size());
    for (const auto& [key, d] : capture.declarations) {
        capture.charge();
        (void)key;
        WeakDeclaration record;
        record.id = d->id;
        record.name = d->name;
        record.contract = capture.contract(*d);
        result.push_back(std::move(record));
    }
    detail::task_progress(budget.control, "capture-unit-weak-declarations", 1, 1);
    return result;
}
std::vector<WeakDeclaration> checked_object_weak_declarations(const Object& public_object,
                                                              const NativeTaskControl* control)
{
    const auto object = public_object;
    auto records = object_weak_declarations(object, {}, control);
    std::map<std::size_t, std::optional<std::string>> checked;
    std::size_t next = 0, work = 0;
    const auto inspect = [&](std::size_t index) -> std::optional<std::string> {
        return real_literal_definition_problem(object, index, work, control);
    };
    for (const auto& symbol : object.symbols()) {
        detail::task_checkpoint(control);
        if (!symbol.weak)
            continue;
        if (next >= records.size() || records[next].raw_symbol_index != symbol.raw_index)
            throw ValidationError("The primary symbol slot is missing from the weak declaration records");
        if (parse_real_literal_name(symbol.name).status != RealNameStatus::Ordinary)
            records[next].diagnostics.emplace_back("Value-named weak primary requires value information from the link context");
        const auto index = symbol.weak->fallback;
        auto found = checked.find(index);
        if (found == checked.end())
            found = checked.emplace(index, inspect(index)).first;
        if (found->second)
            records[next].diagnostics.push_back(*found->second);
        ++next;
    }
    return records;
}

} // namespace diffzilla::diff
