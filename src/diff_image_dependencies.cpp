#include "diff_image_dependencies_builder.hpp"
#include "diffzilla/annotations.hpp"
#include "diff_project.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/weak.hpp"
#include "project_read_access.hpp"
#include "record_edits.hpp"
#include "json.hpp"
#include "diff_image_store.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "format_constants.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <atomic>
#include <mutex>
#include <set>
#include <ranges>
#include <tuple>
#include <unordered_map>
namespace diffzilla::diff
{
namespace
{
using Access = diffzilla::detail::ProjectReadAccess;
struct Limit {
};
struct Range {
    std::uint64_t begin = 0, end = 0;
};
bool overlaps(Range a, Range b) { return a.begin < b.end && b.begin < a.end; }
auto fields(const ProjectSymbol& v)
{
    const auto& [id, name, display, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module] = v;
    return std::tie(id, name, display, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module);
}
auto symbol_fields_except_size(const ProjectSymbol& v)
{
    const auto& [id, name, display, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module] = v;
    return std::tie(id, name, display, owner, rva, binding, kind, type, catalog, provenance, absolute, lead, module);
}
auto image_observation_fields(const ProjectSymbol& v)
{
    // Adding a symbol field must explicitly classify it here as well as in the
    // full change comparison. Only raw/display spellings are omitted.
    const auto& [id, name, display, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module] = v;
    return std::tie(id, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module);
}
auto fields(const ProjectReference& v)
{
    const auto& [id, owner, source, kind, target, addend, observed, state, provenance, file, line, absolute, alias] = v;
    return std::tie(id, owner, source, kind, target, addend, observed, state, provenance, file, line, absolute, alias);
}
auto fields(const Contribution& v)
{
    const auto& [id, module, section, rva, size, kind, alignment, comdat, provenance, common] = v;
    return std::tie(id, module, section, rva, size, kind, alignment, comdat, provenance, common);
}
auto fields(const ProjectImage& v)
{
    const auto& [id, name, sha, base, size] = v;
    return std::tie(id, name, sha, base, size);
}
template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id, std::size_t& work,
                                 const ProjectNameIndex* index = nullptr)
{
    const auto count = rows.has_id_index() || (name_indexed_by_id<T> && index) ? 1 : rows.size();
    if (count > 4000000 - work)
        throw Limit{};
    work += count;
    return find_by_id(index, rows, id);
}
// Features whose records live only in rows this proof already compares: symbol,
// reference and owner edits are typed below, and module/evidence tables must be
// identical. Proof-bearing evidence families still force full recomputation.
bool simple(const ProjectReadView& v, ImageRevisionCheck check)
{
    static constexpr std::string_view local[]{"library-modules", "grouped-section-names",
                                              "absolute-references", "generated-symbol-roles", symbol_lead_feature};
    return std::ranges::all_of(v.required_features(), [check](const auto& item) {
        if (item.first == toolchain_feature) return supported_toolchain_version(item.second);
        return item.second == 1 && (item.first == annotation_feature || std::ranges::find(local, std::string_view(item.first)) != std::end(local) ||
            (check == ImageRevisionCheck::ObjectResults &&
                (item.first == "replicated-definitions" || item.first == "weak-externals")));
    });
}
struct Strings {
    std::set<std::string, std::less<>> values;
    std::string packed;
    std::vector<std::uint32_t> offsets;

    void add(std::string_view value, std::size_t& bytes, std::size_t limit)
    {
        if (value.empty() || values.contains(value))
            return;
        if (value.size() > 1024 * 1024)
            throw Limit{};
        const auto cost = 256 + value.size() * 2;
        if (cost > limit - bytes)
            throw Limit{};
        bytes += cost;
        values.emplace(value);
    }
    void pack()
    {
        if (values.empty()) return;
        std::size_t length = 0;
        for (const auto& value : values) length += value.size();
        packed.reserve(length);
        offsets.reserve(values.size() + 1);
        for (const auto& value : values) {
            offsets.push_back(static_cast<std::uint32_t>(packed.size()));
            packed.append(value);
        }
        offsets.push_back(static_cast<std::uint32_t>(packed.size()));
        values.clear();
    }
    std::size_t size() const { return offsets.empty() ? values.size() : offsets.size() - 1; }
    std::string_view at(std::size_t index) const
    {
        return std::string_view(packed).substr(offsets[index], offsets[index + 1] - offsets[index]);
    }
    bool contains(std::string_view value) const
    {
        if (offsets.empty()) return values.contains(value);
        return std::ranges::binary_search(std::views::iota(std::size_t{0}, size()), value, {},
                                          [&](std::size_t index) { return at(index); });
    }
    template<class Predicate> bool any(Predicate predicate) const
    {
        if (offsets.empty()) return std::ranges::any_of(values, predicate);
        for (std::size_t i = 0; i < size(); ++i)
            if (predicate(at(i))) return true;
        return false;
    }
    template<class Visit> void each(Visit visit) const
    {
        any([&](std::string_view value) { visit(value); return false; });
    }
    std::size_t storage_bytes() const
    {
        auto bytes = packed.capacity() + offsets.capacity() * sizeof(std::uint32_t);
        for (const auto& value : values)
            bytes += sizeof(std::string) + 6 * sizeof(void*) + value.capacity() + 1;
        return bytes;
    }
};
bool intersect(const Strings& a, const Strings& b)
{
    if (a.size() > b.size()) return b.any([&](std::string_view value) { return a.contains(value); });
    return a.any([&](std::string_view value) { return b.contains(value); });
}
} // namespace
struct ImageRevisionChangeData {
    bool full = false, globals_unchanged = true;
    std::string reason;
    Strings symbols, owners, names, anonymous, geometry_owners, pair_keys, mask_keys;
    bool global_masks_changed = false, global_symbol_masks = false;
    std::vector<Range> ranges, geometry_ranges;
    std::vector<StableId> module_labels;
    std::size_t bytes = 4096, symbol_count = 0, reference_count = 0, owner_count = 0;
};
struct ImageInputDependencyData {
    bool known = false, named_index = false;
    std::string reason, decision_key;
    Strings symbols, owners, names, anonymous;
    std::vector<Range> ranges, geometry_ranges;
    std::vector<std::uint64_t> observations;
    std::size_t bytes = 4096;
};
namespace
{
template <class T, class Visit>
void changes(const ProjectRecords<T>& before, const ProjectRecords<T>& after, std::size_t limit, Visit visit,
             const NativeTaskControl* control)
{
    if (Access::same_retained_rows(before, after))
        return;
    std::size_t visited = 0;
    std::vector<std::pair<const T*, const T*>> changed;
    const auto pair = [&](std::size_t, const T& a, const T& b) {
        if ((++visited & 1023) == 0)
            detail::task_checkpoint(control);
        if (visited > 4000000)
            throw Limit{};
        if (fields(a) == fields(b))
            return;
        if (changed.size() >= limit)
            throw Limit{};
        changed.emplace_back(&a, &b);
    };
    if (before.size() == after.size()) {
        const auto* a = Access::indexed_storage(before);
        const auto* b = Access::indexed_storage(after);
        bool zipped = false;
        if (a && b)
            zipped = detail::RecordTableAccess::zip_changed(a->records(), b->records(), pair);
        if (!zipped) {
            // A shape mismatch can visit a prefix before refusing. Discard those
            // staged pairs, then stream both families without flattening them.
            changed.clear();
            auto old = before.begin(), now = after.begin();
            for (std::size_t n = 0; n < before.size(); ++n, ++old, ++now)
                pair(n, *old, *now);
        }
        for (const auto& item : changed)
            visit(item.first, item.second);
        return;
    }
    const auto edits = detail::row_edits(
        before, after,
        [&](const T& a, const T& b) {
            if ((++visited & 1023) == 0)
                detail::task_checkpoint(control);
            if (visited > 4000000)
                throw Limit{};
            return fields(a) == fields(b);
        },
        limit);
    if (!edits)
        throw Limit{};
    for (const auto at : edits->erased)
        visit(&before.at(at), static_cast<const T*>(nullptr));
    for (const auto at : edits->inserted)
        visit(static_cast<const T*>(nullptr), &after.at(at));
}
// A new native header field or record family must be classified by this proof.
// Aggregate decomposition keeps that requirement visible at compile time.
[[maybe_unused]] auto schema_guard(const detail::ProjectReadFields& v)
{
    const auto& [id, name, image, root, files, digest, schema, features, toolchain, configuration, mapping, sections,
                 modules, contributions, symbols, references, types, diagnostics, extra, groups, members, units,
                 emissions, choices] = v;
    return std::tie(id, name, image, root, files, digest, schema, features, toolchain, configuration, mapping, sections,
                    modules, contributions, symbols, references, types, diagnostics, extra, groups, members, units,
                    emissions, choices);
}
bool immutable(const ProjectReadView& v)
{
    return Access::same_retained_header(v, v) && Access::retained(v.sections()) && Access::retained(v.modules()) &&
           Access::retained(v.symbols()) && Access::retained(v.references()) && Access::retained(v.contributions()) &&
           Access::retained(v.types()) && Access::retained(v.diagnostics()) && Access::retained(v.extra_tables()) &&
           Access::retained(v.fold_groups()) && Access::retained(v.fold_members()) &&
           Access::retained(v.comparison_units()) && Access::retained(v.fold_emissions()) &&
           Access::retained(v.fold_choices());
}
bool comparison_tables_same(const ProjectReadView& a, const ProjectReadView& b)
{
    if (Access::same_retained_rows(a.extra_tables(), b.extra_tables())) return true;
    if (!a.required_features().contains(annotation_feature) && !b.required_features().contains(annotation_feature)) return false;
    const auto relevant = std::views::filter([](const CsvDocument& table) { return !annotation_table(table.path); });
    return std::ranges::equal(a.extra_tables() | relevant, b.extra_tables() | relevant,
        [](const CsvDocument& left, const CsvDocument& right) {
            return std::tie(left.path, left.header, left.rows) == std::tie(right.path, right.header, right.rows);
        });
}
bool other_families_same(const ProjectReadView& a, const ProjectReadView& b)
{
    return Access::same_retained_rows(a.sections(), b.sections()) &&
           Access::same_retained_rows(a.types(), b.types()) &&
           Access::same_retained_rows(a.diagnostics(), b.diagnostics()) &&
           comparison_tables_same(a, b) &&
           Access::same_retained_rows(a.fold_groups(), b.fold_groups()) &&
           Access::same_retained_rows(a.fold_members(), b.fold_members()) &&
           Access::same_retained_rows(a.comparison_units(), b.comparison_units()) &&
           Access::same_retained_rows(a.fold_emissions(), b.fold_emissions()) &&
           Access::same_retained_rows(a.fold_choices(), b.fold_choices());
}
auto module_comparison_fields(const Module& module)
{
    // Classify new module fields before allowing a rename to reuse scores.
    const auto& [id, name, object_path, file, origin] = module;
    return std::tie(id, object_path, file, origin);
}
bool label_features_supported(const ProjectReadView& view)
{
    return std::ranges::all_of(view.required_features(), [](const auto& feature) {
        const auto& [name, version] = feature;
        if (name == toolchain_feature) return supported_toolchain_version(version);
        // Weak declarations and their image comparison routes identify modules by ID.
        return version == 1 && (name == "library-modules" || name == "grouped-section-names" ||
            name == "absolute-references" || name == "generated-symbol-roles" || name == "ordinary-data-view" ||
            name == "replicated-definitions" || name == "weak-externals" || name == annotation_feature || name == symbol_lead_feature);
    });
}
void merge_ranges(std::vector<Range>& values)
{
    std::ranges::sort(values, {}, &Range::begin);
    std::size_t count = 0;
    for (const auto value : values) {
        if (count && value.begin <= values[count - 1].end)
            values[count - 1].end = std::max(values[count - 1].end, value.end);
        else
            values[count++] = value;
    }
    values.resize(count);
}
bool header_same(const ProjectReadView& a, const ProjectReadView& b)
{
    if (a.id() != b.id() || a.name() != b.name() || fields(a.image()) != fields(b.image()) || a.root() != b.root() ||
        a.toolchain() != b.toolchain()) return false;
    const bool origin_same = a.digest() == b.digest() && a.mapping_digest() == b.mapping_digest() && a.files() == b.files();
    if (!a.required_features().contains(annotation_feature) && !b.required_features().contains(annotation_feature))
        return origin_same && a.schema_version() == b.schema_version() && a.required_features() == b.required_features();
    const auto left = detail::comparison_features(a);
    const auto right = detail::comparison_features(b);
    return left == right && detail::comparison_schema(a, left) == detail::comparison_schema(b, right) &&
        (origin_same || detail::annotation_free_files_digest(a.files().view()) == detail::annotation_free_files_digest(b.files().view()));
}
bool unit_paths_same(const std::map<StableId, DiffUnitSettings>& a, const std::map<StableId, DiffUnitSettings>& b)
{
    const auto paths = [](const DiffUnitSettings& setting) {
        return std::tie(setting.object_path, setting.type_pdb_path, setting.source_path);
    };
    const auto covered = [&](const auto& first, const auto& second) {
        const DiffUnitSettings empty;
        return std::ranges::all_of(first, [&](const auto& row) {
            const auto found = second.find(row.first);
            return paths(row.second) == paths(found == second.end() ? empty : found->second);
        });
    };
    return covered(a, b) && covered(b, a);
}
template<class T, class Equal, class Visit>
void decision_changes(std::span<const T> before, std::span<const T> after, std::size_t limit,
                      Equal equal, Visit visit, const NativeTaskControl* control)
{
    // ID is unique across files, including local overrides. Preserve exact rows.
    std::map<std::string_view, const T*> old;
    for (const auto& row : before) {
        detail::task_checkpoint(control);
        old.emplace(row.id, &row);
    }
    std::size_t changed = 0;
    const auto record = [&](const T& row) {
        if (++changed > limit)
            throw Limit{};
        visit(row);
    };
    for (const auto& row : after) {
        detail::task_checkpoint(control);
        const auto found = old.find(row.id);
        if (found == old.end())
            record(row);
        else {
            if (!equal(*found->second, row)) {
                record(*found->second);
                record(row);
            }
            old.erase(found);
        }
    }
    for (const auto& [id, row] : old) {
        detail::task_checkpoint(control);
        record(*row);
    }
}
bool configuration_changes(const ProjectReadView& before, const ProjectReadView& after,
                           ImageRevisionChangeData& delta, std::size_t limit, std::size_t bytes,
                           const NativeTaskControl* control)
{
    const auto& a = before.diff_configuration();
    const auto& b = after.diff_configuration();
    delta.global_symbol_masks = std::ranges::any_of(a.masks(), [](const auto& mask) {
        return mask.unit.empty() && mask.location == DiffMaskLocation::Symbol;
    });
    if (a == b)
        return a.preferences() == b.preferences();
    if (a.preferences() != b.preferences() || a.mask_policy() != b.mask_policy() ||
        a.mask_rules() != b.mask_rules() || a.original() != b.original() || a.linked() != b.linked() ||
        a.source_root() != b.source_root() || a.rebuilt_root() != b.rebuilt_root() ||
        !std::ranges::equal(a.library_paths(), b.library_paths()) ||
        !std::ranges::equal(a.own(), b.own(), [](const DiffOwn& x, const DiffOwn& y) {
            return std::tie(x.id, x.object, x.symbol, x.note) == std::tie(y.id, y.object, y.symbol, y.note);
        }) ||
        !std::ranges::equal(a.ignored(), b.ignored(), [](const DiffIgnore& x, const DiffIgnore& y) {
            return std::tie(x.id, x.unit, x.target, x.note) == std::tie(y.id, y.unit, y.target, y.note);
        }))
        return false;
    const auto old = resolved_object_settings(a, before);
    const auto current = resolved_object_settings(b, after);
    if (!unit_paths_same(old->units, current->units) || !unit_paths_same(old->conflicting_units, current->conflicting_units))
        return false;
    decision_changes(a.pairs(), b.pairs(), limit, [](const DiffPair& x, const DiffPair& y) {
        return std::tie(x.unit, x.target, x.base_symbol) == std::tie(y.unit, y.target, y.base_symbol);
    }, [&](const DiffPair& row) {
        delta.pair_keys.add(row.unit, delta.bytes, bytes);
        delta.globals_unchanged = false;
    }, control);
    decision_changes(a.masks(), b.masks(), limit, std::equal_to<>{}, [&](const DiffMask& row) {
        delta.mask_keys.add(row.unit, delta.bytes, bytes);
        delta.global_masks_changed = delta.global_masks_changed || row.unit.empty();
        delta.globals_unchanged = false;
    }, control);
    return true;
}
void named(Strings& names, Strings& anonymous, std::string_view name, std::size_t& bytes, std::size_t limit,
           const NativeTaskControl* control)
{
    names.add(name, bytes, limit);
    if (auto key = anonymous_namespace_key(name, control))
        anonymous.add(*key, bytes, limit);
}
Range range(const ProjectReadView& model, const Contribution& owner)
{
    const auto start = std::uint64_t(model.image().image_base) + owner.rva.value;
    return {start, start + owner.size};
}
} // namespace
bool ImageRevisionChanges::full() const noexcept { return !data_ || data_->full; }
bool ImageRevisionChanges::global_observations_unchanged() const noexcept
{
    return data_ && !data_->full && data_->globals_unchanged;
}
std::string_view ImageRevisionChanges::reason() const noexcept
{
    return data_ ? std::string_view(data_->reason) : std::string_view("No changes recorded");
}
std::size_t ImageRevisionChanges::symbol_changes() const noexcept { return data_ ? data_->symbol_count : 0; }
std::size_t ImageRevisionChanges::reference_changes() const noexcept { return data_ ? data_->reference_count : 0; }
std::size_t ImageRevisionChanges::owner_changes() const noexcept { return data_ ? data_->owner_count : 0; }
std::span<const StableId> ImageRevisionChanges::module_label_changes() const noexcept
{
    return labels_only() ? std::span<const StableId>(data_->module_labels) : std::span<const StableId>{};
}
bool ImageRevisionChanges::labels_only() const noexcept { return data_ && !data_->full && !data_->module_labels.empty(); }
std::size_t ImageRevisionChanges::retained_bytes() const noexcept { return data_ ? data_->bytes : 0; }
ImageRevisionChanges image_revision_changes(const ProjectReadView& before, const ProjectReadView& after,
                                            std::size_t limit, const NativeTaskControl* control, ImageRevisionCheck check)
{
    ImageRevisionChanges out;
    out.before_ = before;
    out.after_ = after;
    detail::task_checkpoint(control);
    if (!limit || limit > 65536)
        throw ValidationError("Image revision change limit must be 1..65536");
    auto data = std::make_shared<ImageRevisionChangeData>();
    out.data_ = data;
    if (!before.structurally_validated() || !after.structurally_validated())
        throw ValidationError("Image changes require validated mapping capabilities");
    if (!immutable(before) || !immutable(after)) {
        data->full = true;
        data->reason = "The mapping source is unavailable or can change";
        return out;
    }
    if ((before.required_features().contains(annotation_feature) || after.required_features().contains(annotation_feature)) &&
        (!Access::same_retained_rows(before.extra_tables(), after.extra_tables()) || before.digest() != after.digest()) &&
        before.diff_configuration() == after.diff_configuration() &&
        image_annotation_free_revision_digest(before) == image_annotation_free_revision_digest(after))
        return out;
    if (!header_same(before, after) || !other_families_same(before, after)) {
        data->full = true;
        data->reason = "Header or unsupported mapping family changed";
        return out;
    }
    if (Access::same_source(before, after))
        return out;
    const bool mapping_rows_same = Access::same_retained_rows(before.symbols(), after.symbols()) &&
                                   Access::same_retained_rows(before.references(), after.references()) &&
                                   Access::same_retained_rows(before.contributions(), after.contributions());
    if (!Access::same_retained_rows(before.modules(), after.modules())) {
        const auto& old_modules = before.modules();
        const auto& new_modules = after.modules();
        if (old_modules.size() == new_modules.size()) {
            for (std::size_t n = 0; n < old_modules.size(); ++n) {
                detail::task_checkpoint(control);
                const auto& a = old_modules[n];
                const auto& b = new_modules[n];
                if (module_comparison_fields(a) != module_comparison_fields(b)) {
                    data->full = true;
                    break;
                }
                if (a.name != b.name) {
                    if (data->module_labels.size() == limit || a.id.size() + sizeof(StableId) > 8 * 1024 * 1024 - data->bytes) {
                        data->full = true;
                        break;
                    }
                    data->bytes += sizeof(StableId) + a.id.size();
                    data->module_labels.push_back(a.id);
                }
            }
        } else data->full = true;
        if (data->full || (!data->module_labels.empty() && (!mapping_rows_same || !label_features_supported(after) ||
            before.diff_configuration() != after.diff_configuration()))) {
            data->full = true;
            data->reason = "Module rows changed";
            return out;
        }
        if (out.labels_only()) {
            data->globals_unchanged = false;
            return out;
        }
    }
    if (!mapping_rows_same && (!simple(before, check) || !simple(after, check))) {
        data->full = true;
        data->reason = "Changes to mappings with verification records need a full recheck";
        return out;
    }
    const bool check_weak_extents = check == ImageRevisionCheck::ObjectResults && !mapping_rows_same &&
                                    before.required_features().contains("weak-externals");
    std::set<std::string, std::less<>> weak_fallbacks;
    if (check_weak_extents) {
        // Weak admission reads the full name inventory and folds. With only
        // physical size edits, its remaining size reads are literal fallbacks.
        if (!Access::same_retained_rows(before.references(), after.references()) ||
            !Access::same_retained_rows(before.contributions(), after.contributions()) ||
            !before.fold_groups().empty()) {
            data->full = true;
            data->reason = "Weak projection dependencies changed";
            return out;
        }
        try {
            for (const auto& declaration : weak_externals(before, {}, control).declarations)
                weak_fallbacks.insert(declaration.fallback_id);
        } catch (const ValidationError&) {
            data->full = true;
            data->reason = "Weak projection dependencies could not be checked";
            return out;
        }
    }
    bool weak_extents_unchanged = true;
    constexpr std::size_t byte_limit = 8 * 1024 * 1024;
    std::size_t lookup_work = 0;
    const auto symbol = [&](const ProjectReadView& view, const ProjectSymbol* value) {
        if (!value)
            return;
        data->symbols.add(value->id, data->bytes, byte_limit);
        data->owners.add(value->contribution_id, data->bytes, byte_limit);
        named(data->names, data->anonymous, value->name, data->bytes, byte_limit, control);
        if (value->rva) {
            const auto start = std::uint64_t(view.image().image_base) + value->extent_start().value;
            std::uint64_t end = start + 1;
            if (value->size)
                end = start + value->lead + std::max<std::uint64_t>(1, *value->size);
            else if (!value->contribution_id.empty()) {
                if (const auto* owner = find(view.contributions(), value->contribution_id, lookup_work))
                    end = std::max(end, range(view, *owner).end);
            }
            if (data->ranges.size() >= 2 * limit || 2 * sizeof(Range) > byte_limit - data->bytes)
                throw Limit{};
            data->bytes += 2 * sizeof(Range);
            data->ranges.push_back({start, end});
        }
    };
    try {
        if (!configuration_changes(before, after, *data, limit, byte_limit, control)) {
            data->full = true;
            data->reason = "Comparison policy or input settings changed";
            return out;
        }
        changes(
            before.symbols(), after.symbols(), limit,
            [&](const auto* a, const auto* b) {
                if (++data->symbol_count > limit)
                    throw Limit{};
                if (check_weak_extents &&
                    (!a || !b || symbol_fields_except_size(*a) != symbol_fields_except_size(*b) ||
                     weak_fallbacks.contains(a->id)))
                    weak_extents_unchanged = false;
                if ((a ? a->lead : 0) != (b ? b->lead : 0)) {
                    data->full = true;
                    data->reason = "A symbol lead changed";
                }
                // Unlocated data has no image geometry, Locate candidate or
                // not-built entry. A name can still affect a normalized input;
                // complete reuse must separately advance every input read set.
                const bool metadata_only = a && b && a->contribution_id.empty() && !a->rva && !a->absolute_value &&
                                           a->kind == SymbolKind::Data &&
                                           image_observation_fields(*a) == image_observation_fields(*b);
                data->globals_unchanged = data->globals_unchanged && metadata_only;
                symbol(before, a);
                symbol(after, b);
            },
            control);
        changes(
            before.references(), after.references(), limit,
            [&](const auto* a, const auto* b) {
                data->globals_unchanged = false;
                if (++data->reference_count > limit)
                    throw Limit{};
                for (const auto& item : {std::pair{&before, a}, std::pair{&after, b}})
                    if (item.second) {
                        data->owners.add(item.second->contribution_id, data->bytes, byte_limit);
                        if (2 * sizeof(Range) > byte_limit - data->bytes)
                            throw Limit{};
                        data->bytes += 2 * sizeof(Range);
                        const auto start = std::uint64_t(item.first->image().image_base) + item.second->source.value;
                        // Native mapping fields are four bytes, including a
                        // rejected field that currently stays numeric.
                        data->ranges.push_back({start, start + 4});
                    }
            },
            control);
        changes(
            before.contributions(), after.contributions(), limit,
            [&](const auto* a, const auto* b) {
                data->globals_unchanged = false;
                if (++data->owner_count > limit)
                    throw Limit{};
                for (const auto& item : {std::pair{&before, a}, std::pair{&after, b}})
                    if (item.second) {
                        data->owners.add(item.second->id, data->bytes, byte_limit);
                        data->geometry_owners.add(item.second->id, data->bytes, byte_limit);
                        if (4 * sizeof(Range) > byte_limit - data->bytes)
                            throw Limit{};
                        data->bytes += 4 * sizeof(Range);
                        const auto changed = range(*item.first, *item.second);
                        data->ranges.push_back(changed);
                        data->geometry_ranges.push_back(changed);
                    }
                // Moving an owner changes local pairing of all its symbols. Retain
                // their query spellings, not just the definitions already paired.
                for (const auto& item : {std::pair{&before, a}, std::pair{&after, b}})
                    if (item.second)
                        for (const auto& s : item.first->symbols()) {
                            if ((++lookup_work & 1023) == 0)
                                detail::task_checkpoint(control);
                            if (lookup_work > 4000000)
                                throw Limit{};
                            if (s.contribution_id == item.second->id)
                                named(data->names, data->anonymous, s.name, data->bytes, byte_limit, control);
                        }
            },
            control);
    } catch (const Limit&) {
        data = std::make_shared<ImageRevisionChangeData>();
        out.data_ = data;
        data->full = true;
        data->reason = "Checking mapping changes exceeded the work or memory limit";
    }
    if (!weak_extents_unchanged) {
        data->full = true;
        data->reason = "Weak projection dependencies changed";
    }
    merge_ranges(data->ranges);
    merge_ranges(data->geometry_ranges);
    detail::task_progress(control, "image-revision-changes-ready", 1, 1);
    return out;
}
bool ImageInputDependencies::known() const noexcept { return data_ && data_->known; }
std::string_view ImageInputDependencies::reason() const noexcept
{
    return data_ ? std::string_view(data_->reason) : std::string_view("No dependencies recorded");
}
std::size_t ImageInputDependencies::retained_bytes() const noexcept { return data_ ? data_->bytes : 0; }
std::string ImageInputDependencies::serialize() const
{
    using Json = nlohmann::json;
    Json out{{"version", 2}, {"known", known()}, {"reason", reason()}, {"input_index", input_index_}};
    if (!data_) return out.dump();
    out["mapping_digest"] = source_.mapping_digest();
    for (const auto& [key, values] : {std::pair{"symbols", &data_->symbols}, std::pair{"owners", &data_->owners},
                                     std::pair{"names_hex", &data_->names}, std::pair{"anonymous_hex", &data_->anonymous}}) {
        auto& list = out[key] = Json::array();
        values->each([&](std::string_view value) {
            if (std::string_view(key).ends_with("_hex")) list.push_back(image_store_encode_bytes(value));
            else list.push_back(value);
        });
    }
    out["named_index"] = data_->named_index;
    out["decision_key"] = data_->decision_key;
    out["ranges"] = Json::array(); out["geometry_ranges"] = Json::array();
    for (const auto& range : data_->ranges) out["ranges"].push_back({range.begin, range.end});
    for (const auto& range : data_->geometry_ranges) out["geometry_ranges"].push_back({range.begin, range.end});
    out["observations"] = data_->observations;
    if (definition_index_) out["definition_index"] = *definition_index_;
    return out.dump();
}
ImageInputDependencies ImageInputDependencies::restore(std::string_view bytes, const ProjectReadView& source)
{
    using Json = nlohmann::json;
    const auto value = Json::parse(bytes);
    ImageInputDependencies proof;
    if (value.at("version") != 2 || value.at("known") != true || value.contains("definition_index"))
        return proof;
    auto data = std::make_shared<ImageInputDependencyData>();
    constexpr std::size_t limit = 32 * 1024 * 1024;
    try {
        for (const auto& [key, values] : {std::pair{"symbols", &data->symbols}, std::pair{"owners", &data->owners},
                                        std::pair{"names_hex", &data->names}, std::pair{"anonymous_hex", &data->anonymous}}) {
            for (const auto& item : value.at(key)) {
                const auto& text = item.get_ref<const std::string&>();
                values->add(std::string_view(key).ends_with("_hex") ? image_store_decode_bytes(text) : text,
                            data->bytes, limit);
            }
            values->pack();
        }
    } catch (const Limit&) { return {}; }
    for (const auto& [key, ranges] : {std::pair{"ranges", &data->ranges}, std::pair{"geometry_ranges", &data->geometry_ranges}}) {
        for (const auto& row : value.at(key)) ranges->push_back({row.at(0).get<std::uint64_t>(), row.at(1).get<std::uint64_t>()});
        merge_ranges(*ranges);
        data->bytes += ranges->capacity() * sizeof(Range);
    }
    data->observations = value.at("observations").get<std::vector<std::uint64_t>>();
    std::ranges::sort(data->observations);
    data->named_index = value.at("named_index").get<bool>();
    data->decision_key = value.at("decision_key").get<std::string>();
    data->bytes += data->observations.capacity() * sizeof(std::uint64_t) + data->decision_key.capacity();
    if (data->bytes > limit) return {};
    data->known = true;
    proof.source_ = source;
    proof.input_index_ = value.at("input_index").get<std::size_t>();
    proof.data_ = std::move(data);
    return proof;
}

struct ImageObjectMappingSizes::Data {
    ProjectReadView source;
    struct Extent { Range range; std::uint64_t farthest; const ProjectSymbol* symbol; };
    using Family = std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>>;
    Family owners, names;
    std::unordered_map<std::string, std::vector<const ProjectSymbol*>> anonymous;
    std::unordered_map<std::string_view, const ProjectSymbol*> symbols;
    std::vector<Extent> extents;
    std::string all;
    // Digests already computed for a proof of this revision. Both are immutable, so the digest is the same while the
    // proof is alive; a proof freed and replaced at the same address no longer locks and is computed again.
    mutable std::mutex mutex;
    mutable std::unordered_map<const void*, std::pair<std::weak_ptr<const ImageInputDependencyData>, std::string>> digests;
};
static std::atomic<std::uint64_t> mapping_size_passes{0};
std::uint64_t image_object_mapping_size_passes() noexcept { return mapping_size_passes.load(); }
namespace {
void hash_size(detail::Sha256& digest, const ProjectSymbol& symbol)
{
    digest.update(std::to_string(symbol.id.size()) + ":" + symbol.id);
    digest.update(symbol.size ? std::to_string(*symbol.size) + ":" : "-:");
    digest.update(std::to_string(symbol.lead) + ":");
}
}
ImageObjectMappingSizes::ImageObjectMappingSizes(const ProjectReadView& model, const NativeTaskControl* control)
{
    // The index of the last revision is shared while some store still uses it. Its source owns a reference to the records,
    // so equal record addresses are the same records.
    static std::mutex last_mutex;
    static std::weak_ptr<const Data> last;
    const bool reusable = detail::ProjectReadAccess::weak_source(model).valid;
    if (reusable) {
        const std::lock_guard lock(last_mutex);
        if (auto data = last.lock(); data && Access::same_source(data->source, model)) {
            data_ = std::move(data);
            return;
        }
    }
    auto data = std::make_shared<Data>();
    data->source = model;
    const auto owners = model.contributions();
    const auto index = model.fixed_name_index();
    detail::Sha256 all;
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        hash_size(all, symbol);
        data->symbols.emplace(symbol.id, &symbol);
        data->owners[symbol.contribution_id].push_back(&symbol);
        data->names[symbol.name].push_back(&symbol);
        if (const auto key = anonymous_namespace_key(symbol.name, control))
            data->anonymous[*key].push_back(&symbol);
        if (!symbol.rva) continue;
        const auto start = std::uint64_t(model.image().image_base) + symbol.extent_start().value;
        auto end = std::uint64_t(model.image().image_base) + symbol.rva->value
            + std::max<std::uint64_t>(1, symbol.size.value_or(0));
        if (!symbol.size && !symbol.contribution_id.empty())
            if (const auto* owner = find_by_id(index.get(), owners, symbol.contribution_id))
                end = std::max(end, range(model, *owner).end);
        data->extents.push_back({{start, end}, 0, &symbol});
    }
    std::ranges::sort(data->extents, {}, [](const auto& extent) { return std::pair{extent.range.begin, std::string_view(extent.symbol->id)}; });
    std::uint64_t farthest = 0;
    for (auto& extent : data->extents) extent.farthest = farthest = std::max(farthest, extent.range.end);
    data->all = all.finish();
    data_ = std::move(data);
    if (reusable) {
        const std::lock_guard lock(last_mutex);
        last = data_;
    }
}
std::string ImageObjectMappingSizes::digest(const ImageInputDependencies& proof, const NativeTaskControl* control) const
{
    if (!proof.known() || !Access::same_source(proof.source_, data_->source))
        return {};
    const auto& reads = *proof.data_;
    if (reads.named_index) return data_->all;
    {
        const std::lock_guard lock(data_->mutex);
        if (const auto at = data_->digests.find(proof.data_.get());
            at != data_->digests.end() && at->second.first.lock() == proof.data_)
            return at->second.second;
    }
    ++mapping_size_passes;
    detail::Sha256 hash;
    const auto family = [&](const Strings& keys, const auto& entries) {
        keys.each([&](std::string_view key) {
            detail::task_checkpoint(control);
            if (const auto at = entries.find(std::string(key)); at != entries.end())
                for (const auto* symbol : at->second) hash_size(hash, *symbol);
        });
    };
    reads.symbols.each([&](std::string_view id) {
        if (const auto at = data_->symbols.find(id); at != data_->symbols.end()) hash_size(hash, *at->second);
    });
    family(reads.owners, data_->owners);
    family(reads.names, data_->names);
    family(reads.anonymous, data_->anonymous);
    const auto touch = [&](Range read) {
        auto at = std::ranges::upper_bound(data_->extents, read.begin, {}, &Data::Extent::farthest);
        for (; at != data_->extents.end() && at->range.begin < read.end; ++at)
            if (overlaps(at->range, read)) hash_size(hash, *at->symbol);
    };
    for (const auto& read : reads.ranges) touch(read);
    for (const auto point : reads.observations) touch({point, point + 1});
    auto result = hash.finish();
    const std::lock_guard lock(data_->mutex);
    if (data_->digests.size() >= 1024)
        std::erase_if(data_->digests, [](const auto& entry) { return entry.second.first.expired(); });
    data_->digests.insert_or_assign(proof.data_.get(), std::pair{std::weak_ptr(proof.data_), result});
    return result;
}

std::optional<ImageInputDependencies> ImageInputDependencies::advance(const ImageRevisionChanges& changes,
                                                                      const NativeTaskControl* control) const
{
    const auto data = data_;
    const auto source = source_;
    const auto delta = changes.data_;
    const auto before = changes.before_;
    const auto after = changes.after_;
    detail::task_checkpoint(control);
    if (!data || !data->known || !delta || delta->full || changes.labels_only() || !Access::same_source(source, before))
        return {};
    // The no-module scanner reads named starts and the binder's predecessor
    // index. A symbol edit can insert a new boundary or shadow a binding, even
    // outside the row. Conservatively rebuild these rows after any symbol edit.
    if (data->named_index && delta->symbol_count) return {};
    if (delta->pair_keys.contains(data->decision_key) ||
        (!definition_index_ && (delta->global_masks_changed || delta->mask_keys.contains(data->decision_key) ||
            (delta->global_symbol_masks && (delta->symbol_count || delta->owner_count)))))
        return {};
    if (intersect(data->symbols, delta->symbols) ||
        intersect(data->owners, definition_index_ ? delta->geometry_owners : delta->owners) ||
        intersect(data->names, delta->names) || intersect(data->anonymous, delta->anonymous))
        return {};
    std::size_t read = 0;
    for (const auto& changed : delta->ranges) {
        detail::task_checkpoint(control);
        while (read < data->ranges.size() && data->ranges[read].end <= changed.begin)
            ++read;
        if (read < data->ranges.size() && overlaps(data->ranges[read], changed))
            return {};
        const auto point = std::ranges::lower_bound(data->observations, changed.begin);
        if (point != data->observations.end() && *point < changed.end)
            return {};
    }
    // Definition ownership diagnostics inspect the whole contribution for
    // competing storage, even when its executable extent is narrower.
    read = 0;
    for (const auto& changed : delta->geometry_ranges) {
        detail::task_checkpoint(control);
        while (read < data->geometry_ranges.size() && data->geometry_ranges[read].end <= changed.begin)
            ++read;
        if (read < data->geometry_ranges.size() && overlaps(data->geometry_ranges[read], changed))
            return {};
    }
    ImageInputDependencies result;
    result.source_ = after;
    result.data_ = data;
    result.input_index_ = input_index_;
    result.definition_index_ = definition_index_;
    detail::task_progress(control, "image-input-dependencies-advanced", 1, 1);
    return result;
}
ImageInputDependencies ImageDependencyBuilder::capture(const ProjectReadView& public_model, const PeImage& public_image,
                                                       const Object& public_object,
                                                       const ImageDetailCollection& public_details, std::size_t paired,
                                                       std::size_t rows, std::size_t input_index, std::string_view unit,
                                                       std::size_t limit, const NativeTaskControl* control,
                                                       std::string_view object_key, const ImageDecisionIndex* decisions)
{
    // Once per input: the inputs are owned before anything is read, so a caller's callback cannot change them.
    const auto model = public_model;
    const auto image = public_image;
    const auto object = public_object;
    const auto details = public_details;
    return capture_impl(model, image, object, details, paired, rows, input_index, {}, unit, limit, control, object_key,
                        decisions);
}
ImageInputDependencies ImageDependencyBuilder::capture_definition(const ProjectReadView& model, const PeImage& image,
                                                                  const Object& object, std::size_t index,
                                                                  const ImageDetailCollection& details,
                                                                  std::string_view unit, std::size_t limit,
                                                                  const NativeTaskControl* control,
                                                                  const ImageDecisionIndex* decisions,
                                                                  std::string_view object_key)
{
    // Once per definition, so the image and object are borrowed: a copy of both for each definition costs more than
    // the comparison. The producer owns them for the whole run and its callbacks leave them alone.
    return capture_impl(model, image, object, details, 1, 1, 0, index, unit, limit, control, object_key, decisions);
}
ImageInputDependencies
ImageDependencyBuilder::capture_impl(const ProjectReadView& model, const PeImage& image, const Object& object,
                                     const ImageDetailCollection& details,
                                     std::size_t paired, std::size_t rows, std::size_t input_index,
                                     std::optional<std::size_t> definition_index, std::string_view unit,
                                     std::size_t limit, const NativeTaskControl* control,
                                     std::string_view object_key, const ImageDecisionIndex* decisions)
{
    Input proof(model, image, object, input_index, unit, limit, control, object_key, decisions, definition_index);
    if (paired != details.size() || paired > rows || rows > 200000 ||
        (definition_index && (!details.find(0) || details.find(0)->base().name != object.symbols()[*definition_index].name)))
        return proof.finish(1, 0);
    for (std::size_t n = 0; n < rows && n <= 200000; ++n) {
        if ((n & 1023) == 0) detail::task_checkpoint(control);
        if (const auto capture = details.find(n)) proof.add(capture->target(), capture->base());
    }
    return proof.finish(paired, rows);
}

ImageDependencyBuilder::Input::Input(const ProjectReadView& model, const PeImage& image, const Object& object,
                                     std::size_t input_index, std::string_view unit, std::size_t limit,
                                     const NativeTaskControl* control, std::string_view object_key,
                                     const ImageDecisionIndex* decisions, std::optional<std::size_t> definition_index)
    : model_(model), control_(control), limit_(limit), data_(std::make_shared<ImageInputDependencyData>())
{
    if (decisions && !Access::same_source(decisions->source_, model))
        throw ValidationError("Image dependency decision index belongs to another mapping revision");
    out_.source_ = model;
    out_.input_index_ = input_index;
    out_.definition_index_ = definition_index;
    out_.data_ = data_;
    detail::task_checkpoint(control);
    if (limit < 4096 || limit > 32 * 1024 * 1024)
        throw ValidationError("Image dependency limit must be 4096..33554432 bytes");
    if (!model.structurally_validated() || image.sha256() != model.image().sha256 ||
        image.image_base() != model.image().image_base || image.image_size() != model.image().image_size)
        throw ValidationError("Image dependencies require the mapping's verified image");
    if (!immutable(model)) {
        refuse("The mapping source is unavailable or can change");
        return;
    }
    index_ = model.fixed_name_index();
    if (!index_) {
        refuse("The mapping source is unavailable or can change");
        return;
    }
    if (definition_index && *definition_index >= object.symbols().size())
        throw ValidationError("Image definition dependency index is outside the object");
    try {
        const auto key = unit.empty() ? object_key : unit;
        if (key.size() > limit_ - data_->bytes || object.symbols().size() > 1000000)
            throw Limit{};
        data_->bytes += key.size();
        data_->decision_key = key;
        if (definition_index)
            query(object.symbols()[*definition_index].name);
        else
            for (const auto& symbol : object.symbols()) {
                detail::task_checkpoint(control);
                query(symbol.name);
            }
        const auto local_decisions = decisions ? std::optional<ImageDecisionIndex>{}
                                              : std::optional<ImageDecisionIndex>{std::in_place, model, control};
        const auto& indexed = decisions ? *decisions : *local_decisions;
        const auto pairs = indexed.pairs(unit, definition_index ? std::optional<std::string_view>(object.symbols()[*definition_index].name) : std::nullopt);
        for (const auto* pair : pairs) {
            add_object_decision_work(1);
            identity(pair->target);
        }
        if (!definition_index && !unit.empty())
            for (const auto* mask : indexed.masks(unit)) {
                detail::task_checkpoint(control);
                add_object_decision_work(1);
                identity(mask->symbol);
            }
        // Object-keyed targets also depend on the exact target/anchor name's ownership.
        if (!object_key.empty()) {
            const auto kept = [&](std::string_view id) {
                identity(id);
                if (const auto* symbol = find(model.symbols(), id, work_, index_.get())) query(symbol->name);
            };
            for (const auto* pair : indexed.pairs(object_key)) {
                add_object_decision_work(1);
                kept(pair->target);
            }
            for (const auto* mask : indexed.masks(object_key)) {
                add_object_decision_work(1);
                if (!mask->symbol.empty()) kept(mask->symbol);
            }
        }
    } catch (const Limit&) {
        refuse("Checking input dependencies exceeded the work or memory limit");
    }
}

void ImageDependencyBuilder::Input::refuse(std::string_view reason)
{
    auto problem = std::make_shared<ImageInputDependencyData>();
    problem->reason = reason;
    out_.data_ = std::move(problem);
    data_.reset();
}

void ImageDependencyBuilder::Input::query(std::string_view spelling)
{
    named(data_->names, data_->anonymous, spelling, data_->bytes, limit_, control_);
    if (constexpr std::string_view anchor = stored_format::anchor_prefix; spelling.starts_with(anchor))
        owner(spelling.substr(anchor.size()));
    // Pairing and reference addresses also try each symbol this spelling is an observed alias of, and the module that
    // owns the symbol decides. The result shows nothing of one that was refused, so it is recorded here.
    if (!restricted_alias(spelling))
        for (const auto& [unused, row] : rows_named(index_->aliases, spelling)) identity((*row)[1]);
}

void ImageDependencyBuilder::Input::owner(std::string_view id)
{
    if (id.empty() || data_->owners.contains(id)) return;
    data_->owners.add(id, data_->bytes, limit_);
    if (const auto* c = find(model_.contributions(), id, work_, index_.get())) {
        if (2 * sizeof(Range) > limit_ - data_->bytes) throw Limit{};
        data_->bytes += 2 * sizeof(Range);
        auto& ranges = out_.definition_index_ ? data_->geometry_ranges : data_->ranges;
        ranges.push_back(range(model_, *c));
    }
}

void ImageDependencyBuilder::Input::identity(std::string_view id)
{
    if (id.empty() || data_->symbols.contains(id)) return;
    data_->symbols.add(id, data_->bytes, limit_);
    if (const auto* symbol = find(model_.symbols(), id, work_, index_.get())) owner(symbol->contribution_id);
    // IDs may refer to either a symbol or an implicit anchor.
    owner(id);
}

void ImageDependencyBuilder::Input::add(const SymbolInput& target, const SymbolInput& base)
{
    if (!data_) return;
    ++paired_;
    try {
        identity(target.native_symbol);
        owner(target.native_owner);
        if (target.native_owner.empty()) data_->named_index = true;
        if (out_.definition_index_ || target.native_owner.empty()) {
            if (!target.size) {
                refuse("Original symbol has no bytes to track for changes");
                return;
            }
            if (target.size > UINT64_MAX - target.address) throw Limit{};
            Range read{target.address, target.address + target.size};
            if (target.extent_source != ExtentSource::Mapping)
                if (const auto* c = find(model_.contributions(), target.native_owner, work_, index_.get()))
                    read = range(model_, *c); // Includes a moving inferred end boundary.
            if (2 * sizeof(Range) > limit_ - data_->bytes)
                throw Limit{};
            data_->bytes += 2 * sizeof(Range);
            data_->ranges.push_back(read);
        }
        for (const auto& ref : target.references) {
            if (ref.state != ReferenceState::Observed || !ref.target_address || *ref.target_address > UINT32_MAX)
                continue;
            const auto anchor = *ref.target_address;
            if (ref.addend < -static_cast<std::int64_t>(anchor)
                || ref.addend > std::int64_t(UINT32_MAX) - static_cast<std::int64_t>(anchor)) continue;
            const auto destination = static_cast<std::uint64_t>(static_cast<std::int64_t>(anchor) + ref.addend);
            // An intervening definition can change the binding of the observation.
            if (2 * sizeof(Range) > limit_ - data_->bytes) throw Limit{};
            data_->bytes += 2 * sizeof(Range);
            data_->ranges.push_back({std::min(anchor, destination), std::max(anchor, destination) + 1});
        }
        for (const auto* input : {&target, &base})
            for (const auto& ref : input->references) {
                query(ref.target_name);
                identity(ref.native_target);
                if (ref.weak_target)
                    query(ref.weak_target->fallback_name);
                // Renaming a library alias's default changes what the alias resolves to.
                if (!ref.link_alias_default.empty())
                    query(ref.link_alias_default);
                if (!ref.recorded_alias.empty())
                    query(ref.recorded_alias);
                // Original literal diagnostics query every source field
                // touching the value, including fields away from its first byte.
                if (input == &target && ref.state != ReferenceState::Rejected && ref.target_value_hash &&
                    ref.target_address) {
                    const auto literal = parse_real_literal_name(ref.target_name);
                    if (literal.status == RealNameStatus::Value) {
                        if (literal.width > UINT64_MAX - *ref.target_address ||
                            2 * sizeof(Range) > limit_ - data_->bytes)
                            throw Limit{};
                        data_->bytes += 2 * sizeof(Range);
                        data_->ranges.push_back({*ref.target_address, *ref.target_address + literal.width});
                    }
                }
            }
        for (const auto& ref : base.references) {
            if (ref.width != 4 || (ref.type != 6 && ref.type != 20) || ref.offset > target.bytes.size() ||
                4 > target.bytes.size() - ref.offset)
                continue;
            std::uint32_t raw = 0;
            for (unsigned k = 0; k < 4; ++k)
                raw |= std::uint32_t(std::to_integer<unsigned>(target.bytes[ref.offset + k])) << (8 * k);
            const auto address =
                ref.type == 6 ? raw : static_cast<std::uint32_t>(target.address + ref.offset + 4 + raw);
            if (2 * sizeof(std::uint64_t) > limit_ - data_->bytes)
                throw Limit{};
            data_->bytes += 2 * sizeof(std::uint64_t);
            data_->observations.push_back(address);
        }
    } catch (const Limit&) {
        refuse("Checking input dependencies exceeded the work or memory limit");
    }
}

void ImageDependencyBuilder::Input::add_data_fields(std::span<const detail::DataFieldEvidence> fields,
                                                    const PeImage& image)
{
    if (!data_) return;
    try {
        for (const auto& field : fields) {
            if (field.agrees || !field.original_is_address) continue;
            if (field.original_target_id.empty()) {
                data_->named_index = true;
                continue;
            }
            identity(field.original_target_id);
            const auto address = std::uint64_t(field.original_value);
            const auto start = std::int64_t(address) - field.original_addend;
            if (start < image.image_base() || start >= std::int64_t(image.image_base()) + image.image_size() ||
                2 * sizeof(Range) > limit_ - data_->bytes)
                throw Limit{};
            data_->bytes += 2 * sizeof(Range);
            data_->ranges.push_back({std::min(address, std::uint64_t(start)), std::max(address, std::uint64_t(start)) + 1});
        }
    } catch (const Limit&) {
        refuse("Checking input dependencies exceeded the work or memory limit");
    }
}

std::size_t ImageDependencyBuilder::object_proof_bytes(const ImageInputDependencies& proof)
{
    const auto& data = *proof.data_;
    auto bytes = sizeof(data) + data.decision_key.capacity() + data.reason.capacity() +
        (data.ranges.capacity() + data.geometry_ranges.capacity()) * sizeof(Range) +
        data.observations.capacity() * sizeof(std::uint64_t);
    for (const auto* strings : {&data.symbols, &data.owners, &data.names, &data.anonymous})
        bytes += strings->storage_bytes();
    return bytes;
}

ImageInputDependencies ImageDependencyBuilder::Input::finish(std::size_t paired, std::size_t rows, bool pack)
{
    if (data_ && (paired != paired_ || paired > rows || rows > 200000))
        refuse("Some paired comparison details are missing");
    if (data_) {
        merge_ranges(data_->ranges);
        merge_ranges(data_->geometry_ranges);
        std::ranges::sort(data_->observations);
        data_->observations.erase(std::unique(data_->observations.begin(), data_->observations.end()),
                                  data_->observations.end());
        if (pack)
            for (auto* values : {&data_->symbols, &data_->owners, &data_->names, &data_->anonymous})
                values->pack();
        data_->known = true;
    }
    detail::task_progress(control_, "image-input-dependencies-ready", 1, 1);
    return std::move(out_);
}

} // namespace diffzilla::diff
