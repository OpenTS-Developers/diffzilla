#include "project_read_backing.hpp"
#include "project_read_access.hpp"
#include "diffzilla/task.hpp"
#include <set>
#include <type_traits>
#include <tuple>
namespace diffzilla::detail
{
namespace
{
// A new model field must be classified before this storage charge compiles.
[[maybe_unused]] auto schema(const ProjectImage& value)
{
    const auto& [f0, f1, f2, f3, f4] = value;
    return std::tie(f0, f1, f2, f3, f4);
}
[[maybe_unused]] auto schema(const LogicalSection& value)
{
    const auto& [f0, f1, f2, f3] = value;
    return std::tie(f0, f1, f2, f3);
}
[[maybe_unused]] auto schema(const Module& value)
{
    const auto& [f0, f1, f2, f3, f4] = value;
    return std::tie(f0, f1, f2, f3, f4);
}
[[maybe_unused]] auto schema(const Contribution& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7, f8, f9);
}
[[maybe_unused]] auto schema(const ProjectSymbol& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13);
}
[[maybe_unused]] auto schema(const ProjectReference& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12);
}
[[maybe_unused]] auto schema(const OpaqueType& value)
{
    const auto& [f0, f1, f2, f3, f4] = value;
    return std::tie(f0, f1, f2, f3, f4);
}
[[maybe_unused]] auto schema(const Diagnostic& value)
{
    const auto& [f0, f1, f2, f3, f4] = value;
    return std::tie(f0, f1, f2, f3, f4);
}
[[maybe_unused]] auto schema(const CsvDocument& value)
{
    const auto& [f0, f1, f2] = value;
    return std::tie(f0, f1, f2);
}
[[maybe_unused]] auto schema(const FoldGroup& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7);
}
[[maybe_unused]] auto schema(const FoldMember& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10);
}
[[maybe_unused]] auto schema(const ComparisonUnit& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6);
}
[[maybe_unused]] auto schema(const FoldEmission& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6);
}
[[maybe_unused]] auto schema(const FoldReferenceChoice& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7);
}
[[maybe_unused]] auto schema(const Project& value)
{
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21,
                 f22, f23] = value;
    return std::tie(f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21,
                    f22, f23);
}
class Charge final : public ProjectReadBackingSink
{
    ProjectBackingLimits limits_;
    const NativeTaskControl* control_;
    std::set<const void*, std::less<>> seen_;

  public:
    ProjectBackingCharge result;
    Charge(ProjectBackingLimits limits, const NativeTaskControl* control) : limits_(limits), control_(control) {}
    void add(std::uint64_t bytes)
    {
        if (bytes > limits_.bytes || result.bytes > limits_.bytes - bytes)
            throw ExportLimitError("Project backing memory limit exceeded");
        result.bytes += bytes;
    }
    bool block(const void* identity, std::uint64_t bytes) override
    {
        task_checkpoint(control_);
        if (!identity)
            throw ValidationError("Project backing allocation has no identity");
        if (seen_.contains(identity))
            return false;
        if (seen_.size() >= limits_.blocks)
            throw ExportLimitError("Project backing allocation-count limit exceeded");
        add(bytes);
        add(96); // Conservative set-node/allocator charge for this census.
        seen_.insert(identity);
        result.blocks = seen_.size();
        return true;
    }
    void strings(std::initializer_list<const std::string*> values)
    {
        for (const auto* value : values)
            add(value->capacity() + 1);
    }
    template <class T> void vector(const std::vector<T>& values)
    {
        if (values.capacity() > UINT64_MAX / sizeof(T))
            throw ValidationError("Project backing charge overflow");
        add(values.capacity() * sizeof(T));
    }
    void names(const std::vector<std::string>& values)
    {
        task_checkpoint(control_);
        vector(values);
        for (const auto& value : values)
            strings({&value});
    }
    template <class T> void row(const T& v)
    {
        task_checkpoint(control_);
        (void)schema(v);
        if constexpr (std::is_same_v<T, LogicalSection>)
            strings({&v.id, &v.name});
        else if constexpr (std::is_same_v<T, Module>)
            strings({&v.id, &v.name, &v.object_path, &v.file});
        else if constexpr (std::is_same_v<T, Contribution>)
            strings({&v.id, &v.module_id, &v.section_id, &v.provenance});
        else if constexpr (std::is_same_v<T, ProjectSymbol>) {
            strings({&v.id, &v.name, &v.display_name, &v.contribution_id, &v.type_id, &v.catalog_id, &v.provenance});
            if (!v.absolute_module_id.empty()) strings({&v.absolute_module_id});
        }
        else if constexpr (std::is_same_v<T, ProjectReference>) {
            strings({&v.id, &v.contribution_id, &v.target_id, &v.provenance, &v.file});
            if (!v.alias_id.empty()) strings({&v.alias_id});
        }
        else if constexpr (std::is_same_v<T, OpaqueType>)
            strings({&v.id, &v.name, &v.bundle});
        else if constexpr (std::is_same_v<T, Diagnostic>)
            strings({&v.code, &v.entity_id, &v.module_id, &v.message});
        else if constexpr (std::is_same_v<T, CsvDocument>) {
            strings({&v.path});
            names(v.header);
            vector(v.rows);
            for (const auto& row : v.rows)
                names(row);
        } else if constexpr (std::is_same_v<T, FoldGroup>)
            strings(
                {&v.id, &v.body_symbol_id, &v.contribution_id, &v.evidence_id, &v.provenance, &v.verification_digest});
        else if constexpr (std::is_same_v<T, FoldMember>)
            strings({&v.id, &v.group_id, &v.declaration_key, &v.name, &v.scope, &v.evidence_id, &v.provenance});
        else if constexpr (std::is_same_v<T, ComparisonUnit>)
            strings({&v.id, &v.module_id, &v.name, &v.object_path, &v.translation_unit, &v.source_view, &v.provenance});
        else if constexpr (std::is_same_v<T, FoldEmission>)
            strings({&v.id, &v.member_id, &v.unit_id, &v.source_view, &v.provenance});
        else if constexpr (std::is_same_v<T, FoldReferenceChoice>)
            strings(
                {&v.id, &v.reference_id, &v.unit_id, &v.source_id, &v.target_member_id, &v.evidence_id, &v.provenance});
        else
            static_assert(!sizeof(T), "Unclassified project backing record");
    }
    void model(const Project& model) override
    {
        task_checkpoint(control_);
        (void)schema(model);
        (void)schema(model.image);
        // Legacy ownership can pin the entire original model. This existing
        // capacity convention includes all vectors, metadata and settings.
        add(project_model_bytes(model));
        task_checkpoint(control_);
    }
    void header(const ProjectReadView& view) override
    {
        (void)schema(view.image());
        strings({&view.id(), &view.name(), &view.digest(), &view.mapping_digest(), &view.toolchain(), &view.image().id,
                 &view.image().name, &view.image().sha256});
        const auto& root_text = view.root().native();
        if (root_text.capacity() > UINT64_MAX / sizeof(std::filesystem::path::value_type))
            throw ValidationError("Project backing path charge overflow");
        add(root_text.capacity() * sizeof(std::filesystem::path::value_type));
        add(view.diff_configuration().retained_bytes());
        if (view.files().has_storage())
            add(sizeof(ProjectOriginFiles::Map) + 64);
        for (const auto& [path, text] : view.files()) {
            task_checkpoint(control_);
            add(sizeof(ProjectOriginFiles::value_type) + 4 * sizeof(void*));
            strings({&path, &text});
        }
        for (const auto& [feature, version] : view.required_features()) {
            (void)version;
            add(sizeof(std::pair<const std::string, unsigned>) + 4 * sizeof(void*));
            strings({&feature});
        }
    }
    void record(const LogicalSection& value) override { row(value); }
    void record(const Module& value) override { row(value); }
    void record(const Contribution& value) override { row(value); }
    void record(const ProjectSymbol& value) override { row(value); }
    void record(const ProjectReference& value) override { row(value); }
    void record(const OpaqueType& value) override { row(value); }
    void record(const Diagnostic& value) override { row(value); }
    void record(const CsvDocument& value) override { row(value); }
    void record(const FoldGroup& value) override { row(value); }
    void record(const FoldMember& value) override { row(value); }
    void record(const ComparisonUnit& value) override { row(value); }
    void record(const FoldEmission& value) override { row(value); }
    void record(const FoldReferenceChoice& value) override { row(value); }
};
} // namespace
ProjectBackingCharge project_backing_charge(std::span<const ProjectReadView> public_sources,
                                            ProjectBackingLimits limits, const NativeTaskControl* control)
{
    if (public_sources.empty() || public_sources.size() > 8 || limits.bytes < 4096 ||
        limits.bytes > 8ull * 1024 * 1024 * 1024 || !limits.blocks || limits.blocks > 2000000)
        throw ValidationError("Invalid project backing charge limits or source count");
    // Retain every graph before callbacks. A callback may clear the caller's
    // source vector; node identities cannot be recycled during this census.
    const std::vector<ProjectReadView> sources(public_sources.begin(), public_sources.end());
    task_progress(control, "project-backing", 0, sources.size());
    Charge charge(limits, control);
    charge.add(sizeof(Charge) + 128);
    for (std::size_t n = 0; n < sources.size(); ++n) {
        ProjectReadAccess::visit_backing(sources[n], charge, control);
        task_progress(control, "project-backing", n + 1, sources.size());
    }
    return charge.result;
}
} // namespace diffzilla::detail
