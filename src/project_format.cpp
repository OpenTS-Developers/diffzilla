#include "diffzilla/project.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/weak.hpp"
#include "project_rows.hpp"
#include <algorithm>

namespace diffzilla
{
bool detail::needs_relocation_targets_version(const Project& project, const NativeTaskControl* control,
                                              const ProjectReference* replacement)
{
    return std::ranges::any_of(project.references, [&](const auto& row) {
        task_checkpoint(control);
        const auto& reference = replacement && row.id == replacement->id ? *replacement : row;
        return reference.state == ReferenceState::Accepted && reference.target_id.empty();
    });
}

std::map<std::string, unsigned> derived_required_features(const Project& project)
{
    std::map<std::string, unsigned> features;
    const auto raise = [&](const char* name, unsigned version) {
        auto& value = features[name];
        value = std::max(value, version);
    };
    if (!project.toolchain.empty()) raise("toolchain", 1);
    if (std::ranges::any_of(project.symbols, [](const auto& symbol) { return symbol.absolute_value.has_value(); })
        || std::ranges::any_of(project.references, [](const auto& reference) { return reference.observed_absolute_value.has_value(); }))
        raise("absolute-references", 1);
    for (const auto& table : project.extra_tables) {
        if (annotation_table(table.path) && !table.rows.empty()) raise(annotation_feature, 1);
        if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
        for (const auto& row : table.rows) {
            if (row.size() < 2) continue;
            const std::string_view kind = row[1];
            if (kind.starts_with("create-module-v")) raise("create-module", 1);
            else if (kind.starts_with("function-owned-switch-storage-v")) raise("function-owned-switch-storage", 2);
            else if (kind.starts_with("function-owned-comparison-storage-v")) raise("function-owned-comparison-storage", 1);
            else if (kind.starts_with("reference-source-classification-v")) raise("reference-source-classification", 1);
            else if (kind.starts_with("ordinary-data-view-v")) raise("ordinary-data-view", 1);
            else if (is_replicated_evidence_kind(kind))
                raise("replicated-definitions", 1);
            else if (is_post_link_evidence_kind(kind)) raise("post-link-patches", 1);
            else if (is_grouped_section_evidence_kind(kind)) raise("grouped-section-names", 1);
            else if (is_generated_role_evidence_kind(kind)) raise("generated-symbol-roles", 1);
            else if (is_library_module_evidence_kind(kind)) raise("library-modules", 1);
            else if (is_weak_evidence_kind(kind)) raise("weak-externals", 1);
        }
    }
    return features;
}

unsigned derived_schema_version(const Project& project, const std::map<std::string, unsigned>& features)
{
    if (!features.empty()) return 3;
    const bool folds = !project.fold_groups.empty() || !project.fold_members.empty() || !project.comparison_units.empty()
        || !project.fold_emissions.empty() || !project.fold_choices.empty();
    return folds ? 2 : 1;
}

void derive_format_state(Project& project)
{
    project.required_features = derived_required_features(project);
    project.schema_version = derived_schema_version(project, project.required_features);
}
} // namespace diffzilla
