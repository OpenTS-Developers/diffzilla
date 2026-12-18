#include "diffzilla/project.hpp"
#include <limits>
namespace diffzilla {
namespace {
std::uint64_t sum_bytes(std::uint64_t a,std::uint64_t b) {
    if(b>UINT64_MAX-a) throw ValidationError("project model accounting overflow");
    return a+b;
}
std::uint64_t times_bytes(std::uint64_t a,std::uint64_t b) {
    if(b && a>UINT64_MAX/b) throw ValidationError("project model accounting overflow");
    return a*b;
}
}
std::uint64_t project_model_bytes(const Project& model)
{
    std::uint64_t bytes = sizeof(Project);
    const auto strings = [&](std::initializer_list<const std::string*> values) {
        for (const auto* value : values) bytes = sum_bytes(bytes, value->capacity() + 1);
    };
    strings({&model.id, &model.name, &model.digest, &model.mapping_digest, &model.toolchain, &model.image.id, &model.image.name, &model.image.sha256});
    bytes = sum_bytes(bytes, model.diff_configuration.retained_bytes());
    bytes = sum_bytes(bytes, model.root.native().size() * sizeof(std::filesystem::path::value_type));
    const auto rows = [&](const auto& values) {
        bytes = sum_bytes(bytes, times_bytes(sizeof(typename std::decay_t<decltype(values)>::value_type), values.capacity()));
    };
    rows(model.modules); rows(model.sections); rows(model.contributions); rows(model.symbols);
    rows(model.references); rows(model.types); rows(model.diagnostics); rows(model.extra_tables);
    for (const auto& v : model.modules) strings({&v.id, &v.name, &v.object_path, &v.file});
    for (const auto& v : model.sections) strings({&v.id, &v.name});
    for (const auto& v : model.contributions) strings({&v.id, &v.module_id, &v.section_id, &v.provenance});
    for (const auto& v : model.symbols) {
        strings({&v.id, &v.name, &v.display_name, &v.contribution_id, &v.type_id, &v.catalog_id, &v.provenance});
        if (!v.absolute_module_id.empty()) strings({&v.absolute_module_id});
    }
    for (const auto& v : model.references) {
        strings({&v.id, &v.contribution_id, &v.target_id, &v.provenance, &v.file});
        if (!v.alias_id.empty()) strings({&v.alias_id});
    }
    for (const auto& v : model.types) strings({&v.id, &v.name, &v.bundle});
    for (const auto& v : model.diagnostics) strings({&v.code, &v.entity_id, &v.module_id, &v.message});
    for (const auto& v : model.extra_tables) {
        strings({&v.path}); rows(v.header); rows(v.rows);
        for (const auto& field : v.header) strings({&field});
        for (const auto& row : v.rows) { rows(row); for (const auto& field : row) strings({&field}); }
    }
    // Charge reachable storage conservatively per model, even when shared.
    if (model.files.has_storage())
        bytes = sum_bytes(bytes, sizeof(ProjectOriginFiles::Map) + 4 * sizeof(void*));
    for (const auto& [path, data] : model.files) {
        bytes = sum_bytes(bytes, sizeof(std::pair<const std::string, std::string>) + 4 * sizeof(void*));
        strings({&path, &data});
    }
    for (const auto& [name, version] : model.required_features) {
        (void)version;
        bytes = sum_bytes(bytes, sizeof(std::pair<const std::string, unsigned>) + 4 * sizeof(void*));
        strings({&name});
    }
    rows(model.fold_groups);
    for (const auto& v : model.fold_groups) strings({&v.id, &v.body_symbol_id, &v.contribution_id, &v.evidence_id, &v.provenance, &v.verification_digest});
    rows(model.fold_members);
    for (const auto& v : model.fold_members) strings({&v.id, &v.group_id, &v.declaration_key, &v.name, &v.scope, &v.evidence_id, &v.provenance});
    rows(model.comparison_units);
    for (const auto& v : model.comparison_units) strings({&v.id, &v.module_id, &v.name, &v.object_path, &v.translation_unit, &v.source_view, &v.provenance});
    rows(model.fold_emissions);
    for (const auto& v : model.fold_emissions) strings({&v.id, &v.member_id, &v.unit_id, &v.source_view, &v.provenance});
    rows(model.fold_choices);
    for (const auto& v : model.fold_choices) strings({&v.id, &v.reference_id, &v.unit_id, &v.source_id, &v.target_member_id, &v.evidence_id, &v.provenance});
    return bytes;
}
} // namespace diffzilla
