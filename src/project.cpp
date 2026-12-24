#include "diffzilla/project.hpp"
#include "symbol_lead.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "code_layout.hpp"
#include "editor_execution.hpp"
#include "export_context.hpp"
#include "export_bytes.hpp"
#include "portable_path.hpp"
#include "project_read_access.hpp"
#include "reference_rebind.hpp"
#include "replicated_limits.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <map>
#include <set>
#include <span>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {

[[noreturn]] void fail(std::string_view id, std::string_view message)
{
    throw ValidationError("'" + std::string(id) + "': " + std::string(message));
}

bool alignment_valid(std::uint32_t value)
{
    return value != 0 && value <= 8192 && (value & (value - 1)) == 0;
}

struct Index {
    std::unordered_map<std::string_view, const Contribution*> contributions;
    std::unordered_map<std::string_view, const ProjectSymbol*> symbols;
    std::unordered_map<std::string_view, const LogicalSection*> sections;
    explicit Index(const Project& project, const NativeTaskControl* control = nullptr)
    {
        for (const auto& c : project.contributions) { detail::task_checkpoint(control); contributions.emplace(c.id, &c); }
        for (const auto& s : project.symbols) { detail::task_checkpoint(control); symbols.emplace(s.id, &s); }
        for (const auto& s : project.sections) { detail::task_checkpoint(control); sections.emplace(s.id, &s); }
    }
    const Contribution* target_contribution(std::string_view id) const
    {
        if (id.starts_with("anchor:")) {
            auto it = contributions.find(id.substr(7));
            return it == contributions.end() ? nullptr : it->second;
        }
        auto symbol = symbols.find(id);
        if (symbol == symbols.end()) return nullptr;
        auto contribution = contributions.find(symbol->second->contribution_id);
        return contribution == contributions.end() ? nullptr : contribution->second;
    }
};

bool has_errors(const std::vector<Diagnostic>& diagnostics)
{
    return std::ranges::any_of(diagnostics, [](const auto& d) { return d.severity == Severity::Error; });
}

void check_name(std::string_view value, std::string_view id)
{
    if (value.empty() || value.find_first_of("\r\n\0", 0, 3) != value.npos)
        fail(id, "invalid empty or multiline name");
}

void check_symbol_enums(const ProjectSymbol& symbol)
{
    if (symbol.binding != SymbolBinding::Local && symbol.binding != SymbolBinding::External)
        fail(symbol.id, "unknown symbol binding");
    if (symbol.kind != SymbolKind::Data && symbol.kind != SymbolKind::Function)
        fail(symbol.id, "unknown symbol kind");
}

// Before/after records selected by stable ID; null when an identity is absent.
template<class T> std::map<std::string_view, std::pair<const T*, const T*>> scoped_pairs(
    const std::vector<T>& before, const std::vector<T>& after, std::span<const StableId> ids,
    const NativeTaskControl* control)
{
    std::map<std::string_view, std::pair<const T*, const T*>> selected;
    if (ids.empty()) return selected;
    for (const auto& id : ids) selected.try_emplace(id);
    for (const auto& record : before) {
        detail::task_checkpoint(control);
        if (const auto found = selected.find(record.id); found != selected.end()) found->second.first = &record;
    }
    for (const auto& record : after) {
        detail::task_checkpoint(control);
        if (const auto found = selected.find(record.id); found != selected.end()) found->second.second = &record;
    }
    return selected;
}

// A relocation's alias is a library alias whose default is the relocation's target. weak is null without weak externals.
void validate_reference_aliases(const Project& project, const WeakExternalModel* weak, const NativeTaskControl* control)
{
    std::unordered_map<std::string_view, const WeakExternalDeclaration*> declarations;
    bool indexed = false;
    const auto problem = [&](const ProjectReference& reference) -> std::string {
        if (reference.alias_id.empty()) return {};
        if (!indexed && weak) for (const auto& declaration : weak->declarations) declarations.emplace(declaration.id, &declaration);
        indexed = true;
        const auto record = "The alias record " + reference.alias_id + " ";
        const auto found = declarations.find(reference.alias_id);
        if (found == declarations.end()) {
            for (const auto& table : project.extra_tables)
                if (table.path.starts_with("aliases/") && std::ranges::any_of(table.rows, [&](const auto& row) {
                        return !row.empty() && row[0] == reference.alias_id; }))
                    return record + "is an observed alias, which does not show that a linker can resolve the name. A relocation"
                                    " needs a library alias: a weak-external-v1 record, as diffzilla link-aliases writes it.";
            return record + "does not exist or is not a weak-external-v1 record.";
        }
        const auto& declaration = *found->second;
        if (!declaration.link_visible)
            return record + "(" + declaration.name + ") is not a library alias: "
                + (declaration.unit_kind == WeakUnitKind::Unit ? "it belongs to one comparison unit."
                       : "module " + declaration.module_id + " has allocations, so only its own object sees the declaration.");
        if (declaration.fallback_id != reference.target_id)
            return record + "(" + declaration.name + ") has the default " + declaration.fallback_name + " ("
                + declaration.fallback_id + "), but the relocation's target is "
                + (reference.target_id.empty() ? std::string("empty") : reference.target_id) + ".";
        return {};
    };
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        const auto message = problem(reference);
        if (message.empty()) continue;
        const auto uses = std::ranges::count_if(project.references, [&](const ProjectReference& other) {
            return other.alias_id == reference.alias_id && !problem(other).empty();
        });
        fail(reference.id, message + " " + (uses == 1 ? std::string("1 relocation is") : std::to_string(uses) + " relocations are")
             + " affected; this is the first. Clear the alias of each in the same change (edit request op = \"relocation\", alias = \"\").");
    }
}

} // namespace

void detail::validate_structure_with_post_link_limits(const Project& project, const NativeTaskControl* control,
                                                       const PostLinkMappingLimits& post_link_limits)
{
    task_progress(control, "check-structure", 0, 1);
    if (!project.toolchain.empty()) {
        const auto feature = project.required_features.find(toolchain_feature);
        if (project.toolchain.size() > 64 || !std::ranges::all_of(project.toolchain, [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        })) throw ValidationError("Invalid toolchain profile ID");
        // A Watcom compiler without a profile would pass as an unknown one, and its names would be read as Microsoft's.
        const auto profile = toolchain_profile(project.toolchain);
        if (profile.names != NameScheme::Watcom && watcom_id(project.toolchain))
            throw ValidationError("Unknown Watcom compiler " + project.toolchain + ". Use watcom10.5 or watcom10.6");
        if (project.schema_version < 3 || feature == project.required_features.end() || feature->second != profile.feature_version)
            throw ValidationError("Toolchain knowledge requires schema 3 and required feature toolchain = "
                                  + std::to_string(profile.feature_version));
    }
    const auto replicated_feature=project.required_features.find("replicated-definitions");
    const bool replicated_enabled=project.schema_version>=3 && replicated_feature!=project.required_features.end() && replicated_feature->second==1;
    if(replicated_feature!=project.required_features.end() && !replicated_enabled) fail(project.id,"unsupported replicated-definitions feature");
    const auto weak_feature=project.required_features.find("weak-externals");
    const bool weak_enabled=project.schema_version>=3 && weak_feature!=project.required_features.end() && weak_feature->second==1;
    if(weak_feature!=project.required_features.end() && !weak_enabled) fail(project.id,"unsupported weak-externals feature");
    const auto absolute_feature = project.required_features.find("absolute-references");
    const bool absolute_enabled = project.schema_version >= 3 && absolute_feature != project.required_features.end() && absolute_feature->second == 1;
    if (absolute_feature != project.required_features.end() && !absolute_enabled) fail(project.id, "unsupported absolute-references feature");
    const auto lead_feature = project.required_features.find(symbol_lead_feature);
    if (lead_feature != project.required_features.end() && (lead_feature->second != 1 || project.schema_version < 3))
        fail(project.id, "unsupported symbol-lead feature");
    const auto post_link_feature = project.required_features.find("post-link-patches");
    const bool post_link_enabled = project.schema_version >= 3 && post_link_feature != project.required_features.end() && post_link_feature->second == 1;
    if (post_link_feature != project.required_features.end() && !post_link_enabled)
        fail(project.id, "unsupported post-link-patches feature");
    const auto grouped_feature = project.required_features.find("grouped-section-names");
    if (grouped_feature != project.required_features.end() && (project.schema_version < 3 || grouped_feature->second != 1))
        fail(project.id, "unsupported grouped-section-names feature");
    std::unordered_set<std::string_view> ids;
    auto add = [&](std::string_view id) {
        if (id.empty() || id.starts_with("anchor:") || id.find_first_of("\r\n\0", 0, 3) != id.npos)
            fail(id, "invalid or reserved stable ID");
        if (!ids.insert(id).second) fail(id, "duplicate stable ID");
    };
    const auto name = check_name;
    add(project.id); add(project.image.id);
    name(project.name, project.id); name(project.image.name, project.image.id);
    if (project.image.sha256.size() != 64 || !std::ranges::all_of(project.image.sha256,
        [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
        fail(project.image.id, "image SHA-256 must be 64 lowercase hexadecimal digits");
    if (project.image.image_size == 0) fail(project.image.id, "image size must be positive");
    std::unordered_set<std::string_view> modules, sections, contributions, symbols, types, sources;
    std::set<std::string, detail::PortablePathLess> output_paths;
    std::unordered_map<std::string_view, std::uint64_t> source_counts;
    auto unsigned_number = [&](std::string_view text, std::string_view id) {
        std::uint64_t value = 0;
        int base = 10;
        if (text.starts_with("0x")) { text.remove_prefix(2); base = 16; }
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
        if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) fail(id, "invalid source record number");
        return value;
    };
    for (const auto& section : project.sections) {
        task_checkpoint(control);
        add(section.id); sections.insert(section.id); name(section.name, section.id);
        if (section.end <= section.start.value || section.end > (std::uint64_t{1} << 32))
            fail(section.id, "invalid logical section interval");
    }
    for (const auto& module : project.modules) {
        task_checkpoint(control);
        add(module.id); modules.insert(module.id); name(module.name, module.id);
        if (!detail::portable_relative_path(module.object_path)) fail(module.id, "invalid relative object path");
        if (!output_paths.insert(module.object_path).second) fail(module.id, "duplicate object path");
    }
    for (const auto& type : project.types) {
        task_checkpoint(control);
        add(type.id); types.insert(type.id);
        if (type.alignment && !alignment_valid(*type.alignment)) fail(type.id, "invalid type alignment");
        if (!type.bundle.empty() && (!detail::portable_relative_path(type.bundle) || !type.bundle.starts_with("types/")
            || !type.bundle.ends_with(".toml"))) fail(type.id, "invalid type bundle path");
    }
    for (const auto& contribution : project.contributions) {
        task_checkpoint(control);
        add(contribution.id); contributions.insert(contribution.id);
        if (!modules.contains(contribution.module_id)) fail(contribution.id, "missing module ID");
        if (!sections.contains(contribution.section_id)) fail(contribution.id, "missing logical section ID");
        if (contribution.size > std::numeric_limits<std::uint32_t>::max()
            || contribution.size + contribution.rva.value > (std::uint64_t{1} << 32))
            fail(contribution.id, "contribution exceeds 32-bit image coordinates");
        if (contribution.alignment && !alignment_valid(*contribution.alignment))
            fail(contribution.id, "invalid contribution alignment");
        switch (contribution.kind) {
        case SectionKind::Code: case SectionKind::ReadOnlyData: case SectionKind::Data: case SectionKind::Bss: break;
        default: fail(contribution.id, "unknown contribution kind");
        }
    }
    std::unordered_map<std::string_view, const ProjectSymbol*> symbol_targets;
    for (const auto& symbol : project.symbols) {
        task_checkpoint(control);
        add(symbol.id); symbols.insert(symbol.id); name(symbol.name, symbol.id);
        if (!symbol.contribution_id.empty() && !contributions.contains(symbol.contribution_id))
            fail(symbol.id, "missing symbol contribution ID");
        if (!symbol.type_id.empty() && !types.contains(symbol.type_id)) fail(symbol.id, "missing type ID");
        check_symbol_enums(symbol);
        if (absolute_enabled) symbol_targets.emplace(symbol.id, &symbol);
        if (symbol.absolute_value) {
            if (!absolute_enabled) fail(symbol.id, "absolute symbol requires absolute-references = 1");
            if (symbol.rva || !symbol.contribution_id.empty() || symbol.size || symbol.binding != SymbolBinding::External || symbol.kind != SymbolKind::Data)
                fail(symbol.id, "absolute symbol must be an external data symbol without image storage");
        }
        if (!symbol.absolute_module_id.empty()) {
            if (!symbol.absolute_value) fail(symbol.id, "only an absolute symbol takes a module");
            if (!modules.contains(symbol.absolute_module_id)) fail(symbol.id, "missing absolute symbol module ID");
        }
    }
    validate_symbol_leads(project, control);
    for (const auto& reference : project.references) {
        task_checkpoint(control);
        add(reference.id);
        if (reference.addend < std::numeric_limits<std::int32_t>::min()
            || reference.addend > std::numeric_limits<std::int32_t>::max()) fail(reference.id, "addend exceeds signed 32-bit subset");
        if (reference.observed_absolute_value) {
            if (!absolute_enabled || reference.observed_target) fail(reference.id, "invalid absolute observation/domain");
            if (reference.kind != RelocationKind::Dir32) fail(reference.id, "absolute observations require DIR32");
            if (reference.target_id.starts_with("anchor:")) fail(reference.id, "absolute observation cannot target an image contribution");
        }
        if (absolute_enabled && !reference.target_id.empty() && !reference.target_id.starts_with("anchor:")) {
            const auto target = symbol_targets.find(reference.target_id);
            if (target != symbol_targets.end()) {
                if (target->second->absolute_value) {
                    if (reference.kind != RelocationKind::Dir32 || reference.observed_target) fail(reference.id, "invalid absolute reference/domain");
                    const auto value = std::int64_t(*target->second->absolute_value) + reference.addend;
                    if (value < 0 || value > UINT32_MAX) fail(reference.id, "absolute destination exceeds 32 bits");
                } else if (reference.observed_absolute_value) fail(reference.id, "absolute observation targets an image symbol");
            }
        }
        if (reference.state != ReferenceState::Accepted && reference.state != ReferenceState::Unresolved
            && reference.state != ReferenceState::Rejected) fail(reference.id, "unknown reference state");
        if (reference.contribution_id.empty()) {
            if (reference.state == ReferenceState::Accepted) fail(reference.id, "accepted reference has no owner");
        } else if (!contributions.contains(reference.contribution_id)) fail(reference.id, "missing reference contribution ID");
        if (reference.kind != RelocationKind::Dir32 && reference.kind != RelocationKind::Rel32)
            fail(reference.id, "unsupported relocation encoding");
    }
    for (const auto& value : project.fold_groups) { task_checkpoint(control); add(value.id); }
    for (const auto& value : project.fold_members) { task_checkpoint(control); add(value.id); }
    for (const auto& value : project.comparison_units) { task_checkpoint(control); add(value.id); }
    for (const auto& value : project.fold_emissions) { task_checkpoint(control); add(value.id); }
    for (const auto& value : project.fold_choices) { task_checkpoint(control); add(value.id); }
    for (const auto& table : project.extra_tables) {
        task_checkpoint(control);
        if (table.path == "sources.csv") {
            for (const auto& row : table.rows) {
                task_checkpoint(control);
                if (row.size() != 4) fail(table.path, "invalid source record");
                add(row[0]); sources.insert(row[0]); source_counts.emplace(row[0], unsigned_number(row[3], row[0]));
                if (row[2].size() != 64 || !std::ranges::all_of(row[2], [](unsigned char c) {
                    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) fail(row[0], "invalid source digest");
            }
        } else {
            for (const auto& row : table.rows) {
                task_checkpoint(control);
                if (row.empty()) fail(table.path, "Empty verification record");
                add(row[0]);
            }
        }
    }
    for (const auto& table : project.extra_tables) {
        task_checkpoint(control);
        if (annotation_table(table.path)) continue;
        for (const auto& row : table.rows) {
            task_checkpoint(control);
            std::string_view source, record;
            if (table.path.starts_with("aliases/")) {
                if (row.size() != 5) fail(table.path, "invalid alias record");
                if (!row[1].empty() && !symbols.contains(row[1])) fail(row[0], "missing alias symbol ID");
                source = row[3]; record = row[4];
            } else if (table.path.starts_with("evidence/")) {
                if (row.size() != 6) fail(table.path, "Invalid verification record");
                if(is_replicated_evidence_kind(row[1]) && !replicated_enabled) fail(row[0],"Replicated verification records require replicated-definitions = 1");
                if(is_post_link_evidence_kind(row[1]) && !post_link_enabled) fail(row[0],"post-link mapping requires post-link-patches = 1");
                if(is_weak_evidence_kind(row[1]) && !weak_enabled) fail(row[0],"Weak verification records require weak-externals = 1");
                if (!row[2].empty() && !ids.contains(row[2])) fail(row[0], "The verification record points to an ID missing from the mapping");
                source = row[3]; record = row[4];
            } else if (table.path.starts_with("ranges/")) {
                if (row.size() != 8) fail(table.path, "invalid mapping range record");
                if (!modules.contains(row[1]))
                    fail(row[0], "missing mapping range owner: the historical range refers to module " + row[1]
                         + ", which is not in the mapping. The range claims no bytes; remove it or give it to another"
                           " module in the same change (edit request op = \"range\")");
                if (!row[2].empty() && !sections.contains(row[2])) fail(row[0], "missing mapping range owner");
                source = row[6]; record = row[7];
            } else if (table.path != "sources.csv") fail(table.path, "unsupported auxiliary table");
            if (!source.empty() && !sources.contains(source)) fail(row[0], "missing provenance source ID");
            if (table.path != "sources.csv") {
                if (source.empty()) fail(row[0], "The verification record needs a source ID");
                const auto number = unsigned_number(record, row[0]);
                if (number == 0 || number > source_counts.at(source)) fail(row[0], "provenance record is outside source records");
            }
        }
    }
    std::set<std::string,std::less<>> created_sources;
    for (const auto& t : project.extra_tables) if(t.path.starts_with("evidence/")) for(const auto& row:t.rows)
        if(row.size()==6 && row[1].starts_with("create-module-v")) {
            if(row[1]!="create-module-v1" || !project.required_features.contains("create-module") || project.required_features.at("create-module")!=1)
                fail(row[0],"Create module records need a newer diffzilla");
            if(!row[2].empty() && !modules.contains(row[2])) fail(row[0],"Create module record has no module");
            created_sources.insert(row[3]);
        }
    auto provenance = [&](std::string_view value, std::string_view id, std::string_view module = {}) {
        if (value.empty()) return;
        const auto colon = value.rfind(':');
        if (colon == value.npos || !sources.contains(value.substr(0, colon))) fail(id, "invalid provenance reference");
        const auto record = value.substr(colon + 1);
        if(record=="size-from-object" && !module.empty() && created_sources.contains(value.substr(0,colon))) return;
        if (record.empty() || !std::ranges::all_of(record, [](unsigned char c) { return c >= '0' && c <= '9'; }))
            fail(id, "invalid provenance record number");
        const auto number = unsigned_number(record, id);
        if (number == 0 || number > source_counts.at(value.substr(0, colon))) fail(id, "provenance record is outside source records");
    };
    for (const auto& c : project.contributions) { task_checkpoint(control); provenance(c.provenance, c.id, c.module_id); }
    for (const auto& s : project.symbols) { task_checkpoint(control); provenance(s.provenance, s.id); }
    for (const auto& r : project.references) { task_checkpoint(control); provenance(r.provenance, r.id); }
    for (const auto& d : project.diagnostics) {
        task_checkpoint(control);
        if (!d.entity_id.empty() && !ids.contains(d.entity_id)) fail(d.code, "diagnostic references missing entity");
        if (!d.module_id.empty() && !modules.contains(d.module_id)) fail(d.code, "diagnostic references missing module");
    }
    for (const auto& value : project.fold_groups) { task_checkpoint(control); provenance(value.provenance, value.id); }
    for (const auto& value : project.fold_members) { task_checkpoint(control); provenance(value.provenance, value.id); }
    for (const auto& value : project.comparison_units) { task_checkpoint(control); provenance(value.provenance, value.id); }
    for (const auto& value : project.fold_emissions) { task_checkpoint(control); provenance(value.provenance, value.id); }
    for (const auto& value : project.fold_choices) { task_checkpoint(control); provenance(value.provenance, value.id); }
    validate_annotations(project, control);
    validate_folds(project, control);
    (void)function_switch_storage(project, nullptr, {}, control);
    if(weak_enabled) {
        const auto weak=weak_externals(project,{},control);
        validate_reference_aliases(project,&weak,control);
    } else validate_reference_aliases(project,nullptr,control);
    if(replicated_enabled) (void)replicated_definitions(project,{},control);
    if(post_link_enabled) (void)post_link_mapping(project,post_link_limits,control);
    (void)grouped_section_names(project,{},control); // Also refuses records without the feature.
    (void)generated_roles(project,{},control); // Owners are checked against current symbol kinds.
    (void)library_modules(project,{},control);
    task_progress(control, "check-structure", 1, 1);
}

void detail::validate_structure(const Project& project, const NativeTaskControl* control)
{
    validate_structure_with_post_link_limits(project,control,{});
}

bool detail::validate_scoped_update(const Project& before, const Project& after,
                                    const EditorChangeScope& scope, const NativeTaskControl* control)
{
    if (before.required_features.contains(symbol_lead_feature) || after.required_features.contains(symbol_lead_feature)) return false;
    if (before.required_features.contains(annotation_feature) || after.required_features.contains(annotation_feature)) return false;
    if (before.required_features.contains("weak-externals") || after.required_features.contains("weak-externals")) return false;
    // Symbol edits can change a generated-role owner kind: replay full validation.
    if (before.required_features.contains("generated-symbol-roles") || after.required_features.contains("generated-symbol-roles")) return false;
    // Replicated copies and roles read their symbols' geometry, binding and name length: replay full validation.
    if (before.required_features.contains("replicated-definitions") || after.required_features.contains("replicated-definitions")) return false;
    // Reference scopes are proved only over indexed table-backed revisions.
    if (!scope.references.empty()) return false;
    // Every other validate_structure rule reads only unchanged tables, IDs and
    // headers. Size and header guards refuse executor drift before trusting that.
    if (before.schema_version != after.schema_version || before.required_features != after.required_features
        || before.toolchain != after.toolchain || !(before.diff_configuration == after.diff_configuration)
        || before.mapping_digest != after.mapping_digest
        || before.sections.size() != after.sections.size() || before.modules.size() != after.modules.size()
        || before.contributions.size() != after.contributions.size() || before.symbols.size() != after.symbols.size()
        || before.references.size() != after.references.size() || before.types.size() != after.types.size()
        || before.diagnostics.size() != after.diagnostics.size() || before.extra_tables.size() != after.extra_tables.size()
        || before.fold_groups.size() != after.fold_groups.size() || before.fold_members.size() != after.fold_members.size()
        || before.comparison_units.size() != after.comparison_units.size()
        || before.fold_emissions.size() != after.fold_emissions.size()
        || before.fold_choices.size() != after.fold_choices.size()) return false;
    const auto modules = scoped_pairs(before.modules, after.modules, scope.modules, control);
    const auto symbols = scoped_pairs(before.symbols, after.symbols, scope.symbols, control);
    bool paths_changed = false;
    // Decide eligibility before any check can throw, so a fallback reports the
    // same first failure as complete validation.
    for (const auto& [id, pair] : modules) {
        const auto [old_record, new_record] = pair;
        if (!old_record || !new_record || old_record->file != new_record->file) return false;
        paths_changed |= old_record->object_path != new_record->object_path;
    }
    for (const auto& [id, pair] : symbols) {
        const auto [old_record, new_record] = pair;
        // Owner, type and provenance rules need other tables' identities.
        if (!old_record || !new_record || old_record->contribution_id != new_record->contribution_id
            || old_record->type_id != new_record->type_id || old_record->provenance != new_record->provenance
            || old_record->absolute_module_id != new_record->absolute_module_id) return false;
    }
    task_progress(control, "check-structure", 0, 1);
    // Preserve table order so the first refusal matches complete validation.
    std::set<std::string, detail::PortablePathLess> output_paths;
    for (const auto& module : after.modules) {
        task_checkpoint(control);
        if (modules.contains(module.id)) {
            check_name(module.name, module.id);
            if (!detail::portable_relative_path(module.object_path)) fail(module.id, "invalid relative object path");
        }
        if (paths_changed && !output_paths.insert(module.object_path).second) fail(module.id, "duplicate object path");
    }
    if (!symbols.empty()) for (const auto& symbol : after.symbols) {
        task_checkpoint(control);
        if (!symbols.contains(symbol.id)) continue;
        check_name(symbol.name, symbol.id);
        check_symbol_enums(symbol);
    }
    // Names and symbol geometry are proof dependencies: replay global proof rules.
    validate_folds(after, control);
    (void)function_switch_storage(after, nullptr, {}, control);
    task_progress(control, "check-structure", 1, 1);
    return true;
}

namespace {
// Features whose rules read no symbol name, apart from the weak contract, which a name edit runs in full. A
// name-only edit cannot change what they accept: they read identities, kinds, addresses, sizes and owners.
bool name_independent_feature(std::string_view feature)
{
    return feature == "weak-externals" || feature == "replicated-definitions" || feature == "generated-symbol-roles" ||
           feature == "library-modules" || feature == "grouped-section-names" || feature == "absolute-references";
}
bool proof_free_shape(const ProjectReadView& model, bool names, const NativeTaskControl* control)
{
    if (std::ranges::any_of(model.required_features(), [&](const auto& f) {
            if (f.first == toolchain_feature) return !supported_toolchain_version(f.second);
            return !((f.first == "post-link-patches" || f.first == "create-module" ||
                      (names && name_independent_feature(f.first))) && f.second == 1);
        })
        || !model.fold_groups().empty() || !model.fold_members().empty()
        || !model.comparison_units().empty() || !model.fold_emissions().empty() || !model.fold_choices().empty()) return false;
    for (const auto& document : model.extra_tables()) {
        if (!document.path.starts_with("evidence/")) continue;
        for (const auto& row : document.rows) {
            detail::task_checkpoint(control);
            if (row.size() < 2) continue;
            const std::string_view kind = row[1];
            if (kind.starts_with("function-owned-switch-storage-v") || kind.starts_with("function-owned-comparison-storage-v")
                || kind.starts_with("reference-source-classification-v") || kind.starts_with("ordinary-data-view-v")) return false;
            // Name-only weak edits stay with declarations and projections; ordinary overrides take the full path.
            if (names && kind == "weak-reference-v2") return false;
        }
    }
    return true;
}
} // namespace

bool detail::proof_free(const ProjectReadView& model, const NativeTaskControl* control)
{
    return proof_free_shape(model, false, control);
}
bool detail::name_edit_context(const ProjectReadView& model, const NativeTaskControl* control)
{
    // A mapping with none of these features takes the ordinary native path, which validate_scoped_update proves.
    const bool uses_feature = std::ranges::any_of(model.required_features(),
                                                  [](const auto& f) { return name_independent_feature(f.first); });
    return model.structurally_validated() && ProjectReadAccess::same_retained_header(model, model)
        && uses_feature && proof_free_shape(model, true, control);
}
bool detail::same_symbol_except_names(const ProjectSymbol& a, const ProjectSymbol& b) noexcept
{
    return std::tie(a.id, a.contribution_id, a.rva, a.binding, a.kind, a.size, a.type_id,
                    a.catalog_id, a.provenance, a.absolute_value, a.lead, a.absolute_module_id)
        == std::tie(b.id, b.contribution_id, b.rva, b.binding, b.kind, b.size, b.type_id,
                    b.catalog_id, b.provenance, b.absolute_value, b.lead, b.absolute_module_id);
}

namespace {
template<class T> const T* find_scoped(const ProjectRecords<T>& rows, std::string_view id, const NativeTaskControl* control)
{
    if (rows.has_id_index()) return rows.find_id(id);
    for (const auto& row : rows) { detail::task_checkpoint(control); if (row.id == id) return &row; }
    return nullptr;
}
template<class T> std::size_t scoped_position(const ProjectRecords<T>& rows, std::string_view id, const NativeTaskControl* control)
{
    if (const auto* table = detail::ProjectReadAccess::indexed_storage(rows)) return table->position(id);
    std::size_t position = 0;
    for (const auto& row : rows) { detail::task_checkpoint(control); if (row.id == id) return position; ++position; }
    throw ValidationError("scoped validation lost a record identity");
}
} // namespace

bool detail::validate_name_update(const ProjectReadView& before, const ProjectReadView& after,
    const EditorChangeScope& scope, const NativeTaskControl* control)
{
    if (!scope.modules.empty() || !scope.references.empty() || scope.symbols.empty()
        || !name_edit_context(before, control)
        || !ProjectReadAccess::same_retained_header(before, after)
        || !ProjectReadAccess::retained(before.symbols()) || !ProjectReadAccess::retained(after.symbols())
        || before.symbols().size() != after.symbols().size()) return false;
    const auto kept = []<class T>(const ProjectRecords<T>& a, const ProjectRecords<T>& b) {
        return ProjectReadAccess::same_rows(a, b) && (a.empty() || ProjectReadAccess::retained(a));
    };
    if (!kept(before.sections(),after.sections()) || !kept(before.modules(),after.modules())
        || !kept(before.contributions(),after.contributions()) || !kept(before.references(),after.references())
        || !kept(before.types(),after.types()) || !kept(before.diagnostics(),after.diagnostics())
        || !kept(before.extra_tables(),after.extra_tables()) || !kept(before.fold_groups(),after.fold_groups())
        || !kept(before.fold_members(),after.fold_members()) || !kept(before.comparison_units(),after.comparison_units())
        || !kept(before.fold_emissions(),after.fold_emissions()) || !kept(before.fold_choices(),after.fold_choices()))
        return false;
    std::map<std::size_t,const ProjectSymbol*> ordered;
    bool names_changed = false;
    // How much longer each renamed symbol's name is, in bytes.
    std::map<std::string_view,std::int64_t,std::less<>> growth;
    for (const auto& id : scope.symbols) {
        task_checkpoint(control);
        const auto* old = find_scoped(before.symbols(),id,control);
        const auto* now = find_scoped(after.symbols(),id,control);
        if (!old || !now || !same_symbol_except_names(*old,*now)) return false;
        names_changed |= old->name != now->name;
        if (old->name.size() != now->name.size())
            growth[now->id] = static_cast<std::int64_t>(now->name.size()) - static_cast<std::int64_t>(old->name.size());
        ordered.emplace(scoped_position(after.symbols(),id,control),now);
    }
    task_progress(control,"check-structure",0,1);
    for (const auto& [position,symbol] : ordered) {
        (void)position;
        check_name(symbol->name,symbol->id);
    }
    // All weak arithmetic, scopes, binding facts and provenance retain their
    // original inputs. Names can still create an implicit resolver chain:
    // run the existing complete weak validator, without flattening a Project.
    // The other features' rules read no name (see name_independent_feature),
    // so their result is the validated base's.
    if (names_changed && after.required_features().contains("weak-externals")) (void)weak_externals(after,{},control);
    // One exception: a replicated copy, and a replicated role on a symbol, keep the symbol's name, and the bytes a
    // read of the replicated records may keep count it. A longer name can pass that limit, so refuse exactly when
    // the complete check would: the base's read passed, and nothing else in the read changes.
    if (after.required_features().contains("replicated-definitions")
        && std::ranges::any_of(growth, [](const auto& g) { return g.second > 0; })) {
        bool involved = false;
        for (const auto& document : after.extra_tables()) {
            if (!document.path.starts_with("evidence/")) continue;
            for (const auto& row : document.rows) {
                task_checkpoint(control);
                if (row.size() > 2 && (row[1].starts_with("replicated-copy-v") || row[1].starts_with("replicated-role-v"))
                    && growth.contains(row[2])) involved = true;
            }
        }
        if (involved) {
            const auto read = replicated_definitions(before, {}, control);
            std::int64_t kept = static_cast<std::int64_t>(read.retained_bytes);
            for (const auto& copy : read.copies)
                if (const auto at = growth.find(copy.symbol); at != growth.end()) kept += 2 * at->second;
            for (const auto& role : read.roles)
                if (role.entity_kind == ReplicatedEntityKind::Symbol)
                    if (const auto at = growth.find(role.entity); at != growth.end()) kept += 2 * at->second;
            if (kept > static_cast<std::int64_t>(replicated_byte_limit(after)))
                throw ExportLimitError("Replicated mapping memory budget exceeded");
        }
    }
    task_progress(control,"check-structure",1,1);
    return true;
}

bool detail::validate_scoped_update(const ProjectReadView& before, const ProjectReadView& after,
                                    const EditorChangeScope& scope, const NativeTaskControl* control)
{
    if (before.required_features().contains(symbol_lead_feature) || after.required_features().contains(symbol_lead_feature)) return false;
    if (before.required_features().contains(annotation_feature) || after.required_features().contains(annotation_feature)) return false;
    if (before.required_features().contains("weak-externals") || after.required_features().contains("weak-externals")) return false;
    if (before.required_features().contains("generated-symbol-roles") || after.required_features().contains("generated-symbol-roles")) return false;
    if (before.schema_version() != after.schema_version() || before.required_features() != after.required_features()
        || before.toolchain() != after.toolchain() || !(before.diff_configuration() == after.diff_configuration())
        || before.mapping_digest() != after.mapping_digest()
        || before.sections().size() != after.sections().size() || before.modules().size() != after.modules().size()
        || before.contributions().size() != after.contributions().size() || before.symbols().size() != after.symbols().size()
        || before.references().size() != after.references().size() || before.types().size() != after.types().size()
        || before.diagnostics().size() != after.diagnostics().size() || before.extra_tables().size() != after.extra_tables().size()
        || before.fold_groups().size() != after.fold_groups().size() || before.fold_members().size() != after.fold_members().size()
        || before.comparison_units().size() != after.comparison_units().size()
        || before.fold_emissions().size() != after.fold_emissions().size()
        || before.fold_choices().size() != after.fold_choices().size()) return false;
    const auto old_modules = before.modules(), new_modules = after.modules();
    const auto old_symbols = before.symbols(), new_symbols = after.symbols();
    std::map<std::string_view, std::pair<const Module*, const Module*>> modules;
    for (const auto& id : scope.modules)
        modules.try_emplace(id, find_scoped(old_modules, id, control), find_scoped(new_modules, id, control));
    std::map<std::string_view, std::pair<const ProjectSymbol*, const ProjectSymbol*>> symbols;
    for (const auto& id : scope.symbols)
        symbols.try_emplace(id, find_scoped(old_symbols, id, control), find_scoped(new_symbols, id, control));
    bool paths_changed = false;
    // Decide eligibility before any check can throw (see the Project overload).
    for (const auto& [id, pair] : modules) {
        const auto [old_record, new_record] = pair;
        if (!old_record || !new_record || old_record->file != new_record->file) return false;
        paths_changed |= old_record->object_path != new_record->object_path;
    }
    for (const auto& [id, pair] : symbols) {
        const auto [old_record, new_record] = pair;
        if (!old_record || !new_record || old_record->contribution_id != new_record->contribution_id
            || old_record->type_id != new_record->type_id || old_record->provenance != new_record->provenance
            || old_record->absolute_module_id != new_record->absolute_module_id) return false;
    }
    // Replacement references may change state, target, addend and observed target only.
    std::vector<std::tuple<std::size_t, const ProjectReference*, bool>> references_changed;
    const auto new_references = after.references();
    if (!scope.references.empty()) {
        const auto old_references = before.references();
        std::set<std::string_view> seen;
        for (const auto& id : scope.references) {
            if (!seen.insert(id).second) continue;
            const auto* old_record = find_scoped(old_references, id, control);
            const auto* new_record = find_scoped(new_references, id, control);
            if (!old_record || !new_record || old_record->contribution_id != new_record->contribution_id
                || old_record->source != new_record->source || old_record->kind != new_record->kind
                || old_record->provenance != new_record->provenance || old_record->file != new_record->file
                || old_record->line != new_record->line || !old_record->alias_id.empty() || !new_record->alias_id.empty()) return false;
            references_changed.emplace_back(scoped_position(new_references, id, control), new_record,
                                            old_record->target_id != new_record->target_id);
        }
        std::ranges::sort(references_changed, {}, [](const auto& value) { return std::get<0>(value); });
    }
    task_progress(control, "check-structure", 0, 1);
    std::set<std::string, detail::PortablePathLess> output_paths;
    for (const auto& module : new_modules) {
        task_checkpoint(control);
        if (modules.contains(module.id)) {
            check_name(module.name, module.id);
            if (!detail::portable_relative_path(module.object_path)) fail(module.id, "invalid relative object path");
        }
        if (paths_changed && !output_paths.insert(module.object_path).second) fail(module.id, "duplicate object path");
    }
    // Table order fixes the first refusal; positions come from the revision index.
    std::vector<std::pair<std::size_t, const ProjectSymbol*>> ordered;
    ordered.reserve(symbols.size());
    for (const auto& [id, pair] : symbols) ordered.emplace_back(scoped_position(new_symbols, id, control), pair.second);
    std::ranges::sort(ordered, {}, &std::pair<std::size_t, const ProjectSymbol*>::first);
    for (const auto& [position, symbol] : ordered) {
        (void)position;
        check_name(symbol->name, symbol->id);
        check_symbol_enums(*symbol);
    }
    if (!references_changed.empty()) {
        const auto contributions = after.contributions();
        const auto target_exists = [&](std::string_view target) {
            return target.starts_with("anchor:") ? find_scoped(contributions, target.substr(7), control) != nullptr
                                                 : find_scoped(new_symbols, target, control) != nullptr;
        };
        // validate_structure's per-reference order; owner and kind are unchanged.
        for (const auto& [position, reference, target_changed] : references_changed) {
            (void)position;
            task_checkpoint(control);
            if (reference->state != ReferenceState::Accepted && reference->state != ReferenceState::Unresolved
                && reference->state != ReferenceState::Rejected) fail(reference->id, "unknown reference state");
            if (reference->contribution_id.empty() && reference->state == ReferenceState::Accepted)
                fail(reference->id, "accepted reference has no owner");
            if (target_changed && !reference->target_id.empty() && !target_exists(reference->target_id)) fail(reference->id, "missing reference target ID");
            if (reference->addend < std::numeric_limits<std::int32_t>::min()
                || reference->addend > std::numeric_limits<std::int32_t>::max()) fail(reference->id, "addend exceeds signed 32-bit subset");
        }
    }
    // proof_free(before) and unchanged fold/evidence/feature tables make fold
    // and switch-storage validation identical to the validated base.
    task_progress(control, "check-structure", 1, 1);
    return true;
}

bool detail::identity_in_use(const ProjectReadView& model, std::string_view id)
{
    if (id == model.id() || id == model.image().id) return true;
    if (find_scoped(model.sections(), id, nullptr) || find_scoped(model.modules(), id, nullptr)
        || find_scoped(model.contributions(), id, nullptr) || find_scoped(model.symbols(), id, nullptr)
        || find_scoped(model.references(), id, nullptr) || find_scoped(model.types(), id, nullptr)
        || find_scoped(model.fold_groups(), id, nullptr) || find_scoped(model.fold_members(), id, nullptr)
        || find_scoped(model.comparison_units(), id, nullptr) || find_scoped(model.fold_emissions(), id, nullptr)
        || find_scoped(model.fold_choices(), id, nullptr)) return true;
    for (const auto& table : model.extra_tables())
        for (const auto& row : table.rows) if (!row.empty() && row[0] == id) return true;
    return false;
}

bool detail::validate_row_changes(const ProjectReadView& before, const ProjectReadView& after,
                                  const RowChangeScope& scope, const NativeTaskControl* control,
                                  const ReferenceTargetCounts* targets, const AllocationRowIndex* rows)
{
    if (before.required_features().contains(symbol_lead_feature) || after.required_features().contains(symbol_lead_feature)) return false;
    if (before.required_features().contains(annotation_feature) || after.required_features().contains(annotation_feature)) return false;
    if (before.required_features().contains("weak-externals") || after.required_features().contains("weak-externals")) return false;
    if (before.required_features().contains("generated-symbol-roles") || after.required_features().contains("generated-symbol-roles")) return false;
    if (before.schema_version() != after.schema_version() || before.required_features() != after.required_features()
        || before.toolchain() != after.toolchain() || !(before.diff_configuration() == after.diff_configuration())
        || before.mapping_digest() != after.mapping_digest()
        || before.sections().size() != after.sections().size() || before.modules().size() != after.modules().size()
        || before.types().size() != after.types().size() || before.diagnostics().size() != after.diagnostics().size()
        || before.extra_tables().size() != after.extra_tables().size()
        || before.fold_groups().size() != after.fold_groups().size() || before.fold_members().size() != after.fold_members().size()
        || before.comparison_units().size() != after.comparison_units().size()
        || before.fold_emissions().size() != after.fold_emissions().size()
        || before.fold_choices().size() != after.fold_choices().size()) return false;
    // Each scoped identity is inserted, replaced or erased; decide eligibility
    // before any check can throw (see validate_scoped_update).
    const auto classify = [&]<class T>(const ProjectRecords<T>& old_rows, const ProjectRecords<T>& new_rows,
                                       const std::vector<StableId>& ids, std::vector<std::pair<std::size_t, const T*>>& written,
                                       std::set<std::string_view>& inserted, std::set<std::string_view>& erased) {
        std::set<std::string_view> seen;
        std::size_t added = 0, removed = 0;
        for (const auto& id : ids) {
            if (!seen.insert(id).second) return false;
            const auto* old_record = find_scoped(old_rows, id, control);
            const auto* new_record = find_scoped(new_rows, id, control);
            if (!old_record && !new_record) return false;
            if constexpr (std::is_same_v<T, ProjectReference>)
                if ((old_record && !old_record->alias_id.empty()) || (new_record && !new_record->alias_id.empty())) return false;
            if (new_record) {
                // Provenance needs the source tables' rules: validate globally.
                if (old_record ? old_record->provenance != new_record->provenance : !new_record->provenance.empty()) return false;
                written.emplace_back(scoped_position(new_rows, id, control), new_record);
            }
            if (!old_record) { inserted.insert(id); ++added; }
            if (!new_record) { erased.insert(id); ++removed; }
        }
        if (old_rows.size() + added != new_rows.size() + removed) return false;
        std::ranges::sort(written, {}, [](const auto& value) { return value.first; });
        return true;
    };
    std::vector<std::pair<std::size_t, const Contribution*>> contributions;
    std::vector<std::pair<std::size_t, const ProjectSymbol*>> symbols;
    std::vector<std::pair<std::size_t, const ProjectReference*>> references;
    std::set<std::string_view> new_contributions, gone_contributions, new_symbols, gone_symbols, new_references, gone_references;
    const auto new_contribution_rows = after.contributions();
    const auto new_symbol_rows = after.symbols();
    if (!classify(before.contributions(), new_contribution_rows, scope.contributions, contributions, new_contributions, gone_contributions)
        || !classify(before.symbols(), new_symbol_rows, scope.symbols, symbols, new_symbols, gone_symbols)
        || !classify(before.references(), after.references(), scope.references, references, new_references, gone_references)
        || !new_references.empty()) return false;
    task_progress(control, "check-structure", 0, 1);
    const auto new_identity = [&](std::string_view id) {
        if (id.empty() || id.starts_with("anchor:") || id.find_first_of("\r\n\0", 0, 3) != id.npos)
            fail(id, "invalid or reserved stable ID");
        if (identity_in_use(before, id)) fail(id, "duplicate stable ID");
    };
    const auto modules = after.modules();
    const auto sections = after.sections();
    // validate_structure's per-record rules in its table order.
    for (const auto& [position, contribution] : contributions) {
        (void)position;
        task_checkpoint(control);
        if (new_contributions.contains(contribution->id)) new_identity(contribution->id);
        if (!find_scoped(modules, contribution->module_id, control)) fail(contribution->id, "missing module ID");
        if (!find_scoped(sections, contribution->section_id, control)) fail(contribution->id, "missing logical section ID");
        if (contribution->size > std::numeric_limits<std::uint32_t>::max()
            || contribution->size + contribution->rva.value > (std::uint64_t{1} << 32))
            fail(contribution->id, "contribution exceeds 32-bit image coordinates");
        if (contribution->alignment && !alignment_valid(*contribution->alignment))
            fail(contribution->id, "invalid contribution alignment");
        switch (contribution->kind) {
        case SectionKind::Code: case SectionKind::ReadOnlyData: case SectionKind::Data: case SectionKind::Bss: break;
        default: fail(contribution->id, "unknown contribution kind");
        }
    }
    const auto types = after.types();
    const auto owner_exists = [&](std::string_view id) { return find_scoped(new_contribution_rows, id, control) != nullptr; };
    for (const auto& [position, symbol] : symbols) {
        (void)position;
        task_checkpoint(control);
        if (new_symbols.contains(symbol->id)) new_identity(symbol->id);
        check_name(symbol->name, symbol->id);
        if (!symbol->contribution_id.empty() && !owner_exists(symbol->contribution_id))
            fail(symbol->id, "missing symbol contribution ID");
        if (!symbol->type_id.empty() && !find_scoped(types, symbol->type_id, control)) fail(symbol->id, "missing type ID");
        check_symbol_enums(*symbol);
        if (!symbol->absolute_module_id.empty()) {
            if (!symbol->absolute_value) fail(symbol->id, "only an absolute symbol takes a module");
            if (!find_scoped(modules, symbol->absolute_module_id, control)) fail(symbol->id, "missing absolute symbol module ID");
        }
    }
    // Unwritten symbols must not name an erased allocation.
    // With an index of `before`, count what in `after` still names each erased
    // allocation: indexed rows, less scoped rows that left it, plus those that joined.
    bool symbols_name_gone = !gone_contributions.empty(), references_name_gone = !gone_contributions.empty();
    if (rows && !gone_contributions.empty()) {
        const auto old_symbols = before.symbols();
        const auto old_references = before.references(), written_references = after.references();
        symbols_name_gone = references_name_gone = false;
        for (const auto gone_id : gone_contributions) {
            const auto anchor = "anchor:" + std::string(gone_id);
            std::int64_t symbol_count = static_cast<std::int64_t>(rows->symbols(gone_id));
            for (const auto& id : scope.symbols) {
                const auto* old_record = find_scoped(old_symbols, id, control);
                const auto* new_record = find_scoped(new_symbol_rows, id, control);
                symbol_count -= old_record && old_record->contribution_id == gone_id;
                symbol_count += new_record && new_record->contribution_id == gone_id;
            }
            std::int64_t owned = static_cast<std::int64_t>(rows->owned(gone_id).size());
            std::int64_t anchored = static_cast<std::int64_t>(rows->anchored(gone_id).size());
            for (const auto& id : scope.references) {
                const auto* old_record = find_scoped(old_references, id, control);
                const auto* new_record = find_scoped(written_references, id, control);
                owned -= old_record && old_record->contribution_id == gone_id;
                owned += new_record && new_record->contribution_id == gone_id;
                anchored -= old_record && old_record->target_id == anchor;
                anchored += new_record && new_record->target_id == anchor;
            }
            symbols_name_gone = symbols_name_gone || symbol_count != 0;
            references_name_gone = references_name_gone || owned != 0 || anchored != 0;
        }
    }
    if (symbols_name_gone) for (const auto& symbol : new_symbol_rows) {
        task_checkpoint(control);
        if (gone_contributions.contains(symbol.contribution_id)) fail(symbol.id, "missing symbol contribution ID");
    }
    for (const auto& [position, reference] : references) {
        (void)position;
        task_checkpoint(control);
        if (reference->state != ReferenceState::Accepted && reference->state != ReferenceState::Unresolved
            && reference->state != ReferenceState::Rejected) fail(reference->id, "unknown reference state");
        if (reference->contribution_id.empty()) {
            if (reference->state == ReferenceState::Accepted) fail(reference->id, "accepted reference has no owner");
        } else if (!owner_exists(reference->contribution_id)) fail(reference->id, "missing reference contribution ID");
        const auto* previous = find_scoped(before.references(), reference->id, control);
        if (!reference->target_id.empty() && (!previous || previous->target_id != reference->target_id)) {
            const auto& target = reference->target_id;
            const bool exists = target.starts_with("anchor:") ? owner_exists(std::string_view(target).substr(7))
                : find_scoped(new_symbol_rows, target, control) != nullptr;
            if (!exists) fail(reference->id, "missing reference target ID");
        }
        if (reference->kind != RelocationKind::Dir32 && reference->kind != RelocationKind::Rel32)
            fail(reference->id, "unsupported relocation encoding");
        if (reference->addend < std::numeric_limits<std::int32_t>::min()
            || reference->addend > std::numeric_limits<std::int32_t>::max()) fail(reference->id, "addend exceeds signed 32-bit subset");
    }
    // Nothing else may still name an erased record.
    if (!gone_contributions.empty() || !gone_symbols.empty() || !gone_references.empty()) {
        const auto gone = [&](std::string_view id) {
            return gone_symbols.contains(id) || gone_contributions.contains(id)
                || (id.starts_with("anchor:") && gone_contributions.contains(id.substr(7)));
        };
        // With target counts, erased symbols nobody names need no reference scan;
        // a scan still finds the first failing reference in table order.
        bool scan = !gone_references.empty() || references_name_gone || (!gone_symbols.empty() && !targets);
        if (!scan && targets) for (const auto id : gone_symbols)
            if (const auto found = targets->find(id); found != targets->end() && found->second) scan = true;
        if (scan) for (const auto& reference : after.references()) {
            task_checkpoint(control);
            if (gone_contributions.contains(reference.contribution_id)) fail(reference.id, "missing reference contribution ID");
            if (gone(reference.target_id)) fail(reference.id, "missing reference target ID");
        }
        for (const auto& table : after.extra_tables()) {
            for (const auto& row : table.rows) {
                task_checkpoint(control);
                if (table.path.starts_with("aliases/") && row.size() > 1 && gone_symbols.contains(row[1]))
                    fail(row[0], "missing alias symbol ID");
                if (table.path.starts_with("evidence/") && row.size() > 2
                    && (gone_symbols.contains(row[2]) || gone_contributions.contains(row[2]) || gone_references.contains(row[2])))
                    fail(row[0], "The verification record points to an ID missing from the mapping");
            }
        }
        for (const auto& diagnostic : after.diagnostics()) {
            task_checkpoint(control);
            if (gone_symbols.contains(diagnostic.entity_id) || gone_contributions.contains(diagnostic.entity_id)
                || gone_references.contains(diagnostic.entity_id))
                fail(diagnostic.code, "diagnostic references missing entity");
        }
    }
    // proof_free(before) keeps fold and switch-storage validation unchanged.
    task_progress(control, "check-structure", 1, 1);
    return true;
}

void validate_structure(const Project& project)
{
    detail::validate_structure(project, nullptr);
}

namespace {
template<class Rows> const Module& resolve_module_rows(const Rows& modules, std::string_view value)
{
    for (const auto& module : modules) if (module.id == value) return module;
    const Module* result = nullptr;
    for (const auto& module : modules) if (module.name == value) {
        if (result) fail(value, "ambiguous module name; use its ID");
        result = &module;
    }
    if (!result) fail(value, "module not found");
    return *result;
}
}
const Module& resolve_module(const Project& project, std::string_view value)
{
    return resolve_module_rows(project.modules, value);
}
const Module& resolve_module(const ProjectReadView& project, std::string_view value)
{
    if (!project.structurally_validated()) fail(value, "module resolution requires a validated mapping");
    return resolve_module_rows(project.modules(), value);
}

StableId anchor_id(std::string_view contribution_id) { return "anchor:" + std::string(contribution_id); }

std::optional<TargetValue> project_symbol_target(const Project& project, std::string_view target_id)
{
    if (!target_id.starts_with("anchor:")) {
        for (const auto& symbol : project.symbols) if (symbol.id == target_id) {
            if (symbol.absolute_value) return TargetValue{*symbol.absolute_value, true};
            if (symbol.rva) return TargetValue{symbol.rva->value, false};
            return {};
        }
        fail(target_id, "target not found");
    }
    if (const auto rva = project_symbol_rva(project, target_id)) return TargetValue{rva->value, false};
    return {};
}

std::optional<Rva> project_symbol_rva(const Project& project, std::string_view target_id)
{
    if (target_id.starts_with("anchor:")) {
        for (const auto& c : project.contributions) if (c.id == target_id.substr(7)) return c.rva;
    } else {
        for (const auto& s : project.symbols) if (s.id == target_id) return s.absolute_value ? std::nullopt : s.rva;
    }
    fail(target_id, "target not found");
}

namespace {
// 0 proves every storage proof, 1 reuses the unchanged ones, 2 is an explicit full re-proof, which reuse doesn't lift.
thread_local int storage_proof_mode = 0;
}
detail::StorageProofReuse::StorageProofReuse() noexcept : previous_(storage_proof_mode)
{
    if (storage_proof_mode == 0) storage_proof_mode = 1;
}
detail::StorageProofReuse::~StorageProofReuse() { storage_proof_mode = previous_; }
bool detail::reuse_unchanged_storage_proofs() noexcept { return storage_proof_mode == 1; }
FullStorageReproof::FullStorageReproof() noexcept : previous_(storage_proof_mode) { storage_proof_mode = 2; }
FullStorageReproof::~FullStorageReproof() { storage_proof_mode = previous_; }

std::vector<Diagnostic> check_project(const Project& project, std::string_view module_id, const PeImage* image,
                                      const NativeTaskControl* control, std::vector<FunctionSwitchStorage>* verified_storage)
{
    const detail::StorageProofReuse reuse;
    detail::validate_structure(project, control);
    if (image) {
        for (const auto& symbol : project.symbols)
            if (symbol.lead) detail::validate_symbol_lead_image(symbol, *image);
        detail::validate_claim_image(project, *image, control);
    }
    return detail::check_validated_project(project, module_id, image, control, verified_storage);
}

std::vector<Diagnostic> detail::check_validated_project(const Project& project, std::string_view module_id, const PeImage* image,
                                                        const NativeTaskControl* control, std::vector<FunctionSwitchStorage>* verified_storage,
                                                        std::span<const std::string_view> dependency_roots, bool dependencies_only,
                                                        std::shared_ptr<const PostLinkPatchSet> compiler,
                                                        bool for_export)
{
    if (verified_storage) verified_storage->clear();
    if (!module_id.empty()) module_id = resolve_module(project, module_id).id;
    const Index index(project, control);
    std::optional<WeakExternalModel> weak_model;
    const auto weak = [&]() -> const WeakExternalModel& {
        if (!weak_model) weak_model = weak_externals(project, {}, control);
        return *weak_model;
    };
    std::unordered_set<std::string_view> closure;
    if (!dependencies_only) {
        std::unordered_set<std::string_view> used_aliases;
        for (const auto& c : project.contributions) {
            detail::task_checkpoint(control);
            if (module_id.empty() || c.module_id == module_id) closure.insert(c.id);
        }
        for (const auto& s : project.symbols) {
            detail::task_checkpoint(control);
            // The module's object also defines the absolute symbols that record it as their module.
            if (closure.contains(s.contribution_id)
                || (s.absolute_value && !s.absolute_module_id.empty() && (module_id.empty() || s.absolute_module_id == module_id)))
                closure.insert(s.id);
        }
        for (const auto& r : project.references) {
            detail::task_checkpoint(control);
            if (!index.contributions.contains(r.contribution_id)
                || (!module_id.empty() && index.contributions.at(r.contribution_id)->module_id != module_id)) continue;
            closure.insert(r.id);
            if (r.state != ReferenceState::Rejected) {
                closure.insert(r.target_id);
                if (const auto* c = index.target_contribution(r.target_id)) closure.insert(c->id);
                if (!r.alias_id.empty()) used_aliases.insert(r.alias_id);
            }
        }
        if (!used_aliases.empty())
            for (const auto& declaration : weak().declarations)
                if (used_aliases.contains(declaration.id)) {
                    closure.insert(declaration.id);
                    closure.insert(declaration.module_id);
                }
    }
    for (const auto id : dependency_roots) {
        detail::task_checkpoint(control);
        closure.insert(id);
        if (const auto* c = index.target_contribution(id)) closure.insert(c->id);
    }
    auto relevant = [&](std::string_view id) { return (!dependencies_only && module_id.empty()) || closure.contains(id); };
    std::vector<Diagnostic> result;
    for (const auto& d : project.diagnostics) {
        detail::task_checkpoint(control);
        if ((!dependencies_only && (module_id.empty() || d.module_id == module_id)) || (!d.entity_id.empty() && closure.contains(d.entity_id))
            || (d.module_id.empty() && d.entity_id.empty())) result.push_back(d);
    }
    auto report = [&](Severity severity, std::string code, std::string_view id, std::string_view owner, std::string message) {
        result.push_back({severity, std::move(code), std::string(id), std::string(owner), std::move(message)});
    };
    if (image && (image->sha256() != project.image.sha256 || image->image_base() != project.image.image_base
        || image->image_size() != project.image.image_size))
        report(Severity::Error, "image-mismatch", {}, {}, "Executable identity or PE layout does not match the project");
    const bool post_link=project.required_features.contains("post-link-patches");
    const bool image_matches=image && image->sha256()==project.image.sha256 && image->image_base()==project.image.image_base &&
        image->image_size()==project.image.image_size;
    bool compiler_proofs_safe=!post_link;
    if(post_link && image_matches) {
        try {
            if(!compiler) {
                const auto mapping=post_link_mapping(project,{},control);
                compiler=std::make_shared<const PostLinkPatchSet>(capture_post_link_patches(*image,mapping.image_sha256(),mapping.patches(),{},control));
            }
            if(compiler->image_sha256()!=image->sha256())throw ValidationError("The recorded compiler bytes are from a different image");
            try {validate_compiler_proof_basis(project,*compiler,control);compiler_proofs_safe=true;}
            catch(const ExportLimitError&){throw;}
            catch(const ValidationError& error){report(Severity::Error,"post-link-proof-basis",{},module_id,error.what());}
        } catch(const ExportLimitError&){throw;}
        catch(const ValidationError& error){compiler.reset();report(Severity::Error,"post-link-patch-backing",{},{},error.what());}
    } else if(compiler) {
        compiler.reset();report(Severity::Error,"post-link-byte-basis",{},module_id,"The recorded compiler bytes do not match the mapping and image");
    }
    // COMDAT output is keyed on the one external symbol whose owned range starts the contribution.
    std::map<std::string_view, std::pair<std::size_t, bool>> comdat_keys;
    if (std::ranges::any_of(project.contributions, &Contribution::comdat))
        for (const auto& s : project.symbols) {
            detail::task_checkpoint(control);
            if (s.binding != SymbolBinding::External || s.contribution_id.empty()) continue;
            auto& [count, at_start] = comdat_keys[s.contribution_id];
            ++count;
            if (const auto owner = index.contributions.find(s.contribution_id);
                owner != index.contributions.end() && s.rva && s.extent_start() == owner->second->rva)
                at_start = true;
        }
    // The symbols of each COMMON allocation.
    std::map<std::string_view, std::vector<const ProjectSymbol*>> common_symbols;
    for (const auto& c : project.contributions) if (c.common) common_symbols.try_emplace(c.id);
    if (!common_symbols.empty()) {
        for (const auto& s : project.symbols) {
            detail::task_checkpoint(control);
            if (const auto owner = common_symbols.find(s.contribution_id); owner != common_symbols.end()) owner->second.push_back(&s);
        }
    }
    // What would not survive as COMMON symbols, whose only facts in an object are a name and a size.
    const auto common_problems = [&](const Contribution& c) {
        const auto problem = [&](std::string_view id, std::string message) {
            report(Severity::Error, "common", id, c.module_id, std::move(message));
        };
        if (c.kind != SectionKind::Bss) problem(c.id, "A COMMON allocation must have the kind BSS");
        if (c.comdat) problem(c.id, "An allocation cannot be both COMMON and COMDAT. Clear one of the two");
        auto& symbols = common_symbols.at(c.id);
        if (symbols.empty()) {
            problem(c.id, "A COMMON allocation needs at least one symbol, because an object defines COMMON storage only by its symbols");
            return;
        }
        std::ranges::sort(symbols, {}, [](const auto* s) { return std::pair{s->rva ? s->rva->value : 0, std::string_view(s->id)}; });
        const auto end = std::uint64_t{c.rva.value} + c.size;
        auto covered = std::uint64_t{c.rva.value};
        bool known = true; // Whether covered is where the symbols end so far.
        for (const auto* s : symbols) {
            if (s->binding != SymbolBinding::External || s->kind != SymbolKind::Data)
                problem(s->id, "Symbol " + s->name + " is in a COMMON allocation, so it must be external data");
            if (s->lead) problem(s->id, "Symbol " + s->name + " is in a COMMON allocation, so it cannot have a lead");
            if (!s->size || !*s->size)
                problem(s->id, "Symbol " + s->name + " is in a COMMON allocation and has no size. Set it: the object states the size of each COMMON symbol");
            if (!s->rva || !s->size || !*s->size) { known = false; continue; }
            const auto start = std::uint64_t{s->rva->value};
            if (start < covered && start >= c.rva.value) problem(s->id, "Symbol " + s->name + " overlaps another symbol of its COMMON allocation");
            else if (known && start > covered && start - covered >= common_alignment_limit)
                problem(c.id, std::to_string(start - covered) + " bytes before symbol " + s->name
                              + " belong to no symbol. Only alignment filler shorter than 32 bytes can be between COMMON symbols");
            const bool fits = start <= end && *s->size <= end - start;
            if (!fits) problem(s->id, "Symbol " + s->name + " ends after its COMMON allocation");
            covered = std::max(covered, fits ? start + *s->size : end);
            known = true;
        }
        if (known && covered < end && end - covered >= common_alignment_limit)
            problem(c.id, std::to_string(end - covered) + " bytes at the end of this COMMON allocation belong to no symbol."
                          " Only alignment filler shorter than 32 bytes can follow a COMMON symbol");
    };
    std::size_t checked = 0;
    for (const auto& c : project.contributions) {
        detail::task_checkpoint(control);
        if (checked % 256 == 0) detail::task_progress(control, "check-contributions", checked, project.contributions.size());
        ++checked;
        if (!relevant(c.id)) continue;
        const auto* section = index.sections.at(c.section_id);
        if (c.rva.value < section->start.value || std::uint64_t{c.rva.value} + c.size > section->end)
            report(Severity::Error, "logical-boundary", c.id, c.module_id, "Contribution crosses its logical section boundary");
        if (std::uint64_t{c.rva.value} + c.size > project.image.image_size)
            report(Severity::Error, "image-boundary", c.id, c.module_id, "Contribution exceeds SizeOfImage");
        if (c.comdat) {
            const auto key = comdat_keys.find(c.id);
            if (c.kind == SectionKind::Bss)
                report(Severity::Error, "comdat", c.id, c.module_id, "COMDAT BSS contribution is outside the writer subset");
            else if (key == comdat_keys.end() || key->second != std::pair<std::size_t, bool>{1, true})
                report(Severity::Error, "comdat", c.id, c.module_id,
                       "A COMDAT contribution must contain exactly one external symbol at its start");
        }
        if (c.common) common_problems(c);
        if (!c.alignment && (module_id.empty() || c.module_id == module_id)) report(Severity::Warning, "unknown-alignment", c.id, c.module_id, "Comparison export uses alignment 1; recovered alignment is unknown");
        if (image && c.kind == SectionKind::Bss && c.size) {
            bool nonzero = false;
            const auto examine = [&](std::uint32_t rva, std::uint32_t raw, std::uint32_t size) {
                const auto start = std::max(std::uint64_t{c.rva.value}, std::uint64_t{rva});
                const auto end = std::min(std::uint64_t{c.rva.value} + c.size, std::uint64_t{rva} + size);
                if (start < end) {
                    const auto first = std::uint64_t{raw} + start - rva;
                    const auto count = end - start;
                    if (first > image->bytes().size() || count > image->bytes().size() - first)
                        throw ValidationError("Invalid in-memory PE backing");
                    if(compiler) {
                        for(std::uint64_t offset=0;offset<count && !nonzero;) {
                            task_checkpoint(control);const auto chunk=std::min<std::uint64_t>(65536,count-offset);
                            const auto bytes=export_bytes(*image,compiler,Rva{static_cast<std::uint32_t>(start+offset)},chunk,control);
                            nonzero=std::ranges::any_of(bytes,[](auto value){return value!=std::byte{0};});offset+=chunk;
                        }
                    } else {
                        const auto bytes = std::span(image->bytes()).subspan(static_cast<std::size_t>(first), static_cast<std::size_t>(count));
                        for (std::size_t offset = 0; offset < bytes.size() && !nonzero; ++offset) {
                            if (offset % 4096 == 0) detail::task_checkpoint(control);
                            nonzero = bytes[offset] != std::byte{0};
                        }
                    }
                }
            };
            try {
                examine(0, 0, image->header_size());
                for (const auto& physical : image->sections()) examine(physical.rva, physical.raw_offset, physical.raw_size);
            } catch(const ExportLimitError&){throw;}
            catch(const ValidationError& error){
                if(!compiler)throw;
                report(Severity::Error,"post-link-bss-basis",c.id,c.module_id,error.what());
            }
            if (nonzero) report(Severity::Error, "nonzero-bss-backing", c.id, c.module_id, "BSS classification would discard nonzero input bytes");
        }
        if (image && c.kind != SectionKind::Bss && c.size && !image->file_offset(c.rva, c.size))
            report(Severity::Error, "unbacked-initialized-data", c.id, c.module_id,
                   c.kind != SectionKind::Code && section_fill(*image, c.rva.value, std::uint64_t{c.rva.value} + c.size) == SectionFill::ZeroFilled
                       ? "Initialized contribution lies wholly past its section's stored bytes (SizeOfRawData), where loading "
                         "fills zeros: the original has no initializer here. Set its kind to BSS"
                       : "Initialized contribution has no complete file backing");
    }
    detail::task_progress(control, "check-contributions", checked, project.contributions.size());
    std::vector<const Contribution*> ordered;
    for (const auto& c : project.contributions) { detail::task_checkpoint(control); if (c.size) ordered.push_back(&c); }
    std::ranges::sort(ordered, {}, [](auto* c) { return c->rva.value; });
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        detail::task_checkpoint(control);
        if (i % 256 == 0) detail::task_progress(control, "check-overlaps", i, ordered.size());
        const auto* left = ordered[i];
        const auto end = std::uint64_t{left->rva.value} + left->size;
        for (auto j = i + 1; j < ordered.size() && ordered[j]->rva.value < end; ++j) {
            detail::task_checkpoint(control);
            const auto* right = ordered[j];
            if (relevant(left->id) || relevant(right->id)) {
                // The shared bytes, as addresses in the image.
                const auto va = [&](std::uint64_t rva) {
                    char text[24] = "0x";
                    const auto at = std::to_chars(text + 2, text + sizeof text, project.image.image_base + rva, 16);
                    return std::string(text, at.ptr);
                };
                const auto shared_end = std::min(end, std::uint64_t{right->rva.value} + right->size);
                report(Severity::Error, "overlapping-contributions", left->id, left->module_id,
                       "Overlaps contribution " + right->id + " at [" + va(right->rva.value) + ", " + va(shared_end) + ")");
            }
        }
    }
    detail::task_progress(control, "check-overlaps", ordered.size(), ordered.size());
    if (!common_symbols.empty() && !dependencies_only) {
        // Alignment filler after a COMMON symbol is made by LINK. An allocation for it exports as a section of its own,
        // which takes space in addition to the filler.
        std::unordered_set<std::string_view> used, rejected;
        for (const auto& s : project.symbols) if (!s.contribution_id.empty()) used.insert(s.contribution_id);
        for (const auto& r : project.references) {
            auto& ids = r.state == ReferenceState::Rejected ? rejected : used;
            if (!r.contribution_id.empty()) ids.insert(r.contribution_id);
            if (r.target_id.starts_with("anchor:")) ids.insert(std::string_view(r.target_id).substr(7));
        }
        const auto end_of = [](const Contribution& c) { return std::uint64_t{c.rva.value} + c.size; };
        // Where the last symbol of a COMMON allocation ends, if its symbols show that.
        const auto symbols_end = [&](const Contribution& c) -> std::optional<std::uint64_t> {
            std::optional<std::uint64_t> last;
            for (const auto* s : common_symbols.at(c.id)) {
                if (!s->rva || s->rva->value < c.rva.value || s->rva->value > end_of(c) || !s->size || !*s->size
                    || *s->size > end_of(c) - s->rva->value) return {};
                last = std::max(last.value_or(0), s->rva->value + *s->size);
            }
            return last;
        };
        for (std::size_t i = 0; i < ordered.size(); ++i) {
            detail::task_checkpoint(control);
            const auto& common = *ordered[i];
            if (!common.common) continue;
            // The filler allocations in a row, and how many of them the COMMON allocation can cover.
            std::vector<const Contribution*> filler;
            for (auto end = end_of(common); i + 1 < ordered.size(); end = end_of(*ordered[++i])) {
                detail::task_checkpoint(control);
                const auto* c = ordered[i + 1];
                if (c->common || c->rva.value != end || c->kind != SectionKind::Bss || c->size >= common_alignment_limit || used.contains(c->id)) break;
                filler.push_back(c);
            }
            if (filler.empty()) continue;
            const auto last = symbols_end(common);
            const auto section_end = index.sections.at(common.section_id)->end;
            const auto covers = static_cast<std::size_t>(std::ranges::find_if(filler, [&](const auto* c) {
                return !last || end_of(*c) - *last >= common_alignment_limit || end_of(*c) > section_end;
            }) - filler.begin());
            const auto blocked = std::find_if(filler.begin(), filler.begin() + covers,
                                              [&](const auto* c) { return rejected.contains(c->id); });
            for (std::size_t n = 0; n < filler.size(); ++n) {
                const auto* c = filler[n];
                if (!module_id.empty() && c->module_id != module_id) continue;
                auto message = "This allocation has no symbol and follows COMMON allocation " + common.id
                    + ", so it is probably alignment filler that the linker makes itself. The export writes it as an ordinary BSS section. ";
                if (n < covers && blocked != filler.begin() + covers) {
                    message += "First review the struck-out relocations in or targeting " + (*blocked)->id
                        + ". To delete a saved relocation, use op = \"relocation\" with remove = true";
                } else if (n < covers) {
                    if (covers == 1) message += "Remove it, and in the same edit set the size of ";
                    else {
                        message += "Remove";
                        for (std::size_t k = 0; k < covers; ++k) message += (k == 0 ? " " : k + 1 == covers ? " and " : ", ") + filler[k]->id;
                        message += ", and in the same edit set the size of ";
                    }
                    message += common.id + " to " + std::to_string(end_of(*filler[covers - 1]) - common.rva.value)
                        + ", so that the COMMON allocation covers these bytes";
                } else message += "The COMMON allocation cannot be made longer to cover it: "
                    + std::string(!last ? "its symbols do not show where it ends"
                        : end_of(*c) > section_end ? "it would cross its logical section boundary"
                        : "32 bytes or more would belong to no symbol")
                    + ". Look for a missing symbol here, and review the boundaries of these allocations";
                report(Severity::Warning, "common-filler", c->id, c->module_id, std::move(message));
            }
        }
        if (project.required_features.contains("weak-externals")) {
            const auto weak = weak_externals(project, {}, control);
            for (const auto& d : weak.declarations) {
                detail::task_checkpoint(control);
                if (d.fallback_kind != WeakFallbackKind::Symbol || (!module_id.empty() && d.module_id != module_id)) continue;
                const auto owner = index.contributions.find(index.symbols.at(d.fallback_id)->contribution_id);
                if (owner == index.contributions.end() || !owner->second->common || owner->second->module_id != d.module_id) continue;
                // Another object of the module refers to the symbol as an external, which LINK accepts.
                if (d.unit_kind == WeakUnitKind::Unit) {
                    const auto unit = std::ranges::find(project.comparison_units, d.unit_id, &ComparisonUnit::id);
                    const auto owner_module = std::ranges::find(project.modules, d.module_id, &Module::id);
                    if (unit == project.comparison_units.end() || owner_module == project.modules.end()
                        || (std::ranges::count(project.comparison_units, d.module_id, &ComparisonUnit::module_id) > 1
                            && unit->object_path != owner_module->object_path)) continue;
                }
                report(Severity::Error, "common", d.id, d.module_id, "The default of weak external " + d.name + " is COMMON symbol "
                    + d.fallback_name + " of the same object, which an object cannot express. Choose another default, or clear COMMON");
            }
        }
    }
    checked = 0;
    for (const auto& s : project.symbols) {
        detail::task_checkpoint(control);
        if (checked % 256 == 0) detail::task_progress(control, "check-symbols", checked, project.symbols.size());
        ++checked;
        if (!relevant(s.id)) continue;
        if (s.rva && s.rva->value >= project.image.image_size)
            report(Severity::Error, "symbol-image-boundary", s.id, {}, "Symbol lies outside SizeOfImage");
        if (!s.contribution_id.empty()) {
            const auto* c = index.contributions.at(s.contribution_id);
            if (!s.rva || s.rva->value < c->rva.value || std::uint64_t{s.rva->value} > std::uint64_t{c->rva.value} + c->size)
                report(Severity::Error, "symbol-owner", s.id, c->module_id, "Symbol is outside its declared contribution");
        }
    }
    detail::task_progress(control, "check-symbols", checked, project.symbols.size());
    if (!dependencies_only) {
        // Exported objects link by name, so two defined global symbols of one name clash at link (C33).
        // Replicated copies share their name by design and are left to their own group checks.
        std::unordered_set<std::string> copies;
        if (project.required_features.contains("replicated-definitions")) {
            auto definitions = replicated_definitions(project, {}, control);
            for (auto& copy : definitions.copies) copies.insert(std::move(copy.symbol));
        }
        // An absolute symbol with a defining module is a definition in that module's object too.
        const auto defining_module = [&](const ProjectSymbol& s) -> const std::string& {
            return s.contribution_id.empty() ? s.absolute_module_id : index.contributions.at(s.contribution_id)->module_id;
        };
        std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> globals;
        for (const auto& s : project.symbols)
            if (s.binding != SymbolBinding::Local && (!s.contribution_id.empty() || (s.absolute_value && !s.absolute_module_id.empty()))
                && !copies.contains(s.id)) globals[s.name].push_back(&s);
        for (const auto& [name, defined] : globals) {
            if (defined.size() < 2) continue;
            // LINK takes a COMMON symbol beside another definition of its name in a section, COMMON or not, without an
            // error. It allocates the storage once, so two mapped ranges still cannot both come from that link. Beside an
            // absolute definition it fails when the COMMON symbol comes first, so that is still a clash.
            const auto is_common = [&](const ProjectSymbol& s) { return !common_symbols.empty() && common_symbols.contains(s.contribution_id); };
            const auto clash = [&](const ProjectSymbol& a, const ProjectSymbol& b) {
                return !(is_common(a) && !b.contribution_id.empty()) && !(is_common(b) && !a.contribution_id.empty());
            };
            for (const auto* s : defined) {
                const auto& owner = defining_module(*s);
                if (!module_id.empty() && owner != module_id) continue;
                const auto found = std::ranges::find_if(defined, [&](const auto* d) { return d != s && clash(*s, *d); });
                if (found == defined.end()) {
                    const auto* other = defined.front() == s ? defined[1] : defined.front();
                    if (is_common(*s))
                        report(Severity::Warning, "common-name", s->id, owner,
                               "COMMON symbol " + s->name + " is also defined by " + other->id + " in module "
                                   + defining_module(*other) + ". The linker allocates one storage for the name, so one of the two ranges has no storage of its own");
                    continue;
                }
                const auto* other = *found;
                report(Severity::Error, "duplicate-global-name", s->id, owner,
                       "Global name " + s->name + " is also defined by " + other->id + " in module "
                           + defining_module(*other) + "; the two would clash at link");
            }
        }
        // An enabled emission of an external fold member defines its name in its unit's object too. Copies of one
        // member in several units are left to the fold checks; an absolute definition of that name clashes with each.
        // For an export, only what it writes counts; see export_name_clashes.
        std::unordered_map<std::string_view, const ProjectSymbol*> absolutes;
        if (!for_export && !project.fold_emissions.empty())
            for (const auto& [name, defined] : globals)
                for (const auto* s : defined)
                    if (s->contribution_id.empty()) {
                        absolutes.emplace(name, s);
                        break;
                    }
        if (!absolutes.empty()) {
            std::unordered_map<std::string_view, const ComparisonUnit*> units;
            for (const auto& u : project.comparison_units) units.emplace(u.id, &u);
            std::unordered_map<std::string_view, const FoldMember*> members;
            for (const auto& m : project.fold_members) members.emplace(m.id, &m);
            for (const auto& e : project.fold_emissions) {
                detail::task_checkpoint(control);
                const auto member = members.find(e.member_id);
                const auto unit = units.find(e.unit_id);
                if (!e.enabled || member == members.end() || unit == units.end()
                    || member->second->binding == SymbolBinding::Local) continue;
                const auto absolute = absolutes.find(member->second->name);
                if (absolute == absolutes.end()) continue;
                auto clash = fold_name_clash(*absolute->second, e, unit->second->module_id);
                if (module_id.empty() || clash.first.module_id == module_id) result.push_back(std::move(clash.first));
                if (module_id.empty() || clash.second.module_id == module_id) result.push_back(std::move(clash.second));
            }
        }
        // A library alias does nothing where the mapping defines its name: the link finds that definition first.
        if (project.required_features.contains("weak-externals")) {
            std::unordered_map<std::string_view, const WeakExternalDeclaration*> aliases;
            for (const auto& d : weak().declarations)
                if (d.link_visible) aliases.emplace(d.name, &d);
            if (!aliases.empty())
                for (const auto& s : project.symbols) {
                    detail::task_checkpoint(control);
                    const auto alias = aliases.find(s.name);
                    if (alias == aliases.end() || (!s.rva && !s.absolute_value)) continue;
                    const auto owner = index.contributions.find(s.contribution_id);
                    // The module that defines the symbol, an absolute symbol's own module included; an absolute
                    // symbol without one is reported with the alias.
                    const auto& module = owner != index.contributions.end() ? owner->second->module_id
                        : !s.absolute_module_id.empty() ? s.absolute_module_id : alias->second->module_id;
                    if (!module_id.empty() && module != module_id) continue;
                    report(Severity::Warning, "library-alias-defined", s.id, module,
                           "Symbol " + s.name + " has an address, so the library alias " + s.name + " (default "
                               + alias->second->fallback_name + ", record " + alias->second->id
                               + ") has no effect. If this symbol is the library's own code, rename it to the "
                                 "library's real name");
                }
            // For a relocation that uses the alias, only a definition that another object can see matters.
            std::unordered_map<std::string_view, const WeakExternalDeclaration*> used;
            if (std::ranges::any_of(project.references, [](const ProjectReference& r) { return !r.alias_id.empty(); }))
                for (const auto& d : weak().declarations)
                    if (d.link_visible) used.emplace(d.id, &d);
            if (!used.empty()) {
                // Who defines each alias's name: a symbol, or a folded member that a unit's object emits.
                std::unordered_map<std::string_view, std::string> definitions;
                for (const auto& s : project.symbols)
                    if (aliases.contains(s.name) && s.binding != SymbolBinding::Local
                        && (!s.contribution_id.empty() || (s.absolute_value && !s.absolute_module_id.empty())))
                        definitions.emplace(s.name, "symbol " + s.id);
                std::unordered_map<std::string_view, const FoldMember*> members;
                for (const auto& m : project.fold_members)
                    if (m.binding != SymbolBinding::Local && aliases.contains(m.name)) members.emplace(m.id, &m);
                if (!members.empty())
                    for (const auto& e : project.fold_emissions)
                        if (const auto member = members.find(e.member_id); e.enabled && member != members.end())
                            definitions.emplace(member->second->name, "folded member " + member->second->id);
                if (!definitions.empty())
                    for (const auto& r : project.references) {
                        detail::task_checkpoint(control);
                        if (r.alias_id.empty() || r.state == ReferenceState::Rejected) continue;
                        const auto owner = index.contributions.find(r.contribution_id);
                        if (owner == index.contributions.end() || (!module_id.empty() && owner->second->module_id != module_id)) continue;
                        const auto& alias = *used.at(r.alias_id);
                        const auto definition = definitions.find(alias.name);
                        if (definition == definitions.end()) continue;
                        report(Severity::Warning, "reference-alias-defined", r.id, owner->second->module_id,
                               "This relocation uses the library alias " + alias.name + " of " + alias.fallback_name + ", but "
                                   + definition->second + " defines " + alias.name
                                   + ", so the link uses that definition. Clear the alias or rename the definition");
                    }
            }
        }
    }
    checked = 0;
    // The modules that refer to each static without a module. The static belongs to one object, so one module that refers
    // to it can be that object's, and an export refers to it as an external until then. With an external of the same name,
    // the link would take that one.
    std::optional<std::unordered_map<std::string_view, std::unordered_set<std::string_view>>> static_users;
    std::unordered_set<std::string_view> taken_names;
    const auto one_user = [&](const ProjectSymbol& s) {
        if (!static_users) {
            static_users.emplace();
            for (const auto& r : project.references) {
                if (r.state != ReferenceState::Accepted) continue;
                const auto target = index.symbols.find(r.target_id);
                if (target == index.symbols.end() || target->second->binding != SymbolBinding::Local || !target->second->contribution_id.empty()) continue;
                if (const auto owner = index.contributions.find(r.contribution_id); owner != index.contributions.end())
                    (*static_users)[target->second->id].insert(owner->second->module_id);
            }
            std::unordered_set<std::string_view> names;
            for (const auto& [id, users] : *static_users) names.insert(index.symbols.at(id)->name);
            for (const auto& other : project.symbols)
                if (other.binding != SymbolBinding::Local && names.contains(other.name)) taken_names.insert(other.name);
        }
        return static_users->at(s.id).size() == 1 && !taken_names.contains(s.name);
    };
    std::unordered_map<std::string_view, std::vector<const ProjectReference*>> fields;
    for (const auto& r : project.references) {
        detail::task_checkpoint(control);
        if (checked % 256 == 0) detail::task_progress(control, "check-references", checked, project.references.size());
        ++checked;
        const auto owner = index.contributions.find(r.contribution_id);
        const bool own_source = owner != index.contributions.end() && (module_id.empty() || owner->second->module_id == module_id);
        if (dependencies_only || (!own_source && !module_id.empty()) || r.state == ReferenceState::Rejected) continue;
        if (r.state == ReferenceState::Unresolved) {
            report(Severity::Error, "unresolved-reference", r.id, own_source ? owner->second->module_id : "", "This relocation is undecided from an older version. Run diffzilla convert-relocations PROJECT before making changes.");
            continue;
        }
        if (owner == index.contributions.end()) {
            report(Severity::Error, "relocation-without-owner", r.id, "", "This relocation has no owner. Add it to an allocation or strike it out.");
            continue;
        }
        const bool has_target = r.target_id.starts_with("anchor:")
            ? index.contributions.contains(std::string_view(r.target_id).substr(7)) : index.symbols.contains(r.target_id);
        if (!has_target) {
            report(Severity::Error, "relocation-without-target", r.id, owner->second->module_id,
                "This relocation has no target. Add a name at the address or strike out the relocation.");
            continue;
        }
        const auto* c = owner->second;
        if (c->kind == SectionKind::Bss || r.source.value < c->rva.value
            || std::uint64_t{r.source.value} + 4 > std::uint64_t{c->rva.value} + c->size)
            report(Severity::Error, "relocation-field", r.id, c->module_id, "Four-byte source field is outside initialized contribution storage");
        fields[c->id].push_back(&r);
        if (image && r.observed_absolute_value && image->file_offset(r.source, 4)) {
            const auto bytes = image->read(r.source, 4);
            std::uint32_t field = 0;
            for (unsigned i = 0; i < 4; ++i) field |= std::to_integer<std::uint32_t>(bytes[i]) << (i * 8);
            if (field != *r.observed_absolute_value) report(Severity::Error, "observation-mismatch", r.id, c->module_id, "Saved absolute observation does not match input field");
        }
        if (image && r.observed_target && image->file_offset(r.source, 4)) {
            const auto bytes = image->read(r.source, 4);
            std::uint32_t field = 0;
            for (unsigned i = 0; i < 4; ++i) field |= std::to_integer<std::uint32_t>(bytes[i]) << (i * 8);
            const auto decoded = r.kind == RelocationKind::Dir32 ? field - image->image_base() : r.source.value + 4u + field;
            if (decoded != r.observed_target->value)
                report(Severity::Error, "observation-mismatch", r.id, c->module_id, "Saved observation does not match the input relocation field");
        }
        if (auto target = index.symbols.find(r.target_id); target != index.symbols.end()) {
            const auto* s = target->second;
            const auto defining = index.contributions.find(s->contribution_id);
            if (s->binding == SymbolBinding::Local && (defining == index.contributions.end() ? !one_user(*s) : defining->second->module_id != c->module_id))
                report(Severity::Error, "external-local-symbol", r.id, c->module_id, "Reference targets a local symbol outside its module");
        }
        if (r.target_id.starts_with("anchor:") && index.target_contribution(r.target_id)->common)
            report(Severity::Error, "common", r.id, c->module_id, "This relocation targets the start of COMMON allocation "
                + std::string(r.target_id.substr(7)) + ", but an object can refer only to a COMMON symbol. Rebind it to a symbol there");
        const auto target_rva = r.target_id.starts_with("anchor:")
            ? std::optional<Rva>{index.target_contribution(r.target_id)->rva}
            : index.symbols.at(r.target_id)->rva;
        if (target_rva) {
            const auto current = std::int64_t{target_rva->value} + r.addend;
            if (current < 0 || current > std::numeric_limits<std::uint32_t>::max())
                report(Severity::Error, "target-overflow", r.id, c->module_id, "Current intended target does not fit an RVA");
        }
    }
    detail::task_progress(control, "check-references", checked, project.references.size());
    for (auto& [id, entries] : fields) {
        detail::task_checkpoint(control);
        std::ranges::sort(entries, {}, [](auto* r) { return r->source.value; });
        for (std::size_t i = 1; i < entries.size(); ++i) {
            detail::task_checkpoint(control);
            if (entries[i]->source.value - entries[i - 1]->source.value < 4)
                report(Severity::Error, "overlapping-relocations", entries[i]->id, index.contributions.at(id)->module_id, "Relocation fields overlap");
        }
    }
    if (!dependencies_only && image && image->sha256() == project.image.sha256 && image->image_base() == project.image.image_base
        && image->image_size() == project.image.image_size) {
        if (post_link && compiler) {
            try {
                const auto& patches = *compiler;
                std::size_t patch_diagnostics = 0;
                const auto patch_report = [&](std::string code, const ProjectReference& reference, const Contribution& owner,
                                              const char* message) {
                    if (patch_diagnostics < 256) {
                        report(Severity::Error, std::move(code),
                               reference.id.size() <= 4096 ? std::string_view(reference.id) : std::string_view{},
                               owner.module_id.size() <= 4096 ? std::string_view(owner.module_id) : std::string_view{}, message);
                        ++patch_diagnostics;
                    } else if (patch_diagnostics == 256) {
                        report(Severity::Error, "post-link-reference-diagnostics-truncated", {}, module_id,
                               "Additional post-link reference diagnostics omitted");
                        ++patch_diagnostics;
                    }
                };
                for (const auto& reference : project.references) {
                    task_checkpoint(control);
                    if (reference.state != ReferenceState::Accepted)
                        continue;
                    const auto owner = index.contributions.find(reference.contribution_id);
                    if (owner == index.contributions.end() || (!module_id.empty() && owner->second->module_id != module_id))
                        continue;
                    const auto& contribution = *owner->second;
                    if (contribution.kind == SectionKind::Bss || reference.source.value < contribution.rva.value ||
                        std::uint64_t(reference.source.value) + 4 > std::uint64_t(contribution.rva.value) + contribution.size)
                        continue;
                    std::optional<TargetValue> target;
                    if (reference.target_id.starts_with("anchor:")) {
                        if (const auto* anchor = index.target_contribution(reference.target_id))
                            target = TargetValue{anchor->rva};
                    } else if (const auto symbol = index.symbols.find(reference.target_id); symbol != index.symbols.end()) {
                        if (symbol->second->absolute_value)
                            target = TargetValue{*symbol->second->absolute_value, true};
                        else if (symbol->second->rva)
                            target = TargetValue{*symbol->second->rva};
                    }
                    try {
                        const auto audit = audit_post_link_reference(*image, patches, reference, target, {}, control);
                        if (audit.patches.empty())
                            continue;
                        if (!audit.compiler_value)
                            patch_report("post-link-preimage-unknown", reference, contribution,
                                         "Accepted field intersects an unknown compiler preimage");
                        if (audit.invalid_intent)
                            patch_report("post-link-reference-intent", reference, contribution,
                                         "The accepted relocation cannot be resolved from the compiler bytes as an i386 address");
                        else if (!audit.expected_value)
                            patch_report("post-link-target-unknown", reference, contribution,
                                         "Accepted compiler-preimage field needs an original target value");
                        else if (audit.intent_matches && !*audit.intent_matches)
                            patch_report("post-link-reference-intent", reference, contribution,
                                         "Compiler preimage disagrees with the accepted target/addend");
                    } catch (const ExportLimitError&) {
                        throw;
                    } catch (const ValidationError&) {
                        patch_report("post-link-reference-backing", reference, contribution,
                                     "Accepted field has incomplete compiler-preimage backing");
                    }
                }
            } catch (const ExportLimitError&) { throw; }
            catch (const ValidationError& error) {
                report(Severity::Error, "post-link-patch-backing", {}, {}, error.what());
            }
        }
        try {
            auto storage = compiler_proofs_safe ? function_switch_storage(project, image, module_id, control) : std::vector<FunctionSwitchStorage>{};
            if (verified_storage) *verified_storage = std::move(storage);
        }
        catch (const ExportLimitError&) { throw; }
        catch (const ValidationError& error) {
            report(Severity::Error, "function-owned-switch-storage", {}, module_id, error.what());
        }
        if (!project.contributions.empty()) {
            try {
                detail::CodeLayoutContext layout(project, *image,compiler);
                for (const auto& module : project.modules) {
                    if (!module_id.empty() && module.id != module_id) continue;
                    auto hazards = layout.diagnostics(module.id, control);
                    result.insert(result.end(), hazards.begin(), hazards.end());
                }
            } catch(const ExportLimitError&){throw;}
            catch(const ValidationError& error){
                if(!compiler)throw;
                report(Severity::Error,"post-link-code-basis",{},module_id,error.what());
            }
        }
    }
    sort_diagnostics(result);
    detail::task_checkpoint(control);
    return result;
}

void detail::sort_diagnostics(std::vector<Diagnostic>& diagnostics)
{
    const auto key = [](const Diagnostic& d) { return std::tie(d.severity, d.code, d.entity_id, d.module_id, d.message); };
    std::ranges::sort(diagnostics, [&](const auto& a, const auto& b) { return key(a) < key(b); });
    const auto repeated = std::ranges::unique(diagnostics, [&](const auto& a, const auto& b) { return key(a) == key(b); });
    diagnostics.erase(repeated.begin(), repeated.end());
}

std::pair<Diagnostic, Diagnostic> detail::fold_name_clash(const ProjectSymbol& absolute, const FoldEmission& emission,
                                                          std::string_view emission_module)
{
    const auto text = [&](const std::string& other, std::string_view module) {
        return "Global name " + absolute.name + " is also defined by " + other + " in module " + std::string(module)
            + "; the two would clash at link";
    };
    return {{Severity::Error, "duplicate-global-name", absolute.id, absolute.absolute_module_id,
             text("fold emission " + emission.id, emission_module)},
            {Severity::Error, "duplicate-global-name", emission.id, std::string(emission_module),
             text(absolute.id, absolute.absolute_module_id)}};
}

void detail::require_rebindable_reference(const ProjectReference& reference)
{
    if (reference.state == ReferenceState::Unresolved)
        fail(reference.id, "Run diffzilla convert-relocations PROJECT before changing this relocation target.");
    if (reference.state != ReferenceState::Accepted)
        fail(reference.id, "This relocation is struck out. Use Restore relocation first. In the CLI, run diffzilla edit PROJECT --changes FILE with a listed-ID decide operation and state=accepted.");
}

ProjectReference detail::rebind_reference_record(const ProjectReference& reference, std::string_view selected,
                                                 std::optional<TargetValue> previous, std::optional<TargetValue> next)
{
    require_rebindable_reference(reference);
    if (!previous) fail(reference.id, "This relocation has no target address. Add a name at the address before changing the relocation target.");
    if (!next) fail(reference.id, "The selected symbol has no address. Choose a symbol with a known address.");
    const auto location = [](TargetValue value) {
        return value.absolute ? UndefinedSymbol{{}, value.value} : UndefinedSymbol{Rva{value.value}, {}};
    };
    std::vector<Symbol> symbols{
        {reference.target_id, "old", SymbolBinding::External, SymbolKind::Data, location(*previous)}
    };
    if (selected != reference.target_id) symbols.push_back({std::string(selected), "new", SymbolBinding::External, SymbolKind::Data, location(*next)});
    ExportPlan binding({{"field", ".data", reference.source, 1, SectionKind::Data, InitializedData{std::vector<std::byte>(4)}}},
        std::move(symbols), {{reference.id, "field", 0, reference.kind, reference.target_id, reference.addend}});
    const auto rebound = rebind_reference(binding, reference.id, selected);
    auto result = reference;
    result.target_id = rebound.relocations()[0].target_symbol_id;
    if (result.target_id != reference.target_id) result.alias_id.clear(); // An alias belongs to its target.
    result.addend = rebound.relocations()[0].addend;
    return result;
}

ProjectReference rebind_project_reference(const Project& project, std::string_view reference_id, std::string_view target_id)
{
    validate_structure(project);
    const auto found = std::ranges::find(project.references, reference_id, &ProjectReference::id);
    if (found == project.references.end()) fail(reference_id, "reference not found");
    detail::require_rebindable_reference(*found);
    auto selected = std::string(target_id);
    if (std::ranges::any_of(project.contributions, [&](const auto& c) { return c.id == target_id; })) selected = anchor_id(target_id);
    const auto previous = project_symbol_target(project, found->target_id);
    const auto next = project_symbol_target(project, selected);
    return detail::rebind_reference_record(*found, selected, previous, next);
}

PreparedModuleExport prepare_module_export(const Project& project, std::string_view module_id, const PeImage& image,
                                             const NativeTaskControl* control, const ExportOptions& options)
{
    return prepare_unit_export(project, resolve_comparison_unit(project, module_id).id, image, options, control);
}

ExportPlan build_export_plan(const Project& project, std::string_view module_id, const PeImage& image,
                              const NativeTaskControl* control, const ExportOptions& options)
{
    return prepare_module_export(project, module_id, image, control, options).plan;
}

} // namespace diffzilla
