#include "diffzilla/project.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/project_compiler.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/weak.hpp"
#include "project_rows.hpp"
#include "symbol_lead.hpp"
#include "diffzilla/annotations.hpp"
#include "json.hpp"
#include <unordered_map>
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

bool detail::comparison_storage_needs_calls_feature(std::string_view detail)
{
    const auto json = nlohmann::json::parse(detail, nullptr, false);
    if (json.is_discarded() || !json.is_object()) return false;
    const auto uncertainties = json.find("uncertainties");
    if (uncertainties == json.end() || !uncertainties->is_object()) return false;
    const auto calls = uncertainties->find("indirect_calls");
    return calls != uncertainties->end() && calls->is_array() && calls->size() > comparison_calls_legacy_limit;
}

void set_project_compiler(Project& project, std::string_view compiler)
{
    const auto profile = toolchain_profile(compiler);
    if (profile.names == NameScheme::Unconfirmed)
        throw ValidationError("Unknown compiler " + std::string(compiler) + ". Use msvc5, msvc6, watcom10.5 or watcom10.6");
    const auto leads = profile.jump_tables == JumpTables::BeforeFunction ? 0 : std::ranges::count_if(project.symbols, [](const auto& symbol) {
        return symbol.lead && symbol.kind == SymbolKind::Function;
    });
    if (leads)
        throw ValidationError("The compiler can't be " + std::string(compiler) + ": functions with jump tables in front of them: "
                              + std::to_string(leads) + ". Only Watcom's compilers put them there. Clear those symbol leads first");
    if (profile.names != NameScheme::Microsoft && derived_required_features(project).contains("generated-symbol-roles"))
        throw ValidationError("The compiler can't be " + std::string(compiler)
                              + ": the project has generated roles, which are for the names of Microsoft's compilers. Remove them first");
    project.toolchain = compiler;
    derive_format_state(project);
}

std::map<std::string, unsigned> derived_required_features(const Project& project)
{
    std::map<std::string, unsigned> features;
    const auto raise = [&](const char* name, unsigned version) {
        auto& value = features[name];
        value = std::max(value, version);
    };
    if (std::ranges::any_of(project.symbols, &ProjectSymbol::lead)) raise(symbol_lead_feature, 1);
    if (!project.toolchain.empty()) raise(toolchain_feature, toolchain_profile(project.toolchain).feature_version);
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
            else if (kind.starts_with("function-owned-comparison-storage-v")) {
                raise("function-owned-comparison-storage", 1);
                if (row.size() == 6 && detail::comparison_storage_needs_calls_feature(row[5])) raise(comparison_calls_feature, 1);
            }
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
void detail::validate_symbol_lead_image(const ProjectSymbol& symbol, const PeImage& image)
{
    if (!symbol.rva || symbol.lead > symbol.rva->value || (!symbol.size && symbol.kind != SymbolKind::Function)
        || symbol.size.value_or(0) > (std::uint64_t{1} << 32) - symbol.rva->value)
        throw ValidationError(symbol.id + ": Invalid symbol lead range");
    const auto start = symbol.extent_start();
    const auto section = std::ranges::find_if(image.sections(), [&](const ImageSection& s) {
        return start.value >= s.rva && symbol.extent_end() <= std::uint64_t{s.rva} + loaded_section_size(s);
    });
    if (section == image.sections().end() || !image.file_offset(start, symbol.lead))
        throw ValidationError(symbol.id + ": Symbol lead requires file backing in one loaded PE section");
}

void detail::validate_symbol_leads(const Project& project, const NativeTaskControl* control)
{
    if (std::ranges::none_of(project.symbols, &ProjectSymbol::lead)) return;
    if (!project.required_features.contains(symbol_lead_feature))
        throw ValidationError("Positive symbol leads require symbol-lead = 1");

    const bool tables_before = toolchain_profile(project.toolchain).jump_tables == JumpTables::BeforeFunction;
    std::unordered_map<std::uint32_t, unsigned> entries;
    for (const auto& symbol : project.symbols)
        if (symbol.kind == SymbolKind::Function && symbol.rva) ++entries[symbol.rva->value];
    std::unordered_map<std::string_view, const Contribution*> owners;
    std::unordered_map<std::string_view, const LogicalSection*> sections;
    for (const auto& owner : project.contributions) owners.emplace(owner.id, &owner);
    for (const auto& section : project.sections) sections.emplace(section.id, &section);

    struct Span { std::uint64_t start, end; const StableId* id; };
    const auto claims = project_claims(project);
    std::vector<Span> spans;
    spans.reserve(project.symbols.size() + claims.size());
    for (const auto& claim : claims) spans.push_back({claim.start.value, claim.end, &claim.id});
    for (const auto& symbol : project.symbols) {
        task_checkpoint(control);
        if (symbol.lead) {
            const auto invalid = [&](std::string_view message) {
                throw ValidationError(symbol.id + ": " + std::string(message));
            };
            const auto owner = owners.find(symbol.contribution_id);
            const bool function = symbol.kind == SymbolKind::Function;
            if (function) {
                // The jump tables of the function. A names list gives neither a size nor a module, so neither is needed.
                if (!tables_before)
                    invalid("A function can have a symbol lead only with a compiler that puts jump tables in front of functions");
                if (!symbol.rva || symbol.absolute_value || (symbol.size && !*symbol.size)
                    || (owner == owners.end() ? !symbol.contribution_id.empty() : owner->second->kind != SectionKind::Code))
                    invalid("A function with a symbol lead needs an address in code");
                if (symbol.lead < 4) invalid("The symbol lead of a function has at least 4 bytes: its jump tables are 32-bit addresses");
                if (entries.at(symbol.rva->value) > 1)
                    invalid("Several functions start at this address, so the symbol lead has no clear owner");
            } else if (!symbol.rva || !symbol.size || !*symbol.size || symbol.absolute_value
                || symbol.kind != SymbolKind::Data || owner == owners.end()
                || (owner->second->kind != SectionKind::Data && owner->second->kind != SectionKind::ReadOnlyData))
                invalid("A symbol lead requires sized, allocated, initialized data");
            if (symbol.lead > symbol.rva->value || symbol.size.value_or(0) > (std::uint64_t{1} << 32) - symbol.rva->value)
                invalid("Symbol lead exceeds 32-bit image coordinates");
            const auto start = symbol.extent_start().value;
            const auto end = symbol.extent_end();
            if (owner != owners.end()) {
                const auto& allocation = *owner->second;
                if (start < allocation.rva.value || end > std::uint64_t{allocation.rva.value} + allocation.size)
                    invalid("Symbol lead range crosses its contribution");
                const auto section = sections.find(allocation.section_id);
                if (section == sections.end() || start < section->second->start.value || end > section->second->end)
                    invalid("Symbol lead range crosses its logical section");
            }
        }
        if (!symbol.rva) continue;
        const auto forward = std::max<std::uint64_t>(1, std::min(symbol.size.value_or(0), std::uint64_t{1} << 32));
        spans.push_back({symbol.extent_start().value, std::uint64_t{symbol.rva->value} + forward, &symbol.id});
    }

    std::ranges::sort(spans, {}, &Span::start);
    std::vector<std::uint64_t> ends;
    ends.reserve(spans.size());
    for (const auto& span : spans) ends.push_back(std::max(span.end, ends.empty() ? 0 : ends.back()));
    for (const auto& symbol : project.symbols) {
        task_checkpoint(control);
        if (!symbol.lead) continue;
        const auto start = symbol.extent_start().value;
        const auto first = static_cast<std::size_t>(std::ranges::upper_bound(ends, start) - ends.begin());
        for (auto i = first; i < spans.size() && spans[i].start < symbol.rva->value; ++i) {
            const auto& span = spans[i];
            if (span.id == &symbol.id || span.end <= start) continue;
            throw ValidationError(symbol.id + ": Symbol lead overlaps " + *span.id + " at RVA ["
                + std::to_string(std::max<std::uint64_t>(start, span.start)) + ", "
                + std::to_string(std::min<std::uint64_t>(symbol.rva->value, span.end)) + ")");
        }
    }
}
} // namespace diffzilla
