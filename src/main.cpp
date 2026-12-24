#include "build_version.hpp"
#include "create_module.hpp"
#include "diff_image_store.hpp"
#include "diff_project.hpp"
#include "diff_missing_references.hpp"
#include "text_format.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/project_compiler.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/import_names.hpp"
#include "diffzilla/link_aliases.hpp"
#include "diffzilla/reference_aliases.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/record_sizes.hpp"
#include "diffzilla/alignment.hpp"
#include "diffzilla/literal_names.hpp"
#include "diffzilla/names_list.hpp"
#include "diffzilla/generated_role_review.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/query.hpp"
#include "import_io.hpp"
#include "diff_cli.hpp"
#include "toolchain_environment.hpp"
#include "toolchain_capture.hpp"
#include "recorded_build.hpp"
#include "msdev_import.hpp"
#include "type_build_cli.hpp"
#include "switch_storage_v2.hpp"
#include "symbol_leads_preview.hpp"
#include "storage_preview.hpp"
#include "rpc_codec.hpp"
#include "import_io.hpp"
#include "diff_score_deltas.hpp"
#include "diff_image_coverage.hpp"
#include "native_coverage.hpp"
#include "diffzilla/resource_export.hpp"
#include "portable_path.hpp"

#include "json.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <limits>
#include <iostream>
#include <map>
#include <numeric>
#include <set>
#include <sstream>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

std::filesystem::path native_path(std::string_view text)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

std::string path_text(const std::filesystem::path& path)
{
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}

std::string hex(std::int64_t value)
{
    return diffzilla::detail::signed_hex(value);
}

// A command-line preview stores its comparison in `folder` and writes there what it previewed: the project as it
// was, the objects folder and the scope (objects, or an object and a symbol). Apply rebinds that comparison and
// refuses, saying what differs, when the preview is missing or anything of it differs from the apply request.
struct PreviewRecord {
    // Create module: the digest of the preview's plan. Move symbol owner: empty.
    std::string plan;
    // The project as the preview saw it: the whole state, the mapping records, the settings files and the path.
    std::string state, records, settings, project;
    std::string objects;
    // Create module: the --object value, or empty for --all. Move symbol owner: the --object value.
    std::string object;
    bool all = false;
    // Move symbol owner: the --symbol value.
    std::string symbol;
};

std::filesystem::path preview_mapping_file(const std::filesystem::path& folder)
{
    return folder / "preview-mapping.txt";
}

void forget_preview_mapping(const std::filesystem::path& folder)
{
    std::error_code error;
    std::filesystem::remove(diffzilla::detail::physical_path(preview_mapping_file(folder)), error);
}

PreviewRecord preview_record(const diffzilla::ProjectReadView& model, const std::filesystem::path& objects)
{
    PreviewRecord record;
    record.records = diffzilla::diff::create_module_records_digest(model);
    record.state = diffzilla::diff::create_module_mapping_digest(model, record.records);
    record.settings = model.diff_configuration().digest();
    record.project = path_text(model.root());
    record.objects = path_text(std::filesystem::absolute(objects).lexically_normal());
    return record;
}

void save_preview_mapping(const std::filesystem::path& folder, const PreviewRecord& record)
{
    const auto file = preview_mapping_file(folder);
    auto temporary = file;
    temporary += ".partial";
    std::filesystem::create_directories(diffzilla::detail::physical_path(folder));
    {
        std::ofstream out(diffzilla::detail::physical_path(temporary), std::ios::binary | std::ios::trunc);
        out << nlohmann::json{{"plan", record.plan}, {"state", record.state}, {"records", record.records}, {"settings", record.settings},
                              {"project", record.project}, {"objects", record.objects}, {"object", record.object},
                              {"all", record.all}, {"symbol", record.symbol}}.dump();
        if (!out.flush()) throw diffzilla::ValidationError("Could not save the preview in " + path_text(folder) + ".");
    }
    std::filesystem::rename(diffzilla::detail::physical_path(temporary), diffzilla::detail::physical_path(file));
}

// What the scope of a create-module request reads as in a sentence.
std::string create_module_scope(const PreviewRecord& record)
{
    return record.all ? std::string("every object") : record.object;
}

// The saved preview, checked against this request. The plan digest of Create module is checked after planning.
PreviewRecord require_preview_mapping(const std::filesystem::path& folder, const PreviewRecord& current,
                                      std::string_view command)
{
    const auto again = "Preview " + std::string(command) + " again.";
    std::ifstream in(diffzilla::detail::physical_path(preview_mapping_file(folder)), std::ios::binary);
    PreviewRecord saved;
    try {
        const auto document = nlohmann::json::parse(in);
        saved.plan = document.at("plan").get<std::string>();
        saved.state = document.at("state").get<std::string>();
        saved.records = document.at("records").get<std::string>();
        saved.settings = document.at("settings").get<std::string>();
        saved.project = document.at("project").get<std::string>();
        saved.objects = document.at("objects").get<std::string>();
        saved.object = document.at("object").get<std::string>();
        saved.all = document.at("all").get<bool>();
        saved.symbol = document.at("symbol").get<std::string>();
    } catch (const nlohmann::json::exception&) {
        saved.state.clear();
    }
    if (saved.state.size() != 64)
        throw diffzilla::ValidationError("The last comparison is no longer available. " + again);
    // An edit of the records may rewrite the settings files too, as a symbol move does: it is a mapping change.
    if (saved.records != current.records)
        throw diffzilla::ValidationError("The mapping changed. " + again);
    if (saved.project != current.project)
        throw diffzilla::ValidationError("The project path is written differently than at the preview: " + saved.project +
                                         ". Use that path or preview " + std::string(command) + " again.");
    if (saved.objects != current.objects)
        throw diffzilla::ValidationError("The preview compared the objects in " + saved.objects +
                                         ". Use that --rebuilt-root or preview " + std::string(command) + " again.");
    if (saved.settings != current.settings)
        throw diffzilla::ValidationError("The settings in diff.toml or .local/diff.toml changed. " + again);
    if (saved.state != current.state)
        throw diffzilla::ValidationError("The mapping changed. " + again);
    if (!current.symbol.empty() && (saved.object != current.object || saved.symbol != current.symbol))
        throw diffzilla::ValidationError("The preview was for symbol " + saved.symbol + " of " + saved.object + ", not symbol " +
                                         current.symbol + " of " + current.object + ". " + again);
    return saved;
}

std::optional<std::uint32_t> parse_rva(std::string_view text)
{
    if (text.starts_with("0x") || text.starts_with("0X")) text.remove_prefix(2);
    if (text.empty() || text.size() > 8) return {};
    std::uint32_t value = 0;
    for (const auto character : text) {
        const int digit = character >= '0' && character <= '9' ? character - '0'
            : character >= 'a' && character <= 'f' ? character - 'a' + 10
            : character >= 'A' && character <= 'F' ? character - 'A' + 10 : -1;
        if (digit < 0) return {};
        value = value * 16 + static_cast<std::uint32_t>(digit);
    }
    return value;
}

std::string_view sweep_end(diffzilla::SweepEnd reason)
{
    switch (reason) {
    case diffzilla::SweepEnd::Transfer: return "an unconditional transfer";
    case diffzilla::SweepEnd::Padding: return "padding";
    case diffzilla::SweepEnd::Invalid: return "an invalid encoding";
    case diffzilla::SweepEnd::Backing: return "the end of its file backing";
    case diffzilla::SweepEnd::Boundary: return "a mapping boundary";
    case diffzilla::SweepEnd::Budget: return "the decode budget";
    case diffzilla::SweepEnd::Table: return "a jump table";
    }
    return "an unknown limit";
}

// When the loaded project had an interrupted save pending, the time it started. Loading left it pending; a save made
// by this command finishes it first and says so.
std::optional<std::string> interrupted_save;
// A save that stopped before it changed any project file: the project folder, and the time that save started.
std::filesystem::path project_folder;
std::optional<std::string> unfinished_save;

// Say what the save just made did with an earlier save that never finished.
void announce_recovery(std::ostream& out = std::cout)
{
    if (interrupted_save) out << "Recovered an interrupted save from " << *interrupted_save << '\n';
    interrupted_save.reset();
    if (unfinished_save && !diffzilla::unfinished_save_time(project_folder))
        out << "Discarded an interrupted save from " << *unfinished_save << "; it had not changed the project\n";
    unfinished_save.reset();
}

diffzilla::ProjectCommit commit_changes(const diffzilla::ProjectSnapshot& snapshot, const diffzilla::ProjectChanges& changes,
                                       std::ostream& recovery_output = std::cout)
{
    auto saved = diffzilla::commit_project_changes(snapshot, changes);
    announce_recovery(recovery_output);
    return saved;
}

// The relocations that an edit leaves without the library alias they had, one line each.
std::string cleared_aliases(const diffzilla::Project& before, const diffzilla::Project& after)
{
    std::string lines;
    for (const auto& use : diffzilla::cleared_reference_aliases(diffzilla::reference_aliases(before), after))
        lines += "Relocation " + use.reference_id + " no longer has the library alias " + use.alias_id + ".\n";
    return lines;
}

int publish(const diffzilla::ProjectSnapshot& snapshot, const diffzilla::ProjectChanges& changes, bool preview,
            std::string_view notes = {})
{
    std::cout << changes.description() << "\nBefore " << changes.before_digest()
              << "\nAfter " << changes.after_digest() << '\n';
    for (const auto& file : changes.files()) {
        std::cout << (file.before ? (file.after ? "update " : "remove ") : "add ") << file.path
                  << " (" << (file.before ? file.before->size() : 0) << " -> "
                  << (file.after ? file.after->size() : 0) << " bytes)\n";
    }
    for (const auto& entity : changes.entities()) std::cout << "entity " << entity << '\n';
    std::cout << notes;
    if (changes.planned()) std::cout << cleared_aliases(snapshot.project(), *changes.planned());
    if (preview) { std::cout << "Preview only\n"; return 0; }
    const auto saved = commit_changes(snapshot, changes);
    std::cout << (saved.change_id.empty() ? "No changes" : "Saved change " + saved.change_id) << '\n';
    return 0;
}

using Json = nlohmann::json;

int coverage(const diffzilla::Project& project, const std::map<std::string, std::string>& options)
{
    using Json = nlohmann::json;
    const auto image = diffzilla::load_pe(native_path(options.at("--image")));
    const auto sections = diffzilla::native_coverage(project, image,
        options.contains("--section") ? options.at("--section") : std::string{});
    const bool json = options.contains("--json");
    constexpr std::array class_keys{"symbol", "import", "resource", "switch-storage",
        "unidentified-initialized", "unidentified-zero-bss", "unmapped"};
    constexpr std::array fill_keys{"code-alignment", "trap", "zero"};
    constexpr std::array placement_keys{"inside-contribution", "between-modules", "other"};
    auto section_rows = Json::array();
    auto range_rows = Json::array();
    std::ostringstream text;
    const auto symbol_json = [](const diffzilla::ProjectSymbol* symbol) -> Json {
        if (!symbol)
            return nullptr;
        return {{"id", symbol->id}, {"name", symbol->name}, {"rva", symbol->rva->value}};
    };
    for (const auto& section : sections) {
        const auto mapped = section.size - section.bytes.back();
        const auto percent = 100.0 * mapped / section.size;
        if (!json)
            text << section.name << "  " << mapped << '/' << section.size << " bytes explained ("
                 << std::fixed << std::setprecision(2) << percent << "%)\n";
        Json classes, fills, breakdown;
        for (std::size_t i = 0; i < class_keys.size(); ++i) {
            if (json) classes[class_keys[i]] = section.bytes[i];
            else text << "  " << class_keys[i] << "  " << section.bytes[i] << '\n';
            for (const auto axis : {diffzilla::GradeAxis::Identity, diffzilla::GradeAxis::Extent}) {
                const auto& counts = section.grades[i][static_cast<unsigned>(axis)];
                const auto axis_name = diffzilla::grade_axis_name(axis);
                if (json) breakdown[class_keys[i]][axis_name] =
                    {{"attested", counts[0]}, {"inferred", counts[1]}, {"ungraded", counts[2]}};
                else if (section.bytes[i]) text << "    " << axis_name << "  " << counts[0] << " attested, "
                    << counts[1] << " inferred, " << counts[2] << " ungraded\n";
            }
        }
        for (std::size_t i = 0; i < fill_keys.size(); ++i) {
            const auto& placement = section.fill[i];
            const auto total = std::accumulate(placement.begin(), placement.end(), std::uint64_t{0});
            if (json) {
                auto& fill = fills[fill_keys[i]];
                fill["bytes"] = total;
                for (std::size_t j = 0; j < placement_keys.size(); ++j)
                    fill[placement_keys[j]] = placement[j];
            } else {
                text << "  fill " << fill_keys[i] << "  " << total << " (inside contribution " << placement[0]
                     << ", between modules " << placement[1] << ", other " << placement[2] << ")\n";
            }
        }
        auto hint_rows = Json::array();
        std::array<std::array<std::size_t, 2>, 2> hint_counts{};
        for (const auto& [grade, hint] : section.hints) {
            const auto axis = diffzilla::grade_axis_name(grade.axis);
            ++hint_counts[static_cast<unsigned>(grade.axis)][static_cast<unsigned>(hint) - 1];
            const auto label = diffzilla::witness_hint_name(hint);
            if (json) hint_rows.push_back({{"id", grade.id}, {"subject", grade.subject},
                {"subject_kind", diffzilla::grade_subject_name(grade.subject_kind)}, {"axis", axis},
                {"grade", diffzilla::evidence_grade_name(grade.value)}, {"hint", label}});
            else text << "  " << grade.subject << ' ' << axis << ' ' << diffzilla::evidence_grade_name(grade.value)
                      << " (" << label << ")\n";
        }
        Json hints;
        for (const auto axis : {diffzilla::GradeAxis::Identity, diffzilla::GradeAxis::Extent}) {
            const auto& counts = hint_counts[static_cast<unsigned>(axis)];
            const auto label = diffzilla::grade_axis_name(axis);
            if (json) hints[label] = {{"upgrade_available", counts[0]}, {"witness_lost", counts[1]}};
            else if (counts[0] || counts[1]) text << "  " << label << " hints  " << counts[0]
                << " upgrade available, " << counts[1] << " witness lost\n";
        }
        if (json) {
            classes["fill"] = std::move(fills);
            section_rows.push_back({{"section", section.name}, {"rva", section.rva}, {"virtual_size", section.size},
                                    {"bytes", std::move(classes)}, {"coverage_percent", percent}, {"grades", std::move(breakdown)},
                                    {"hint_counts", std::move(hints)}, {"hints", std::move(hint_rows)}});
        }
        if (options.contains("--ranges"))
            for (const auto& gap : section.gaps)
                range_rows.push_back({{"section", section.name}, {"start_rva", gap.start}, {"end_rva", gap.end},
                    {"contribution", gap.contribution
                        ? Json{{"id", gap.contribution->id}, {"module_id", gap.contribution->module_id}} : Json(nullptr)},
                    {"before", symbol_json(gap.before)}, {"after", symbol_json(gap.after)}});
    }
    const auto dump = [&](const char* schema, const char* key, Json rows, int version) {
        return Json{{"schema", schema}, {"schema_version", version}, {"project_id", project.id},
                    {"image_sha256", image.sha256()}, {key, std::move(rows)}}
            .dump(2, ' ', false, Json::error_handler_t::replace) + '\n';
    };
    if (options.contains("--ranges"))
        diffzilla::detail::write_report_new(native_path(options.at("--ranges")),
            dump("diffzilla.native-coverage-ranges", "ranges", std::move(range_rows), 1));
    std::cout << (json ? dump("diffzilla.native-coverage", "sections", std::move(section_rows), 2) : text.str());
    return 0;
}

int symbol_leads(const diffzilla::ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options)
{
    using namespace diffzilla;
    const bool preview = options.contains("--preview");
    if (preview == options.contains("--apply") || preview == options.contains("--plan")
        || (!preview && options.contains("--objects")))
        throw ValidationError("Use --preview [--objects DIR] or --apply --plan FILE");
    const auto image = load_pe(native_path(options.at("--image")));
    const auto& project = snapshot.project();
    if (preview) {
        const auto root = options.contains("--objects") ? native_path(options.at("--objects")) : std::filesystem::path{};
        std::cout << detail::preview_symbol_leads(project, image, root).dump(2) << '\n';
        return 0;
    }
    const auto bytes = read_binary(native_path(options.at("--plan")));
    const auto* begin = reinterpret_cast<const char*>(bytes.data());
    const auto plan = Json::parse(begin, begin + bytes.size());
    const auto batch = rpc::decode_operation_batch(detail::verify_symbol_leads_plan(project, image, plan), project.image);
    const std::string description = "Record symbol leads";
    ProjectEditor editor(snapshot);
    apply_operations(editor, batch, description, project.digest, &image);
    return publish(snapshot, prepare_project_changes(snapshot, editor.draft(), description), false);
}

int switch_storage(const diffzilla::ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options)
{
    using namespace diffzilla;
    const auto& project = snapshot.project();
    const auto& owner = options.at("--owner");
    const auto image = load_pe(native_path(options.at("--image")));
    const bool preview = options.contains("--preview");
    const bool json = options.contains("--json") || (options.contains("--format") && options.at("--format") == "json");
    const auto file = native_path(options.at("--file"));
    const auto document = Json::parse(detail::read_import_file(file, 1024 * 1024));
    const auto proposed = document.at("detail").get<std::string>();
    const auto prerequisite_json = document.value("prerequisite_operations", Json::array());
    if (!prerequisite_json.is_array() || prerequisite_json.size() > switch_preview_prerequisite_limit)
        throw ValidationError("Switch preview prerequisites must be an array of at most "
            + std::to_string(switch_preview_prerequisite_limit) + " operations");
    auto prerequisites = prerequisite_json.empty() ? std::vector<Operation>{}
        : rpc::decode_operation_batch(prerequisite_json, project.image);
    detail::validate_storage_preview_prerequisites(project, prerequisites);

    if (preview) {
        SwitchStoragePreview result;
        result.project_id = project.id;
        result.owner_id = owner;
        result.base_digest = project.digest;
        result = detail::preview_storage(snapshot, project, image, std::move(result), proposed, prerequisites, true);
        if (json) {
            auto output = rpc::encode(result);
            output.erase("source_handle");
            output.erase("generation");
            output["prerequisite_operations"] = prerequisite_json;
            std::cout << output.dump(2) << '\n';
        } else if (result.ready) {
            std::cout << "Switch storage for " << result.owner_id << '\n' << Json::parse(result.detail).dump(2) << '\n';
            if (!result.compiler_patch_set_sha256.empty())
                std::cout << "Compiler patch-set SHA-256 " << result.compiler_patch_set_sha256 << '\n';
            if (!prerequisites.empty())
                std::cout << "Prerequisite operations\n" << prerequisite_json.dump(2) << '\n';
        } else {
            for (const auto& refusal : result.refusals) std::cerr << "Error: " << refusal << '\n';
        }
        return result.ready ? 0 : 1;
    }

    if (!document.value("ready", false) || document.value("owner_id", std::string{}) != owner
        || document.value("project_id", std::string{}) != project.id)
        throw ValidationError("Apply requires a ready switch storage preview for this project and owner");
    verify_project_image(project.image, image);

    const auto& evidence = options.at("--evidence");
    auto mode = EditMode::Add;
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
        for (const auto& row : table.rows) {
            if (row.empty() || row[0] != evidence) continue;
            if (row.size() != 6 || row[1] != "function-owned-switch-storage-v2" || row[2] != owner)
                throw ValidationError("The evidence ID is already used by another record");
            mode = EditMode::Update;
        }
    }
    MetadataOperation adoption;
    adoption.kind = MetadataKind::Evidence;
    adoption.mode = mode;
    adoption.id = evidence;
    adoption.fields = {{"kind", "function-owned-switch-storage-v2"}, {"entity", owner},
                       {"source", options.at("--source")}, {"record", options.at("--record")}, {"detail", proposed}};
    prerequisites.emplace_back(std::move(adoption));
    for (auto& operation : prerequisites) operation = normalize_fold_operation(project, operation);
    const std::string description = "Record function-owned switch storage";
    ProjectEditor editor(snapshot);
    apply_operations(editor, prerequisites, description, std::nullopt, &image);
    const auto changes = prepare_project_changes(snapshot, editor.draft(), description);
    if (!json) return publish(snapshot, changes, false);
    const auto saved = commit_changes(snapshot, changes, std::cerr);
    std::cout << Json{{"change_id", saved.change_id}, {"before_digest", changes.before_digest()},
                      {"after_digest", changes.after_digest()}}.dump(2) << '\n';
    return 0;
}

std::uint64_t unsigned_quantity(std::string_view text, int base = 10)
{
    if (base == 16 && (text.starts_with("0x") || text.starts_with("0X"))) text.remove_prefix(2);
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || result.ec != std::errc{} || result.ptr != text.data() + text.size())
        throw diffzilla::ValidationError("Expected an unsigned integer");
    return value;
}

std::string names_hex(std::uint64_t value)
{
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

// Names list: preview or apply; the mapping changes only with --apply.
int cli_names_list(const diffzilla::ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options)
{
    const bool json = options.contains("--format") && options.at("--format") == "json";
    const auto image = diffzilla::load_pe(native_path(options.at("--image")));
    const auto file_path = native_path(options.at("--file"));
    const diffzilla::NamesListLimits limits;
    const auto label = path_text(file_path.filename());
    const auto bytes = diffzilla::detail::read_import_file(file_path, limits.input_bytes);
    auto plan = diffzilla::plan_names_list(snapshot.project(), image, diffzilla::parse_names_list(bytes, limits), label, nullptr, options.contains("--rename-ticked"));
    plan.confirmed = options.contains("--confirm-uncalled-functions");
    const bool apply = options.contains("--apply");
    // A list that may be for another executable is applied only when the user confirms it.
    const bool held = apply && !plan.empty() && plan.needs_confirmation && !plan.confirmed;
    std::string change_id;
    if (apply && !held && !plan.empty()) {
        const auto description = "Add names from names list " + label;
        diffzilla::ProjectEditor editor(snapshot);
        diffzilla::apply_names_list(editor, plan, description, nullptr, &image);
        change_id = commit_changes(snapshot,diffzilla::prepare_project_changes(snapshot, editor.draft(), description)).change_id;
    }
    if (json) {
        auto rows = Json::array();
        for (const auto& e : plan.entries) {
            auto grades = Json::array();
            for (const auto& grade : e.grades) grades.push_back(diffzilla::rpc::encode(grade));
            rows.push_back({{"line", e.line},
                            {"address", e.address ? Json(names_hex(*e.address)) : Json(nullptr)},
                            {"name", e.name},
                            {"kind", e.kind ? Json(*e.kind == diffzilla::SymbolKind::Function ? "function" : "data") : Json(nullptr)},
                            {"size", e.size ? Json(*e.size) : Json(nullptr)},
                            {"binding", e.binding ? Json(*e.binding == diffzilla::SymbolBinding::Local ? "local" : "external") : Json(nullptr)},
                            {"second_name_of", e.second_name_of},
                            {"outcome", std::string(diffzilla::names_list_outcome_name(e.outcome))},
                            {"reason", e.reason},
                            {"symbol", e.symbol}, {"grades", std::move(grades)}});
        }
        const auto& c = plan.counts;
        auto leads = Json::array();
        for (const auto& lead : plan.leads)
            leads.push_back({{"symbol", lead.symbol}, {"name", lead.name}, {"address", names_hex(lead.address)}, {"lead", lead.lead},
                             {"reason", lead.reason}});
        Json document{{"schema", "diffzilla.names-list"}, {"schema_version", 4}, {"file", label},
                          {"file_sha256", plan.file_sha256}, {"address_space", "va"},
                          {"image_base", names_hex(plan.image_base)}, {"digest", plan.digest},
                          {"needs_confirmation", plan.needs_confirmation}, {"warnings", plan.warnings},
                          {"counts", {{"rows", c.rows}, {"added", c.added}, {"unchanged", c.unchanged},
                                      {"sizes_added", c.sizes_added}, {"renamed", c.renamed}, {"rebound", c.rebound}, {"skipped", c.skipped},
                                      {"function_sizes_ignored", c.function_sizes_ignored}, {"grades_changed", c.grades_changed}, {"bindings_changed", c.bindings_changed}}},
                          {"applied", !change_id.empty()},
                          {"change_id", change_id.empty() ? Json(nullptr) : Json(change_id)},
                          {"rows", std::move(rows)}};
        // Only a project of a compiler that puts jump tables in front of functions has any.
        if (!leads.empty()) document["leads"] = std::move(leads);
        std::cout << document.dump(2) << '\n';
        return held ? 3 : 0;
    }
    std::cout << diffzilla::names_list_report(plan);
    const auto confirm = "The names list may be for another executable (see the warning). If it is for this one, run "
                         "again with --apply --confirm-uncalled-functions.\n";
    if (held) std::cout << "Nothing was written. " << confirm;
    else if (!apply && plan.needs_confirmation && !plan.empty()) std::cout << "Preview only. Nothing was written. " << confirm;
    else if (!apply)
        std::cout << (plan.empty() ? "Preview only. Nothing would change: every name in the list is already in the mapping or skipped.\n"
                                   : "Preview only. Nothing was written. Run again with --apply to add these names to the mapping.\n");
    else if (change_id.empty())
        std::cout << "Nothing to change: every name in the list is already in the mapping or skipped.\n";
    else if (plan.counts.renamed)
        std::cout << "Applied " << plan.counts.added + plan.counts.renamed << " names and re-pointed " << plan.counts.rebound
                  << " relocations in the mapping. Saved change " << change_id << ".\n";
    else
        std::cout << "Added " << plan.counts.added << (plan.counts.added == 1 ? " name" : " names") << " and "
                  << plan.counts.sizes_added << (plan.counts.sizes_added == 1 ? " size" : " sizes")
                  << " to the mapping" << (plan.counts.leads ? ", and recorded the jump tables of " + std::to_string(plan.counts.leads)
                         + (plan.counts.leads == 1 ? " function" : " functions") : std::string())
                  << ". Saved change " << change_id << ".\n";
    return held ? 3 : 0;
}

void usage()
{
    std::cout
        << "Usage: diffzilla COMMAND [ARGUMENTS]\n"
           "  new NEW_DIR --image EXE [--name NAME]\n"
           "  inspect PROJECT [--module NAME_OR_ID] [--reloc ID | --symbol ID | --claim ID]\n"
           "                  [--grade attested|inferred [--axis identity|extent]] [--image EXE]\n"
           "  seed PROJECT --image EXE [--preview]\n"
           "  import-names PROJECT --image EXE --library LIB [--preview]\n"
           "  link-aliases PROJECT --image EXE --library LIB (--rebuilt-root DIR | --all) [--preview]\n"
           "    records the weak aliases a library such as OLDNAMES.LIB declares (_open -> __open), for the names\n"
           "    your objects under DIR refer to and nothing defines, or for every alias with --all.\n"
           "  reference-aliases PROJECT --image EXE [--rebuilt-root DIR] [--module ID_OR_NAME] [--replace] [--preview] [--json]\n"
           "    records on each relocation the library alias that your object uses at the same place (_open for __open).\n"
           "    --replace also changes the aliases that relocations have already.\n"
           "  names-list PROJECT --image EXE --file NAMES.csv|EXE (--preview | --apply [--confirm-uncalled-functions])\n"
           "    [--rename-ticked] [--format text|json]\n"
           "    --rename-ticked applies only the ticked names, including renames, in the mapping.\n"
           "    a names list row is address,name[,size][,kind]: the address is a virtual address in hex (0x\n"
           "    optional), not an RVA. The linkage name is copied as written. Size (decimal or 0x hex) is\n"
           "    stored for data only. Kind is function or data, or comes from the section if omitted. An optional\n"
           "    header gives the columns in any order; blank lines and # comments are allowed; quote a name that\n"
           "    has commas. --preview writes nothing and lists every skipped row with its line; --apply adds the\n"
           "    names as one saved change. When few of the list's functions are called, stored or exported in\n"
           "    the original, --apply writes nothing unless --confirm-uncalled-functions is given\n"
           "  create-module PROJECT --image EXE --rebuilt-root DIR (--object PATH | --all) (--preview | --apply)\n"
           "  create-module: --preview-file FILE saves the preview. Edit its ticked fields, then apply with --include-ticked FILE.\n"
           "  symbol-leads PROJECT --image EXE --preview [--objects DIR]\n"
           "  symbol-leads PROJECT --image EXE --apply --plan FILE\n"
           "  switch-storage PROJECT --image EXE --owner ID --file JSON\n"
           "    (--preview | --apply --evidence ID --source ID --record N) [--format text|json | --json]\n"
           "  move-symbol-owner PROJECT --image EXE --rebuilt-root DIR --object OBJECT_KEY --symbol SYMBOL (--preview | --apply)\n"
           "  create-module, move-symbol-owner: --apply uses the objects as the last --preview compared them, and writes\n"
           "    nothing when the mapping, the settings, the project path, --rebuilt-root or the request (--object, --all,\n"
           "    --symbol) differs from that preview.\n"
           "  mark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL [--note NOTE]\n"
           "  unmark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL\n"
           "  record-sizes PROJECT --image EXE [--module NAME_OR_ID] [--preview]\n"
           "  align PROJECT --image EXE [--module NAME_OR_ID] [--rebuilt-root DIR]\n"
           "    (--preview | --contribution ID[,ID...])\n"
           "  literal-names PROJECT --image EXE [--module NAME_OR_ID] [--preview]\n"
           "  literal-names PROJECT --image EXE --symbol ID [--wide] [--preview]\n"
           "  missing-references PROJECT --image EXE --symbol ID [--rebuilt-object OBJ | --rebuilt-root DIR] [--preview]\n"
           "  generated-roles PROJECT [--export-naming] [--module NAME_OR_ID] [--image EXE --rebuilt-root DIR]\n"
    "    (--preview | --symbol ID[,ID...])\n"
           "  link-inputs PROJECT --map MAP [--rebuilt-root DIR] [--library-root DIR]... [--out NEW_FILE]\n"
           "  replicated PROJECT [--image EXE] [--group ID_OR_LINKAGE [--adopt ACKNOWLEDGEMENTS | --withdraw] [--preview]]\n"
           "  replicated PROJECT --image EXE --refresh [--group ID_OR_LINKAGE] [--preview]\n"
           "  replicated PROJECT --image EXE --all [--readopt] [--preview]\n"
           "  discover-function PROJECT --image EXE --rva ADDRESS\n"
           "  sweep PROJECT --image EXE --rva ADDRESS [--to-boundary]\n"
           "  scan PROJECT --image EXE (--module NAME_OR_ID | --contribution ID | --rva START --end END | --all) [--preview]\n"
           "  edit PROJECT --changes REQUEST.toml [--preview]\n"
           "  undo PROJECT --change CHANGE_ID\n"
           "  convert-relocations PROJECT [--image EXE] [--preview]\n"
           "  set-compiler PROJECT --compiler msvc5|msvc6|watcom10.5|watcom10.6 [--preview]\n"
           "  recover PROJECT\n"
           "  repack PROJECT --out NEW_DIR\n"
           "  check PROJECT [--module NAME_OR_ID] [--image EXE] [--full]\n"
           "  check --image checks updated storage records. Use --full to check them all.\n"
           "  rebind PROJECT --reloc ID --to SYMBOL_OR_ALLOCATION_ID [--image EXE]\n"
           "  export PROJECT --image EXE --out NEW_DIR --module NAME_OR_ID [--rebuilt-object OBJ]\n"
           "  export PROJECT --image EXE --out NEW_DIR --all [--rebuilt-root DIR]\n"
           "    [--mode physical|unfolded] [--comparison-unit OBJECT_ID[,OBJECT_ID...]] [--emission ID[,ID...]]\n"
           "  export-resources PROJECT --image EXE --out NEW_FILE [--report NEW_FILE]\n"
           "  coverage PROJECT --image EXE [--section NAME] [--json] [--ranges NEW_FILE]\n"
           "  folds PROJECT --family fold-group|fold-member|comparison-unit|fold-emission|fold-choice\n"
           "    [--id ID] [--group ID] [--member ID] [--unit OBJECT_ID] [--reference ID] [--search TEXT]\n"
           "    [--status STATUS] [--offset N] [--limit 1..256]\n"
           "  fold-verify PROJECT --group ID --image EXE [--expected-digest REVIEW_DIGEST [--preview]] [--offset N] [--limit 1..256]\n"
           "  edit: [--image EXE] is required for guarded fold-verify operations\n"
           "  diff - --target package:DIR --unit OBJECT_ID --rebuilt-object OBJ --symbol SYMBOL [--image EXE]\n"
           "  diff symbol: --type-pdb PDB supplies a VC5/VC6 type-server PDB.\n"
           "  diff PROJECT symbol: --type-object OBJ supplies a separate CodeView type hint object.\n"
           "  diff aggregate/image/linked: --type-pdb-map CSV lists PDBs by object ID. Use the header unit,pdb.\n"
           "  diff aggregate/image: --discover-type-pdb uses the /Zi object's PDB if its signature and age match.\n"
           "  diff image with one object: [--input-unit OBJECT_ID] [--archive-member NAME|name:NAME|id:IDENTITY]\n"
           "  diff symbol: --rebuilt-object LIB --archive-member NAME|name:NAME|id:IDENTITY chooses one object in a library;\n"
           "    without it, the member that defines the symbol is chosen.\n"
           "  diff PROJECT --image EXE [--rebuilt-object OBJ] --symbol SYMBOL [--module NAME_OR_ID] [--unit OBJECT_ID]\n"
           "  diff - --target package:DIR --all|--unit OBJECT_ID --rebuilt-root DIR [--image EXE]\n"
           "    [--mask-file MASKS_CSV] [--own-file OWN_CSV] [--report NEW_FILE]\n"
           "  diff PROJECT --image EXE --all|--unit OBJECT_ID [--rebuilt-root DIR] [--library-root DIR]...\n"
           "    [--cache DIR] [--format text|json] [--fail-under 0..100]\n"
           "  diff PROJECT --image EXE --mode image (--rebuilt-root DIR | --rebuilt-object OBJ_OR_LIB)\n"
           "    [--locate] [--name-proposals NEW_FILE] [--masks on|off] [--cache DIR]\n"
           "    [--format text|json] [--report NEW_FILE]\n"
           "    The cache checks size and write time. Remove it to compare the bytes again.\n"
           "  diff PROJECT|- --image ORIGINAL --mode linked --rebuilt-exe EXE [--mask-file MASKS_CSV] [--resource-inputs JSON]\n"
           "    [--masks on|off] [--format text|json|todo] [--row-limit 0..8192] [--report NEW_FILE]\n"
           "    [--mask-rules NAME,...|none] [--confirm-large-rules NAME,...|none]\n"
           "    [--map MAP [--variant-exe VARIANT_EXE] [--link-inputs MANIFEST_JSON]]\n"
           "    [--require raw-file|raw-image|masked-file]\n"
           "    [--all | --unit OBJECT_ID | --symbol SYMBOL --link-input ID [--unit OBJECT_ID] [--base-symbol LINKAGE]]\n"
           "    [--score strict|code-only] [--fail-under 0..100] [--padding ignore|report|objdiff] [--show-padding]\n"
           "    Without --map, the linked comparison reports only file results. --format todo lists the causes of\n"
           "    differing file bytes for the whole image; omit --symbol with it.\n"
           "  diff aggregate: [--report NEW_FILE] writes the same complete output without replacing an existing file\n"
           "  record-build PROGRAM --real-tools DIR --log NEW_FILE [--arguments TEXT] [--directory DIR]\n"
           "  toolchain-env INSTALL_ROOT --profile msvc5|msvc6|watcom10.5|watcom10.6 [--format text|json]\n"
           "  toolchain-env SCRIPT --capture [--arguments TEXT] [--format text|json]\n"
           "    --capture runs the setup script once and lists the variables it set, changed or removed.\n"
           "  type-build COMPILE_COMMANDS --profile msvc5|msvc6 --out DIR (--file SOURCE | --record INDEX) [--compiler EXE]\n"
           "    [--project-root DIR] [--headers LIST] [--coordination DIR] [--timeout SECONDS] [--approve FINGERPRINT]\n"
           "  msdev-import PROJECT.dsp|EXPORTED.mak [--configuration NAME] [--compile-commands NEW_FILE] [--format text|json]\n"
           "  record-log LOG [--compile-commands NEW_FILE] [--batch NEW_FILE.cmd] [--makefile NEW_FILE.mak] [--cmake NEW_DIR] [--format text|json]\n"
           "  diff-deltas PREVIOUS_REPORT CURRENT_REPORT [--format text|json] [--row-limit 0..100000] "
           "[--fail-on-regression]\n"
           "  diff PROJECT --image EXE (--symbol SYMBOL | --range RVA+SIZE)\n"
           "    (--against-symbol SYMBOL | --against-range RVA+SIZE)\n"
           "    [--module NAME_OR_ID]\n"
           "  diff: [--base-symbol LINKAGE] [--format text|json|unified] [--fail-under 0..100] [--score strict|code-only] "
           "[--row-limit 0..100000] [--masks on|off] [--padding ignore|report|objdiff] [--show-padding] [--data-scope "
           "auto|record|allocation]\n"
           "  --help | --version\n";
}

void print_diagnostics(const std::vector<diffzilla::Diagnostic>& diagnostics, bool details)
{
    std::size_t errors = 0, warnings = 0;
    for (const auto& d : diagnostics) {
        d.severity == diffzilla::Severity::Error ? ++errors : ++warnings;
        if (details || d.severity == diffzilla::Severity::Error)
            std::cout << (d.severity == diffzilla::Severity::Error ? "error" : "warning") << " [" << d.code << "] "
                      << d.entity_id << ": " << d.message << '\n';
    }
    std::cout << errors << " errors, " << warnings << " warnings\n";
}

} // namespace

int cli_main(int argc, char** argv)
{
    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) { usage(); return 0; }
    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::cout << "diffzilla " << diffzilla::build_version() << '\n'; return 0;
    }
    const std::map<std::string, std::set<std::string>> supported{
        {"diff", {"--resource-inputs", "--link-input", "--link-inputs", "--map", "--variant-exe",
                  "--rebuilt-exe",    "--require",     "--input-unit",
                  "--library-root",   "--locate",      "--name-proposals", "--mode",
                  "--target",         "--unit",        "--image",
                  "--rebuilt-object", "--symbol",      "--base-symbol", "--against-symbol",
                  "--range",          "--against-range",
                  "--module",         "--format",      "--fail-under",
                  "--score",          "--row-limit",   "--masks",
                  "--report",         "--all",         "--rebuilt-root",
                  "--archive-member", "--mask-rules",  "--confirm-large-rules",
                  "--mask-file",      "--own-file",    "--padding",     "--show-padding",
                  "--data-scope",     "--type-pdb",    "--type-pdb-map", "--cache",
                  "--type-object",    "--discover-type-pdb"}},
        {"new", {"--image", "--name"}},
        {"toolchain-env", {"--profile", "--format", "--capture", "--arguments"}},
        {"record-log", {"--compile-commands", "--batch", "--makefile", "--cmake", "--format"}},
        {"msdev-import", {"--configuration", "--compile-commands", "--format"}},
        {"type-build", {"--profile", "--out", "--file", "--record", "--compiler", "--project-root", "--headers",
                        "--coordination", "--timeout", "--approve"}},
        {"record-build", {"--real-tools", "--log", "--arguments", "--directory"}},
        {"diff-deltas", {"--format", "--row-limit", "--fail-on-regression"}},
        {"seed", {"--image", "--preview"}},
        {"import-names", {"--image", "--library", "--preview"}},
        {"link-aliases", {"--image", "--library", "--rebuilt-root", "--all", "--preview"}},
        {"reference-aliases", {"--image", "--rebuilt-root", "--module", "--replace", "--preview", "--json"}},
        {"names-list", {"--image", "--file", "--preview", "--apply", "--confirm-uncalled-functions", "--rename-ticked", "--format"}},
        {"create-module", {"--image", "--rebuilt-root", "--object", "--all", "--preview", "--apply", "--preview-file", "--include-ticked"}},
        {"symbol-leads", {"--image", "--objects", "--preview", "--apply", "--plan"}},
        {"switch-storage", {"--image", "--owner", "--file", "--preview", "--apply", "--evidence", "--source",
                            "--record", "--format", "--json"}},
        {"move-symbol-owner", {"--image", "--rebuilt-root", "--object", "--symbol", "--preview", "--apply"}},
        {"mark-not-in-original", {"--object", "--symbol", "--note"}},
        {"unmark-not-in-original", {"--object", "--symbol"}},
        {"record-sizes", {"--image", "--module", "--preview"}},
        {"align", {"--image", "--module", "--rebuilt-root", "--contribution", "--preview"}},
        {"literal-names", {"--image", "--module", "--preview", "--symbol", "--wide"}},
        {"missing-references", {"--image", "--symbol", "--rebuilt-object", "--rebuilt-root", "--preview"}},
        {"generated-roles", {"--module", "--symbol", "--preview", "--export-naming", "--image", "--rebuilt-root"}},
        {"link-inputs", {"--map", "--rebuilt-root", "--library-root", "--out"}},
        {"discover-function", {"--image", "--rva"}},
        {"fold-verify", {"--group", "--image", "--expected-digest", "--preview", "--offset", "--limit"}},
        {"replicated", {"--image", "--group", "--adopt", "--withdraw", "--refresh", "--all", "--readopt", "--preview"}},
        {"folds",
         {"--family", "--id", "--group", "--member", "--unit", "--reference", "--search", "--status", "--offset",
          "--limit"}},
        {"sweep", {"--image", "--rva", "--to-boundary"}},
        {"scan", {"--image", "--module", "--contribution", "--rva", "--end", "--all", "--preview"}},
        {"inspect", {"--module", "--reloc", "--symbol", "--claim", "--grade", "--axis", "--image"}},
        {"check", {"--module", "--image", "--full"}},
        {"coverage", {"--image", "--section", "--json", "--ranges"}},
        {"edit", {"--changes", "--preview", "--image"}},
        {"undo", {"--change"}},
        {"recover", {}},
        {"convert-relocations", {"--image", "--preview"}},
        {"set-compiler", {"--compiler", "--preview"}},
        {"repack", {"--out"}},
        {"rebind", {"--reloc", "--to", "--image"}},
        {"export",
         {"--module", "--image", "--out", "--rebuilt-object", "--all", "--rebuilt-root", "--mode", "--comparison-unit",
          "--emission"}},
        {"export-resources", {"--image", "--out", "--report"}}};
    if (argc > 1 && !supported.contains(argv[1])) { std::cerr << "Unknown command. Use names-list for a names list; use --help for commands.\n"; return 2; }
    if (argc < 3) { std::cerr << "Invalid arguments. Use --help.\n"; return 2; }
    const std::string command = argv[1];
    // diff-deltas takes two report paths before its options.
    const int first_option = command == "diff-deltas" ? 4 : 3;
    if (argc < first_option) { std::cerr << "Invalid arguments. Use --help.\n"; return 2; }
    // Someone else's moment with the project lock shouldn't fail a command that only reads, such as during the GUI's check.
    if (command == "inspect" || command == "check" || command == "diff" || command == "folds" || command == "sweep"
        || command == "discover-function" || command == "link-inputs" || command == "export" || command == "export-resources"
        || command == "coverage")
        diffzilla::set_project_read_wait(std::chrono::seconds(5));
    std::map<std::string, std::string> options;
    for (int i = first_option; i < argc;) {
        const std::string option = argv[i];
        const bool flag = ((command == "create-module" || command == "move-symbol-owner") && (option == "--all" || option == "--preview" || option == "--apply")) || (option == "--show-padding" && command == "diff") || (option == "--locate" && command == "diff") || (option == "--discover-type-pdb" && command == "diff") || (option == "--preview" && (command == "convert-relocations" || command == "set-compiler" || command == "edit" || command == "replicated" || command == "seed" || command == "scan" || command == "fold-verify" || command == "import-names" || command == "record-sizes" || command == "align" || command == "literal-names" || command == "generated-roles" || command == "missing-references")) || (option == "--export-naming" && command == "generated-roles") || (option == "--wide" && command == "literal-names")
            || (option == "--withdraw" && command == "replicated") || ((option == "--refresh" || option == "--all" || option == "--readopt") && command == "replicated") || (option == "--full" && command == "check") || (option == "--to-boundary" && command == "sweep") || (option == "--fail-on-regression" && command == "diff-deltas") || (option == "--capture" && command == "toolchain-env") || (option == "--all" && (command == "export" || command == "diff"))
            || (command == "symbol-leads" && (option == "--preview" || option == "--apply"))
            || (command == "switch-storage" && (option == "--preview" || option == "--apply" || option == "--json"))
            || (command == "coverage" && option == "--json")
            || ((command == "scan") && option == "--all") || (command == "link-aliases" && (option == "--preview" || option == "--all"))
            || (command == "reference-aliases" && (option == "--preview" || option == "--replace" || option == "--json"))
            || (command == "names-list" && (option == "--preview" || option == "--apply" || option == "--confirm-uncalled-functions" || option == "--rename-ticked"));
        // Libraries come from several folders, and each --library-root adds one.
        if ((command == "link-inputs" || command == "diff") && option == "--library-root" && i + 1 < argc && options.contains(option)) {
            options[option] += '\n';
            options[option] += argv[i + 1];
            i += 2;
            continue;
        }
        if (!supported.at(command).contains(option) || (!flag && i + 1 >= argc)
            || !options.emplace(option, flag ? "true" : argv[i + 1]).second) {
            std::cerr << "Invalid or repeated option. Use --help.\n"; return 2;
        }
        i += flag ? 1 : 2;
    }
    if (command == "diff-deltas") {
        const auto format = options.contains("--format") ? options.at("--format") : std::string("text");
        std::size_t row_limit = 8192;
        if (options.contains("--row-limit")) {
            const auto& value = options.at("--row-limit");
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(), row_limit);
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || row_limit > 100000) {
                std::cerr << "--row-limit must be 0..100000.\n";
                return 2;
            }
        }
        if (format != "text" && format != "json") {
            std::cerr << "diff-deltas needs --format text|json.\n";
            return 2;
        }
        try {
            const auto load = [](const char* argument) {
                const auto path = native_path(argument);
                std::ifstream in(path, std::ios::binary);
                if (!in) throw std::runtime_error("cannot read report " + std::string(argument));
                std::string text;
                char buffer[65536];
                while (in.read(buffer, sizeof buffer) || in.gcount()) {
                    text.append(buffer, static_cast<std::size_t>(in.gcount()));
                }
                return nlohmann::json::parse(text);
            };
            const auto deltas = diffzilla::diff::score_deltas(load(argv[2]), load(argv[3]), row_limit);
            const auto percent = [](const std::optional<double>& value) {
                return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
            };
            if (format == "json") {
                auto rows = nlohmann::json::array();
                for (const auto& d : deltas.rows)
                    rows.push_back({{"change", diffzilla::diff::score_change_name(d.change)},
                                    {"id", d.id},
                                    {"unit_id", d.unit_id},
                                    {"name", d.name},
                                    {"before", {{"state", d.before_state.empty() ? nlohmann::json(nullptr) : nlohmann::json(d.before_state)},
                                                {"strict_percent", percent(d.before_strict)},
                                                {"code_only_percent", percent(d.before_code_only)}}},
                                    {"after", {{"state", d.after_state.empty() ? nlohmann::json(nullptr) : nlohmann::json(d.after_state)},
                                               {"strict_percent", percent(d.after_strict)},
                                               {"code_only_percent", percent(d.after_code_only)}}}});
                std::cout << nlohmann::json{{"schema", "diffzilla.diff-score-deltas"},
                                            {"schema_version", 1},
                                            {"context_changes", deltas.context_changes},
                                            {"counts",
                                             {{"newly_exact", deltas.newly_exact},
                                              {"lost_exact", deltas.lost_exact},
                                              {"improved", deltas.improved},
                                              {"regressed", deltas.regressed},
                                              {"added", deltas.added},
                                              {"removed", deltas.removed},
                                              {"unchanged", deltas.unchanged}}},
                                            {"row_limit", row_limit},
                                            {"row_count", deltas.row_count},
                                            {"rows_complete", deltas.rows_complete()},
                                            {"rows", std::move(rows)}}
                                 .dump(2)
                          << '\n';
            } else {
                std::cout << "Score deltas: " << deltas.newly_exact << " newly exact, " << deltas.lost_exact
                          << " lost exact, " << deltas.improved << " improved, " << deltas.regressed << " regressed, "
                          << deltas.added << " added, " << deltas.removed << " removed, " << deltas.unchanged
                          << " unchanged\n";
                if (!deltas.context_changes.empty()) {
                    std::cout << "Changed between reports:";
                    for (const auto& change : deltas.context_changes) std::cout << ' ' << change;
                    std::cout << " (deltas may reflect more than the build)\n";
                }
                const auto shown = [](const std::optional<double>& value) {
                    if (!value) return std::string("-");
                    char buffer[32];
                    std::snprintf(buffer, sizeof buffer, "%.2f", std::floor(*value * 100) / 100);
                    return std::string(buffer);
                };
                for (const auto& d : deltas.rows)
                    std::cout << "  " << diffzilla::diff::score_change_name(d.change) << ' ' << d.unit_id << ' ' << d.name
                              << ' ' << shown(d.before_strict) << " -> " << shown(d.after_strict) << '\n';
                if (!deltas.rows_complete())
                    std::cout << "  ... " << deltas.row_count - deltas.rows.size() << " more rows\n";
            }
            return options.contains("--fail-on-regression") && deltas.regressed + deltas.lost_exact ? 3 : 0;
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "diff" && options.contains("--type-object") &&
        (!options.contains("--symbol") || options.contains("--mode") ||
         (options.contains("--target") && options.at("--target") != "saved") ||
         options.contains("--against-symbol"))) {
        std::cerr << "--type-object labels a saved-project one-symbol comparison (--symbol) only.\n";
        return 2;
    }
    if (command == "type-build")
        return diffzilla::detail::run_type_build_cli(argv[2], options, std::cout, std::cerr);
    if (command == "record-build") {
        if (!options.contains("--real-tools") || !options.contains("--log")) {
            std::cerr << "record-build needs --real-tools DIR and --log NEW_FILE.\n";
            return 2;
        }
        try {
            diffzilla::detail::RecordBuildOptions request;
            request.standin = diffzilla::detail::running_executable_path().parent_path() / "diffzilla-record.exe";
            request.real_tools = native_path(options.at("--real-tools"));
            request.log = native_path(options.at("--log"));
            request.command = native_path(argv[2]);
            if (options.contains("--arguments"))
                request.arguments = diffzilla::detail::split_msvc_arguments(options.at("--arguments"));
            if (options.contains("--directory")) request.directory = native_path(options.at("--directory"));
            return diffzilla::detail::record_build(request, std::cout, std::cerr);
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "msdev-import") {
        const auto format = options.contains("--format") ? options.at("--format") : std::string("text");
        if (format != "text" && format != "json") {
            std::cerr << "msdev-import needs --format text|json.\n";
            return 2;
        }
        try {
            const auto file = std::filesystem::absolute(native_path(argv[2]));
            auto extension = path_text(file.extension());
            std::ranges::transform(extension, extension.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            if (extension != ".dsp" && extension != ".mak") {
                std::cerr << "msdev-import reads a .dsp project or the .mak makefile exported from it.\n";
                return 2;
            }
            const auto text = diffzilla::detail::read_import_file(file, 64ull * 1024 * 1024);
            const auto configuration = options.contains("--configuration") ? options.at("--configuration") : std::string{};
            const auto msdev = extension == ".dsp"
                                      ? diffzilla::detail::import_dsp(text, configuration, file.parent_path())
                                      : diffzilla::detail::import_exported_makefile(text, configuration, file.parent_path());
            if (options.contains("--compile-commands"))
                diffzilla::detail::write_import_report_new(native_path(options.at("--compile-commands")),
                                                           msdev.compile_commands.dump(2) + '\n');
            if (format == "json") {
                std::cout << nlohmann::json{{"project", msdev.project},
                                            {"configurations", msdev.configurations},
                                            {"configuration", msdev.configuration},
                                            {"configuration_note", msdev.configuration_note},
                                            {"compile_commands", msdev.compile_commands},
                                            {"skipped", msdev.skipped}}
                                 .dump(2)
                          << '\n';
                return 0;
            }
            std::cout << "Project " << msdev.project << ", configuration \"" << msdev.configuration << "\": "
                      << msdev.compile_commands.size() << " compile records, " << msdev.skipped.size()
                      << " sources skipped.\n";
            if (!msdev.configuration_note.empty())
                std::cout << msdev.configuration_note << ".\n";
            std::cout << "Configurations:\n";
            for (const auto& c : msdev.configurations)
                std::cout << (c == msdev.configuration ? "* " : "  ") << c << '\n';
            for (const auto& s : msdev.skipped)
                std::cout << "Skipped " << s.at("file").get<std::string>() << ": " << s.at("reason").get<std::string>()
                          << '\n';
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "msdev-import refused: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "record-log") {
        const auto format = options.contains("--format") ? options.at("--format") : std::string("text");
        if (format != "text" && format != "json") {
            std::cerr << "record-log needs --format text|json.\n";
            return 2;
        }
        try {
            const auto build = diffzilla::detail::recorded_build(
                diffzilla::detail::read_import_file(native_path(argv[2]), 256ull * 1024 * 1024));
            if (options.contains("--compile-commands"))
                diffzilla::detail::write_import_report_new(native_path(options.at("--compile-commands")),
                                                           build.at("compile_commands").dump(2) + '\n');
            if (options.contains("--batch")) {
                const auto path = native_path(options.at("--batch"));
                auto extension = path_text(path.extension());
                std::ranges::transform(extension, extension.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                if (extension != ".cmd" && extension != ".bat") {
                    std::cerr << "record-log --batch needs a .cmd or .bat file name.\n";
                    return 2;
                }
                const auto replay = diffzilla::detail::recorded_build_script(
                    diffzilla::detail::read_import_file(native_path(argv[2]), 256ull * 1024 * 1024), path_text(path.stem()));
                // Response files first, so that a refusal leaves no script behind.
                for (const auto& [file, bytes] : replay.response_files)
                    diffzilla::detail::write_import_report_new(path.parent_path() / file, bytes);
                diffzilla::detail::write_import_report_new(path, replay.script);
                std::cerr << "Replay script: " << replay.replayed << " invocations, " << replay.skipped
                          << " failed ones left out, " << replay.response_files.size() << " response files.\n";
            }
            if (options.contains("--makefile")) {
                const auto path = std::filesystem::absolute(native_path(options.at("--makefile")));
                const auto replay = diffzilla::detail::recorded_build_makefile(
                    diffzilla::detail::read_import_file(native_path(argv[2]), 256ull * 1024 * 1024), path);
                // Steps and response files first, so that a refusal leaves no makefile behind.
                for (const auto* files : {&replay.response_files, &replay.steps})
                    for (const auto& [file, bytes] : *files)
                        diffzilla::detail::write_import_report_new(path.parent_path() / file, bytes);
                diffzilla::detail::write_import_report_new(path, replay.makefile);
                std::cerr << "Replay makefile: " << replay.rules << " rules, " << replay.skipped
                          << " failed invocations left out, " << replay.scanned_files << " files read by the include scan.\n";
            }
            if (options.contains("--cmake")) {
                const auto directory = std::filesystem::absolute(native_path(options.at("--cmake")));
                const auto replay = diffzilla::detail::recorded_build_cmake(
                    diffzilla::detail::read_import_file(native_path(argv[2]), 256ull * 1024 * 1024), directory);
                // A new directory, so that the build tree a configure adds starts clean.
                if (!std::filesystem::create_directory(directory))
                    throw std::runtime_error("--cmake needs a new directory");
                for (const auto* files : {&replay.response_files, &replay.steps})
                    for (const auto& [file, bytes] : *files)
                        diffzilla::detail::write_import_report_new(directory / file, bytes);
                diffzilla::detail::write_import_report_new(directory / "CMakeLists.txt", replay.makefile);
                std::cerr << "Replay CMake project: " << replay.rules << " custom commands, " << replay.skipped
                          << " failed invocations left out, " << replay.scanned_files << " files read by the include scan.\n";
            }
            if (format == "json") {
                std::cout << build.dump(2) << '\n';
                return 0;
            }
            std::cout << "Recorded build: " << build.at("invocations").get<std::size_t>() << " invocations, "
                      << build.at("compile_commands").size() << " compile records, " << build.at("links").size()
                      << " link lines, " << build.at("archives").size() << " archives, "
                      << build.at("skipped").size() << " skipped.\n";
            for (const auto& archive : build.at("archives")) {
                std::cout << "Archive " << (archive.at("output").is_null() ? std::string("(default output)")
                                                                           : archive.at("output").get<std::string>())
                          << ", members in order:\n";
                for (const auto& input : archive.at("inputs")) std::cout << "  " << input.get<std::string>() << '\n';
            }
            for (const auto& link : build.at("links")) {
                std::cout << "Link " << (link.at("output").is_null() ? std::string("(default output)")
                                                                     : link.at("output").get<std::string>())
                          << " in " << link.at("directory").get<std::string>() << ", inputs in order:\n";
                for (const auto& input : link.at("inputs")) std::cout << "  " << input.get<std::string>() << '\n';
            }
            for (const auto& skip : build.at("skipped"))
                std::cout << "Skipped invocation " << skip.at("invocation").get<std::size_t>() << " ("
                          << skip.at("tool").get<std::string>() << "): " << skip.at("reason").get<std::string>()
                          << '\n';
            for (const auto& note : build.at("notes")) std::cout << "Note: " << note.get<std::string>() << '\n';
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "toolchain-env" && options.contains("--capture")) {
        const auto format = options.contains("--format") ? options.at("--format") : std::string("text");
        if (options.contains("--profile") || (format != "text" && format != "json")) {
            std::cerr << "toolchain-env --capture takes a script, no --profile, and --format text|json.\n";
            return 2;
        }
        try {
            const auto captured = diffzilla::detail::capture_script_environment(
                native_path(argv[2]), options.contains("--arguments") ? options.at("--arguments") : std::string{}, {},
                {}, std::chrono::steady_clock::now() + std::chrono::minutes(2));
            const auto u8 = captured.script.u8string();
            const std::string script(u8.begin(), u8.end());
            if (format == "json") {
                auto variables = nlohmann::json::array();
                for (const auto& v : captured.variables)
                    variables.push_back({{"name", v.name}, {"value", v.value ? nlohmann::json(*v.value) : nlohmann::json(nullptr)}});
                std::cout << nlohmann::json{{"schema", "diffzilla.toolchain-environment-capture"},
                                            {"schema_version", 1},
                                            {"script", script},
                                            {"arguments", captured.arguments},
                                            {"exit_code", captured.exit_code ? nlohmann::json(*captured.exit_code) : nlohmann::json(nullptr)},
                                            {"script_output", captured.script_output},
                                            {"variables", std::move(variables)}}
                                 .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                          << '\n';
                return 0;
            }
            std::cout << "Toolchain environment read from " << script
                      << (captured.arguments.empty() ? std::string{} : " " + captured.arguments)
                      << "; the script ran once through cmd";
            if (captured.exit_code) std::cout << " and exited with " << *captured.exit_code;
            std::cout << ".\n";
            for (const auto& v : captured.variables)
                std::cout << "  " << v.name << (v.value ? "=" + *v.value : std::string(" removed")) << '\n';
            if (captured.variables.empty()) std::cout << "  The script changed no variables.\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "toolchain-env") {
        const auto profile = options.contains("--profile")
                                 ? diffzilla::detail::toolchain_environment_profile(options.at("--profile"))
                                 : std::nullopt;
        const auto format = options.contains("--format") ? options.at("--format") : std::string("text");
        if (!profile || (format != "text" && format != "json")) {
            std::cerr << "toolchain-env needs --profile msvc5|msvc6|watcom10.5|watcom10.6 (or --capture for a script) and --format text|json.\n";
            return 2;
        }
        try {
            const auto derived = diffzilla::detail::derive_toolchain_environment(*profile, native_path(argv[2]));
            const auto text = [](const std::filesystem::path& p) {
                const auto u8 = p.u8string();
                return std::string(u8.begin(), u8.end());
            };
            if (format == "json") {
                auto variables = nlohmann::json::array();
                for (const auto& v : derived.variables) {
                    auto entries = nlohmann::json::array();
                    for (const auto& e : v.entries)
                        entries.push_back({{"path", text(e.path)}, {"exists", e.exists}});
                    variables.push_back({{"name", v.name},
                                         {"entries", std::move(entries)},
                                         {"append_inherited", v.append_inherited},
                                         {"removed", v.removed}});
                }
                std::cout << nlohmann::json{{"schema", "diffzilla.toolchain-environment"},
                                            {"schema_version", 1},
                                            {"profile", diffzilla::detail::toolchain_environment_profile_name(*profile)},
                                            {"root", text(derived.root)},
                                            {"source", derived.source},
                                            {"variables", std::move(variables)}}
                                 .dump(2)
                          << '\n';
                return 0;
            }
            std::cout << "Toolchain environment " << diffzilla::detail::toolchain_environment_profile_name(*profile)
                      << " from " << text(derived.root) << " (" << derived.source << "); nothing was run.\n";
            for (const auto& v : derived.variables) {
                if (v.removed) {
                    std::cout << "  " << v.name << " removed\n";
                    continue;
                }
                std::cout << "  " << v.name << '=';
                for (std::size_t n = 0; n < v.entries.size(); ++n)
                    std::cout << (n ? ";" : "") << text(v.entries[n].path);
                if (v.append_inherited)
                    std::cout << ";%" << v.name << '%';
                std::cout << '\n';
                for (const auto& e : v.entries)
                    if (!e.exists)
                        std::cout << "    missing directory: " << text(e.path) << '\n';
            }
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    const bool package_target = command == "diff" && options.contains("--target") && options.at("--target").starts_with("package:");
    if (command == "diff" && ((options.contains("--target") && options.at("--target") != "saved" && !package_target)
        || (package_target && options.at("--target").size() == 8))) {
        std::cerr << "Diff target must be saved or package:DIR.\n"; return 2;
    }
    const bool linked_diff = command == "diff" && options.contains("--mode") && options.at("--mode") == "linked";
    if (linked_diff) {
        const std::set<std::string> allowed{
            "--mode",         "--target",       "--image",      "--rebuilt-exe",
            "--format",       "--row-limit",    "--masks",      "--mask-file",
            "--report",       "--require",      "--map",        "--link-inputs",
            "--link-input",   "--symbol",       "--all",        "--unit",
            "--base-symbol",  "--score",        "--fail-under", "--padding",
            "--show-padding", "--type-pdb-map", "--mask-rules", "--confirm-large-rules",
            "--resource-inputs", "--variant-exe"};
        for (const auto& [name, value] : options) {
            (void)value;
            if (!allowed.contains(name)) {
                std::cerr << "Linked comparison does not accept " << name << '\n';
                return 2;
            }
        }
        if (options.contains("--link-inputs") && !options.contains("--map")) {
            std::cerr << "--link-inputs requires --map.\n";
            return 2;
        }
        if (options.contains("--variant-exe") && !options.contains("--map")) {
            std::cerr << "--variant-exe requires --map.\n";
            return 2;
        }
        const bool collection =
            !options.contains("--symbol") && (options.contains("--all") || options.contains("--unit"));
        if (options.contains("--all") && (options.contains("--symbol") || options.contains("--unit"))) {
            std::cerr << "Linked --all cannot be combined with --symbol or --unit.\n";
            return 2;
        }
        if (options.contains("--type-pdb-map") && !collection) {
            std::cerr << "Linked --type-pdb-map requires --all or --unit.\n";
            return 2;
        }
        if (collection) {
            if (std::string_view(argv[2]) == "-" || !options.contains("--link-inputs")) {
                std::cerr << "Linked mapped collections require a saved project and --link-inputs.\n";
                return 2;
            }
            if (options.contains("--link-input") || options.contains("--base-symbol")) {
                std::cerr << "Linked object comparisons use the manifest's object assignments. Omit --link-input "
                             "and --base-symbol.\n";
                return 2;
            }
        } else if (options.contains("--symbol")) {
            if (std::string_view(argv[2]) == "-" || !options.contains("--link-inputs") || !options.contains("--link-input")) {
                std::cerr << "Selected linked symbols require a saved project, --link-inputs and --link-input ID.\n";
                return 2;
            }
        } else {
            for (const auto* name : {"--link-input", "--all", "--unit", "--base-symbol", "--score", "--fail-under",
                                     "--padding", "--show-padding"})
                if (options.contains(name)) {
                    std::cerr << name << " requires --symbol, --all or --unit in linked mode.\n";
                    return 2;
                }
        }
        if (package_target || (std::string_view(argv[2]) == "-" && options.contains("--target"))) {
            std::cerr << "Linked comparison uses a saved project or - without --target.\n";
            return 2;
        }
        for (const auto* name : {"--image", "--rebuilt-exe"})
            if (!options.contains(name)) {
                std::cerr << "Missing " << name << '\n';
                return 2;
            }
        try {
            if (std::string_view(argv[2]) == "-")
                return diffzilla::detail::run_linked_diff_cli(nullptr, options);
            const auto snapshot = diffzilla::load_project_snapshot(native_path(argv[2]));
            for (const auto* problem : {&snapshot.project().diff_configuration.problem(), &snapshot.project().diff_configuration.local_problem()})
                if (!problem->empty()) std::cerr << *problem << '\n';
            return diffzilla::detail::run_linked_diff_cli(&snapshot, options);
        } catch (const std::exception& error) {
            std::cerr << "Error: " << error.what() << '\n';
            return 1;
        }
    }
    if (command == "diff" &&
        (options.contains("--resource-inputs") || options.contains("--rebuilt-exe") || options.contains("--require") ||
         options.contains("--map") || options.contains("--variant-exe") ||
         options.contains("--link-inputs") || options.contains("--link-input") || options.contains("--mask-rules") ||
         options.contains("--confirm-large-rules"))) {
        std::cerr << "Linked exe options, including PE mask rules, need --mode linked.\n";
        return 2;
    }
    if (command == "diff" && options.contains("--mode") && options.at("--mode") != "unit" && options.at("--mode") != "image") {
        std::cerr << "Diff mode must be unit, image or linked.\n";
        return 2;
    }
    if (command == "diff" && options.contains("--type-pdb") &&
        (!options.contains("--symbol") || (options.contains("--mode") && options.at("--mode") == "image"))) {
        std::cerr << "--type-pdb requires a single-symbol comparison.\n";
        return 2;
    }
    const bool image_diff = command == "diff" && options.contains("--mode") && options.at("--mode") == "image";
    const bool original_pair = options.contains("--against-symbol") || options.contains("--against-range");
    if (command == "diff" && (original_pair || options.contains("--range"))) {
        const bool one_side = options.contains("--symbol") != options.contains("--range");
        const bool one_against = options.contains("--against-symbol") != options.contains("--against-range");
        for (const auto* name : {"--mode", "--target", "--unit", "--all", "--rebuilt-object", "--rebuilt-root",
                                 "--base-symbol", "--archive-member", "--type-pdb", "--type-pdb-map", "--masks",
                                 "--report", "--cache", "--library-root"})
            if (options.contains(name) || !one_side || !one_against) {
                std::cerr << "--against-symbol and --against-range compare two parts of the original image: they need "
                             "one of --symbol or --range, and take no rebuilt, unit, mask or mode options.\n";
                return 2;
            }
    }
    if (image_diff &&
        (package_target || options.contains("--symbol") || options.contains("--all") || options.contains("--unit") ||
         options.contains("--module") || options.contains("--base-symbol") || options.contains("--mask-file") ||
         options.contains("--data-scope") || options.contains("--fail-under") ||
         options.contains("--rebuilt-root") == options.contains("--rebuilt-object"))) {
        std::cerr << "Image mode compares saved mappings. Supply exactly one of --rebuilt-root or --rebuilt-object.\n"; return 2;
    }
    if (command == "diff" && options.contains("--input-unit") &&
        !(image_diff && options.contains("--rebuilt-object"))) {
        std::cerr << "--input-unit requires image mode with one rebuilt input.\n";
        return 2;
    }
    if (image_diff && options.contains("--archive-member") && !options.contains("--rebuilt-object")) {
        std::cerr << "An image archive member requires one rebuilt input.\n";
        return 2;
    }
    if (command == "diff" && options.contains("--library-root") && (image_diff || package_target || options.contains("--symbol"))) {
        std::cerr << "--library-root requires a saved-project aggregate diff.\n"; return 2;
    }
    if (command == "diff" && options.contains("--name-proposals") && !image_diff) {
        std::cerr << "--name-proposals requires --mode image.\n"; return 2;
    }
    if (command == "diff" && options.contains("--locate") && !image_diff) {
        std::cerr << "--locate requires --mode image.\n"; return 2;
    }
    const bool aggregate_diff=command=="diff"&&!image_diff&&!options.contains("--symbol")&&(options.contains("--all")||options.contains("--unit"));
    if (command == "diff" && options.contains("--type-pdb-map") &&
        !(aggregate_diff || (image_diff && (options.contains("--rebuilt-root") || options.contains("--input-unit"))))) {
        std::cerr << "--type-pdb-map requires an aggregate object report, or image mode with an objects folder or a selected object.\n";
        return 2;
    }
    if (command == "diff" && options.contains("--discover-type-pdb") && !image_diff && (!aggregate_diff || package_target)) {
        std::cerr << "--discover-type-pdb requires a saved-project aggregate unit report or image mode.\n";
        return 2;
    }
    if(command=="diff"&&options.contains("--cache")&&!image_diff&&!(aggregate_diff&&!package_target)){
        std::cerr<<"--cache requires an image or saved-project aggregate diff.\n";return 2;
    }
    if(command=="diff"&&options.contains("--archive-member")&&aggregate_diff){
        std::cerr<<"--archive-member currently requires a single-symbol comparison.\n";return 2;
    }
    if (command == "diff" && options.contains("--mask-file") && !(package_target && aggregate_diff)) {
        std::cerr << "--mask-file requires an aggregate package diff.\n"; return 2;
    }
    if (command == "diff" && options.contains("--own-file") && !(package_target && aggregate_diff)) {
        std::cerr << "--own-file requires an aggregate package diff; a project report reads diff/own.csv.\n"; return 2;
    }
    const bool conflicting_report_inputs=options.contains("--rebuilt-root")&&options.contains("--rebuilt-object");
    if(aggregate_diff && options.contains("--data-scope")) {
        std::cerr<<"--data-scope requires --symbol; aggregate reports derive scopes per definition.\n";return 2;
    }
    if(aggregate_diff&&(options.contains("--module")||options.contains("--base-symbol")
        ||(options.contains("--all")&&options.contains("--unit"))||conflicting_report_inputs)){
        std::cerr<<"Aggregate diff requires --all or --unit, without --module/--base-symbol or conflicting rebuilt inputs.\n";return 2;
    }
    if(command=="diff"&&!aggregate_diff&&!image_diff&&(options.contains("--all")||options.contains("--rebuilt-root")||options.contains("--report"))){
        std::cerr<<"--all, --rebuilt-root and --report require an aggregate diff without --symbol.\n";return 2;
    }
    for (const auto* required : command == "rebind" ? std::vector<const char*>{"--reloc", "--to"}
                               : aggregate_diff && package_target ? std::vector<const char*>{}
                               : command == "diff" && package_target ? std::vector<const char*>{"--symbol", "--unit", "--rebuilt-object"}
                               : aggregate_diff || image_diff || original_pair ? std::vector<const char*>{"--image"}
                               : command == "diff" ? std::vector<const char*>{"--image", "--symbol"}
                               : command == "export" || command == "export-resources" ? std::vector<const char*>{"--image", "--out"}
                               : command == "repack" ? std::vector<const char*>{"--out"}
                               : command == "edit" ? std::vector<const char*>{"--changes"}
                               : command == "fold-verify" ? std::vector<const char*>{"--group", "--image"}
                               : command == "import-names" || command == "link-aliases" ? std::vector<const char*>{"--image", "--library"}
                               : command == "symbol-leads" || command == "reference-aliases" ? std::vector<const char*>{"--image"}
                               : command == "switch-storage" ? std::vector<const char*>{"--image", "--owner", "--file"}
                               : command == "names-list" ? std::vector<const char*>{"--image", "--file"}
                               : command == "record-sizes" || command == "align" || command == "literal-names" ? std::vector<const char*>{"--image"}
                               : command == "missing-references" ? std::vector<const char*>{"--image", "--symbol"}
                               : command == "folds" ? std::vector<const char*>{"--family"}
                               : command == "link-inputs" ? std::vector<const char*>{"--map"}
                               : command == "undo" ? std::vector<const char*>{"--change"}
                               : command == "set-compiler" ? std::vector<const char*>{"--compiler"}
                               : command == "new" || command == "seed" || command == "scan" || command == "coverage"
                                   ? std::vector<const char*>{"--image"}
                               : (command == "sweep" || command == "discover-function") ? std::vector<const char*>{"--image", "--rva"}
                               : std::vector<const char*>{}) {
        if (!options.contains(required)) { std::cerr << "Missing " << required << '\n'; return 2; }
    }
    if (command == "switch-storage") {
        const bool apply = options.contains("--apply");
        if (apply == options.contains("--preview") || apply != options.contains("--evidence")
            || apply != options.contains("--source") || apply != options.contains("--record")) {
            std::cerr << "Use --preview or --apply with --evidence, --source and --record. Use --help.\n";
            return 2;
        }
        if (options.contains("--format") && (options.contains("--json")
            || (options.at("--format") != "text" && options.at("--format") != "json"))) {
            std::cerr << "Use --format text|json or --json.\n";
            return 2;
        }
    }
    if (command == "names-list") {
        if (options.contains("--preview") == options.contains("--apply")) {
            std::cerr << "For names-list, supply exactly one of --preview or --apply. Use --help.\n";
            return 2;
        }
        if (options.contains("--format") && options.at("--format") != "text" && options.at("--format") != "json") {
            std::cerr << "names-list needs --format text|json.\n";
            return 2;
        }
    }
    if (command == "export") {
        const bool whole = options.contains("--all"), one = options.contains("--module");
        if (whole == one || (whole && options.contains("--rebuilt-object"))
            || (one && options.contains("--rebuilt-root"))) {
            std::cerr << "Export takes --module with an optional --rebuilt-object, "
                         "or --all with an optional --rebuilt-root. Use --help.\n";
            return 2;
        }
    }
    try {
        if (command == "recover") {
            diffzilla::require_converted_relocations(diffzilla::load_project_snapshot(native_path(argv[2])).project());
            std::cout << diffzilla::recover_project(native_path(argv[2])) << '\n';
            return 0;
        }
        if (command == "new") {
            const auto image_path = native_path(options.at("--image"));
            const auto image = diffzilla::load_pe(image_path);
            const auto name = options.contains("--name") ? options.at("--name") : path_text(image_path.stem());
            const auto created = diffzilla::create_project(image, name, path_text(image_path.filename()));
            diffzilla::save_project_new(created, native_path(argv[2]));
            std::cout << created.name << " (" << created.id << ")\nImage " << created.image.sha256
                      << "\n" << created.sections.size() << " logical sections, entry point "
                      << hex(image.entry_point().value) << '\n';
            return 0;
        }
        if (package_target && aggregate_diff) return diffzilla::detail::run_package_report_cli(native_path(options.at("--target").substr(8)), options);
        if (package_target) return diffzilla::detail::run_package_diff_cli(native_path(options.at("--target").substr(8)), options);
        project_folder = native_path(argv[2]);
        interrupted_save = diffzilla::interrupted_save_time(project_folder);
        unfinished_save = diffzilla::unfinished_save_time(project_folder);
        if (interrupted_save)
            std::cerr << "An interrupted save from " << *interrupted_save << " is pending; this reads the project as that save"
                         " leaves it, and the next save will finish it.\n";
        const auto snapshot = diffzilla::load_project_snapshot(native_path(argv[2]));
        for (const auto* problem : {&snapshot.project().diff_configuration.problem(), &snapshot.project().diff_configuration.local_problem()})
            if (!problem->empty()) std::cerr << *problem << '\n';
        const auto& project = snapshot.project();
        if (command == "convert-relocations") {
            const auto counts = diffzilla::relocation_conversion_preview(project);
            std::cout << counts.scanner_code << " scanner proposals in code become relocations; " << counts.scanner_data
                      << " scanner proposals in data and " << counts.scanner_without_owner << " scanner proposals without an owner are removed.\n"
                      << counts.hand_added << " hand-added undecided records become relocations; " << counts.dangling_decision
                      << " previously flagged relocations with missing targets become relocations; " << counts.existing_without_target
                      << " existing relocations without targets are unchanged.\n";
            std::optional<diffzilla::PeImage> original_image;
            if (options.contains("--image")) original_image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::ProjectEditor editor(snapshot);
            editor.apply("Convert undecided relocations", [](diffzilla::Project& draft) {
                diffzilla::convert_undecided_relocations(draft);
            }, nullptr, original_image ? &*original_image : nullptr);
            return publish(snapshot, editor.prepare_save("Convert undecided relocations"), options.contains("--preview"));
        }
        const auto undecided = diffzilla::undecided_relocations(project);
        if (undecided.total()) {
            const auto message = diffzilla::relocation_conversion_required_message(undecided);
            const bool read_only = command == "inspect" || command == "check" || command == "diff" || command == "coverage"
                || command == "sweep" || command == "discover-function" || command == "folds" || (command == "fold-verify" && !options.contains("--expected-digest"));
            // edit checks its complete request before allowing legacy repairs.
            if (!read_only && command != "edit") throw diffzilla::ValidationError(message);
            std::cerr << message << '\n';
        }

        if (command == "set-compiler") {
            diffzilla::ProjectEditor editor(snapshot);
            const auto description = "Set the compiler to " + options.at("--compiler");
            editor.apply(description, [&](diffzilla::Project& draft) {
                diffzilla::set_project_compiler(draft, options.at("--compiler"));
            });
            // The digest of a review has the compiler in it.
            const auto reviews = project.toolchain == options.at("--compiler") ? 0 : diffzilla::replicated_definitions(project).reviews.size();
            if (reviews)
                std::cout << "Another compiler makes the recorded policies of replicated definitions out of date: " << reviews
                          << ". Adopt them again with diffzilla replicated PROJECT --image EXE --all --readopt.\n";
            return publish(snapshot, editor.prepare_save(description), options.contains("--preview"));
        }
        if (command == "coverage") return coverage(project, options);
        if (command == "symbol-leads") return symbol_leads(snapshot, options);
        if (command == "switch-storage") return switch_storage(snapshot, options);
        if (command == "mark-not-in-original" || command == "unmark-not-in-original") {
            if (!options.contains("--object") || !options.contains("--symbol"))
                throw diffzilla::ValidationError("Not in the original needs --object and --symbol.");
            const auto& object=options.at("--object");
            const auto key=object.starts_with("object:")?object:diffzilla::diff::object_key(object);
            diffzilla::ProjectEditor editor(snapshot);
            const bool mark=command=="mark-not-in-original";
            editor.apply(mark?"Not in the original":"Remove Not in the original mark",[&](diffzilla::Project& draft) {
                draft.diff_configuration=mark
                    ? diffzilla::with_diff_own(draft.diff_configuration,key,options.at("--symbol"),options.contains("--note")?options.at("--note"):std::string{})
                    : diffzilla::without_diff_own(draft.diff_configuration,key,options.at("--symbol"));
            });
            return publish(snapshot,editor.prepare_save(mark?"Not in the original":"Remove Not in the original mark"),false);
        }
        if (command == "move-symbol-owner")
        {
            if (!options.contains("--image") || !options.contains("--rebuilt-root") || !options.contains("--object") ||
                !options.contains("--symbol") || options.contains("--preview") == options.contains("--apply"))
                throw diffzilla::ValidationError("Move symbol owner needs --image, --rebuilt-root, --object, an original "
                                                 "--symbol ID, and one of --preview or --apply.");
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::ProjectEditor editor(snapshot);
            const auto model = diffzilla::ProjectReadView::retain(editor.retain_revision());
            diffzilla::diff::ImageModeOptions request;
            request.rebuilt_root = native_path(options.at("--rebuilt-root"));
            request.capture_create_module = true;
            // --apply moves the symbol with the comparison --preview showed; it compares no object itself.
            const auto folder = model.root() / ".local" / "move-symbol-owner";
            diffzilla::diff::ImageResultStore store(folder,
                diffzilla::diff::image_store_context(model, image, request, "diffzilla-move-symbol-owner-v1"));
            const bool preview = options.contains("--preview");
            auto record = preview_record(model, *request.rebuilt_root);
            record.object = options.at("--object");
            record.symbol = options.at("--symbol");
            if (preview) {
                forget_preview_mapping(folder);
                request.previous_inputs = store.load_inputs(model);
                request.dependency_proofs = true;
                request.input_ready = [&](const auto& input) { store.put(input); };
            } else {
                (void)require_preview_mapping(folder, record, "Move symbol owner");
                request.previous_inputs = store.load_inputs(model);
                if (!request.previous_inputs.valid())
                    throw diffzilla::ValidationError("The last comparison is no longer available. Preview Move symbol owner again.");
                request.rebind_retained = true;
            }
            const auto compared = diffzilla::diff::collect_create_module(model, image, request);
            if (preview) {
                store.accept_unreadable();
                store.finish(compared, true);
                save_preview_mapping(folder, record);
            } else if (const auto capture = compared.inputs.create_module_capture()) {
                // An object rebuilt after the preview: the step that works is a new preview.
                for (const auto& input : capture->objects)
                    if ((input.key == record.object || input.path == record.object) && !input.file.empty() &&
                        diffzilla::diff::image_object_stamp(input.file, input.stamp.path, input.stamp.member) != input.stamp)
                        throw diffzilla::ValidationError(input.path + " changed or moved after the preview. Preview Move symbol owner again.");
            }
            for (const auto& input : compared.inputs.unreadable_inputs())
                std::cerr << input.path << " could not be read and is left out: " << input.error << '\n';
            std::vector<std::string> warnings;
            const bool changed = diffzilla::diff::move_symbol_owner(editor, image, compared.inputs, options.at("--object"),
                                                                    options.at("--symbol"), nullptr, &warnings);
            std::cout << nlohmann::json{{"action", "Move symbol owner"},
                                        {"object", options.at("--object")},
                                        {"symbol", options.at("--symbol")},
                                        {"changed", changed},
                                        {"warnings", warnings}}
                             .dump(2)
                      << '\n';
            if (options.contains("--preview") || !changed)
                return 0;
            return publish(snapshot, editor.prepare_save("Move symbol owner"), false);
        }
        if (command == "create-module") {
            if (!options.contains("--image") || !options.contains("--rebuilt-root")
                || options.contains("--object") == options.contains("--all")
                || options.contains("--preview") == options.contains("--apply")
                || (options.contains("--preview-file") && !options.contains("--preview"))
                || (options.contains("--include-ticked") && !options.contains("--apply")))
                throw diffzilla::ValidationError("Create module needs --image, --rebuilt-root, one of --object or --all, and one of --preview or --apply.");
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::ProjectEditor editor(snapshot);
            const auto model = diffzilla::ProjectReadView::retain(editor.retain_revision());
            diffzilla::diff::ImageModeOptions request;
            request.rebuilt_root = native_path(options.at("--rebuilt-root"));
            request.capture_create_module = true;
            const auto folder = model.root() / ".local" / "create-module";
            diffzilla::diff::ImageResultStore store(folder,
                diffzilla::diff::image_store_context(model, image, request, "diffzilla-create-module-v1"));
            const bool preview = options.contains("--preview");
            auto record = preview_record(model, *request.rebuilt_root);
            record.all = options.contains("--all");
            if (!record.all) record.object = options.at("--object");
            PreviewRecord saved;
            if (preview) {
                forget_preview_mapping(folder);
                request.previous_inputs = store.load_inputs(model);
                request.dependency_proofs = true;
                request.input_ready = [&](const auto& input) { store.put(input); };
            } else {
                saved = require_preview_mapping(folder, record, "Create module");
                request.previous_inputs = store.load_inputs(model);
                if (!request.previous_inputs.valid())
                    throw diffzilla::ValidationError("The last comparison is no longer available. Preview Create module again.");
                request.rebind_retained = true;
            }
            const auto compared = diffzilla::diff::collect_create_module(model, image, request);
            if (preview) {
                store.accept_unreadable();
                store.finish(compared, true);
            }
            for (const auto& input : compared.inputs.unreadable_inputs())
                std::cerr << input.path << " could not be read and is left out: " << input.error << '\n';
            std::vector<std::string> keys;
            if (options.contains("--object")) keys.push_back(options.at("--object"));
            // Apply plans the stored comparison as the preview did; an object changed since is left alone below.
            auto plan = diffzilla::diff::plan_create_module(model, image, compared.inputs, keys, nullptr, {},
                preview ? diffzilla::diff::CreateModulePreview::Full : diffzilla::diff::CreateModulePreview::Stored);
            // The plan's digest covers the objects it plans, so apply refuses objects nobody previewed.
            if (preview) {
                record.plan = plan.digest();
                save_preview_mapping(folder, record);
            } else if (plan.digest() != saved.plan) {
                if (saved.all != record.all || (!record.all && saved.object != record.object))
                    throw diffzilla::ValidationError("The preview was for " + create_module_scope(saved) + ", not " +
                                                     create_module_scope(record) + ". Preview Create module again for " +
                                                     create_module_scope(record) + ".");
                throw diffzilla::ValidationError("The comparison changed after the preview. Preview Create module again.");
            }
            if (preview) {
                const auto document = plan.preview().dump(2) + '\n';
                if (options.contains("--preview-file"))
                    diffzilla::detail::write_import_report_new(native_path(options.at("--preview-file")), document);
                std::cout << document;
                return 0;
            }
            if (options.contains("--include-ticked")) {
                std::vector<diffzilla::StableId> ticked;
                std::string digest;
                try {
                    std::ifstream review(native_path(options.at("--include-ticked")), std::ios::binary);
                    if (!review) throw diffzilla::ValidationError("Could not open the Create module preview file.");
                    const auto document = nlohmann::json::parse(review);
                    digest = document.at("digest").get<std::string>();
                    if (digest.size() != 64 || !document.at("objects").is_array())
                        throw diffzilla::ValidationError("Choose a Create module preview file.");
                    for (const auto& object : document.at("objects"))
                        for (const auto& row : object.at("review_rows")) {
                            if (row.at("ticked").get<bool>()) ticked.push_back(row.at("symbol").get<std::string>());
                            // Relocations your object proves; a preview file written without them still applies.
                            if (row.contains("relocations"))
                                for (const auto& relocation : row.at("relocations"))
                                    if (relocation.at("ticked").get<bool>()) ticked.push_back(relocation.at("id").get<std::string>());
                        }
                } catch (const nlohmann::json::exception&) {
                    throw diffzilla::ValidationError("Choose a Create module preview file with true or false for each ticked field.");
                }
                // An object that changed after the preview is left alone and the rest applied, as without the file.
                plan = diffzilla::diff::select_create_module_symbols(model, image, plan, ticked, nullptr, digest, true);
            } else {
                // What apply writes: an object that changed after the preview, or has no ticked row, is shown left alone.
                plan = diffzilla::diff::current_create_module_plan(model, image, plan, nullptr, true);
            }
            std::cout << plan.preview().dump(2) << '\n';
            diffzilla::diff::apply_create_module(editor, image, plan);
            return publish(snapshot, editor.prepare_save("Create modules"), false);
        }
        if (image_diff) return diffzilla::detail::run_image_diff_cli(snapshot, options);
        if (aggregate_diff) return diffzilla::detail::run_diff_report_cli(snapshot, options);
        if (command == "link-inputs") return diffzilla::detail::run_link_inputs_cli(snapshot, options);
        if (command == "replicated")
            return diffzilla::detail::run_replicated_cli(snapshot, options, [&](const diffzilla::ProjectChanges& changes, bool preview) {
                return publish(snapshot, changes, preview);
            });
        if (command == "diff") return diffzilla::detail::run_diff_cli(snapshot, options);
        if(command=="folds" || command=="fold-verify") {
            diffzilla::PageRequest page;
            if(options.contains("--offset")) page.offset=static_cast<std::size_t>(unsigned_quantity(options.at("--offset")));
            if(options.contains("--limit")) page.limit=static_cast<std::size_t>(unsigned_quantity(options.at("--limit")));
            if(!page.limit || page.limit>diffzilla::catalog_page_limit) throw diffzilla::ValidationError("Page limit must be 1..256");
            if(command=="fold-verify") {
                const auto image=diffzilla::load_pe(native_path(options.at("--image")));
                const auto review=diffzilla::preview_fold_verification(project,image,options.at("--group"));
                if(options.contains("--expected-digest")) {
                    diffzilla::ProjectEditor editor(snapshot);
                    std::vector<diffzilla::Operation> operations{diffzilla::FoldVerifyOperation{review.group_id,options.at("--expected-digest")}};
                    diffzilla::apply_operations(editor,operations,"Verify folded correspondence",{},&image);
                    return publish(snapshot,diffzilla::prepare_project_changes(snapshot,editor.draft(),"Verify folded correspondence"),options.contains("--preview"));
                }
                if(page.offset>review.diagnostics.size()) throw diffzilla::ValidationError("Diagnostic offset exceeds total");
                Json diagnostics=Json::array();
                const auto end=page.offset+std::min(page.limit,review.diagnostics.size()-page.offset);
                for(auto i=page.offset;i<end;++i) { const auto& d=review.diagnostics[i]; diagnostics.push_back({{"code",d.code},{"entity",d.entity_id},{"message",d.message}}); }
                std::cout<<Json{{"group",review.group_id},{"valid",review.valid},{"dependency_digest",review.dependency_digest},
                      {"byte_basis",review.compiler_patch_set_sha256.empty()?"raw-image":"compiler-preimage-v1"},
                      {"post_link_patch_set_sha256",review.compiler_patch_set_sha256.empty()?Json(nullptr):Json(review.compiler_patch_set_sha256)},
                    {"diagnostic_count",review.diagnostics.size()},{"offset",page.offset},{"diagnostics",diagnostics},
                    {"next_offset",end<review.diagnostics.size()?Json(end):Json(nullptr)}}.dump(2)<<'\n';
                return review.valid?0:3;
            }
            diffzilla::FoldQuery query;
            for(auto [flag,field]:std::initializer_list<std::pair<const char*,std::string*>>{
                {"--id",&query.id},{"--group",&query.group},{"--member",&query.member},{"--unit",&query.unit},
                {"--reference",&query.reference},{"--search",&query.text},{"--status",&query.status}})
                if(options.contains(flag)) *field=options.at(flag);
            const auto result=diffzilla::query_fold_records(project,options.at("--family"),query,page);
            Json entries=Json::array();
            for(const auto& row:result.entries) {
                diffzilla::Project selected;
                std::visit([&](const auto& value) {
                    using T=std::decay_t<decltype(value)>;
                    if constexpr(std::is_same_v<T,diffzilla::FoldGroup>) selected.fold_groups.push_back(value);
                    else if constexpr(std::is_same_v<T,diffzilla::FoldMember>) selected.fold_members.push_back(value);
                    else if constexpr(std::is_same_v<T,diffzilla::ComparisonUnit>) selected.comparison_units.push_back(value);
                    else if constexpr(std::is_same_v<T,diffzilla::FoldEmission>) selected.fold_emissions.push_back(value);
                    else selected.fold_choices.push_back(value);
                },row);
                const auto family=options.at("--family")+"s";
                const auto values=diffzilla::detail::fold_rows(selected).at(family).at(0);
                const auto& header=diffzilla::detail::fold_headers().at(family);
                Json entry=Json::object();for(std::size_t i=0;i<header.size();++i) entry[header[i]]=values[i];
                entries.push_back(std::move(entry));
            }
            std::cout<<Json{{"catalog",options.at("--family")},{"address_space","rva"},{"total",result.total},{"offset",result.offset},
                {"entries",entries},{"next_offset",result.next_offset?Json(*result.next_offset):Json(nullptr)}}.dump(2)<<'\n';
            return 0;
        }
        if (command == "edit") {
            diffzilla::ProjectEditor editor(snapshot);
            std::optional<diffzilla::PeImage> edit_image;
            if(options.contains("--image")) edit_image=diffzilla::load_pe(native_path(options.at("--image")));
            const auto description = diffzilla::apply_edit_request(editor, native_path(options.at("--changes")),edit_image?&*edit_image:nullptr);
            // A claim can go without its own edit when a symbol grows over it, so the claims removed are listed.
            std::string removed;
            const auto kept = diffzilla::project_claims(editor.draft());
            for (const auto& claim : diffzilla::project_claims(snapshot.project()))
                if (std::ranges::none_of(kept, [&](const diffzilla::Claim& c) { return c.id == claim.id; }))
                    removed += "Claim " + claim.id + " at VA [" + diffzilla::detail::hex(snapshot.project().image.image_base + claim.start.value)
                        + ", " + diffzilla::detail::hex(snapshot.project().image.image_base + claim.end) + ") is removed.\n";
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), description),
                           options.contains("--preview"), removed);
        }
        if (command == "seed") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::ProjectEditor editor(snapshot);
            diffzilla::SeedSummary summary;
            editor.apply("Seed imports", [&](diffzilla::Project& draft) { summary = diffzilla::seed_imports(draft, image); }, nullptr, &image);
            std::cout << summary.symbols << " import symbols, " << summary.sections_added
                      << " logical sections added, " << summary.sections_changed << " changed\n";
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Seed imports"),
                           options.contains("--preview"));
        }
        if (command == "import-names") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto library_path = native_path(options.at("--library"));
            const auto library = diffzilla::diff::load_archive(library_path);
            diffzilla::ProjectEditor editor(snapshot);
            diffzilla::ImportNameSummary summary;
            editor.apply("Add import names from the library", [&](diffzilla::Project& draft) {
                summary = diffzilla::rename_imports(draft, image, library, path_text(library_path.filename()));
            }, nullptr, &image);
            std::cout << diffzilla::import_names_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Add import names from the library"),
                           options.contains("--preview"));
        }
        if (command == "link-aliases") {
            if (options.contains("--rebuilt-root") == options.contains("--all")) {
                std::cerr << "link-aliases needs one of --rebuilt-root DIR or --all. Use --help.\n";
                return 2;
            }
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto library_path = native_path(options.at("--library"));
            const auto library = diffzilla::diff::load_archive(library_path);
            std::optional<std::set<std::string, std::less<>>> referenced;
            std::size_t unread = 0;
            if (options.contains("--rebuilt-root"))
                referenced = diffzilla::rebuilt_plain_externals(native_path(options.at("--rebuilt-root")), &unread);
            auto plan = diffzilla::plan_link_aliases(project, image, library, path_text(library_path.filename()),
                                                     referenced ? &*referenced : nullptr);
            plan.unread_objects = unread;
            std::cout << diffzilla::link_aliases_report(plan);
            if (plan.operations.empty()) {
                std::cout << "Nothing to add\n";
                return 0;
            }
            diffzilla::ProjectEditor editor(snapshot);
            const std::string label = "Record library aliases from " + plan.archive;
            (void)diffzilla::apply_operations(editor, plan.operations, label, std::nullopt, &image);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), label), options.contains("--preview"));
        }
        if (command == "reference-aliases") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::ReferenceAliasOptions choices;
            if (options.contains("--rebuilt-root")) choices.rebuilt_root = native_path(options.at("--rebuilt-root"));
            if (options.contains("--module")) choices.module = diffzilla::resolve_module(project, options.at("--module")).id;
            choices.replace = options.contains("--replace");
            const bool json = options.contains("--json"), preview = options.contains("--preview");
            const auto model = diffzilla::ProjectReadView::retain(diffzilla::ProjectRevision(snapshot));
            const auto plan = diffzilla::plan_reference_aliases(model, image, choices);
            const int code = plan.unread.empty() ? 0 : 1;
            if (!json) std::cout << diffzilla::reference_aliases_report(plan, image.image_base());
            std::string saved;
            if (!plan.operations.empty()) {
                diffzilla::ProjectEditor editor(snapshot);
                const std::string label = "Record library aliases of relocations";
                (void)diffzilla::apply_operations(editor, plan.operations, label, std::nullopt, &image);
                const auto changes = diffzilla::prepare_project_changes(snapshot, editor.draft(), label);
                if (!json) return publish(snapshot, changes, preview);
                if (!preview) saved = commit_changes(snapshot, changes, std::cerr).change_id;
            } else if (!json) {
                std::cout << "Nothing to change\n";
            }
            if (json) std::cout << diffzilla::reference_aliases_json(plan, image.image_base(), saved);
            return code;
        }
        if (command == "names-list") return cli_names_list(snapshot, options);
        if (command == "literal-names" && options.contains("--symbol")) {
            if (options.contains("--module")) throw std::invalid_argument("literal-names takes --module or --symbol, not both");
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto plan = diffzilla::plan_string_literal_name(project, image, options.at("--symbol"), options.contains("--wide"));
            std::cout << diffzilla::string_literal_naming_report(plan);
            if (!plan.refusal.empty()) return 1;
            if (plan.operations.empty()) return 0;
            diffzilla::ProjectEditor editor(snapshot);
            const std::string label = "Name a symbol as a string literal";
            (void)diffzilla::apply_operations(editor, plan.operations, label, std::nullopt, &image);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), label), options.contains("--preview"));
        }
        if (command == "literal-names" && options.contains("--wide")) throw std::invalid_argument("--wide needs --symbol");
        if (command == "missing-references") {
            if (options.contains("--rebuilt-object") && options.contains("--rebuilt-root"))
                throw std::invalid_argument("missing-references takes --rebuilt-object or --rebuilt-root, not both");
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto model = diffzilla::ProjectReadView::retain(diffzilla::ProjectRevision(snapshot));
            std::optional<std::filesystem::path> object, root;
            if (options.contains("--rebuilt-object")) object = native_path(options.at("--rebuilt-object"));
            if (options.contains("--rebuilt-root")) root = native_path(options.at("--rebuilt-root"));
            const auto review = diffzilla::diff::review_missing_references(model, image, options.at("--symbol"), object, root);
            std::cout << diffzilla::diff::missing_references_report(review.plan);
            if (!review.plan.refusal.empty()) return 1;
            if (review.plan.operations.empty()) return 0;
            diffzilla::ProjectEditor editor(snapshot);
            const auto label = diffzilla::diff::missing_references_label(review.plan);
            (void)diffzilla::apply_operations(editor, review.plan.operations, label, std::nullopt, &image);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), label), options.contains("--preview"));
        }
        if (command == "literal-names") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto module_id = options.contains("--module") ? diffzilla::resolve_module(project, options.at("--module")).id
                                                                : std::string{};
            const auto summary = diffzilla::review_literal_names(project, image, module_id);
            diffzilla::ProjectEditor editor(snapshot);
            editor.apply("Add literal names from their bytes", [&](diffzilla::Project& draft) { diffzilla::apply_literal_names(draft, image, summary); }, nullptr, &image);
            std::cout << diffzilla::literal_names_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Add literal names from their bytes"),
                           options.contains("--preview"));
        }
        // With --image and --rebuilt-root, literals also pair by content.
        const auto generated_content = [&](const std::string& module_id) -> std::optional<diffzilla::GeneratedContentPairs> {
            if (command != "generated-roles" || !options.contains("--rebuilt-root")) return std::nullopt;
            if (!options.contains("--image")) throw std::invalid_argument("--rebuilt-root requires --image");
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            auto content = diffzilla::generated_content_pairs(project, image, native_path(options.at("--rebuilt-root")), module_id);
            std::cout << diffzilla::generated_content_pairs_report(content);
            return content;
        };
        if (command == "generated-roles" && options.contains("--export-naming")) {
            const auto module_id = options.contains("--module") ? diffzilla::resolve_module(project, options.at("--module")).id
                                                                : std::string{};
            const auto content = generated_content(module_id);
            const auto summary = diffzilla::review_generated_naming(project, module_id, nullptr, content ? &*content : nullptr);
            // Export naming is a suggested fix too: only reviewed symbols change.
            if (!options.contains("--symbol")) {
                std::cout << diffzilla::generated_naming_report(summary);
                if (options.contains("--preview")) return 0;
                std::cerr << "Export naming requires --symbol ID[,ID...] reviewed from --preview.\n";
                return 2;
            }
            std::set<std::string, std::less<>> ids;
            for (std::string_view rest = options.at("--symbol"); !rest.empty();) {
                const auto comma = rest.find(',');
                ids.emplace(rest.substr(0, comma));
                rest = comma == rest.npos ? std::string_view{} : rest.substr(comma + 1);
            }
            diffzilla::ProjectEditor editor(snapshot);
            editor.apply("Add generated symbol names for export",
                         [&](diffzilla::Project& draft) { diffzilla::apply_generated_naming(draft, summary, ids); });
            std::cout << diffzilla::generated_naming_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Add generated symbol names for export"),
                           options.contains("--preview"));
        }
        if (command == "generated-roles") {
            const auto module_id = options.contains("--module") ? diffzilla::resolve_module(project, options.at("--module")).id
                                                                : std::string{};
            const auto content = generated_content(module_id);
            const auto summary = diffzilla::review_generated_roles(project, module_id, nullptr, content ? &*content : nullptr);
            // Roles are suggested fixes: a run records only symbols reviewed from
            // a preview and named explicitly.
            if (!options.contains("--symbol")) {
                std::cout << diffzilla::generated_roles_report(summary);
                if (options.contains("--preview")) return 0;
                std::cerr << "Recording roles requires --symbol ID[,ID...] reviewed from --preview.\n";
                return 2;
            }
            std::set<std::string, std::less<>> ids;
            for (std::string_view rest = options.at("--symbol"); !rest.empty();) {
                const auto comma = rest.find(',');
                ids.emplace(rest.substr(0, comma));
                rest = comma == rest.npos ? std::string_view{} : rest.substr(comma + 1);
            }
            diffzilla::ProjectEditor editor(snapshot);
            editor.apply("Record generated roles", [&](diffzilla::Project& draft) { diffzilla::apply_generated_roles(draft, summary, ids); });
            std::cout << diffzilla::generated_roles_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Record generated roles"),
                           options.contains("--preview"));
        }
        if (command == "align") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto module_id = options.contains("--module") ? diffzilla::resolve_module(project, options.at("--module")).id
                                                                : std::string{};
            std::optional<std::filesystem::path> root;
            if (options.contains("--rebuilt-root")) root = native_path(options.at("--rebuilt-root"));
            const auto summary = diffzilla::review_alignment(project, image, root ? &*root : nullptr, module_id);
            // Alignment fixes are suggested or heuristic, never bulk: a run applies
            // only proposals reviewed from a preview and named explicitly.
            if (!options.contains("--preview") && !options.contains("--contribution")) {
                std::cout << diffzilla::alignment_report(summary);
                std::cerr << "Applying alignment requires --contribution ID[,ID...] reviewed from --preview.\n";
                return 2;
            }
            auto selected = summary;
            if (options.contains("--contribution")) {
                std::set<std::string> ids;
                for (std::string_view rest = options.at("--contribution"); !rest.empty();) {
                    const auto comma = rest.find(',');
                    ids.emplace(rest.substr(0, comma));
                    rest = comma == rest.npos ? std::string_view{} : rest.substr(comma + 1);
                }
                for (auto& result : selected.contributions) {
                    const bool named = ids.erase(result.contribution) != 0;
                    if (named && result.status != diffzilla::AlignmentStatus::Proposed) {
                        std::cerr << "Contribution " << result.contribution << " has no alignment proposal ("
                                  << diffzilla::alignment_status(result.status) << ").\n";
                        return 1;
                    }
                    if (!named && result.status == diffzilla::AlignmentStatus::Proposed)
                        result.status = diffzilla::AlignmentStatus::Interval; // Reported, not applied.
                }
                if (!ids.empty()) { std::cerr << "Unknown or out-of-scope contribution " << *ids.begin() << ".\n"; return 1; }
            }
            diffzilla::ProjectEditor editor(snapshot);
            editor.apply("Align contributions", [&](diffzilla::Project& draft) { diffzilla::apply_alignment(draft, image, selected); }, nullptr, &image);
            std::cout << diffzilla::alignment_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Align contributions"),
                           options.contains("--preview"));
        }
        if (command == "record-sizes") {
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto model = diffzilla::ProjectReadView::retain(diffzilla::ProjectRevision(snapshot));
            diffzilla::Listing listing(model, &image);
            const auto module_id = options.contains("--module") ? diffzilla::resolve_module(project, options.at("--module")).id
                                                                : std::string{};
            const auto summary = diffzilla::review_record_sizes(model, image, listing, module_id);
            diffzilla::ProjectEditor editor(snapshot);
            diffzilla::apply_record_sizes(editor, image, summary);
            std::cout << diffzilla::record_sizes_report(summary);
            return publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), "Size RTTI records"),
                           options.contains("--preview"));
        }
        if (command == "scan") {
            diffzilla::ScanScope scope;
            std::string label;
            if (options.contains("--module")) {
                const auto& module = diffzilla::resolve_module(project, options.at("--module"));
                scope.module_id = module.id;
                label = "Scan " + module.name;
            }
            if (options.contains("--contribution")) {
                scope.contribution_id = options.at("--contribution");
                label = "Scan " + scope.contribution_id;
            }
            if (options.contains("--rva") || options.contains("--end")) {
                const auto start = options.contains("--rva") ? parse_rva(options.at("--rva")) : std::nullopt;
                const auto end = options.contains("--end") ? parse_rva(options.at("--end")) : std::nullopt;
                if (!start || !end) { std::cerr << "Enter hexadecimal RVAs for --rva and --end.\n"; return 2; }
                scope.begin = diffzilla::Rva{*start};
                scope.end = *end;
                label = "Scan " + hex(*start) + ".." + hex(*end);
            }
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            const bool all = options.contains("--all");
            if (all) {
                if (!label.empty()) { std::cerr << "Use --all without --module, --contribution, --rva and --end.\n"; return 2; }
                label = "Scan all code";
            }
            if (label.empty()) throw diffzilla::ValidationError("Choose what to scan: --module, --contribution, --rva with --end, or --all.");
            diffzilla::ProjectEditor editor(snapshot);
            std::vector<diffzilla::ScannedCode> parts;
            editor.apply(label, [&](diffzilla::Project& draft) {
                if (all) parts = diffzilla::scan_all_code(draft, image);
                else parts.push_back({{}, 0, diffzilla::scan_references(draft, image, scope)});
            }, nullptr, &image);
            if (parts.empty()) { std::cerr << "No module has code to scan. Run create-module first.\n"; return 1; }
            std::size_t left_out = 0;
            for (const auto& part : parts) {
                if (all) std::cout << "RVA " << hex(part.begin.value) << ".." << hex(static_cast<std::int64_t>(part.end)) << '\n';
                std::cout << diffzilla::scan_report(part.summary) << '\n';
                for (const auto& text : part.summary.left_out) std::cout << "left out: " << text << '\n';
                for (const auto& note : part.summary.notes) std::cout << "note " << note << '\n';
                left_out += part.summary.left_out.size();
            }
            const int status = publish(snapshot, diffzilla::prepare_project_changes(snapshot, editor.draft(), label),
                                       options.contains("--preview"));
            return status == 0 && left_out ? 3 : status;
        }
        if (command == "discover-function") {
            const auto address = parse_rva(options.at("--rva"));
            if (!address) { std::cerr << "Enter a hexadecimal RVA.\n"; return 2; }
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            std::cout << diffzilla::discovery_report(diffzilla::discover_function(project, image, diffzilla::Rva{*address}));
            return 0;
        }
        if (command == "sweep") {
            const auto address = parse_rva(options.at("--rva"));
            if (!address) { std::cerr << "Enter a hexadecimal RVA.\n"; return 2; }
            const auto image = diffzilla::load_pe(native_path(options.at("--image")));
            diffzilla::Listing listing(project, &image);
            const auto swept = listing.sweep(diffzilla::Rva{*address}, !options.contains("--to-boundary"));
            std::cout << "Sweep " << hex(swept.start.value) << ".." << hex(static_cast<std::int64_t>(swept.end))
                      << '\n' << swept.instructions << " instructions\nEnds at " << sweep_end(swept.reason) << '\n';
            return 0;
        }
        if (command == "undo") {
            const auto changes = diffzilla::read_project_changes(snapshot, options.at("--change"));
            const auto saved = commit_changes(snapshot, diffzilla::reverse_project_changes(changes));
            std::cout << "Saved change " << saved.change_id << "\nMapping snapshot " << saved.snapshot.project().digest << '\n';
            return 0;
        }
        if (command == "repack") {
            diffzilla::save_project_new(project, native_path(options.at("--out")), true);
            std::cout << "Repacked metadata to " << options.at("--out") << '\n';
            return 0;
        }
        std::map<std::string_view, const diffzilla::ProjectSymbol*> symbol_index;
        for (const auto& symbol : project.symbols) symbol_index.emplace(symbol.id, &symbol);
        const auto target_name = [&](std::string_view id) {
            const auto found = symbol_index.find(id);
            return found == symbol_index.end() ? std::string(id) : found->second->name;
        };
        std::string module_id;
        if (options.contains("--module")) module_id = diffzilla::resolve_module(project, options.at("--module")).id;
        if (command == "rebind") {
            const auto reference = diffzilla::rebind_project_reference(project, options.at("--reloc"), options.at("--to"));
            std::optional<diffzilla::PeImage> original_image;
            if (options.contains("--image")) original_image = diffzilla::load_pe(native_path(options.at("--image")));
            const auto change_id = diffzilla::save_reference(snapshot, reference, original_image ? &*original_image : nullptr);
            // Saving, or checking an unchanged row against the disk, finished the interrupted save first.
            announce_recovery();
            std::cout << reference.id << " -> " << reference.target_id << " + " << hex(reference.addend) << '\n';
            const auto original = std::ranges::find(project.references, reference.id, &diffzilla::ProjectReference::id);
            if (original != project.references.end() && !original->alias_id.empty() && reference.alias_id.empty())
                std::cout << "Relocation " << reference.id << " no longer has the library alias " << original->alias_id << ".\n";
            if (!change_id.empty()) std::cout << "Saved change " << change_id << '\n';
            return 0;
        }
        std::optional<diffzilla::PeImage> image;
        if (options.contains("--image")) image = diffzilla::load_pe(native_path(options.at("--image")));
        if (command == "export-resources") {
            // The original's resources as a .res file, the same export the GUI makes (Q12).
            if (image->sha256() != project.image.sha256)
                throw diffzilla::ValidationError("The image is not this project's: its SHA-256 differs");
            const auto layout = diffzilla::inspect_pe_resources(*image);
            const auto prepared = diffzilla::prepare_resource_export(*image, layout, {});
            diffzilla::detail::write_report_new(native_path(options.at("--out")),
                std::string_view(reinterpret_cast<const char*>(prepared.bytes.data()), prepared.bytes.size()));
            if (options.contains("--report"))
                diffzilla::detail::write_report_new(native_path(options.at("--report")), prepared.report + '\n');
            std::cout << "Wrote " << prepared.record_count << (prepared.record_count == 1 ? " resource" : " resources") << " ("
                      << prepared.payload_bytes << " payload bytes) to " << options.at("--out") << "\nSHA-256 " << prepared.sha256
                      << "\nOrder: by declared address; the original's own record order is not known.\n";
            return 0;
        }
        if (command == "export") {
            std::optional<std::filesystem::path> rebuilt;
            if (options.contains("--rebuilt-object")) rebuilt = native_path(options.at("--rebuilt-object"));
            if (options.contains("--rebuilt-root")) rebuilt = native_path(options.at("--rebuilt-root"));
            diffzilla::ExportOptions export_options;
            if(options.contains("--mode")) {
                const auto& mode=options.at("--mode");
                if(mode=="physical") export_options.mode=diffzilla::ExportMode::Physical;
                else if(mode!="unfolded") throw diffzilla::ValidationError("Export mode must be physical or unfolded");
            }
            const auto selection=[&](const char* flag,std::vector<diffzilla::StableId>& ids) {
                if(!options.contains(flag)) return;
                std::string_view text=options.at(flag);
                while(true) {
                    auto comma=text.find(',');ids.emplace_back(text.substr(0,comma));
                    if(ids.size()>256) throw diffzilla::ValidationError("At most 256 export selectors");
                    if(comma==text.npos) break;text.remove_prefix(comma+1);
                }
            };
            selection("--comparison-unit",export_options.comparison_units);selection("--emission",export_options.emissions);
            const auto destination = native_path(options.at("--out"));
            const auto summary = options.contains("--all")
                ? diffzilla::export_project(snapshot, *image, destination, rebuilt,nullptr,export_options)
                : diffzilla::export_module(snapshot, *image, module_id, destination, rebuilt,nullptr,export_options);
            std::size_t width = 0;
            for (const auto& unit : summary.units) width = std::max(width, unit.name.size());
            for (const auto& unit : summary.units) {
                std::cout << "  " << unit.name << std::string(width - unit.name.size() + 2, ' ');
                if (unit.status == diffzilla::ExportStatus::Exported) std::cout << "exported  " << unit.object_path;
                else if (unit.status == diffzilla::ExportStatus::Empty) std::cout << "empty     owns no allocation";
                else {
                    std::cout << "blocked   " << unit.errors << " errors";
                    std::size_t shown = 0;
                    for (const auto& d : unit.diagnostics) {
                        if (d.severity != diffzilla::Severity::Error) continue;
                        if (++shown > 5) { std::cout << "\n      and " << unit.errors - 5 << " more"; break; }
                        std::cout << "\n      [" << d.code << "] " << d.entity_id << ": " << d.message;
                    }
                }
                // Show warnings about addresses that export as numbers.
                for (const auto& d : unit.diagnostics)
                    if (d.severity == diffzilla::Severity::Warning &&
                        (d.code == "possible-pointers-without-relocation" || d.code == "data-without-relocation-evidence"
                         || d.code == "resource-tree-offset"))
                        std::cout << "\n      warning [" << d.code << "] " << d.message;
                std::cout << '\n';
            }
            std::cout << "Exported " << summary.exported << " of " << summary.units.size() << " modules to "
                      << options.at("--out");
            if (summary.blocked || summary.empty)
                std::cout << " (" << summary.blocked << " blocked, " << summary.empty << " empty)";
            std::cout << "\nExport " << summary.export_id << '\n';
            for (const auto& note : summary.notes) std::cout << "Warning: " << note << '\n';
            // A whole-project export accounts for every section byte: in an object, or named here as a gap (C40).
            std::uint64_t unclaimed = 0;
            std::vector<diffzilla::diff::ReportRange> gaps;
            if (options.contains("--all")) {
                std::vector<diffzilla::diff::ReportRange> owned;
                for (const auto& c : project.contributions)
                    if (c.size) owned.push_back({c.rva.value, c.size});
                std::ranges::sort(owned, {}, &diffzilla::diff::ReportRange::start);
                std::vector<diffzilla::diff::ReportRange> claimed;  // disjoint, in address order
                for (const auto& range : owned) {
                    if (!claimed.empty() && range.start <= claimed.back().start + claimed.back().size)
                        claimed.back().size = std::max(claimed.back().start + claimed.back().size, range.start + range.size) - claimed.back().start;
                    else claimed.push_back(range);
                }
                for (const auto& section : diffzilla::diff::image_coverage_sections(*image, owned, project.toolchain)) {
                    std::uint64_t at = section.start;
                    const auto end = section.start + section.size;
                    for (const auto& range : claimed) {
                        if (range.start + range.size <= at) continue;
                        if (range.start >= end) break;
                        if (range.start > at) gaps.push_back({at, range.start - at}), unclaimed += range.start - at;
                        at = range.start + range.size;
                    }
                    if (end > at) gaps.push_back({at, end - at}), unclaimed += end - at;
                }
            }
            if (!gaps.empty()) {
                std::cout << "Not complete: " << unclaimed << " bytes in " << gaps.size()
                          << (gaps.size() == 1 ? " gap" : " gaps") << " no module claims are in no object\n";
                std::size_t shown = 0;
                for (const auto& gap : gaps) {
                    if (++shown > 10) { std::cout << "  and " << gaps.size() - 10 << " more gaps\n"; break; }
                    std::cout << "  gap " << hex(std::int64_t(project.image.image_base + gap.start)) << ", " << gap.size
                              << (gap.size == 1 ? " byte\n" : " bytes\n");
                }
            }
            return summary.blocked || !gaps.empty() ? 3 : 0;
        }
        if (command == "inspect") {
            using namespace diffzilla;
            const auto by_symbol = options.contains("--symbol"), by_claim = options.contains("--claim");
            const auto by_reloc = options.contains("--reloc");
            if (static_cast<int>(by_symbol) + by_claim + by_reloc > 1)
                throw ValidationError("Select one symbol, claim or relocation");
            if (options.contains("--axis") && !options.contains("--grade"))
                throw ValidationError("--axis requires --grade");
            const auto filter = options.contains("--grade")
                ? std::optional(parse_evidence_grade(options.at("--grade"))) : std::nullopt;
            const auto axis = options.contains("--axis")
                ? std::optional(parse_grade_axis(options.at("--axis"))) : std::nullopt;
            if (by_reloc && filter) throw ValidationError("Grade filters apply to symbols and claims");
            const auto claims = project_claims(project);
            const auto grades = project_grades(project);
            const auto select = [&](GradeSubject kind) {
                return filter ? graded_subjects(grades, kind, *filter, axis) : std::set<StableId, std::less<>>{};
            };
            const auto selected_claims = select(GradeSubject::Claim);
            const auto selected_symbols = select(GradeSubject::Symbol);
            const auto owner_module = [&](std::string_view owner) -> std::string_view {
                if (owner.starts_with("module:")) return owner.substr(7);
                if (owner.starts_with("unit:")) {
                    const auto unit = std::ranges::find(project.comparison_units, owner.substr(5), &ComparisonUnit::id);
                    if (unit != project.comparison_units.end()) return unit->module_id;
                }
                return {};
            };
            const auto claim_in_module = [&](const Claim& claim) {
                return module_id.empty() || owner_module(claim.owner) == module_id || owner_module(claim.candidate_owner) == module_id;
            };
            const auto witnesses = image && !grades.empty() ? detail::pe_witness_records(*image) : std::vector<detail::PeWitnessRecord>{};
            const auto print_grades = [&](GradeSubject kind, std::string_view id) {
                for (const auto axis : {GradeAxis::Identity, GradeAxis::Extent}) {
                    std::cout << "  " << grade_axis_name(axis) << ' ';
                    const auto found = std::ranges::find_if(grades, [&](const Grade& grade) {
                        return grade.subject_kind == kind && grade.subject == id && grade.axis == axis;
                    });
                    if (found == grades.end()) { std::cout << "ungraded\n"; continue; }
                    const auto& grade = *found;
                    std::cout << evidence_grade_name(grade.value) << " (" << grade.basis << ")\n";
                    if (!grade.asserted_owner.empty()) std::cout << "    asserted owner " << grade.asserted_owner << '\n';
                    if (!grade.asserted_name.empty()) std::cout << "    asserted name " << grade.asserted_name << '\n';
                    if (grade.start && grade.end) std::cout << "    asserted RVA " << hex(*grade.start) << ".." << hex(*grade.end) << '\n';
                    if (!grade.witness_kind.empty()) std::cout << "    witness " << grade.witness_kind << ' ' << grade.witness_key << '\n';
                    const auto hint = detail::grade_witness_hint(project, grade, image ? &*image : nullptr, &witnesses);
                    if (hint != WitnessHint::None) std::cout << "    " << witness_hint_name(hint) << '\n';
                }
            };
            const auto print_claim = [&](const Claim& claim) {
                std::cout << "claim " << claim.id << " RVA " << hex(claim.start.value) << ".." << hex(claim.end)
                          << " " << claim_content_name(claim.content) << " section " << claim.section << '\n';
                if (!claim.owner.empty()) std::cout << "  owner " << claim.owner << '\n';
                if (!claim.candidate_owner.empty()) std::cout << "  candidate owner " << claim.candidate_owner << '\n';
                if (!claim.replica_group.empty()) std::cout << "  replica " << claim.replica_group << " slot " << claim.replica_slot << '\n';
                std::cout << "  reason " << claim.reason << '\n';
                print_grades(GradeSubject::Claim, claim.id);
            };
            if (by_claim || by_symbol || filter) {
                if (by_claim && std::ranges::find(claims, options.at("--claim"), &Claim::id) == claims.end())
                    throw ValidationError("Claim ID not found");
                if (by_symbol && std::ranges::find(project.symbols, options.at("--symbol"), &ProjectSymbol::id) == project.symbols.end())
                    throw ValidationError("Symbol ID not found");
                if (!by_symbol) for (const auto& claim : claims)
                    if ((!by_claim || claim.id == options.at("--claim")) && claim_in_module(claim) &&
                        (!filter || selected_claims.contains(claim.id))) print_claim(claim);
                if (!by_claim) for (const auto& symbol : project.symbols) {
                    if ((by_symbol && symbol.id != options.at("--symbol")) || (filter && !selected_symbols.contains(symbol.id))) continue;
                    if (!module_id.empty() && owner_module(symbol_annotation_owner(project, symbol)) != module_id) continue;
                    std::cout << "symbol " << symbol.id << ' ' << symbol.name << " RVA "
                              << (symbol.rva ? hex(symbol.rva->value) : "unknown") << '\n';
                    if (!symbol.absolute_module_id.empty())
                        std::cout << "  absolute value " << hex(*symbol.absolute_value) << " defined by module " << symbol.absolute_module_id << '\n';
                    print_grades(GradeSubject::Symbol, symbol.id);
                    for (const auto& origin : project_claim_origins(project)) if (origin.symbol == symbol.id)
                        std::cout << "  former claim " << origin.former_claim << " RVA " << hex(origin.start.value)
                                  << ".." << hex(origin.end) << " (" << origin.reason << ")\n";
                }
                return 0;
            }
            if (!module_id.empty()) for (const auto& claim : claims)
                if (claim_in_module(claim)) print_claim(claim);
        }
        if (command == "inspect" && options.contains("--reloc")) {
            const auto found = std::ranges::find(project.references, options.at("--reloc"), &diffzilla::ProjectReference::id);
            if (found == project.references.end()) throw diffzilla::ValidationError("relocation ID not found");
            const auto owner = std::ranges::find(project.contributions, found->contribution_id, &diffzilla::Contribution::id);
            if (!module_id.empty() && (owner == project.contributions.end() || owner->module_id != module_id))
                throw diffzilla::ValidationError("relocation does not belong to selected module");
            std::cout << "Relocation " << found->id << " at RVA " << hex(found->source.value)
                      << "\nContribution " << found->contribution_id << "\nBinding " << found->target_id
                      << " (" << target_name(found->target_id) << ") + " << hex(found->addend) << '\n';
            if (!found->alias_id.empty())
                std::cout << "Library alias " << found->alias_id << " (" << diffzilla::weak_external_name(project, found->alias_id) << ")\n";
            std::cout << "State " << (found->state == diffzilla::ReferenceState::Accepted ? "accepted"
                : found->state == diffzilla::ReferenceState::Rejected ? "rejected" : "unresolved") << '\n';
            if (found->observed_absolute_value) std::cout << "Observed fixed value " << hex(*found->observed_absolute_value) << '\n';
            if (found->observed_target) std::cout << "Observed target " << hex(found->observed_target->value) << '\n';
            if (!found->target_id.empty()) {
                const auto anchor = diffzilla::project_symbol_target(project, found->target_id);
                if (anchor) std::cout << (anchor->absolute ? "Current fixed target " : "Current target ") << hex(std::int64_t{anchor->value} + found->addend) << '\n';
            }
            auto related = diffzilla::check_project(project, owner == project.contributions.end() ? std::string_view{} : owner->module_id);
            std::erase_if(related, [&](const auto& d) {
                return !d.entity_id.empty() && d.entity_id != found->id && d.entity_id != found->contribution_id && d.entity_id != found->target_id;
            });
            print_diagnostics(related, true);
            return 0;
        }
        std::optional<diffzilla::FullStorageReproof> full;
        if (options.contains("--full")) full.emplace();
        const auto diagnostics = diffzilla::check_project(project, module_id, image ? &*image : nullptr);
        if (command == "inspect") {
            std::cout << project.name << " (" << project.id << ")\nMapping snapshot " << project.digest << "\nImage " << project.image.sha256 << '\n'
                      << project.modules.size() << " modules, " << project.contributions.size() << " contributions, "
                      << project.symbols.size() << " symbols, " << project.references.size() << " relocations\n";
            if (!module_id.empty()) {
                const auto& module = diffzilla::resolve_module(project, module_id);
                std::set<std::string_view> contributions;
                for (const auto& c : project.contributions) if (c.module_id == module_id) {
                    contributions.insert(c.id);
                    std::cout << c.id << " RVA " << hex(c.rva.value) << " size " << hex(c.size)
                              << (c.kind == diffzilla::SectionKind::Bss ? " BSS" : " initialized") << '\n';
                }
                for (const auto& symbol : project.symbols) if (contributions.contains(symbol.contribution_id))
                    std::cout << "symbol " << symbol.id << " " << symbol.name << " RVA " << (symbol.rva ? hex(symbol.rva->value) : "unknown") << '\n';
                for (const auto& symbol : project.symbols) if (!symbol.absolute_module_id.empty() && symbol.absolute_module_id == module.id)
                    std::cout << "symbol " << symbol.id << " " << symbol.name << " absolute value " << hex(*symbol.absolute_value) << '\n';
                for (const auto& reference : project.references) if (contributions.contains(reference.contribution_id))
                    std::cout << "reloc " << reference.id << " RVA " << hex(reference.source.value) << " -> "
                              << reference.target_id << " (" << target_name(reference.target_id) << ") + " << hex(reference.addend) << '\n';
                const auto refs = std::ranges::count_if(project.references, [&](const auto& r) { return contributions.contains(r.contribution_id); });
                std::cout << module.name << ": " << contributions.size() << " contributions, " << refs << " relocations\n";
            }
        } else std::cout << (image ? "Metadata and image checks\n" : "Metadata checks only; executable backing was not checked\n");
        print_diagnostics(diagnostics, !module_id.empty());
        return command == "check" && std::ranges::any_of(diagnostics, [](const auto& d) { return d.severity == diffzilla::Severity::Error; }) ? 3 : 0;
    } catch (const diffzilla::OriginalRequired& error) {
        std::cerr << "Error: " << error.what() << (supported.at(command).contains("--image") ? ". Give --image EXE.\n" : "\n"); return 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n'; return 1;
    }
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
{
    std::vector<std::string> text;
    std::vector<char*> arguments;
    text.reserve(argc);
    for (int i = 0; i < argc; ++i) {
        const auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, nullptr, 0, nullptr, nullptr);
        if (length == 0) { std::cerr << "Invalid Unicode command-line argument\n"; return 2; }
        std::string value(static_cast<std::size_t>(length), '\0');
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, value.data(), length, nullptr, nullptr)) return 2;
        value.pop_back();
        text.push_back(std::move(value));
    }
    for (auto& value : text) arguments.push_back(value.data());
    return cli_main(argc, arguments.data());
}
#else
int main(int argc, char** argv) { return cli_main(argc, argv); }
#endif
