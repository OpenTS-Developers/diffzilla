#include "diffzilla/library_modules.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include <algorithm>
#include <set>

namespace diffzilla
{
bool is_library_module_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("library-module-v");
}
std::string library_member_selector(const LibraryModule& library, std::string_view object_path)
{
    if (!library.member.empty()) return library.member;
    const auto slash = object_path.find_last_of("/\\");
    return std::string(slash == object_path.npos ? object_path : object_path.substr(slash + 1));
}
namespace
{
using Json = nlohmann::json;
[[noreturn]] void fail(std::string_view id, std::string_view problem)
{
    throw ValidationError("library module " + std::string(id) + ": " + std::string(problem));
}
void need(bool yes, std::string_view id, std::string_view problem)
{
    if (!yes) fail(id, problem);
}
Json detail_object(std::string_view text, std::string_view id)
{
    need(text.size() <= 4096, id, "detail exceeds 4096 bytes");
    std::set<std::string> keys;
    auto value = Json::parse(
        text,
        [&](int depth, Json::parse_event_t event, Json& parsed) {
            if (event == Json::parse_event_t::object_start) need(depth == 0, id, "nested detail is unsupported");
            if (event == Json::parse_event_t::array_start) fail(id, "arrays in detail are unsupported");
            if (event == Json::parse_event_t::key)
                need(keys.insert(parsed.get<std::string>()).second, id, "duplicate detail key");
            return true;
        },
        false);
    need(value.is_object() && value.size() == 3 && value.contains("version") && value.contains("archive") &&
             value.contains("member"),
         id, "detail has missing or unknown fields");
    need(value["version"].is_number_integer() && value["version"] == 1, id, "unsupported detail version");
    need(value["archive"].is_string() && value["member"].is_string(), id, "archive and member must be strings");
    return value;
}
bool printable(std::string_view text) noexcept
{
    return std::ranges::all_of(text, [](unsigned char c) { return c >= 32 && c < 127; });
}
template <class P> LibraryModules parse(const P& p, LibraryModuleLimits requested, const NativeTaskControl* control)
{
    LibraryModules out;
    const LibraryModuleLimits defaults;
    const LibraryModuleLimits limits{std::min(requested.modules, defaults.modules),
                                     std::min(requested.visited_records, defaults.visited_records)};
    const auto visit = [&] {
        detail::task_checkpoint(control);
        if (out.visited_records >= limits.visited_records) throw ExportLimitError("Library module visit budget exceeded");
        ++out.visited_records;
    };
    const auto feature = p.required_features.find("library-modules");
    const bool enabled = p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "unsupported library-modules feature");
    std::set<std::string_view> modules;
    if (enabled)
        for (const auto& module : p.modules) {
            visit();
            modules.insert(module.id);
        }
    std::set<std::string_view> ids;
    for (const auto& table : p.extra_tables) {
        visit();
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows) {
            visit();
            if (row.size() < 2 || !is_library_module_evidence_kind(row[1])) continue;
            need(enabled, row[0], "requires schema 3 and library-modules = 1");
            need(row.size() == 6 && table.header == metadata_schema(MetadataKind::Evidence).header, row[0],
                 "Invalid verification record in the mapping");
            need(row[1] == "library-module-v1", row[0], "The library-module record version is unsupported");
            need(!row[0].empty() && ids.insert(row[0]).second, row[0], "empty or duplicate stable ID");
            need(!row[3].empty() && !row[4].empty(), row[0], "record needs provenance");
            need(modules.contains(row[2]), row[0], "entity must be an existing module");
            need(out.modules.size() < limits.modules, row[0], "library module limit exceeded");
            const auto j = detail_object(row[5], row[0]);
            auto archive = j["archive"].get<std::string>();
            auto member = j["member"].get<std::string>();
            // A file name, never a machine-local path: the library itself is
            // located by comparison settings or a library root.
            std::string lower = archive;
            std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            need(archive.size() > 4 && archive.size() <= 255 && printable(archive) && lower.ends_with(".lib") &&
                     archive.find_first_of("/\\:") == archive.npos && archive != "." && archive != "..",
                 row[0], "archive must be a .lib file name without a path");
            need(member.size() <= 1024 && printable(member), row[0], "member must be printable and at most 1024 bytes");
            const auto [at, added] =
                out.modules.emplace(row[2], LibraryModule{row[0], row[2], std::move(archive), std::move(member)});
            need(added, row[0], "module already has a library record");
        }
    }
    return out;
}
} // namespace

LibraryModules library_modules(const Project& p, LibraryModuleLimits limits, const NativeTaskControl* control)
{
    return parse(p, limits, control);
}
std::vector<Operation> library_module_operations(const Project& p, const StableId& module, const LibraryMemberChoice& choice)
{
    need(std::ranges::any_of(p.modules, [&](const Module& m) { return m.id == module; }), module, "module not found");
    need(choice.member < choice.members, module, "chosen member is outside the archive");
    need(choice.archive_sha256.size() == 64, module, "archive digest is missing");
    need(!choice.selector.empty(), module, "chosen member has no selector");
    auto operations = remove_library_module_operations(p, module);
    const std::string label = "Static library " + choice.archive;
    const auto records = std::to_string(choice.members);
    std::optional<std::string> source;
    for (const auto& table : p.extra_tables)
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows)
                if (row.size() == 4 && row[1] == label && row[2] == choice.archive_sha256 && row[3] == records) source = row[0];
    if (!source) {
        source = fresh_id(p, "library-source", choice.archive_sha256);
        operations.emplace_back(MetadataOperation{MetadataKind::Source, *source, EditMode::Add,
            {{"label", label}, {"sha256", choice.archive_sha256}, {"records", records}}});
    }
    const Json detail{{"version", 1}, {"archive", choice.archive}, {"member", choice.selector}};
    operations.emplace_back(MetadataOperation{MetadataKind::Evidence, fresh_id(p, "library-module", module + ":" + choice.archive),
        EditMode::Add,
        {{"kind", "library-module-v1"}, {"entity", module}, {"source", *source},
         {"record", std::to_string(choice.member + 1)}, {"detail", detail.dump()}}});
    return operations;
}
std::vector<Operation> remove_library_module_operations(const Project& p, const StableId& module)
{
    std::vector<Operation> operations;
    const auto libraries = parse(p, {}, nullptr);
    if (const auto found = libraries.modules.find(module); found != libraries.modules.end())
        operations.emplace_back(MetadataOperation{MetadataKind::Evidence, found->second.evidence_id, EditMode::Remove,
                                                  {{"kind", "library-module-v1"}}});
    return operations;
}
LibraryModules library_modules(const ProjectReadView& p, LibraryModuleLimits limits, const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Reading library modules requires a structurally validated mapping");
    return parse(detail::ProjectReadFields(p), limits, control);
}
} // namespace diffzilla
