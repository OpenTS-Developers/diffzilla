#include "diffzilla/diff_object_settings.hpp"
#include "diff_link_inputs_draft.hpp"
#include "diff_link_map_json.hpp"
#include "diff_project.hpp"
#include "diff_library_paths.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/library_modules.hpp"
#include "json.hpp"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
using Json = nlohmann::json;
std::string lower(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}
std::string file_name(std::string_view text)
{
    const auto slash = text.find_last_of("/\\");
    return std::string(slash == text.npos ? text : text.substr(slash + 1));
}
// LINK prints a library origin without its extension ("LIBCMT:crt0.obj").
std::string archive_key(std::string_view text)
{
    auto name = lower(file_name(text));
    if (name.ends_with(".lib"))
        name.resize(name.size() - 4);
    return name;
}
std::filesystem::path path(std::string_view text)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}
std::string utf8(const std::filesystem::path& p)
{
    const auto s = p.generic_u8string();
    return {reinterpret_cast<const char*>(s.data()), s.size()};
}
bool printable(std::string_view text)
{
    return std::ranges::all_of(text, [](unsigned char c) { return c >= 32 && c < 127; });
}
bool regular_file(const std::filesystem::path& file)
{
    std::error_code error;
    return std::filesystem::is_regular_file(file, error);
}
} // namespace
LinkInputsDraftOptions default_link_inputs_options(const ProjectReadView& model, const std::filesystem::path& map)
{
    LinkInputsDraftOptions options;
    const auto& configured = model.diff_configuration().rebuilt_root();
    options.rebuilt_root = resolve_settings_path(model.root(), configured);
    options.library_root = options.rebuilt_root;
    options.more_library_roots = {options.rebuilt_root / "..", map.parent_path()};
    // The C runtime library sits in the compiler's folder, which library_paths often names.
    for (auto& folder : project_library_folders(model))
        options.more_library_roots.push_back(std::move(folder));
    return options;
}
std::vector<std::filesystem::path> project_library_folders(const ProjectReadView& model)
{
    std::vector<std::filesystem::path> folders;
    for (const auto& value : model.diff_configuration().library_paths()) {
        try {
            if (network_library_path(value))
                continue;
            const auto resolved = resolve_settings_path(model.root(), value);
            if (network_library_path(utf8(resolved)))
                continue;
            std::error_code error;
            auto folder = std::filesystem::is_directory(resolved, error) ? resolved : resolved.parent_path();
            if (!folder.empty() && std::ranges::find(folders, folder) == folders.end())
                folders.push_back(std::move(folder));
        } catch (const ValidationError&) {
        } catch (const std::filesystem::filesystem_error&) {
        }
    }
    return folders;
}
bool c_runtime_library(std::string_view file_name)
{
    const auto key = archive_key(file_name);
    return key == "libc" || key == "libcmt" || key == "libcd" || key == "libcmtd" || key == "msvcrt" || key == "msvcrtd";
}
std::string missing_libraries_text(const LinkInputsDraft& draft)
{
    std::vector<std::string> runtime, other;
    for (const auto& name : draft.missing_libraries)
        (c_runtime_library(name) ? runtime : other).push_back(name);
    // "A", "A and B", "A, B and C", "A, B, C and 2 more".
    const auto names = [](const std::vector<std::string>& list) {
        const auto shown = std::min<std::size_t>(list.size(), list.size() > 4 ? 3 : 4);
        std::string text;
        for (std::size_t n = 0; n < shown; ++n)
            text += (n == 0 ? "" : n + 1 == list.size() ? " and " : ", ") + list[n];
        if (shown < list.size())
            text += " and " + std::to_string(list.size() - shown) + " more";
        return text;
    };
    std::string text;
    if (!runtime.empty()) {
        const bool one = runtime.size() == 1;
        text = names(runtime) + (one ? " was not found, so the list leaves it out." : " were not found, so the list leaves them out.")
             + " Functions with exception frames stay unfinished until " + (one ? "it is" : "they are") + " in the list.";
    }
    if (!other.empty()) {
        const bool one = other.size() == 1;
        text += (text.empty() ? "" : " ") + names(other)
              + (one ? " was not found, so code from it is not compared." : " were not found, so code from them is not compared.");
    }
    return text;
}
LinkMapOrigin link_map_origin(LinkMapFormat format, std::string_view origin) noexcept
{
    if (format == LinkMapFormat::Wlink) {
        if (!origin.ends_with(')'))
            return {origin, {}};
        // A folder can have parentheses too, as in "Program Files (x86)", so the file name has to end at this one.
        for (auto open = origin.find('('); open != origin.npos; open = origin.find('(', open + 1)) {
            const auto file = origin.substr(0, open);
            if (file.size() < 4 || file[file.size() - 4] != '.' || file.back() == ' ')
                continue;
            const auto last = [&](std::size_t back) { return file[file.size() - back] | 0x20; };
            if (last(3) == 'l' && last(2) == 'i' && last(1) == 'b')
                return {file, origin.substr(open + 1, origin.size() - open - 2)};
            return {file, {}};
        }
        return {origin, {}};
    }
    const auto colon = origin.find(':');
    // "C:\\dir\\x.obj" is a path, not LIB:member.
    const bool drive = colon == 1 && origin.size() > 2 && (origin[2] == '\\' || origin[2] == '/');
    if (colon == origin.npos || drive)
        return {origin, {}};
    return {origin.substr(0, colon), origin.substr(colon + 1)};
}
LinkInputsDraft draft_link_inputs(const ProjectReadView& model, const LinkMap& map,
                                  const LinkInputsDraftOptions& options, const NativeTaskControl* control)
{
    LinkInputsDraft out;
    const auto units = project_comparison_units(model, control);
    const auto libraries = library_modules(model, {}, control);
    std::map<StableId, std::vector<const ComparisonUnit*>, std::less<>> by_module;
    for (const auto& unit : units)
        by_module[unit.module_id].push_back(&unit);
    std::vector<std::string> origins;
    std::set<std::string, std::less<>> seen;
    for (const auto& symbol : map.symbols()) {
        detail::task_checkpoint(control);
        if (!symbol.object.empty() && seen.insert(symbol.object).second)
            origins.push_back(symbol.object);
    }
    out.origins = origins.size();
    out.map_warning = link_map_readable_names_text(map);
    if (origins.empty() && map.format() == LinkMapFormat::Wlink)
        throw ValidationError("The linker map lists no modules. Remove the SORT GLOBAL directive of WLINK and link again.");
    const auto rebuilt = std::filesystem::absolute(options.rebuilt_root);
    const auto library_root = std::filesystem::absolute(options.library_root);
    const auto find_library = [&](const std::filesystem::path& name) {
        const auto first = library_root / name;
        if (regular_file(first))
            return first;
        for (const auto& root : options.more_library_roots)
            if (const auto next = std::filesystem::absolute(root) / name; regular_file(next))
                return next;
        return first;
    };
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    // diff.toml can say where a unit's object was really built, as image mode reads it.
    const auto object_of = [&](const ComparisonUnit& unit) -> std::string {
        const auto& settings = resolved_settings->units;
        const auto found = settings.find(unit.id);
        return found != settings.end() && !found->second.object_path.empty() ? found->second.object_path : unit.object_path;
    };
    const auto plain_units_named = [&](std::string_view name) {
        std::vector<const ComparisonUnit*> matches;
        for (const auto& unit : units)
            if (!object_of(unit).empty() && lower(file_name(object_of(unit))) == lower(file_name(name)) &&
                !libraries.modules.contains(unit.module_id))
                matches.push_back(&unit);
        return matches;
    };
    Json inputs = Json::array();
    std::set<std::string, std::less<>> ids;
    const auto fresh = [&](const std::string& base) {
        auto id = base;
        for (std::size_t n = 2; !ids.insert(id).second; ++n)
            id = base + "-" + std::to_string(n);
        return id;
    };
    const auto note = [&](const std::string& origin, const std::string& text) {
        out.notes.push_back(origin + ": " + text);
    };
    // LINK prints only a member's file name, but LIB stores the path it was
    // given ("o2\objects\x.obj"), so a member is found by file name in the
    // archive itself. Each archive is read once.
    std::map<std::filesystem::path, std::optional<Archive>> archives;
    std::map<std::filesystem::path, std::string> archive_problems;
    const auto archive_at = [&](const std::filesystem::path& file) -> const Archive* {
        auto at = archives.find(file);
        if (at == archives.end()) {
            std::optional<Archive> archive;
            try {
                archive = load_archive(file, {}, control);
            } catch (const ValidationError& failure) {
                archive_problems[file] = failure.what();
            }
            at = archives.emplace(file, std::move(archive)).first;
        }
        return at->second ? &*at->second : nullptr;
    };
    // An origin such as "kernel32:KERNEL32.dll" is a DLL whose import records LINK
    // turns into thunks and IAT entries. Its descriptor objects share the DLL's
    // name, so it is told apart by the records. Returns their count.
    const auto dll_records = [&](const std::filesystem::path& file, std::string_view member) -> std::size_t {
        const auto* archive = archive_at(file);
        if (!archive)
            return 0;
        const auto dll = lower(file_name(member));
        return static_cast<std::size_t>(std::ranges::count_if(
            archive->members(), [&](const ArchiveMember& m) { return m.import && lower(m.import->dll) == dll; }));
    };
    const auto stored_member = [&](const std::filesystem::path& file, std::string_view member,
                                   std::string& problem) -> std::optional<std::string> {
        const auto* archive = archive_at(file);
        if (!archive) {
            const auto found = archive_problems.find(file);
            problem = found != archive_problems.end() ? found->second : "the archive could not be read";
            return std::nullopt;
        }
        const auto members = archive->members();
        std::optional<std::size_t> found;
        for (std::size_t n = 0; n < members.size(); ++n) {
            detail::task_checkpoint(control);
            if (members[n].kind != ArchiveMemberKind::CoffObject ||
                lower(file_name(members[n].name)) != lower(file_name(member)))
                continue;
            if (found) {
                problem = "several archive members have this file name";
                return std::nullopt;
            }
            found = n;
        }
        if (!found) {
            problem = "the archive has no object member with this file name";
            return std::nullopt;
        }
        const auto& chosen = members[*found];
        const auto same_name = std::ranges::count_if(members, [&](const auto& m) { return m.name == chosen.name; });
        return same_name == 1 ? chosen.name : "id:" + chosen.identity;
    };
    const auto unit_for_member = [&](std::string_view archive, std::string_view member) -> const ComparisonUnit* {
        auto candidates = plain_units_named(member);
        if (candidates.size() > 1) {
            // "vqalib/task.obj" over "code/task.obj" for VQALib:task.obj.
            std::erase_if(candidates, [&](const ComparisonUnit* unit) {
                return lower(utf8(path(object_of(*unit)).parent_path().filename())) != archive_key(archive);
            });
        }
        return candidates.size() == 1 ? candidates.front() : nullptr;
    };
    // LINK prints "audio.obj" and "VQALib:audio.obj" alike by file name. The unit
    // a library member takes isn't the plain object of that name, whatever order they come in.
    std::set<StableId, std::less<>> taken_by_members;
    for (const auto& origin : origins)
        if (const auto read = link_map_origin(map.format(), origin); printable(origin) && read.member)
            if (const auto* unit = unit_for_member(read.file, *read.member))
                taken_by_members.insert(unit->id);
    for (const auto& origin : origins) {
        detail::task_checkpoint(control);
        if (!printable(origin)) {
            ++out.skipped;
            note("(non-ASCII origin)", "not drafted; add it with map_object_hex");
            continue;
        }
        const auto read = link_map_origin(map.format(), origin);
        if (read.member) {
            const auto archive = read.file;
            const auto member = *read.member;
            std::vector<std::pair<const LibraryModule*, std::string>> matches;
            for (const auto& [module, record] : libraries.modules) {
                const auto found = by_module.find(module);
                const auto object = found == by_module.end() ? std::string{} : found->second.front()->object_path;
                const auto selector = library_member_selector(record, object);
                if (archive_key(record.archive) == archive_key(archive) &&
                    lower(file_name(selector)) == lower(file_name(member)))
                    matches.emplace_back(&record, selector);
            }
            if (matches.size() > 1) {
                // Several records for a DLL's member are still import records that LINK turns into thunks.
                if (const auto file = find_library(path(matches.front().first->archive)); regular_file(file))
                    if (const auto imports = dll_records(file, member)) {
                        ++out.imports;
                        note(origin, std::to_string(imports) + (imports == 1 ? " import record" : " import records") +
                                         "; LINK makes the thunks and IAT entries, compared under Imports");
                        continue;
                    }
                ++out.skipped;
                note(origin, "several library modules list this member");
                continue;
            }
            Json entry{{"map_object", origin}};
            std::filesystem::path file;
            if (matches.size() == 1) {
                const auto& [record, selector] = matches.front();
                file = find_library(path(record->archive));
                entry["member"] = selector;
                const auto found = by_module.find(record->module_id);
                if (found != by_module.end() && found->second.size() == 1)
                    entry["unit"] = found->second.front()->id;
                entry["id"] = fresh(record->module_id);
            } else {
                auto name = file_name(archive);
                if (!lower(name).ends_with(".lib"))
                    name += ".lib";
                file = find_library(path(name));
                entry["member"] = std::string(member);
                if (const auto* unit = unit_for_member(archive, member)) {
                    entry["unit"] = unit->id;
                    entry["id"] = fresh(unit->id);
                } else {
                    entry["id"] = fresh(lower(file_name(archive)) + ":" + lower(file_name(member)));
                }
            }
            if (!regular_file(file)) {
                ids.erase(entry["id"].get<std::string>());
                ++out.skipped;
                note(origin, utf8(file) + " not found");
                if (const auto name = utf8(file.filename()); std::ranges::find(out.missing_libraries, name) == out.missing_libraries.end())
                    out.missing_libraries.push_back(name);
                continue;
            }
            // Also with a library record: the DLL's code is made by LINK, whatever the mapping says.
            if (const auto imports = dll_records(file, member)) {
                ids.erase(entry["id"].get<std::string>());
                ++out.imports;
                note(origin, std::to_string(imports) + (imports == 1 ? " import record" : " import records") +
                                 "; LINK makes the thunks and IAT entries, compared under Imports");
                continue;
            }
            if (matches.size() == 1 && !entry.contains("unit"))
                note(origin, "library module " + matches.front().first->module_id + " has no single comparison unit");
            if (matches.empty()) {
                std::string problem;
                const auto selector = stored_member(file, member, problem);
                if (!selector) {
                    ids.erase(entry["id"].get<std::string>());
                    ++out.skipped;
                    note(origin, utf8(file) + ": " + problem);
                    continue;
                }
                entry["member"] = *selector;
            }
            if (matches.empty() && !entry.contains("unit"))
                note(origin, "no library module record and no single unit has this file name; listed without a unit");
            entry["path"] = utf8(file);
            ++(entry.contains("unit") ? out.bound : out.unbound);
            inputs.push_back(std::move(entry));
            continue;
        }
        auto matches = plain_units_named(read.file);
        if (matches.size() > 1)
            std::erase_if(matches, [&](const ComparisonUnit* unit) { return taken_by_members.contains(unit->id); });
        if (matches.size() != 1) {
            ++out.skipped;
            note(origin, matches.empty() ? "no unit has this object file name" : "several units have this object file name");
            continue;
        }
        const auto file = rebuilt / path(object_of(*matches.front()));
        if (!regular_file(file)) {
            ++out.skipped;
            note(origin, utf8(file) + " not found");
            continue;
        }
        inputs.push_back({{"id", fresh(matches.front()->id)},
                          {"map_object", origin},
                          {"path", utf8(file)},
                          {"unit", matches.front()->id}});
        ++out.bound;
    }
    // No map_sha256: every link writes a new MAP, and the list still applies to it.
    out.json = Json{{"schema", "diffzilla.link-inputs"},
                    {"schema_version", 1},
                    {"inputs", std::move(inputs)}}
                   .dump(2) +
               "\n";
    return out;
}
} // namespace diffzilla::diff
namespace diffzilla::diff
{
bool unpin_drafted_link_inputs(const std::filesystem::path& inputs, const std::filesystem::path& map,
                               const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (inputs.empty() || map.empty() || !regular_file(inputs))
        return false;
    // Beside the MAP, under the name the page gives a draft: <map stem>.link-inputs[-N].json.
    std::error_code error;
    if (!std::filesystem::equivalent(inputs.parent_path(), map.parent_path(), error) || error)
        return false;
    const auto lower_wide = [](std::wstring text) {
        std::ranges::transform(text, text.begin(), [](wchar_t c) { return c < 128 ? wchar_t(std::tolower(c)) : c; });
        return text;
    };
    const auto name = lower_wide(inputs.filename().wstring());
    const auto stem = lower_wide(map.stem().wstring()) + L".link-inputs";
    if (!name.starts_with(stem) || !name.ends_with(L".json"))
        return false;
    const auto middle = std::wstring_view(name).substr(stem.size(), name.size() - stem.size() - 5);
    if (!middle.empty() && (middle.size() < 2 || middle.front() != L'-' ||
                            !std::ranges::all_of(middle.substr(1), [](wchar_t c) { return c >= L'0' && c <= L'9'; })))
        return false;
    constexpr std::uintmax_t largest = 64ull * 1024 * 1024;
    const auto size = std::filesystem::file_size(inputs, error);
    if (error || size > largest)
        return false;
    Json document;
    {
        std::ifstream in(inputs, std::ios::binary);
        if (!in)
            return false;
        document = Json::parse(in, nullptr, false);
    }
    detail::task_checkpoint(control);
    // Only the keys a draft writes: a list with hashes of its own or MAP lines was written by hand.
    const auto only = [](const Json& value, std::initializer_list<std::string_view> names) {
        if (!value.is_object())
            return false;
        for (const auto& item : value.items())
            if (std::ranges::find(names, std::string_view(item.key())) == names.end())
                return false;
        return true;
    };
    if (document.is_discarded() || !only(document, {"schema", "schema_version", "map_sha256", "inputs"}) ||
        !document.contains("map_sha256") || document.value("schema", Json()) != "diffzilla.link-inputs" ||
        document.value("schema_version", Json()) != 1 || !document.contains("inputs") ||
        !document.at("inputs").is_array() ||
        !std::all_of(document.at("inputs").begin(), document.at("inputs").end(), [&](const Json& input) {
            return only(input, {"id", "map_object", "path", "member", "unit"});
        }))
        return false;
    document.erase("map_sha256");
    const auto text = document.dump(2) + "\n";
    auto temporary = inputs;
    temporary += L".unpin";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out << text;
    }
    std::filesystem::rename(temporary, inputs, error);
    if (error) {
        std::filesystem::remove(temporary, error);
        return false;
    }
    return true;
}
} // namespace diffzilla::diff
