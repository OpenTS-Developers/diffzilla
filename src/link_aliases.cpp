#include "diffzilla/link_aliases.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/weak.hpp"
#include "compiler_fill.hpp"
#include "json.hpp"
#include <algorithm>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla
{
namespace
{
std::string lower(std::string_view text)
{
    std::string out(text);
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}
std::string base_name(std::string_view path)
{
    const auto slash = path.find_last_of("/\\");
    return std::string(slash == path.npos ? path : path.substr(slash + 1));
}
std::string stem(std::string_view name)
{
    const auto dot = name.rfind('.');
    return std::string(dot == name.npos || dot == 0 ? name : name.substr(0, dot));
}

// Two or more names that one module of an OMF library gives to one place. The link keeps them together, so a name
// that the mapping has gives the others their address.
struct SharedPlace {
    std::vector<std::size_t> symbols;
};
std::vector<SharedPlace> shared_places(const diff::Object& object)
{
    std::map<std::pair<std::uint32_t, std::uint32_t>, SharedPlace> places;
    const auto symbols = object.symbols();
    for (std::size_t n = 0; n < symbols.size(); ++n) {
        const auto& symbol = symbols[n];
        if (symbol.storage_class == 2 && symbol.location == diff::Location::Defined && symbol.section && !symbol.weak && !symbol.name.empty())
            places[{*symbol.section, symbol.value}].symbols.push_back(n);
    }
    std::vector<SharedPlace> out;
    for (auto& [at, place] : places)
        if (place.symbols.size() > 1) out.push_back(std::move(place));
    return out;
}
// Whether the original has the module's bytes at the address of a name, apart from the fields that the link fills in.
// Without this the name could be another library's.
enum class Evidence { SameBytes, OtherBytes, TooFew, Zeros, None };
// Where the fill at the end of a library's code starts. The library is made by Watcom, whatever the project says.
std::size_t before_fill(std::span<const std::byte> bytes, const std::vector<bool>& linked)
{
    const auto forms = toolchain_profile("watcom10.6").library_fill.forms;
    std::vector<bool> fill(bytes.size() + 1);
    fill[bytes.size()] = true;
    std::size_t start = bytes.size();
    for (auto n = bytes.size(); n-- > 0;) {
        if (linked[n]) break;
        fill[n] = (detail::fill_byte(bytes[n]) && fill[n + 1]) || std::ranges::any_of(forms, [&](std::string_view form) {
            return !form.empty() && form.size() <= bytes.size() - n && fill[n + form.size()] &&
                std::ranges::equal(bytes.subspan(n, form.size()), form, {}, {}, [](char c) { return static_cast<std::byte>(c); });
        });
        if (fill[n]) start = n;
    }
    return start;
}
Evidence library_evidence(const PeImage& image, const diff::Object& object, std::size_t symbol, Rva at, const NativeTaskControl* control)
{
    const auto input = diff::read_symbol(object, symbol, control);
    if (input.bytes.empty()) return Evidence::None; // Data in BSS.
    // Fewer bytes, such as a single `ret`, are in every program.
    constexpr std::size_t enough = 4;
    if (!image.file_offset(at, input.bytes.size())) return Evidence::OtherBytes;
    const auto original = image.read(at, input.bytes.size());
    std::vector<bool> linked(input.bytes.size());
    for (const auto& reference : input.references)
        for (std::size_t n = reference.offset; n < linked.size() && n < std::size_t(reference.offset) + reference.width; ++n) linked[n] = true;
    // Fill and zeros are in every program too.
    const auto end = input.storage == diff::Storage::Code ? before_fill(input.bytes, linked) : linked.size();
    std::size_t compared = 0;
    bool zeros = true;
    for (std::size_t n = 0; n < linked.size(); ++n) {
        if (linked[n]) continue;
        if (original[n] != input.bytes[n]) return Evidence::OtherBytes;
        compared += n < end;
        zeros = zeros && input.bytes[n] == std::byte{};
    }
    if (compared && zeros) return Evidence::Zeros;
    return compared >= enough ? Evidence::SameBytes : compared ? Evidence::TooFew : Evidence::None; // None: only links.
}
} // namespace

std::string_view link_alias_status(LinkAliasStatus status) noexcept
{
    switch (status) {
    case LinkAliasStatus::Add: return "add";
    case LinkAliasStatus::Recorded: return "recorded";
    case LinkAliasStatus::Unresolved: return "unresolved";
    case LinkAliasStatus::AliasSpelling: return "alias-spelling";
    case LinkAliasStatus::Conflict: return "conflict";
    }
    return "conflict";
}

std::set<std::string, std::less<>> rebuilt_plain_externals(const std::filesystem::path& root, std::size_t* unread,
                                                           const NativeTaskControl* control)
{
    std::set<std::string, std::less<>> names;
    if (!std::filesystem::is_directory(root)) throw ValidationError("The rebuilt root is not a folder");
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        detail::task_checkpoint(control);
        if (!entry.is_regular_file() || lower(entry.path().extension().string()) != ".obj") continue;
        try {
            const auto object = diff::load_coff(entry.path(), {}, control);
            for (const auto& symbol : object.symbols())
                if (symbol.storage_class == 2 && symbol.location == diff::Location::Undefined && !symbol.weak
                    && !symbol.name.empty())
                    names.insert(symbol.name);
        } catch (const ValidationError&) {
            if (unread) ++*unread;
        }
    }
    return names;
}

LinkAliasPlan plan_link_aliases(const Project& project, const PeImage& image, const diff::Archive& library,
                                std::string_view archive_name, const std::set<std::string, std::less<>>* referenced,
                                const NativeTaskControl* control)
{
    if (project.image.sha256 != image.sha256() || project.image.image_base != image.image_base()
        || project.image.image_size != image.image_size())
        throw ValidationError("link-aliases needs the mapping's original image");
    LinkAliasPlan plan;
    plan.library_sha256 = library.sha256();
    plan.archive = base_name(archive_name);
    const auto folder = lower(stem(plan.archive));
    // What the mapping has now.
    std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> named;
    for (const auto& symbol : project.symbols) named[symbol.name].push_back(&symbol);
    std::unordered_set<std::string_view> module_ids, object_paths, evidence_ids, source_ids;
    for (const auto& module : project.modules) { module_ids.insert(module.id); object_paths.insert(module.object_path); }
    for (const auto& table : project.extra_tables)
        for (const auto& row : table.rows)
            if (!row.empty()) (table.path == "sources.csv" ? source_ids : evidence_ids).insert(row[0]);
    std::map<std::string, const WeakExternalDeclaration*, std::less<>> aliases;
    std::optional<WeakExternalModel> weak;
    if (project.required_features.contains("weak-externals")) {
        weak = weak_externals(project, {}, control);
        for (const auto& d : weak->declarations)
            if (d.link_visible) aliases.emplace(d.name, &d);
    }
    // The archive's members, in archive order. Records are byte offsets in the archive, one record per byte.
    std::uint64_t archive_bytes = 0;
    for (const auto& member : library.members()) archive_bytes = std::max(archive_bytes, member.data_offset + member.size);
    const auto source = [&] {
        const auto label = plan.archive + " (one record per byte)";
        for (const auto& table : project.extra_tables)
            if (table.path == "sources.csv")
                for (const auto& row : table.rows)
                    if (row.size() == 4 && row[1] == label && row[2] == plan.library_sha256) return row[0];
        return derived_id(project.image.sha256, "link-alias-source", plan.library_sha256);
    }();
    bool source_needed = !source_ids.contains(source);
    std::map<std::string, std::string, std::less<>> planned; // Alias -> default, added in this plan.
    std::set<std::string, std::less<>> planned_paths; // Of the modules added in this plan.
    const auto members = library.members();
    for (std::size_t index = 0; index < members.size(); ++index) {
        detail::task_checkpoint(control);
        const auto& member = members[index];
        if (member.kind != diff::ArchiveMemberKind::CoffObject && member.kind != diff::ArchiveMemberKind::Unsupported)
            continue;
        std::optional<diff::Object> object;
        try {
            // VC6 OLDNAMES.LIB writes its alias members with machine 0, which the link accepts for any machine. They
            // have no code, so they are read as i386 objects here; the general COFF reader still refuses machine 0.
            const auto bytes = library.bytes(index);
            if (bytes.size() >= 20 && bytes[0] == std::byte{0} && bytes[1] == std::byte{0}
                && !(bytes[2] == std::byte{0xff} && bytes[3] == std::byte{0xff})) {
                std::vector<std::byte> copy(bytes.begin(), bytes.end());
                copy[0] = std::byte{0x4c};
                copy[1] = std::byte{0x01};
                object = diff::parse_coff(copy, {}, control);
            } else if (member.kind == diff::ArchiveMemberKind::CoffObject) {
                object = library.object(index, {}, control);
            } else {
                continue;
            }
        } catch (const ValidationError&) {
            continue; // A member that does not read declares nothing.
        }
        const auto symbols = object->symbols();
        const bool defines = std::ranges::any_of(symbols, [](const diff::Symbol& s) {
            return s.storage_class == 2 && s.location != diff::Location::Undefined;
        });
        if (defines && !library.omf()) continue;
        struct Declared { std::string alias, fallback; std::uint32_t search; std::string conflict, unproved; };
        std::vector<Declared> declared;
        if (!defines) {
            for (const auto& symbol : symbols)
                if (symbol.weak && symbol.weak->fallback < symbols.size() && !symbol.name.empty())
                    declared.push_back({symbol.name, symbols[symbol.weak->fallback].name, symbol.weak->search, {}, {}});
            if (declared.empty()) continue;
            ++plan.members;
        } else {
            const auto places = shared_places(*object);
            if (places.empty()) continue;
            ++plan.sharing_members;
            for (const auto& place : places) {
                const auto address = [&](std::size_t n) -> std::optional<Rva> {
                    if (const auto at = named.find(symbols[n].name); at != named.end())
                        for (const auto* symbol : at->second)
                            if (symbol->rva && symbol->binding == SymbolBinding::External) return symbol->rva;
                    return {};
                };
                const auto known = std::ranges::find_if(place.symbols, [&](std::size_t n) { return address(n).has_value(); });
                const auto fallback = known == place.symbols.end() ? place.symbols.front() : *known;
                const auto at = address(fallback);
                // One contradiction makes the whole place doubtful: nothing says which of the addresses is the library's.
                const bool apart = std::ranges::any_of(place.symbols, [&](std::size_t n) { const auto other = address(n); return other && *other != *at; });
                // Read the original only for a name that is asked for.
                std::optional<Evidence> evidence;
                for (const auto n : place.symbols) {
                    if (n == fallback) continue;
                    Declared row{symbols[n].name, symbols[fallback].name, 3, {}, {}};
                    if (apart) {
                        row.conflict = "the library has these names at one place, and the mapping has them at different addresses";
                    } else if (address(n)) {
                        continue; // Both names have the address, so nothing is missing.
                    } else if (at && (!referenced || referenced->contains(row.alias))) {
                        if (!evidence) evidence = library_evidence(image, *object, fallback, *at, control);
                        if (*evidence == Evidence::OtherBytes)
                            row.conflict = "the original has other bytes at the address of " + row.fallback + " than this library";
                        else if (*evidence == Evidence::None)
                            row.unproved = "the library has no bytes for " + row.fallback + " that could be compared, so nothing shows that the original has this library's";
                        else if (*evidence == Evidence::Zeros)
                            row.unproved = row.fallback + " has only zeros in the library, which does not show that the original has this library's";
                        else if (*evidence == Evidence::TooFew)
                            row.unproved = row.fallback + " has fewer than 4 bytes to compare in the library, which is too few to show that the original has this library's";
                    }
                    declared.push_back(std::move(row));
                }
            }
        }
        const auto file = lower(base_name(member.name));
        const auto module_name = folder + "/" + stem(file);
        const auto object_path = folder + "/" + file;
        const auto module_id = derived_id(project.image.sha256, "link-alias-module", plan.library_sha256 + ":" + member.identity);
        const auto library_record = derived_id(project.image.sha256, "link-alias-library-module", plan.library_sha256 + ":" + member.identity);
        bool module_planned = false;
        for (auto& [alias, fallback, search, conflict, unproved] : declared) {
            detail::task_checkpoint(control);
            if (referenced && !referenced->contains(alias)) { ++plan.unreferenced; continue; }
            LinkAliasRow row{alias, fallback, member.name, module_name, search};
            const auto spelled = named.find(alias);
            const ProjectSymbol* placed = nullptr;
            if (spelled != named.end())
                for (const auto* symbol : spelled->second)
                    if (symbol->rva || symbol->absolute_value) { placed = symbol; break; }
            std::vector<const ProjectSymbol*> defaults;
            if (const auto at = named.find(fallback); at != named.end())
                for (const auto* symbol : at->second)
                    if (symbol->rva && symbol->binding == SymbolBinding::External) defaults.push_back(symbol);
            const auto existing = aliases.find(alias);
            const auto added = planned.find(alias);
            if (!conflict.empty()) {
                row.status = LinkAliasStatus::Conflict;
                row.reason = std::move(conflict);
            } else if (placed) {
                row.status = LinkAliasStatus::AliasSpelling;
                row.symbol = placed->id;
                row.reason = "the mapping uses the alias spelling: symbol " + placed->id + " is named " + alias
                    + "; the library's name is " + fallback;
            } else if (defaults.size() != 1) {
                row.status = LinkAliasStatus::Unresolved;
                row.reason = defaults.empty() ? "no external mapping symbol with an address is named " + fallback
                    : std::to_string(defaults.size()) + " external mapping symbols with an address are named " + fallback;
            } else if (existing == aliases.end() && !unproved.empty()) {
                row.status = LinkAliasStatus::Unresolved;
                row.reason = std::move(unproved);
            } else if (existing != aliases.end()) {
                row.symbol = defaults.front()->id;
                row.status = existing->second->fallback_id == defaults.front()->id ? LinkAliasStatus::Recorded : LinkAliasStatus::Conflict;
                row.reason = row.status == LinkAliasStatus::Recorded ? "already recorded in " + existing->second->id
                    : "already an alias of " + existing->second->fallback_name + " in " + existing->second->id;
            } else if (added != planned.end()) {
                row.symbol = defaults.front()->id;
                row.status = added->second == fallback ? LinkAliasStatus::Recorded : LinkAliasStatus::Conflict;
                row.reason = row.status == LinkAliasStatus::Recorded ? "another member of the library records it"
                    : "another member of the library gives it the default " + added->second;
            } else if (!module_ids.contains(module_id) && !module_planned && object_paths.contains(object_path)) {
                row.status = LinkAliasStatus::Conflict;
                row.reason = "another module has the object path " + object_path;
            } else if (!module_ids.contains(module_id) && !module_planned && planned_paths.contains(object_path)) {
                row.status = LinkAliasStatus::Conflict;
                row.reason = "another member of the library has the same name, so both would get the object path " + object_path;
            } else {
                row.symbol = defaults.front()->id;
                if (source_needed) {
                    plan.operations.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Add,
                        {{"label", plan.archive + " (one record per byte)"}, {"sha256", plan.library_sha256},
                         {"records", std::to_string(archive_bytes)}}});
                    source_needed = false;
                }
                if (!module_ids.contains(module_id) && !module_planned) {
                    ModulePatch patch;
                    patch.name = module_name;
                    patch.object_path = object_path;
                    planned_paths.insert(object_path);
                    patch.origin = ModuleOrigin::Library;
                    plan.operations.emplace_back(ModuleOperation{module_id, EditMode::Add, std::move(patch)});
                }
                if (!evidence_ids.contains(library_record) && !module_planned)
                    plan.operations.emplace_back(MetadataOperation{MetadataKind::Evidence, library_record, EditMode::Add,
                        {{"kind", "library-module-v1"}, {"entity", module_id}, {"source", source},
                         {"record", std::to_string(member.header_offset + 1)},
                         {"detail", nlohmann::json{{"version", 1}, {"archive", plan.archive}, {"member", library.record_name(index)}}.dump()}}});
                module_planned = true;
                const auto weak_id = derived_id(project.image.sha256, "link-alias-weak",
                                                plan.library_sha256 + ":" + member.identity + ":" + alias);
                plan.operations.emplace_back(MetadataOperation{MetadataKind::Evidence, weak_id, EditMode::Add,
                    {{"kind", "weak-external-v1"}, {"entity", defaults.front()->id}, {"source", source},
                     {"record", std::to_string(member.data_offset + 1)},
                     {"detail", nlohmann::json{{"version", 1}, {"unit_kind", "module"}, {"unit", module_id}, {"name", alias},
                                               {"fallback_kind", "symbol"}, {"search", search}}.dump()}}});
                planned.emplace(alias, fallback);
            }
            plan.rows.push_back(std::move(row));
        }
    }
    return plan;
}

std::string link_aliases_report(const LinkAliasPlan& plan)
{
    std::ostringstream out;
    std::map<LinkAliasStatus, std::size_t> counts;
    for (const auto& row : plan.rows) ++counts[row.status];
    out << plan.archive << ": " << plan.members << " members declare weak aliases and define nothing; "
        << (plan.sharing_members ? std::to_string(plan.sharing_members) + " members give one place several names; " : "")
        << plan.rows.size() << " aliases checked, " << plan.unreferenced << " that no rebuilt object refers to left out\n";
    if (plan.unread_objects) out << plan.unread_objects << " rebuilt objects could not be read\n";
    for (const auto& row : plan.rows) {
        out << link_alias_status(row.status) << ' ' << row.alias << " -> " << row.fallback << " (search " << row.search
            << ", " << row.member << ")";
        if (row.status == LinkAliasStatus::Add) out << " as module " << row.module_name;
        if (!row.reason.empty()) out << ": " << row.reason;
        out << '\n';
    }
    out << counts[LinkAliasStatus::Add] << " to add, " << counts[LinkAliasStatus::Recorded] << " already recorded, "
        << counts[LinkAliasStatus::Unresolved] << " unresolved, " << counts[LinkAliasStatus::AliasSpelling]
        << " where the mapping uses the alias spelling, " << counts[LinkAliasStatus::Conflict] << " conflicting\n";
    return out.str();
}
} // namespace diffzilla
