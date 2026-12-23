#include "project_read_access.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/generated_role_review.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "json.hpp"
#include <algorithm>
#include <map>
#include <sstream>
#include <unordered_map>

namespace diffzilla
{
namespace
{
using diff::GeneratedKind;

std::optional<GeneratedRole> role_of(GeneratedKind kind) noexcept
{
    switch (kind) {
    case GeneratedKind::StringLiteral: return GeneratedRole::StringLiteral;
    case GeneratedKind::ValueNamedConstant: return GeneratedRole::FloatLiteral;
    case GeneratedKind::Initializer: return GeneratedRole::Initializer;
    case GeneratedKind::Terminator: return GeneratedRole::Terminator;
    case GeneratedKind::StaticLocal: return GeneratedRole::StaticLocal;
    case GeneratedKind::StaticGuard: return GeneratedRole::StaticGuard;
    case GeneratedKind::EhInfo:
    case GeneratedKind::UnwindTable:
    case GeneratedKind::TryBlockTable: return GeneratedRole::EhData;
    case GeneratedKind::EhHandler:
    case GeneratedKind::UnwindFunclet:
    case GeneratedKind::CatchFunclet: return GeneratedRole::EhFunclet;
    default: return std::nullopt; // Helpers, temporaries, RTTI and vtables have no 6.12 role.
    }
}
bool digits(std::string_view text) noexcept
{
    return !text.empty() && std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '9'; });
}
struct NameIndex {
    std::unordered_multimap<std::string_view, const ProjectSymbol*> exact;
    std::vector<std::pair<std::string_view, const ProjectSymbol*>> sorted;
    NameIndex() = default;
    explicit NameIndex(const Project& project)
    {
        for (const auto& symbol : project.symbols) add(symbol.name, symbol);
        finish();
    }
    void add(std::string_view name, const ProjectSymbol& symbol)
    {
        exact.emplace(name, &symbol);
        sorted.emplace_back(name, &symbol);
    }
    void finish() { std::ranges::sort(sorted); }
    void named(std::string_view name, std::set<const ProjectSymbol*>& out) const
    {
        const auto [begin, end] = exact.equal_range(name);
        for (auto at = begin; at != end; ++at) out.insert(at->second);
    }
};
// Symbols the generated spelling names as its owner. Only raw-name text is
// compared; nothing is demangled.
std::set<const ProjectSymbol*> spelled_owners(std::string_view name, GeneratedRole role, const NameIndex& index)
{
    std::set<const ProjectSymbol*> out;
    switch (role) {
    case GeneratedRole::EhData:
    case GeneratedRole::EhFunclet: {
        // __ehfuncinfo$OWNER, __catch$OWNER$0
        const auto rest = name.substr(name.find('$') + 1);
        index.named(rest, out);
        if (const auto split = rest.rfind('$'); split != rest.npos && split != 0 && digits(rest.substr(split + 1)))
            index.named(rest.substr(0, split), out);
        break;
    }
    case GeneratedRole::StaticLocal:
    case GeneratedRole::StaticGuard:
        // ?x@?1??OWNER@4HA embeds a decorated owner after the scope number.
        for (std::size_t at = 1; at < name.size(); ++at)
            if (name[at] == '?' && name[at - 1] == '?') // the owner follows the scope's closing '?'
                for (std::size_t length = 2; at + length <= name.size(); ++length) index.named(name.substr(at, length), out);
        break;
    case GeneratedRole::Initializer:
    case GeneratedRole::Terminator: {
        // ??__ENAME@@YAXXZ names the variable ?NAME@@<storage class>...
        const auto end = name.find("@@");
        if (end == name.npos || end <= 5) break;
        const auto prefix = "?" + std::string(name.substr(5, end + 2 - 5));
        for (auto at = std::ranges::lower_bound(index.sorted, std::pair<std::string_view, const ProjectSymbol*>{prefix, nullptr});
             at != index.sorted.end() && at->first.starts_with(prefix); ++at)
            if (at->first.size() > prefix.size() && at->first[prefix.size()] >= '0' && at->first[prefix.size()] <= '9')
                out.insert(at->second);
        break;
    }
    default: break;
    }
    return out;
}
struct Registration {
    GeneratedRole role = GeneratedRole::Initializer;
    StableId owner;
    std::string reason;
};
// Walks the C++ dynamic-initializer table (__xc_a to __xc_z, the slots _cinit
// passes to _initterm). Each accepted slot reference names an initializer. Its
// owner is the one data symbol it addresses; a function it addresses while it
// also calls atexit or _onexit is the terminator it registers, owned by the same
// variable. Only accepted references are read; nothing is disassembled.
std::map<StableId, Registration> registrations(const Project& project, const NativeTaskControl* control)
{
    std::map<StableId, Registration> out;
    std::unordered_map<std::string_view, const ProjectSymbol*> by_id, by_name;
    for (const auto& symbol : project.symbols) {
        by_id.emplace(symbol.id, &symbol);
        by_name.emplace(symbol.name, &symbol);
    }
    const auto bound = [&](std::initializer_list<std::string_view> names) -> const ProjectSymbol* {
        for (const auto name : names)
            if (const auto found = by_name.find(name); found != by_name.end() && found->second->rva) return found->second;
        return nullptr;
    };
    const auto* first = bound({"___xc_a", "__xc_a"});
    const auto* last = bound({"___xc_z", "__xc_z"});
    if (!first || !last || last->rva->value <= first->rva->value) return out;
    std::unordered_map<std::string_view, const Contribution*> contributions;
    for (const auto& c : project.contributions) contributions.emplace(c.id, &c);
    std::unordered_map<std::string_view, std::vector<const ProjectReference*>> references;
    std::unordered_map<std::string_view, std::vector<std::uint32_t>> starts; // symbol RVAs per allocation
    for (const auto& symbol : project.symbols)
        if (symbol.rva) starts[symbol.contribution_id].push_back(symbol.extent_start().value);
    for (auto& [id, values] : starts) std::ranges::sort(values);
    std::vector<const ProjectSymbol*> initializers;
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        if (reference.state != ReferenceState::Accepted) continue;
        references[reference.contribution_id].push_back(&reference);
        if (reference.kind != RelocationKind::Dir32 || reference.source.value < first->rva->value
            || reference.source.value >= last->rva->value) continue;
        const auto target = by_id.find(reference.target_id);
        if (target != by_id.end() && target->second->kind == SymbolKind::Function && reference.addend == 0)
            initializers.push_back(target->second);
    }
    // Accepted references whose source lies inside the function's extent, in
    // source order. An unsized function ends at the next symbol of its allocation.
    const auto inside = [&](const ProjectSymbol& function) {
        std::vector<std::pair<const ProjectReference*, const ProjectSymbol*>> found;
        const auto contribution = contributions.find(function.contribution_id);
        if (!function.rva || contribution == contributions.end()) return found;
        const std::uint64_t begin = function.rva->value;
        std::uint64_t end = contribution->second->rva.value + contribution->second->size;
        if (function.size) end = begin + *function.size;
        else if (const auto& values = starts[function.contribution_id];
                 std::ranges::upper_bound(values, function.rva->value) != values.end())
            end = *std::ranges::upper_bound(values, function.rva->value);
        for (const auto* reference : references[function.contribution_id]) {
            if (reference->source.value < begin || reference->source.value >= end) continue;
            if (const auto target = by_id.find(reference->target_id); target != by_id.end())
                found.emplace_back(reference, target->second);
        }
        std::ranges::sort(found, {}, [](const auto& entry) { return entry.first->source.value; });
        return found;
    };
    // Literals and import slots are read by initializers but never constructed.
    const auto variable = [](const ProjectSymbol& symbol) {
        return symbol.kind == SymbolKind::Data && !symbol.name.starts_with("??_C@") && !symbol.name.starts_with("$SG")
            && !symbol.name.starts_with("__imp_") && !symbol.name.starts_with("__real@");
    };
    const auto module_of = [&](const ProjectSymbol& symbol) {
        const auto found = contributions.find(symbol.contribution_id);
        return found == contributions.end() ? std::string_view{} : std::string_view(found->second->module_id);
    };
    for (const auto* initializer : initializers) {
        detail::task_checkpoint(control);
        if (out.contains(initializer->id)) continue;
        // VC5 and VC6 slot functions often only call the helpers that construct
        // the variable and register its terminator, so direct calls within the
        // module are followed two levels deep.
        std::set<const ProjectSymbol*> data, constructed, passed, called{initializer};
        bool registers = false;
        std::vector<std::pair<const ProjectSymbol*, unsigned>> work{{initializer, 0}};
        while (!work.empty()) {
            const auto [function, depth] = work.back();
            work.pop_back();
            const ProjectSymbol* last_variable = nullptr;
            for (const auto& [reference, target] : inside(*function)) {
                // The variable addressed just before a constructor call is its object.
                if (last_variable && reference->kind == RelocationKind::Rel32 && target->name.starts_with("??0"))
                    constructed.insert(last_variable);
                if (variable(*target) && reference->kind == RelocationKind::Dir32) last_variable = target;
                else if (target->kind != SymbolKind::Data) last_variable = nullptr;
                if (target->name == "_atexit" || target->name == "__onexit") registers = true;
                else if (target->kind == SymbolKind::Data) { if (variable(*target)) data.insert(target); }
                else if (reference->kind == RelocationKind::Dir32) passed.insert(target);
                else if (depth < 2 && module_of(*target) == module_of(*initializer) && called.insert(target).second)
                    work.emplace_back(target, depth + 1);
            }
        }
        for (const auto* function : called) passed.erase(function);
        Registration entry{GeneratedRole::Initializer, {}, "registered in the __xc_a..__xc_z initializer table"};
        if (data.size() == 1) entry.owner = (*data.begin())->id;
        else if (constructed.size() == 1) {
            entry.owner = (*constructed.begin())->id;
            entry.reason += "; owner is the object its constructor call receives";
        }
        out.emplace(initializer->id, entry);
        // The terminator is the one function whose address it passes on.
        if (registers && passed.size() == 1 && !out.contains((*passed.begin())->id))
            out.emplace((*passed.begin())->id, Registration{GeneratedRole::Terminator, entry.owner,
                                                            "registered with atexit by an initializer"});
    }
    return out;
}
CsvDocument& table(Project& project, std::string_view prefix, std::string path, std::vector<std::string> header)
{
    for (auto& document : project.extra_tables)
        if (document.path.starts_with(prefix)) return document;
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.back();
}
} // namespace

std::string_view generated_role_status(GeneratedRoleStatus status) noexcept
{
    switch (status) {
    case GeneratedRoleStatus::Proposed: return "proposed";
    case GeneratedRoleStatus::Recorded: return "recorded";
    case GeneratedRoleStatus::Conflict: return "conflict";
    case GeneratedRoleStatus::NeedsOwner: return "needs-owner";
    }
    return "needs-owner";
}

GeneratedContentPairs generated_content_pairs(const Project& project, const PeImage& image,
                                              const std::filesystem::path& rebuilt_root, std::string_view module_id,
                                              const NativeTaskControl* control)
{
    require_microsoft_names(project.toolchain, "generated-roles");
    GeneratedContentPairs out;
    std::set<std::string_view> saved;
    for (const auto& pair : project.diff_configuration.pairs()) saved.insert(pair.target);
    std::map<std::string_view, std::string_view> modules;
    for (const auto& c : project.contributions) modules.emplace(c.id, c.module_id);
    const auto resolved_settings=resolved_object_settings(project.diff_configuration,detail::ProjectReadAccess::borrow(project));
    // Explicit comparison units replace their module's implicit unit.
    std::vector<std::pair<std::string_view, std::string>> units; // module, object path
    std::set<std::string_view> explicit_modules;
    for (const auto& unit : project.comparison_units) {
        explicit_modules.insert(unit.module_id);
        auto object = unit.object_path;
        if (const auto found = resolved_settings->units.find(unit.id);
            found != resolved_settings->units.end() && !found->second.object_path.empty())
            object = found->second.object_path;
        units.emplace_back(unit.module_id, std::move(object));
    }
    for (const auto& module : project.modules) {
        if (explicit_modules.contains(module.id)) continue;
        auto object = module.object_path;
        if (const auto found = resolved_settings->units.find(module.id);
            found != resolved_settings->units.end() && !found->second.object_path.empty())
            object = found->second.object_path;
        units.emplace_back(module.id, std::move(object));
    }
    const auto literal = [&](std::string_view name, std::uint64_t size) {
        const auto hint = diff::inspect_generated_symbol(name, project.toolchain);
        if (!hint) return false;
        if (hint->kind == GeneratedKind::StringLiteral || hint->kind == GeneratedKind::ValueNamedConstant) return true;
        return hint->kind == GeneratedKind::NumberedTemporary && toolchain_profile(project.toolchain).vc5_numbering && (size == 4 || size == 8);
    };
    // Equal up to a zero tail on the longer side, which alignment padding adds.
    const auto agree = [](std::span<const std::byte> a, std::span<const std::byte> b) {
        const auto common = std::min(a.size(), b.size());
        if (!common || !std::equal(a.begin(), a.begin() + common, b.begin())) return false;
        const auto tail = a.size() > b.size() ? a.subspan(common) : b.subspan(common);
        return std::ranges::all_of(tail, [](std::byte v) { return v == std::byte{0}; });
    };
    for (const auto& [module, path] : units) {
        detail::task_checkpoint(control);
        if ((!module_id.empty() && module != module_id) || path.empty()) continue;
        std::vector<std::pair<const ProjectSymbol*, std::vector<std::byte>>> mapped;
        for (const auto& symbol : project.symbols) {
            const auto owner = modules.find(symbol.contribution_id);
            if (owner == modules.end() || owner->second != module || symbol.kind != SymbolKind::Data || !symbol.rva ||
                symbol.lead || !symbol.size || !*symbol.size || saved.contains(symbol.id) || symbol.name.starts_with('?') ||
                diff::inspect_generated_symbol(symbol.name, project.toolchain))
                continue;
            try {
                mapped.emplace_back(&symbol, image.read(*symbol.rva, *symbol.size));
            } catch (const std::exception& e) {
                out.notes.push_back("symbol " + symbol.id + ": its bytes cannot be read from the image: " + e.what());
            }
        }
        if (mapped.empty()) continue;
        std::optional<diff::Object> object;
        try {
            object = diff::load_coff(rebuilt_root / std::filesystem::path(std::u8string(path.begin(), path.end())),
                                     {}, control);
        } catch (const ValidationError& e) {
            out.notes.push_back("unit of module " + std::string(module) + ": " + e.what());
            continue;
        } catch (const std::filesystem::filesystem_error& e) {
            out.notes.push_back("unit of module " + std::string(module) + ": " + e.what());
            continue;
        }
        std::vector<std::pair<std::string, std::vector<std::byte>>> rebuilt;
        for (std::size_t index = 0; index < object->symbols().size(); ++index) {
            const auto& symbol = object->symbols()[index];
            if (symbol.location != diff::Location::Defined || symbol.section_symbol || symbol.function()) continue;
            try {
                auto input = diff::read_rebuilt_symbol(*object, index, control);
                if (input.diagnostics.empty() && literal(symbol.name, input.size))
                    rebuilt.emplace_back(symbol.name, std::move(input.bytes));
            } catch (const ValidationError& e) {
                out.notes.push_back("unit of module " + std::string(module) + ", symbol " + symbol.name + ": " + e.what());
            }
        }
        std::vector<std::vector<std::size_t>> matches(rebuilt.size());
        std::vector<std::size_t> claims(mapped.size());
        for (std::size_t r = 0; r < rebuilt.size(); ++r)
            for (std::size_t m = 0; m < mapped.size(); ++m)
                if (agree(rebuilt[r].second, mapped[m].second)) {
                    matches[r].push_back(m);
                    ++claims[m];
                }
        for (std::size_t r = 0; r < rebuilt.size(); ++r) {
            if (matches[r].empty()) continue;
            if (matches[r].size() != 1 || claims[matches[r].front()] != 1) {
                ++out.ambiguous;
                continue;
            }
            out.pairs.push_back({mapped[matches[r].front()].first->id, rebuilt[r].first});
        }
    }
    return out;
}

GeneratedRoleSummary review_generated_roles(const Project& project, std::string_view module_id,
                                            const NativeTaskControl* control, const GeneratedContentPairs* content)
{
    require_microsoft_names(project.toolchain, "generated-roles");
    const auto recorded = generated_roles(project, {}, control);
    std::map<std::string_view, std::string_view> modules;
    for (const auto& c : project.contributions) modules.emplace(c.id, c.module_id);
    const NameIndex index(project);
    // Saved manual pairs name the rebuilt symbol each mapped one corresponds
    // to, so a rebuilt spelling can name a mapped owner too.
    std::map<std::string_view, const ProjectSymbol*> by_id;
    for (const auto& symbol : project.symbols) by_id.emplace(symbol.id, &symbol);
    NameIndex paired;
    struct Paired {
        const ProjectSymbol* symbol;
        std::string_view base;
        const char* how;
    };
    std::vector<Paired> pairs;
    for (const auto& pair : project.diff_configuration.pairs())
        if (const auto found = by_id.find(pair.target); found != by_id.end()) {
            paired.add(pair.base_symbol, *found->second);
            pairs.push_back({found->second, pair.base_symbol, "paired with rebuilt "});
        }
    if (content)
        for (const auto& pair : content->pairs)
            if (const auto found = by_id.find(pair.symbol); found != by_id.end()) {
                paired.add(pair.base_symbol, *found->second);
                pairs.push_back({found->second, pair.base_symbol, "content matches rebuilt "});
            }
    paired.finish();
    const auto registered = registrations(project, control);
    std::set<std::string_view> named;
    GeneratedRoleSummary summary;
    const auto finish = [&](GeneratedRoleProposal result) {
        if (const auto found = recorded.roles.find(result.symbol); found != recorded.roles.end()) {
            const auto& old = found->second;
            if (old.role == result.role && (result.status != GeneratedRoleStatus::Proposed || old.owner == result.owner)) {
                result.status = GeneratedRoleStatus::Recorded;
                result.owner = old.owner;
                result.reason.clear();
            } else {
                result.status = GeneratedRoleStatus::Conflict;
                result.reason = "recorded as " + std::string(generated_role_name(old.role)) +
                                (old.owner.empty() ? std::string{} : " owned by " + old.owner);
            }
        }
        switch (result.status) {
        case GeneratedRoleStatus::Proposed: ++summary.proposed; break;
        case GeneratedRoleStatus::Recorded: ++summary.recorded; break;
        case GeneratedRoleStatus::Conflict: ++summary.conflicts; break;
        case GeneratedRoleStatus::NeedsOwner: ++summary.needs_owner; break;
        }
        summary.symbols.push_back(std::move(result));
    };
    const auto in_scope = [&](const ProjectSymbol& symbol) {
        if (module_id.empty()) return true;
        const auto owner = modules.find(symbol.contribution_id);
        return owner != modules.end() && owner->second == module_id;
    };
    // The owner a spelling names, among mapped names and paired rebuilt names.
    const auto owners = [&](std::string_view name, GeneratedRole role) {
        auto out = spelled_owners(name, role, index);
        out.merge(spelled_owners(name, role, paired));
        return out;
    };
    const auto propose = [&](const ProjectSymbol& symbol, std::string_view spelling, GeneratedRole role,
                             std::string reason) {
        named.insert(symbol.id);
        GeneratedRoleProposal result{symbol.id, symbol.name, role, {}, GeneratedRoleStatus::Proposed, std::move(reason)};
        const auto kind = generated_role_owner(role);
        if (kind != GeneratedOwner::None) {
            const auto wanted = kind == GeneratedOwner::Function ? SymbolKind::Function : SymbolKind::Data;
            std::size_t candidates = 0;
            for (const auto* other : owners(spelling, role)) {
                if (other->kind != wanted || other->id == symbol.id) continue;
                if (++candidates == 1) result.owner = other->id;
            }
            if (candidates != 1) {
                result.owner.clear();
                result.status = GeneratedRoleStatus::NeedsOwner;
                result.reason = candidates == 0 ? "no mapped symbol of the owner kind is spelled in the name"
                                                : std::to_string(candidates) + " mapped symbols could own it";
                // A _$E spelling names no variable; its registration can.
                const auto found = registered.find(symbol.id);
                if (found != registered.end() && found->second.role == role && !found->second.owner.empty()) {
                    result.owner = found->second.owner;
                    result.status = GeneratedRoleStatus::Proposed;
                    result.reason = "owner from the initializer table";
                }
            }
        }
        finish(std::move(result));
    };
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        const auto hint = diff::inspect_generated_symbol(symbol.name, project.toolchain);
        const auto role = hint ? role_of(hint->kind) : std::nullopt;
        if (!role || !in_scope(symbol)) continue;
        propose(symbol, symbol.name, *role, {});
    }
    // A mapped symbol saved as paired with a rebuilt compiler spelling takes
    // that spelling's role. VC5 names its float literals with numbered $T
    // temporaries (P0), so a $T pair proposes a float literal only under VC5
    // and only for 4- or 8-byte data.
    for (const auto& [symbol, base, how] : pairs) {
        detail::task_checkpoint(control);
        if (named.contains(symbol->id) || !in_scope(*symbol)) continue;
        const auto hint = diff::inspect_generated_symbol(base, project.toolchain);
        if (!hint) continue;
        auto role = role_of(hint->kind);
        if (!role && hint->kind == GeneratedKind::NumberedTemporary && toolchain_profile(project.toolchain).vc5_numbering &&
            symbol->kind == SymbolKind::Data && !symbol->lead && symbol->size && (*symbol->size == 4 || *symbol->size == 8))
            role = GeneratedRole::FloatLiteral;
        if (!role) continue;
        // A decorated source name is not renamed into a literal: report it.
        if (symbol->name.starts_with('?') && named.insert(symbol->id).second)
            finish({symbol->id, symbol->name, *role, {}, GeneratedRoleStatus::Conflict,
                    "mapped with a source name; " + std::string(how) + std::string(base)});
        else if (!symbol->name.starts_with('?'))
            propose(*symbol, base, *role, std::string(how) + std::string(base));
    }
    // Registered functions whose names carry no compiler spelling, such as
    // sub_ names in an unnamed mapping.
    for (const auto& symbol : project.symbols) {
        const auto found = registered.find(symbol.id);
        if (found == registered.end() || named.contains(symbol.id) || !in_scope(symbol)) continue;
        const auto& entry = found->second;
        GeneratedRoleProposal result{symbol.id, symbol.name, entry.role, entry.owner, GeneratedRoleStatus::Proposed, entry.reason};
        if (entry.owner.empty()) {
            result.status = GeneratedRoleStatus::NeedsOwner;
            result.reason = entry.reason + "; it addresses no single data symbol";
        }
        finish(std::move(result));
    }
    return summary;
}

void apply_generated_roles(Project& draft, const GeneratedRoleSummary& summary,
                           const std::set<StableId, std::less<>>& symbols)
{
    std::vector<const GeneratedRoleProposal*> chosen;
    auto remaining = symbols;
    for (const auto& result : summary.symbols) {
        if (remaining.erase(result.symbol) == 0) continue;
        if (result.status != GeneratedRoleStatus::Proposed)
            throw ValidationError("Symbol " + result.symbol + " has no generated-role proposal (" +
                                  std::string(generated_role_status(result.status)) + ")");
        chosen.push_back(&result);
    }
    if (!remaining.empty()) throw ValidationError("Unknown or out-of-scope generated symbol " + *remaining.begin());
    if (chosen.empty()) return;
    const auto feature = draft.required_features.find("generated-symbol-roles");
    if (feature != draft.required_features.end() && feature->second != 1)
        throw ValidationError("unsupported generated-symbol-roles feature");
    draft.schema_version = std::max(draft.schema_version, 3u);
    draft.required_features["generated-symbol-roles"] = 1;
    const auto& image = draft.image.sha256;
    const auto source = derived_id(image, "source", "generated-roles");
    auto& sources = table(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    auto row = std::ranges::find_if(sources.rows, [&](const auto& r) { return !r.empty() && r[0] == source; });
    std::uint64_t record = 0;
    if (row == sources.rows.end()) {
        sources.rows.push_back({source, draft.image.name + "#generated-roles", image, "0"});
        row = std::prev(sources.rows.end());
    } else
        record = std::stoull((*row)[3]);
    auto& evidence = table(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                           {"id", "kind", "entity", "source", "record", "detail"});
    for (const auto* result : chosen) {
        ++record;
        const auto role = std::string(generated_role_name(result->role));
        const nlohmann::json detail{{"version", 1}, {"role", role}, {"owner", result->owner}};
        evidence.rows.push_back({derived_id(image, "evidence-generated-role", result->symbol + ":" + role),
                                 "generated-role-v1", result->symbol, source, std::to_string(record), detail.dump()});
    }
    (*row)[3] = std::to_string(record);
}

namespace
{
// Per-object numbered spellings, which builds renumber. Each object keeps its
// own copy, so the compiler writes them as local symbols.
bool numbered_local(std::string_view name) noexcept
{
    return name.starts_with("$SG") || name.starts_with("$T") || name.starts_with("_$E");
}
} // namespace

std::string_view generated_naming_status(GeneratedNamingStatus status) noexcept
{
    switch (status) {
    case GeneratedNamingStatus::Proposed: return "proposed";
    case GeneratedNamingStatus::Current: return "current";
    case GeneratedNamingStatus::Refused: return "refused";
    }
    return "refused";
}

GeneratedNamingSummary review_generated_naming(const Project& project, std::string_view module_id,
                                               const NativeTaskControl* control, const GeneratedContentPairs* content)
{
    require_microsoft_names(project.toolchain, "generated-roles");
    const auto recorded = generated_roles(project, {}, control);
    std::map<std::string_view, const Contribution*> contributions;
    for (const auto& c : project.contributions) contributions.emplace(c.id, &c);
    const auto module_of = [&](std::string_view contribution) {
        const auto found = contributions.find(contribution);
        return found == contributions.end() ? std::string_view{} : std::string_view(found->second->module_id);
    };
    std::multimap<std::string_view, const ProjectSymbol*> by_name;
    std::map<std::string_view, std::vector<const ProjectSymbol*>> by_contribution;
    for (const auto& symbol : project.symbols) {
        by_name.emplace(symbol.name, &symbol);
        by_contribution[symbol.contribution_id].push_back(&symbol);
    }
    std::map<std::string_view, std::vector<std::string_view>> pairs;
    for (const auto& pair : project.diff_configuration.pairs()) pairs[pair.target].push_back(pair.base_symbol);
    if (content)
        for (const auto& pair : content->pairs) pairs[pair.symbol].push_back(pair.base_symbol);
    // Modules other than the target's own that reference each symbol.
    std::map<std::string_view, std::set<std::string_view>> referencing;
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        if (reference.state == ReferenceState::Accepted)
            referencing[reference.target_id].insert(module_of(reference.contribution_id));
    }
    GeneratedNamingSummary summary;
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        const auto role = recorded.roles.find(symbol.id);
        if (role == recorded.roles.end()) continue;
        const auto module = module_of(symbol.contribution_id);
        if (!module_id.empty() && module != module_id) continue;
        GeneratedNamingProposal result{symbol.id, symbol.name, role->second.role};
        const auto refuse = [&](std::string reason) {
            result.rename.reset();
            result.binding.reset();
            result.comdat.reset();
            result.status = GeneratedNamingStatus::Refused;
            result.reason = std::move(reason);
        };
        std::string spelling = symbol.name;
        std::vector<std::string_view> spellings;
        if (const auto found = pairs.find(symbol.id); found != pairs.end())
            for (const auto base : found->second) {
                const auto hint = diff::inspect_generated_symbol(base, project.toolchain);
                if (hint && role_of(hint->kind) == role->second.role && !numbered_local(base) && base != symbol.name)
                    spellings.push_back(base);
            }
        if (spellings.size() > 1)
            refuse("paired with " + std::to_string(spellings.size()) + " rebuilt spellings");
        else if (spellings.size() == 1) {
            const auto [begin, end] = by_name.equal_range(spellings.front());
            if (begin != end)
                refuse("the paired spelling " + std::string(spellings.front()) + " is already the name of " +
                       begin->second->id);
            else {
                result.rename = std::string(spellings.front());
                spelling = *result.rename;
            }
        }
        if (result.status != GeneratedNamingStatus::Refused) {
            if (numbered_local(spelling)) {
                std::set<std::string_view> others;
                if (const auto found = referencing.find(symbol.id); found != referencing.end())
                    for (const auto other : found->second)
                        if (other != module) others.insert(other);
                if (!others.empty())
                    refuse("a local " + spelling + " cannot be referenced from module " + std::string(*others.begin()));
                else if (symbol.binding != SymbolBinding::Local)
                    result.binding = SymbolBinding::Local;
            } else if (spelling.starts_with("??_C@") && role->second.role == GeneratedRole::StringLiteral) {
                if (symbol.binding != SymbolBinding::External) result.binding = SymbolBinding::External;
                const auto found = contributions.find(symbol.contribution_id);
                if (found != contributions.end() && !found->second->comdat) {
                    const auto& c = *found->second;
                    const auto& members = by_contribution[symbol.contribution_id];
                    const auto other = std::ranges::find_if(members, [&](const ProjectSymbol* s) {
                        return s->id != symbol.id && s->binding == SymbolBinding::External;
                    });
                    if (c.kind == SectionKind::Bss)
                        result.reason = "its allocation is BSS, which cannot be COMDAT";
                    else if (!symbol.rva || symbol.extent_start() != c.rva)
                        result.reason = "it does not start its allocation " + c.id + "; split it first";
                    else if (other != members.end())
                        result.reason = "its allocation " + c.id + " also defines " + (*other)->name + "; split it first";
                    else
                        result.comdat = c.id;
                }
            }
        }
        if (result.status != GeneratedNamingStatus::Refused)
            result.status = result.rename || result.binding || result.comdat ? GeneratedNamingStatus::Proposed
                                                                              : GeneratedNamingStatus::Current;
        switch (result.status) {
        case GeneratedNamingStatus::Proposed: ++summary.proposed; break;
        case GeneratedNamingStatus::Current: ++summary.current; break;
        case GeneratedNamingStatus::Refused: ++summary.refused; break;
        }
        summary.symbols.push_back(std::move(result));
    }
    return summary;
}

void apply_generated_naming(Project& draft, const GeneratedNamingSummary& summary,
                            const std::set<StableId, std::less<>>& symbols)
{
    auto remaining = symbols;
    for (const auto& result : summary.symbols) {
        if (remaining.erase(result.symbol) == 0) continue;
        if (result.status != GeneratedNamingStatus::Proposed)
            throw ValidationError("Symbol " + result.symbol + " has no export-naming proposal (" +
                                  std::string(generated_naming_status(result.status)) + ")");
        const auto symbol = std::ranges::find(draft.symbols, result.symbol, &ProjectSymbol::id);
        if (symbol == draft.symbols.end() || symbol->name != result.name)
            throw ValidationError("Reviewed symbol changed before its export naming was applied: " + result.symbol);
        if (result.rename) symbol->name = *result.rename;
        if (result.binding) symbol->binding = *result.binding;
        if (result.comdat) {
            const auto c = std::ranges::find(draft.contributions, *result.comdat, &Contribution::id);
            if (c == draft.contributions.end())
                throw ValidationError("Reviewed allocation disappeared: " + *result.comdat);
            c->comdat = true;
        }
    }
    if (!remaining.empty()) throw ValidationError("Unknown or out-of-scope generated symbol " + *remaining.begin());
}

std::string generated_naming_report(const GeneratedNamingSummary& summary)
{
    std::ostringstream out;
    out << summary.symbols.size() << " symbols with a generated role: " << summary.proposed << " proposed, "
        << summary.current << " current, " << summary.refused << " refused\n";
    for (const auto& r : summary.symbols) {
        if (r.status == GeneratedNamingStatus::Current && r.reason.empty()) continue;
        out << generated_naming_status(r.status) << ' ' << r.symbol << ' ' << r.name << ' '
            << generated_role_name(r.role);
        if (r.rename) out << " rename " << *r.rename;
        if (r.binding) out << " binding " << (*r.binding == SymbolBinding::Local ? "local" : "external");
        if (r.comdat) out << " comdat " << *r.comdat;
        if (!r.reason.empty()) out << ": " << r.reason;
        out << '\n';
    }
    return out.str();
}

std::string generated_content_pairs_report(const GeneratedContentPairs& content)
{
    std::ostringstream out;
    out << content.pairs.size() << " literals paired by content, " << content.ambiguous << " ambiguous\n";
    for (const auto& note : content.notes) out << "unread " << note << '\n';
    return out.str();
}

std::string generated_roles_report(const GeneratedRoleSummary& summary)
{
    std::ostringstream out;
    out << summary.symbols.size() << " generated symbols: " << summary.proposed << " proposed, " << summary.recorded
        << " recorded, " << summary.conflicts << " conflicting, " << summary.needs_owner << " need an owner\n";
    for (const auto& r : summary.symbols) {
        if (r.status == GeneratedRoleStatus::Recorded) continue;
        out << generated_role_status(r.status) << ' ' << r.symbol << ' ' << r.name << ' '
            << generated_role_name(r.role);
        if (!r.owner.empty()) out << " owner " << r.owner;
        if (!r.reason.empty()) out << ": " << r.reason;
        out << '\n';
    }
    return out.str();
}
} // namespace diffzilla
