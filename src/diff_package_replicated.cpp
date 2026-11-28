#include "diff_package_replicated.hpp"
#include <algorithm>
#include <charconv>
#include <tuple>
namespace diffzilla::diff::detail_package
{
namespace
{
void need(bool ok, std::string_view why)
{
    if (!ok)
        throw ValidationError("Diff replica package: " + std::string(why));
}
std::uint64_t n(std::string_view text)
{
    int base = 10;
    if (text.starts_with("0x")) {
        base = 16;
        text.remove_prefix(2);
    }
    std::uint64_t value = 0;
    const auto r = std::from_chars(text.data(), text.data() + text.size(), value, base);
    need(!text.empty() && r.ec == std::errc{} && r.ptr == text.data() + text.size(), "invalid coordinate/extent");
    return value;
}
void proof(std::string_view text)
{
    need(text.size() == 64 &&
             std::ranges::all_of(text, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
         "invalid review digest");
}
void provenance(std::string_view text)
{
    const auto at = text.rfind(':');
    need(at != text.npos && at > 0 && at + 1 < text.size() && n(text.substr(at + 1)) > 0,
         "missing reviewed provenance");
}
std::uint32_t rva(std::string_view value, std::uint32_t base)
{
    const auto v = n(value);
    need(v <= UINT32_MAX - base, "image coordinate overflows PE32");
    return static_cast<std::uint32_t>(v);
}
void span(std::uint64_t begin, std::uint64_t size, std::uint32_t base)
{
    need(size && begin <= UINT32_MAX - base && size <= std::uint64_t(UINT32_MAX) - base + 1 - begin,
         "invalid original extent");
}
bool boolean(std::string_view text)
{
    need(text == "true" || text == "false", "invalid flag");
    return text == "true";
}
Storage storage(std::string_view text)
{
    if (text == "code")
        return Storage::Code;
    if (text == "rodata")
        return Storage::ReadOnlyData;
    if (text == "data")
        return Storage::Data;
    need(text == "bss", "unknown home storage");
    return Storage::Bss;
}
// The names omitted rows use, as the unit report gives them.
std::string_view role(std::string_view text)
{
    static constexpr std::string_view roles[] = {"copy",          "initializer",         "initializer-helper",
                                                 "destructor",    "destructor-helper",   "initializer-storage",
                                                 "destructor-storage", "initializer-slot", "role"};
    for (const auto known : roles)
        if (known == text)
            return known;
    need(false, "unknown omitted role");
    return {};
}
} // namespace
ReplicaCapture::ReplicaCapture(const Tables& tables, const PackageIdentity& identity,
                               std::span<const PackageUnit> units, const std::function<void(std::uint64_t)>& charge,
                               const NativeTaskControl* control)
{
    const auto image_base = identity.image_base;
    std::map<std::string, const PackageUnit*, std::less<>> selected;
    for (const auto& unit : units) {
        selected.emplace(unit.id, &unit);
        if (unit.status == "exported")
            exported_.insert(unit.id);
    }
    for (const auto& [name, header] : detail::replica_package_headers()) {
        for (const auto& row : tables.at(name)) {
            detail::task_checkpoint(control);
            need(row.size() == header.size(), "replica record width");
            std::size_t text = 0;
            for (const auto& cell : row)
                text += cell.size();
            charge(1024 + text * 4);
        }
    }
    std::set<std::string> reviews;
    for (const auto& row : tables.at("replicated-groups-v1")) {
        need(!row[0].empty() && !row[1].empty() && !row[3].empty() && groups_.emplace(row[0], &row).second &&
                 reviews.insert(row[1]).second,
             "duplicate/missing group review");
        need(row[2] == "single" || row[2] == "per-unit", "unknown placement policy");
        for (auto k : {12u, 13u, 11u})
            proof(row[k]);
        provenance(row[14]);
        for (auto k : {15u, 16u, 17u, 18u})
            (void)boolean(row[k]);
    }
    std::map<std::string, std::size_t> counts;
    std::set<std::tuple<std::string, std::string, std::string>> scopes;
    for (const auto& row : tables.at("replicated-copies-v1")) {
        detail::task_checkpoint(control);
        need(!row[0].empty() && groups_.contains(row[1]) && !row[2].empty() && !row[3].empty() && !row[5].empty() &&
                 !row[6].empty() && !row[7].empty() && !row[10].empty() && !row[15].empty() &&
                 copies_.emplace(row[0], &row).second,
             "duplicate/missing copy identity");
        need(row[4] == "unit" || row[4] == "module", "unknown saved unit kind");
        need((row[4] != "module" || row[3] == row[5]) && row[6] == (identity.mode == "physical" ? row[5] : row[3]),
             "The copy's mapping and applied policy give different object IDs");
        if (const auto at = selected.find(row[6]); at != selected.end())
            need(at->second->module == row[5], "copy selected module disagrees");
        need(scopes.emplace(row[1], row[4], row[3]).second, "duplicate group/unit copy");
        need(row[14] == "code" || row[14] == "rodata" || row[14] == "data" || row[14] == "bss", "unknown copy storage");
        need(row[16] == "local" || row[16] == "external", "unknown saved copy binding");
        const auto owner = rva(row[8], image_base), start = rva(row[12], image_base);
        const auto owner_size = n(row[9]);
        span(owner, owner_size, image_base);
        need(start >= owner && std::uint64_t(start) < owner + owner_size, "copy outside original owner");
        if (!row[13].empty())
            need(n(row[13]) > 0 && n(row[13]) <= owner + owner_size - start, "copy extent outside owner");
        if (!row[11].empty()) {
            auto alignment = n(row[11]);
            need(alignment && alignment <= 8192 && !(alignment & (alignment - 1)), "invalid project alignment");
        }
        provenance(row[17]);
        ++counts[row[1]];
    }
    for (const auto& [id, g] : groups_) {
        detail::task_checkpoint(control);
        need(counts[id] >= 2 && copies_.contains((*g)[4]), "group lacks copies/home");
        const auto& home = *copies_.at((*g)[4]);
        need(home[1] == id && home[2] == (*g)[5] && home[6] == (*g)[6] && home[7] == (*g)[7] && home[12] == (*g)[8] &&
                 home[13] == (*g)[9] && home[14] == (*g)[10],
             "home facts disagree");
    }
    // A copy by its group, original symbol and the unit it is exported in.
    std::map<std::tuple<std::string, std::string, std::string>, const Row*, std::less<>> placed;
    std::set<std::pair<std::string, std::string>> group_symbols;
    for (const auto& [id, row] : copies_) {
        (void)id;
        placed.emplace(std::tuple{(*row)[1], (*row)[2], (*row)[6]}, row);
        group_symbols.emplace((*row)[1], (*row)[2]);
    }
    for (const auto& row : tables.at("replicated-targets-v1")) {
        detail::task_checkpoint(control);
        need(!row[0].empty() && groups_.contains(row[1]) && groups_.at(row[1])->at(2) == "single" &&
                 (row[2] == "copy" || row[2] == "alias") && !row[3].empty() && !row[4].empty() && !row[5].empty() &&
                 !row[6].empty(),
             "missing target identity");
        ReplicaTarget t{row[0], row[1], row[4], row[5], row[6], row[3], storage(row[7]), Rva{rva(row[8], image_base)},
                        row[2] == "alias"};
        // Every target is the group's home, or a place inside it.
        const auto& g = *groups_.at(row[1]);
        const auto home = rva(g[8], image_base);
        need(row[5] == g[6] && row[6] == g[7] && row[7] == g[10], "target is not the group's home");
        if (t.alias)
            need(!g[9].empty() && t.home_start.value >= home && t.home_start.value - home < n(g[9]),
                 "alias target lies outside its home");
        else
            need(group_symbols.contains({row[1], row[0]}) && row[3] == g[3] && row[4] == g[5] &&
                     t.home_start.value == home,
                 "copy target is not its group's home");
        need(targets_.emplace(row[0], std::move(t)).second, "duplicate replica target");
    }
    std::set<std::pair<std::string, std::string>> omitted;
    for (const auto& row : tables.at("replicated-omissions-v1")) {
        detail::task_checkpoint(control);
        need(selected.contains(row[0]) && !row[1].empty() && groups_.contains(row[2]) && !row[6].empty() &&
                 !row[12].empty() && omitted.emplace(row[0], row[1]).second,
             "omission lacks unit/entity/group, or repeats");
        if (row[3] == "copy") {
            const auto at = placed.find(std::tuple{row[2], row[1], row[0]});
            need(at != placed.end() && (*at->second)[0] != groups_.at(row[2])->at(4) && row[4] == "false" &&
                     n(row[10]) == n((*at->second)[12]) &&
                     (*at->second)[13].empty() == (n(row[11]) == 0) &&
                     ((*at->second)[13].empty() || n(row[11]) == n((*at->second)[13])),
                 "omitted copy disagrees with its group");
        }
        ReplicaOmission o{row[1], row[0], row[7], row[2], boolean(row[4]), boolean(row[5]), role(row[3]),
                          Rva{rva(row[10], image_base)}, n(row[11]), row[6], row[12]};
        o.section = row[8];
        o.module = row[9];
        omissions_[row[0]].push_back(std::move(o));
    }
    for (const auto& row : tables.at("replicated-hidden-v1")) {
        detail::task_checkpoint(control);
        need(selected.contains(row[0]) && !row[1].empty() && !row[2].empty() &&
                 hidden_.emplace(row[0], row[1]).second,
             "duplicate/missing hidden definition");
    }
    // Each copy the policy leaves out of an exported unit has its omitted row.
    for (const auto& [key, row] : placed) {
        const auto& [group, symbol, unit] = key;
        const auto at = selected.find(unit);
        if (groups_.at(group)->at(2) == "single" && (*row)[0] != groups_.at(group)->at(4) && at != selected.end() &&
            at->second->status == "exported")
            need(omitted.contains({unit, symbol}), "an omitted copy has no row");
    }
    for (auto& [unit, rows] : omissions_) {
        (void)unit;
        std::ranges::sort(rows, [](const auto& a, const auto& b) {
            return std::tie(a.start.value, a.entity) < std::tie(b.start.value, b.entity);
        });
    }
}
void ReplicaCapture::complete(const std::map<std::pair<std::string, std::string>, std::size_t>& ids,
                              std::span<const PackageSymbol> symbols) const
{
    for (const auto& key : hidden_)
        need(ids.contains(key), "a hidden definition is not one of the package's");
    // A reference compares as its home, so the home is a definition its exported unit keeps.
    std::set<Key, std::less<>> homes;
    for (const auto& s : symbols)
        if (s.rva && !hidden_.contains(Key{s.unit, s.id}))
            homes.emplace(s.unit, s.canonical_symbol);
    for (const auto& [symbol, t] : targets_)
        if (!t.output_symbol.starts_with("replicated-alias:") && exported_.contains(t.home_unit))
            need(homes.contains(Key{t.home_unit, t.output_symbol}), "a replicated home is not defined in its unit");
    // An omitted copy the package defines is never compared.
    for (const auto& [unit, rows] : omissions_)
        for (const auto& o : rows)
            if (o.role == "copy" && ids.contains(Key{unit, o.entity}))
                need(hidden_.contains(Key{unit, o.entity}), "an omitted copy is compared");
}
const ReplicaTarget* ReplicaCapture::target(std::string_view symbol) const
{
    const auto at = targets_.find(symbol);
    return at == targets_.end() ? nullptr : &at->second;
}
bool ReplicaCapture::hidden(std::string_view unit, std::string_view symbol) const
{
    return hidden_.contains(Key{std::string(unit), std::string(symbol)});
}
std::vector<ReplicaOmission> ReplicaCapture::omissions(std::string_view unit) const
{
    const auto at = omissions_.find(unit);
    return at == omissions_.end() ? std::vector<ReplicaOmission>{} : at->second;
}
} // namespace diffzilla::diff::detail_package
