#include "data_view.hpp"
#include "format_constants.hpp"
#include "code_analysis.hpp"
#include "switch_storage_budget.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "sha256.hpp"
#include "compiler_proof_bytes.hpp"
#include "diffzilla/pe_imports.hpp"
#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <tuple>

namespace diffzilla::detail {
namespace {
using Json = nlohmann::json;
using Row = std::vector<std::string>;
using OwnedIds = std::set<StableId, std::less<>>;
constexpr std::string_view family = stored_format::data_view_contract;
constexpr std::uint64_t address_end = std::uint64_t{1} << 32;
void need(bool value, std::string_view message) {
    if (!value) throw ValidationError("ordinary-data-view-v1: " + std::string(message));
}
void keys(const Json& j, std::initializer_list<std::string_view> fields) {
    need(j.is_object() && j.size() == fields.size(), "wrong closed descriptor fields");
    for (auto field : fields) need(j.contains(std::string(field)), "missing descriptor field");
}
bool select_id(OwnedIds& ids, std::string_view id, SwitchProofBudget& budget) {
    need(id.size() <= 4096, "selected identity exceeds field bound");
    if (ids.contains(id)) return false;
    budget.memory(sizeof(StableId) + id.size() + 128);
    ids.emplace(id);
    return true;
}
std::string text(const Json& j) {
    need(j.is_string(), "text field must be a string");
    auto s = j.get<std::string>();
    need(s.size() <= 4096, "text field bound");
    return s;
}
std::uint64_t unsigned_text(std::string_view s) {
    int base = 10;
    if (s.starts_with("0x")) { s.remove_prefix(2); base = 16; }
    std::uint64_t result = 0;
    auto p = std::from_chars(s.data(), s.data() + s.size(), result, base);
    need(!s.empty() && p.ec == std::errc{} && p.ptr == s.data() + s.size(), "invalid unsigned coordinate");
    return result;
}
std::uint64_t number(const Json& j) { return unsigned_text(text(j)); }
Json parse(std::string_view value, const NativeTaskControl* control) {
    need(value.size() <= 4096, "descriptor exceeds record bound");
    std::vector<std::set<std::string>> seen;
    try {
        return Json::parse(value, [&](int depth, Json::parse_event_t event, Json& cell) {
            task_checkpoint(control); need(depth <= 8, "descriptor depth bound");
            if (event == Json::parse_event_t::object_start) seen.emplace_back();
            if (event == Json::parse_event_t::key) need(seen.back().insert(cell.get<std::string>()).second, "duplicate JSON key");
            if (event == Json::parse_event_t::object_end) seen.pop_back();
            return true;
        });
    } catch (const Json::exception&) { throw ValidationError("ordinary-data-view-v1: malformed descriptor JSON"); }
}
bool overlaps(std::uint64_t a, std::uint64_t size, std::uint64_t b, std::uint64_t end) {
    return a < end && (a >= b || size > b - a);
}
std::uint64_t range_end(std::uint64_t start, std::uint64_t size) {
    need(start < address_end && size <= address_end - start, "overflowed mapping range");
    return start + size;
}
template<class T> using Lookup = std::map<std::string_view, const T*>;
template<class T> const T& get(const Lookup<T>& map, std::string_view id) {
    auto it = map.find(id); need(it != map.end(), "missing mapping dependency"); return *it->second;
}
struct IntervalIndex {
    struct Item { std::uint64_t start, end; std::string_view id; };
    std::vector<Item> items;
    std::vector<std::uint64_t> maximum;
    void add(std::uint64_t at, std::uint64_t size, std::string_view id) { items.push_back({at, range_end(at, size), id}); }
    void finish() {
        std::ranges::sort(items, [](const auto& a, const auto& b) { return std::tie(a.start, a.id) < std::tie(b.start, b.id); });
        std::uint64_t top = 0;
        for (const auto& item : items) { top = std::max(top, item.end); maximum.push_back(top); }
    }
    template<class F> void intersect(std::uint64_t start, std::uint64_t end, SwitchProofBudget& budget, F callback) const {
        auto it = std::upper_bound(maximum.begin(), maximum.end(), start);
        for (auto n = std::size_t(it - maximum.begin()); n < items.size() && items[n].start < end; ++n) {
            budget.step(); if (items[n].end > start) callback(items[n].id);
        }
    }
};
template<class P> struct Index {
    const P& p;
    const PostLinkPatchSet* compiler = nullptr;
    std::string compiler_basis;
    std::vector<std::string_view> unknown_fields;
    std::optional<ImageRange> iat;
    Lookup<ProjectSymbol> symbols;
    Lookup<Contribution> contributions;
    Lookup<Module> modules;
    Lookup<LogicalSection> sections;
    Lookup<ProjectReference> references;
    std::map<std::string_view, const Row*> sources;
    std::map<std::string_view, std::vector<const Row*>> aliases, evidence;
    std::map<std::string_view, std::vector<std::string_view>> targets;
    std::multimap<std::uint64_t, std::string_view> destinations, observations, decoded;
    IntervalIndex symbol_ranges, allocation_ranges, source_ranges, folds, storage_ranges;
    std::vector<const Row*> claims;
    explicit Index(const P& project, const PeImage* image, SwitchProofBudget& budget,
                   const PostLinkPatchSet* bytes = nullptr)
        : p(project), compiler(bytes), compiler_basis(compiler_proof_declaration_digest(project, budget.control))
    {
        if (image)
            need(bool(compiler) == !compiler_basis.empty(), "compiler byte basis is missing or unexpected");
        if (compiler) {
            need(compiler->image_sha256() == image->sha256(), "compiler source image differs");
            budget.memory(compiler->retained_bytes());
        }
        std::size_t count = p.symbols.size() + p.contributions.size() + p.references.size() + p.modules.size() + p.sections.size() + p.fold_groups.size();
        for (const auto& table : p.extra_tables) { need(table.rows.size() <= 1048576 - std::min(count, std::size_t{1048576}), "metadata record bound"); count += table.rows.size(); }
        need(count <= 1048576, "metadata record bound"); budget.memory(count * 320);
        if (image) {
            const auto declared = image->directory(ImageDirectory::ImportAddressTable);
            const auto imports = image->directory(ImageDirectory::Import);
            if ((declared.rva && declared.size) || (!imports.rva && !imports.size)) {
                iat = import_address_table(*image);
            } else {
                ScopedSwitchProofStaging temporary(budget);
                PeImportLimits limits;
                budget.memory(0);
                limits.retained_bytes =
                    std::min(limits.retained_bytes,
                             budget.staging_admission() - budget.staging);
                if (limits.retained_bytes < 16384)
                    throw ExportLimitError("Data-view import inspection admission exhausted");
                budget.memory(limits.retained_bytes);
                NativeTaskControl quiet;
                if (budget.control)
                    quiet.stop_token = budget.control->stop_token;
                const auto layout = inspect_pe_imports(*image, limits, &quiet);
                iat = import_address_table(layout, &quiet);
            }
        }
        for (const auto& s : p.symbols) {
            budget.step(); need(symbols.emplace(s.id, &s).second, "duplicate symbol identity");
            if (s.rva) symbol_ranges.add(s.extent_start().value, std::max(s.extent_size(), std::uint64_t{1}), s.id);
        }
        for (const auto& c : p.contributions) {
            budget.step(); need(contributions.emplace(c.id, &c).second, "duplicate contribution identity"); allocation_ranges.add(c.rva.value, c.size, c.id);
        }
        for (const auto& m : p.modules) { budget.step(); need(modules.emplace(m.id, &m).second, "duplicate module identity"); }
        for (const auto& s : p.sections) { budget.step(); need(sections.emplace(s.id, &s).second, "duplicate section identity"); }
        for (const auto& r : p.references) {
            budget.step(); need(references.emplace(r.id, &r).second, "duplicate reference identity");
            source_ranges.add(r.source.value, 4, r.id); targets[r.target_id].push_back(r.id);
            if (auto at = destination(r)) destinations.emplace(*at, r.id);
            if (r.observed_target) observations.emplace(r.observed_target->value, r.id);
            if (image && (image->file_offset(r.source, 4) || (compiler && image->file_offset(r.source, 1)))) {
                const auto value = current_word(r, *image, budget.control);
                if (value)
                    decoded.emplace(decode(r, *image, *value), r.id);
                else
                    unknown_fields.push_back(r.id);
            }
        }
        for (const auto& f : p.fold_groups) { budget.step(); folds.add(f.start.value, f.size, f.id); }
        std::set<std::string_view> evidence_ids, alias_ids;
        for (const auto& doc : p.extra_tables) for (const auto& row : doc.rows) {
            budget.step(); for (const auto& cell : row) need(cell.size() <= 4096, "metadata cell bound");
            if (doc.path == "sources.csv") { need(row.size() == 4 && sources.emplace(row[0], &row).second, "invalid/duplicate Source row"); }
            if (doc.path.starts_with("aliases/")) {
                need(row.size() == 5 && alias_ids.insert(row[0]).second, "invalid/duplicate Alias row"); aliases[row[1]].push_back(&row);
            }
            if (doc.path.starts_with("evidence/")) {
                need(row.size() == 6 && evidence_ids.insert(row[0]).second, "Invalid or duplicate verification record"); evidence[row[2]].push_back(&row);
                if (row[1].starts_with("ordinary-data-view-v")) {
                    need(row[1] == family, "unknown reserved ordinary-data-view version"); claims.push_back(&row);
                }
                if (row[1].starts_with("function-owned-switch-storage-v") || row[1].starts_with("function-owned-comparison-storage-v")) {
                    const auto detail = parse(row[5], budget.control);
                    need(detail.is_object() && detail.contains("owner_rva") && detail.contains("storage_end"), "Malformed verification record for competing storage");
                    auto start = number(detail["owner_rva"]), end = number(detail["storage_end"]);
                    need(end >= start && end <= address_end, "invalid competing storage range"); storage_ranges.add(start, end - start, row[0]);
                }
            }
        }
        symbol_ranges.finish(); allocation_ranges.finish(); source_ranges.finish(); folds.finish(); storage_ranges.finish();
    }
    std::optional<TargetValue> anchor(const ProjectReference& r) const
    {
        if (r.target_id.starts_with("anchor:")) {
            auto it = contributions.find(std::string_view(r.target_id).substr(7));
            if (it != contributions.end())
                return TargetValue{it->second->rva};
        } else if (auto it = symbols.find(r.target_id); it != symbols.end()) {
            if (it->second->absolute_value)
                return TargetValue{*it->second->absolute_value, true};
            if (it->second->rva)
                return TargetValue{*it->second->rva};
        }
        return {};
    }
    std::optional<std::uint64_t> destination(const ProjectReference& r) const {
        const auto at = anchor(r);
        if (!at || at->absolute || r.addend < -std::int64_t(at->value) ||
            r.addend > std::int64_t(UINT32_MAX) - at->value)
            return {};
        return std::uint64_t(std::int64_t(at->value) + r.addend);
    }
    static std::uint32_t word(std::span<const std::byte> bytes)
    {
        std::uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i)
            value |= std::to_integer<std::uint32_t>(bytes[i]) << (8 * i);
        return value;
    }
    std::optional<std::uint32_t> expected(const ProjectReference& r, const PeImage& image) const
    {
        const auto at = anchor(r);
        if (!at || (r.kind != RelocationKind::Dir32 && r.kind != RelocationKind::Rel32) || r.addend < INT32_MIN ||
            r.addend > INT32_MAX || r.addend < -std::int64_t(at->value) ||
            r.addend > std::int64_t(UINT32_MAX) - at->value)
            return {};
        if (at->absolute && (r.kind != RelocationKind::Dir32 || r.observed_target))
            return {};
        if (!at->absolute && r.observed_absolute_value)
            return {};
        const auto dest = static_cast<std::uint32_t>(std::int64_t(at->value) + r.addend);
        if (r.kind == RelocationKind::Rel32)
            return dest - (r.source.value + 4u);
        if (!at->absolute && image.image_base() > UINT32_MAX - dest)
            return {};
        return dest + (at->absolute ? 0u : image.image_base());
    }
    std::optional<std::uint32_t> current_word(const ProjectReference& r, const PeImage& image,
                                              const NativeTaskControl* control) const
    {
        if (!compiler)
            return word(image.read(r.source, 4));
        NativeTaskControl silent;
        if (control)
            silent.stop_token = control->stop_token;
        const auto span =
            inspect_post_link_range(image, *compiler, PostLinkLocation::Rva, r.source.value, 4, {}, &silent);
        for (const auto& part : span.intersections)
            if (!part.preimage_known)
                return {};
        return word(read_pre_link(image, *compiler, PostLinkLocation::Rva, r.source.value, 4, {}, &silent).bytes);
    }
    std::uint64_t decode(const ProjectReference& r, const PeImage& image, std::uint32_t value) const
    {
        if (!compiler) {
            // Preserve raw-mode proof interpretation until independent replay is extended.
            const auto actual = r.kind == RelocationKind::Dir32
                ? std::int64_t(value) - image.image_base()
                : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(value);
            return actual >= 0 && actual < std::int64_t(address_end) ? std::uint64_t(actual) : address_end;
        }
        const auto at = anchor(r);
        if (r.state == ReferenceState::Accepted && at && at->absolute && expected(r, image) == value)
            return address_end;
        return r.kind == RelocationKind::Dir32 ? value - image.image_base() : r.source.value + 4u + value;
    }
    void provenance(std::string_view source, std::string_view record, OwnedIds& selected, SwitchProofBudget& budget) const {
        need(!source.empty(), "missing provenance Source"); auto it = sources.find(source); need(it != sources.end(), "missing supporting Source");
        const auto records = unsigned_text((*it->second)[3]); const auto n = unsigned_text(record);
        need(n && n <= records, "provenance record outside Source");
        need((*it->second)[2].size() == 64 && std::ranges::all_of((*it->second)[2], [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }), "invalid Source hash");
        select_id(selected, source, budget);
    }
    void provenance(std::string_view value, OwnedIds& selected, SwitchProofBudget& budget) const {
        if (value.empty()) return;
        auto split = value.rfind(':'); need(split != value.npos, "invalid project provenance");
        provenance(value.substr(0, split), value.substr(split + 1), selected, budget);
    }
};
struct Claim {
    Json json;
    const ProjectSymbol* owner = nullptr;
    const Contribution* allocation = nullptr;
    std::vector<OrdinaryDataView> views;
    OwnedIds symbols, references, contributions;
};
template<class P> void image_identity(const P& p, const PeImage& image) {
    need(image.sha256() == p.image.sha256 && image.image_base() == p.image.image_base && image.image_size() == p.image.image_size,
        "original image identity differs");
}
template<class P> void feature(const P& p, bool required) {
    auto it = p.required_features.find("ordinary-data-view");
    if (it != p.required_features.end()) need(it->second == 1 && p.schema_version == 3, "unsupported ordinary-data-view required feature/schema");
    if (required) need(it != p.required_features.end(), "ordinary-data-view required feature missing");
}
template<class P> Claim claim(const Index<P>& idx, std::string_view owner_id, std::string_view evidence_id, std::string_view value, SwitchProofBudget& budget) {
    Claim c; c.json = parse(value, budget.control); auto& j = c.json;
    keys(j, {"contract", "version", "image_sha256", "owner", "views", "provenance", "dependency_digest"});
    keys(j["provenance"], {"source", "record"});
    OwnedIds reviewed_sources;
    idx.provenance(text(j["provenance"]["source"]), text(j["provenance"]["record"]), reviewed_sources, budget);
    need(j["contract"] == std::string(family) && j["version"].is_number_integer() && j["version"] == 1 && j["image_sha256"] == idx.p.image.sha256,
        "unsupported contract/version/image");
    need(j["dependency_digest"].is_string(), "dependency digest must be text");
    const auto& stored_digest = j["dependency_digest"].template get_ref<const std::string&>();
    need(stored_digest.size() <= 4096, "dependency field bound");
    auto& o = j["owner"]; keys(o, {"symbol", "contribution", "rva", "logical_size"});
    need(text(o["symbol"]) == owner_id, "Evidence entity differs from owner");
    const auto& owner = get(idx.symbols, owner_id); c.owner = &owner;
    need(!owner.lead, "Data view owners cannot have a symbol lead");
    need(owner.kind == SymbolKind::Data && owner.rva && owner.size && *owner.size, "owner must be defined Data with known positive logical size");
    const auto& a = get(idx.contributions, owner.contribution_id); c.allocation = &a;
    const auto& section = get(idx.sections, a.section_id); (void)get(idx.modules, a.module_id);
    need(a.kind != SectionKind::Code && text(o["contribution"]) == a.id && number(o["rva"]) == owner.rva->value
        && number(o["logical_size"]) == *owner.size, "owner contribution/geometry differs");
    const auto start = owner.rva->value; const auto end = range_end(start, *owner.size);
    need(start >= a.rva.value && end <= range_end(a.rva.value, a.size) && a.rva.value >= section.start.value
        && range_end(a.rva.value, a.size) <= section.end && section.end <= address_end && end <= idx.p.image.image_size,
        "owner logical extent outside allocation/section/image");
    o["rva"] = std::to_string(start); o["logical_size"] = std::to_string(*owner.size);
    need(j["views"].is_array() && !j["views"].empty() && j["views"].size() <= 64, "view count bound");
    select_id(c.symbols, owner.id, budget); select_id(c.contributions, a.id, budget);
    for (auto& v : j["views"]) {
        budget.step(); keys(v, {"symbol", "byte_offset", "extent"}); auto id = text(v["symbol"]);
        need(id != owner.id && select_id(c.symbols, id, budget), "self/duplicate view identity"); const auto& s = get(idx.symbols, id);
        const auto offset = number(v["byte_offset"]); need(offset < *owner.size, "view offset outside logical owner (padding/one-past/bias)");
        need(!s.lead, "Data view members cannot have a symbol lead");
        need(s.kind == SymbolKind::Data && s.rva && s.contribution_id == a.id && s.rva->value == start + offset,
            "view original identity/contribution/offset differs");
        std::optional<std::uint64_t> extent;
        if (!v["extent"].is_null()) { extent = number(v["extent"]); need(*extent && *extent <= *owner.size - offset, "view extent outside logical owner"); }
        need(s.size == extent, "view extent must equal the size recorded in the mapping");
        v["byte_offset"] = std::to_string(offset); if (extent) v["extent"] = std::to_string(*extent);
        need(evidence_id.size() <= 4096 && a.module_id.size() <= 4096, "selected identity exceeds field bound");
        budget.memory(2 * (sizeof(OrdinaryDataView) + evidence_id.size() + owner.id.size() + s.id.size() +
            a.id.size() + a.module_id.size() + stored_digest.size() + 64));
        c.views.push_back({std::string(evidence_id), owner.id, s.id, a.id, a.module_id, *owner.rva, *s.rva, *owner.size, offset, extent,
            stored_digest});
    }
    std::sort(j["views"].begin(), j["views"].end(), [](const auto& a, const auto& b) { return a.at("symbol").template get<std::string>() < b.at("symbol").template get<std::string>(); });
    std::ranges::sort(c.views, {}, &OrdinaryDataView::view_id);
    idx.symbol_ranges.intersect(start, end, budget, [&](auto id) { need(c.symbols.contains(std::string(id)), "unclassified overlapping/interior symbol"); });
    idx.allocation_ranges.intersect(start, end, budget, [&](auto id) { need(id == a.id, "competing physical allocation owner"); });
    idx.folds.intersect(start, end, budget, [&](auto) { need(false, "fold ownership overlaps data owner"); });
    idx.storage_ranges.intersect(start, end, budget, [&](auto) { need(false, "competing function storage ownership overlaps data owner"); });
    const auto add_range = [&](const auto& map, OwnedIds& result) {
        for (auto it = map.lower_bound(start); it != map.end() && it->first < end; ++it) { budget.step(); select_id(result, it->second, budget); }
    };
    for (const auto& id : c.symbols) if (auto it = idx.targets.find(id); it != idx.targets.end())
        for (auto r : it->second) { budget.step(); select_id(c.references, r, budget); }
    add_range(idx.destinations, c.references); add_range(idx.observations, c.references);
    idx.source_ranges.intersect(start, end, budget, [&](auto id) { select_id(c.references, id, budget); });
    need(idx.unknown_fields.empty(), "compiler incoming-reference closure includes unknown initialized fields");
    OwnedIds decoded; add_range(idx.decoded, decoded);
    for (const auto& id : decoded)
        need(c.references.contains(id), "The incoming destination has no matching relocation or observation in the mapping");
    for (const auto& id : c.references) {
        budget.step(); const auto& r = get(idx.references, id); const auto& source = get(idx.contributions, r.contribution_id);
        need(r.source.value >= source.rva.value && range_end(r.source.value, 4) <= range_end(source.rva.value, source.size), "reference field outside source allocation");
        select_id(c.contributions, source.id, budget);
        if (auto s = idx.symbols.find(r.target_id); s != idx.symbols.end()) {
            select_id(c.symbols, s->second->id, budget); if (!s->second->contribution_id.empty()) select_id(c.contributions, s->second->contribution_id, budget);
            const auto view = std::ranges::find(c.views, r.target_id, &OrdinaryDataView::view_id);
            if (view != c.views.end() && source.module_id != a.module_id)
                need(s->second->binding == SymbolBinding::External && owner.binding == SymbolBinding::External, "foreign local view/owner dependency");
        } else if (r.target_id.starts_with("anchor:")) select_id(c.contributions, std::string_view(r.target_id).substr(7), budget);
    }
    return c;
}
template<class P> void semantic(const Index<P>& idx, const Claim& c, const PeImage& image, SwitchProofBudget& budget) {
    const auto start = c.owner->rva->value; const auto end = std::uint64_t(start) + *c.owner->size;
    need(std::ranges::any_of(image.sections(), [&](const auto& s) {
        const auto raw_end = std::uint64_t(s.rva) + s.raw_size;
        const auto virtual_end = std::uint64_t(s.rva) + std::max(s.virtual_size, s.raw_size);
        if ((s.characteristics & 0x20000000u) || start < s.rva || end > virtual_end) return false;
        return c.allocation->kind == SectionKind::Bss ? start >= raw_end : end <= raw_end;
    }), "initialized/BSS original backing differs");
    if (auto iat = idx.iat)
        need(!overlaps(iat->start.value, iat->end - iat->start.value, start, end), "IAT overlaps data owner");
    for (const auto& id : c.references) {
        budget.step(); const auto& r = get(idx.references, id); if (r.state != ReferenceState::Accepted) continue;
        const auto& a = get(idx.contributions, r.contribution_id);
        need(a.kind != SectionKind::Bss && (idx.compiler || image.file_offset(r.source, 4).has_value()),
             "accepted reference has no original initialized field");
        if (idx.compiler) {
            NativeTaskControl silent;
            if (budget.control)
                silent.stop_token = budget.control->stop_token;
            const auto audit = audit_post_link_reference(image, *idx.compiler, r, idx.anchor(r), {}, &silent);
            need(audit.observations_match != false, "saved original reference observation differs");
            need(!audit.invalid_intent && audit.intent_matches == true, "compiler reference and current decision differ");
        } else {
            const auto raw = Index<P>::word(image.read(r.source, 4));
            const auto expected = idx.destination(r);
            const auto actual = idx.decode(r, image, raw);
            need(expected && *expected == actual && (!r.observed_target || r.observed_target->value == actual) &&
                     !r.observed_absolute_value,
                 "accepted original/current/observed reference arithmetic differs");
        }
    }
}
template<class P> std::string dependency(const Index<P>& idx, const Claim& c, SwitchProofBudget& budget) {
    Sha256 bytes;
    const auto frame = [&](std::string_view value) {
        need(value.size() <= 4096, "dependency field bound"); budget.memory((value.size() + 24) * 4);
        bytes.update(std::to_string(value.size()) + ":"); bytes.update(value);
    };
    const auto n = [&](auto value) { frame(std::to_string(value)); };
    frame(stored_format::data_view_dependencies); frame(idx.p.image.id); frame(idx.p.image.sha256);
    if (!idx.compiler_basis.empty()) {
        frame("ordinary-data-view-compiler-byte-basis-v1");
        frame(idx.compiler_basis);
    }
    n(idx.p.image.image_base); n(idx.p.image.image_size); auto descriptor = c.json; descriptor["dependency_digest"] = ""; frame(descriptor.dump());
    OwnedIds source_ids, entities;
    for (const auto& id : c.symbols) select_id(entities, id, budget);
    idx.provenance(text(c.json["provenance"]["source"]), text(c.json["provenance"]["record"]), source_ids, budget);
    for (const auto& id : c.references) select_id(entities, id, budget);
    for (const auto& id : c.contributions) select_id(entities, id, budget);
    for (const auto& id : c.symbols) {
        budget.step(); const auto& s = get(idx.symbols, id); frame("symbol"); frame(s.id); frame(s.name); frame(s.display_name); frame(s.contribution_id);
        frame(s.rva ? std::to_string(s.rva->value) : "absent"); n(static_cast<unsigned>(s.binding)); n(static_cast<unsigned>(s.kind));
        frame(s.size ? std::to_string(*s.size) : "absent"); frame(s.type_id); frame(s.catalog_id); frame(s.provenance); idx.provenance(s.provenance, source_ids, budget);
        if (s.absolute_value) { frame("absolute-symbol-v1"); n(*s.absolute_value); }
        if (s.lead) { frame("symbol-lead-v1"); n(s.lead); }
    }
    for (const auto& id : c.references) {
        budget.step(); const auto& r = get(idx.references, id); frame("reference"); frame(r.id); frame(r.contribution_id); n(r.source.value);
        n(static_cast<unsigned>(r.kind)); frame(r.target_id); n(r.addend); frame(r.observed_target ? std::to_string(r.observed_target->value) : "absent");
        n(static_cast<unsigned>(r.state)); frame(r.provenance); idx.provenance(r.provenance, source_ids, budget);
        if (r.observed_absolute_value) { frame("absolute-observation-v1"); n(*r.observed_absolute_value); }
    }
    OwnedIds modules, sections;
    for (const auto& id : c.contributions) {
        budget.step(); const auto& a = get(idx.contributions, id); frame("contribution"); frame(a.id); frame(a.module_id); frame(a.section_id);
        n(a.rva.value); n(a.size); n(static_cast<unsigned>(a.kind)); frame(a.alignment ? std::to_string(*a.alignment) : "absent"); n(a.comdat);
        frame(a.provenance); idx.provenance(a.provenance, source_ids, budget); select_id(modules, a.module_id, budget); select_id(sections, a.section_id, budget);
    }
    for (const auto& id : modules) { const auto& m = get(idx.modules, id); frame("module"); frame(m.id); frame(m.name); frame(m.object_path); frame(m.file); select_id(entities, id, budget); }
    for (const auto& id : sections) { const auto& s = get(idx.sections, id); frame("section"); frame(s.id); frame(s.name); n(s.start.value); n(s.end); select_id(entities, id, budget); }
    std::vector<const Row*> evidence, aliases, sources;
    const auto retain_row = [&](auto& rows, const Row* row) {
        budget.memory(2 * sizeof(const Row*));
        rows.push_back(row);
    };
    for (const auto& id : entities) {
        if (auto it = idx.evidence.find(id); it != idx.evidence.end()) for (const auto* row : it->second) {
            budget.step(); if ((*row)[1].starts_with("ordinary-data-view-v")) continue;
            if ((*row)[1].starts_with("function-owned-switch-storage-v") || (*row)[1].starts_with("function-owned-comparison-storage-v")) continue;
            retain_row(evidence, row); idx.provenance((*row)[3], (*row)[4], source_ids, budget);
        }
        if (auto it = idx.aliases.find(id); it != idx.aliases.end()) for (const auto* row : it->second) {
            budget.step(); retain_row(aliases, row); idx.provenance((*row)[3], (*row)[4], source_ids, budget);
        }
    }
    for (const auto& id : source_ids) retain_row(sources, idx.sources.at(id));
    for (auto* rows : {&evidence, &aliases, &sources}) {
        std::ranges::sort(*rows, {}, [](const Row* row) -> const Row& { return *row; });
        n(rows->size());
        for (const auto* row : *rows) { n(row->size()); for (const auto& cell : *row) frame(cell); }
    }
    return bytes.finish();
}
template<class P> std::vector<Claim> stored(const Index<P>& idx, SwitchProofBudget& budget, std::string_view replacing = {}) {
    std::vector<Claim> claims; OwnedIds owners, views, sources;
    for (const auto* row : idx.claims) {
        budget.owner_steps = 0; need(select_id(owners, (*row)[2], budget), "duplicate owner relation");
        idx.provenance((*row)[3], (*row)[4], sources, budget);
        if ((*row)[2] == replacing) continue;
        auto c = claim(idx, (*row)[2], (*row)[0], (*row)[5], budget);
        need(text(c.json["provenance"]["source"]) == (*row)[3] && text(c.json["provenance"]["record"]) == (*row)[4],
            "The verification record or its source differs from the reviewed entry");
        for (const auto& view : c.views) need(select_id(views, view.view_id, budget), "duplicate view claim");
        claims.push_back(std::move(c));
    }
    for (const auto& id : views) need(!owners.contains(id), "owner/view chain or cycle");
    return claims;
}
} // namespace

std::optional<OrdinaryDataViewLayout> ordinary_data_view_layout(const ProjectReadView& supplied,
    std::string_view symbol_id, const NativeTaskControl* requested)
{
    const auto model=supplied;
    NativeTaskControl task;if(requested)task=*requested;
    const auto* control=requested?&task:nullptr;
    task_checkpoint(control);
    need(model.structurally_validated(), "layout projection requires a validated mapping");
    const auto required = model.required_features().find("ordinary-data-view");
    if (required == model.required_features().end()) return {};
    need(model.schema_version() == 3 && required->second == 1, "unsupported view feature/schema");
    std::size_t work = 0, roots = 0;
    const auto step = [&] {
        task_checkpoint(control);
        need(++work <= 4194304, "stored layout projection work limit exceeded");
    };
    const auto lookup = [&]<class T>(const ProjectRecords<T>& records, std::string_view id) -> const T* {
        if (records.has_id_index()) { step(); return records.find_id(id); }
        for (const auto& record : records) { step(); if (record.id == id) return &record; }
        return nullptr;
    };
    const auto* selected = lookup(model.symbols(),symbol_id);
    need(selected != nullptr, "stored layout symbol ID is missing");
    symbol_id=selected->id; // Pin the selector before observers can replace caller-owned text.
    if (selected->kind != SymbolKind::Data) return {};
    std::optional<OrdinaryDataViewLayout> result;
    try {
        for (const auto& table : model.extra_tables()) {
            step(); if (!table.path.starts_with("evidence/")) continue;
            for (const auto& row : table.rows) {
                step(); if (row.size() != 6 || row[1] != family) continue;
                ++roots;
                task_progress(control,"ordinary-data-view-layout",roots);
                const auto descriptor = parse(row[5],control);
                const auto& owner_record = descriptor.at("owner");
                const auto& views = descriptor.at("views");
                need(views.is_array() && !views.empty() && views.size() <= 64, "stored layout view count bound");
                const auto owner_id = text(owner_record.at("symbol"));
                const bool is_owner = owner_id == symbol_id;
                const Json* chosen = nullptr;
                for (const auto& view : views) {
                    step(); if (text(view.at("symbol")) == symbol_id) { need(!chosen, "duplicate view identity"); chosen = &view; }
                }
                if (!is_owner && !chosen) continue;
                need(!result && !(is_owner && chosen), "stored layout has competing owner/view claims");
                const auto* owner = lookup(model.symbols(),owner_id);
                need(owner && owner->kind == SymbolKind::Data && owner->rva && owner->size && *owner->size,
                    "stored layout owner geometry is missing");
                const auto* allocation = lookup(model.contributions(),owner->contribution_id);
                const auto offset = chosen ? number(chosen->at("byte_offset")) : 0;
                const auto extent = is_owner ? owner->size : chosen->at("extent").is_null()
                    ? std::nullopt : std::optional{number(chosen->at("extent"))};
                const auto end = range_end(owner->rva->value,*owner->size);
                need(row[2] == owner_id && text(owner_record.at("contribution")) == owner->contribution_id
                    && number(owner_record.at("rva")) == owner->rva->value && number(owner_record.at("logical_size")) == *owner->size
                    && allocation && allocation->kind != SectionKind::Code && selected->contribution_id == allocation->id
                    && owner->rva->value >= allocation->rva.value && end <= range_end(allocation->rva.value,allocation->size)
                    && end <= model.image().image_size && selected->rva && offset < *owner->size
                    && std::uint64_t(owner->rva->value) + offset == selected->rva->value && selected->size == extent
                    && (!extent || (*extent && *extent <= *owner->size - offset)), "stored layout disagrees with current geometry");
                result = OrdinaryDataViewLayout{row[0],owner_id,*owner->rva,*owner->size,offset,extent,views.size(),is_owner};
            }
        }
    } catch (const Json::exception&) { throw ValidationError("ordinary-data-view-v1: malformed stored layout descriptor"); }
    task_checkpoint(control);
    return result;
}

std::map<StableId, std::pair<StableId, std::uint64_t>, std::less<>> ordinary_data_view_owners(const ProjectReadView& model,
    const NativeTaskControl* control)
{
    std::map<StableId, std::pair<StableId, std::uint64_t>, std::less<>> owners;
    if (!model.required_features().contains("ordinary-data-view")) return owners;
    try {
        for (const auto& table : model.extra_tables()) {
            if (!table.path.starts_with("evidence/")) continue;
            for (const auto& row : table.rows) {
                if (row.size() != 6 || row[1] != family) continue;
                const auto descriptor = parse(row[5],control);
                for (const auto& view : descriptor.at("views"))
                    owners.insert_or_assign(text(view.at("symbol")), std::pair{text(descriptor.at("owner").at("symbol")), number(view.at("byte_offset"))});
            }
        }
    } catch (const Json::exception&) { throw ValidationError("ordinary-data-view-v1: malformed stored layout descriptor"); }
    return owners;
}

template <class P, class Capture>
std::vector<OrdinaryDataView> ordinary_views(const P& p, const PeImage* image, const NativeTaskControl* control,
                                             std::set<StableId>* dependency_references, Capture capture,
                                             OwnedIds* dependency_symbols = nullptr)
{
    if (dependency_references) need(dependency_references->empty(), "Recording mapping dependencies requires an empty output");
    task_checkpoint(control); feature(p, false);
    bool found = false;
    for (const auto& doc : p.extra_tables) if (doc.path.starts_with("evidence/")) for (const auto& row : doc.rows) {
        task_checkpoint(control);
        if (row.size() > 1 && row[1].starts_with("ordinary-data-view-v")) { need(row.size() == 6 && row[1] == family, "unknown/malformed reserved ordinary-data-view version"); found = true; }
    }
    if (!found) return {};
    feature(p, true); if (image) image_identity(p, *image);
    const auto compiler = image ? capture() : std::shared_ptr<const PostLinkPatchSet>{};
    SwitchProofBudget budget;
    budget.control = control;
    budget.staging_limit = ScopedDataViewAdmission::current();
    Index idx(p, image, budget, compiler.get());
    auto claims = stored(idx, budget);
    std::vector<OrdinaryDataView> result;
    SwitchProofBudget capture_local;
    auto* capture_retained = dependency_references ? &acquire_switch_proof_budget(capture_local, control) : nullptr;
    for (const auto& c : claims) {
        budget.owner_steps = 0; need(text(c.json["dependency_digest"]) == dependency(idx, c, budget), "stale data view dependency digest");
        // The digest matched: under reuse its inputs are those the proof was made on.
        if (image && !reuse_unchanged_storage_proofs()) semantic(idx, c, *image, budget);
        if (dependency_references) {
            for (const auto& id : c.references) {
                budget.step();
                if (!dependency_references->contains(id)) {
                    capture_retained->memory(sizeof(StableId) + id.size() + 128, true);
                    dependency_references->insert(id);
                }
            }
        }
        if (dependency_symbols) {
            for (const auto& id : c.symbols) {
                budget.step();
                select_id(*dependency_symbols, id, budget);
            }
            continue;
        }
        for (const auto& view : c.views)
            budget.memory(2 * (sizeof(OrdinaryDataView) + view.evidence_id.size() + view.owner_id.size() +
                view.view_id.size() + view.contribution_id.size() + view.module_id.size() + view.dependency_digest.size()));
        result.insert(result.end(), c.views.begin(), c.views.end());
    }
    std::ranges::sort(result, [](const auto& a, const auto& b) { return std::tie(a.owner_id, a.view_id) < std::tie(b.owner_id, b.view_id); });
    switch_proof_phase(budget, image ? "ordinary-data-view.image-verified" : "ordinary-data-view.metadata-checked");
    return result;
}

thread_local std::size_t ScopedDataViewAdmission::current_ = 128u * 1024 * 1024;
ScopedDataViewAdmission::ScopedDataViewAdmission(std::size_t limit) noexcept : previous_(current_)
{
    current_ = std::min(current_, limit);
}
ScopedDataViewAdmission::~ScopedDataViewAdmission() { current_ = previous_; }
std::size_t ScopedDataViewAdmission::current() noexcept { return current_; }
struct OrdinaryDataViewProofs {
    const Project* project;
    const PeImage* image;
    std::string sha256, compiler_sha256;
    std::vector<OrdinaryDataView> records;
    std::size_t retained;
};
std::shared_ptr<const OrdinaryDataViewProofs>
capture_ordinary_data_view_proofs(const Project& p, const PeImage& image,
                                  const std::shared_ptr<const PostLinkPatchSet>& bytes, std::size_t working,
                                  const NativeTaskControl* requested)
{
    NativeTaskControl quiet;
    if (requested)
        quiet.stop_token = requested->stop_token;
    task_checkpoint(&quiet);
    image_identity(p, image);
    constexpr std::size_t overhead = 1024, maximum = 512u * 1024 * 1024;
    // A caller's larger allowance does not raise this proof's own ceiling.
    working = std::min(working, maximum);
    if (working < overhead || (bytes && bytes->retained_bytes() > working - overhead))
        throw ExportLimitError("The data view exceeded its verification limit");
    ScopedDataViewAdmission admission(working - overhead);
    ScopedCompilerProofBytes source(p, image, bytes);
    if (const auto* cached = ScopedOrdinaryDataViewProofs::lookup(p, image)) {
        const auto retained = ordinary_data_view_proof_bytes(*cached);
        if (retained > working || (bytes && bytes->retained_bytes() > working - retained))
            throw ExportLimitError("The data view exceeded its verification limit");
        return *cached;
    }
    auto records = ordinary_views(p, &image, &quiet, nullptr, [&] { return bytes; });
    std::size_t retained = overhead + records.capacity() * sizeof(OrdinaryDataView);
    for (const auto& v : records)
        for (const auto* text :
             {&v.evidence_id, &v.owner_id, &v.view_id, &v.contribution_id, &v.module_id, &v.dependency_digest})
            retained += text->capacity() + 1;
    if (retained > working || (bytes && bytes->retained_bytes() > working - retained))
        throw ExportLimitError("The data view exceeded its verification limit");
    task_checkpoint(&quiet);
    return std::make_shared<const OrdinaryDataViewProofs>(OrdinaryDataViewProofs{
        &p, &image, image.sha256(), bytes ? bytes->sha256() : std::string{}, std::move(records), retained});
}
std::span<const OrdinaryDataView>
ordinary_data_view_records(const std::shared_ptr<const OrdinaryDataViewProofs>& proofs, const Project& p,
                           const PeImage& image)
{
    need(proofs && proofs->project == &p && proofs->image == &image && proofs->sha256 == image.sha256(),
         "completed image verification record belongs to another immutable input");
    image_identity(p, image);
    if (const auto* source = ScopedCompilerProofBytes::lookup(p, image))
        need(proofs->compiler_sha256 == (*source ? (*source)->sha256() : std::string{}),
             "completed compiler byte basis differs");
    return proofs->records;
}
std::size_t ordinary_data_view_proof_bytes(const std::shared_ptr<const OrdinaryDataViewProofs>& proofs) noexcept
{
    return proofs ? proofs->retained : 0;
}
thread_local const ScopedOrdinaryDataViewProofs* ScopedOrdinaryDataViewProofs::current_ = nullptr;
ScopedOrdinaryDataViewProofs::ScopedOrdinaryDataViewProofs(const Project& p, const PeImage& image,
                                                           std::shared_ptr<const OrdinaryDataViewProofs> proofs)
    : project_(&p), image_(&image), proofs_(std::move(proofs)), previous_(current_)
{
    (void)ordinary_data_view_records(proofs_, p, image);
    current_ = this;
}
ScopedOrdinaryDataViewProofs::~ScopedOrdinaryDataViewProofs() { current_ = previous_; }
const std::shared_ptr<const OrdinaryDataViewProofs>* ScopedOrdinaryDataViewProofs::lookup(const Project& p,
                                                                                          const PeImage& image)
{
    for (auto* scope = current_; scope; scope = scope->previous_)
        if (scope->project_ == &p && scope->image_ == &image) {
            (void)ordinary_data_view_records(scope->proofs_, p, image);
            return &scope->proofs_;
        }
    return nullptr;
}
void validate_ordinary_data_views(const Project& p, const PeImage* image, const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (image && ScopedOrdinaryDataViewProofs::lookup(p, *image))
        return;
    (void)ordinary_data_views(p, image, control);
}

std::vector<OrdinaryDataView> ordinary_data_views(const Project& p, const PeImage* image,
    const NativeTaskControl* control, std::set<StableId>* references) {
    task_checkpoint(control);
    if (image && !references)
        if (const auto* receipt = ScopedOrdinaryDataViewProofs::lookup(p, *image)) {
            SwitchProofBudget budget;
            budget.control = control;
            budget.staging_limit = ScopedDataViewAdmission::current();
            std::vector<OrdinaryDataView> result;
            for (const auto& view : ordinary_data_view_records(*receipt, p, *image)) {
                budget.memory(2 * (sizeof(OrdinaryDataView) + view.evidence_id.size() + view.owner_id.size() +
                                   view.view_id.size() + view.contribution_id.size() + view.module_id.size() +
                                   view.dependency_digest.size()));
                result.push_back(view);
            }
            return result;
        }
    return ordinary_views(p, image, control, references,
                          [&] { return capture_compiler_proof_bytes(p, *image, control); });
}
std::set<StableId, std::less<>> ordinary_data_view_symbol_dependencies(const Project& p,
    const NativeTaskControl* control)
{
    OwnedIds result;
    (void)ordinary_views(p, nullptr, control, nullptr, [] { return std::shared_ptr<const PostLinkPatchSet>{}; }, &result);
    return result;
}

std::vector<OrdinaryDataView> ordinary_data_views(const ProjectReadView& supplied, const PeImage* image,
    const NativeTaskControl* control, std::set<StableId>* references) {
    const auto model=supplied;
    need(model.structurally_validated(),"data-view verification requires a validated mapping");
    return ordinary_views(ProjectReadFields(model), image, control, references,
                          [&] { return capture_compiler_proof_bytes(model, *image, control); });
}
std::vector<OrdinaryDataView> ordinary_data_views_with_bytes(const ProjectReadView& supplied, const PeImage& image,
                                                             const std::shared_ptr<const PostLinkPatchSet>& bytes,
                                                             const NativeTaskControl* control)
{
    const auto model = supplied;
    const auto compiler = bytes;
    need(model.structurally_validated(), "data-view verification requires a validated mapping");
    return ordinary_views(ProjectReadFields(model), &image, control, nullptr, [&] { return compiler; });
}
std::string prepare_ordinary_data_view_v1(const Project& p, const PeImage& image, std::string_view owner,
                                         std::string_view value, const NativeTaskControl* control) {
    task_checkpoint(control); feature(p, false); image_identity(p, image);
    const auto compiler = capture_compiler_proof_bytes(p, image, control);
    SwitchProofBudget budget;
    budget.control = control;
    budget.staging_limit = ScopedDataViewAdmission::current();
    Index idx(p, &image, budget, compiler.get());
    auto prior = stored(idx, budget, owner);
    auto c = claim(idx, owner, "preview", value, budget); need(text(c.json["dependency_digest"]).empty(), "preview requires empty dependency_digest");
    for (const auto& other : prior) {
        need(text(other.json["dependency_digest"]) == dependency(idx, other, budget), "stale existing data view dependency digest");
        semantic(idx, other, image, budget);
        for (const auto& view : other.views) {
            need(view.view_id != owner, "owner is already a view");
            for (const auto& added : c.views) need(added.view_id != other.owner->id && added.view_id != view.view_id, "owner/view chain or duplicate view claim");
        }
    }
    semantic(idx, c, image, budget); c.json["dependency_digest"] = dependency(idx, c, budget); auto result = c.json.dump();
    auto csv = write_csv({"id", "kind", "entity", "source", "record", "detail"}, {{std::string(36, 'e'), std::string(family), std::string(owner), std::string(36, 's'), "1", result}});
    auto header = csv.find('\n'); need(header != csv.npos && csv.size() - header - 1 <= 4096, "descriptor CSV row limit");
    return result;
}

struct OrdinaryDataViewReproofBefore {
    const Project* project = nullptr;
    const PeImage* image = nullptr;
    std::map<StableId, std::pair<StableId, std::string>> roots;
    std::set<StableId> references;
};
std::shared_ptr<const OrdinaryDataViewReproofBefore> capture_ordinary_data_view_reproof_before(const Project& before,
    const PeImage& image, const NativeTaskControl* control) {
    // These are the existing full predicates, including original-image semantics;
    // a digest-only or partially completed validation never yields a capture.
    std::set<StableId> references;
    const auto verified = ordinary_data_views(before, &image, control, &references);
    SwitchProofBudget local; auto& retained_budget = acquire_switch_proof_budget(local, control);
    retained_budget.memory(256, true);
    auto proof = std::make_shared<OrdinaryDataViewReproofBefore>(); proof->project = &before; proof->image = &image;
    proof->references = std::move(references);
    for (const auto& root : verified) {
        task_checkpoint(control);
        const auto value = std::pair{root.owner_id, root.dependency_digest};
        const auto found = proof->roots.find(root.evidence_id);
        if (found == proof->roots.end()) {
            retained_budget.memory(sizeof(std::pair<StableId, std::string>) + root.evidence_id.size()
                + value.first.size() + value.second.size() + 128, true);
            proof->roots.emplace(root.evidence_id, value);
        } else need(found->second == value, "completed BEFORE root identity/digest differs");
    }
    return proof;
}
SwitchReproofResult reprove_ordinary_data_views(const Project& before, const Project& post, const PeImage& image,
    const OrdinaryDataViewReproofBefore& verified_before, std::span<const SwitchReproofRoot> selected, SwitchProofBudget& budget) {
    task_checkpoint(budget.control);
    struct RestoreLimit {
        SwitchProofBudget& budget;
        std::size_t previous;
        ~RestoreLimit() { budget.staging_limit = previous; }
    };
    RestoreLimit restore{budget, budget.staging_limit};
    budget.staging_limit = std::min(budget.staging_limit, ScopedDataViewAdmission::current());
    need(verified_before.project == &before && verified_before.image == &image, "The input differs from the one verified before the edit");
    const auto rows = [&](const Project& p) {
        std::map<StableId, const std::vector<std::string>*> result;
        for (const auto& doc : p.extra_tables) if (doc.path.starts_with("evidence/")) for (const auto& row : doc.rows) {
            budget.step();
            if (row.size() == 6 && row[1] == family) {
                budget.memory(sizeof(std::pair<StableId, const std::vector<std::string>*>) + row[0].size() + 128);
                need(result.emplace(row[0], &row).second, "Duplicate record ID in the records to recheck");
            }
        }
        return result;
    };
    // BEFORE/POST roster scans are separate startup scopes; aggregate work
    // remains on the invocation ledger, with the existing per-scope ceiling.
    budget.owner_steps = 0;
    const auto old_rows = rows(before);
    budget.owner_steps = 0;
    const auto post_rows = rows(post);
    need(old_rows.size() == post_rows.size(), "The preceding operations changed the set of saved records to recheck");
    for (const auto& [id, row] : old_rows) {
        auto found = post_rows.find(id);
        need(found != post_rows.end() && *found->second == *row, "The preceding operations changed a saved record to recheck");
    }
    OwnedIds chosen, owners;
    for (const auto& root : selected) {
        budget.step();
        need(select_id(chosen, root.evidence_id, budget) && select_id(owners, root.owner_id, budget), "duplicate reproof owner/Evidence selection");
        auto found = old_rows.find(root.evidence_id);
        need(found != old_rows.end() && (*found->second)[2] == root.owner_id, "reproof owner/Evidence selection mismatch");
        auto proposed = parse(root.detail, budget.control), old = parse((*found->second)[5], budget.control);
        need(proposed.is_object() && proposed.contains("dependency_digest") && proposed["dependency_digest"].is_string()
            && proposed["dependency_digest"].get<std::string>().empty(), "reproof requires empty dependency_digest placeholder");
        proposed.erase("dependency_digest"); old.erase("dependency_digest");
        need(proposed == old, "reproof cannot change stored descriptor");
    }
    need(old_rows.size() == verified_before.roots.size(), "completed BEFORE root roster differs");
    for (const auto& [id, row] : old_rows) {
        const auto found = verified_before.roots.find(id);
        need(found != verified_before.roots.end() && found->second.first == (*row)[2]
            && found->second.second == text(parse((*row)[5], budget.control)["dependency_digest"]), "completed BEFORE root differs");
    }
    if (old_rows.empty()) return {};
    feature(post, true); image_identity(post, image);
    const auto compiler = capture_compiler_proof_bytes(post, image, budget.control);
    Index idx(post, &image, budget, compiler.get());
    (void)stored(idx, budget);
    // Rebinding/ownership edits may change closure, not observations or proof-dependency decisions.
    for (const auto& old : before.references) {
        budget.step(); const auto& r = get(idx.references, old.id);
        need(r.source == old.source && r.kind == old.kind && r.observed_target == old.observed_target && r.observed_absolute_value == old.observed_absolute_value
            && r.provenance == old.provenance, "reproof cannot change stored source observations");
        if (verified_before.references.contains(old.id))
            need(r.state == old.state, "reproof cannot change stored dependency reference decision: " + old.id);
    }
    SwitchReproofResult result;
    for (const auto& [id, row] : post_rows) {
        budget.owner_steps = 0;
        auto c = claim(idx, (*row)[2], id, (*row)[5], budget);
        const auto digest = dependency(idx, c, budget);
        if (digest != verified_before.roots.at(id).second) {
            need(chosen.contains(id), "affected existing root was not selected for reproof");
            result.affected_evidence_ids.push_back(id);
        }
        if (!chosen.contains(id)) continue;
        semantic(idx, c, image, budget);
        auto retained = parse((*row)[5], budget.control), canonical = c.json;
        retained.erase("dependency_digest"); canonical.erase("dependency_digest");
        need(retained == canonical, "reproof normalization changed stored descriptor");
        c.json["dependency_digest"] = digest;
        auto ready = c.json.dump(); auto updated = *row; updated[5] = ready;
        auto csv = write_csv({"id", "kind", "entity", "source", "record", "detail"}, {updated});
        auto header = csv.find('\n'); need(header != csv.npos && csv.size() - header - 1 <= 4096, "reproof descriptor CSV row limit");
        budget.memory(sizeof(SwitchReproofRoot) + id.size() + (*row)[2].size() + ready.size(), true);
        result.updates.push_back({(*row)[2], id, std::move(ready)});
    }
    task_checkpoint(budget.control);
    return result;
}
} // namespace diffzilla::detail
