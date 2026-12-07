#include "symbol_leads_preview.hpp"
#include "symbol_lead.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/diff.hpp"

#include <deque>
#include <map>
#include <set>
#include <tuple>

namespace diffzilla::detail {
namespace {
using Json = nlohmann::json;

std::uint32_t word(std::span<const std::byte> bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= std::to_integer<std::uint32_t>(bytes[at + i]) << (8 * i);
    return value;
}

// A relocation-stripped image (IMAGE_FILE_RELOCS_STRIPPED or no directory) records no HIGHLOW fields to require.
bool has_base_relocations(const PeImage& image)
{
    const auto bytes = image.bytes();
    const auto pe = word(bytes, 0x3c);
    const auto stripped = (word(bytes, pe + 22, 2) & 0x0001) != 0;
    return !stripped && image.directory(ImageDirectory::BaseRelocation).size != 0;
}

std::set<std::uint32_t> highlow_fields(const PeImage& image)
{
    const auto directory = image.directory(ImageDirectory::BaseRelocation);
    const auto bytes = image.read(Rva{directory.rva}, directory.size);
    std::set<std::uint32_t> out;
    for (std::size_t at = 0; at < bytes.size();) {
        if (bytes.size() - at < 8) throw ValidationError("Truncated PE base relocation block");
        const auto page = word(bytes, at);
        const auto size = word(bytes, at + 4);
        if (page % 4096 || size < 8 || size % 4 || size > bytes.size() - at)
            throw ValidationError("Invalid PE base relocation block");
        for (std::size_t offset = at + 8; offset < at + size; offset += 2) {
            const auto entry = word(bytes, offset, 2);
            if (entry >> 12 == 4) {
                offset += 2;
                if (offset >= at + size) throw ValidationError("Truncated PE HIGHADJ relocation");
            } else if (entry >> 12 == 3) {
                const auto field = std::uint64_t{page} + (entry & 4095);
                if (field + 4 > image.image_size() || !out.insert(static_cast<std::uint32_t>(field)).second)
                    throw ValidationError("Invalid or repeated PE HIGHLOW relocation");
            }
        }
        at += size;
    }
    return out;
}

struct Range {
    std::uint64_t start, end;
    std::string_view id;
};
class Occupancy {
public:
    explicit Occupancy(const Project& project)
    {
        for (const auto& symbol : project.symbols)
            if (symbol.rva)
                ranges_.push_back({symbol.extent_start().value,
                    std::uint64_t{symbol.rva->value} + std::max<std::uint64_t>(1, std::min(symbol.size.value_or(0), std::uint64_t{1} << 32)),
                    symbol.id});
        for (const auto& claim : project_claims(project)) {
            claim_ids_.push_back(claim.id);
            ranges_.push_back({claim.start.value, claim.end, claim_ids_.back()});
        }
        std::ranges::sort(ranges_, {}, &Range::start);
        for (const auto& range : ranges_) ends_.push_back(std::max(range.end, ends_.empty() ? 0 : ends_.back()));
    }
    const Range* conflict(std::uint64_t start, std::uint64_t end, std::string_view symbol) const
    {
        const auto first = std::ranges::upper_bound(ends_, start) - ends_.begin();
        for (auto i = ranges_.begin() + first; i != ranges_.end() && i->start < end; ++i)
            if (i->id != symbol && start < i->end) return &*i;
        return nullptr;
    }
private:
    std::deque<StableId> claim_ids_;
    std::vector<Range> ranges_;
    std::vector<std::uint64_t> ends_;
};

Json witness(const diff::Object& object, const Module& module, const ProjectSymbol& table, const ProjectSymbol& locator)
{
    const auto definition = diff::find_definition(object, table.name);
    if (!definition || !diff::verified_symbol_prefix(object, *definition, 4)) return nullptr;
    const auto& symbol = object.symbols()[*definition];
    const auto& section = object.sections()[*symbol.section];
    for (const auto& field : section.relocations)
        if (!field.offset && field.raw_type == 6 && field.width == 4 && !field.addend
            && object.symbols()[field.target].name == locator.name)
            return {{"object", module.object_path}, {"sha256", object.sha256()}, {"section", *symbol.section + 1},
                    {"offset", field.offset}, {"kind", "DIR32"}, {"target", locator.name}};
    return nullptr;
}
} // namespace

Json preview_symbol_leads(const Project& project, const PeImage& image, const std::filesystem::path& requested_root)
{
    if (image.sha256() != project.image.sha256 || image.image_base() != project.image.image_base
        || image.image_size() != project.image.image_size)
        throw ValidationError("Symbol lead preview requires the verified original image");

    auto object_root = requested_root;
    if (object_root.empty() && !project.diff_configuration.rebuilt_root().empty())
        object_root = project.root / std::filesystem::u8path(project.diff_configuration.rebuilt_root());
    if (!object_root.empty()) object_root = std::filesystem::absolute(object_root).lexically_normal();
    const bool relocated = has_base_relocations(image);
    const auto fields = relocated ? highlow_fields(image) : std::set<std::uint32_t>{};
    const Occupancy occupied(project);
    std::map<std::uint32_t, std::vector<const ProjectSymbol*>> locators;
    std::map<std::uint32_t, std::vector<const ProjectReference*>> references;
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::string_view, const LogicalSection*> sections;
    std::map<std::string_view, const Module*> modules;
    for (const auto& symbol : project.symbols)
        if (symbol.rva && symbol.name.starts_with("??_R4")) locators[symbol.rva->value].push_back(&symbol);
    for (const auto& reference : project.references) references[reference.source.value].push_back(&reference);
    for (const auto& owner : project.contributions) owners.emplace(owner.id, &owner);
    for (const auto& section : project.sections) sections.emplace(section.id, &section);
    for (const auto& module : project.modules) modules.emplace(module.id, &module);

    std::map<std::string_view, std::vector<std::pair<const ProjectSymbol*, const ProjectSymbol*>>> by_object;
    std::map<StableId, Json> candidates;
    std::size_t installed = 0;
    for (const auto& table : project.symbols) {
        if (!table.name.starts_with("??_7") || !table.rva || table.rva->value < 4) continue;
        const auto start = table.rva->value - 4;
        if (!image.file_offset(Rva{start}, 4)) continue;
        const auto value = word(image.bytes(), *image.file_offset(Rva{start}, 4));
        if (value < image.image_base()) continue;
        const auto locator = locators.find(value - image.image_base());
        if (locator == locators.end()) continue;
        if (table.lead == 4) { ++installed; continue; }
        Json row{{"symbol_id", table.id}, {"name", table.name}, {"linkage_rva", table.rva->value},
                 {"start", start}, {"end", table.size ? Json(table.extent_end()) : Json(nullptr)},
                 {"locator_rva", locator->first}, {"witness", nullptr}, {"blocked", nullptr}, {"operations", Json::array()}};
        auto& saved = candidates.emplace(table.id, std::move(row)).first->second;
        auto& blocked = saved["blocked"];
        if (locator->second.size() != 1) { blocked = "ambiguous-locator"; continue; }
        const auto& target = *locator->second.front();
        saved["locator_id"] = target.id;
        saved["locator_name"] = target.name;
        const auto owner = owners.find(table.contribution_id);
        if (owner != owners.end())
            by_object[owner->second->module_id].emplace_back(&table, &target);
        if (relocated && !fields.contains(start)) { blocked = "missing-image-relocation"; continue; }
        if (!table.size || !*table.size) { blocked = "missing-size"; continue; }
        if (table.lead) { blocked = "different-lead"; continue; }
        if (owner == owners.end() || start < owner->second->rva.value
            || table.extent_end() > std::uint64_t{owner->second->rva.value} + owner->second->size) {
            blocked = "owner-boundary";
            continue;
        }
        const auto& allocation = *owner->second;
        const auto section = sections.find(allocation.section_id);
        if (section == sections.end() || start < section->second->start.value || table.extent_end() > section->second->end) {
            blocked = "section-boundary";
            continue;
        }
        if (table.kind != SymbolKind::Data || (allocation.kind != SectionKind::Data && allocation.kind != SectionKind::ReadOnlyData)) {
            blocked = "unsupported-storage";
            continue;
        }
        auto proposed = table;
        proposed.lead = 4;
        try { validate_symbol_lead_image(proposed, image); }
        catch (const ValidationError&) { blocked = "image-backing"; continue; }
        if (const auto* conflict = occupied.conflict(start, table.rva->value, table.id)) {
            blocked = "overlap";
            saved["conflict"] = {{"id", conflict->id}, {"start", std::max<std::uint64_t>(start, conflict->start)},
                                 {"end", std::min<std::uint64_t>(table.rva->value, conflict->end)}};
            continue;
        }
        const auto found = references.lower_bound(start > 3 ? start - 3 : 0);
        bool compatible = false;
        for (auto at = found; at != references.end() && at->first < table.rva->value; ++at) {
            for (const auto* ref : at->second) {
                if (at->first == start && ref->kind == RelocationKind::Dir32 && ref->state == ReferenceState::Accepted
                    && ref->contribution_id == table.contribution_id && ref->target_id == target.id && !ref->addend
                    && (!ref->observed_target || ref->observed_target->value == locator->first)) {
                    compatible = true;
                } else {
                    blocked = "reference-conflict";
                    saved["reference_id"] = ref->id;
                }
            }
        }
        if (!blocked.is_null()) continue;
        auto& operations = saved["operations"];
        operations.push_back({{"op", "symbol"}, {"id", table.id}, {"lead", 4}});
        if (!compatible)
            operations.push_back({{"op", "relocation"}, {"add", true}, {"address_space", "rva"},
                {"id", "symbol-lead-" + table.id}, {"contribution", table.contribution_id}, {"source", start},
                {"kind", "dir32"}, {"target", target.id}, {"addend", 0}, {"state", "accepted"}, {"observed_target", locator->first}});
    }

    std::size_t witnessed = 0;
    if (!object_root.empty()) for (const auto& [module_id, records] : by_object) {
        const auto module = modules.find(module_id);
        if (module == modules.end() || module->second->object_path.empty()) continue;
        const auto path = object_root / std::filesystem::u8path(module->second->object_path);
        std::error_code error;
        if (!std::filesystem::is_regular_file(path, error)) continue;
        try {
            const auto object = diff::parse_coff(read_binary(path));
            for (const auto& [table, locator] : records) {
                auto& row = candidates.at(table->id);
                row["witness"] = witness(object, *module->second, *table, *locator);
                witnessed += !row["witness"].is_null();
            }
        } catch (const ValidationError&) {
            // An unreadable or incompatible object cannot verify the prefix.
        }
    }

    Json rows = Json::array(), blocked = Json::object();
    for (auto& [id, row] : candidates) {
        (void)id;
        if (!row["blocked"].is_null()) {
            const auto reason = row["blocked"].get<std::string>();
            blocked[reason] = blocked.value(reason, 0) + 1;
        }
        rows.push_back(std::move(row));
    }
    std::ranges::sort(rows.get_ref<Json::array_t&>(), [](const auto& a, const auto& b) {
        return std::tuple{a["witness"].is_null(), a["linkage_rva"], a["symbol_id"]}
             < std::tuple{b["witness"].is_null(), b["linkage_rva"], b["symbol_id"]};
    });
    const auto root_utf8 = object_root.u8string();
    return {{"format", "diffzilla.symbol-leads"}, {"version", 1}, {"base_digest", project.digest},
            {"image_sha256", image.sha256()}, {"objects", std::string(root_utf8.begin(), root_utf8.end())},
            {"candidates", rows.size()}, {"witnessed", witnessed}, {"missing_witness", rows.size() - witnessed},
            {"image_relocations", relocated ? "present" : "stripped"},
            {"image_highlow_fields", fields.size()}, {"already_recorded", installed}, {"blocked", std::move(blocked)}, {"rows", std::move(rows)}};
}

Json verify_symbol_leads_plan(const Project& project, const PeImage& image, const Json& plan)
{
    if (plan.at("format") != "diffzilla.symbol-leads" || plan.at("version") != 1)
        throw ValidationError("Unknown symbol lead plan format");
    if (plan.at("base_digest") != project.digest || plan.at("image_sha256") != image.sha256())
        throw ValidationError("Symbol lead plan is stale");
    const auto& selected = plan.at("selected");
    if (!selected.is_array() || selected.empty()) throw ValidationError("Select at least one reviewed symbol lead row");
    const auto current = preview_symbol_leads(project, image, std::filesystem::u8path(plan.at("objects").get<std::string>()));
    std::map<std::string, const Json*> rows;
    for (const auto& row : current.at("rows")) rows.emplace(row.at("symbol_id").get<std::string>(), &row);
    Json operations = Json::array();
    std::set<std::string> ids;
    for (const auto& row : selected) {
        const auto id = row.at("symbol_id").get<std::string>();
        const auto found = rows.find(id);
        if (!ids.insert(id).second || found == rows.end() || row != *found->second || !row.at("blocked").is_null())
            throw ValidationError("Symbol lead proposal is blocked, repeated or stale: " + id);
        for (const auto& op : row.at("operations")) operations.push_back(op);
    }
    return operations;
}
} // namespace diffzilla::detail
