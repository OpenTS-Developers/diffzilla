#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include <algorithm>
#include <set>

namespace diffzilla
{
bool is_grouped_section_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("grouped-section-v");
}
std::string_view grouped_section_base(std::string_view name) noexcept
{
    return name.substr(0, name.find('$'));
}
namespace
{
using Json = nlohmann::json;
[[noreturn]] void fail(std::string_view id, std::string_view problem)
{
    throw ValidationError("grouped section " + std::string(id) + ": " + std::string(problem));
}
void need(bool yes, std::string_view id, std::string_view problem)
{
    if (!yes)
        fail(id, problem);
}
std::string detail_name(std::string_view text, std::string_view id)
{
    need(text.size() <= 4096, id, "detail exceeds 4096 bytes");
    std::set<std::string> keys;
    const auto value = Json::parse(
        text,
        [&](int depth, Json::parse_event_t event, Json& parsed) {
            if (event == Json::parse_event_t::object_start)
                need(depth == 0, id, "nested detail is unsupported");
            if (event == Json::parse_event_t::array_start)
                fail(id, "arrays in detail are unsupported");
            if (event == Json::parse_event_t::key)
                need(keys.insert(parsed.get<std::string>()).second, id, "duplicate detail key");
            return true;
        },
        false);
    need(value.is_object() && value.size() == 2 && value.contains("version") && value.contains("name"), id,
         "detail has missing or unknown fields");
    need(value["version"].is_number_integer() && value["version"] == 1, id, "unsupported detail version");
    need(value["name"].is_string(), id, "name must be a string");
    return value["name"].get<std::string>();
}
template <class P>
GroupedSectionNames parse(const P& p, GroupedSectionLimits requested, const NativeTaskControl* control)
{
    GroupedSectionNames out;
    const GroupedSectionLimits defaults;
    const GroupedSectionLimits limits{std::min(requested.names, defaults.names),
                                      std::min(requested.visited_records, defaults.visited_records)};
    const auto visit = [&] {
        detail::task_checkpoint(control);
        if (out.visited_records >= limits.visited_records)
            throw ExportLimitError("Grouped section visit budget exceeded");
        ++out.visited_records;
    };
    const auto feature = p.required_features.find("grouped-section-names");
    const bool enabled = p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "unsupported grouped-section-names feature");
    if (!enabled)
        for (const auto& table : p.extra_tables) {
            visit();
            if (table.path.starts_with("evidence/"))
                for (const auto& row : table.rows) {
                    visit();
                    need(row.size() < 2 || !is_grouped_section_evidence_kind(row[1]), row.empty() ? p.id : row[0],
                         "requires schema 3 and grouped-section-names = 1");
                }
        }
    if (!enabled)
        return out;
    std::map<std::string_view, std::string_view> section_names;
    for (const auto& section : p.sections) {
        visit();
        section_names.emplace(section.id, section.name);
    }
    std::map<std::string_view, std::string_view> owners;
    for (const auto& contribution : p.contributions) {
        visit();
        owners.emplace(contribution.id, contribution.section_id);
    }
    std::set<std::string_view> ids;
    for (const auto& table : p.extra_tables) {
        visit();
        if (!table.path.starts_with("evidence/"))
            continue;
        for (const auto& row : table.rows) {
            visit();
            if (row.size() < 2 || !is_grouped_section_evidence_kind(row[1]))
                continue;
            need(row.size() == 6 && table.header == metadata_schema(MetadataKind::Evidence).header, row[0],
                 "Invalid verification record in the mapping");
            need(row[1] == "grouped-section-v1", row[0], "The grouped-section record version is unsupported");
            need(!row[0].empty() && ids.insert(row[0]).second, row[0], "empty or duplicate stable ID");
            need(!row[3].empty() && !row[4].empty(), row[0], "record needs provenance");
            const auto owner = owners.find(row[2]);
            need(owner != owners.end(), row[0], "entity must be an existing contribution");
            need(out.names.size() < limits.names, row[0], "name limit exceeded");
            auto name = detail_name(row[5], row[0]);
            // COFF names are bytes; keep them printable, unambiguous and short
            // enough for the string table. A leading '/' denotes a long-name slot.
            need(!name.empty() && name.size() <= 64 && name.front() != '/' &&
                     std::ranges::all_of(name, [](unsigned char c) { return c > 32 && c < 127; }),
                 row[0], "name must be 1-64 printable ASCII characters without spaces or a leading '/'");
            const auto dollar = name.find('$');
            need(dollar != name.npos && dollar > 0 && dollar + 1 < name.size(), row[0],
                 "name needs a nonempty base and '$' suffix");
            const auto logical = section_names.at(owner->second);
            need(grouped_section_base(name) == grouped_section_base(logical), row[0],
                 "grouped base differs from the logical section's base");
            need(name != logical, row[0], "grouped name repeats the logical section name");
            const auto [at, added] =
                out.names.emplace(row[2], GroupedSectionName{row[0], row[2], std::move(name)});
            need(added, row[0], "contribution already has a grouped section name");
        }
    }
    return out;
}
} // namespace
GroupedSectionNames grouped_section_names(const Project& p, GroupedSectionLimits limits,
                                          const NativeTaskControl* control)
{
    return parse(p, limits, control);
}
GroupedSectionNames grouped_section_names(const ProjectReadView& p, GroupedSectionLimits limits,
                                          const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Reading grouped sections requires a structurally validated mapping");
    return parse(detail::ProjectReadFields(p), limits, control);
}
} // namespace diffzilla
