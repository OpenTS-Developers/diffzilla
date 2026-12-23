#pragma once
#include "diffzilla/diff_link_map.hpp"
#include "json.hpp"
#include <algorithm>
#include <sstream>
namespace diffzilla::diff
{
inline std::string link_map_bytes_hex(std::string_view value)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size() * 2);
    for (unsigned char c : value) {
        out += hex[c >> 4];
        out += hex[c & 15];
    }
    return out;
}
inline std::string link_map_visible(std::string_view value)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : value) {
        if (c < 32 || c >= 127) {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else
            out += static_cast<char>(c);
    }
    return out;
}
// Empty when the map gives every symbol's linkage name.
inline std::string link_map_readable_names_text(const LinkMap& map)
{
    const auto count = map.readable_names();
    if (!count)
        return {};
    return std::to_string(count) + " of the map's " + std::to_string(map.symbols().size()) +
           (count == 1 ? " symbols has" : " symbols have") +
           " a readable C++ name, which matches no object. Add option mangledname to the WLINK directives and link again.";
}
inline void validate_link_map_output(const LinkMapEvidence& evidence, std::size_t row_limit)
{
    if (row_limit > 8192 || evidence.groups.size() != evidence.map.groups().size() ||
        evidence.symbols.size() != evidence.map.symbols().size())
        throw ValidationError("Link MAP report geometry or row limit is invalid");
}
inline nlohmann::json link_map_json(const LinkMapEvidence& evidence, std::size_t row_limit)
{
    using Json = nlohmann::json;
    validate_link_map_output(evidence, row_limit);
    const auto& map = evidence.map;
    const bool wlink = map.format() == LinkMapFormat::Wlink;
    Json groups = Json::array(), symbols = Json::array(), diagnostics = Json::array(), entry_jumps = Json::array();
    for (const auto& jump : evidence.entry_jumps)
        entry_jumps.push_back({{"source_rva", jump.source_rva}, {"target_rva", jump.target_rva}, {"size", jump.size}});
    for (std::size_t n = 0; n < std::min(row_limit, evidence.groups.size()); ++n) {
        const auto& g = map.groups()[n];
        const auto& p = evidence.groups[n];
        groups.push_back({{"index", n},
                          {"line", g.line},
                          {"segment", g.address.segment},
                          {"offset", g.address.offset},
                          {"size", g.size},
                          {"name", g.name},
                          {"name_bytes_hex", link_map_bytes_hex(g.name)},
                          {"class", g.classification},
                          {"rva", p.rva ? Json(*p.rva) : Json(nullptr)},
                          {"initialized_bytes", p.initialized_bytes},
                          {"reserved_bytes", p.reserved_bytes},
                          {"unmapped_bytes", p.unmapped_bytes}});
    }
    for (std::size_t n = 0; n < std::min(row_limit, evidence.symbols.size()); ++n) {
        const auto& s = map.symbols()[n];
        const auto& p = evidence.symbols[n];
        symbols.push_back({{"index", n},
                           {"line", s.line},
                           {"segment", s.address.segment},
                           {"offset", s.address.offset},
                           {"value", s.value},
                           {"name", s.name},
                           {"name_bytes_hex", link_map_bytes_hex(s.name)},
                           {"object", s.object},
                           {"object_bytes_hex", link_map_bytes_hex(s.object)},
                           {"function_flag", wlink ? Json(nullptr) : Json(s.function)},
                           {"indirect_flag", wlink ? Json(nullptr) : Json(s.indirect)},
                           {"static", s.local},
                           {"rva", p.rva ? Json(*p.rva) : Json(nullptr)},
                           {"file_offset", p.file_offset ? Json(*p.file_offset) : Json(nullptr)},
                           {"storage", link_map_storage_name(p.storage)},
                           {"extent", nullptr},
                           {"extent_source", "unknown-without-linked-object"}});
    }
    for (std::size_t n = 0; n < std::min(row_limit, map.diagnostics().size()); ++n) {
        const auto& d = map.diagnostics()[n];
        diagnostics.push_back({{"line", d.line}, {"text", d.text}, {"bytes_hex", link_map_bytes_hex(d.text)}});
    }
    // Every line whose address does not add up, whatever the row limit: each needs action.
    Json inconsistent = Json::array();
    for (const auto& d : evidence.inconsistent_lines)
        inconsistent.push_back({{"line", d.line}, {"text", d.text}});
    const auto entry = map.entry_point();
    Json variant(nullptr);
    if (evidence.variant) {
        Json rules = Json::array();
        for (std::size_t n = 0; n < diff_mask_rule_count; ++n)
            if (evidence.variant->rules().enabled[n])
                rules.push_back(diff_mask_rule_name(static_cast<DiffMaskRule>(n)));
        variant = {{"image_sha256", evidence.variant->image_sha256()},
                   {"timestamp", evidence.variant->timestamp()},
                   {"rules", std::move(rules)},
                   {"excluded_bytes", evidence.variant->excluded_bytes()},
                   {"contract", "variant-equal-outside-pe-rule-masks-v1"}};
    }
    Json document{{"schema", "diffzilla.link-map-evidence"},
            {"schema_version", 1},
            {"sha256", map.sha256()},
            {"image_sha256", evidence.image_sha256},
            {"module", map.module()},
            {"timestamp", map.timestamp() ? Json(*map.timestamp()) : Json(nullptr)},
            {"preferred_base", map.preferred_base() ? Json(*map.preferred_base()) : Json(nullptr)},
            {"entry", entry ? Json{{"segment", entry->segment}, {"offset", entry->offset}} : Json(nullptr)},
            {"entry_checked", evidence.entry_checked},
            {"entry_rva", evidence.entry_rva ? Json(*evidence.entry_rva) : Json(nullptr)},
            {"entry_jumps", std::move(entry_jumps)},
            {"entry_contract", "direct-or-bounded-relative-jumps-v1"},
            {"binding_contract", wlink ? "wlink-10-pe32-link-time-sections-entry-v1"
                                       : "ms-link-pe32-timestamp-base-segment-arithmetic-v1"},
            {"variant", std::move(variant)},
            {"build_set_verified", false},
            {"record_identity", "map-sha256-and-physical-line-v1"},
            {"summary",
             {{"groups", map.groups().size()},
              {"located_groups", evidence.located_groups},
              {"unlocated_groups", map.groups().size() - evidence.located_groups},
              {"initialized_group_bytes", evidence.initialized_group_bytes},
              {"reserved_group_bytes", evidence.reserved_group_bytes},
              {"unlocated_group_bytes", evidence.unlocated_group_bytes},
              {"symbol_points", map.symbols().size()},
              {"initialized_symbols", evidence.initialized_symbols},
              {"reserved_symbols", evidence.reserved_symbols},
              {"boundary_symbols", evidence.boundary_symbols},
              {"absolute_symbols", evidence.absolute_symbols},
              {"unmapped_symbols", evidence.unmapped_symbols},
              {"unlocated_symbols", evidence.unlocated_symbols},
              {"confirmed_symbol_extents", 0},
              {"matching_byte_credit", 0},
              {"unknown_lines", map.unknown_lines()}}},
            {"groups", {{"rows_complete", groups.size() == map.groups().size()}, {"rows", std::move(groups)}}},
            {"symbols", {{"rows_complete", symbols.size() == map.symbols().size()}, {"rows", std::move(symbols)}}},
            {"inconsistent_lines", std::move(inconsistent)},
            {"diagnostics",
             {{"rows_complete", diagnostics.size() == map.unknown_lines()}, {"rows", std::move(diagnostics)}}}};
    if (wlink) {
        document["format"] = "wlink";
        document["readable_names"] = map.readable_names();
    }
    return document;
}
inline std::string link_map_text(const LinkMapEvidence& evidence, std::size_t row_limit)
{
    validate_link_map_output(evidence, row_limit);
    std::ostringstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << "MAP " << evidence.map.sha256()
        << (evidence.map.format() == LinkMapFormat::Wlink ? ": WLINK format; link time/sections/entry checked"
                                                           : ": timestamp/base/segment arithmetic checked")
        << "; external build set unverified\n";
    if (const auto warning = link_map_readable_names_text(evidence.map); !warning.empty())
        out << "Warning: " << warning << '\n';
    if (evidence.variant)
        out << "MAP written by variant link " << evidence.variant->image_sha256()
            << ": equal to the rebuilt executable outside " << evidence.variant->excluded_bytes()
            << " B of PE rule masks\n";
    out
        << "MAP groups: " << evidence.located_groups << " located / " << evidence.map.groups().size()
        << "; unique initialized " << evidence.initialized_group_bytes << " B; reserved "
        << evidence.reserved_group_bytes << " B; unlocated declared " << evidence.unlocated_group_bytes << " B\n"
        << "MAP symbol points: " << evidence.map.symbols().size()
        << "; symbol extents unknown; no matching-byte credit\n";
    for (const auto& d : evidence.inconsistent_lines)
        out << "Warning: MAP line " << d.line << ": " << link_map_visible(d.text) << '\n';
    for (std::size_t n = 0; n < std::min(row_limit, evidence.symbols.size()); ++n) {
        const auto& s = evidence.map.symbols()[n];
        const auto& p = evidence.symbols[n];
        out << "  MAP line " << s.line << ": " << link_map_visible(s.name) << "; " << link_map_storage_name(p.storage)
            << "; " << link_map_visible(s.object) << '\n';
    }
    out << "MAP entry: " << (evidence.entry_checked ? "checked" : "unlocated") << "; relative jumps "
        << evidence.entry_jumps.size() << '\n';
    if (evidence.map.unknown_lines())
        out << "MAP unknown lines: " << evidence.map.unknown_lines() << " (no facts inferred)\n";
    if (row_limit < evidence.symbols.size())
        out << "MAP symbol rows are limited; complete point/coverage counts retained.\n";
    return out.str();
}
} // namespace diffzilla::diff
