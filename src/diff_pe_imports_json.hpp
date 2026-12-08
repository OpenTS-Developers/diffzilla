#pragma once
#include "diffzilla/diff_pe_imports.hpp"
#include "json.hpp"
#include <charconv>
namespace diffzilla::diff
{
namespace import_output_detail
{
using Json = nlohmann::json;
inline bool is_text(const Json& value, std::string_view expected)
{
    // json's scalar string comparison is noexcept but constructs an allocating
    // temporary. Read the held string so allocation refusal cannot terminate.
    return value.is_string() && value.get_ref<const Json::string_t&>() == expected;
}
template <class T> Json optional(const std::optional<T>& value) { return value ? Json(*value) : Json(nullptr); }
inline std::string word(const Json& value)
{
    if (value.is_null())
        return "unavailable";
    char buffer[18]{'0', 'x'};
    const auto result = std::to_chars(buffer + 2, buffer + sizeof(buffer), value.get<std::uint64_t>(), 16);
    return std::string(buffer, result.ptr);
}
inline Json directory(DataDirectory value) { return {{"rva", value.rva}, {"bytes", value.size}}; }
inline std::string hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto value : bytes) {
        const auto c = static_cast<unsigned char>(value);
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}
struct Budget {
    std::size_t limit, rows = 0, bytes = 65536;
    static constexpr std::size_t byte_limit = 4 * 1024 * 1024;
    bool stopped = false;
    bool take(std::size_t name_bytes = 0)
    {
        const auto cost = 4096ull + 32ull * name_bytes;
        if (stopped || rows == limit || cost > byte_limit - bytes) {
            stopped = true;
            return false;
        }
        ++rows;
        bytes += static_cast<std::size_t>(cost);
        return true;
    }
};
inline Json order(const PeImportKindOrder& value)
{
    return {{"dll_order_equal", optional(value.dll_order_equal)},
            {"lookup_import_order_equal", optional(value.lookup_import_order_equal)},
            {"lookup_hint_sequence_equal", optional(value.lookup_hint_sequence_equal)},
            {"physical_iat_import_order_equal", optional(value.physical_iat_import_order_equal)},
            {"iat_slot_rvas_equal", optional(value.iat_slot_rvas_equal)},
            {"iat_raw_values_equal", optional(value.iat_raw_values_equal)},
            {"descriptor_fields_equal", optional(value.descriptor_fields_equal)}};
}
inline Json symbol(const PeImportedSymbol& value)
{
    return {{"kind", value.kind == PeImportedSymbolKind::Name      ? "name"
                     : value.kind == PeImportedSymbolKind::Ordinal ? "ordinal"
                                                                   : "unknown"},
            {"identity_basis", pe_import_identity_basis_name(value.identity_basis)},
            {"name_bytes_hex", hex(value.name)},
            {"name_bytes_escaped", escaped_import_bytes(value.name)},
            {"ordinal", optional(value.ordinal)},
            {"hint", optional(value.hint)},
            {"hint_name_rva", optional(value.hint_name_rva)},
            {"lookup_entry_rva", value.lookup_entry_rva},
            {"lookup_value", value.lookup_value},
            {"iat_rva", value.iat_rva},
            {"iat_value", optional(value.iat_value)},
            {"bound_value", optional(value.bound_value)},
            {"unload_value", optional(value.unload_value)}};
}
inline Json table(const PeImportTable& input, Budget& budget)
{
    Json rows = Json::array();
    bool complete = true;
    for (const auto& value : input.descriptors) {
        if (!budget.take(value.library.size())) {
            complete = false;
            break;
        }
        Json fields = Json::array(), symbols = Json::array();
        for (std::size_t n = 0; n < value.raw_fields; ++n)
            fields.push_back(value.raw[n]);
        for (const auto& entry : value.symbols) {
            if (!budget.take(entry.name.size())) {
                complete = false;
                break;
            }
            symbols.push_back(symbol(entry));
        }
        const auto symbols_complete = symbols.size() == value.symbols.size();
        rows.push_back({{"index", value.index},
                        {"rva", value.rva},
                        {"raw_fields", std::move(fields)},
                        {"addresses_are_rvas", value.addresses_are_rvas},
                        {"library_bytes_hex", hex(value.library)},
                        {"library_bytes_escaped", escaped_import_bytes(value.library)},
                        {"name_rva", value.name_rva},
                        {"lookup_rva", value.lookup_rva},
                        {"iat_rva", value.iat_rva},
                        {"module_rva", value.module_rva},
                        {"bound_iat_rva", value.bound_iat_rva},
                        {"unload_iat_rva", value.unload_iat_rva},
                        {"timestamp", value.timestamp},
                        {"forwarder_chain", value.forwarder_chain},
                        {"attributes", value.attributes},
                        {"module_value", optional(value.module_value)},
                        {"identity_basis", pe_import_identity_basis_name(value.identity_basis)},
                        {"lookup_terminator_rva", value.lookup_terminator_rva},
                        {"iat_terminator_rva", value.iat_terminator_rva},
                        {"iat_terminator_value", optional(value.iat_terminator_value)},
                        {"iat_values_complete", value.iat_values_complete},
                        {"symbol_count", value.symbols.size()},
                        {"symbols_complete", symbols_complete},
                        {"symbols", std::move(symbols)}});
    }
    complete &= rows.size() == input.descriptors.size();
    return {{"kind", pe_import_kind_name(input.kind)},
            {"state", pe_import_state_name(input.state)},
            {"directory", directory(input.directory)},
            {"descriptor_count", optional(input.descriptor_count)},
            {"import_count", optional(input.import_count)},
            {"identities_complete", input.identities_complete},
            {"iat_slots_unique", input.iat_slots_unique},
            {"iat_values_complete", input.iat_values_complete},
            {"terminator_rva", optional(input.terminator_rva)},
            {"problem", escaped_import_bytes(input.problem)},
            {"problem_rva", optional(input.problem_rva)},
            {"rows_complete", complete},
            {"descriptors", std::move(rows)}};
}
inline Json bound_table(const PeBoundImportTable& input, Budget& budget)
{
    Json rows = Json::array();
    bool complete = true;
    for (const auto& descriptor : input.descriptors) {
        if (!budget.take(descriptor.library.size())) {
            complete = false;
            break;
        }
        Json forwarders = Json::array();
        for (const auto& value : descriptor.forwarders) {
            if (!budget.take(value.library.size())) {
                complete = false;
                break;
            }
            forwarders.push_back({{"index", value.index},
                                  {"rva", value.rva},
                                  {"timestamp", value.timestamp},
                                  {"name_offset", value.name_offset},
                                  {"name_rva", value.name_rva},
                                  {"reserved", value.reserved},
                                  {"library_bytes_hex", hex(value.library)},
                                  {"library_bytes_escaped", escaped_import_bytes(value.library)}});
        }
        const auto forwarders_complete = forwarders.size() == descriptor.forwarders.size();
        rows.push_back({{"index", descriptor.index},
                        {"rva", descriptor.rva},
                        {"timestamp", descriptor.timestamp},
                        {"name_offset", descriptor.name_offset},
                        {"name_rva", descriptor.name_rva},
                        {"forwarder_count", descriptor.forwarder_count},
                        {"forwarders_complete", forwarders_complete},
                        {"library_bytes_hex", hex(descriptor.library)},
                        {"library_bytes_escaped", escaped_import_bytes(descriptor.library)},
                        {"forwarders", std::move(forwarders)}});
    }
    complete &= rows.size() == input.descriptors.size();
    return {{"state", pe_import_state_name(input.state)},
            {"directory", directory(input.directory)},
            {"descriptor_count", optional(input.descriptor_count)},
            {"forwarder_count", optional(input.forwarder_count)},
            {"terminator_rva", optional(input.terminator_rva)},
            {"reserved_fields_zero", optional(input.reserved_fields_zero)},
            {"name_storage_overlaps_records", optional(input.name_storage_overlaps_records)},
            {"problem", escaped_import_bytes(input.problem)},
            {"problem_rva", optional(input.problem_rva)},
            {"rows_complete", complete},
            {"descriptors", std::move(rows)}};
}
inline Json side(const PeImportInspection& input, std::string_view expected, std::size_t row_limit)
{
    if (input.problem.size() > 4096)
        throw ExportLimitError("Diagnostic from reading imports exceeds the presentation limit");
    if (!input.layout)
        return {{"state", "unavailable"},
                {"sha256", expected},
                {"limited", input.limited},
                {"problem", escaped_import_bytes(input.problem)}};
    const auto& value = *input.layout;
    if (value.sha256() != expected)
        throw ValidationError("Import observations belong to another executable snapshot");
    Budget budget{row_limit};
    auto normal = table(value.normal(), budget), delay = table(value.delay(), budget);
    Json words = Json::array();
    for (const auto& word : value.declared_iat().words) {
        if (!budget.take())
            break;
        words.push_back({{"rva", word.rva}, {"value", optional(word.value)}});
    }
    const auto& iat = value.declared_iat();
    const auto iat_complete = words.size() == iat.words.size();
    auto bound = bound_table(value.bound(), budget);
    const auto rows_complete = normal["rows_complete"].get<bool>() && delay["rows_complete"].get<bool>() &&
                               iat_complete && bound["rows_complete"].get<bool>();
    return {{"state", "captured"},
            {"sha256", value.sha256()},
            {"image_bytes", value.image_size()},
            {"normal", std::move(normal)},
            {"delay", std::move(delay)},
            {"declared_iat",
             {{"state", pe_import_state_name(iat.state)},
              {"directory", directory(iat.directory)},
              {"slot_count", optional(iat.slot_count)},
              {"values_complete", iat.values_complete},
              {"problem", escaped_import_bytes(iat.problem)},
              {"problem_rva", optional(iat.problem_rva)},
              {"rows_complete", iat_complete},
              {"words", std::move(words)}}},
            {"bound_directory", directory(value.bound_directory())},
            {"bound_records_inspected", true},
            {"bound", std::move(bound)},
            {"presentation",
             {{"row_limit", row_limit},
              {"rows", budget.rows},
              {"rows_complete", rows_complete},
              {"accounted_bytes", budget.bytes},
              {"byte_limit", Budget::byte_limit}}}};
}
} // namespace import_output_detail
inline nlohmann::json pe_imports_json(const PeImportEvidence& input, std::string_view target, std::string_view base,
                                      std::size_t row_limit)
{
    using namespace import_output_detail;
    if (input.order_problem.size() > 4096)
        throw ExportLimitError("Import order diagnostic exceeds the presentation limit");
    Json comparison = nullptr;
    if (input.order) {
        const auto& value = *input.order;
        if (!input.target.layout || !input.base.layout || value.target_sha256 != target || value.base_sha256 != base)
            throw ValidationError("Import order belongs to another executable snapshot");
        comparison = {{"bound",
                       {{"dll_order_equal", optional(value.bound.dll_order_equal)},
                        {"forwarder_order_equal", optional(value.bound.forwarder_order_equal)},
                        {"timestamp_sequence_equal", optional(value.bound.timestamp_sequence_equal)},
                        {"record_fields_equal", optional(value.bound.record_fields_equal)}}},
                      {"normal", order(value.normal)},
                      {"delay", order(value.delay)},
                      {"declared_iat_geometry_equal", optional(value.declared_iat_geometry_equal)},
                      {"declared_iat_values_equal", optional(value.declared_iat_values_equal)},
                      {"combined_physical_import_order_equal", optional(value.combined_physical_import_order_equal)}};
    }
    return {{"schema", "diffzilla.pe-import-evidence"},
            {"schema_version", 2},
            {"coordinate", "rva"},
            {"name_encoding", "raw-bytes"},
            {"comparison", "exact-names-and-ordinals"},
            {"masked", false},
            {"affects_scores", false},
            {"target", side(input.target, target, row_limit)},
            {"base", side(input.base, base, row_limit)},
            {"order", std::move(comparison)},
            {"order_problem", escaped_import_bytes(input.order_problem)},
            {"order_limited", input.order_limited}};
}
inline std::string pe_imports_text(const PeImportEvidence& input, std::string_view target, std::string_view base,
                                   std::size_t row_limit)
{
    const auto data = pe_imports_json(input, target, base, row_limit);
    // Build text in a string: every failed allocation propagates, including
    // numeric spelling. Stream error flags must not turn it into partial text.
    std::string output = "Import inspection: raw names/ordinals, unaffected by masks and scores\n";
    for (const auto* name : {"target", "base"}) {
        const auto& side = data.at(name);
        if (!import_output_detail::is_text(side.at("state"), "captured")) {
            output += std::string(name) + " imports unavailable: " + side.at("problem").get<std::string>() + '\n';
            continue;
        }
        for (const auto* kind : {"normal", "delay"}) {
            const auto& table = side.at(kind);
            output += std::string(name) + ' ' + kind + " imports: " + table.at("state").get<std::string>() +
                      ", DLL groups " + table.at("descriptor_count").dump() + ", entries " +
                      table.at("import_count").dump() + '\n';
            for (const auto& descriptor : table.at("descriptors")) {
                output += "  [" + descriptor.at("index").dump() + "] " +
                          descriptor.at("library_bytes_escaped").get<std::string>() + " IAT RVA " +
                          import_output_detail::word(descriptor.at("iat_rva")) + '\n';
                for (const auto& symbol : descriptor.at("symbols"))
                    output += "    RVA " + import_output_detail::word(symbol.at("iat_rva")) + ' ' +
                              (import_output_detail::is_text(symbol.at("kind"), "name")
                                   ? symbol.at("name_bytes_escaped").get<std::string>()
                               : import_output_detail::is_text(symbol.at("kind"), "ordinal")
                                   ? "#" + symbol.at("ordinal").dump()
                                   : "<unknown>") +
                              " [" + symbol.at("identity_basis").get<std::string>() + "] IAT word " +
                              import_output_detail::word(symbol.at("iat_value")) + '\n';
            }
        }
        const auto& bound = side.at("bound");
        output += std::string(name) + " bound imports: " + bound.at("state").get<std::string>() + ", DLL groups " +
                  bound.at("descriptor_count").dump() + ", forwarders " + bound.at("forwarder_count").dump() + '\n';
        if (!bound.at("problem").get_ref<const nlohmann::json::string_t&>().empty())
            output += "  " + bound.at("problem").get<std::string>() + '\n';
        for (const auto& dll : bound.at("descriptors")) {
            output += "  [" + dll.at("index").dump() + "] " + dll.at("library_bytes_escaped").get<std::string>() +
                      " timestamp " + import_output_detail::word(dll.at("timestamp")) + '\n';
            for (const auto& forwarder : dll.at("forwarders"))
                output += "    forwarder " + forwarder.at("library_bytes_escaped").get<std::string>() + " timestamp " +
                          import_output_detail::word(forwarder.at("timestamp")) + " reserved " +
                          import_output_detail::word(forwarder.at("reserved")) + '\n';
        }
        output += std::string(name) +
                  " import rows complete: " + (side.at("presentation").at("rows_complete").get<bool>() ? "yes" : "no") +
                  '\n';
    }
    if (data.at("order").is_null())
        output += "Import order unavailable: " + data.at("order_problem").get<std::string>() + '\n';
    else
        output += "Import order (true/false/null): " + data.at("order").dump() + '\n';
    return output;
}
} // namespace diffzilla::diff
