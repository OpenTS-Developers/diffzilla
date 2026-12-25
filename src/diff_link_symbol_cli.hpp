#pragma once
#include "diff_annotation_json.hpp"
#include "diff_numbered_links.hpp"
#include "diffzilla/diff_link_symbol.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_project.hpp"
#include "diff_link_project.hpp"
#include "diff_link_map_json.hpp"
#include "diff_mask_json.hpp"
#include "diff_repeated_bases.hpp"
#include "switch_storage_v2.hpp"
#include <sstream>
namespace diffzilla::diff
{
// Shared linked-symbol adapter. A retained owner enables cancellable window reads.
// The native symbol reader supplies the owned actual bytes;
// this adapter never borrows target extents or treats COFF offsets as RVAs.
struct LinkedSymbolComparison {
    SymbolInput target;
    LinkedSymbolCapture base;
    SymbolPair pair;
    StableId unit;
    std::uint32_t target_rva = 0;
    CompareOptions options;
    MaskResolution target_masks, base_masks;
    Result result;
    StableId function_storage_owner_id;
    std::string function_storage_owner_name;
    bool function_part() const noexcept { return !function_storage_owner_id.empty(); }
    bool available = false, ready = false;
};
inline LinkedSymbolComparison compare_selected_linked_symbol(
    const ProjectReadView& public_model, const PeImage& original, const PeImage& linked,
    const LinkObjectEvidence& objects, std::string_view public_input, std::string_view public_selector,
    std::string_view public_unit, std::optional<std::string_view> public_base, const DiffConfiguration& public_masks,
    std::optional<bool> masks_enabled, std::size_t rows, std::optional<PaddingPolicy> padding,
    const LinkedWorkbenchSource* retained = nullptr, const NativeTaskControl* control = nullptr,
    const std::optional<DiffPreferences>& public_preferences = {}, bool exact_id = false,
    const Object* public_prototype = nullptr)
{
    detail::task_checkpoint(control);
    if (public_input.size() > 1048576 || public_selector.size() > 1048576 || public_unit.size() > 4096 ||
        (public_base && public_base->size() > 1048576) || rows > 8192)
        throw ValidationError("Linked symbol selection exceeds its input limit");
    if (public_preferences && public_preferences->padding.size() > 16)
        throw ValidationError("Linked comparison padding policy exceeds its input limit");
    const std::optional<LinkedWorkbenchSource> owner =
        retained ? std::optional<LinkedWorkbenchSource>(*retained) : std::nullopt;
    if (public_prototype && !owner)
        throw ValidationError("Linked type prototypes require the inputs of the open linked comparison");
    if (control && !owner)
        throw ValidationError("A linked comparison that can be cancelled requires the inputs of the open linked comparison");
    if (owner && (&owner->original() != &original || &owner->image() != &linked || owner->objects() != &objects))
        throw ValidationError("The linked symbol selection is for different inputs");
    const std::uint64_t selection_bytes = 65536 + (public_prototype ? public_prototype->retained_bytes() : 0) +
                                          4ull * public_masks.retained_bytes() +
                                          4ull * (public_input.size() + public_selector.size() + public_unit.size() +
                                                  (public_base ? public_base->size() : 0));
    if (selection_bytes > 512ull * 1024 * 1024 ||
        (owner && owner->retained_bytes() > 512ull * 1024 * 1024 - selection_bytes))
        throw ExportLimitError("Linked symbol owner and comparison work exceed the component bound");
    const auto model = public_model;
    const auto masks = public_masks;
    const auto preferences = public_preferences;
    const auto prototype = public_prototype ? std::optional<Object>(*public_prototype) : std::nullopt;
    const std::string input_id(public_input), selector(public_selector), unit(public_unit);
    const auto owned_base = public_base ? std::optional<std::string>(*public_base) : std::nullopt;
    const std::optional<std::string_view> base_name =
        owned_base ? std::optional<std::string_view>(*owned_base) : std::nullopt;
    std::optional<std::size_t> selected;
    for (std::size_t n = 0; n < objects.objects.size(); ++n) {
        detail::task_checkpoint(control);
        if (objects.objects[n].input.id == input_id) {
            if (selected)
                throw ValidationError("Linked input ID is ambiguous");
            selected = n;
        }
    }
    if (!selected)
        throw ValidationError("Selected linked input ID is missing");
    Listing listing(model, &original);
    std::optional<detail::FunctionStorageReads> storage;
    if (model.required_features().contains("function-owned-switch-storage") ||
        model.required_features().contains("function-owned-comparison-storage"))
        storage.emplace(model, original, control);
    LinkedSymbolComparison out;
    out.target = project_symbol_input(model, original, listing, selector, {}, control, exact_id, unit,
                                      ProjectCaptureLimits::batch(), nullptr, nullptr, nullptr, nullptr,
                                      storage ? &*storage : nullptr);
    out.unit = symbol_unit(model, out.target);
    out.target_rva = static_cast<std::uint32_t>(out.target.address - original.image_base());
    const auto& raw_object = objects.objects[*selected].input.object;
    if (prototype && prototype->sha256() != raw_object.sha256())
        throw ValidationError("Linked symbol type prototype describes another object");
    if (storage && !out.target.native_symbol.empty() && out.target.native_emission.empty() &&
        !function_symbol(model, out.target.native_symbol))
        if (const auto layout = storage->member(out.target.native_symbol, control)) {
            const auto names = model.fixed_name_index();
            const auto* function = find_by_id(names.get(), model.symbols(), layout->function_id);
            if (!function) throw ValidationError("Verified function storage has no mapped owner");
            out.function_storage_owner_id = function->id;
            out.function_storage_owner_name = function->name;
            out.base.input_id = input_id;
            out.base.object_index = *selected;
            out.base.object_sha256 = raw_object.sha256();
            out.base.map_sha256 = objects.map.sha256();
            out.base.image_sha256 = objects.image_sha256;
            return out;
        }
    const auto& object = prototype ? *prototype : raw_object;
    out.pair = select_base_pair(object, model, out.target, base_name, control);
    out.base = owner ? owner->read_symbol(*selected, out.pair.index, prototype ? &*prototype : nullptr, control)
                     : read_linked_symbol(objects, linked, *selected, out.pair.index);
    resolve_reference_addresses(out.base.input, model, control, out.unit);
    if (!base_name && paired_by_links(out.target.name, function_symbol(model, out.target.native_symbol) ? SymbolKind::Function : SymbolKind::Data))
        out.base.input.annotations.push_back("Paired by the number alone, which says nothing about which definition this is. A linked report pairs it by what refers to it. Use --base-symbol to choose one.");
    const bool function = function_symbol(model, out.target.native_symbol);
    (void)trim_fill(out.target, out.base.input, function, model.toolchain(), control);
    match_repeated_bases(out.target, out.base.input, object, out.pair.index, &original, model.toolchain(), control, &linked);
    if (base_name && paired_by_links(out.target.name, function ? SymbolKind::Function : SymbolKind::Data))
        settle_linked_extent(out.target, out.base.input);
    out.options = configured_options(preferences ? with_effective_preferences(model.diff_configuration(), *preferences)
                                                 : model.diff_configuration());
    out.options.toolchain = model.toolchain();
    out.options.row_limit = rows;
    if (padding)
        out.options.padding = *padding;
    std::optional<LinkedMaskContext> anchors;
    if (masks_enabled.value_or(masks.mask_policy().enabled) &&
        std::ranges::any_of(masks.masks(), [&](const auto& mask) {
            return mask.location == DiffMaskLocation::Symbol && mask.image_sha256 == original.sha256() &&
                   (mask.unit.empty() || mask.unit == out.unit);
        })) {
        const auto source = owner && owner->project_source()
                                ? *owner->project_source()
                                : capture_linked_project_source(objects, linked, SIZE_MAX, control);
        // An explicit foreign input is a local comparison choice, not the
        // target unit's emitted object. Keep original anchors and this pair's
        // own scoped geometry without borrowing secondary project pairings.
        const auto& bound_unit = objects.objects[*selected].input.comparison_unit;
        const auto anchor_input = bound_unit.empty() || bound_unit == out.unit ? selected : std::nullopt;
        anchors =
            capture_linked_mask_context(model, original, source, anchor_input, out.unit, masks,
                                        prototype ? &*prototype : nullptr, ProjectCaptureLimits::batch(), control);
    }
    const auto binding = bind_linked_project_masks(
        out.options, masks, original, linked, &out.target, out.base.payload_available ? &out.base.input : nullptr,
        out.base.rva, out.base.file_offset, out.unit, masks_enabled, control, anchors ? &*anchors : nullptr, &model);
    out.target_masks = binding.target;
    out.base_masks = binding.base;
    out.result = compare(out.target, out.base.input, out.options, control);
    out.available = out.base.payload_available &&
                    (out.target.storage == Storage::Bss || out.target.bytes.size() == out.target.size);
    const auto& score = scored_result(out.result);
    out.ready = out.available && score.complete && score.extent_confirmed && score.placement_matches &&
                strict_score(out.result).has_value() && code_only_score(out.result).has_value();
    return out;
}
inline std::string linked_symbol_escape(std::string_view value)
{
    std::string out;
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : value) {
        if (c < 32 || c == 127) {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else
            out += static_cast<char>(c);
    }
    return out;
}
inline nlohmann::json linked_symbol_json(const LinkedSymbolComparison& v, bool show_padding)
{
    using Json = nlohmann::json;
    const auto number = [](const auto& value) { return value ? Json(*value) : Json(nullptr); };
    const auto& result = scored_result(v.result);
    const auto& displayed = show_padding ? v.result : result;
    const auto score = [&](bool code, bool effective) {
        return v.available ? number(code ? code_only_score(v.result, effective) : strict_score(v.result, effective))
                           : Json(nullptr);
    };
    const auto line = [&](const std::optional<Line>& value) -> Json {
        if (!value)
            return nullptr;
        Json tokens = Json::array();
        for (const auto& token : value->tokens)
            tokens.push_back({{"kind", static_cast<unsigned>(token.kind)},
                              {"text", token.text},
                              {"differs", token.differs},
                              {"masked", token.masked}});
        return {{"offset", value->offset},
                {"length", value->length},
                {"kind", static_cast<unsigned>(value->kind)},
                {"branch_row", number(value->branch_row)},
                {"tokens", tokens}};
    };
    Json rows = Json::array();
    for (const auto& row : displayed.rows)
        rows.push_back(
            {{"target", line(row.target)},
             {"base", line(row.base)},
             {"change", static_cast<unsigned>(row.change)},
             {"causes", row.causes},
             {"encoding", row.encoding.empty() ? Json(nullptr) : Json(row.encoding)},
             {"masked_change", row.masked_change ? Json(static_cast<unsigned>(*row.masked_change)) : Json(nullptr)},
             {"masked_causes", row.masked_causes},
             {"target_masked_bytes", row.target_masked_bytes},
             {"base_masked_bytes", row.base_masked_bytes},
             {"note", row.note.empty() ? Json(nullptr) : Json(row.note)}});
    const auto resolution = [](const MaskResolution& value) {
        Json findings = Json::array(), spans = Json::array();
        for (const auto& f : value.findings)
            findings.push_back({{"id", f.id},
                                {"state", mask_resolution_state_name(f.state)},
                                {"applied_bytes", f.applied_bytes},
                                {"clipped", f.clipped},
                                {"anchor_extent_known", f.anchor_extent_known}});
        for (const auto& s : value.spans)
            spans.push_back({{"offset", s.offset}, {"size", s.size}});
        return Json{{"masked_bytes", value.masked_bytes}, {"spans", spans}, {"findings", findings}};
    };
    const auto& c = v.options.criteria;
    Json data = nullptr;
    if (result.data_statistics) {
        const auto& s = *result.data_statistics;
        data = {{"state", data_state_name(s.state)},
                {"fully_matched", s.fully_matched()},
                {"target_bytes", s.target_bytes},
                {"base_bytes", s.base_bytes},
                {"value_bytes", s.value_bytes},
                {"equal_value_bytes", s.equal_value_bytes},
                {"relocation_bytes", s.relocation_bytes},
                {"equal_relocation_bytes", s.equal_relocation_bytes},
                {"reserved_bytes", s.reserved_bytes},
                {"equal_reserved_bytes", s.equal_reserved_bytes},
                {"target_only_bytes", s.target_only_bytes},
                {"base_only_bytes", s.base_only_bytes},
                {"target_fields", s.target_fields},
                {"base_fields", s.base_fields},
                {"fields", s.fields},
                {"equal_fields", s.equal_fields},
                {"mapping_only_fields", s.mapping_only_fields},
                {"missing_target_fields", s.missing_target_fields},
                {"missing_base_fields", s.missing_base_fields},
                {"different_fields", s.different_fields},
                {"bss_geometry", s.bss_geometry}};
    }
    Json out{{"available", v.available},
            {"scope", "selected-symbol"},
            {"whole_image", false},
            {"score", score(false, true)},
            {"strict_percent", score(false, true)},
            {"code_only_percent", score(true, true)},
            {"unmasked_strict_percent", score(false, false)},
            {"unmasked_code_only_percent", score(true, false)},
            {"complete", result.complete},
            {"extent_confirmed", result.extent_confirmed},
            {"placement_matches", result.placement_matches},
            {"gate_ready", v.ready},
            {"symbol_id", std::string(selection_id(v.target))},
            {"pair_id", std::string(pair_id(v.target))},
            {"unit_id", v.unit},
            {"input_id", v.base.input_id},
            {"object_sha256", v.base.object_sha256},
            {"map_sha256", v.base.map_sha256},
            {"base_image_sha256", v.base.image_sha256},
            {"input_index", v.base.object_index},
            {"base_symbol_index", v.pair.index},
            {"pairing_rule", pairing_rule_label(v.pair.rule)},
            {"target_name", v.target.name},
            {"base_name", v.base.input.name},
            {"target_name_hex", link_map_bytes_hex(v.target.name)},
            {"base_name_hex", link_map_bytes_hex(v.base.input.name)},
            {"target_va", v.target.address},
            {"target_rva", v.target_rva},
            {"base_va", v.base.rva ? Json(v.base.input.address) : Json(nullptr)},
            {"base_rva", number(v.base.rva)},
            {"base_file_offset", number(v.base.file_offset)},
            {"target_bytes", v.target.size},
            {"base_bytes", v.base.input.size},
            {"rva_delta", v.base.rva ? Json(std::int64_t{*v.base.rva} - std::int64_t{v.target_rva}) : Json(nullptr)},
            {"verified_fields", v.base.verified_fields},
            {"thunk_fields", v.base.thunk_fields},
            {"unavailable_fields", v.base.unavailable_fields},
            {"literal_different", v.base.literal_different},
            {"mapping_causes", result.established_causes},
            {"criteria",
             {{"name", c.name},
              {"mapped_address", c.mapped_address},
              {"data_value", c.data_value},
              {"addend", c.addend},
              {"storage", c.storage},
              {"type", c.type},
              {"relax_externals", c.relax_externals}}},
            {"padding", padding_policy_name(v.options.padding)},
            {"masking", {{"target", resolution(v.target_masks)}, {"base", resolution(v.base_masks)}}},
            {"diagnostics", result.diagnostics},
            {"annotations", annotations_json<Json>(result.annotations)},
            {"data_statistics", data},
            {"row_count", displayed.row_count},
            {"rows_complete", displayed.rows_complete()},
            {"rows", rows}};
    if (v.function_part()) {
        out["state"] = "function-storage-part";
        out["function_storage_owner_id"] = v.function_storage_owner_id;
        out["function_storage_owner_name"] = v.function_storage_owner_name;
        out["complete"] = false;
        for (const auto* field : {"base_symbol_index", "pairing_rule", "base_bytes", "placement_matches"})
            out[field] = nullptr;
    }
    if (result.bytes_match_size_unknown) out["state"] = "bytes-match";
    if (!result.extent_settled_by.empty()) out["extent_settled_by"] = result.extent_settled_by;
    if (result.repeated_base_flag_ignored) out["repeated_base_flag_ignored"] = true;
    return out;
}
inline std::string linked_symbol_text(const LinkedSymbolComparison& v, bool show_padding)
{
    std::ostringstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    if (v.function_part()) {
        out << "Symbolic selected symbol: " << linked_symbol_escape(v.target.name) << " is part of "
            << linked_symbol_escape(v.function_storage_owner_name) << ". Compare the owning function; this part has no separate score.\n";
        return out.str();
    }
    const auto& r = scored_result(v.result);
    const auto& displayed = show_padding ? v.result : r;
    const auto percent = [&](bool code) {
        const auto value = code ? code_only_score(v.result) : strict_score(v.result);
        return v.available && value ? format_percent(*value) + "%" : std::string("n/a");
    };
    out << "Symbolic selected symbol: " << linked_symbol_escape(v.target.name) << " <-> "
        << linked_symbol_escape(v.base.input.name) << "; input " << linked_symbol_escape(v.base.input_id) << '\n'
        << percent(false) << " strict; " << percent(true) << " code-only; "
        << (v.ready ? "selected comparison ready" : "incomplete, unconfirmed extent or placement mismatch") << '\n';
    if (r.bytes_match_size_unknown) out << "bytes match (size unknown)\n";
    if (v.base.thunk_fields)
        out << "Verified thunk redirects: " << v.base.thunk_fields << '\n';
    if (r.data_statistics)
        out << format_data_statistics(*r.data_statistics) << '\n';
    for (const auto& message : r.diagnostics)
        out << "note: " << linked_symbol_escape(message) << '\n';
    if (!v.result.repeated_base_flag_note.empty()) out << "note: " << linked_symbol_escape(v.result.repeated_base_flag_note) << '\n';
    const auto line = [&](const std::optional<Line>& value) {
        if (value)
            for (const auto& token : value->tokens)
                out << linked_symbol_escape(token.text);
    };
    for (const auto& row : displayed.rows) {
        out << (row.masked_change.value_or(row.change) == Change::Equal ? "  " : "! ");
        line(row.target);
        out << " | ";
        line(row.base);
        out << '\n';
    }
    if (!displayed.rows_complete())
        out << "Symbolic rows limited; full comparison counts retained.\n";
    return out.str();
}
} // namespace diffzilla::diff
