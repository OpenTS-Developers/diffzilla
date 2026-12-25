#pragma once

#include "diff_shared_input_limit.hpp"
// Shared measurement and serialization rules for native report sources.
#include "diff_annotation_json.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diff_mask_json.hpp"
#include "diff_generated_json.hpp"
#include "diff_padding_json.hpp"
#include "diff_project.hpp"
#include "diff_report_mask_ranges.hpp"
#include "diff_type_evidence_json.hpp"
#include "diffzilla/diff_records.hpp"
#include "diffzilla/diff_report.hpp"
#include "json.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <set>

namespace diffzilla::diff::report_detail
{
using Json = nlohmann::json;
inline Json number(const std::optional<double>& value) { return value ? Json(*value) : Json(nullptr); }
inline Json totals_json(const ReportTotals& t)
{
    const auto category = [](const ReportCategory& c) {
        return Json{{"target_bytes", c.target_bytes},
                    {"base_only_bytes", c.base_only_bytes},
                    {"fully_matched_bytes", c.matched_bytes},
                    {"omitted_bytes", c.omitted_bytes},
                    {"strict_weight", static_cast<double>(c.strict_weight)},
                    {"code_only_weight", static_cast<double>(c.code_only_weight)}};
    };
    Json states = Json::object();
    for (unsigned i = 0; i < t.states.size(); ++i)
        states[report_state_name(static_cast<ReportState>(i))] = t.states[i];
    return {{"code", category(t.code)},
            {"data", category(t.data)},
            {"padding_bytes", t.padding_bytes},
            {"probable_padding_bytes", t.probable_padding_bytes},
            {"conflicting_bytes", t.conflicting_bytes},
            {"discarded_duplicate_bytes", t.discarded_duplicate_bytes},
            {"not_in_original_bytes", t.not_in_original_bytes},
            {"denominator", t.denominator},
            {"strict_percent", number(t.strict_percent)},
            {"code_only_percent", number(t.code_only_percent)},
            {"included_scopes", t.included_scopes},
            {"logical_symbols", t.symbols},
            {"fully_matched_logical_symbols", t.matched_symbols},
            {"zero_size_symbols", t.zero_size_symbols},
            {"states", states},
            {"score_buckets",
             {{"100", t.buckets[0]},
              {"at_least_90", t.buckets[1]},
              {"at_least_50", t.buckets[2]},
              {"below_50", t.buckets[3]},
              {"missing_or_unknown", t.buckets[4]}}},
            {"dispositions",
             {{"included", t.dispositions[0]},
              {"ignored", t.dispositions[1]},
              {"library", t.dispositions[2]},
              {"view", t.dispositions[3]},
              {"optional", t.dispositions[4]}}},
            {"analysis_complete", t.analysis_complete},
            {"extent_confirmed", t.extent_confirmed},
            {"fully_matched", t.fully_matched}};
}
// How many counted definitions are exact because the flag for a repeated base class doesn't count.
template <class Records> std::size_t repeated_base_flags_ignored(const Records& records)
{
    return static_cast<std::size_t>(std::count_if(records.begin(), records.end(), [](const Json& row) {
        const auto state = row.find("state");
        const auto* text = state == row.end() ? nullptr : state->template get_ptr<const Json::string_t*>();
        return row.contains("repeated_base_flag_ignored") && row.value("count_symbol", true) && text && *text == "exact";
    }));
}
inline const char* kind_name(ReportKind kind)
{
    return kind == ReportKind::Code ? "code" : kind == ReportKind::Data ? "data" : "padding";
}
inline const char* disposition_name(ReportDisposition d)
{
    switch (d) {
    case ReportDisposition::Included:
        return "included";
    case ReportDisposition::Ignored:
        return "ignored";
    case ReportDisposition::Library:
        return "library";
    case ReportDisposition::View:
        return "view";
    case ReportDisposition::Optional:
        return "optional";
    }
    throw ValidationError("Invalid report disposition");
}
inline ReportState state(const Result& r, std::uint64_t a, std::uint64_t b)
{
    if (!r.complete)
        return ReportState::Incomplete;
    if (!r.extent_confirmed)
        return r.bytes_match_size_unknown && r.placement_matches ? ReportState::BytesMatch : ReportState::ExtentUnconfirmed;
    if (a != b)
        return ReportState::SizeDiff;
    if (r.data_statistics) {
        switch (r.data_statistics->state) {
        case DataState::Exact:
            return ReportState::Exact;
        case DataState::RelocationDiff:
            return ReportState::RelocationDiff;
        case DataState::PlacementOnly:
            return ReportState::PlacementOnly;
        default:
            break;
        }
    }
    if (r.strict_percent < 100)
        return ReportState::ValueDiff;
    if (!r.placement_matches)
        return ReportState::PlacementOnly;
    return ReportState::Exact;
}
inline std::vector<StorageRange> parts(const SymbolInput& input)
{
    auto ranges = input.storage_ranges;
    std::ranges::sort(ranges, {}, &StorageRange::offset);
    return ranges;
}
inline std::vector<ReportRange> code_ranges(const SymbolInput& input)
{
    std::vector<ReportRange> ranges;
    std::uint64_t at = 0;
    for (const auto& r : parts(input)) {
        if (r.offset > at)
            ranges.push_back({input.address + at, r.offset - at});
        at = std::uint64_t(r.offset) + r.size;
    }
    if (at < input.size)
        ranges.push_back({input.address + at, input.size - at});
    return ranges;
}
inline std::uint64_t size(const std::vector<ReportRange>& ranges)
{
    std::uint64_t n = 0;
    for (const auto& r : ranges)
        n += r.size;
    return n;
}
inline SymbolInput slice(const SymbolInput& input, const StorageRange& range)
{
    SymbolInput out;
    out.name = input.name;
    out.pending_masks = input.pending_masks;
    out.section_name = input.section_name;
    out.grouped_sections_reviewed = input.grouped_sections_reviewed;
    out.native_symbol = input.native_symbol;
    out.native_owner = input.native_owner;
    out.native_unit = input.native_unit;
    out.native_member = input.native_member;
    out.native_emission = input.native_emission;
    out.storage = range.kind == StorageRangeKind::Padding ? Storage::Data : input.storage;
    out.address = input.address + range.offset;
    out.size = range.size;
    out.extent_source = input.extent_source;
    if (range.offset <= input.bytes.size() && range.size <= input.bytes.size() - range.offset)
        out.bytes.assign(input.bytes.begin() + range.offset, input.bytes.begin() + range.offset + range.size);
    else
        out.diagnostics.push_back("Owned report range has incomplete backing");
    if (out.storage == Storage::Code)
        out.storage_ranges = {{0, range.size, StorageRangeKind::Data}};
    for (auto ref : input.references)
        if (ref.offset >= range.offset &&
            std::uint64_t(ref.offset) + ref.width <= std::uint64_t(range.offset) + range.size) {
            ref.offset -= range.offset;
            ref.local_target_offset.reset();
            out.references.push_back(std::move(ref));
        }
    return out;
}
struct Entry {
    ReportSample sample;
    std::optional<ReportMaskSample> mask;
    Json value;
};
struct Capture {
    std::string image_hash;
    std::string linked_base_space; // Empty for ordinary COFF/package coordinates.
    std::string_view hint_profile;
    std::uint32_t image_base;
    const PeImage* original_image;
    const NativeTaskControl* control;
    CompareOptions comparison;
    std::vector<Entry> entries;
    std::map<std::pair<std::string, std::string>, std::vector<std::size_t>> definition_scopes;
    std::size_t input_bytes = 0;
    bool ready = true,show_padding=false,padding_active=false;
    std::optional<std::string> data_view_symbol;
    DataViewOptions data_view;
    Capture(std::string hash, std::uint32_t base, const PeImage* image, const NativeTaskControl* c)
        : image_hash(std::move(hash)), image_base(base), original_image(image), control(c)
    {
    }
    Json file_offset(const SymbolInput& target) const
    {
        if (!original_image)
            return nullptr;
        const auto offset =
            original_image->file_offset(Rva{static_cast<std::uint32_t>(target.address - image_base)}, target.size);
        return offset ? Json(*offset) : Json(nullptr);
    }
    std::size_t append(Entry entry)
    {
        const auto parent = entry.value.value("definition_id", entry.sample.id);
        const auto unit = entry.sample.unit;
        entries.push_back(std::move(entry));
        const auto index = entries.size() - 1;
        definition_scopes[{unit, parent}].push_back(index);
        return index;
    }
    // A failed projection must not leave narrower or partially appended coverage.
    // Checkpoints belong to this capture and discard only its newest scopes.
    void discard_after(std::size_t count) noexcept
    {
        entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(count), entries.end());
        for (auto at = definition_scopes.begin(); at != definition_scopes.end();) {
            auto& indices = at->second;
            indices.erase(std::lower_bound(indices.begin(), indices.end(), count), indices.end());
            if (indices.empty())
                at = definition_scopes.erase(at);
            else
                ++at;
        }
    }
    void invalidate_pairing(std::size_t definition)
    {
        const auto& primary = entries.at(definition);
        if (primary.value.value("pairing_conflict", false))
            return;
        const auto found = definition_scopes.find({primary.sample.unit, primary.sample.id});
        if (found == definition_scopes.end())
            throw ValidationError("Report definition has no scopes read from the inputs");
        for (const auto index : found->second) {
            auto& entry = entries[index];
            entry.sample.state = ReportState::Incomplete;
            entry.sample.analysis_complete = false;
            entry.value["pairing_conflict"] = true;
            entry.value["diagnostics"].push_back("Several required definitions claim the same rebuilt symbol");
        }
    }
    // A rebuilt-only row that is a discarded COMDAT copy or carries a "not in the original" mark: it stays listed
    // with its own state and its rebuilt bytes, and leaves the scores, the findings and the denominator.
    static void set_aside(Entry& entry, ReportState state)
    {
        auto& s = entry.sample;
        s.state = state;
        s.count_symbol = false;
        s.strict_percent.reset();
        s.code_only_percent.reset();
        s.target_strict_percent.reset();
        s.target_code_only_percent.reset();
        s.target_bytes = 0;
        s.target_ranges.clear();
        s.base_only_ranges.clear();
        s.base_only_space.clear();
        entry.mask.reset();
        entry.value.erase("mask_binding");
        entry.value["base_only"] = false;
    }
    void unavailable_types(std::size_t begin, std::string_view diagnostic)
    {
        for (std::size_t n = begin; n < entries.size(); ++n) {
            auto& entry = entries[n];
            // A set-aside row compares nothing, so missing types change nothing about it.
            if (entry.sample.state == ReportState::DiscardedDuplicate || entry.sample.state == ReportState::NotInOriginal)
                continue;
            entry.sample.state = ReportState::Incomplete;
            entry.sample.analysis_complete = false;
            entry.sample.strict_percent.reset();
            entry.sample.code_only_percent.reset();
            entry.sample.target_strict_percent.reset();
            entry.sample.target_code_only_percent.reset();
            if (!entry.sample.base_only_ranges.empty() && !entry.sample.target_ranges.empty())
                entry.sample.target_strict_percent = entry.sample.target_code_only_percent = 0;
            entry.mask.reset();
            entry.value.erase("masked_measures");
            entry.value.erase("mask_binding");
            entry.value["type_evidence_unavailable"] = true;
            entry.value["comparison_available"] = false;
            entry.value["diagnostics"].push_back(std::string(diagnostic));
        }
    }
    // A scope marked exact that fails a condition of the exact state takes the state the documented order gives
    // it, so one such scope costs its own score and not the report. Its row gets `unproven_exact` (the conditions,
    // the state and the text) and the text as an annotation; unproven_exact_actions lists it. Returns how many
    // scopes changed.
    std::size_t demote_unproven_exact(std::size_t begin)
    {
        std::size_t changed = 0;
        for (std::size_t n = begin; n < entries.size(); ++n) {
            auto& entry = entries[n];
            const auto conditions = unproven_exact_conditions(entry.sample);
            if (conditions.empty())
                continue;
            const auto state = unproven_exact_state(entry.sample);
            const auto name = entry.value.find("name");
            std::string text = "Unproven exact scope " + entry.sample.id + " in unit " + entry.sample.unit;
            if (name != entry.value.end() && name->is_string() && !name->get_ref<const std::string&>().empty())
                text += " (" + name->get<std::string>() + ")";
            text += ":";
            for (std::size_t c = 0; c < conditions.size(); ++c)
                text += (c ? "; " : " ") + conditions[c];
            text += ". Counted as " + std::string(report_state_name(state)) + ", not exact.";
            entry.sample.state = state;
            entry.value["annotations"].push_back(text);
            entry.value["unproven_exact"] = {
                {"conditions", conditions}, {"state", report_state_name(state)}, {"text", text}};
            ++changed;
        }
        return changed;
    }
    Entry initial(const ComparisonUnit& unit, std::string id, std::string symbol, std::string name, std::string section,
                  std::string owner, ReportKind kind)
    {
        Entry e;
        e.sample.id = std::move(id);
        e.sample.unit = unit.id;
        e.sample.module = unit.module_id;
        e.sample.section = section;
        e.sample.owner = owner;
        e.sample.kind = kind;
        e.sample.target_space = "image:" + image_hash;
        e.value = {{"id", e.sample.id},           {"unit_id", unit.id},
                   {"symbol_id", symbol},         {"section_id", section},
                   {"owner_id", owner},           {"name", name},
                   {"kind", kind_name(kind)},     {"diagnostics", Json::array()},
                   {"annotations", Json::array()}};
        return e;
    }
    void measured(Entry& e, const SymbolInput& target, const SymbolInput& base, const Result& physical)
    {
        const auto& result=scored_result(physical);
        padding_active|=physical.policy!=nullptr && e.sample.disposition==ReportDisposition::Included;
        const auto& displayed=show_padding?physical:result;
        auto& s = e.sample;
        if(s.kind==ReportKind::Padding) {
            e.value["padding_layout"]=true;
            if(comparison.padding==PaddingPolicy::Objdiff)s.kind=ReportKind::Data;
            else s.ignore_padding_findings=comparison.padding==PaddingPolicy::Ignore;
        }
        if(s.count_symbol)e.value["generated_name_hints"]={{"target",generated_name_hint_json(target.name,hint_profile)},
            {"base",generated_name_hint_json(base.name,hint_profile)}};
        e.value["padding_policy"]=padding_policy_name(comparison.padding);
        e.value["padding_applied"]=physical.policy!=nullptr;
        e.value["physical_comparison"]={{"strict_percent",physical.strict_percent},{"code_only_percent",physical.code_only_percent},
            {"row_count",physical.row_count},{"rows_complete",physical.rows_complete()}};
        e.value["rows_show_padding"]=show_padding;
        s.target_bytes = target.size;
        s.base_bytes = base.size;
        s.analysis_complete = result.complete;
        s.extent_confirmed = result.extent_confirmed;
        s.placement_matches = result.placement_matches;
        s.strict_percent = strict_score(physical, false);
        s.code_only_percent = code_only_score(physical, false);
        s.state = state(result, target.size, base.size);
        if (target.size)
            s.target_ranges = {{target.address, target.size}};
        if (s.kind == ReportKind::Code && result.code_statistics) {
            const auto& code = *result.code_statistics;
            s.target_ranges = code_ranges(target);
            s.target_bytes = size(s.target_ranges);
            s.base_bytes = size(code_ranges(base));
            s.target_strict_percent = code.strict_percent;
            s.target_code_only_percent = code.code_only_percent;
            e.value["executable_measures"] = {{"target_bytes", code.target_bytes},
                                              {"base_bytes", code.base_bytes},
                                              {"strict_percent", code.strict_percent},
                                              {"code_only_percent", code.code_only_percent}};
        }
        if (s.kind == ReportKind::Data && base.size > target.size) {
            s.base_only_space = "tail:" + image_hash + ":" + std::to_string(target.address);
            s.base_only_ranges = {{target.size, base.size - target.size}};
            if (target.size) {
                s.target_strict_percent = std::clamp(100.0 * result.equal_bytes / target.size, 0.0, 100.0);
                s.target_code_only_percent =
                    std::clamp(result.code_only_percent * result.compared_bytes / target.size, 0.0, 100.0);
            }
        }
        if(result.data_statistics && !result.padding_target_excluded.empty()) {
            const auto removed=mask_coverage(result.padding_target_excluded,target.address,s.target_ranges);
            s.target_ranges=without_coverage(s.target_ranges,removed);
            s.target_bytes=size(s.target_ranges);
            if(result.scored_data && s.target_bytes) {
                s.target_strict_percent=100.0*result.scored_data->equal_bytes/s.target_bytes;
                s.target_code_only_percent=100.0*result.scored_data->code_equal_bytes/s.target_bytes;
            }
        }
        if(physical.policy && !result.data_statistics && result.complete && result.extent_confirmed &&
           result.placement_matches && strict_score(physical,false)==100 && s.target_bytes==s.base_bytes)
            s.state=ReportState::Exact;
        if(physical.policy && !s.strict_percent && !s.code_only_percent && result.complete && result.extent_confirmed)
            s.state=ReportState::PaddingOnly;
        e.value["padding_analysis"] = padding_analysis_json(result.padding,physical.policy!=nullptr);
        e.value.update({{"base_name", base.name},
                        {"target_va", target.address},
                        {"target_rva", target.address - image_base},
                        {"file_offset", file_offset(target)},
                        {"target_bytes", target.size},
                        {"base_bytes", base.size},
                        {"target_extent_source", static_cast<int>(target.extent_source)},
                        {"base_extent_source", static_cast<int>(base.extent_source)},
                        {"strict_percent", result.strict_percent},
                        {"code_only_percent", result.code_only_percent},
                        {"analysis_complete", result.complete},
                        {"extent_confirmed", result.extent_confirmed},
                        {"placement_matches", result.placement_matches},
                        {"mapping_causes", result.established_causes},
                        {"diagnostics", result.diagnostics},
                        {"annotations", annotations_json<Json>(result.annotations)},
                        {"row_count", displayed.row_count},
                        {"rows_complete", displayed.rows_complete()}});
        if (!result.extent_settled_by.empty())
            e.value["extent_settled_by"] = result.extent_settled_by;
        if (result.repeated_base_flag_ignored)
            e.value["repeated_base_flag_ignored"] = true;
        if (comparison.row_limit) {
            Json rows = Json::array();
            for (const auto& row : displayed.rows) {
                const auto line = [](const std::optional<Line>& l) -> Json {
                    if (!l)
                        return nullptr;
                    std::string text;
                    for (const auto& t : l->tokens)
                        text += t.text;
                    return Json{{"offset", l->offset}, {"length", l->length}, {"text", text}};
                };
                rows.push_back({{"change", static_cast<int>(row.change)},
                                {"target", line(row.target)},
                                {"base", line(row.base)},
                                {"causes", row.causes}});
                if (!row.encoding.empty()) rows.back()["encoding"] = row.encoding;
                if (!row.note.empty()) rows.back()["note"] = row.note;
                if (displayed.masked) {
                    auto& rendered = rows.back();
                    rendered["masked_change"] =
                        row.masked_change ? Json(static_cast<int>(*row.masked_change)) : Json(nullptr);
                    rendered["masked_causes"] = row.masked_causes;
                    rendered["target_masked_bytes"] = row.target_masked_bytes;
                    rendered["base_masked_bytes"] = row.base_masked_bytes;
                }
            }
            e.value["rows"] = std::move(rows);
        }
        if (result.data_statistics && data_view_symbol && e.value.value("symbol_id", std::string{}) == *data_view_symbol) {
            const auto view = render_data_view(target, base, displayed, data_view, control);
            const auto line = [](const std::optional<Line>& l) -> Json {
                if (!l)
                    return nullptr;
                std::string text;
                for (const auto& t : l->tokens)
                    text += t.text;
                return Json{{"offset", l->offset}, {"length", l->length}, {"text", text}};
            };
            Json rows = Json::array();
            for (const auto& row : view.rows) {
                rows.push_back({{"change", static_cast<int>(row.change)},
                                {"target", line(row.target)},
                                {"base", line(row.base)},
                                {"causes", row.causes}});
                if (!row.note.empty()) rows.back()["note"] = row.note;
            }
            e.value["data_view"] = {{"mode", data_view_mode_name(data_view.mode)},
                                    {"encoding", string_encoding_name(data_view.encoding)},
                                    {"word_size", data_view.word_size},
                                    {"show_padding", data_view.show_padding},
                                    {"row_count", view.row_count},
                                    {"rows_complete", view.rows_complete()},
                                    {"annotations", view.annotations},
                                    {"rows", std::move(rows)}};
        }
        if (result.data_statistics) {
            const auto& d = *result.data_statistics;
            e.value["data_measures"] = {{"state", data_state_name(d.state)},
                                        {"value_bytes", d.value_bytes},
                                        {"equal_value_bytes", d.equal_value_bytes},
                                        {"relocation_bytes", d.relocation_bytes},
                                        {"equal_relocation_bytes", d.equal_relocation_bytes},
                                        {"relocated_fields", d.fields},
                                        {"equal_fields", d.equal_fields},
                                        {"mapping_only_fields", d.mapping_only_fields},
                                        {"missing_target_fields", d.missing_target_fields},
                                        {"missing_base_fields", d.missing_base_fields},
                                        {"different_fields", d.different_fields},
                                        {"reserved_bytes", d.reserved_bytes},
                                        {"equal_reserved_bytes", d.equal_reserved_bytes}};
        }
        if (result.masked) {
            e.mask = result_mask_sample(s, target, result);
            e.value["masked_measures"] = masked_measures_json(result.masked);
        }
        if(result.data_statistics && physical.padding)for(unsigned side=0;side<2;++side) {
            const auto observation=side?physical.padding->base.probable_zero_tail:physical.padding->target.probable_zero_tail;
            if(!observation)continue;
            const auto span=*observation;
            Entry pad;pad.sample=e.sample;
            pad.sample.id=e.sample.id+":probable-padding:"+std::to_string(side);
            pad.sample.kind=ReportKind::Padding;pad.sample.count_symbol=false;
            pad.sample.probable_padding=true;pad.sample.ignore_padding_findings=false;
            pad.sample.target_bytes=side?0:span.size;pad.sample.base_bytes=side?span.size:0;
            pad.sample.target_ranges=side?std::vector<ReportRange>{}:std::vector<ReportRange>{{target.address+span.offset,span.size}};
            pad.sample.base_only_ranges=side?std::vector<ReportRange>{{span.offset,span.size}}:std::vector<ReportRange>{};
            if(!side)pad.sample.base_only_space.clear();
            else if (!linked_base_space.empty()) {
                pad.sample.base_only_space = linked_base_space;
                for (auto& range : pad.sample.base_only_ranges)
                    range.start += base.address;
            }
            pad.sample.target_strict_percent.reset();pad.sample.target_code_only_percent.reset();
            pad.sample.strict_percent.reset();pad.sample.code_only_percent.reset();
            pad.sample.state=ReportState::ExtentUnconfirmed;pad.sample.extent_confirmed=false;
            pad.value={{"id",pad.sample.id},{"unit_id",pad.sample.unit},{"name",target.name},
                {"definition_id",e.sample.id},{"derived",true},{"probable_padding",true},
                {"padding_policy",padding_policy_name(comparison.padding)},
                {"side",side?"base":"target"},{"padding_omitted_from_score",!side && physical.policy!=nullptr},
                {"target_rva",side?Json(nullptr):Json(target.address-image_base+span.offset)},
                {"base_offset",side?Json(span.offset):Json(nullptr)},
                {"target_bytes",pad.sample.target_bytes},{"base_bytes",pad.sample.base_bytes},
                {"diagnostics",Json::array()},{"annotations",Json::array({"Probable zero tail; original extent is still unconfirmed"})}};
            append(std::move(pad));
        }
    }
    void owned_ranges(const ComparisonUnit& unit, const SymbolInput& target, const SymbolInput& base,
                      const Entry& parent, const CompareOptions* bound_options = nullptr)
    {
        std::array<std::vector<StorageRange>, 2> a, b;
        for (const auto& r : parts(target))
            a[r.kind == StorageRangeKind::Padding].push_back(r);
        for (const auto& r : parts(base))
            b[r.kind == StorageRangeKind::Padding].push_back(r);
        for (unsigned kind = 0; kind < 2; ++kind)
            for (std::size_t i = 0; i < a[kind].size(); ++i) {
                auto e = initial(unit,
                                 "range:" + std::string(selection_id(target)) + ":" + std::to_string(kind) + ":" +
                                     std::to_string(i),
                                 {}, target.name, parent.sample.section, std::string(selection_id(target)),
                                 kind ? ReportKind::Padding : ReportKind::Data);
                e.sample.count_symbol = false;
                if(kind) {
                    e.sample.ignore_padding_findings=comparison.padding==PaddingPolicy::Ignore;
                    if(comparison.padding==PaddingPolicy::Objdiff)e.sample.kind=ReportKind::Data;
                    e.value["padding_layout"]=true;
                }
                e.sample.disposition = parent.sample.disposition;
                e.value["derived"] = true;
                e.value["definition_id"] = parent.sample.id;
                const auto left = slice(target, a[kind][i]);
                if (i < b[kind].size()) {
                    const auto right = slice(base, b[kind][i]);
                    const auto& left_range = a[kind][i];
                    const auto& right_range = b[kind][i];
                    const auto scoped = slice_mask_options(bound_options ? *bound_options : comparison,
                                                           {left_range.offset, left_range.size},
                                                           {right_range.offset, right_range.size}, control);
                    measured(e, left, right, compare(left, right, scoped, control));
                    if (bound_options)
                        e.value["mask_parent_offsets"] = {{"target", left_range.offset}, {"base", right_range.offset}};
                } else {
                    e.sample.target_bytes = left.size;
                    e.sample.target_ranges = {{left.address, left.size}};
                    if(kind) {
                        e.sample.state=ReportState::TargetOnly;
                        e.sample.analysis_complete=left.diagnostics.empty() && left.bytes.size()==left.size;
                        e.sample.extent_confirmed=stated_extent(left.extent_source);
                        e.sample.placement_matches=true;
                        e.sample.strict_percent=e.sample.code_only_percent=0;
                        e.value["annotations"].push_back("Target-only declared padding layout");
                    }else e.value["diagnostics"].push_back("Information about the rebuilt object's owned range is missing");
                    if (bound_options) {
                        const auto scoped =
                            slice_mask_options(*bound_options, {a[kind][i].offset, a[kind][i].size}, {0, 0}, control);
                        if (!scoped.target_masks.empty()) {
                            ReportMaskSample mask;
                            mask.unit = unit.id;
                            mask.id = e.sample.id;
                            mask.target_exclusions =
                                mask_coverage(scoped.target_masks, left.address, e.sample.target_ranges);
                            e.mask = std::move(mask);
                        }
                    }
                }
                append(std::move(e));
            }
        for (unsigned kind = 0; kind < 2; ++kind)
            for (std::size_t i = a[kind].size(); i < b[kind].size(); ++i) {
                auto e = initial(unit,
                                 "range-base:" + std::string(selection_id(target)) + ":" + std::to_string(kind) + ":" +
                                     std::to_string(i),
                                 {}, base.name, parent.sample.section, std::string(selection_id(target)),
                                 kind ? ReportKind::Padding : ReportKind::Data);
                e.sample.count_symbol = false;
                if(kind) {
                    e.sample.ignore_padding_findings=comparison.padding==PaddingPolicy::Ignore;
                    if(comparison.padding==PaddingPolicy::Objdiff)e.sample.kind=ReportKind::Data;
                    e.value["padding_layout"]=true;
                }
                e.sample.disposition = parent.sample.disposition;
                e.sample.state = ReportState::BaseOnly;
                const auto right = slice(base, b[kind][i]);
                e.sample.base_bytes = right.size;
                e.sample.analysis_complete = right.diagnostics.empty();
                e.sample.extent_confirmed = stated_extent(right.extent_source);
                e.sample.placement_matches = true;
                e.sample.strict_percent = e.sample.code_only_percent = 0;
                e.sample.base_only_space = "owned-extra:" + image_hash + ":" + std::to_string(target.address) + ":" +
                                           std::to_string(kind) + ":" + std::to_string(i);
                const auto base_origin = linked_base_space.empty() ? 0ull : right.address;
                if (!linked_base_space.empty())
                    e.sample.base_only_space = linked_base_space;
                if (right.size)
                    e.sample.base_only_ranges = {{base_origin, right.size}};
                e.value["derived"] = true;
                e.value["base_only"] = true;
                e.value["definition_id"] = parent.sample.id;
                e.value["base_bytes"] = right.size;
                if (bound_options) {
                    const auto scoped =
                        slice_mask_options(*bound_options, {0, 0}, {b[kind][i].offset, b[kind][i].size}, control);
                    if (!scoped.base_masks.empty()) {
                        ReportMaskSample mask;
                        mask.unit = unit.id;
                        mask.id = e.sample.id;
                        mask.base_only_exclusions =
                            mask_coverage(scoped.base_masks, base_origin, e.sample.base_only_ranges);
                        e.mask = std::move(mask);
                    }
                }
                append(std::move(e));
            }
    }
    static void sample_fields(Json& value, const ReportSample& sample)
    {
        value["kind"] = kind_name(sample.kind);
        value["disposition"] = disposition_name(sample.disposition);
        value["state"] = report_state_name(sample.state);
        value["analysis_complete"] = sample.analysis_complete;
        value["extent_confirmed"] = sample.extent_confirmed;
        value["placement_matches"] = sample.placement_matches;
        value["strict_percent"] = number(sample.strict_percent);
        value["code_only_percent"] = number(sample.code_only_percent);
        value["count_symbol"] = sample.count_symbol;
        value["probable_padding"] = sample.probable_padding;
        value["ignore_padding_findings"] = sample.ignore_padding_findings;
        value["coverage_target_bytes"] = sample.target_bytes;
        value["coverage_base_bytes"] = sample.base_bytes;
    }
    struct Summary {
        ReportTotals totals;
        std::optional<MaskedReportTotals> masked;
        Json records = Json::array(), sections = Json::array();
        bool threshold_ready = false;
    };
    Summary summarize(bool with_masks = false)
    {
        std::vector<ReportSample> samples;
        samples.reserve(entries.size());
        std::vector<ReportMaskSample> masks;
        std::map<std::string, std::vector<ReportMaskSample>> section_masks;
        std::map<std::string, std::vector<ReportSample>> sections;
        Summary summary;
        bool placement = true, no_unpaired = true;
        for (auto& entry : entries) {
            const auto& sample = entry.sample;
            samples.push_back(sample);
            if (with_masks && entry.mask) {
                masks.push_back(*entry.mask);
                if (!sample.section.empty())
                    section_masks[sample.section].push_back(*entry.mask);
            }
            if (!sample.section.empty())
                sections[sample.section].push_back(sample);
            sample_fields(entry.value, sample);
            if (sample.disposition == ReportDisposition::Included) {
                placement &= sample.placement_matches;
                no_unpaired &= sample.kind==ReportKind::Padding || entry.value.value("padding_layout",false) || (sample.state != ReportState::BaseOnly && sample.state != ReportState::TargetOnly);
            }
            summary.records.push_back(std::move(entry.value));
        }
        if (with_masks) {
            summary.masked = aggregate_masked_report(samples, masks, {}, control);
            summary.totals = summary.masked->raw;
        } else
            summary.totals = aggregate_report(samples, {}, control);
        for (const auto& [id, values] : sections) {
            Json section{{"id", id}};
            if (with_masks) {
                const auto totals = aggregate_masked_report(values, section_masks[id], {}, control);
                section["summary"] = totals_json(totals.raw);
                section["effective_summary"] = totals_json(totals.effective);
            } else
                section["summary"] = totals_json(aggregate_report(values, {}, control));
            summary.sections.push_back(std::move(section));
        }
        summary.threshold_ready =
            ready && summary.totals.analysis_complete && summary.totals.extent_confirmed && placement && no_unpaired;
        return summary;
    }
};
// Model B, B48, over every unit's rows: "copy from b.obj; mapping says a" when the module the mapping gives a
// COMDAT has no rebuilt definition of it while another unit has a copy, and "copies differ; link order decides" when
// two copies hold different bytes or relocations. Each row concerned gets the text as an annotation and the kind in
// `comdat_warnings`; the list returned names the symbol, the owner and the units. Scores do not change.
inline Json comdat_copy_warnings(std::vector<Entry>& entries, const Json& unit_rows, const NativeTaskControl* control)
{
    Json out = Json::array();
    std::map<std::string, std::vector<std::size_t>, std::less<>> discarded;
    for (std::size_t n = 0; n < entries.size(); ++n)
        if (entries[n].sample.state == ReportState::DiscardedDuplicate)
            if (const auto name = entries[n].value.find("name"); name != entries[n].value.end() && name->is_string())
                discarded[name->get<std::string>()].push_back(n);
    if (discarded.empty()) return out;
    std::map<std::string, std::string, std::less<>> objects; // Unit ID, the object the mapping names for it.
    for (const auto& row : unit_rows)
        objects.emplace(row.at("id").get<std::string>(), row.value("object_path", std::string{}));
    // The rows of the owning module's units that stand for the same name.
    std::map<std::string, std::vector<std::size_t>, std::less<>> owners;
    for (std::size_t n = 0; n < entries.size(); ++n) {
        detail::task_checkpoint(control);
        const auto& entry = entries[n];
        if (entry.sample.state == ReportState::DiscardedDuplicate || entry.value.value("derived", false)) continue;
        const auto name = entry.value.find("name");
        if (name == entry.value.end() || !name->is_string()) continue;
        const auto copies = discarded.find(name->get_ref<const std::string&>());
        if (copies == discarded.end() ||
            entry.sample.module != entries[copies->second.front()].value.value("owner_module_id", std::string{}))
            continue;
        owners[copies->first].push_back(n);
    }
    const auto note = [&](std::size_t n, std::string_view kind, const std::string& text) {
        auto& value = entries[n].value;
        value["annotations"].push_back(text);
        value["comdat_warnings"].push_back(std::string(kind));
    };
    for (const auto& [name, copies] : discarded) {
        detail::task_checkpoint(control);
        const auto& first = entries[copies.front()].value;
        const auto owner = first.value("owner_module_id", std::string{});
        const auto owner_name = first.value("owner_module_name", owner);
        const auto& rows = owners[name];
        Json units = Json::array();
        for (const auto n : copies) units.push_back(entries[n].sample.unit);
        if (!rows.empty() &&
            std::ranges::all_of(rows, [&](std::size_t n) { return entries[n].sample.state == ReportState::TargetOnly; })) {
            const auto text = "copy from " + objects[entries[copies.front()].sample.unit] + "; mapping says " + owner_name;
            for (const auto n : rows) note(n, "copy-from-another-object", text);
            for (const auto n : copies) note(n, "copy-from-another-object", text);
            out.push_back({{"kind", "copy-from-another-object"}, {"name", name}, {"owner_module_id", owner},
                           {"copy_units", units}, {"text", text}});
        }
        std::set<std::string> digests;
        std::vector<std::size_t> described;
        for (const auto& group : {&rows, &copies})
            for (const auto n : *group)
                if (const auto digest = entries[n].value.find("comdat_copy_sha256");
                    digest != entries[n].value.end() && digest->is_string()) {
                    digests.insert(digest->get<std::string>());
                    described.push_back(n);
                }
        if (digests.size() > 1) {
            const std::string text = "copies differ; link order decides";
            Json differing = Json::array();
            for (const auto n : described) {
                note(n, "copies-differ", text);
                differing.push_back(entries[n].sample.unit);
            }
            out.push_back({{"kind", "copies-differ"}, {"name", name}, {"owner_module_id", owner},
                           {"units", std::move(differing)}, {"text", text}});
        }
    }
    return out;
}
// The `action_required` items for scopes Capture::demote_unproven_exact changed, in row order, with the same text
// as their annotation. Read before summarize, which moves the rows into the report.
inline Json unproven_exact_actions(const std::vector<Entry>& entries)
{
    Json out = Json::array();
    for (const auto& entry : entries) {
        const auto found = entry.value.find("unproven_exact");
        if (found == entry.value.end() || !found->is_object())
            continue;
        out.push_back({{"kind", "unproven-exact"},
                       {"unit_id", entry.sample.unit},
                       {"id", entry.sample.id},
                       {"symbol_id", entry.value.value("symbol_id", Json(nullptr))},
                       {"name", entry.value.value("name", Json(nullptr))},
                       {"state", found->at("state")},
                       {"conditions", found->at("conditions")},
                       {"text", found->at("text")}});
    }
    return out;
}
// One text report line per unproven exact scope, at most 20, then the count of the rest.
inline std::string unproven_exact_text(const Json& actions)
{
    std::string text;
    std::size_t shown = 0;
    for (const auto& action : actions)
        if (shown++ < 20)
            text += action.at("text").get<std::string>() + "\n";
    if (shown > 20)
        text += "and " + std::to_string(shown - 20) + " more unproven exact scopes (listed under action_required)\n";
    return text;
}
// The text report's lines for rows that leave the denominator, so a score that moves because of them says why.
inline std::string set_aside_text(const ReportTotals& totals, const Json& unused_own, const Json& comdat_warnings)
{
    std::string text;
    const auto plural = [](std::size_t n, const char* one, const char* many) {
        return std::to_string(n) + ' ' + (n == 1 ? one : many);
    };
    if (const auto n = totals.states[static_cast<std::size_t>(ReportState::DiscardedDuplicate)])
        text += plural(n, "discarded COMDAT copy, ", "discarded COMDAT copies, ") +
                std::to_string(totals.discarded_duplicate_bytes) +
                " bytes (the mapping gives each name to another module; not scored)\n";
    if (const auto n = totals.states[static_cast<std::size_t>(ReportState::NotInOriginal)])
        text += plural(n, "row", "rows") + " marked not in the original (diff/own.csv), " +
                std::to_string(totals.not_in_original_bytes) + " bytes (not scored)\n";
    for (const auto& mark : unused_own)
        text += "Unused not-in-original mark " + mark.at("id").get<std::string>() + ": " +
                mark.at("object").get<std::string>() + ": " + mark.at("symbol").get<std::string>() + "\n";
    if (comdat_warnings.is_array() && !comdat_warnings.empty()) {
        std::size_t differ = 0, elsewhere = 0;
        for (const auto& warning : comdat_warnings)
            (warning.at("kind").get_ref<const Json::string_t&>() == "copies-differ" ? differ : elsewhere) += 1;
        text += "COMDAT copies: " + plural(differ, "name whose copies differ", "names whose copies differ") +
                " (link order decides); " + plural(elsewhere, "name", "names") +
                " whose only copy is outside the module in the mapping\n";
    }
    return text;
}
// Every unit's `_$E` pairing counts added up: how many rows paired by slot place, by use site and by name, how many
// names links refused, and why each slot target that has no slot pair has none.
inline Json initializer_pairing_totals(const Json& unit_rows)
{
    Json totals{{"slot_place", 0}, {"use_site", 0}, {"name", 0}, {"name_refused", 0}, {"no_pair", 0},
                {"slot_targets_by_name", Json::object()}};
    const auto add = [](Json& into, const Json& from) {
        for (const auto& [key, value] : from.items())
            if (value.is_number_unsigned()) into[key] = into.value(key, std::uint64_t{0}) + value.get<std::uint64_t>();
    };
    for (const auto& row : unit_rows) {
        const auto found = row.find("initializer_pairing");
        if (found == row.end() || !found->is_object()) continue;
        add(totals, *found);
        if (const auto causes = found->find("slot_targets_by_name"); causes != found->end() && causes->is_object())
            add(totals["slot_targets_by_name"], *causes);
    }
    return totals;
}
inline std::string initializer_pairing_text(const Json& totals)
{
    const auto n = [&](const char* key) { return totals.value(key, std::uint64_t{0}); };
    if (!n("slot_place") && !n("use_site") && !n("name") && !n("name_refused") && !n("no_pair")) return {};
    std::string text = "Dynamic initializers (_$E): " + std::to_string(n("slot_place")) + " paired by slot place, " +
                       std::to_string(n("use_site")) + " by use site, " + std::to_string(n("name")) + " by name; " +
                       std::to_string(n("name_refused")) +
                       (n("name_refused") == 1 ? " name refused because links place it elsewhere; "
                                               : " names refused because links place them elsewhere; ") +
                       std::to_string(n("no_pair")) + " without a pair\n";
    const auto& causes = totals.at("slot_targets_by_name");
    if (!causes.empty()) {
        text += "Slot targets without a slot pair:";
        bool first = true;
        for (const auto& [cause, count] : causes.items()) {
            auto label = cause;
            std::ranges::replace(label, '_', ' ');
            text += std::string(first ? " " : ", ") + std::to_string(count.get<std::uint64_t>()) + " " + label;
            first = false;
        }
        text += "\n";
    }
    return text;
}
// Whether a unit's rebuilt object reproduces it. `problems` are failures of this comparison's own inputs:
// a warning about the mapping says nothing about these bytes.
inline bool unit_comparison_complete(const ReportTotals& totals, bool object_read, bool problems, bool contracts_match)
{
    return totals.fully_matched && object_read && !problems && contracts_match;
}
// An object that couldn't be read might define anything, so a clean gate would claim what nobody checked.
// A unit with definitions that are all optional may simply not have been built, and a missing object says nothing there.
inline bool unread_object_blocks(const std::filesystem::path& file, bool unit_has_definitions)
{
    std::error_code error;
    return !unit_has_definitions || (!file.empty() && std::filesystem::exists(file, error));
}
// What both unit report writers say about the comparison itself. Each adds what only it knows.
inline Json comparison_settings(const Capture& capture, std::size_t row_limit, bool native_projections)
{
    const auto& comparison = capture.comparison;
    const auto& c = comparison.criteria;
    return {{"criteria",
             {{"name", c.name},
              {"mapped_address", c.mapped_address},
              {"data_value", c.data_value},
              {"addend", c.addend},
              {"storage", c.storage},
              {"type", c.type},
              {"relax_externals", c.relax_externals}}},
            {"instruction_limit", comparison.instruction_limit},
            {"alignment_cells", comparison.alignment_cells},
            {"generated_name_hint_version", generated_name_hint_version},
            {"data_record_scope_version", data_record_scope_version},
            {"rebuilt_record_profile", nullptr},
            {"weak_reference_rules",
             {{"version", weak_reference_rule_version},
              {"resolver_contracts", true},
              {"link_resolution", false},
              {"native_projections", native_projections}}},
            {"link_alias_rules", {{"version", link_alias_rule_version}}},
            {"absolute_reference_rules",
             {{"version", absolute_reference_rule_version},
              {"seh_fs_zero", true},
              {"toolchain", comparison.toolchain.empty() ? Json(nullptr) : Json(comparison.toolchain)}}},
            {"requested_padding", padding_policy_name(comparison.padding)},
            {"effective_padding", padding_policy_name(comparison.padding)},
            {"wider_objdiff_extents", false},
            {"show_padding", capture.show_padding},
            {"row_limit", row_limit},
            {"rounding", "unrounded numeric percentages; imperfect text display capped at 99.99"}};
}
// A unit's loaded object through its type servers and into the report's input budget, with what the row says
// about it. A type-server failure is the row's diagnostic, leaves the row without an input identity, and is kept
// in type_failure even when the budget then refuses the object.
template<class Available, class ApplyTypes>
void admit_unit_object(Json& row, std::optional<Object>& object, std::size_t& input_bytes, const Available& available,
                       std::string& type_failure, const ApplyTypes& apply_types)
{
    row["object_sha256"] = object->sha256();
    row["base_type_evidence"] = type_evidence_json(*object);
    try {
        object = apply_types(*object);
    } catch (const ValidationError& error) {
        type_failure = error.what();
        row["diagnostics"].push_back(type_failure);
    }
    if (object->retained_bytes() > available(input_bytes))
        throw ValidationError("Report aggregate object budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    input_bytes += object->retained_bytes();
    if (type_failure.empty())
        row["comparison_input_identity"] = object->comparison_identity();
    row["base_type_evidence"] = type_evidence_json(*object);
}
// A unit whose analysis stopped short or whose sizes are unconfirmed keeps the threshold gate closed.
// A complete comparison has neither, so it needs no exception here.
inline bool unit_blocks_gate(const ReportTotals& totals)
{
    return totals.included_scopes && (!totals.analysis_complete || !totals.extent_confirmed);
}
// Which object each unit was compared from, for the build identity.
inline Json build_inputs_json(const Json& unit_rows)
{
    Json build_inputs = Json::array();
    for (const auto& unit : unit_rows)
        build_inputs.push_back({{"unit_id", unit.at("id")},
                                {"object_sha256", unit.at("object_sha256")},
                                {"comparison_input_identity", unit.at("comparison_input_identity")}});
    return build_inputs;
}
} // namespace diffzilla::diff::report_detail
