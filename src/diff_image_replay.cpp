#include "diff_image_replay.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_report_json.hpp"
#include <algorithm>
#include "diff_image_dependencies_builder.hpp"
#include "project_read_access.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "json.hpp"
#include <limits>
#include <set>
namespace diffzilla::diff
{
namespace
{
bool rebind_settings(nlohmann::json& document, std::string_view previous, std::string_view current,
                     const ImageRevisionChanges& changes)
{
    auto& settings = document.at("settings");
    if (sha256(settings.dump()) != previous ||
        document.at("settings_sha256").get_ref<const std::string&>() != previous ||
        settings.at("configuration_sha256").get_ref<const std::string&>() != changes.before().diff_configuration().digest())
        return false;
    settings["configuration_sha256"] = changes.after().diff_configuration().digest();
    if (sha256(settings.dump()) != current)
        return false;
    document["settings_sha256"] = current;
    return true;
}
bool rebind_mask_bindings(nlohmann::json& symbols, const ImageRevisionChanges& changes,
                          const NativeTaskControl* control)
{
    const auto& previous = changes.before().diff_configuration().digest();
    const auto& current = changes.after().diff_configuration().digest();
    for (auto& row : symbols) {
        detail::task_checkpoint(control);
        const auto binding = row.find("mask_binding");
        if (binding == row.end())
            continue;
        const auto digest = binding->find("configuration_digest");
        if (digest == binding->end())
            return false;
        const auto* evidence = digest->get_ptr<const nlohmann::json::string_t*>();
        if (!evidence || *evidence != previous)
            return false;
        *digest = current;
    }
    return true;
}
bool same_problem(const DiffSettingsProblem& a, const DiffSettingsProblem& b)
{
    return std::tie(a.file, a.line, a.message, a.code, a.column, a.object_key) ==
           std::tie(b.file, b.line, b.message, b.code, b.column, b.object_key);
}
std::size_t header_end(std::string_view text, const NativeTaskControl* control)
{
    bool quoted = false, escaped = false;
    std::size_t depth = 0;
    constexpr std::string_view marker = R"(,"symbols":[)";
    for (std::size_t i = 0; i < text.size(); ++i) {
        if ((i & 65535) == 0)
            detail::task_checkpoint(control);
        const auto c = text[i];
        if (quoted) {
            if (escaped)
                escaped = false;
            else if (c == '\\')
                escaped = true;
            else if (c == '"')
                quoted = false;
        } else {
            if (depth == 1 && text.substr(i, marker.size()) == marker)
                return i;
            if (c == '"')
                quoted = true;
            else if (c == '{' || c == '[')
                ++depth;
            else if (c == '}' || c == ']') {
                if (!depth)
                    return std::string_view::npos;
                --depth;
            }
        }
    }
    return std::string_view::npos;
}
bool valid_competitions(const nlohmann::json& document, const ImageAnalysisContext& current,
                        const NativeTaskControl* control)
{
    using Json = nlohmann::json;
    std::map<std::string, std::set<std::string>, std::less<>> definitions;
    if (const auto groups = document.find("competitions"); groups != document.end()) {
        if (!groups->is_array()) return false;
        for (const auto& group : *groups) {
            detail::task_checkpoint(control);
            if (!group.is_object() || !group.contains("id") || !group["id"].is_string() ||
                !group.contains("definitions") || !group["definitions"].is_array()) return false;
            const auto& id = group["id"].get_ref<const std::string&>();
            if (!current.competitions) return false;
            const auto expected = current.competitions->find(id);
            if (expected == current.competitions->end() || group.dump() != expected->second || definitions.contains(id)) return false;
            auto& members = definitions[id];
            for (const auto& member : group["definitions"]) {
                detail::task_checkpoint(control);
                if (!member.contains("input") || !member.contains("member_identity") || !member.contains("base_symbol_index")) return false;
                members.insert(Json{member["input"], member["member_identity"], member["base_symbol_index"]}.dump());
            }
        }
    }
    if (current.competitions && !current.competitions->empty()) {
        if (!current.competition_inputs) return false;
        for (const auto& input : document.at("inputs")) {
            detail::task_checkpoint(control);
            const auto member = input.at("member_identity").is_null() ? std::string{} : input.at("member_identity").get<std::string>();
            const auto found = current.competition_inputs->find({input.at("path").get<std::string>(), member});
            if (found != current.competition_inputs->end())
                for (const auto& id : found->second)
                    if (!definitions.contains(id)) return false;
        }
    }
    std::set<std::string> referenced;
    for (const auto& row : document.at("symbols")) {
        detail::task_checkpoint(control);
        if (const auto at = row.find("competition"); at != row.end()) {
            if (!at->is_string()) return false;
            const auto& id = at->get_ref<const std::string&>();
            const auto group = definitions.find(id);
            if (group == definitions.end() || !row.contains("input") || !row.contains("member_identity") ||
                !row.contains("base_symbol_index") ||
                !group->second.contains(Json{row["input"], row["member_identity"], row["base_symbol_index"]}.dump())) return false;
            referenced.insert(id);
        }
    }
    return referenced.size() == definitions.size();
}
} // namespace
std::optional<ImageInputUpdate> replay_image_input(const ImageInputUpdate& public_input,
                                                   const ImageAnalysisContext& public_original,
                                                   const ImageAnalysisContext& public_current,
                                                   const ImageRevisionChanges& public_changes, std::size_t completed,
                                                   const NativeTaskControl* control)
{
    auto input = public_input;
    const auto original = public_original, current = public_current;
    const auto changes = public_changes;
    detail::task_checkpoint(control);
    if (!input.dependencies.matches_input(input.input_index) || !input.problem.empty() || !input.details.enabled() ||
        input.json.size() > 32 * 1024 * 1024 || input.details.report_sha256() != sha256(input.json) ||
        input.input_count != current.input_count || input.input_index >= current.input_count || !completed ||
        completed > current.input_count || original.input_count != current.input_count ||
        original.rejected_inputs != current.rejected_inputs || original.capture_sha256.empty() ||
        original.capture_sha256 != current.capture_sha256 || original.build_sha256 != current.build_sha256 ||
        original.locate != current.locate)
        return {};
    using Json = nlohmann::json;
    auto advanced = input.dependencies.advance(changes, control);
    if (!advanced)
        return {};
    const auto end = header_end(input.json, control);
    if (end == std::string_view::npos || end > 4 * 1024 * 1024)
        return {};
    auto header = Json::parse(input.json.substr(0, end) + "}");
    const auto model = changes.after();
    // JSON's scalar string comparison constructs a temporary in a noexcept
    // overload. Compare retained strings directly so allocation failure can
    // propagate through this adapter instead of terminating the process.
    const auto same_string = [](const Json& value, std::string_view expected) {
        const auto* text = value.get_ptr<const Json::string_t*>();
        return text && *text == expected;
    };
    if (!same_string(header.at("schema"), "diffzilla.image-input-progress") || header.at("schema_version") != image_progress_schema_version ||
        header.at("image_report_complete") != false || header.at("input_index") != input.input_index ||
        header.at("input_count") != input.input_count ||
        !same_string(header.at("build_sha256"), original.build_sha256) ||
        header.at("rejected_input_count") != current.rejected_inputs || header.at("locate_pending") != current.locate ||
        !same_string(header.at("project").at("id"), model.id()) ||
        !same_string(header.at("project").at("mapping_digest"), changes.before().mapping_digest()) ||
        !same_string(header.at("image").at("sha256"), model.image().sha256) ||
        header.at("image").at("base") != model.image().image_base)
        return {};
    if ((current.competitions || header.contains("competitions") || input.json.find("\"competition\":") != std::string::npos) &&
        !valid_competitions(Json::parse(input.json), current, control)) return {};
    if (!rebind_settings(header, original.settings_sha256, current.settings_sha256, changes))
        return {};
    header["project"]["mapping_digest"] = model.mapping_digest();
    header["normalization_source_completed_inputs"] = input.completed_inputs;
    header["normalization_reused"] = true;
    header["completed_inputs"] = completed;
    auto text = header.dump(-1, ' ', false, Json::error_handler_t::replace);
    if (text.empty() || text.back() != '}')
        throw ValidationError("Invalid replayed input header");
    text.pop_back();
    std::string updated_suffix;
    auto suffix = std::string_view(input.json).substr(end);
    if (original.settings_sha256 != current.settings_sha256) {
        auto document = Json::parse(input.json);
        auto& symbols = document.at("symbols");
        if (!rebind_mask_bindings(symbols, changes, control))
            return {};
        updated_suffix = R"(,"symbols":)" + report_json::dump(symbols, -1, "}");
        suffix = updated_suffix;
    }
    if (text.size() > 32 * 1024 * 1024 || suffix.size() > 32 * 1024 * 1024 - text.size())
        throw ExportLimitError("Replayed input manifest exceeds its byte limit");
    text.append(suffix);
    input.json = std::move(text);
    input.details = ImageCaptureBuilder::rebind(input.details, input.json, 576 * 1024 * 1024, control);
    input.dependencies = std::move(*advanced);
    input.inputs = current.inputs;
    input.inputs_reused = current.inputs_reused;
    input.completed_inputs = completed;
    if (input.comparisons_reused > std::numeric_limits<std::size_t>::max() - input.comparisons_computed)
        throw ValidationError("Replayed comparison accounting overflow");
    input.comparisons_reused += input.comparisons_computed;
    input.comparisons_computed = 0;
    if (input.normalizations_reused > std::numeric_limits<std::size_t>::max() - input.normalizations_computed)
        throw ValidationError("Replayed normalization accounting overflow");
    input.normalizations_reused += input.normalizations_computed;
    input.normalizations_computed = 0;
    detail::task_checkpoint(control);
    return input;
}
struct ImageReportDependencyData {
    std::vector<ImageInputDependencies> inputs;
    std::string report_sha256, text_sha256, capture_sha256, build_sha256, settings_sha256;
    std::size_t rejected_inputs = 0, ownership_disagreements = 0, not_built = 0, bytes = 4096;
    bool locate = false;
};
ImageInputDependencies ImageReportDependencies::for_input(std::size_t index) const
{
    return data_ && index < data_->inputs.size() ? data_->inputs[index] : ImageInputDependencies{};
}
std::size_t ImageReportDependencies::retained_bytes() const noexcept { return data_ ? data_->bytes : 0; }
ImageReportDependencies ImageDependencyBuilder::complete(const ProjectReadView& public_model,
                                                         const ImageModeReport& public_report,
                                                         const ImageAnalysisContext& public_context,
                                                         std::span<const ImageInputDependencies> public_inputs,
                                                         std::size_t limit, const NativeTaskControl* control)
{
    if (limit < 4096 || limit > 32 * 1024 * 1024)
        throw ValidationError("Image report dependency limit must be 4096..33554432 bytes");
    if (public_inputs.size() > 4096)
        return {};
    // Seal public arguments before invoking arbitrary progress callbacks.
    const auto model = public_model;
    const auto context = public_context;
    const auto details = public_report.details;
    const auto report_hash = sha256(public_report.json_bytes()), text_hash = sha256(public_report.text);
    const auto ownership = public_report.ownership_disagreements, not_built = public_report.not_built;
    const std::vector<ImageInputDependencies> inputs(public_inputs.begin(), public_inputs.end());
    detail::task_checkpoint(control);
    if (inputs.size() != context.input_count || context.capture_sha256.size() != 64 ||
        context.build_sha256.size() != 64 || context.settings_sha256.size() != 64 || !details.enabled() ||
        details.report_sha256() != report_hash)
        return {};
    std::size_t bytes = 4096 + inputs.size() * sizeof(ImageInputDependencies);
    if (bytes > limit)
        return {};
    for (std::size_t n = 0; n < inputs.size(); ++n) {
        detail::task_checkpoint(control);
        const auto& input = inputs[n];
        if (!input.matches_input(n) || !diffzilla::detail::ProjectReadAccess::same_source(input.source(), model) ||
            input.retained_bytes() > limit - bytes)
            return {};
        bytes += input.retained_bytes();
    }
    auto data = std::make_shared<ImageReportDependencyData>();
    data->inputs = inputs;
    data->report_sha256 = report_hash;
    data->text_sha256 = text_hash;
    data->capture_sha256 = context.capture_sha256;
    data->build_sha256 = context.build_sha256;
    data->settings_sha256 = context.settings_sha256;
    data->rejected_inputs = context.rejected_inputs;
    data->locate = context.locate;
    data->ownership_disagreements = ownership;
    data->not_built = not_built;
    data->bytes = bytes;
    ImageReportDependencies result;
    result.source_ = model;
    result.data_ = std::move(data);
    return result;
}
struct ImageReportReplayAccess {
    static std::optional<ImageModeReport> replay(const ImageModeReport& public_report,
                                                 const ImageAnalysisContext& public_context,
                                                 const ImageRevisionChanges& public_changes,
                                                 const NativeTaskControl* control)
    {
        // Own public captures before invoking arbitrary progress callbacks.
        auto report = public_report;
        const auto context = public_context;
        const auto changes = public_changes;
        const auto data = report.dependencies.data_;
        detail::task_checkpoint(control);
        if (!data || !changes.global_observations_unchanged() ||
            !diffzilla::detail::ProjectReadAccess::same_source(report.dependencies.source_, changes.before()) ||
            data->inputs.size() != context.input_count || data->rejected_inputs != context.rejected_inputs ||
            data->capture_sha256 != context.capture_sha256 || data->build_sha256 != context.build_sha256 ||
            data->locate != context.locate || !context.settings_problems ||
            !std::ranges::equal(report.settings_problems, *context.settings_problems, same_problem) ||
            data->report_sha256 != sha256(report.json_bytes()) || data->text_sha256 != sha256(report.text) ||
            report.details.report_sha256() != data->report_sha256 ||
            report.ownership_disagreements != data->ownership_disagreements || report.not_built != data->not_built)
            return {};
        if ((context.competitions || report.json_bytes().find("\"competitions\":") != std::string::npos ||
             report.json_bytes().find("\"competition\":") != std::string::npos) &&
            !valid_competitions(nlohmann::json::parse(report.json_bytes()), context, control)) return {};
        auto next = std::make_shared<ImageReportDependencyData>(*data);
        for (auto& input : next->inputs) {
            auto advanced = input.advance(changes, control);
            if (!advanced)
                return {};
            input = std::move(*advanced);
        }
        const auto model = changes.after();
        if (data->settings_sha256 != context.settings_sha256 ||
            changes.before().diff_configuration().digest() != model.diff_configuration().digest()) {
            // The proposal guard covers the entire mapping and configuration.
            // Review can request fresh proposals from the current source.
            report.name_proposals = {};
            auto document = nlohmann::json::parse(report.json_bytes());
            if (!rebind_settings(document, data->settings_sha256, context.settings_sha256, changes) ||
                !rebind_mask_bindings(document.at("symbols"), changes, control))
                return {};
            const auto settings = resolved_object_settings(model.diff_configuration(), model);
            for (auto& input : document.at("inputs")) {
                detail::task_checkpoint(control);
                const auto* unit = input.at("unit_id").get_ptr<const nlohmann::json::string_t*>();
                const auto setting = unit ? settings->units.find(*unit) : settings->units.end();
                input["unit_complete"] = setting != settings->units.end() && setting->second.complete;
            }
            report.spooled_json.reset();
            report.json = report_json::dump(document, 2, "\n");
            report.details = ImageCaptureBuilder::rebind(report.details, report.json, 576 * 1024 * 1024, control);
            next->report_sha256 = sha256(report.json);
            next->settings_sha256 = context.settings_sha256;
        }
        if (report.comparisons_reused > std::numeric_limits<std::size_t>::max() - report.comparisons_computed)
            throw ValidationError("Replayed report comparison accounting overflow");
        report.comparisons_reused += report.comparisons_computed;
        report.comparisons_computed = 0;
        if (report.normalizations_reused > std::numeric_limits<std::size_t>::max() - report.normalizations_computed)
            throw ValidationError("Replayed normalization accounting overflow");
        report.normalizations_reused += report.normalizations_computed;
        report.normalizations_computed = 0;
        report.objects_reused = report.objects_computed = report.objects_loaded = 0;
        report.inputs = context.inputs;
        report.inputs_reused = context.inputs_reused;
        report.dependencies.source_ = changes.after();
        report.dependencies.data_ = std::move(next);
        detail::task_checkpoint(control);
        return report;
    }
};
std::optional<ImageModeReport> replay_image_report(const ImageModeReport& report, const ImageAnalysisContext& current,
                                                   const ImageRevisionChanges& changes,
                                                   const NativeTaskControl* control)
{
    return ImageReportReplayAccess::replay(report, current, changes, control);
}
} // namespace diffzilla::diff
