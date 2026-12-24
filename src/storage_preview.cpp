#include "storage_preview.hpp"

#include "compiler_proof_bytes.hpp"
#include "source_classification.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/task.hpp"

#include "json.hpp"

#include <algorithm>

namespace diffzilla::detail {

void validate_storage_preview_prerequisites(const Project& input, std::span<const Operation> prerequisites,
                                            const NativeTaskControl* control)
{
    for (const auto& operation : prerequisites) {
        if (const auto* metadata = std::get_if<MetadataOperation>(&operation.data())) {
            bool existing_proof = false;
            if (metadata->kind == MetadataKind::Evidence) {
                for (const auto& table : input.extra_tables) {
                    detail::task_checkpoint(control);
                    if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
                    for (const auto& row : table.rows)
                        if (row.size() > 1 && row[0] == metadata->id
                            && (row[1].starts_with("function-owned-switch-storage-v") || row[1].starts_with("function-owned-comparison-storage-v") || row[1].starts_with("reference-source-classification-v"))) existing_proof = true;
                }
            }
            const auto kind = metadata->fields.find("kind");
            if (existing_proof || (kind != metadata->fields.end() && (kind->second.starts_with("function-owned-switch-storage-v") || kind->second.starts_with("function-owned-comparison-storage-v") || kind->second.starts_with("reference-source-classification-v"))))
                throw ValidationError("Preview prerequisites cannot install ownership verification records");
        }
    }
}

SwitchStoragePreview preview_storage(ProjectSnapshot base, const Project& input, const PeImage& image,
    SwitchStoragePreview result, std::string_view proposed_detail, std::span<const Operation> prerequisites,
    bool strict_v2, const NativeTaskControl* control, void (*replace_input)(Project&, const Project&))
{
    using Json = nlohmann::json;
    NativeTaskControl observer;
    if (control)
        observer = *control;
    NativeTaskControl quiet;
    quiet.stop_token = observer.stop_token;
    const auto* callbacks = control ? &observer : nullptr;
    bool classification_preview = false;
    bool compiler_preview = input.required_features.contains("post-link-patches");
    if (compiler_preview) {
        control = &quiet;
        result.compiler_basis = input.required_features.contains("post-link-patches");
    }
    detail::task_checkpoint(control);
    for (const auto& operation : prerequisites) {
        detail::task_checkpoint(control);
        if (const auto* metadata = std::get_if<MetadataOperation>(&operation.data());
            metadata && metadata->kind == MetadataKind::Evidence) {
            const auto kind = metadata->fields.find("kind");
            if (kind != metadata->fields.end() && is_post_link_evidence_kind(kind->second))
                compiler_preview = true;
        }
    }
    if (compiler_preview)
        control = &quiet;
    result.input_digest = prepare_project_changes(base, input, "Switch preview input guard").after_digest();
    result.image_sha256 = image.sha256();
    verify_project_image(input.image, image);
    try {
        const auto contract = detail::storage_proposal_contract(proposed_detail, control);
        if (strict_v2 && !contract.empty()) throw ValidationError("Choose a strict v2 switch storage descriptor");
        classification_preview = contract == "reference-source-classification-v1";
        if (classification_preview) {
            control = &quiet;
            result.compiler_basis = input.required_features.contains("post-link-patches");
        }
        ProjectEditor candidate(std::move(base), false);
        candidate.apply("Switch preview private recorded input", [&](Project& value) {
            if (replace_input) replace_input(value, input);
            // Replace the proposed owner relation only in this private copy.
            // Its old digest must not block reviewed prerequisite preparation.
            for (auto& table : value.extra_tables) {
                detail::task_checkpoint(control);
                if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
                std::erase_if(table.rows, [&](const auto& row) {
                    return row.size() == 6 && (row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1" || row[1] == "reference-source-classification-v1")
                        && row[2] == result.owner_id;
                });
            }
        }, control, &image);
        if (!prerequisites.empty())
            (void)apply_operations(candidate, prerequisites, "Switch preview reviewed prerequisites",
                std::nullopt, &image, control);
        result.compiler_basis = candidate.draft().required_features.contains("post-link-patches");
        const auto compiler = detail::capture_compiler_proof_bytes(candidate.draft(), image, control);
        if (compiler)
            result.compiler_patch_set_sha256 = compiler->sha256();
        detail::ScopedCompilerProofBytes source(candidate.draft(), image, compiler);
        if (classification_preview)
            result.detail = detail::prepare_reference_source_classification_v1(
                candidate.draft(), image, result.owner_id, proposed_detail, control);
        else
            result.detail = !contract.empty()
                                ? prepare_function_comparison_storage_v1(candidate.draft(), image, result.owner_id,
                                                                         proposed_detail, control)
                                : prepare_function_switch_storage_v2(candidate.draft(), image, result.owner_id,
                                                                     proposed_detail, control);
        const auto canonical = Json::parse(result.detail);
        result.dependency_digest = canonical.at("dependency_digest").get<std::string>();
        result.ready = true;
    } catch (const ServiceError&) { throw; }
    catch (const ExportLimitError&) { throw; }
    catch (const ValidationError& error) {
        result.detail.clear(); result.dependency_digest.clear();
        result.refusals.push_back(error.what());
    }
    detail::task_checkpoint(control);
    if (classification_preview || compiler_preview) {
        detail::task_progress(callbacks, classification_preview ? "source-classification-preview-owned"
                                                               : "storage-proof-preview-owned", 1, 1);
        detail::task_checkpoint(callbacks);
    }
    return result;
}

} // namespace diffzilla::detail
