#include "diff_project_bytes.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "data_view.hpp"
#include "source_classification.hpp"
#include "switch_storage_v2.hpp"
#include "project_read_access.hpp"
#include <algorithm>
namespace diffzilla::diff
{
void ProjectByteCache::reset() noexcept
{
    data_revision_ = {};
    classification_revision_ = {};
    storage_revision_ = {};
    weak_revision_ = {};
    patches_.reset();
    metadata_ = {};
    project_.clear();
    image_.clear();
    image_sha256_.clear();
    ready_ = false;
    schema_ = 0;
    metadata_proof_ = false;
    data_views_ = false;
    classifications_ = false;
    storage_ = false;
    weak_ = false;
    changed_ = false;
}
std::shared_ptr<const PostLinkPatchSet> ProjectByteCache::capture(const ProjectReadView& supplied, const PeImage& image,
                                                                  const NativeTaskControl* requested)
{
    const auto model = supplied;
    ready_ = false;
    struct Failed {
        ProjectReadView& proof;
        ProjectReadView& classification;
        ProjectReadView& storage;
        ProjectReadView& weak;
        const bool& ready;
        ~Failed()
        {
            if (!ready) {
                proof = {};
                classification = {};
                storage = {};
                weak = {};
            }
        }
    } failed{data_revision_, classification_revision_, storage_revision_, weak_revision_, ready_};
    if (!detail::ProjectReadAccess::same_source(data_revision_, model))
        data_revision_ = {};
    if (!detail::ProjectReadAccess::same_source(classification_revision_, model))
        classification_revision_ = {};
    if (!detail::ProjectReadAccess::same_source(storage_revision_, model))
        storage_revision_ = {};
    if (!detail::ProjectReadAccess::same_source(weak_revision_, model)) weak_revision_ = {};
    NativeTaskControl control;
    if (requested)
        control.stop_token = requested->stop_token;
    const auto& silent = control;
    detail::task_checkpoint(&control);
    if (!model.structurally_validated())
        throw ValidationError("Compiler bytes require a validated mapping");
    const auto feature = std::ranges::find_if(model.required_features(),
                                              [](const auto& entry) { return entry.first == "post-link-patches"; });
    if (feature == model.required_features().end()) {
        reset();
        return {};
    }
    if (model.schema_version() != 3 || feature->second != 1)
        throw ValidationError("Unsupported compiler-byte mapping feature");
    if (image.sha256() != model.image().sha256 || image.image_base() != model.image().image_base ||
        image.image_size() != model.image().image_size)
        throw ValidationError("Compiler bytes require the mapping's verified original image");
    const auto rows = model.extra_tables();
    if (patches_ && project_ == model.id() && image_ == model.image().id && image_sha256_ == image.sha256() &&
        schema_ == model.schema_version() && detail::ProjectReadAccess::retained(rows) &&
        detail::ProjectReadAccess::same_retained_rows(metadata_, rows)) {
        ++work_.hits;
    } else {
        // Do not hold two potentially large captures while constructing a miss.
        reset();
        constexpr std::size_t overhead = 16384, maximum = 512 * 1024 * 1024;
        if (working_bytes_ > maximum || working_bytes_ < 65536 + overhead || model.id().size() > 4096 ||
            model.image().id.size() > 4096)
            throw ValidationError("Compiler-byte cache admission exhausted");
        PostLinkMappingLimits model_limits;
        model_limits.working_bytes = std::min(model_limits.working_bytes, working_bytes_ - overhead);
        const auto source = post_link_mapping(model, model_limits, &silent);
        if (source.retained_bytes() > working_bytes_ - overhead ||
            working_bytes_ - overhead - source.retained_bytes() < 4096)
            throw ValidationError("The compiler-byte cache exceeded the input limit");
        PostLinkLimits limits;
        limits.working_bytes = std::min(limits.working_bytes, working_bytes_ - overhead - source.retained_bytes());
        auto captured = capture_post_link_patches(image, source.image_sha256(), source.patches(), limits, &silent);
        bool metadata_proof = false, data_views = false, classifications = false, storage = false, weak = false, changed = false;
        for (const auto& table : rows) {
            detail::task_checkpoint(&silent);
            if (!table.path.starts_with("evidence/"))
                continue;
            for (const auto& row : table.rows) {
                detail::task_checkpoint(&silent);
                if (row.size() < 2)
                    continue;
                data_views |= row[1].starts_with("ordinary-data-view-v");
                classifications |= row[1].starts_with("reference-source-classification-v");
                storage |= row[1] == "function-owned-switch-storage-v2" ||
                           row[1] == "function-owned-comparison-storage-v1";
                weak |= is_weak_evidence_kind(row[1]);
                metadata_proof |= detail::post_link_proof_evidence_kind(row[1]);
            }
        }
        for (const auto& record : captured.records()) {
            detail::task_checkpoint(&silent);
            if (!record.preimage_sha256 || *record.preimage_sha256 != record.observed_sha256) {
                changed = true;
                break;
            }
        }
        auto owned = std::make_shared<const PostLinkPatchSet>(std::move(captured));
        auto project_id = model.id(), image_id = model.image().id, digest = model.image().sha256;
        metadata_ = rows;
        project_ = std::move(project_id);
        image_ = std::move(image_id);
        image_sha256_ = std::move(digest);
        schema_ = model.schema_version();
        metadata_proof_ = metadata_proof;
        data_views_ = data_views;
        classifications_ = classifications;
        storage_ = storage;
        weak_ = weak;
        changed_ = changed;
        patches_ = std::move(owned);
        ++work_.captures;
    }
    if (data_views_) {
        if (detail::ProjectReadAccess::same_retained_header(data_revision_, model) &&
            detail::ProjectReadAccess::same_source(data_revision_, model)) {
            ++work_.data_hits;
        } else {
            data_revision_ = {};
            detail::ScopedDataViewAdmission admission(working_bytes_);
            ++work_.data_checks;
            (void)detail::ordinary_data_views_with_bytes(model, image, patches_, &silent);
            detail::task_checkpoint(&control);
            data_revision_ = model;
        }
    }
    if (classifications_) {
        if (detail::ProjectReadAccess::same_retained_header(classification_revision_, model) &&
            detail::ProjectReadAccess::same_source(classification_revision_, model))
            ++work_.classification_hits;
        else {
            classification_revision_ = {};
            detail::ScopedSourceClassificationAdmission admission(working_bytes_);
            ++work_.classification_checks;
            (void)detail::reference_source_classifications_with_bytes(model, image, patches_, &silent);
            detail::task_checkpoint(&control);
            classification_revision_ = model;
        }
    }
    if (storage_) {
        if (detail::ProjectReadAccess::same_retained_header(storage_revision_, model) &&
            detail::ProjectReadAccess::same_source(storage_revision_, model))
            ++work_.storage_hits;
        else {
            storage_revision_ = {};
            ++work_.storage_checks;
            detail::verify_function_storage_with_bytes(model, image, patches_, working_bytes_, &silent);
            detail::task_checkpoint(&control);
            storage_revision_ = model;
        }
    }
    if (weak_) {
        if (detail::ProjectReadAccess::same_retained_header(weak_revision_, model) &&
            detail::ProjectReadAccess::same_source(weak_revision_, model)) ++work_.weak_hits;
        else {
            weak_revision_ = {};
            ++work_.weak_checks;
            (void)detail::weak_externals_with_bytes(model, image, patches_, {}, working_bytes_, &silent);
            detail::task_checkpoint(&control);
            weak_revision_ = model;
        }
    }
    if (changed_ && metadata_proof_)
        throw ValidationError("post-link-proof-basis: changed or unknown preimages require compiler-view replay of "
                              "mappings with verification records");
    const auto result = patches_;
    detail::task_checkpoint(&control);
    ready_ = true;
    return result;
}
} // namespace diffzilla::diff
