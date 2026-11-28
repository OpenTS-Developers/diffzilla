#pragma once
#include "diff_image_mode.hpp"
#include "json.hpp"
#include <map>
#include <utility>

namespace diffzilla::diff {
// Compiler names and native text can contain bytes that are not UTF-8.
std::string image_store_encode_bytes(std::string_view);
std::string image_store_decode_bytes(std::string_view);
// Metadata only. A stamp decides whether to capture again, never content identity.
ImageObjectStamp image_object_stamp(const std::filesystem::path&, std::string path, std::string member = {});
// Mapping records only; does not prepare comparison indexes or read compiler outputs.
std::string image_mapping_revision_digest(const ProjectReadView&);
struct ImageStoreContext {
    std::string mapping_digest, image_sha256, criteria_preferences_digest, mask_policy_digest;
    std::string tool_identity, named_starts_digest, selection_digest;
    std::uint32_t pairing_version = image_pairing_policy_version, report_version = image_mode_report_version;
    std::string input_root, revision_digest;
    std::string library_paths_digest,report_settings_digest;
    bool common_equals(const ImageStoreContext&) const;
    bool operator==(const ImageStoreContext&) const = default;
};
ImageStoreContext image_store_context(const ProjectReadView&, const PeImage&, const ImageModeOptions&, std::string tool);
struct ImageStoreKey {
    ImageStoreContext context;
    ImageObjectStamp stamp;
    std::string content_sha256;
    std::string library_paths_digest;
    ImageStoreKey() = default;
    ImageStoreKey(ImageStoreContext c,ImageObjectStamp s,std::string content)
        :context(std::move(c)),stamp(std::move(s)),content_sha256(std::move(content)),library_paths_digest(stamp.member.empty()?std::string{}:context.library_paths_digest){}
    ImageStoreKey(ImageStoreContext c,ImageObjectStamp s,std::string content,std::string libraries)
        :context(std::move(c)),stamp(std::move(s)),content_sha256(std::move(content)),library_paths_digest(std::move(libraries)){}
    bool operator==(const ImageStoreKey& other) const { return context.common_equals(other.context) && stamp==other.stamp && content_sha256==other.content_sha256 && library_paths_digest==other.library_paths_digest; }
};
struct ImageStoredObject {
    ImageStoreKey key;
    nlohmann::json rows, defined_names, figures, dependency_proof, previous_differing;
    nlohmann::json retained_input;
};
struct ImageStoredResults {
    std::vector<ImageStoredObject> entries;
    ImageModeReport report;
    std::string input_snapshot;
    bool library_paths_changed = false,settings_changed = false;
};
class ImageResultStore {
  public:
    // Accept a project root, its .local folder, or the complete standard cache folder.
    explicit ImageResultStore(std::filesystem::path root, ImageStoreContext);
    const std::filesystem::path& directory() const noexcept { return directory_; }
    std::optional<ImageStoredResults> load(bool metadata_only = false) const;
    // History only: never grants row reuse or reads compiler outputs.
    std::shared_ptr<const std::string> previous_report() const;
    std::optional<ImageStoredObject> load(const ImageStoreKey&) const;
    // Current compiler-name facts for GUI rename review. Selection/tool keys may
    // differ; mapping/image identities and every file stamp must still match.
    std::vector<ImageStoredObject> name_review_evidence(const std::filesystem::path& input_root) const;
    // Filesystem size/time checks only; the caller owns the input-root selection.
    static std::vector<bool> stale(const ImageStoredResults&, const std::filesystem::path& input_root, std::size_t* work = nullptr);
    // Only a comparison's completed input callback supplies entries.
    void put(const ImageInputUpdate&, bool retain_input = false);
    void finish(const ImageModeReport&, bool retain_inputs = false);
    ImageInputSnapshot load_inputs(const ProjectReadView&, const NativeTaskControl* = nullptr) const;
    std::size_t work() const noexcept { return work_; }

  private:
    std::filesystem::path directory_;
    ImageStoreContext context_;
    std::map<std::pair<std::string, std::string>, ImageStoredObject> pending_;
    mutable std::size_t work_ = 0;
};
} // namespace diffzilla::diff
