#pragma once
#include "diff_image_mode.hpp"
#include "json.hpp"
#include <chrono>
#include <map>
#include <utility>

namespace diffzilla::diff {
class ImageObjectMappingSizes;
// Compiler names and native text can contain bytes that are not UTF-8.
std::string image_store_encode_bytes(std::string_view);
std::string image_store_decode_bytes(std::string_view);
// Mapping records only; does not prepare comparison indexes or read compiler outputs.
std::string image_annotation_free_revision_digest(const ProjectReadView&);
std::string image_mapping_revision_digest(const ProjectReadView&);
// The mapping digests of a store key: every record, the records a comparison reads, and those records with symbol
// sizes left to each object (the comparison digest when scoped_sizes is false). One pass over the mapping.
struct ImageRevisionDigests { std::string revision, comparison, objects; };
ImageRevisionDigests image_revision_digests(const ProjectReadView&, bool scoped_sizes);
// How many times the digests were computed from the records rather than reused for the same revision.
std::uint64_t image_revision_digest_passes() noexcept;
// The comparison digest on its own, as image_revision_digests computes it.
std::string image_comparison_revision_digest(const ProjectReadView&, bool scoped_sizes);
struct ImageStoreContext {
    std::string mapping_digest, image_sha256, criteria_preferences_digest, mask_policy_digest;
    std::string tool_identity, named_starts_digest, selection_digest;
    std::uint32_t pairing_version = image_pairing_policy_version, report_version = image_mode_report_version;
    std::string input_root, revision_digest;
    std::string library_paths_digest,report_settings_digest;
    std::string comparison_mapping_digest;
    std::string object_mapping_digest;
    std::string module_label_replay_digest;
    bool common_equals(const ImageStoreContext&) const;
    bool operator==(const ImageStoreContext&) const = default;
};
ImageStoreContext image_store_context(const ProjectReadView&, const PeImage&, const ImageModeOptions&, std::string tool);
struct ImageStoreKey {
    ImageStoreContext context;
    ImageObjectStamp stamp;
    std::string content_sha256;
    std::string library_paths_digest;
    TypeServerDiscovery type_discovery;
    ImageStoreKey() = default;
    ImageStoreKey(ImageStoreContext c,ImageObjectStamp s,std::string content)
        :context(std::move(c)),stamp(std::move(s)),content_sha256(std::move(content)),library_paths_digest(stamp.member.empty()?std::string{}:context.library_paths_digest){}
    ImageStoreKey(ImageStoreContext c,ImageObjectStamp s,std::string content,std::string libraries)
        :context(std::move(c)),stamp(std::move(s)),content_sha256(std::move(content)),library_paths_digest(std::move(libraries)){}
    bool operator==(const ImageStoreKey& other) const {
        return context.common_equals(other.context) && stamp == other.stamp && content_sha256 == other.content_sha256 &&
            library_paths_digest == other.library_paths_digest && type_discovery == other.type_discovery;
    }
};
struct ImageStoredObject {
    ImageStoreKey key;
    nlohmann::json rows, defined_names, figures, dependency_proof, previous_differing;
};
struct ImageStoredResults {
    std::vector<ImageStoredObject> entries;
    ImageModeReport report;
    std::string relabel_base_mapping_digest, report_json_sha256;
    bool library_paths_changed = false,settings_changed = false;
    bool module_labels_replayed = false;
};
struct ImageStoreWork {
    using Duration = std::chrono::nanoseconds;
    Duration scan{}, previous_manifest{}, previous_objects{}, serialize{}, hash{},
        check_files{}, write{}, publish_files{}, manifest{}, prune{}, history{}, sources{};
    std::size_t objects_serialized = 0, objects_reused = 0, bytes_written = 0;
    // Objects whose saved record was kept because the digest of its parts matched, without reading it.
    std::size_t entries_unchanged = 0;
    // The score history projection was dropped during the scan because it could not fit its size limit.
    bool history_over_limit = false;
};
// Disk limits of the result folder. Whole-object results ("fragments") have their own limit, so that saving the
// other files never pushes them out.
inline constexpr std::uintmax_t image_store_file_limit = 512ull * 1024 * 1024;
inline constexpr std::uintmax_t image_store_fragment_limit = 512ull * 1024 * 1024;
// Work of the whole-object results saved while comparing, for tests and timings.
struct ImageStoreFragmentWork {
    std::size_t written = 0, already_saved = 0, refused = 0;
    std::uintmax_t bytes = 0;
};
class ImageResultStore {
  public:
    // Accept a project root, its .local folder, or the complete standard cache folder.
    explicit ImageResultStore(std::filesystem::path root, ImageStoreContext);
    const std::filesystem::path& directory() const noexcept { return directory_; }
    const ImageStoreContext& store_context() const noexcept { return context_; }
    // A caller with the verified report already parsed can supply its digest.
    // The file is still checked, and the returned report JSON is empty on a digest match.
    // With an input root, results whose object stamps no longer match the files there (see stale()) are refused
    // before any saved file is read.
    std::optional<ImageStoredResults> load(bool metadata_only = false, const NativeTaskControl* = nullptr,
                                           bool allow_saved_labels = false, std::string_view parsed_report = {},
                                           const ProjectReadView* label_revision = nullptr,
                                           const std::filesystem::path* input_root = nullptr) const;
    // History only: never grants row reuse or reads compiler outputs.
    std::shared_ptr<const std::string> previous_report(const NativeTaskControl* = nullptr,
                                                      bool use_history_projection = false) const;
    std::optional<ImageStoredObject> load(const ImageStoreKey&) const;
    // Current compiler-name facts for GUI rename review. Selection/tool keys may
    // differ; mapping/image identities and every file stamp must still match.
    std::vector<ImageStoredObject> name_review_evidence(const std::filesystem::path& input_root) const;
    // Checks object stamps, the stamps of discovered and refused PDBs, and whether a discovery candidate has appeared.
    static std::vector<bool> stale(const ImageStoredResults&, const std::filesystem::path& input_root, std::size_t* work = nullptr);
    // Only a comparison's completed input callback supplies entries. With the comparison's mapping, the
    // update's whole-object result is saved at once, so a later refresh can load it even when the memory limit
    // dropped it. finish() lists it only if the report completes.
    void put(const ImageInputUpdate&, const ProjectReadView* source = nullptr, const NativeTaskControl* = nullptr);
    const ImageStoreFragmentWork& fragment_work() const noexcept { return fragment_work_; }
    // The optional digest must come from sealing these exact report bytes.
    void finish(const ImageModeReport&, bool retain_inputs = false, const NativeTaskControl* = nullptr,
                ImageStoreWork* = nullptr, std::string_view sealed_report_sha256 = {});
    // Create module leaves out what it can't read. A comparison with such an input is saved only after this.
    void accept_unreadable() noexcept { accept_unreadable_ = true; }
    void remember_label_inputs(const ImageStoredResults&);
    // The background writer and a future label replay read the same immutable input metadata.
    std::shared_ptr<const ImageResultStore> share_label_basis();
    std::size_t pending_bytes() const noexcept { return pending_bytes_; }
    std::vector<ImageStoredObject> label_input_evidence() const;
    // The caller has proved score equivalence and supplied the report for this store's exact mapping key.
    bool prepare_label_inputs(const ImageResultStore& basis, const NativeTaskControl*);
    ImageInputSnapshot load_inputs(const ProjectReadView&, const NativeTaskControl* = nullptr) const;
    decltype(ImageModeOptions::load_object_result) object_loader(const ProjectReadView&, const NativeTaskControl*) const;
    std::size_t work() const noexcept { return work_; }

  private:
    struct PendingObject {
        ImageStoreKey key;
        std::string defined_names, dependency_proof;
    };
    std::filesystem::path directory_;
    ImageStoreContext context_;
    using PendingObjects = std::map<std::pair<std::string, std::string>, PendingObject>;
    PendingObjects pending_;
    std::shared_ptr<const PendingObjects> shared_pending_;
    const PendingObjects& pending_objects() const noexcept { return shared_pending_ ? *shared_pending_ : pending_; }
    std::vector<ImageStoreKey> label_inputs_;
    struct Fragment {
        std::string object, sizes, address;
        std::uintmax_t bytes = 0;
    };
    using Fragments = std::map<std::pair<std::string, std::string>, Fragment>;
    void save_fragment(const ImageInputUpdate&, const ProjectReadView&, const NativeTaskControl*);
    // Saved during this comparison; the manifest lists those whose input completed.
    Fragments fragments_;
    // The last manifest's results for this object mapping, read once when the first object finishes.
    std::shared_ptr<const Fragments> saved_fragments_;
    std::shared_ptr<const ImageObjectMappingSizes> fragment_sizes_;
    std::uintmax_t fragment_bytes_ = 0;
    ImageStoreFragmentWork fragment_work_;
    std::size_t pending_bytes_ = 0;
    bool pending_over_limit_ = false, accept_unreadable_ = false;
    bool relabelled_ = false;
    mutable std::size_t work_ = 0;
};
} // namespace diffzilla::diff
