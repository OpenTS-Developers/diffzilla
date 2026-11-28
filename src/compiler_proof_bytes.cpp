#include "compiler_proof_bytes.hpp"
#include "project_read_access.hpp"
#include "sha256.hpp"
#include <algorithm>
namespace diffzilla::detail
{
namespace
{
template <class P> bool enabled(const P& header)
{
    const auto feature = std::ranges::find_if(header.required_features,
                                              [](const auto& cell) { return cell.first == "post-link-patches"; });
    if (feature == header.required_features.end())
        return false;
    if (header.schema_version != 3 || feature->second != 1)
        throw ValidationError("Unsupported feature or schema for compiler-byte verification");
    return true;
}
template <class P> std::string declarations(const P& p, const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (!enabled(p))
        return {};
    using Row = std::vector<std::string>;
    std::vector<const Row*> patches;
    for (const auto& table : p.extra_tables)
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                task_checkpoint(control);
                if (row.size() != 6 || row[1] != "post-link-patch-v1")
                    continue;
                if (patches.size() >= 65536)
                    throw ExportLimitError("Compiler-byte verification exceeded the declaration count limit");
                for (const auto& cell : row)
                    if (cell.size() > 4096)
                        throw ExportLimitError("Compiler-byte verification exceeded the declaration cell limit");
                patches.push_back(&row);
            }
    std::ranges::sort(patches, {}, [](const auto* row) -> const std::string& { return (*row)[0]; });
    Sha256 hash;
    for (const auto* row : patches) {
        task_checkpoint(control);
        hash.update(std::to_string(row->size()) + ";");
        for (const auto& cell : *row) {
            task_checkpoint(control);
            hash.update(std::to_string(cell.size()) + ":");
            hash.update(cell);
        }
    }
    return hash.finish();
}
template <class P, class H>
std::shared_ptr<const PostLinkPatchSet> capture(const P& p, const H& header, const PeImage& image,
                                                const NativeTaskControl* requested, std::size_t working)
{
    NativeTaskControl silent;
    if (requested)
        silent.stop_token = requested->stop_token;
    task_checkpoint(&silent);
    if (!enabled(header))
        return {};
    if (image.sha256() != header.image.sha256 || image.image_base() != header.image.image_base ||
        image.image_size() != header.image.image_size)
        throw ValidationError("The image used to verify compiler bytes does not match the mapping");
    constexpr std::size_t overhead = 16384, maximum = 512 * 1024 * 1024;
    if (working > maximum || working < 65536 + overhead)
        throw ExportLimitError("Reading compiler bytes exceeded the input limit");
    PostLinkMappingLimits model_limits;
    model_limits.working_bytes = std::min(model_limits.working_bytes, working - overhead);
    const auto source = post_link_mapping(p, model_limits, &silent);
    if (source.retained_bytes() > working - overhead || working - overhead - source.retained_bytes() < 4096)
        throw ExportLimitError("Reading compiler bytes exceeded the input limit");
    PostLinkLimits limits;
    limits.working_bytes = std::min(limits.working_bytes, working - overhead - source.retained_bytes());
    return std::make_shared<const PostLinkPatchSet>(
        capture_post_link_patches(image, source.image_sha256(), source.patches(), limits, &silent));
}
} // namespace
std::string compiler_proof_declaration_digest(const Project& p, const NativeTaskControl* control)
{
    return declarations(p, control);
}
std::string compiler_proof_declaration_digest(const ProjectReadFields& p, const NativeTaskControl* control)
{
    return declarations(p, control);
}
std::string compiler_proof_declaration_digest(const ProjectReadView& supplied, const NativeTaskControl* control)
{
    const auto model = supplied;
    if (!model.structurally_validated())
        throw ValidationError("The compiler-byte digest requires a validated mapping");
    return declarations(ProjectReadFields(model), control);
}
thread_local const ScopedCompilerProofBytes* ScopedCompilerProofBytes::current_ = nullptr;
ScopedCompilerProofBytes::ScopedCompilerProofBytes(const Project& p, const PeImage& image,
                                                   std::shared_ptr<const PostLinkPatchSet> bytes)
    : project_(&p), image_(&image), bytes_(std::move(bytes)), previous_(current_)
{
    if (bool(bytes_) != enabled(p) || image.sha256() != p.image.sha256 || image.image_base() != p.image.image_base ||
        image.image_size() != p.image.image_size || (bytes_ && bytes_->image_sha256() != image.sha256()))
        throw ValidationError("The compiler-byte check used a different mapping or image");
    current_ = this;
}
ScopedCompilerProofBytes::~ScopedCompilerProofBytes() { current_ = previous_; }
const std::shared_ptr<const PostLinkPatchSet>* ScopedCompilerProofBytes::lookup(const Project& p,
                                                                                const PeImage& image) noexcept
{
    for (auto* scope = current_; scope; scope = scope->previous_)
        if (scope->project_ == &p && scope->image_ == &image)
            return &scope->bytes_;
    return nullptr;
}
std::shared_ptr<const PostLinkPatchSet> capture_compiler_proof_bytes(const Project& p, const PeImage& image,
                                                                     const NativeTaskControl* control,
                                                                     std::size_t working)
{
    task_checkpoint(control);
    if (const auto* shared = ScopedCompilerProofBytes::lookup(p, image)) {
        constexpr std::size_t overhead = 16384, maximum = 512 * 1024 * 1024;
        if (*shared &&
            (working > maximum || working < 65536 + overhead || (*shared)->retained_bytes() > working - overhead))
            throw ExportLimitError("Reading compiler bytes exceeded the input limit");
        return *shared;
    }
    return capture(p, p, image, control, working);
}
std::shared_ptr<const PostLinkPatchSet> capture_compiler_proof_bytes(const ProjectReadView& supplied,
                                                                     const PeImage& image,
                                                                     const NativeTaskControl* control,
                                                                     std::size_t working)
{
    const auto model = supplied;
    if (!model.structurally_validated())
        throw ValidationError("Reading compiler bytes requires a validated mapping");
    return capture(model, ProjectReadFields(model), image, control, working);
}
} // namespace diffzilla::detail
