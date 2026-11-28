#include "export_bytes.hpp"
#include "compiler_proof_bytes.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/replicated.hpp"
#include <algorithm>
#include <limits>
namespace diffzilla::detail
{
namespace
{
void reserve(std::uint64_t& used, std::uint64_t bytes, std::uint64_t maximum)
{
    if (used > maximum || bytes > maximum - used)
        throw ExportLimitError("Compiler-byte export exceeds staging admission");
    used += bytes;
}
bool proof_bearing(const Project& p, const NativeTaskControl* control)
{
    for (const auto& table : p.extra_tables) {
        task_checkpoint(control);
        if (!table.path.starts_with("evidence/"))
            continue;
        for (const auto& row : table.rows) {
            task_checkpoint(control);
            if (row.size() < 2)
                continue;
            if (post_link_proof_evidence_kind(row[1]))
                return true;
        }
    }
    return false;
}
struct MappingAdmission {
    std::uint64_t used;
    PostLinkMappingLimits limits;
};
MappingAdmission admit_mapping(const Project& p, const PeImage& image, std::uint64_t staging, std::uint64_t held,
                               const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (image.sha256() != p.image.sha256 || image.image_base() != p.image.image_base ||
        image.image_size() != p.image.image_size)
        throw ValidationError("Compiler-byte export image does not match the mapping");
    std::uint64_t used = held;
    reserve(used, image.bytes().size(), staging);
    reserve(used, project_model_bytes(p), staging);
    const auto records = p.symbols.size() + p.references.size() + p.contributions.size() + p.fold_groups.size() +
                         p.fold_members.size() + p.fold_emissions.size() + p.fold_choices.size() +
                         p.comparison_units.size() + p.types.size();
    if (records > std::numeric_limits<std::uint64_t>::max() / 192)
        throw ExportLimitError("Compiler-byte index accounting overflow");
    reserve(used, records * 192, staging);
    PostLinkMappingLimits model_limits;
    model_limits.working_bytes =
        static_cast<std::size_t>(std::min<std::uint64_t>(model_limits.working_bytes, staging - used));
    if (model_limits.working_bytes < 65536)
        throw ExportLimitError("Compiler-byte mapping admission is exhausted");
    return {used, model_limits};
}

} // namespace
bool post_link_proof_evidence_kind(std::string_view kind) noexcept
{
    const bool storage = kind.starts_with("function-owned-switch-storage-v") ||
                         kind.starts_with("function-owned-comparison-storage-v");
    const bool replayed = kind == "function-owned-switch-storage-v2" ||
                          kind == "function-owned-comparison-storage-v1" || kind == "weak-external-v1" ||
                          kind == "weak-reference-v1" || kind == "weak-reference-v2";
    return ((storage || is_weak_evidence_kind(kind)) && !replayed) || is_replicated_evidence_kind(kind);
}
void validate_compiler_proof_basis(const Project& p, const PostLinkPatchSet& captured, const NativeTaskControl* control)
{
    if (proof_bearing(p, control))
        for (const auto& record : captured.records()) {
            task_checkpoint(control);
            if (!record.preimage_sha256 || *record.preimage_sha256 != record.observed_sha256)
                throw ValidationError("post-link-proof-basis: changed or unknown preimages require compiler-view "
                                      "replay of mappings with verification records");
        }
}
PostLinkMappingLimits export_mapping_limits(const Project& p, const PeImage& image, std::uint64_t staging,
                                            std::uint64_t held, const NativeTaskControl* control)
{
    return admit_mapping(p, image, staging, held, control).limits;
}
std::shared_ptr<const PostLinkPatchSet> capture_export_bytes(const Project& p, const PeImage& image,
                                                             std::uint64_t staging, std::uint64_t held,
                                                             const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (!p.required_features.contains("post-link-patches"))
        return {};
    auto admission = admit_mapping(p, image, staging, held, control);
    if (const auto* shared = ScopedCompilerProofBytes::lookup(p, image)) {
        if (!*shared)
            throw ValidationError("The compiler-byte context has no input data");
        auto used = admission.used;
        reserve(used, (*shared)->retained_bytes(), staging);
        validate_compiler_proof_basis(p, **shared, control);
        return *shared;
    }
    auto used = admission.used;
    const auto& model_limits = admission.limits;
    const auto model = post_link_mapping(p, model_limits, control);
    reserve(used, model.retained_bytes(), staging);
    PostLinkLimits limits;
    limits.working_bytes = static_cast<std::size_t>(std::min<std::uint64_t>(limits.working_bytes, staging - used));
    if (limits.working_bytes < 4096)
        throw ExportLimitError("Reading compiler bytes would exceed the input limit");
    auto captured = capture_post_link_patches(image, model.image_sha256(), model.patches(), limits, control);
    validate_compiler_proof_basis(p, captured, control);
    return std::make_shared<const PostLinkPatchSet>(std::move(captured));
}
std::vector<std::byte> export_bytes(const PeImage& image, const std::shared_ptr<const PostLinkPatchSet>& patches,
                                    Rva start, std::uint64_t size, const NativeTaskControl* control)
{
    if (!patches)
        return image.read(start, size);
    NativeTaskControl silent;
    if (control)
        silent.stop_token = control->stop_token;
    return read_pre_link(image, *patches, PostLinkLocation::Rva, start.value, size, {}, &silent).bytes;
}
} // namespace diffzilla::detail
