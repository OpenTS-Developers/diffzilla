#include "diffzilla/post_link_mapping.hpp"
#include <algorithm>
#include <array>
#include <limits>

namespace diffzilla
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Post-link reference: ") + message);
}
std::uint32_t word(const std::array<std::byte, 4>& bytes)
{
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= std::to_integer<std::uint32_t>(bytes[i]) << (i * 8);
    return value;
}
} // namespace
PostLinkReferenceAudit audit_post_link_reference(const PeImage& image, const PostLinkPatchSet& public_patches,
                                                 const ProjectReference& reference, std::optional<TargetValue> target,
                                                 const PostLinkLimits& public_limits,
                                                 const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    NativeTaskControl control;
    if (public_control) {
        control.stop_token = public_control->stop_token;
        control.progress = public_control->progress;
    }
    const auto limits = public_limits;
    const auto patches = public_patches;
    const auto source = reference.source;
    const auto kind = reference.kind;
    const auto decision = reference.state;
    const auto addend = reference.addend;
    const auto observed = reference.observed_target;
    const auto observed_absolute = reference.observed_absolute_value;
    const auto base = image.image_base();
    NativeTaskControl silent{control.stop_token};
    const auto selected =
        inspect_post_link_range(image, patches, PostLinkLocation::Rva, source.value, 4, limits, &silent);
    PostLinkReferenceAudit result;
    result.source = source;
    result.kind = kind;
    result.decision = decision;
    result.target = target;
    result.addend = addend;
    result.image_sha256 = selected.image_sha256;
    result.patch_set_sha256 = selected.patch_set_sha256;
    std::array<std::byte, 4> original{};
    std::size_t complete = 0;
    for (const auto& part : selected.backing) {
        need(part.patch_offset <= 4 && part.size <= 4 - part.patch_offset, "invalid indexed field backing");
        std::copy_n(image.bytes().begin() + static_cast<std::size_t>(part.file_offset),
                    static_cast<std::size_t>(part.size),
                    original.begin() + static_cast<std::size_t>(part.patch_offset));
        complete += static_cast<std::size_t>(part.size);
    }
    need(complete == 4 && selected.intersections.size() <= 4, "incomplete or competing field backing");
    result.original_value = word(original);
    std::array<std::size_t, 4> seen{};
    std::size_t seen_count = 0;
    for (const auto& hit : selected.intersections) {
        if (std::find(seen.begin(), seen.begin() + seen_count, hit.record) == seen.begin() + seen_count) {
            seen[seen_count++] = hit.record;
            result.patches.push_back(patches.records()[hit.record].id);
        }
    }
    if (decision == ReferenceState::Accepted) {
        const bool supported = kind == RelocationKind::Dir32 || kind == RelocationKind::Rel32;
        result.invalid_intent = target && (!supported || addend < std::numeric_limits<std::int32_t>::min() ||
                                addend > std::numeric_limits<std::int32_t>::max());
        if (target && observed_absolute)
            result.observations_match = result.original_value == *observed_absolute;
        if (target && observed && supported) {
            const auto actual = kind == RelocationKind::Dir32 ? result.original_value - base
                                                              : source.value + 4u + result.original_value;
            result.observations_match = result.observations_match.value_or(true) && actual == observed->value;
        }
        auto compiler = original;
        bool known = true;
        for (const auto& hit : selected.intersections) {
            need(hit.offset <= 4 && hit.size <= 4 - hit.offset, "invalid indexed preimage field");
            if (!hit.preimage_known) {
                known = false;
                continue;
            }
            const auto bytes = patches.preimage(hit.record);
            need(bytes && hit.patch_offset <= bytes->size() && hit.size <= bytes->size() - hit.patch_offset,
                 "invalid indexed preimage payload");
            std::copy_n(bytes->begin() + static_cast<std::size_t>(hit.patch_offset), static_cast<std::size_t>(hit.size),
                        compiler.begin() + static_cast<std::size_t>(hit.offset));
        }
        if (known)
            result.compiler_value = word(compiler);
        if (target && supported && !result.invalid_intent) {
            if ((target->absolute && (kind != RelocationKind::Dir32 || observed.has_value())) ||
                (!target->absolute && observed_absolute.has_value()) || addend < -std::int64_t(target->value) ||
                addend > std::int64_t(UINT32_MAX) - target->value)
                result.invalid_intent = true;
            else {
                const auto destination = static_cast<std::uint32_t>(std::int64_t(target->value) + addend);
                if (kind == RelocationKind::Dir32) {
                    if (!target->absolute && base > UINT32_MAX - destination)
                        result.invalid_intent = true;
                    else
                        result.expected_value = destination + (target->absolute ? 0u : base);
                } else
                    result.expected_value = destination - (source.value + 4u);
            }
        }
        if (result.expected_value && result.compiler_value)
            result.intent_matches = *result.expected_value == *result.compiler_value;
    } else if (decision != ReferenceState::Accepted && decision != ReferenceState::Rejected && decision != ReferenceState::Unresolved)
        result.invalid_intent = true;
    detail::task_progress(&control, "post-link-reference-owned", 1, 1);
    return result;
}
} // namespace diffzilla
