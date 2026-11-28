#include "diffzilla/diff_masks.hpp"
#include "diffzilla/diff.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>

namespace diffzilla::diff
{
CompareOptions slice_comparison_options(const CompareOptions& original,MaskSpan target,MaskSpan base,
                                       const NativeTaskControl* control) {
    detail::task_checkpoint(control);
    if(target.size>UINT64_MAX-target.offset || base.size>UINT64_MAX-base.offset)
        throw ValidationError("Mask child geometry or range limit exceeded");
    auto out=original;out.target_masks.clear();out.base_masks.clear();
    const auto slice=[&](const auto& input,MaskSpan child,auto& output) {
        for(const auto& span:input) {
            detail::task_checkpoint(control);
            if(!span.size || span.size>UINT64_MAX-span.offset)throw ValidationError("Invalid full-input mask geometry");
            const auto begin=std::max(span.offset,child.offset),end=std::min(span.offset+span.size,child.offset+child.size);
            if(begin<end)output.push_back({begin-child.offset,end-begin});
        }
    };
    slice(original.target_masks,target,out.target_masks);slice(original.base_masks,base,out.base_masks);
    detail::task_checkpoint(control);return out;
}
namespace
{
void need(bool condition, const char* message)
{
    if (!condition)
        throw ValidationError(std::string("Mask resolution: ") + message);
}
bool fits(std::uint64_t start, std::uint64_t size) { return start <= std::numeric_limits<std::uint64_t>::max() - size; }
std::vector<MaskSpan> unite(std::vector<MaskSpan> spans)
{
    std::ranges::sort(spans, {}, &MaskSpan::offset);
    std::vector<MaskSpan> result;
    for (const auto& span : spans) {
        if (!result.empty() && span.offset <= result.back().offset + result.back().size)
            result.back().size =
                std::max(result.back().offset + result.back().size, span.offset + span.size) - result.back().offset;
        else
            result.push_back(span);
    }
    return result;
}
std::uint64_t count(const std::vector<MaskSpan>& spans)
{
    std::uint64_t value = 0;
    for (const auto& span : spans)
        value += span.size;
    return value;
}
} // namespace
std::string_view mask_resolution_state_name(MaskResolutionState value) noexcept
{
    switch (value) {
    case MaskResolutionState::Applied:
        return "applied";
    case MaskResolutionState::Disabled:
        return "disabled";
    case MaskResolutionState::OtherImage:
        return "other-image";
    case MaskResolutionState::OtherSide:
        return "other-side";
    case MaskResolutionState::OtherUnit:
        return "other-unit";
    case MaskResolutionState::CoordinateUnavailable:
        return "coordinate-unavailable";
    case MaskResolutionState::MissingAnchor:
        return "missing-anchor";
    case MaskResolutionState::OtherStorage:
        return "other-storage";
    case MaskResolutionState::AmbiguousAnchor:
        return "ambiguous-anchor";
    case MaskResolutionState::OutsideAnchor:
        return "outside-anchor";
    case MaskResolutionState::OutsideScope:
        return "outside-scope";
    case MaskResolutionState::MissingBacking:
        return "missing-backing";
    case MaskResolutionState::AddressOverflow:
        return "address-overflow";
    case MaskResolutionState::MissingPatch:
        return "missing-patch";
    case MaskResolutionState::MissingInput: return "missing-input";
    }
    return {};
}
MaskResolution resolve_masks(std::span<const DiffMask> input, const MaskScope& public_scope,
                             const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    std::size_t retained = 0;
    const auto charge = [&](std::size_t amount) {
        need(amount <= std::numeric_limits<std::size_t>::max() - retained, "The memory size exceeds the supported range");
        retained += amount;
    };
    charge(input.size() * (sizeof(DiffMask) * 4 + sizeof(MaskFinding) * 3 + sizeof(MaskSpan) * 10 + 256));
    charge(public_scope.anchors.size() * (sizeof(MaskAnchor) + 192));
    for (const auto& mask : input)
        charge(4 * (mask.id.size() + mask.image_sha256.size() + mask.unit.size() + mask.symbol.size() +
                    mask.note.size() + mask.patch.size()));
    for (const auto& anchor : public_scope.anchors)
        charge(2 * (anchor.id.size() + anchor.space.size()));
    charge(public_scope.original_image_sha256.size() + public_scope.space.size() + public_scope.unit.size());
    const std::vector<DiffMask> masks(input.begin(), input.end());
    const MaskScope scope = public_scope;
    detail::task_progress(control, "diff-masks", 0, masks.size());
    validate_diff_mask_policy(scope.policy);
    need(scope.side == DiffMaskSide::Target || scope.side == DiffMaskSide::Base, "scope must have one concrete side");
    need(!scope.space.empty() && scope.space.size() <= 4096 && scope.unit.size() <= 4096,
         "invalid backing space or unit");
    need(fits(scope.begin, scope.size) && scope.initialized_size <= scope.size, "invalid selection geometry");
    need(!scope.file_offset || fits(*scope.file_offset, scope.size), "file range overflow");
    need(!scope.rva || (fits(*scope.rva, scope.size) && *scope.rva + scope.size <= (std::uint64_t{1} << 32)),
         "invalid RVA geometry");
    // Reuse the same SHA validation as canonical decisions without interpreting
    // an object digest as the original image's identity.
    DiffMask identity;
    identity.id = "identity";
    identity.note = "identity";
    identity.image_sha256 = scope.original_image_sha256;
    identity.symbol = "identity";
    identity.size = 1;
    validate_diff_mask(identity, scope.policy);
    struct AnchorIndex {
        const MaskAnchor* selected = nullptr;
        bool ambiguous = false;
    };
    std::map<StableId, AnchorIndex> anchors;
    std::size_t anchor_index = 0;
    for (const auto& anchor : scope.anchors) {
        if ((anchor_index++ & 1023) == 0)
            detail::task_checkpoint(control);
        need(!anchor.id.empty() && anchor.id.size() <= 4096 && !anchor.space.empty() && anchor.space.size() <= 4096,
             "invalid anchor identity");
        need(!anchor.size || fits(anchor.start, *anchor.size), "anchor geometry overflow");
        auto& entry = anchors[anchor.id];
        if (anchor.space == scope.space) {
            if (entry.selected && *entry.selected != anchor)
                entry.ambiguous = true;
            entry.selected = &anchor;
        }
    }
    std::set<StableId> ids;
    MaskResolution result;
    std::array<std::vector<MaskSpan>, 6> kinds;
    for (const auto& mask : masks) {
        detail::task_checkpoint(control);
        validate_diff_mask(mask, scope.policy);
        need(ids.insert(mask.id).second, "duplicate mask ID");
        MaskFinding finding{mask.id};
        const auto resolve = [&]() -> MaskResolutionState {
            if (!scope.policy.enabled)
                return MaskResolutionState::Disabled;
            if (mask.image_sha256 != scope.original_image_sha256)
                return MaskResolutionState::OtherImage;
            if (mask.side != DiffMaskSide::Both && mask.side != scope.side)
                return MaskResolutionState::OtherSide;
            if (!mask.unit.empty() && mask.unit != scope.unit)
                return MaskResolutionState::OtherUnit;
            std::uint64_t start = mask.offset, selection = scope.begin;
            if (mask.location == DiffMaskLocation::File || mask.location == DiffMaskLocation::Rva) {
                const auto coordinate = mask.location == DiffMaskLocation::File ? scope.file_offset : scope.rva;
                if (!coordinate)
                    return MaskResolutionState::CoordinateUnavailable;
                selection = *coordinate;
            } else {
                const auto found = anchors.find(mask.symbol);
                if (found == anchors.end())
                    return MaskResolutionState::MissingAnchor;
                if (found->second.ambiguous)
                    return MaskResolutionState::AmbiguousAnchor;
                const auto* chosen = found->second.selected;
                if (!chosen)
                    return MaskResolutionState::OtherStorage;
                finding.anchor_extent_known = chosen->size.has_value();
                if (chosen->size && mask.offset + mask.size > *chosen->size)
                    return MaskResolutionState::OutsideAnchor;
                if (!fits(chosen->start, mask.offset) || !fits(chosen->start + mask.offset, mask.size))
                    return MaskResolutionState::AddressOverflow;
                start = chosen->start + mask.offset;
            }
            const auto begin = std::max(start, selection), end = std::min(start + mask.size, selection + scope.size);
            if (end <= begin)
                return MaskResolutionState::OutsideScope;
            const MaskSpan span{begin - selection, end - begin};
            finding.clipped = span.size != mask.size;
            if (span.offset + span.size > scope.initialized_size)
                return MaskResolutionState::MissingBacking;
            result.applied.push_back({mask, span});
            result.spans.push_back(span);
            kinds[static_cast<std::size_t>(mask.kind)].push_back(span);
            finding.applied_bytes = span.size;
            return MaskResolutionState::Applied;
        };
        finding.state = resolve();
        result.findings.push_back(std::move(finding));
        if ((result.findings.size() & 255) == 0)
            detail::task_progress(control, "diff-masks", result.findings.size(), masks.size());
    }
    result.spans = unite(std::move(result.spans));
    result.masked_bytes = count(result.spans);
    for (std::size_t i = 0; i < kinds.size(); ++i)
        result.bytes_by_kind[i] = count(unite(std::move(kinds[i])));
    detail::task_progress(control, "diff-masks", masks.size(), masks.size());
    return result;
}
} // namespace diffzilla::diff
