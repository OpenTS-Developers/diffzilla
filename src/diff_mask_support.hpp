#pragma once
#include "diffzilla/diff_masks.hpp"
#include <algorithm>
#include <set>

namespace diffzilla::diff::mask_detail
{
inline MaskResolution resolve_supported_masks(std::span<const DiffMask> decisions, const MaskScope& scope,
                                              const NativeTaskControl* control)
{
    auto result = resolve_masks(decisions, scope, control);
    if (std::ranges::none_of(result.applied,
                             [](const auto& r) { return r.decision.kind == DiffMaskKind::PostLinkPatch; }))
        return result;
    std::vector<DiffMask> ordinary;
    std::set<std::string_view> patches;
    for (const auto& mask : decisions)
        if (mask.kind != DiffMaskKind::PostLinkPatch)
            ordinary.push_back(mask);
        else
            patches.insert(mask.id);
    auto supported = resolve_masks(ordinary, scope, control);
    for (auto& finding : result.findings)
        if (finding.state == MaskResolutionState::Applied) {
            if (patches.contains(finding.id)) {
                finding.state = MaskResolutionState::MissingPatch;
                finding.applied_bytes = 0;
            }
        }
    supported.findings = std::move(result.findings);
    return supported;
}
inline void missing_input(MaskResolution& result)
{
    for (auto& finding : result.findings)
        if (finding.state != MaskResolutionState::Disabled && finding.state != MaskResolutionState::OtherImage &&
            finding.state != MaskResolutionState::OtherSide && finding.state != MaskResolutionState::OtherUnit)
            finding.state = MaskResolutionState::MissingInput;
}
} // namespace diffzilla::diff::mask_detail
