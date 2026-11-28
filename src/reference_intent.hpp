#pragma once
#include "diffzilla/project.hpp"
#include "diffzilla/weak.hpp"
namespace diffzilla::detail
{
enum class ReferenceIntentKind { Native, LogicalMember, Weak };
struct ReferenceIntent {
    ReferenceIntentKind kind = ReferenceIntentKind::Native;
    StableId target, choice, projection, declaration, fallback;
    std::string name, fallback_name;
    // Selected anchor in original/fixed coordinates; never a linked address.
    TargetValue target_anchor;
    std::uint32_t original_destination = 0;
    std::int64_t addend = 0;
    WeakFallbackKind fallback_kind = WeakFallbackKind::Symbol;
    std::uint32_t search = 0;
    bool operator==(const ReferenceIntent&) const = default;
};
// Borrowed only while the supplied immutable native records remain alive.
// target is the exact native symbol/member/declaration ID; a weak emission
// prefix is applied by its consumer. This is no output/proof capability.
struct ReferenceIntentView {
    ReferenceIntentKind kind = ReferenceIntentKind::Native;
    std::string_view target, choice, projection, declaration, fallback, name, fallback_name;
    TargetValue target_anchor;
    std::uint32_t original_destination = 0;
    std::int64_t addend = 0;
    WeakFallbackKind fallback_kind = WeakFallbackKind::Symbol;
    std::uint32_t search = 0;
};
// Resolve arithmetic for an already selected exact scoped decision. This pure
// function neither selects scopes nor proves original bytes, code or a link.
// It owns the returned facts and changes no native reference or observation.
ReferenceIntent resolve_reference_intent(const ProjectReference&, TargetValue original_anchor,
                                         const FoldReferenceChoice* = nullptr, const FoldMember* = nullptr,
                                         const FoldGroup* = nullptr, const WeakReferenceProjection* = nullptr,
                                         const WeakExternalDeclaration* = nullptr);
ReferenceIntentView resolve_reference_intent_view(const ProjectReference&, TargetValue original_anchor,
                                                  const FoldReferenceChoice* = nullptr, const FoldMember* = nullptr,
                                                  const FoldGroup* = nullptr, const WeakReferenceProjection* = nullptr,
                                                  const WeakExternalDeclaration* = nullptr);
} // namespace diffzilla::detail
