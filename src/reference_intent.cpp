#include "reference_intent.hpp"
namespace diffzilla::detail
{
namespace
{
void need(bool valid, std::string_view why)
{
    if (!valid)
        throw ValidationError("Relocation check: " + std::string(why));
}
std::uint32_t destination(TargetValue anchor, std::int64_t addend)
{
    need(addend >= -std::int64_t(anchor.value) && addend <= std::int64_t(UINT32_MAX) - anchor.value,
         "target/addend exceeds i386 coordinates");
    return static_cast<std::uint32_t>(std::int64_t(anchor.value) + addend);
}
} // namespace
ReferenceIntentView resolve_reference_intent_view(const ProjectReference& original, TargetValue anchor,
                                                  const FoldReferenceChoice* choice, const FoldMember* member,
                                                  const FoldGroup* group, const WeakReferenceProjection* projection,
                                                  const WeakExternalDeclaration* declaration)
{
    need(original.state == ReferenceState::Accepted && !original.target_id.empty(), "This relocation has no target to check.");
    need(original.kind == RelocationKind::Dir32 || original.kind == RelocationKind::Rel32,
         "unsupported relocation kind");
    need(!anchor.absolute || original.kind == RelocationKind::Dir32, "An absolute relocation needs DIR32");
    need(bool(choice) == bool(member) && bool(choice) == bool(group), "incomplete logical-choice dependencies");
    need(bool(projection) == bool(declaration), "incomplete weak dependencies");
    ReferenceIntentView result;
    result.target = original.target_id;
    result.target_anchor = anchor;
    result.original_destination = destination(anchor, original.addend);
    result.addend = original.addend;
    if (choice) {
        need(!anchor.absolute, "A fixed-value relocation cannot select a different member");
        need(choice->reference_id == original.id && choice->target_member_id == member->id &&
                 member->group_id == group->id,
             "The selected member does not match the relocation and group in the mapping");
        result.choice = choice->id;
    }
    if (projection) {
        need(!anchor.absolute, "A fixed-value relocation cannot use a weak projection");
        need(projection->reference_id == original.id && projection->declaration_id == declaration->id,
             "The weak projection is for a different relocation or declaration");
        need(declaration->search >= 1 && declaration->search <= 3, "unsupported weak search characteristic");
        need(destination(TargetValue{declaration->fallback_rva}, projection->addend) == result.original_destination,
             "weak fallback/addend changes original intended destination");
        need(!choice ||
                 (declaration->fallback_kind == WeakFallbackKind::Member && declaration->fallback_id == member->id),
             "weak-fold-choice: weak fallback conflicts with the effective logical target choice");
        need(!choice || declaration->fallback_rva == group->start,
             "logical weak fallback anchor disagrees with its member/group");
        result.kind = ReferenceIntentKind::Weak;
        result.target = declaration->id;
        result.name = declaration->name;
        result.projection = projection->id;
        result.declaration = declaration->id;
        result.fallback = declaration->fallback_id;
        result.fallback_name = declaration->fallback_name;
        result.fallback_kind = declaration->fallback_kind;
        result.search = declaration->search;
        result.target_anchor = TargetValue{declaration->fallback_rva};
        result.addend = projection->addend;
    } else if (choice) {
        result.kind = ReferenceIntentKind::LogicalMember;
        result.target = member->id;
        result.name = member->name;
        result.target_anchor = TargetValue{group->start};
        result.addend = std::int64_t(result.original_destination) - group->start.value;
    }
    return result;
}
ReferenceIntent resolve_reference_intent(const ProjectReference& original, TargetValue anchor,
                                         const FoldReferenceChoice* choice, const FoldMember* member,
                                         const FoldGroup* group, const WeakReferenceProjection* projection,
                                         const WeakExternalDeclaration* declaration)
{
    const auto value = resolve_reference_intent_view(original, anchor, choice, member, group, projection, declaration);
    ReferenceIntent result;
    result.kind = value.kind;
    if (value.kind == ReferenceIntentKind::Weak) {
        result.target = "weak:";
        result.target.append(value.target);
    } else
        result.target = value.target;
    result.choice = value.choice;
    result.projection = value.projection;
    result.declaration = value.declaration;
    result.fallback = value.fallback;
    result.name = value.name;
    result.fallback_name = value.fallback_name;
    result.target_anchor = value.target_anchor;
    result.original_destination = value.original_destination;
    result.addend = value.addend;
    result.fallback_kind = value.fallback_kind;
    result.search = value.search;
    return result;
}
} // namespace diffzilla::detail
