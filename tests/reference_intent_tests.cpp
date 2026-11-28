#include "../src/diff_weak_context.hpp"
#include "../src/reference_intent.hpp"
#include "../src/weak_decision_index.hpp"
#include "allocation_counter.hpp"
#include "diff_emission_fixture.hpp"
#include <chrono>
#include <iostream>
#include <limits>
#include <stdexcept>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected intent refusal");
}
void checks()
{
    ProjectReference original{"field", "owner", Rva{0x2000}, RelocationKind::Dir32, "native", -4, Rva{0x1000}};
    const auto before = original;
    auto plain = detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}});
    need(plain.kind == detail::ReferenceIntentKind::Native && plain.target == "native" && plain.addend == -4 &&
             plain.original_destination == 0x1000 && original.target_id == before.target_id &&
             original.addend == before.addend && original.observed_target == before.observed_target,
         "Native signed intent changed");
    FoldReferenceChoice choice{"choice", "field", "unit", FoldSourceContext::Canonical, {}, "member", {}, {}};
    FoldMember member;
    member.id = "member";
    member.group_id = "fold";
    member.name = "_Logical";
    FoldGroup group;
    group.id = "fold";
    group.start = Rva{0xff0};
    auto logical = detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group);
    need(logical.kind == detail::ReferenceIntentKind::LogicalMember && logical.target == "member" &&
             logical.name == "_Logical" && logical.addend == 16 && logical.original_destination == 0x1000 &&
             original.target_id == before.target_id && original.addend == before.addend &&
             original.observed_target == before.observed_target,
         "Logical intent kept the canonical anchor's addend");
    group.start = Rva{0x1010};
    need(detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group).addend == -16,
         "Negative logical addend wrapped");
    WeakExternalDeclaration declaration;
    declaration.id = "weak";
    declaration.name = "_Weak";
    declaration.fallback_kind = WeakFallbackKind::Member;
    declaration.fallback_id = "member";
    declaration.fallback_name = "_Logical";
    declaration.fallback_rva = Rva{0x1010};
    WeakReferenceProjection projection{"projection", "field", "weak", {}, FoldSourceContext::Canonical, -16, {}};
    for (unsigned search : {1u, 2u, 3u}) {
        declaration.search = search;
        auto weak = detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group,
                                                     &projection, &declaration);
        need(weak.kind == detail::ReferenceIntentKind::Weak && weak.target == "weak:weak" &&
                 weak.fallback == "member" && weak.addend == -16 && weak.search == search && weak.choice == "choice" &&
                 weak.projection == "projection" && weak.original_destination == 0x1000,
             "Weak intent collapsed into a strong alias");
    }
    declaration.fallback_rva = Rva{0x1020};
    projection.addend = -32;
    refuses([&] {
        detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group, &projection,
                                         &declaration);
    });
    declaration.fallback_rva = Rva{0x1010};
    projection.addend = -16;
    declaration.fallback_id = "coincident-other-member";
    refuses([&] {
        detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group, &projection,
                                         &declaration);
    });
    declaration.fallback_id = "member";
    declaration.search = 4;
    refuses([&] {
        detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, nullptr, nullptr, nullptr, &projection,
                                         &declaration);
    });
    declaration.search = 2;
    projection.addend = -15;
    refuses([&] {
        detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, nullptr, nullptr, nullptr, &projection,
                                         &declaration);
    });
    projection.addend = -16;
    choice.target_member_id = "same-address";
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice, &member, &group); });
    choice.target_member_id = "member";
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}, &choice); });
    original.addend = std::numeric_limits<std::int64_t>::max();
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}); });
    original.addend = std::numeric_limits<std::int64_t>::min();
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}); });
    original.addend = -4;
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0}}); });
    original.addend = 0;
    auto zero = detail::resolve_reference_intent(original, TargetValue{0, true});
    need(zero.target_anchor.absolute && zero.original_destination == 0, "Known absolute zero became absent");
    original.kind = RelocationKind::Rel32;
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{0, true}); });
    original.kind = RelocationKind::Dir32;
    refuses([&] { detail::resolve_reference_intent(original, TargetValue{0x1000, true}, &choice, &member, &group); });
    // Stable IDs and raw names can exceed string small-buffer capacity.
    // Export needs borrowed facts, not a fresh owned capture per relocation.
    auto borrowed_original = before;
    borrowed_original.target_id = "native:" + std::string(96, 'x');
    member.name = "_Logical" + std::string(96, 'y');
    declaration.name = "_Weak" + std::string(96, 'z');
    declaration.fallback_name = member.name;
    for (unsigned mode = 0; mode < 3; ++mode) {
        benchmark::begin_allocations();
        const auto borrowed = detail::resolve_reference_intent_view(
            borrowed_original, TargetValue{Rva{0x1004}}, mode ? &choice : nullptr, mode ? &member : nullptr,
            mode ? &group : nullptr, mode == 2 ? &projection : nullptr, mode == 2 ? &declaration : nullptr);
        const auto allocation = benchmark::end_allocations();
        need(allocation.calls == 0, "Successful borrowed intent resolution allocated");
        need(static_cast<unsigned>(borrowed.kind) == mode && borrowed.original_destination == 0x1000,
             "Borrowed intent changed arithmetic");
    }

    for (auto state : {ReferenceState::Rejected, ReferenceState::Unresolved}) {
        original.state = state;
        refuses([&] { detail::resolve_reference_intent(original, TargetValue{Rva{0x1004}}); });
    }
}
void repairable_context()
{
    namespace fs = std::filesystem;
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-reference-intent-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    need(fs::create_directory(root), "Reference-intent fixture directory must be new");
    const auto cleanup = [&] {
        need(fs::weakly_canonical(root).parent_path() == fs::weakly_canonical(fs::temp_directory_path()),
             "Reference-intent cleanup escaped its temporary parent");
        fs::remove_all(root);
    };
    try {
        testing::DiffRoutingFixture fixture(root);
        const auto model = load_project_read_view(fixture.root);
        WeakExternalModel old;
        WeakExternalDeclaration d;
        d.id = "weak";
        d.unit_id = "unit-a";
        d.module_id = "unit";
        d.name = "_Weak";
        d.fallback_kind = WeakFallbackKind::Member;
        d.fallback_id = "target-b";
        d.fallback_name = "_target-b";
        d.fallback_rva = Rva{0x1020};
        d.search = 2;
        old.declarations.push_back(d);
        old.projections.push_back({"projection", "incoming-call", "weak", {}, FoldSourceContext::Canonical, 0, {}});
        auto next = old;
        next.projections.clear();
        WeakOrdinaryOverride ordinary;
        ordinary.id = "ordinary";
        ordinary.reference_id = "incoming-call";
        ordinary.unit_id = "unit-a";
        ordinary.module_id = "unit";
        ordinary.context = FoldSourceContext::Canonical;
        next.ordinary_overrides.push_back(ordinary);
        const detail::WeakDecisionIndex before(old), after(next);
        const diff::WeakDecisionScope scope{
            "incoming-call", "unit-a", {}, WeakUnitKind::Unit, FoldSourceContext::Canonical};
        const auto capture = diff::review_weak_contexts(model, before, after, std::span{&scope, 1});
        need(capture.effects.size() == 1, "Repair context disappeared");
        const auto& effect = capture.effects[0];
        need(!effect.before_intent && effect.before_intent_problem.find("weak-fold-choice") != std::string::npos &&
                 effect.after_intent && effect.after_intent_problem.empty() &&
                 effect.after_intent->kind == detail::ReferenceIntentKind::LogicalMember &&
                 effect.after_intent->target == "target-a" && effect.after_intent->original_destination == 0x1020 &&
                 effect.effective_decision_changes,
             "Inconsistent BEFORE intent prevented a correct ordinary repair review");
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
}

} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"checks", checks},
        {"repairable_context", repairable_context},
    });
}
