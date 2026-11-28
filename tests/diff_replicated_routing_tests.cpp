#include "../src/diff_replicated_routing.hpp"
#include "diffzilla/post_link.hpp"
#include "replicated_lifecycle_fixture.hpp"
#include <cstdlib>
#include <fstream>
#ifdef DIFFZILLA_ROUTING_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#include <iostream>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
#include <stop_token>
#include "test_case.hpp"
#if defined(DIFFZILLA_ROUTING_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
int main()
{
    std::cerr << "Global allocation fault injection requires MSVC checked iterators disabled. "
                 "Use Release for this sweep.\n";
    return 77;
}
#else
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
namespace
{
using Fixture = testing::replicated_fixture::Fixture;
using testing::replicated_fixture::need;
using testing::replicated_fixture::view;
d::ReplicatedPolicyReview policy(const ProjectReadView& m, std::shared_ptr<const PeImage> image,
                                 ReplicatedPolicy mode = ReplicatedPolicy::Single)
{
    const auto data = d::review_replicated_data(m, image, "group");
    const auto lifecycle = d::review_replicated_lifecycle(m, image, data);
    d::ReplicatedPolicyRequest request;
    request.policy = mode;
    for (const auto* kind : {"init", "helper", "dtor", "storage", "slot"})
        request.pairs.push_back({"role-" + std::string(kind) + "-a", "role-" + std::string(kind) + "-b"});
    return d::review_replicated_policy(m, image, data, lifecycle, request);
}
const d::ReplicatedReferenceRoute& field(const d::ReplicatedRoutingReview& r, std::string_view id)
{
    const auto at =
        std::ranges::find(r.summary().references, id, [](const auto& row) { return row.selected.original.id; });
    need(at != r.summary().references.end(), "Missing routed field");
    return *at;
}
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected routing refusal");
}
d::ReplicatedRoutingRequest request()
{
    d::ReplicatedRoutingRequest r;
    r.unit = "right";
    return r;
}
void compiler_patch(Fixture& f, std::uint32_t start, std::uint64_t size,
                    std::optional<std::vector<std::byte>> preimage)
{
    f.p.required_features["post-link-patches"] = 1;
    f.evidence().push_back({"compiler-patch","post-link-patch-v1",f.p.image.id,"source","1",
        Json{{"version",1},{"location","rva"},{"offset",start},{"size",size},
             {"preimage_sha256",preimage ? Json(sha256(*preimage)) : Json(nullptr)},
             {"note","Synthetic routing compiler capture"}}.dump()});
    if (preimage) {
        std::string hex;
        for (auto b : *preimage) { const auto v = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[v >> 4]; hex += "0123456789abcdef"[v & 15]; }
        f.evidence().push_back({"compiler-block","post-link-preimage-v1","compiler-patch","source","1",
            Json{{"version",1},{"offset",0},{"bytes",hex}}.dump()});
    }
}
void configure_compiler(Fixture& f, std::string_view name)
{
    if (name == "compiler-header") { compiler_patch(f,0x100,1,{}); return; }
    if (name == "compiler-retained") {
        const auto before = f.image->read(Rva{0x10e0},6);
        f.call(0x10e0,0x10a0); f.body(0x10e5,{0xc3}); f.refresh();
        compiler_patch(f,0x10e0,6,before); return;
    }
    const bool call = name == "compiler-rel32";
    auto& r = *std::ranges::find(f.p.references,call ? "call-b" : "this-b",&ProjectReference::id);
    const auto preimage = f.image->read(r.source,4);
    if (call) { f.call(0x1080,0x1040); r.observed_target = Rva{0x1040}; }
    else {
        f.word(r.source.value,name == "compiler-unobserved" ? 0 : 0x403000);
        if (name == "compiler-unobserved") r.observed_target.reset(); else r.observed_target = Rva{0x3000};
    }
    f.refresh();
    if (name == "compiler-weak") {
        f.p.required_features["weak-externals"] = 1;
        std::ranges::find(f.p.symbols,"b",&ProjectSymbol::id)->binding = SymbolBinding::External;
        f.evidence().push_back({"weak-data","weak-external-v1","b","source","1",
            R"({"version":1,"unit_kind":"module","unit":"right","name":"_WeakData","fallback_kind":"symbol","search":2})"});
        f.evidence().push_back({"weak-field","weak-reference-v1","this-b","source","1",
            R"({"version":1,"declaration":"weak-data","context":"canonical","source":"","addend":0})"});
    }
    auto selected = preimage;
    if (name == "compiler-numeric") {
        r.state = ReferenceState::Rejected; r.target_id.clear(); r.observed_target.reset();
        testing::put32(selected,0,0xdeadbeef);
    }
    compiler_patch(f,r.source.value,4,std::move(selected));
}
void compiler_routing()
{
    for (const auto* name : {"compiler-dir32","compiler-rel32","compiler-weak","compiler-unobserved",
                              "compiler-numeric","compiler-header","compiler-retained"}) {
        Fixture f; configure_compiler(f,name);
        const auto m = view(f.p); const auto p = policy(m,f.image);
        need(bool(p.compiler_bytes()),"Policy lost its compiler capture");
        const auto r = d::review_replicated_routing(m,f.image,p,request());
        need(r.summary().compiler_patch_set_sha256 == p.compiler_bytes()->sha256() &&
             r.summary().references_resolved && r.summary().declarations_resolved &&
             m.work_stats().legacy_materializations == 0,"Compiler routing failed or materialized the project");
        const std::string_view mode = name;
        const auto& row = field(r,mode == "compiler-rel32" || mode == "compiler-retained" ? "call-b" : "this-b");
        if (mode == "compiler-dir32" || mode == "compiler-weak" || mode == "compiler-unobserved")
            need(row.word == (mode == "compiler-unobserved" ? 0u : 0x403000u) && row.compiler_word == 0x403020 &&
                 row.after && row.after->original_anchor == TargetValue(Rva{0x3000}),
                 "Routing conflated raw observations and compiler intent");
        if (mode == "compiler-rel32") need(row.word != row.compiler_word && row.after &&
            row.after->target == "helper-a","Restored REL32 failed to route the corresponding helper");
        if (mode == "compiler-numeric") need(row.status == d::ReplicatedRouteStatus::Numeric && !row.after &&
            row.compiler_word == 0xdeadbeef,"Rejected compiler field gained a symbolic route");
        if (mode == "compiler-retained") need(row.after && row.after->target == "helper-b" &&
            std::ranges::find(r.summary().retained_roles,"role-helper-b") != r.summary().retained_roles.end() &&
            std::ranges::find(r.summary().retained_roles,"role-dtor-b") != r.summary().retained_roles.end(),
            "Compiler routing omitted an original-runtime dependency");
    }
    for (bool wrong_observation : {false,true}) {
        Fixture f; configure_compiler(f,"compiler-dir32");
        auto& ref = *std::ranges::find(f.p.references,"this-b",&ProjectReference::id);
        if (wrong_observation) ref.observed_target = Rva{0x3020};
        else ref.target_id = "a";
        const auto m = view(f.p); const auto p = policy(m,f.image);
        try {
            const auto r = d::review_replicated_routing(m,f.image,p,request());
            need(!field(r,"this-b").original_consistent && !field(r,"this-b").after &&
                 !r.summary().references_resolved,"A wrong raw observation or compiler intent gained a route");
        } catch (const ValidationError&) {
            // A complete weak-context predicate can refuse the malformed scope earlier.
        }
    }
}
void basic()
{
    Fixture f;
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    const auto r = d::review_replicated_routing(m, f.image, p, request());
    const auto& target = field(r, "this-b");
    need(r.is_current(m, *f.image) && r.summary().references_resolved && r.summary().declarations_resolved,
         "Canonical routing did not resolve");
    need(target.before && target.after && target.before->target == "b" &&
             target.after->kind == d::ReplicatedRouteTargetKind::Group && target.after->group == "group" &&
             target.after->original_anchor.value == 0x3000 && target.after->addend == 0 &&
             target.selected.original.target_id == "b" && target.selected.original.observed_target == Rva{0x3020},
         "Single routing changed original facts or failed to target the home definition");
    const auto per = policy(m, f.image, ReplicatedPolicy::PerUnit);
    const auto keep = d::review_replicated_routing(m, f.image, per, request());
    need(field(keep, "this-b").status == d::ReplicatedRouteStatus::Preserved &&
             field(keep, "this-b").after->target == "b",
         "Per-unit routing lost the private copy");
    auto bad = request();
    bad.unit = "Right";
    refuses([&] { d::review_replicated_routing(m, f.image, p, bad); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        d::review_replicated_routing(m, f.image, p, request(), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Routing cancellation returned a result");
}
void aliases()
{
    Fixture f;
    f.p.symbols.push_back({"alias", "_Interior", {}, "data-b", Rva{0x3022}, SymbolBinding::Local, SymbolKind::Data, 2});
    auto ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    need(ref != f.p.references.end(), "Missing alias fixture");
    ref->target_id = "alias";
    ref->addend = -2;
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    auto r = d::review_replicated_routing(m, f.image, p, req);
    need(field(r, "this-b").status == d::ReplicatedRouteStatus::NeedsChoice && !r.summary().references_resolved,
         "Native alias was routed by numerical coincidence");
    req.choices.push_back({"this-b", {}, "copy-b", FoldSourceContext::Canonical, {}});
    r = d::review_replicated_routing(m, f.image, p, req);
    need(field(r, "this-b").after && field(r, "this-b").after->kind == d::ReplicatedRouteTargetKind::Group &&
             field(r, "this-b").after->addend == 0 && field(r, "this-b").after->copy == "copy-b",
         "Reviewed alias did not preserve its signed offset");
    auto unused = req;
    unused.choices[0].reference = "missing";
    refuses([&] { d::review_replicated_routing(m, f.image, p, unused); });
    req.choices[0].copy = "copy-a";
    refuses([&] { d::review_replicated_routing(m, f.image, p, req); });
}
void configure_weak_alias(Fixture& f)
{
    f.p.required_features["weak-externals"] = 1;
    f.p.symbols.push_back(
        {"alias", "_Interior", {}, "data-b", Rva{0x3022}, SymbolBinding::External, SymbolKind::Data, 2});
    f.evidence().push_back(
        {"alias-weak", "weak-external-v1", "alias", "source", "1",
         R"({"version":1,"unit_kind":"module","unit":"right","name":"_WeakAlias","fallback_kind":"symbol","search":2})"});
    f.evidence().push_back(
        {"alias-field", "weak-reference-v1", "this-b", "source", "1",
         R"({"version":1,"declaration":"alias-weak","context":"canonical","source":"","addend":-2})"});
}
void weak_alias()
{
    Fixture f;
    configure_weak_alias(f);
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    auto r = d::review_replicated_routing(m, f.image, p, req);
    need(field(r, "this-b").status == d::ReplicatedRouteStatus::NeedsChoice && !r.summary().declarations_resolved,
         "Weak interior alias was selected without an explicit copy decision");
    req.choices.push_back({"this-b", {}, "copy-b", FoldSourceContext::Canonical, {}});
    refuses([&] { d::review_replicated_routing(m, f.image, p, req); });
    req.choices = {{"", "alias-weak", "copy-b", FoldSourceContext::Canonical, {}}};
    r = d::review_replicated_routing(m, f.image, p, req);
    const auto& row = field(r, "this-b");
    need(row.after && row.before && row.weak_fallback && row.original_consistent &&
             row.after->kind == d::ReplicatedRouteTargetKind::GroupAlias &&
             row.after->original_anchor.value == 0x3002 && row.after->alias_offset == 2 &&
             row.after->name == "_Interior" && row.after->addend == -2 &&
             row.selected.before.weak_name == "_WeakAlias" && row.selected.before.search == 2 && row.word == 0x403020 &&
             r.summary().declarations.size() == 1 && r.summary().declarations.front().after &&
             r.summary().declarations.front().after->original_anchor.value == 0x3002 &&
             r.summary().declarations.front().after->addend == 0 && r.summary().references_resolved &&
             r.summary().declarations_resolved,
         "Weak alias routing changed the primary addend or lost the interior fallback definition");
    constexpr std::int64_t strong = 0x9000;
    need(strong + row.after->addend == strong + row.before->addend &&
             std::int64_t(row.after->original_anchor.value) + row.after->addend == 0x3000,
         "Alias rebasing changed strong-override behavior");
}
void configure_retained(Fixture& f)
{
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x4010c1);
    f.refresh();
    f.p.references.push_back(
        {"outside-link", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, "dtor-b", 1, Rva{0x10c1}});
}
void retained_role()
{
    Fixture f;
    configure_retained(f);
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    req.unit = "common";
    const auto r = d::review_replicated_routing(m, f.image, p, req);
    const auto& row = field(r, "outside-link");
    need(row.before && row.after && *row.before == *row.after && row.after->target == "dtor-b" &&
             row.after->addend == 1 && row.status == d::ReplicatedRouteStatus::Preserved &&
             std::ranges::find(r.summary().retained_roles, "role-dtor-b") != r.summary().retained_roles.end(),
         "An interior destructor consumer was redirected or allowed its definition to disappear");
}
void weak_and_numeric()
{
    Fixture f;
    f.p.required_features["weak-externals"] = 1;
    auto symbol = std::ranges::find(f.p.symbols, "b", &ProjectSymbol::id);
    need(symbol != f.p.symbols.end(), "Missing weak copy");
    symbol->binding = SymbolBinding::External;
    f.evidence().push_back(
        {"weak-data", "weak-external-v1", "b", "source", "1",
         R"({"version":1,"unit_kind":"module","unit":"right","name":"_WeakData","fallback_kind":"symbol","search":2})"});
    f.evidence().push_back({"weak-field", "weak-reference-v1", "this-b", "source", "1",
                            R"({"version":1,"declaration":"weak-data","context":"canonical","source":"","addend":0})"});
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto r = d::review_replicated_routing(m, f.image, p, request());
    const auto& target = field(r, "this-b");
    need(target.weak_fallback && target.after && target.after->kind == d::ReplicatedRouteTargetKind::Group &&
             target.selected.before.weak_name == "_WeakData" && target.selected.before.search == 2 &&
             r.summary().declarations.size() == 1 && r.summary().declarations[0].after &&
             r.summary().declarations[0].after->kind == d::ReplicatedRouteTargetKind::Group,
         "Weak fallback routing collapsed the conditional primary/search contract");
    f = Fixture{};
    auto ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    ref->state = ReferenceState::Rejected;
    ref->target_id.clear();
    ref->observed_target.reset();
    const auto numeric = view(f.p);
    const auto np = policy(numeric, f.image);
    r = d::review_replicated_routing(numeric, f.image, np, request());
    need(field(r, "this-b").status == d::ReplicatedRouteStatus::Numeric && !field(r, "this-b").after &&
             field(r, "this-b").word == 0x403020,
         "Rejected numeric field was reopened as a pointer");
}
void configure_folded(Fixture& f, bool enabled = false)
{
    f.p.comparison_units = {{"left-tu", "left", "Left TU", "left.obj", {}, {}, "source:1"},
                            {"right-tu", "right", "Right TU", "right.obj", {}, {}, "source:1"}};
    for (auto& row : f.evidence())
        if (row[1] == "replicated-copy-v1" || row[1] == "replicated-role-v1") {
            auto j = nlohmann::json::parse(row[5]);
            const auto unit = j["unit"].get<std::string>();
            if (unit == "left" || unit == "right") {
                j["unit_kind"] = "unit";
                j["unit"] = unit + "-tu";
                row[5] = j.dump();
            }
        }
    f.evidence().push_back(
        {"fold-proof", "fold-correspondence", "helper-b", "source", "1", "Synthetic complete helper body"});
    f.p.fold_groups = {{"helper-fold", "helper-b", "code-b", Rva{0x10a0}, 24, "fold-proof", "source:1", {}}};
    f.p.fold_members = {{"helper-m",
                         "helper-fold",
                         "decl:helper",
                         "_CopiedHelper",
                         {},
                         SymbolBinding::External,
                         24,
                         NameEvidence::Documented,
                         DeclarationStatus::Reviewed,
                         "fold-proof",
                         "source:1"}};
    f.p.fold_emissions = {{"helper-copy", "helper-m", "right-tu", {}, enabled, false, "source:1"}};
    f.p.fold_choices = {
        {"call-choice", "call-b", "right-tu", FoldSourceContext::Canonical, {}, "helper-m", "fold-proof", "source:1"}};
    f.p.required_features["weak-externals"] = 1;
    std::ranges::find(f.p.symbols, "b", &ProjectSymbol::id)->binding = SymbolBinding::External;
    f.evidence().push_back(
        {"weak-data", "weak-external-v1", "b", "source", "1",
         R"({"version":1,"unit_kind":"unit","unit":"right-tu","name":"_WeakData","fallback_kind":"symbol","search":2})"});
    f.evidence().push_back(
        {"member-default", "weak-reference-v1", "this-b", "source", "1",
         R"({"version":1,"declaration":"weak-data","context":"member","source":"helper-m","addend":0})"});
    f.evidence().push_back(
        {"ordinary-occurrence", "weak-reference-v2", "this-b", "source", "1",
         R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"right-tu","context":"emission","source":"helper-copy"})"});
    auto proof = preview_fold_verification(f.p, *f.image, "helper-fold");
    need(proof.valid, "Folded routing source did not verify");
    verify_fold(f.p, *f.image, "helper-fold", proof.dependency_digest);
}
void folded_sources()
{
    Fixture f;
    configure_folded(f);
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    req.unit = "right-tu";
    req.context = FoldSourceContext::Member;
    req.source = "helper-m";
    const auto routes = d::review_replicated_routing(m, f.image, p, req);
    std::size_t found = 0;
    for (const auto& r : routes.summary().references)
        if (r.selected.original.id == "this-b") {
            ++found;
            need(r.after && r.after->kind == d::ReplicatedRouteTargetKind::Group, "Copied data target did not route");
            if (r.selected.future_default)
                need(r.weak_fallback && r.selected.before.projection == "member-default",
                     "Future member default lost its conditional weak contract");
            else
                need(!r.selected.active && !r.weak_fallback &&
                         r.selected.before.ordinary_override == "ordinary-occurrence",
                     "Disabled occurrence reopened a suppressed weak default");
        }
    need(found == 2 && routes.summary().references_resolved, "Member default/occurrence roster incomplete");
    req.context = FoldSourceContext::Emission;
    req.source = "helper-copy";
    auto occurrence = d::review_replicated_routing(m, f.image, p, req);
    need(!field(occurrence, "this-b").weak_fallback && !field(occurrence, "this-b").selected.active,
         "Exact disabled occurrence inherited the member weak contract");
    req.context = FoldSourceContext::Canonical;
    req.source.clear();
    auto canonical = d::review_replicated_routing(m, f.image, p, req);
    need(field(canonical, "call-b").before->kind == d::ReplicatedRouteTargetKind::Member,
         "Unfolded canonical scope lost its logical target choice");
    req.mode = ExportMode::Physical;
    auto physical = d::review_replicated_routing(m, f.image, p, req);
    need(field(physical, "call-b").before->kind == d::ReplicatedRouteTargetKind::Symbol &&
             !field(physical, "call-b").selected.ordinary_choice,
         "Physical routing applied an unfolded logical choice");
    req.context = FoldSourceContext::Emission;
    req.source = "helper-copy";
    refuses([&] { d::review_replicated_routing(m, f.image, p, req); });
}
void active_source()
{
    Fixture f;
    configure_folded(f, true);
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    req.unit = "right-tu";
    auto r = d::review_replicated_routing(m, f.image, p, req);
    need(r.summary().references.size() == 3 &&
             std::ranges::none_of(r.summary().references,
                                  [](const auto& row) { return row.selected.original.id == "this-b"; }),
         "Active copied source leaked into canonical unfolded routing");
    req.context = FoldSourceContext::Emission;
    req.source = "helper-copy";
    r = d::review_replicated_routing(m, f.image, p, req);
    need(r.summary().references.size() == 4 && field(r, "this-b").selected.active && !field(r, "this-b").weak_fallback,
         "Active occurrence lost its exact ordinary override");
}
void weak_extra_provenance()
{
    Fixture f;
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x403040);
    f.refresh();
    std::ranges::find(f.p.symbols, "b", &ProjectSymbol::id)->binding = SymbolBinding::External;
    const auto section = std::ranges::find(f.p.contributions, "data-b", &Contribution::id)->section_id;
    f.p.contributions.push_back({"neighbor-data", "common", section, Rva{0x3040}, 4, SectionKind::Bss, 4});
    f.p.symbols.push_back(
        {"neighbor", "_Neighbor", {}, "neighbor-data", Rva{0x3040}, SymbolBinding::External, SymbolKind::Data, 4});
    f.p.references.push_back(
        {"outside-weak", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, "neighbor", 0, Rva{0x3040}});
    f.p.required_features["weak-externals"] = 1;
    f.p.extra_tables[0].rows.push_back({"source2", "Other captured provenance", sha256("other facts"), "1"});
    for (const auto* id : {"weak-outside", "weak-unused"}) {
        const auto name = std::string(id) == "weak-unused" ? "_Unused" : "_WeakOutside";
        const auto detail = nlohmann::json{{"version", 1}, {"unit_kind", "module"},     {"unit", "common"},
                                           {"name", name}, {"fallback_kind", "symbol"}, {"search", 2}};
        f.evidence().push_back({id, "weak-external-v1", "b", "source", "1", detail.dump()});
    }
    f.evidence().push_back(
        {"outside-projection", "weak-reference-v1", "outside-weak", "source", "1",
         R"({"version":1,"declaration":"weak-outside","context":"canonical","source":"","addend":32})"});
    const auto m = view(f.p);
    const auto p = policy(m, f.image);
    auto req = request();
    req.unit = "common";
    const auto r = d::review_replicated_routing(m, f.image, p, req);
    const auto& outside = field(r, "outside-weak");
    need(outside.weak_fallback && outside.after && outside.after->kind == d::ReplicatedRouteTargetKind::Group &&
             outside.after->addend == 32 && outside.word == 0x403040 && r.summary().declarations.size() == 2 &&
             r.summary().declarations_resolved,
         "Unused/outside-span weak dependencies were dropped");
    auto changed = f.p;
    auto& rows = changed.extra_tables[1].rows;
    const auto at = std::ranges::find(rows, "outside-projection", [](const auto& row) { return row[0]; });
    need(at != rows.end(), "Missing provenance control");
    (*at)[3] = "source2";
    const auto next = view(changed);
    const auto next_policy = policy(next, f.image);
    need(p.summary().dependency_digest == next_policy.summary().dependency_digest,
         "Extra-provenance control is already covered by the parent component");
    const auto next_route = d::review_replicated_routing(next, f.image, next_policy, req);
    need(r.summary().dependency_digest != next_route.summary().dependency_digest,
         "Selected extra weak provenance did not invalidate routing");
    need(!r.is_current(next, *f.image), "A replaced revision retained routing freshness");
}
void boundaries_and_fences()
{
    Fixture f;
    auto ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    ref->target_id = "anchor:data-b";
    ref->addend = 8;
    ref->observed_target = Rva{0x3028};
    f.word(0x10a1, 0x403028);
    f.refresh();
    auto m = view(f.p);
    auto p = policy(m, f.image);
    auto req = request();
    req.choices.push_back({"this-b", {}, "copy-b", FoldSourceContext::Canonical, {}});
    auto r = d::review_replicated_routing(m, f.image, p, req);
    need(field(r, "this-b").after && field(r, "this-b").after->addend == 8,
         "Explicit one-past owner anchor lost its signed expression");
    ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    ref->addend = 9;
    ref->observed_target = Rva{0x3029};
    f.word(0x10a1, 0x403029);
    f.refresh();
    m = view(f.p);
    p = policy(m, f.image);
    refuses([&] { d::review_replicated_routing(m, f.image, p, req); });
    ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    ref->target_id = "b";
    m = view(f.p);
    p = policy(m, f.image);
    req.choices.clear();
    r = d::review_replicated_routing(m, f.image, p, req);
    need(field(r, "this-b").after->addend == 9, "Accepted named outside-span addend was changed");
    f = Fixture{};
    f.word(0x10a1, 0x403024);
    f.refresh();
    m = view(f.p);
    p = policy(m, f.image);
    r = d::review_replicated_routing(m, f.image, p, request());
    need(!field(r, "this-b").original_consistent && !field(r, "this-b").after && !r.summary().references_resolved,
         "Inconsistent original bytes were normalized into a match");
    f = Fixture{};
    f.p.required_features["absolute-references"] = 1;
    ProjectSymbol absolute;
    absolute.id = "fixed";
    absolute.name = "__except_list";
    absolute.binding = SymbolBinding::External;
    absolute.absolute_value = 0;
    f.p.symbols.push_back(absolute);
    ref = std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
    ref->target_id = "fixed";
    ref->observed_target.reset();
    ref->observed_absolute_value = 0;
    f.word(0x10a1, 0);
    f.refresh();
    m = view(f.p);
    p = policy(m, f.image);
    r = d::review_replicated_routing(m, f.image, p, request());
    need(field(r, "this-b").after && field(r, "this-b").after->kind == d::ReplicatedRouteTargetKind::Fixed &&
             field(r, "this-b").after->original_anchor.absolute && field(r, "this-b").word == 0,
         "Fixed zero was confused with a missing/image target");
    auto lower = d::ReplicatedRoutingLimits{};
    lower.visits = 0;
    refuses([&] { d::review_replicated_routing(m, f.image, p, request(), lower); });
    lower = {};
    lower.retained_bytes = 1;
    refuses([&] { d::review_replicated_routing(m, f.image, p, request(), lower); });
    lower = {};
    lower.fields = 0;
    refuses([&] { d::review_replicated_routing(m, f.image, p, request(), lower); });
    auto outer = request();
    NativeTaskControl delivery;
    delivery.progress = [&](const NativeTaskProgress&) { outer.unit = "left"; };
    r = d::review_replicated_routing(m, f.image, p, outer, {}, &delivery);
    need(r.summary().unit == "right" && m.work_stats().legacy_materializations == 0,
         "Delivery borrowed mutable choices or materialized the retained model");
    auto changed = f.bytes;
    changed[Fixture::at(0x10e0)] = std::byte{0x90};
    delivery.progress = [&](const NativeTaskProgress&) { *f.image = parse_pe(changed); };
    refuses([&] { d::review_replicated_routing(m, f.image, p, request(), {}, &delivery); });
}

const char* context_name(FoldSourceContext c)
{
    switch (c) {
    case FoldSourceContext::Canonical:
        return "canonical";
    case FoldSourceContext::Member:
        return "member";
    case FoldSourceContext::Emission:
        return "emission";
    }
    throw std::runtime_error("Unknown test scope");
}
Json target(const std::optional<d::ReplicatedRouteTarget>& t)
{
    if (!t)
        return nullptr;
    static constexpr const char* names[] = {"symbol", "anchor", "fixed", "member", "group", "group-alias", "role"};
    return {{"kind", names[static_cast<unsigned>(t->kind)]},
            {"target", t->target},
            {"group", t->group},
            {"home", t->home_copy},
            {"copy", t->copy},
            {"role", t->role},
            {"name", t->name},
            {"anchor", t->original_anchor.value},
            {"absolute", t->original_anchor.absolute},
            {"addend", t->addend},
            {"alias_offset", t->alias_offset},
            {"function", t->symbol_kind == SymbolKind::Function},
            {"external", t->binding == SymbolBinding::External}};
}
Json signature(const d::ReplicatedRoutingReview& r)
{
    const auto& s = r.summary();
    Json out = {{"group", s.group},
                {"unit", s.unit},
                {"source", s.source},
                {"context", context_name(s.context)},
                {"mode", s.mode == ExportMode::Physical ? "physical" : "unfolded"},
                {"policy", s.policy == ReplicatedPolicy::Single ? "single" : "per-unit"},
                {"image", s.image_sha256},
                {"compiler_patch_set_sha256", s.compiler_patch_set_sha256},
                {"digest", s.dependency_digest},
                {"source_name", s.source_name},
                {"source_proof", s.source_proof_checked},
                {"source_size", s.source_proof_bytes},
                {"references_resolved", s.references_resolved},
                {"declarations_resolved", s.declarations_resolved},
                {"retained_roles", s.retained_roles},
                {"references", Json::array()},
                {"declarations", Json::array()}};
    static constexpr const char* statuses[] = {"preserved",  "redirected",   "numeric",
                                               "unresolved", "needs-choice", "unavailable"};
    for (const auto& row : s.references) {
        const auto& e = row.selected;
        out["references"].push_back({{"id", e.original.id},
                                     {"context", context_name(e.context)},
                                     {"source", e.source},
                                     {"active", e.active},
                                     {"future", e.future_default},
                                     {"weak", row.weak_fallback},
                                     {"projection", e.before.projection},
                                     {"declaration", e.before.declaration},
                                     {"weak_name", e.before.weak_name},
                                     {"search", e.before.search},
                                     {"ordinary", e.before.ordinary_override},
                                     {"choice", e.ordinary_choice ? e.ordinary_choice->id : ""},
                                     {"before", target(row.before)},
                                     {"after", target(row.after)},
                                     {"word", row.word ? Json(*row.word) : Json(nullptr)},
                                     {"compiler_word", row.compiler_word ? Json(*row.compiler_word) : Json(nullptr)},
                                     {"file_offset", row.file_offset ? Json(*row.file_offset) : Json(nullptr)},
                                     {"consistent", row.original_consistent},
                                     {"status", statuses[static_cast<unsigned>(row.status)]}});
    }
    for (const auto& row : s.declarations)
        out["declarations"].push_back({{"id", row.original.id},
                                       {"before", target(row.before)},
                                       {"after", target(row.after)},
                                       {"status", statuses[static_cast<unsigned>(row.status)]}});
    return out;
}
#ifdef DIFFZILLA_ROUTING_FAILURE_TEST
void faults()
{
    using namespace diffzilla::benchmark;
    for (unsigned mode : {0u, 1u, 2u, 3u, 4u}) {
        Fixture f;
        auto req = request();
        if (mode == 1) {
            configure_weak_alias(f);
            req.choices.push_back({"", "alias-weak", "copy-b", FoldSourceContext::Canonical, {}});
        }
        if (mode == 2) {
            configure_folded(f);
            req.unit = "right-tu";
            req.context = FoldSourceContext::Member;
            req.source = "helper-m";
        }
        if (mode >= 3) configure_compiler(f,mode == 3 ? "compiler-dir32" : "compiler-header");
        const auto m = view(f.p);
        const auto p = policy(m, f.image);
        const auto operation = [&] { return d::review_replicated_routing(m, f.image, p, req); };
        const auto expected = signature(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(count && signature(baseline) == expected, "Missing routing allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<d::ReplicatedRoutingReview> result;
            fail_allocation_after(n);
            try {
                result = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached routing allocation");
            if (!result) {
                ++refused;
                continue;
            }
            need(signature(*result) == expected, "Fault changed completed routing facts");
            ++recovered;
        }
        need(refused && signature(operation()) == expected && m.work_stats().legacy_materializations == 0,
             "Routing failure mutated the retained input or changed retry");
        std::cout << "Routing mode " << mode << ": " << count << " positions; " << refused << " refusals; " << recovered
                  << " identical results\n";
    }
}
#endif
void emit(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Evidence directory must be new");
    for (const auto* mode : {"plain", "per-unit", "alias", "weak", "weak-alias", "numeric", "retained", "folded-member",
                             "folded-active", "compiler-dir32", "compiler-rel32", "compiler-weak", "compiler-unobserved",
                             "compiler-numeric", "compiler-header", "compiler-retained"}) {
        Fixture f;
        auto req = request();
        ReplicatedPolicy selected = ReplicatedPolicy::Single;
        const std::string name = mode;
        if (name.starts_with("compiler-")) configure_compiler(f,name);
        if (name == "per-unit")
            selected = ReplicatedPolicy::PerUnit;
        if (name == "alias") {
            f.p.symbols.push_back(
                {"alias", "_Interior", {}, "data-b", Rva{0x3022}, SymbolBinding::Local, SymbolKind::Data, 2});
            auto& ref = *std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
            ref.target_id = "alias";
            ref.addend = -2;
            req.choices.push_back({"this-b", {}, "copy-b", FoldSourceContext::Canonical, {}});
        }
        if (name == "weak") {
            f.p.required_features["weak-externals"] = 1;
            std::ranges::find(f.p.symbols, "b", &ProjectSymbol::id)->binding = SymbolBinding::External;
            f.evidence().push_back(
                {"weak-data", "weak-external-v1", "b", "source", "1",
                 R"({"version":1,"unit_kind":"module","unit":"right","name":"_WeakData","fallback_kind":"symbol","search":2})"});
            f.evidence().push_back(
                {"weak-field", "weak-reference-v1", "this-b", "source", "1",
                 R"({"version":1,"declaration":"weak-data","context":"canonical","source":"","addend":0})"});
        }
        if (name == "weak-alias") {
            configure_weak_alias(f);
            req.choices.push_back({"", "alias-weak", "copy-b", FoldSourceContext::Canonical, {}});
        }
        if (name == "numeric") {
            auto& ref = *std::ranges::find(f.p.references, "this-b", &ProjectReference::id);
            ref.state = ReferenceState::Rejected;
            ref.target_id.clear();
            ref.observed_target.reset();
        }
        if (name == "retained") {
            configure_retained(f);
            req.unit = "common";
        }
        if (name == "folded-member" || name == "folded-active") {
            configure_folded(f, name == "folded-active");
            req.unit = "right-tu";
            if (name == "folded-member") {
                req.context = FoldSourceContext::Member;
                req.source = "helper-m";
            }
        }
        const auto path = root / mode;
        std::filesystem::create_directory(path);
        save_project_new(f.p, path / "project");
        std::ofstream image(path / "original.exe", std::ios::binary);
        image.exceptions(std::ios::badbit | std::ios::failbit);
        image.write(reinterpret_cast<const char*>(f.bytes.data()), static_cast<std::streamsize>(f.bytes.size()));
        image.close();
        const auto m = load_project_read_view(path / "project");
        const auto p = policy(m, f.image, selected);
        const auto routes = d::review_replicated_routing(m, f.image, p, req);
        auto json = signature(routes);
        json["choices"] = Json::array();
        for (const auto& c : req.choices)
            json["choices"].push_back({{"reference", c.reference},
                                       {"declaration", c.declaration},
                                       {"copy", c.copy},
                                       {"context", context_name(c.context)},
                                       {"source", c.source}});
        std::ofstream report(path / "routing.json", std::ios::binary);
        report.exceptions(std::ios::badbit | std::ios::failbit);
        report << json.dump(2) << '\n';
    }
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    try {
        basic();
        compiler_routing();
        aliases();
        weak_and_numeric();
        weak_alias();
        retained_role();
        weak_extra_provenance();
        folded_sources();
        active_source();
        boundaries_and_fences();
#ifdef DIFFZILLA_ROUTING_FAILURE_TEST
        faults();
#endif
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir")
            emit(std::filesystem::absolute(argv[2]));
        std::cout << "Scoped replicated routing tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"basic", basic},
        {"compiler_routing", compiler_routing},
        {"aliases", aliases},
        {"weak_and_numeric", weak_and_numeric},
        {"weak_alias", weak_alias},
        {"retained_role", retained_role},
        {"weak_extra_provenance", weak_extra_provenance},
        {"folded_sources", folded_sources},
        {"active_source", active_source},
        {"boundaries_and_fences", boundaries_and_fences},
#ifdef DIFFZILLA_ROUTING_FAILURE_TEST
        {"faults", faults},
#endif
    });
}

#endif
