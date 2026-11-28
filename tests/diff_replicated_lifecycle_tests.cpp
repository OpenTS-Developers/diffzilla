#include "../src/diff_replicated_lifecycle.hpp"
#include "../src/diff_replicated_adoption.hpp"
#include "../src/compiler_proof_bytes.hpp"
#include "../src/switch_storage_v2.hpp"
#include <array>
#include "../src/export_bytes.hpp"
#include "../src/project_read_access.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "json.hpp"
#include "replicated_lifecycle_fixture.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
#ifdef DIFFZILLA_LIFECYCLE_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
#if defined(DIFFZILLA_LIFECYCLE_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
int main()
{
    std::cerr << "Global allocation fault injection requires MSVC checked iterators disabled. "
                 "Use Release for this sweep.\n";
    return 77;
}
#else
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F call, std::string_view why = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        call();
    } catch (const ValidationError& e) {
        need(why.empty() || std::string_view(e.what()).find(why) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(why));
}
ProjectReadView view(Project p)
{
    validate_structure(p);
    return ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
}
using Fixture = testing::replicated_fixture::Fixture;
const auto& node(const d::ReplicatedLifecycleReview& review, std::string_view role)
{
    const auto& s = review.summary();
    const auto at = std::ranges::find_if(s.roles, [&](const auto& r) { return r.original.id == role; });
    need(at != s.roles.end(), "Missing role fact");
    return s.nodes.at(at->node);
}
bool has(const d::ReplicatedLifecycleReview& review, std::string_view code)
{
    return std::ranges::any_of(review.summary().diagnostics, [&](const auto& d) { return d.code == code; });
}
Json summary_signature(const d::ReplicatedLifecycleReviewSummary& s)
{
    Json j = {{"group", s.group},
              {"image", s.image_sha256},
              {"digest", s.dependency_digest},
              {"data_equal", s.data_payload_equivalent},
              {"relationships", s.declared_relationships_observed},
              {"closed", s.known_consumer_closed},
              {"home_init", s.home_has_initializer},
              {"nonhome_init", s.nonhome_has_initializer},
              {"visits", s.visits},
              {"retained", s.retained_bytes},
              {"instructions", s.instructions},
              {"functions", s.functions_scanned},
              {"unscanned", s.unscanned_functions},
              {"unscanned_bytes", s.unscanned_executable_bytes},
              {"indirect", s.indirect_transfers},
              {"hints", s.address_hints},
              {"image_roots", s.unparsed_image_roots},
              {"proof_steps", s.native_proof_steps},
              {"nodes", Json::array()},
              {"roles", Json::array()},
              {"edges", Json::array()},
              {"diagnostics", Json::array()}};
    for (const auto& n : s.nodes)
        j["nodes"].push_back({{"owner", n.owner},
                              {"rva", n.start.value},
                              {"size", n.size},
                              {"kind", static_cast<int>(n.kind)},
                              {"roles", n.roles},
                              {"copies", n.copies},
                              {"other_roles", n.other_roles},
                              {"aliases", n.aliases},
                              {"hash", n.payload_sha256},
                              {"extent", n.extent_confirmed},
                              {"backed", n.backed},
                              {"unique", n.unique_owner},
                              {"decoded", n.decoded},
                              {"shared", n.shared},
                              {"contextual", n.contextual},
                              {"image_root", n.image_root},
                              {"candidate", n.nonhome_candidate},
                              {"retained_use", n.retained_by_known_use}});
    for (const auto& r : s.roles)
        j["roles"].push_back({{"id", r.original.id},
                              {"copy", r.original.copy},
                              {"entity", r.original.entity},
                              {"parent", r.original.parent},
                              {"rva", r.original.start.value},
                              {"name", r.original.raw_name},
                              {"node", r.node},
                              {"observed", r.relationship_observed},
                              {"enabled", r.original.enabled}});
    for (const auto& e : s.edges)
        j["edges"].push_back({{"kind", static_cast<int>(e.kind)},
                              {"source", e.source.value},
                              {"width", e.width},
                              {"instruction", e.instruction ? Json(e.instruction->value) : Json(nullptr)},
                              {"ref", e.original ? e.original->id : ""},
                              {"state", e.original ? Json(static_cast<int>(e.original->state)) : Json(nullptr)},
                              {"destination", e.destination ? Json(e.destination->value) : Json(nullptr)},
                              {"fixed", e.destination && e.destination->absolute},
                              {"source_nodes", e.source_nodes},
                              {"target_nodes", e.target_nodes},
                              {"target_copies", e.target_copies},
                              {"symbolic_nodes", e.symbolic_target_nodes},
                              {"symbolic_copies", e.symbolic_target_copies},
                              {"symbolic_owners", e.symbolic_target_owners},
                              {"source_function", e.source_function},
                              {"strong", e.strong},
                              {"consistent", e.consistent},
                              {"contextual", e.contextual},
                              {"indexed", e.indexed}});
    for (const auto& i : s.diagnostics)
        j["diagnostics"].push_back({i.code, i.entity_id, i.message});
    if (!s.compiler_patch_set_sha256.empty()) {
        j["compiler_patch_set_sha256"] = s.compiler_patch_set_sha256;
        for (std::size_t n = 0; n < s.edges.size(); ++n) {
            const auto& e = s.edges[n];
            j["edges"][n]["original_destination"] = e.original_destination ? Json(e.original_destination->value) : Json(nullptr);
            j["edges"][n]["original_fixed"] = e.original_destination && e.original_destination->absolute;
        }
    }
    if (s.original_runtime) {
        const auto& a = *s.original_runtime;
        d::ReplicatedLifecycleReviewSummary raw;
        raw.nodes = a.nodes; raw.edges = a.edges;
        auto graph = summary_signature(raw);
        j["original_runtime"] = {{"digest",a.dependency_digest},{"nodes",std::move(graph["nodes"])},
            {"edges",std::move(graph["edges"])},{"retained_roles",a.retained_roles},{"nonhome_data_uses",a.nonhome_data_uses},
            {"unrouted_data_uses",a.unrouted_data_uses},
            {"scope_checked",a.scope_checked},{"omissions_compatible",a.role_omissions_compatible},
            {"instructions",a.instructions},{"functions",a.functions_scanned},{"unscanned",a.unscanned_functions},
            {"indirect",a.indirect_transfers},{"code_bytes",a.code_bytes},{"unscanned_bytes",a.unscanned_executable_bytes}};
    }
    return j;
}
Json signature(const d::ReplicatedLifecycleReview& review) { return summary_signature(review.summary()); }
void basic()
{
    Fixture f;
    const auto model = view(f.p);
    const auto data = d::review_replicated_data(model, f.image, "group");
    const auto review = d::review_replicated_lifecycle(model, f.image, data);
    const auto& s = review.summary();
    need(s.nodes.size() == 10 && s.roles.size() == 10 && s.data_payload_equivalent &&
             s.declared_relationships_observed && s.known_consumer_closed,
         signature(review).dump());
    need(s.home_has_initializer && s.nonhome_has_initializer && s.unscanned_executable_bytes > 0 &&
             s.unscanned_functions == 0,
         "Unknown coverage or lifecycle facts disappeared");
    need(!node(review, "role-init-a").nonhome_candidate && node(review, "role-init-b").nonhome_candidate &&
             node(review, "role-helper-b").decoded && node(review, "role-slot-b").nonhome_candidate,
         "Home and nonhome storage confused");
    need(review.is_current(model, *f.image) && model.work_stats().legacy_materializations == 0,
         "Lifecycle review flattened or lost source identity");
    auto copy = review;
    need(&copy.summary() == &review.summary(), "Lifecycle facts were copied mutably");
    // The same raw helper name has unrelated roles; neither association is inferred from it.
    need(node(review, "role-init-a").start.value == 0x1020 && node(review, "role-helper-b").start.value == 0x10a0,
         "Generated names merged roles");
    f.call(0x10e0, 0x10a0);
    f.body(0x10e5, {0xc3});
    f.refresh();
    const auto outside = f.review();
    need(!outside.summary().known_consumer_closed && node(outside, "role-helper-b").retained_by_known_use &&
             node(outside, "role-dtor-b").retained_by_known_use,
         "Unrecorded outside call did not retain its dependency closure");
    need(std::ranges::any_of(outside.summary().edges,
                             [](const auto& e) {
                                 return e.source_function == "outside" &&
                                        e.kind == d::ReplicatedLifecycleEdgeKind::Call && e.strong && !e.original;
                             }),
         "Outside decoded call was not recorded");
    f = Fixture{};
    f.role("shared-a", "copy-a", "initializer-helper", "register", "role-helper-a", "common");
    f.role("shared-b", "copy-b", "initializer-helper", "register", "role-helper-b", "common");
    const auto shared = f.review();
    need(node(shared, "shared-a").shared && !node(shared, "shared-a").nonhome_candidate &&
             shared.summary().known_consumer_closed,
         "Retained common helper prevented otherwise closed entry removal");
    f = Fixture{};
    f.body(0x10e0, {0xeb, 0xde, 0x90, 0x90, 0x90, 0xc3});
    f.refresh();
    need(node(f.review(), "role-dtor-b").retained_by_known_use, "External short branch was ignored");
}
void decisions()
{
    Fixture f;
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x4010c0);
    f.refresh();
    f.p.references.push_back(
        {"numeric", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected});
    const auto numeric = f.review();
    need(numeric.summary().known_consumer_closed && numeric.summary().address_hints > 0 &&
             node(numeric, "role-dtor-b").nonhome_candidate,
         "Numeric address coincidence became a proven pointer");
    need(std::ranges::any_of(numeric.summary().edges,
                             [](const auto& e) {
                                 return e.original && e.original->id == "numeric" &&
                                        e.original->state == ReferenceState::Rejected && !e.strong;
                             }),
         "Numeric rejection was reopened");
    f.call(0x10e0, 0x10c0);
    f.refresh();
    f.p.references.back().kind = RelocationKind::Rel32;
    const auto transfer = f.review();
    need(!transfer.summary().known_consumer_closed && node(transfer, "role-dtor-b").retained_by_known_use,
         "A rejected mapping hid an executed direct transfer");
    need(f.p.references.back().state == ReferenceState::Rejected,
         "Physical control-flow evidence changed saved intent");
    f = Fixture{};
    f.weak();
    const auto weak = f.review();
    need(!weak.summary().known_consumer_closed && node(weak, "role-dtor-b").retained_by_known_use &&
             std::ranges::any_of(weak.summary().edges, [](const auto& e) { return e.contextual; }),
         "Weak contexts were silently resolved");
    f = Fixture{};
    f.word(0x2104, 0x401020);
    f.refresh();
    const auto slot = f.review();
    need(has(slot, "lifecycle-field") && !slot.summary().declared_relationships_observed,
         "Slot bytes trusted the saved destination");
    f = Fixture{};
    auto helper = std::ranges::find(f.p.symbols, "helper-b", &ProjectSymbol::id);
    need(helper != f.p.symbols.end(), "Missing helper");
    helper->size.reset();
    const auto extent = f.review();
    need(has(extent, "lifecycle-extent") && !extent.summary().known_consumer_closed, "Missing function extent guessed");
    f = Fixture{};
    f.bytes[Fixture::at(0x10a0)] = std::byte{0x0f};
    f.bytes[Fixture::at(0x10a0) + 1] = std::byte{0x0f};
    f.refresh();
    const auto invalid = f.review();
    need(!node(invalid, "role-helper-b").decoded && !invalid.summary().known_consumer_closed,
         "Unproved code was called complete");
}
Fixture outside_expression(std::string target = "dtor-b", std::int64_t addend = 1, Rva destination = Rva{0x10c1})
{
    Fixture f;
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x400000 + destination.value);
    f.refresh();
    f.p.references.push_back(
        {"outside-symbol", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, std::move(target), addend, destination});
    return f;
}
const auto& field_edge(const d::ReplicatedLifecycleReview& review, std::string_view id)
{
    const auto& edges = review.summary().edges;
    const auto at = std::ranges::find_if(edges, [&](const auto& e) {
        return e.kind == d::ReplicatedLifecycleEdgeKind::Field && e.original && e.original->id == id;
    });
    need(at != edges.end(), "Missing selected original expression");
    return *at;
}
void symbolic_outside()
{
    auto f = outside_expression();
    const auto review = f.review();
    need(!node(review, "role-dtor-b").nonhome_candidate && node(review, "role-dtor-b").retained_by_known_use &&
             !review.summary().known_consumer_closed,
         "Accepted outside-span symbol expression lost its required definition");
    const auto& edge = field_edge(review, "outside-symbol");
    need(edge.target_nodes.empty() && edge.symbolic_target_nodes.size() == 1 && edge.strong &&
             edge.original->target_id == "dtor-b" && edge.original->addend == 1 &&
             review.summary().nodes[edge.symbolic_target_nodes[0]].start.value == 0x10c0,
         "Named expression became a physical use or lost its signed addend");
    f = outside_expression("dtor-b", -1, Rva{0x10bf});
    need(node(f.review(), "role-dtor-b").retained_by_known_use, "Negative outside addend lost linkage");
    f = outside_expression("dtor-b", -160, Rva{0x1020});
    const auto other = f.review();
    const auto& cross = field_edge(other, "outside-symbol");
    need(cross.target_nodes.size() == 1 && cross.symbolic_target_nodes.size() == 1 &&
             other.summary().nodes[cross.target_nodes[0]].start.value == 0x1020 &&
             other.summary().nodes[cross.symbolic_target_nodes[0]].start.value == 0x10c0,
         "Physical destination replaced canonical symbol identity");
    f = outside_expression();
    auto original = std::ranges::find(f.p.references, "outside-symbol", &ProjectReference::id);
    need(original != f.p.references.end(), "Missing expression");
    f.word(0x10e1, 0x4010c2);
    f.refresh();
    const auto inconsistent = f.review();
    need(!field_edge(inconsistent, "outside-symbol").consistent &&
             node(inconsistent, "role-dtor-b").retained_by_known_use,
         "Inconsistent accepted intent silently lost its named definition");
    f = outside_expression();
    original = std::ranges::find(f.p.references, "outside-symbol", &ProjectReference::id);
    need(original != f.p.references.end(), "Missing expression");
    original->state = ReferenceState::Rejected;
    original->target_id.clear();
    original->addend = 0;
    need(f.review().summary().known_consumer_closed, "Numeric rejection acquired a symbolic definition");
    f = outside_expression();
    auto primary = std::ranges::find(f.p.symbols, "dtor-b", &ProjectSymbol::id);
    need(primary != f.p.symbols.end(), "Missing destructor");
    auto alias = *primary;
    alias.id = "dtor-alias";
    alias.name = "_Alias";
    f.p.symbols.push_back(std::move(alias));
    const auto canonical = f.review();
    original = std::ranges::find(f.p.references, "outside-symbol", &ProjectReference::id);
    need(original != f.p.references.end(), "Missing alias expression");
    original->target_id = "dtor-alias";
    const auto aliased = f.review();
    need(node(aliased, "role-dtor-b").retained_by_known_use &&
             field_edge(aliased, "outside-symbol").original->target_id == "dtor-alias" &&
             canonical.summary().dependency_digest != aliased.summary().dependency_digest,
         "Alias identity or unchanged-address expression change disappeared");
    f = outside_expression("same-name", 1, Rva{0x1001});
    auto entry = std::ranges::find(f.p.symbols, "entry", &ProjectSymbol::id);
    need(entry != f.p.symbols.end(), "Missing entry");
    auto unrelated = *entry;
    unrelated.id = "same-name";
    unrelated.name = "_$E7";
    unrelated.binding = SymbolBinding::Local;
    f.p.symbols.push_back(std::move(unrelated));
    need(f.review().summary().known_consumer_closed, "Raw name coincidence created a linkage identity");
    f = outside_expression("b", 8, Rva{0x3028});
    const auto data = f.review();
    const auto& data_edge = field_edge(data, "outside-symbol");
    need(data_edge.target_copies.empty() && data_edge.symbolic_target_copies == std::vector<StableId>{"copy-b"},
         "One-past data expression lost its copy identity");
    f = outside_expression("anchor:code-b", 65, Rva{0x10c1});
    const auto anchor = f.review();
    const auto& anchor_edge = field_edge(anchor, "outside-symbol");
    need(anchor_edge.target_nodes.empty() && anchor_edge.symbolic_target_nodes.size() == 3 &&
             anchor_edge.symbolic_target_owners == std::vector<StableId>{"code-b"} &&
             !anchor.summary().known_consumer_closed,
         "Contribution-anchor linkage lost affected lifecycle ranges");
    f = outside_expression("anchor:data-b", 8, Rva{0x3028});
    const auto data_anchor = f.review();
    const auto& anchored = field_edge(data_anchor, "outside-symbol");
    need(anchored.target_copies.empty() && anchored.symbolic_target_copies == std::vector<StableId>{"copy-b"} &&
             anchored.symbolic_target_owners == std::vector<StableId>{"data-b"},
         "Data anchor lost original ownership");
    f = Fixture{};
    f.call(0x1080, 0x10b8);
    f.refresh();
    auto call = std::ranges::find(f.p.references, "call-b", &ProjectReference::id);
    need(call != f.p.references.end(), "Missing initializer call");
    call->addend = 24;
    call->observed_target = Rva{0x10b8};
    const auto parent = f.review();
    auto helper =
        std::ranges::find(parent.summary().roles, "role-helper-b", [](const auto& r) { return r.original.id; });
    need(helper != parent.summary().roles.end() && !helper->relationship_observed &&
             !parent.summary().declared_relationships_observed &&
             !field_edge(parent, "call-b").symbolic_target_nodes.empty(),
         "Linkage requirement fabricated an observed parent relationship");
}
void additional()
{
    Fixture f;
    f.role("guard-b", "copy-b", "initializer-storage", "b", "role-helper-b", "right");
    const auto bss = f.review();
    need(node(bss, "guard-b").backed && node(bss, "guard-b").payload_sha256 == sha256("bss:8"),
         "BSS lifecycle storage was fabricated or refused");
    f = Fixture{};
    std::erase_if(f.evidence(), [](const auto& row) {
        return row[1] == "replicated-role-v1" && Json::parse(row[5])["copy"] == "copy-a";
    });
    const auto no_home = f.review();
    need(!no_home.summary().home_has_initializer && no_home.summary().nonhome_has_initializer &&
             no_home.summary().known_consumer_closed,
         "No declared home initializer was inferred or concealed");
    f = Fixture{};
    std::erase_if(f.evidence(), [](const auto& row) { return row[1] == "replicated-role-v1"; });
    need(!f.review().summary().known_consumer_closed, "No role declarations became lifecycle proof");
    f = Fixture{};
    for (unsigned n = 0; n < 64; ++n) {
        const auto id = "extra-" + std::to_string(n);
        const auto rva = 0x2200 + 4 * n;
        f.word(rva, 0x401080);
        f.p.contributions.push_back(
            {id, "right", f.p.contributions[5].section_id, Rva{rva}, 4, SectionKind::ReadOnlyData, 4});
        f.p.references.push_back({"ref-" + id, id, Rva{rva}, RelocationKind::Dir32, "init-b", 0, Rva{0x1080}});
        f.role("role-" + id, "copy-b", "initializer-slot", "ref-" + id, "role-init-b", "right");
    }
    f.refresh();
    const auto slots = f.review();
    need(slots.summary().roles.size() == 74 && slots.summary().known_consumer_closed &&
             slots.summary().nodes.size() == 74,
         "Separate CRT registrations were merged or lost");
    f = Fixture{};
    for (auto& row : f.evidence())
        if (row[0] == "role-init-b") {
            row[2] = "entry";
            auto j = Json::parse(row[5]);
            j["unit"] = "common";
            row[5] = j.dump();
        }
    auto slot = std::ranges::find(f.p.references, "slot-b", &ProjectReference::id);
    need(slot != f.p.references.end(), "Missing slot");
    slot->target_id = "entry";
    slot->observed_target = Rva{0x1000};
    f.word(0x2104, 0x401000);
    f.refresh();
    const auto entry = f.review();
    need(node(entry, "role-init-b").image_root && !node(entry, "role-init-b").nonhome_candidate &&
             has(entry, "lifecycle-image-root"),
         "Image entry was offered for omission");
    f = Fixture{};
    // Another group with its own copies (a symbol is a copy in one group only, Model D, D7(e)).
    for (const auto* id : {"a", "b"}) {
        auto other = *std::ranges::find(f.p.symbols, std::string(id), &ProjectSymbol::id);
        other.id = std::string("other-sym-") + id;
        f.p.symbols.push_back(std::move(other));
    }
    f.evidence().push_back(
        {"other-group", "replicated-definition-v1", "other-sym-a", "source", "1",
         R"({"version":1,"linkage":"_Other","home":"other-a","policy":"per-unit","verification_digest":""})"});
    f.evidence().push_back({"other-a", "replicated-copy-v1", "other-sym-a", "source", "1",
                            R"({"version":1,"group":"other-group","unit_kind":"module","unit":"left"})"});
    f.evidence().push_back({"other-b", "replicated-copy-v1", "other-sym-b", "source", "1",
                            R"({"version":1,"group":"other-group","unit_kind":"module","unit":"right"})"});
    f.role("other-use", "other-a", "initializer", "helper-b", "", "right");
    const auto other = f.review();
    need(!node(other, "role-helper-b").other_roles.empty() && !other.summary().known_consumer_closed,
         "Another group's lifecycle storage was omitted");

    auto alias = std::ranges::find(f.p.symbols, "helper-b", &ProjectSymbol::id);
    need(alias != f.p.symbols.end(), "Missing alias helper");
    auto unknown = *alias;
    unknown.id = "other-helper";
    unknown.size.reset();
    f.p.symbols.push_back(std::move(unknown));
    for (auto& row : f.evidence())
        if (row[0] == "other-use")
            row[2] = "other-helper";
    need(!node(f.review(), "role-helper-b").other_roles.empty(), "Other role with unknown extent vanished");
    f = Fixture{};
    f.p.comparison_units = {{"future-unit", "right", "Future", "future.obj", "future.cpp", {}, {}}};
    f.evidence().push_back(
        {"fold-review", "fold-correspondence", "init-b", "source", "1", "Synthetic disabled initializer occurrence"});
    f.p.fold_groups = {{"fold", "init-b", "code-b", Rva{0x1080}, 6, "fold-review", {}, {}}};
    f.p.fold_members = {{"fold-member",
                         "fold",
                         "decl:initializer",
                         "_FutureInitializer",
                         {},
                         SymbolBinding::External,
                         6,
                         NameEvidence::Documented,
                         DeclarationStatus::Reviewed,
                         "fold-review",
                         {}}};
    f.p.fold_emissions = {{"future-emission", "fold-member", "future-unit", {}, false, true, {}}};
    for (auto& row : f.evidence())
        if (row[0] == "copy-b" || (row[1] == "replicated-role-v1" && Json::parse(row[5])["copy"] == "copy-b")) {
            auto j = Json::parse(row[5]);
            j["unit_kind"] = "unit";
            j["unit"] = "future-unit";
            row[5] = j.dump();
        }
    for (auto& row : f.evidence())
        if (row[0] == "role-init-b") {
            row[2] = "future-emission";
            auto j = Json::parse(row[5]);
            j["entity_kind"] = "emission";
            j["unit_kind"] = "unit";
            j["unit"] = "future-unit";
            row[5] = j.dump();
        }
    const auto future = f.review();
    need(node(future, "role-init-b").contextual && !node(future, "role-init-b").nonhome_candidate &&
             !future.summary().known_consumer_closed &&
             std::ranges::any_of(
                 future.summary().roles,
                 [](const auto& r) { return r.original.entity == "future-emission" && !r.original.enabled; }),
         "Disabled logical occurrence acquired a physical omission decision");
}

void storage_and_identity()
{
    Fixture f;
    f.native_storage();
    const auto review = f.review();
    need(review.summary().native_proof_steps > 0 && node(review, "native-helper").decoded, signature(review).dump());
    need(std::ranges::any_of(review.summary().roles,
                             [](const auto& r) { return r.original.id == "native-table" && r.relationship_observed; }),
         "Native table dependency disappeared");
    f.word(0x1124, 0x401112);
    f.refresh();
    // A table entry that no longer matches its reference leaves nothing to prove.
    refuses([&] { f.prove_native_storage(); });
    f = Fixture{};
    const auto model = view(f.p);
    const auto data = d::review_replicated_data(model, f.image, "group");
    auto altered = f.p;
    altered.name = "New source";
    refuses([&] { d::review_replicated_lifecycle(view(altered), f.image, data); }, "stale");
    NativeTaskControl callback;
    unsigned count = 0;
    callback.progress = [&](const auto& p) {
        need(p.phase == "replicated-lifecycle-ready", "Internal borrowed callback escaped");
        ++count;
        f.bytes[Fixture::at(0x10e0)] = std::byte{0x90};
        *f.image = parse_pe(f.bytes);
    };
    const auto captured = d::review_replicated_lifecycle(model, f.image, data, {}, &callback);
    need(count == 1 && captured.summary().known_consumer_closed && !captured.is_current(model, *f.image),
         "Callback invalidated owned lifecycle facts");
    f = Fixture{};
    for (unsigned which = 0; which < 7; ++which) {
        d::ReplicatedLifecycleReviewLimits low;
        if (which == 0)
            low.visits = 1;
        if (which == 1)
            low.retained_bytes = 1;
        if (which == 2)
            low.nodes = 1;
        if (which == 3)
            low.edges = 0;
        if (which == 4)
            low.functions = 0;
        if (which == 5)
            low.instructions = 0;
        if (which == 6)
            low.total_code_bytes = 1;
        refuses([&] { f.review(low); });
    }
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        f.review({}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancellation ignored");
    const auto ready = view(f.p);
    const auto input = d::review_replicated_data(ready, f.image, "group");
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    cancelled = false;
    try {
        d::review_replicated_lifecycle(ready, f.image, input, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Final cancellation returned a partial capability");
}
Fixture compiler_fixture(std::string_view);
void update_native_hash(Fixture&);
#ifdef DIFFZILLA_LIFECYCLE_FAILURE_TEST
void faults()
{
    using namespace diffzilla::benchmark;
    const auto stable = [](const d::ReplicatedLifecycleReview& value) {
        auto j = signature(value);
        j.erase("visits");
        j.erase("retained");
        j.erase("proof_steps");
        return j;
    };
    {
        auto f = compiler_fixture("native-storage");
        f.bytes.resize(16u * 1024 * 1024); f.refresh(); update_native_hash(f);
        const auto model = view(f.p);
        const auto data = d::review_replicated_data(model,f.image,"group");
        begin_allocations();
        const auto reviewed = d::review_replicated_lifecycle(model,f.image,data);
        const auto counts = end_allocations();
        need(node(reviewed,"native-helper").decoded && counts.largest_request < 1024 * 1024 &&
             model.work_stats().legacy_materializations == 0,"Compiler lifecycle cloned a PE or flattened its mapping");
        std::cout << "16 MiB compiler lifecycle: largest allocation " << counts.largest_request << " bytes\n";
    }
    for (unsigned mode : {0u, 1u, 2u, 3u, 4u, 5u}) {
        Fixture f = mode < 3 ? Fixture{} : compiler_fixture(mode == 3 ? "changed-call" : mode == 4 ? "weak-changed" : "native-storage");
        if (mode == 1)
            f.weak();
        if (mode == 2)
            f.native_storage();
        const auto model = view(f.p);
        const auto data = d::review_replicated_data(model, f.image, "group");
        const auto operation = [&] { return d::review_replicated_lifecycle(model, f.image, data); };
        const auto expected = stable(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(stable(baseline) == expected && count, "Missing lifecycle allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<d::ReplicatedLifecycleReview> value;
            fail_allocation_after(n);
            try {
                value = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached lifecycle allocation");
            if (!value) {
                ++refused;
                continue;
            }
            need(stable(*value) == expected, "Fault changed completed lifecycle review");
            ++recovered;
        }
        need(refused && stable(operation()) == expected, "Lifecycle retry changed evidence");
        const std::array names{"Ordinary lifecycle", "Weak lifecycle", "Storage lifecycle",
            "Compiler lifecycle", "Compiler weak lifecycle", "Compiler storage lifecycle"};
        std::cout << names[mode]
                  << ": " << count << " positions; " << refused << " refusals; " << recovered << " identical results\n";
    }
}
#endif
const std::array compiler_cases{"equal", "changed-call", "changed-slot", "changed-storage", "changed-data",
    "unobserved-raw", "outside-added", "outside-removed", "stale-observation", "wrong-call", "weak-changed",
    "numeric", "memory", "absolute-zero", "absolute-stale", "native-storage",
    "unknown-code", "unknown-node", "unknown-header", "wrong-slot", "stale-slot", "data-old-only", "data-current-only", "data-matched"};
std::vector<std::byte> encoded(std::uint32_t value)
{
    std::vector<std::byte> bytes(4); testing::put32(bytes,0,value); return bytes;
}
void patch(Fixture& f, std::string id, std::uint32_t start, std::uint64_t size,
           std::optional<std::vector<std::byte>> bytes)
{
    f.p.required_features["post-link-patches"] = 1;
    auto& sources = f.p.extra_tables.front().rows;
    if (std::ranges::none_of(sources,[](const auto& r) { return r[0] == "patch-source"; }))
        sources.push_back({"patch-source","Synthetic lifecycle compiler capture",sha256("lifecycle capture"),"128"});
    const auto owner = id + "-patch";
    CsvDocument table{"evidence/compiler-" + id + ".csv",metadata_schema(MetadataKind::Evidence).header,
        {{owner,"post-link-patch-v1",f.p.image.id,"patch-source","1",
          Json{{"version",1},{"location","rva"},{"offset",start},{"size",size},
               {"preimage_sha256",bytes ? Json(sha256(*bytes)) : Json(nullptr)},
               {"note","Synthetic lifecycle compiler capture"}}.dump()}}};
    if (bytes) {
        std::string hex;
        for (auto b : *bytes) { const auto v = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[v >> 4]; hex += "0123456789abcdef"[v & 15]; }
        table.rows.push_back({id + "-bytes","post-link-preimage-v1",owner,"patch-source","2",
            Json{{"version",1},{"offset",0},{"bytes",hex}}.dump()});
    }
    f.p.extra_tables.push_back(std::move(table));
}
void update_native_hash(Fixture& f)
{
    if (std::ranges::any_of(f.evidence(), [](const auto& row) { return row[0] == "native-layout"; })) f.prove_native_storage();
}
Fixture compiler_fixture(std::string_view name)
{
    Fixture f;
    const auto reference = [&](std::string_view id) -> ProjectReference& {
        const auto at = std::ranges::find(f.p.references,id,&ProjectReference::id);
        need(at != f.p.references.end(),"Missing compiler reference"); return *at;
    };
    if (name == "equal") patch(f,"equal",0x1081,4,f.image->read(Rva{0x1081},4));
    else if (name == "changed-call" || name == "stale-observation" || name == "wrong-call") {
        f.call(0x1080,0x1040); f.refresh();
        reference("call-b").observed_target = Rva{name == "stale-observation" ? 0x10a0u : 0x1040u};
        patch(f,"call",0x1081,4,encoded((name == "wrong-call" ? 0x10e0u : 0x10a0u) - 0x1085u));
    } else if (name == "wrong-slot" || name == "stale-slot") {
        f.word(0x2104,0x401020); f.refresh();
        reference("slot-b").observed_target = Rva{name == "stale-slot" ? 0x1080u : 0x1020u};
        patch(f,"slot",0x2104,4,encoded(name == "stale-slot" ? 0x401080u : 0x401040u));
    } else if (name == "changed-slot" || name == "changed-storage" || name == "changed-data" || name == "unobserved-raw" || name == "weak-changed") {
        const auto at = name == "changed-slot" ? 0x2104u : name == "changed-storage" ? 0x2114u
            : name == "weak-changed" ? 0x10a6u : 0x10a1u;
        const auto raw = name == "changed-slot" ? 0x1020u : name == "changed-storage" || name == "weak-changed" ? 0x1060u : 0x3000u;
        const auto current = name == "changed-slot" ? 0x1080u : name == "changed-storage" || name == "weak-changed" ? 0x10c0u : 0x3020u;
        auto& r = reference(name == "changed-slot" ? "slot-b" : name == "changed-storage" ? "storage-ref-b"
            : name == "weak-changed" ? "dtor-use-b" : "this-b");
        f.word(at,name == "unobserved-raw" ? 0 : 0x400000 + raw); f.refresh();
        if (name == "unobserved-raw") r.observed_target.reset(); else r.observed_target = Rva{raw};
        if (name == "weak-changed") f.weak();
        patch(f,"field",at,4,encoded(0x400000 + current));
    } else if (name == "data-matched") {
        f.body(0x10e0,{0xa1,0,0,0,0,0xc3}); f.word(0x10e1,0x403020); f.refresh();
        f.p.references.push_back({"mapped-data","outside-code",Rva{0x10e1},RelocationKind::Dir32,"b",0,Rva{0x3020}});
        patch(f,"header",0x100,1,{});
    } else if (name == "data-old-only" || name == "data-current-only") {
        const auto empty = f.image->read(Rva{0x10e0},6);
        f.body(0x10e0,{0xa1,0,0,0,0,0xc3}); f.word(0x10e1,0x403020);
        if (name == "data-old-only") { f.refresh(); patch(f,"data-use",0x10e0,6,empty); }
        else {
            const auto compiler = parse_pe(f.bytes).read(Rva{0x10e0},6);
            f.body(0x10e0,{0xc3,0x90,0x90,0x90,0x90,0x90});
            patch(f,"data-use",0x10e0,6,compiler);
        }
    } else if (name == "outside-added" || name == "outside-removed" || name == "numeric" || name == "memory") {
        const auto before = f.image->read(Rva{0x10e0},6);
        if (name == "outside-added") {
            f.call(0x10e0,0x10a0); f.body(0x10e5,{0xc3});
            const auto compiler = parse_pe(f.bytes).read(Rva{0x10e0},6);
            f.body(0x10e0,{0xc3,0x90,0x90,0x90,0x90,0x90});
            patch(f,"outside",0x10e0,6,compiler);
        } else if (name == "outside-removed") {
            f.call(0x10e0,0x10a0); f.body(0x10e5,{0xc3}); f.refresh();
            patch(f,"outside",0x10e0,6,before);
        } else {
            f.body(0x10e0,{static_cast<unsigned char>(name == "memory" ? 0xa1 : 0xb8),0,0,0,0,0xc3});
            f.word(0x10e1,0x401060); f.refresh();
            f.p.references.push_back({"numeric","outside-code",Rva{0x10e1},RelocationKind::Dir32,{},0,{},ReferenceState::Rejected});
            patch(f,"numeric",0x10e1,4,encoded(0x4010c0));
        }
    } else if (name == "absolute-zero" || name == "absolute-stale") {
        f.p.required_features["absolute-references"] = 1;
        ProjectSymbol fixed; fixed.id = "fixed"; fixed.name = "__except_list"; fixed.absolute_value = 0;
        fixed.binding = SymbolBinding::External; f.p.symbols.push_back(std::move(fixed));
        std::ranges::find(f.p.symbols,"dtor-b",&ProjectSymbol::id)->size = 6;
        std::ranges::find(f.p.contributions,"code-b",&Contribution::id)->size = 0x46;
        f.body(0x10c0,{0x64,0xa1,4,0,0,0}); f.refresh();
        ProjectReference r{"absolute","code-b",Rva{0x10c2},RelocationKind::Dir32,"fixed",0};
        r.observed_absolute_value = name == "absolute-stale" ? 8 : 4; f.p.references.push_back(std::move(r));
        patch(f,"absolute",0x10c2,4,encoded(0));
    } else if (name == "native-storage" || name == "native-wrong") {
        f.native_storage();
        if (name == "native-storage") { f.bytes[Fixture::at(0x1106)] = std::byte{2}; f.refresh(); }
        patch(f,"bound",0x1106,1,std::vector<std::byte>{name == "native-wrong" ? std::byte{2} : std::byte{1}});
        update_native_hash(f);
    } else if (name == "unknown-code") patch(f,"unknown",0x10e0,1,{});
    else if (name == "unknown-node") patch(f,"unknown",0x10c0,1,{});
    else { need(name == "unknown-header","Unknown lifecycle case"); patch(f,"header",0x100,1,{}); }
    return f;
}
void compiler_reviews(const fs::path& root = {})
{
    if (!root.empty()) need(fs::create_directory(root),"Compiler lifecycle root must be new");
    // Compiler bytes that widen the image bound leave no provable storage layout.
    refuses([] { (void)compiler_fixture("native-wrong"); }, "pointer bounds");
    for (const auto name : compiler_cases) {
        const std::string_view selected = name;
        auto f = compiler_fixture(selected);
        const auto model = view(f.p);
        const auto data = d::review_replicated_data(model,f.image,"group");
        need(data.summary().payload_equivalent,"Compiler lifecycle lost BSS geometry");
        if (selected == "unobserved-raw") need(data.summary().original_fields_consistent,
            "An absent raw pointer observation was invented");
        const auto source = data.compiler_bytes(); need(bool(source),"Missing lifecycle compiler source");
        const auto held = source.use_count();
        const bool changed = std::ranges::any_of(source->records(),[](const auto& r) {
            return !r.preimage_sha256 || *r.preimage_sha256 != r.observed_sha256;
        });
        if (changed) refuses([&] { detail::validate_compiler_proof_basis(f.p,*source,nullptr); },"post-link-proof-basis");
        std::optional<d::ReplicatedLifecycleReview> reviewed;
        try { reviewed = d::review_replicated_lifecycle(model,f.image,data); }
        catch (const ValidationError& error) {
            need((selected == "unknown-code" || selected == "unknown-node") &&
                 std::string_view(error.what()).find("unknown preimage") != std::string_view::npos,error.what());
        }
        const bool unknown = selected == "unknown-code" || selected == "unknown-node";
        need(bool(reviewed) != unknown,"Unexpected lifecycle compiler admission/refusal");
        Json result{{"name",name},{"compiler_patch_set_sha256",source->sha256()},{"data_ready",true}};
        if (reviewed) {
            const auto& s = reviewed->summary();
            need(source.use_count() == held + 1 && s.compiler_patch_set_sha256 == source->sha256() &&
                 model.work_stats().legacy_materializations == 0,"Lifecycle did not share its exact immutable source");
            const bool closed = selected != "outside-added" && selected != "stale-observation" && selected != "wrong-call" &&
                selected != "weak-changed" && selected != "memory" && selected != "absolute-stale" &&
                selected != "wrong-slot" && selected != "stale-slot";
            need(s.known_consumer_closed == closed,std::string("Lifecycle closure differs: ") + name + signature(*reviewed).dump());
            need(s.original_runtime.has_value(),"Compiler lifecycle lacks original runtime facts");
            const auto& runtime = *s.original_runtime;
            if (selected == "outside-removed") {
                need(s.known_consumer_closed && runtime.scope_checked && !runtime.role_omissions_compatible &&
                     std::ranges::find(runtime.retained_roles,"role-helper-b") != runtime.retained_roles.end() &&
                     std::ranges::find(runtime.retained_roles,"role-dtor-b") != runtime.retained_roles.end(),
                     "Compiler closure hid a surviving raw call and its dependency chain");
                need(std::ranges::any_of(runtime.edges,[](const auto& e) {
                    return e.source_function == "outside" && e.kind == d::ReplicatedLifecycleEdgeKind::Call &&
                        e.strong && !e.original && e.destination == TargetValue(Rva{0x10a0});
                }),"Unrecorded raw call was not audited");
            }
            if (selected == "outside-added")
                need(runtime.scope_checked && runtime.role_omissions_compatible,
                     "A compiler-only call was invented as a raw runtime use");
            if (selected == "native-storage")
                need(!runtime.scope_checked && !runtime.role_omissions_compatible,
                     "A changed raw native partition borrowed compiler authority");
            if (selected == "data-matched")
                need(runtime.scope_checked && !runtime.nonhome_data_uses.empty() && runtime.unrouted_data_uses.empty(),
                     "An accepted matching compiler expression lost its existing route evidence");
            if (selected == "outside-removed" || selected == "data-old-only" || selected == "data-current-only" || selected == "data-matched") {
                d::ReplicatedPolicyRequest requested; requested.policy = ReplicatedPolicy::Single;
                for (const auto* kind : {"init","helper","dtor","storage","slot"})
                    requested.pairs.push_back({"role-" + std::string(kind) + "-a","role-" + std::string(kind) + "-b"});
                const auto policy = d::review_replicated_policy(model,f.image,data,*reviewed,requested);
                const auto& p = policy.summary();
                if (selected == "outside-removed") need(!p.known_consumer_closed,"Policy ignored raw role retention");
                if (selected == "data-old-only") need(!runtime.nonhome_data_uses.empty() &&
                    p.original_nonhome_data_uses && !p.ordinary_consumers_routable,"Raw data use lost routing requirement");
                if (selected == "data-current-only") need(runtime.nonhome_data_uses.empty() &&
                    p.unrouted_compiler_data_uses && !p.ordinary_consumers_routable,"Unrecorded compiler data use was silently routed");
                ReplicatedPolicyAcknowledgements ack; ack.address_identity = true; ack.initialization = true;
                ack.destruction = true; ack.runtime_scope = true;
                if (selected == "data-matched") {
                    need(!p.original_nonhome_data_uses && p.ordinary_consumers_routable && p.known_consumer_closed,
                        "Policy refused an accepted existing data route");
                    (void)d::prepare_replicated_policy_adoption(model,f.image,policy,ack);
                } else refuses([&] { (void)d::prepare_replicated_policy_adoption(model,f.image,policy,ack); },
                    selected == "outside-removed" ? "For uses in the original, leave the definitions in place" :
                    selected == "data-old-only" ? "each use of a non-home copy in the original" : "Record a relocation for the compiler's data use");
            }
            if (selected == "native-storage") need(node(*reviewed,"native-helper").decoded && s.native_proof_steps,
                "Native storage did not replay compiler bytes");
            if (selected == "absolute-zero" || selected == "absolute-stale")
                need(std::ranges::any_of(s.edges,[](const auto& e) { return e.original && e.original->id == "absolute" &&
                    e.destination == TargetValue(0,true) && e.original_destination == TargetValue(4,true); }),
                    "ABS0 erased the original observation or acquired an image target");
            if (selected == "changed-slot") {
                auto wrong = f.p;
                std::ranges::find(wrong.references,"slot-b",&ProjectReference::id)->target_id = "init-a";
                refuses([&] { (void)replicated_definitions(wrong); },"slot and declared initializer");
                auto provenance = f.p;
                std::ranges::find(provenance.references,"slot-b",&ProjectReference::id)->provenance = "source:1";
                const auto altered = view(provenance);
                const auto altered_data = d::review_replicated_data(altered,f.image,"group");
                const auto provenance_review = d::review_replicated_lifecycle(altered,f.image,altered_data);
                need(provenance_review.summary().known_consumer_closed && provenance_review.summary().dependency_digest != s.dependency_digest,
                     "Lifecycle reference provenance did not invalidate review");
                auto raw = f.p; raw.required_features.erase("post-link-patches");
                refuses([&] { (void)replicated_definitions(raw); },"slot and declared initializer");
            }
            if (selected == "unobserved-raw") {
                auto wrong = f.p;
                std::ranges::find(wrong.references,"this-b",&ProjectReference::id)->observed_target = Rva{0};
                const auto input = view(wrong);
                const auto checked = d::review_replicated_data(input,f.image,"group");
                need(!checked.summary().original_fields_consistent &&
                    !d::review_replicated_lifecycle(input,f.image,checked).summary().known_consumer_closed,
                    "An explicit zero observation was confused with an absent observation");
            }
            if (selected == "native-storage") {
                const std::shared_ptr<const PostLinkPatchSet> missing;
                refuses([&] { detail::function_storage_layout(model,*f.image,"register",nullptr,&missing); },"source differs");
            }
            if (selected == "changed-call") {
                need(std::ranges::any_of(s.edges,[](const auto& e) { return e.original && e.original->id == "call-b" &&
                    e.destination == TargetValue(Rva{0x10a0}) && e.original_destination == TargetValue(Rva{0x1040}) && e.consistent; }),
                    "Compiler call overwrote raw destination");
                auto low = d::ReplicatedLifecycleReviewLimits{}; low.retained_bytes = source->retained_bytes();
                refuses([&] { d::review_replicated_lifecycle(model,f.image,data,low); });
                std::stop_source stop; stop.request_stop(); NativeTaskControl cancel; cancel.stop_token = stop.get_token();
                bool stopped = false; try { (void)d::review_replicated_lifecycle(model,f.image,data,{},&cancel); }
                catch (const TaskCancelled&) { stopped = true; } need(stopped,"Compiler lifecycle ignored cancellation");
            }
            result["lifecycle"] = signature(*reviewed);
        } else result["lifecycle"] = nullptr;
        if (!root.empty()) {
            const auto directory = root / name; fs::create_directory(directory);
            save_project_new(f.p,directory / "project");
            if (reviewed) {
                const auto saved = load_project_read_view(directory / "project");
                const auto saved_data = d::review_replicated_data(saved,f.image,"group");
                result["lifecycle"] = signature(d::review_replicated_lifecycle(saved,f.image,saved_data));
            }
            std::ofstream image(directory / "original.exe",std::ios::binary); image.exceptions(std::ios::badbit | std::ios::failbit);
            image.write(reinterpret_cast<const char*>(f.bytes.data()),static_cast<std::streamsize>(f.bytes.size())); image.close();
            std::ofstream output(directory / "capture.json",std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
            output << result.dump(2) << '\n';
        }
    }
}
void emit(const fs::path& root)
{
    need(fs::create_directory(root), "Evidence root must be new");
    for (const auto* mode :
         {"plain", "outside", "numeric", "native-storage", "symbolic-outside", "symbolic-copy", "anchor-outside"}) {
        Fixture f;
        const std::string name = mode;
        if (name == "outside") {
            f.call(0x10e0, 0x10a0);
            f.body(0x10e5, {0xc3});
            f.refresh();
        }
        if (name == "numeric") {
            f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
            f.word(0x10e1, 0x4010c0);
            f.refresh();
            f.p.references.push_back(
                {"numeric", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected});
        }
        if (name == "native-storage")
            f.native_storage();
        if (name == "symbolic-outside")
            f = outside_expression();
        if (name == "symbolic-copy")
            f = outside_expression("b", 8, Rva{0x3028});
        if (name == "anchor-outside")
            f = outside_expression("anchor:code-b", 65, Rva{0x10c1});
        const auto path = root / name;
        fs::create_directory(path);
        save_project_new(f.p, path / "project");
        std::ofstream image(path / "original.exe", std::ios::binary);
        image.exceptions(std::ios::badbit | std::ios::failbit);
        image.write(reinterpret_cast<const char*>(f.bytes.data()), static_cast<std::streamsize>(f.bytes.size()));
        image.close();
        const auto model = load_project_read_view(path / "project");
        const auto data = d::review_replicated_data(model, f.image, "group");
        const auto life = d::review_replicated_lifecycle(model, f.image, data);
        std::ofstream report(path / "lifecycle.json", std::ios::binary);
        report.exceptions(std::ios::badbit | std::ios::failbit);
        report << signature(life).dump(2) << '\n';
    }
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        if (argc == 5 && std::string_view(argv[1]) == "--lifecycle-existing") {
            const auto model = load_project_read_view(fs::absolute(argv[2]));
            const auto image = std::make_shared<const PeImage>(load_pe(fs::absolute(argv[3])));
            const auto data = d::review_replicated_data(model, image, argv[4]);
            std::cout << signature(d::review_replicated_lifecycle(model, image, data)).dump() << '\n';
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--compiler-work-dir") {
            compiler_reviews(fs::absolute(argv[2])); return 0;
        }
        basic();
        compiler_reviews();
        decisions();
        symbolic_outside();
        additional();
        storage_and_identity();
#ifdef DIFFZILLA_LIFECYCLE_FAILURE_TEST
        faults();
#endif
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir")
            emit(fs::absolute(argv[2]));
        std::cout << "Replicated lifecycle review tests passed\n";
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
        {"compiler_reviews", [] { compiler_reviews(); }},
        {"decisions", decisions},
        {"symbolic_outside", symbolic_outside},
        {"additional", additional},
        {"storage_and_identity", storage_and_identity},
#ifdef DIFFZILLA_LIFECYCLE_FAILURE_TEST
        {"faults", faults},
#endif
    });
}
#endif
