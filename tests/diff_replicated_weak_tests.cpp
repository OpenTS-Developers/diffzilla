#include "json.hpp"

#include "../src/diff_replicated_object.hpp"
#include "../src/diff_project.hpp"
#include "../src/project_read_access.hpp"
#include "../src/replicated_package.hpp"
#include "../src/revision_editor.hpp"
#include "../src/text_format.hpp"
#include "diff_replica_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/metadata.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
#ifdef DIFFZILLA_REPLICA_WEAK_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#include <cstdlib>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f, std::string_view why = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError& e) {
        need(why.empty() || std::string_view(e.what()).find(why) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected weak-data refusal");
}
bool emit_evidence = false;
d::ReplicatedPolicyReview review(ProjectReadView v, std::shared_ptr<const PeImage> image)
{
    const auto data = d::review_replicated_data(v, image, "group");
    const auto life = d::review_replicated_lifecycle(v, image, data);
    return d::review_replicated_policy(v, image, data, life, {ReplicatedPolicy::Single, {}});
}
struct Fixture {
    fs::path root;
    std::shared_ptr<PeImage> image;
    ProjectReadView model;
    std::vector<std::byte> bytes;
    Fixture(fs::path directory, std::string shape)
        : root(std::move(directory)), bytes(testing::DiffReplicaFixture::image_bytes())
    {
        const bool bss = shape == "bss", direct = shape == "direct", whole = shape == "root",
                   unused = shape == "unused", payload = shape == "payload";
        if (bss) {
            testing::put_section(bytes, 2, ".bss", 0x3000, 0x200, 0, 0, 0xc0000080);
            testing::put32(bytes, 0x202, 0x403020);
        }
        if (payload)
            for (const auto at : {0x2100u, 0x2120u})
                testing::put32(bytes, testing::SyntheticPe::at(at), 0x402120);
        image = std::make_shared<PeImage>(parse_pe(bytes));
        auto p = testing::DiffReplicaFixture::mapping(*image);
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        p.required_features["weak-externals"] = 1;
        const std::string linkage = direct || payload ? "_PayloadB" : "_SharedData";
        for (auto& s : p.symbols)
            if (s.id == "copy-a" || s.id == "copy-b") {
                s.name = (direct || payload) && s.id == "copy-b" ? "_PayloadB"
                         : s.id == "copy-a"                      ? "_PrivateA"
                                                                 : "_PrivateB";
                if ((direct || payload) && s.id == "copy-b")
                    s.binding = SymbolBinding::External;
            }
        if (bss) {
            const auto section =
                std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x3000; });
            need(section != p.sections.end(), "Missing BSS section");
            for (auto& c : p.contributions)
                if (c.id == "data-a" || c.id == "data-b") {
                    c.kind = SectionKind::Bss;
                    c.section_id = section->id;
                    c.rva = Rva{c.id == "data-a" ? 0x3000u : 0x3020u};
                }
            for (auto& s : p.symbols)
                if (s.id == "copy-a" || s.id == "copy-b")
                    s.rva = Rva{s.id == "copy-a" ? 0x3000u : 0x3020u};
            p.references[0].observed_target = Rva{0x3020};
        }
        const std::string fallback = direct || payload ? "copy-b" : "alias-b";
        const std::string name = direct || payload ? linkage : whole ? linkage : "_Fallback";
        std::vector<d::ReplicatedAliasChoice> aliases;
        if (!direct && !payload) {
            p.symbols.push_back({"alias-b",
                                 name,
                                 {},
                                 "data-b",
                                 Rva{(bss ? 0x3020u : 0x2120u) + (whole ? 0u : 1u)},
                                 SymbolBinding::External,
                                 SymbolKind::Data,
                                 whole ? 4u : 2u});
            aliases.push_back({"alias-b", "member-b", shape == "rename" ? "_Different" : name});
            if (shape == "coalesced") {
                p.symbols.push_back(
                    {"alias-a", "_LocalA", {}, "data-a", Rva{0x2101}, SymbolBinding::Local, SymbolKind::Data, 2});
                aliases.push_back({"alias-a", "member-a", name});
            }
        }
        p.extra_tables = {{"sources.csv",
                           metadata_schema(MetadataKind::Source).header,
                           {{"source", "Synthetic weak data", sha256("weak data declarations"), "1"}}},
                          {"evidence/group.csv",
                           metadata_schema(MetadataKind::Evidence).header,
                           {{"group", "replicated-definition-v1", "copy-a", "source", "1",
                             Json{{"version", 1},
                                  {"linkage", linkage},
                                  {"home", "member-a"},
                                  {"policy", "single"},
                                  {"verification_digest", ""}}
                                 .dump()},
                            {"member-a", "replicated-copy-v1", "copy-a", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"a"})"},
                            {"member-b", "replicated-copy-v1", "copy-b", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"b"})"},
                            {"weak", "weak-external-v1", fallback, "source", "1",
                             Json{{"version", 1},
                                  {"unit_kind", "module"},
                                  {"unit", payload ? "a" : "b"},
                                  {"name", "_WeakData"},
                                  {"fallback_kind", "symbol"},
                                  {"search", shape == "search3" ? 3 : 2}}
                                 .dump()}}}};
        // Weak records naming nothing in the group: a vtable's destructor fallbacks in a large project.
        if (shape == "unrelated")
            for (int n = 0; n < 4000; ++n)
                p.extra_tables.back().rows.push_back({"weak-other-" + std::to_string(n), "weak-external-v1", "entry",
                                                      "source", "1",
                                                      Json{{"version", 1},
                                                           {"unit_kind", "module"},
                                                           {"unit", "b"},
                                                           {"name", "_Other" + std::to_string(n)},
                                                           {"fallback_kind", "symbol"},
                                                           {"search", 2}}
                                                          .dump()});
        if (payload) {
            p.references.push_back(
                {"data-a-field", "data-a", Rva{0x2100}, RelocationKind::Dir32, "copy-b", 0, Rva{0x2120}});
            p.references.push_back(
                {"data-b-field", "data-b", Rva{0x2120}, RelocationKind::Dir32, "copy-b", 0, Rva{0x2120}});
        }
        if (!unused)
            p.extra_tables.back().rows.push_back({"projection", "weak-reference-v1", payload ? "data-a-field" : "load",
                                                  "source", "1",
                                                  Json{{"version", 1},
                                                       {"declaration", "weak"},
                                                       {"context", "canonical"},
                                                       {"source", ""},
                                                       {"addend", direct || whole || payload ? 0 : -1}}
                                                      .dump()});
        const bool contextual = shape.starts_with("context-");
        if (contextual) {
            p.modules.push_back({"c", "Folded callers", "c.obj", "modules/c.toml"});
            p.contributions.front().module_id = "c";
            p.comparison_units = {{"c-one", "c", "One", "c.obj", "one.cpp", {}, "source:1"},
                                  {"c-two", "c", "Two", "two.obj", "two.cpp", {}, "source:1"}};
            p.extra_tables.back().rows.push_back(
                {"fold-proof", "fold-correspondence", "entry", "source", "1", "Synthetic seven-byte load body"});
            p.fold_groups = {{"callers", "entry", "code", Rva{0x1000}, 7, "fold-proof", "source:1", {}}};
            for (const auto* side : {"one", "two"}) {
                const std::string member = std::string("caller-") + side;
                p.fold_members.push_back({member,
                                          "callers",
                                          "decl:" + member,
                                          "_" + member,
                                          {},
                                          SymbolBinding::External,
                                          7,
                                          NameEvidence::Documented,
                                          DeclarationStatus::Reviewed,
                                          "fold-proof",
                                          "source:1"});
                p.fold_emissions.push_back(
                    {member + "-copy", member, std::string("c-") + side, {}, true, true, "source:1"});
            }
            // Replace the scalar contract with a default or an exact occurrence
            // decision in each independent unit.
            auto& evidence = p.extra_tables.back().rows;
            std::erase_if(evidence, [](const auto& row) {
                return row[1] == "weak-external-v1" || row[1] == "weak-reference-v1";
            });
            for (const auto* side : {"one", "two"}) {
                const std::string id = std::string("weak-") + side;
                const std::string member = std::string("caller-") + side;
                evidence.push_back({id, "weak-external-v1", fallback, "source", "1",
                                    Json{{"version", 1},
                                         {"unit_kind", "unit"},
                                         {"unit", std::string("c-") + side},
                                         {"name", std::string("_WeakData_") + side},
                                         {"fallback_kind", "symbol"},
                                         {"search", 2}}
                                        .dump()});
                evidence.push_back({std::string("projection-") + side, "weak-reference-v1", "load", "source", "1",
                                    Json{{"version", 1},
                                         {"declaration", id},
                                         {"context", shape == "context-emission" ? "emission" : "member"},
                                         {"source", shape == "context-emission" ? member + "-copy" : member},
                                         {"addend", -1}}
                                        .dump()});
            }
            if (shape == "context-override") {
                evidence.push_back(
                    {"weak-one-override", "weak-external-v1", fallback, "source", "1",
                     R"({"version":1,"unit_kind":"unit","unit":"c-one","name":"_WeakOverride","fallback_kind":"symbol","search":3})"});
                evidence.push_back(
                    {"projection-override", "weak-reference-v1", "load", "source", "1",
                     R"({"version":1,"declaration":"weak-one-override","context":"emission","source":"caller-one-copy","addend":-1})"});
            }
            if (shape == "context-ordinary") {
                p.required_features["weak-externals"] = 1;
                evidence.push_back(
                    {"ordinary-one", "weak-reference-v2", "load", "source", "1",
                     R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"c-one","context":"emission","source":"caller-one-copy"})"});
            }
            if (shape == "context-disabled") {
                p.fold_members.push_back({"caller-disabled",
                                          "callers",
                                          "decl:disabled",
                                          "_caller-disabled",
                                          {},
                                          SymbolBinding::External,
                                          7,
                                          NameEvidence::Documented,
                                          DeclarationStatus::Reviewed,
                                          "fold-proof",
                                          "source:1"});
                p.fold_emissions.push_back({"disabled-copy", "caller-disabled", "c-one", {}, false, false, "source:1"});
                evidence.push_back(
                    {"projection-disabled", "weak-reference-v1", "load", "source", "1",
                     R"({"version":1,"declaration":"weak-one","context":"member","source":"caller-disabled","addend":-1})"});
            }
            const auto proof = preview_fold_verification(p, *image, "callers");
            need(proof.valid, "Context fixture body proof failed");
            verify_fold(p, *image, "callers", proof.dependency_digest);
        }
        save_project_new(p, root);
        testing::DiffReplicaFixture::write(root / "original.exe", bytes);
        detail::RevisionEditor editor(load_project_snapshot(root));
        const auto before = editor.draft();
        if (contextual) {
            const auto proof = preview_fold_verification(before, *image, "callers");
            need(proof.valid && proof.dependency_digest == before.fold_groups().front().verification_digest,
                 "Default type bundle changed the source proof on save");
        }
        const auto candidate = d::prepare_replicated_policy_adoption_with_aliases(before, image, review(before, image),
                                                                                  {true, true, true, true}, aliases);
        need(candidate.summary().weak.declarations.size() == (shape == "context-override" ? 3
                                                              : contextual                ? 2
                                                                                          : 1) &&
                 (contextual || candidate.summary().weak.references.size() == (unused ? 0 : 1)),
             "Adoption lost weak contract facts");
        need(d::apply_replicated_policy_adoption(editor, candidate, image), "Weak policy did not adopt");
        need(editor.undo() && !editor.is_dirty() && editor.redo(), "Weak policy was not one history group");
        const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save weak data"));
        editor.mark_saved(saved.snapshot);
        model = editor.draft();
        if (contextual && emit_evidence) {
            std::vector<Symbol> strong;
            const auto weak = weak_externals(model);
            for (const auto& declaration : weak.declarations)
                strong.push_back({"strong:" + declaration.id,
                                  declaration.name,
                                  SymbolBinding::External,
                                  SymbolKind::Data,
                                  DefinedSymbol{"strong", 4 * strong.size()},
                                  {}});
            Section values{
                "strong",          ".data",
                Rva{0x4000},       4,
                SectionKind::Data, InitializedData{std::vector<std::byte>(4 * strong.size(), std::byte{0x5a})}};
            testing::DiffReplicaFixture::write(root / "strong.obj",
                                               emit_coff(ExportPlan({values}, std::move(strong), {})).bytes);
        }
        if (emit_evidence)
            for (const auto* unit : contextual ? std::vector<const char*>{"a", "b", "c-one", "c-two"}
                                               : std::vector<const char*>{"a", "b"}) {
                const auto prepared = d::prepare_replicated_object(model, image, unit);
                testing::DiffReplicaFixture::write(root / (std::string(unit) + ".obj"),
                                                   emit_coff(prepared.prepared().plan).bytes);
            }
    }
};
const Symbol* named(const ExportPlan& p, std::string_view name)
{
    const auto at = std::ranges::find(p.symbols(), name, &Symbol::name);
    return at == p.symbols().end() ? nullptr : &*at;
}
// The policy tables an export of these units carries. A weak fallback that names a copy routes like any reference.
void inventory(const Fixture& f, const d::ReplicatedObjectSource& source, std::span<const char* const> units)
{
    (void)source;
    const auto routes = d::project_replica_routes(f.model, *f.image, ExportMode::Unfolded, nullptr);
    need(routes != nullptr, "A replicated fixture has no routes");
    const auto p = f.model.materialize();
    std::map<StableId, StableId> modules;
    for (const auto& c : p.contributions)
        modules.emplace(c.id, c.module_id);
    std::vector<detail::ReplicaPackageUnit> exported;
    for (const auto* unit : units) {
        detail::ReplicaPackageUnit u{unit, {}};
        for (const auto& s : p.symbols)
            if (s.rva && modules.contains(s.contribution_id) && modules.at(s.contribution_id) == unit)
                u.symbols.emplace_back(s.id, s.id);
        exported.push_back(std::move(u));
    }
    const auto tables = detail::replica_package_tables(f.model, *routes, ExportMode::Unfolded, exported);
    const auto weak = weak_externals(f.model);
    for (const auto& declaration : weak.declarations)
        if (d::replica_weak_context(*routes, declaration.id, declaration.fallback_id))
            need(std::ranges::any_of(tables.at("replicated-targets-v1"),
                                     [&](const auto& r) { return r[0] == declaration.fallback_id; }),
                 "A weak fallback to a copy has no target");
    if (emit_evidence)
        for (const auto& [name, rows] : tables) {
            const auto directory = f.root / ".local" / "replica-inventory";
            fs::create_directories(directory);
            std::ofstream file(directory / (name + ".csv"), std::ios::binary);
            file.exceptions(std::ios::failbit | std::ios::badbit);
            file << write_csv(detail::replica_package_headers().at(name), rows);
        }
}
void workflow(const fs::path& parent)
{
    for (const auto* shape : {"alias", "unused", "direct", "bss", "coalesced", "root", "search3"}) {
        Fixture f(parent / shape, shape);
        const auto digest = load_project_snapshot(f.root).project().digest;
        const auto source = d::prepare_replicated_source(f.model, f.image);
        const char* units[] = {"a", "b"};
        inventory(f, source, units);
        const auto policy = review(f.model, f.image);
        d::ReplicatedWeakDataSummary measured;
        need(d::stored_replicated_policy_current(f.model, f.image, policy, nullptr, &measured) && measured.visits > 1 &&
                 measured.retained_bytes > 1,
             "Missing bounded weak-data review");
        d::ReplicatedWeakDataLimits exact{measured.visits, measured.retained_bytes};
        d::ReplicatedWeakDataSummary admitted;
        need(d::stored_replicated_policy_current(f.model, f.image, policy, nullptr, &admitted, exact) &&
                 admitted.visits == measured.visits && admitted.retained_bytes == measured.retained_bytes,
             "Exact measured weak-data limits refused");
        for (bool work : {true, false}) {
            auto low = exact;
            if (work)
                --low.visits;
            else
                --low.retained_bytes;
            d::ReplicatedWeakDataSummary sentinel;
            sentinel.visits = 123;
            need(!d::stored_replicated_policy_current(f.model, f.image, policy, nullptr, &sentinel, low) &&
                     sentinel.visits == 123,
                 "Under-budget review exposed partial weak facts");
        }
        const auto p = d::prepare_replicated_object(f.model, f.image, "b");
        const auto& plan = p.prepared().plan;
        const auto* weak = named(plan, "_WeakData");
        need(weak && weak->binding == SymbolBinding::External, "Weak primary lost");
        const auto* record = std::get_if<WeakUndefinedSymbol>(&weak->location);
        need(record && record->search == (std::string_view(shape) == "search3" ? 3u : 2u), "Weak search changed");
        const auto fallback = std::ranges::find(plan.symbols(), record->fallback_symbol_id, &Symbol::id);
        need(fallback != plan.symbols().end() && fallback->binding == SymbolBinding::External &&
                 fallback->name == (std::string_view(shape) == "direct" ? "_PayloadB"
                                    : std::string_view(shape) == "root" ? "_SharedData"
                                                                        : "_Fallback"),
             "Fallback contract changed");
        need(p.summary().weak.declarations.size() == 1 &&
                 p.summary().weak.references.size() == (std::string_view(shape) == "unused" ? 0 : 1),
             "Missing weak facts");
        if (std::string_view(shape) != "unused") {
            const auto addend = std::string_view(shape) == "direct" || std::string_view(shape) == "root" ? 0 : -1;
            need(plan.relocations().size() == 1 && plan.relocations()[0].target_symbol_id == weak->id &&
                     plan.relocations()[0].addend == addend,
                 "Relocation lost primary or weak addend");
            need(p.prepared().reference_origins.size() == 1 && p.prepared().reference_origins[0].original_addend == 0 &&
                     p.prepared().reference_origins[0].weak_projection_id == "projection",
                 "Original tuple or projection lost");
        }
        const auto home = d::prepare_replicated_object(f.model, f.image, "a");
        need(!named(home.prepared().plan, "_WeakData"), "Weak primary escaped its unit");
        need(load_project_snapshot(f.root).project().digest == digest, "Object preparation changed native mapping");
    }
}

void contextual_workflow(const fs::path& parent)
{
    for (const auto* shape :
         {"context-member", "context-emission", "context-ordinary", "context-disabled", "context-override"}) {
        std::string phase = "construct";
        try {
            Fixture f(parent / shape, shape);
            phase = "prepare copied objects";
            const auto before = load_project_snapshot(f.root).project().digest;
            const auto source = d::prepare_replicated_source(f.model, f.image);
            const char* units[] = {"a", "b", "c-one", "c-two"};
            inventory(f, source, units);
            const auto one = source.object("c-one");
            const auto two = source.object("c-two");
            const auto& s = one.summary().weak;
            const bool overridden = std::string_view(shape) == "context-override";
            const std::size_t expected = std::string_view(shape) == "context-emission"   ? 2
                                         : std::string_view(shape) == "context-ordinary" ? 3
                                         : std::string_view(shape) == "context-disabled" ? 6
                                                                                         : 4;
            need(s.declarations.size() == (overridden ? 3 : 2) && s.references.size() == expected,
                 "Missing inherited weak contract roster");
            need(s.sources.size() == (overridden || std::string_view(shape) == "context-disabled" ? 5 : 4) &&
                     s.contexts.size() == (std::string_view(shape) == "context-disabled"   ? 6
                                           : std::string_view(shape) == "context-emission" ? 2
                                                                                           : 4),
                 "Source/default/occurrence facts lost");
            need(std::ranges::count_if(
                     s.sources, [](const auto& source) { return source.proof_checked && source.proof_bytes == 7; }) ==
                     (overridden || std::string_view(shape) == "context-disabled" ? 3 : 2),
                 "Copied body proof was not retained");
            for (const auto* prepared : {&one, &two}) {
                const auto& plan = prepared->prepared().plan;
                need(plan.relocations().size() == 1, "Copied field missing");
                const auto& field = plan.relocations()[0];
                const bool ordinary = std::string_view(shape) == "context-ordinary" && prepared == &one;
                const auto* symbol = named(plan, ordinary           ? "_SharedData"
                                                 : prepared == &one ? (overridden ? "_WeakOverride" : "_WeakData_one")
                                                                    : "_WeakData_two");
                need(symbol && field.target_symbol_id == symbol->id && field.addend == (ordinary ? 0 : -1),
                     "Source projection/ordinary suppression changed");
                need(ordinary ? std::holds_alternative<UndefinedSymbol>(symbol->location)
                              : std::holds_alternative<WeakUndefinedSymbol>(symbol->location),
                     "Conditional primary was resolved or ordinary override reopened");
                const auto& origin = prepared->prepared().reference_origins.front();
                need(!origin.source_member_id.empty() && !origin.source_emission_id.empty() &&
                         origin.original_addend == 0 && origin.original_destination == Rva{0x2120},
                     "Copied field lost original intent/source provenance");
            }
            if (std::string_view(shape) == "context-ordinary")
                need(std::ranges::any_of(s.contexts,
                                         [](const auto& c) {
                                             return c.selected.before.ordinary_override == "ordinary-one" &&
                                                    c.projected.kind == d::ReplicatedRouteTargetKind::Group;
                                         }),
                     "Ordinary suppression not visible");
            if (std::string_view(shape) == "context-disabled")
                need(std::ranges::any_of(s.references,
                                         [](const auto& r) {
                                             return r.context_source == "disabled-copy" && !r.active &&
                                                    r.context == FoldSourceContext::Emission;
                                         }),
                     "Disabled inheritance was omitted");
            if (overridden)
                need(std::ranges::count_if(s.contexts,
                                           [](const auto& c) { return c.selected.source == "caller-one-copy"; }) == 1 &&
                         std::ranges::any_of(
                             s.references,
                             [](const auto& r) { return r.projection == "projection-one" && r.future_default; }),
                     "Occurrence review duplicated a source or removed its future default");
            d::ReplicatedWeakDataLimits exact{s.visits, s.retained_bytes};
            const auto policy = review(f.model, f.image);
            need(d::stored_replicated_policy_current(f.model, f.image, policy, nullptr, nullptr, exact),
                 "Exact contextual review limits refused");
            for (bool work : {true, false}) {
                auto low = exact;
                if (work)
                    --low.visits;
                else
                    --low.retained_bytes;
                d::ReplicatedWeakDataSummary sentinel;
                sentinel.visits = 123;
                need(!d::stored_replicated_policy_current(f.model, f.image, policy, nullptr, &sentinel, low) &&
                         sentinel.visits == 123,
                     "Context limit failure exposed partial results");
            }
            std::stop_source stopped;
            NativeTaskControl cancel;
            cancel.stop_token = stopped.get_token();
            cancel.progress = [&](const NativeTaskProgress& p) {
                if (p.phase == "replicated-weak-data-ready")
                    stopped.request_stop();
            };
            bool cancelled = false;
            try {
                d::stored_replicated_policy_current(f.model, f.image, policy, &cancel);
            } catch (const TaskCancelled&) {
                cancelled = true;
            }
            need(cancelled, "Final context callback cancellation returned facts");
            ExportOptions physical;
            physical.mode = ExportMode::Physical;
            refuses([&] { d::prepare_replicated_object(f.model, f.image, "c", physical); }, "weak-unit-scope");
            auto different = f.model.materialize();
            different.types.front().bundle = "types/other.toml";
            need(fold_dependency_digest(different, "callers") != f.model.fold_groups().front().verification_digest,
                 "An explicit different type bundle was hidden by canonicalization");
            phase = "stale source control";
            auto broken = f.model.materialize();
            broken.fold_groups.front().verification_digest.clear();
            const auto stale = ProjectReadView::retain(
                detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(broken))));
            bool refused = false;
            try {
                refused = !d::stored_replicated_policy_current(stale, f.image, review(stale, f.image));
            } catch (const ValidationError&) {
                refused = true; // The data/lifecycle review may reject the stale body first.
            }
            need(refused, "Missing source proof retained output authority");
            need(load_project_snapshot(f.root).project().digest == before, "Context preparation changed saved mapping");
        } catch (const std::exception& e) {
            throw std::runtime_error(std::string(shape) + ": " + phase + ": " + e.what());
        }
    }
}

#ifdef DIFFZILLA_REPLICA_WEAK_FAILURE_TEST
using Product = std::pair<d::ReplicatedObjectPreparation, CoffArtifact>;
Json weak_facts(const d::ReplicatedWeakDataSummary& s)
{
    Json result = {{"declarations", Json::array()}, {"references", Json::array()}};
    for (const auto& row : s.declarations) {
        const auto& d = row.original;
        const auto& a = row.projected;
        result["declarations"].push_back({row.group,
                                          d.id,
                                          d.unit_id,
                                          int(d.unit_kind),
                                          d.module_id,
                                          d.name,
                                          int(d.fallback_kind),
                                          d.fallback_id,
                                          d.fallback_name,
                                          d.fallback_rva.value,
                                          int(d.kind),
                                          d.search,
                                          d.provenance,
                                          int(a.kind),
                                          a.target,
                                          a.group,
                                          a.home_copy,
                                          a.copy,
                                          a.name,
                                          a.original_anchor.value,
                                          a.original_anchor.absolute,
                                          a.addend,
                                          a.alias_offset,
                                          int(a.symbol_kind),
                                          int(a.binding)});
    }
    for (const auto& r : s.references)
        result["references"].push_back({r.group, r.reference, r.declaration, r.projection, int(r.unit_kind), r.unit,
                                        r.source.value, r.original_destination, r.original_addend, r.emitted_addend,
                                        int(r.context), r.context_source, r.active, r.future_default});
    for (const auto& source : s.sources)
        result["sources"].push_back({source.group, source.unit, source.source, int(source.unit_kind),
                                     int(source.context), source.routing_digest, source.proof_bytes,
                                     source.proof_checked});
    for (const auto& c : s.contexts) {
        const auto& e = c.selected;
        const auto& a = c.projected;
        const auto intent = [](const std::optional<detail::ReferenceIntent>& v) -> Json {
            if (!v)
                return nullptr;
            return Json::array({int(v->kind), v->target, v->choice, v->projection, v->declaration, v->fallback, v->name,
                                v->fallback_name, v->target_anchor.value, v->target_anchor.absolute,
                                v->original_destination, v->addend, int(v->fallback_kind), v->search});
        };
        result["context-intents"].push_back({intent(e.before_intent), intent(e.after_intent), e.before_intent_problem,
                                             e.after_intent_problem, e.original.contribution_id,
                                             e.original.source.value, int(e.original.kind), e.original.target_id,
                                             e.original.addend, int(e.original.state), e.original.provenance});
        result["contexts"].push_back({e.unit,
                                      e.source,
                                      int(e.unit_kind),
                                      int(e.context),
                                      e.original.id,
                                      e.before.projection,
                                      e.before.declaration,
                                      e.before.ordinary_override,
                                      e.before.addend,
                                      e.before.search,
                                      int(e.before.decision_context),
                                      e.before.decision_source,
                                      e.active,
                                      e.future_default,
                                      int(a.kind),
                                      a.target,
                                      a.group,
                                      a.home_copy,
                                      a.copy,
                                      a.role,
                                      a.name,
                                      a.original_anchor.value,
                                      a.original_anchor.absolute,
                                      a.addend,
                                      a.alias_offset,
                                      int(a.symbol_kind),
                                      int(a.binding)});
    }
    return result;
}
struct Signature {
    std::vector<std::byte> bytes;
    Json facts;
    bool operator==(const Signature&) const = default;
};
Signature signature(const Product& p)
{
    const auto& s = p.first.summary();
    const auto& prepared = p.first.prepared();
    Json facts = {{"weak", weak_facts(s.weak)},
                  {"aliases", Json::array()},
                  {"symbols", Json::array()},
                  {"references", Json::array()},
                  {"diagnostics", Json::array()}};
    for (const auto& c : s.copies)
        facts["copies"].push_back({c.id, c.group, c.symbol, c.unit, c.module, c.owner, int(c.unit_kind), c.raw_name,
                                   c.provenance, c.start.value, c.size ? Json(*c.size) : Json(nullptr), int(c.storage),
                                   int(c.binding)});
    for (const auto& a : s.aliases)
        facts["aliases"].push_back({a.group, a.placement, a.copy, a.symbol, a.output_symbol, a.original_owner,
                                    a.home_symbol, a.home_owner, a.home_unit, a.name, a.original_start.value,
                                    a.home_start.value, a.size, a.representative});
    for (const auto& o : prepared.symbol_origins)
        facts["symbols"].push_back({o.symbol_id, o.canonical_symbol_id, o.group_id, o.member_id, o.emission_id,
                                    o.unit_id, o.weak_declaration_id});
    for (const auto& o : prepared.reference_origins)
        facts["references"].push_back(
            {o.id, o.reference_id, o.unit_id, o.source_member_id, o.source_emission_id, o.choice_id, o.target_member_id,
             o.original_source.value, o.original_destination ? Json(o.original_destination->value) : Json(nullptr),
             o.original_addend,
             o.original_absolute_destination ? Json(*o.original_absolute_destination) : Json(nullptr),
             o.weak_declaration_id, o.weak_projection_id, o.ordinary_override_id});
    for (const auto& d : prepared.diagnostics)
        facts["diagnostics"].push_back({int(d.severity), d.code, d.entity_id, d.module_id, d.message});
    return {p.second.bytes, std::move(facts)};
}
void faults(const fs::path& parent)
{
    using namespace diffzilla::benchmark;
    for (const auto* mode : {"alias", "unused", "direct", "bss", "coalesced", "root", "search3", "context-member",
                             "context-emission", "context-ordinary", "context-disabled", "context-override"}) {
        Fixture f(parent / (std::string("fault-") + mode), mode);
        const auto digest = load_project_snapshot(f.root).project().digest;
        const auto operation = [&] {
            const auto prepared = d::prepare_replicated_object(
                f.model, f.image, std::string_view(mode).starts_with("context-") ? "c-one" : "b");
            return Product{prepared, emit_coff(prepared.prepared().plan)};
        };
        const auto expected = signature(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(signature(baseline) == expected && count, "Missing weak-data allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<Product> result;
            fail_allocation_after(n);
            try {
                result = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const auto triggered = end_allocation_failure();
            need(triggered, "Unreached weak-data allocation");
            if (!result) {
                ++refused;
                continue;
            }
            need(signature(*result) == expected, "Recovered weak-data preparation lost contract/provenance");
            ++recovered;
        }
        need(refused && signature(operation()) == expected && load_project_snapshot(f.root).project().digest == digest,
             "Weak-data fault/retry changed saved mapping");
        std::cout << "Weak-data " << mode << ": " << count << " positions; " << refused << " refusals; " << recovered
                  << " identical results" << std::endl;
    }
}
#endif

void controls(const fs::path& parent)
{
    refuses([&] { Fixture f(parent / "rename", "rename"); }, "data placement must leave weak fallback linkage unchanged");
    refuses([&] { Fixture f(parent / "payload", "payload"); }, "conditional fields inside copied data");
    Fixture f(parent / "controls", "alias");
    auto limits = d::ReplicatedObjectLimits{};
    limits.visits = 1;
    refuses([&] { d::prepare_replicated_object(f.model, f.image, "b", {}, limits); });
    // The weak model a group's review reads is dropped afterwards, so it must not count against what the projection
    // keeps: with 17 groups on a real project, charging it once per group refused every row of the image report.
    Fixture unrelated(parent / "unrelated", "unrelated");
    auto tight = d::ReplicatedObjectLimits{};
    tight.projection_bytes = 256 * 1024;
    d::prepare_replicated_object(unrelated.model, unrelated.image, "b", {}, tight);
    tight.projection_bytes = 64;
    refuses([&] { d::prepare_replicated_object(unrelated.model, unrelated.image, "b", {}, tight); },
            "Replicated object projection memory limit exceeded");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        d::prepare_replicated_object(f.model, f.image, "b", {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled preparation continued");
    auto changed = f.model.materialize();
    for (auto& t : changed.extra_tables)
        for (auto& r : t.rows)
            if (r.size() == 6 && r[1] == "weak-external-v1") {
                auto j = Json::parse(r[5]);
                j["search"] = 3;
                r[5] = j.dump();
            }
    const auto stale = ProjectReadView::retain(
        detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(changed))));
    need(!d::stored_replicated_policy_current(stale, f.image, review(stale, f.image)),
         "Changed weak contract stayed current");
    const Section data{
        "strong",          ".data",
        Rva{0x4000},       4,
        SectionKind::Data, InitializedData{{std::byte{0x44}, std::byte{0x33}, std::byte{0x22}, std::byte{0x11}}}};
    const auto strong = emit_coff(ExportPlan(
        {data}, {{"strong", "_WeakData", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"strong", 0}, {}}},
        {}));
    testing::DiffReplicaFixture::write(parent / "strong.obj", strong.bytes);
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    try {
        emit_evidence = argc == 3 && std::string_view(argv[1]) == "--work-dir";
        const auto root = emit_evidence
                              ? fs::absolute(argv[2])
                              : fs::temp_directory_path() /
                                    ("diffzilla-replica-weak-" +
                                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence root must be new");
        workflow(root);
        contextual_workflow(root);
        controls(root);
#ifdef DIFFZILLA_REPLICA_WEAK_FAILURE_TEST
        faults(root);
#endif
        if (!emit_evidence) {
            need(fs::weakly_canonical(root).parent_path() == fs::weakly_canonical(fs::temp_directory_path()),
                 "Cleanup escaped temporary root");
            fs::remove_all(root);
        }
        std::cout << "Replicated weak data: exact declarations, scopes, weak addends and aliases passed\n";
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
        {"workflow", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); workflow(root); }},
        {"contextual_workflow", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); contextual_workflow(root); }},
        {"controls", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); controls(root); }},
#ifdef DIFFZILLA_REPLICA_WEAK_FAILURE_TEST
        {"faults", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); faults(root); }},
#endif
    });
}
