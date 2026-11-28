#include "../src/weak_decision_index.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <stop_token>
#include "test_case.hpp"
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f, std::string_view expected)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(expected) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(expected));
}
std::string ordinary(std::string unit = "unit-a", std::string context = "emission",
                     std::string source = "caller-a-copy", std::string kind = "unit")
{
    return "{\"version\":2,\"expression\":\"ordinary\",\"unit_kind\":\"" + kind + "\",\"unit\":\"" + unit +
           "\",\"context\":\"" + context + "\",\"source\":\"" + source + "\"}";
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (sources == p.extra_tables.end())
        p.extra_tables.push_back(
            {"sources.csv",
             metadata_schema(MetadataKind::Source).header,
             {{"ordinary-source", "Synthetic reviewed intent", sha256("Ordinary decisions"), "16"}}});
    else
        sources->rows.push_back({"ordinary-source", "Synthetic reviewed intent", sha256("Ordinary decisions"), "16"});
    p.extra_tables.push_back({"evidence/ordinary.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
auto& rows(Project& p) { return p.extra_tables.back().rows; }
void declaration(Project& p)
{
    rows(p).push_back(
        {"decl", "weak-external-v1", "target-a", "ordinary-source", "1",
         R"({"version":1,"unit_kind":"unit","unit":"unit-a","name":"_Weak","fallback_kind":"member","search":2})"});
}
void projection(Project& p, std::string context = "member", std::string source = "caller-a", std::string id = "default")
{
    rows(p).push_back({id, "weak-reference-v1", "call", "ordinary-source", "2",
                       "{\"version\":1,\"declaration\":\"decl\",\"context\":\"" + context + "\",\"source\":\"" +
                           source + "\",\"addend\":0}"});
}
void override_row(Project& p, std::string descriptor = ordinary(), std::string id = "ordinary",
                  std::string reference = "call")
{
    rows(p).push_back({id, "weak-reference-v2", reference, "ordinary-source", "3", std::move(descriptor)});
}
void replace(std::string& text, std::string_view a, std::string_view b)
{
    const auto at = text.find(a);
    need(at != text.npos, "Missing test descriptor token");
    text.replace(at, a.size(), b);
}
void scope_and_selection(const Project& source)
{
    auto p = source;
    enable(p);
    declaration(p);
    projection(p);
    override_row(p);
    const auto capture = weak_externals(p);
    need(capture.declarations.size() == 1 && capture.projections.size() == 1 && capture.ordinary_overrides.size() == 1,
         "Ordinary decision was conflated with a missing weak declaration");
    const auto& record = capture.ordinary_overrides.front();
    need(record.id == "ordinary" && record.reference_id == "call" && record.unit_id == "unit-a" &&
             record.module_id == "unit" && record.source_id == "caller-a-copy" &&
             record.context == FoldSourceContext::Emission && record.provenance == "ordinary-source:3",
         "Ordinary record lost exact scope/provenance");
    const auto emission = std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    const auto other = std::ranges::find(p.fold_emissions, std::string("caller-b-copy"), &FoldEmission::id);
    need(emission != p.fold_emissions.end() && other != p.fold_emissions.end(), "Missing routing fixture");
    detail::WeakDecisionIndex index(capture);
    const auto selected = index.select(WeakUnitKind::Unit, "unit-a", "call", &*emission);
    need(selected.ordinary && !selected.weak && selected.ordinary->id == "ordinary",
         "Ordinary occurrence did not stop member-default inheritance");
    need(index.exact(WeakUnitKind::Unit, "unit-a", "call", FoldSourceContext::Member, "caller-a").weak,
         "Occurrence suppression removed the member default");
    need(!index.select(WeakUnitKind::Unit, "unit-b", "call", &*other).present(),
         "Ordinary decision leaked across units");
    refuses([&] { index.select(WeakUnitKind::Unit, "unit-a", "call", &*other); }, "outside the selected unit");
    auto disabled = *emission;
    disabled.enabled = false;
    need(index.select(WeakUnitKind::Unit, "unit-a", "call", &disabled).ordinary,
         "Disabled context lost its stored decision");
    detail::WeakDecisionIndex copied(std::move(index));
    need(index.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).ordinary == selected.ordinary &&
             copied.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).ordinary == selected.ordinary,
         "Copy/rvalue construction invalidated an index or borrowed record");

    auto inherited = p;
    rows(inherited).pop_back();
    detail::WeakDecisionIndex weak_default(weak_externals(inherited));
    need(weak_default.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).weak,
         "Absent override stopped inheritance");
    auto inverse = source;
    enable(inverse);
    declaration(inverse);
    projection(inverse, "emission", "caller-a-copy");
    override_row(inverse, ordinary("unit-a", "member", "caller-a"));
    detail::WeakDecisionIndex occurrence(weak_externals(inverse));
    need(occurrence.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).weak,
         "Ordinary member default incorrectly outranked an occurrence override");
    need(occurrence.exact(WeakUnitKind::Unit, "unit-a", "call", FoldSourceContext::Member, "caller-a").ordinary,
         "Ordinary member intent was not stored");

    auto neutral = source;
    enable(neutral);
    override_row(neutral, ordinary("unit-a", "member", "caller-a"));
    auto neutral_model = weak_externals(neutral);
    need(neutral_model.declarations.empty() && neutral_model.projections.empty(),
         "Ordinary intent invented a weak symbol");
    detail::WeakDecisionIndex neutral_index(neutral_model);
    need(neutral_index.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).ordinary,
         "Standalone ordinary default missing");
    projection(p, "canonical", "", "canonical");
    detail::WeakDecisionIndex canonical(weak_externals(p));
    need(canonical.select(WeakUnitKind::Unit, "unit-a", "call").weak,
         "Physical canonical context lost its weak decision");
    need(canonical.select(WeakUnitKind::Unit, "unit-a", "call", &*emission).ordinary,
         "Canonical context leaked into a copy");
}
void refusals(const Project& source)
{
    auto good = source;
    enable(good);
    declaration(good);
    projection(good);
    override_row(good);
    auto p = good;
    p.required_features["weak-externals"] = 2;
    refuses([&] { weak_externals(p); }, "unsupported weak-externals");
    for (const auto& [a, b] : std::vector<std::pair<std::string, std::string>>{
             {"\"version\":2", "\"version\":2.0"},
             {"\"version\":2", "\"version\":\"2\""},
             {"\"expression\":\"ordinary\"", "\"expression\":\"weak\""},
             {"\"context\":\"emission\"", "\"context\":\"unknown\""},
             {"\"source\":\"caller-a-copy\"", "\"source\":\"\""},
             {"\"source\":\"caller-a-copy\"", "\"source\":\"caller-b-copy\""},
             {"\"unit\":\"unit-a\"", "\"unit\":\"A unit\""},
             {"\"source\":\"caller-a-copy\"", "\"source\":\"caller-a\""}}) {
        p = good;
        replace(rows(p).back()[5], a, b);
        bool failed = false;
        try {
            weak_externals(p);
        } catch (const ValidationError&) {
            failed = true;
        }
        need(failed, "Invalid ordinary descriptor/scope was accepted");
    }
    for (const auto key : {"addend", "declaration", "target"}) {
        p = good;
        auto& detail = rows(p).back()[5];
        detail.pop_back();
        detail += ",\"" + std::string(key) + "\":0}";
        refuses([&] { weak_externals(p); }, "missing or unknown fields");
    }
    p = good;
    rows(p).back()[5] = ordinary("unit-a", "member", "caller-a");
    refuses([&] { weak_externals(p); }, "duplicate decision at the same scope");
    p = good;
    rows(p).back()[1] = "weak-reference-v3";
    refuses([&] { weak_externals(p); }, "unsupported weak record version");
    p = good;
    rows(p).front()[1] = "weak-external-v2";
    refuses([&] { weak_externals(p); }, "unsupported weak record version");
    for (auto state : {ReferenceState::Rejected, ReferenceState::Unresolved}) {
        p = source;
        enable(p);
        override_row(p);
        auto field = std::ranges::find(p.references, std::string("call"), &ProjectReference::id);
        need(field != p.references.end(), "Missing canonical field");
        field->state = state;
        refuses([&] { weak_externals(p); }, "accepted mapped reference");
    }
    p = source;
    enable(p);
    override_row(p);
    auto field = std::ranges::find(p.references, std::string("call"), &ProjectReference::id);
    need(field != p.references.end(), "Missing canonical field");
    field->source.value = 0x1004;
    refuses([&] { weak_externals(p); }, "exceeds its mapped owner");
    for (const auto addend : {std::numeric_limits<std::int64_t>::min(), std::numeric_limits<std::int64_t>::max()}) {
        p = good;
        auto r = std::ranges::find(p.references, std::string("call"), &ProjectReference::id);
        need(r != p.references.end(), "Missing overflow fixture");
        r->addend = addend;
        refuses([&] { weak_externals(p); }, "outside i386 coordinates");
    }
    WeakModelLimits limits;
    limits.projections = 1;
    refuses([&] { weak_externals(good, limits); }, "limit exceeded");
    auto duplicated = weak_externals(good);
    auto duplicate = duplicated.ordinary_overrides.front();
    duplicate.id = "other-id";
    duplicate.context = FoldSourceContext::Member;
    duplicate.source_id = "caller-a";
    duplicated.ordinary_overrides.push_back(std::move(duplicate));
    refuses([&] { detail::WeakDecisionIndex(std::move(duplicated)); }, "duplicate scoped decision");
}
void original_domains(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root, true);
    auto p = f.project;
    enable(p);
    override_row(p, ordinary("unit", "canonical", "", "module"), "ordinary", "field");
    const auto accepted = weak_externals(p);
    need(accepted.declarations.empty() && accepted.ordinary_overrides.size() == 1, "Canonical ordinary record missing");
    auto field = std::ranges::find(p.references, std::string("field"), &ProjectReference::id);
    need(field != p.references.end(), "Missing domain field");
    field->addend = -4;
    field->observed_target = Rva{0x1ffc};
    const auto negative = weak_externals(p);
    need(negative.ordinary_overrides.size() == 1 && field->addend == -4 && field->target_id == "external",
         "Ordinary intent rewrote the canonical signed addend");
    field->observed_target = Rva{0x2000};
    refuses([&] { weak_externals(p); }, "observation contradicts");
    field->addend = 0;
    field->observed_target.reset();
    field->observed_absolute_value = 0;
    auto target = std::ranges::find(p.symbols, std::string("external"), &ProjectSymbol::id);
    need(target != p.symbols.end(), "Missing fixed-value target");
    target->rva.reset();
    target->absolute_value = 0;
    p.required_features["absolute-references"] = 1;
    need(weak_externals(p).ordinary_overrides.size() == 1, "Ordinary ABS-zero intent was treated as an image RVA");
    field->observed_absolute_value = 1;
    refuses([&] { weak_externals(p); }, "observation contradicts");
    field->observed_absolute_value = 0;
    field->addend = -1;
    refuses([&] { weak_externals(p); }, "outside i386 coordinates");
}
void ownership_cancel(const Project& source)
{
    auto p = source;
    enable(p);
    declaration(p);
    projection(p);
    override_row(p);
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) {
        p.extra_tables.clear();
        p.references.clear();
        p.fold_members.clear();
        p.fold_emissions.clear();
        p.modules.clear();
    };
    const auto captured = weak_externals(p, {}, &control);
    need(captured.ordinary_overrides.size() == 1 && captured.ordinary_overrides.front().module_id == "unit",
         "A callback mutated captured ordinary facts");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        weak_externals(source, {}, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Pre-cancelled ordinary capture ran");
    stopped = false;
    try {
        detail::WeakDecisionIndex(captured, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Pre-cancelled decision index ran");
    auto final = source;
    enable(final);
    override_row(final);
    std::stop_source end;
    NativeTaskControl finish{end.get_token()};
    finish.progress = [&](const NativeTaskProgress&) { end.request_stop(); };
    stopped = false;
    try {
        weak_externals(final, {}, &finish);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Final progress cancellation returned a model");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"scope_and_selection", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); testing::DiffRoutingFixture fixture(root); scope_and_selection(fixture.project); }},
        {"refusals", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); testing::DiffRoutingFixture fixture(root); refusals(fixture.project); }},
        {"original_domains", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); original_domains(root / "domains"); }},
        {"ownership_cancel", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); testing::DiffRoutingFixture fixture(root); ownership_cancel(fixture.project); }},
    });
}
