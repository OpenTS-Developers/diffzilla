#include "../src/export_context.hpp"
#include "../src/revision_editor.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/replicated.hpp"
#include <chrono>
#include <iostream>
#include <stop_token>
#ifdef DIFFZILLA_REPLICATED_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace fs = std::filesystem;
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw std::runtime_error(std::string(why));
}
template <class F> void refuses(F action, std::string_view why = {})
{
    try {
        action();
    } catch (const ValidationError& e) {
        need(why.empty() || std::string_view(e.what()).find(why) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(why));
}
std::string group(std::string policy = "per-unit", std::string home = "copy-a", std::string digest = "")
{
    return "{\"version\":1,\"linkage\":\"?ExternalValue@@3NB\",\"home\":\"" + home + "\",\"policy\":\"" + policy +
           "\",\"verification_digest\":\"" + digest + "\"}";
}
std::string copy(std::string unit = "unit", std::string kind = "module", std::string g = "replicas")
{
    return "{\"version\":1,\"group\":\"" + g + "\",\"unit_kind\":\"" + kind + "\",\"unit\":\"" + unit + "\"}";
}
std::string role(std::string c, std::string kind, std::string parent = "", std::string entity = "symbol",
                 std::string unit = "unit", std::string scope = "module")
{
    return "{\"version\":1,\"copy\":\"" + c + "\",\"role\":\"" + kind + "\",\"entity_kind\":\"" + entity +
           "\",\"unit_kind\":\"" + scope + "\",\"unit\":\"" + unit + "\",\"parent\":\"" + parent + "\"}";
}
auto& rows(Project& p)
{
    const auto at = std::ranges::find_if(p.extra_tables, [](const auto& t) { return t.path.starts_with("evidence/"); });
    need(at != p.extra_tables.end(), "Missing fixture evidence table");
    return at->rows;
}
auto& record(Project& p, std::string_view id)
{
    for (auto& table : p.extra_tables)
        if (table.path.starts_with("evidence/"))
            for (auto& row : table.rows)
                if (!row.empty() && row[0] == id)
                    return row;
    throw std::runtime_error("Missing exact fixture evidence identity");
}
void evidence(Project& p, std::string id, std::string kind, std::string entity, std::string detail)
{
    rows(p).push_back({std::move(id), std::move(kind), std::move(entity), "source", "1", std::move(detail)});
}
Project configured(Project p)
{
    p.schema_version = 3;
    p.required_features["replicated-definitions"] = 1;
    const auto data = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x2000; });
    const auto bss = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x3000; });
    need(data != p.sections.end() && bss != p.sections.end(), "Missing fixture sections");
    p.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    p.contributions.front().size = 0x60;
    p.contributions.push_back({"data-a", "unit", data->id, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 4});
    p.contributions.push_back({"data-b", "other", data->id, Rva{0x2010}, 16, SectionKind::ReadOnlyData, 4});
    p.contributions.push_back({"slots", "unit", data->id, Rva{0x2040}, 8, SectionKind::ReadOnlyData, 4});
    p.contributions.push_back({"bss-a", "unit", bss->id, Rva{0x3000}, 8, SectionKind::Bss, 4});
    p.contributions.push_back({"bss-b", "other", bss->id, Rva{0x3010}, 8, SectionKind::Bss, 4});
    p.symbols.push_back(
        {"data-a-symbol", "_value$S184", {}, "data-a", Rva{0x2000}, SymbolBinding::Local, SymbolKind::Data, 8});
    p.symbols.push_back(
        {"data-b-symbol", "_value", {}, "data-b", Rva{0x2010}, SymbolBinding::Local, SymbolKind::Data, {}});
    p.symbols.push_back(
        {"bss-a-symbol", "_class$S186", {}, "bss-a", Rva{0x3000}, SymbolBinding::Local, SymbolKind::Data, 8});
    p.symbols.push_back(
        {"bss-b-symbol", "_class", {}, "bss-b", Rva{0x3010}, SymbolBinding::Local, SymbolKind::Data, 8});
    p.symbols.push_back({"helper", "_$E1", {}, "code", Rva{0x1020}, SymbolBinding::Local, SymbolKind::Function, 6});
    p.symbols.push_back({"destructor", "_$E2", {}, "code", Rva{0x1040}, SymbolBinding::Local, SymbolKind::Function, 6});
    p.references.push_back({"slot", "slots", Rva{0x2040}, RelocationKind::Dir32, "entry", 0, Rva{0x1000}});
    p.extra_tables = {{"sources.csv",
                       metadata_schema(MetadataKind::Source).header,
                       {{"source", "Synthetic replicated declarations", sha256("replicated declarations"), "1"}}},
                      {"evidence/replicated.csv", metadata_schema(MetadataKind::Evidence).header, {}}};
    evidence(p, "replicas", "replicated-definition-v1", "data-a-symbol", group());
    evidence(p, "copy-a", "replicated-copy-v1", "data-a-symbol", copy());
    evidence(p, "copy-b", "replicated-copy-v1", "data-b-symbol", copy("other"));
    evidence(p, "init-a", "replicated-role-v1", "entry", role("copy-a", "initializer"));
    evidence(p, "init-helper", "replicated-role-v1", "helper", role("copy-a", "initializer-helper", "init-a"));
    evidence(p, "dtor-a", "replicated-role-v1", "destructor", role("copy-a", "destructor"));
    evidence(p, "slot-a", "replicated-role-v1", "slot", role("copy-a", "initializer-slot", "init-a", "reference"));
    return p;
}
void structural(const Project& good)
{
    validate_structure(good);
    const auto model = replicated_definitions(good);
    need(model.groups.size() == 1 && model.copies.size() == 2 && model.roles.size() == 4, "Missing group model");
    need(model.groups[0].linkage_name == "?ExternalValue@@3NB" && model.groups[0].home_copy == "copy-a" &&
             model.groups[0].home_symbol == "data-a-symbol" && model.groups[0].verification_digest.empty(),
         "Home identity lost");
    need(model.copies[0].raw_name == "_value$S184" && model.copies[1].raw_name == "_value" &&
             model.copies[0].size == 8 && !model.copies[1].size,
         "Names or unknown extent rewritten");
    need(model.roles[3].start.value == 0x2040 && model.roles[3].parent == "init-a", "Slot relation lost");
    auto p = good;
    rows(p)[0][5] = group("single");
    validate_structure(p);
    need(replicated_definitions(p).groups[0].policy == ReplicatedPolicy::Single, "Single policy lost");
    p = good;
    rows(p)[0][5] = group("single", "copy-a", std::string(64, 'a'));
    validate_structure(p);
    // A structurally well-formed marker is retained, never authority to export.
    need(replicated_definitions(p).groups[0].verification_digest == std::string(64, 'a'), "Marker changed");
    p = good;
    rows(p)[0][2] = "bss-a-symbol";
    rows(p)[1][2] = "bss-a-symbol";
    rows(p)[2][2] = "bss-b-symbol";
    validate_structure(p);
    need(replicated_definitions(p).copies[0].storage == SectionKind::Bss, "BSS became initialized bytes");
    // Different copies can explicitly share the same helper without claiming exclusive ownership.
    p = good;
    evidence(p, "shared-init", "replicated-role-v1", "entry", role("copy-b", "initializer"));
    evidence(p, "shared-helper", "replicated-role-v1", "helper", role("copy-b", "initializer-helper", "shared-init"));
    validate_structure(p);
    need(replicated_definitions(p).roles.size() == 6, "Shared lifecycle role lost");
    // One physical data symbol can represent distinct explicitly selected units.
    p = good;
    p.comparison_units = {{"unit-a", "unit", "A", "unit.obj", "a.cpp", {}, {}},
                          {"unit-b", "unit", "B", "b.obj", "b.cpp", {}, {}}};
    rows(p)[1][5] = copy("unit-a", "unit");
    rows(p)[2][5] = copy("unit-b", "unit");
    rows(p)[2][2] = "data-a-symbol";
    rows(p)[3][5] = role("copy-a", "initializer", "", "symbol", "unit-a", "unit");
    rows(p)[4][5] = role("copy-a", "initializer-helper", "init-a", "symbol", "unit-a", "unit");
    rows(p)[5][5] = role("copy-a", "destructor", "", "symbol", "unit-a", "unit");
    rows(p)[6][5] = role("copy-a", "initializer-slot", "init-a", "reference", "unit-a", "unit");
    validate_structure(p);
    need(replicated_definitions(p).copies[1].start.value == 0x2000,
         "Physical identity was confused with unit identity");
    // A folded emitted function uses its exact emission/unit, not a physical-name guess.
    p.fold_groups = {{"fold", "entry", "code", Rva{0x1000}, 6, "init-a", {}, {}}};
    p.fold_members = {{"member",
                       "fold",
                       "decl:init",
                       "_Initializer",
                       {},
                       SymbolBinding::External,
                       6,
                       NameEvidence::Documented,
                       DeclarationStatus::Reviewed,
                       "init-a",
                       {}}};
    p.fold_emissions = {{"emitted", "member", "unit-a", {}, false, true, {}}};
    rows(p)[3][2] = "emitted";
    rows(p)[3][5] = role("copy-a", "initializer", "", "emission", "unit-a", "unit");
    validate_structure(p);
    const auto emitted = replicated_definitions(p).roles.front();
    need(emitted.entity_kind == ReplicatedEntityKind::Emission && !emitted.enabled &&
             emitted.raw_name == "_Initializer" && emitted.size == 6,
         "Disabled/logical emission identity changed");
    rows(p)[3][5] = role("copy-a", "initializer", "", "emission", "unit-b", "unit");
    refuses([&] { validate_structure(p); }, "another unit");
    p = good;
    auto invalid = [&](auto mutation, std::string_view why) {
        auto bad = good;
        mutation(bad);
        refuses([&] { validate_structure(bad); }, why);
    };
    invalid([](auto& x) { x.required_features.clear(); }, "Replicated verification records require replicated-definitions = 1");
    invalid([](auto& x) { x.schema_version = 2; }, "unsupported replicated-definitions");
    invalid([](auto& x) { x.required_features["replicated-definitions"] = 4; }, "unsupported replicated-definitions");
    invalid([](auto& x) { rows(x)[0][5] = group("other"); }, "unknown emission policy");
    invalid([](auto& x) { rows(x)[0][5] = group("single", "copy-a", std::string(64, 'A')); }, "lowercase");
    invalid([](auto& x) { rows(x)[0][5] = group("single", "copy-b"); }, "home copy");
    invalid([](auto& x) { rows(x)[1][5] = copy("missing"); }, "missing mapping dependency");
    invalid(
        [](auto& x) {
            rows(x)[2][5] = copy();
            rows(x)[2][2] = "data-a-symbol";
        },
        "same group/unit");
    invalid([](auto& x) { rows(x)[2][5] = copy("other", "module", "missing"); }, "missing mapping dependency");
    invalid([](auto& x) { rows(x)[2][2] = "entry"; }, "wrong symbol kind");
    invalid([](auto& x) { rows(x)[2][2] = "data-a-symbol"; }, "does not own");
    invalid([](auto& x) { x.symbols[2].size = 17; }, "extent");
    invalid([](auto& x) { rows(x)[4][5] = role("copy-a", "initializer-helper", "init-helper"); }, "cyclic lifecycle");
    invalid([](auto& x) { rows(x)[4][5] = role("copy-a", "initializer-helper", "dtor-a"); },
            "another copy or lifecycle");
    invalid([](auto& x) { rows(x)[4][5] = role("copy-a", "initializer-helper", "missing"); },
            "missing mapping dependency");
    invalid([](auto& x) { rows(x)[4][5] = role("copy-a", "initializer-helper"); }, "roots have no parent");
    invalid([](auto& x) { rows(x)[3][5] = role("copy-a", "initializer", "init-helper"); }, "roots have no parent");
    invalid([](auto& x) { rows(x)[6][5] = role("copy-a", "initializer-slot", "init-helper", "reference"); },
            "initializer root");
    invalid([](auto& x) { x.references[0].kind = RelocationKind::Rel32; }, "DIR32");
    invalid(
        [](auto& x) {
            x.references[0].state = ReferenceState::Rejected;
            x.references[0].target_id.clear();
        },
        "accepted");
    invalid([](auto& x) { x.references[0].addend = 1; }, "destination disagree");
    invalid([](auto& x) { x.references[0].observed_target = Rva{0x1020}; }, "destination disagree");
    invalid([](auto& x) { rows(x)[6][5] = role("copy-a", "initializer-slot", "init-a", "symbol"); }, "slot requires");
    invalid([](auto& x) { rows(x)[3][1] = "replicated-role-v2"; }, "unsupported replicated record version");
    // Closed detail grammar: exact scalar types, no duplicate/unknown fields, no nesting.
    for (const auto& detail :
         {std::string(R"({"version":1,"version":1,"group":"replicas","unit_kind":"module","unit":"unit"})"),
          std::string(R"({"version":1.0,"group":"replicas","unit_kind":"module","unit":"unit"})"),
          std::string(R"({"version":true,"group":"replicas","unit_kind":"module","unit":"unit"})"),
          std::string(R"({"version":1,"group":"replicas","unit_kind":"module","unit":"unit","extra":0})"),
          std::string(R"({"version":1,"group":"replicas","unit_kind":"module","unit":["unit"]})"),
          std::string(R"({"version":1,"group":"replicas","unit_kind":"module","unit":{"id":"unit"}})"),
          std::string(R"({"version":1,"group":"replicas","unit_kind":"module","unit":"u\nnit"})"),
          std::string("{broken"), std::string(4097, ' ')}) {
        auto bad = good;
        rows(bad)[1][5] = detail;
        refuses([&] { replicated_definitions(bad); });
    }
    need(is_replicated_evidence_kind("replicated-copy-v7") && !is_replicated_evidence_kind("replicated-copy"),
         "Reserved version namespace changed");
}
void limits_and_ownership(const Project& good)
{
    for (int which = 0; which < 5; ++which) {
        ReplicatedLimits limits;
        if (which == 0)
            limits.groups = 0;
        if (which == 1)
            limits.copies = 1;
        if (which == 2)
            limits.roles = 3;
        if (which == 3)
            limits.visited_records = 1;
        if (which == 4)
            limits.retained_bytes = 256;
        bool refused = false;
        try {
            (void)replicated_definitions(good, limits);
        } catch (const ValidationError&) {
            refused = true;
        }
        need(refused, "Lowered limit was ignored");
    }
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        (void)replicated_definitions(good, {}, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Pre-cancellation ignored");
    auto borrowed = good;
    NativeTaskControl control;
    unsigned callbacks = 0;
    control.progress = [&](const auto& progress) {
        need(progress.phase == "replicated-mapping-captured", "Borrowed-input progress callback escaped");
        ++callbacks;
        borrowed = Project{};
    };
    const auto result = replicated_definitions(borrowed, {}, &control);
    need(callbacks == 1 && result.copies[0].raw_name == "_value$S184" && result.roles[0].raw_name == "Entry",
         "Callback invalidated captured facts");
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    stopped = false;
    try {
        (void)replicated_definitions(good, {}, &control);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Final cancellation ignored");
    // Exact dependency IDs cannot silently select one duplicate in compatibility input.
    auto bad = good;
    bad.symbols.push_back(bad.symbols[1]);
    refuses([&] { replicated_definitions(bad); }, "duplicate mapping dependency");
}
#ifdef DIFFZILLA_REPLICATED_FAILURE_TEST
void faults(const Project& p, const ProjectReadView& view)
{
    using namespace diffzilla::benchmark;
    const auto exercise = [&](const char* label, const auto& input) {
        begin_allocations();
        const auto expected = replicated_definitions(input);
        const auto count = end_allocations().calls;
        need(count > 0, "Missing parser allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t at = 0; at < count; ++at) {
            std::optional<ReplicatedDefinitions> result;
            fail_allocation_after(at);
            try {
                result = replicated_definitions(input);
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached parser allocation position");
            if (!result) {
                ++refused;
                continue;
            }
            need(*result == expected, "Allocation fault changed completed model");
            ++recovered;
        }
        need(refused && replicated_definitions(input) == expected, "Parser retry changed evidence");
        std::cout << label << ": " << count << " positions; " << refused << " refusals; " << recovered
                  << " identical results\n";
    };
    exercise("Mutable project", p);
    exercise("Retained view", view);
}
#endif
void install(Project& destination, const Project& source)
{
    destination.schema_version = source.schema_version;
    destination.required_features = source.required_features;
    destination.modules = source.modules;
    destination.contributions = source.contributions;
    destination.symbols = source.symbols;
    destination.references = source.references;
    destination.extra_tables = source.extra_tables;
}
void workflow(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    const auto good = configured(fixture.project);
    structural(good);
    limits_and_ownership(good);
    const auto base = load_project_snapshot(fixture.root);
    ProjectEditor editor(base);
    need(editor.apply("Declare replicated definitions", [&](Project& p) { install(p, good); }), "Native edit lost");
    need(replicated_definitions(editor.draft()).groups.size() == 1 && editor.can_undo(), "Declaration not in history");
    need(editor.undo() && editor.draft().required_features.empty(), "Declaration undo lost");
    need(editor.redo() && replicated_definitions(editor.draft()).copies.size() == 2, "Declaration redo lost");
    const auto committed = commit_project_changes(base, editor.prepare_save("Save replicated definitions"));
    editor.mark_saved(committed.snapshot);
    need(committed.snapshot.project().digest != base.project().digest &&
             committed.snapshot.project().mapping_digest != base.project().mapping_digest,
         "Mapping identity omitted groups");
    const auto retained = load_project_read_view(fixture.root);
    const auto model = replicated_definitions(retained);
    need(model.groups.size() == 1 && retained.work_stats().legacy_materializations == 0,
         "Capture flattened or lost records");
#ifdef DIFFZILLA_REPLICATED_FAILURE_TEST
    faults(committed.snapshot.project(), retained);
#endif
    const auto image = load_pe(fixture.image_path);
    for (const auto mode : {ExportMode::Physical, ExportMode::Unfolded}) {
        ExportOptions options;
        options.mode = mode;
        // Objects keep every copy in its real module, so a recorded group never stops an export (Model D, D25). A
        // policy that isn't applied travels with no package, and the export says so.
        // (This fixture's BSS has file bytes, so the unit that owns it is blocked for that, not for the group.)
        const auto out = root / (mode == ExportMode::Physical ? "physical-all" : "unfolded-all");
        const auto summary = export_project(committed.snapshot, image, out, {}, nullptr, options);
        need(fs::exists(out / "export.toml") && std::ranges::none_of(summary.units, [](const auto& unit) {
                 return std::ranges::any_of(unit.diagnostics, [](const auto& d) {
                     return d.message.find("eplicated") != std::string::npos;
                 });
             }),
             "A recorded group stopped the export");
        need(fs::exists(out / "replicated-groups-v1.csv") || !summary.notes.empty(),
             "A policy the package doesn't carry went unmentioned");
    }
    ProjectEditor stale(base);
    stale.apply("Stale group", [&](Project& p) { install(p, good); });
    refuses([&] { commit_project_changes(base, stale.prepare_save("Stale save")); });
    need(load_project_snapshot(fixture.root).project().digest == committed.snapshot.project().digest,
         "Stale save changed disk");
    detail::RevisionEditor native(committed.snapshot);
    need(native.apply("Change declared policy", [](Project& p) { record(p, "replicas").at(5) = group("single"); }),
         "Policy edit lost");
    need(replicated_definitions(native.draft()).groups[0].policy == ReplicatedPolicy::Single, "Policy revision lost");
    need(native.undo() && replicated_definitions(native.draft()).groups[0].policy == ReplicatedPolicy::PerUnit,
         "Native policy undo lost");
    need(native.redo() && replicated_definitions(native.draft()).groups[0].policy == ReplicatedPolicy::Single,
         "Native policy redo lost");
    const auto changed = commit_project_changes(native.base(), native.prepare_save("Save declared policy"));
    native.mark_saved(changed.snapshot);
    need(replicated_definitions(load_project_read_view(fixture.root)).groups[0].policy == ReplicatedPolicy::Single,
         "Policy save lost");
    {
        // A second read of the same revision in a reuse scope gives the same records, and keeps to its own limits.
        const auto view = load_project_read_view(fixture.root);
        const auto plain = replicated_definitions(view);
        const ReplicatedDefinitionsReuse reuse;
        need(replicated_definitions(view) == plain && replicated_definitions(view) == plain,
             "A reused read differs from a plain read");
        {
            const ReplicatedDefinitionsReuse nested;
            need(replicated_definitions(view) == plain, "A nested reuse scope changed the read");
        }
        need(replicated_definitions(view) == plain, "A nested reuse scope ended the outer one");
        for (int which = 0; which < 5; ++which) {
            ReplicatedLimits limits;
            if (which == 0)
                limits.groups = 0;
            if (which == 1)
                limits.copies = 1;
            if (which == 2)
                limits.roles = 3;
            if (which == 3)
                limits.visited_records = 1;
            if (which == 4)
                limits.retained_bytes = 256;
            bool refused = false;
            try {
                (void)replicated_definitions(view, limits);
            } catch (const ValidationError&) {
                refused = true;
            }
            need(refused, "A reused read ignored a lowered limit");
        }
        std::stop_source stop;
        stop.request_stop();
        const NativeTaskControl cancelled{stop.get_token()};
        bool stopped = false;
        try {
            (void)replicated_definitions(view, {}, &cancelled);
        } catch (const TaskCancelled&) {
            stopped = true;
        }
        need(stopped, "A reused read ignored cancellation");
        // Another revision is read on its own, and then takes the place of the first.
        need(replicated_definitions(native.draft()) == replicated_definitions(native.draft()),
             "A reused read of another revision differs");
        need(replicated_definitions(view) == plain, "A read after another revision differs");
    }
    auto empty = good;
    empty.extra_tables.clear();
    empty.required_features["replicated-definitions"] = 1;
    // A feature claim with no records behind it is not stored, so it cannot ask for an export profile either.
    save_project_new(empty, root / "empty-feature");
    need(!load_project_snapshot(root / "empty-feature").project().required_features.contains("replicated-definitions"),
         "A feature with no records survived a save");
}
} // namespace
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
            const auto root = fs::absolute(argv[2]);
            need(fs::create_directory(root), "Evidence directory must be new");
            workflow(root);
            return 0;
        }
        const auto parent = fs::temp_directory_path();
        const auto root = parent / ("diffzilla-replicated-" +
                                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Fixture directory must be new");
        struct Clean {
            fs::path root, parent;
            ~Clean()
            {
                std::error_code ec;
                if (root.is_absolute() && root.parent_path() == parent &&
                    root.filename().string().starts_with("diffzilla-replicated-"))
                    fs::remove_all(root, ec);
            }
        } clean{root, parent};
        workflow(root);
        std::cout << "Native replicated-definition structural tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
