#include "query_fixture.hpp"
#include "diffzilla/query.hpp"
#include "../tools/allocation_counter.hpp"
#include <atomic>
#include <random>
#include <filesystem>
#include "discovery_fixture.hpp"
#include <chrono>
#include <iostream>
#include <latch>
#include <memory>
#include <thread>
#include "test_case.hpp"
namespace {
using namespace diffzilla;
using ::diffzilla::test::require;
template<class Function> void refuses(QueryErrorCode code, Function&& function) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool rejected = false;
    try { function(); } catch (const QueryError& e) { rejected = e.code() == code; }
    require(rejected, "Query validation/error classification changed");
}
template<class Function> benchmark::AllocationCounts count(Function&& function) {
    benchmark::begin_allocations();
    try { function(); } catch (...) { benchmark::end_allocations(); throw; }
    return benchmark::end_allocations();
}
Project fixture() { return testing::query_fixture(); }


void validation_and_concurrency() {
    const auto original = fixture();
    auto bad = original; bad.symbols[0].id = bad.id;
    refuses(QueryErrorCode::ValidationFailed, [&] { ProjectQueries query(bad); });
    bad = original; bad.extra_tables[0].header.pop_back();
    refuses(QueryErrorCode::InvalidQuery, [&] { ProjectQueries query(bad); });
    ProjectQueries query(original); std::atomic<bool> valid = true; std::latch start{1};
    {
        std::vector<std::jthread> workers;
        for (unsigned i = 0; i != 8; ++i) workers.emplace_back([&, i] {
            start.wait();
            try { for (unsigned j = 0; j != 30; ++j) switch (i % 4) {
                case 0: if (query.modules().total != 3) valid = false; break;
                case 1: if (query.symbols().total != 5) valid = false; break;
                case 2: if (query.types().total != 2) valid = false; break;
                case 3: if (query.metadata({}).total != 2) valid = false; break;
            } } catch (...) { valid = false; }
        });
        start.count_down();
    }
    require(valid, "Concurrent cold catalogs changed totals");
    require(query.sections().total == 2 && query.references().total == 6, "Catalog dependency preparation changed facts");
    SymbolQuery missing; missing.type_id = "absent";
    refuses(QueryErrorCode::NotFound, [&] { (void)query.symbols(missing); });
    require(query.symbols().entries.front().id == "s-other", "Failed query poisoned later catalog reads");
    std::cout << "Borrowed validation, concurrent first use and catalog semantics passed\n";
}
void bounded_unrelated_preparation() {
    bool bounded = true;
    for (const unsigned types : {64u, 4096u}) {
        auto project = fixture();
        for (unsigned i = 0; i != types; ++i) project.types.push_back({std::string(80, 't') + std::to_string(i), std::string(48, 'n') + std::to_string(i), 4, 4, "types/unrelated.toml"});
        validate_structure(project); { ProjectQueries warm(project); }
        const auto validation = count([&] { validate_structure(project); });
        std::unique_ptr<ProjectQueries> query;
        const auto construction = count([&] { query = std::make_unique<ProjectQueries>(project); });
        const auto modules = count([&] { require(query->modules().total == 3, "Unrelated types changed modules"); });
        const auto sections = count([&] { require(query->sections().total == 2, "Unrelated types changed sections"); });
        const auto symbols = count([&] { require(query->symbols().total == 5, "Unrelated types changed symbols"); });
        const auto repeated = count([&] { require(query->modules().total == 3, "Warm module facts changed"); });
        std::cout << "{\"types\":" << types << ",\"validation_bytes\":" << validation.requested_bytes << ",\"constructor_bytes\":" << construction.requested_bytes << ",\"modules_bytes\":" << modules.requested_bytes << ",\"sections_bytes\":" << sections.requested_bytes << ",\"symbols_bytes\":" << symbols.requested_bytes << ",\"warm_modules_bytes\":" << repeated.requested_bytes << "}\n" << std::flush;
        bounded = bounded && construction.requested_bytes <= validation.requested_bytes + 8192
            && construction.calls <= validation.calls + 128
            && modules.requested_bytes <= 8192 && sections.requested_bytes <= 8192 && symbols.requested_bytes <= 8192;
    }
    require(bounded, "Query construction prepares unused project-wide capabilities");
}
void retained_revision_ownership() {
    namespace fs = std::filesystem;
    struct Directory {
        fs::path path = fs::temp_directory_path() / ("diffzilla-query-owner-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        Directory() { require(fs::create_directory(path), "Query owner fixture collision"); }
        ~Directory() { std::error_code ignored; fs::remove_all(path, ignored); }
    } directory;
    std::unique_ptr<ProjectQueries> initial, edited;
    const auto project_path = directory.path / "project";
    {
        save_project_new(fixture(), project_path);
        auto snapshot = load_project_snapshot(project_path);
        initial = std::make_unique<ProjectQueries>(ProjectRevision{snapshot});
        const auto image = parse_pe(testing::switch_bytes());
        refuses(QueryErrorCode::ImageMismatch, [&] { ProjectQueries mismatch(ProjectRevision{snapshot}, &image); });
        auto kept = std::move(snapshot);
        refuses(QueryErrorCode::ValidationFailed, [&] { ProjectQueries moved(ProjectRevision{snapshot}); });
        ProjectEditor editor(kept);
        require(editor.apply("Retained query edit", [](Project& p) {
            for (auto& symbol : p.symbols) if (symbol.id == "s-next") { symbol.name = "Retained edit"; return; }
            throw std::runtime_error("Owned query fixture lost target stable ID");
        }), "Owned query fixture edit was a no-op");
        edited = std::make_unique<ProjectQueries>(editor.retain_revision());
        require(editor.undo() && editor.redo(), "Owned query history fixture failed");
        editor.reset(kept);
    }
    fs::remove_all(project_path);
    SymbolQuery symbol; symbol.id = "s-next";
    require(initial->symbols(symbol).entries[0].name == "Same" && edited->symbols(symbol).entries[0].name == "Retained edit",
            "Queries did not retain independent saved/edited roots after editor destruction");
    require(initial->references().total == 6 && edited->references().total == 6, "Lazy listing lost retained root");
    for (unsigned population : {64u, 4096u}) {
        auto model = fixture();
        for (unsigned i = 0; i != population; ++i) {
            model.types.push_back({std::string(80, 't') + std::to_string(i), std::string(48, 'n') + std::to_string(i), 4, 4, "types/unrelated.toml"});
            for (auto& table : model.extra_tables) if (table.path == "evidence/a.csv")
                table.rows.push_back({"noise-evidence-" + std::to_string(i), "name", "", "source-record", "1", "Unrelated evidence"});
        }
        save_project_new(model, project_path); const auto saved = load_project_snapshot(project_path);
        std::unique_ptr<ProjectQueries> query;
        const auto construction = count([&] { query = std::make_unique<ProjectQueries>(ProjectRevision{saved}); });
        const auto modules = count([&] { require(query->modules().total == 3, "Owned module facts changed"); });
        MetadataQuery aliases; aliases.kind = MetadataKind::Alias;
        const auto metadata = count([&] { require(query->metadata(aliases).total == 2, "Owned alias facts changed"); });
        std::cout << "{\"owned_population\":" << population << ",\"constructor_bytes\":" << construction.requested_bytes
            << ",\"modules_bytes\":" << modules.requested_bytes << ",\"aliases_bytes\":" << metadata.requested_bytes << "}\n" << std::flush;
        require(construction.requested_bytes <= 4096 && construction.calls <= 16 && modules.requested_bytes <= 8192 && metadata.requested_bytes <= 8192,
                "Owned query capability prepares unrelated records");
        MetadataQuery evidence; evidence.kind = MetadataKind::Evidence;
        require(query->metadata(evidence).total == population + 2 && query->types().total == population + 2,
                "Sharded fixture lost unrelated evidence/type records");
        query.reset(); fs::remove_all(project_path);
    }
    std::cout << "Retained saved/editor roots, moved/image guards and independent metadata capability passed\n";
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"validation_and_concurrency", validation_and_concurrency},
        {"bounded_unrelated_preparation", bounded_unrelated_preparation},
        {"retained_revision_ownership", retained_revision_ownership},
    });
}
