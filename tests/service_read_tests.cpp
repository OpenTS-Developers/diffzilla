#include "diffzilla/service.hpp"
#include "diffzilla/seed.hpp"
#include "discovery_fixture.hpp"
#include "../tools/allocation_counter.hpp"
#include <chrono>
#include <random>
#include <fstream>
#include <iostream>
#include <memory>
#include "test_case.hpp"
namespace {
using namespace diffzilla;
namespace fs = std::filesystem;
using ::diffzilla::test::require;
struct Fixture {
    fs::path root, project, image;
    explicit Fixture(unsigned types = 0) : root(fs::temp_directory_path() / ("diffzilla-read-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()))), project(root / "project"), image(root / "image.exe") {
        require(fs::create_directory(root), "Read fixture collision");
        const auto raw = testing::switch_bytes();
        { std::ofstream f(image, std::ios::binary); f.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size())); f.close(); require(static_cast<bool>(f), "Cannot write read fixture"); }
        auto model = create_project(parse_pe(raw), "Read proof", "image.exe");
        model.symbols.push_back({"known", "Known", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function});
        for (unsigned i = 0; i < types; ++i) model.types.push_back({std::string(80, 't') + std::to_string(i), std::string(48, 'n') + std::to_string(i), 4, 4, "types/read-values.toml"});
        save_project_new(model, project);
    }
    ~Fixture() { std::error_code ignored; fs::remove_all(root, ignored); }
    ServiceRoots roots() const { return {{root}, {root}, {root}}; }
};
template<class Function> benchmark::AllocationCounts count(Function&& function) {
    benchmark::begin_allocations();
    try { function(); } catch (...) { benchmark::end_allocations(); throw; }
    return benchmark::end_allocations();
}
void facts(ServiceRead& read, std::string_view expected, bool listing_first) {
    auto listing = [&] {
        const auto targets = read.listing().search(expected, ListingTargetKind::Symbol);
        require(targets.size() == 1 && targets[0].id == "known" && targets[0].name == expected, "Listing has stale symbol facts");
    };
    auto queries = [&] {
        SymbolQuery query; query.id = "known"; const auto page = read.queries().symbols(query);
        require(page.total == 1 && page.entries[0].name == expected, "Query has stale symbol facts");
        require(read.queries().references().total == 0, "Empty reference query changed");
    };
    if (listing_first) { listing(); queries(); } else { queries(); listing(); }
    const auto* a = &read.listing(); const auto* b = &read.queries();
    require(&read.listing() == a && &read.queries() == b, "Read capabilities are not reused");
}
void lifetime_and_generation() {
    for (const bool image : {false, true}) for (const bool listing_first : {false, true}) {
        Fixture fixture; MappingService service(fixture.roots());
        const auto opened = service.open_project(fixture.project, image ? std::optional<fs::path>{fixture.image} : std::nullopt);
        const auto view = service.open_view(opened.snapshot.handle);
        {
            auto first = service.read(view); require((first.image() != nullptr) == image && first.generation() == 1, "View image/generation changed");
            auto moved = std::move(first); bool refused = false;
            try { (void)first.queries(); } catch (const ServiceError& e) { refused = e.code() == ServiceErrorCode::InvalidHandle; }
            require(refused, "Moved context was accepted");
            service.close_view(view); facts(moved, "Known", listing_first);
        }
        auto draft = service.begin_draft(opened.snapshot.handle); const auto initial = draft.generation;
        { auto read = service.read(draft.handle, draft.generation); facts(read, "Known", listing_first); }
        SymbolPatch patch; patch.name = "Renamed";
        draft = service.apply(draft.handle, draft.generation, std::vector<Operation>{SymbolOperation{"known", EditMode::Update, patch}}, "Rename read fixture").draft;
        bool stale = false; try { (void)service.read(draft.handle, initial); } catch (const ServiceError& e) { stale = e.code() == ServiceErrorCode::StaleGeneration; }
        require(stale, "Read accepted stale draft generation");
        { auto read = service.read(draft.handle, draft.generation); facts(read, "Renamed", !listing_first); }
        draft = service.undo(draft.handle, draft.generation);
        { auto read = service.read(draft.handle, draft.generation); facts(read, "Known", listing_first); }
        draft = service.redo(draft.handle, draft.generation);
        { auto read = service.read(draft.handle, draft.generation); facts(read, "Renamed", !listing_first); }
        { auto read = service.read(service.open_view(opened.snapshot.handle)); facts(read, "Known", listing_first); }
    }
    std::cout << "Read lifetime, getter order and edit/Undo/Redo generation gates passed\n";
}
void bounded_preparation() {
    bool bounded = true;
    for (unsigned types : {64u, 1024u}) {
        Fixture fixture(types); MappingService service(fixture.roots()); const auto opened = service.open_project(fixture.project, fixture.image);
        const auto base = service.get_saved_snapshot(opened.snapshot.handle); const auto image = service.get_image(opened.snapshot.handle);
        const auto listing = count([&] { auto value = std::make_unique<Listing>(base.project(), image.get()); });
        const auto queries = count([&] { auto value = std::make_unique<ProjectQueries>(base.project(), image.get()); });
        for (const bool edited : {false, true}) {
            const auto draft = service.begin_draft(opened.snapshot.handle);
            auto acquire = [&](ViewHandle view) { return edited ? service.read(draft.handle, draft.generation) : service.read(view); };
            auto fresh = [&] { return service.open_view(opened.snapshot.handle); };
            auto view = fresh();
            const auto cold = count([&] { auto read = acquire(view); require(read.project().types.size() == types && read.image() && read.generation() >= 1, "Facts-only read changed input"); });
            service.close_view(view);
            // A fresh draft is needed because the unchanged control eagerly fills its caches.
            auto measure = [&](bool query) {
                const auto v = fresh(); const auto d = service.begin_draft(opened.snapshot.handle);
                const auto result = count([&] { auto read = edited ? service.read(d.handle, d.generation) : service.read(v); if (query) (void)read.queries(); else (void)read.listing(); });
                service.close_view(v); service.discard(d.handle, d.generation); return result;
            };
            const auto listing_only = measure(false), queries_only = measure(true);
            auto warm_view = fresh(); { auto read = acquire(warm_view); (void)read.listing(); (void)read.queries(); }
            const auto warm = count([&] { auto read = acquire(warm_view); (void)read.listing(); (void)read.queries(); });
            service.close_view(warm_view); service.discard(draft.handle, draft.generation);
            std::cout << "{\"types\":" << types << ",\"draft\":" << (edited ? "true" : "false") << ",\"cold_bytes\":" << cold.requested_bytes << ",\"warm_bytes\":" << warm.requested_bytes << ",\"listing_only_bytes\":" << listing_only.requested_bytes << ",\"direct_listing_bytes\":" << listing.requested_bytes << ",\"queries_only_bytes\":" << queries_only.requested_bytes << ",\"direct_queries_bytes\":" << queries.requested_bytes << "}\n" << std::flush;
            bounded = bounded && cold.requested_bytes <= 4096 && cold.calls <= 32 && warm.requested_bytes <= 4096 && warm.calls <= 32
                && listing_only.requested_bytes <= listing.requested_bytes + 4096 && listing_only.calls <= listing.calls + 32
                && queries_only.requested_bytes <= queries.requested_bytes + 4096 && queries_only.calls <= queries.calls + 32;
        }
    }
    require(bounded, "Service read eagerly prepares unused capabilities");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"lifetime_and_generation", lifetime_and_generation},
        {"bounded_preparation", bounded_preparation},
    });
}
