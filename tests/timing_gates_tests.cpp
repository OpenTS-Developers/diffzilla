#include "revision_editor.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/operations.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>

// Regression gates for routine interactive edits on a 100k-reference project.
// The work receipts are exact: native table edits, no materialization or legacy
// fallback, a reused Listing, and a save that rewrites only the files holding
// changed rows. Wall-clock bounds are coarse (several times the measured cost)
// and scale with DIFFZILLA_TIMING_GATE_SCALE, so a loaded machine can relax them.
namespace {
using namespace diffzilla;
using Clock = std::chrono::steady_clock;

void require(bool condition, std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-timing-gates-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create timing gate directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
    std::filesystem::path path;
};

double scale()
{
    std::string value;
#ifdef _WIN32
    char* buffer = nullptr;
    std::size_t size = 0;
    if (_dupenv_s(&buffer, &size, "DIFFZILLA_TIMING_GATE_SCALE") == 0 && buffer) { value = buffer; std::free(buffer); }
#else
    if (const char* found = std::getenv("DIFFZILLA_TIMING_GATE_SCALE")) value = found;
#endif
    const auto factor = value.empty() ? 1.0 : std::max(1.0, std::atof(value.c_str()));
#ifndef NDEBUG
    return factor * 50; // Debug builds check the receipts; their timings are not gated.
#else
    return factor;
#endif
}

// 10,000 allocations of 0x100 bytes, each owning one symbol and ten reference
// fields; 10,000 more external symbols are reference targets.
Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Timing gates";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x1000000};
    p.sections = {{"data", ".data", Rva{0x1000}, 0xfff000}};
    p.modules = {{"module-a", "a", "a.obj", {}}, {"module-b", "b", "b.obj", {}}};
    for (unsigned i = 0; i < 10000; ++i) {
        const auto id = "c" + std::to_string(i);
        const auto start = 0x1000u + 0x100u * i;
        p.contributions.push_back({id, p.modules[i % 2].id, "data", Rva{start}, 0x100, SectionKind::Data, 4});
        p.symbols.push_back({"s" + std::to_string(i), "_s" + std::to_string(i), {}, id, Rva{start}});
    }
    for (unsigned i = 0; i < 10000; ++i) p.symbols.push_back({"x" + std::to_string(i), "_x" + std::to_string(i)});
    for (unsigned i = 0; i < 10000; ++i) for (unsigned field = 0; field < 10; ++field) {
        const auto& owner = p.contributions[i];
        p.references.push_back({"r" + std::to_string(i) + "-" + std::to_string(field), owner.id,
            Rva{owner.rva.value + field * 8}, RelocationKind::Dir32, "x" + std::to_string((i * 7 + field) % 10000), 0,
            std::nullopt, ReferenceState::Unresolved});
    }
    return p;
}

struct Gate {
    detail::RevisionEditor& editor;
    Listing& listing;
    double factor;

    // Runs one edit and the Listing refresh after it, within `limit_ms` scaled.
    template<class Edit> void step(std::string_view name, double limit_ms, Edit edit)
    {
        const auto before = editor.work();
        const auto start = Clock::now();
        edit();
        listing.reset(editor.draft());
        const auto ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
        const auto after = editor.work();
        std::cout << name << ": " << ms << " ms\n";
        require(after.fallback_applies == before.fallback_applies && after.fallback_replays == before.fallback_replays
                && after.materializations == before.materializations,
                std::string(name) + " left the native editor path");
        require(listing.stats().reused_derived_state, std::string(name) + " rebuilt the Listing");
        require(ms <= limit_ms * factor, std::string(name) + " took " + std::to_string(ms) + " ms, over its "
                + std::to_string(limit_ms * factor) + " ms gate");
    }
};
} // namespace

int main()
{
    try {
        TemporaryDirectory directory;
        save_project_new(fixture(), directory.path / "project");
        auto snapshot = load_project_snapshot(directory.path / "project");
        detail::RevisionEditor editor(snapshot);
        editor.prepare_base_tables();
        Listing listing(editor.draft());
        Gate gate{editor, listing, scale()};
        // First edits of each family include their one-time table preparation.
        gate.step("rename symbol", 200, [&] {
            SymbolPatch patch; patch.name = "_renamed";
            const std::vector<Operation> operations{SymbolOperation{"s5000", EditMode::Update, patch}};
            require(editor.apply(operations, "Rename").changed, "Rename did not change");
        });
        gate.step("split allocation", 200, [&] {
            (void)editor.split_contribution("Split", SplitRequest{"c5000", Rva{0x1000u + 0x100u * 5000 + 0x40}, "c5000-tail"});
        });
        gate.step("merge allocations", 100, [&] { require(editor.merge_contributions("Merge", "c5000", "c5000-tail"), "Merge did not change"); });
        gate.step("undo merge", 100, [&] { require(editor.undo(), "Undo failed"); });
        gate.step("undo split", 100, [&] { require(editor.undo(), "Undo failed"); });
        gate.step("redo split", 100, [&] { require(editor.redo(), "Redo failed"); });
        gate.step("create symbol", 100, [&] {
            (void)editor.create_symbol("Create", ProjectSymbol{"created", "_created", {}, "c7000", Rva{0x1000u + 0x100u * 7000 + 4}});
        });
        gate.step("remove symbol", 100, [&] { require(editor.remove_symbol("Remove", "created"), "Removal did not change"); });
        // Save rewrites only the partitions holding changed rows.
        const auto start = Clock::now();
        const auto changes = editor.prepare_save("Gate save");
        auto commit = commit_project_changes(editor.base(), changes);
        editor.mark_saved(std::move(commit.snapshot));
        const auto ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
        std::cout << "save: " << ms << " ms, " << changes.files().size() << " files\n";
        require(!changes.files().empty() && changes.files().size() <= 6, "Save rewrote more files than the edits touched");
        require(ms <= 3000 * gate.factor, "Save took " + std::to_string(ms) + " ms, over its gate");
        std::cout << "Timing gates passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
