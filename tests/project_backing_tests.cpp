#include "project_read_backing.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "diff_fixture.hpp"
#include "diff_latency_fixture.hpp"
#include "json.hpp"
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <array>
#include <chrono>
#include <iostream>
#include <set>
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#include "allocation_counter.hpp"
#ifdef _DEBUG
#error Run project backing allocation injection only in Release.
#endif
#endif
using namespace diffzilla;
namespace d = diffzilla::detail;
namespace fs = std::filesystem;
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
class Probe final : public d::ProjectReadBackingSink
{
  public:
    const Project* expected = nullptr;
    bool legacy_owner = false;
    std::uint64_t model_bytes = 0;
    std::set<const void*> allocations;
    std::stop_source* stop = nullptr;
    bool block(const void* p, std::uint64_t) override
    {
        const bool fresh = allocations.insert(p).second;
        if (fresh && stop && allocations.size() == 8)
            stop->request_stop();
        return fresh;
    }
    void model(const Project& value) override
    {
        legacy_owner |= &value == expected;
        model_bytes += project_model_bytes(value);
    }
    void header(const ProjectReadView&) override {}
    void record(const LogicalSection&) override {}
    void record(const Module&) override {}
    void record(const Contribution&) override {}
    void record(const ProjectSymbol&) override {}
    void record(const ProjectReference&) override {}
    void record(const OpaqueType&) override {}
    void record(const Diagnostic&) override {}
    void record(const CsvDocument&) override {}
    void record(const FoldGroup&) override {}
    void record(const FoldMember&) override {}
    void record(const ComparisonUnit&) override {}
    void record(const FoldEmission&) override {}
    void record(const FoldReferenceChoice&) override {}
};
void test(const fs::path& directory)
{
    testing::DiffFixture fixture(directory);
    auto project = fixture.project;
    project.symbols.front().name = std::string(3000, 'L');
    for (unsigned n = 0; n < 512; ++n)
        project.symbols.push_back({"extra-" + std::to_string(n),
                                   "_Extra" + std::to_string(n),
                                   {},
                                   {},
                                   Rva{0x2000},
                                   SymbolBinding::External,
                                   SymbolKind::Data});
    const auto root = directory / "backing-project";
    save_project_new(project, root);
    const auto snapshot = load_project_snapshot(root);
    const auto native = load_project_read_view(root);
    std::array<ProjectReadView, 1> one{native};
    const auto initial = d::project_backing_charge(one);
    need(initial.bytes > 3000 && initial.blocks > 20, "Native backing was not counted");
    const std::array<ProjectReadView, 2> duplicate{native, native};
    const auto repeated = d::project_backing_charge(duplicate);
    need(initial.bytes == repeated.bytes && initial.blocks == repeated.blocks, "Duplicate roots were charged twice");
    std::vector<ProjectReadView> caller{native};
    NativeTaskControl clearing;
    clearing.progress = [&](const auto&) { caller.clear(); };
    need(d::project_backing_charge(caller, {}, &clearing).bytes == initial.bytes, "Callback lost its source leases");
    d::RevisionEditor editor(snapshot);
    const auto before = editor.draft();
    const auto legacy = d::project_backing_charge(std::array{before});
    need(legacy.bytes >= project_model_bytes(snapshot.project()), "Legacy source owner was understated");
    SymbolPatch patch;
    patch.name = "Short";
    need(
        editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Shorten name").changed,
        "Backing edit did not change its source");
    const auto after = editor.draft();
    need(after.symbols().front().name == "Short", "Backing test did not replace the large visible name");
    const auto current = d::project_backing_charge(std::array{after});
    Probe probe;
    probe.expected = &snapshot.project();
    d::ProjectReadAccess::visit_backing(after, probe, nullptr);
    need(probe.legacy_owner && current.bytes >= probe.model_bytes,
         "Provider lost or failed to charge the hidden original Project owner");
    need(current.bytes >= legacy.bytes, "Changed span forgot the whole legacy owner still retained by other families");
    const auto both = d::project_backing_charge(std::array{before, after});
    need(both.bytes >= current.bytes && both.bytes < legacy.bytes + current.bytes,
         "Source union did not deduplicate its shared legacy owner");
    need(before.work_stats().legacy_materializations == 0 && after.work_stats().legacy_materializations == 0 &&
             native.work_stats().legacy_materializations == 0,
         "Backing census flattened a project");
    {
        // An edit the editor cannot apply to its own tables replaces the changed rows with rows of a candidate
        // Project. That Project must be known as their owner, or the mapping cannot be measured.
        d::RevisionEditor modules(snapshot);
        need(modules.apply("Rename module", [](Project& draft) { draft.modules.front().name = "Renamed for backing"; }),
             "Backing module edit did not change its source");
        need(!modules.draft().contiguous_project(), "Backing module edit did not replace its module rows");
        const auto renamed = modules.draft();
        need(renamed.modules().front().name == "Renamed for backing", "Backing test did not rename the module");
        const auto measured = d::project_backing_charge(std::array{renamed});
        need(measured.bytes >= legacy.bytes, "A module edit understated the mapping it still shares");
        need(renamed.work_stats().legacy_materializations == 0, "Measuring a module edit flattened the project");
    }
    bool limited = false;
    try {
        (void)d::project_backing_charge(one, {4096, 2000000});
    } catch (const ExportLimitError&) {
        limited = true;
    }
    need(limited, "Byte refusal returned an incomplete estimate");
    limited = false;
    try {
        (void)d::project_backing_charge(one, {512ull * 1024 * 1024, 1});
    } catch (const ExportLimitError&) {
        limited = true;
    }
    need(limited, "Block-count refusal returned an incomplete estimate");
    bool invalid = false;
    try {
        (void)d::project_backing_charge(std::array{d::ProjectReadAccess::borrow(project)});
    } catch (const ValidationError&) {
        invalid = true;
    }
    need(invalid, "Borrowed mutable model was accepted as retained backing");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    bool stopped = false;
    try {
        (void)d::project_backing_charge(one, {}, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Cancelled backing census continued");
    auto external = std::make_shared<const std::vector<ProjectSymbol>>(snapshot.project().symbols);
    auto mixed = before;
    d::ProjectReadAccess::detach_contiguous(mixed);
    d::ProjectReadAccess::family<ProjectSymbol>(mixed) =
        d::ProjectReadAccess::owned_rows<ProjectSymbol>(*external, external);
    invalid = false;
    try {
        (void)d::project_backing_charge(std::array{mixed});
    } catch (const ValidationError&) {
        invalid = true;
    }
    need(invalid, "An unknown owning span received an incomplete backing estimate");
    std::stop_source middle;
    NativeTaskControl mid_control;
    mid_control.stop_token = middle.get_token();
    Probe mid_probe;
    mid_probe.stop = &middle;
    stopped = false;
    try {
        d::ProjectReadAccess::visit_backing(native, mid_probe, &mid_control);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && mid_probe.allocations.size() == 8, "Native traversal ignored cancellation between allocations");
    const auto sealed = ProjectReadView::seal(ProjectRevision(snapshot));
    need(d::project_backing_charge(std::array{sealed}).bytes > 3000, "Sealed native storage has no backing provider");
    SymbolPatch second;
    second.name = "_ChangedExtra";
    need(editor
             .apply(std::vector<Operation>{SymbolOperation{"extra-0", EditMode::Update, second}}, "Second backing edit")
             .changed,
         "Second backing edit failed");
    const auto latest = editor.draft();
    const auto* old_table = d::ProjectReadAccess::indexed_storage(after.symbols());
    const auto* new_table = d::ProjectReadAccess::indexed_storage(latest.symbols());
    need(old_table && new_table, "Native backing fixture has no indexed records");
    std::set<const void*> old_nodes, shared;
    d::RecordTableAccess::visit(old_table->records(), [&](const auto* node) { old_nodes.insert(node); });
    d::RecordTableAccess::visit(new_table->records(), [&](const auto* node) {
        if (old_nodes.contains(node))
            shared.insert(node);
    });
    need(!shared.empty(), "Native edit fixture has no shared persistent nodes");
    Probe union_probe;
    d::ProjectReadAccess::visit_backing(after, union_probe, nullptr);
    const auto prefix = union_probe.allocations;
    d::ProjectReadAccess::visit_backing(latest, union_probe, nullptr);
    for (const auto* node : shared)
        need(prefix.contains(node) && union_probe.allocations.contains(node),
             "Backing census omitted a shared native record allocation");
    const auto a = d::project_backing_charge(std::array{after});
    const auto b = d::project_backing_charge(std::array{latest});
    const auto combined = d::project_backing_charge(std::array{after, latest});
    need(combined.bytes >= a.bytes && combined.bytes >= b.bytes && combined.bytes < a.bytes + b.bytes,
         "Native source union failed sharing or monotonicity");
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
    using namespace diffzilla::benchmark;
    begin_allocations();
    const auto baseline = d::project_backing_charge(std::array{after, latest});
    const auto count = end_allocations().calls;
    need(count > 0, "Backing allocation sweep has no allocation positions");
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<d::ProjectBackingCharge> value;
        fail_allocation_after(n);
        try {
            value = d::project_backing_charge(std::array{after, latest});
        } catch (const std::bad_alloc&) {
        }
        const bool triggered = end_allocation_failure();
        need(triggered, "Backing allocation position did not execute");
        if (value)
            need(value->bytes == baseline.bytes && value->blocks == baseline.blocks,
                 "Backing allocation failure published an incomplete estimate");
        const auto retry = d::project_backing_charge(std::array{after, latest});
        need(retry.bytes == baseline.bytes && retry.blocks == baseline.blocks,
             "Backing allocation failure changed the retained sources or retry");
    }
    std::cout << "backing allocation replay: " << count << " positions\n";
#endif
    need(before.work_stats().legacy_materializations == 0 && after.work_stats().legacy_materializations == 0 &&
             latest.work_stats().legacy_materializations == 0 && native.work_stats().legacy_materializations == 0 &&
             sealed.work_stats().legacy_materializations == 0,
         "Backing replay flattened its retained sources");
    need(load_project_snapshot(root).project().digest == snapshot.project().digest,
         "Read-only census changed metadata");
    std::cout << "native " << initial.bytes << " B / " << initial.blocks << " allocations; legacy union " << both.bytes
              << " B\n";
}
void run_latency_benchmark(const fs::path& root)
{
    const auto fixture = testing::make_diff_latency_fixture(root, true);
    d::RevisionEditor editor(load_project_snapshot(fixture.project));
    const auto original = editor.draft();
    const auto digest = original.digest();
    const auto image_hash = sha256(read_binary(fixture.image)), object_hash = sha256(read_binary(fixture.object));
    need(original.symbols().size() == 20001 && original.references().size() == 100001 &&
             original.contributions().size() == 10001,
         "Backing benchmark lost its large mapping");
    std::vector<double> samples;
    std::uint64_t maximum_bytes = 0;
    std::size_t maximum_blocks = 0;
    for (unsigned n = 0; n < 12; ++n) {
        const auto previous = editor.draft();
        SymbolPatch patch;
        patch.name = n % 2 ? "_x5000" : "_renamed_x5000";
        need(editor
                 .apply(std::vector<Operation>{SymbolOperation{"x5000", EditMode::Update, patch}},
                        "Backing latency edit")
                 .changed,
             "Backing latency edit failed");
        // Current, previous, retained background and displayed context. The
        // duplicate previous source must not charge its graph twice.
        const std::array sources{editor.draft(), previous, original, previous};
        const auto started = std::chrono::steady_clock::now();
        const auto charge = d::project_backing_charge(sources);
        const auto elapsed =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
        samples.push_back(elapsed);
        maximum_bytes = std::max(maximum_bytes, charge.bytes);
        maximum_blocks = std::max(maximum_blocks, charge.blocks);
        need(charge.bytes > 0 && charge.blocks > 0 && editor.draft().work_stats().legacy_materializations == 0,
             "Large backing charge was incomplete or materialized its source");
    }
    for (unsigned n = 0; n < 12; ++n)
        need(editor.undo(), "Backing latency Undo failed");
    need(load_project_snapshot(fixture.project).project().digest == digest &&
             sha256(read_binary(fixture.image)) == image_hash && sha256(read_binary(fixture.object)) == object_hash &&
             editor.draft().work_stats().legacy_materializations == 0,
         "Backing latency changed or flattened inputs");
    std::ranges::sort(samples);
    const auto p95 = samples[static_cast<std::size_t>(std::ceil(samples.size() * 0.95)) - 1];
#ifdef NDEBUG
    constexpr bool gate = true;
#else
    constexpr bool gate = false;
#endif
    double scale = 1;
#ifdef _MSC_VER
    char* value = nullptr;
    std::size_t environment_bytes = 0;
    const auto environment_error = _dupenv_s(&value, &environment_bytes, "DIFFZILLA_TIMING_GATE_SCALE");
    const std::unique_ptr<char, decltype(&std::free)> environment(value, &std::free);
    need(environment_error == 0, "Could not read backing timing scale");
#else
    const char* value = std::getenv("DIFFZILLA_TIMING_GATE_SCALE");
#endif
    if (value) {
        std::size_t used = 0;
        scale = std::stod(value, &used);
        need(used == std::string_view(value).size() && std::isfinite(scale) && scale >= 1,
             "Invalid backing timing scale");
    }
    const nlohmann::json receipt{
        {"schema", "diffzilla.project-backing-latency"},
        {"schema_version", 1},
        {"symbols", 20001},
        {"references", 100001},
        {"contributions", 10001},
        {"sources_per_sample", 4},
        {"samples_ms", samples},
        {"p95_ms", p95},
        {"maximum_ms", samples.back()},
        {"maximum_charge_bytes", maximum_bytes},
        {"maximum_allocation_blocks", maximum_blocks},
        {"limit_ms", 50},
        {"scale", scale},
        {"gate_active", gate},
        {"scope", "Retained-source census only; excludes edits, normalization, GUI, paint and fixture setup"}};
    std::cout << receipt.dump(2) << '\n';
    need(!gate || p95 < 50 * scale, "Backing census exceeded its 50 ms Release component budget");
}
} // namespace
int main(int argc, char** argv)
{
    const auto path = fs::temp_directory_path() /
                      ("diffzilla-backing-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{path};
    try {
        fs::create_directories(path);
        if (argc == 2 && std::string_view(argv[1]) == "--benchmark") {
            run_latency_benchmark(path);
            return 0;
        }
        need(argc == 1, "Backing test accepts only --benchmark");
        test(path);
        std::cout << "project_backing_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
        diffzilla::benchmark::end_allocation_failure();
        diffzilla::benchmark::end_allocations();
#endif
        std::cerr << e.what() << '\n';
        return 1;
    }
}
