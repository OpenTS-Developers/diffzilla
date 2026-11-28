#include "diffzilla/coff.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/scan.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <stop_token>
#include <string>
#include <tuple>
#include <type_traits>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace fs = std::filesystem;
using Files = std::map<std::string, std::vector<std::byte>>;

static_assert(!std::is_base_of_v<ValidationError, TaskCancelled>);
static_assert(std::is_base_of_v<std::runtime_error, TaskCancelled>);
static_assert(!std::is_constructible_v<ProjectSnapshot, Project>);
static_assert(std::is_same_v<decltype(materialize_project_changes(
    std::declval<const ProjectSnapshot&>(), std::declval<const ProjectChanges&>())), Project>);

using ::diffzilla::test::require;

template<class Function>
void cancelled(Function&& function)
{
    try { function(); }
    catch (const TaskCancelled&) { return; }
    catch (const ValidationError& error) {
        throw std::runtime_error(std::string("Cancellation became a validation refusal: ") + error.what());
    }
    throw std::runtime_error("Expected native cancellation");
}

template<class Function>
void rejects(Function&& function, std::string_view text)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(text) != std::string_view::npos,
                std::string("Unexpected materialization refusal: ") + error.what());
        return;
    }
    throw std::runtime_error("Expected a refusal containing: " + std::string(text));
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = fs::temp_directory_path() / ("diffzilla-task-" + std::to_string(seed)
                + "-" + std::to_string(attempt));
            if (fs::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create native task test directory");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

struct RedirectedParent {
    fs::path parent;
    fs::path held;
    bool moved = false;
    bool linked = false;

    void redirect(const fs::path& outside)
    {
        fs::rename(parent, held);
        moved = true;
        fs::create_directory_symlink(outside, parent);
        linked = true;
    }
    void restore()
    {
        if (linked) {
            require(fs::remove(parent), "Cannot remove fixture parent redirect");
            linked = false;
        }
        if (moved) {
            fs::rename(held, parent);
            moved = false;
        }
    }
    ~RedirectedParent()
    {
        try { restore(); }
        catch (...) {}
    }
};

Files tree_files(const fs::path& root)
{
    Files result;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (entry.is_regular_file())
            result.emplace(entry.path().lexically_relative(root).generic_string(), read_binary(entry.path()));
    }
    return result;
}

std::set<fs::path> children(const fs::path& root)
{
    std::set<fs::path> result;
    for (const auto& entry : fs::directory_iterator(root)) result.insert(entry.path().filename());
    return result;
}

void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    require(static_cast<bool>(stream), "Cannot write native task fixture");
}

void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned i = 0; i < 2; ++i) bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8)) & 0xff);
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8)) & 0xff);
}

// Generated PE32 data: mov eax, data; ret, plus 512 pointers to the entry.
std::vector<std::byte> image_bytes()
{
    std::vector<std::byte> bytes(0xc00);
    constexpr std::size_t pe = 0x80, optional = pe + 24, section_table = optional + 224;
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 2);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, 0x1000);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, 0x3000);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva,
                             std::uint32_t raw, std::uint32_t size, std::uint32_t flags) {
        const auto record = section_table + index * 40;
        for (std::size_t i = 0; i < name.size(); ++i) bytes.at(record + i) = static_cast<std::byte>(name[i]);
        put32(bytes, record + 8, size);
        put32(bytes, record + 12, rva);
        put32(bytes, record + 16, size);
        put32(bytes, record + 20, raw);
        put32(bytes, record + 36, flags);
    };
    section(0, ".text", 0x1000, 0x200, 0x200, 0x60000020);
    section(1, ".data", 0x2000, 0x400, 0x800, 0xc0000040);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0xcc});
    bytes[0x200] = std::byte{0xb8};
    put32(bytes, 0x201, 0x00402000);
    bytes[0x205] = std::byte{0xc3};
    for (std::size_t offset = 0x400; offset < bytes.size(); offset += 4) put32(bytes, offset, 0x00401000);
    return bytes;
}

Project fixture(const PeImage& image)
{
    Project project;
    project.id = "project"; project.name = "Native task fixture";
    project.image = {"image", "fixture.exe", image.sha256(), 0x400000, 0x3000};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2800}};
    project.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                       {"empty", "Empty", "empty.obj", "modules/empty.toml"}};
    project.contributions = {{"c-entry", "main", "text", Rva{0x1000}, 0x10, SectionKind::Code, 4},
                             {"c-data", "main", "data", Rva{0x2000}, 0x800, SectionKind::Data, 4}};
    project.symbols = {{"s-entry", "_entry", {}, "c-entry", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                       {"s-data", "_data", {}, "c-data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data}};
    project.references = {{"r-entry", "c-entry", Rva{0x1001}, RelocationKind::Dir32, "s-data", 0,
                           Rva{0x2000}, ReferenceState::Accepted},
                          {"r-data", "c-data", Rva{0x2000}, RelocationKind::Dir32, "s-entry", 0,
                           Rva{0x1000}, ReferenceState::Accepted}};
    project.diagnostics = {{Severity::Warning, "fixture-note", "c-data", "main", "Preserved task diagnostic"}};
    return project;
}

ProjectSnapshot saved(const Project& project, const fs::path& path)
{
    save_project_new(project, path);
    return load_project_snapshot(path);
}

struct ProgressLog {
    std::vector<std::string> phases;
    void record(const NativeTaskProgress& progress)
    {
        require(!progress.phase.empty(), "Progress has no phase");
        require(!progress.total || progress.completed <= *progress.total, "Progress exceeds its declared total");
        phases.emplace_back(progress.phase);
    }
};

void pre_cancelled_operations_do_no_work()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    std::stop_source stop;
    stop.request_stop();
    std::size_t callbacks = 0;
    NativeTaskControl control{stop.get_token(), [&](const auto&) { ++callbacks; }, [&] { ++callbacks; }};
    cancelled([&] { (void)check_project(project, {}, &image, &control); });
    cancelled([&] { (void)scan_references(project, image, {"main"}, &control); });
    cancelled([&] { (void)prepare_module_export(project, "main", image, &control); });
    cancelled([&] { (void)build_export_plan(project, "main", image, &control); });
    require(callbacks == 0, "Pre-cancellation invoked a callback");
    require(project.references.size() == 2 && project.extra_tables.empty(), "Pre-cancelled scan changed its input");
}

std::vector<std::byte> operand_image_bytes()
{
    // Reconciliation now receives code relocations only. Keep the 256-record
    // cancellation boundary by supplying 512 code operands instead of data hints.
    auto bytes = image_bytes();
    const auto data = std::vector<std::byte>(bytes.begin() + 0x400, bytes.end());
    bytes.resize(0x1400);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0xc00, std::byte{0x90});
    std::copy(data.begin(), data.end(), bytes.begin() + 0xc00);
    constexpr std::size_t sections = 0x80 + 24 + 224;
    put32(bytes, sections + 8, 0xa00); put32(bytes, sections + 16, 0xa00);
    put32(bytes, sections + 40 + 20, 0xc00);
    for (std::size_t i = 0; i < 512; ++i) {
        bytes[0x200 + 5 * i] = std::byte{0xb8};
        put32(bytes, 0x201 + 5 * i, 0x00402000);
    }
    return bytes;
}
Project operand_fixture(const PeImage& image)
{
    auto project = fixture(image); project.contributions.front().size = 0xa00;
    project.sections.front().end = 0x1a00; return project;
}

void cancelled_scan_discards_partial_candidates()
{
    Temporary temporary;
    const auto image = parse_pe(operand_image_bytes());
    const auto project = operand_fixture(image);
    const auto snapshot = saved(project, temporary.path / "project");
    ProjectEditor editor(snapshot);
    const auto disk = tree_files(snapshot.project().root);
    const auto before = editor.prepare_save("Before cancelled scan");
    std::stop_source stop;
    bool reached = false;
    ProgressLog log;
    NativeTaskControl control{stop.get_token(), [&](const auto& progress) {
        log.record(progress);
        if (progress.phase == "scan-candidates" && progress.completed == 256) {
            reached = true;
            stop.request_stop();
        }
    }, {}};
    cancelled([&] {
        editor.apply("Cancelled candidates", [&](Project& draft) {
            (void)scan_references(draft, image, {"main"}, &control);
        });
    });
    require(reached, "Scan did not reach partial candidate reconciliation");
    const auto auxiliary = [](const Project& project) {
        std::map<std::string, std::string> result;
        for (const auto& table : project.extra_tables) result.emplace(table.path, write_csv(table.header, table.rows));
        return result;
    };
    require(editor.draft().references.size() == snapshot.project().references.size()
        && auxiliary(editor.draft()) == auxiliary(snapshot.project()), "Partial scan escaped its edit copy");
    require(!editor.is_dirty() && !editor.can_undo() && !editor.can_redo(), "Cancelled scan created edit history");
    const auto after = editor.prepare_save("After cancelled scan");
    require(before.empty() && after.empty() && before.after_digest() == after.after_digest(), "Cancelled scan changed the draft bytes");
    require(tree_files(snapshot.project().root) == disk, "Cancelled scan wrote project files");
}

enum class Publication { Module, Project, Repack };

void publish(Publication kind, const ProjectSnapshot& snapshot, const PeImage& image,
             const fs::path& output, const NativeTaskControl* control = nullptr)
{
    if (kind == Publication::Module) {
        const auto result = export_module(snapshot, image, "main", output, std::nullopt, control);
        require(result.exported == 1 && result.blocked == 0, "Module publication failed its normal gate");
    } else if (kind == Publication::Project) {
        const auto result = export_project(snapshot, image, output, std::nullopt, control);
        require(result.exported == 1 && result.empty == 1 && result.blocked == 0, "Project publication failed its normal gate");
    } else save_project_new(snapshot.project(), output, true, control);
}

bool has_staging(const fs::path& parent, const fs::path& output, Publication kind)
{
    const auto prefix = kind == Publication::Repack ? ".diffzilla-project-" : output.filename().string() + ".tmp-";
    for (const auto& entry : fs::directory_iterator(parent))
        if (entry.is_directory() && entry.path().filename().string().starts_with(prefix)) return true;
    return false;
}

void cancellation_at_publication_cleans_staging()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = saved(fixture(image), temporary.path / "project");
    for (const auto kind : {Publication::Module, Publication::Project, Publication::Repack}) {
        for (const bool cancel_in_progress : {false, true}) {
            const auto output = temporary.path / "cancelled";
            const auto before = children(temporary.path);
            const auto disk = tree_files(snapshot.project().root);
            std::stop_source stop;
            std::size_t publishing_calls = 0;
            bool observed_stage = false;
            ProgressLog log;
            NativeTaskControl control{stop.get_token(), [&](const auto& progress) {
                log.record(progress);
                if (cancel_in_progress && progress.phase == "publishing") {
                    observed_stage = has_staging(temporary.path, output, kind);
                    require(!fs::exists(output), "Destination exists before publication");
                    stop.request_stop();
                }
            }, [&] {
                ++publishing_calls;
                observed_stage = has_staging(temporary.path, output, kind);
                require(!fs::exists(output), "Destination exists before publishing hook");
                stop.request_stop();
                throw TaskCancelled{};
            }};
            cancelled([&] { publish(kind, snapshot, image, output, &control); });
            require(observed_stage, "Publication cancellation ran before private staging existed");
            require(publishing_calls == (cancel_in_progress ? 0u : 1u), "Publishing and cancellable progress were not separate boundaries");
            require(!fs::exists(output) && children(temporary.path) == before, "Cancellation published output or leaked staging");
            require(tree_files(snapshot.project().root) == disk, "Cancelled publication changed the source project");
        }
    }
}

void late_cancellation_does_not_revoke_publication()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = saved(fixture(image), temporary.path / "project");
    unsigned index = 0;
    for (const auto kind : {Publication::Module, Publication::Project, Publication::Repack}) {
        const auto baseline = temporary.path / ("plain-" + std::to_string(index));
        const auto controlled = temporary.path / ("late-" + std::to_string(index++));
        publish(kind, snapshot, image, baseline);
        std::stop_source stop;
        ProgressLog log;
        std::size_t publishing_calls = 0;
        NativeTaskControl control{stop.get_token(), [&](const auto& progress) {
            require(publishing_calls == 0, "Progress callback ran after publication reservation");
            log.record(progress);
        }, [&] {
            ++publishing_calls;
            require(!fs::exists(controlled) && has_staging(temporary.path, controlled, kind), "Publishing hook is not at the final move");
            stop.request_stop();
        }};
        publish(kind, snapshot, image, controlled, &control);
        require(stop.stop_requested() && publishing_calls == 1, "Late-stop fixture did not reserve publication exactly once");
        require(!log.phases.empty() && log.phases.back() == "publishing", "Publishing progress did not precede the hook");
        require(fs::is_directory(controlled), "Late cancellation removed published output");
        require(tree_files(controlled) == tree_files(baseline), "Late stop changed output bytes");
        require(!has_staging(temporary.path, controlled, kind), "Successful publication left private staging");
    }
}

void callback_failure_cleans_staging()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = saved(fixture(image), temporary.path / "project");
    for (const auto kind : {Publication::Project, Publication::Repack}) {
        const auto output = temporary.path / "failed";
        const auto before = children(temporary.path);
        bool failed = false;
        NativeTaskControl control{{}, [&](const auto& progress) {
            if (progress.phase == "export-payloads" || progress.phase == "repack-files")
                throw std::runtime_error("Progress callback failed");
        }, [] { throw std::runtime_error("Failure reached publication"); }};
        try { publish(kind, snapshot, image, output, &control); }
        catch (const std::runtime_error& error) {
            require(std::string_view(error.what()) == "Progress callback failed", "Wrong staging failure surfaced");
            failed = true;
        }
        require(failed && !fs::exists(output) && children(temporary.path) == before, "Callback failure leaked private output");
    }
}

void redirected_parent_cleanup_preserves_foreign_staging()
{
    Temporary temporary;
    Temporary outside;
    const auto probe = temporary.path / "symlink-probe";
    std::error_code link_error;
    fs::create_directory_symlink(outside.path, probe, link_error);
    if (link_error) ::diffzilla::test::skip("directory symlinks unavailable: " + link_error.message());
    require(fs::remove(probe), "Cannot remove directory symlink capability probe");
    const auto image = parse_pe(image_bytes());
    const auto snapshot = saved(fixture(image), temporary.path / "project");
    const auto source_before = tree_files(snapshot.project().root);
    unsigned index = 0;
    for (const auto kind : {Publication::Module, Publication::Project, Publication::Repack}) {
        const auto suffix = std::to_string(index++);
        const auto parent = temporary.path / ("output-parent-" + suffix);
        const auto held = temporary.path / ("held-parent-" + suffix);
        const auto clone = outside.path / ("clone-" + suffix);
        // Redirect a grandparent, leaving both the staging leaf and its immediate
        // parent as ordinary directories in the foreign clone.
        fs::create_directories(parent / "nested");
        const auto output = parent / "nested/result";
        RedirectedParent redirect{parent, held};
        fs::path staging;
        Files foreign_before;
        std::size_t publishing_calls = 0;
        NativeTaskControl control{{}, {}, [&] {
            ++publishing_calls;
            require(!fs::exists(output), "Redirect fixture reached published output");
            for (const auto& entry : fs::directory_iterator(output.parent_path())) {
                if (entry.is_directory()) {
                    require(staging.empty(), "Redirect fixture found multiple staging directories");
                    staging = entry.path();
                }
            }
            require(!staging.empty() && has_staging(output.parent_path(), output, kind), "Redirect fixture has no private staging directory");
            fs::copy(parent, clone, fs::copy_options::recursive);
            write(clone / "nested" / staging.filename() / "foreign-sentinel.txt", "Foreign staging must survive native cleanup.\n");
            foreign_before = tree_files(outside.path);
            redirect.redirect(clone);
            throw ValidationError("output parent was redirected");
        }};
        rejects([&] { publish(kind, snapshot, image, output, &control); }, "output parent was redirected");
        // Restore before any assertion can unwind into fixture directory cleanup.
        redirect.restore();
        require(publishing_calls == 1, "Redirect fixture missed the native publication boundary");
        require(tree_files(outside.path) == foreign_before, "Native failure cleanup deleted foreign redirected staging");
        require(fs::is_directory(staging) && !fs::exists(output), "Unsafe-ancestry cleanup touched the moved original staging");
        require(tree_files(snapshot.project().root) == source_before, "Redirected output cleanup touched the leased project root");
        require(!fs::is_symlink(fs::symlink_status(parent)), "Fixture left its output parent redirected");
    }
}

void controlled_and_uncontrolled_results_match()
{
    Temporary temporary;
    const auto image = parse_pe(operand_image_bytes());
    const auto snapshot = saved(operand_fixture(image), temporary.path / "project");
    ProgressLog log;
    NativeTaskControl control{{}, [&](const auto& progress) { log.record(progress); }, {}};
    const auto diagnostics = [](const auto& values) {
        std::vector<std::tuple<Severity, std::string, StableId, StableId, std::string>> result;
        for (const auto& value : values) result.emplace_back(value.severity, value.code, value.entity_id, value.module_id, value.message);
        return result;
    };
    require(diagnostics(check_project(snapshot.project(), {}, &image))
        == diagnostics(check_project(snapshot.project(), {}, &image, &control)), "Controlled checking changed diagnostics");
    const auto plain_plan = build_export_plan(snapshot.project(), "main", image);
    const auto controlled_plan = build_export_plan(snapshot.project(), "main", image, &control);
    const auto prepared = prepare_module_export(snapshot.project(), "main", image, &control);
    require(emit_coff(plain_plan).bytes == emit_coff(controlled_plan).bytes
        && emit_coff(plain_plan).bytes == emit_coff(prepared.plan).bytes, "Controlled plan preparation changed COFF bytes");
    auto plain_scan = snapshot.project(), controlled_scan = snapshot.project();
    const auto plain_summary = scan_references(plain_scan, image, {"main"});
    const auto controlled_summary = scan_references(controlled_scan, image, {"main"}, &control);
    require(plain_summary.added == 511 && plain_summary.unchanged == 1 && scan_report(plain_summary) == scan_report(controlled_summary)
        && plain_summary.notes == controlled_summary.notes, "Controlled scanning changed its result");
    save_project_new(plain_scan, temporary.path / "plain-scan");
    save_project_new(controlled_scan, temporary.path / "controlled-scan", false, &control);
    require(tree_files(temporary.path / "plain-scan") == tree_files(temporary.path / "controlled-scan"), "Controlled scan changed serialized candidates/evidence");
    unsigned index = 0;
    for (const auto kind : {Publication::Module, Publication::Project, Publication::Repack}) {
        const auto plain = temporary.path / ("plain-output-" + std::to_string(index));
        const auto controlled = temporary.path / ("controlled-output-" + std::to_string(index++));
        publish(kind, snapshot, image, plain);
        publish(kind, snapshot, image, controlled, &control);
        require(tree_files(plain) == tree_files(controlled), "Native controls changed published package bytes");
    }
    require(!log.phases.empty(), "Controlled operations reported no progress");
}

std::string quoted_csv(const std::vector<std::vector<std::string>>& rows)
{
    std::string result;
    for (const auto& row : rows) {
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (i) result += ',';
            result += '"';
            for (const auto c : row[i]) { result += c; if (c == '"') result += '"'; }
            result += '"';
        }
        result += '\n';
    }
    result.pop_back();
    return result;
}

ProjectSnapshot nonnormalized_snapshot(const Project& project, const fs::path& path)
{
    const auto generated = saved(project, path);
    write(path / "modules/main.toml", "# Preserve this comment and spelling.\n" + generated.project().files.at("modules/main.toml"));
    for (const auto& [relative, bytes] : generated.project().files) {
        if (!relative.starts_with("symbols/")) continue;
        auto rows = parse_csv(bytes);
        std::reverse(rows.begin() + 1, rows.end());
        for (auto row = rows.begin() + 1; row != rows.end(); ++row)
            if (!(*row)[4].empty()) (*row)[4] = std::to_string(std::stoul((*row)[4], nullptr, 0));
        write(path / relative, quoted_csv(rows));
    }
    return load_project_snapshot(path);
}

void materialized_reversal_keeps_exact_files_and_origin()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto base = nonnormalized_snapshot(fixture(image), temporary.path / "project");
    auto edited = base.project();
    for (auto& symbol : edited.symbols) if (symbol.id == "s-entry") symbol.name = "_renamed_entry";
    for (auto& module : edited.modules) if (module.id == "main") {
        module.name = "Renamed main";
        module.file = "modules/renamed.toml";
    }
    const auto forward = prepare_project_changes(base, edited, "Rename symbol and move module file");
    const auto committed = commit_project_changes(base, forward);
    const auto reverse = reverse_project_changes(read_project_changes(committed.snapshot, committed.change_id));
    const auto root = committed.snapshot.project().root;
    const auto disk_before = tree_files(root);
    const auto materialized = materialize_project_changes(committed.snapshot, reverse);
    require(materialized.root == root && materialized.files == committed.snapshot.project().files
        && materialized.digest == committed.snapshot.project().digest, "Materialization fabricated after-snapshot bookkeeping");
    require(std::ranges::find(materialized.symbols, "s-entry", &ProjectSymbol::id)->name == "_entry", "Materialized reversal lost original symbol model");
    require(std::ranges::find(materialized.modules, "main", &Module::id)->file == "modules/main.toml", "Materialized reversal lost original module placement");
    require(tree_files(root) == disk_before, "Materialization wrote canonical metadata or a receipt");
    require(committed.snapshot.project().files != base.project().files, "Fixture did not change canonical bytes");
    auto exact_after = committed.snapshot.project().files.materialize();
    for (const auto& file : reverse.files()) {
        const auto found = exact_after.find(file.path);
        const auto actual = found == exact_after.end() ? std::nullopt : std::optional<std::string>{found->second};
        require(actual == file.before, "Reversal lost exact before blobs");
        if (file.after) exact_after[file.path] = *file.after;
        else exact_after.erase(file.path);
    }
    require(exact_after == base.project().files, "Reversal normalized original quoted/decimal/no-final-LF CSV bytes");
    // Immutable snapshot materialization must work even when its old disk path is absent.
    const auto offline = temporary.path / "offline";
    fs::rename(root, offline);
    const auto offline_before = tree_files(offline);
    const auto without_disk = materialize_project_changes(committed.snapshot, reverse);
    require(without_disk.files == materialized.files && without_disk.digest == materialized.digest
        && !fs::exists(root) && tree_files(offline) == offline_before, "Materialization depended on or mutated disk state");
    fs::rename(offline, root);
    const auto restored = commit_project_changes(committed.snapshot, reverse);
    require(restored.snapshot.project().files == base.project().files
        && restored.snapshot.project().digest == base.project().digest, "Exact native reversal publication normalized metadata");
}

void materialization_rejects_bad_fences_and_blobs()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto base = saved(fixture(image), temporary.path / "project");
    auto edited = base.project(); edited.name = "Edited task fixture";
    const auto changes = prepare_project_changes(base, edited, "Rename project");
    const auto committed = commit_project_changes(base, changes);
    const auto reverse = reverse_project_changes(changes);
    const auto disk = tree_files(base.project().root);
    rejects([&] { (void)materialize_project_changes(base, reverse); }, "stale changeset");
    rejects([&] { (void)materialize_project_changes(committed.snapshot, changes); }, "stale changeset");
    // Deliberately corrupt copies through borrowed const views to exercise native
    // defensive fences; no synthetic ProjectSnapshot or production setter exists.
    auto bad_before = reverse;
    const_cast<std::string&>(bad_before.before_digest()) = std::string(64, '0');
    rejects([&] { (void)materialize_project_changes(committed.snapshot, bad_before); }, "stale changeset");
    auto bad_blob = reverse;
    require(!bad_blob.files().empty() && bad_blob.files().front().before, "Missing before-blob corruption fixture");
    const_cast<ProjectFileChange&>(bad_blob.files().front()).before->append("changed");
    rejects([&] { (void)materialize_project_changes(committed.snapshot, bad_blob); }, "before bytes");
    auto bad_after = reverse;
    const_cast<std::string&>(bad_after.after_digest()) = std::string(64, '0');
    rejects([&] { (void)materialize_project_changes(committed.snapshot, bad_after); }, "after digest");
    require(tree_files(base.project().root) == disk, "Rejected materialization mutated disk metadata/history");
    require(committed.snapshot.project().digest == reverse.before_digest(), "Materialization changed its immutable input snapshot");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"pre_cancelled_operations_do_no_work", pre_cancelled_operations_do_no_work},
        {"cancelled_scan_discards_partial_candidates", cancelled_scan_discards_partial_candidates},
        {"cancellation_at_publication_cleans_staging", cancellation_at_publication_cleans_staging},
        {"late_cancellation_does_not_revoke_publication", late_cancellation_does_not_revoke_publication},
        {"callback_failure_cleans_staging", callback_failure_cleans_staging},
        {"redirected_parent_cleanup_preserves_foreign_staging", redirected_parent_cleanup_preserves_foreign_staging},
        {"controlled_and_uncontrolled_results_match", controlled_and_uncontrolled_results_match},
        {"materialized_reversal_keeps_exact_files_and_origin", materialized_reversal_keeps_exact_files_and_origin},
        {"materialization_rejects_bad_fences_and_blobs", materialization_rejects_bad_fences_and_blobs},
    });
}
