#include "switch_storage_lifecycle_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "discovery_fixture.hpp"
#include "allocation_counter.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/export.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#ifdef _DEBUG
#error Run publication allocation injection only in Release.
#endif

// End-to-end allocation failures in publication (F20). An allocation fails at
// every position of a save commit, a whole-project export, and an assignment's
// preparation, review and application in turn. Each
// attempt must either refuse, leaving the published metadata, history and
// output unchanged (or recoverable to exactly the before or after state), or
// return exactly the result of an uninjected run. A retry must then succeed.
namespace {
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace fs = std::filesystem;

void require(bool ok, const std::string& message) { if (!ok) throw std::runtime_error(message); }

struct Directory {
    fs::path path = fs::temp_directory_path()
        / ("diffzilla-publication-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() { require(fs::create_directory(path), "Fixture collision"); }
    ~Directory() { std::error_code ignored; fs::remove_all(path, ignored); }
};

// Two data allocations in two modules, with symbols and no references, so
// both units export objects.
Project fixture(const PeImage& image)
{
    Project p; p.id = "project"; p.name = "Publication failures";
    p.image = {"image", "synthetic.exe", image.sha256(), image.image_base(), image.image_size()};
    p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}};
    p.modules = {{"alpha", "Alpha", "alpha.obj", "modules/alpha.toml"}, {"beta", "Beta", "beta.obj", "modules/beta.toml"}};
    p.contributions = {{"blob-a", "alpha", "text", Rva{0x1000}, 0x20, SectionKind::ReadOnlyData, 4},
                       {"blob-b", "beta", "text", Rva{0x1020}, 0x10, SectionKind::ReadOnlyData, 4}};
    p.symbols = {{"symbol-a", "_blob_a", {}, "blob-a", Rva{0x1000}, SymbolBinding::External, SymbolKind::Data, 0x20},
                 {"symbol-b", "_blob_b", {}, "blob-b", Rva{0x1020}, SymbolBinding::External, SymbolKind::Data, 0x10}};
    return p;
}

std::map<std::string, std::string> files(const fs::path& root)
{
    std::map<std::string, std::string> result;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file()) continue;
        std::ifstream stream(entry.path(), std::ios::binary);
        result.emplace(entry.path().lexically_relative(root).generic_string(),
                       std::string(std::istreambuf_iterator<char>(stream), {}));
    }
    return result;
}

std::size_t receipts(const fs::path& project)
{
    const auto history = project / ".local" / "diffzilla" / "history";
    if (!fs::exists(history)) return 0;
    return static_cast<std::size_t>(std::distance(fs::directory_iterator(history), fs::directory_iterator{}));
}

// Exercise a legacy-to-schema3/header transition. The backing word is
// explicitly mapped as a fixed integer; this is not automatic pointer inference.
void absolute_records(Project& project, const PeImage& image)
{
    const auto bytes = image.read(Rva{0x1000}, 4);
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(bytes[i]) << (8 * i);
    project.schema_version = 3;
    project.required_features["absolute-references"] = 1;
    project.symbols.push_back({"fixed-constant", "_publication_constant", {}, {}, {},
        SymbolBinding::External, SymbolKind::Data});
    project.symbols.back().absolute_value = value;
    project.references.push_back({"fixed-field", "blob-a", Rva{0x1000}, RelocationKind::Dir32,
        "fixed-constant", 0, {}, ReferenceState::Accepted});
    project.references.back().observed_absolute_value = value;
}

bool same_changes(const ProjectChanges& a, const ProjectChanges& b)
{
    if (a.before_digest() != b.before_digest() || a.after_digest() != b.after_digest()
        || a.description() != b.description() || a.files().size() != b.files().size()
        || !std::ranges::equal(a.entities(), b.entities())) return false;
    for (std::size_t i = 0; i < a.files().size(); ++i) {
        const auto& x = a.files()[i]; const auto& y = b.files()[i];
        if (x.path != y.path || x.before != y.before || x.after != y.after) return false;
    }
    return true;
}

void absolute_prepare_failures(const fs::path& work, const PeImage& image)
{
    const auto base = work / "prepare-base";
    save_project_new(fixture(image), base);
    const auto snapshot = load_project_snapshot(base);
    const auto before = snapshot.project().files;
    auto draft = snapshot.project(); absolute_records(draft, image);
    const auto expected = prepare_project_changes(snapshot, draft, "Add fixed reference");
    begin_allocations();
    const auto measured = prepare_project_changes(snapshot, draft, "Add fixed reference");
    const auto calls = end_allocations().calls;
    require(calls && same_changes(measured, expected), "Absolute prepare baseline differs");
    for (std::uint64_t point = 0; point < calls; ++point) {
        std::optional<ProjectChanges> result;
        fail_allocation_after(point);
        try { result.emplace(prepare_project_changes(snapshot, draft, "Add fixed reference")); }
        catch (const std::exception&) {}
        catch (...) { end_allocation_failure(); throw; }
        const bool injected = end_allocation_failure();
        require(injected || result, "Absolute prepare allocation position was not reached");
        require(!result || same_changes(*result, expected), "Absolute preparation returned partial metadata");
        require(snapshot.project().files == before && draft.schema_version == 3
            && draft.symbols.size() == 3 && draft.references.size() == 1
            && draft.symbols.back().absolute_value == draft.references.back().observed_absolute_value,
            "Absolute preparation changed its inputs");
        const auto retry = prepare_project_changes(snapshot, draft, "Add fixed reference");
        require(same_changes(retry, expected), "Absolute preparation retry differs");
    }
    require(load_project_snapshot(base).project().files == before, "Absolute preparation wrote metadata");
    std::cout << "Absolute preparation: " << calls << " positions" << '\n';
}

void commit_failures(const fs::path& work, const PeImage& image, bool absolute = false)
{
    const auto base = work / "commit-base";
    save_project_new(fixture(image), base);
    const auto prepare = [&](const ProjectSnapshot& snapshot) {
        auto draft = snapshot.project();
        draft.symbols[0].name = "_renamed_a";
        if (absolute) absolute_records(draft, image);
        return prepare_project_changes(snapshot, draft, "Commit failure gate");
    };
    std::string before_digest, after_digest;
    std::uint64_t calls = 0;
    {
        const auto copy = work / "commit-control";
        fs::copy(base, copy, fs::copy_options::recursive);
        const auto snapshot = load_project_snapshot(copy);
        const auto changes = prepare(snapshot);
        before_digest = changes.before_digest(); after_digest = changes.after_digest();
        begin_allocations();
        const auto commit = commit_project_changes(snapshot, changes);
        calls = end_allocations().calls;
        require(commit.snapshot.project().digest == after_digest, "Uninjected commit lost its digest");
    }
    std::uint64_t refusals = 0, successes = 0, recovered_forward = 0;
    for (std::uint64_t point = 0; point < calls; ++point) {
        const auto copy = work / ("commit-" + std::to_string(point));
        fs::copy(base, copy, fs::copy_options::recursive);
        const auto snapshot = load_project_snapshot(copy);
        const auto changes = prepare(snapshot);
        std::optional<ProjectCommit> commit;
        fail_allocation_after(point);
        try { commit.emplace(commit_project_changes(snapshot, changes)); }
        catch (const std::exception&) {}
        catch (...) { end_allocation_failure(); throw; }
        // Disarm before building any message: an unreached position is still armed.
        const bool injected = end_allocation_failure();
        require(injected || commit, "Commit fault position " + std::to_string(point) + " was not reached");
        // Reloading runs recovery; the result is exactly the before or the after state.
        const auto reloaded = load_project_snapshot(copy);
        const auto& digest = reloaded.project().digest;
        if (commit) {
            require(commit->snapshot.project().digest == after_digest && digest == after_digest && receipts(copy) == 1,
                    "Commit success at position " + std::to_string(point) + " differs from the uninjected commit");
            ++successes;
        } else if (digest == after_digest) {
            require(receipts(copy) == 1, "Recovered commit at position " + std::to_string(point) + " lost its receipt");
            ++recovered_forward;
        } else {
            require(digest == before_digest && receipts(copy) == 0,
                    "Refused commit at position " + std::to_string(point) + " changed metadata or history");
            const auto retry = commit_project_changes(reloaded, prepare(reloaded));
            require(retry.snapshot.project().digest == after_digest, "Commit retry after position " + std::to_string(point) + " failed");
            ++refusals;
        }
        std::error_code ignored; fs::remove_all(copy, ignored);
    }
    std::cout << (absolute ? "Absolute commit: " : "Commit: ") << calls << " positions, refusals=" << refusals << " recovered-forward=" << recovered_forward
              << " successes=" << successes << '\n';
}

void export_failures(const fs::path& work, const PeImage& image, bool absolute = false)
{
    auto project = fixture(image);
    if (absolute) absolute_records(project, image);
    save_project_new(project, work / "export-project");
    const auto snapshot = load_project_snapshot(work / "export-project");
    begin_allocations();
    const auto expected = export_project(snapshot, image, work / "export-control");
    const auto calls = end_allocations().calls;
    require(expected.exported == 2, "Fixture units did not export");
    const auto expected_files = files(work / "export-control");
    std::uint64_t refusals = 0, successes = 0;
    for (std::uint64_t point = 0; point < calls; ++point) {
        const auto out = work / ("export-" + std::to_string(point));
        std::optional<ExportSummary> summary;
        fail_allocation_after(point);
        try { summary.emplace(export_project(snapshot, image, out)); }
        catch (const std::exception&) {}
        catch (...) { end_allocation_failure(); throw; }
        const bool injected = end_allocation_failure();
        require(injected || summary, "Export fault position " + std::to_string(point) + " was not reached");
        if (summary) {
            require(summary->export_id == expected.export_id && files(out) == expected_files,
                    "Export success at position " + std::to_string(point) + " differs from the uninjected export");
            ++successes;
        } else {
            require(!fs::exists(out), "Refused export at position " + std::to_string(point) + " published a package");
            ++refusals;
        }
        for (const auto& entry : fs::directory_iterator(work))
            require(entry.path().filename().string().find(".tmp-") == std::string::npos,
                    "Export at position " + std::to_string(point) + " left its staging directory");
        std::error_code ignored; fs::remove_all(out, ignored);
    }
    const auto retry = export_project(snapshot, image, work / "export-retry");
    require(retry.export_id == expected.export_id && files(work / "export-retry") == expected_files, "Export retry differs");
    std::cout << (absolute ? "Absolute export: " : "Export: ") << calls << " positions, refusals=" << refusals << " successes=" << successes << '\n';
}

} // namespace

int main(int argc, char** argv)
{
    try {
        const auto image = parse_pe(testing::lifecycle_switch_bytes());
        Directory directory;
        require(argc == 1, "Unknown publication failure test mode");
        commit_failures(directory.path, image);
        export_failures(directory.path, image);
        const auto absolute = directory.path / "absolute";
        require(fs::create_directory(absolute), "Absolute fixture collision");
        absolute_prepare_failures(absolute, image);
        commit_failures(absolute, image, true);
        export_failures(absolute, image, true);
        std::cout << "Publication allocation failure gates passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
