// The read counter sees each kind of read of a compiler output, once per read,
// and nothing when no counter is set or when bytes come from memory.
#include "../src/diff_report_project.hpp"
#include "../src/output_reads.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/diff_pdb.hpp"
#include "test_case.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using detail::OutputRead;
using diffzilla::test::need;

struct Seen {
    OutputRead kind;
    std::string file;
    std::string folder;
};
std::mutex observed_lock;
std::vector<Seen> observed;

void observe(OutputRead kind, const fs::path& path)
{
    const std::lock_guard lock(observed_lock);
    observed.push_back({kind, path.filename().string(), path.parent_path().filename().string()});
}
// Runs one step with the counter set and returns what it saw.
template <class F> std::vector<Seen> reads_of(F step)
{
    {
        const std::lock_guard lock(observed_lock);
        observed.clear();
    }
    detail::set_output_read_observer(&observe);
    try {
        step();
    } catch (...) {
        detail::set_output_read_observer(nullptr);
        throw;
    }
    detail::set_output_read_observer(nullptr);
    const std::lock_guard lock(observed_lock);
    return observed;
}
bool one(const std::vector<Seen>& reads, OutputRead kind, std::string_view file)
{
    return reads.size() == 1 && reads[0].kind == kind && reads[0].file == file;
}

void sees_each_kind_of_read()
{
    diffzilla::test::TempDir root("diffzilla-output-reads");
    const auto directory = root.path() / "inputs";
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);

    need(one(reads_of([&] { (void)d::load_coff(fixture.object_path); }), OutputRead::Object, "server.obj"),
         "Loading an object was not counted once");
    need(one(reads_of([&] { (void)d::load_archive(fixture.library_path); }), OutputRead::Library, "types.lib"),
         "Loading a library was not counted once");
    need(one(reads_of([&] { (void)d::load_pdb_types(fixture.pdb_path); }), OutputRead::Pdb, "selected.pdb"),
         "Loading a PDB file was not counted once");

    // A report cache key hashes the unit's object; the unit's object is server.obj in the rebuilt folder.
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    d::ProjectReportOptions options;
    options.rebuilt_root = directory;
    std::optional<std::string> key;
    const auto evidence = reads_of([&] { key = d::project_report_cache_key(model, image, options, "tool"); });
    need(key.has_value(), "The report had no cache key");
    need(one(evidence, OutputRead::CacheEvidence, "server.obj"), "Hashing an object for a cache key was not counted once");
}

// Each read of a rebuilt object in an export, from its folder and from the package's rebuilt folder.
bool rebuilt_reads(const std::vector<Seen>& reads, std::initializer_list<std::string_view> folders)
{
    if (reads.size() != folders.size())
        return false;
    std::size_t n = 0;
    for (const auto folder : folders) {
        const auto& read = reads[n++];
        if (read.kind != OutputRead::Object || read.file != "server.obj" || read.folder != folder)
            return false;
    }
    return true;
}

void sees_export_and_package_reads_of_rebuilt_objects()
{
    diffzilla::test::TempDir root("diffzilla-output-reads");
    const auto directory = root.path() / "inputs";
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto snapshot = load_project_snapshot(fixture.root);

    // The capture, the reread that checks the copy, and the reread that hashes the package.
    const auto project = root.path() / "project-package";
    need(rebuilt_reads(reads_of([&] { (void)export_project(snapshot, image, project, directory); }),
                       {"inputs", "rebuilt", "rebuilt"}),
         "A project export did not count each read of the rebuilt object");
    const auto module = root.path() / "module-package";
    need(rebuilt_reads(reads_of([&] { (void)export_module(snapshot, image, "unit", module, fixture.object_path); }),
                       {"inputs", "rebuilt", "rebuilt"}),
         "A module export did not count each read of the rebuilt object");
    // A package without rebuilt objects reads no compiler output.
    need(reads_of([&] { (void)export_project(snapshot, image, root.path() / "plain-package"); }).empty(),
         "An export without rebuilt objects counted a read");

    // Loading a package reads its rebuilt object once; the objects it generated are not compiler outputs.
    need(rebuilt_reads(reads_of([&] { (void)d::load_package(project); }), {"rebuilt"}),
         "Loading a package did not count its rebuilt object once");
    need(reads_of([&] { (void)d::load_package(root.path() / "plain-package"); }).empty(),
         "Loading a package without rebuilt objects counted a read");
}

void counts_nothing_from_memory_or_when_unset()
{
    diffzilla::test::TempDir root("diffzilla-output-reads");
    const auto directory = root.path() / "inputs";
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto bytes = read_binary(fixture.object_path);
    need(reads_of([&] { (void)d::parse_coff(bytes); }).empty(), "Bytes already in memory were counted as a read");
    {
        const std::lock_guard lock(observed_lock);
        observed.clear();
    }
    (void)d::load_coff(fixture.object_path);
    (void)d::load_archive(fixture.library_path);
    (void)d::load_pdb_types(fixture.pdb_path);
    const std::lock_guard lock(observed_lock);
    need(observed.empty(), "A read was counted with no counter set");
}
} // namespace

int main(int argc, char** argv)
{
    return diffzilla::test::run(argc, argv, {
        {"sees_each_kind_of_read", sees_each_kind_of_read},
        {"sees_export_and_package_reads_of_rebuilt_objects", sees_export_and_package_reads_of_rebuilt_objects},
        {"counts_nothing_from_memory_or_when_unset", counts_nothing_from_memory_or_when_unset},
    });
}
