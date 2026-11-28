#include "diff_unit_type_snapshot.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_report_project.hpp"
#include "diff_report_package.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        f();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Expected captured type refusal");
}
void cases(const fs::path& root)
{
    testing::PdbDiffFixture fixture(root);
    const auto raw = d::load_coff(fixture.comdat_path);
    const auto original_object = read_binary(fixture.comdat_path);
    const auto bytes = read_binary(fixture.pdb_path);
    const auto report_selections = d::capture_unit_type_servers({{"unit", fixture.pdb_path}});
    const auto report_source = d::capture_unit_type_snapshot(report_selections);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    const auto package = d::load_package(fixture.package_path);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.comdat_path;
    options.type_servers = report_selections;
    const auto baseline = d::project_report(model, image, options).json;
    const auto package_baseline = d::package_report(package, options, &image).json;
    const auto invalid = root / "invalid.pdb";
    testing::PdbDiffFixture::write(invalid, std::span<const std::byte>(bytes).first(20));
    auto selections = d::capture_unit_type_servers(
        {{"unit", fixture.pdb_path}, {"shared", fixture.pdb_path}, {"wrong", fixture.wrong_path}, {"bad", invalid}});
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "unit-type-inputs-sealed")
            selections = {};
    };
    const auto source = d::capture_unit_type_snapshot(selections, 512 * 1024 * 1024, &control);
    need(selections.empty() && source.selections().files().size() == 4, "Capture borrowed public selections");
    d::UnitTypeServerCapture capture;
    const auto typed = source.apply(raw, "unit", 0, capture);
    need(typed.debug_types().source == d::DebugTypeSource::ResolvedTypeServer && capture.pdb_sha256 == sha256(bytes),
         "Captured PDB did not enrich object");
    need(raw.comparison_identity() != typed.comparison_identity(), "Type evidence identity omitted");
    need(fs::remove(fixture.pdb_path) && fs::remove(fixture.wrong_path) && fs::remove(invalid),
         "Cannot remove synthetic PDB sources");
    need(source.apply(raw, "shared", 0, capture).comparison_identity() == typed.comparison_identity(),
         "Captured type application reopened output");
    options.type_snapshot = report_source;
    need(d::project_report(model, image, options).json == baseline,
         "Captured project report reread PDBs or changed evidence");
    need(d::package_report(package, options, &image).json == package_baseline,
         "Captured package report reread PDBs or changed evidence");
    options.type_servers = d::UnitTypeServers{};
    refuses([&] { (void)d::project_report(model, image, options); });
    refuses([&] { (void)d::package_report(package, options, &image); });
    refuses([&] { (void)source.apply(raw, "wrong", 0, capture); });
    refuses([&] { (void)source.apply(raw, "bad", 0, capture); });
    need(source.apply(raw, "unselected", 0, capture).comparison_identity() == raw.comparison_identity() &&
             capture.pdb_sha256.empty(),
         "Unselected unit inherited a server");
    auto public_source = source;
    auto public_object = raw;
    const auto empty = d::capture_unit_type_snapshot(d::UnitTypeServers{});
    control = {};
    control.progress = [&](const NativeTaskProgress&) {
        public_source = empty;
        public_object = typed;
    };
    const auto replaced = public_source.apply(public_object, "unit", 0, capture, &control);
    need(public_source.selections().empty(), "Application did not expose its owned-input callback boundary");
    need(replaced.comparison_identity() == typed.comparison_identity(),
         "Callback replaced private retained type source");
    refuses([&] { (void)d::capture_unit_type_snapshot(source.selections(), 1); });
    refuses([&] { (void)source.apply(raw, "unit", 512 * 1024 * 1024, capture); });
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)d::capture_unit_type_snapshot(source.selections(), 512 * 1024 * 1024, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Capture ignored cancellation");
    cancelled = false;
    try {
        (void)source.apply(raw, "unit", 0, capture, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Captured application ignored cancellation");
    testing::PdbDiffFixture::write(fixture.pdb_path, bytes);
    need(read_binary(fixture.comdat_path) == original_object, "Captured type application modified object");
}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc != 1) {
                need(argc == 5 && std::string_view(argv[1]) == "--object" && std::string_view(argv[3]) == "--pdb",
                     "Use --object CAPTURED_OBJ --pdb EXPLICIT_PDB, or no arguments for synthetic cases");
                const auto path = [](const char* value) {
                    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value)));
                };
                const auto object_path = path(argv[2]), pdb_path = path(argv[4]);
                const auto object_bytes = read_binary(object_path), pdb_bytes = read_binary(pdb_path);
                const auto raw = d::parse_coff(object_bytes);
                const auto source = d::capture_unit_type_snapshot(d::capture_unit_type_servers({{"legacy", pdb_path}}));
                d::UnitTypeServerCapture capture;
                const auto typed = source.apply(raw, "legacy", 0, capture);
                need(typed.debug_types().source == d::DebugTypeSource::ResolvedTypeServer &&
                         capture.pdb_sha256 == sha256(pdb_bytes),
                     "Legacy object did not retain the explicitly selected PDB evidence");
                need(read_binary(object_path) == object_bytes && read_binary(pdb_path) == pdb_bytes,
                     "Legacy type capture modified an input");
                std::cout << "captured object " << raw.sha256() << "; PDB " << capture.pdb_sha256
                          << "; resolved type evidence " << typed.comparison_identity() << '\n';
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root; cases(root.path()); }},
    });
}
