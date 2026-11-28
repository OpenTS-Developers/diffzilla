#include "diff_image_mode.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "diff_fixture.hpp"
#include "revision_editor.hpp"
#include "project_read_access.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run image dependency allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
void need(bool b, const char* message)
{
    if (!b)
        throw std::runtime_error(message);
}
std::uint64_t position = 0;
template <class Work, class Check, class Stable> void sweep(const char* name, Work work, Check check, Stable stable)
{
    begin_allocations();
    auto baseline = work();
    const auto count = end_allocations().calls;
    check(baseline);
    need(count > 0, "No dependency allocation positions");
    std::cout << name << ": " << count << " positions\n";
    for (std::uint64_t n = 0; n < count; ++n) {
        position = n;
        std::optional<decltype(baseline)> value;
        fail_allocation_after(n);
        try {
            value = work();
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Dependency allocation position did not execute");
        if (value)
            check(*value);
        stable();
        check(work());
    }
}
SymbolOperation rename(std::string id, std::string name)
{
    SymbolPatch patch;
    patch.name = std::move(name);
    return {std::move(id), EditMode::Update, std::move(patch)};
}
void run(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    auto project = fixture.project;
    project.symbols.push_back({"unused", "Unused"});
    const auto mapping = root / "with-unused";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto model = editor.draft();
    const auto image = load_pe(fixture.image_path);
    const auto object = d::load_coff(fixture.object_path);
    const auto object_hash = object.sha256();
    const auto digest = model.digest();
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    options.input_unit = "unit";
    options.detail_bytes = 4 * 1024 * 1024;
    const auto report = d::image_mode_report(model, image, options);
    need(report.details.size() == 1, "Dependency fault fixture has no captured source");
    need(editor.apply(std::vector<Operation>{rename("unused", "ChangedUnused")}, "Quiet edit").changed,
         "Quiet edit failed");
    const auto quiet = editor.draft();
    const auto quiet_change = d::image_revision_changes(model, quiet);
    need(!quiet_change.full() && quiet_change.symbol_changes() == 1, "Quiet fixture did not capture a typed change");
    need(editor.undo(), "Quiet edit Undo failed");
    need(editor.apply(std::vector<Operation>{rename("external", "_ChangedExternal")}, "Affected edit").changed,
         "Affected edit failed");
    const auto affected = editor.draft();
    const auto affected_change = d::image_revision_changes(model, affected);
    need(editor.undo(), "Affected edit Undo failed");
    need(editor
             .apply(std::vector<Operation>{rename("unused", "Again"), rename("entry", "ChangedEntry")},
                    "Over-limit edits")
             .changed,
         "Limit edits failed");
    const auto many = editor.draft();
    const auto materializations = model.work_stats().legacy_materializations;
    const auto stable = [&] {
        need(model.work_stats().legacy_materializations == materializations &&
                 d::load_coff(fixture.object_path).sha256() == object_hash &&
                 load_project_snapshot(mapping).project().digest == digest,
             "Dependency failure mutated/materialized its source");
    };
    const auto capture = [&] {
        return d::ImageDependencyBuilder::capture(model, image, object, report.details, 1, 1, 0, "unit",
                                                  8 * 1024 * 1024);
    };
    const auto check = [&](const d::ImageInputDependencies& value) {
        need(value.known() && value.retained_bytes() <= 8 * 1024 * 1024 &&
                 detail::ProjectReadAccess::same_source(value.source(), model),
             "Fault returned an incomplete or unbound proof as known");
        need(value.advance(quiet_change).has_value() && !value.advance(affected_change),
             "Fault changed dependency validity");
    };
    sweep("input dependency capture", capture, check, stable);
    const auto input = capture();
    sweep(
        "typed revision delta", [&] { return d::image_revision_changes(model, quiet); },
        [&](const d::ImageRevisionChanges& value) {
            need(!value.full() && value.symbol_changes() == 1 && input.advance(value),
                 "Fault returned a changed typed delta");
        },
        stable);
    sweep(
        "over-limit revision delta", [&] { return d::image_revision_changes(model, many, 1); },
        [&](const d::ImageRevisionChanges& value) {
            need(value.full() && !input.advance(value), "Over-limit delta produced a partial reusable proof");
        },
        stable);
    begin_allocations();
    const auto advanced = input.advance(quiet_change);
    const auto count = end_allocations().calls;
    need(advanced && count == 0, "Dependency advancement unexpectedly allocated");
    stable();
    std::cout << "dependency advancement: allocation-free\n";
}
} // namespace
int main()
{
    const auto root =
        fs::temp_directory_path() / ("diffzilla-image-dependency-faults-" +
                                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{root};
    try {
        fs::create_directories(root);
        run(root);
        std::cout << "diff_image_dependencies_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
