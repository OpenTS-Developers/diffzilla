#include "allocation_counter.hpp"
#include "create_module.hpp"
#include "create_module_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"

#include <iostream>

namespace {
void sweep(bool code)
{
    using namespace diffzilla;
    using namespace diffzilla::benchmark;
    using namespace create_module_testing;
    using diffzilla::test::need;
    diffzilla::test::TempDir directory{"create-module-publication"};
    Original original(directory.path());
    const auto root = original.save("base");
    const auto object = root / (code ? "code.obj" : "data.obj");
    const auto bytes = code ? your_object(false) : coff({{".data", body({0x77, 0, 0, 0}), data_flags, {}}},
                                                       {{"_after", 0, 1, external}});
    testing::PdbDiffFixture::write(object, bytes);
    const auto saved = load_project_snapshot(root / "project");
    const auto image = parse_pe(original.bytes);
    ProjectEditor baseline(saved);
    const auto model = ProjectReadView::retain(baseline.retain_revision());
    diff::ImageModeOptions options;
    options.rebuilt_object = object;
    const auto report = diff::collect_create_module(model, image, options);
    const auto plan = diff::plan_create_module(model, image, report.inputs);
    begin_allocations();
    const auto changed = diff::apply_create_module(baseline, image, plan);
    const auto calls = end_allocations().calls;
    need(changed && calls && baseline.undo_labels().size() == 1, "The control did not create one module");
    if (code) need(!baseline.draft().references.empty() && std::ranges::any_of(baseline.draft().contributions,
        [](const auto& owner) { return owner.kind == SectionKind::Code; }), "The code fixture did not apply code and relocations");
    const auto expected = prepare_project_changes(saved, baseline.draft(), "Create module").after_digest();
    for (std::uint64_t position = 0; position < calls; ++position) {
        ProjectEditor editor(saved);
        fail_allocation_after(position);
        bool applied = false;
        try { applied = diff::apply_create_module(editor, image, plan); }
        catch (const std::exception&) {}
        catch (...) { end_allocation_failure(); throw; }
        const auto injected = end_allocation_failure();
        need(injected || applied, "An allocation position was skipped");
        const auto digest = prepare_project_changes(saved, editor.draft(), "Create module").after_digest();
        need(digest == (applied ? expected : saved.project().digest) && editor.can_undo() == applied && !editor.can_redo(),
             "A Create module allocation failure partly published the mapping or undo history");
        if (!applied)
            need(diff::apply_create_module(editor, image, plan) && editor.undo_labels().size() == 1,
                 "A refused Create module could not be retried");
    }
    need(load_project_snapshot(root / "project").project().digest == saved.project().digest,
         "Create module saved the mapping without a save request");
    std::cout << (code ? "Code" : "Data") << " Create module publication: " << calls << " allocation positions\n";
}
}

int main()
{
    try {
        sweep(false);
        sweep(true);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
