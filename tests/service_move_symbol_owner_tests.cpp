#include "create_module_move_fixture.hpp"
#include "diffzilla/service.hpp"
#include "test_case.hpp"
using namespace diffzilla;
using diffzilla::test::need;
namespace
{
using owner_move_testing::Fixture;
std::atomic_size_t move_reads{0};
TEST_CASE(service_move_and_undo_reads_no_outputs)
{
    Fixture f(true, false);
    ServiceRoots roots{{f.base}, {f.base}, {f.base}, {f.objects}};
    ServiceLimits limits;
    limits.operations_per_group = 1;
    MappingService service(roots, limits);
    const auto opened = service.open_project(f.root, f.base / "original.exe");
    const auto draft = service.begin_draft(opened.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, f.objects);
    move_reads = 0;
    detail::set_output_read_observer([](auto, const auto &) { ++move_reads; });
    CreateModulesApplyResult applied;
    try
    {
        applied = service.move_symbol_owner(draft.handle, draft.generation, preview.digest, "object:yours.obj",
                                            "chosen", "Move symbol owner");
    }
    catch (...)
    {
        detail::set_output_read_observer(nullptr);
        throw;
    }
    detail::set_output_read_observer(nullptr);
    need(applied.operation.changed && move_reads == 0 && applied.draft.undo.size() == 1,
         "Service move must adopt once without compiler reads");
    const auto owner = [&](const auto &p, std::string_view id) {
        const auto symbol = std::ranges::find(p.symbols, id, &ProjectSymbol::id);
        return std::ranges::find(p.contributions, symbol->contribution_id, &Contribution::id)->module_id;
    };
    {
        const auto read = service.read(applied.draft.handle, applied.draft.generation);
        need(owner(read.project(), "chosen") == "new" && owner(read.project(), "duplicate") == "other-module",
             "Service moved the wrong original identity");
    }
    const auto undone = service.undo(applied.draft.handle, applied.draft.generation);
    need(undone.undo.empty() && owner(service.read(undone.handle, undone.generation).project(), "chosen") == "old",
         "Service undo lost the original owner");
}

} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
