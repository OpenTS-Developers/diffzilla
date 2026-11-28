#include "diffzilla/service.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/query.hpp"

#include <chrono>
#include <iostream>

// Times service draft edits and the first read after each: open, begin a draft,
// apply a typed symbol rename, then read the draft's Listing and queries, and
// Undo/Redo with the same reads. The project is only read; drafts are discarded.
namespace {
using namespace diffzilla;
using Clock = std::chrono::steady_clock;

template<class F> auto measure(std::string_view name, F operation)
{
    const auto start = Clock::now();
    auto result = operation();
    std::cout << "{\"operation\":\"" << name << "\",\"ms\":"
              << std::chrono::duration<double, std::milli>(Clock::now() - start).count() << "}\n" << std::flush;
    return result;
}

int run(const std::filesystem::path& project, const std::filesystem::path& image, unsigned iterations)
{
    const auto root = std::filesystem::absolute(project).parent_path();
    MappingService service({{root}, {std::filesystem::absolute(image).parent_path()}, {root}});
    const auto opened = measure("open_project", [&] { return service.open_project(project, image); });
    auto draft = measure("begin_draft", [&] { return service.begin_draft(opened.snapshot.handle); });
    const auto symbol = [&] {
        auto read = service.read(draft.handle, draft.generation);
        return read.project().symbols.at(1).id;
    }();
    const auto read = [&](std::string_view name) {
        measure(name, [&] {
            auto view = service.read(draft.handle, draft.generation);
            const auto rows = view.listing().page(Rva{0x1000}, 16).rows.size();
            const auto symbols = view.queries().symbols({}).total;
            return rows + symbols;
        });
    };
    read("first_read");
    for (unsigned i = 0; i < iterations; ++i) {
        SymbolPatch patch; patch.name = "Service benchmark " + std::to_string(i);
        const std::vector<Operation> operations{SymbolOperation{symbol, EditMode::Update, patch}};
        draft = measure("apply_rename", [&] { return service.apply(draft.handle, draft.generation, operations, "Rename").draft; });
        read("read_after_apply");
        draft = measure("undo", [&] { return service.undo(draft.handle, draft.generation); });
        read("read_after_undo");
        draft = measure("redo", [&] { return service.redo(draft.handle, draft.generation); });
        read("read_after_redo");
    }
    service.discard(draft.handle, draft.generation);
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc != 3 && argc != 4) throw ValidationError("Usage: diffzilla_service_benchmark PROJECT IMAGE [ITERATIONS]");
        return run(argv[1], argv[2], argc == 4 ? static_cast<unsigned>(std::stoul(argv[3])) : 3);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
