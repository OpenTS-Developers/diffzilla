#include "gui_operation_probe.hpp"
#include "diffzilla/operations.hpp"
#include <atomic>
#include <span>
namespace {
std::atomic<std::uint64_t> modules{}, symbols{}, clear_rva{}, clear_size{};
}
namespace diffzilla {
namespace detail {
// The test build compiles the complete revision editor with only this observer
// added. Every observed batch still executes the real implementation.
void diffzilla_test_observe_typed_operations(std::span<const Operation> operations) noexcept
{
    for (const auto& operation : operations) {
        if (const auto* module = std::get_if<ModuleOperation>(&operation.data()); module && module->mode == EditMode::Update)
            modules.fetch_add(1, std::memory_order_relaxed);
        if (const auto* symbol = std::get_if<SymbolOperation>(&operation.data()); symbol && symbol->mode == EditMode::Update) {
            symbols.fetch_add(1, std::memory_order_relaxed);
            if (std::holds_alternative<ClearField>(symbol->patch.rva)) clear_rva.fetch_add(1, std::memory_order_relaxed);
            if (std::holds_alternative<ClearField>(symbol->patch.size)) clear_size.fetch_add(1, std::memory_order_relaxed);
        }
    }
}
}
namespace testing {
GuiOperationCounts gui_operation_counts() noexcept {
    return {modules.load(std::memory_order_relaxed), symbols.load(std::memory_order_relaxed),
            clear_rva.load(std::memory_order_relaxed), clear_size.load(std::memory_order_relaxed)};
}
}
}
