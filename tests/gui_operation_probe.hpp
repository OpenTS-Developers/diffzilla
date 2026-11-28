#pragma once
#include <cstdint>
namespace diffzilla::testing {
struct GuiOperationCounts {
    std::uint64_t modules = 0, symbols = 0, clear_rva = 0, clear_size = 0;
};
GuiOperationCounts gui_operation_counts() noexcept;
}
