#pragma once
#include <cstdint>

namespace diffzilla::benchmark {
struct AllocationCounts {
    std::uint64_t calls = 0, requested_bytes = 0, largest_request = 0;
};
// This thread's successful C++ allocation requests in the executable/static
// libraries; excludes malloc and DLL internals. Bytes measure traffic, not live memory.
void begin_allocations() noexcept;
AllocationCounts end_allocations() noexcept;
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
// Test-only, thread-local, one-shot fault. Disables itself before throwing.
void fail_allocation_after(std::uint64_t successful_requests) noexcept;
bool end_allocation_failure() noexcept;
#endif
}
