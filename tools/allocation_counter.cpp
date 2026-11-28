#include "allocation_counter.hpp"
#include <cstdlib>
#include <new>
#ifdef _WIN32
#include <malloc.h>
#endif

namespace {
thread_local bool counting = false;
thread_local diffzilla::benchmark::AllocationCounts counts;
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
constexpr auto no_failure = ~std::uint64_t{0};
thread_local std::uint64_t failure_countdown = no_failure;
thread_local bool failure_triggered = false;
#endif
void* allocate(std::size_t bytes, std::size_t alignment = 0)
{
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
    if (failure_countdown != no_failure) {
        if (failure_countdown == 0) {
            failure_countdown = no_failure;
            failure_triggered = true;
            throw std::bad_alloc();
        }
        --failure_countdown;
    }
#endif
    const auto requested = bytes;
    if (bytes == 0) bytes = 1;
    for (;;) {
        void* result = nullptr;
        if (alignment == 0) result = std::malloc(bytes);
        else {
#ifdef _WIN32
            result = _aligned_malloc(bytes, alignment);
#else
            if (bytes <= static_cast<std::size_t>(-1) - (alignment - 1))
                result = std::aligned_alloc(alignment, (bytes + alignment - 1) / alignment * alignment);
#endif
        }
        if (result) {
            if (counting) {
                ++counts.calls;
                counts.requested_bytes += requested;
                if (requested > counts.largest_request)
                    counts.largest_request = requested;
            }
            return result;
        }
        if (const auto handler = std::get_new_handler()) handler();
        else throw std::bad_alloc();
    }
}
void free_aligned(void* pointer) noexcept
{
#ifdef _WIN32
    _aligned_free(pointer);
#else
    std::free(pointer);
#endif
}
}
namespace diffzilla::benchmark {
void begin_allocations() noexcept { counts = {}; counting = true; }
AllocationCounts end_allocations() noexcept { counting = false; return counts; }
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
void fail_allocation_after(std::uint64_t successful_requests) noexcept
{
    failure_countdown = successful_requests;
    failure_triggered = false;
}
bool end_allocation_failure() noexcept
{
    failure_countdown = no_failure;
    const auto triggered = failure_triggered;
    failure_triggered = false;
    return triggered;
}
#endif
}
void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void operator delete(void* pointer) noexcept { std::free(pointer); }
void operator delete[](void* pointer) noexcept { std::free(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
void operator delete[](void* pointer, std::size_t) noexcept { std::free(pointer); }
void* operator new(std::size_t size, std::align_val_t alignment) { return allocate(size, static_cast<std::size_t>(alignment)); }
void* operator new[](std::size_t size, std::align_val_t alignment) { return allocate(size, static_cast<std::size_t>(alignment)); }
void operator delete(void* pointer, std::align_val_t) noexcept { free_aligned(pointer); }
void operator delete[](void* pointer, std::align_val_t) noexcept { free_aligned(pointer); }
void operator delete(void* pointer, std::size_t, std::align_val_t) noexcept { free_aligned(pointer); }
void operator delete[](void* pointer, std::size_t, std::align_val_t) noexcept { free_aligned(pointer); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { try { return ::operator new(size); } catch (...) { return nullptr; } }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept { try { return ::operator new[](size); } catch (...) { return nullptr; } }
void operator delete(void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }
void operator delete[](void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }
void* operator new(std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept
{ try { return ::operator new(size, alignment); } catch (...) { return nullptr; } }
void* operator new[](std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept
{ try { return ::operator new[](size, alignment); } catch (...) { return nullptr; } }
void operator delete(void* pointer, std::align_val_t, const std::nothrow_t&) noexcept { free_aligned(pointer); }
void operator delete[](void* pointer, std::align_val_t, const std::nothrow_t&) noexcept { free_aligned(pointer); }
