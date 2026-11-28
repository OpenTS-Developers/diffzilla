#include "diff_image_comparison_cache.hpp"
#include "diff_test_signatures.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#ifdef _DEBUG
#error Run comparison cache allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace
{
void need(bool b, const char* s)
{
    if (!b)
        throw std::runtime_error(s);
}
d::SymbolInput code(unsigned immediate)
{
    d::SymbolInput x;
    x.name = "Entry";
    x.storage = d::Storage::Code;
    x.address = 0x401000;
    x.size = 6;
    x.extent_source = d::ExtentSource::Mapping;
    x.bytes = {std::byte{0xb8}, std::byte(immediate), std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    return x;
}
d::ImageComparisonCacheLimits limits()
{
    d::ImageComparisonCacheLimits l;
    l.bytes = 1024 * 1024;
    l.unit_bytes = 128 * 1024;
    l.entries = 8;
    l.unit_entries = 1;
    l.units = 4;
    return l;
}
void equal(const d::ImageComparisonReuse& actual, const d::ImageComparisonReuse& expected)
{
    const auto& a = actual.value->selected();
    const auto& b = expected.value->selected();
    need(testing::diff_test::signature(a) == testing::diff_test::signature(b) && a.masked == b.masked &&
             a.padding == b.padding,
         "Fault returned a different cached comparison");
}
std::uint64_t position = 0;
void sweep(const char* label, const d::SymbolInput& target, const d::SymbolInput& base,
           const d::CompareOptions& options, bool warm)
{
    const auto cold = code(1);
    const auto old = code(3);
    const auto prepare = [&] {
        auto cache = std::make_unique<d::ImageComparisonCache>(limits());
        (void)cache->compare("cold", "e", cold, cold, options);
        (void)cache->compare("hot", "old", old, cold, options);
        if (warm)
            (void)cache->compare("hot", "new", target, base, options);
        return cache;
    };
    auto cache = prepare();
    begin_allocations();
    const auto baseline = cache->compare("hot", "new", target, base, options);
    const auto count = end_allocations().calls;
    need(count > 0, "No cache allocation positions");
    std::cout << label << ": " << count << " positions\n";
    std::size_t refused = 0, returned = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        position = n;
        auto subject = prepare();
        std::optional<d::ImageComparisonReuse> actual;
        fail_allocation_after(n);
        try {
            actual = subject->compare("hot", "new", target, base, options);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Cache fault position did not execute");
        const auto stats = subject->stats();
        need(stats.bytes <= limits().bytes && stats.entries <= 8 && stats.units <= 4,
             "Cache ledger corrupted after allocation failure");
        need(subject->compare("cold", "e", cold, cold, options).reused, "Insertion failure evicted an unrelated unit");
        if (actual) {
            equal(*actual, baseline);
            ++returned;
        } else
            ++refused;
        const auto recovered = subject->compare("hot", "new", target, base, options);
        equal(recovered, baseline);
        need(subject->compare("hot", "new", target, base, options).reused,
             "Cache did not recover after failed insertion");
    }
    need(refused > 0, "No cache refusals tested");
    std::cout << label << ": refused " << refused << ", explicit returns " << returned << "\n";
}
} // namespace
int main()
{
    try {
        d::CompareOptions options;
        options.row_limit = 0;
        options.mask_settings_resolved = true;
        sweep("code cache insertion", code(1), code(2), options, false);
        sweep("code cache hit", code(1), code(2), options, true);
        d::SymbolInput data;
        data.name = "??_R3Cache@@8";
        data.storage = d::Storage::ReadOnlyData;
        data.size = 32;
        data.extent_source = d::ExtentSource::Inferred;
        data.bytes.resize(32);
        auto changed = data;
        changed.extent_source = d::ExtentSource::CoffDataAllocation;
        changed.debug_type = d::DebugDataType{};
        changed.debug_type->size = 16;
        options.toolchain = "msvc6";
        changed.bytes[1] = std::byte{2};
        options.target_masks = {{1, 1}};
        sweep("data cache insertion", data, changed, options, false);
        sweep("data cache hit", data, changed, options, true);
        std::cout << "diff_image_comparison_cache_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
