#include "diffzilla/resource_output.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#ifdef _DEBUG
#error Run resource output allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw std::runtime_error(reason);
}
std::uint64_t sweep(const std::vector<ResourceOutputRecord>& records)
{
    begin_allocations();
    const auto baseline = emit_resource_file(records);
    const auto allocation = end_allocations();
    need(allocation.calls < 1000, "Unexpected RES output allocation scale");
    std::uint64_t refused = 0;
    for (std::uint64_t position = 0; position <= allocation.calls; ++position) {
        std::vector<std::byte> actual;
        bool failed = false;
        fail_allocation_after(position);
        try {
            actual = emit_resource_file(records);
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const bool injected = end_allocation_failure();
        need(injected == failed, "RES allocation failure was swallowed or unexpectedly occurred");
        if (failed)
            ++refused;
        else
            need(actual == baseline, "Faulted RES output returned partial bytes");
        need(emit_resource_file(records) == baseline, "Faulted RES output changed caller records");
    }
    need(refused == allocation.calls, "Allocation sweep missed a RES output position");
    return refused;
}
void traffic()
{
    ResourceOutputRecord record;
    record.type.id = 10;
    record.name.id = 1;
    record.payload.resize(2 * 1024 * 1024, std::byte{0x41});
    const std::vector<ResourceOutputRecord> records{record};
    begin_allocations();
    const auto output = emit_resource_file(records);
    const auto traffic = end_allocations();
    need(output.size() > record.payload.size() && traffic.requested_bytes <= 2 * record.payload.size() + 128 * 1024,
         "RES output copied a third payload or exceeded its admitted scale");
    ResourceOutputLimits limits;
    limits.working_bytes = record.payload.size() + 4096 + sizeof(ResourceOutputRecord) + 256;
    bool refused = false;
    begin_allocations();
    try {
        (void)emit_resource_file(records, limits);
    } catch (const ExportLimitError&) {
        refused = true;
    }
    const auto refusal = end_allocations();
    need(refused && refusal.requested_bytes < 128 * 1024, "Peak admission copied a payload before refusing");
    std::cout << "2 MiB RES output allocation traffic=" << traffic.requested_bytes
              << "; admission-refusal traffic=" << refusal.requested_bytes << '\n';
}
} // namespace
int main()
{
    try {
        ResourceOutputRecord record;
        record.type = {true, 0, u"long-resource-type-identifier"};
        record.name = {true, 0, u"long-resource-name-identifier"};
        record.payload.assign(257, std::byte{0xa5});
        record.header_extension.assign(16, std::byte{0x5a});
        const auto positions = sweep({}) + sweep({record}) + sweep({record, record});
        record.payload.resize(2 * 1024 * 1024);
        const auto large = sweep({record});
        traffic();
        std::cout << "Resource output allocation faults=" << positions + large << "; passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
