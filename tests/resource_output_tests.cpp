#include "diffzilla/resource_output.hpp"
#include "resource_file_fixture.hpp"
#include <algorithm>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F&& action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        action();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid RES output request was accepted");
}
std::vector<ResourceOutputRecord> fixture()
{
    const auto file = parse_resource_file(testing::resource_file_fixture());
    std::vector<ResourceOutputRecord> records;
    for (std::size_t n = 0; n < file.records().size(); ++n) {
        const auto& r = file.records()[n];
        records.push_back({r.type,
                           r.name,
                           r.data_version,
                           r.version,
                           r.characteristics,
                           r.memory_flags,
                           r.language,
                           std::vector<std::byte>(file.payload(n).begin(), file.payload(n).end()),
                           {}});
    }
    return records;
}
void basic()
{
    auto records = fixture();
    const auto output = emit_resource_file(records);
    need(output == testing::resource_file_fixture(), "Known field encoding/order changed");
    need(emit_resource_file({}) == testing::resource_file_marker(), "Empty output lost its Win32 marker");
    need(emit_resource_file(records) == output, "RES output is nondeterministic");
    std::reverse(records.begin(), records.end());
    const auto reversed = parse_resource_file(emit_resource_file(records));
    need(reversed.records().size() == records.size(), "Writer lost reordered records");
    need(reversed.records()[0].name == records[0].name && reversed.records()[2].name == records[2].name,
         "Writer sorted physical records");
    records.push_back(records.front());
    const auto duplicated = parse_resource_file(emit_resource_file(records));
    need(duplicated.records().size() == 4 && duplicated.statistics().duplicate_keys == 1 &&
             duplicated.statistics().duplicate_records == 2,
         "Writer chose a duplicate winner");

    ResourceOutputRecord unusual;
    unusual.type = {true, 0, u""};
    unusual.name = {true, 0, std::u16string{u'A', char16_t{0xd800}, char16_t{0xffff}, char16_t{0xdc00}}};
    unusual.data_version = 0xffffffff;
    unusual.version = 0x87654321;
    unusual.characteristics = 0xfedcba98;
    unusual.memory_flags = 0xffff;
    unusual.language = 0xffff;
    unusual.payload = {std::byte{1}, std::byte{}, std::byte{255}};
    unusual.header_extension = {std::byte{3}, std::byte{2}, std::byte{1}, std::byte{0}};
    const ResourceOutputRecord variants[]{unusual, {}};
    const auto bytes = emit_resource_file(variants);
    const auto parsed = parse_resource_file(bytes);
    need(parsed.records().size() == 2, "Writer lost an unusual/empty record");
    const auto& first = parsed.records()[0];
    need(first.type == unusual.type && first.name == unusual.name && first.data_version == unusual.data_version &&
             first.version == unusual.version && first.characteristics == unusual.characteristics &&
             first.memory_flags == unusual.memory_flags && first.language == unusual.language &&
             std::ranges::equal(parsed.payload(0), unusual.payload) &&
             std::ranges::equal(parsed.header_extension(0), unusual.header_extension) && first.name_padding_zero &&
             first.data_padding_zero && parsed.records().size() == 2 && parsed.records()[1].size == 0,
         "Unusual/empty records lost bytes or metadata");
    need((bytes.size() & 3) == 0 && parsed.records()[1].type.id == 0 && !parsed.records()[1].type.named,
         "Logical empty zero-key record was dropped");
}
void bounds()
{
    auto records = fixture();
    const auto bytes = emit_resource_file(records);
    ResourceOutputLimits marker_limits{32, 4128, 0, 0, 1};
    need(emit_resource_file({}, marker_limits) == testing::resource_file_marker(), "Exact marker-only limits refused");
    ResourceOutputLimits limits;
    limits.output_bytes = bytes.size();
    need(emit_resource_file(records, limits) == bytes, "Exact output-byte boundary refused");
    --limits.output_bytes;
    refuses([&] { (void)emit_resource_file(records, limits); });
    limits = {};
    limits.working_bytes = 4096;
    refuses([&] { (void)emit_resource_file({}, limits); });
    refuses([&] { (void)emit_resource_file(records, limits); });
    limits = {};
    limits.records = records.size() - 1;
    refuses([&] { (void)emit_resource_file(records, limits); });
    limits = {};
    limits.name_units = 4;
    refuses([&] { (void)emit_resource_file(records, limits); });
    limits = {};
    limits.work = 1;
    refuses([&] { (void)emit_resource_file(records, limits); });
    for (const auto bad : {ResourceOutputLimits{31}, ResourceOutputLimits{256ull * 1024 * 1024 + 1},
                           ResourceOutputLimits{128 * 1024 * 1024, 4095}})
        refuses([&] { validate_resource_output_limits(bad); });

    auto invalid = records.front();
    invalid.type.id = 65536;
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
    invalid = records.front();
    invalid.type.text = u"discarded";
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
    invalid = records.back();
    invalid.name.id = 1;
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
    invalid = records.back();
    invalid.name.text = std::u16string{u'A', 0, u'B'};
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
    invalid.name.text = std::u16string{char16_t{0xffff}, u'A'};
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
    invalid = records.front();
    invalid.header_extension = {std::byte{1}};
    refuses([&] { (void)emit_resource_file({&invalid, 1}); });
}
void ownership()
{
    auto records = fixture();
    const auto expected = emit_resource_file(records);
    ResourceOutputLimits limits;
    NativeTaskControl control;
    bool sealed = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "resource-output-owned") {
            sealed = true;
            records.clear();
            limits.output_bytes = 32;
            control = {};
        }
    };
    control.publishing = [] { throw std::runtime_error("Pure emitter called publication"); };
    need(emit_resource_file(records, limits, &control) == expected && sealed,
         "Callback replacement changed sealed output");

    records = fixture();
    std::stop_source stopped;
    stopped.request_stop();
    control = {stopped.get_token()};
    bool cancelled = false;
    try {
        (void)emit_resource_file(records, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancellation ignored");
    for (const auto phase : {"resource-output-owned", "resource-output-record", "resource-output-complete"}) {
        std::stop_source source;
        control = {source.get_token()};
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == phase) {
                control = {};
                source.request_stop();
            }
        };
        cancelled = false;
        try {
            (void)emit_resource_file(records, {}, &control);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        need(cancelled, "Observer replacement discarded the captured stop token");
    }
    control = {};
    control.progress = [](const NativeTaskProgress&) { throw std::logic_error("observer"); };
    bool propagated = false;
    try {
        (void)emit_resource_file(records, {}, &control);
    } catch (const std::logic_error&) {
        propagated = true;
    }
    need(propagated && emit_resource_file(records) == expected, "Observer error changed input or became success");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"basic", basic},
        {"bounds", bounds},
        {"ownership", ownership},
    });
}
