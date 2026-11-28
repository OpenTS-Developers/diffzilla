#include "resource_file_fixture.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include <array>
#include <iostream>
#include <random>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool caught = false;
    try {
        work();
    } catch (const ValidationError&) {
        caught = true;
    }
    need(caught, "Expected malformed/limited RES refusal");
}
const ResourceFileRecord& item(const ResourceFile& file, std::size_t index)
{
    need(index < file.records().size(), "Missing expected RES record");
    return file.records()[index];
}
void cases()
{
    auto bytes = testing::resource_file_fixture();
    const auto pristine = bytes;
    auto file = parse_resource_file(bytes);
    need(file.records().size() == 3 && file.statistics().payload_bytes == 12 && file.statistics().header_bytes == 136,
         "RES geometry/statistics mismatch");
    need(item(file, 0).name.id == 302 && item(file, 1).name.id == 101 && item(file, 2).name.named &&
             item(file, 2).name.text == u"ALPHA",
         "RES record order or raw name changed");
    need(item(file, 0).offset == 32 && item(file, 0).payload_offset == 64 && item(file, 2).header_size == 40,
         "HeaderSize did not include all header bytes");
    need(item(file, 0).memory_flags == 0x30 && item(file, 0).data_version == 0x12345678 &&
             item(file, 0).version == 0xabcdef01 && item(file, 0).characteristics == 0x10203040,
         "RES fixed fields were guessed or lost");
    need(diffzilla::diff::escaped_resource_path(item(file, 2).key) == "#10/name:\"ALPHA\"/#1033" &&
             item(file, 0).payload_sha256 == sha256(file.payload(0)),
         "RES key/hash mismatch");
    bytes.clear();
    need(file.sha256() == sha256(pristine) && file.raw_bytes().size() == pristine.size(), "RES owns caller storage");
    const auto copy = std::move(file);
    need(file.records().size() == 3 && copy.sha256() == file.sha256(), "Rvalue handle invalidated source");
    refuses([&] { (void)file.payload(3); });
    refuses([&] { (void)file.header_extension(3); });
    auto unusual = testing::resource_file_marker();
    const std::byte payload[]{std::byte{0}, std::byte{1}, std::byte{2}};
    const std::byte extra[]{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
    testing::resource_file_record(unusual, {true, 0, u""}, {true, 0, std::u16string{u'A', u'B', char16_t{0xd800}}},
                                  0xffff, payload, extra);
    // A named type of zero units adds two internal padding bytes.
    unusual[50] = std::byte{0x99};
    unusual.back() = std::byte{0xaa};
    auto odd = parse_resource_file(unusual);
    need(item(odd, 0).type.named && item(odd, 0).type.text.empty() && item(odd, 0).name.text.size() == 3 &&
             item(odd, 0).name.text[2] == char16_t{0xd800},
         "Empty names/surrogates were normalized");
    need(!item(odd, 0).name_padding_zero && !item(odd, 0).data_padding_zero &&
             odd.statistics().nonzero_padding_bytes == 2 && odd.statistics().header_extension_bytes == 4 &&
             std::ranges::equal(odd.header_extension(0), extra),
         "Padding/extensions were hidden");
    unusual.pop_back();
    auto unpadded = parse_resource_file(unusual);
    need(unpadded.payload(0).size() == 3 && item(unpadded, 0).payload_sha256 == item(odd, 0).payload_sha256,
         "Final absent padding became a payload difference");
    auto mixed_bytes = testing::resource_file_marker();
    testing::resource_file_record(mixed_bytes, {true, 0, u"tYpe"}, {true, 0, u"MiXeD"}, 0, {});
    const auto mixed = parse_resource_file(mixed_bytes);
    need(item(mixed, 0).type.text == u"tYpe" && item(mixed, 0).name.text == u"MiXeD",
         "RES names were case-folded instead of retaining code units");
    auto duplicate = pristine;
    duplicate.insert(duplicate.end(), pristine.begin() + 32, pristine.begin() + 68);
    testing::resource_file_record(duplicate, {false, 10, {}}, {false, 302, {}}, 1033, {});
    const auto duplicates = parse_resource_file(duplicate);
    need(duplicates.records().size() == 5 && duplicates.statistics().duplicate_keys == 1 &&
             duplicates.statistics().duplicate_records == 3 && item(duplicates, 0).duplicate_key &&
             item(duplicates, 3).duplicate_key && item(duplicates, 4).size == 0 &&
             item(duplicates, 4).payload_sha256 == sha256(std::span<const std::byte>{}),
         "Duplicate/empty resources were dropped or selected");
    auto later_marker = testing::resource_file_marker();
    const auto repeated_marker = later_marker;
    later_marker.insert(later_marker.end(), repeated_marker.begin(), repeated_marker.end());
    need(parse_resource_file(later_marker).records().size() == 1,
         "Later zero-key/zero-size record was silently discarded");
    const auto empty = parse_resource_file(testing::resource_file_marker());
    need(empty.records().empty(), "Marker counted as a resource");
    auto bad = pristine;
    testing::put32(bad, 36, 0xfffffffcu);
    refuses([&] { (void)parse_resource_file(bad); });
    bad = pristine;
    testing::put32(bad, 36, 28);
    refuses([&] { (void)parse_resource_file(bad); });
    bad = pristine;
    testing::put32(bad, 32, 0xffffffffu);
    refuses([&] { (void)parse_resource_file(bad); });
    bad = pristine;
    bad[0] = std::byte{1};
    refuses([&] { (void)parse_resource_file(bad); });
    bad = pristine;
    bad.push_back(std::byte{});
    refuses([&] { (void)parse_resource_file(bad); });
    ResourceFileLimits limits;
    limits.records = 0;
    refuses([&] { (void)parse_resource_file(pristine, limits); });
    need(parse_resource_file(testing::resource_file_marker(), limits).records().empty(),
         "Zero-record limit refused empty RES");
    limits = {};
    limits.name_units = 0;
    refuses([&] { (void)parse_resource_file(pristine, limits); });
    limits = {};
    limits.work = 1;
    refuses([&] { (void)parse_resource_file(pristine, limits); });
    limits = {};
    limits.retained_bytes = 4096;
    refuses([&] { (void)parse_resource_file(pristine, limits); });
    limits = {};
    limits.input_bytes = 32;
    refuses([&] { (void)parse_resource_file(pristine, limits); });
    auto callback_bytes = pristine;
    limits = {};
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "resource-file-owned") {
            callback_bytes.clear();
            limits.records = 0;
            control = {};
        }
    };
    need(parse_resource_file(callback_bytes, limits, &control).sha256() == file.sha256(),
         "Callback replaced needed RES input/limits/observer");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto&) {
        control = {};
        stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)parse_resource_file(pristine, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Replacing public observer discarded RES cancellation");
    control = {};
    control.progress = [](const auto&) { throw std::runtime_error("res-observer-sentinel"); };
    bool propagated = false;
    try {
        (void)parse_resource_file(pristine, {}, &control);
    } catch (const std::runtime_error& e) {
        propagated = std::string_view(e.what()) == "res-observer-sentinel";
    }
    need(propagated, "RES parser swallowed observer failure");
    for (std::size_t n = 0; n < pristine.size(); ++n) {
        try {
            const auto truncated = parse_resource_file(std::span(pristine).first(n));
            need(n == 32 || n == 68 || n == 104, "Unexpected valid truncated RES extent");
        } catch (const ValidationError&) {
        }
    }
    std::mt19937 random(0x5eed);
    for (unsigned n = 0; n < 500; ++n) {
        auto damaged = pristine;
        damaged[random() % damaged.size()] = std::byte(random() & 255);
        try {
            const auto value = parse_resource_file(damaged);
            for (std::size_t i = 0; i < value.records().size(); ++i)
                need(item(value, i).payload_sha256 == sha256(value.payload(i)),
                     "Accepted mutation lost payload backing");
        } catch (const ValidationError&) {
        }
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
    });
}
