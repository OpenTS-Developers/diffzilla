#include "resource_inputs_fixture.hpp"
#include "diff_resource_input_manifest.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_linked_json.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}
void binary(const fs::path& path, std::span<const std::byte> bytes)
{
    write(path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool failed = false;
    try {
        work();
    } catch (const ValidationError&) {
        failed = true;
    }
    need(failed, "Expected resource input capture refusal");
}
void cases(const fs::path& root)
{
    const auto bytes = testing::resource_file_fixture();
    const auto image = parse_pe(testing::resource_inputs_image_fixture());
    const auto res = root / "actual.res", manifest = root / "resources.json", exe = root / "linked.exe";
    binary(res, bytes);
    binary(exe, image.bytes());
    const auto valid = std::string(R"({"schema":"diffzilla.resource-inputs","schema_version":1,"image_sha256":")") +
                       image.sha256() + R"(","inputs":[{"id":"actual","path":"actual.res","sha256":")" + sha256(bytes) +
                       R"("}]})";
    write(manifest, valid);
    const auto captured = d::capture_resource_inputs(manifest, image.sha256());
    need(captured.inputs.size() == 1 && captured.image_pinned && captured.manifest_sha256 == sha256(valid) &&
             captured.inputs[0].file.sha256() == sha256(bytes) && captured.declared_paths[0] == "actual.res",
         "RES manifest lost provenance/pin/path");
    d::LinkedWorkbenchPaths paths{exe, {}, {}, manifest};
    const auto source = d::capture_linked_workbench(image, paths);
    need(!source.map() && source.resource_inputs().capture && source.resource_inputs().comparison &&
             source.resources().base.layout && source.resource_inputs().comparison->payload_content_equal == true,
         "RES input capture requires MAP or loses independent comparison");
    const auto raw = d::compare_linked_images(source.original(), source.image());
    const auto report =
        d::linked_report_json(raw, nullptr, nullptr, &source.imports(), &source.resources(), &source.resource_inputs());
    need(report.at("capabilities").at("resource_inputs") == true &&
             report.at("resource_inputs").at("comparison").at("equal_payloads") == 3 &&
             report.at("results") == d::linked_report_json(raw).at("results"),
         "RES inputs changed raw results or disappeared from reports");
    auto limited_rows = raw;
    limited_rows.row_limit = 0;
    const auto limited =
        d::linked_report_json(limited_rows, nullptr, nullptr, nullptr, nullptr, &source.resource_inputs())
            .at("resource_inputs");
    need(limited.at("capture").at("files").empty() && limited.at("capture").at("record_count") == 3 &&
             limited.at("comparison").at("equal_payloads") == 3 && limited.at("comparison").at("rows").empty(),
         "Resource input presentation prefixes changed complete findings");
    limited_rows.row_limit = 1;
    const auto prefix =
        d::linked_report_json(limited_rows, nullptr, nullptr, nullptr, nullptr, &source.resource_inputs())
            .at("resource_inputs");
    need(prefix.at("capture").at("files")[0].at("records").empty() &&
             prefix.at("comparison").at("rows")[0].at("input").at("id").get<std::string>() == "actual" &&
             prefix.at("comparison").at("rows")[0].at("input").at("size") == 4 &&
             prefix.at("comparison").at("rows")[0].at("declared_image_rva") == 0x2380,
         "A bounded match depends on an omitted source/image detail row");
    const auto unicode_res = root / fs::path(u8"\u03b2.res");
    binary(unicode_res, bytes);
    write(
        manifest,
        R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"input-\u03b2","path":"\u03b2.res"}]})");
    const auto unicode_source = d::capture_linked_workbench(image, paths);
    const auto unicode_json = d::resource_inputs_json(unicode_source.resource_inputs(), image.sha256(), 128);
    need(unicode_json.at("capture").at("files")[0].at("id").get<std::string>() == "input-\xce\xb2" &&
             unicode_json.at("capture").at("files")[0].at("declared_path").get<std::string>() == "\xce\xb2.res" &&
             unicode_json.at("comparison").at("rows")[0].at("input").at("id").get<std::string>() == "input-\xce\xb2",
         "UTF-8 IDs/paths were replaced with escaped display strings");
    fs::remove(unicode_res);
    write(manifest, valid);
    auto other = testing::resource_inputs_image_fixture();
    other.back() ^= std::byte{1};
    const auto foreign = d::compare_linked_images(image, parse_pe(other));
    refuses(
        [&] { (void)d::linked_report_json(foreign, nullptr, nullptr, nullptr, nullptr, &source.resource_inputs()); });
    const auto expected = d::resource_inputs_text(source.resource_inputs(), image.sha256(), 128);
    fs::remove(manifest);
    fs::remove(res);
    fs::remove(exe);
    need(d::resource_inputs_text(source.resource_inputs(), image.sha256(), 128) == expected &&
             source.resource_inputs().capture->inputs[0].file.payload(0).size() == 4,
         "Retained resource input rendering reopened deleted outputs");
    binary(res, bytes);
    binary(exe, image.bytes());
    write(manifest, valid);
    // Repeated paths share captured file storage, not resource/link identity.
    const auto repeated = std::string(
        R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"a","path":"actual.res"},{"id":"b","path":"actual.res"}]})");
    write(manifest, repeated);
    const auto aliases = d::capture_resource_inputs(manifest, image.sha256());
    need(aliases.inputs.size() == 2 &&
             aliases.inputs[0].file.raw_bytes().data() == aliases.inputs[1].file.raw_bytes().data() &&
             d::compare_resource_inputs(aliases.inputs, *source.resources().base.layout).ambiguous_keys == 3,
         "Repeated file storage deduplication selected a duplicate resource winner");
    auto mutable_path = manifest;
    auto mutable_image = image.sha256();
    ResourceFileLimits limits;
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "resource-input-manifest-owned") {
            mutable_path.clear();
            mutable_image.assign(64, 'f');
            limits.records = 0;
            control = {};
        }
    };
    need(d::capture_resource_inputs(mutable_path, mutable_image, limits, &control).inputs.size() == 2,
         "Resource manifest callbacks invalidated sealed paths/hash/limits/observer");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "resource-file-owned") {
            control = {};
            stop.request_stop();
        }
    };
    bool cancelled = false;
    try {
        (void)d::capture_resource_inputs(manifest, image.sha256(), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Resource manifest lost captured cancellation");
    write(manifest, valid);
    auto bad_hash = valid;
    bad_hash.replace(bad_hash.find(sha256(bytes)), 64, std::string(64, 'f'));
    write(manifest, bad_hash);
    refuses([&] { (void)d::capture_linked_workbench(image, paths); });
    const auto refused =
        d::capture_linked_workbench(image, paths, {}, nullptr, true, d::LinkedOptionalPolicy::PreserveRaw);
    need(refused.resource_inputs().selected && !refused.resource_inputs().capture && refused.resources().base.layout &&
             refused.image().sha256() == image.sha256(),
         "Optional RES refusal erased required image/other resource evidence");
    write(manifest, valid);
    d::LinkedWorkbenchLimits bounds;
    bounds.resource_files.input_bytes = 32;
    const auto cap =
        d::capture_linked_workbench(image, paths, bounds, nullptr, true, d::LinkedOptionalPolicy::PreserveRaw);
    need(cap.resource_inputs().capture_limited && !cap.resource_inputs().capture,
         "RES byte limit was not a capture refusal");
    bounds = {};
    bounds.resource_input_comparison.work = 1;
    const auto work = d::capture_linked_workbench(image, paths, bounds);
    need(work.resource_inputs().capture && work.resource_inputs().comparison &&
             work.resource_inputs().comparison_limited && work.resource_inputs().comparison->rows.empty(),
         "RES analysis refusal discarded captures or published partial rows");
    control = {};
    control.progress = [](const auto& p) {
        if (p.phase == "resource-file-owned")
            throw ValidationError("resource-capture-observer-sentinel");
    };
    bool propagated = false;
    try {
        (void)d::capture_linked_workbench(image, paths, {}, &control, true, d::LinkedOptionalPolicy::PreserveRaw);
    } catch (const ValidationError& e) {
        propagated = std::string_view(e.what()) == "resource-capture-observer-sentinel";
    }
    need(propagated, "Resource observer failure became a tolerated artifact refusal");
    const char* invalid[]{
        R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[],"command":"x"})",
        R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[],"inputs":[]})",
        R"({"schema":"diffzilla.resource-inputs","schema_version":1.0,"inputs":[]})",
        R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"x","path":"actual.res"},{"id":"x","path":"actual.res"}]})"};
    for (const auto* text : invalid) {
        write(manifest, text);
        refuses([&] { (void)d::capture_resource_inputs(manifest, image.sha256()); });
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root; cases(root.path()); }},
    });
}
