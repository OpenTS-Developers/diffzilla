#include "pe_resources_fixture.hpp"
#include "resource_inputs_fixture.hpp"
#include "diff_resource_input_manifest.hpp"
#include "diff_resource_inputs_json.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_pe_resources_json.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#ifdef _DEBUG
#error Run resource workbench allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace
{
void need(bool value, const char* problem)
{
    if (!value)
        throw std::runtime_error(problem);
}
std::string fingerprint(const d::LinkedWorkbenchSource& source)
{
    return std::to_string(source.retained_bytes()) +
           d::pe_resources_json(source.resources(), source.original().sha256(), source.image().sha256(), 32).dump() +
           d::pe_imports_json(source.imports(), source.original().sha256(), source.image().sha256(), 32).dump();
}
std::string fingerprint(const std::string& text) { return text; }
std::string fingerprint(const d::LinkedResourcePreview& p)
{
    std::string out = p.image_sha256 + ":" + std::to_string(p.data_index) + ":" + std::to_string(p.rva) + ":" +
                      std::to_string(p.declared_size) + ":" + std::to_string(p.truncated);
    for (const auto x : p.bytes)
        out += x ? ":" + std::to_string(std::to_integer<unsigned>(*x)) : ":?";
    return out;
}
template <class Work, class Unchanged> void sweep(const char* label, Work work, Unchanged unchanged)
{
    begin_allocations();
    const auto baseline = work();
    const auto calls = end_allocations().calls;
    const auto expected = fingerprint(baseline);
    need(calls && calls <= 20000, "Unexpected resource allocation sweep size");
    std::size_t refused = 0;
    for (std::uint64_t n = 0; n < calls; ++n) {
        std::optional<decltype(work())> result;
        fail_allocation_after(n);
        try {
            result = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Resource workbench fault did not fire");
        if (result)
            need(fingerprint(*result) == expected, "Resource fault returned partial evidence/presentation");
        else
            ++refused;
        unchanged();
    }
    std::cout << label << ": " << calls << " positions, " << refused << " refusals\n";
}
void run()
{
    namespace fs = std::filesystem;
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-resource-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path root;
        ~Cleanup()
        {
            std::error_code error;
            fs::remove_all(root, error);
        }
    } cleanup{root};
    need(fs::create_directory(root), "Resource fault fixture already exists");
    const auto bytes = testing::pe_resources_fixture();
    const auto image = parse_pe(bytes);
    const auto input_res = root / "actual.res", manifest = root / "resources.json",
               resource_exe = root / "resources.exe";
    const auto res_bytes = testing::resource_file_fixture();
    const auto resource_image = parse_pe(testing::resource_inputs_image_fixture());
    for (const auto& [file, artifact_bytes] : std::initializer_list<std::pair<fs::path, std::span<const std::byte>>>{
             {input_res, res_bytes}, {resource_exe, resource_image.bytes()}}) {
        std::ofstream output(file, std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(reinterpret_cast<const char*>(artifact_bytes.data()),
                     static_cast<std::streamsize>(artifact_bytes.size()));
    }
    {
        std::ofstream output(manifest, std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output
            << R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"actual","path":"actual.res"}]})";
    }
    const d::LinkedWorkbenchPaths resource_paths{resource_exe, {}, {}, manifest};
    const auto resource_source = d::capture_linked_workbench(resource_image, resource_paths);
    const auto resource_baseline =
        fingerprint(resource_source) +
        d::resource_inputs_json(resource_source.resource_inputs(), resource_image.sha256(), 32).dump();
    const auto unchanged_inputs = [&] {
        need(read_binary(input_res) == res_bytes &&
                 std::ranges::equal(resource_image.bytes(), testing::resource_inputs_image_fixture()),
             "Resource input fault mutated captured artifacts");
    };
    sweep(
        "RES manifest workbench capture",
        [&] {
            const auto captured = d::capture_linked_workbench(resource_image, resource_paths);
            return fingerprint(captured) +
                   d::resource_inputs_json(captured.resource_inputs(), resource_image.sha256(), 32).dump();
        },
        unchanged_inputs);
    sweep(
        "RES manifest JSON",
        [&] { return d::resource_inputs_json(resource_source.resource_inputs(), resource_image.sha256(), 32).dump(); },
        unchanged_inputs);
    sweep(
        "RES manifest text",
        [&] { return d::resource_inputs_text(resource_source.resource_inputs(), resource_image.sha256(), 32); },
        unchanged_inputs);
    need(fingerprint(resource_source) +
                 d::resource_inputs_json(resource_source.resource_inputs(), resource_image.sha256(), 32).dump() ==
             resource_baseline,
         "Resource input fault changed retained source evidence");
    const auto path = root / "linked.exe";
    {
        std::ofstream out(path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    const d::LinkedWorkbenchPaths paths{path, {}, {}};
    const auto source = d::capture_linked_workbench(image, paths);
    auto overlay_bytes = bytes;
    overlay_bytes.resize(2 * 1024 * 1024);
    const auto overlay = d::capture_linked_workbench(parse_pe(std::move(overlay_bytes)), paths);
    begin_allocations();
    const auto small = overlay.read_resource_preview(DiffMaskSide::Target, 0);
    const auto traffic = end_allocations();
    need(small.bytes.size() == 4 && traffic.requested_bytes < 65536,
         "Resource prefix copied the captured image instead of reading held backing");
    std::cout << "resource preview with 2 MiB overlay: " << traffic.requested_bytes << " allocation bytes\n";

    const auto unchanged = [&] {
        need(std::ranges::equal(image.bytes(), bytes) && read_binary(path) == bytes,
             "Resource fault changed original/captured artifact bytes");
    };
    sweep("resource workbench capture", [&] { return d::capture_linked_workbench(image, paths); }, unchanged);
    sweep(
        "resource report JSON",
        [&] { return d::pe_resources_json(source.resources(), image.sha256(), source.image().sha256(), 32).dump(); },
        unchanged);
    sweep(
        "resource report text",
        [&] { return d::pe_resources_text(source.resources(), image.sha256(), source.image().sha256(), 32); },
        unchanged);
    sweep("resource retained prefix", [&] { return source.read_resource_preview(DiffMaskSide::Target, 0); }, unchanged);
}
} // namespace
int main()
{
    try {
        run();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
