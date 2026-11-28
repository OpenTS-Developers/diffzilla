#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/image.hpp"
#include "json.hpp"
#include <iostream>
#include <stop_token>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#include <cstdlib>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;

namespace
{
void require(bool ok, std::string_view why)
{
    if (!ok)
        throw std::runtime_error(std::string(why));
}
int controlled_publication(const std::filesystem::path& first, const std::filesystem::path& other,
                           const std::filesystem::path& image_path, const std::filesystem::path& destination)
{
    const auto original = load_project_snapshot(first);
    auto snapshot = original;
    auto image = load_pe(image_path);
    const auto expected_digest = original.project().mapping_digest, expected_image = image.sha256();
    bool changed_snapshot = false, changed_image = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "export-selection" && !changed_snapshot) {
            snapshot = load_project_snapshot(other);
            require(snapshot.project().mapping_digest != expected_digest, "Snapshot mutation fixture did not differ");
            changed_snapshot = true;
        }
        if (p.phase == "replicated-source-ready" && !changed_image) {
            auto bytes = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
            bytes.back() ^= std::byte{1};
            image = parse_pe(std::move(bytes));
            require(image.sha256() != expected_image, "Image mutation fixture did not differ");
            changed_image = true;
        }
    };
    const auto summary = export_project(snapshot, image, destination, {}, &control);
    const auto packet = d::load_package(destination);
    require(changed_snapshot && changed_image, "Controlled mutation callbacks did not both run");
    require(summary.exported == 2, "Controlled mutation changed selected units");
    require(packet.identity().mapping_digest == expected_digest, "Caller mutation changed retained mapping identity");
    require(packet.identity().image_sha256 == expected_image, "Caller mutation changed retained image identity");
    const auto clean_image = load_pe(image_path);
    const auto absent = [&](const std::filesystem::path& out) {
        require(!std::filesystem::exists(out), "Refused publication left a package");
        const auto prefix = out.filename().string() + ".tmp-";
        for (const auto& file : std::filesystem::directory_iterator(out.parent_path()))
            require(!file.path().filename().string().starts_with(prefix), "Refused publication left staging");
    };
    const auto refused = destination.parent_path() / (destination.filename().string() + "-admission");
    bool rejected = false;
    try {
        export_project(original, clean_image, refused, {}, nullptr, {}, [](const auto&, const auto&) {
            throw ValidationError("Synthetic publication admission refusal");
        });
    } catch (const ValidationError&) {
        rejected = true;
    }
    require(rejected, "Admission refusal was ignored");
    absent(refused);
    for (bool files : {true, false}) {
        const auto out =
            destination.parent_path() / (destination.filename().string() + (files ? "-file-limit" : "-object-limit"));
        ExportOptions options;
        if (files)
            options.package_files = 1;
        else
            options.object_bytes = 1;
        bool rejected_limit = false;
        try {
            export_project(original, clean_image, out, {}, nullptr, options);
        } catch (const ValidationError&) {
            rejected_limit = true;
        }
        require(rejected_limit, "Package/object limit was ignored");
        absent(out);
    }
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancel;
    cancel.stop_token = stop.get_token();
    const auto cancelled = destination.parent_path() / (destination.filename().string() + "-cancelled");
    bool cancelled_correctly = false;
    try {
        export_project(original, clean_image, cancelled, {}, &cancel);
    } catch (const TaskCancelled&) {
        cancelled_correctly = true;
    }
    require(cancelled_correctly, "Cancellation was ignored");
    absent(cancelled);
    std::cout << "Retained snapshot/image inputs, admission, package/object limits and cancellation passed\n";
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    const bool controlled = argc == 6 && std::string_view(argv[1]) == "--publish-controlled";
    if (!controlled &&
        (argc != 3 || (std::string_view(argv[1]) != "--capture" && std::string_view(argv[1]) != "--load")))
        return 2;
    try {
        if (controlled)
            return controlled_publication(std::filesystem::absolute(argv[2]), std::filesystem::absolute(argv[3]),
                                          std::filesystem::absolute(argv[4]), std::filesystem::absolute(argv[5]));
        const auto package = d::load_package(std::filesystem::absolute(argv[2]));
        nlohmann::json result = {{"replicated_definitions", package.identity().replicated_definitions},
                                 {"export_id", package.identity().export_id},
                                 {"symbols", nlohmann::json::array()}};
        if (std::string_view(argv[1]) == "--load") {
            std::cout << result.dump() << '\n';
            return 0;
        }
        for (const auto& symbol : package.symbols()) {
            const auto& object = package.object(symbol.unit);
            const auto& raw = object.symbols()[symbol.object_index];
            if (!raw.section)
                continue;
            const auto target = package.input(symbol);
            const auto base = package.read_base(symbol, object, symbol.object_index);
            const auto compared = d::compare(target, base);
            if (!compared.complete || compared.strict_percent != 100)
                throw std::runtime_error("Captured object self-comparison is incomplete/different: " + symbol.id);
            const auto info = package.symbol_info(symbol);
            result["symbols"].push_back({{"unit", symbol.unit},
                                         {"id", symbol.id},
                                         {"canonical", symbol.canonical_symbol},
                                         {"rva", symbol.rva},
                                         {"size", target.size},
                                         {"owner", info.owner},
                                         {"view_only", info.view_only},
                                         {"annotations", target.annotations},
                                         {"strict", compared.strict_percent}});
        }
        std::cout << result.dump() << '\n';
        return 0;
    } catch (const ValidationError& e) {
        std::cerr << e.what() << '\n';
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Unexpected capture failure: " << e.what() << '\n';
        return 2;
    }
}
