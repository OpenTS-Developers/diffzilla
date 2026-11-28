#include "diff_image_mode.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_capture_builder.hpp"
#include "revision_editor.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/project_read.hpp"
#include "allocation_counter.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run image capture allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
void need(bool b, const char* s)
{
    if (!b)
        throw std::runtime_error(s);
}
std::uint64_t position = 0;
template <class T, class F, class Verify, class Unchanged>
void sweep(const char* name, F work, Verify verify, Unchanged unchanged)
{
    begin_allocations();
    auto baseline = work();
    const auto count = end_allocations().calls;
    verify(baseline);
    need(count > 0, "No allocation positions");
    std::cout << name << ": " << count << " positions\n";
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        position = n;
        std::optional<T> result;
        fail_allocation_after(n);
        try {
            result = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Fault position did not execute");
        if (result) {
            verify(*result);
            ++recovered;
        } else
            ++refused;
        unchanged();
    }
    verify(work());
    unchanged();
    need(refused > 0, "No allocation refusals");
    std::cout << name << ": refused " << refused << ", explicit returns " << recovered << "\n";
}
void run(const fs::path& root)
{
    testing::PdbDiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    const auto bytes = read_binary(f.local_comdat_path);
    const auto mapping = model.mapping_digest();
    d::ImageModeOptions options;
    options.rebuilt_object = f.local_comdat_path;
    options.detail_bytes = 64 * 1024 * 1024;
    const auto stable = d::image_mode_report(model, image, options);
    const auto unchanged = [&] {
        need(read_binary(f.local_comdat_path) == bytes && model.mapping_digest() == mapping &&
                 model.work_stats().legacy_materializations == 0,
             "Capture failure changed input or flattened mapping");
    };
    const auto check = [&](const d::ImageModeReport& report) {
        need(report.details.enabled() && report.details.report_sha256() == sha256(report.json) &&
                 report.details.retained_bytes() <= options.detail_bytes,
             "Returned capture lost manifest binding or budget");
        const auto json = Json::parse(report.json);
        std::uint64_t covered = 0;
        for (const auto& section : image.sections())
            covered += std::max(section.virtual_size, section.raw_size);
        for (const auto key : {"overview", "effective_overview"}) {
            std::uint64_t total = 0, end = 0;
            for (const auto& range : json.at(key)) {
                const auto begin = range.at("rva").get<std::uint64_t>(), size = range.at("size").get<std::uint64_t>();
                need(size && begin >= end && begin < (std::uint64_t{1} << 32) && size <= (std::uint64_t{1} << 32) - begin,
                     "Fault returned overlapping or invalid coverage");
                end = begin + size;
                total += size;
            }
            need(total == covered, "Fault lost physical image bytes from one partition");
        }
        for (std::size_t n = 0; n < json.at("symbols").size(); ++n)
            if (const auto capture = report.details.find(n)) {
                const auto view = capture->render();
                const auto& row = json.at("symbols").at(n);
                const auto score = d::strict_score(view.result, false);
                const auto& effective = d::scored_result(view.result);
                need((row.at("strict_percent").is_null() ? !score
                                                         : score && *score == row.at("strict_percent").get<double>()) &&
                         view.target.size == row.at("target_bytes").get<std::uint64_t>() &&
                         view.base.size == row.at("base_bytes").get<std::uint64_t>() &&
                         effective.complete == row.at("analysis_complete").get<bool>(),
                     "Fault returned detail from another comparison");
            }
    };
    sweep<d::ImageModeReport>(
        "image capture", [&] { return d::image_mode_report(model, image, options); }, check, unchanged);
    auto retaining = options;
    retaining.input_cache_bytes = 64 * 1024 * 1024;
    const auto cache_check = [&](const d::ImageModeReport& report) {
        check(report);
        need(report.inputs.valid() && report.inputs.retained_bytes() <= retaining.input_cache_bytes,
             "Fault returned a partial or over-budget input snapshot");
    };
    sweep<d::ImageModeReport>(
        "retained input capture", [&] { return d::image_mode_report(model, image, retaining); }, cache_check,
        unchanged);
    const auto retained = d::image_mode_report(model, image, retaining);
    retaining.previous_inputs = retained.inputs;
    retaining.reuse_inputs = true;
    sweep<d::ImageModeReport>(
        "retained input reuse", [&] { return d::image_mode_report(model, image, retaining); },
        [&](const d::ImageModeReport& report) {
            cache_check(report);
            need(report.inputs_reused && report.inputs.context_sha256() == retained.inputs.context_sha256(),
                 "Fault substituted another input snapshot");
        },
        [&] {
            unchanged();
            need(retaining.previous_inputs.valid() &&
                     retaining.previous_inputs.context_sha256() == retained.inputs.context_sha256(),
                 "Fault changed the caller's input snapshot");
        });
    auto memoized = retaining;
    memoized.comparison_cache = std::make_shared<d::ImageComparisonCache>();
    const auto computed = d::image_mode_report(model, image, memoized);
    const auto reused = d::image_mode_report(model, image, memoized);
    need(computed.comparisons_computed > 0 && reused.comparisons_reused > 0 && computed.json == reused.json,
         "Image memoization fixture did not compute/reuse identical evidence");
    sweep<d::ImageModeReport>(
        "memoized image comparison", [&] { return d::image_mode_report(model, image, memoized); }, cache_check,
        [&] {
            unchanged();
            const auto stats = memoized.comparison_cache->stats();
            need(stats.bytes <= 64 * 1024 * 1024 && stats.entries <= 8192 && stats.units <= 4096,
                 "Image failure corrupted comparison-cache accounting");
        });
    std::optional<d::ImageInputUpdate> input_update;
    auto streaming = retaining;
    streaming.input_ready = [&](auto update) { input_update = std::move(update); };
    const auto check_update = [&] {
        if (!input_update)
            return;
        const auto& update = *input_update;
        const auto json = Json::parse(update.json);
        need(json.at("schema").get_ref<const std::string&>() == "diffzilla.image-input-progress" &&
                 json.at("image_report_complete").get<bool>() == false && !json.contains("overview") &&
                 update.details.report_sha256() == sha256(update.json) && update.inputs.valid(),
             "Fault returned invalid input progress provenance");
        for (std::size_t n = 0; n < json.at("symbols").size(); ++n)
            if (const auto capture = update.details.find(n)) {
                const auto rendered = capture->render();
                const auto& row = json.at("symbols")[n];
                const auto score = d::strict_score(rendered.result, false);
                need((row.at("strict_percent").is_null() ? !score
                                                         : score && *score == row.at("strict_percent").get<double>()) &&
                         d::scored_result(rendered.result).complete == row.at("analysis_complete").get<bool>(),
                     "Fault returned input progress from another comparison");
            }
    };
    sweep<d::ImageModeReport>(
        "streamed image inputs",
        [&] {
            input_update.reset();
            return d::image_mode_report(model, image, streaming);
        },
        [&](const d::ImageModeReport& report) {
            cache_check(report);
            need(input_update.has_value(), "Complete streamed report omitted input progress");
            check_update();
        },
        [&] {
            unchanged();
            check_update();
        });
    auto proof_streaming = streaming;
    proof_streaming.dependency_proofs = true;
    const auto proof_check = [&] {
        check_update();
        if (input_update) {
            const auto& dependencies = input_update->dependencies;
            need(dependencies.retained_bytes() <= proof_streaming.dependency_bytes,
                 "Dependency capture exceeded its bound");
            if (dependencies.known())
                need(dependencies.source().valid() && dependencies.source().id() == model.id(),
                     "Known dependency proof lost its mapping source");
            else
                need(!dependencies.reason().empty(), "Unavailable dependency proof has no reason");
        }
    };
    sweep<d::ImageModeReport>(
        "streamed input dependency proof",
        [&] {
            input_update.reset();
            return d::image_mode_report(model, image, proof_streaming);
        },
        [&](const d::ImageModeReport& report) {
            cache_check(report);
            need(input_update.has_value(), "Complete proof-streamed report omitted its input");
            proof_check();
        },
        [&] {
            unchanged();
            proof_check();
        });
    DiffMask mask;
    mask.id = "record-mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 4;
    mask.size = 1;
    mask.side = DiffMaskSide::Both;
    mask.note = "Synthetic masked capture failure";
    detail::RevisionEditor masked_editor(load_project_snapshot(f.root));
    masked_editor.update_diff_configuration("Masked capture fixture", with_diff_mask({}, mask));
    const auto masked_model = masked_editor.draft();
    auto masked_options = options;
    masked_options.input_unit = "unit";
    const auto masked_check = [&](const d::ImageModeReport& report) {
        check(report);
        const auto json = Json::parse(report.json);
        need(json.at("settings").at("masks_enabled") == true && json.at("masking").at("definitions").size() == 1,
             "Fault returned a masked report without its captured decisions");
        for (std::size_t n = 0; n < json.at("symbols").size(); ++n)
            if (const auto capture = report.details.find(n)) {
                const auto& row = json.at("symbols").at(n);
                const auto rendered = capture->render();
                const auto effective = d::strict_score(rendered.result, true);
                need((row.at("effective_strict_percent").is_null()
                          ? !effective
                          : effective && *effective == row.at("effective_strict_percent").get<double>()) &&
                         capture->options().target_masks == std::vector<d::MaskSpan>{{4, 1}} &&
                         capture->options().base_masks == std::vector<d::MaskSpan>{{4, 1}},
                     "Fault returned a capture with different resolved masks or effective scores");
            }
    };
    // Warm source caches before enumerating allocation positions.
    masked_check(d::image_mode_report(masked_model, image, masked_options));
    sweep<d::ImageModeReport>(
        "masked image capture", [&] { return d::image_mode_report(masked_model, image, masked_options); }, masked_check,
        unchanged);
    const auto symbol = stable.details.find(0);
    need(bool(symbol), "Missing rendering baseline");
    const auto expected = symbol->render();
    d::CompareOptions resolved = symbol->options();
    resolved.mask_settings_resolved = true;
    resolved.toolchain = "msvc6";
    resolved.target_masks = {{4, 1}};
    resolved.base_masks = {{20, 1}};
    const auto scopes = d::DataRecordPair::capture(symbol->target(), symbol->base(), {});
    need(bool(scopes), "Missing scoped fault fixture");
    const auto scoped_expected = d::compare_data_record_pair(*scopes, resolved);
    const auto scoped_check = [&](const d::ImageDetailCollection& result) {
        const auto capture = result.find(0);
        need(capture && result.report_sha256() == sha256("scoped capture") &&
                 result.retained_bytes() <= options.detail_bytes &&
                 capture->options().target_masks == resolved.target_masks &&
                 capture->options().base_masks == resolved.base_masks && capture->options().toolchain == "msvc6",
             "Fault returned an unbound or undercharged per-row settings capture");
        const auto view = capture->render();
        need(view.result.masked && view.records &&
                 d::strict_score(view.result, true) == d::strict_score(scoped_expected.record, true) &&
                 d::strict_score(view.records->allocation, true) == d::strict_score(scoped_expected.allocation, true),
             "Fault returned different scoped mask measures");
    };
    sweep<d::ImageDetailCollection>(
        "scoped image settings",
        [&] {
            d::ImageCaptureBuilder builder(options.detail_bytes, {});
            auto target = symbol->target(), base = symbol->base();
            builder.add(0, std::move(target), std::move(base), scopes, &resolved);
            return builder.finish("scoped capture");
        },
        scoped_check, unchanged);
    const auto render_check = [&](const d::ImageSymbolComparison& view) {
        const auto& r = d::scored_result(view.result);
        if (r.complete)
            need(d::strict_score(view.result, false) == d::strict_score(expected.result, false) &&
                     view.target.size == expected.target.size && view.base.size == expected.base.size &&
                     view.result.extent_confirmed == expected.result.extent_confirmed,
                 "Rendering fault returned false complete measures");
        else
            need(!r.diagnostics.empty(), "Incomplete rendering lost its diagnostic");
        need(symbol->base().debug_type && symbol->base().size == 32,
             "Rendering failure changed frozen type/allocation");
    };
    sweep<d::ImageSymbolComparison>(
        "image detail rendering", [&] { return symbol->render(); }, render_check, unchanged);
}
} // namespace
int main()
{
    try {
        std::cout << std::unitbuf;
        const auto root =
            fs::temp_directory_path() / ("diffzilla-image-capture-failures-" +
                                         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        fs::create_directories(root);
        struct Cleanup {
            fs::path root;
            ~Cleanup()
            {
                std::error_code ec;
                fs::remove_all(root, ec);
            }
        } cleanup{root};
        run(root);
        std::cout << "diff_image_capture_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
