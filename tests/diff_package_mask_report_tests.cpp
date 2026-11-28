#include "../src/diff_report_package.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::need;
void write(const fs::path& p, const auto& bytes)
{
    std::ofstream out(p, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
DiffMask mask(const PeImage& image)
{
    DiffMask m;
    m.id = "review";
    m.image_sha256 = image.sha256();
    m.unit = "unit";
    m.symbol = "entry";
    m.offset = 1;
    m.size = 1;
    m.note = "Synthetic reviewed field";
    return m;
}
void tests(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    const auto packet = root / "packet";
    export_project(load_project_snapshot(fixture.root), image, packet);
    auto package = d::load_package(packet);
    const auto export_id = package.identity().export_id;
    auto raw = read_binary(fixture.object_path);
    const auto object = d::parse_coff(raw);
    const auto offset = object.sections()[0].raw_offset;
    raw[offset + 1] = std::byte{2};
    write(fixture.object_path, raw);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.object_path;
    auto decision = mask(image);
    auto cfg = with_diff_mask({}, decision);
    const auto run = [&](const DiffConfiguration& config, const PeImage* original = nullptr) {
        return d::package_report(package, options, original, nullptr, &config);
    };
    const auto unmasked = d::package_report(package, options);
    need(unmasked.threshold_ready && unmasked.totals.strict_percent < 100, "No raw mismatch baseline");
    const auto result = run(cfg);
    auto json = Json::parse(result.json);
    need(result.threshold_ready && result.effective_totals && result.effective_totals->strict_percent == 100 &&
             result.totals.strict_percent == unmasked.totals.strict_percent && !result.totals.fully_matched &&
             result.totals.matched_symbols == 0 && result.effective_totals->matched_symbols == 0,
         "Package masks lost raw measures or manufactured an exact symbol");
    need(json["score_basis"] == "masked" && json["capabilities"]["masks"] == true &&
             json["capabilities"]["project_settings"] == false && json["settings"]["configuration_sha256"].is_null() &&
             json["settings"]["mask_configuration_sha256"].is_string() &&
             json["mask_coverage"]["target_excluded_bytes"] == 1 &&
             json["masks"]["definitions"][0]["usefulness"] == "covers-difference",
         "Package report omitted mask provenance or claimed project settings");
    auto exact_options = options;
    exact_options.rebuilt_object = packet / "objects/unit.obj";
    const auto exact = d::package_report(package, exact_options, &image, nullptr, &cfg);
    need(exact.threshold_ready && exact.totals.fully_matched && exact.effective_totals &&
             exact.effective_totals->strict_percent == 100 &&
             Json::parse(exact.json)["masks"]["definitions"][0]["usefulness"] == "no-longer-needed",
         "Mapped package address was used as a raw COFF mask coordinate");
    auto file_decision = mask(image);
    file_decision.location = DiffMaskLocation::File;
    file_decision.symbol.clear();
    file_decision.side = DiffMaskSide::Base;
    file_decision.offset = package.object("unit").sections()[0].raw_offset + 1;
    const auto file_cfg = with_diff_mask({}, file_decision);
    const auto exact_file = d::package_report(package, exact_options, &image, nullptr, &file_cfg);
    need(exact_file.threshold_ready && exact_file.effective_totals &&
             Json::parse(exact_file.json)["masks"]["resolved_own_base_bytes"] == 1,
         "Exact package file mask used mapped VA");
    auto full_rows = options;
    full_rows.row_limit = 20;
    const auto rows = Json::parse(d::package_report(package, full_rows, nullptr, nullptr, &cfg).json);
    need(rows["effective_summary"] == json["effective_summary"] && rows["mask_coverage"] == json["mask_coverage"],
         "Retained rows changed effective aggregate statistics");
    options.masks = false;
    const auto off = run(cfg);
    need(!off.effective_totals && off.totals.strict_percent == unmasked.totals.strict_percent &&
             Json::parse(off.json)["settings_sha256"] != json["settings_sha256"],
         "Off override changed raw score or lost identity");
    options.masks.reset();
    for (const auto side : {DiffMaskSide::Target, DiffMaskSide::Base, DiffMaskSide::Both}) {
        decision = mask(image);
        decision.side = side;
        for (const auto location : {DiffMaskLocation::Symbol, DiffMaskLocation::Rva, DiffMaskLocation::File}) {
            if (side == DiffMaskSide::Both && location != DiffMaskLocation::Symbol)
                continue;
            decision.location = location;
            if (location != DiffMaskLocation::Symbol)
                decision.symbol.clear();
            decision.offset = location == DiffMaskLocation::Symbol ? 1
                              : location == DiffMaskLocation::Rva  ? 0x1001
                              : side == DiffMaskSide::Base         ? offset + 1
                                                                   : 513;
            const auto config = with_diff_mask({}, decision);
            const auto bound = run(config, &image);
            const bool available = !(side == DiffMaskSide::Base && location == DiffMaskLocation::Rva);
            need(bound.effective_totals.has_value() == available,
                 "Package mask used unavailable COFF RVA or missed a supported coordinate");
            if (available)
                need(bound.effective_totals->strict_percent == 100,
                     "Valid package coordinate did not hide reviewed mismatch");
            if (location == DiffMaskLocation::File && side == DiffMaskSide::Target)
                need(!run(config).effective_totals, "Package invented original file offsets without the image");
        }
    }
    for (int bad = 0; bad < 5; ++bad) {
        decision = mask(image);
        if (bad == 0)
            decision.image_sha256 = std::string(64, 'a');
        if (bad == 1)
            decision.unit = "foreign";
        if (bad == 2)
            decision.symbol = "Entry"; // raw name is not a mapping ID
        if (bad == 3)
            decision.offset = 6;
        if (bad == 4) {
            decision.kind = DiffMaskKind::PostLinkPatch;
            decision.patch = "unverified";
        }
        need(!run(with_diff_mask({}, decision)).effective_totals, "Invalid package mask received effective credit");
    }
    decision = mask(image);
    decision.offset = 0;
    decision.size = 6;
    const auto all = with_diff_mask({}, decision);
    const auto excluded = run(all);
    need(excluded.effective_totals && !excluded.effective_totals->strict_percent &&
             excluded.effective_totals->denominator == 0 && excluded.totals.code.target_bytes == 6,
         "All-excluded package became a fully scored match");
    auto limited = options;
    limited.instruction_limit = 1;
    const auto partial = d::package_report(package, limited, nullptr, nullptr, &cfg);
    need(!partial.threshold_ready && partial.totals.code.target_bytes == 6 && !partial.totals.analysis_complete,
         "Mask excused incomplete analysis");
    auto missing = options;
    missing.rebuilt_object = root / "missing.obj";
    const auto absent = d::package_report(package, missing, nullptr, nullptr, &all);
    need(!absent.threshold_ready && absent.totals.code.target_bytes == 6 && !absent.totals.analysis_complete,
         "Mask excused missing input");
    auto empty_object = emit_coff(ExportPlan({Section{"empty", ".text", Rva{0x1000}, 1, SectionKind::Code,
                                                      InitializedData{{std::byte{0x90}}}}},
                                             {}, {}))
                            .bytes;
    write(root / "empty.obj", empty_object);
    missing.rebuilt_object = root / "empty.obj";
    const auto target_only = d::package_report(package, missing, nullptr, nullptr, &cfg);
    need(!target_only.threshold_ready && target_only.totals.states[static_cast<int>(d::ReportState::TargetOnly)] == 1 &&
             target_only.totals.code.target_bytes == 6,
         "Mask repaired a missing required definition");
    // Configuration bytes are sealed; unrelated paths/criteria/ignores have no package authority.
    auto decorated = cfg.files();
    decorated["diff.toml"] = "schema_version=1\nrebuilt_root='../absent'\n[criteria]\nname=false\n";
    decorated["diff/ignored.csv"] = "id,unit,target,note\nskip,unit,entry,not package authority\n";
    const auto explicit_cfg = parse_diff_configuration(decorated);
    const auto isolated = run(explicit_cfg);
    need(isolated.totals.strict_percent == result.totals.strict_percent && isolated.totals.symbols == 1 &&
             isolated.effective_totals->strict_percent == 100,
         "Package inherited unrelated project settings");
    auto callback_cfg = cfg;
    bool replaced = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) {
        if (!replaced) {
            replaced = true;
            callback_cfg = {};
        }
    };
    const auto retained = d::package_report(package, options, nullptr, &control, &callback_cfg);
    need(replaced && retained.json == result.json, "Callback replaced captured package masks");
    need(package.identity().export_id == export_id && cfg.masks()[0] == mask(image),
         "Package mask report mutated retained input");
    std::stop_source stop;
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    cancelled.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "diff-masks")
            stop.request_stop();
    };
    bool stopped = false;
    try {
        (void)d::package_report(package, options, nullptr, &cancelled, &cfg);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && run(cfg).json == result.json, "Mask cancellation changed or published a comparison");
    // A real extra definition can bind a file mask but still blocks pairing coverage.
    const std::vector<std::byte> extra_body{std::byte{0xb8}, std::byte{1},    std::byte{0},   std::byte{0},
                                            std::byte{0},    std::byte{0xc3}, std::byte{0xc3}};
    const auto extra_raw =
        emit_coff(
            ExportPlan({Section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{extra_body}}},
                       {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                        {"extra", "Extra", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 6}, 1}},
                       {}))
            .bytes;
    write(root / "extra.obj", extra_raw);
    const auto extra_object = d::parse_coff(extra_raw);
    decision = mask(image);
    decision.side = DiffMaskSide::Base;
    decision.location = DiffMaskLocation::File;
    decision.symbol.clear();
    decision.offset = extra_object.sections()[0].raw_offset + 6;
    const auto extra_cfg = with_diff_mask({}, decision);
    auto extra_options = options;
    extra_options.rebuilt_object = root / "extra.obj";
    const auto extra = d::package_report(package, extra_options, nullptr, nullptr, &extra_cfg);
    need(!extra.threshold_ready && extra.effective_totals && extra.totals.symbols == 2 &&
             Json::parse(extra.json)["masks"]["resolved_own_base_bytes"] == 1,
         "A base-only mask repaired a missing pair");
    for (const bool bss : {false, true}) {
        const auto data_image = testing::diff_data_view_image(bss);
        const auto model = testing::diff_data_view_project(data_image, bss);
        const auto project_root = root / (bss ? "bss-project" : "data-project");
        const auto data_packet = root / (bss ? "bss-packet" : "data-packet");
        save_project_new(model, project_root);
        export_project(load_project_snapshot(project_root), data_image, data_packet);
        const auto data_package = d::load_package(data_packet);
        decision = mask(data_image);
        decision.unit = "owner-module";
        decision.symbol = "owner";
        decision.offset = 4;
        decision.side = DiffMaskSide::Both;
        const auto config = with_diff_mask({}, decision);
        d::ProjectReportOptions data_options;
        data_options.rebuilt_root = data_packet;
        const auto data = d::package_report(data_package, data_options, &data_image, nullptr, &config);
        need(data.totals.data.target_bytes == 20, "Masked views inflated raw data coverage");
        if (bss)
            need(!data.effective_totals, "Mask invented BSS bytes");
        else
            need(data.effective_totals && data.effective_totals->data.target_bytes == 19 &&
                     Json::parse(data.json)["mask_coverage"]["target_excluded_bytes"] == 1 &&
                     Json::parse(data.json)["masks"]["resolved_own_base_bytes"] == 1,
                 "Data/view masks were counted more than once");
        if (!bss) {
            auto tail = data_image.read(Rva{0x2100}, 16);
            tail.resize(20, std::byte{0});
            const auto tail_bytes =
                emit_coff(
                    ExportPlan(
                        {Section{"data", ".rdata", Rva{0x2100}, 4, SectionKind::ReadOnlyData, InitializedData{tail}}},
                        {{"owner", "_owner", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
                        {}))
                    .bytes;
            write(root / "tail.obj", tail_bytes);
            decision.side = DiffMaskSide::Base;
            decision.offset = 16;
            decision.size = 4;
            const auto tail_cfg = with_diff_mask({}, decision);
            d::ProjectReportOptions tail_options;
            tail_options.unit = "owner-module";
            tail_options.rebuilt_object = root / "tail.obj";
            const auto tail_report = d::package_report(data_package, tail_options, nullptr, nullptr, &tail_cfg);
            need(tail_report.effective_totals && tail_report.totals.data.base_only_bytes == 4 &&
                     tail_report.effective_totals->data.base_only_bytes == 0 && !tail_report.threshold_ready,
                 "Data-tail mask lost its independent coordinate or excused unconfirmed/missing extents");
        }
    }
    // An unmasked required folded copy remains active in shared physical coverage.
    const auto folded = root / "folded";
    need(fs::create_directory(folded), "Cannot create folded fixture");
    testing::DiffEmissionFixture emissions(folded);
    const auto folded_package = d::load_package(emissions.package);
    auto changed = read_binary(emissions.package / "objects/unit.obj");
    const auto parsed = d::parse_coff(changed);
    changed[parsed.sections()[0].raw_offset + 1] = std::byte{2};
    const auto rebuilt = root / "rebuilt";
    fs::create_directory(rebuilt);
    fs::create_directory(rebuilt / "objects");
    write(rebuilt / "objects/unit.obj", changed);
    write(rebuilt / "objects/other.obj", changed);
    // other.obj has distinct required definitions, retain its own captured symbol table.
    auto other = read_binary(emissions.package / "objects/other.obj");
    const auto other_parsed = d::parse_coff(other);
    other[other_parsed.sections()[0].raw_offset + 1] = std::byte{2};
    write(rebuilt / "objects/other.obj", other);
    decision = mask(load_pe(emissions.physical.image_path));
    decision.unit = "unit-a";
    decision.symbol = "copy-a";
    const auto folded_masks = with_diff_mask({}, decision);
    d::ProjectReportOptions both;
    both.rebuilt_root = rebuilt;
    const auto copies = d::package_report(folded_package, both, nullptr, nullptr, &folded_masks);
    need(copies.effective_totals && copies.effective_totals->strict_percent < 100 &&
             !copies.effective_totals->fully_matched,
         "Masked occurrence excused another required folded copy");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
    });
}
