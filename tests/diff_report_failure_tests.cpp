#include "../src/diff_report_package.hpp"
#include "../src/diff_image_mode.hpp"
#include "../src/diff_report_project.hpp"
#include "allocation_counter.hpp"
#include "json.hpp"
#include "diff_fixture.hpp"
#include "diff_padding_fixture.hpp"
#include "diff_record_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_replica_fixture.hpp"
#include "diffzilla/export.hpp"
#include <chrono>
#include <cstdio>
#include <iostream>
#ifdef _DEBUG
#error Run report allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
void require(bool good, const char* reason)
{
    if (!good)
        throw std::runtime_error(reason);
}
std::uint64_t failure_position = 0;
bool trace_failures = false;
template <class F, class Check> void failures(F operation, Check unchanged)
{
    begin_allocations();
    const bool baseline = operation();
    const auto count = end_allocations().calls;
    require(baseline && count > 0, "No complete baseline or allocation failure positions");
    std::size_t recovered = 0, refused = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        failure_position = n;
        if (trace_failures) { std::fprintf(stderr, "report fault %llu/%llu\n", static_cast<unsigned long long>(n), static_cast<unsigned long long>(count)); std::fflush(stderr); }
        fail_allocation_after(n);
        try {
            if (operation())
                ++recovered;
            else
                ++refused;
        } catch (const std::bad_alloc&) {
            ++refused;
        } catch (const ValidationError&) {
            ++refused;
        } catch (const std::ios_base::failure&) {
            ++refused;
        }
        const auto triggered = end_allocation_failure();
        require(triggered, "Fault position did not execute");
        unchanged();
    }
    require(refused > 0 && operation(), "No refusals or failed retry");
    unchanged();
    std::cout << "report failure positions: " << count << "; refused: " << refused
              << "; complete recoveries: " << recovered << '\n';
}
void record_reports(const fs::path& root)
{
    testing::DiffRecordFixture fixture(root / "records");
    auto project = load_project_snapshot(fixture.root).project();
    DiffMask mask;
    mask.id = "context";
    mask.image_sha256 = project.image.sha256;
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 16;
    mask.size = 16;
    mask.note = "Reviewed unclassified allocation";
    project.diff_configuration = with_diff_mask({}, mask);
    const auto masked_root = root / "record-masked";
    save_project_new(project, masked_root);
    const auto model = load_project_read_view(masked_root);
    const auto image = load_pe(fixture.image_path);
    const auto digest = model.digest(), mapping = model.mapping_digest();
    const auto object = read_binary(fixture.object_path);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.object_path;
    const auto expected = d::project_report(model, image, options);
    require(expected.totals.analysis_complete && expected.totals.data.target_bytes == 32 &&
                expected.totals.data.matched_bytes == 16 && expected.totals.symbols == 1 &&
                expected.totals.matched_symbols == 1 && !expected.threshold_ready && expected.effective_totals &&
                expected.effective_totals->denominator == 16,
            "No complete conservative record/context report baseline");
    begin_allocations();
    const auto baseline = d::project_report(model, image, options);
    const auto count = end_allocations().calls;
    require(count && baseline.json == expected.json, "No deterministic record report allocation baseline");
    std::size_t recovered = 0, refused = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        failure_position = n;
        if (trace_failures) { std::fprintf(stderr, "record report fault %llu/%llu\n", static_cast<unsigned long long>(n), static_cast<unsigned long long>(count)); std::fflush(stderr); }
        std::optional<d::ProjectReport> result;
        fail_allocation_after(n);
        try {
            result = d::project_report(model, image, options);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const auto triggered = end_allocation_failure();
        // Validate only after injection ends. Test assertions and JSON parsing
        // are not part of the operation's allocation positions.
        require(triggered, "Record report fault position did not execute");
        if (result && result->totals.analysis_complete) {
            require(result->json == expected.json && result->text == expected.text && !result->threshold_ready,
                    "Recovered record report changed scopes, masks or coverage");
            ++recovered;
        } else {
            if (result)
                require(result->totals.data.target_bytes == 32 && result->totals.data.matched_bytes == 0 &&
                            result->totals.matched_symbols == 0 && !result->threshold_ready &&
                            !result->totals.fully_matched,
                        "Partial record scope escaped rollback or clipped known allocation coverage");
            ++refused;
        }
        require(model.digest() == digest && model.mapping_digest() == mapping &&
                    model.work_stats().legacy_materializations == 0,
                "Record report failure changed retained mapping identity");
    }
    require(refused && read_binary(fixture.object_path) == object &&
                d::project_report(model, image, options).json == expected.json,
            "Record report refusal changed input bytes or broke retry");
    std::cout << "record report failure positions: " << count << "; refused: " << refused
              << "; identical recoveries: " << recovered << '\n';
}
void typed_package_reports(const fs::path& root)
{
    const auto directory = root / "typed-package";
    require(fs::create_directory(directory), "Cannot create typed package failure fixture");
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto package = d::load_package(fixture.package_path);
    const auto export_id = package.identity().export_id;
    const auto object_hash = package.object("unit").sha256();
    const auto object = read_binary(fixture.local_comdat_path);
    DiffMask mask;
    mask.id = "context";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 12;
    mask.size = 20;
    mask.side = DiffMaskSide::Base;
    mask.note = "Reviewed rebuilt allocation";
    const auto masks = with_diff_mask({}, mask);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.local_comdat_path;
    const auto expected = d::package_report(package, options, &image, nullptr, &masks);
    require(expected.totals.analysis_complete && expected.totals.data.target_bytes == 12 &&
                expected.totals.data.base_only_bytes == 20 && expected.totals.denominator == 32 &&
                expected.totals.symbols == 1 && !expected.threshold_ready && expected.effective_totals &&
                expected.effective_totals->denominator == 12,
            "No complete conservative typed-package report baseline");
    begin_allocations();
    const auto baseline = d::package_report(package, options, &image, nullptr, &masks);
    const auto count = end_allocations().calls;
    require(count && baseline.json == expected.json, "No deterministic typed-package report allocation baseline");
    std::size_t recovered = 0, refused = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        failure_position = n;
        if (trace_failures) {
            std::fprintf(stderr, "typed-package report fault %llu/%llu\n", static_cast<unsigned long long>(n),
                         static_cast<unsigned long long>(count));
            std::fflush(stderr);
        }
        std::optional<d::ProjectReport> result;
        fail_allocation_after(n);
        try {
            result = d::package_report(package, options, &image, nullptr, &masks);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const auto triggered = end_allocation_failure();
        // Validate only after injection ends. Test assertions and JSON parsing
        // are not part of the operation's allocation positions.
        require(triggered, "Typed-package report fault position did not execute");
        if (result && result->totals.analysis_complete) {
            require(result->json == expected.json && result->text == expected.text && !result->threshold_ready,
                    "Recovered typed-package report changed scopes, masks or coverage");
            ++recovered;
        } else {
            if (result)
                require(result->totals.data.target_bytes == 12 && result->totals.data.matched_bytes == 0 &&
                            result->totals.matched_symbols == 0 && !result->threshold_ready &&
                            !result->totals.fully_matched,
                        "Partial record scope escaped rollback or clipped known allocation coverage");
            ++refused;
        }
        require(package.identity().export_id == export_id && package.object("unit").sha256() == object_hash,
                "Typed-package failure changed its retained input identity");
    }
    require(refused && read_binary(fixture.local_comdat_path) == object &&
                d::package_report(package, options, &image, nullptr, &masks).json == expected.json,
            "Typed-package report refusal changed input bytes or broke retry");
    std::cout << "typed-package report failure positions: " << count << "; refused: " << refused
              << "; identical recoveries: " << recovered << '\n';
}
void unit_type_reports(const fs::path& root)
{
    const auto directory = root / "unit-types";
    require(fs::create_directory(directory), "Cannot create unit type failure fixture");
    testing::PdbDiffFixture fixture(directory);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    const auto package = d::load_package(fixture.package_path);
    d::UnitTypeServers::Files files{{"unit", fixture.pdb_path}};
    const auto selections = d::capture_unit_type_servers(files);
    const auto selection_operation = [&] { return d::capture_unit_type_servers(files); };
    begin_allocations();
    const auto admitted = selection_operation();
    const auto selection_count = end_allocations().calls;
    require(selection_count && admitted.digest() == selections.digest(), "No unit selection allocation baseline");
    for (std::uint64_t n = 0; n < selection_count; ++n) {
        failure_position = n;
        std::optional<d::UnitTypeServers> result;
        fail_allocation_after(n);
        try {
            result = selection_operation();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const bool triggered = end_allocation_failure();
        require(triggered, "Selection fault position did not execute");
        if (result)
            require(result->files() == selections.files() && result->digest() == selections.digest(),
                    "Partial selection snapshot escaped allocation refusal");
        require(files == selections.files(), "Selection admission changed caller input");
    }
    std::cout << "unit selection failure positions: " << selection_count << '\n';
    const auto bytes = read_binary(fixture.comdat_path), pdb = read_binary(fixture.pdb_path);
    const auto digest = model.digest(), mapping = model.mapping_digest();
    for (const bool from_package : {false, true}) {
        d::ProjectReportOptions options;
        options.unit = "unit";
        options.rebuilt_object = fixture.comdat_path;
        options.type_servers = selections;
        const auto operation = [&] {
            return from_package ? d::package_report(package, options, &image)
                                : d::project_report(model, image, options);
        };
        const auto expected = operation();
        require(expected.totals.analysis_complete && expected.totals.denominator == 32 && !expected.threshold_ready,
                "No complete unit-type report baseline");
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        require(count && baseline.json == expected.json, "Nondeterministic unit-type report baseline");
        std::size_t recovered = 0, refused = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            failure_position = n;
            if (trace_failures) {
                std::fprintf(stderr, "unit type %u fault %llu/%llu\n", unsigned(from_package),
                             static_cast<unsigned long long>(n), static_cast<unsigned long long>(count));
                std::fflush(stderr);
            }
            std::optional<d::ProjectReport> result;
            fail_allocation_after(n);
            try {
                result = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            } catch (const std::ios_base::failure&) {
            }
            const bool triggered = end_allocation_failure();
            require(triggered, "Unit-type report fault position did not execute");
            if (result && result->totals.analysis_complete) {
                require(result->json == expected.json && result->text == expected.text && !result->threshold_ready,
                        "Recovered report lost PDB identity or scope measures");
                ++recovered;
            } else {
                if (result)
                    require(result->totals.data.target_bytes == 12 && result->totals.data.matched_bytes == 0 &&
                                result->totals.matched_symbols == 0 && !result->threshold_ready,
                            "Unit-type refusal clipped original bytes or credited partial evidence");
                ++refused;
            }
            require(model.digest() == digest && model.mapping_digest() == mapping &&
                        model.work_stats().legacy_materializations == 0 && files == selections.files(),
                    "Unit-type failure changed retained metadata");
        }
        require(refused && operation().json == expected.json, "Unit-type report retry failed");
        std::cout << (from_package ? "package" : "saved") << " unit type report failure positions: " << count
                  << "; refused: " << refused << "; identical recoveries: " << recovered << '\n';
    }
    require(read_binary(fixture.comdat_path) == bytes && read_binary(fixture.pdb_path) == pdb,
            "Unit-type refusal changed captured files");
}
void image_reports(const fs::path& root, unsigned mode = 0)
{
    const auto directory = root / ("image-types-" + std::to_string(mode));
    require(fs::create_directory(directory), "Cannot create image-scope failure fixture");
    testing::PdbDiffFixture fixture(directory);
    auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    const auto bytes = read_binary(fixture.local_comdat_path);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.local_comdat_path;
    std::optional<fs::path> archive_path;
    if (mode) {
        const auto inputs = directory / "inputs";
        fs::create_directory(inputs);
        options.rebuilt_object.reset();
        options.rebuilt_root = inputs;
        options.type_servers = d::capture_unit_type_servers({{"unit", fixture.pdb_path}});
        if (mode == 1)
            fs::copy_file(fixture.comdat_path, inputs / "server.obj");
        else {
            std::vector<std::byte> archive;
            for (char c : std::string_view("!<arch>\n"))
                archive.push_back(std::byte(c));
            testing::archive_append(archive, "unit.obj/", read_binary(fixture.comdat_path));
            archive_path = inputs / "VENDOR.LIB";
            testing::PdbDiffFixture::write(*archive_path, archive);
            if (mode == 2) {
                options.rebuilt_root.reset();
                options.rebuilt_object = *archive_path;
                options.input_unit = "unit";
                options.archive_member = "name:unit.obj";
            } else {
                auto project = load_project_snapshot(fixture.root).project();
                project.schema_version = 3;
                project.required_features["library-modules"] = 1;
                project.extra_tables = {{"sources.csv",
                                         {"id", "label", "sha256", "records"},
                                         {{"source", "Synthetic library context", image.sha256(), "1"}}},
                                        {"evidence/idrange-00000000-100000000.csv",
                                         {"id", "kind", "entity", "source", "record", "detail"},
                                         {{"library", "library-module-v1", "unit", "source", "1",
                                           R"({"version":1,"archive":"VENDOR.LIB","member":"unit.obj"})"}}}};
                const auto configured = directory / "library-project";
                save_project_new(project, configured);
                model = load_project_read_view(configured);
            }
        }
    }
    const auto digest = model.digest(), mapping = model.mapping_digest();
    const auto pdb_bytes = read_binary(fixture.pdb_path);
    const auto archive_bytes = archive_path ? read_binary(*archive_path) : std::vector<std::byte>{};
    const auto expected = d::image_mode_report(model, image, options);
    begin_allocations();
    const auto baseline = d::image_mode_report(model, image, options);
    const auto count = end_allocations().calls;
    require(count && baseline.json == expected.json && baseline.text == expected.text,
            "No deterministic image-scope allocation baseline");
    std::size_t recovered = 0, refused = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        failure_position = n;
        if (trace_failures) {
            std::fprintf(stderr, "image scope fault %llu/%llu\n", static_cast<unsigned long long>(n),
                         static_cast<unsigned long long>(count));
            std::fflush(stderr);
        }
        std::optional<d::ImageModeReport> result;
        fail_allocation_after(n);
        try {
            result = d::image_mode_report(model, image, options);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const auto triggered = end_allocation_failure();
        require(triggered, "Image-scope fault position did not execute");
        if (result && result->json == expected.json) {
            require(result->text == expected.text, "Image report returned truncated text after allocation failure");
            ++recovered;
        } else {
            if (result) {
                const auto document = nlohmann::json::parse(result->json);
                require(document["summary"]["matched"] == 0 && (document["summary"]["incomplete"].get<unsigned>() > 0 ||
                                                                !document["rejected_inputs"].empty()),
                        "Image fault silently changed type evidence or credited partial scope");
                for (const auto& scope : document["symbols"])
                    require(scope["state"] == "incomplete", "Image scope escaped refusal rollback");
                for (const auto& range : document["overview"])
                    require(range["state"] != "matched", "Partial image scope credited original coverage");
            }
            ++refused;
        }
        require(model.digest() == digest && model.mapping_digest() == mapping &&
                    model.work_stats().legacy_materializations == 0,
                "Image-scope failure changed or flattened the original revision");
    }
    require(refused && read_binary(fixture.local_comdat_path) == bytes && read_binary(fixture.pdb_path) == pdb_bytes &&
                (!archive_path || read_binary(*archive_path) == archive_bytes) &&
                d::image_mode_report(model, image, options).json == expected.json,
            "Image report failure changed input bytes or broke retry");
    std::cout << ("image mode " + std::to_string(mode) + " failure positions: ") << count << "; refused: " << refused
              << "; identical recoveries: " << recovered << '\n';
}
void replica_reports(const fs::path& root)
{
    testing::DiffReplicaFixture fixture(root/"replicas");
    const auto model=load_project_read_view(fixture.root);
    const auto digest=model.digest(),mapping=model.mapping_digest();
    const auto image=load_pe(fixture.image_path);
    const auto bytes=read_binary(fixture.object_path);
    d::ProjectReportOptions options;options.unit="b";options.rebuilt_object=fixture.object_path;
    const auto expected=d::project_report(model,image,options);
    require(expected.totals.analysis_complete && expected.totals.symbols==2 && expected.totals.denominator==11 &&
        !expected.threshold_ready,"No conservative replica-report baseline");
    failures([&]{
        const auto result=d::project_report(model,image,options);
        if(result.totals.analysis_complete) {
            require(result.json==expected.json && result.text==expected.text && !result.threshold_ready,
                "Recovered replica report changed advisory evidence, scores or missing-definition state");
            return true;
        }
        require(!result.threshold_ready && !result.totals.fully_matched &&
            result.totals.denominator==expected.totals.denominator && result.totals.data.target_bytes==4,
            "Replica-report refusal clipped original data or credited missing definitions");
        return false;
    },[&]{
        require(model.digest()==digest && model.mapping_digest()==mapping &&
            model.work_stats().legacy_materializations==0,"Replica-report refusal changed or flattened the mapping");
    });
    require(read_binary(fixture.object_path)==bytes && d::project_report(model,image,options).json==expected.json,
        "Replica-report refusal changed object bytes or broke retry");
}
void padding_reports(const fs::path& root)
{
    const auto directory=root/"padding";require(fs::create_directory(directory),"Cannot create padding failure fixture");
    testing::DiffPaddingFixture fixture(directory);
    const auto model=load_project_read_view(fixture.root);const auto image=load_pe(fixture.image_path);
    const auto digest=model.digest(),mapping=model.mapping_digest();
    d::ProjectReportOptions options;options.unit="unit";options.rebuilt_object=fixture.object_path;
    const auto saved=d::project_report(model,image,options);
    const auto packet=directory/"packet";export_project(load_project_snapshot(fixture.root),image,packet);
    const auto package=d::load_package(packet);const auto export_id=package.identity().export_id;
    const auto captured=d::package_report(package,options,&image);
    for(const auto* expected:{&saved,&captured})
        require(expected->totals.analysis_complete && !expected->threshold_ready && !expected->totals.extent_confirmed &&
                    expected->totals.denominator==13 && expected->totals.probable_padding_bytes==3 && expected->totals.strict_percent==100,
                "No complete conservative padding-report baseline");
    const auto unchanged=[&] {
        require(model.digest()==digest && model.mapping_digest()==mapping && model.work_stats().legacy_materializations==0 &&
                    package.identity().export_id==export_id,"Padding report refusal changed retained inputs");
    };
    for(bool from_package:{false,true}) {
        const auto& expected=from_package?captured:saved;
        failures([&] {
            const auto result=from_package?d::package_report(package,options,&image):d::project_report(model,image,options);
            if(result.totals.analysis_complete) {
                require(result.json==expected.json && result.text==expected.text && !result.threshold_ready,
                        "Recovered padding report lost policy, observations or extent uncertainty");
                return true;
            }
            require(!result.threshold_ready && !result.totals.fully_matched && result.totals.data.target_bytes==16 &&
                        result.totals.data.matched_bytes==0,"Padding refusal clipped known original coverage or credited partial analysis");
            return false;
        },unchanged);
    }
}
void tests(const fs::path& root)
{
    record_reports(root);
    typed_package_reports(root);
    image_reports(root);
    image_reports(root, 1);
    image_reports(root, 2);
    image_reports(root, 3);
    unit_type_reports(root);
    replica_reports(root);
    padding_reports(root);
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    const auto packet = root / "packet";
    export_project(load_project_snapshot(fixture.root), image, packet);
    const auto package = d::load_package(packet);
    d::ProjectReportOptions options;
    options.rebuilt_root = packet;
    const auto expected = d::package_report(package, options);
    const auto export_id = package.identity().export_id;
    const auto object_hash = package.object("unit").sha256();
    auto configured = fixture.project;
    DiffMask mask;
    mask.id = "review";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Reviewed source-report field";
    configured.diff_configuration = with_diff_mask({}, mask);
    const auto configured_root = root / "masked-project";
    save_project_new(configured, configured_root);
    const auto model = load_project_read_view(configured_root);
    d::ProjectReportOptions masked_options;
    masked_options.unit = "unit";
    masked_options.rebuilt_object = fixture.object_path;
    const auto masked_expected = d::project_report(model, image, masked_options);
    require(masked_expected.threshold_ready && masked_expected.effective_totals.has_value(),
            "No complete masked source baseline");
    failures(
        [&] {
            const auto result = d::project_report(model, image, masked_options);
            if (result.threshold_ready) {
                require(result.json == masked_expected.json && result.text == masked_expected.text,
                        "Recovered source mask report is incomplete or changed");
                return true;
            }
            require(!result.totals.analysis_complete && !result.totals.fully_matched &&
                        result.totals.code.target_bytes == 6 && result.totals.code.matched_bytes == 0,
                    "Source mask refusal credited or clipped unprocessed target");
            return false;
        },
        [&] {
            require(model.diff_configuration().masks()[0] == mask && model.work_stats().legacy_materializations == 0,
                    "Source mask failure mutated retained settings or flattened mapping");
        });

    const auto package_mask_expected =
        d::package_report(package, options, &image, nullptr, &configured.diff_configuration);
    require(package_mask_expected.threshold_ready && package_mask_expected.effective_totals.has_value(),
            "No complete masked package baseline");
    failures(
        [&] {
            const auto result = d::package_report(package, options, &image, nullptr, &configured.diff_configuration);
            if (result.threshold_ready) {
                require(result.json == package_mask_expected.json && result.text == package_mask_expected.text,
                        "Recovered masked package report changed or truncated output");
                return true;
            }
            require(!result.totals.analysis_complete && !result.totals.fully_matched &&
                        result.totals.code.target_bytes == 6 && result.totals.code.matched_bytes == 0,
                    "Masked package refusal credited incomplete coverage");
            return false;
        },
        [&] {
            require(package.identity().export_id == export_id && package.object("unit").sha256() == object_hash &&
                        configured.diff_configuration.masks()[0] == mask,
                    "Masked package fault mutated captured inputs");
        });

    failures(
        [&] {
            const auto parsed = d::load_package(packet);
            require(parsed.identity().export_id == export_id &&
                        parsed.symbol_info(parsed.select("unit", "entry")).owner == "entry",
                    "Package metadata changed after refusal");
            return true;
        },
        [&] {
            require(package.identity().export_id == export_id && package.object("unit").sha256() == object_hash,
                    "Package metadata admission mutated a retained capture");
        });
    failures(
        [&] {
            const auto result = d::package_report(package, options);
            if (result.threshold_ready) {
                require(result.json == expected.json && result.text == expected.text,
                        "Recovered report is incomplete or text was truncated");
                return true;
            }
            require(!result.totals.analysis_complete && !result.totals.fully_matched &&
                        result.totals.code.target_bytes == 6 && result.totals.code.matched_bytes == 0 &&
                        !result.text.empty(),
                    "Diagnostic refusal credited an incomplete or clipped target");
            return false;
        },
        [&] {
            require(package.identity().export_id == export_id && package.object("unit").sha256() == object_hash,
                    "Report failure mutated its input");
        });
}
} // namespace
int main(int argc, char** argv)
{
    try {
        std::cout << std::unitbuf;
        bool records_only = false, replicas_only = false, typed_only = false, image_only = false,
             unit_types_only = false;
        for (int argument = 1; argument < argc; ++argument) {
            if (std::string_view(argv[argument]) == "--records-only") records_only = true;
            else if (std::string_view(argv[argument]) == "--replicas-only") replicas_only=true;
            else if (std::string_view(argv[argument]) == "--typed-only")
                typed_only = true;
            else if (std::string_view(argv[argument]) == "--image-only")
                image_only = true;
            else if (std::string_view(argv[argument]) == "--unit-types-only")
                unit_types_only = true;
            else if (std::string_view(argv[argument]) == "--trace") trace_failures = true;
            else
                throw std::runtime_error("Expected --records-only, --replicas-only, --typed-only, --image-only, "
                                         "--unit-types-only or --trace");
        }
        const auto root =
            fs::temp_directory_path() /
            ("diffzilla-report-failures-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        require(fs::create_directory(root), "Cannot create report failure fixture");
        struct Cleanup {
            fs::path path;
            ~Cleanup()
            {
                std::error_code ec;
                fs::remove_all(path, ec);
            }
        } cleanup{root};
        if (unit_types_only)
            unit_type_reports(root);
        else if (image_only) {
            image_reports(root);
            image_reports(root, 1);
            image_reports(root, 2);
            image_reports(root, 3);
        } else if (typed_only)
            typed_package_reports(root);
        else if (replicas_only)
            replica_reports(root);
        else if (records_only) record_reports(root);
        else tests(root);
        std::cout << "diff_report_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "failure position " << failure_position << ": " << error.what() << '\n';
        return 1;
    }
}
