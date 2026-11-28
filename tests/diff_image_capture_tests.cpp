#include "diff_image_mode.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/project_read.hpp"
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
std::size_t row(const Json& json, std::string_view name)
{
    for (std::size_t i = 0; i < json.at("symbols").size(); ++i)
        if (json.at("symbols").at(i).at("name").get<std::string>() == name)
            return i;
    throw std::runtime_error("Missing captured fixture row");
}
template <class E = ValidationError, class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        work();
    } catch (const E&) {
        refused = true;
    }
    need(refused, "Expected capture refusal");
}
void code(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root, true);
    auto project = f.project;
    project.references.clear();
    const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; });
    need(section != project.sections.end(), "Missing observed-reference section");
    project.contributions.push_back({"value", "unit", section->id, Rva{0x2000}, 4, SectionKind::ReadOnlyData, 1});
    project.symbols.back().contribution_id = "value";
    project.symbols.back().size = 4;
    const auto path = root / "observed";
    save_project_new(project, path);
    const auto model = load_project_read_view(path);
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    const auto plain = d::image_mode_report(model, image, options);
    need(!plain.details.enabled(), "Default image report retained symbol payloads");
    options.detail_bytes = 64 * 1024 * 1024;
    auto captured = d::image_mode_report(model, image, options);
    const auto json = Json::parse(captured.json);
    const auto index = row(json, "Entry");
    auto symbol = captured.details.find(index);
    need(symbol && captured.json == plain.json && captured.text == plain.text,
         "Capture changed report measures or identity");
    need(captured.details.report_sha256() == sha256(captured.json) &&
             captured.details.retained_bytes() <= options.detail_bytes,
         "Capture lost manifest binding or exceeded its budget");
    need(json.at("symbols").at(index).at("observed_references") == 1 && symbol->target().references.size() == 1 &&
             symbol->target().references.front().state == d::ReferenceState::Observed,
         "Capture lost Mode B observed-reference normalization");
    const auto view = symbol->render();
    need(d::strict_score(view.result, false) == json.at("symbols").at(index).at("strict_percent").get<double>() &&
             view.result.rows.size() > 0 && view.target.native_symbol == "entry",
         "Captured code detail disagreed with overview");
    need(model.references().empty() && model.work_stats().legacy_materializations == 0,
         "Capture changed or flattened mapping");
    testing::PdbDiffFixture::write(f.object_path, std::vector<std::byte>(8));
    fs::remove(f.image_path);
    auto survivor = *symbol;
    symbol.reset();
    captured = {};
    NativeTaskControl callback;
    callback.progress = [&](const auto&) { survivor = {}; };
    const auto frozen = survivor.render(false, 8192, &callback);
    need(!survivor.valid() && d::strict_score(frozen.result, false) == d::strict_score(view.result, false) &&
             frozen.target.references.front().state == d::ReferenceState::Observed,
         "Rendering reread outputs or lost a handle during callbacks");
    refuses([&] { (void)survivor.render(); });
    refuses([&] { (void)d::ImageSymbolCapture{}.target(); });
    auto valid = plain.details.find(0);
    need(!valid, "Disabled collection returned an unrelated capture");
    options.detail_bytes = 1;
    refuses([&] { (void)d::image_mode_report(model, image, options); });
}
void provisional(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    auto bytes = read_binary(f.image_path);
    std::fill(bytes.begin() + 0x206, bytes.begin() + 0x210, std::byte{0x90});
    const auto image = parse_pe(bytes);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.contributions.front().size = 16;
    project.symbols.front().size.reset();
    const auto path = root / "inferred";
    save_project_new(project, path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.detail_bytes = 64 * 1024 * 1024;
    const auto report = d::image_mode_report(load_project_read_view(path), image, options);
    const auto json = Json::parse(report.json);
    const auto index = row(json, "Entry");
    const auto capture = report.details.find(index);
    need(json.at("symbols").at(index).at("extent") == "provisional" && capture && capture->target().size == 6,
         "Capture reconstructed a Mode A extent instead of the image provisional extent");
    const auto view = capture->render();
    // The original's own end, after its fill, equals the size the object records and every byte matches, so the
    // size is confirmed, in the frozen detail as in its row.
    need(view.result.strict_percent == 100 && view.result.extent_confirmed &&
             view.result.extent_settled_by == "sizes-and-bytes" &&
             json.at("symbols").at(index).at("extent_confirmed") == true,
         "Frozen provisional detail and its row disagree on a size both sides agree on");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    refuses<TaskCancelled>([&] { (void)capture->render(false, 8192, &control); });
    refuses([&] { (void)capture->render(false, 100001); });
}
void typed(const fs::path& root)
{
    fs::create_directories(root);
    testing::PdbDiffFixture f(root);
    const auto image = load_pe(f.image_path);
    const auto model = load_project_read_view(f.root);
    d::ImageModeOptions options;
    options.rebuilt_object = f.comdat_path;
    options.input_unit = "unit";
    options.type_servers = d::capture_unit_type_servers({{"unit", f.pdb_path}});
    options.detail_bytes = 64 * 1024 * 1024;
    const auto report = d::image_mode_report(model, image, options);
    const auto json = Json::parse(report.json);
    const auto index = row(json, "_record");
    const auto capture = report.details.find(index);
    need(bool(capture), "Missing typed capture");
    auto archive_options = options;
    archive_options.rebuilt_object = f.library_path;
    archive_options.archive_member = "name:unit.obj";
    const auto archived = d::image_mode_report(model, image, archive_options);
    const auto archive_json = Json::parse(archived.json);
    const auto member = archived.details.find(row(archive_json, "_record"));
    need(member && archive_json.at("inputs").at(0).at("member_identity").is_string() &&
             !archive_json.at("inputs").at(0).at("archive_sha256").get<std::string>().empty(),
         "Archive capture lost its manifest member identity");
    testing::PdbDiffFixture::write(f.library_path, std::vector<std::byte>(8));
    fs::remove(f.pdb_path);
    testing::PdbDiffFixture::write(f.comdat_path, std::vector<std::byte>(8));
    const auto record = capture->render(), allocation = capture->render(true);
    const auto archived_view = member->render();
    need(archived_view.base.debug_type && archived_view.result.strict_percent == 100,
         "Archived detail reopened its replaced container or removed PDB");
    need(record.record_selected && record.target.size == 12 && record.base.size == 12 && record.base.debug_type &&
             record.result.strict_percent == 100 && record.records &&
             record.records->inputs.base().trailing_size() == 20,
         "Frozen typed detail lost PDB evidence or its independent allocation tail");
    need(!allocation.record_selected && allocation.target.size == 12 && allocation.base.size == 32 &&
             allocation.result.strict_percent == 37.5 && capture->base().size == 32,
         "Full-allocation detail did not preserve overview allocation measures");
}
// Per-row options are a prerequisite for image-wide binding. These fixtures
// exercise frozen rendering without giving the builder a path or a live model.
void resolved_options()
{
    d::SymbolInput target, base;
    target.name = base.name = "Immediate";
    target.storage = base.storage = d::Storage::Code;
    target.size = base.size = 6;
    target.extent_source = base.extent_source = d::ExtentSource::Mapping;
    target.bytes = {std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    base = target;
    base.bytes[1] = std::byte{2};
    d::CompareOptions defaults, masked;
    masked.mask_settings_resolved = true;
    masked.target_masks = {{1, 4}};
    masked.toolchain = "msvc6";
    d::ImageCaptureBuilder builder(64 * 1024 * 1024, defaults);
    auto left = target, right = base;
    builder.add(0, std::move(left), std::move(right), {}, &masked);
    // Reuse and mutate the same options storage between symbols.
    masked.target_masks = {{5, 1}};
    masked.toolchain = "msvc5";
    left = target;
    right = base;
    builder.add(1, std::move(left), std::move(right), {}, &masked);
    left = target;
    right = base;
    builder.add(2, std::move(left), std::move(right), {});
    defaults.criteria.name = false;
    masked.target_masks.clear();
    masked.toolchain.clear();
    auto captures = builder.finish("frozen scoped options");
    const auto first = captures.find(0), second = captures.find(1), ordinary = captures.find(2);
    need(first && second && ordinary, "Missing per-row options capture");
    const auto a = first->render(), b = second->render(), raw = ordinary->render();
    need(first->options().target_masks == std::vector<d::MaskSpan>{{1, 4}} && first->options().toolchain == "msvc6" &&
             second->options().toolchain == "msvc5" && ordinary->options().criteria.name &&
             ordinary->options().target_masks.empty(),
         "Capture borrowed mutable or another row's options");
    need(d::strict_score(a.result, true) == 100 && d::strict_score(a.result, false).value_or(100) < 100 &&
             d::strict_score(b.result, true).value_or(100) < 100 &&
             d::strict_score(raw.result, false) == d::strict_score(a.result, false),
         "Per-row options changed raw scores or leaked masks across symbols");
    // Capture a null effective denominator without manufacturing 100% credit.
    d::CompareOptions all;
    all.mask_settings_resolved = true;
    all.target_masks = {{0, 6}};
    d::ImageCaptureBuilder excluded(64 * 1024 * 1024, {});
    left = target;
    right = base;
    excluded.add(0, std::move(left), std::move(right), {}, &all);
    need(!d::strict_score(excluded.finish("excluded").find(0)->render().result, true),
         "Frozen all-excluded comparison claimed a percentage");
    // Budget omission charges the options before moving either input. A larger
    // mask vector cannot displace an already retained row or change its scores.
    d::ImageCaptureBuilder bounded(4096, {});
    all.target_masks.assign(4096, {1, 4});
    left = target;
    right = base;
    bounded.add(0, std::move(left), std::move(right), {}, &all);
    const auto omitted = bounded.finish("budget");
    need(omitted.size() == 0 && omitted.retained_bytes() <= 4096 && left.bytes == target.bytes &&
             right.bytes == base.bytes,
         "Over-budget options were retained or moved inputs before refusal");
}
void typed_resolved_options(const fs::path& root)
{
    fs::create_directories(root);
    testing::PdbDiffFixture f(root);
    d::ImageModeOptions options;
    options.rebuilt_object = f.local_comdat_path;
    options.detail_bytes = 64 * 1024 * 1024;
    const auto report = d::image_mode_report(load_project_read_view(f.root), load_pe(f.image_path), options);
    const auto captured = report.details.find(row(Json::parse(report.json), "_record"));
    need(bool(captured), "Missing typed mask fixture capture");
    auto target = captured->target(), base = captured->base();
    target.bytes[4] = std::byte{0x19};
    base.bytes[4] = std::byte{0x27};
    base.bytes[20] = std::byte{0x33};
    const auto scopes = d::DataRecordPair::capture(target, base, {});
    need(scopes && scopes->record_view_available(), "Missing typed record scope");
    d::CompareOptions resolved;
    resolved.mask_settings_resolved = true;
    resolved.target_masks = {{4, 1}};
    resolved.base_masks = {{20, 1}};
    const auto expected = d::compare_data_record_pair(*scopes, resolved);
    d::ImageCaptureBuilder builder(64 * 1024 * 1024, {});
    builder.add(0, std::move(target), std::move(base), scopes, &resolved);
    resolved.target_masks.clear();
    resolved.base_masks = {{0, 32}};
    auto capture = *builder.finish("typed masked options").find(0);
    NativeTaskControl callback;
    callback.progress = [&](const auto&) { capture = {}; };
    const auto record = capture.render(false, 8192, &callback);
    need(!capture.valid() && record.record_selected && record.records && record.result.masked &&
             d::strict_score(record.result, true) == d::strict_score(expected.record, true) &&
             record.result.masked->base_masked_bytes == 0 && record.result.masked->target_masked_bytes == 1 &&
             record.records->allocation.masked && record.records->allocation.masked->base_masked_bytes == 1 &&
             d::strict_score(record.records->allocation, true) == d::strict_score(expected.allocation, true),
         "Frozen logical/allocation masks were not independently sliced or survived callback mutation incorrectly");
}
void budget(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.symbols.clear();
    std::vector<diffzilla::Symbol> symbols;
    for (int i = 0; i < 10; ++i) {
        const auto id = "entry-" + std::to_string(i), name = "Name" + std::to_string(i);
        auto symbol = f.project.symbols.front();
        symbol.id = id;
        symbol.name = name;
        project.symbols.push_back(symbol);
        symbols.push_back({id, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6});
    }
    const auto path = root / "aliases";
    save_project_new(project, path);
    Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    const auto object = emit_coff(ExportPlan({code}, symbols, {}));
    testing::PdbDiffFixture::write(f.object_path, object.bytes);
    const auto model = load_project_read_view(path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.detail_bytes = 64 * 1024 * 1024;
    const auto full = d::image_mode_report(model, image, options);
    need(full.details.size() == 10 && full.details.retained_bytes() > 4096,
         "Fixture did not capture ten distinct rows");
    options.detail_bytes = full.details.retained_bytes() - 1;
    const auto limited = d::image_mode_report(model, image, options);
    need(limited.json == full.json && limited.text == full.text && limited.details.size() < full.details.size() &&
             limited.details.retained_bytes() <= options.detail_bytes,
         "Detail budget changed scores or retained too much");
    need(!limited.details.find(999999), "Missing row returned a different symbol");
    options.detail_bytes = 512 * 1024 * 1024 + 1;
    refuses([&] { (void)d::image_mode_report(model, image, options); });
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"code", [] { ::diffzilla::test::TempDir root; code(root.path() / "code"); }},
        {"provisional", [] { ::diffzilla::test::TempDir root; provisional(root.path() / "provisional"); }},
        {"typed", [] { ::diffzilla::test::TempDir root; typed(root.path() / "typed"); }},
        {"budget", [] { ::diffzilla::test::TempDir root; budget(root.path() / "budget"); }},
        {"resolved_options", resolved_options},
        {"typed_resolved_options", [] { ::diffzilla::test::TempDir root; typed_resolved_options(root.path() / "typed-masked"); }},
    });
}
