#include "diff_image_mode.hpp"
#include "diff_fixture.hpp"
#include "diff_record_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_rebuilt_input.hpp"
#include "diffzilla/edit.hpp"
#include "revision_editor.hpp"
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
const Json& entry(const Json& report)
{
    for (const auto& row : report.at("symbols"))
        if (row.at("name") == "Entry")
            return row;
    throw std::runtime_error("Missing image mask row");
}
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
void run(const fs::path& directory)
{
    testing::DiffFixture f(directory);
    const auto image = load_pe(f.image_path);
    auto raw = read_binary(f.object_path);
    auto object = d::parse_coff(raw);
    const auto index = *d::find_definition(object, "Entry");
    const auto section = *object.symbols()[index].section;
    const auto offset = object.sections()[section].raw_offset + object.symbols()[index].value;
    raw.at(offset + 1) = std::byte{2};
    write(f.object_path, raw);
    DiffMask mask;
    mask.id = "immediate";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Reviewed synthetic immediate";
    const auto root = directory / "masked";
    auto project = f.project;
    project.diff_configuration = with_diff_mask({}, mask);
    save_project_new(project, root);
    auto model = load_project_read_view(root);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.detail_bytes = 64 * 1024 * 1024;
    const auto unbound = Json::parse(d::image_mode_report(model, image, options).json);
    need(entry(unbound).at("analysis_complete") == true && entry(unbound).at("effective_state") == "differing" &&
             unbound.at("masking").at("resolved_own_target_bytes") == 0,
         "Unbound input inherited the selected target's unit mask");
    options.input_unit = "unit";
    auto report = d::image_mode_report(model, image, options);
    const auto masked = Json::parse(report.json);
    const auto& row = entry(masked);
    need(row.at("strict_percent").get<double>() < 100 && row.at("effective_strict_percent") == 100 &&
             row.at("state") == "differing" && row.at("effective_state") == "masked-match" &&
             masked.at("summary").at("matched") == 0 &&
             masked.at("summary").at("effective_states").at("masked_match") == 1 &&
             masked.at("summary").at("overview_bytes").at("differing").get<unsigned>() >= 6,
         "Listed masks changed raw state, exact progress or original coverage");
    need(masked.at("schema_version") == d::image_mode_report_version &&
             masked.at("capabilities").at("listed_masks") == true &&
             masked.at("capabilities").at("image_headers") == false &&
             masked.at("masking").at("resolved_own_target_bytes") == 1 &&
             masked.at("masking").at("definitions").at(0).at("note") == mask.note &&
             row.at("mask_binding").at("target").at("applied").at(0).at("id") == mask.id,
         "Image report omitted listed-mask capability, counts or decision provenance");
    need(masked.at("capabilities").at("effective_image_overview") == true &&
             masked.at("summary").at("effective_overview_bytes").at("excluded") == 1 &&
             masked.at("summary").at("effective_overview_bytes").at("matching") == 5 &&
             row.at("captured_target_rva") == 0x1000,
         "Image coverage lost real geometry or failed to partition remaining matching bytes");
    const auto capture = report.details.find(0);
    need(capture && capture->options().target_masks == std::vector<d::MaskSpan>{{1, 1}} &&
             d::strict_score(capture->render().result, true) == 100 &&
             d::strict_score(capture->render().result, false).value_or(100) < 100,
         "Image detail did not retain the report's resolved options");
    options.masks = false;
    const auto disabled = Json::parse(d::image_mode_report(model, image, options).json);
    need(entry(disabled).at("effective_strict_percent") == entry(disabled).at("strict_percent") &&
             disabled.at("settings_sha256") != masked.at("settings_sha256") &&
             disabled.at("project") == masked.at("project") && disabled.at("overview") == masked.at("overview"),
         "Mask override changed mapping/raw coverage or failed to change settings identity");
    need(disabled.at("summary").at("effective_overview_bytes").at("excluded") == 0 &&
             disabled.at("summary").at("effective_overview_bytes").at("differing") == 6,
         "Ignore masks kept physical exclusions");
    auto snapshot = load_project_snapshot(root);
    detail::RevisionEditor editor(snapshot);
    mask.offset = 0;
    mask.size = 6;
    editor.update_diff_configuration("All excluded", with_diff_mask({}, mask));
    options.masks.reset();
    const auto all = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(entry(all).at("effective_strict_percent").is_null() && entry(all).at("effective_state") == "all-masked" &&
             entry(all).at("state") == "differing",
         "All-excluded image row claimed a verified percentage");
    need(all.at("summary").at("effective_overview_bytes").at("excluded") == 6 &&
             all.at("summary").at("effective_overview_bytes").at("matching") == 0,
         "All-excluded image coverage received matching credit");
    auto limited = options;
    limited.max_coverage_rows = 1;
    bool refused = false;
    try {
        (void)d::image_mode_report(model, image, limited);
    } catch (const ExportLimitError&) {
        refused = true;
    }
    need(refused, "Image coverage row budget silently truncated its partition");
    auto archive_bytes = std::vector<std::byte>{std::byte{'!'}, std::byte{'<'}, std::byte{'a'}, std::byte{'r'},
                                                std::byte{'c'}, std::byte{'h'}, std::byte{'>'}, std::byte{'\n'}};
    testing::archive_append(archive_bytes, "unit.obj/", raw);
    const auto archive = d::parse_archive(archive_bytes);
    const auto library = directory / "masked.lib";
    write(library, archive_bytes);
    mask.unit.clear();
    mask.symbol.clear();
    mask.location = DiffMaskLocation::File;
    mask.side = DiffMaskSide::Base;
    mask.offset = archive.members()[0].data_offset + offset + 1;
    mask.size = 1;
    auto archive_project = f.project;
    archive_project.diff_configuration = with_diff_mask({}, mask);
    const auto archive_root = directory / "archive-project";
    save_project_new(archive_project, archive_root);
    options.rebuilt_object = library;
    options.archive_member = "name:unit.obj";
    const auto archived = d::image_mode_report(load_project_read_view(archive_root), image, options);
    const auto archived_json = Json::parse(archived.json);
    const auto& bound = entry(archived_json).at("mask_binding");
    need(bound.at("base_file_offset") == archive.members()[0].data_offset + offset &&
             bound.at("base_input_sha256") == archive.sha256() &&
             bound.at("base_member_identity") == archive.members()[0].identity &&
             entry(archived_json).at("effective_strict_percent") == 100 &&
             archived_json.at("masking").at("resolved_own_base_bytes") == 1,
         "Image archive mask used payload-relative coordinates or lost physical provenance");
    fs::remove(library);
    fs::remove(f.image_path);
    write(f.object_path, std::vector<std::byte>(8));
    need(d::strict_score(archived.details.find(0)->render().result, true) == 100 &&
             d::strict_score(capture->render().result, true) == 100 && model.work_stats().legacy_materializations == 0,
         "Frozen masked detail reread outputs or materialized the model");
}
void aliases(const fs::path& directory)
{
    fs::create_directory(directory);
    testing::DiffFixture f(directory);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.symbols[0].name = "MappedWhole";
    project.symbols.push_back(
        {"alias", "MappedAlias", {}, "code", Rva{0x1001}, SymbolBinding::External, SymbolKind::Function, 5});
    DiffMask mask;
    mask.id = "parent";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.side = DiffMaskSide::Base;
    mask.note = "Parent mask must clip into its physical alias";
    auto config = with_diff_mask({}, mask);
    config = with_diff_pair(config, "unit", "entry", "Entry");
    config = with_diff_pair(config, "unit", "alias", "Alias");
    project.diff_configuration = config;
    const auto path = directory / "aliases";
    save_project_new(project, path);
    auto body = image.read(Rva{0x1000}, 6);
    body[1] = std::byte{2};
    const auto coff = emit_coff(
        ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
                   {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                    {"alias", "Alias", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 1}, 5}},
                   {}));
    write(f.object_path, coff.bytes);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    const auto model = load_project_read_view(path);
    const auto report = Json::parse(d::image_mode_report(model, image, options).json);
    const auto alias =
        std::ranges::find_if(report.at("symbols"), [](const auto& row) { return row.at("name") == "Alias"; });
    need(alias != report.at("symbols").end() && alias->at("pairing_rule") == "saved" &&
             alias->at("symbol_id") == "alias" &&
             alias->at("mask_binding").at("base").at("applied").at(0).at("offset") == 0 &&
             report.at("masking").at("resolved_own_base_bytes") == 1,
         "Reviewed parent pairing did not supply a clipped alias anchor or counted physical bytes twice");
    detail::RevisionEditor editor(load_project_snapshot(path));
    auto stale_files = config.files();
    stale_files["diff/pairs.csv"] =
        "id,unit,target,base_symbol\nparent-pair,unit,absent,Entry\nalias-pair,unit,alias,Alias\n";
    editor.update_diff_configuration("Stale parent pair", parse_diff_configuration(stale_files));
    const auto stale = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    const auto stale_alias =
        std::ranges::find_if(stale.at("symbols"), [](const auto& row) { return row.at("name") == "Alias"; });
    need(stale_alias != stale.at("symbols").end() && stale_alias->at("mask_binding").at("base").at("applied").empty() &&
             stale.at("masking").at("resolved_own_base_bytes") == 0,
         "A stale image pair silently supplied a raw-name mask anchor");
}
std::string effective_at(const Json& report, std::uint64_t address)
{
    for (const auto& part : report.at("effective_overview")) {
        const auto begin = part.at("rva").get<std::uint64_t>(), size = part.at("size").get<std::uint64_t>();
        if (address >= begin && address - begin < size)
            return part.at("state").get<std::string>();
    }
    throw std::runtime_error("Missing effective overview address");
}
void required_copies(const fs::path& directory)
{
    fs::create_directory(directory);
    testing::DiffFixture f(directory);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    DiffMask mask;
    mask.id = "only-first-copy";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "First emission only";
    project.diff_configuration = with_diff_mask({}, mask);
    const auto root = directory / "mapping";
    save_project_new(project, root);
    auto body = image.read(Rva{0x1000}, 6);
    body[1] = std::byte{2};
    Section section{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
    const auto object = emit_coff(ExportPlan(
        {section}, {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}},
        {}));
    const auto inputs = directory / "inputs";
    fs::create_directory(inputs);
    // Rebuilt COMDAT fixture: the production comparison emitter deliberately
    // refuses generic COMDAT requests. Do not weaken that export contract.
    auto comdat = object.bytes;
    const auto parsed = d::parse_coff(comdat);
    const auto section_symbol = std::ranges::find_if(parsed.symbols(), [](const auto& s) { return s.section_symbol; });
    need(section_symbol != parsed.symbols().end(), "Missing fixture section auxiliary");
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n) table |= std::to_integer<std::uint32_t>(comdat.at(8+n)) << (8*n);
    comdat.at(20 + 37) |= std::byte{0x10};
    comdat.at(table + section_symbol->raw_index * 18 + 18 + 14) = std::byte{2};
    write(inputs / "unit.obj", comdat);
    write(inputs / "other.obj", comdat);
    const auto snapshot = load_project_snapshot(root);
    detail::RevisionEditor editor(snapshot);
    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    const auto mixed = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(mixed.at("summary").at("effective_overview_bytes").at("excluded") == 0 &&
             mixed.at("summary").at("effective_overview_bytes").at("differing") == 6 &&
             mixed.at("masking").at("resolved_own_target_bytes") == 1 &&
             mixed.at("summary").at("effective_states").at("masked_match") == 1 &&
             mixed.at("summary").at("ownership_disagreements") == 0,
         "One masked COMDAT copy hid an unmasked required copy or inflated physical coverage");
    mask.unit.clear();
    editor.update_diff_configuration("Mask both captured copies", with_diff_mask({}, mask));
    const auto both = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(both.at("summary").at("effective_overview_bytes").at("excluded") == 1 &&
             both.at("summary").at("effective_overview_bytes").at("matching") == 5 &&
             both.at("summary").at("matched") == 0 && both.at("overview") == mixed.at("overview"),
         "Overlapping masks were counted twice or promoted raw exact progress");
}
void projected_base_mask(const fs::path& directory)
{
    fs::create_directory(directory);
    testing::DiffFixture f(directory);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    DiffMask mask;
    mask.id = "inserted-nop";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 0;
    mask.size = 1;
    mask.side = DiffMaskSide::Base;
    mask.note = "Explicitly excluded insertion";
    auto config = with_diff_mask({}, mask);
    mask.id = "changed-immediate";
    mask.offset = 2;
    mask.note = "Immediate after the insertion";
    project.diff_configuration = with_diff_mask(config, mask);
    const auto root = directory / "mapping";
    save_project_new(project, root);
    auto body = image.read(Rva{0x1000}, 6);
    body[1] = std::byte{2};
    body.insert(body.begin(), std::byte{0x90});
    const auto object = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 7}}, {}));
    write(f.object_path, object.bytes);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    const auto report = Json::parse(d::image_mode_report(load_project_read_view(root), image, options).json);
    need(report.at("masking").at("resolved_own_target_bytes") == 0 &&
             report.at("masking").at("resolved_own_base_bytes") == 2 &&
             report.at("summary").at("effective_overview_bytes").at("excluded") == 1 &&
             effective_at(report, 0x1001) == "excluded" && effective_at(report, 0x1002) == "matching",
         "Base masks used byte-index coincidence instead of actual alignment projection");
}
void allocation_tail(const fs::path& directory)
{
    testing::DiffRecordFixture f(directory);
    const auto image = load_pe(f.image_path);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    DiffMask mask;
    mask.id = "tail";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 20;
    mask.size = 4;
    mask.note = "Explicit original context exclusion";
    editor.update_diff_configuration("Tail exclusion", with_diff_mask({}, mask));
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    const auto report = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(effective_at(report, 0x2100) == "matching" && effective_at(report, 0x2110) == "differing" &&
             effective_at(report, 0x2114) == "excluded" && effective_at(report, 0x2118) == "differing" &&
             report.at("summary").at("effective_overview_bytes").at("matching") == 16 &&
             report.at("summary").at("effective_overview_bytes").at("excluded") == 4 &&
             report.at("summary").at("effective_overview_bytes").at("differing") == 12,
         "Logical record slicing hid, promoted or misplaced an unclassified allocation tail");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", [] { ::diffzilla::test::TempDir root; run(root.path()); }},
        {"aliases", [] { ::diffzilla::test::TempDir root; aliases(root.path() / "aliases-case"); }},
        {"required_copies", [] { ::diffzilla::test::TempDir root; required_copies(root.path() / "copies-case"); }},
        {"projected_base_mask", [] { ::diffzilla::test::TempDir root; projected_base_mask(root.path() / "projection-case"); }},
        {"allocation_tail", [] { ::diffzilla::test::TempDir root; allocation_tail(root.path() / "tail-case"); }},
    });
}
