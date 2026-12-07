#include "create_module_move_fixture.hpp"
#include "diff_image_figures.hpp"
#include "diff_locate.hpp"
#include "diff_object_order.hpp"
#include "diff_replica_fixture.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "test_case.hpp"
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace diffzilla::diff
{
std::uint64_t locate_decode_work() noexcept;
std::uint64_t image_missing_extent_work() noexcept;
std::uint64_t owner_move_validation_work() noexcept;
} // namespace diffzilla::diff
namespace
{
using namespace create_module_testing;
struct Scene
{
    diffzilla::test::TempDir temp;
    Original original{temp.path()};
    std::filesystem::path root = temp.path() / "project", objects = temp.path() / "objects";
    PeImage image = parse_pe(original.bytes);
    ProjectReadView model;
    void open()
    {
        image = parse_pe(original.bytes);
        original.project.image.sha256 = image.sha256();
        save_project_new(original.project, root);
        model = load_project_read_view(root);
        std::filesystem::create_directories(objects);
    }
    d::ImageModeReport run(bool one = false)
    {
        d::ImageModeOptions options;
        if (one)
            options.rebuilt_object = objects / "a.obj";
        else
            options.rebuilt_root = objects;
        return d::image_mode_report(model, image, options);
    }
};
const Json &named(const Json &report, std::string_view name)
{
    for (const auto &row : report.at("symbols"))
        if (row.at("name").get<std::string>() == name)
            return row;
    throw std::runtime_error("Missing row " + std::string(name));
}
TEST_CASE(bl1_unsized_ten_elements_cannot_become_eight)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    p.modules = {{"old", "Old", "old.obj", "modules/old.toml"}, {"new", "New", "yours.obj", "modules/new.toml"}};
    const auto section = std::ranges::find_if(p.sections, [](const auto &s) { return s.start.value == 0x3000; })->id;
    p.contributions = {
        {"array", "old", section, Rva{0x3000}, 64, SectionKind::Data, 1, false, "fixture:size-from-object"},
        {"tail-allocation", "old", section, Rva{0x3040}, 32, SectionKind::Data, 1}};
    p.symbols = {{"t", "_t", {}, "array", Rva{0x3020}, SymbolBinding::External, SymbolKind::Data, {}},
                 {"u", "_u", {}, "tail-allocation", Rva{0x3048}, SymbolBinding::External, SymbolKind::Data, 4}};
    for (unsigned n = 0; n < 10; ++n)
        f.original.put_word(0x3020 + 4 * n, n + 1);
    p.schema_version = 3;
    p.required_features["create-module"] = 1;
    auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
    {
        p.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"}, {}});
        source = std::prev(p.extra_tables.end());
    }
    source->rows.push_back({"fixture", "Synthetic borrowed source", sha256("borrowed array"), "1"});
    p.extra_tables.push_back({"evidence/created.csv",
                              {"id", "kind", "entity", "source", "record", "detail"},
                              {{"created", "create-module-v1", "old", "fixture", "1", "{}"}}});
    p.diff_configuration = with_diff_build_paths({}, DiffBuildPaths{{}, "../objects"});
    f.open();
    Bytes bytes;
    for (auto b : f.image.read(Rva{0x3020}, 32))
        bytes.push_back(b);
    testing::PdbDiffFixture::write(f.objects / "yours.obj",
                                   coff({{".data", bytes, data_flags, {}}}, {{"_t", 0, 1, 2}}));
    ProjectEditor editor(load_project_snapshot(f.root));
    d::ImageModeOptions options;
    options.rebuilt_root = f.objects;
    const auto captured =
        d::collect_create_module(ProjectReadView::retain(editor.retain_revision()), f.image, options).inputs;
    const auto &t = captured.create_module_capture()->objects[0].symbols()[0];
    need(t.symbol == "t" && t.size == 32 && t.extent == d::ExtentSource::FromObject && t.complete == true,
         "Fixture must capture a complete borrowed 32-byte end");
    std::string reason;
    try
    {
        d::move_symbol_owner(editor, f.image, captured, "object:yours.obj", "t");
    }
    catch (const ValidationError &e)
    {
        reason = e.what();
    }
    need(reason == "Data size is unconfirmed. Review its size before moving its owner.",
         "Borrowed data end was accepted: " + reason);
    need(editor.draft().symbols[0].contribution_id == "array" && editor.draft().contributions.size() == 2,
         "Refusal changed the mapping");
    const auto reopened = f.temp.path() / "reopened";
    save_project_new(editor.draft(), reopened);
    auto model = load_project_read_view(reopened);
    const auto report = Json::parse(d::image_mode_report(model, f.image, options).json);
    need(named(report, "_t").at("extent_confirmed") == false, "Eight elements became Exact after reopen");
}
TEST_CASE(bl1_move_preserves_every_fragment_provenance)
{
    owner_move_testing::Fixture f;
    f.editor->apply("Synthetic borrowed allocation", [](Project &p) {
        std::ranges::find(p.contributions, std::string("whole"), &Contribution::id)->provenance =
            "fixture:size-from-object";
        p.schema_version = 3;
        p.required_features["create-module"] = 1;
        p.extra_tables.push_back({"evidence/created.csv",
                                  {"id", "kind", "entity", "source", "record", "detail"},
                                  {{"created", "create-module-v1", "old", "fixture", "1", "{}"}}});
        auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
        if (source == p.extra_tables.end())
        {
            p.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"}, {}});
            source = std::prev(p.extra_tables.end());
        }
        source->rows.push_back({"fixture", "Synthetic source", sha256("fragment source"), "1"});
    });
    const auto capture = f.collect();
    need(d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen"),
         "Proven function move failed");
    unsigned fragments = 0;
    for (const auto &c : f.editor->draft().contributions)
        if (c.id != "other")
        {
            ++fragments;
            need(c.provenance == "fixture:size-from-object", "A split lost its provenance");
        }
    need(fragments == 2, "Unexpected split geometry");
    save_project_new(f.editor->draft(), f.base / "reopened");
    (void)load_project_read_view(f.base / "reopened");
}
TEST_CASE(bl2_debug_self_and_nonloaded_relocations_do_not_refer)
{
    Scene f;
    f.original.project.symbols.clear();
    f.open();
    auto quiet = body({0xe8, 0, 0, 0, 0, 0xc3});
    const auto debug = body({0, 0, 0, 0, 0, 0, 0, 0});
    testing::PdbDiffFixture::write(f.objects / "a.obj", coff({{".text$q", quiet, text_flags | 0x1000, {{1, 0, rel32}}},
                                                              {".debug$S", debug, 0x42300040, {{0, 0, 11}, {4, 1, 10}}},
                                                              {".debug$T", debug, 0x42300040, {{0, 0, 6}}},
                                                              {".debug$F", debug, 0x42300040, {{0, 0, 6}}},
                                                              {".debug$P", debug, 0x42300040, {{0, 0, 6}}},
                                                              {".info", debug, 0x40000240, {{0, 0, 6}}},
                                                              {".discard", debug, 0x42000040, {{0, 0, 6}}},
                                                              {".removed", debug, 0x40000840, {{0, 0, 6}}},
                                                              {".unloaded", debug, 0x40, {{0, 0, 6}}},
                                                              {".data", body({0, 0, 0, 0}), data_flags, {}}},
                                                             {{"Quiet", 0, 1, 2, 0x20}, {"Other", 0, 10, 2}}));
    const auto report = Json::parse(f.run().json);
    need(named(report, "Quiet").at("referenced_in_objects") == false, "Debug/self metadata claimed a live reference");
    need(named(report, "Quiet").at("diagnostics") == Json::array({"No pair. Nothing in your objects refers to it."}),
         "Wrong No pair words");
}
TEST_CASE(bl2_private_names_in_other_objects_are_distinct)
{
    Scene f;
    f.original.project.symbols.clear();
    f.open();
    testing::PdbDiffFixture::write(f.objects / "a.obj",
                                   coff({{".data", body({0, 0, 0, 0}), data_flags, {}}}, {{"Private", 0, 1, 3}}));
    testing::PdbDiffFixture::write(f.objects / "b.obj",
                                   coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{4, 0, 6}}}},
                                        {{"Private", 0, 1, 3}, {"User", 4, 1, 3}}));
    const auto report = Json::parse(f.run().json);
    for (const auto &row : report.at("symbols"))
        if (row.at("name") == "Private")
            need(row.at("referenced_in_objects") == (row.at("input") == "b.obj"),
                 "Another object's static borrowed reference evidence");
}
TEST_CASE(s1_now_paired_mark_is_unused_and_counted_normally)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    f.original.put(0x1000, {0xb8, 1, 0, 0, 0, 0xc3});
    p.symbols.push_back({"helper", "Helper", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6});
    p.diff_configuration = with_diff_own(with_diff_build_paths({}, DiffBuildPaths{{}, "../objects"}), "object:a.obj",
                                         "Helper", "User mark");
    f.open();
    testing::PdbDiffFixture::write(
        f.objects / "a.obj",
        coff({{".text", body({0xb8, 1, 0, 0, 0, 0xc3}), text_flags, {}}}, {{"Helper", 0, 1, 2, 0x20}}));
    const auto report = Json::parse(f.run().json);
    const auto &row = named(report, "Helper");
    need(row.value("own", false) == false && row.at("strict_percent") == 100.0, "A stale mark hid a pair");
    need(report.at("unused_own").size() == 1 && report.at("unused_own")[0].at("object") == "object:a.obj" &&
             report.at("unused_own")[0].at("symbol") == "Helper",
         "Paired mark was silently consumed");
    need(report.at("summary").at("marked_not_in_original") == 0 &&
             report.at("summary").at("measured").at("confirmed") == 1 &&
             report.at("summary").at("not_in_any_object").at("functions") == 0,
         "Paired mark corrupted figures");
}
TEST_CASE(s2_multiple_and_ambiguous_definitions_are_unscored_not_missing)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    for (unsigned n = 0; n < 3; ++n)
        p.symbols.push_back({"f" + std::to_string(n),
                             "F" + std::to_string(n),
                             {},
                             {},
                             Rva{0x1000 + 16 * n},
                             SymbolBinding::External,
                             SymbolKind::Function,
                             6});
    f.open();
    auto names = detail::shared_named_index(f.model, f.image);
    Json rows = Json::array(
        {{{"input", "a.obj"}, {"name", "F0"}, {"state", "several-objects"}, {"candidates", {"f0"}}, {"kind", "code"}},
         {{"input", "a.obj"},
          {"name", "Ambiguous"},
          {"state", "ambiguous"},
          {"candidates", {"f1", "f2"}},
          {"kind", "code"}}});
    Json inputs = Json::array({{{"path", "a.obj"}, {"module_id", nullptr}}}), summary = Json::object();
    d::add_image_figures(f.model, f.image, *names, rows, inputs, summary, [](const auto &) { return false; }, nullptr);
    need(summary.at("not_in_any_object").at("functions") == 0 && summary.at("not_in_any_object").at("bytes") == 0,
         "Definitions were counted as missing");
    need(summary.at("measured").at("functions") == 3 && summary.at("measured").at("unscored") == 3 &&
             summary.at("measured").at("code_bytes") == 18,
         "Ambiguous definitions gained a score or vanished");
}
TEST_CASE(s2_two_objects_defining_a_name_agree_with_not_built)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    p.modules.clear();
    p.symbols.push_back({"init", "Init", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6});
    f.open();
    const auto obj = coff({{".text", body({0xb8, 1, 0, 0, 0, 0xc3}), text_flags, {}}}, {{"Init", 0, 1, 2, 0x20}});
    for (auto name : {"a.obj", "b.obj"})
        testing::PdbDiffFixture::write(f.objects / name, obj);
    const auto report = Json::parse(f.run().json);
    need(report.at("symbols")[0].at("state") == "several-objects" && report.at("not_built").empty(),
         "Fixture did not express two competing definitions");
    need(report.at("summary").at("not_in_any_object").at("functions") == 0 &&
             report.at("summary").at("measured").at("unscored") == 1,
         "Competing definition was reported missing");
}
TEST_CASE(s3_foreign_comdat_is_neither_anchor_nor_intruder)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    p.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    const auto section = p.sections[0].id;
    for (auto [id, rva, owner] : {std::tuple{"S", 0x1040u, "a"}, std::tuple{"A", 0x1050u, "a"},
                                  std::tuple{"X", 0x1100u, "b"}, std::tuple{"Y", 0x1110u, "b"}})
    {
        p.contributions.push_back({std::string(id) + "-bytes", owner, section, Rva{rva}, 6, SectionKind::Code, 1});
        p.symbols.push_back(
            {id, id, {}, std::string(id) + "-bytes", Rva{rva}, SymbolBinding::External, SymbolKind::Function, 6});
    }
    f.open();
    const auto object = d::parse_coff(coff({{".text", body({0xc3, 0xc3, 0xc3}), text_flags, {}}},
                                           {{"X", 0, 1, 2, 0x20}, {"Y", 1, 1, 2, 0x20}, {"S", 2, 1, 2, 0x20}}));
    Json rows = Json::array();
    for (auto [id, n] : {std::pair{"X", 0}, std::pair{"Y", 1}, std::pair{"S", 2}})
        rows.push_back(
            {{"input", "b.obj"}, {"name", id}, {"symbol_id", id}, {"base_symbol_index", n}, {"target_bytes", 6}});
    rows[2]["comdat_representative"] = false;
    rows[2]["ownership"] = {{"finding", "defined-elsewhere"}};
    Json inputs = Json::array({{{"path", "b.obj"}, {"module_id", "b"}}});
    const std::array<const d::Object *, 1> objects{&object};
    const auto names = detail::shared_named_index(f.model, f.image);
    d::add_object_order(
        f.model, [&]() -> const auto & { return *names; }, objects, rows, inputs, [](const auto &) { return false; });
    need(inputs[0].at("order").at("out_of_order") == Json::array() &&
             inputs[0].at("order").at("not_one_block") == Json::array(),
         "A discarded copy stretched another object's span");
}
TEST_CASE(s4_identical_unnamed_code_outranks_named_decoys)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    auto at = parse_pe(f.original.bytes).file_offset(Rva{0x1000}, 512).value();
    std::fill(f.original.bytes.begin() + at, f.original.bytes.begin() + at + 512, std::byte{0xcc});
    for (unsigned n = 0; n < 3; ++n)
    {
        auto rva = 0x1000 + 32 * n;
        f.original.put(rva, {0xb8, 10 + n, 0, 0, 0, 0x83, 0xc0, 9, 0xc3});
        p.symbols.push_back({"decoy" + std::to_string(n),
                             "Decoy" + std::to_string(n),
                             {},
                             {},
                             Rva{rva},
                             SymbolBinding::External,
                             SymbolKind::Function,
                             9});
    }
    f.original.put(0x1100, {0xb8, 1, 0, 0, 0, 0x83, 0xc0, 2, 0xc3});
    f.open();
    testing::PdbDiffFixture::write(
        f.objects / "a.obj",
        coff({{".text", body({0xb8, 1, 0, 0, 0, 0x83, 0xc0, 2, 0xc3}), text_flags, {}}}, {{"Needle", 0, 1, 2, 0x20}}));
    auto names = detail::shared_named_index(f.model, f.image);
    auto index = d::shared_locate_index(names, f.image);
    auto obj = d::load_coff(f.objects / "a.obj");
    const auto base = d::read_rebuilt_symbol(obj, *d::find_definition(obj, "Needle"));
    auto one = d::locate_one(*index, base);
    need(one.size() == 3 && one[0].symbol.empty() && one[0].rva == 0x1100 && one[0].strict_percent == 100.0,
         "Named spelling outranked identical unnamed code");
    d::ImageModeOptions options;
    options.rebuilt_root = f.objects;
    options.locate = true;
    const auto full = Json::parse(d::image_mode_report(f.model, f.image, options).json);
    for (std::size_t n = 0; n < 3; ++n)
        need(full.at("symbols")[0].at("locate")[n].at("rva") == one[n].rva &&
                 full.at("symbols")[0].at("locate")[n].at("strict_percent") == *one[n].strict_percent,
             "Single and full ranking differ");
}
TEST_CASE(s5_one_object_does_no_project_missing_extent_work)
{
    for (bool owned : {false, true})
        for (unsigned count : {100u, 200u})
        {
            Scene f;
            auto &p = f.original.project;
            p.symbols.clear();
            p.contributions.clear();
            p.modules = {{"a", "A", "a.obj", "modules/a.toml"}};
            for (unsigned n = 0; n < count; ++n)
            {
                f.original.put(0x1000 + n * 2, {0xc3, 0xcc});
                auto id = "f" + std::to_string(n);
                if (owned)
                    p.contributions.push_back(
                        {"allocation-" + id, "a", p.sections[0].id, Rva{0x1000 + n * 2}, 2, SectionKind::Code, 1});
                p.symbols.push_back({id,
                                     "F" + std::to_string(n),
                                     {},
                                     owned ? "allocation-" + id : std::string{},
                                     Rva{0x1000 + n * 2},
                                     SymbolBinding::External,
                                     SymbolKind::Function,
                                     {}});
            }
            f.open();
            testing::PdbDiffFixture::write(f.objects / "a.obj",
                                           coff({{".text", body({0xc3}), text_flags, {}}}, {{"F0", 0, 1, 2, 0x20}}));
            const auto report = Json::parse(f.run(true).json);
            need(report.at("schema_version") == 13, "A partial figure report needs the scope-aware library policy version");
            std::cout << "owned=" << owned << " symbols=" << count
                      << " missing_extent_work=" << d::image_missing_extent_work() << '\n';
            need(d::image_missing_extent_work() == 0, "Opening one object sized missing functions project-wide");
            need(report.at("summary").at("not_in_any_object").at("complete") == false,
                 "Selected input claimed project-wide absence");
        }
}
TEST_CASE(s7_queries_reuse_seed_decoding_at_two_sizes)
{
    for (unsigned count : {100u, 200u})
    {
        Scene f;
        auto &p = f.original.project;
        p.symbols.clear();
        p.contributions.clear();
        auto at = parse_pe(f.original.bytes).file_offset(Rva{0x1000}, 512).value();
        std::fill(f.original.bytes.begin() + at, f.original.bytes.begin() + at + 512, std::byte{0xcc});
        for (unsigned n = 0; n < count; ++n)
            f.original.put(0x1000 + n * 2, {0xc3, 0xcc});
        f.open();
        d::LocateIndex index(f.model, f.image, {});
        const std::array code{std::byte{0xc3}};
        auto before = d::locate_decode_work();
        (void)index.locate(code);
        const auto first = d::locate_decode_work() - before;
        before = d::locate_decode_work();
        (void)index.locate(code);
        const auto second = d::locate_decode_work() - before;
        std::cout << "seeds=" << count << " first_decode=" << first << " second_decode=" << second << '\n';
        need(first == 1 && second == 1, "Queries decoded immutable seed code again");
    }
}
TEST_CASE(a54_information_follows_action_required_in_text_and_json)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    p.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
    p.contributions = {{"bytes", "a", p.sections[0].id, Rva{0x1000}, 0x100, SectionKind::Code, 1},
                       {"foreign", "other", p.sections[0].id, Rva{0x1120}, 6, SectionKind::Code, 1}};
    for (auto [name, rva] :
         {std::pair{"T", 0x1000u}, std::pair{"V", 0x1080u}, std::pair{"W", 0x1090u}, std::pair{"U", 0x1120u}})
    {
        p.symbols.push_back({name,
                             name,
                             {},
                             std::string(name) == "U" ? "foreign" : "bytes",
                             Rva{rva},
                             SymbolBinding::External,
                             SymbolKind::Function,
                             6});
        f.original.put(rva, {0xb8, 1, 0, 0, 0, 0xc3});
    }
    f.open();
    testing::PdbDiffFixture::write(
        f.objects / "a.obj",
        coff({{".text",
               body({0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3}),
               text_flags,
               {}}},
             {{"W", 0, 1, 2, 0x20}, {"V", 6, 1, 2, 0x20}, {"T", 12, 1, 2, 0x20}, {"U", 18, 1, 2, 0x20}}));
    const auto result = f.run();
    const auto report = Json::parse(result.json);
    need(report.at("summary").at("ownership_disagreements") == 1,
         "Fixture needs one action-required ownership warning");
    need(result.text.find("ownership U") < result.text.find("is out of order"),
         "Information precedes the action-required warning");
    need(report.at("action_required")[0].at("name") == "U", "Wrong first warning identity");
    need(result.json.find("\"action_required\"") < result.json.find("\"inputs\""),
         "JSON presents order information before action-required warnings");
}
TEST_CASE(s2_numbered_same_name_is_defined_not_missing)
{
    Scene f;
    auto &p = f.original.project;
    p.symbols.clear();
    p.contributions.clear();
    p.modules.clear();
    p.symbols.push_back({"number", "$SG1", {}, {}, Rva{0x3000}, SymbolBinding::Local, SymbolKind::Data, 4});
    f.open();
    testing::PdbDiffFixture::write(f.objects / "a.obj",
                                   coff({{".data", body({1, 2, 3, 4}), data_flags, {}}}, {{"$SG1", 0, 1, 3}}));
    const auto report = Json::parse(f.run().json);
    need(report.at("symbols")[0].at("state") == "numbered", "Numbered fixture was unexpectedly paired");
    need(report.at("summary").at("not_in_any_object").at("data") == 0, "A numbered definition was counted as missing");
}
void old_decision(bool mask)
{
    owner_move_testing::Fixture f;
    f.editor->apply("Synthetic old-module decision", [&](Project &p) {
        if (mask)
        {
            DiffMask m;
            m.id = "old-mask";
            m.image_sha256 = f.image.sha256();
            m.unit = "old";
            m.symbol = "chosen";
            m.size = 1;
            m.note = "Review byte";
            p.diff_configuration = with_diff_mask(p.diff_configuration, m);
        }
        else
            p.diff_configuration = with_diff_pair(p.diff_configuration, "old", "chosen", "OldName");
    });
    const auto config = f.editor->draft().diff_configuration;
    const auto capture = f.collect();
    auto candidate = f.editor->draft();
    const auto warning = d::install_symbol_owner(candidate, f.image, capture, "object:yours.obj", "chosen");
    need(warning.size() == 1 &&
         warning.front().find(mask ? "old-mask follows" : "pair-1 is unused") != std::string::npos,
         "Review did not explain what will happen to the old decision");
    need(f.owner("chosen") == "old" && f.editor->draft().diff_configuration == config,
         "Preview changed ownership or a decision");
    need(d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen") && f.owner("chosen") == "new",
         "The reviewed move did not change ownership");
    const auto& moved = f.editor->draft().diff_configuration;
    need(mask ? moved.masks().front().unit == "new" : moved.pairs().front().unit == "old",
         "The moved decision was lost or applied to different bytes");
    if (!mask) {
        for (unsigned run = 0; run != 2; ++run) {
            d::ImageModeOptions options;
            options.rebuilt_root = f.objects;
            const auto report = d::image_mode_report(ProjectReadView::retain(f.editor->retain_revision()),
                                                      f.image, options);
            const auto decisions = Json::parse(report.json).at("unused_object_decisions");
            need(std::ranges::any_of(decisions, [](const auto& decision) {
                return decision.at("kind") == "pair" && decision.at("object") == "old" &&
                       decision.at("name") == "OldName" && decision.at("target") == "chosen";
            }), "The old module's unused reviewed pair was missing from the comparison report");
        }
    }
    need(f.editor->undo() && f.owner("chosen") == "old" && f.editor->draft().diff_configuration == config,
         "Undo did not restore the original decision");
}
TEST_CASE(a27_old_module_mask_is_reported_before_move)
{
    old_decision(true);
}
TEST_CASE(a27_old_module_pair_is_reported_before_move)
{
    old_decision(false);
}
TEST_CASE(a27_replicated_copy_requires_group_review)
{
    owner_move_testing::Fixture f(false, true);
    f.editor->apply("Synthetic replicated group", [](Project &p) {
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        p.symbols[0].binding = p.symbols[2].binding = SymbolBinding::Local;
        p.symbols[0].name = "_PrivateA";
        p.symbols[2].name = "_PrivateB";
        p.diff_configuration = with_diff_pair(p.diff_configuration, "new", "chosen", "Function");
        p.extra_tables = {
            {"sources.csv",
             {"id", "label", "sha256", "records"},
             {{"source", "Synthetic declarations", sha256("replicated test"), "1"}}},
            {"evidence/group.csv",
             {"id", "kind", "entity", "source", "record", "detail"},
             {{"group", "replicated-definition-v1", "chosen", "source", "1",
               R"({"version":1,"linkage":"_Shared","home":"member-a","policy":"single","verification_digest":""})"},
              {"member-a", "replicated-copy-v1", "chosen", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"old"})"},
              {"member-b", "replicated-copy-v1", "duplicate", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"other-module"})"}}}};
    });
    const auto capture = f.collect();
    std::string reason;
    try
    {
        d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen");
    }
    catch (const ValidationError &e)
    {
        reason = e.what();
    }
    need(reason == "The destination module needs a separate object assignment for each copy in this replicated group.",
         "Replicated copy was moved or refused without its group context: " + reason);
    need(f.owner("chosen") == "old", "Replicated group refusal changed ownership");
}
struct SwitchMove
{
    diffzilla::test::TempDir temp;
    std::filesystem::path base, root, objects;
    std::vector<std::byte> bytes = [] {
        auto bytes = testing::lifecycle_switch_bytes();
        const unsigned char code[] = {0xb8, 7, 0, 0, 0, 0xc3};
        for (unsigned n = 0; n < 6; ++n)
            bytes[0x230 + n] = std::byte{code[n]};
        return bytes;
    }();
    PeImage image = parse_pe(bytes);
    Project project = testing::lifecycle_proved_switch_project(image);
    explicit SwitchMove(std::filesystem::path path = {})
        : base(path.empty() ? temp.path() : path), root(base / "project"), objects(base / "objects")
    {
        project.symbols.push_back(
            {"gap", "_Move", {}, "allocation", Rva{0x1030}, SymbolBinding::External, SymbolKind::Function, 6});
        project.contributions[0].size = 64;
        project.modules.push_back({"new", "New", "yours.obj", "modules/new.toml"});
        project.diff_configuration = with_diff_build_paths({}, DiffBuildPaths{{}, "../objects"});
        testing::reprove_switch_storage(project, image);
        std::filesystem::create_directories(objects);
        Bytes code;
        for (auto b : image.read(Rva{0x1030}, 6))
            code.push_back(b);
        testing::PdbDiffFixture::write(objects / "yours.obj",
                                       coff({{".text", code, text_flags, {}}}, {{"_Move", 0, 1, 2, 0x20}}));
        testing::PdbDiffFixture::write(base / "original.exe", bytes);
        save_project_new(project, root);
    }
};
TEST_CASE(s6_native_move_refuses_stale_switch_storage)
{
    SwitchMove f;
    ProjectEditor editor(load_project_snapshot(f.root));
    d::ImageModeOptions options;
    options.rebuilt_root = f.objects;
    const auto capture =
        d::collect_create_module(ProjectReadView::retain(editor.retain_revision()), f.image, options).inputs;
    const auto validation_before = d::owner_move_validation_work();
    bool refused = false;
    std::string reason;
    try
    {
        d::move_symbol_owner(editor, f.image, capture, "object:yours.obj", "gap");
    }
    catch (const ValidationError &e)
    {
        refused = true;
        reason = e.what();
    }
    std::cout << "switch refusal: " << reason << '\n';
    need(refused == true && editor.undo_labels().size() == 0, "Native move bypassed switch-storage proof validation");
    need(d::owner_move_validation_work() - validation_before == 1,
         "Native and service moves did not use the shared proof fence");
}
} // namespace
int main(int argc, char **argv)
{
    if (argc == 3 && std::string_view(argv[1]) == "--switch-fixture")
    {
        SwitchMove f{std::filesystem::path(argv[2])};
        return 0;
    }
    return diffzilla::test::run(argc, argv);
}
