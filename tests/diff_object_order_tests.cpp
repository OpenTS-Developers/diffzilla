#include "create_module_fixture.hpp"
#include "diff_image_mode.hpp"
#include "diff_object_order.hpp"
#include "json.hpp"
#include "test_case.hpp"
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace
{
struct Fixture
{
    diffzilla::test::TempDir temp;
    create_module_testing::Original original{temp.path()};
    std::filesystem::path objects = temp.path() / "objects", root = temp.path() / "project";
    bool data = false, comdat = false, renamed = false, intruder = false;
    d::ImageModeReport run()
    {
        auto &p = original.project;
        p.symbols.clear();
        p.contributions.clear();
        p.modules = {{"module", "Object", "order.obj", "modules/object.toml"}};
        const auto start = data ? 0x3000u : 0x1000u;
        for (unsigned n = 0; n < 3; ++n)
        {
            const auto name = std::string(1, char('A' + n));
            original.put(start + n * 16, {0xb8, n + 1, 0, 0, 0, 0xc3});
            p.symbols.push_back({name,
                                 name,
                                 {},
                                 {},
                                 Rva{start + n * 16},
                                 SymbolBinding::External,
                                 data ? SymbolKind::Data : SymbolKind::Function,
                                 data ? 4u : 6u});
        }
        if (intruder)
            p.symbols.push_back({"intruder",
                                 "Intruder",
                                 {},
                                 {},
                                 Rva{start + 8},
                                 SymbolBinding::External,
                                 data ? SymbolKind::Data : SymbolKind::Function,
                                 1});
        auto image = parse_pe(original.bytes);
        p.image.sha256 = image.sha256();
        const auto section =
            std::ranges::find_if(p.sections, [&](const auto &s) { return s.start.value == start; })->id;
        for (unsigned n = 0; n < 3; ++n)
        {
            auto &symbol = p.symbols[n];
            symbol.contribution_id = "bytes" + symbol.id;
            p.contributions.push_back({symbol.contribution_id, "module", section, *symbol.rva, data ? 4u : 6u,
                                       data ? SectionKind::Data : SectionKind::Code, 1});
        }
        if (renamed)
            p.diff_configuration = with_diff_pair(p.diff_configuration, "module", "B", "NewB");
        std::vector<Section> sections;
        std::vector<Symbol> symbols;
        for (unsigned n : {0u, 2u, 1u})
        {
            const auto name = std::string(1, char('A' + n));
            const auto raw = renamed && n == 1 ? "NewB" : name;
            const auto id = "s" + name;
            auto bytes = image.read(Rva{start + n * 16}, data ? 4 : 6);
            sections.push_back({id, data ? ".data" : ".text",
                                Rva{0x1000 + static_cast<std::uint32_t>(sections.size()) * 16}, 1,
                                data ? SectionKind::Data : SectionKind::Code, InitializedData{bytes}});
            sections.back().comdat = comdat;
            symbols.push_back({id, raw, SymbolBinding::External, data ? SymbolKind::Data : SymbolKind::Function,
                               DefinedSymbol{id, 0},
                               data ? std::optional<std::uint64_t>{} : std::optional<std::uint64_t>{bytes.size()}});
        }
        std::filesystem::create_directories(objects);
        testing::PdbDiffFixture::write(objects / "order.obj",
                                       emit_coff(ExportPlan(std::move(sections), std::move(symbols), {})).bytes);
        save_project_new(p, root);
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        auto report = d::image_mode_report(load_project_read_view(root), image, options);
        std::cout << report.json << "\n" << report.text;
        return report;
    }
};
TEST_CASE(a_c_b_text)
{
    Fixture f;
    const auto report = f.run();
    need(report.text.find("B is out of order: should come before C") != std::string::npos,
         "A C B was not explained in text");
}
TEST_CASE(object_notes_have_native_ordinals)
{
    Fixture f;const auto result=f.run();const auto report=Json::parse(result.json);
    const auto rows=Json::parse(d::image_workspace_rows_json(load_project_read_view(f.root),result));
    const auto row=std::ranges::find_if(rows,[](const auto& row){return row.at("name")=="B";});
    need(row!=rows.end()&&row->contains("order_positions"),"Object notes cannot report the two native positions");
    need(!report.at("symbols")[2].contains("order_positions"),"Workspace ordinals changed a frozen comparison row");
    need(row->at("order_positions")==Json{{"object",3},{"original",2},{"total",3}},"B is last in the object and second in the original");
}
TEST_CASE(data_order)
{
    Fixture f;
    f.data = true;
    const auto report = Json::parse(f.run().json);
    need(report.at("inputs")[0].at("order").at("out_of_order")[0].at("name") == "B", "Data order was not reported");
}
TEST_CASE(comdat_basis)
{
    Fixture f;
    f.comdat = true;
    const auto report = f.run();
    need(report.text.find("by COMDAT section order") != std::string::npos, "COMDAT order needs its weaker basis");
}
TEST_CASE(intruder)
{
    Fixture f;
    f.intruder = true;
    const auto report = Json::parse(f.run().json);
    need(report.at("inputs")[0].at("order").at("not_one_block")[0].at("name") == "Intruder",
         "A named intruder was omitted");
}
TEST_CASE(reviewed_rename_uses_original_address)
{
    Fixture f;
    f.renamed = true;
    const auto result = f.run();
    const auto report = Json::parse(result.json);
    const auto row =
        std::ranges::find_if(report.at("symbols"), [](const auto &row) { return row.at("name") == "NewB"; });
    need(row != report.at("symbols").end() && row->at("position_in_original").at("rva") == 0x1010 &&
             row->at("out_of_order") == true,
         "Reviewed rename lost the original order identity");
}
TEST_CASE(order_work_is_linear)
{
    const auto measure = [](std::size_t count) {
        diffzilla::test::TempDir temp;
        const auto fixture = create_module_testing::scale_input(temp.path() / "objects", count, false);
        const auto image = parse_pe(fixture.bytes);
        save_project_new(fixture.project, temp.path() / "project");
        const auto model = load_project_read_view(temp.path() / "project");
        const auto named = diffzilla::detail::shared_named_index(model, image);
        std::vector<create_module_testing::RawSymbol> symbols;
        create_module_testing::Bytes bytes;
        for (std::size_t n = 0; n < count; ++n)
        {
            symbols.push_back({"_v" + std::to_string(n), static_cast<std::uint32_t>((count - 1 - n) * 4), 1, 2});
            bytes.u(0, 4);
        }
        const auto object = d::parse_coff(
            create_module_testing::coff({{".data", bytes, create_module_testing::data_flags, {}}}, symbols));
        Json rows = Json::array(), inputs = Json::array({{{"path", "all.obj"}, {"member_identity", nullptr}}});
        for (std::size_t n = 0; n < count; ++n)
            rows.push_back({{"input", "all.obj"},
                            {"member_identity", nullptr},
                            {"symbol_id", "value-" + std::to_string(n)},
                            {"name", "_v" + std::to_string(n)},
                            {"base_symbol_index", n},
                            {"target_bytes", 4}});
        const std::array<const d::Object *, 1> objects{&object};
        d::add_object_order(
            model, [&]() -> const auto & { return *named; }, objects, rows, inputs, [](const auto &) { return false; });
        need(inputs[0].at("order").at("out_of_order").size() == count - 1, "Scale order lost displaced symbols");
        return d::image_order_work();
    };
    const auto small = measure(1000), large = measure(2000);
    std::cout << Json{{"symbols", {1000, 2000}}, {"order_work", {small, large}}}.dump() << '\n';
    need(small && large > small && large <= 2 * small + 64, "Order work is not linear");
}

} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
