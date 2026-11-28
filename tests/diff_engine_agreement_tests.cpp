#include "diff_fixture.hpp"
#include "diff_image_figures.hpp"
#include "diff_image_mode.hpp"
#include "diff_report_project.hpp"
#include "diff_score_deltas.hpp"
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace
{
TEST_CASE(fully_owned_engine_figures_agree)
{
    for (const bool references : {false, true})
    {
        diffzilla::test::TempDir temp;
        testing::DiffFixture f(temp.path(), references);
        const auto model = load_project_read_view(f.root);
        const auto image = load_pe(f.image_path);
        d::ImageModeOptions image_options;
        image_options.rebuilt_object = f.object_path;
        image_options.input_unit = "unit";
        const auto report = Json::parse(d::image_mode_report(model, image, image_options).json);
        d::ProjectReportOptions unit_options;
        unit_options.unit = "unit";
        unit_options.rebuilt_object = f.object_path;
        unit_options.keep_document = true;
        const auto unit = d::project_report(model, image, unit_options);
        need(unit.document.has_value(), "Unit agreement report was not retained");
        need(report.at("summary").at("measured") == unit.document->at("measured"),
             "The engines disagree on fully owned code figures");
        need(report.at("inputs")[0].at("figures").at("measured") == unit.document->at("units")[0].at("measured"),
             "Object and unit figures disagree");
        need(report.at("summary").at("measured").at("functions_exact") == 1 &&
                 report.at("summary").at("measured").at("exact_code_bytes") == 6,
             "Agreement lost its literal answer");
    }
}
TEST_CASE(link_function_count_difference_is_visible)
{
    diffzilla::test::TempDir temp;
    testing::DiffFixture f(temp.path());
    auto project = f.project;
    project.symbols.clear();
    const auto root = temp.path() / "unnamed";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    const auto image = load_pe(f.image_path);
    Json row{{"input", "unit.obj"},
             {"member_identity", nullptr},
             {"symbol_id", nullptr},
             {"name", "Cleanup"},
             {"kind", "code"},
             {"state", "matched"},
             {"strict_percent", 100.0},
             {"target_bytes", 6u},
             {"captured_target_rva", 0x1000u},
             {"pairing_rule", "link"},
             {"count_symbol", true}};
    d::MeasuredProgress unit;
    d::add_measured_row(unit, row);
    Json rows = Json::array({row}),
         inputs = Json::array({{{"path", "unit.obj"}, {"member_identity", nullptr}, {"module_id", "unit"}}}),
         summary = Json::object();
    const auto names = detail::shared_named_index(model, image);
    d::add_image_figures(model, image, *names, rows, inputs, summary, [](const auto &) { return false; }, nullptr);
    need(unit.functions == 0 && summary.at("measured").at("functions") == 1,
         "The known unit link-function difference changed");
    need(unit.code_bytes == 6 && unit.exact_bytes == 6 && summary.at("measured").at("code_bytes") == 6 &&
             summary.at("measured").at("exact_code_bytes") == 6,
         "Link-paired code lost byte agreement");
}
} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
