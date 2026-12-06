#include "create_module.hpp"
#include "create_module_fixture.hpp"
#include "output_reads.hpp"
#include "named_index.hpp"
#include "diff_project.hpp"
#include <chrono>
#include <iostream>
#include <map>
using namespace diffzilla;
using namespace create_module_testing;
namespace d=diffzilla::diff;
using Json=nlohmann::json;
std::size_t read_count=0;
std::chrono::steady_clock::time_point last_read;
Json measure_after_bulk_apply()
{
    constexpr std::size_t count = 30000;
    diffzilla::test::TempDir temp{"create-module-post-apply"};
    const auto root = temp.path(), objects = root / "objects";
    auto fixture = scale_input(objects, count, false);
    const auto image = parse_pe(fixture.bytes);
    const std::string file = "object-29999.obj";
    const std::string key = d::object_key(file);
    const std::array<std::string, 1> selected{key};
    fs::rename(objects / file, root / file);
    auto& project = fixture.project;
    project.diff_configuration = with_diff_build_paths(project.diff_configuration, {{}, "../objects"});
    save_project_new(project, root / "project");
    ProjectEditor editor(load_project_snapshot(root / "project"));
    const auto view = [&] { return ProjectReadView::retain(editor.retain_revision()); };
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    {
        const auto before = d::collect_create_module(view(), image, options);
        const auto bulk = d::plan_create_module(view(), image, before.inputs);
        diffzilla::test::need(d::apply_create_module(editor, image, bulk) && editor.draft().modules.size() == count - 1,
            "The post-apply scale fixture did not create the other modules");
        options.retained = before.inputs.without_create_module_capture();
    }

    fs::rename(root / file, objects / file);
    const auto click = [&](const d::ImageInputSnapshot& inputs) {
        const auto start = std::chrono::steady_clock::now();
        const auto plan = d::plan_create_module(view(), image, inputs, selected);
        const auto elapsed = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start);
        diffzilla::test::need(plan.preview().at("counts").at("symbols") == 1 && plan.work() < count,
            "The post-apply preview did not score just the remaining object");
        return Json{{"ms", elapsed.count()}, {"work", plan.work()}};
    };
    auto ordinary = Json::array();
    {
        const auto after = d::collect_create_module(view(), image, options);
        for (int n = 0; n < 3; ++n) ordinary.push_back(click(after.inputs));
        options.retained = after.inputs.without_create_module_capture();
    }
    diffzilla::test::need(editor.apply("Set saved comparison decisions", [&](Project& draft) {
        auto config = with_diff_pair(draft.diff_configuration, key, "value-29999", "_v29999");
        DiffMask mask;
        mask.id = "post-apply-mask";
        mask.image_sha256 = image.sha256();
        mask.unit = key;
        mask.symbol = "value-29999";
        mask.size = 1;
        mask.note = "Synthetic mask";
        draft.diff_configuration = with_diff_mask(config, mask);
    }), "The scale fixture did not save its pair and mask to the draft");
    const auto decisions = d::collect_create_module(view(), image, options);
    auto reviewed = Json::array();
    for (int n = 0; n < 3; ++n) reviewed.push_back(click(decisions.inputs));
    return {{"objects", count}, {"bulk_modules", count - 1}, {"post_apply_clicks", ordinary}, {"mask_and_pair_clicks", reviewed}};
}

Json measure(std::size_t count,bool functions) {
    diffzilla::test::TempDir temp{"create-module-scale"};const auto root=temp.path();
    auto fixture=scale_input(root/"objects",count,functions);
    const auto image=parse_pe(fixture.bytes);auto p=std::move(fixture.project);
    p.diff_configuration=with_diff_build_paths(p.diff_configuration,DiffBuildPaths{{},"../objects"});
    save_project_new(p,root/"project");ProjectEditor editor(load_project_snapshot(root/"project"));
    const auto model=ProjectReadView::retain(editor.retain_revision());
    d::ImageModeOptions options;options.rebuilt_root=root/"objects";options.capture_create_module=true;
    read_count=0;detail::set_output_read_observer([](auto,const auto&){++read_count;last_read=std::chrono::steady_clock::now();});
    const auto start=std::chrono::steady_clock::now();auto objects_collected=start,comparison_ready=start,definitions_compared=start;
    NativeTaskControl control;control.progress=[&](const NativeTaskProgress& p){if(p.phase=="image-objects-collected")objects_collected=std::chrono::steady_clock::now();if(p.phase=="image-comparison-ready")comparison_ready=std::chrono::steady_clock::now();if(p.phase=="image-definitions-compared")definitions_compared=std::chrono::steady_clock::now();};
    const auto collect_before=d::image_collect_work(),pairing_before=d::image_pairing_selections(),decision_before=d::object_decision_work(),projection_before=d::definition_projection_rows(),metadata_before=detail::code_metadata_prepared_rows();
    const auto report=d::collect_create_module(model,image,options,&control);
    const auto collected=std::chrono::steady_clock::now();
    auto score_mapping = collected, score_comparison = collected;
    auto score_started = collected;
    NativeTaskControl planning;
    planning.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "create-module-score-start") score_started = std::chrono::steady_clock::now();
        if (progress.phase == "create-module-score-mapping") score_mapping = std::chrono::steady_clock::now();
        if (progress.phase == "create-module-score-comparison") score_comparison = std::chrono::steady_clock::now();
    };
    const auto plan = d::plan_create_module(model, image, report.inputs, {}, &planning);
    const auto planned=std::chrono::steady_clock::now();
    // Invoke the same retained one-object planner as the workspace tree.
    const std::vector<std::string> key{report.inputs.create_module_capture()->objects.at(count / 2).key};
    const auto click_reads=read_count;
    const auto click_started=std::chrono::steady_clock::now();
    const auto click=d::plan_create_module(model,image,report.inputs,key);
    const auto click_finished=std::chrono::steady_clock::now();
    diffzilla::test::need(click.preview().at("objects").size()==1 && read_count==click_reads,
                      "The retained tree preview compared a different object or read compiler output");
    const auto& bulk_rows = plan.preview().at("objects");
    const auto same_object = std::ranges::find_if(bulk_rows, [&](const Json& object) {
        return object.at("key").get_ref<const std::string&>() == key.front();
    });
    diffzilla::test::need(same_object != bulk_rows.end() &&
        same_object->at("review_rows") == click.preview().at("objects").at(0).at("review_rows"),
        "The scoped preview and the bulk preview scored the same object differently");
    const auto apply_started=std::chrono::steady_clock::now();
    d::apply_create_module(editor,image,plan);
    const auto applied=std::chrono::steady_clock::now();const auto apply_reads=read_count;
    options.retained=report.inputs;options.changed_only=true;options.capture_create_module=false;
    const auto after=d::image_mode_report(ProjectReadView::retain(editor.retain_revision()),image,options);
    const auto refreshed=std::chrono::steady_clock::now();detail::set_output_read_observer(nullptr);
    diffzilla::test::need(read_count==apply_reads,"The 30k mapping-only refresh reread compiler outputs");
    if(functions) {
        const auto before_rows=Json::parse(report.json),after_rows=Json::parse(after.json);
        std::size_t code=0,data=0;
        for(const auto& row:before_rows.at("symbols")) {
            diffzilla::test::need(row.at("strict_percent")==100,"The scale oracle did not start at 100");
            if(row.at("kind")=="code") {++code;diffzilla::test::need(row.at("state")=="bytes-match","Unexpected before state for a scale function");}
            else {++data;diffzilla::test::need(row.at("state")=="matched","Unexpected before state for scale data");}
        }
        for(const auto& row:after_rows.at("symbols"))diffzilla::test::need(row.at("strict_percent")==100 && row.at("effective_strict_percent")==100 && row.at("state")=="matched" && row.at("effective_state")=="matched","A scale symbol got worse after creation");
        diffzilla::test::need(code==count && data==count && after_rows.at("symbols").size()==count*2,"The scale oracle lost a function or data row");
        diffzilla::test::need(before_rows.at("summary").at("overview_bytes").at("matched")==count*8 && after_rows.at("summary").at("overview_bytes").at("matched")==count*14,"The scale oracle's literal coverage improvement changed");
    }
    diffzilla::test::need(editor.draft().modules.size()==count && editor.draft().contributions.size()==count*(functions?2:1),"Scale call did not create every module and allocation");
    diffzilla::test::need(read_count==count,"Scale Create module reread an object");
    diffzilla::test::need(editor.undo_labels().size()==1,"Scale call is not one undo step");
    diffzilla::test::need(editor.undo() && editor.draft().modules.empty(),"Scale undo did not restore the mapping");
    const auto named=detail::shared_named_index(model,image);
    std::size_t discovered_bytes=0,discovered_blocks=0;
    if(functions) for(const auto& input:report.inputs.create_module_capture()->objects) for(const auto& symbol:input.symbols()) if(symbol.code) {
        const auto proposal=named->discover(image,symbol.start);discovered_bytes+=proposal->analyzed_bytes;discovered_blocks+=proposal->blocks;
        diffzilla::test::need(symbol.fields.size()==1 && symbol.fields.front().addend==4 && !symbol.fields.front().native_target.empty(),"Scale fixture lost its relocation or interior target");
    }
    diffzilla::test::need(!functions || (named->analyses()==count && editor.draft().references.empty()),"Scale fixture did not discover each function once or Undo retained its relocations");
    const auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
    return {{"objects",count},{"functions",functions?count:0},{"relocations",functions?count:0},{"last_read_ms",ms(start,last_read)},{"objects_collected_ms",ms(start,objects_collected)},{"analysis_ms",ms(objects_collected,collected)},{"analysis_setup_ms",ms(objects_collected,comparison_ready)},{"definitions_ms",ms(comparison_ready,definitions_compared)},{"analysis_finish_ms",ms(definitions_compared,collected)},{"collect_work",d::image_collect_work()-collect_before},{"pairing_work",d::image_pairing_selections()-pairing_before},{"decision_work",d::object_decision_work()-decision_before},{"projection_rows",d::definition_projection_rows()-projection_before},{"metadata_rows",detail::code_metadata_prepared_rows()-metadata_before},{"discovery_bytes",discovered_bytes},{"discovery_blocks",discovered_blocks},{"collect_ms",ms(start,collected)},{"plan_ms",ms(collected,planned)},{"apply_ms",ms(apply_started,applied)},{"refresh_ms",ms(applied,refreshed)},{"refresh_reads",read_count-apply_reads},
        {"work",plan.work()},{"tree_preview_ms",ms(click_started,click_finished)},{"tree_preview_work",click.work()},
        {"trial_mapping_ms",ms(score_started,score_mapping)},{"trial_comparison_ms",ms(score_mapping,score_comparison)},
        {"plan_bytes",plan.retained_bytes()},{"input_bytes",report.inputs.retained_bytes()},
        {"metadata_bytes",report.inputs.metadata_bytes()},{"object_reads",read_count},{"undo_steps",1}};
}
// Each object's module already owns its 4-byte data symbol, and the original's word there points to the symbol
// itself, as your object's relocation does: every object proves one relocation. Times a plan over all objects and a
// one-object plan, with the score trial and counting only, as the workspace tree does.
Json measure_owned_data(std::size_t count)
{
    diffzilla::test::TempDir temp{"create-module-owned-scale"};
    const auto root = temp.path(), objects = root / "objects";
    auto fixture = scale_input(objects, count, false);
    auto& project = fixture.project;
    const auto base = parse_pe(fixture.bytes).image_base();
    const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; })->id;
    std::map<std::string, std::size_t> symbol_at;
    for (std::size_t n = 0; n < project.symbols.size(); ++n) symbol_at.emplace(project.symbols[n].id, n);
    for (std::size_t n = 0; n < count; ++n) {
        const auto rva = static_cast<std::uint32_t>(0x3000 + 4 * n);
        testing::put32(fixture.bytes, 0x800 + 4 * n, base + rva);
        const auto id = std::to_string(n), name = "_v" + id;
        project.modules.push_back({"module-" + id, "module " + id, "object-" + id + ".obj"});
        project.contributions.push_back({"owner-" + id, "module-" + id, section, Rva{rva}, 4, SectionKind::Data, 1});
        project.symbols[symbol_at.at("value-" + id)].contribution_id = "owner-" + id;
        testing::PdbDiffFixture::write(objects / ("object-" + id + ".obj"),
            coff({{".data", body({0, 0, 0, 0}), data_flags, {{0, 0, dir32}}}}, {{name, 0, 1, external}}));
    }
    const auto image = parse_pe(fixture.bytes);
    project.image.sha256 = image.sha256();
    project.diff_configuration = with_diff_build_paths(project.diff_configuration, DiffBuildPaths{{}, "../objects"});
    save_project_new(project, root / "project");
    ProjectEditor editor(load_project_snapshot(root / "project"));
    const auto model = ProjectReadView::retain(editor.retain_revision());
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    const auto report = d::collect_create_module(model, image, options);
    const auto proven = [](const d::CreateModulePlan& plan) {
        std::size_t rows = 0;
        for (const auto& object : plan.preview().at("objects"))
            for (const auto& row : object.at("review_rows"))
                for (const auto& relocation : row.value("relocations", Json::array())) rows += relocation.at("selectable") == true;
        return rows;
    };
    const auto timed = [&](std::span<const std::string> keys, d::CreateModulePreview mode) {
        std::size_t trials = 0;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& step) { trials += step.phase == "create-module-score-start"; };
        const auto start = std::chrono::steady_clock::now();
        const auto plan = d::plan_create_module(model, image, report.inputs, keys, &control, {}, mode);
        const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        diffzilla::test::need((trials == 0) == (mode == d::CreateModulePreview::CountOnly),
            "A count-only plan ran a score trial, or a full plan ran none");
        return std::pair{Json{{"ms", ms}, {"rows", proven(plan)}, {"work", plan.work()}}, proven(plan)};
    };
    const auto [all_full, full_rows] = timed({}, d::CreateModulePreview::Full);
    const auto [all_counted, counted_rows] = timed({}, d::CreateModulePreview::CountOnly);
    diffzilla::test::need(full_rows == count && counted_rows == count, "Each object must prove one relocation");
    const std::array<std::string, 1> one{report.inputs.create_module_capture()->objects.at(count / 2).key};
    const auto [click_full, click_full_rows] = timed(one, d::CreateModulePreview::Full);
    const auto [click_counted, click_counted_rows] = timed(one, d::CreateModulePreview::CountOnly);
    diffzilla::test::need(click_full_rows == 1 && click_counted_rows == 1, "The one-object plans counted other rows");
    return {{"objects", count}, {"all_objects_full", all_full}, {"all_objects_count_only", all_counted},
            {"one_object_full", click_full}, {"one_object_count_only", click_counted}};
}
int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--owned-data") {
            std::cout << measure_owned_data(30000).dump(2) << '\n';
            return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--post-apply") {
            std::cout << measure_after_bulk_apply().dump(2) << '\n';
            return 0;
        }
        const bool functions = argc == 1 || std::string_view(argv[1]) != "--data";
        const auto small = measure(15000, functions), large = measure(30000, functions);
        diffzilla::test::need(large.at("work").get<std::size_t>() <= small.at("work").get<std::size_t>() * 2 + 20,
            "Create module work is not linear");
        for (const auto* metric : {"collect_work", "pairing_work", "decision_work", "discovery_bytes", "discovery_blocks", "projection_rows", "metadata_rows"})
            diffzilla::test::need(large.at(metric).get<std::uint64_t>() <= small.at(metric).get<std::uint64_t>() * 21 / 10 + 20,
                "Create module repeats collection, discovery or field planning work");
        for (const auto* metric : {"plan_bytes", "input_bytes", "metadata_bytes"})
            diffzilla::test::need(large.at(metric).get<std::uint64_t>() <= small.at(metric).get<std::uint64_t>() * 21 / 10 + 65536,
                "Create module retained memory did not scale linearly");
        std::cout << Json{{"small",small},{"large",large}}.dump(2) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
