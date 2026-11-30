#include "diff_image_mode.hpp"
#include "diff_image_run.hpp"
#include "diff_image_replay.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "revision_editor.hpp"
#include "diff_test_signatures.hpp"
#include <atomic>
#include <condition_variable>
#include <mutex>
#include "diff_image_delivery.hpp"
#include "diff_image_comparison_pool.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "json.hpp"
#include <chrono>
#include <algorithm>
#include <future>
#include <iostream>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
void need(bool b, const char* message)
{
    if (!b)
        throw std::runtime_error(message);
}
struct Fixture {
    testing::DiffFixture fixture;
    PeImage image;
    ProjectReadView model;
    fs::path objects;
    Fixture(const fs::path& root) : fixture(root, true), image(load_pe(fixture.image_path)), objects(root / "objects")
    {
        auto project = fixture.project;
        project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        project.contributions.push_back(
            {"other-code", "other", project.contributions.front().section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"other-function",
                                   "Other",
                                   {},
                                   "other-code",
                                   Rva{0x1010},
                                   SymbolBinding::External,
                                   SymbolKind::Function,
                                   6});
        auto bytes = read_binary(fixture.image_path);
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        std::copy(body.begin(), body.end(), bytes.begin() + 0x210);
        image = parse_pe(bytes);
        project.image.sha256 = image.sha256();
        auto mapping = root / "two";
        save_project_new(project, mapping);
        model = load_project_read_view(mapping);
        fs::create_directory(objects);
        fs::copy_file(fixture.object_path, objects / "unit.obj");
        auto object = emit_coff(ExportPlan(
            {{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{body}}},
            {{"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
        testing::PdbDiffFixture::write(objects / "other.obj", object.bytes);
    }
    d::ImageModeOptions options() const
    {
        d::ImageModeOptions o;
        o.rebuilt_root = objects;
        o.detail_bytes = 4 * 1024 * 1024;
        o.input_cache_bytes = 4 * 1024 * 1024;
        o.preferred_unit = "unit";
        o.locate = true;
        return o;
    }
};
template <class Work> void invalid(Work work, const char* problem)
{
    bool refused = false;
    try {
        work();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, problem);
}
void resumable(Fixture& f)
{
    auto options = f.options();
    const auto expected = d::image_mode_report(f.model, f.image, options);
    auto model = load_project_read_view(f.fixture.root.parent_path() / "two");
    std::optional<PeImage> image = f.image;
    std::size_t calls = 0;
    NativeTaskControl control;
    control.progress = [&](const auto&) { ++calls; };
    auto run = d::start_image_analysis(model, *image, options, control);
    model = {};
    image.reset();
    options = {};
    control = {};
    need(run.valid() && !run.done() && calls == 0, "Resumable creation performed work or lost its handle");
    invalid([&] { (void)run.take_step(); }, "Unstarted run exposed an input");
    invalid([&] { (void)run.take_report(); }, "Unstarted run exposed a report");
    need(run.next() && !run.done() && calls > 0, "Run did not suspend after its first input");
    invalid([&] { (void)run.next(); }, "Run discarded an untaken input");
    auto first = run.take_step();
    need(first.input && first.input_count == 2 && first.completed_inputs == 1 && first.input_index == 1,
         "Resumable priority or first input identity changed");
    need(first.input->details.report_sha256() == sha256(first.input->json), "Resumable manifest lost its details");
    // Collection is complete before the first yield. Later resumes must use
    // those exact captured objects even if their output directory disappears.
    const auto hidden = f.objects.parent_path() / "paused-objects";
    fs::rename(f.objects, hidden);
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code ec;
            fs::rename(from, to, ec);
        }
    } restore{hidden, f.objects};
    auto moved = std::move(run);
    need(!run.valid() && moved.valid(), "Suspended run move lost ownership");
    invalid([&] { (void)run.next(); }, "Moved-from run resumed");
    need(moved.next(), "Run omitted its second input");
    auto second = moved.take_step();
    need(second.input && second.input_index == 0 && second.completed_inputs == 2, "Second input identity changed");
    need(!moved.next() && moved.done(), "Run did not finish after its inputs");
    auto result = moved.take_report();
    need(result.json == expected.json && result.text == expected.text,
         "Resumed report disagrees with synchronous report");
    need(first.input->details.find(0) && first.input->details.find(0)->render().result.complete,
         "Delivered input did not survive run completion");
    invalid([&] { (void)moved.take_report(); }, "Run returned its report twice");
    need(!moved.next(), "Finished run resumed work");
}
void interleaved_revisions(Fixture& f)
{
    detail::RevisionEditor editor(load_project_snapshot(f.fixture.root.parent_path() / "two"));
    const auto before = editor.draft();
    auto options = f.options();
    options.dependency_proofs = true;
    const auto expected = d::image_mode_report(before, f.image, options);
    auto older = d::start_image_analysis(before, f.image, options);
    need(older.next(), "Older source did not produce its first input");
    auto old_caller = older.take_step();
    need(old_caller.input && old_caller.input->dependencies.known() && old_caller.input->inputs.valid(),
         "Older source did not retain normalized input evidence");
    SymbolPatch rename;
    rename.name = "_ChangedExternal";
    need(editor
             .apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, rename}},
                    "Change an input dependency")
             .changed,
         "Interleaved mapping edit failed");
    const auto after = editor.draft();
    const auto changed = d::image_revision_changes(before, after);
    need(!changed.full() && !old_caller.input->dependencies.advance(changed), "Changed caller dependency was reused");
    const auto hidden = f.objects.parent_path() / "interleaved-objects";
    fs::rename(f.objects, hidden);
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code ec;
            fs::rename(from, to, ec);
        }
    } restore{hidden, f.objects};
    options.previous_inputs = old_caller.input->inputs;
    options.reuse_inputs = true;
    auto newer = d::start_image_analysis(after, f.image, options);
    need(newer.next(), "New source did not produce its first input");
    auto new_caller = newer.take_step();
    need(new_caller.input && new_caller.input->inputs_reused && new_caller.input->dependencies.known(),
         "New source reread unavailable outputs or lost its proof");
    const auto old_definition = old_caller.input->details.find(0), new_definition = new_caller.input->details.find(0);
    need(old_definition && new_definition &&
             testing::diff_test::signature(old_definition->target()) !=
                 testing::diff_test::signature(new_definition->target()),
         "Mapping edit did not change the newly normalized caller");
    need(older.next(), "New revision cancelled useful older input normalization");
    auto old_quiet = older.take_step();
    need(newer.next(), "New source omitted its unaffected input");
    auto new_quiet = newer.take_step();
    need(old_quiet.input && new_quiet.input && old_quiet.input_index == new_quiet.input_index &&
             old_quiet.input->dependencies.advance(changed).has_value(),
         "Older unaffected input could not be proved current");
    const auto old_capture = old_quiet.input->details.find(0), new_capture = new_quiet.input->details.find(0);
    need(old_capture && new_capture &&
             testing::diff_test::signature(old_capture->target()) ==
                 testing::diff_test::signature(new_capture->target()) &&
             testing::diff_test::signature(old_capture->base()) == testing::diff_test::signature(new_capture->base()),
         "Proved unchanged input differs from fresh normalization");
    need(!older.next() && !newer.next(), "Interleaved runs did not complete their captured inputs");
    const auto original = older.take_report(), current = newer.take_report();
    need(original.json == expected.json && original.text == expected.text && current.json != original.json,
         "Interleaved source frames leaked mapping changes or lost current results");
    need(editor.draft().work_stats().legacy_materializations == 0, "Interleaved source runs materialized the mapping");
}
void shared_pool_revisions(Fixture& f)
{
    using namespace std::chrono_literals;
    detail::RevisionEditor editor(load_project_snapshot(f.fixture.root.parent_path() / "two"));
    const auto before = editor.draft();
    auto options = f.options();
    options.dependency_proofs = true;
    const auto expected = d::image_mode_report(before, f.image, options);
    std::mutex mutex;
    std::condition_variable_any condition;
    bool entered = false, open = false;
    auto cache = std::make_shared<d::ImageComparisonCache>();
    auto pool = std::make_shared<d::ImageComparisonWorkPool>(
        cache, d::ImageComparisonWorkLimits{}, [&](auto& memo, const auto& request, const auto* control) {
            if (request.target.native_symbol == "entry" && !request.target.references.empty() &&
                request.target.references.front().target_name == "_External") {
                std::unique_lock lock(mutex);
                entered = true;
                condition.notify_all();
                condition.wait(lock, control->stop_token, [&] { return open; });
                detail::task_checkpoint(control);
            }
            return memo.compare(request.unit, request.evidence, request.target, request.base, request.options, control);
        });
    auto invalid_options = f.options();
    invalid_options.comparison_revision = 1;
    invalid([&] { (void)d::image_mode_report(before, f.image, invalid_options); },
            "Image revision was accepted without a worker pool");
    invalid_options.comparison_work = pool;
    invalid([&] { (void)d::image_mode_report(before, f.image, invalid_options); },
            "Image revision was accepted without an input epoch");
    options.comparison_cache = cache;
    options.comparison_work = pool;
    options.comparison_epoch = pool->stats().epoch;
    options.comparison_revision = 1;
    auto older = d::start_image_analysis(before, f.image, options);
    auto executing = std::async(std::launch::async, [&] { return older.next(); });
    struct Release {
        std::mutex& mutex;
        std::condition_variable_any& condition;
        bool& open;
        std::shared_ptr<d::ImageComparisonWorkPool> pool;
        ~Release()
        {
            pool->cancel_all();
            std::lock_guard lock(mutex);
            open = true;
            condition.notify_all();
        }
    } release{mutex, condition, open, pool};
    {
        std::unique_lock lock(mutex);
        need(condition.wait_for(lock, 5s, [&] { return entered; }), "Original pure comparison did not reach its gate");
    }
    SymbolPatch rename;
    rename.name = "_ChangedExternal";
    need(editor
             .apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, rename}},
                    "Replace one normalized comparison")
             .changed,
         "Pool interleave edit failed");
    const auto after = editor.draft();
    options.comparison_revision = 2;
    auto newer = d::start_image_analysis(after, f.image, options);
    auto current_execution = std::async(std::launch::async, [&] { return newer.next(); });
    const bool current_ready = current_execution.wait_for(5s) == std::future_status::ready;
    if (!current_ready) {
        pool->cancel_all();
        std::lock_guard lock(mutex);
        open = true;
        condition.notify_all();
    }
    need(current_ready && current_execution.get(), "Newer report lost or blocked its first input");
    auto current = newer.take_step();
    need(executing.wait_for(5s) == std::future_status::ready && executing.get(),
         "Pure-job replacement discarded the older normalizer");
    auto original = older.take_step();
    need(current.input && original.input && pool->stats().inline_work == 1,
         "Replaced report did not finish its owned normalization");
    const auto a = original.input->details.find(0), b = current.input->details.find(0);
    need(a && b && testing::diff_test::signature(a->target()) != testing::diff_test::signature(b->target()),
         "Shared pool merged different mapping revisions");
    need(older.next() && newer.next(), "Replacing a caller lost an unrelated input");
    auto quiet_old = older.take_step(), quiet_new = newer.take_step();
    need(quiet_old.input && quiet_new.input &&
             quiet_old.input->dependencies.advance(d::image_revision_changes(before, after)).has_value(),
         "Unrelated normalization lost its current dependency proof");
    need(!older.next() && !newer.next(), "Shared reports did not finish");
    const auto old_report = older.take_report(), new_report = newer.take_report();
    need(old_report.json == expected.json && new_report.json != old_report.json,
         "Shared pool changed report source identity or scores");
    // The superseded job's worker counts it once it leaves the stopped gate; the replaced waiter
    // does not wait for that, so wait here until no job is running.
    for (const auto until = std::chrono::steady_clock::now() + 5s;
         pool->stats().running && std::chrono::steady_clock::now() < until;)
        std::this_thread::yield();
    need(pool->stats().running == 0, "Superseded comparison worker did not stop");
    need(pool->stats().cancelled == 1, ("Shared replacement cancelled unrelated jobs: " + std::to_string(pool->stats().cancelled) + " cancelled, 1 expected").c_str());
}
void selected_symbol_priority(Fixture& f)
{
    auto options = f.options();
    const auto expected = d::image_mode_report(f.model, f.image, options);
    options.previous_inputs = expected.inputs;
    options.reuse_inputs = true;
    options.definition_updates = true;
    options.preferred_symbol = "other-function";
    auto selected = d::start_image_analysis(f.model, f.image, options, {}, true, 1);
    std::optional<d::ImageDefinitionUpdate> first;
    while (selected.next()) {
        auto step = selected.take_step();
        if (step.definition && !first)
            first = std::move(step.definition);
    }
    need(first && first->input_index == 0 && first->details.find(0) &&
             first->details.find(0)->target().native_symbol == "other-function",
         "Visible symbol did not outrank the previously preferred unit");
    const auto report = selected.take_report();
    need(report.json == expected.json && report.text == expected.text,
         "Visible-symbol input priority changed the canonical final report");
    options.preferred_unit = "other";
    options.preferred_symbol = "Entry"; // A linkage name is not the stable ID "entry".
    auto named = d::start_image_analysis(f.model, f.image, options, {}, true, 1);
    first.reset();
    while (named.next()) {
        auto step = named.take_step();
        if (step.definition && !first)
            first = std::move(step.definition);
    }
    need(first && first->details.find(0) && first->details.find(0)->target().native_symbol == "other-function" &&
             named.take_report().json == expected.json,
         "An unmatched priority ID borrowed a linkage-name identity");
    for (const auto& value : {std::string{}, std::string(4097, 'x')}) {
        options.preferred_symbol = value;
        invalid(
            [&] {
                auto run = d::start_image_analysis(f.model, f.image, options, {}, true, 1);
                (void)run.next();
            },
            "Invalid priority symbol was accepted");
    }
    need(f.model.work_stats().legacy_materializations == 0, "Priority lookup materialized the mapping");
}
void changed_cross_object_reference(Fixture& f)
{
    auto options = f.options();
    options.dependency_proofs = true;
    const auto capture_other = [&] {
        auto run = d::start_image_analysis(f.model, f.image, options, {}, true, 1);
        while (run.next()) {
            auto step = run.take_step();
            if (step.input && step.input->stamp.path == "other.obj")
                return std::pair{std::move(*step.input), std::move(step.context)};
        }
        throw std::runtime_error("Second object input was missing");
    };
    const auto [old, original] = capture_other();
    const auto file = f.objects / "unit.obj";
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code error;
            fs::copy_file(from, to, fs::copy_options::overwrite_existing, error);
        }
    } restore{f.fixture.object_path, file};
    const std::vector<std::byte> code{std::byte{0xe8}, std::byte{}, std::byte{}, std::byte{}, std::byte{},
                                      std::byte{0xc3}};
    const auto changed = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
         {"other", "Other", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{Rva{}}, {}}},
        {{"call", "text", 1, RelocationKind::Rel32, "other", 0}}));
    testing::PdbDiffFixture::write(file, changed.bytes);
    const auto [fresh, current] = capture_other();
    const auto referenced = [](const d::ImageInputUpdate& input) {
        return Json::parse(input.json).at("symbols").at(0).at("referenced_in_objects").get<bool>();
    };
    need(original && current && old.dependencies.known() && old.content_sha256 == fresh.content_sha256 &&
             !referenced(old) && referenced(fresh),
         "Cross-object relocation did not change the unchanged object's observations");
    const auto unchanged = d::image_revision_changes(f.model, f.model);
    need(!d::replay_image_input(old, *original, *current, unchanged, 1),
         "Changed input capture replayed stale cross-object references");
}
void completion_report_replay(Fixture& f)
{
    detail::RevisionEditor editor(load_project_snapshot(f.fixture.root.parent_path() / "two"));
    const auto before = editor.draft();
    auto options = f.options();
    options.dependency_proofs = true;
    options.capture_name_proposals = true;
    auto prior = d::start_image_analysis(before, f.image, options, {}, true, 1);
    std::shared_ptr<const d::ImageAnalysisContext> prior_context;
    std::optional<d::ImageInputUpdate> prior_input;
    while (prior.next()) {
        auto step = prior.take_step();
        if (step.boundary == d::ImageAnalysisBoundary::Captured)
            prior_context = step.context;
        if (step.input && step.input->stamp.path == "other.obj")
            prior_input = std::move(step.input);
    }
    const auto original = prior.take_report();
    need(original.dependencies.known() && !original.name_proposals.digest.empty(),
         "Completion fixture lacked report or name-proposal evidence");
    need(editor.update_diff_configuration("Done", with_diff_unit_complete(before.diff_configuration(), "other", true)),
         "Completion fixture edit was not applied");
    auto current = d::start_image_analysis(editor.draft(), f.image, options, {}, true, 1);
    need(current.next(), "Completion edit did not capture inputs");
    const auto capture = current.take_step();
    need(bool(capture.context), "Completion edit lost its captured context");
    const auto delta = d::image_revision_changes(before, editor.draft());
    need(prior_context && prior_input, "Completion fixture lacked input replay evidence");
    const auto replayed_input = d::replay_image_input(*prior_input, *prior_context, *capture.context, delta, 1);
    need(replayed_input && replayed_input->comparisons_computed == 0, "Completion edit rescored an input");
    const auto replayed = d::replay_image_report(original, *capture.context, delta);
    need(replayed && replayed->comparisons_computed == 0 && replayed->normalizations_computed == 0 &&
             replayed->name_proposals.digest.empty(),
         "Completion replay rescored or carried a stale name-proposal plan");
    bool input_checked = false;
    while (current.next()) {
        const auto step = current.take_step();
        if (step.input && step.input->stamp.path == "other.obj") {
            const auto fresh_input = Json::parse(step.input->json);
            need(Json::parse(replayed_input->json).at("symbols") == fresh_input.at("symbols"),
                 "Completion input replay disagreed with fresh mask provenance");
            input_checked = true;
        }
    }
    need(input_checked, "Completion fixture lacked fresh input evidence");
    const auto fresh = current.take_report();
    const auto document = Json::parse(replayed->json);
    const auto& inputs = document.at("inputs");
    const auto other = std::ranges::find_if(inputs, [](const auto& input) {
        return input.at("unit_id") == "other";
    });
    need(other != inputs.end(), "Completion replay omitted the marked object");
    need(other->at("unit_complete") == true, "Completion replay missed the current complete flag");
    if (replayed->json != fresh.json) {
        const auto current_document = Json::parse(fresh.json);
        const auto difference = Json::diff(document, current_document);
        if (!difference.empty())
            std::cerr << "Completion replay JSON difference " << difference.front().dump() << '\n';
        const auto mismatch = std::mismatch(replayed->json.begin(), replayed->json.end(),
                                            fresh.json.begin(), fresh.json.end());
        std::cerr << "Completion replay first differing JSON bytes "
                  << replayed->json.substr(mismatch.first - replayed->json.begin(), 80)
                  << " vs " << fresh.json.substr(mismatch.second - fresh.json.begin(), 80) << '\n';
    }
    need(replayed->json == fresh.json, "Completion replay JSON disagreed with fresh report");
    need(replayed->text == fresh.text, "Completion replay text disagreed with fresh report");
}
void cooperative_replay(Fixture& f)
{
    detail::RevisionEditor editor(load_project_snapshot(f.fixture.root.parent_path() / "two"));
    const auto before = editor.draft();
    auto options = f.options();
    options.dependency_proofs = true;
    const auto expected = d::image_mode_report(before, f.image, options);
    auto run = d::start_image_analysis(before, f.image, options, {}, true, 1);
    need(run.next(), "Cooperative run omitted capture boundary");
    auto first = run.take_step();
    need(first.boundary == d::ImageAnalysisBoundary::Captured && !first.input && first.context &&
             first.context->inputs.valid() && first.context->input_count == 2 &&
             first.context->capture_sha256.size() == 64 && first.completed_inputs == 0,
         "Capture boundary credited an input or lost actual context");
    const auto context = first.context;
    const auto hidden = f.objects.parent_path() / "cooperative-objects";
    fs::rename(f.objects, hidden);
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code ec;
            fs::rename(from, to, ec);
        }
    } restore{hidden, f.objects};
    std::map<std::size_t, d::ImageInputUpdate> inputs;
    std::size_t definitions = 0, completed = 0;
    while (run.next()) {
        auto step = run.take_step();
        need(step.context == context, "Cooperative run changed its captured context");
        if (step.boundary == d::ImageAnalysisBoundary::Definitions) {
            need(!step.input && step.completed_inputs == completed && step.definitions_completed == 1,
                 "Definition boundary credited incomplete input scores");
            ++definitions;
        } else {
            need(step.boundary == d::ImageAnalysisBoundary::Input && step.input && step.completed_inputs == ++completed,
                 "Cooperative input completion changed");
            inputs.emplace(step.input_index, std::move(*step.input));
        }
    }
    const auto result = run.take_report();
    need(definitions == 2 && completed == 2 && result.json == expected.json && result.text == expected.text,
         "Cooperative scheduling changed the final report");
    SymbolPatch rename;
    rename.name = "_ChangedExternal";
    need(editor
             .apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, rename}},
                    "Replay one unchanged input")
             .changed,
         "Replay mapping edit failed");
    options.previous_inputs = context->inputs;
    options.reuse_inputs = true;
    auto newer = d::start_image_analysis(editor.draft(), f.image, options, {}, true, 1);
    need(newer.next(), "New cooperative capture failed");
    auto captured = newer.take_step();
    need(captured.boundary == d::ImageAnalysisBoundary::Captured && captured.context &&
             captured.context->inputs_reused && captured.context->capture_sha256 == context->capture_sha256,
         "New capture reread unavailable outputs or changed its metadata");
    const auto changes = d::image_revision_changes(before, editor.draft());
    need(!d::replay_image_input(inputs.at(1), *context, *captured.context, changes, 1), "Affected caller was replayed");
    const auto replay = d::replay_image_input(inputs.at(0), *context, *captured.context, changes, 1);
    need(replay && replay->details.report_sha256() == sha256(replay->json) &&
             replay->details.report_sha256() != inputs.at(0).details.report_sha256() &&
             replay->comparisons_computed == 0,
         "Unchanged input did not receive a new bound manifest");
    const auto document = Json::parse(replay->json);
    need(document.at("completed_inputs") == 1 && document.at("normalization_reused") == true &&
             document.at("symbols") == Json::parse(inputs.at(0).json).at("symbols"),
         "Replay changed rows or retained obsolete progress counts");
    const auto frozen = replay->details.find(0);
    need(frozen && frozen->render().result.complete, "Rebound frozen input did not render");
    auto wrong = *captured.context;
    wrong.capture_sha256 = std::string(64, '0');
    need(!d::replay_image_input(inputs.at(0), *context, wrong, changes, 1), "Replay mixed captured input sets");
    wrong = *captured.context;
    wrong.settings_sha256 = std::string(64, '0');
    need(!d::replay_image_input(inputs.at(0), *context, wrong, changes, 1), "Replay mixed comparison settings");
    auto tampered = inputs.at(0);
    tampered.json.push_back(' ');
    need(!d::replay_image_input(tampered, *context, *captured.context, changes, 1), "Replay accepted unbound JSON");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::replay_image_input(inputs.at(0), *context, *captured.context, changes, 1, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Replay ignored caller cancellation");
    while (newer.next())
        (void)newer.take_step();
    const auto current = newer.take_report();
    need(current.json != result.json, "Current cooperative run lost its mapping edit");
    invalid([&] { (void)d::start_image_analysis(before, f.image, options, {}, true, 4097); },
            "Oversized scheduling quantum was accepted");
    std::stop_source quantum_stop;
    NativeTaskControl quantum_control;
    quantum_control.stop_token = quantum_stop.get_token();
    auto paused = d::start_image_analysis(before, f.image, options, quantum_control, true, 1);
    need(paused.next(), "Quantum cancellation capture missing");
    (void)paused.take_step();
    need(paused.next(), "Quantum cancellation definition missing");
    auto boundary = paused.take_step();
    need(boundary.boundary == d::ImageAnalysisBoundary::Definitions && !boundary.input,
         "Partial quantum exposed an input result");
    quantum_stop.request_stop();
    cancelled = false;
    try {
        (void)paused.next();
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Definition boundary ignored cancellation");
}
void aggregate_replay(Fixture& f)
{
    const auto root = f.objects.parent_path() / "aggregate";
    fs::create_directory(root);
    auto project = load_project_snapshot(f.objects.parent_path() / "two").project();
    project.symbols.push_back({"metadata", "UnlocatedMetadata"});
    project.symbols.push_back(
        {"not-built", "KnownUnused", {}, "other-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
    DiffMask mask;
    mask.id = "aggregate-mask";
    mask.image_sha256 = f.image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 5;
    mask.size = 1;
    mask.note = "Synthetic retained aggregate mask";
    project.diff_configuration = with_diff_mask({}, mask);
    save_project_new(project, root / "project");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    for (const auto& entry : fs::directory_iterator(f.objects))
        fs::copy_file(entry.path(), objects / entry.path().filename());
    const auto body = f.image.read(Rva{0x1010}, 6);
    const auto missing = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{body}}},
        {{"missing", "Missing", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
    testing::PdbDiffFixture::write(objects / "missing.obj", missing.bytes);
    testing::PdbDiffFixture::write(objects / "unreadable.obj", std::vector<std::byte>{std::byte{0xff}});
    auto options = f.options();
    options.rebuilt_root = objects;
    options.dependency_proofs = true;
    const auto before = editor.draft();
    auto original_run = d::start_image_analysis(before, f.image, options, {}, true, 1);
    std::shared_ptr<const d::ImageAnalysisContext> context;
    std::vector<d::ImageInputDependencies> proofs;
    while (original_run.next()) {
        auto step = original_run.take_step();
        context = step.context;
        if (proofs.empty() && context)
            proofs.resize(context->input_count);
        if (step.input)
            proofs.at(step.input_index) = step.input->dependencies;
    }
    const auto original = original_run.take_report();
    need(context && context->input_count == 3 && context->rejected_inputs == 1 && original.dependencies.known() &&
             original.dependencies.retained_bytes() <= options.dependency_bytes,
         "Complete aggregate omitted its bounded canonical proof set");
    const auto document = Json::parse(original.json);
    need(original.not_built == 1 && document.at("summary").at("located").get<unsigned>() > 0 &&
             document.at("masking").at("resolved_own_target_bytes") == 1 && !document.at("overview").empty(),
         "Aggregate fixture did not exercise Locate, missing definitions, masks and physical coverage");
    const auto seal = [&](const auto& values, std::size_t budget = 8 * 1024 * 1024) {
        return d::ImageDependencyBuilder::complete(before, original, *context, values, budget);
    };
    need(seal(proofs).known(), "Valid report proof cannot be sealed");
    auto invalid_proofs = proofs;
    invalid_proofs.pop_back();
    need(!seal(invalid_proofs).known(), "Missing input proof accepted as a complete aggregate");
    invalid_proofs = proofs;
    invalid_proofs[1] = invalid_proofs[0];
    need(!seal(invalid_proofs).known(), "Duplicated proof concealed an unproven input");
    invalid_proofs = proofs;
    std::swap(invalid_proofs[0], invalid_proofs[1]);
    need(!seal(invalid_proofs).known(), "Permuted input proofs accepted");
    invalid_proofs = proofs;
    invalid_proofs[0] = {};
    need(!seal(invalid_proofs).known() && !seal(proofs, 4096).known(),
         "Unknown proof or aggregate retention refusal narrowed complete comparison");
    options.previous_inputs = context->inputs;
    options.reuse_inputs = true;
    const auto rename = [&](std::string id, std::string name) {
        SymbolPatch patch;
        patch.name = std::move(name);
        need(editor
                 .apply(std::vector<Operation>{SymbolOperation{std::move(id), EditMode::Update, patch}},
                        "Aggregate replay metadata edit")
                 .changed,
             "Aggregate fixture edit failed");
    };
    rename("metadata", "RenamedMetadata");
    auto changes = d::image_revision_changes(before, editor.draft());
    need(changes.global_observations_unchanged(), "Unlocated data rename invalidated global geometry");
    auto current_run = d::start_image_analysis(editor.draft(), f.image, options, {}, true, 1);
    need(current_run.next(), "Current aggregate capture missing");
    auto current_context = current_run.take_step().context;
    need(current_context && current_context->inputs_reused, "Current aggregate did not reuse captured inputs");
    const auto hidden = root / "hidden-objects";
    fs::rename(objects, hidden);
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code ec;
            fs::rename(from, to, ec);
        }
    } restore{hidden, objects};
    const auto replay = d::replay_image_report(original, *current_context, changes);
    need(replay && replay->dependencies.known() && replay->comparisons_computed == 0 &&
             replay->comparisons_reused == original.comparisons_computed + original.comparisons_reused &&
             replay->inputs_reused && replay->details.report_sha256() == sha256(replay->json),
         "Unchanged complete report could not replay without output IO");
    while (current_run.next())
        (void)current_run.take_step();
    const auto fresh = current_run.take_report();
    need(replay->json == fresh.json && replay->text == fresh.text && replay->not_built == fresh.not_built &&
             replay->ownership_disagreements == fresh.ownership_disagreements,
         "Replayed aggregate differs from fresh masks, Locate, coverage or totals");
    for (std::size_t n = 0; n < document.at("symbols").size(); ++n) {
        const auto a = replay->details.find(n), b = fresh.details.find(n);
        need(bool(a) == bool(b), "Aggregate replay changed sparse detail availability");
        if (a)
            need(testing::diff_test::signature(a->target()) == testing::diff_test::signature(b->target()) &&
                     testing::diff_test::signature(a->base()) == testing::diff_test::signature(b->base()),
                 "Aggregate replay retained different frozen inputs");
    }
    for (unsigned n = 0; n < 6; ++n) {
        auto wrong = *current_context;
        if (n == 0)
            wrong.capture_sha256.assign(64, '0');
        if (n == 1)
            wrong.build_sha256.assign(64, '0');
        if (n == 2)
            wrong.settings_sha256.assign(64, '0');
        if (n == 3)
            ++wrong.input_count;
        if (n == 4)
            ++wrong.rejected_inputs;
        if (n == 5)
            wrong.locate = !wrong.locate;
        need(!d::replay_image_report(original, wrong, changes), "Aggregate replay mixed captured contexts");
    }
    for (unsigned n = 0; n < 5; ++n) {
        auto tampered = original;
        if (n == 0)
            tampered.json += ' ';
        if (n == 1)
            tampered.text += ' ';
        if (n == 2)
            ++tampered.not_built;
        if (n == 3)
            ++tampered.ownership_disagreements;
        if (n == 4)
            tampered.details = {};
        need(!d::replay_image_report(tampered, *current_context, changes),
             "Aggregate replay accepted unbound evidence");
    }
    auto owned_report = original;
    auto owned_context = *current_context;
    auto owned_changes = changes;
    NativeTaskControl releasing;
    releasing.progress = [&](const auto&) {
        owned_report = {};
        owned_context = {};
        owned_changes = {};
    };
    auto retained = d::replay_image_report(owned_report, owned_context, owned_changes, &releasing);
    need(retained && retained->json == fresh.json && !owned_report.dependencies.known(),
         "Aggregate replay lost ownership during a progress callback");
    std::stop_source stop;
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    cancelled.progress = [&](const auto&) { stop.request_stop(); };
    for (unsigned n = 0; n < 2; ++n) {
        bool refused = false;
        try {
            (void)d::replay_image_report(original, *current_context, changes, &cancelled);
        } catch (const TaskCancelled&) {
            refused = true;
        }
        need(refused, "Aggregate replay ignored mid-flight or initial cancellation");
    }
    const auto intermediate = editor.draft();
    rename("metadata", "AgainMetadata");
    auto next = d::image_revision_changes(intermediate, editor.draft());
    auto chained = d::replay_image_report(*replay, *current_context, next);
    need(chained && chained->json == original.json && !d::replay_image_report(original, *current_context, next),
         "Aggregate replay lost its exact advanced source");
    rename("metadata", "Missing");
    next = d::image_revision_changes(chained->dependencies.source(), editor.draft());
    need(next.global_observations_unchanged() && !d::replay_image_report(*chained, *current_context, next),
         "Global stability bypassed a raw-name input dependency");
    need(editor.undo(), "Aggregate dependency-collision Undo failed");
    const auto mapped_before = editor.draft();
    rename("not-built", "RenamedKnownUnused");
    next = d::image_revision_changes(mapped_before, editor.draft());
    need(!next.global_observations_unchanged() && !d::replay_image_report(*chained, *current_context, next),
         "Mapped function rename reused old Locate/not-built observations");
    need(before.work_stats().legacy_materializations == 0 && editor.draft().work_stats().legacy_materializations == 0,
         "Aggregate replay materialized a retained mapping");
}
void resumable_control(Fixture& f)
{
    struct Counter {
        std::size_t calls = 0;
        void operator()(const NativeTaskProgress&) { ++calls; }
    };
    NativeTaskControl original;
    original.progress = Counter{};
    std::size_t publications = 0;
    original.publishing = [&] { ++publications; };
    (void)d::image_mode_report(f.model, f.image, f.options(), &original);
    const auto* callback = original.progress.target<Counter>();
    need(callback && callback->calls > 0 && publications == 0,
         "Synchronous report copied its mutable callback or entered publication");
    auto options = f.options();
    const auto expected = d::image_mode_report(f.model, f.image, options);
    auto boundaries = d::start_image_analysis(f.model, f.image, options, {}, false);
    std::size_t count = 0;
    while (boundaries.next()) {
        const auto step = boundaries.take_step();
        need(!step.input && step.completed_inputs == ++count, "Disabled presentation lost a native input boundary");
    }
    auto complete = boundaries.take_report();
    need(count == 2 && complete.json == expected.json && complete.text == expected.text,
         "Boundary-only report changed");
    options.input_ready = [](auto) {};
    invalid([&] { (void)d::start_image_analysis(f.model, f.image, options); },
            "Resumable run accepted an ambiguous observer delivery route");
    options.input_ready = {};
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    auto cancelled = d::start_image_analysis(f.model, f.image, options, control);
    need(cancelled.next(), "Cancellation fixture has no first input");
    auto retained = cancelled.take_step();
    stop.request_stop();
    bool refused = false;
    try {
        (void)cancelled.next();
    } catch (const TaskCancelled&) {
        refused = true;
    }
    need(refused && cancelled.done(), "Suspended run ignored live cancellation");
    refused = false;
    try {
        (void)cancelled.take_report();
    } catch (const TaskCancelled&) {
        refused = true;
    }
    need(refused, "Cancelled run exposed an aggregate");
    need(retained.input && retained.input->details.find(0) && retained.input->details.find(0)->render().result.complete,
         "Cancellation invalidated a previously owned input");
    auto empty = f.options();
    const auto directory = f.objects.parent_path() / "empty-run";
    fs::create_directory(directory);
    empty.rebuilt_root = directory;
    auto empty_run = d::start_image_analysis(f.model, f.image, empty);
    need(!empty_run.next() && empty_run.done() && Json::parse(empty_run.take_report().json).at("inputs").empty(),
         "Empty input set yielded fabricated work");
}
void resumable_admission(Fixture& f)
{
    using namespace std::chrono_literals;
    auto options = f.options();
    options.dependency_proofs = true;
    std::promise<void> entered, release;
    const auto reached = entered.get_future();
    const auto released = release.get_future().share();
    std::atomic_bool gated = false;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        if (!gated.exchange(true)) {
            entered.set_value();
            released.wait();
        }
    };
    auto run = d::start_image_analysis(f.model, f.image, options, control);
    auto executing = std::async(std::launch::async, [&] { return run.next(); });
    struct Release {
        std::promise<void>& value;
        ~Release()
        {
            try {
                value.set_value();
            } catch (...) {
            }
        }
    } unblock{release};
    need(reached.wait_for(5s) == std::future_status::ready, "Run did not reach its progress gate");
    // Move the public facade while its local execution owner keeps the frame.
    auto moved = std::move(run);
    need(!run.valid() && !moved.done(), "Executing move lost its state");
    invalid([&] { (void)moved.next(); }, "Concurrent resume was admitted");
    invalid([&] { (void)moved.take_step(); }, "Concurrent input take was admitted");
    invalid([&] { (void)moved.take_report(); }, "Concurrent report take was admitted");
    auto independent = d::start_image_analysis(f.model, f.image, options);
    auto progressing = std::async(std::launch::async, [&] { return independent.next(); });
    const bool independent_ready = progressing.wait_for(5s) == std::future_status::ready;
    if (!independent_ready)
        release.set_value(); // Release before a future destructor can wait.
    need(independent_ready && progressing.get(), "One executing run blocked an independent source frame");
    need(independent.take_step().input.has_value(), "Independent source lost its input");
    release.set_value();
    need(executing.wait_for(5s) == std::future_status::ready && executing.get(),
         "Execution did not survive facade move");
    auto first = moved.take_step();
    need(first.input && first.input->dependencies.known(), "Moved execution lost its owned proof");
    while (moved.next())
        (void)moved.take_step();
    need(!moved.take_report().json.empty(), "Moved execution did not complete");
}
void resumable_lifetime(Fixture& f)
{
    d::ImageAnalysisRun run;
    auto options = f.options();
    options.dependency_proofs = true;
    bool entered = false;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        if (entered)
            return;
        entered = true;
        invalid([&] { (void)run.next(); }, "Reentrant resume was admitted");
        invalid([&] { (void)run.take_step(); }, "Reentrant input take was admitted");
        invalid([&] { (void)run.take_report(); }, "Reentrant report take was admitted");
        run = {};
    };
    run = d::start_image_analysis(f.model, f.image, options, control);
    need(run.next() && entered && !run.valid(), "Callback release destroyed its active coroutine");
    control.progress = [](const auto&) { throw std::runtime_error("resumable observer failure"); };
    auto failure = d::start_image_analysis(f.model, f.image, options, control);
    bool refused = false;
    try {
        (void)failure.next();
    } catch (const std::runtime_error& e) {
        refused = std::string_view(e.what()) == "resumable observer failure";
    }
    need(refused && failure.done(), "Resumable observer exception was lost");
    refused = false;
    try {
        (void)failure.take_report();
    } catch (const std::runtime_error& e) {
        refused = std::string_view(e.what()) == "resumable observer failure";
    }
    need(refused, "Failed run exposed a report");
    need(!d::image_mode_report(f.model, f.image, f.options()).json.empty(), "Failed run prevented a successful retry");
}
void progress(Fixture& f)
{
    auto options = f.options();
    auto baseline = d::image_mode_report(f.model, f.image, options);
    std::vector<d::ImageInputUpdate> updates;
    options.input_ready = [&](auto update) {
        need(update.input_count == 2 && update.completed_inputs == updates.size() + 1, "Wrong progress counts");
        auto doc = Json::parse(update.json);
        need(doc.at("schema") == "diffzilla.image-input-progress" && doc.at("image_report_complete") == false &&
                 doc.at("locate_pending") == true && !doc.contains("overview") && !doc.contains("summary") &&
                 !doc.contains("not_built"),
             "Partial input pretended to have aggregate findings");
        need(doc.at("symbols").size() == update.row_count && update.row_count == 1 && update.details.size() == 1 &&
                 update.details.report_sha256() == sha256(update.json),
             "Partial detail lost manifest");
        need(update.inputs.valid() && update.inputs.input_count() == 2, "Progress lost complete captured inputs");
        need(update.details.find(0) && update.details.find(0)->render().result.complete,
             "Partial detail did not render");
        updates.push_back(std::move(update));
    };
    auto streamed = d::image_mode_report(f.model, f.image, options);
    need(streamed.json == baseline.json && streamed.text == baseline.text, "Progress changed complete report");
    need(updates.size() == 2 && updates[0].input_index == 1 && updates[1].input_index == 0,
         "Priority/canonical input indices lost");
    auto complete = Json::parse(baseline.json);
    for (const auto& update : updates) {
        auto part = Json::parse(update.json);
        need(part.at("settings") == complete.at("settings") &&
                 part.at("settings_sha256") == complete.at("settings_sha256") &&
                 part.at("build_sha256") == complete.at("build_sha256"),
             "Progress lost settings/build identity");
        auto local = update.details.find(0), full = baseline.details.find(update.input_index);
        need(local && full &&
                 testing::diff_test::signature(local->target()) == testing::diff_test::signature(full->target()) &&
                 testing::diff_test::signature(local->base()) == testing::diff_test::signature(full->base()),
             "Wrong frozen unit row");
    }
    options.update_bytes = 4095;
    bool refused = false;
    try {
        (void)d::image_mode_report(f.model, f.image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid progress byte limit accepted");
}
void oversized_update(Fixture& f)
{
    const auto file = f.objects / "large.obj";
    const std::vector<std::byte> body{std::byte{0xc3}};
    std::vector<diffzilla::Symbol> symbols;
    for (unsigned n = 0; n < 40; ++n) {
        const auto id = "large-" + std::to_string(n);
        symbols.push_back({id, "Unpaired_" + std::string(128, 'x') + std::to_string(n), SymbolBinding::External,
                           SymbolKind::Function, DefinedSymbol{"code", 0}, 1});
    }
    const auto object = emit_coff(
        ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}}, symbols, {}));
    testing::PdbDiffFixture::write(file, object.bytes);
    struct Remove {
        fs::path path;
        ~Remove()
        {
            std::error_code ec;
            fs::remove(path, ec);
        }
    } remove{file};
    auto options = f.options();
    options.locate = false;
    const auto baseline = d::image_mode_report(f.model, f.image, options);
    std::size_t largest = 0;
    options.input_ready = [&](auto update) {
        need(update.problem.empty(), "Unlimited progress fixture refused");
        largest = std::max(largest, update.json.size());
    };
    need(d::image_mode_report(f.model, f.image, options).json == baseline.json, "Full progress changed comparison");
    need(largest > 4096, "Output fixture did not exercise a byte boundary");
    options.update_bytes = largest;
    options.input_ready = [](auto update) { need(update.problem.empty(), "Exact update bound refused"); };
    need(d::image_mode_report(f.model, f.image, options).json == baseline.json, "Exact bound changed final results");
    options.update_bytes = largest - 1;
    bool warned = false;
    options.input_ready = [&](auto update) {
        if (!update.problem.empty()) {
            warned = true;
            need(update.json.empty() && !update.details.enabled(), "Refusal exposed a partial manifest");
        }
    };
    const auto limited = d::image_mode_report(f.model, f.image, options);
    need(warned && limited.json == baseline.json && limited.text == baseline.text,
         "One-under presentation budget changed/refused complete comparison");
    std::cout << "largest input update: " << largest << " bytes; exact/one-under checked\n";
}
void cancellation(Fixture& f)
{
    auto options = f.options();
    auto baseline = d::image_mode_report(f.model, f.image, options);
    std::optional<d::ImageInputUpdate> first;
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    options.input_ready = [&](auto update) {
        first = std::move(update);
        stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::image_mode_report(f.model, f.image, options, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && first && first->completed_inputs == 1, "Cancellation published a complete image");
    auto hidden = f.objects.parent_path() / "hidden-objects";
    fs::rename(f.objects, hidden);
    struct Restore {
        fs::path from, to;
        ~Restore()
        {
            std::error_code ec;
            fs::rename(from, to, ec);
        }
    } restore{hidden, f.objects};
    need(first->details.find(0)->render().result.complete, "Cancellation invalidated detail");
    auto next = f.options();
    next.previous_inputs = first->inputs;
    next.reuse_inputs = true;
    auto resumed = d::image_mode_report(f.model, f.image, next);
    need(resumed.inputs_reused && resumed.json == baseline.json, "Cancelled aggregate lost captured input reuse");
}
void observer(Fixture& f)
{
    auto options = f.options();
    options.input_ready = [](auto) { throw std::runtime_error("observer stopped"); };
    bool stopped = false;
    try {
        (void)d::image_mode_report(f.model, f.image, options);
    } catch (const std::runtime_error& e) {
        stopped = std::string_view(e.what()) == "observer stopped";
    }
    need(stopped, "Observer exception was swallowed");
    options.comparison_cache = std::make_shared<d::ImageComparisonCache>();
    options.comparison_work = std::make_shared<d::ImageComparisonWorkPool>(options.comparison_cache);
    options.comparison_epoch = options.comparison_work->stats().epoch;
    options.input_ready = [&](auto) { options.comparison_work->cancel_all(); };
    bool cancelled = false;
    try {
        (void)d::image_mode_report(f.model, f.image, options);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Observer retired epoch but aggregate completed");
}
void definition_progress(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture fixture(root, true);
    auto project = fixture.project;
    auto bytes = read_binary(fixture.image_path);
    project.contributions.front().size = 0x100;
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}};
    const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                      std::byte{0},    std::byte{0}, std::byte{0xc3}};
    for (unsigned n = 1; n < 9; ++n) {
        const auto id = "stable-" + std::to_string(n), name = "_Stable" + std::to_string(n);
        project.symbols.push_back(
            {id, name, {}, "code", Rva{0x1000 + n * 16}, SymbolBinding::External, SymbolKind::Function, 6});
        symbols.push_back({id, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", n * 16}, 6});
        std::copy(body.begin(), body.end(), bytes.begin() + 0x200 + n * 16);
    }
    const auto image = parse_pe(bytes);
    project.image.sha256 = image.sha256();
    testing::PdbDiffFixture::write(fixture.image_path, bytes);
    DiffMask mask;
    mask.id = "priority-mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 0;
    mask.size = 1;
    mask.note = "Synthetic selected-symbol priority mask";
    project.diff_configuration = with_diff_mask({}, mask);
    const auto mapping = root / "prefix-project";
    save_project_new(project, mapping);
    const auto model = load_project_read_view(mapping);
    const auto digest = model.digest();
    symbols.push_back(
        {"external", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}});
    testing::PdbDiffFixture::write(
        fixture.object_path,
        emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code,
                               InitializedData{image.read(Rva{0x1000}, 0x100)}}},
                             std::move(symbols), {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}))
            .bytes);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    options.input_unit = "unit";
    options.input_cache_bytes = options.detail_bytes = 4 * 1024 * 1024;
    const auto expected = d::image_mode_report(model, image, options);
    options.previous_inputs = expected.inputs;
    options.reuse_inputs = true;
    options.definition_updates = true;
    invalid([&] { (void)d::start_image_analysis(model, image, options, {}, true, 0); },
            "Definition presentation accepted a zero scheduling quantum");
    invalid([&] { (void)d::start_image_analysis(model, image, options, {}, false, 1); },
            "Definition presentation accepted disabled input delivery");
    // Snapshot reuse must survive removal of the original compiler output.
    fs::rename(fixture.object_path, root / "parked.obj");
    for (const std::size_t quantum : {1u, 3u}) {
        auto run = d::start_image_analysis(model, image, options, {}, true, quantum);
        std::vector<d::ImageDefinitionUpdate> prefixes;
        std::optional<d::ImageInputUpdate> complete;
        std::size_t next = quantum, copied = 0;
        while (run.next()) {
            auto step = run.take_step();
            if (step.definition) {
                need(step.boundary == d::ImageAnalysisBoundary::Definitions && !step.input &&
                         step.completed_inputs == 0 && step.definitions_completed == next,
                     "Definition presentation credited an unfinished input");
                const auto& value = *step.definition;
                const auto document = Json::parse(value.json);
                need(value.problem.empty() && value.row_count == next && value.input_index == 0 &&
                         value.input_count == 1 && value.inputs.valid() && value.inputs_reused &&
                         value.details.report_sha256() == sha256(value.json) &&
                         document.at("schema") == "diffzilla.image-definition-progress" &&
                         document.at("input_complete") == false && document.at("image_report_complete") == false &&
                         document.at("definitions_completed") == next && document.at("completed_inputs") == 0 &&
                         !document.contains("summary") && !document.contains("overview"),
                     "Definition prefix lost its provenance or claimed image totals");
                copied += value.row_count;
                next *= 2;
                prefixes.push_back(std::move(*step.definition));
            }
            if (step.input) {
                need(step.completed_inputs == 1 && !step.definition, "Completed input boundary changed");
                complete = std::move(step.input);
            }
        }
        const auto result = run.take_report();
        run = {};
        need(complete.has_value() && result.json == expected.json && result.text == expected.text &&
                 !prefixes.empty() && copied < 18,
             "Definition presentation changed the report or copied quadratic prefixes");
        const auto rows = Json::parse(complete->json).at("symbols");
        for (const auto& value : prefixes) {
            const auto prefix = Json::parse(value.json).at("symbols");
            for (std::size_t n = 0; n < value.row_count; ++n) {
                need(prefix.at(n) == rows.at(n), "Definition prefix disagrees with its completed input");
                const auto capture = value.details.find(n), full = complete->details.find(n);
                need(capture && full &&
                         testing::diff_test::signature(capture->target()) ==
                             testing::diff_test::signature(full->target()) &&
                         testing::diff_test::signature(capture->base()) == testing::diff_test::signature(full->base()),
                     "Definition prefix retained inputs from another row");
                need(capture->render().result.complete, "Delivered definition did not survive its producer");
            }
        }
    }
    for (const auto* id : {"stable-8", "entry", "deleted-symbol"}) {
        auto preferred = options;
        preferred.preferred_symbol = id;
        auto run = d::start_image_analysis(model, image, preferred, {}, true, 1);
        std::optional<d::ImageDefinitionUpdate> first;
        std::optional<d::ImageInputUpdate> complete;
        while (run.next()) {
            auto step = run.take_step();
            if (step.definition && !first)
                first = std::move(step.definition);
            if (step.input)
                complete = std::move(step.input);
        }
        const auto report = run.take_report();
        const std::string expected_first = std::string_view(id) == "stable-8" ? "stable-8" : "entry";
        need(first && complete && first->details.find(0) &&
                 first->details.find(0)->target().native_symbol == expected_first,
             "Selected definition was not normalized before its siblings");
        need(report.json == expected.json && report.text == expected.text,
             "Selected-first processing changed masks, coverage or canonical report bytes");
        const auto canonical = Json::parse(report.json).at("symbols");
        const auto processed = Json::parse(complete->json).at("symbols");
        for (std::size_t n = 0; n < processed.size(); ++n) {
            const auto at = std::find_if(canonical.begin(), canonical.end(), [&](const auto& row) {
                return row.at("base_symbol_index") == processed[n].at("base_symbol_index");
            });
            need(at != canonical.end() && *at == processed[n], "Completed priority row changed canonical identity");
            const auto index = static_cast<std::size_t>(at - canonical.begin());
            const auto local = complete->details.find(n), final = report.details.find(index);
            need(local && final &&
                     testing::diff_test::signature(local->target()) == testing::diff_test::signature(final->target()) &&
                     testing::diff_test::signature(local->base()) == testing::diff_test::signature(final->base()),
                 "Canonical reordering rebound a frozen priority row to another definition");
        }
    }
    auto bounded = options;
    bounded.update_bytes = 4096;
    auto limited = d::start_image_analysis(model, image, bounded, {}, true, 1);
    bool refused = false;
    while (limited.next()) {
        const auto step = limited.take_step();
        if (step.definition && !step.definition->problem.empty()) {
            refused = true;
            need(step.definition->json.empty() && !step.definition->details.enabled(),
                 "Refused definition prefix exposed a truncated manifest");
        }
    }
    need(refused && limited.take_report().json == expected.json,
         "Definition presentation budget narrowed the complete report");
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    auto cancelled = d::start_image_analysis(model, image, options, control, true, 1);
    std::optional<d::ImageDefinitionUpdate> retained;
    while (cancelled.next()) {
        auto step = cancelled.take_step();
        if (step.definition) {
            retained = std::move(step.definition);
            break;
        }
    }
    need(retained.has_value(), "Cancellation fixture omitted its first definition");
    stop.request_stop();
    bool stopped = false;
    try {
        (void)cancelled.next();
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    cancelled = {};
    const auto frozen = retained->details.find(0);
    need(stopped && frozen && frozen->render().result.complete,
         "Cancellation lost a delivered definition or resumed obsolete normalization");
    need(model.work_stats().legacy_materializations == 0 && load_project_snapshot(mapping).project().digest == digest,
         "Definition presentation materialized or modified mapping metadata");
}
void delivery()
{
    need(d::image_input_progress_fits(4, 2, 4, 2, 8, 4), "Exact window progress limit refused");
    need(!d::image_input_progress_fits(5, 2, 4, 2, 8, 4) && !d::image_input_progress_fits(4, 3, 4, 2, 8, 4),
         "Window progress admission exceeded its byte/row limit");
    need(!d::image_input_progress_fits(1, 1, ~std::size_t{}, 0, 8, 4), "Window progress admission overflowed");
    using namespace std::chrono_literals;
    auto message = std::make_shared<d::ImageInputDelivery>(d::ImageInputUpdate{"owned"});
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    auto waiter = std::async(std::launch::async, [&] {
        try {
            message->wait(&control);
            return false;
        } catch (const TaskCancelled&) {
            return true;
        }
    });
    stop.request_stop();
    need(waiter.wait_for(5s) == std::future_status::ready && waiter.get(), "Cancelled delivery waited for GUI");
    auto value = message->take();
    need(value && value->json == "owned" && !message->take(), "Delivery lost/duplicated message");
    message->acknowledge();
    auto acknowledged = std::make_shared<d::ImageInputDelivery>(d::ImageInputUpdate{"once"});
    auto waiting = std::async(std::launch::async, [&] { acknowledged->wait(nullptr); });
    acknowledged->acknowledge();
    need(waiting.wait_for(5s) == std::future_status::ready, "Acknowledgement did not release producer");
    waiting.get();
    need(!acknowledged->take(), "Acknowledged undelivered message was retained");
    auto failed = std::make_shared<d::ImageInputDelivery>(d::ImageInputUpdate{"failed"});
    failed->acknowledge(std::make_exception_ptr(std::runtime_error("adoption failed")));
    bool refused = false;
    try {
        failed->wait(nullptr);
    } catch (const std::runtime_error& e) {
        refused = std::string_view(e.what()) == "adoption failed";
    }
    need(refused, "GUI adoption error did not reach the producer");
}
} // namespace
int main()
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    auto root =
        fs::temp_directory_path() /
        ("diffzilla-image-progress-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{root};
    try {
        fs::create_directories(root);
        Fixture f(root);
        resumable(f);
        interleaved_revisions(f);
        shared_pool_revisions(f);
        selected_symbol_priority(f);
        changed_cross_object_reference(f);
        cooperative_replay(f);
        completion_report_replay(f);
        aggregate_replay(f);
        resumable_control(f);
        resumable_admission(f);
        resumable_lifetime(f);
        progress(f);
        oversized_update(f);
        cancellation(f);
        observer(f);
        definition_progress(root / "prefixes");
        delivery();
        std::cout << "diff_image_progress_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
