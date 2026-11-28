#include "diff_image_run.hpp"
#include "diff_image_replay.hpp"
#include "diff_fixture.hpp"
#include "allocation_counter.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run resumable image allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
std::uint64_t position = 0;
void run(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    const auto original = read_binary(fixture.object_path);
    const auto digest = model.digest();
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    options.input_unit = "unit";
    options.input_cache_bytes = 4 * 1024 * 1024;
    options.detail_bytes = 4 * 1024 * 1024;
    options.dependency_proofs = true;
    const auto baseline = d::image_mode_report(model, image, options);
    need(baseline.inputs.valid(), "Run failure fixture has no complete input snapshot");
    options.previous_inputs = baseline.inputs;
    options.reuse_inputs = true;
    std::weak_ptr<int> marker;
    const auto make = [&](std::size_t quantum = 0, bool prefixes = false, bool priority = false) {
        auto selected = options;
        selected.definition_updates = prefixes;
        if (priority)
            selected.preferred_symbol = "entry";
        auto owner = std::make_shared<int>(42);
        marker = owner;
        NativeTaskControl control;
        control.progress = [owner = std::move(owner)](const auto&) { (void)owner; };
        return d::start_image_analysis(model, image, std::move(selected), std::move(control), true, quantum);
    };
    const auto unchanged = [&] {
        need(marker.expired(), "Suspended coroutine leaked its owned control/frame");
        need(read_binary(fixture.object_path) == original &&
                 load_project_snapshot(fixture.root).project().digest == digest &&
                 model.work_stats().legacy_materializations == 0,
             "Run fault changed bytes/metadata or materialized its source");
    };
    const auto step_check = [&](const d::ImageAnalysisStep& step) {
        need(step.input && step.input_index == 0 && step.input_count == 1 && step.completed_inputs == 1,
             "Fault returned a different or missing input");
        const auto& input = *step.input;
        const auto json = Json::parse(input.json);
        need(json.at("image_report_complete") == false && !json.contains("overview") && !json.contains("summary") &&
                 input.inputs.valid() && input.inputs.context_sha256() == baseline.inputs.context_sha256() &&
                 input.details.report_sha256() == sha256(input.json),
             "Fault returned a partial input as an aggregate or lost its manifest");
        for (std::size_t n = 0; n < input.row_count; ++n)
            if (const auto capture = input.details.find(n)) {
                const auto rendered = capture->render();
                const auto score = d::strict_score(rendered.result, false);
                const auto& row = json.at("symbols").at(n);
                need(row.at("strict_percent").is_null() ? !score
                                                        : score && *score == row.at("strict_percent").get<double>(),
                     "Fault returned a score from another frozen input");
            }
    };
    begin_allocations();
    auto creation = make();
    const auto creation_count = end_allocations().calls;
    need(creation.valid() && !creation.done() && !marker.expired(), "Run creation failed");
    creation = {};
    unchanged();
    std::cout << "resumable creation: " << creation_count << " positions\n";
    need(creation_count > 0, "No coroutine creation allocations");
    for (std::uint64_t n = 0; n < creation_count; ++n) {
        position = n;
        std::optional<d::ImageAnalysisRun> value;
        fail_allocation_after(n);
        try {
            value.emplace(make());
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Run creation fault did not execute");
        if (value)
            need(value->valid() && !value->done(), "Fault returned an invalid run");
        value.reset();
        unchanged();
        auto retry = make();
        need(retry.valid(), "Run creation retry failed");
        retry = {};
        unchanged();
    }
    auto first = make();
    begin_allocations();
    need(first.next(), "Run fixture has no first input");
    auto initial = first.take_step();
    const auto first_count = end_allocations().calls;
    step_check(initial);
    first = {};
    unchanged();
    std::cout << "resumable first input: " << first_count << " positions\n";
    need(first_count > 0, "No first-input allocations");
    for (std::uint64_t n = 0; n < first_count; ++n) {
        position = n;
        auto current = make();
        std::optional<d::ImageAnalysisStep> delivered;
        fail_allocation_after(n);
        try {
            need(current.next(), "Fault converted a retained input into an absent input");
            delivered = current.take_step();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "First-input allocation position did not execute");
        if (delivered)
            step_check(*delivered);
        current = {};
        unchanged();
        auto retry = make();
        need(retry.next(), "First-input retry failed");
        step_check(retry.take_step());
        retry = {};
        unchanged();
    }
    auto aggregate = make();
    need(aggregate.next(), "Aggregate fixture has no first input");
    auto retained = aggregate.take_step();
    begin_allocations();
    need(!aggregate.next(), "Aggregate fixture has an extra input");
    auto result = aggregate.take_report();
    const auto aggregate_count = end_allocations().calls;
    need(result.json == baseline.json && result.text == baseline.text, "Aggregate baseline changed");
    aggregate = {};
    unchanged();
    std::cout << "resumable aggregate: " << aggregate_count << " positions\n";
    need(aggregate_count > 0, "No aggregate allocations");
    for (std::uint64_t n = 0; n < aggregate_count; ++n) {
        position = n;
        auto current = make();
        need(current.next(), "Aggregate setup failed");
        (void)current.take_step();
        std::optional<d::ImageModeReport> complete;
        fail_allocation_after(n);
        try {
            need(!current.next(), "Aggregate resumed an extra input");
            complete = current.take_report();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Aggregate fault did not execute");
        if (complete)
            need(complete->json == baseline.json && complete->text == baseline.text,
                 "Fault returned an incorrect complete aggregate");
        current = {};
        unchanged();
        // Previously delivered owned inputs remain valid through final refusal.
        step_check(retained);
    }
    auto priority = make(0, false, true);
    need(priority.next(), "Priority finalization fixture omitted its input");
    step_check(priority.take_step());
    begin_allocations();
    need(!priority.next(), "Priority finalization yielded an extra input");
    const auto priority_report = priority.take_report();
    const auto priority_count = end_allocations().calls;
    need(priority_report.json == baseline.json && priority_report.text == baseline.text,
         "Priority finalization changed the baseline report");
    priority = {};
    unchanged();
    std::cout << "priority aggregate: " << priority_count << " positions\n";
    for (std::uint64_t n = 0; n < priority_count; ++n) {
        position = n;
        auto current = make(0, false, true);
        need(current.next(), "Priority fault fixture omitted its input");
        step_check(current.take_step());
        std::optional<d::ImageModeReport> fault_report;
        fail_allocation_after(n);
        try {
            need(!current.next(), "Priority fault yielded an extra input");
            fault_report = current.take_report();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Priority finalization allocation did not execute");
        if (fault_report)
            need(fault_report->json == baseline.json && fault_report->text == baseline.text,
                 "Priority fault returned inconsistent canonical output");
        current = {};
        unchanged();
    }
    for (unsigned phase = 0; phase < 4; ++phase) {
        const auto advance = [&](d::ImageAnalysisRun& value) {
            if (phase == 1 || phase == 2) {
                need(value.next(), "Cooperative setup omitted capture");
                need(value.take_step().boundary == d::ImageAnalysisBoundary::Captured, "Wrong capture boundary");
            }
        };
        const auto check = [&](const d::ImageAnalysisStep& step) {
            need(step.context && step.context->inputs.valid() && !step.input && step.completed_inputs == 0 &&
                     step.boundary == ((phase == 1 || phase == 2) ? d::ImageAnalysisBoundary::Definitions
                                                                  : d::ImageAnalysisBoundary::Captured),
                 "Cooperative fault published incomplete input credit");
            need(step.definition.has_value() == (phase == 2), "Definition presentation boundary was lost");
            if (step.definition) {
                const auto& value = *step.definition;
                if (!value.problem.empty())
                    need(value.json.empty() && !value.details.enabled(), "Refused prefix exposed partial bytes");
                else {
                    const auto document = Json::parse(value.json);
                    need(document.at("schema") == "diffzilla.image-definition-progress" &&
                             document.at("input_complete") == false && document.at("completed_inputs") == 0 &&
                             value.row_count == 1 && value.details.report_sha256() == sha256(value.json),
                         "Fault returned a definition with incorrect provenance");
                }
            }
        };
        auto measured = make(1, phase == 2, phase == 3);
        advance(measured);
        begin_allocations();
        need(measured.next(), "Cooperative measured boundary missing");
        auto step = measured.take_step();
        const auto count = end_allocations().calls;
        check(step);
        measured = {};
        unchanged();
        std::cout << "cooperative "
                  << (phase == 3   ? "priority capture"
                      : phase == 2 ? "definition prefix"
                      : phase      ? "definition"
                                   : "capture")
                  << ": " << count << " positions\n";
        for (std::uint64_t n = 0; n < count; ++n) {
            position = n;
            auto current = make(1, phase == 2, phase == 3);
            advance(current);
            std::optional<d::ImageAnalysisStep> delivered;
            fail_allocation_after(n);
            try {
                need(current.next(), "Cooperative fault omitted boundary");
                delivered = current.take_step();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const auto triggered = end_allocation_failure();
            need(triggered, "Cooperative allocation position did not execute");
            if (delivered)
                check(*delivered);
            current = {};
            unchanged();
        }
    }
    auto source = make(1);
    std::shared_ptr<const d::ImageAnalysisContext> context;
    std::optional<d::ImageInputUpdate> captured;
    while (source.next()) {
        auto step = source.take_step();
        if (step.context)
            context = step.context;
        if (step.input)
            captured = std::move(step.input);
    }
    const auto complete = source.take_report();
    source = {};
    unchanged();
    need(context && captured && captured->dependencies.known() && complete.dependencies.known(),
         "Replay fault fixture missing input or aggregate proof");
    const auto changes = d::image_revision_changes(model, model);
    const auto original_json = captured->json;
    const std::string original_hash(captured->details.report_sha256());
    const auto replay = [&] { return d::replay_image_input(*captured, *context, *context, changes, 1); };
    const auto replay_check = [&](const d::ImageInputUpdate& value) {
        step_check({0, 1, 1, value});
        need(value.dependencies.known() && value.comparisons_computed == 0 &&
                 value.details.report_sha256() == sha256(value.json),
             "Replay fault lost provenance");
    };
    begin_allocations();
    const auto replayed = replay();
    const auto replay_count = end_allocations().calls;
    need(replayed.has_value(), "Unchanged captured input cannot replay");
    replay_check(*replayed);
    std::cout << "manifest replay: " << replay_count << " positions\n";
    for (std::uint64_t n = 0; n < replay_count; ++n) {
        position = n;
        std::optional<d::ImageInputUpdate> value;
        fail_allocation_after(n);
        try {
            value = replay();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Replay allocation position did not execute");
        if (value)
            replay_check(*value);
        need(captured->json == original_json && captured->details.report_sha256() == original_hash,
             "Replay allocation failure changed its original input");
        step_check({0, 1, 1, *captured});
        unchanged();
    }
    const auto replay_retry = replay();
    need(replay_retry.has_value() && replay_retry->json == replayed->json, "Replay retry changed");
    const auto aggregate_replay = [&] { return d::replay_image_report(complete, *context, changes); };
    const auto aggregate_check = [&](const d::ImageModeReport& value) {
        need(value.json == complete.json && value.text == complete.text && value.dependencies.known() &&
                 value.details.report_sha256() == sha256(value.json) && value.comparisons_computed == 0,
             "Aggregate replay fault returned mixed report evidence");
    };
    begin_allocations();
    const auto aggregate_replayed = aggregate_replay();
    const auto aggregate_replay_count = end_allocations().calls;
    need(aggregate_replayed.has_value(), "Unchanged aggregate cannot replay");
    aggregate_check(*aggregate_replayed);
    std::cout << "aggregate replay: " << aggregate_replay_count << " positions\n";
    for (std::uint64_t n = 0; n < aggregate_replay_count; ++n) {
        position = n;
        std::optional<d::ImageModeReport> value;
        fail_allocation_after(n);
        try {
            value = aggregate_replay();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Aggregate replay allocation position did not execute");
        if (value)
            aggregate_check(*value);
        need(complete.json == baseline.json && complete.text == baseline.text &&
                 complete.details.report_sha256() == sha256(complete.json),
             "Aggregate replay failure changed its sealed source");
        unchanged();
    }
    const auto aggregate_retry = aggregate_replay();
    need(aggregate_retry.has_value(), "Aggregate replay retry failed");
    aggregate_check(*aggregate_retry);
    auto retry = make();
    while (retry.next())
        step_check(retry.take_step());
    const auto final = retry.take_report();
    need(final.json == baseline.json && final.text == baseline.text, "Final run retry changed");
    retry = {};
    unchanged();
}
} // namespace
int main()
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-image-run-faults-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{root};
    try {
        std::cout << std::unitbuf;
        fs::create_directories(root);
        run(root);
        std::cout << "diff_image_run_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
