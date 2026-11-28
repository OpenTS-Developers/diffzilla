#include "../src/process_environment.hpp"
#include "../src/process_runner.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
#include <optional>
#include <stdexcept>
#ifdef _DEBUG
#error Run process allocation injection only in Release.
#endif
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace
{
using namespace diffzilla::detail;
using namespace diffzilla::benchmark;
namespace fs = std::filesystem;
using namespace std::chrono_literals;
void need(bool good, const char* message)
{
    if (!good)
        throw std::runtime_error(message);
}
ProcessString native(std::u8string_view value) { return fs::path(value).native(); }
std::size_t handle_count()
{
#ifdef _WIN32
    DWORD count = 0;
    need(GetProcessHandleCount(GetCurrentProcess(), &count) != FALSE, "Cannot inspect process handles");
    return count;
#else
    std::error_code error;
    std::size_t count = 0;
    const fs::path directory = "/proc/self/fd";
    if (!fs::is_directory(directory, error))
        return 0;
    for (const auto& entry : fs::directory_iterator(directory)) {
        (void)entry;
        ++count;
    }
    return count;
#endif
}
bool same(const PreparedProcessEnvironment& a, const PreparedProcessEnvironment& b)
{
    return a.custom == b.custom && a.block == b.block && a.entries == b.entries;
}
void environment_failures()
{
    ProcessEnvironment source;
    source.variables = {{native(u8"DIFFZILLA_PROCESS_FAULT_VALUE"), native(u8"literal %VALUE% é 字")},
                        {native(u8"DIFFZILLA_PROCESS_FAULT_EMPTY"), ProcessString{}},
                        {native(u8"DIFFZILLA_PROCESS_FAULT_REMOVE"), std::nullopt}};
    PreparedProcessEnvironment expected;
    need(!prepare_process_environment(source, expected, {}), "Missing environment fault baseline");
    PreparedProcessEnvironment sentinel;
    sentinel.custom = true;
    sentinel.entries = {native(u8"sentinel=value")};
    sentinel.block = {static_cast<ProcessString::value_type>('s'), 0, 0};
    PreparedProcessEnvironment output;
    begin_allocations();
    const auto baseline = prepare_process_environment(source, output, {});
    const auto count = end_allocations().calls;
    need(!baseline && same(output, expected) && count, "No environment preparation allocations");
    std::size_t refused = 0, recovered = 0;
    const auto handles = handle_count();
    for (std::uint64_t n = 0; n < count; ++n) {
        output = sentinel;
        bool failed = false;
        std::optional<ProcessResult> error;
        fail_allocation_after(n);
        try {
            error = prepare_process_environment(source, output, {});
        } catch (const std::bad_alloc&) {
            failed = true;
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Environment failure position did not run");
        if (failed || error) {
            ++refused;
            need(same(output, sentinel), "Failed preparation published a partial environment");
        } else {
            ++recovered;
            need(same(output, expected), "Environment recovery changed the complete block");
        }
        need(handle_count() == handles, "Environment allocation refusal leaked a handle");
    }
    need(refused && !prepare_process_environment(source, output, {}) && same(output, expected),
         "Environment refusal broke retry");
    std::cout << "environment failure positions: " << count << "; refused: " << refused << "; recovered: " << recovered
              << '\n';
}
void snapshot_failures()
{
    ProcessEnvironment source;
    source.inherit = false;
    source.variables = {{native(u8"CAPTURED_VALUE"), native(u8"literal é 字 value")},
                        {native(u8"EMPTY"), ProcessString{}},
                        {native(u8"REMOVED"), std::nullopt}};
    ProcessEnvironment expected;
    need(!freeze_process_environment(source, expected), "Missing captured environment baseline");
    const auto encoded = expected.snapshot->encoded();
    ProcessEnvironment sentinel;
    sentinel.variables = {{native(u8"SENTINEL"), native(u8"unchanged")}};
    ProcessEnvironment output = sentinel;
    begin_allocations();
    auto result = freeze_process_environment(source, output);
    const auto freezes = end_allocations().calls;
    need(!result && freezes && output.snapshot->encoded() == encoded, "Missing capture allocations");
    for (std::uint64_t n = 0; n < freezes; ++n) {
        output = sentinel;
        bool failed = false;
        std::optional<ProcessResult> error;
        fail_allocation_after(n);
        try {
            error = freeze_process_environment(source, output);
        } catch (const std::bad_alloc&) {
            failed = true;
        }
        const auto triggered = end_allocation_failure();
        need(triggered && (failed || error), "Capture allocation refusal did not propagate");
        need(!output.snapshot && output.inherit && output.variables.size() == 1 &&
                 output.variables.front().name == sentinel.variables.front().name &&
                 output.variables.front().value == sentinel.variables.front().value,
             "Capture refusal published partial output");
    }
    auto restored = expected.snapshot;
    begin_allocations();
    result = read_process_environment_snapshot(encoded, restored);
    const auto restores = end_allocations().calls;
    need(!result && restores, "Missing snapshot restore allocations");
    const auto before = expected.snapshot;
    for (std::uint64_t n = 0; n < restores; ++n) {
        restored = before;
        bool failed = false;
        std::optional<ProcessResult> error;
        fail_allocation_after(n);
        try {
            error = read_process_environment_snapshot(encoded, restored);
        } catch (const std::bad_alloc&) {
            failed = true;
        }
        const auto triggered = end_allocation_failure();
        need(triggered && (failed || error) && restored == before, "Restore refusal adopted partial state");
    }
    need(!freeze_process_environment(source, output) && !read_process_environment_snapshot(encoded, restored) &&
             restored->encoded() == encoded && source.variables.size() == 3 && !source.inherit && !source.snapshot,
         "Snapshot refusal changed inputs or broke retry");
    std::cout << "snapshot failure positions: capture=" << freezes << "; restore=" << restores << '\n';
}
void execution_failures(const fs::path& self)
{
    ProcessCommand command{self, {"--emit"}, 17, 13};
    if (process_working_directory_supported())
        command.working_directory = fs::current_path();
    command.environment.variables = {{native(u8"DIFFZILLA_PROCESS_FAULT_VALUE"), native(u8"exact value")}};
    command.output_policy = ProcessOutputPolicy::RetainTail;
    const auto original = command;
    const auto operation = [&] { return run_process(command, {}, std::chrono::steady_clock::now() + 15s); };
    const auto validate = [](const ProcessResult& result) {
        const std::string out = "0123456789abcdefghijklmnop", err = "abcdefghijklmnopqrstuv";
        need(result.status == ProcessStatus::Completed && result.exit_code == 0 &&
                 result.stdout_text == out.substr(out.size() - 17) &&
                 result.stderr_text == err.substr(err.size() - 13) &&
                 result.stdout_discarded_bytes == out.size() - 17 && result.stderr_discarded_bytes == err.size() - 13,
             "Recovered process result lost complete tail or exit status");
    };
    validate(operation());
    const auto handles = handle_count();
    begin_allocations();
    auto baseline = operation();
    const auto count = end_allocations().calls;
    validate(baseline);
    need(count, "No process execution allocations");
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<ProcessResult> result;
        fail_allocation_after(n);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Process failure position did not run");
        if (result && result->status == ProcessStatus::Completed) {
            validate(*result);
            ++recovered;
        } else
            ++refused;
        need(handle_count() == handles, "Process allocation refusal leaked handles");
        need(command.executable == original.executable && command.arguments == original.arguments &&
                 command.working_directory == original.working_directory &&
                 command.output_policy == original.output_policy &&
                 command.environment.inherit == original.environment.inherit &&
                 command.environment.variables.size() == 1 &&
                 command.environment.variables[0].name == original.environment.variables[0].name &&
                 command.environment.variables[0].value == original.environment.variables[0].value &&
                 command.stdout_limit == original.stdout_limit && command.stderr_limit == original.stderr_limit,
             "Process allocation refusal changed its command");
    }
    need(refused, "Process fault replay had no refusals");
    validate(operation());
    need(handle_count() == handles, "Process retry leaked handles");
    std::cout << "process failure positions: " << count << "; refused: " << refused << "; recovered: " << recovered
              << '\n';
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
        if (argc == 2 && fs::path(argv[1]) == "--emit") {
            std::cout << "0123456789abcdefghijklmnop";
            std::cerr << "abcdefghijklmnopqrstuv";
            return 0;
        }
        need(argc == 1, "Unexpected process-fault argument");
        environment_failures();
        snapshot_failures();
        execution_failures(fs::absolute(fs::path(argv[0])));
        std::cout << "process_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
