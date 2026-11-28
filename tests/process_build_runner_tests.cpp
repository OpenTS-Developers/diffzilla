#include "../src/process_environment.hpp"
#include "../src/process_runner.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <type_traits>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
#include <windows.h>
#else
#include <cstdlib>
#include <signal.h>
#include <unistd.h>
#endif
namespace
{
using namespace diffzilla::detail;
namespace fs = std::filesystem;
using namespace std::chrono_literals;
ProcessString native(std::u8string_view value) { return fs::path(value).native(); }
void require(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
std::optional<ProcessString> variable(const ProcessString& name)
{
#ifdef _WIN32
    SetLastError(ERROR_SUCCESS);
    const auto size = GetEnvironmentVariableW(name.c_str(), nullptr, 0);
    if (!size) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND)
            return {};
        require(GetLastError() == ERROR_SUCCESS, "Cannot inspect test environment");
        return ProcessString{};
    }
    ProcessString out(size, 0);
    const auto read = GetEnvironmentVariableW(name.c_str(), out.data(), size);
    require(read < size, "Test environment changed unexpectedly");
    out.resize(read);
    return out;
#else
    if (const auto* value = std::getenv(name.c_str()))
        return ProcessString(value);
    return {};
#endif
}
bool assign_variable(const ProcessString& name, const std::optional<ProcessString>& value)
{
#ifdef _WIN32
    return SetEnvironmentVariableW(name.c_str(), value ? value->c_str() : nullptr) != FALSE;
#else
    return (value ? setenv(name.c_str(), value->c_str(), 1) : unsetenv(name.c_str())) == 0;
#endif
}
struct ScopedVariable {
    ProcessString name;
    std::optional<ProcessString> before;
    ScopedVariable(ProcessString n, ProcessString value) : name(std::move(n)), before(variable(name))
    {
        require(assign_variable(name, value), "Cannot prepare test environment");
    }
    ~ScopedVariable() { assign_variable(name, before); }
};
std::string payload(std::size_t size, unsigned salt)
{
    std::string out(size, 0);
    for (std::size_t n = 0; n < size; ++n)
        out[n] = static_cast<char>((n * 7 + salt) % 251);
    return out;
}
std::string stdout_payload() { return payload(200003, 13) + "STDOUT-END\n"; }
std::string stderr_payload() { return payload(140123, 47) + "STDERR-END\n"; }
int child(const std::vector<fs::path>& args)
{
    if (args[1] == "--context" || args[1] == "--environment") {
        require(args.size() == 5, "Malformed child context request");
        if (args[1] == "--context") {
            std::ifstream input("marker.txt");
            std::string marker;
            std::getline(input, marker);
            require(marker == args[2].string(), "Child working directory changed");
        }
        require(variable(native(u8"DIFFZILLA_PROCESS_VALUE")) == args[3].native(), "Child environment value changed");
        require(variable(native(u8"DIFFZILLA_PROCESS_EMPTY")) == ProcessString{}, "Empty child variable was deleted");
        require(!variable(native(u8"DIFFZILLA_PROCESS_REMOVE")), "Deleted child variable was inherited");
        const auto parent = variable(native(u8"DIFFZILLA_PROCESS_PARENT_ONLY"));
        require(args[4] == "present" ? parent == native(u8"parent") : !parent,
                "Environment inheritance policy changed");
        std::cout << "context-ok\n";
        return 0;
    }
#ifdef _WIN32
    if (args[1] == "--drive-environment") {
        require(args.size() == 3, "Malformed drive environment request");
        auto* block = GetEnvironmentStringsW();
        require(block != nullptr, "Cannot inspect child environment block");
        bool found = false;
        for (const auto* at = block; *at; at += std::char_traits<wchar_t>::length(at) + 1)
            found = found || ProcessString(at) == args[2].native();
        FreeEnvironmentStringsW(block);
        require(found, "Captured Windows drive state was omitted from the child");
        std::cout << "drive-ok\n";
        return 0;
    }
#endif
    if (args[1] == "--tail" || args[1] == "--tail-failure") {
        const auto out = stdout_payload(), err = stderr_payload();
        std::cout.write(out.data(), static_cast<std::streamsize>(out.size()));
        std::cerr.write(err.data(), static_cast<std::streamsize>(err.size()));
        return args[1] == "--tail-failure" ? 7 : 0;
    }
    if (args[1] == "--hold") {
#ifdef _WIN32
        std::cout << GetCurrentProcessId() << '\n' << std::flush;
#else
        std::cout << getpid() << '\n' << std::flush;
#endif
        std::this_thread::sleep_for(30s);
        return 0;
    }
    throw std::runtime_error("Unexpected process test child mode");
}
std::string snapshot_wire(const std::vector<ProcessString>& entries)
{
#ifdef _WIN32
    std::string result = "diffzilla/environment/windows/v1";
#else
    std::string result = "diffzilla/environment/posix/v1";
#endif
    const auto number = [&](std::uint64_t value) {
        for (unsigned n = 0; n < 8; ++n)
            result.push_back(static_cast<char>((value >> (n * 8)) & 255));
    };
    number(entries.size());
    for (const auto& entry : entries) {
        number(entry.size());
        using U = std::make_unsigned_t<ProcessString::value_type>;
        for (const auto unit : entry)
            for (unsigned n = 0; n < sizeof(U); ++n)
                result.push_back(static_cast<char>((static_cast<U>(unit) >> (n * 8)) & 255));
    }
    return result;
}
void frozen_environment_tests(const fs::path& self)
{
    ScopedVariable parent(native(u8"DIFFZILLA_PROCESS_PARENT_ONLY"), native(u8"parent"));
    ScopedVariable value(native(u8"DIFFZILLA_PROCESS_VALUE"), native(u8"before-freeze"));
    ScopedVariable removed(native(u8"DIFFZILLA_PROCESS_REMOVE"), native(u8"remove-me"));
    ProcessEnvironment policy;
    policy.variables = {{native(u8"DIFFZILLA_PROCESS_EMPTY"), ProcessString{}},
                        {native(u8"DIFFZILLA_PROCESS_REMOVE"), std::nullopt}};
    ProcessEnvironment frozen;
    require(!freeze_process_environment(policy, frozen) && !frozen.inherit && frozen.variables.empty() &&
                frozen.snapshot,
            "Freezing failed to produce a complete replacement environment");
    require(assign_variable(value.name, native(u8"after-freeze")), "Cannot change parent test variable");
    ProcessCommand command{self, {"--environment", "unused", "before-freeze", "present"}, 128, 128};
    command.environment = frozen;
    const auto run = [&] {
        const auto result = run_process(command, {}, std::chrono::steady_clock::now() + 5s);
        require(result.status == ProcessStatus::Completed && result.exit_code == 0 &&
                    result.stdout_text == "context-ok\n",
                "Frozen child inherited subsequent parent changes");
    };
    run();
    const auto encoded = frozen.snapshot->encoded();
    auto restored = frozen.snapshot;
    require(!read_process_environment_snapshot(encoded, restored) && restored->encoded() == encoded &&
                std::ranges::equal(restored->entries(), frozen.snapshot->entries()),
            "Native snapshot round trip changed entries");
    command.environment.snapshot = restored;
    run();
    command.environment.variables = {{value.name, native(u8"explicit-override")}};
    command.arguments[2] = "explicit-override";
    run();
    ProcessEnvironment refrozen;
    require(!freeze_process_environment(command.environment, refrozen) && refrozen.snapshot->encoded() != encoded,
            "Snapshot overlays were ignored during refreeze");
    command.environment = refrozen;
    run();
    require(variable(value.name) == native(u8"after-freeze"), "Capture or child launch mutated the parent");
    const auto sentinel = restored;
    const auto rejects = [&](std::string bad) {
        const auto unchanged = restored;
        const auto result = read_process_environment_snapshot(bad, restored);
        require(result && result->status == ProcessStatus::InvalidInput && restored == unchanged,
                "Malformed snapshot was accepted or published partial state");
        require(result->message.find("sensitive-marker") == std::string::npos, "Invalid snapshot printed values");
    };
    rejects({});
    rejects("diffzilla/environment/other/v1");
    rejects(snapshot_wire({native(u8"BAD")}));
    rejects(snapshot_wire({native(u8"=bad")}));
    rejects(snapshot_wire({native(u8"Z=1"), native(u8"A=2")}));
    rejects(snapshot_wire({native(u8"A=sensitive-marker"), native(u8"A=duplicate")}));
    auto nul_entry = native(u8"A=sensitive-marker");
    nul_entry.push_back(0);
    rejects(snapshot_wire({nul_entry}));
    rejects(encoded + "extra");
    auto huge = snapshot_wire({});
    huge.back() = static_cast<char>(255);
    rejects(huge);
    const auto small_wire = snapshot_wire({native(u8"A=1"), native(u8"B=two")});
    for (std::size_t n = 0; n < small_wire.size(); ++n)
        rejects(small_wire.substr(0, n));
    rejects(encoded.substr(0, encoded.size() - 1));
    ProcessEnvironment invalid = frozen;
    invalid.inherit = true;
    const auto original_snapshot = frozen.snapshot;
    require(freeze_process_environment(invalid, frozen).has_value() && frozen.snapshot == original_snapshot,
            "Ambiguous snapshot/inheritance policy changed output");
    PreparedProcessEnvironment prepared;
    require(prepare_process_environment(invalid, prepared, {}).has_value(),
            "Runner admitted ambiguous snapshot inheritance");
    std::stop_source stop;
    stop.request_stop();
    const auto cancelled = freeze_process_environment(policy, frozen, stop.get_token());
    require(cancelled && cancelled->status == ProcessStatus::Cancelled && frozen.snapshot == original_snapshot,
            "Cancelled freeze changed output");
    require(read_process_environment_snapshot(encoded, restored, stop.get_token())->status ==
                    ProcessStatus::Cancelled &&
                restored == sentinel,
            "Cancelled snapshot read changed output");
    ProcessEnvironment empty;
    empty.inherit = false;
    require(!freeze_process_environment(empty, empty) && empty.snapshot && empty.snapshot->entries().empty(),
            "In-place empty capture failed");
    ProcessString raw = native(u8"RAW=");
#ifdef _WIN32
    raw.push_back(static_cast<wchar_t>(0xd800));
#else
    raw.push_back(static_cast<char>(255));
#endif
    const auto native_wire = snapshot_wire({raw});
    require(!read_process_environment_snapshot(native_wire, restored) && restored->encoded() == native_wire,
            "Snapshot transcoded native code units");
#ifdef _WIN32
    const auto drive = native(u8"=X:=X:\\synthetic directory");
    require(!read_process_environment_snapshot(snapshot_wire({drive}), restored), "Windows drive entry was rejected");
    command.environment = {};
    command.environment.inherit = false;
    command.environment.snapshot = restored;
    command.arguments = {"--drive-environment", fs::path(drive)};
    const auto result = run_process(command, {}, std::chrono::steady_clock::now() + 5s);
    require(result.status == ProcessStatus::Completed && result.exit_code == 0 && result.stdout_text == "drive-ok\n",
            "Runner lost restored Windows drive entries");
    rejects(snapshot_wire({native(u8"A=1"), native(u8"a=2")}));
#else
    require(!read_process_environment_snapshot(snapshot_wire({native(u8"A=1"), native(u8"a=2")}), restored),
            "POSIX environment names became case-insensitive");
    rejects(snapshot_wire({native(u8"=X:=X:/synthetic")}));
#endif
    ProcessEnvironment bounded;
    bounded.inherit = false;
    for (unsigned n = 0; n < process_environment_variables; ++n)
        bounded.variables.push_back({fs::path("VAR_" + std::to_string(n)).native(), native(u8"v")});
    ProcessEnvironment maximum;
    require(!freeze_process_environment(bounded, maximum) &&
                maximum.snapshot->entries().size() == process_environment_variables,
            "Exact snapshot variable-count limit was refused");
    require(!read_process_environment_snapshot(maximum.snapshot->encoded(), restored),
            "Maximum variable count did not restore");
    const auto maximum_sentinel = maximum.snapshot;
    bounded.variables.push_back({native(u8"ONE_TOO_MANY"), native(u8"v")});
    require(freeze_process_environment(bounded, maximum).has_value() && maximum.snapshot == maximum_sentinel,
            "Oversized capture variable count changed output");
    bounded.variables = {{native(u8"L"), ProcessString(process_environment_characters - 4,
                                                       static_cast<ProcessString::value_type>('q'))}};
    require(!freeze_process_environment(bounded, maximum) &&
                !read_process_environment_snapshot(maximum.snapshot->encoded(), restored),
            "Exact snapshot character limit was refused");
    bounded.variables.front().value->push_back(static_cast<ProcessString::value_type>('q'));
    const auto full = maximum.snapshot;
    require(freeze_process_environment(bounded, maximum).has_value() && maximum.snapshot == full,
            "Oversized capture character count changed output");
    rejects(snapshot_wire({native(u8"L=") + *bounded.variables.front().value}));
    rejects(std::string(process_environment_snapshot_bytes + 1, 'x'));
    std::cout << "environment snapshot tests: passed\n";
}
void tests(const fs::path& self)
{
    const auto phase = [](const char* label) {
        if (variable(native(u8"DIFFZILLA_PROCESS_TRACE")))
            std::cerr << "process phase: " << label << std::endl;
    };
    phase("context");

    const auto parent_directory = fs::current_path();
    ScopedVariable parent(native(u8"DIFFZILLA_PROCESS_PARENT_ONLY"), native(u8"parent"));
    ScopedVariable removed(native(u8"DIFFZILLA_PROCESS_REMOVE"), native(u8"remove-me"));
    ScopedVariable original(native(u8"DIFFZILLA_PROCESS_VALUE"), native(u8"parent-value"));
    ScopedVariable empty(native(u8"DIFFZILLA_PROCESS_EMPTY"), native(u8"parent-not-empty"));
    const auto root = fs::temp_directory_path() / fs::path(u8"diffzilla-process-é-字") /
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    require(fs::create_directories(root / "one") && fs::create_directory(root / "two"),
            "Cannot create process fixtures");
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code error;
            fs::remove_all(path, error);
        }
    } cleanup{root};
    for (const auto name : {"one", "two"}) {
        std::ofstream file(root / name / "marker.txt");
        file << name;
        require(bool(file), "Cannot write process marker");
    }
    const auto context = [&](const char* marker, std::u8string_view value) {
        ProcessCommand command{
            self,
            {process_working_directory_supported() ? "--context" : "--environment", marker, fs::path(value), "present"},
            128,
            128};
        if (process_working_directory_supported())
            command.working_directory = root / marker;
        command.environment.variables = {{native(u8"DIFFZILLA_PROCESS_VALUE"), native(value)},
                                         {native(u8"DIFFZILLA_PROCESS_EMPTY"), ProcessString{}},
                                         {native(u8"DIFFZILLA_PROCESS_REMOVE"), std::nullopt}};
        return command;
    };
    const auto run = [](const ProcessCommand& command, ProcessOutputObserver observer = {}) {
        return run_process(command, {}, std::chrono::steady_clock::now() + 15s, std::move(observer));
    };
    const auto successful = [](const ProcessResult& result) {
        if (result.status != ProcessStatus::Completed || result.exit_code != 0 ||
            result.stdout_text != "context-ok\n" || !result.stderr_text.empty())
            std::cerr << "child context status=" << static_cast<int>(result.status)
                      << " exit=" << result.exit_code.value_or(-1) << " stdout bytes=" << result.stdout_text.size()
                      << " message=" << result.message << " stderr=" << result.stderr_text << '\n';
        require(result.status == ProcessStatus::Completed && result.exit_code == 0 &&
                    result.stdout_text == "context-ok\n" && result.stderr_text.empty(),
                "Child context request failed");
    };
    auto command = context("one", u8"C:\\VC5\\include;é 字 %UNEXPANDED% & $;");
    successful(run(command));
    phase("parallel contexts");
    auto first = std::async(std::launch::async, [&] { return run(command); });
    auto second = std::async(std::launch::async, [&] { return run(context("two", u8"other environment")); });
    successful(first.get());
    successful(second.get());
    phase("explicit environment");
    auto frozen = command;
    frozen.environment.inherit = false;
    frozen.arguments.at(3) = "absent";
    for (const auto key : {u8"PATH", u8"SystemRoot", u8"WINDIR", u8"LD_LIBRARY_PATH", u8"DYLD_LIBRARY_PATH"})
        if (const auto value = variable(native(key)))
            frozen.environment.variables.push_back({native(key), value});
    successful(run(frozen));
    require(fs::current_path() == parent_directory && variable(parent.name) == native(u8"parent") &&
                variable(original.name) == native(u8"parent-value") &&
                variable(removed.name) == native(u8"remove-me") && variable(empty.name) == native(u8"parent-not-empty"),
            "Runner changed parent environment or directory");
    phase("invalid environments");
    const auto invalid = [&](ProcessEnvironmentVariable value) {
        auto bad = command;
        bad.environment.variables.push_back(std::move(value));
        require(run(bad).status == ProcessStatus::InvalidInput, "Invalid environment was launched");
    };
    invalid({{}, native(u8"value")});
    invalid({native(u8"BAD=NAME"), native(u8"value")});
    auto nul = native(u8"BAD");
    nul.push_back(0);
    nul += native(u8"NAME");
    invalid({nul, native(u8"value")});
    invalid({native(u8"VALUE_WITH_NUL"), nul});
    invalid({native(u8"DIFFZILLA_PROCESS_VALUE"), native(u8"duplicate")});
#ifdef _WIN32
    invalid({native(u8"diffzilla_process_value"), native(u8"duplicate")});
#endif
    invalid({native(u8"TOO_LONG"),
             ProcessString(process_environment_characters, static_cast<ProcessString::value_type>('x'))});
    auto too_many = command;
    too_many.environment.variables.resize(process_environment_variables + 1);
    require(run(too_many).status == ProcessStatus::InvalidInput, "Environment variable count limit was ignored");
    phase("merged environment budget");
    {
        ScopedVariable large(native(u8"DIFFZILLA_PROCESS_LARGE_PARENT"),
                             ProcessString(4096, static_cast<ProcessString::value_type>('p')));
        auto merged = command;
        merged.environment.variables[0].value =
            ProcessString(process_environment_characters - 1000, static_cast<ProcessString::value_type>('v'));
        require(run(merged).status == ProcessStatus::InvalidInput, "Merged environment escaped its character budget");
    }
    for (const auto& directory : {fs::path("relative"), root / "absent", root / "one" / "marker.txt"}) {
        auto bad = command;
        bad.working_directory = directory;
        require(run(bad).status == ProcessStatus::InvalidInput, "Invalid child working directory was launched");
    }
    if (!process_working_directory_supported())
        std::cout << "process cwd capability unavailable; environment tests still executed\n";
    phase("tail and observer");
    ProcessCommand output{self, {"--tail"}, 37, 29};
    output.output_policy = ProcessOutputPolicy::RetainTail;
    const auto expected_out = stdout_payload(), expected_err = stderr_payload();
    std::string observed_out, observed_err;
    auto result = run(output, [&](const ProcessOutput& data) {
        (data.stream == ProcessStream::Stdout ? observed_out : observed_err).append(data.bytes);
        output.stdout_limit = 0;
        output.stderr_limit = 0;
        output.arguments.clear();
        output.output_policy = static_cast<ProcessOutputPolicy>(99);
    });
    require(result.status == ProcessStatus::Completed && result.exit_code == 0 &&
                result.stdout_text == expected_out.substr(expected_out.size() - 37) &&
                result.stderr_text == expected_err.substr(expected_err.size() - 29) &&
                result.stdout_discarded_bytes == expected_out.size() - 37 &&
                result.stderr_discarded_bytes == expected_err.size() - 29 && observed_out == expected_out &&
                observed_err == expected_err,
            "Tail capture, binary observation or sealed command changed");
    phase("zero tail");
    output = {self, {"--tail"}, 0, 0};
    output.output_policy = ProcessOutputPolicy::RetainTail;
    result = run(output);
    require(result.status == ProcessStatus::Completed && result.stdout_text.empty() && result.stderr_text.empty() &&
                result.stdout_discarded_bytes == expected_out.size() &&
                result.stderr_discarded_bytes == expected_err.size(),
            "Zero-sized tail failed to drain output");
    phase("failed tail");
    output = {self, {"--tail-failure"}, 31, 23};
    output.output_policy = ProcessOutputPolicy::RetainTail;
    result = run(output);
    require(result.status == ProcessStatus::Failed && result.exit_code == 7 &&
                result.stdout_text == expected_out.substr(expected_out.size() - 31) &&
                result.stderr_text == expected_err.substr(expected_err.size() - 23),
            "Large failed build lost its exit code or log tail");
    phase("hard limit");
    output = {self, {"--tail"}, 32, 32};
    require(run(output).status == ProcessStatus::OutputLimit, "Hard output policy was relaxed");
    output.output_policy = static_cast<ProcessOutputPolicy>(99);
    require(run(output).status == ProcessStatus::InvalidInput, "Invalid output policy was launched");
    phase("cancellation and timeout");
    ProcessCommand hold{self, {"--hold"}, 128, 128};
    std::stop_source stop;
    result = run_process(hold, stop.get_token(), std::chrono::steady_clock::now() + 5s,
                         [&](const ProcessOutput&) { stop.request_stop(); });
    require(result.status == ProcessStatus::Cancelled, "Output cancellation did not stop the child");
    result = run_process(hold, {}, std::chrono::steady_clock::now() + 100ms);
    require(result.status == ProcessStatus::TimedOut, "Child timeout was lost");
    phase("observer exception");
    bool threw = false;
    std::string pid_text;
#ifdef _WIN32
    HANDLE watched = nullptr;
#endif
    try {
        run(hold, [&](const ProcessOutput& data) {
            if (data.stream != ProcessStream::Stdout)
                return;
            pid_text.append(data.bytes);
            if (pid_text.find('\n') == pid_text.npos)
                return;
#ifdef _WIN32
            watched = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(std::stoul(pid_text)));
            require(watched != nullptr, "Cannot observe live child for exception cleanup");
#endif
            throw std::runtime_error("observer refusal");
        });
    } catch (const std::runtime_error& error) {
        threw = std::string_view(error.what()) == "observer refusal";
    }
#ifdef _WIN32
    const bool reaped = watched && WaitForSingleObject(watched, 0) == WAIT_OBJECT_0;
    if (watched)
        CloseHandle(watched);
    require(reaped, "Observer exception left a live child");
#else
    require(!pid_text.empty() && kill(static_cast<pid_t>(std::stol(pid_text)), 0) != 0,
            "Observer exception left a live child");
#endif
    require(threw, "Observer exception did not propagate");
    require(fs::current_path() == parent_directory && variable(original.name) == native(u8"parent-value"),
            "Failure cleanup changed parent context");
    phase("finished");
    std::cout << "process_build_runner_tests: passed\n";
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
#if defined(_MSC_VER) && defined(_DEBUG)
        _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
        _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
#ifdef _WIN32
        require(_setmode(_fileno(stdout), _O_BINARY) != -1 && _setmode(_fileno(stderr), _O_BINARY) != -1,
                "Cannot select exact-byte test output");
#endif
        std::vector<fs::path> args;
        for (int n = 0; n < argc; ++n)
            args.emplace_back(argv[n]);
        if (argc > 1)
            return child(args);
        tests(fs::absolute(args[0]));
        frozen_environment_tests(fs::absolute(args[0]));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "process_build_runner_tests: " << error.what() << '\n';
        return 1;
    }
}
