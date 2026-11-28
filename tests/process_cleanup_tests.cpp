// Process runner cleanup: timeouts, cancellation, descendants, stream limits and concurrency,
// with this program standing in as the child it starts. Also the path checks callers make
// with ordinary_process_file before they start a process.
#include "../src/process_runner.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
extern char** environ;
#endif

namespace {
namespace fs = std::filesystem;
using namespace diffzilla::detail;
using namespace std::chrono_literals;

constexpr std::size_t stdout_limit = 4 * 1024 * 1024;
constexpr std::size_t stderr_limit = 64 * 1024;

void require(bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

void require_status(const ProcessResult& result, ProcessStatus expected, const char* message)
{
    if (result.status != expected)
        std::cerr << message << ": status=" << static_cast<int>(result.status)
                  << " exit=" << result.exit_code.value_or(-1) << " message=" << result.message
                  << " stderr=" << result.stderr_text << '\n';
    require(result.status == expected, message);
}

std::string text(const fs::path& path)
{
    const auto bytes = path.generic_u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::string json_string(const std::string& value)
{
    std::string result = "\"";
    for (unsigned char c : value) {
        if (c == '\\' || c == '"') result += '\\';
        if (c < 32) throw std::runtime_error("Unexpected control in fixture path");
        result += static_cast<char>(c);
    }
    return result + '"';
}

void write(const fs::path& path, const std::string& value)
{
    std::ofstream output(path, std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output << value;
}

std::string read(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            path = fs::temp_directory_path() / ("diffzilla-process-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (fs::create_directory(path)) return;
        }
        throw std::runtime_error("Cannot create process fixture directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; fs::remove_all(path, ignored); }
    fs::path path;
};

#ifdef _WIN32
class ThreadErrorModeScope {
public:
    explicit ThreadErrorModeScope(DWORD mode)
    {
        require(SetThreadErrorMode(mode, &previous_) != FALSE, "Cannot set fixture thread error mode");
    }
    ~ThreadErrorModeScope() { SetThreadErrorMode(previous_, nullptr); }
private:
    DWORD previous_ = 0;
};

std::wstring quote(const std::wstring& value)
{
    std::wstring result = L"\"";
    std::size_t slashes = 0;
    for (wchar_t c : value) {
        if (c == L'\\') { ++slashes; continue; }
        result.append(c == L'\"' ? slashes * 2 + 1 : slashes, L'\\');
        result += c;
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    return result + L'\"';
}
#endif

unsigned long spawn_child(const fs::path& executable, const fs::path& marker)
{
#ifdef _WIN32
    auto command = quote(executable.native()) + L" --cleanup-child " + quote(marker.native());
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process))
        throw std::runtime_error("Fixture child cannot launch cleanup child");
    const auto pid = process.dwProcessId;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return pid;
#else
    auto exe = executable.native(), mark = marker.native();
    std::array<char*, 4> args = {exe.data(), const_cast<char*>("--cleanup-child"), mark.data(), nullptr};
    pid_t pid = -1;
    if (posix_spawn(&pid, executable.c_str(), nullptr, nullptr, args.data(), environ) != 0)
        throw std::runtime_error("Fixture child cannot launch cleanup child");
    return static_cast<unsigned long>(pid);
#endif
}

int fixture_child(const std::vector<fs::path>& args)
{
    require(args.size() == 4 && args[1] == "run", "Runner passed unexpected arguments");
    const auto mode = read(args[2]);
    if (mode == "sleep") {
        write(fs::path(args[2].native() + fs::path(".started").native()), "ready");
        std::this_thread::sleep_for(30s);
        return 0;
    }
    if (mode == "failed") { std::cerr << "fixture failure"; return 7; }
    if (mode == "empty") return 0;
    if (mode == "stdout-limit" || mode == "stderr-limit") {
        auto& output = mode == "stdout-limit" ? std::cout : std::cerr;
        const auto limit = mode == "stdout-limit" ? stdout_limit : stderr_limit;
        const std::string block(4096, 'x');
        for (std::size_t count = 0; count <= limit / block.size(); ++count) output << block;
        output.flush();
        return 0;
    }
    if (mode == "child-timeout" || mode == "child-exit") {
        const auto marker = fs::path(args[2].native() + fs::path(".heartbeat").native());
        const auto pid = spawn_child(args[0], marker);
        write(fs::path(args[2].native() + fs::path(".pid").native()), std::to_string(pid));
        // Ensure the descendant actually ran before testing either termination path.
        for (unsigned attempt = 0; attempt < 100 && !fs::exists(marker); ++attempt)
            std::this_thread::sleep_for(10ms);
        if (!fs::exists(marker)) {
            std::cerr << "Cleanup descendant " << pid << " did not produce a heartbeat before fixture startup deadline";
            return 8;
        }
        if (mode == "child-timeout") { std::this_thread::sleep_for(30s); return 0; }
    }
    if (mode == "pipes") {
        const std::string block(1024, 'd');
        for (unsigned count = 0; count < 32; ++count) {
            std::cout << ' ';
            std::cerr << block;
            std::cout.flush();
            std::cerr.flush();
        }
    }
    std::cout << "{\"target\":" << json_string(text(args[2]))
              << ",\"base\":" << json_string(text(args[3])) << '}';
    return 0;
}

void child_stopped(const fs::path& target)
{
    const auto pid_file = fs::path(target.native() + fs::path(".pid").native());
    const auto heartbeat = fs::path(target.native() + fs::path(".heartbeat").native());
    require(fs::exists(pid_file) && fs::exists(heartbeat), "Descendant never started");
    const auto pid = std::stoul(read(pid_file));
#ifdef _WIN32
    HANDLE child = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (child) {
        const auto state = WaitForSingleObject(child, 0);
        CloseHandle(child);
        require(state == WAIT_OBJECT_0, "Descendant was not reaped before runner return");
    } else {
        require(GetLastError() == ERROR_INVALID_PARAMETER, "Cannot verify descendant exit");
    }
#else
    // A terminated orphan may remain a zombie until init reaps it; it must not execute.
    if (kill(static_cast<pid_t>(pid), 0) == 0) {
#ifdef __linux__
        const auto stat = read(fs::path("/proc") / std::to_string(pid) / "stat");
        const auto end = stat.rfind(')');
        require(stat.empty() || (end != std::string::npos && stat.size() > end + 2 && stat[end + 2] == 'Z'),
            "Descendant survived the process group");
#endif
    } else require(errno == ESRCH, "Cannot verify descendant exit");
#endif
    const auto before = read(heartbeat);
    std::this_thread::sleep_for(100ms);
    require(read(heartbeat) == before, "Descendant continued writing after return");
}

void tests(const fs::path& original_executable)
{
    TemporaryDirectory temporary;
    const auto directory = temporary.path / fs::path(u8"tool and objects é & % $ ;");
    fs::create_directory(directory);
    // Use the built test binary directly; copying a self-spawning executable into
    // Temp adds no argument coverage and can trigger antivirus replication heuristics.
    const auto executable = original_executable;
    const auto target = directory / fs::path(u8"target é & % $ ;.obj");
    const auto base = directory / "base file.obj";
    write(base, "base");
    write(target, "normal");
    const auto start_tool = [&](const fs::path& tool, std::chrono::milliseconds timeout = 15s, std::stop_token stop = {}) {
        return run_process({tool, {"run", target, base}, stdout_limit, stderr_limit}, stop,
            std::chrono::steady_clock::now() + timeout);
    };
    auto run = [&](std::chrono::milliseconds timeout = 15s, std::stop_token stop = {}) {
        return start_tool(executable, timeout, stop);
    };
    const auto start = std::chrono::steady_clock::now();
    auto result = run();
    require(result.status == ProcessStatus::Completed && result.exit_code == 0, "The run should complete");
    require(result.stdout_text == "{\"target\":" + json_string(text(target))
        + ",\"base\":" + json_string(text(base)) + '}', "Paths were not passed verbatim");

    require(start_tool({}, 5s).status == ProcessStatus::Unavailable, "Unset tool must be unavailable");
    require(start_tool("relative-tool", 5s).status == ProcessStatus::Unavailable, "Relative tool must be refused");
    require(start_tool(directory / "missing.exe", 5s).status == ProcessStatus::Unavailable, "Missing tool must be unavailable");
    require(start_tool(directory, 5s).status == ProcessStatus::Unavailable, "Directory tool must be unavailable");
    require(run(25h).status == ProcessStatus::InvalidInput, "Oversized timeout must be refused");

    require(ordinary_process_file(target), "An ordinary absolute file must be accepted");
    require(!ordinary_process_file({}), "An empty path must be refused");
    require(!ordinary_process_file("relative.obj"), "A relative path must be refused");
    require(!ordinary_process_file(directory), "A directory must be refused");
    require(!ordinary_process_file(directory / "missing.obj"), "A missing file must be refused");
    require(!ordinary_process_file(directory / ".." / directory.filename() / target.filename()),
        "A parent folder step must be refused");
    std::error_code link_error;
    const auto linked_file = directory / "linked.obj";
    fs::create_symlink(target, linked_file, link_error);
    if (link_error) std::cout << "SKIP file link refusal: " << link_error.message() << '\n';
    else require(!ordinary_process_file(linked_file), "A linked file must be refused");
    const auto linked_folder = temporary.path / "linked folder";
    fs::create_directory_symlink(directory, linked_folder, link_error);
    if (link_error) std::cout << "SKIP folder link refusal: " << link_error.message() << '\n';
    else require(!ordinary_process_file(linked_folder / target.filename()), "A file below a linked folder must be refused");
    const auto malformed_tool = directory / "bad executable.exe";
    write(malformed_tool, "not an executable");
#ifndef _WIN32
    fs::permissions(malformed_tool, fs::perms::owner_exec, fs::perm_options::add);
#endif
#ifdef _WIN32
    const auto original_thread_mode = GetThreadErrorMode();
    const auto original_process_mode = GetErrorMode();
    {
        ThreadErrorModeScope unguarded(0);
        const auto launch_start = std::chrono::steady_clock::now();
        require(start_tool(malformed_tool, 5s).status == ProcessStatus::Unavailable,
            "Bad configured binary must return without a modal Windows launch dialog");
        require(std::chrono::steady_clock::now() - launch_start < 3s, "Malformed tool rejection took too long");
        require(GetThreadErrorMode() == 0, "Runner failed to restore caller thread error mode after launch failure");
        require(GetErrorMode() == original_process_mode, "Runner modified process-global error mode");
        require(run().status == ProcessStatus::Completed, "A run with caller error mode zero should complete");
        require(GetThreadErrorMode() == 0, "Runner failed to restore caller thread error mode after launch success");
    }
    require(GetThreadErrorMode() == original_thread_mode, "Fixture failed to restore original error mode");
#else
    require(start_tool(malformed_tool, 5s).status == ProcessStatus::Unavailable, "Bad configured binary must be unavailable");
#endif

    write(target, "failed");
    result = run();
    require(result.status == ProcessStatus::Failed && result.exit_code == 7 && result.stderr_text == "fixture failure", "Failure output or exit code lost");
    write(target, "empty");
    result = run();
    require(result.status == ProcessStatus::Completed && result.stdout_text.empty(), "Empty output must complete with no text");
    write(target, "pipes");
    result = run();
    require(result.status == ProcessStatus::Completed && result.stderr_text.size() == 32 * 1024, "Both streams must drain without deadlock");
    write(target, "stdout-limit");
    result = run();
    if (result.status != ProcessStatus::OutputLimit || result.stdout_text.size() != stdout_limit)
        std::cerr << "Stdout limit status=" << static_cast<int>(result.status) << " size=" << result.stdout_text.size()
                  << " message=" << result.message << '\n';
    require(result.status == ProcessStatus::OutputLimit && result.stdout_text.size() == stdout_limit, "Stdout hard limit failed");
    write(target, "stderr-limit");
    result = run();
    if (result.status != ProcessStatus::OutputLimit || result.stderr_text.size() != stderr_limit)
        std::cerr << "Stderr limit status=" << static_cast<int>(result.status) << " size=" << result.stderr_text.size()
                  << " exit=" << result.exit_code.value_or(-1) << " message=" << result.message << '\n';
    require(result.status == ProcessStatus::OutputLimit && result.stderr_text.size() == stderr_limit, "Stderr hard limit failed");

    write(target, "sleep");
    const auto timed_start = std::chrono::steady_clock::now();
    result = run(100ms);
    require_status(result, ProcessStatus::TimedOut, "Timeout must terminate and reap process");
    require(result.exit_code.has_value(), "Timed-out process exit code missing");
    require(std::chrono::steady_clock::now() - timed_start < 3s, "Timeout cleanup took too long");
    std::stop_source source;
    source.request_stop();
    result = run(5s, source.get_token());
    require_status(result, ProcessStatus::Cancelled, "Pre-cancellation must not spawn");
    require(!result.exit_code, "Pre-cancellation unexpectedly spawned a process");
    const auto started = fs::path(target.native() + fs::path(".started").native());
    fs::remove(started);
    std::stop_source during;
    bool saw_running_process = false;
    std::jthread cancel([&](std::stop_token stop) {
        const auto until = std::chrono::steady_clock::now() + 20s;
        while (!stop.stop_requested() && std::chrono::steady_clock::now() < until) {
            std::error_code error;
            if (fs::exists(started, error)) {
                saw_running_process = true;
                during.request_stop();
                return;
            }
            std::this_thread::sleep_for(5ms);
        }
    });
    // Observe helper startup rather than assuming it fits a 100 ms sleep.
    // Cancellation before CreateProcess/posix_spawn correctly has no exit code.
    result = run(30s, during.get_token());
    cancel.request_stop();
    cancel.join();
    require(saw_running_process, "Cancellation fixture never observed a running process");
    require_status(result, ProcessStatus::Cancelled, "Running cancellation must reap process");
    require(result.exit_code.has_value(), "Cancelled process exit code missing");
    fs::remove(started);

    write(target, "child-timeout");
    result = run(2s);
    require_status(result, ProcessStatus::TimedOut, "Descendant timeout fixture failed");
    child_stopped(target);
    fs::remove(fs::path(target.native() + fs::path(".heartbeat").native()));
    write(target, "child-exit");
    result = run();
    if (result.status != ProcessStatus::Completed)
        std::cerr << "Root-exit cleanup status=" << static_cast<int>(result.status)
                  << " exit=" << result.exit_code.value_or(-1) << " message=" << result.message << '\n';
    require(result.status == ProcessStatus::Completed, "Root exit with descendant should complete");
    child_stopped(target);
    fs::remove(fs::path(target.native() + fs::path(".heartbeat").native()));
    write(target, "child-timeout");
    std::stop_source child_cancel;
    std::jthread stop_child([&] { std::this_thread::sleep_for(1s); child_cancel.request_stop(); });
    result = run(5s, child_cancel.get_token());
    require_status(result, ProcessStatus::Cancelled, "Descendant cancellation fixture failed");
    stop_child.join();
    child_stopped(target);

    write(target, "normal");
    std::array<ProcessResult, 4> concurrent;
    std::vector<std::jthread> runners;
    for (std::size_t i = 0; i < concurrent.size(); ++i) runners.emplace_back([&, i] { concurrent[i] = run(); });
    for (auto& runner : runners) runner.join();
    for (const auto& comparison : concurrent)
        require(comparison.status == ProcessStatus::Completed, "Concurrent process isolation failed");
    require(std::chrono::steady_clock::now() - start < 30s, "Process cleanup tests exceeded their time budget");
}

int dispatch(const std::vector<fs::path>& arguments)
{
    try {
        if (arguments.size() > 1 && arguments[1] == "run") return fixture_child(arguments);
        if (arguments.size() == 3 && arguments[1] == "--cleanup-child") {
            for (unsigned count = 0;; ++count) {
                write(arguments[2], std::to_string(count));
                std::this_thread::sleep_for(10ms);
            }
        }
        require(arguments.size() == 1, "Unexpected test argument");
        tests(fs::absolute(arguments[0]));
        std::cout << "process_cleanup_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "process_cleanup_tests: " << error.what() << '\n';
        return 1;
    }
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    std::vector<fs::path> arguments;
    for (int i = 0; i < argc; ++i) arguments.emplace_back(argv[i]);
    return dispatch(arguments);
}
