#include "../src/process_runner.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {
using namespace diffzilla::detail;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

void require(bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

int tests(const std::vector<fs::path>& args)
{
    if (args.size() > 1 && args[1] == "--arguments") {
        const std::vector<fs::path> expected{"", "space here", "quote\"inside", "ends in \\",
            "\\\"quoted\\\"", fs::path(u8"unicode é 字"), "& % $ ;"};
        require(args.size() == expected.size() + 2, "Argument count changed");
        for (std::size_t i = 0; i < expected.size(); ++i)
            require(args[i + 2] == expected[i], "Argument quoting changed contents");
        return 0; // Generic completion allows empty stdout.
    }
    if (args.size() > 1 && args[1] == "--output") {
        std::cout << std::string(10000, 'x');
        std::cerr << "stderr";
        return 0;
    }
    require(args.size() == 1, "Unexpected test command");
    ProcessCommand command{fs::absolute(args[0]), {"--arguments", "", "space here", "quote\"inside",
        "ends in \\", "\\\"quoted\\\"", fs::path(u8"unicode é 字"), "& % $ ;"}};
    const auto run = [&] { return run_process(command, {}, std::chrono::steady_clock::now() + 15s); };
    auto result = run();
    require(result.status == ProcessStatus::Completed && result.exit_code == 0
        && result.stdout_text.empty(), "Empty successful process or argument pass-through failed");
    command.arguments = {"--output"};
    command.stdout_limit = 30000;
    result = run();
    require(result.status == ProcessStatus::Completed && result.stdout_text.size() == 10000
        && result.stderr_text == "stderr", "Independent streams not captured");
    command.stdout_limit = 32;
    result = run();
    require(result.status == ProcessStatus::OutputLimit && result.stdout_text.size() == 32,
        "Generic stdout hard limit failed");
    command.arguments = {fs::path(std::string("bad\0argument", 12))};
    require(run().status == ProcessStatus::InvalidInput, "Embedded NUL was accepted");
    command.arguments.assign(4097, "argument");
    require(run().status == ProcessStatus::InvalidInput, "Argument count budget was ignored");
    command.arguments = {std::string(16385, 'x')};
    require(run().status == ProcessStatus::InvalidInput, "Command length budget was ignored");
    command.arguments.clear();
    command.stdout_limit = 16 * 1024 * 1024 + 1;
    require(run().status == ProcessStatus::InvalidInput, "Output budget ceiling was ignored");
    command.stdout_limit = 100;
    require(run_process(command, {}, std::chrono::steady_clock::now()).status == ProcessStatus::TimedOut,
        "Expired deadline was not reported as timeout");
    require(run_process(command, {}, std::chrono::steady_clock::time_point::min()).status == ProcessStatus::TimedOut,
        "Ancient deadline overflowed or launched a process");
    command.executable = "relative.exe";
    require(run().status == ProcessStatus::Unavailable, "PATH search was allowed");
    std::cout << "process_runner_tests: passed\n";
    return 0;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
        std::vector<std::filesystem::path> args;
        for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
        return tests(args);
    } catch (const std::exception& error) {
        std::cerr << "process_runner_tests: " << error.what() << '\n';
        return 1;
    }
}
