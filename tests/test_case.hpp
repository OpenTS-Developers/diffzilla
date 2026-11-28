// Test cases: registration, --list, --case and a default that runs everything and reports every failure.
// No dependencies beyond the standard library.
//
//   TEST_CASE(a_reader_keeps_its_bytes) { need(reader.ok(), "Reader lost its bytes"); }
//   int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
//
// Exit codes: 0 passed, 1 failed, 2 usage or unknown case, 3 nothing registered, 77 skipped.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <random>
#include <set>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>
#ifdef _WIN32
#include <crtdbg.h>
#include <process.h>
#else
#include <unistd.h>
#endif

namespace diffzilla::test {

inline constexpr int exit_passed = 0, exit_failed = 1, exit_usage = 2, exit_empty = 3, exit_skipped = 77;

struct Case {
    std::string name;
    std::function<void()> body;
    const char* file;
    unsigned line;
};

inline std::vector<Case>& registry()
{
    static std::vector<Case> cases;
    return cases;
}

// Plain atomics so a check on the pass path never allocates. Fault sweeps count allocation positions.
inline std::atomic<std::uint64_t> checks{0};
inline std::atomic<bool> checks_waived{false};

inline void count_check() noexcept { checks.fetch_add(1, std::memory_order_relaxed); }

// For a case whose proof is not a check call: a fault sweep with its own counters, a child process exit.
inline void no_checks_expected(std::string_view) noexcept { checks_waived.store(true, std::memory_order_relaxed); }

class Skip : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
[[noreturn]] inline void skip(const std::string& reason) { throw Skip(reason); }

// Proof that a check can fail: DIFFZILLA_TEST_FAIL_CHECK=k turns the k-th check of a case into a failure.
// Read once per process, before any fault window, so the pass path still does not allocate.
inline std::uint64_t forced_failure_at = 0;
inline bool detail_forced_failure() noexcept
{
    return forced_failure_at != 0 && checks.load(std::memory_order_relaxed) == forced_failure_at;
}

// Same shape as the local helpers it replaces: need(condition, "what went wrong").
inline void need(bool condition, std::string_view message,
                 std::source_location at = std::source_location::current())
{
    count_check();
    if (condition && !detail_forced_failure())
        return;
    std::string text(at.file_name());
    text += '(';
    text += std::to_string(at.line());
    text += "): ";
    text += message;
    throw std::runtime_error(text);
}
inline void require(bool condition, std::string_view message,
                    std::source_location at = std::source_location::current())
{
    need(condition, message, at);
}

// Unique per process and per call; replaces steady_clock suffixes that were unique per program only.
inline std::string unique_suffix()
{
    static std::atomic<std::uint64_t> next{0};
#ifdef _WIN32
    const auto pid = static_cast<std::uint64_t>(_getpid());
#else
    const auto pid = static_cast<std::uint64_t>(getpid());
#endif
    return std::to_string(pid) + "-" + std::to_string(next.fetch_add(1)) + "-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
}

// A directory owned by the running case and removed when it ends.
class TempDir {
public:
    explicit TempDir(std::string_view stem = "diffzilla-test")
        : path_(std::filesystem::temp_directory_path() / (std::string(stem) + "-" + unique_suffix()))
    {
        std::filesystem::create_directories(path_);
    }
    ~TempDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const std::filesystem::path& path() const { return path_; }
    operator const std::filesystem::path&() const { return path_; }

private:
    std::filesystem::path path_;
};

// Fixture paths that CMake passes after "--".
inline std::vector<std::string>& args()
{
    static std::vector<std::string> values;
    return values;
}

inline bool valid_case_name(std::string_view name)
{
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

inline bool add_case(std::string name, std::function<void()> body, const char* file = "", unsigned line = 0)
{
    registry().push_back({std::move(name), std::move(body), file, line});
    return true;
}

namespace detail {

enum class Outcome { Passed, Failed, Skipped };

struct Result {
    Outcome outcome;
    std::string detail;
};

inline Result run_one(const Case& item)
{
    checks.store(0);
    checks_waived.store(false);
    try {
        item.body();
    } catch (const Skip& reason) {
        return {Outcome::Skipped, reason.what()};
    } catch (const std::exception& error) {
        return {Outcome::Failed, error.what()};
    } catch (...) {
        return {Outcome::Failed, "exception that is not a std::exception"};
    }
    if (checks.load() == 0 && !checks_waived.load())
        return {Outcome::Failed, "the case made no checks, so it proved nothing"};
    return {Outcome::Passed, {}};
}

// Crashes, CRT asserts and abort() must fail at once under CTest and never wait on a dialog.
inline void quiet_crashes()
{
#ifdef _WIN32
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#ifdef _DEBUG
    for (const int kind : {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT}) {
        _CrtSetReportMode(kind, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(kind, _CRTDBG_FILE_STDERR);
    }
#endif
#endif
}

inline int run_case(const Case& item, std::string_view expected_gap)
{
    const auto result = run_one(item);
    const auto failure_is_the_gap = result.outcome == Outcome::Failed && !expected_gap.empty() &&
                                    result.detail.find(expected_gap) != std::string::npos;
    if (!expected_gap.empty()) {
        if (failure_is_the_gap) {
            std::cout << "KNOWN GAP " << item.name << ": " << result.detail << '\n';
            return exit_passed;
        }
        if (result.outcome == Outcome::Passed) {
            std::cerr << "GAP CLOSED " << item.name << ": the case passes. Remove its row from tests/known_gaps.tsv.\n";
            return exit_failed;
        }
        if (result.outcome == Outcome::Failed) {
            std::cerr << "WRONG FAILURE " << item.name << ": expected text '" << expected_gap << "', got: "
                      << result.detail << '\n';
            return exit_failed;
        }
    }
    switch (result.outcome) {
    case Outcome::Passed:
        std::cout << "PASS " << item.name << " (" << checks.load() << " checks)\n";
        return exit_passed;
    case Outcome::Skipped:
        std::cout << "SKIP " << item.name << ": " << result.detail << '\n';
        return exit_skipped;
    default:
        std::cerr << "FAIL " << item.name << ": " << result.detail << '\n';
        return exit_failed;
    }
}

} // namespace detail

template <class Char>
int run(int argc, Char** argv)
{
    detail::quiet_crashes();
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996) // getenv: the test only reads its own setting.
#endif
    if (const char* forced = std::getenv("DIFFZILLA_TEST_FAIL_CHECK"))
        forced_failure_at = std::strtoull(forced, nullptr, 10);
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    const auto narrow = [](const Char* text) {
        std::string out;
        for (; *text; ++text)
            out.push_back(static_cast<char>(*text));
        return out;
    };
    auto& cases = registry();
    std::set<std::string_view> seen;
    for (const auto& item : cases) {
        if (!valid_case_name(item.name) || !seen.insert(item.name).second) {
            std::cerr << "Case name is invalid or repeated: '" << item.name << "' (" << item.file << ':' << item.line << ")\n";
            return exit_usage;
        }
    }
    std::string only, gap, order;
    std::uint64_t seed = 0;
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const auto arg = narrow(argv[i]);
        if (arg == "--list") {
            list = true;
        } else if (arg == "--case" && i + 1 < argc) {
            only = narrow(argv[++i]);
        } else if (arg == "--expect-gap" && i + 1 < argc) {
            gap = narrow(argv[++i]);
        } else if (arg == "--") {
            for (++i; i < argc; ++i)
                args().push_back(narrow(argv[i]));
        } else if (arg == "--reverse") {
            order = arg;
        } else if (arg == "--shuffle" && i + 1 < argc) {
            order = arg;
            seed = std::strtoull(narrow(argv[++i]).c_str(), nullptr, 10);
        } else {
            std::cerr << "Unknown argument '" << arg << "'. Use --list, --case NAME, --reverse or --shuffle SEED.\n";
            return exit_usage;
        }
    }
    if (cases.empty()) {
        std::cerr << "This program registers no cases.\n";
        return exit_empty;
    }
    if (list) {
        for (const auto& item : cases)
            std::cout << item.name << '\n';
        return exit_passed;
    }
    if (!only.empty()) {
        const auto found = std::find_if(cases.begin(), cases.end(), [&](const Case& item) { return item.name == only; });
        if (found == cases.end()) {
            std::cerr << "No case named '" << only << "'. It may have been renamed or removed.\n";
            return exit_usage;
        }
        return detail::run_case(*found, gap);
    }
    if (!gap.empty()) {
        std::cerr << "--expect-gap needs --case.\n";
        return exit_usage;
    }
    std::vector<const Case*> plan;
    for (const auto& item : cases)
        plan.push_back(&item);
    if (order == "--reverse")
        std::reverse(plan.begin(), plan.end());
    else if (order == "--shuffle")
        std::shuffle(plan.begin(), plan.end(), std::mt19937_64(seed));
    std::size_t passed = 0, failed = 0, skipped = 0;
    std::uint64_t total_checks = 0;
    for (const auto* item : plan) {
        const auto code = detail::run_case(*item, {});
        total_checks += checks.load();
        (code == exit_passed ? passed : code == exit_skipped ? skipped : failed) += 1;
    }
    std::cout << passed << " passed, " << failed << " failed, " << skipped << " skipped, " << total_checks << " checks\n";
    if (failed)
        return exit_failed;
    return passed ? exit_passed : exit_skipped;
}

// For a converted program with argument modes of its own: true when there are no arguments or they are
// this runner's, so the program's modes step aside.
template <class Char>
bool runner_arguments(int argc, Char** argv)
{
    if (argc < 2)
        return true;
    std::string first;
    for (const Char* text = argv[1]; *text; ++text)
        first.push_back(static_cast<char>(*text));
    for (const std::string_view flag : {"--list", "--case", "--expect-gap", "--reverse", "--shuffle", "--"})
        if (first == flag)
            return true;
    return false;
}

// Used by converted programs: the rows keep main()'s old call order and the case bodies stay untouched.
struct Row {
    const char* name;
    std::function<void()> body;
};
template <class Char>
int run(int argc, Char** argv, std::initializer_list<Row> rows)
{
    for (const auto& row : rows)
        add_case(row.name, row.body);
    return run(argc, argv);
}

} // namespace diffzilla::test

// One function, one registered case. The function can still be called by name from elsewhere.
#define DIFFZILLA_TEST_JOIN2(a, b) a##b
#define DIFFZILLA_TEST_JOIN(a, b) DIFFZILLA_TEST_JOIN2(a, b)
#define TEST_CASE(name)                                                                                               \
    static void name();                                                                                               \
    [[maybe_unused]] static const bool DIFFZILLA_TEST_JOIN(diffzilla_registered_, name) =                             \
        ::diffzilla::test::add_case(#name, name, __FILE__, __LINE__);                                                 \
    static void name()
