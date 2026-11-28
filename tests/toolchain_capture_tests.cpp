#include "../src/toolchain_capture.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace
{
namespace fs = std::filesystem;
using namespace diffzilla::detail;
void need(bool value, const char* reason)
{
    if (!value)
        throw std::logic_error(reason);
}
template <class F> void refuses(F work)
{
    bool caught = false;
    try {
        work();
    } catch (const std::runtime_error&) {
        caught = true;
    }
    need(caught, "Expected a refusal");
}
void write(const fs::path& path, const char* text)
{
    std::ofstream out(path, std::ios::binary);
    out << text;
}
const CapturedScriptVariable* find(const CapturedScriptEnvironment& captured, const char* name)
{
    for (const auto& v : captured.variables)
        if (v.name == name)
            return &v;
    return nullptr;
}
CapturedScriptEnvironment capture(const fs::path& script, std::string_view arguments, const ProcessEnvironment& base)
{
    return capture_script_environment(script, arguments, base, {},
                                      std::chrono::steady_clock::now() + std::chrono::seconds(60));
}
} // namespace
int main()
{
    try {
#ifdef _WIN32
        const auto root = fs::temp_directory_path() / "diffzilla-toolchain-capture-tests";
        fs::remove_all(root);
        fs::create_directories(root);
        const auto script = root / "vcvars-like.bat";
        write(script, "@echo off\r\n"
                      "echo Setting environment for a synthetic toolchain.\r\n"
                      "set DIFFZILLA_CAPTURE_NEW=one two\r\n"
                      "set DIFFZILLA_CAPTURE_ARG=%1\r\n"
                      "set DIFFZILLA_CAPTURE_PATH=C:\\toolchain\\bin;%DIFFZILLA_CAPTURE_PATH%\r\n"
                      "set DIFFZILLA_CAPTURE_GONE=\r\n"
                      "set DIFFZILLA_CAPTURE_SAME=same\r\n"
                      "exit /b 0\r\n");
        ProcessEnvironment base;
        base.variables = {{L"DIFFZILLA_CAPTURE_GONE", L"present"},
                          {L"DIFFZILLA_CAPTURE_SAME", L"same"},
                          {L"DIFFZILLA_CAPTURE_PATH", L"C:\\old"}};
        const auto captured = capture(script, "x86", base);
        need(captured.variables.size() == 4, "Capture reports exactly the changed variables");
        need(find(captured, "DIFFZILLA_CAPTURE_NEW") && find(captured, "DIFFZILLA_CAPTURE_NEW")->value == "one two",
             "A new variable keeps its value");
        need(find(captured, "DIFFZILLA_CAPTURE_ARG")->value == "x86", "Arguments reach the script");
        need(find(captured, "DIFFZILLA_CAPTURE_PATH")->value == "C:\\toolchain\\bin;C:\\old",
             "A prepended list carries the inherited value");
        need(find(captured, "DIFFZILLA_CAPTURE_GONE") && !find(captured, "DIFFZILLA_CAPTURE_GONE")->value,
             "A cleared variable is removed");
        need(!find(captured, "DIFFZILLA_CAPTURE_SAME"), "An unchanged variable is not reported");
        need(captured.script_output.find("synthetic toolchain") != std::string::npos && captured.exit_code == 0,
             "The script output and exit status are kept");
        need(captured.variables.front().name == "DIFFZILLA_CAPTURE_ARG", "Variables are sorted by name");
        const auto overrides = captured_environment_overrides(captured);
        need(overrides.size() == 4 && !overrides[1].value, "Overrides reproduce removals");

        // The overrides over the same base reproduce the capture: nothing changes again.
        ProcessEnvironment replayed = base;
        for (auto v : overrides) {
            std::erase_if(replayed.variables, [&](const ProcessEnvironmentVariable& b) { return b.name == v.name; });
            replayed.variables.push_back(std::move(v));
        }
        const auto idempotent = root / "idempotent.bat";
        write(idempotent, "@echo off\r\n");
        need(capture(idempotent, "", replayed).variables.empty(), "An empty script changes nothing");

        const auto failing = root / "failing.cmd";
        write(failing, "@echo off\r\nset DIFFZILLA_CAPTURE_FAILED=1\r\nexit /b 7\r\n");
        need(capture(failing, "", base).exit_code == 7, "The script's exit status is reported");
        const auto ending = root / "ending.bat";
        write(ending, "@echo off\r\nexit 0\r\n");
        refuses([&] { capture(ending, "", base); });
        refuses([&] { capture(fs::path("relative.bat"), "", base); });
        refuses([&] { capture(root / "missing.bat", "", base); });
        refuses([&] { capture(script, "x86 & echo injected", base); });
        refuses([&] { capture(script, "%PATH%", base); });
        const auto executable = root / "tool.exe";
        write(executable, "MZ");
        refuses([&] { capture(executable, "", base); });
        fs::remove_all(root);
#else
        refuses([] { capture("/tmp/x.bat", "", {}); });
#endif
        std::cout << "toolchain capture tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
