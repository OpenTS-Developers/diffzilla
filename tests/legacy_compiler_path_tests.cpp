#include "../src/input_path.hpp"
#include "../src/legacy_compiler_path.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include "test_case.hpp"

using namespace diffzilla;
using namespace diffzilla::build;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::require;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Expected unsupported compiler-path refusal");
}
void checks(const fs::path& root)
{
#ifdef _WIN32
    require(legacy_msvc_drive_absolute(root), "Synthetic fixture requires a drive-absolute cwd");
    require(legacy_msvc_compiler_path("missing/../unit.obj", root) == root / "unit.obj",
            "Compiler path did not normalize dots before IO");
    require(legacy_msvc_compiler_path("\\unit.obj", root) == root.root_path() / "unit.obj",
            "Root-relative compiler path did not use the captured drive");
    const std::string letter(1, static_cast<char>(0xff));
    require(legacy_msvc_compiler_path(letter + ".cpp", root) ==
                root / fs::path(std::wstring(1, static_cast<wchar_t>(0x044f)) + L".cpp"),
            "Captured code-page bytes were interpreted as UTF8 or ambient locale");
    fs::create_directories(root / "actual/deep");
    std::error_code error;
    fs::create_directory_symlink(root / "actual/deep", root / "link", error);
    if (!error) {
        const auto dos = legacy_msvc_compiler_path("link/../unit.obj", root);
        const auto ordered = detail::ordered_input_path(root / "link/../unit.obj");
        require(dos == root / "unit.obj" && ordered == root / "actual/unit.obj" && dos != ordered,
                "Compiler paths adopted generic link-before-parent semantics");
    } else
        std::cout << "Directory symlink capability unavailable; DOS dot normalization still checked\n";
    require(!fs::exists(root / "unit.obj"), "Path interpretation created a compiler output");
    for (const auto name :
         {"", "C:relative.obj", "\\\\server\\share\\unit.obj", "wild*.rsp", "\\\\?\\C:\\unit.rsp", "file.rsp:stream"})
        refuses([&] { (void)legacy_msvc_compiler_path(name, root); });
    refuses([&] { (void)legacy_msvc_compiler_path(std::string("a\0b", 3), root); });
    refuses([&] { (void)legacy_msvc_compiler_path(std::string(32768, 'a'), root); });
    refuses([&] { (void)legacy_msvc_compiler_path("unit.obj", fs::path("relative")); });
    refuses([&] { (void)legacy_msvc_compiler_path("unit.obj", root, 65001); });
#else
    require(!legacy_msvc_drive_absolute(root), "POSIX path acquired Windows drive semantics");
    refuses([&] { (void)legacy_msvc_compiler_path("unit.obj", root); });
#endif
    std::stop_source stop;
    stop.request_stop();
    bool cancelled = false;
    try {
        (void)legacy_msvc_compiler_path("unit.obj", root, 1251, stop.get_token());
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Compiler path interpretation ignored cancellation");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"checks", [] { ::diffzilla::test::TempDir root; checks(fs::canonical(root.path())); }},
    });
}
