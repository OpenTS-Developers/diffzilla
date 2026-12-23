#include "../src/toolchain_environment.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include "test_case.hpp"
namespace
{
namespace fs = std::filesystem;
using namespace diffzilla::detail;
void need(bool value, const char* reason)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (!value)
        throw std::logic_error(reason);
}
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool caught = false;
    try {
        work();
    } catch (const std::runtime_error&) {
        caught = true;
    }
    need(caught, "Expected a refusal");
}
void touch(const fs::path& path)
{
    fs::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary).put('x');
}
ProcessString native(const char* text) { return fs::path(text).native(); }
const ProcessEnvironmentVariable& find(const std::vector<ProcessEnvironmentVariable>& values, const char* name)
{
    for (const auto& value : values)
        if (value.name == native(name))
            return value;
    throw std::logic_error("Missing resolved variable");
}
void cases(const fs::path& root)
{
    const auto vc6 = root / "Microsoft Visual Studio";
    refuses([&] { (void)derive_toolchain_environment(ToolchainEnvironmentProfile::Msvc6, vc6); });
    refuses([&] { (void)derive_toolchain_environment(ToolchainEnvironmentProfile::Msvc6, "relative/root"); });
    touch(vc6 / "VC98" / "BIN" / "CL.EXE");
    fs::create_directories(vc6 / "VC98" / "INCLUDE");
    fs::create_directories(vc6 / "Common" / "msdev98" / "BIN");
    // A VC5 root is not a VC6 root.
    refuses([&] { (void)derive_toolchain_environment(ToolchainEnvironmentProfile::Msvc5, vc6); });
    const auto derived = derive_toolchain_environment(ToolchainEnvironmentProfile::Msvc6, vc6);
    need(derived.source == "vcvars32-vc6-windows-nt-v1" && derived.variables.size() == 8, "VC6 variable set changed");
    const auto& include = derived.variables[4];
    need(include.name == "INCLUDE" && include.append_inherited && include.entries.size() == 3 &&
             include.entries[0].path == vc6 / "VC98" / "ATL" / "INCLUDE" && !include.entries[0].exists &&
             include.entries[1].exists,
         "VC6 INCLUDE order or existence changed");
    const auto& path = derived.variables[3];
    need(path.name == "PATH" && path.entries[2].path == vc6 / "Common" / "TOOLS" / "WINNT" && path.entries[0].exists,
         "VC6 PATH changed");
    const auto inherited = [](const ProcessString& name) -> std::optional<ProcessString> {
        if (name == native("PATH"))
            return native("C:\\Windows");
        if (name == native("LIB"))
            return ProcessString{};
        return std::nullopt;
    };
    const auto resolved = resolve_toolchain_environment(derived, inherited);
    need(resolved.size() == 8, "Resolution dropped variables");
    const auto sep = fs::path(";").native();
    need(*find(resolved, "PATH").value ==
             (vc6 / "Common" / "msdev98" / "BIN").native() + sep + (vc6 / "VC98" / "BIN").native() + sep +
                 (vc6 / "Common" / "TOOLS" / "WINNT").native() + sep + (vc6 / "Common" / "TOOLS").native() + sep +
                 native("C:\\Windows"),
         "PATH did not prepend to the inherited value");
    // An unset or empty inherited value leaves the script's trailing ';'.
    need(find(resolved, "INCLUDE").value->ends_with(native("INCLUDE;")) &&
             find(resolved, "LIB").value->ends_with(native("LIB;")),
         "Trailing separator differs from the script");
    need(!find(resolved, "VcOsDir").value && !find(resolved, "VSCommonDir").value &&
             *find(resolved, "MSVCDir").value == (vc6 / "VC98").native(),
         "Plain or removed variables changed");
    const auto vc5 = root / "DEVSTUDIO";
    touch(vc5 / "VC" / "BIN" / "CL.EXE");
    const auto five = derive_toolchain_environment(ToolchainEnvironmentProfile::Msvc5, vc5);
    need(five.source == "vc5-devstudio-layout-v1" && five.variables.size() == 5 && five.variables[2].name == "PATH" &&
             five.variables[2].entries[0].path == vc5 / "SharedIDE" / "BIN",
         "VC5 layout changed");
    need(toolchain_environment_profile("msvc5") == ToolchainEnvironmentProfile::Msvc5 &&
             !toolchain_environment_profile("msvc7") && !toolchain_environment_profile("watcom11.0"),
         "Profile names changed");
    const auto watcom = root / "WATCOM";
    fs::create_directories(watcom / "h" / "nt");
    for (const auto profile : {ToolchainEnvironmentProfile::Watcom105, ToolchainEnvironmentProfile::Watcom106}) {
        need(toolchain_environment_profile(toolchain_environment_profile_name(profile)) == profile, "A Watcom profile has another name");
        fs::remove_all(watcom / "binnt");
        refuses([&] { (void)derive_toolchain_environment(profile, watcom); });
        // Either compiler will do.
        touch(watcom / "binnt" / "wcc386.exe");
        (void)derive_toolchain_environment(profile, watcom);
        fs::remove(watcom / "binnt" / "wcc386.exe");
        touch(watcom / "binnt" / "wpp386.exe");
        touch(root / "WATCOM C" / "binnt" / "wpp386.exe");
        refuses([&] { (void)derive_toolchain_environment(profile, root / "WATCOM C"); });
        const auto values = derive_toolchain_environment(profile, watcom);
        need(values.source == "watcom10-layout-v1" && values.variables.size() == 4 && values.variables[3].entries[1].exists &&
                 !values.variables[2].entries[1].exists,
             "Watcom layout changed");
        const auto set = resolve_toolchain_environment(values, inherited);
        need(*find(set, "WATCOM").value == watcom.native() && *find(set, "EDPATH").value == (watcom / "eddat").native() &&
                 *find(set, "PATH").value == (watcom / "binnt").native() + sep + (watcom / "binw").native() + sep + native("C:\\Windows") &&
                 *find(set, "INCLUDE").value == (watcom / "h").native() + sep + (watcom / "h" / "nt").native() + sep,
             "Watcom variables changed");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root; cases(root.path()); }},
    });
}
