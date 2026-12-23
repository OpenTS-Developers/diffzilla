#include "toolchain_environment.hpp"
#include <stdexcept>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cstdlib>
#endif
namespace diffzilla::detail
{
namespace
{
namespace fs = std::filesystem;
DerivedEnvironmentVariable value(std::string name, const fs::path& path)
{
    return {std::move(name), {{path, false}}, false, false};
}
DerivedEnvironmentVariable list(std::string name, std::initializer_list<fs::path> paths)
{
    DerivedEnvironmentVariable out{std::move(name), {}, true, false};
    for (const auto& path : paths)
        out.entries.push_back({path, false});
    return out;
}
ProcessString native(std::string_view text) { return fs::path(std::string(text)).native(); }
} // namespace
std::optional<ToolchainEnvironmentProfile> toolchain_environment_profile(std::string_view name) noexcept
{
    if (name == "msvc5")
        return ToolchainEnvironmentProfile::Msvc5;
    if (name == "msvc6")
        return ToolchainEnvironmentProfile::Msvc6;
    if (name == "watcom10.5")
        return ToolchainEnvironmentProfile::Watcom105;
    if (name == "watcom10.6")
        return ToolchainEnvironmentProfile::Watcom106;
    return std::nullopt;
}
std::string_view toolchain_environment_profile_name(ToolchainEnvironmentProfile profile) noexcept
{
    switch (profile) {
    case ToolchainEnvironmentProfile::Msvc5: return "msvc5";
    case ToolchainEnvironmentProfile::Msvc6: return "msvc6";
    case ToolchainEnvironmentProfile::Watcom105: return "watcom10.5";
    case ToolchainEnvironmentProfile::Watcom106: return "watcom10.6";
    }
    return {};
}
DerivedToolchainEnvironment toolchain_environment_layout(ToolchainEnvironmentProfile profile, const fs::path& root)
{
    if (!root.is_absolute() || root.native().size() > 1024)
        throw std::runtime_error("Toolchain environment root must be an absolute path");
    DerivedToolchainEnvironment out{profile, root.lexically_normal(), {}, {}};
    const auto& base = out.root;
    if (profile == ToolchainEnvironmentProfile::Msvc6) {
        // VC6 VCVARS32.BAT: VSCommonDir=<root>\Common, MSDevDir=DevEnvDir=
        // <root>\Common\msdev98, MSVCDir=<root>\VC98, VcOsDir=WINNT; the
        // script clears VcOsDir and VSCommonDir before it ends.
        const auto common = base / "Common", msdev = common / "msdev98", vc = base / "VC98";
        out.source = "vcvars32-vc6-windows-nt-v1";
        out.variables = {value("MSDevDir", msdev),
                         value("DevEnvDir", msdev),
                         value("MSVCDir", vc),
                         list("PATH", {msdev / "BIN", vc / "BIN", common / "TOOLS" / "WINNT", common / "TOOLS"}),
                         list("INCLUDE", {vc / "ATL" / "INCLUDE", vc / "INCLUDE", vc / "MFC" / "INCLUDE"}),
                         list("LIB", {vc / "LIB", vc / "MFC" / "LIB"}),
                         {"VcOsDir", {}, false, true},
                         {"VSCommonDir", {}, false, true}};
    } else if (profile == ToolchainEnvironmentProfile::Watcom105 || profile == ToolchainEnvironmentProfile::Watcom106) {
        // wlink finds its settings and libraries through WATCOM, so LIB is not used.
        out.source = "watcom10-layout-v1";
        out.variables = {value("WATCOM", base),
                         value("EDPATH", base / "eddat"),
                         list("PATH", {base / "binnt", base / "binw"}),
                         list("INCLUDE", {base / "h", base / "h" / "nt"})};
    } else {
        const auto shared = base / "SharedIDE", vc = base / "VC";
        out.source = "vc5-devstudio-layout-v1";
        out.variables = {value("MSDevDir", shared),
                         value("MSVCDir", vc),
                         list("PATH", {shared / "BIN", vc / "BIN"}),
                         list("INCLUDE", {vc / "INCLUDE", vc / "MFC" / "INCLUDE", vc / "ATL" / "INCLUDE"}),
                         list("LIB", {vc / "LIB", vc / "MFC" / "LIB"})};
    }
    return out;
}
void check_toolchain_root(ToolchainEnvironmentProfile profile, const fs::path& root)
{
    const bool watcom = profile == ToolchainEnvironmentProfile::Watcom105 || profile == ToolchainEnvironmentProfile::Watcom106;
    // wlink cuts the value of WATCOM at the space.
    if (watcom && root.native().find(fs::path::value_type(' ')) != fs::path::string_type::npos)
        throw std::runtime_error("Watcom's tools can't use an install root with a space in its path. Copy the installation to a folder without one.");
}
DerivedToolchainEnvironment derive_toolchain_environment(ToolchainEnvironmentProfile profile, const fs::path& root)
{
    auto out = toolchain_environment_layout(profile, root);
    check_toolchain_root(profile, out.root);
    std::error_code error;
    const auto has = [&](const fs::path& compiler) { return fs::is_regular_file(out.root / compiler, error); };
    switch (profile) {
    case ToolchainEnvironmentProfile::Msvc5:
        if (!has("VC/BIN/CL.EXE"))
            throw std::runtime_error("Toolchain environment root has no VC\\BIN\\CL.EXE");
        break;
    case ToolchainEnvironmentProfile::Msvc6:
        if (!has("VC98/BIN/CL.EXE"))
            throw std::runtime_error("Toolchain environment root has no VC98\\BIN\\CL.EXE");
        break;
    case ToolchainEnvironmentProfile::Watcom105:
    case ToolchainEnvironmentProfile::Watcom106:
        // C and C++ were also sold apart.
        if (!has("binnt/wpp386.exe") && !has("binnt/wcc386.exe"))
            throw std::runtime_error("Toolchain environment root has no binnt\\wpp386.exe or binnt\\wcc386.exe");
        break;
    }
    for (auto& variable : out.variables)
        for (auto& entry : variable.entries)
            entry.exists = fs::is_directory(entry.path, error);
    return out;
}
std::optional<ProcessString> current_process_variable(const ProcessString& name)
{
#ifdef _WIN32
    SetLastError(ERROR_SUCCESS);
    const auto size = GetEnvironmentVariableW(name.c_str(), nullptr, 0);
    if (!size)
        return GetLastError() == ERROR_ENVVAR_NOT_FOUND ? std::nullopt : std::optional<ProcessString>(ProcessString{});
    ProcessString out(size, L'\0');
    const auto written = GetEnvironmentVariableW(name.c_str(), out.data(), size);
    if (!written || written >= size)
        throw std::runtime_error("Environment variable changed while it was read");
    out.resize(written);
    return out;
#else
    const auto* value = std::getenv(name.c_str());
    return value ? std::optional<ProcessString>(value) : std::nullopt;
#endif
}
std::vector<ProcessEnvironmentVariable> resolve_toolchain_environment(const DerivedToolchainEnvironment& derived,
                                                                      const InheritedEnvironment& inherited)
{
    std::vector<ProcessEnvironmentVariable> out;
    for (const auto& variable : derived.variables) {
        const auto name = native(variable.name);
        if (variable.removed) {
            out.push_back({name, std::nullopt});
            continue;
        }
        ProcessString text;
        for (std::size_t n = 0; n < variable.entries.size(); ++n) {
            if (n)
                text += static_cast<ProcessString::value_type>(';');
            text += variable.entries[n].path.native();
        }
        if (variable.append_inherited) {
            text += static_cast<ProcessString::value_type>(';');
            if (const auto previous = inherited ? inherited(name) : std::nullopt)
                text += *previous;
        }
        if (text.size() > process_environment_characters)
            throw std::runtime_error("Derived environment value is too long");
        out.push_back({name, std::move(text)});
    }
    return out;
}
} // namespace diffzilla::detail
