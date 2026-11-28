// Recording stand-in for cl.exe, link.exe, lib.exe and ml.exe (plan 4.10, "Recorded").
// Copied into a directory put first on PATH under the tool's name, it appends one
// JSON line describing the invocation to DIFFZILLA_RECORD_LOG, then runs the real
// tool from DIFFZILLA_RECORD_REAL with the unchanged command-line tail and returns
// its exit status. Response files are read before the tool runs, because MSDEV
// deletes them afterwards.
#include "json.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace
{
namespace fs = std::filesystem;
using Json = nlohmann::json;
#ifdef _WIN32
std::string utf8(std::wstring_view text)
{
    if (text.empty()) return {};
    const auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(std::size_t(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}
std::wstring wide(std::string_view bytes, UINT code_page)
{
    if (bytes.empty()) return {};
    const auto size = MultiByteToWideChar(code_page, 0, bytes.data(), int(bytes.size()), nullptr, 0);
    std::wstring out(std::size_t(size), L'\0');
    MultiByteToWideChar(code_page, 0, bytes.data(), int(bytes.size()), out.data(), size);
    return out;
}
std::optional<std::wstring> variable(const wchar_t* name)
{
    SetLastError(ERROR_SUCCESS);
    const auto size = GetEnvironmentVariableW(name, nullptr, 0);
    if (!size) return GetLastError() == ERROR_ENVVAR_NOT_FOUND ? std::nullopt : std::optional<std::wstring>(L"");
    std::wstring out(size, L'\0');
    out.resize(GetEnvironmentVariableW(name, out.data(), size));
    return out;
}
// The command line after the program name, by the rules CommandLineToArgvW uses
// for argv[0]: a quoted span, or everything up to the first space or tab.
std::wstring_view tail(std::wstring_view line)
{
    std::size_t n = 0;
    if (!line.empty() && line[0] == L'"') {
        n = line.find(L'"', 1);
        n = n == std::wstring_view::npos ? line.size() : n + 1;
    } else
        while (n < line.size() && line[n] != L' ' && line[n] != L'\t') ++n;
    while (n < line.size() && (line[n] == L' ' || line[n] == L'\t')) ++n;
    return line.substr(n);
}
// Response file text: UTF-16LE with a byte-order mark, otherwise the ANSI code page.
Json response_file(const std::wstring& argument)
{
    Json out{{"argument", utf8(argument)}};
    auto name = argument.substr(1);
    if (name.size() >= 2 && name.front() == L'"' && name.back() == L'"') name = name.substr(1, name.size() - 2);
    std::error_code error;
    const auto path = fs::absolute(fs::path(name), error);
    out["path"] = utf8(path.wstring());
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        out["text"] = nullptr;
        out["error"] = "unreadable";
        return out;
    }
    std::string bytes((std::istreambuf_iterator<char>(stream)), {});
    if (bytes.size() > 4 * 1024 * 1024) {
        out["text"] = nullptr;
        out["error"] = "larger than 4 MiB";
        return out;
    }
    if (bytes.size() >= 2 && std::uint8_t(bytes[0]) == 0xff && std::uint8_t(bytes[1]) == 0xfe) {
        std::wstring text((bytes.size() - 2) / 2, L'\0');
        std::memcpy(text.data(), bytes.data() + 2, text.size() * 2);
        out["encoding"] = "utf-16le";
        out["text"] = utf8(text);
    } else {
        out["encoding"] = "ansi";
        out["text"] = utf8(wide(bytes, CP_ACP));
    }
    return out;
}
int fail(const std::string& message)
{
    std::cerr << "diffzilla recording stand-in: " << message << '\n';
    return 9009;
}
int run()
{
    wchar_t module[32768];
    const auto length = GetModuleFileNameW(nullptr, module, DWORD(std::size(module)));
    if (!length || length >= std::size(module)) return fail("its own path is unavailable");
    const fs::path self(std::wstring(module, length));
    auto tool = self.stem().wstring();
    std::ranges::transform(tool, tool.begin(), [](wchar_t c) { return wchar_t(std::towlower(c)); });
    if (tool != L"cl" && tool != L"link" && tool != L"lib" && tool != L"ml")
        return fail("it records only cl.exe, link.exe, lib.exe and ml.exe; rename a copy");
    const auto log = variable(L"DIFFZILLA_RECORD_LOG");
    const auto real_directory = variable(L"DIFFZILLA_RECORD_REAL");
    if (!log || log->empty() || !fs::path(*log).is_absolute())
        return fail("DIFFZILLA_RECORD_LOG needs an absolute log file path");
    if (!real_directory || real_directory->empty() || !fs::path(*real_directory).is_absolute())
        return fail("Set DIFFZILLA_RECORD_REAL to the folder with the compiler and linker");
    const auto real = fs::path(*real_directory) / self.filename();
    std::error_code error;
    if (!fs::is_regular_file(real, error)) return fail("the real tool is missing: " + utf8(real.wstring()));
    if (fs::equivalent(real, self, error)) return fail("DIFFZILLA_RECORD_REAL points at the recording wrappers");

    const std::wstring line = GetCommandLineW();
    const auto arguments_tail = tail(line);
    Json record{{"schema", "diffzilla.tool-invocation"},
                {"version", 1},
                {"tool", utf8(tool)},
                {"real", utf8(real.wstring())},
                {"directory", utf8(fs::current_path(error).wstring())},
                {"command_line", utf8(arguments_tail)},
                {"arguments", Json::array()},
                {"response_files", Json::array()},
                {"environment", Json::object()}};
    int count = 0;
    if (auto** argv = CommandLineToArgvW(line.c_str(), &count)) {
        for (int n = 1; n < count; ++n) {
            const std::wstring argument = argv[n];
            record["arguments"].push_back(utf8(argument));
            if (argument.size() > 1 && argument[0] == L'@') record["response_files"].push_back(response_file(argument));
        }
        LocalFree(argv);
    }
    // MSVC reads these besides the command line; PATH locates the tools' DLLs.
    for (const auto* name :
         {L"CL", L"_CL_", L"INCLUDE", L"LIB", L"LIBPATH", L"LINK", L"_LINK_", L"ML", L"_ML_", L"PATH"}) {
        const auto value = variable(name);
        record["environment"][utf8(name)] = value ? Json(utf8(*value)) : Json(nullptr);
    }

    std::wstring command = L"\"" + real.wstring() + L"\"";
    if (!arguments_tail.empty()) command += L" " + std::wstring(arguments_tail);
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(real.c_str(), command.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup,
                        &process))
        return fail("the real tool could not be started");
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    record["exit_code"] = exit_code;

    // One appending write per record, so parallel invocations do not interleave.
    const auto text = record.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n";
    const auto file = CreateFileW(log->c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    const bool logged = file != INVALID_HANDLE_VALUE &&
                        WriteFile(file, text.data(), DWORD(text.size()), &written, nullptr) && written == text.size();
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (!logged) {
        fail("the invocation could not be logged");
        return exit_code ? int(exit_code) : 9009;
    }
    return int(exit_code);
}
#endif
} // namespace

int main()
{
#ifdef _WIN32
    try {
        return run();
    } catch (const std::exception& error) {
        return fail(error.what());
    }
#else
    std::cerr << "The recording stand-in needs Windows.\n";
    return 9009;
#endif
}
