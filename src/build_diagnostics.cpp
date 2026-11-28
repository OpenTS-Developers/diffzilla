#include "build_diagnostics.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace diffzilla::build
{
namespace
{
std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}
std::optional<std::uint32_t> number(std::string_view s)
{
    std::uint32_t n = 0;
    const auto result = std::from_chars(s.data(), s.data() + s.size(), n);
    if (s.empty() || result.ec != std::errc{} || result.ptr != s.data() + s.size() || !n || n > 1000000000)
        return {};
    return n;
}
bool controls(std::string_view s)
{
    return std::ranges::any_of(s, [](unsigned char c) { return c < 32 && c != '\t'; }) || s.find(char(127)) != s.npos;
}
void need(bool ok, const char* message)
{
    if (!ok)
        throw std::invalid_argument(message);
}
void checkpoint(std::stop_token stop)
{
    if (stop.stop_requested())
        throw TaskCancelled{};
}
std::string lowercase(std::string text)
{
    for (auto& c : text)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return text;
}
void validate_source(const std::filesystem::path& p)
{
    namespace fs = std::filesystem;
    need(p.is_absolute() && p.native().size() <= 32768 && p.native().find(fs::path::value_type{}) == p.native().npos,
         "Use an absolute source path within the length limit and without NUL bytes");
#ifdef _WIN32
    const auto root = p.root_name().native();
    need(root.size() == 2 && ((root[0] >= L'A' && root[0] <= L'Z') || (root[0] >= L'a' && root[0] <= L'z')) &&
             root[1] == L':',
         "Source preview requires a local drive path");
    for (const auto& component : p.relative_path()) {
        const auto w = component.native();
        need(!w.empty() && w.back() != L'.' && w.back() != L' ' && w.find_first_of(L":*?\"<>|") == w.npos &&
                 std::ranges::none_of(w, [](wchar_t c) { return c < 32; }),
             "Source path has an unsupported component");
        auto stem = w.substr(0, w.find(L'.'));
        while (!stem.empty() && stem.back() == L' ')
            stem.pop_back();
        for (auto& c : stem)
            if (c >= L'A' && c <= L'Z')
                c += L'a' - L'A';
        need(stem != L"con" && stem != L"prn" && stem != L"aux" && stem != L"nul" &&
                 !(stem.size() == 4 && (stem.starts_with(L"com") || stem.starts_with(L"lpt")) && stem[3] >= L'1' &&
                   stem[3] <= L'9'),
             "The source path is a device name");
    }
#endif
    const auto ext = lowercase(p.extension().string());
    constexpr std::array allowed{".c",   ".cc",  ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
                                 ".inl", ".ipp", ".inc", ".asm", ".s", ".rc", ".idl"};
    need(std::ranges::find(allowed, ext) != allowed.end(), "The diagnostic does not refer to a supported source file");
}
} // namespace
std::optional<CompilerDiagnostic> parse_msvc_diagnostic(std::string_view text)
{
    if (text.size() > 16384 || controls(text))
        return {};
    text = trim(text);
    for (auto at = text.find(':'); at != text.npos; at = text.find(':', at + 1)) {
        auto rest = trim(text.substr(at + 1));
        if (rest.starts_with("Command line "))
            rest.remove_prefix(13);
        DiagnosticSeverity severity;
        if (rest.starts_with("fatal error ")) {
            severity = DiagnosticSeverity::Error;
            rest.remove_prefix(12);
        } else if (rest.starts_with("error ")) {
            severity = DiagnosticSeverity::Error;
            rest.remove_prefix(6);
        } else if (rest.starts_with("warning ")) {
            severity = DiagnosticSeverity::Warning;
            rest.remove_prefix(8);
        } else if (rest.starts_with("note:")) {
            severity = DiagnosticSeverity::Note;
            rest.remove_prefix(5);
        } else
            continue;
        std::string code;
        if (severity != DiagnosticSeverity::Note) {
            const auto end = rest.find(':');
            if (end == rest.npos || end > 32)
                continue;
            const auto token = trim(rest.substr(0, end));
            std::size_t split = 0;
            while (split < token.size() && token[split] >= 'A' && token[split] <= 'Z')
                ++split;
            if (!split || split == token.size() || split > 8 ||
                !std::ranges::all_of(token.substr(split), [](char c) { return c >= '0' && c <= '9'; }))
                continue;
            code = token;
            rest.remove_prefix(end + 1);
        }
        auto origin = trim(text.substr(0, at));
        if (origin.empty() || origin.size() > 4096)
            continue;
        std::optional<std::uint32_t> line, column;
        if (origin.ends_with(')')) {
            const auto begin = origin.rfind('(');
            if (begin == origin.npos)
                continue;
            auto position = origin.substr(begin + 1, origin.size() - begin - 2);
            const auto comma = position.find(',');
            line = number(trim(position.substr(0, comma)));
            if (!line)
                continue;
            if (comma != position.npos) {
                column = number(trim(position.substr(comma + 1)));
                if (!column)
                    continue;
            }
            origin = trim(origin.substr(0, begin));
        }
        if (origin.size() >= 2 && origin.front() == '"' && origin.back() == '"') {
            origin.remove_prefix(1);
            origin.remove_suffix(1);
        }
        if (origin.empty())
            continue;
        return CompilerDiagnostic{severity, std::string(origin), std::move(code), std::string(trim(rest)), line,
                                  column};
    }
    return {};
}
std::filesystem::path diagnostic_source_path(const std::filesystem::path& cwd, std::string_view origin)
{
    namespace fs = std::filesystem;
    need(cwd.is_absolute() && !origin.empty() && origin.size() <= 16384 && !controls(origin) &&
             origin.find('\0') == origin.npos && origin.find("://") == origin.npos,
         "Diagnostic source path is invalid");
#ifndef _WIN32
    need(origin.find('\\') == origin.npos && !(origin.size() >= 2 && origin[1] == ':'),
         "Diagnostic uses a foreign Windows path");
#endif
    auto p = fs::path(std::u8string(origin.begin(), origin.end()));
    if (!p.is_absolute()) {
        need(!p.has_root_name() && !p.has_root_directory(), "Diagnostic source path has an ambiguous root");
        p = cwd / p;
    }
#ifdef _WIN32
    p = p.lexically_normal();
#endif
    validate_source(p);
    return p;
}
std::string read_diagnostic_source(const std::filesystem::path& path, std::stop_token stop)
{
    checkpoint(stop);
    validate_source(path);
    constexpr std::size_t limit = 2 * 1024 * 1024;
    std::uint64_t size = 0;
#ifdef _WIN32
    struct File {
        HANDLE value;
        ~File()
        {
            if (value != INVALID_HANDLE_VALUE)
                CloseHandle(value);
        }
    };
    File file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                          OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    need(file.value != INVALID_HANDLE_VALUE && GetFileType(file.value) == FILE_TYPE_DISK &&
             GetFileInformationByHandle(file.value, &info) &&
             !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)),
         "Source preview requires a readable regular file");
    size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
#else
    struct File {
        int value;
        ~File()
        {
            if (value >= 0)
                ::close(value);
        }
    };
    File file{::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC)};
    struct stat info{};
    need(file.value >= 0 && ::fstat(file.value, &info) == 0 && S_ISREG(info.st_mode) && info.st_size >= 0,
         "Source preview requires a readable regular file");
    size = static_cast<std::uint64_t>(info.st_size);
#endif
    need(size <= limit, "Source preview exceeds the 2 MiB limit");
    std::string bytes(static_cast<std::size_t>(size), '\0');
    for (std::size_t at = 0; at < bytes.size();) {
        checkpoint(stop);
        const auto amount = (std::min)(std::size_t(65536), bytes.size() - at);
#ifdef _WIN32
        DWORD got = 0;
        need(ReadFile(file.value, bytes.data() + at, static_cast<DWORD>(amount), &got, nullptr) && got,
             "Cannot read the complete source file");
#else
        const auto got = ::read(file.value, bytes.data() + at, amount);
        need(got > 0, "Cannot read the complete source file");
#endif
        at += static_cast<std::size_t>(got);
    }
    checkpoint(stop);
    char extra{};
#ifdef _WIN32
    DWORD got = 0;
    need(ReadFile(file.value, &extra, 1, &got, nullptr) && !got, "Source changed while reading");
#else
    need(::read(file.value, &extra, 1) == 0, "Source changed while reading");
#endif
    checkpoint(stop);
    return bytes;
}
} // namespace diffzilla::build
