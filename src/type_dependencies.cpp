#include "type_dependencies.hpp"
#include "process_environment.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cwctype>
#include <deque>
#include <fstream>
#include <map>
#include <iterator>
#include <set>
#include <stdexcept>
#include <tuple>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::build
{
namespace
{
namespace fs = std::filesystem;
using Json = nlohmann::json;
void need(bool valid, const char* problem)
{
    if (!valid)
        throw std::invalid_argument(problem);
}
std::string utf8(const fs::path& path)
{
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}
fs::path from_utf8(const std::string& text)
{
    return fs::path(std::u8string(text.begin(), text.end()));
}
// Windows paths compare without case.
std::wstring key(const fs::path& path)
{
    auto text = path.lexically_normal().native();
    for (auto& c : text)
        c = static_cast<wchar_t>(std::towlower(c));
    while (text.size() > 3 && (text.back() == L'\\' || text.back() == L'/'))
        text.pop_back();
    return std::wstring(text.begin(), text.end());
}
bool under(const fs::path& file, const fs::path& directory)
{
    const auto f = key(file), d = key(directory);
    return f.size() > d.size() && f.starts_with(d) && (f[d.size()] == L'\\' || d.ends_with(L"\\"));
}
std::string word(const fs::path& argument)
{
    std::string out;
    for (const auto c : argument.native())
        out.push_back(c < 128 ? static_cast<char>(c) : '?');
    return out;
}
bool dropped_for_preprocess(std::string_view w)
{
    return w.starts_with("/Fo") || w.starts_with("/Fd") || w.starts_with("/Fp") || w.starts_with("/Fa") ||
           w.starts_with("/FA") || w.starts_with("/FR") || w.starts_with("/Fr") || w.starts_with("/Y") ||
           w == "/Z7" || w == "/Zi" || w == "/Zd";
}
std::optional<std::wstring> variable(const detail::ProcessEnvironment& environment, std::wstring_view name)
{
    if (!environment.snapshot)
        return std::nullopt;
    for (const auto& entry : environment.snapshot->entries()) {
        const auto equals = entry.find(L'=', 1);
        if (equals == entry.npos || equals != name.size())
            continue;
        bool same = true;
        for (std::size_t i = 0; i < name.size() && same; ++i)
            same = std::towupper(entry[i]) == std::towupper(name[i]);
        if (same)
            return std::wstring(entry.substr(equals + 1));
    }
    return std::nullopt;
}
std::vector<fs::path> path_list(const std::optional<std::wstring>& value, const fs::path& cwd)
{
    std::vector<fs::path> out;
    if (!value)
        return out;
    std::size_t at = 0;
    while (at <= value->size()) {
        auto end = value->find(L';', at);
        if (end == value->npos)
            end = value->size();
        auto part = value->substr(at, end - at);
        std::erase(part, L'"');
        if (!part.empty())
            out.push_back((cwd / fs::path(part)).lexically_normal());
        at = end + 1;
    }
    return out;
}
struct Digest {
    std::uintmax_t size = 0;
    std::string sha256;
};
std::optional<Digest> digest(const fs::path& file)
{
    std::error_code error;
    if (!fs::is_regular_file(file, error))
        return std::nullopt;
    std::ifstream in(file, std::ios::binary);
    need(bool(in), "Cannot read a type-build dependency");
    detail::Sha256 hash;
    Digest out;
    std::vector<char> buffer(1 << 16);
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        out.size += got;
        need(out.size <= 512ull * 1024 * 1024, "A type-build dependency exceeds 512 MiB");
        hash.update(std::string_view(buffer.data(), got));
    }
    out.sha256 = hash.finish();
    return out;
}
Json file_entry(const fs::path& file)
{
    Json out{{"path", utf8(file)}};
    if (const auto d = digest(file)) {
        out["size"] = d->size;
        out["sha256"] = d->sha256;
    } else
        out["missing"] = true;
    return out;
}
bool executable_file(const fs::path& file)
{
    auto extension = key(file.extension());
    return extension == L".exe" || extension == L".dll";
}
// The DLL names a PE32 or PE32+ image imports, normally or delay-loaded. A DOS
// or 16-bit image (MZ without a PE header) cannot run in a Win32 compile and
// imports nothing here. Any other image this cannot read yields "?": its
// imports are unknown, so evidence that includes it can never be current.
std::vector<std::string> imported_libraries(const fs::path& file)
{
    std::vector<std::string> out;
    try {
        std::ifstream in(file, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(in)), {});
        need(bytes.size() <= 256u * 1024 * 1024, "image too large");
        const auto u = [&](std::size_t at, unsigned width) {
            need(at <= bytes.size() && width <= bytes.size() - at, "truncated image");
            std::uint32_t v = 0;
            for (unsigned i = 0; i < width; ++i)
                v |= std::uint32_t(static_cast<unsigned char>(bytes[at + i])) << (8 * i);
            return v;
        };
        need(u(0, 2) == 0x5a4d, "no MZ header");
        const auto pe = bytes.size() >= 0x40 ? u(0x3c, 4) : 0;
        if (!pe || pe > bytes.size() - 4 || u(pe, 4) != 0x4550)
            return out;
        const auto sections = u(pe + 6, 2), optional_size = u(pe + 20, 2);
        const auto optional = pe + 24;
        const auto magic = u(optional, 2);
        need(magic == 0x10b || magic == 0x20b, "unknown optional header");
        const auto directories = optional + (magic == 0x10b ? 96 : 112);
        const auto count = u(directories - 4, 4);
        const auto table = optional + optional_size;
        const auto offset = [&](std::uint32_t rva) -> std::size_t {
            for (std::uint32_t s = 0; s < sections; ++s) {
                const auto at = table + 40 * s;
                const auto virtual_address = u(at + 12, 4), size = std::max(u(at + 8, 4), u(at + 16, 4));
                if (rva >= virtual_address && rva - virtual_address < size)
                    return u(at + 20, 4) + (rva - virtual_address);
            }
            throw std::invalid_argument("import address outside the sections");
        };
        const auto name = [&](std::uint32_t rva) {
            std::string text;
            for (auto at = offset(rva); at < bytes.size() && bytes[at] && text.size() < 260; ++at)
                text.push_back(bytes[at]);
            return text;
        };
        for (const auto [index, stride, field] : {std::tuple{1u, 20u, 12u}, std::tuple{13u, 32u, 4u}}) {
            if (index >= count || !u(directories + 8 * index, 4))
                continue;
            auto at = offset(u(directories + 8 * index, 4));
            for (unsigned n = 0; n < 4096; ++n, at += stride) {
                const auto rva = u(at + field, 4);
                if (!rva)
                    break;
                out.push_back(name(rva));
            }
        }
    } catch (const std::exception&) {
        out.assign(1, "?");
    }
    return out;
}
} // namespace

CommandProposal type_preprocess_command(const TypeCompilePlan& plan)
{
    auto specification = plan.command().specification();
    std::vector<fs::path> arguments;
    for (const auto& argument : specification.process.arguments)
        if (!dropped_for_preprocess(word(argument)))
            arguments.push_back(argument);
    arguments.emplace_back("/E");
    specification.process.arguments = std::move(arguments);
    // The text is only scanned; a long translation unit keeps no more than a tail.
    specification.process.stdout_limit = 64 * 1024;
    specification.process.output_policy = detail::ProcessOutputPolicy::RetainTail;
    return propose_command(std::move(specification));
}

PreprocessedFiles::PreprocessedFiles(fs::path cwd) : cwd_(std::move(cwd)) {}

void PreprocessedFiles::feed(std::string_view bytes)
{
    constexpr std::size_t line_limit = 64 * 1024, file_limit = 20000;
    for (const char c : bytes) {
        if (c != '\n') {
            if (line_.size() < line_limit)
                line_.push_back(c);
            continue;
        }
        std::string_view line(line_);
        if (line.starts_with("#line ")) {
            const auto open = line.find('"'), close = line.rfind('"');
            if (open != line.npos && close > open) {
                std::string name;
                const auto quoted = line.substr(open + 1, close - open - 1);
                for (std::size_t i = 0; i < quoted.size(); ++i) {
                    if (quoted[i] == '\\' && i + 1 < quoted.size() && quoted[i + 1] == '\\')
                        ++i;
                    name.push_back(quoted[i]);
                }
                const auto path = (cwd_ / fs::path(name)).lexically_normal();
                if (std::ranges::none_of(files_, [&](const auto& f) { return key(f) == key(path); })) {
                    if (files_.size() < file_limit)
                        files_.push_back(path);
                    else
                        overflow_ = true;
                }
            }
        }
        line_.clear();
    }
}

std::vector<fs::path> PreprocessedFiles::finish()
{
    feed("\n");
    need(!overflow_, "The type compiler opened more files than the dependency record can list");
    return files_;
}

Json observe_type_dependencies(const TypeCompilePlan& plan, const std::vector<fs::path>& opened)
{
    const auto& process = plan.command().specification().process;
    need(process.working_directory.has_value(), "Set the compiler folder before recording the type build dependencies");
    const auto cwd = *process.working_directory;
    std::vector<fs::path> search;
    std::set<std::wstring> seen;
    const auto add = [&](fs::path directory) {
        directory = directory.lexically_normal();
        if (seen.insert(key(directory)).second)
            search.push_back(std::move(directory));
    };
    add(cwd);
    for (const auto& argument : process.arguments) {
        const auto w = word(argument);
        if (w.size() > 2 && w.starts_with("/I")) {
            auto value = argument.native().substr(2);
            std::erase(value, L'"');
            add(cwd / fs::path(value));
        }
    }
    for (const auto& directory : path_list(variable(process.environment, L"INCLUDE"), cwd))
        add(directory);
    for (const auto& file : opened)
        add(file.parent_path());
    // Every spelling the search could have used for an opened file, tried in
    // every search directory.
    std::set<std::wstring> spellings_seen;
    std::vector<fs::path> spellings;
    for (const auto& file : opened)
        for (const auto& directory : search)
            if (under(file, directory)) {
                auto relative = file.lexically_relative(directory);
                if (!relative.empty() && spellings_seen.insert(key(relative)).second)
                    spellings.push_back(std::move(relative));
            }
    need(search.size() * spellings.size() <= 2'000'000, "The number of possible include files exceeds the limit for recording dependencies");
    std::map<std::wstring, Json> candidates;
    for (const auto& directory : search)
        for (const auto& spelling : spellings) {
            const auto candidate = (directory / spelling).lexically_normal();
            auto& entry = candidates[key(candidate)];
            if (entry.is_null()) {
                std::error_code error;
                entry = {{"path", utf8(candidate)}, {"exists", fs::exists(candidate, error) && !error}};
            }
        }
    Json files = Json::array(), candidate_list = Json::array();
    for (const auto& file : opened)
        files.push_back(file_entry(file));
    for (auto& [_, entry] : candidates)
        candidate_list.push_back(std::move(entry));

    // Compiler files: everything executable beside the compiler, then what
    // their images import from elsewhere, along the Windows DLL search order.
    Json compiler = Json::array(), compiler_candidates = Json::array();
    const auto program = process.executable.lexically_normal();
    const auto program_directory = program.parent_path();
    std::deque<fs::path> images;
    std::set<std::wstring> recorded;
    {
        std::error_code error;
        std::vector<fs::path> beside;
        for (const auto& entry : fs::directory_iterator(program_directory, error))
            if (entry.is_regular_file(error) && executable_file(entry.path()))
                beside.push_back(entry.path().lexically_normal());
        need(!error, "Cannot list the compiler's directory");
        std::ranges::sort(beside, {}, [](const auto& p) { return key(p); });
        need(beside.size() <= 4096, "The compiler's directory contains too many images");
        for (const auto& file : beside) {
            recorded.insert(key(file));
            compiler.push_back(file_entry(file));
            images.push_back(file);
        }
    }
    std::vector<fs::path> order{program_directory};
    std::filesystem::path windows;
#ifdef _WIN32
    wchar_t buffer[MAX_PATH + 1]{};
    if (const auto n = GetSystemDirectoryW(buffer, MAX_PATH); n && n <= MAX_PATH)
        order.emplace_back(std::wstring(buffer, n));
    if (const auto n = GetWindowsDirectoryW(buffer, MAX_PATH); n && n <= MAX_PATH) {
        windows = std::wstring(buffer, n);
        order.push_back(windows / "System");
        order.push_back(windows);
    }
#endif
    order.push_back(cwd);
    for (const auto& directory : path_list(variable(process.environment, L"PATH"), cwd))
        order.push_back(directory);
    std::set<std::wstring> libraries;
    std::set<std::wstring> candidate_keys;
    while (!images.empty()) {
        const auto image = images.front();
        images.pop_front();
        for (const auto& library : imported_libraries(image)) {
            if (library == "?") {
                compiler_candidates.push_back({{"path", utf8(image)}, {"imports", "unreadable"}});
                continue;
            }
            const fs::path name(library);
            auto lower = key(name);
            if (lower.starts_with(L"api-ms-") || lower.starts_with(L"ext-ms-") || !libraries.insert(lower).second)
                continue;
            for (const auto& directory : order) {
                const auto candidate = (directory / name).lexically_normal();
                std::error_code error;
                const bool exists = fs::is_regular_file(candidate, error) && !error;
                if (candidate_keys.insert(key(candidate)).second)
                    compiler_candidates.push_back({{"path", utf8(candidate)}, {"exists", exists}});
                if (!exists)
                    continue;
                // Operating-system DLLs belong to the machine, not the toolchain.
                if (!windows.empty() && under(candidate, windows))
                    break;
                if (recorded.insert(key(candidate)).second) {
                    need(recorded.size() <= 4096, "The compiler imports too many images");
                    compiler.push_back(file_entry(candidate));
                    images.push_back(candidate);
                }
                break;
            }
        }
    }
    return {{"schema", "diffzilla.type-dependencies"},
            {"version", 1},
            {"files", std::move(files)},
            {"candidates", std::move(candidate_list)},
            {"compiler", std::move(compiler)},
            {"compiler_candidates", std::move(compiler_candidates)}};
}

std::vector<std::string> check_type_dependencies(const Json& evidence, std::size_t limit)
{
    std::vector<std::string> problems;
    const auto report = [&](std::string text) {
        if (problems.size() < limit)
            problems.push_back(std::move(text));
    };
    if (!evidence.is_object() || evidence.value("schema", std::string{}) != "diffzilla.type-dependencies" ||
        evidence.value("version", 0) != 1) {
        report("no dependency evidence");
        return problems;
    }
    for (const auto* family : {"files", "compiler"})
        for (const auto& entry : evidence.at(family)) {
            const auto path = from_utf8(entry.at("path").get<std::string>());
            const auto now = digest(path);
            if (entry.value("missing", false) ? now.has_value()
                                              : !now || now->sha256 != entry.at("sha256").get<std::string>())
                report(std::string(family == std::string_view("files") ? "changed input " : "changed compiler file ") +
                       entry.at("path").get<std::string>());
        }
    for (const auto* family : {"candidates", "compiler_candidates"})
        for (const auto& entry : evidence.at(family)) {
            if (!entry.contains("exists")) {
                report("compiler imports could not be read: " + entry.at("path").get<std::string>());
                continue;
            }
            std::error_code error;
            const auto path = from_utf8(entry.at("path").get<std::string>());
            const bool exists = family == std::string_view("candidates") ? fs::exists(path, error)
                                                                          : fs::is_regular_file(path, error);
            if ((exists && !error) != entry.at("exists").get<bool>())
                report(std::string(entry.at("exists").get<bool>() ? "removed " : "new ") +
                       (family == std::string_view("candidates") ? "include candidate " : "compiler DLL candidate ") +
                       entry.at("path").get<std::string>());
        }
    return problems;
}
} // namespace diffzilla::build
