#include "include_scan.hpp"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <set>
#include <stdexcept>
namespace diffzilla::detail
{
namespace
{
bool option(std::string_view token) { return token.size() > 1 && (token[0] == '/' || token[0] == '-'); }
std::filesystem::path native(std::string_view text) { return std::filesystem::path(std::u8string(text.begin(), text.end())); }
std::string unquoted(std::string text)
{
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"') text = text.substr(1, text.size() - 2);
    return text;
}
} // namespace
CompileSearch compile_search(const std::vector<std::string>& arguments, const std::filesystem::path& directory,
                             std::optional<std::string_view> include)
{
    CompileSearch out;
    bool standard = true;
    // A spelled-out value (/Ipath) or the next argument (/I path).
    const auto value = [&](std::size_t& k, std::size_t length) -> std::optional<std::string> {
        const auto& token = arguments[k];
        if (token.size() > length) return token.substr(length);
        if (k + 1 < arguments.size()) return arguments[++k];
        return std::nullopt;
    };
    for (std::size_t k = 0; k < arguments.size(); ++k) {
        const auto& token = arguments[k];
        if (!option(token)) continue;
        const std::string_view name(token.data() + 1, token.size() - 1);
        if (name == "X") standard = false;
        else if (name.starts_with("FI")) {
            if (const auto file = value(k, 3)) out.forced_includes.push_back(native(unquoted(*file)));
        } else if (name.starts_with("Yc") || name.starts_with("Yu")) {
            out.pch = name[1] == 'c' ? CompileSearch::Pch::Creates : CompileSearch::Pch::Uses;
            out.pch_header = unquoted(std::string(name.substr(2)));
        } else if (name.starts_with("I")) {
            if (const auto path = value(k, 2)) out.directories.push_back((directory / native(unquoted(*path))).lexically_normal());
        }
    }
    if (standard && include)
        for (std::size_t begin = 0; begin <= include->size();) {
            auto end = include->find(';', begin);
            if (end == std::string_view::npos) end = include->size();
            if (end > begin) out.directories.push_back(native(include->substr(begin, end - begin)).lexically_normal());
            begin = end + 1;
        }
    return out;
}
std::string include_scan_key(const std::filesystem::path& path)
{
    auto text = path.lexically_normal().string();
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}
namespace
{
FileContent file_content(std::string_view text)
{
    return {true, text.size(), std::hash<std::string_view>{}(text)};
}
} // namespace
std::optional<FileContent> read_file_content(const std::filesystem::path& file)
{
    std::error_code error;
    const auto status = std::filesystem::status(file, error);
    if (status.type() == std::filesystem::file_type::not_found) return FileContent{};
    if (!std::filesystem::is_regular_file(status)) return std::nullopt;
    const auto size = std::filesystem::file_size(file, error);
    if (error || size > 64u * 1024 * 1024) return std::nullopt;
    std::ifstream input(file, std::ios::binary);
    if (!input) return std::nullopt;
    const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (input.bad()) return std::nullopt;
    return file_content(text);
}
bool IncludeScanCache::exists(const std::filesystem::path& path)
{
    auto key = include_scan_key(path);
    if (const auto found = exists_.find(key); found != exists_.end()) return found->second;
    if (exists_.size() >= 4'000'000) throw std::runtime_error("The include scan checked more than 4000000 paths");
    std::error_code error;
    const bool regular = std::filesystem::is_regular_file(path, error);
    exists_.emplace(std::move(key), regular);
    return regular;
}
const IncludeDirectives& IncludeScanCache::read(const std::filesystem::path& file, std::size_t& scanned)
{
    auto key = include_scan_key(file);
    if (const auto found = files_.find(key); found != files_.end()) return found->second;
    if (++scanned > 200000) throw std::runtime_error("The include scan read more than 200000 files");
    std::error_code error;
    const auto size = std::filesystem::file_size(file, error);
    if (!error && size > 64u * 1024 * 1024)
        throw std::runtime_error("The include scan met a file over 64 MiB: " + file.string());
    const auto written = std::filesystem::last_write_time(file, error);
    std::ifstream input(file, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (input.is_open()) contents_.insert_or_assign(key, ReadFile{file, written, file_content(text)});
    IncludeDirectives out;
    for (std::size_t begin = 0; begin < text.size();) {
        auto end = text.find('\n', begin);
        if (end == std::string::npos) end = text.size();
        std::string_view line(text.data() + begin, end - begin);
        begin = end + 1;
        const auto skip = [&] { while (!line.empty() && (line[0] == ' ' || line[0] == '\t')) line.remove_prefix(1); };
        skip();
        if (line.empty() || line[0] != '#') continue;
        line.remove_prefix(1);
        skip();
        if (!line.starts_with("include")) continue;
        line.remove_prefix(7);
        // "#includes" and the like are not includes.
        if (!line.empty() && line[0] != ' ' && line[0] != '\t' && line[0] != '"' && line[0] != '<') continue;
        skip();
        if (line.empty() || (line[0] != '"' && line[0] != '<')) {
            // "#include NAME" with a macro.
            if (!line.empty() && (std::isalpha(static_cast<unsigned char>(line[0])) || line[0] == '_')) out.macro = true;
            continue;
        }
        const auto close = line.find(line[0] == '"' ? '"' : '>', 1);
        if (close == std::string_view::npos) continue;
        out.names.push_back({native(line.substr(1, close - 1)), line[0] == '"'});
    }
    return files_.emplace(std::move(key), std::move(out)).first->second;
}
std::optional<std::filesystem::path> find_include(const std::filesystem::path& name, const std::filesystem::path& including,
                                                  const std::filesystem::path& source,
                                                  const std::vector<std::filesystem::path>& directories, bool quoted,
                                                  std::vector<std::filesystem::path>& shadows, IncludeScanCache* cache)
{
    std::vector<std::filesystem::path> search;
    if (name.is_absolute()) search = {{}};
    else {
        if (quoted) search = {including.parent_path(), source.parent_path()};
        search.insert(search.end(), directories.begin(), directories.end());
    }
    for (const auto& directory : search) {
        const auto candidate = (name.is_absolute() ? name : directory / name).lexically_normal();
        std::error_code error;
        if (cache ? cache->exists(candidate) : std::filesystem::is_regular_file(candidate, error)) return candidate;
        shadows.push_back(candidate);
    }
    return std::nullopt;
}
IncludeClosure include_closure(const std::filesystem::path& file, const std::vector<std::filesystem::path>& forced,
                               const std::vector<std::filesystem::path>& directories, std::size_t& scanned,
                               const std::filesystem::path& origin, IncludeScanCache* shared)
{
    IncludeScanCache local;
    auto& cache = shared ? *shared : local;
    const auto& source = origin.empty() ? file : origin;
    IncludeClosure out;
    std::vector<std::filesystem::path> queue, tried;
    std::set<std::string> seen{include_scan_key(file)}, shadowed;
    // Resolves one name and queues the file it finds.
    const auto resolve = [&](const std::filesystem::path& name, const std::filesystem::path& including, bool quoted) {
        tried.clear();
        const auto found = find_include(name, including, source, directories, quoted, tried, &cache);
        for (auto& path : tried)
            if (shadowed.insert(include_scan_key(path)).second) out.shadows.push_back(std::move(path));
        if (found && seen.insert(include_scan_key(*found)).second) {
            out.files.push_back(*found);
            queue.push_back(*found);
        }
    };
    for (const auto& name : forced) resolve(name, file, true);
    // The file is read last-in-first-out with its forced includes.
    queue.insert(queue.begin(), file);
    while (!queue.empty()) {
        const auto current = queue.back();
        queue.pop_back();
        const auto& directives = cache.read(current, scanned);
        out.macro_include = out.macro_include || directives.macro;
        for (const auto& [name, quoted] : directives.names) resolve(name, current, quoted);
    }
    return out;
}
} // namespace diffzilla::detail
