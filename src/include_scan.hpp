#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
namespace diffzilla::detail
{
// What a cl command line says about the files it reads before the source: the
// search directories, in cl's order (/I in order, then INCLUDE unless /X), the
// /FI forced includes and the precompiled-header options.
struct CompileSearch {
    std::vector<std::filesystem::path> directories, forced_includes;
    enum class Pch { None, Creates, Uses } pch = Pch::None;
    // The /Yc or /Yu header name as written; empty means "through #pragma hdrstop".
    std::string pch_header;
};
// Reads arguments (without the program) relative to directory; include is the
// INCLUDE value cl would see.
CompileSearch compile_search(const std::vector<std::string>& arguments, const std::filesystem::path& directory,
                             std::optional<std::string_view> include);
// The case-folded, lexically normal key two spellings of one path share.
std::string include_scan_key(const std::filesystem::path&);
// What a file contained when it was read, to tell a real change from a file written again unchanged.
struct FileContent {
    bool exists = false;
    std::uint64_t size = 0, hash = 0;
    bool operator==(const FileContent&) const = default;
};
// Nothing when the file exists and cannot be read, or is over 64 MiB.
std::optional<FileContent> read_file_content(const std::filesystem::path&);
struct IncludeClosure {
    // Every file found, in discovery order, without the source itself.
    std::vector<std::filesystem::path> files;
    // Paths searched before a found file, or for a name found nowhere. A file
    // created at one of these can change what the compiler reads.
    std::vector<std::filesystem::path> shadows;
    // An #include whose name is a macro: the closure cannot be complete.
    bool macro_include = false;
};
// The #include lines of one file: each name and whether it was quoted.
struct IncludeDirectives {
    std::vector<std::pair<std::filesystem::path, bool>> names;
    // An #include whose name is a macro.
    bool macro = false;
};
// Files read and paths checked once across several scans. A scan with a cache
// counts only the files it reads for the first time. Over 4,000,000 checked
// paths throws std::runtime_error.
class IncludeScanCache
{
  public:
    bool exists(const std::filesystem::path&);
    const IncludeDirectives& read(const std::filesystem::path&, std::size_t& scanned);
    // By include_scan_key, for every file read.
    struct ReadFile {
        std::filesystem::path path;
        // Before the file was read, so a later change always has another time or size.
        std::filesystem::file_time_type written;
        FileContent content;
    };
    const std::map<std::string, ReadFile>& contents() const { return contents_; }

  private:
    std::map<std::string, ReadFile> contents_;
    std::map<std::string, IncludeDirectives> files_;
    std::map<std::string, bool> exists_;
};
// Finds an included name the way cl searches: a quoted name beside the
// including file and then the source, and then the directories. The paths
// tried before the result, or all of them, are appended to shadows.
std::optional<std::filesystem::path> find_include(const std::filesystem::path& name, const std::filesystem::path& including,
                                                  const std::filesystem::path& source,
                                                  const std::vector<std::filesystem::path>& directories, bool quoted,
                                                  std::vector<std::filesystem::path>& shadows,
                                                  IncludeScanCache* = nullptr);
// Every file a C or C++ file may include, by find_include from its forced
// includes and #include lines. source is the compiled source whose directory
// the search uses; it defaults to file. Conditional and commented-out lines
// count too, so the set can be larger than what the compiler reads. scanned
// counts files read across calls; more than 200,000 throws
// std::runtime_error, as does a file over 64 MiB.
IncludeClosure include_closure(const std::filesystem::path& file, const std::vector<std::filesystem::path>& forced,
                               const std::vector<std::filesystem::path>& directories, std::size_t& scanned,
                               const std::filesystem::path& source = {}, IncludeScanCache* = nullptr);
} // namespace diffzilla::detail
