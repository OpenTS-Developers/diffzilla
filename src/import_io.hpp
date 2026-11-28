#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

namespace diffzilla::detail {

// Local native files only: no device/ADS names, symlinks, junctions or reparse
// ancestors. Parents must exist; new destinations must not exist.
std::filesystem::path checked_import_path(const std::filesystem::path& path);
std::string read_import_file(const std::filesystem::path& path, std::size_t byte_limit);
// Publish complete bounded bytes atomically at a new name. Never replace an
// existing entry; reject link/reparse parents. No final file exists on write failure.
void write_report_new(const std::filesystem::path& path, std::string_view bytes);
// The same publication written in pieces: nothing appears at the name until publish(),
// and an unpublished report leaves no file behind.
class NewReport {
public:
    explicit NewReport(const std::filesystem::path& path);
    ~NewReport();
    NewReport(const NewReport&) = delete;
    NewReport& operator=(const NewReport&) = delete;
    void write(std::string_view bytes);
    void publish();

private:
    struct State;
    std::unique_ptr<State> state_;
};

void write_import_report_new(const std::filesystem::path& path, std::string_view bytes);

} // namespace diffzilla::detail
