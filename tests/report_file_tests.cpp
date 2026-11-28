#include "import_io.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <stdexcept>
#include <string>

namespace {
namespace fs = std::filesystem;
using diffzilla::detail::NewReport;

void need(bool value, const std::string& message)
{
    if (!value) throw std::runtime_error(message);
}
std::string read(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}
std::size_t entries(const fs::path& directory)
{
    return static_cast<std::size_t>(std::distance(fs::directory_iterator(directory), fs::directory_iterator()));
}
template <class F> std::string refusal(F&& action)
{
    try {
        action();
    } catch (const std::exception& error) {
        return error.what();
    }
    return {};
}
void a_report_written_in_pieces_appears_whole_when_published(const fs::path& root)
{
    const auto path = root / "report.json";
    NewReport report(path);
    report.write("{\n");
    report.write("  \"a\": 1\n");
    need(!fs::exists(path), "a report appeared before it was published");
    report.write("}\n");
    report.publish();
    need(read(path) == "{\n  \"a\": 1\n}\n", "published bytes differ from the pieces");
    need(entries(root) == 1, "a staging file was left behind");
}
void an_unpublished_report_leaves_nothing(const fs::path& root)
{
    {
        NewReport report(root / "never.json");
        report.write("partial");
    }
    need(entries(root) == 0, "an unpublished report left a file");
}
void an_existing_name_is_refused_before_anything_is_written(const fs::path& root)
{
    const auto path = root / "taken.json";
    std::ofstream(path, std::ios::binary) << "kept";
    const auto message = refusal([&] { NewReport report(path); });
    need(message.find("destination must not exist") != std::string::npos, "an existing name was accepted: " + message);
    need(read(path) == "kept" && entries(root) == 1, "refusing an existing name changed the directory");
}
} // namespace

int main()
{
    try {
        const auto root = fs::temp_directory_path() / ("diffzilla-report-file-" + std::to_string(std::random_device{}()));
        fs::remove_all(root);
        for (const auto* name : {"pieces", "unpublished", "existing"}) fs::create_directories(root / name);
        a_report_written_in_pieces_appears_whole_when_published(root / "pieces");
        an_unpublished_report_leaves_nothing(root / "unpublished");
        an_existing_name_is_refused_before_anything_is_written(root / "existing");
        fs::remove_all(root);
        std::cout << "report_file_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
