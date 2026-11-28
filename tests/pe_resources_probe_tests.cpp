#include "diffzilla/diff_pe_resources.hpp"
#include "diffzilla/diff_linked.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <map>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
void need(bool value, const char* problem)
{
    if (!value)
        throw std::runtime_error(problem);
}
auto read(const char* path)
{
    d::LinkedLimits limits;
    limits.input_bytes = 8 * 1024 * 1024;
    return inspect_pe_resources(d::load_linked_image(path, limits));
}
std::string hex(std::string_view key)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : key) {
        out += digits[c >> 4];
        out += digits[c & 15];
    }
    return out;
}
const char* flag(std::optional<bool> value) { return !value ? "unknown" : *value ? "true" : "false"; }
void compare(const char* left, const char* right)
{
    const auto r = d::compare_pe_resources(read(left), read(right));
    need(r.inventory_complete, "Probe logical comparison incomplete");
    std::cout << "resource_set=" << flag(r.resource_set_equal) << "\ntree_order=" << flag(r.tree_order_equal)
              << "\ncontent=" << flag(r.payload_content_equal)
              << "\nstart_order=" << flag(r.declared_payload_start_order_equal)
              << "\nlayout=" << flag(r.declared_payload_layout_equal) << '\n';
}
void check(const char* image, const char* expected)
{
    need(std::filesystem::file_size(expected) < 1024 * 1024, "Probe facts exceed test limit");
    const auto layout = read(image);
    need(layout.state() == PeResourceState::Complete, layout.problem().c_str());
    const auto compared = d::compare_pe_resources(layout, layout);
    need(compared.inventory_complete, "Probe path inventory incomplete");
    std::ifstream stream(expected, std::ios::binary);
    stream.exceptions(std::ios::badbit);
    std::string magic, hash;
    std::uint64_t root = 0, dirs = 0, data = 0, rows = 0;
    need(bool(stream >> magic >> hash >> root >> dirs >> data >> rows), "Missing probe header");
    need(magic == "diffzilla.resources.probe.v1" && hash == layout.sha256() && root == layout.directory().rva &&
             dirs == layout.directories().size() && data == layout.data_entries().size() &&
             rows == compared.rows.size(),
         "Independent resource inventory/header mismatch");
    std::map<std::string, const PeResourceData*> actual;
    for (const auto& row : compared.rows) {
        need(row.target.has_value() && !row.ambiguous, "Ambiguous probe key");
        need(*row.target < layout.data_entries().size(), "Invalid native probe data index");
        actual.emplace(hex(row.key), &layout.data_entries()[*row.target]);
    }
    for (std::uint64_t n = 0; n < rows; ++n) {
        std::string key, sha;
        std::uint64_t rva = 0, size = 0, codepage = 0, reserved = 0;
        need(bool(stream >> key >> rva >> size >> codepage >> reserved >> sha), "Missing independent resource row");
        const auto it = actual.find(key);
        need(it != actual.end(), "Independent resource key missing");
        const auto& entry = *it->second;
        need(entry.data_rva == rva && entry.size == size && entry.codepage == codepage && entry.reserved == reserved &&
                 entry.payload_sha256 == sha,
             "Independent resource payload/placement mismatch");
        actual.erase(it);
    }
    need(actual.empty(), "Unexpected native resource key");
    std::cout << "Independent resource image verified: " << rows << " paths\n";
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 4 && std::string_view(argv[1]) == "--compare")
            compare(argv[2], argv[3]);
        else if (argc == 4 && std::string_view(argv[1]) == "--check")
            check(argv[2], argv[3]);
        else
            throw std::runtime_error("Use --compare LEFT RIGHT or --check IMAGE FACTS");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
