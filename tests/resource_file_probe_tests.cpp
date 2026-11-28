#include "diffzilla/resource_file.hpp"
#include "diffzilla/diff_resource_inputs.hpp"
#include <fstream>
#include <iostream>
using namespace diffzilla;
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw std::runtime_error(reason);
}
std::string hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto raw : bytes) {
        const auto c = static_cast<unsigned char>(raw);
        out += digits[c >> 4];
        out += digits[c & 15];
    }
    return out;
}
void check(const std::filesystem::path& path, const std::filesystem::path& facts)
{
    need(std::filesystem::file_size(facts) <= 1024 * 1024, "RES probe facts exceed bound");
    ResourceFileLimits limits;
    limits.input_bytes = 8 * 1024 * 1024;
    limits.retained_bytes = 32 * 1024 * 1024;
    const auto file = load_resource_file(path, limits);
    std::ifstream stream(facts, std::ios::binary);
    stream.exceptions(std::ios::badbit);
    std::string schema, hash;
    std::size_t count = 0;
    need(bool(stream >> schema >> hash >> count), "Missing RES probe header");
    need(schema == "diffzilla.resource-file.probe.v1" && hash == file.sha256() && count == file.records().size(),
         "RES identity/count mismatch");
    for (std::size_t index = 0; index < count; ++index) {
        std::size_t n = 0;
        std::uint64_t offset = 0, header = 0, payload = 0, size = 0, version = 0, flags = 0, language = 0,
                      resource_version = 0, characteristics = 0, extension = 0;
        std::string key, digest;
        need(bool(stream >> n >> offset >> header >> payload >> size >> key >> digest >> version >> flags >> language >>
                  resource_version >> characteristics >> extension),
             "Missing independent RES row");
        const auto& row = file.records()[index];
        need(n == index && row.offset == offset && row.header_size == header && row.payload_offset == payload &&
                 row.size == size && hex(row.key) == key && row.payload_sha256 == digest &&
                 row.data_version == version && row.memory_flags == flags && row.language == language &&
                 row.version == resource_version && row.characteristics == characteristics &&
                 row.header_extension_size == extension && row.name_padding_zero && row.data_padding_zero &&
                 !row.duplicate_key,
             "Independent RES fields/order/payload mismatch");
    }
    std::string extra;
    need(!(stream >> extra), "Unexpected trailing RES facts");
    std::cout << "Independent RES records verified: " << count << '\n';
}
void compare(const char* resource, const char* image)
{
    need(std::filesystem::file_size(image) <= 8 * 1024 * 1024, "Resource input probe image exceeds bound");
    const auto file = load_resource_file(resource);
    const auto layout = inspect_pe_resources(load_pe(image));
    const std::vector<diffzilla::diff::ResourceInput> inputs{{"actual", file}};
    const auto result = diffzilla::diff::compare_resource_inputs(inputs, layout);
    need(result.inventory_complete, "Resource input compiler comparison is unavailable");
    const auto flag = [](std::optional<bool> v) { return !v ? "unknown" : *v ? "true" : "false"; };
    std::cout << "keys=" << flag(result.declared_key_multiset_equal)
              << "\ncontent=" << flag(result.payload_content_equal)
              << "\norder=" << flag(result.record_order_compatible) << '\n';
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 4 && std::string_view(argv[1]) == "--compare")
            compare(argv[2], argv[3]);
        else {
            need(argc == 3, "Use FILE.res FACTS.tsv or --compare FILE.res IMAGE");
            check(argv[1], argv[2]);
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
