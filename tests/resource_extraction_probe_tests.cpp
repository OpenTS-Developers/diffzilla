#include "diffzilla/resource_extraction.hpp"
#include <charconv>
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
std::uint32_t number(std::string_view text)
{
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    need(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), "Invalid probe number");
    return value;
}
std::string hex(std::string_view text)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const unsigned char c : text) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}
} // namespace
int main(int argc, char** argv)
{
    try {
        need(argc == 8, "Use IMAGE tree|rva DATA_VERSION VERSION CHARACTERISTICS FLAGS OUTPUT.res");
        const std::filesystem::path input = argv[1], output = argv[7];
        need(std::filesystem::file_size(input) <= 8 * 1024 * 1024 && !std::filesystem::exists(output),
             "Probe input exceeds bound or output already exists");
        const std::string_view basis = argv[2];
        need(basis == "tree" || basis == "rva", "Unknown probe order");
        const auto flags = number(argv[6]);
        need(flags <= 65535, "Probe memory flags exceed 16 bits");
        const ResourceHeaderDefaults defaults{number(argv[3]), number(argv[4]), number(argv[5]),
                                              static_cast<std::uint16_t>(flags)};
        const auto image = load_pe(input);
        const auto layout = inspect_pe_resources(image);
        const auto result = extract_pe_resources(
            image, layout, defaults,
            {basis == "tree" ? ResourceExtractionOrder::LookupTree : ResourceExtractionOrder::DeclaredRva,
             {},
             image.sha256()});
        const auto bytes = emit_resource_file(result.records());
        std::ofstream file(output, std::ios::binary);
        file.exceptions(std::ios::badbit | std::ios::failbit);
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        file.close();
        std::cout << "diffzilla.resource-extraction.probe.v1\t" << layout.sha256() << '\t' << result.records().size()
                  << '\t' << result.has_empty_or_tied_starts() << '\n';
        for (std::size_t n = 0; const auto& source : result.sources()) {
            std::cout << n++ << '\t' << source.data_index << '\t' << source.rva << '\t' << source.size << '\t'
                      << source.codepage << '\t' << source.reserved << '\t' << source.ambiguous_path << '\t'
                      << hex(source.key) << '\t' << source.payload_sha256;
            for (const auto offset : source.route)
                std::cout << '\t' << offset;
            std::cout << '\n';
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
