#include "diffzilla/resource_output.hpp"
#include <charconv>
#include <fstream>
#include <iostream>
#include <limits>
using namespace diffzilla;
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw std::runtime_error(reason);
}
std::vector<std::byte> unhex(std::string_view value)
{
    if (value == "-")
        return {};
    need((value.size() & 1) == 0, "Odd probe hex field");
    std::vector<std::byte> result;
    for (std::size_t n = 0; n < value.size(); n += 2) {
        unsigned byte = 0;
        const auto read = std::from_chars(value.data() + n, value.data() + n + 2, byte, 16);
        need(read.ec == std::errc{} && read.ptr == value.data() + n + 2, "Bad probe hex field");
        result.push_back(static_cast<std::byte>(byte));
    }
    return result;
}
PeResourceName name(std::string_view value)
{
    need(!value.empty(), "Empty probe identifier field");
    PeResourceName result;
    if (value.front() == 'I') {
        const auto parsed = std::from_chars(value.data() + 1, value.data() + value.size(), result.id);
        need(parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size(), "Invalid probe ordinal");
    } else {
        need(value.front() == 'N', "Unknown probe identifier kind");
        result.named = true;
        const auto bytes = unhex(value.substr(1));
        need((bytes.size() & 1) == 0, "Invalid probe UTF-16 length");
        for (std::size_t n = 0; n < bytes.size(); n += 2)
            result.text += static_cast<char16_t>(std::to_integer<unsigned>(bytes[n]) |
                                                 (std::to_integer<unsigned>(bytes[n + 1]) << 8));
    }
    return result;
}
void emit(const std::filesystem::path& specification, const std::filesystem::path& output)
{
    need(std::filesystem::file_size(specification) <= 1024 * 1024, "Probe specification exceeds bound");
    need(!std::filesystem::exists(output), "Probe output already exists");
    std::ifstream source(specification, std::ios::binary);
    source.exceptions(std::ios::badbit);
    std::string schema;
    std::size_t count = 0;
    need(bool(source >> schema >> count) && schema == "diffzilla.res-output.probe.v1" && count <= 65536,
         "Invalid probe specification header");
    std::vector<ResourceOutputRecord> records;
    for (std::size_t n = 0; n < count; ++n) {
        std::string type, identifier, payload, extension;
        std::uint64_t language, flags, data_version, version, characteristics;
        need(bool(source >> type >> identifier >> language >> flags >> data_version >> version >> characteristics >>
                  payload >> extension),
             "Missing probe record");
        need(language <= 65535 && flags <= 65535 && data_version <= UINT32_MAX && version <= UINT32_MAX &&
                 characteristics <= UINT32_MAX,
             "Probe field exceeds its width");
        records.push_back({name(type), name(identifier), static_cast<std::uint32_t>(data_version),
                           static_cast<std::uint32_t>(version), static_cast<std::uint32_t>(characteristics),
                           static_cast<std::uint16_t>(flags), static_cast<std::uint16_t>(language), unhex(payload),
                           unhex(extension)});
    }
    std::string extra;
    need(!(source >> extra), "Trailing probe specification fields");
    const auto bytes = emit_resource_file(records);
    std::ofstream file(output, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    file.close();
}
} // namespace
int main(int argc, char** argv)
{
    try {
        need(argc == 3, "Use SPECIFICATION OUTPUT.res");
        emit(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
