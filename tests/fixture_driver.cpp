#include "diffzilla/coff.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace diffzilla;

std::vector<std::byte> sequence(unsigned first, std::size_t size) {
    std::vector<std::byte> result;
    for (std::size_t i = 0; i < size; ++i) {
        result.push_back(static_cast<std::byte>((first + i) & 0xff));
    }
    return result;
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>((value >> (8 * i)) & 0xff);
    }
}

ExportPlan main_plan() {
    std::vector<std::byte> text(64, std::byte{0xcc});
    text[0] = std::byte{0xc3};
    put32(text, 4, 0x00401000);
    put32(text, 8, 0x00401006);
    put32(text, 12, 0x00400ffc);
    put32(text, 16, 0x1000u - (0x2000u + 16 + 4));
    put32(text, 20, 0x1006u - (0x2000u + 20 + 4));
    put32(text, 24, 0x0ffcu - (0x2000u + 24 + 4));
    put32(text, 28, 0x00403006);
    put32(text, 32, 0x00401040);
    put32(text, 36, 0x00402207);
    text[40] = std::byte{0xe8};
    put32(text, 41, 0x3000u - (0x2000u + 41 + 4));
    auto tail = sequence(0x11, 8);
    put32(tail, 4, 0x0040220d);
    return ExportPlan(
        {
            {"s00", ".text", {0x2000}, 16, SectionKind::Code, InitializedData{std::move(text)}},
            {"s10", ".bss", {0x2200}, 32, SectionKind::Bss, UninitializedData{37}},
            {"s20", ".tail_data_long_name", {0x2240}, 4, SectionKind::Data, InitializedData{std::move(tail)}},
            {"s30", ".array_payload_long_name", {0x1000}, 16, SectionKind::Data, InitializedData{sequence(0x80, 64)}},
            {"s40", ".next_payload_long_name", {0x1040}, 16, SectionKind::ReadOnlyData, InitializedData{sequence(0xd0, 16)}},
        },
        {
            {"entry", "_entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"s00", 0}},
            {"array", "_array", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"s30", 0}},
            {"next", "_next", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"s40", 0}},
            {"scratch", "_scratch", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"s10", 7}},
            {"external", "_external_data_long_symbol", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x3000}}},
            {"local", "_local_marker", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"s20", 3}},
            {"long", "?mapped_long_symbol@@3HA", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"s20", 4}},
        },
        {
            {"dir_zero", "s00", 4, RelocationKind::Dir32, "array", 0},
            {"dir_positive", "s00", 8, RelocationKind::Dir32, "array", 6},
            {"dir_negative", "s00", 12, RelocationKind::Dir32, "array", -4},
            {"rel_zero", "s00", 16, RelocationKind::Rel32, "array", 0},
            {"rel_positive", "s00", 20, RelocationKind::Rel32, "array", 6},
            {"rel_negative", "s00", 24, RelocationKind::Rel32, "array", -4},
            {"external_ref", "s00", 28, RelocationKind::Dir32, "external", 6},
            {"anchor_ref", "s00", 32, RelocationKind::Dir32, "next", 0},
            {"bss_ref", "s00", 36, RelocationKind::Dir32, "scratch", 0},
            {"data_bss_ref", "s20", 4, RelocationKind::Dir32, "scratch", 6},
            {"unaligned_call", "s00", 41, RelocationKind::Rel32, "external", 0},
        });
}

ExportPlan external_plan() {
    return ExportPlan(
        {{"e00", ".external_long_data", {0x3000}, 16, SectionKind::Data, InitializedData{sequence(0xe1, 8)}}},
        {{"external", "_external_data_long_symbol", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"e00", 0}}},
        {});
}

ExportPlan edge_names_plan() {
    return ExportPlan(
        {
            {"e00", ".data", {0x4000}, 4, SectionKind::Data, InitializedData{sequence(0x01, 4)}},
            {"e10", ".data", {0x4100}, 8, SectionKind::Data, InitializedData{sequence(0x21, 8)}},
            {"e20", "/4", {0x4200}, 1, SectionKind::ReadOnlyData, InitializedData{sequence(0x41, 3)}},
        },
        {
            {"first", "_duplicate_first", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"e00", 1}},
            {"second", "_duplicate_second", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"e10", 4}},
            {"slash", "_slash_section_symbol", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"e20", 0}},
        },
        {});
}

void write_new_file(const std::filesystem::path& directory, const std::string& name,
                    const std::vector<std::byte>& bytes) {
    const auto temporary = directory / (name + ".tmp");
    const auto destination = directory / name;
    std::ofstream stream(temporary, std::ios::binary | std::ios::out);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    std::filesystem::rename(temporary, destination);
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: diffzilla_fixture_driver NEW_OUTPUT_DIRECTORY\n";
        return 2;
    }
    try {
        const auto original = main_plan();
        const auto rebound = rebind_reference(original, "anchor_ref", "array");
        const auto roundtrip = rebind_reference(rebound, "anchor_ref", "next");
        if (intended_target(original, "anchor_ref") != Rva{0x1040}
            || intended_target(rebound, "anchor_ref") != Rva{0x1040}
            || intended_target(roundtrip, "anchor_ref") != Rva{0x1040}) {
            throw std::runtime_error("Rebinding changed the input target");
        }
        const std::vector<std::pair<std::string, std::vector<std::byte>>> files{
            {"main.obj", write_coff(original)},
            {"rebound.obj", write_coff(rebound)},
            {"roundtrip.obj", write_coff(roundtrip)},
            {"external.obj", write_coff(external_plan())},
            {"edge_names.obj", write_coff(edge_names_plan())},
        };
        const auto directory = std::filesystem::absolute(argv[1]);
        if (!std::filesystem::create_directory(directory)) {
            throw std::runtime_error("Output directory must not already exist");
        }
        for (const auto& [name, bytes] : files) {
            write_new_file(directory, name, bytes);
        }
        std::cout << "Wrote five synthetic COFF fixtures to " << directory << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Fixture generation failed: " << error.what() << '\n';
        return 1;
    }
}
