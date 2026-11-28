#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/project.hpp"
#include <algorithm>

namespace diffzilla::testing {
inline std::vector<std::byte> switch_bytes(bool code_after_table = false)
{
    SyntheticPe shape; shape.imports = false;
    auto bytes = shape.build();
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0xcc});
    const unsigned code[]{0x83,0xf8,0x01,0x77,0x09,0xff,0x24,0x85};
    for (std::size_t i = 0; i < std::size(code); ++i) bytes[0x200 + i] = static_cast<std::byte>(code[i]);
    put32(bytes, 0x208, 0x401020);
    bytes[0x20e] = bytes[0x210] = bytes[0x218] = std::byte{0xc3};
    if (code_after_table) bytes[0x228] = bytes[0x230] = std::byte{0xc3};
    put32(bytes, 0x220, code_after_table ? 0x401028 : 0x401010);
    put32(bytes, 0x224, code_after_table ? 0x401030 : 0x401018);
    return bytes;
}
// One code section of the given size at 0x1000: no-ops, then a return in its last byte.
inline std::vector<std::byte> long_code_bytes(std::uint32_t code_size)
{
    SyntheticPe shape; shape.imports = false;
    auto bytes = shape.build();
    const auto raw = (code_size + 0x1ffu) & ~0x1ffu;
    bytes.resize(0x200 + raw);
    put16(bytes, SyntheticPe::pe + 6, 1);
    put32(bytes, SyntheticPe::optional + 56, 0x1000 + ((raw + 0xfffu) & ~0xfffu));
    put_section(bytes, 0, ".text", 0x1000, raw, 0x200, raw, 0x60000020);
    std::fill(bytes.begin() + 0x200, bytes.end(), std::byte{0x90});
    bytes[0x200 + code_size - 1] = std::byte{0xc3};
    return bytes;
}
inline Project discovery_project(const PeImage& image, bool owned = false, bool code_after_table = false)
{
    Project p;
    p.id = "discovery-project"; p.name = "Discovery fixture";
    p.image = {"image", "fixture.exe", image.sha256(), image.image_base(), image.image_size()};
    p.modules = {{"module", "module", "module.obj", "modules/module.toml"}};
    p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}};
    if (owned) {
        p.contributions = {{"switch", "module", "text", Rva{0x1000}, code_after_table ? 0x31u : 0x28u, SectionKind::Code}};
        p.symbols = {{"function", "switch_function", {}, "switch", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1},
                     {"table-label", "table", {}, "switch", Rva{0x1020}, SymbolBinding::Local, SymbolKind::Data}};
    }
    return p;
}
}
