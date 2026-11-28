#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/image.hpp"
namespace diffzilla::testing
{
inline std::string synthetic_link_map()
{
    return " synthetic\n\n Timestamp is 00000000 (fixture only)\n Preferred load address is 00400000\n\n"
           " Start Length Name Class\n"
           " 0007:00000000 00000200H .text CODE\n"
           " 0009:00000000 00000240H .data DATA\n"
           " 0009:00000020 00000040H .data$alias DATA\n"
           " 000c:00000000 00000400H .rdata DATA\n\n"
           " Address Publics by Value Rva+Base Lib:Object\n"
           " 0007:00000000 _entry 00401000 f code.lib:entry.obj\n"
           " 0007:00000000 _alias 00401000 f other.obj\n"
           " 0009:00000000 _data 00403000 data.obj\n"
           " 0009:00000200 _bss 00403200 <common>\n"
           " 0000:00000000 __except_list 00000000 <absolute>\n"
           " 0000:00000000 _unlocated 00000000 unknown.obj\n"
           " 0009:00000240 _end 00403240 data.obj\n"
           " 0009:00000300 _gap 00403300 generated.obj\n"
           " entry point at 0007:00000000\n\n Static symbols\n"
           " 0009:00000004 _local 00403004 i C:\\folder with spaces\\local.obj\n";
}
inline PeImage synthetic_link_map_image()
{
    auto bytes = SyntheticPe{}.build();
    put32(bytes, SyntheticPe::section_table + 2 * 40 + 8, 0x240);
    return parse_pe(std::move(bytes));
}
inline std::string synthetic_entry_jump_map()
{
    auto text = synthetic_link_map();
    const auto replace = [&](std::string_view old, std::string_view value) {
        const auto at = text.find(old);
        if (at == text.npos)
            throw std::runtime_error("Entry fixture replacement missing");
        text.replace(at, old.size(), value);
    };
    replace("0007:00000000 _entry 00401000", "0007:00000010 _entry 00401010");
    replace("0007:00000000 _alias 00401000", "0007:00000010 _alias 00401010");
    replace("entry point at 0007:00000000", "entry point at 0007:00000010");
    return text;
}
inline PeImage synthetic_entry_jump_image()
{
    const auto original = synthetic_link_map_image();
    auto bytes = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    put32(bytes, SyntheticPe::optional + 16, 0x1005);
    bytes[0x205] = std::byte{0xe9};
    put32(bytes, 0x206, 6);
    bytes[0x210] = std::byte{0xc3};
    return parse_pe(std::move(bytes));
}
} // namespace diffzilla::testing
