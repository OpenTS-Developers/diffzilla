#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/image.hpp"
#include <string>
namespace diffzilla::testing
{
// A small map in the format of WLINK 10.x, and an executable with the sections that WLINK makes for it:
// code without a group, a far data segment, DGROUP, the uninitialized data of DGROUP in .bss, and imports.
inline std::string wlink_map()
{
    return "WATCOM Linker Version 10.6\r\n"
           "Copyright by WATCOM International Corp. 1985, 1996. All rights reserved.\r\n"
           "Created on:       96/05/06 12:00:00\r\n"
           "Executable Image: game.exe\r\n"
           "creating a Windows NT character-mode executable\r\n\r\n\r\n"
           "                        +------------+\r\n"
           "                        |   Groups   |\r\n"
           "                        +------------+\r\n\r\n"
           "Group                           Address              Size\r\n"
           "=====                           =======              ====\r\n\r\n"
           "DGROUP                          0003:00000000        00001300\r\n\r\n"
           "                        +--------------+\r\n"
           "                        |   Segments   |\r\n"
           "                        +--------------+\r\n\r\n"
           "Segment                Class          Group          Address         Size\r\n"
           "=======                =====          =====          =======         ====\r\n\r\n"
           "BEGTEXT                CODE                          0001:00000000   00000007\r\n"
           "TRANSFER CODE          CODE                          0001:00000010   000001f0\r\n"
           "a_long_far_DATA        FAR_DATA                      0002:00000000   00000034\r\n"
           "_DATA                  DATA           DGROUP         0003:00000000   00000100\r\n"
           "a_segment_name_longer_than_its_column a_class_that_is_long DGROUP 0003:00000100 00000004\r\n"
           "_BSS                   BSS            DGROUP         0003:00001000   00000080\r\n"
           "STACK                  STACK          DGROUP         0003:00001080   00010000\r\n\r\n"
           "                        +----------------+\r\n"
           "                        |   Memory Map   |\r\n"
           "                        +----------------+\r\n\r\n"
           "* = unreferenced symbol\r\n"
           "+ = symbol only referenced locally\r\n"
           "s = symbol is static\r\n\r\n"
           "Address        Symbol\r\n"
           "=======        ======\r\n\r\n"
           "Module: a.obj(C:\\src\\a.cpp)\r\n"
           "0001:00000010  _start_\r\n"
           "0001:00000020s helper_\r\n"
           "0001:00000030* W?spare$n()v\r\n"
           "0002:00000000+ _far\r\n"
           "0003:00000004  _data\r\n"
           "0003:00001000  _bss\r\n"
           "Module: C:\\Program Files (x86)\\lib\\clib3r.lib(cstart)\r\n"
           "0003:00001080  _end\r\n"
           "0000:00009876  _fltused_\r\n\r\n"
           "                        +----------------------+\r\n"
           "                        |   Imported Symbols   |\r\n"
           "                        +----------------------+\r\n\r\n"
           "Symbol                              Module\r\n"
           "======                              ======\r\n\r\n"
           "ExitProcess                         KERNEL32\r\n\r\n"
           "                        +-----------------------+\r\n"
           "                        |   Linker Statistics   |\r\n"
           "                        +-----------------------+\r\n\r\n"
           "Stack size:             00010000 (65536.)\r\n"
           "Memory size:            00012000 (73728.)\r\n"
           "Entry point address:    0001:00000010\r\n"
           "Link time: 00:00.05\r\n";
}
// The local time of the map's link, as if it were UTC.
inline constexpr std::uint32_t wlink_map_time = 831384000;
inline std::vector<std::byte> wlink_image_bytes()
{
    constexpr std::size_t pe = SyntheticPe::pe, optional = SyntheticPe::optional;
    std::vector<std::byte> bytes(0xc00);
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 5);
    put32(bytes, pe + 8, wlink_map_time + 5 * 3600 + 1);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, 0x1010);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, 0x6000);
    put32(bytes, optional + 60, 0x400);
    put32(bytes, optional + 92, 16);
    put_section(bytes, 0, "BEGTEXT", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
    put_section(bytes, 1, "a_long_f", 0x2000, 0x34, 0x600, 0x200, 0xc0000040);
    put_section(bytes, 2, "DGROUP", 0x3000, 0x104, 0x800, 0x200, 0xc0000040);
    put_section(bytes, 3, ".bss", 0x4000, 0x80, 0, 0, 0xc0000080);
    put_section(bytes, 4, ".idata", 0x5000, 0x200, 0xa00, 0x200, 0x40000040);
    bytes[0x410] = std::byte{0xc3};
    return bytes;
}
} // namespace diffzilla::testing
