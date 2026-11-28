#pragma once
#include "diff_pdb_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "test_case.hpp"
namespace create_module_testing {
using namespace diffzilla;
using namespace diffzilla::testing::codeview;
namespace fs = std::filesystem;
constexpr std::uint32_t text_flags = 0x60500020, data_flags = 0xc0300040;
constexpr std::uint8_t external = 2, static_symbol = 3;
constexpr std::uint16_t function_type = 0x20;
constexpr std::uint32_t dir32 = 6, rel32 = 20;

Bytes body(std::initializer_list<unsigned> values)
{
    Bytes out;
    for (const auto value : values) out.u(value, 1);
    return out;
}

// The original: three functions and some data, all named and none owned.
//   0x1000 _f: push ebp; mov ebp,esp; call _g; mov eax,[_gArr+8]; pop ebp; ret
//   0x1010 _g: xor eax,eax; ret
//   0x1020 _h: call 0x1040 (no name); mov eax,[0x403100] (no name); ret
//   0x1040 (no name): xor eax,eax; ret
//   0x3000 _gArr, 16 bytes in the names list; 0x3020 _t, int[10] with no size; 0x3048 _after
//   0x3060 and 0x3070 _dup: one static name at two addresses
struct Original {
    fs::path directory;
    std::vector<std::byte> bytes;
    Project project;
    explicit Original(fs::path where) : directory(std::move(where))
    {
        fs::create_directories(directory);
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        put(0x1000, {0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0x5d, 0xc3, 0xcc});
        put_word(0x1004, 0x1010 - (0x1004 + 4));
        put_word(0x1009, base() + 0x3008);
        put(0x1010, {0x33, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc});
        put(0x1020, {0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc});
        put_word(0x1021, 0x1040 - (0x1021 + 4));
        put_word(0x1026, base() + 0x3100);
        put(0x1040, {0x33, 0xc0, 0xc3, 0xcc});
        for (unsigned n = 0; n < 4; ++n) put_word(0x3000 + 4 * n, 0x10 * (n + 1));
        for (unsigned n = 0; n < 10; ++n) put_word(0x3020 + 4 * n, n + 1);
        put_word(0x3048, 0x77);
        put_word(0x3060, 0x61);
        put_word(0x3070, 0x62);
        project = create_project(parse_pe(bytes), "Names only", "original.exe");
        function("f", "_f", 0x1000);
        function("g", "_g", 0x1010);
        function("h", "_h", 0x1020);
        data("gArr", "_gArr", 0x3000, 16);
        data("t", "_t", 0x3020);
        data("after", "_after", 0x3048, 4);
        data("dup-1", "_dup", 0x3060, {}, SymbolBinding::Local);
        data("dup-2", "_dup", 0x3070, {}, SymbolBinding::Local);
    }
    std::uint32_t base() const { return parse_pe(bytes).image_base(); }
    void put(std::uint32_t rva, std::initializer_list<unsigned> values)
    {
        auto at = parse_pe(bytes).file_offset(Rva{rva}, values.size()).value();
        for (const auto value : values) bytes.at(at++) = std::byte(value);
    }
    void put_word(std::uint32_t rva, std::uint32_t value)
    {
        put(rva, {value & 255, (value >> 8) & 255, (value >> 16) & 255, value >> 24});
    }
    void function(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {})
    {
        project.symbols.push_back({id, name, {}, {}, Rva{rva}, SymbolBinding::External, SymbolKind::Function, size});
    }
    void data(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {},
              SymbolBinding binding = SymbolBinding::External)
    {
        project.symbols.push_back({id, name, {}, {}, Rva{rva}, binding, SymbolKind::Data, size});
    }
    ProjectSymbol& symbol(std::string_view id)
    {
        return *std::ranges::find(project.symbols, id, &ProjectSymbol::id);
    }
    // Saves the mapping and the image into a new folder.
    fs::path save(std::string_view name)
    {
        const auto root = directory / name;
        fs::create_directories(root);
        save_project_new(project, root / "project");
        testing::PdbDiffFixture::write(root / "original.exe", bytes);
        return root;
    }
};

// Your object: the same functions and data, with relocations where the original has addresses.
std::vector<std::byte> your_object(bool with_dup = true)
{
    // Symbols: 0 .text, 1 .data, 2 _f, 3 _g, 4 _h, 5 _gArr, 6 _t, 7 _unk, 8 _q, 9 _dup
    auto text = body({0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0xa1, 8, 0, 0, 0, 0x5d, 0xc3, 0xcc,
                      0x33, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                      0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3});
    Bytes data;
    for (unsigned n = 0; n < 4; ++n) data.u(0x10 * (n + 1), 4);
    for (unsigned n = 0; n < 8; ++n) data.u(n + 1, 4);
    data.u(0x61, 4);
    std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}, {".data", 0, 2, static_symbol},
                                   {"_f", 0, 1, external, function_type}, {"_g", 16, 1, external, function_type},
                                   {"_h", 32, 1, external, function_type}, {"_gArr", 0, 2, external},
                                   {"_t", 16, 2, external}, {"_unk", 0, 0, external, function_type},
                                   {"_q", 0, 0, external}};
    if (with_dup) symbols.push_back({"_dup", 48, 2, static_symbol});
    return coff({{".text", text, text_flags, {{4, 3, rel32}, {9, 5, dir32}, {33, 7, rel32}, {38, 8, dir32}}},
                 {".data", data, data_flags, {}}},
                symbols);
}


struct ScaleInput { std::vector<std::byte> bytes; Project project; };
ScaleInput scale_input(const fs::path& objects,std::size_t count,bool functions) {
    fs::create_directories(objects);
    testing::SyntheticPe pe;pe.imports=false;pe.declare_table=false;auto bytes=pe.build();
    const auto data_size=static_cast<std::uint32_t>((count*(functions?8:4)+511)/512*512);
    const auto text_size=functions?static_cast<std::uint32_t>((count*16+511)/512*512):0x200u;
    const auto data_rva=functions?static_cast<std::uint32_t>((0x1000+text_size+0x1fff)/0x1000*0x1000):0x3000u;
    const auto data_raw=functions?0x600+text_size:0x800u;
    bytes.resize(data_raw+data_size);
    if(functions) {
        std::fill(bytes.begin()+0x200,bytes.begin()+0x200+text_size,std::byte{0xcc});
        testing::put_section(bytes,0,".text",0x1000,text_size,0x200,text_size,0x60000020);
        testing::put_section(bytes,1,".rdata",data_rva-0x1000,0x400,0x200+text_size,0x400,0x40000040);
    }
    testing::put_section(bytes,2,".data",data_rva,data_size,data_raw,data_size,0xc0000040);
    testing::put32(bytes,testing::SyntheticPe::optional+56,(data_rva+data_size+4095)/4096*4096);
    auto project=create_project(parse_pe(bytes),"Scale","original.exe");
    for(std::size_t n=0;n<count;++n) {
        const auto name="_v"+std::to_string(n),id="value-"+std::to_string(n);
        const auto rva=data_rva+static_cast<std::uint32_t>((functions?8:4)*n);
        project.symbols.push_back({id,name,{},{},Rva{rva},SymbolBinding::External,SymbolKind::Data,functions?8u:4u});
        std::vector<std::byte> object;
        if(functions) {
            const auto code=static_cast<std::uint32_t>(0x1000+16*n),at=static_cast<std::uint32_t>(0x200+16*n);
            bytes[at]=std::byte{0xa1};testing::put32(bytes,at+1,project.image.image_base+rva+4);bytes[at+5]=std::byte{0xc3};
            const auto function="_f"+std::to_string(n);
            project.symbols.push_back({"function-"+std::to_string(n),function,{},{},Rva{code},SymbolBinding::External,SymbolKind::Function});
            object=coff({{".text",body({0xa1,4,0,0,0,0xc3}),text_flags,{{1,1,dir32}}},{".data",body({0,0,0,0,0,0,0,0}),data_flags,{}}},
                {{function,0,1,external,function_type},{name,0,2,external}});
        } else object=coff({{".data",body({0,0,0,0}),data_flags,{}}},{{name,0,1,external}});
        testing::PdbDiffFixture::write(objects/("object-"+std::to_string(n)+".obj"),object);
    }
    project.image.sha256=parse_pe(bytes).sha256();return {std::move(bytes),std::move(project)};
}

}
