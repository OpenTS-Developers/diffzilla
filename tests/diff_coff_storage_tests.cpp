#include "diffzilla/diff.hpp"
#include "diffzilla/coff.hpp"
#include "diff_object_data.hpp"
#include "codeview_fixture.hpp"

#include <algorithm>
#include <iostream>
#include <tuple>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d=diffzilla::diff;
using ::diffzilla::test::require;
d::Object fixture(bool bad_head=false,bool bad_gap=false,bool named_gap=false,bool branch_data=false,bool unknown_tail=false,bool code_ingress=false)
{
    const unsigned char code[]={0x8b,0x44,0x24,0x04,0x83,0xf8,0x01,0x77,0x13,0xff,0x24,0x85,0,0,0,0,
        0xb8,0x0a,0,0,0,0xc3,0xb8,0x14,0,0,0,0xc3,0xb8,0x1e,0,0,0,0xc3,0x90,0x90,0,0,0,0,0,0,0,0};
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    if(unknown_tail)bytes.resize(bytes.size()+4);
    if(bad_gap)bytes[34]=std::byte{0x01};
    if(branch_data)bytes[8]=std::byte{0x1b};
    Section text{"code",".text",Rva{0x1000},4,SectionKind::Code,InitializedData{bytes}};
    std::vector<Symbol> symbols{{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},34}};
    if(named_gap)symbols.push_back({"gap","named_gap",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",34},{}});
    std::vector<Section> sections{text};
    std::vector<Relocation> fields{{"dispatch","code",12,RelocationKind::Dir32,"function",36},
        {"entry0","code",36,RelocationKind::Dir32,"function",bad_head?17:16},
        {"entry1","code",40,RelocationKind::Dir32,"function",22}};
    if(code_ingress) {
        sections.push_back({"caller",".text",Rva{0x2000},1,SectionKind::Code,InitializedData{{
            std::byte{0xe9},std::byte{0},std::byte{0},std::byte{0},std::byte{0}}}});
        symbols.push_back({"caller","caller",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"caller",0},5});
        fields.push_back({"incoming","caller",1,RelocationKind::Rel32,"function",36});
    }
    const auto object=emit_coff(ExportPlan(sections,symbols,fields));
    return d::parse_coff(object.bytes);
}
d::Object label_fixture(bool named_data=false,bool section_anchors=false,bool value_names=false)
{
    std::vector<std::byte> bytes{std::byte{0xff},std::byte{0x24},std::byte{0x85},
        std::byte{0},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3},std::byte{0x90}};
    bytes.resize(17);
    Section text{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{bytes}};
    auto artifact=emit_coff(ExportPlan({text},
        {{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},8},
         {"case",value_names?"__real@unverified":"$Lcase",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",7},{}},
         {"table",value_names?"??_C@unverified":"$Ltable",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",9},{}}},
        {{"dispatch","code",3,RelocationKind::Dir32,section_anchors?"":"table",section_anchors?9:0,section_anchors?"code":""},
         {"slot0","code",9,RelocationKind::Dir32,section_anchors?"":"case",section_anchors?7:0,section_anchors?"code":""},
         {"slot1","code",13,RelocationKind::Dir32,section_anchors?"":"case",section_anchors?7:0,section_anchors?"code":""}}));
    if(!named_data) {
        std::uint32_t symbols=0;
        for(unsigned n=0;n<4;++n)symbols|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(n*8);
        for(const auto& symbol:artifact.symbols)if(symbol.id=="case" || symbol.id=="table")
            artifact.bytes[symbols+symbol.index*18+16]=std::byte{6}; // COFF C_LABEL, as emitted by VC6.
    }
    return d::parse_coff(artifact.bytes);
}
// Two dispatches whose pointer tables sit side by side: ja +7; jmp [eax*4+first];
// jmp [ecx*4+second]; two returns; two filler bytes; then both tables.
d::Object adjacent_tables_fixture(std::uint32_t first,std::uint32_t second)
{
    const unsigned char code[]={0x77,0x07,0xff,0x24,0x85,0,0,0,0,0xff,0x24,0x8d,0,0,0,0,0xc3,0xc3,0x90,0x90,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    Section text{"code",".text",Rva{0x1000},4,SectionKind::Code,InitializedData{bytes}};
    return d::parse_coff(emit_coff(ExportPlan({text},
        {{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},18}},
        {{"dispatch0","code",5,RelocationKind::Dir32,"function",first},{"dispatch1","code",12,RelocationKind::Dir32,"function",second},
         {"entry0","code",20,RelocationKind::Dir32,"function",16},{"entry1","code",24,RelocationKind::Dir32,"function",17},
         {"entry2","code",28,RelocationKind::Dir32,"function",17},{"entry3","code",32,RelocationKind::Dir32,"function",16}})).bytes);
}
// A two-level switch: mov cl,[eax+selectors]; jmp [ecx*4+pointers]; two returns; filler;
// two pointers; then selector bytes, of which the last must stop before the fill after them.
d::Object selector_fixture(std::vector<unsigned char> selectors)
{
    std::vector<unsigned char> code{0x8a,0x88,0,0,0,0,0xff,0x24,0x8d,0,0,0,0,0xc3,0xc3,0x90,
        0,0,0,0,0,0,0,0};
    code.insert(code.end(),selectors.begin(),selectors.end());
    code.insert(code.end(),{0xcc,0xcc});
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    Section text{"code",".text",Rva{0x1000},4,SectionKind::Code,InitializedData{bytes}};
    return d::parse_coff(emit_coff(ExportPlan({text},
        {{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},15}},
        {{"lookup","code",2,RelocationKind::Dir32,"function",24},{"dispatch","code",9,RelocationKind::Dir32,"function",16},
         {"entry0","code",16,RelocationKind::Dir32,"function",13},{"entry1","code",20,RelocationKind::Dir32,"function",14}})).bytes);
}
void selector_tests()
{
    const auto object=selector_fixture({0,1,1,0});
    const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_switch"));
    require(input.diagnostics.empty() && input.extent_source==d::ExtentSource::CoffControlFlow,"A two-level switch did not establish a layout");
    const auto pieces=[&](std::uint32_t at,std::uint32_t size,d::StorageRangeKind kind) {
        return std::ranges::any_of(input.storage_ranges,[&](const auto& range){return range.offset==at && range.size==size && range.kind==kind;});
    };
    require(pieces(16,8,d::StorageRangeKind::Data) && pieces(24,4,d::StorageRangeKind::Data) && pieces(28,2,d::StorageRangeKind::Padding),
        "Selector bytes are not a range of their own, or ran into the fill after them");
    const auto result=d::compare(input,input);
    require(result.complete && result.extent_confirmed && result.strict_percent==100,"A two-level switch cannot compare to itself");
    // A first byte past the pointer table is no selector for it.
    const auto bad=selector_fixture({9,0,1,1});
    const auto refused=d::read_rebuilt_symbol(bad,*d::find_definition(bad,"_switch"));
    require(refused.storage_ranges.empty() && !refused.diagnostics.empty(),"A selector outside its pointer table was accepted");
}
std::vector<std::byte> indexed_noise_fixture(std::uint32_t count,bool no_op=false)
{
    Section code{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{{std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}}}};
    Section noise{"noise",".text",Rva{0x2000},1,SectionKind::Code,InitializedData{std::vector<std::byte>(std::max<std::uint32_t>(count,1)*4)}};
    auto artifact=emit_coff(ExportPlan({code,noise},
        {{"plain","_plain",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},{}},
         {"noise","noise",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"noise",0},{}}},{}));
    const auto put=[&](std::size_t at,std::uint32_t value,unsigned width=4) {
        for(unsigned n=0;n<width;++n)artifact.bytes.at(at+n)=std::byte((value>>(8*n))&255);
    };
    std::uint32_t symbols=0;for(unsigned n=0;n<4;++n)symbols|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
    artifact.bytes[20+36+1]|=std::byte{0x10};artifact.bytes[symbols+18+14]=std::byte{1};
    const auto raw_noise=std::ranges::find(artifact.symbols,std::string("noise"),&CoffSymbolRecord::id)->index;
    const auto table=artifact.bytes.size();const std::size_t records=no_op?1:std::size_t(count)+1;
    artifact.bytes.resize(table+records*10);put(20+40+24,static_cast<std::uint32_t>(table));
    if(no_op) {
        put(20+40+32,1,2);put(table,0xfffffff0);put(table+4,0xffffffff);put(table+8,0,2);
    } else {
        artifact.bytes[20+40+36+3]|=std::byte{1}; // Extended COFF relocation count.
        put(20+40+32,65535,2);put(table,count+1);
        for(std::uint32_t n=0;n<count;++n) { const auto at=table+std::size_t(n+1)*10;put(at,n*4);put(at+4,raw_noise);put(at+8,6,2); }
    }
    return artifact.bytes;
}
void large_scope_tests()
{
    const auto bytes=indexed_noise_fixture(540000);const auto object=d::parse_coff(bytes);
    const auto index=*d::find_definition(object,"_plain");std::size_t work=0;
    NativeTaskControl control;control.progress=[&](const auto& value) {
        if(value.phase=="COFF storage analysis")work=std::max(work,value.completed);
    };
    const auto input=d::read_rebuilt_symbol(object,index,&control);
    require(input.extent_source==d::ExtentSource::CoffControlFlow && input.diagnostics.empty(),
        "Unrelated relocations consumed the symbol-analysis budget");
    require(work<1024,"Per-symbol analysis visited unrelated object records");
    require(object.incoming_addresses(0).empty() && object.incoming_addresses(1).size()==1
        && object.incoming_addresses(1).front().offset==0,"Incoming address summary was not coalesced by destination");
    for(const std::size_t progress:{0U,1U}) {
        std::stop_source stop;NativeTaskControl cancelled;
        cancelled.stop_token=stop.get_token();cancelled.progress=[&](const auto& value) {
            if(value.phase=="diff-coff-incoming" && value.completed==progress)stop.request_stop();
        };
        bool interrupted=false;try{(void)d::parse_coff(bytes,{},&cancelled);}catch(const TaskCancelled&){interrupted=true;}
        require(interrupted,"Incoming index construction ignored cancellation");
    }
    auto limits=d::Limits{};limits.retained_bytes=object.retained_bytes()-1;
    bool bounded=false;try{(void)d::parse_coff(bytes,limits);}catch(const ValidationError&){bounded=true;}
    require(bounded,"Incoming index escaped the retained-memory budget");
    bool bad_section=false;try{(void)object.incoming_addresses(object.sections().size());}catch(const ValidationError&){bad_section=true;}
    require(bad_section,"Incoming index accepted an out-of-range section");
    // A no-op relocation has no target; its deliberately arbitrary fields must
    // never become an incoming address or index the primary symbol table.
    const auto ignored=d::parse_coff(indexed_noise_fixture(0,true));
    require(ignored.incoming_addresses(0).empty() && ignored.incoming_addresses(1).empty(),"No-op relocation acquired an incoming destination");
    const auto plain=d::read_rebuilt_symbol(ignored,*d::find_definition(ignored,"_plain"));
    require(plain.extent_source==d::ExtentSource::CoffControlFlow && plain.diagnostics.empty(),"COFF no-op relocation affected storage analysis");
}
// Reading each of many functions in one section looks at the symbols next to
// it, not at the whole symbol table once per function.
void many_functions_in_one_object_are_read_in_proportion()
{
    constexpr std::uint32_t count=2000;
    Section text{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{std::vector<std::byte>(count,std::byte{0xc3})}};
    std::vector<Symbol> symbols;
    for(std::uint32_t n=0;n<count;++n)symbols.push_back({"f"+std::to_string(n),"_f"+std::to_string(n),
        SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",n},{}});
    const auto object=d::parse_coff(emit_coff(ExportPlan({text},symbols,{})).bytes);
    const auto before=d::symbol_extent_work();std::size_t read=0;
    for(std::size_t index=0;index<object.symbols().size();++index) {
        const auto& symbol=object.symbols()[index];
        if(symbol.section_symbol || !symbol.function())continue;
        const auto input=d::read_rebuilt_symbol(object,index);++read;
        require(input.size==1,"wrong extent for "+symbol.name+": "+std::to_string(input.size));
    }
    const auto work=d::symbol_extent_work()-before;
    require(read==count,"wrong function count: "+std::to_string(read));
    require(work<=8*std::uint64_t{count},"reading "+std::to_string(count)+" functions looked at "+std::to_string(work)+" symbols");
}
void unsized_aliases_skip_marker_suffix_in_proportion()
{
    constexpr unsigned count=1000;
    using namespace testing::codeview;
    for (const auto marker_class : {std::uint8_t{6}, std::uint8_t{101}}) {
        Bytes text;
        text.u(0xc3,1);text.u(0xc3,1);
        std::vector<RawSymbol> symbols;
        for(unsigned n=0;n<count;++n) symbols.push_back({"_f"+std::to_string(n),0,1,2,0x20});
        for(unsigned n=0;n<count;++n) symbols.push_back({".ef",1,1,marker_class});
        const auto object=d::parse_coff(coff({{".text",text,0x60500020,{}}},symbols));
        require(std::ranges::count_if(object.symbols(),[](const auto& symbol){return symbol.marker();})==count,
                "The suffix must contain actual COFF markers");
        const auto before=d::symbol_extent_work();
        unsigned read=0;
        for(std::size_t index=0;index<object.symbols().size();++index) {
            if(!object.symbols()[index].function())continue;
            const auto input=d::read_rebuilt_symbol(object,index);++read;
            require(input.size==2 && input.extent_source==d::ExtentSource::Inferred,"Multiple entries must retain their inferred extent");
        }
        const auto work=d::symbol_extent_work()-before;
        std::cout<<"alias/marker records visited (class "<<unsigned(marker_class)<<"): "<<work<<'\n';
        require(read==count,"Missing aliases");
        require(work<=8*std::uint64_t{count},"Aliases repeatedly scanned the marker suffix: "+std::to_string(work));
    }
}
enum class PlainCase { UniqueComdat, FillerTail, MovTail, LeaTail, MarkedGap, OrdinarySection, MultipleFunctions, UnexplainedTail, NamedGap, IncomingGap };
d::Object plain_fixture(PlainCase kind,std::optional<std::uint64_t> declared={})
{
    std::vector<std::byte> bytes{std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}};
    if(kind==PlainCase::MultipleFunctions) { const auto second=bytes;bytes.insert(bytes.end(),second.begin(),second.end()); }
    if(kind==PlainCase::UnexplainedTail)bytes.push_back(std::byte{1});
    if(kind==PlainCase::LeaTail) { bytes.push_back(std::byte{0x8d});bytes.push_back(std::byte{0x49});bytes.push_back(std::byte{0}); }
    if(kind==PlainCase::FillerTail || kind==PlainCase::MarkedGap || kind==PlainCase::NamedGap || kind==PlainCase::IncomingGap) { bytes.push_back(std::byte{0x90});bytes.push_back(std::byte{0x90}); }
    if(kind==PlainCase::MovTail) { bytes.push_back(std::byte{0x8b});bytes.push_back(std::byte{0xc0}); }
    std::vector<Section> sections{{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{bytes}}};
    std::vector<Symbol> symbols{{"plain","_plain",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},declared}};
    std::vector<Relocation> fields;
    if(kind==PlainCase::MultipleFunctions)symbols.push_back({"second","_second",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",6},{}});
    if(kind==PlainCase::NamedGap)symbols.push_back({"gap","named_gap",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",6},{}});
    if(kind==PlainCase::MarkedGap)symbols.push_back({"ef",".ef",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",6},{}});
    if(kind==PlainCase::IncomingGap) {
        sections.push_back({"caller",".text",Rva{0x2000},1,SectionKind::Code,InitializedData{{std::byte{0xe9},std::byte{0},std::byte{0},std::byte{0},std::byte{0}}}});
        symbols.push_back({"caller","_caller",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"caller",0},5});
        fields.push_back({"incoming","caller",1,RelocationKind::Rel32,"plain",6});
    }
    auto artifact=emit_coff(ExportPlan(sections,symbols,fields));
    if(kind!=PlainCase::OrdinarySection) {
        std::uint32_t table=0;for(unsigned n=0;n<4;++n)table|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
        artifact.bytes[20+36+1]|=std::byte{0x10}; // IMAGE_SCN_LNK_COMDAT.
        artifact.bytes[table+18+14]=std::byte{1}; // Section auxiliary: no duplicates.
        if(kind==PlainCase::MarkedGap)for(const auto& symbol:artifact.symbols)if(symbol.id=="ef")
            artifact.bytes[table+symbol.index*18+16]=std::byte{101}; // COFF C_FCN, as emitted under /Zd.
    }
    return d::parse_coff(artifact.bytes);
}
void plain_tests()
{
    const auto object=plain_fixture(PlainCase::UniqueComdat);const auto index=*d::find_definition(object,"_plain");
    require(d::read_symbol(object,index).extent_source==d::ExtentSource::Inferred,"Raw COFF read invented a function size");
    const auto input=d::read_rebuilt_symbol(object,index);const auto result=d::compare(input,input);
    require(input.size==6 && input.extent_source==d::ExtentSource::CoffControlFlow && input.diagnostics.empty()
        && input.storage_ranges.empty() && result.complete && result.extent_confirmed && result.strict_percent==100,
        "A fully accounted unique COMDAT function remained unconfirmed");
    const auto padded_object=plain_fixture(PlainCase::FillerTail);const auto padded_index=*d::find_definition(padded_object,"_plain");
    const auto padded=d::read_rebuilt_symbol(padded_object,padded_index);auto mapped=d::read_symbol(padded_object,padded_index);
    mapped.extent_source=d::ExtentSource::Mapping;const auto padded_result=d::compare(mapped,padded);
    require(padded.size==8 && padded.storage_ranges.empty() && padded_result.complete && padded_result.extent_confirmed
        && padded_result.strict_percent==100 && padded.bytes==mapped.bytes,
        "Code-only COMDAT filler was hidden or manufactured a storage mismatch");
    require(padded.unreachable_filler==std::vector<d::FillerRange>{{6,2}} && mapped.unreachable_filler.empty(),
        "Independent filler evidence was lost or assigned by the raw reader");
    const auto mov_object=plain_fixture(PlainCase::MovTail);
    const auto mov=d::read_rebuilt_symbol(mov_object,*d::find_definition(mov_object,"_plain"));
    require(mov.unreachable_filler==std::vector<d::FillerRange>{{6,2}},"32-bit register-self MOV filler was not recorded");
    const auto lea_object=plain_fixture(PlainCase::LeaTail);
    const auto lea=d::read_rebuilt_symbol(lea_object,*d::find_definition(lea_object,"_plain"));
    require(lea.unreachable_filler==std::vector<d::FillerRange>{{6,3}},"lea ecx,[ecx+0] filler was not recorded");
    // A line-record symbol that lands on the fill names nothing; a label there would.
    const auto marked_object=plain_fixture(PlainCase::MarkedGap);
    const auto marked=d::read_rebuilt_symbol(marked_object,*d::find_definition(marked_object,"_plain"));
    require(marked.unreachable_filler==std::vector<d::FillerRange>{{6,2}} && marked.extent_source==d::ExtentSource::CoffControlFlow,
        "A line-record symbol took ownership of filler");
    auto changed=padded;changed.bytes[6]=std::byte{0xcc};
    require(d::compare(mapped,changed).strict_percent<100,"Code-only filler annotation hid changed bytes");
    const auto declared_object=plain_fixture(PlainCase::FillerTail,6);
    const auto declared_index=*d::find_definition(declared_object,"_plain");
    const auto declared=d::read_rebuilt_symbol(declared_object,declared_index);
    require(declared.size==6 && declared.extent_source==d::ExtentSource::FunctionAuxiliary
        && declared.unreachable_filler.empty() && declared.diagnostics.empty()
        && d::compare(d::read_symbol(declared_object,declared_index),declared).strict_percent==100,
        "Function auxiliary extent was replaced by allocation filler");
    const auto conflict_object=plain_fixture(PlainCase::UniqueComdat,5);
    const auto conflict=d::read_rebuilt_symbol(conflict_object,*d::find_definition(conflict_object,"_plain"));
    require(conflict.size==5 && !conflict.diagnostics.empty() && !d::compare(conflict,conflict).complete,
        "Control flow outside the declared function extent was silently adopted");
    for(const auto kind:{PlainCase::OrdinarySection,PlainCase::MultipleFunctions,PlainCase::UnexplainedTail,PlainCase::NamedGap,PlainCase::IncomingGap}) {
        const auto ambiguous=plain_fixture(kind);const auto candidate=d::read_rebuilt_symbol(ambiguous,*d::find_definition(ambiguous,"_plain"));
        require(candidate.extent_source==d::ExtentSource::Inferred && candidate.storage_ranges.empty() && candidate.unreachable_filler.empty(),
            "An ambiguous allocation, unexplained tail or owned/referenced gap established a code extent");
    }
}
// `first` is a static function of 6 bytes, then two bytes of filler, then the static function `second` and two
// more. The auxiliary record gives `first` the size `declared`.
d::Object static_fixture(std::uint32_t declared,unsigned char immediate=1)
{
    const unsigned char code[]={0xb8,immediate,0,0,0,0xc3,0x90,0x90,0xb8,2,0,0,0,0xc3,0x90,0x90};
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    auto artifact=emit_coff(ExportPlan({{"code",".text",Rva{0x1000},16,SectionKind::Code,InitializedData{bytes}}},
        {{"first","_first",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
         {"second","_second",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",8},6}},{}));
    std::uint32_t table=0;for(unsigned n=0;n<4;++n)table|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
    for(const auto& symbol:artifact.symbols)if(symbol.id=="first" || symbol.id=="second") {
        const auto at=table+symbol.index*18;
        artifact.bytes[at+16]=std::byte{3}; // IMAGE_SYM_CLASS_STATIC, as VC6 writes a static function.
        if(symbol.id=="first")for(unsigned n=0;n<4;++n)artifact.bytes[at+18+4+n]=std::byte((declared>>(8*n))&255);
    }
    return d::parse_coff(artifact.bytes);
}
void static_function_sizes_come_from_the_auxiliary_record()
{
    const auto read=[](const d::Object& object,std::string_view name){return d::read_rebuilt_symbol(object,*d::find_definition(object,name));};
    const auto object=static_fixture(6);
    for(const auto* name:{"_first","_second"}) { // One is followed by a function, the other by the end of the section.
        const auto input=read(object,name);
        require(input.size==6 && input.extent_source==d::ExtentSource::FunctionAuxiliary && input.diagnostics.empty() && input.end_alignment==0,
            "A static function's auxiliary size was not used, or the filler after it was compared");
    }
    // The size is confirmed whether or not the bytes agree.
    auto original=read(object,"_first");original.extent_source=d::ExtentSource::Mapping;
    const auto differs=d::compare(original,read(static_fixture(6,7),"_first"));
    require(differs.complete && differs.extent_confirmed && differs.strict_percent<100,"A differing static function has no confirmed size");
}
void a_static_function_size_that_cannot_be_right_is_not_used()
{
    const auto refused=[](std::uint32_t declared,std::string_view reason) {
        const auto object=static_fixture(declared);const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_first"));
        require(input.size==8 && input.extent_source==d::ExtentSource::Inferred && input.diagnostics.empty(),
            "A wrong static function size was used, or made the comparison incomplete");
        require(std::ranges::any_of(input.annotations,[&](const auto& note){return note.find(reason)!=note.npos;}),"A refused static function size gives no reason");
        const auto other=d::read_rebuilt_symbol(object,*d::find_definition(object,"_second"));
        require(other.size==6 && other.extent_source==d::ExtentSource::FunctionAuxiliary && other.annotations.empty(),
            "One wrong size changed another function");
    };
    refused(9,"runs past the start of the next function");
    refused(17,"runs past the end of its section");
    refused(0xffffffff,"runs past the end of its section");
    // Exactly up to the next function is a size the object can state.
    const auto object=static_fixture(8);const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_first"));
    require(input.size==8 && input.extent_source==d::ExtentSource::FunctionAuxiliary,"A size that ends at the next function was refused");
    // Zero says nothing, so there is nothing to refuse.
    const auto unsized=static_fixture(0);const auto unstated=d::read_rebuilt_symbol(unsized,*d::find_definition(unsized,"_first"));
    require(unstated.size==8 && unstated.extent_source==d::ExtentSource::Inferred && unstated.annotations.empty(),"An absent size was reported as a wrong one");
}
// The switch of fixture() as a static function whose auxiliary size covers the code and its jump table, as VC6
// writes it, then filler and another function.
void a_static_function_size_covers_its_inline_table()
{
    const unsigned char code[]={0x8b,0x44,0x24,0x04,0x83,0xf8,0x01,0x77,0x13,0xff,0x24,0x85,0,0,0,0,
        0xb8,0x0a,0,0,0,0xc3,0xb8,0x14,0,0,0,0xc3,0xb8,0x1e,0,0,0,0xc3,0x90,0x90,0,0,0,0,0,0,0,0,0x90,0x90,0x90,0x90,0xc3};
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    const auto build=[&](bool local) {
        auto artifact=emit_coff(ExportPlan({{"code",".text",Rva{0x1000},16,SectionKind::Code,InitializedData{bytes}}},
            {{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},44},
             {"next","_next",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",48},1}},
            {{"dispatch","code",12,RelocationKind::Dir32,"function",36},
             {"entry0","code",36,RelocationKind::Dir32,"function",16},{"entry1","code",40,RelocationKind::Dir32,"function",22}}));
        std::uint32_t table=0;for(unsigned n=0;n<4;++n)table|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
        for(const auto& symbol:artifact.symbols)if(local && symbol.id=="function")artifact.bytes[table+symbol.index*18+16]=std::byte{3};
        return d::parse_coff(artifact.bytes);
    };
    const auto external=build(false),object=build(true);
    const auto expected=d::read_rebuilt_symbol(external,*d::find_definition(external,"_switch"));
    const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_switch"));
    require(object.symbols()[*d::find_definition(object,"_switch")].size==44 && input.diagnostics.empty(),"A static function's size left out its jump table");
    require(d::stated_extent(input.extent_source) && input.size==expected.size && input.extent_source==expected.extent_source
        && input.storage_ranges.size()==expected.storage_ranges.size() && input.bytes==expected.bytes,"A static function with a jump table reads otherwise than an external one");
    require(std::ranges::any_of(input.storage_ranges,[](const auto& range){return range.offset==36 && range.size==8 && range.kind==d::StorageRangeKind::Data;}),
        "The jump table of a static function is not data");
}
void label_tests()
{
    for(const bool section_anchors:{false,true}) {
        const auto object=label_fixture(false,section_anchors);
        const auto index=*d::find_definition(object,"_switch");
        const auto raw=d::read_symbol(object,index);
        const auto rebuilt=d::read_rebuilt_symbol(object,index);
        require(rebuilt.storage_ranges.size()==2 && rebuilt.references.size()==3 && rebuilt.diagnostics.empty(),
            "Local COFF labels prevented independent storage analysis");
        require(rebuilt.references[0].target_name=="_switch" && rebuilt.references[0].addend==9
            && rebuilt.references[1].target_name=="_switch" && rebuilt.references[1].addend==7
            && rebuilt.references[2].target_name=="_switch" && rebuilt.references[2].addend==7,
            "Local COFF labels did not retain their function-relative expressions");
        require(raw.references.front().target_name==(section_anchors?".text":"$Ltable")
            && raw.references.front().addend==(section_anchors?9:0),"Raw COFF reference facts changed");
        auto expected=raw;expected.size=17;expected.bytes.assign(object.bytes(object.sections().front()).begin(),object.bytes(object.sections().front()).end());
        expected.extent_source=d::ExtentSource::Mapping;
        expected.storage_ranges={{8,1,d::StorageRangeKind::Padding},{9,8,d::StorageRangeKind::Data}};
        expected.references={{3,6,4,"_switch",9,d::Storage::Code},
            {9,6,4,"_switch",7,d::Storage::Code},{13,6,4,"_switch",7,d::Storage::Code}};
        const auto result=d::compare(expected,rebuilt);
        require(result.complete && result.extent_confirmed && result.strict_percent==100,
            "Function-relative references disagreed across local label representations");
        auto shifted=rebuilt;++shifted.references[1].addend;
        require(d::compare(expected,shifted).strict_percent<100,"Normalized label arithmetic difference was hidden");
    }
    const auto named=label_fixture(true);const auto input=d::read_rebuilt_symbol(named,*d::find_definition(named,"_switch"));
    require(input.references.front().target_name=="$Ltable" && input.references[1].target_name=="$Lcase",
        "Named static data was normalized by address or label-looking spelling");
    const auto literals=label_fixture(false,false,true);
    const auto unverified=d::read_rebuilt_symbol(literals,*d::find_definition(literals,"_switch"));
    require(unverified.references.front().target_name=="??_C@unverified"
        && unverified.references[1].target_name=="__real@unverified",
        "Value-named literal identity was normalized without value evidence");
}
// jmp [eax*4+table]; three bytes nothing jumps to; the only case; one filler byte; the table.
d::Object dead_code_fixture(std::array<unsigned char,3> dead,bool named=false,bool referenced=false,bool relocated=false)
{
    std::vector<unsigned char> code{0xff,0x24,0x85,0,0,0,0,dead[0],dead[1],dead[2],0xc3,0x90,0,0,0,0,0,0,0,0};
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    std::vector<Section> sections{{"code",".text",Rva{0x1000},4,SectionKind::Code,InitializedData{bytes}}};
    std::vector<Symbol> symbols{{"function","_switch",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},11}};
    if(named)symbols.push_back({"label","named_gap",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",7},{}});
    std::vector<Relocation> fields{{"dispatch","code",3,RelocationKind::Dir32,"function",12},
        {"entry0","code",12,RelocationKind::Dir32,"function",10},{"entry1","code",16,RelocationKind::Dir32,"function",10}};
    if(relocated)fields.push_back({"inside","code",7,RelocationKind::Dir32,"function",10});
    if(referenced) {
        sections.push_back({"data",".data",Rva{0x2000},4,SectionKind::Data,InitializedData{std::vector<std::byte>(4)}});
        symbols.push_back({"pointer","pointer",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}});
        fields.push_back({"incoming","data",0,RelocationKind::Dir32,"function",7});
    }
    return d::parse_coff(emit_coff(ExportPlan(sections,symbols,fields)).bytes);
}
void dead_code_tests()
{
    const std::array<unsigned char,3> dead{0x33,0xc0,0xc3};
    const auto object=dead_code_fixture(dead);
    const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_switch"));
    require(input.size==20 && input.extent_source==d::ExtentSource::CoffControlFlow && input.diagnostics.empty(),
        "Code nothing jumps to stopped the layout being established");
    require(input.storage_ranges.size()==2 && input.storage_ranges[0].offset==11 && input.storage_ranges[0].size==1
        && input.storage_ranges[0].kind==d::StorageRangeKind::Padding
        && input.storage_ranges[1].offset==12 && input.storage_ranges[1].size==8
        && input.storage_ranges[1].kind==d::StorageRangeKind::Data,"Code nothing jumps to was read as storage");
    const auto result=d::compare(input,input);
    require(result.complete && result.extent_confirmed && result.strict_percent==100,"Code nothing jumps to cannot compare to itself");
    // A run that ends early leaves the rest to be judged again, here as filler.
    const auto short_run=dead_code_fixture({0xc3,0x90,0x90});
    const auto short_input=d::read_rebuilt_symbol(short_run,*d::find_definition(short_run,"_switch"));
    require(short_input.diagnostics.empty() && short_input.storage_ranges.size()==3 && short_input.storage_ranges[0].offset==8
        && short_input.storage_ranges[0].size==2 && short_input.storage_ranges[0].kind==d::StorageRangeKind::Padding,
        "What a short run left behind was not filler");
    // Bytes that aren't code, or that something names or points at, stay unexplained.
    for(const auto& invalid:{dead_code_fixture({0xff,0xff,0xff}),dead_code_fixture(dead,true),dead_code_fixture(dead,false,true),dead_code_fixture(dead,false,false,true)}) {
        const auto refused=d::read_rebuilt_symbol(invalid,*d::find_definition(invalid,"_switch"));
        require(refused.storage_ranges.empty() && !refused.diagnostics.empty(),"An unexplained gap was read as code nothing jumps to");
    }
}
void adjacent_table_tests()
{
    for(const bool swapped:{false,true}) {
        const auto object=adjacent_tables_fixture(swapped?28:20,swapped?20:28);
        const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_switch"));
        require(input.size==36 && input.extent_source==d::ExtentSource::CoffControlFlow && input.diagnostics.empty(),
            "Adjacent pointer tables did not establish a layout");
        require(input.storage_ranges.size()==3 && input.storage_ranges[0].offset==18 && input.storage_ranges[0].size==2
            && input.storage_ranges[0].kind==d::StorageRangeKind::Padding
            && input.storage_ranges[1].offset==20 && input.storage_ranges[1].size==8
            && input.storage_ranges[1].kind==d::StorageRangeKind::Data
            && input.storage_ranges[2].offset==28 && input.storage_ranges[2].size==8
            && input.storage_ranges[2].kind==d::StorageRangeKind::Data,"Adjacent pointer tables are not separate ranges");
        const auto result=d::compare(input,input);
        require(result.complete && result.extent_confirmed && result.strict_percent==100,"Adjacent pointer tables cannot compare to themselves");
    }
    // A dispatch into the middle of an entry names no table at all.
    const auto split=adjacent_tables_fixture(20,22);
    const auto refused=d::read_rebuilt_symbol(split,*d::find_definition(split,"_switch"));
    require(refused.storage_ranges.empty() && !refused.diagnostics.empty(),"A misaligned table start was accepted");
}
// Assembled code: _A at 0 (4 bytes, then 12 bytes nothing names), _B at 0x10, and _C at 0x20, which calls _A, calls into
// _B+3, jumps and branches inside itself, calls into the gap after _A, and calls _A through a real REL32 relocation.
d::Object assembled_fixture(bool tie=false)
{
    const unsigned char code[]={0xc3,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,
        0x90,0x90,0x90,0xc3,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,
        0xe8,0xdb,0xff,0xff,0xff,  // 0x20 call _A
        0xe8,0xe9,0xff,0xff,0xff,  // 0x25 call _B+3
        0xe9,0x06,0,0,0,           // 0x2a jmp 0x35, inside _C
        0x0f,0x84,0,0,0,0,         // 0x2f jz 0x35, inside _C
        0xe8,0xce,0xff,0xff,0xff,  // 0x35 call 0x8, which no symbol covers
        0xe8,0,0,0,0,              // 0x3a call _A, relocated
        0xc3};                     // 0x3f
    std::vector<std::byte> bytes;for(auto b:code)bytes.push_back(std::byte{b});
    Section text{"code",".text",Rva{0x1000},16,SectionKind::Code,InitializedData{bytes}};
    std::vector<Symbol> symbols{{"a","_A",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},4},
        {"b","_B",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0x10},16},
        {"c","_C",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0x20},32}};
    if(tie) {
        // A static label at _A gives way to the external; two externals at _B name nothing.
        symbols.push_back({"a_label","a_label",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"code",0},{}});
        symbols.push_back({"b2","_B2",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0x10},16});
    }
    return d::parse_coff(emit_coff(ExportPlan({text},symbols,{{"call","code",0x3b,RelocationKind::Rel32,"a",0}})).bytes);
}
void calls_without_relocations_read_as_the_symbols_they_land_on()
{
    const auto object=assembled_fixture();const auto index=*d::find_definition(object,"_C");
    const auto raw=d::read_symbol(object,index);
    require(raw.references.size()==1 && !raw.references[0].assembled_branch,"The raw COFF read added references");
    const auto input=d::read_rebuilt_symbol(object,index);
    const auto at=[&](std::uint32_t offset)->const d::Reference* {
        const auto found=std::ranges::find(input.references,offset,&d::Reference::offset);
        return found==input.references.end()?nullptr:&*found;
    };
    require(input.references.size()==3,"Wrong number of references for calls without relocations");
    const auto* a=at(1);const auto* b=at(6);const auto* relocated=at(0x1b);
    require(a && a->assembled_branch && a->target_name=="_A" && a->addend==0 && a->type==20 && a->width==4
        && a->state==d::ReferenceState::Accepted && a->target_storage==d::Storage::Code && !a->local_target_offset
        && a->coff_target_location==d::Location::Defined && !a->coff_target_own_static,"A call to _A was not read as _A");
    require(b && b->assembled_branch && b->target_name=="_B" && b->addend==3,"A call into _B was not read as _B+3");
    require(relocated && !relocated->assembled_branch && relocated->target_name=="_A","A relocated call changed");
    require(std::ranges::any_of(input.annotations,[](const std::string& text){
        return text=="2 calls and jumps in your object have no relocation; they are read as the symbols they land on in the same section";}),
        "Calls without relocations were not noted");
    // The original names its calls through the mapping; its fields hold image displacements. It sits at the same
    // address here only so that the call to no symbol reads the same number on both sides.
    d::SymbolInput original=input;original.extent_source=d::ExtentSource::Mapping;
    original.annotations.clear();original.references.clear();
    for(const auto& [offset,name,addend]:std::vector<std::tuple<std::uint32_t,const char*,std::int64_t>>{{1,"_A",0},{6,"_B",3},{0x1b,"_A",0}}) {
        d::Reference reference;reference.offset=offset;reference.type=20;reference.target_name=name;reference.addend=addend;
        reference.target_storage=d::Storage::Code;original.references.push_back(reference);
        for(unsigned n=0;n<4;++n)original.bytes[offset+n]=std::byte{0x5a};
    }
    const auto result=d::compare(original,input);
    require(result.complete && result.strict_percent==100 && result.code_only_percent==100,
        "Calls without relocations did not compare like relocated calls");
    require(result.rows.size()>=6 && d::line_tokens_text(*result.rows[0].target)==d::line_tokens_text(*result.rows[0].base)
        && d::line_tokens_text(*result.rows[0].base)=="call _A" && d::line_tokens_text(*result.rows[1].base)=="call _B+0x3",
        "A call without a relocation does not show the symbol it lands on");
    require(result.rows[2].target->branch_row && result.rows[2].base->branch_row && result.rows[3].base->branch_row
        && d::line_tokens_text(*result.rows[4].base)=="call _A+0x8","Jumps inside the function changed, or a call to no symbol does not show its place");
    // Declared storage over a call leaves it alone.
    auto stored=d::read_symbol(object,index);stored.storage_ranges={{0,5,d::StorageRangeKind::Data}};
    d::name_section_branches(object,index,stored,nullptr);
    require(stored.references.size()==2 && std::ranges::none_of(stored.references,[](const auto& r){return r.offset==1;}),
        "A call inside declared storage was read as a symbol");
    // A tie of external names at the destination names nothing; a static label gives way to an external.
    const auto tied=assembled_fixture(true);
    const auto tie=d::read_rebuilt_symbol(tied,*d::find_definition(tied,"_C"));
    require(tie.references.size()==2 && std::ranges::any_of(tie.references,[](const auto& r){
        return r.assembled_branch && r.offset==1 && r.target_name=="_A";}),"A tie of names was resolved, or an external lost to a label");
    // Only the relocated call proposes a name.
    require(result.name_operands.size()==1 && result.name_operands[0].base_offset==0x1b,
        "A call without a relocation proposed a name");
}
// Assembled code with no stated sizes: _Helper at 0 ends in a ret before the data label table at 0x10, _Other at 0x20,
// _Caller at 0x30, the static function _Static at 0x60 and _Fwd at 0x70. The section ends at 0x80.
d::Object unsized_assembled_fixture()
{
    using namespace testing::codeview;
    Bytes text;
    for(unsigned n=0;n<15;++n)text.u(0x90,1);
    text.u(0xc3,1);
    for(unsigned n=0;n<16;++n)text.u(0x11,1);                      // 0x10 table
    text.u(0x90,1);text.u(0x90,1);text.u(0x90,1);text.u(0xc3,1);   // 0x20 _Other
    for(unsigned n=0;n<12;++n)text.u(0xcc,1);
    for(const unsigned b:{0xe8u,0xdfu,0xffu,0xffu,0xffu,           // 0x30 call 0x14, inside table after _Helper
        0xe8u,0xe8u,0xffu,0xffu,0xffu,                            // 0x35 call _Other+2
        0xe9u,0xe1u,0xffu,0xffu,0xffu,                            // 0x3a jmp _Other
        0x0fu,0x85u,0x2bu,0u,0u,0u,                                // 0x3f jnz _Fwd, forward
        0x66u,0xe8u,0xd7u,0xffu,                                   // 0x45 call with a 16-bit displacement
        0xe8u,0x32u,0u,0u,0u,                                      // 0x49 call 0x80, the section end
        0xe8u,0xcdu,0xffu,0xffu,0xffu,                            // 0x4e call _Other, with a SECREL relocation
        0xe8u,0x08u,0u,0u,0u,                                      // 0x53 call _Static
        0xc3u})text.u(b,1);
    for(unsigned n=0;n<7;++n)text.u(0xcc,1);
    text.u(0x90,1);text.u(0xc3,1);                                 // 0x60 _Static
    for(unsigned n=0;n<14;++n)text.u(0xcc,1);
    text.u(0xc3,1);                                                // 0x70 _Fwd
    for(unsigned n=0;n<15;++n)text.u(0xcc,1);
    require(text.size()==0x80,"The unsized assembled fixture has the wrong size");
    return d::parse_coff(coff({{".text",text,0x60500020,{{0x4f,2,0x0b}}}},
        {{"_Helper",0,1,2,0x20},{"table",0x10,1,3},{"_Other",0x20,1,2,0x20},{"_Caller",0x30,1,2,0x20},
         {"_Static",0x60,1,3,0x20},{"_Fwd",0x70,1,2,0x20}}));
}
void calls_without_relocations_never_cross_a_symbol_or_a_relocation()
{
    const auto object=unsized_assembled_fixture();const auto index=*d::find_definition(object,"_Caller");
    const auto raw=d::read_symbol(object,index);
    require(raw.size==0x30 && raw.references.empty() && std::ranges::any_of(raw.diagnostics,[](const std::string& text){
        return text.find("Unsupported relocation type 0xb")!=std::string::npos;}),"The SECREL field was not left out of the raw read");
    const auto input=d::read_rebuilt_symbol(object,index);
    const auto at=[&](std::uint32_t offset)->const d::Reference* {
        const auto found=std::ranges::find(input.references,offset,&d::Reference::offset);
        return found==input.references.end()?nullptr:&*found;
    };
    std::string read;
    for(const auto& r:input.references)read+=" +"+std::to_string(r.offset)+" "+r.target_name+"+"+std::to_string(r.addend);
    require(input.references.size()==4 && std::ranges::all_of(input.references,&d::Reference::assembled_branch),
        "Wrong references for calls without relocations:"+read);
    require(!at(1),"A call past a data label was read as the function before it");
    const auto* inside=at(6);const auto* jump=at(0xb);const auto* forward=at(0x11);const auto* own=at(0x24);
    require(inside && inside->target_name=="_Other" && inside->addend==2,"A call into a function with no size was not read as it");
    require(jump && jump->target_name=="_Other" && jump->addend==0,"An outward E9 jump was not read as the symbol");
    require(forward && forward->target_name=="_Fwd" && forward->addend==0,"A forward 0F85 jump was not read as the symbol");
    require(own && own->target_name=="_Static" && own->coff_target_own_static,"A call to a static function was not read as it");
    require(!at(0x17) && !at(0x16),"A 16-bit displacement was read as a symbol");
    require(!at(0x1a),"A call to the section end was read as a symbol");
    require(!at(0x1f),"A call with an unsupported relocation was read as a symbol");
    require(std::ranges::count(input.annotations,d::assembled_branch_note(4))==1,"The calls read as symbols were not noted");
}
void data_in_a_code_section_has_no_calls()
{
    using namespace testing::codeview;
    // The bytes of each symbol read as a call to _F. Names a compiler gives to data are data. A label without a
    // function type reads as code, also one that starts with `$` or `_$` and has no compiler's number.
    Bytes text;
    for(const unsigned b:{0xe8u,0x0bu,0u,0u,0u,0u,0u,0u,0xe8u,0x03u,0u,0u,0u,0u,0u,0u,0xc3u})text.u(b,1);
    for(const auto& [name,storage,data]:std::vector<std::tuple<const char*,std::uint8_t,bool>>{{"$SG100",3,true},
            {"$T12",3,true},{"_$S3",3,true},{"$S7",3,true},{"_x$S56",3,true},{"??_C@_03KDKJ@abc?$AA@",2,true},{"_label",2,false},
            {"$Worker",3,false},{"_$Dispatch",2,false},{"_$E1",3,false}}) {
        const auto object=d::parse_coff(coff({{".text",text,0x60500020,{}}},{{name,0,1,storage},{"_F",0x10,1,2,0x20}}));
        const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,name));
        const bool read=std::ranges::any_of(input.references,&d::Reference::assembled_branch);
        require(read!=data,std::string(name)+(read?" was read as code":" was not read as code"));
    }
}
// In one code section: __real@3f800000 at 0 (four bytes by its name), ??_C@_03KDKJ@abc?$AA@ at 8 with no stated size,
// and _Caller at 0x10, which calls __real@3f800000+2, the byte past the value, and the string's third byte.
void calls_into_data_stay_inside_its_known_size()
{
    using namespace testing::codeview;
    Bytes text;
    text.u(0x3f800000,4);
    for(unsigned n=0;n<4;++n)text.u(0xcc,1);
    text.text("abc");text.u(0,1);
    for(unsigned n=0;n<4;++n)text.u(0xcc,1);
    for(const unsigned b:{0xe8u,0xedu,0xffu,0xffu,0xffu,0xe8u,0xecu,0xffu,0xffu,0xffu,0xe8u,0xebu,0xffu,0xffu,0xffu,0xc3u})text.u(b,1);
    const auto object=d::parse_coff(coff({{".text",text,0x60500020,{}}},
        {{"__real@3f800000",0,1,2},{"??_C@_03KDKJ@abc?$AA@",8,1,2},{"_Caller",0x10,1,2,0x20}}));
    const auto input=d::read_rebuilt_symbol(object,*d::find_definition(object,"_Caller"));
    std::string read;
    for(const auto& r:input.references)read+=" +"+std::to_string(r.offset)+" "+r.target_name+"+"+std::to_string(r.addend);
    require(input.references.size()==1 && input.references[0].offset==1 && input.references[0].target_name=="__real@3f800000"
        && input.references[0].addend==2,"Calls into data were not read only inside its known size:"+read);
}
// Many small functions share one section and its relocations. Finding the calls with no relocation in each looks only at
// the relocations near it. That pass is all this checks: read_symbol() still goes through every relocation of the section
// for each symbol and the counter leaves that out, so the whole read is not in proportion.
void calls_in_many_small_functions_are_looked_for_in_proportion()
{
    using namespace testing::codeview;
    constexpr unsigned count=5000;
    Bytes text;std::vector<std::array<std::uint32_t,3>> fields;std::vector<RawSymbol> symbols;
    for(unsigned n=0;n<count;++n) {
        symbols.push_back({"_F"+std::to_string(n),static_cast<std::uint32_t>(text.size()),1,2,0x20});
        fields.push_back({static_cast<std::uint32_t>(text.size()+1),0,20});
        text.u(0xe8,1);text.u(0,4);text.u(0xc3,1);
    }
    const auto before=d::symbol_extent_work();
    const auto object=d::parse_coff(coff({{".text",text,0x60500020,fields}},symbols));
    for(unsigned n=0;n<count;++n) {
        const auto input=d::read_rebuilt_symbol(object,n);
        require(input.references.size()==1 && !input.references[0].assembled_branch,"A relocated call in a small function changed");
    }
    const auto work=d::symbol_extent_work()-before;
    require(work<=64*std::uint64_t{count},"Looking for calls in "+std::to_string(count)+" functions looked at "+std::to_string(work)+" records");
}
// _Big reads one value-named literal from many fields, then calls _Helper with no relocation. The read charges the
// literal once, and the call adds only its own reference to that charge, so the call fits where the read fits.
void a_call_without_a_relocation_shares_the_limit_of_the_read()
{
    using namespace testing::codeview;
    constexpr std::size_t limit=64*1024*1024;
    const std::size_t per=sizeof(d::Reference)*2+std::string_view("__real@3f800000").size()+128;
    const auto count=static_cast<std::uint32_t>(limit/(per+224));
    require(count<65535,"The limit fixture needs more relocations than one section has");
    Bytes text;std::vector<std::array<std::uint32_t,3>> fields;
    for(std::uint32_t n=0;n<count;++n){fields.push_back({static_cast<std::uint32_t>(text.size()+1),2,6});text.u(0xa1,1);text.u(0,4);}
    text.u(0xe8,1);text.u(1,4);text.u(0xc3,1);
    const auto helper=static_cast<std::uint32_t>(text.size());
    text.u(0xc3,1);
    const auto object=d::parse_coff(coff({{".text",text,0x60500020,fields}},
        {{"_Big",0,1,2,0x20},{"_Helper",helper,1,2,0x20},{"__real@3f800000",0,0,2}}));
    const auto input=d::read_rebuilt_symbol(object,0);
    require(input.charged_bytes<limit && input.references.size()==count+1
        && std::ranges::count_if(input.references,&d::Reference::assembled_branch)==1,
        "A call without a relocation did not share the read's memory charge");
}
void many_relocated_calls_are_checked_in_proportion()
{
    using namespace testing::codeview;
    constexpr unsigned count=5000;
    // _Big makes count relocated calls, then count calls into _F past count static labels, which stay numbers.
    Bytes text;std::vector<std::array<std::uint32_t,3>> fields;
    for(unsigned n=0;n<count;++n){fields.push_back({static_cast<std::uint32_t>(text.size()+1),1,20});text.u(0xe8,1);text.u(0,4);}
    const auto calls=static_cast<std::uint32_t>(text.size());
    const auto f=calls+5*count+1;
    for(unsigned n=0;n<count;++n){text.u(0xe8,1);text.u(f+count+1-static_cast<std::uint32_t>(text.size()+4),4);}
    text.u(0xc3,1);
    std::vector<RawSymbol> symbols{{"_Big",0,1,2,0x20},{"_F",f,1,2,0x20}};
    for(unsigned n=0;n<=count;++n)text.u(0x90,1);
    for(unsigned n=0;n<count;++n)symbols.push_back({"label"+std::to_string(n),f+1+n,1,3});
    text.u(0xc3,1);
    const auto object=d::parse_coff(coff({{".text",text,0x60500020,fields}},symbols));
    const auto index=*d::find_definition(object,"_Big");
    const auto before=d::symbol_extent_work();
    const auto input=d::read_rebuilt_symbol(object,index);
    const auto work=d::symbol_extent_work()-before;
    require(input.references.size()==count && std::ranges::none_of(input.references,&d::Reference::assembled_branch),
        "Relocated calls changed, or a call past static labels was read as a symbol");
    require(work<=16*std::uint64_t{count},"Checking "+std::to_string(count)+" calls looked at "+std::to_string(work)+" records");
}
void tests()
{
    const auto object=fixture();const auto index=*d::find_definition(object,"_switch");
    const auto raw=d::read_symbol(object,index);const auto rebuilt=d::read_rebuilt_symbol(object,index);
    require(raw.size==34 && raw.storage_ranges.empty(),"Low-level COFF read was changed by analysis");
    require(rebuilt.size==44 && rebuilt.extent_source==d::ExtentSource::CoffControlFlow
        && rebuilt.storage_ranges.size()==2 && rebuilt.references.size()==3 && rebuilt.diagnostics.empty()
        && !rebuilt.annotations.empty(),"Independent COFF table layout was not established");
    require(rebuilt.storage_ranges[0].offset==34 && rebuilt.storage_ranges[0].size==2
        && rebuilt.storage_ranges[0].kind==d::StorageRangeKind::Padding
        && rebuilt.storage_ranges[1].offset==36 && rebuilt.storage_ranges[1].size==8
        && rebuilt.storage_ranges[1].kind==d::StorageRangeKind::Data,"COFF-derived code/data/gap geometry changed");
    require(rebuilt.unreachable_filler==std::vector<d::FillerRange>{{34,2}},"Table-gap filler evidence lost its bounded range");
    const auto addresses=object.incoming_addresses(*object.symbols()[index].section);
    require(addresses.size()==3 && addresses[0].offset==16 && addresses[1].offset==22 && addresses[2].offset==36,
        "Incoming address order or signed relocation expression changed");
    const auto ingress=fixture(false,false,false,false,false,true);
    const auto ingress_fields=ingress.incoming_addresses(*ingress.symbols()[*d::find_definition(ingress,"_switch")].section);
    require(ingress_fields.size()==3 && ingress_fields.back().offset==36 && ingress_fields.back().code_rel32,
        "Coalescing lost incoming code REL32 evidence at a data address");
    const auto result=d::compare(rebuilt,rebuilt);
    require(result.complete && result.extent_confirmed && result.strict_percent==100,"Independent layout cannot compare to itself");
    for(const auto& invalid:{fixture(true),fixture(false,true),fixture(false,false,true),fixture(false,false,false,true),fixture(false,false,false,false,false,true)}) {
        const auto input=d::read_rebuilt_symbol(invalid,*d::find_definition(invalid,"_switch"));
        require(input.storage_ranges.empty() && input.unreachable_filler.empty() && !input.diagnostics.empty(),"Ambiguous COFF code/data or incoming evidence was accepted");
    }
    const auto tail=fixture(false,false,false,false,true);
    const auto tail_input=d::read_rebuilt_symbol(tail,*d::find_definition(tail,"_switch"));
    require(tail_input.storage_ranges.empty() && !tail_input.diagnostics.empty(),"Unexplained COFF tail was excluded from evidence");
    // Two adjacent DIR32 fields can be one MOV instruction, not a pointer table.
    Section text{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{{
        std::byte{0xc7},std::byte{0x05},std::byte{0},std::byte{0},std::byte{0},std::byte{0},
        std::byte{0},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}}}};
    const auto ordinary=d::parse_coff(emit_coff(ExportPlan({text},{{"fn","fn",SymbolBinding::External,SymbolKind::Function,
        DefinedSymbol{"code",0},11}},{{"address","code",2,RelocationKind::Dir32,"fn",0},
        {"value","code",6,RelocationKind::Dir32,"fn",0}})).bytes);
    const auto plain=d::read_rebuilt_symbol(ordinary,*d::find_definition(ordinary,"fn"));
    require(plain.storage_ranges.empty() && plain.diagnostics.empty() && plain.size==11,"Adjacent code operands became inline data");
    std::stop_source stop;NativeTaskControl control;control.stop_token=stop.get_token();
    control.progress=[&](const auto& progress){if(progress.phase=="COFF storage analysis")stop.request_stop();};
    bool cancelled=false;try{(void)d::read_rebuilt_symbol(object,index,&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"COFF storage analysis ignored cancellation");
}
}
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            for(int n=1;n<argc;++n) {
                const auto object=d::load_coff(argv[n]);const auto selected=d::find_definition(object,"_dispatch");
                require(selected.has_value(),"Historical object has no dispatch definition");const auto index=*selected;
                const auto input=d::read_rebuilt_symbol(object,index);std::size_t local=0,external=0;
                for(const auto& reference:input.references) {
                    if(reference.type==6) { require(reference.target_name=="_dispatch","VC6 local label escaped its function carrier");++local; }
                    if(reference.type==20) { require(reference.target_name.starts_with("_arm"),"VC6 external call lost linkage identity");++external; }
                }
                const auto result=d::compare(input,input);
                require(local==7 && external==6 && input.diagnostics.empty() && result.complete && result.extent_confirmed
                    && result.strict_percent==100,"Historical VC6 switch evidence is incomplete");
                std::cout<<argv[n]<<": "<<input.size<<" bytes, "<<local<<" local fields, "<<external<<" external calls\n";
            }
            argc = 1; // then every case, as before
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
        {"calls_without_relocations_read_as_the_symbols_they_land_on", calls_without_relocations_read_as_the_symbols_they_land_on},
        {"calls_without_relocations_never_cross_a_symbol_or_a_relocation", calls_without_relocations_never_cross_a_symbol_or_a_relocation},
        {"data_in_a_code_section_has_no_calls", data_in_a_code_section_has_no_calls},
        {"many_relocated_calls_are_checked_in_proportion", many_relocated_calls_are_checked_in_proportion},
        {"calls_into_data_stay_inside_its_known_size", calls_into_data_stay_inside_its_known_size},
        {"calls_in_many_small_functions_are_looked_for_in_proportion", calls_in_many_small_functions_are_looked_for_in_proportion},
        {"a_call_without_a_relocation_shares_the_limit_of_the_read", a_call_without_a_relocation_shares_the_limit_of_the_read},
        {"adjacent_table_tests", adjacent_table_tests},
        {"dead_code_tests", dead_code_tests},
        {"selector_tests", selector_tests},
        {"label_tests", label_tests},
        {"plain_tests", plain_tests},
        {"static_function_sizes_come_from_the_auxiliary_record", static_function_sizes_come_from_the_auxiliary_record},
        {"a_static_function_size_that_cannot_be_right_is_not_used", a_static_function_size_that_cannot_be_right_is_not_used},
        {"a_static_function_size_covers_its_inline_table", a_static_function_size_covers_its_inline_table},
        {"large_scope_tests", large_scope_tests},
        {"many_functions_in_one_object_are_read_in_proportion", many_functions_in_one_object_are_read_in_proportion},
        {"unsized_aliases_skip_marker_suffix_in_proportion", unsized_aliases_skip_marker_suffix_in_proportion},
    });
}
