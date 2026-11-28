#include "diffzilla/diff.hpp"
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace {
using namespace diffzilla;namespace d=diffzilla::diff;
using ::diffzilla::test::require;
d::SymbolInput data(std::initializer_list<unsigned> bytes){
    d::SymbolInput value;value.name="fixture";value.storage=d::Storage::Data;value.extent_source=d::ExtentSource::Mapping;
    for(auto b:bytes)value.bytes.push_back(std::byte(b));value.size=value.bytes.size();return value;
}
d::Reference reference(std::uint32_t offset,const char* name){
    d::Reference field;field.offset=offset;field.type=6;field.target_name=name;return field;
}
const d::DataStatistics& stats(const d::Result& r){require(r.data_statistics.has_value(),"Missing data statistics");return *r.data_statistics;}
void invariants(const d::Result& r){
    const auto& s=stats(r);
    require(s.fields==s.equal_fields+s.mapping_only_fields+s.missing_target_fields+s.missing_base_fields+s.different_fields,"Field categories overlap or omit fields");
    require(s.equal_fields<=s.target_fields&&s.equal_fields<=s.base_fields,"Equal fields exceed captured fields");
    require(s.value_bytes+s.relocation_bytes+s.reserved_bytes==r.compared_bytes,"Data byte denominator is not partitioned");
    require(s.equal_value_bytes+s.equal_relocation_bytes+s.equal_reserved_bytes==r.equal_bytes,"Equal data bytes were counted more than once");
    require(!s.fully_matched()||(r.complete&&r.extent_confirmed&&r.placement_matches&&r.strict_percent==100),"Fully matched state excuses an incomplete or different symbol");
}
void tests(){
    auto a=data({0,0,0,0,1,0,0,0}),b=a;auto r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::Exact&&stats(r).equal_value_bytes==8&&stats(r).fields==0,"Exact value counts wrong");
    b.bytes[4]=std::byte{2};r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::ValueDiff&&stats(r).equal_value_bytes==7,"Positional value difference lost");
    b.bytes.push_back(std::byte{0});++b.size;r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::SizeDiff&&stats(r).base_only_bytes==1&&r.compared_bytes==9,"Rebuilt tail was not counted");
    r=d::compare(b,a);invariants(r);require(stats(r).target_only_bytes==1,"Target tail was not counted");
    a.references={reference(0,"P")};b=a;b.bytes[0]=std::byte{0xff};r=d::compare(a,b);invariants(r);
    require(stats(r).equal_fields==1&&stats(r).relocation_bytes==4&&stats(r).value_bytes==4&&stats(r).equal_relocation_bytes==4,"Relocated word counted as raw data");
    b.references[0].target_name="Q";r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::RelocationDiff&&stats(r).different_fields==1&&stats(r).equal_value_bytes==4,"Relocation mismatch counters wrong");
    a.references[0].native_target=b.references[0].native_target="same-reviewed-target";
    a.references[0].target_address=b.references[0].target_address=0x402000;r=d::compare(a,b);invariants(r);
    require(stats(r).mapping_only_fields==1&&stats(r).different_fields==0&&r.code_only_percent==100&&!stats(r).fully_matched(),"Mapping cause became a strict field match");
    a.bytes[0]=std::byte{0};a.bytes[1]=std::byte{0x20};a.bytes[2]=std::byte{0x40};a.references.clear();r=d::compare(a,b);invariants(r);
    require(stats(r).missing_target_fields==1&&stats(r).target_fields==0&&r.established_causes==1,"Missing target relocation not separated");
    require(d::format_data_statistics(stats(r)).find("only in your object 1, only in the original 0")!=std::string::npos,"A field only in your object was summarized on the wrong side");
    r=d::compare(b,a);invariants(r);require(stats(r).missing_base_fields==1,"Missing rebuilt relocation not separated");
    require(d::format_data_statistics(stats(r)).find("only in your object 0, only in the original 1")!=std::string::npos,"A field only in the original was summarized on the wrong side");
    a=data({1,2,3});b=a;b.storage=d::Storage::ReadOnlyData;r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::PlacementOnly&&r.strict_percent==100&&!stats(r).fully_matched(),"Placement-only symbol counted fully matched");
    // A guessed size in your object equal to the recorded one, with every byte equal, is confirmed; two guesses are not.
    b=a;b.extent_source=d::ExtentSource::Inferred;r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::Exact&&r.extent_confirmed&&stats(r).fully_matched(),"A guessed size equal to the recorded one stayed unconfirmed");
    auto guessed=b;r=d::compare(guessed,b);invariants(r);
    require(stats(r).state==d::DataState::BytesMatch&&r.strict_percent==100&&!r.extent_confirmed&&!stats(r).fully_matched(),"Unconfirmed extent counted fully matched");
    b=a;b.bytes.pop_back();r=d::compare(a,b);invariants(r);require(stats(r).state==d::DataState::Incomplete,"Missing backing counted exact");
    b=a;d::CompareOptions options;options.row_limit=0;r=d::compare(a,b,options);invariants(r);
    require(stats(r).state==d::DataState::Exact&&r.complete&&!r.rows_complete()&&r.row_count==1
        &&stats(r).equal_value_bytes==3,"Row limit changed analysis completion or lost statistics");
    a=data({});a.storage=d::Storage::Bss;a.size=1024;b=a;r=d::compare(a,b);invariants(r);
    require(stats(r).fully_matched()&&stats(r).value_bytes==0&&stats(r).reserved_bytes==1024&&stats(r).equal_reserved_bytes==1024,"BSS geometry treated as observed zero bytes");
    b.size=2048;r=d::compare(a,b);invariants(r);require(stats(r).state==d::DataState::SizeDiff&&stats(r).equal_reserved_bytes==1024,"BSS geometry difference lost");
    b=data({0,0,0});r=d::compare(a,b);invariants(r);require(stats(r).equal_reserved_bytes==0&&!stats(r).fully_matched(),"Initialized bytes equated with BSS");
    a=data({0xc3});a.storage=d::Storage::Code;require(!d::compare(a,a).data_statistics,"Code result acquired data statistics");
    // Data interpretation is separate from physical executable storage. Both
    // sides must independently cover the complete scope with valid data ranges.
    a=data({0x0f,0x0f,0x0f,0x0f,1,2,3,4});a.storage=d::Storage::Code;
    a.storage_ranges={{4,4,d::StorageRangeKind::Data},{0,4,d::StorageRangeKind::Data}};
    a.references={reference(0,"data-slot")};b=a;b.bytes[7]=std::byte{5};
    r=d::compare(a,b);invariants(r);
    require(r.complete&&r.placement_matches&&r.strict_percent==87.5&&stats(r).state==d::DataState::ValueDiff
        &&stats(r).equal_fields==1&&stats(r).value_bytes==4&&stats(r).equal_value_bytes==3,
        "Executable data scope used instruction penalties instead of positional bytes");
    require(r.rows.size()==1&&r.rows[0].target->kind==d::Line::Kind::Data,"Executable data scope did not use data rows");
    b=a;b.extent_source=d::ExtentSource::Inferred;r=d::compare(a,b);invariants(r);
    require(stats(r).state==d::DataState::Exact&&r.extent_confirmed,"Equal data interpretation did not confirm a guessed size equal to the recorded one");
    guessed=b;r=d::compare(guessed,b);invariants(r);
    require(stats(r).state==d::DataState::BytesMatch&&!r.extent_confirmed&&!stats(r).fully_matched(),"Data interpretation established an inferred extent");
    b=a;b.storage_ranges.clear();r=d::compare(a,b);
    require(!r.complete&&!r.data_statistics,"One-sided declaration invented independent rebuilt data evidence");
    b=a;b.storage_ranges={{4,4,d::StorageRangeKind::Data}};r=d::compare(a,b);
    require(!r.data_statistics,"Mixed function/data scope was reclassified as a data symbol");
    b=a;b.storage_ranges={{0,8,d::StorageRangeKind::Padding}};b.references.clear();a.references.clear();
    require(!d::compare(a,b).data_statistics,"Padding became a logical data declaration");
    b=a;b.storage_ranges={{0,4,d::StorageRangeKind::Data},{0,4,d::StorageRangeKind::Data}};
    bool refused=false;try{(void)d::compare(a,b);}catch(const ValidationError&){refused=true;}
    require(refused,"Overlapping executable data declarations were accepted");
    // Report row retention must not change any analysis measure or data state.
    const auto check_limits=[](const d::SymbolInput& left,const d::SymbolInput& right){
        d::CompareOptions options;options.row_limit=100000;const auto full=d::compare(left,right,options);
        require(full.rows_complete()&&full.row_count==full.rows.size(),"Full view row count disagrees");
        for(const std::size_t limit:{0u,1u,4u,100000u}){
            options.row_limit=limit;const auto clipped=d::compare(left,right,options);
            require(clipped.row_count==full.row_count&&clipped.rows.size()==std::min(limit,full.rows.size())
                &&clipped.rows_complete()==(limit>=full.row_count),"Retained row coverage is wrong");
            require(clipped.complete==full.complete&&clipped.strict_percent==full.strict_percent&&clipped.code_only_percent==full.code_only_percent
                &&clipped.penalty==full.penalty&&clipped.maximum_penalty==full.maximum_penalty&&clipped.equal_bytes==full.equal_bytes
                &&clipped.compared_bytes==full.compared_bytes&&clipped.established_causes==full.established_causes
                &&clipped.extent_confirmed==full.extent_confirmed&&clipped.placement_matches==full.placement_matches
                &&clipped.data_statistics==full.data_statistics&&clipped.code_statistics==full.code_statistics&&clipped.diagnostics==full.diagnostics&&clipped.annotations==full.annotations,
                "Row retention changed analysis measures or evidence");
        }
    };
    a=data({});a.bytes.resize(113,std::byte{0});a.size=a.bytes.size();a.references={reference(96,"end-field")};
    b=a;b.references[0].target_name="different";b.bytes[112]=std::byte{1};check_limits(a,b);
    b=a;check_limits(a,b);b.extent_source=d::ExtentSource::Inferred;check_limits(a,b);
    b=a;b.bytes.pop_back();check_limits(a,b);
    a=data({});a.storage=d::Storage::Bss;a.size=1024;b=a;check_limits(a,b);b.size=2048;check_limits(a,b);
    a=data({});a.storage=d::Storage::Code;a.bytes.assign(40,std::byte{0x90});a.bytes.back()=std::byte{0xc3};a.size=a.bytes.size();
    b=a;b.bytes.back()=std::byte{0xcc};check_limits(a,b);
    d::CompareOptions limited;limited.instruction_limit=1;limited.row_limit=1;r=d::compare(a,b,limited);
    require(!r.complete&&r.rows_complete()&&r.row_count==1
        &&std::ranges::find(r.diagnostics,"Instruction analysis limit reached")!=r.diagnostics.end(),
        "Display completion excused an instruction work limit or hid its reason");
    std::mt19937 random(0x51a7);
    for(unsigned n=0;n<128;++n){
        a=data({});b=a;a.size=random()%64;b.size=random()%64;a.bytes.resize(static_cast<std::size_t>(a.size));b.bytes.resize(static_cast<std::size_t>(b.size));
        for(auto& byte:a.bytes)byte=std::byte(random()%4);for(auto& byte:b.bytes)byte=std::byte(random()%4);
        std::uint64_t equal=0;for(std::size_t i=0;i<std::min(a.bytes.size(),b.bytes.size());++i)equal+=a.bytes[i]==b.bytes[i];
        r=d::compare(a,b);invariants(r);require(stats(r).value_bytes==std::max(a.size,b.size)&&stats(r).equal_value_bytes==equal,"Seeded positional counter oracle disagrees");
    }
    require(d::format_data_statistics(stats(r)).find("Original ")!=std::string::npos,"Data summary omitted geometry");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
