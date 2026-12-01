#include "diffzilla/diff_report.hpp"
#include <cmath>
#include <iostream>
#include <random>
#include <set>
#include "test_case.hpp"

namespace {
using namespace diffzilla;namespace d=diffzilla::diff;
using ::diffzilla::test::require;
d::ReportSample sample(const char* id,const char* unit,std::uint64_t start,std::uint64_t size,double score=100){
    d::ReportSample s;s.id=id;s.unit=unit;s.target_space="image";s.target_bytes=s.base_bytes=size;s.target_ranges={{start,size}};
    s.kind=d::ReportKind::Code;s.state=score==100?d::ReportState::Exact:d::ReportState::ValueDiff;
    s.strict_percent=s.code_only_percent=score;s.analysis_complete=s.extent_confirmed=s.placement_matches=true;return s;
}
template<class F> void refuses(F f){
    ::diffzilla::test::need(true, "Refusal helper reached");bool bad=false;try{f();}catch(const ValidationError&){bad=true;}require(bad,"Invalid report admitted");}
void tests(){
    auto a=sample("a","u",0x1000,10),b=sample("b","v",0x1000,10,50);
    auto r=d::aggregate_report(std::vector{a,b});require(r.code.target_bytes==10&&r.denominator==10&&r.strict_percent==50
        &&r.code.matched_bytes==0&&r.symbols==2&&!r.fully_matched,"Folded copies inflated progress or hid a bad occurrence");
    b=sample("b","v",0x1005,10);r=d::aggregate_report(std::vector{a,b});
    require(r.code.target_bytes==15&&r.code.matched_bytes==15&&r.strict_percent==100,"Overlapping exact scopes counted twice");
    b.kind=d::ReportKind::Data;r=d::aggregate_report(std::vector{a,b});
    require(r.code.target_bytes==5&&r.data.target_bytes==5&&r.conflicting_bytes==5&&r.denominator==15
        &&!r.analysis_complete&&!r.fully_matched,"Conflicting storage kinds inflated or hid coverage");
    a.kind=d::ReportKind::Data;a.base_bytes=14;a.state=d::ReportState::SizeDiff;a.strict_percent=a.code_only_percent=100.0*10/14;
    a.target_strict_percent=a.target_code_only_percent=100;
    a.base_only_space="data-tail:4096";a.base_only_ranges={{10,4}};b=a;b.id="copy";b.unit="v";
    r=d::aggregate_report(std::vector{a,b});require(r.data.target_bytes==10&&r.data.base_only_bytes==4&&r.denominator==14
        &&*r.strict_percent<100,"Base-only data tail omitted or duplicated");
    require(std::abs(*r.strict_percent-100.0*10/14)<1e-9,"Data tail was penalized twice");
    auto missing_density=a;missing_density.target_strict_percent.reset();
    refuses([&]{d::aggregate_report(std::vector{missing_density});});
    a=sample("a","u",0x1000,10);b=sample("b","u",0x1000,20,0);b.disposition=d::ReportDisposition::View;
    r=d::aggregate_report(std::vector{a,b});require(r.code.target_bytes==10&&r.fully_matched&&r.dispositions[3]==1,"View changed owner coverage");
    for(const auto disposition:{d::ReportDisposition::Ignored,d::ReportDisposition::Library,d::ReportDisposition::Optional}){
        b.disposition=disposition;r=d::aggregate_report(std::vector{a,b});require(r.denominator==10&&r.fully_matched,"Excluded scope changed active progress");}
    b.disposition=d::ReportDisposition::Included;b.analysis_complete=false;b.state=d::ReportState::Incomplete;b.strict_percent=b.code_only_percent=100;
    r=d::aggregate_report(std::vector{a,b});require(r.strict_percent==0&&!r.analysis_complete&&r.buckets[4]==1,"Incomplete analysis inflated fuzzy progress");
    b=a;b.id="uncertain";b.state=d::ReportState::ExtentUnconfirmed;b.extent_confirmed=false;
    r=d::aggregate_report(std::vector{b});require(r.strict_percent==100&&r.code.matched_bytes==0&&!r.extent_confirmed&&!r.fully_matched,"Unconfirmed extent counted fully matched");
    b=a;b.id="padding";b.kind=d::ReportKind::Padding;b.count_symbol=false;
    b.target_ranges={{0x1010,10}};r=d::aggregate_report(std::vector{a,b});require(r.padding_bytes==10&&r.denominator==10&&r.symbols==1,"Padding entered scored byte denominator");
    auto probable=sample("probable","u",0x1005,3,0);
    probable.kind=d::ReportKind::Padding;probable.count_symbol=false;probable.probable_padding=true;
    probable.extent_confirmed=false;probable.state=d::ReportState::ExtentUnconfirmed;
    auto actual=sample("actual","v",0x1000,10,50);actual.kind=d::ReportKind::Data;
    r=d::aggregate_report(std::vector{actual,probable});
    require(r.conflicting_bytes==0 && r.data.target_bytes==10 && r.strict_percent==50 &&
        r.probable_padding_bytes==3 && !r.fully_matched && !r.extent_confirmed,
        "Probable padding invented ownership or hid a required copy");
    auto repeated=probable;repeated.id="another-hypothesis";repeated.unit="w";
    r=d::aggregate_report(std::vector{actual,probable,repeated});
    require(r.probable_padding_bytes==3 && r.strict_percent==50,"Repeated probable padding inflated byte counts");
    auto layout=sample("layout","u",0x1010,2,0);layout.kind=d::ReportKind::Padding;layout.count_symbol=false;
    r=d::aggregate_report(std::vector{a,layout});require(!r.fully_matched && r.strict_percent==100,"Report layout finding disappeared");
    layout.ignore_padding_findings=true;r=d::aggregate_report(std::vector{a,layout});
    require(r.fully_matched && r.padding_bytes==2 && r.strict_percent==100,"Ignore padding changed content or retained a layout-only failure");
    // An omitted replicated member keeps its bytes in the total, in their own count: never matched, never weighed.
    auto omitted=sample("copy","u",0x1010,8);omitted.kind=d::ReportKind::Data;omitted.state=d::ReportState::Omitted;
    omitted.strict_percent.reset();omitted.code_only_percent.reset();omitted.base_bytes=0;
    r=d::aggregate_report(std::vector{a,omitted});
    require(r.data.target_bytes==8 && r.data.omitted_bytes==8 && r.data.matched_bytes==0 && r.data.strict_weight==0 &&
        r.code.matched_bytes==10 && r.denominator==10 && r.strict_percent==100 && r.fully_matched && r.symbols==1 &&
        r.states[static_cast<std::size_t>(d::ReportState::Omitted)]==1,"Omitted bytes were dropped, matched or charged");
    auto over=sample("over","v",0x1010,8,0);over.kind=d::ReportKind::Data;
    r=d::aggregate_report(std::vector{a,omitted,over});
    require(r.data.target_bytes==8 && r.data.omitted_bytes==0 && r.denominator==18 && !r.fully_matched,
        "An omitted member hid a comparison over the same bytes");
    auto scored=omitted;scored.strict_percent=100;
    refuses([&]{d::aggregate_report(std::vector{scored});});
    auto empty_content=sample("padding-only","u",0,0,0);empty_content.state=d::ReportState::PaddingOnly;
    empty_content.strict_percent.reset();empty_content.code_only_percent.reset();empty_content.target_ranges.clear();
    r=d::aggregate_report(std::vector{empty_content});
    require(!r.strict_percent && !r.fully_matched && r.analysis_complete,"Padding-only scope acquired a match percentage");
    auto invalid_content=empty_content;invalid_content.target_bytes=invalid_content.base_bytes=1;invalid_content.target_ranges={{1,1}};
    refuses([&]{d::aggregate_report(std::vector{invalid_content});});
    auto confirmed_hypothesis=probable;confirmed_hypothesis.extent_confirmed=true;
    refuses([&]{d::aggregate_report(std::vector{confirmed_hypothesis});});
    confirmed_hypothesis=probable;confirmed_hypothesis.state=d::ReportState::ValueDiff;
    refuses([&]{d::aggregate_report(std::vector{confirmed_hypothesis});});
    auto invalid_probability=actual;invalid_probability.probable_padding=true;
    refuses([&]{d::aggregate_report(std::vector{invalid_probability});});
    b=a;b.target_ranges.clear();b.target_bytes=b.base_bytes=0;r=d::aggregate_report(std::vector{b});
    require(r.zero_size_symbols==1&&!r.strict_percent&&r.fully_matched,"Zero-size scope invented byte progress");
    r=d::aggregate_report({});require(!r.strict_percent&&!r.analysis_complete&&!r.fully_matched,"Empty report claimed coverage");
    auto invalid=a;invalid.id="bad";invalid.target_ranges={{UINT64_MAX,2}};refuses([&]{d::aggregate_report(std::vector{invalid});});
    invalid=a;invalid.target_ranges={{0,6},{4,4}};refuses([&]{d::aggregate_report(std::vector{invalid});});
    invalid=a;invalid.strict_percent=NAN;refuses([&]{d::aggregate_report(std::vector{invalid});});
    invalid=a;invalid.analysis_complete=false;refuses([&]{d::aggregate_report(std::vector{invalid});});
    refuses([&]{d::aggregate_report(std::vector{a,a});});
    d::ReportLimits limits;limits.ranges=0;refuses([&]{d::aggregate_report(std::vector{a},limits);});
    limits={};limits.retained_bytes=1;refuses([&]{d::aggregate_report(std::vector{a},limits);});
    // How many definitions a report covers is the project's business, so nothing refuses by default.
    {
        std::vector<d::ReportSample> many(100001,a);
        for(std::size_t n=0;n<many.size();++n)many[n].id="s"+std::to_string(n);
        (void)d::aggregate_report(many);
    }
    invalid=a;invalid.target_strict_percent=0;refuses([&]{d::aggregate_report(std::vector{invalid});});
    invalid=a;invalid.base_bytes=11;refuses([&]{d::aggregate_report(std::vector{invalid});});
    b=sample("base-only","u",0,0,0);b.kind=d::ReportKind::Data;b.state=d::ReportState::BaseOnly;
    b.target_ranges.clear();b.base_bytes=4;b.base_only_space="coff:section";b.base_only_ranges={{0,4}};
    r=d::aggregate_report(std::vector{b});require(r.data.base_only_bytes==4&&r.denominator==4&&r.strict_percent==0
        &&r.zero_size_symbols==0&&!r.fully_matched,"Base-only data became a zero-size or matched target symbol");
    // Independent per-byte oracle for small overlapping ownership domains.
    std::mt19937 random(0x5eeda);
    for(unsigned trial=0;trial<64;++trial){
        std::vector<d::ReportSample> values;
        for(unsigned n=0;n<8;++n){auto value=sample("entry","unit",random()%48,1+random()%8,50.0*(random()%3));
            value.id="entry-"+std::to_string(n);value.kind=static_cast<d::ReportKind>(random()%3);
            if(random()%5==0)value.disposition=d::ReportDisposition::View;values.push_back(value);}
        auto measured=d::aggregate_report(values);std::uint64_t code=0,data=0,padding=0,conflict=0,matched_code=0,matched_data=0;long double weight=0;
        for(unsigned byte=0;byte<64;++byte){
            std::set<d::ReportKind> kinds;double score=100;bool exact=true;
            for(const auto& value:values)if(value.disposition==d::ReportDisposition::Included&&value.target_ranges[0].start<=byte
                &&byte<value.target_ranges[0].start+value.target_ranges[0].size){kinds.insert(value.kind);score=std::min(score,*value.strict_percent);exact&=value.state==d::ReportState::Exact;}
            if(kinds.size()>1){++conflict;continue;}if(kinds.empty())continue;
            if(kinds.contains(d::ReportKind::Padding)){++padding;continue;}
            if(kinds.contains(d::ReportKind::Code)){++code;matched_code+=exact;}else{++data;matched_data+=exact;}
            weight+=score/100.0L;
        }
        require(measured.code.target_bytes==code&&measured.data.target_bytes==data&&measured.padding_bytes==padding
            &&measured.conflicting_bytes==conflict&&measured.code.matched_bytes==matched_code&&measured.data.matched_bytes==matched_data,
            "Sweep differs from independent byte-ownership oracle");
        require(measured.denominator==code+data+conflict,"Byte-ownership denominator differs");
        if(measured.denominator)require(std::abs(*measured.strict_percent-static_cast<double>(100*weight/measured.denominator))<1e-9,"Sweep fuzzy weight differs from byte oracle");
    }
    std::vector values{a};NativeTaskControl control;control.progress=[&](const NativeTaskProgress&){values.clear();};
    r=d::aggregate_report(values,{},&control);require(values.empty()&&r.code.target_bytes==10&&r.fully_matched,"Progress callback changed sealed report inputs");
    std::stop_source stop;stop.request_stop();control={stop.get_token(),{}, {}};bool cancelled=false;
    try{d::aggregate_report(std::vector{a},{},&control);}catch(const TaskCancelled&){cancelled=true;}require(cancelled,"Cancelled report ran");
}
// A scope marked exact that fails a condition is refused with its unit, its ID and each failed condition with its
// values; unproven_exact_state gives the state the documented order gives it.
void unproven_exact_names_the_scope_and_condition(){
    auto s=sample("scope-1","unit-a",0x1000,10);
    s.base_bytes=12;s.base_only_space="tail:test";s.base_only_ranges={{0x10,2}};
    std::string message;
    try{d::aggregate_report(std::vector{s});}catch(const ValidationError& e){message=e.what();}
    ::diffzilla::test::need(message=="Unproven exact native report scope (unit unit-a, scope scope-1): target_bytes 10 and base_bytes 12 differ;"
        " base-only ranges present: 1, first 0x10+0x2 in tail:test","The refusal names the scope and the conditions: "+message);
    require(d::unproven_exact_state(s)==d::ReportState::SizeDiff,"A size that differs did not count as size-diff");
    auto t=sample("scope-2","unit-a",0x2000,10);t.strict_percent=97.5;t.extent_confirmed=false;t.placement_matches=false;
    const auto conditions=d::unproven_exact_conditions(t);
    require(conditions==std::vector<std::string>{"extent unconfirmed","placement differs","strict is 97.5, not 100"},
        "The conditions are not listed in words with their values");
    require(d::unproven_exact_state(t)==d::ReportState::ExtentUnconfirmed,"An unconfirmed extent did not come first");
    t.analysis_complete=false;require(d::unproven_exact_state(t)==d::ReportState::Incomplete,"Incomplete analysis did not come first");
    auto u=sample("scope-3","unit-a",0x3000,10);u.target_code_only_percent=90;
    require(d::unproven_exact_conditions(u)==std::vector<std::string>{"target code-only is 90, not 100"}
        &&d::unproven_exact_state(u)==d::ReportState::ValueDiff,"A target density short of 100 did not count as value-diff");
    u.state=d::ReportState::ValueDiff;require(d::unproven_exact_conditions(u).empty(),"A scope not marked exact was checked");
    require(d::unproven_exact_conditions(sample("scope-4","unit-a",0x4000,10)).empty(),"A proven exact scope failed the check");
    // Once its state is changed, the scope is admitted, counted short of fully matched and never matched.
    s.state=d::unproven_exact_state(s);
    const auto r=d::aggregate_report(std::vector{s,sample("scope-5","unit-b",0x5000,10)});
    require(r.matched_symbols==1&&!r.fully_matched&&r.code.matched_bytes==10&&r.states[static_cast<std::size_t>(d::ReportState::SizeDiff)]==1,
        "A changed scope still counted as exact");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
        {"unproven_exact_names_the_scope_and_condition", unproven_exact_names_the_scope_and_condition},
    });
}
