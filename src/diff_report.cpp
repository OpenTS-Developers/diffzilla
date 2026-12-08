#include "diffzilla/diff_report.hpp"
#include "diff_report_internal.hpp"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <limits>
#include <set>
#include <tuple>

namespace diffzilla::diff {
std::string_view report_state_name(ReportState state){
    switch(state){
    case ReportState::Exact:return "exact";case ReportState::ValueDiff:return "value-diff";
    case ReportState::RelocationDiff:return "reloc-diff";case ReportState::SizeDiff:return "size-diff";
    case ReportState::ExtentUnconfirmed:return "extent-unconfirmed";case ReportState::PlacementOnly:return "placement-only";
    case ReportState::Incomplete:return "incomplete";case ReportState::TargetOnly:return "target-only";case ReportState::BaseOnly:return "base-only";case ReportState::PaddingOnly:return "padding-only";
    case ReportState::Omitted:return "omitted";
    case ReportState::BytesMatch:return "bytes-match";
    case ReportState::DiscardedDuplicate:return "discarded-duplicate";
    case ReportState::NotInOriginal:return "not-in-original";
    }
    throw ValidationError("Invalid native report state");
}
namespace {
std::string decimal(double value){
    char buffer[32];
    const auto end=std::to_chars(buffer,buffer+sizeof buffer,value).ptr;
    return std::string(buffer,end);
}
std::string hex(std::uint64_t value){
    char buffer[24];
    const auto end=std::to_chars(buffer,buffer+sizeof buffer,value,16).ptr;
    return "0x"+std::string(buffer,end);
}
// Which scope a refusal is about.
std::string where(const ReportSample& s){return " (unit "+s.unit+", scope "+s.id+")";}
}
std::vector<std::string> unproven_exact_conditions(const ReportSample& s){
    std::vector<std::string> out;
    if(s.state!=ReportState::Exact)return out;
    const auto score=[&](const char* name,const std::optional<double>& value,bool required){
        if(!value){if(required)out.push_back(std::string(name)+" is missing, not 100");}
        else if(*value!=100)out.push_back(std::string(name)+" is "+decimal(*value)+", not 100");
    };
    if(!s.analysis_complete)out.push_back("analysis incomplete");
    if(!s.extent_confirmed)out.push_back("extent unconfirmed");
    if(!s.placement_matches)out.push_back("placement differs");
    score("strict",s.strict_percent,true);
    score("code-only",s.code_only_percent,true);
    if(s.target_bytes!=s.base_bytes)
        out.push_back("target_bytes "+std::to_string(s.target_bytes)+" and base_bytes "+std::to_string(s.base_bytes)+" differ");
    if(!s.base_only_ranges.empty()){
        const auto first=std::ranges::min(s.base_only_ranges,{},&ReportRange::start);
        out.push_back("base-only ranges present: "+std::to_string(s.base_only_ranges.size())+", first "+hex(first.start)+"+"+hex(first.size)
            +(s.base_only_space.empty()?std::string():" in "+s.base_only_space));
    }
    score("target strict",s.target_strict_percent,false);
    score("target code-only",s.target_code_only_percent,false);
    return out;
}
ReportState unproven_exact_state(const ReportSample& s){
    using enum ReportState;
    if(!s.analysis_complete||!s.strict_percent||!s.code_only_percent)return Incomplete;
    if(!s.extent_confirmed)return ExtentUnconfirmed;
    if(s.target_bytes!=s.base_bytes||!s.base_only_ranges.empty())return SizeDiff;
    if(*s.strict_percent!=100||*s.code_only_percent!=100||s.target_strict_percent.value_or(100)!=100
        ||s.target_code_only_percent.value_or(100)!=100)return ValueDiff;
    if(!s.placement_matches)return PlacementOnly;
    return s.state;
}
namespace {
std::uint64_t add(std::uint64_t a,std::uint64_t b){
    if(b>UINT64_MAX-a)throw ValidationError("Native report accounting overflow");return a+b;
}
struct Event{std::uint64_t at;std::size_t sample;bool begin,base;};
struct Active{
    std::array<std::size_t,3> kinds{},omitted{};std::size_t bad=0,probable=0;
    std::multiset<double> strict,code_only;
    void update(const ReportSample& s,bool begin){
        if(s.state==ReportState::Omitted){auto& n=omitted[static_cast<std::size_t>(s.kind)];begin?++n:--n;return;}
        auto& kind=kinds[static_cast<std::size_t>(s.kind)];
        const bool exact=s.state==ReportState::Exact || (s.kind==ReportKind::Padding && s.ignore_padding_findings);
        const auto a=s.analysis_complete?s.target_strict_percent.value_or(s.strict_percent.value_or(0)):0;
        const auto b=s.analysis_complete?s.target_code_only_percent.value_or(s.code_only_percent.value_or(0)):0;
        if(s.probable_padding) {
            if(begin){++probable;bad+=!exact;}else{--probable;bad-=!exact;}
        }else if(begin){++kind;bad+=!exact;strict.insert(a);code_only.insert(b);}
        else{--kind;bad-=!exact;strict.erase(strict.find(a));code_only.erase(code_only.find(b));}
    }
    bool empty()const{return strict.empty();}
    bool omits()const{return omitted[0]||omitted[1]||omitted[2];}
};
}
ReportTotals report_detail::aggregate_geometry(std::span<const ReportSample> public_samples,ReportLimits limits,const NativeTaskControl* control,bool allow_empty_target){
    detail::task_checkpoint(control);
    if(public_samples.size()>limits.samples)
        throw ValidationError("Native report limit exceeded");
    std::size_t cost=0,ranges=0;
    const auto charge=[&](std::size_t n){if(n>limits.retained_bytes-cost)throw ValidationError("Native report retained-byte limit exceeded");cost+=n;};
    for(const auto& s:public_samples){
        detail::task_checkpoint(control);charge(sizeof(ReportSample)*2);
        for(const auto* text:{&s.id,&s.unit,&s.module,&s.section,&s.owner,&s.target_space,&s.base_only_space}){
            if(text->size()>4096)throw ValidationError("Native report identity length exceeded");charge(text->size()*2);
        }
        const auto n=s.target_ranges.size()+s.base_only_ranges.size();
        if(n>limits.ranges-ranges)throw ValidationError("Native report range limit exceeded");ranges+=n;
        charge(n*(sizeof(ReportRange)*2+sizeof(Event)*2+192));
    }
    // Seal before the first progress callback; caller mutation cannot change
    // identities, coordinates or scores halfway through a report.
    const std::vector<ReportSample> samples(public_samples.begin(),public_samples.end());
    detail::task_progress(control,"report-admit",0,samples.size());
    ReportTotals result;bool all_analysis=true,all_extents=true,all_exact=true;
    std::set<std::pair<std::string_view,std::string_view>> identities;
    std::map<std::string,std::vector<Event>,std::less<>> spaces;
    for(std::size_t i=0;i<samples.size();++i){
        detail::task_checkpoint(control);const auto& s=samples[i];
        if(s.id.empty()||s.unit.empty()||!identities.emplace(s.unit,s.id).second)
            throw ValidationError("Empty or repeated native report scope identity"+where(s));
        if(static_cast<unsigned>(s.kind)>2||static_cast<unsigned>(s.disposition)>4||static_cast<unsigned>(s.state)>=result.states.size())
            throw ValidationError("Invalid native report classification"+where(s));
        for(const auto score:{s.strict_percent,s.code_only_percent,s.target_strict_percent,s.target_code_only_percent})if(score&&(!std::isfinite(*score)||*score<0||*score>100))
            throw ValidationError("Invalid native report percentage"+where(s));
        if((s.probable_padding && (s.kind!=ReportKind::Padding || s.count_symbol || s.extent_confirmed || s.state!=ReportState::ExtentUnconfirmed)) ||
           (s.ignore_padding_findings && (s.kind!=ReportKind::Padding || s.probable_padding)))
            throw ValidationError("Invalid native report padding classification"+where(s));
        if(s.state==ReportState::Omitted && (s.strict_percent || s.code_only_percent || s.target_strict_percent || s.target_code_only_percent ||
            s.kind==ReportKind::Padding || !s.base_only_ranges.empty() || s.base_bytes || s.probable_padding))
            throw ValidationError("Invalid omitted report scope"+where(s));
        const bool set_aside=s.state==ReportState::DiscardedDuplicate||s.state==ReportState::NotInOriginal;
        if(set_aside && (s.strict_percent || s.code_only_percent || s.target_strict_percent || s.target_code_only_percent ||
            s.kind==ReportKind::Padding || !s.target_ranges.empty() || !s.base_only_ranges.empty() || s.target_bytes || s.count_symbol || s.probable_padding))
            throw ValidationError("Invalid discarded or not-in-original report scope"+where(s));
        if(s.state==ReportState::PaddingOnly && (s.strict_percent || s.code_only_percent || !s.analysis_complete || !s.extent_confirmed || !s.target_ranges.empty() || !s.base_only_ranges.empty()))
            throw ValidationError("Invalid padding-only report evidence"+where(s));
        if(s.strict_percent&&s.code_only_percent&&*s.code_only_percent<*s.strict_percent)
            throw ValidationError("Native report Code-only score is below Strict"+where(s));
        if(s.target_strict_percent&&s.target_code_only_percent&&*s.target_code_only_percent<*s.target_strict_percent)
            throw ValidationError("Native report target Code-only density is below Strict"+where(s));
        if(s.disposition==ReportDisposition::Included&&s.kind==ReportKind::Data&&!s.base_only_ranges.empty()&&!s.target_ranges.empty()
            &&(!s.target_strict_percent||!s.target_code_only_percent))
            throw ValidationError("Data tails require separate target-byte densities"+where(s));
        if(s.disposition==ReportDisposition::Included&&s.target_bytes&&s.target_ranges.empty()&&!allow_empty_target)
            throw ValidationError("Native report target extent has no physical coverage"+where(s));
        if(const auto failed=unproven_exact_conditions(s);!failed.empty()){
            std::string message="Unproven exact native report scope"+where(s)+":";
            for(std::size_t n=0;n<failed.size();++n)message+=(n?"; ":" ")+failed[n];
            throw ValidationError(message);
        }
        const auto install=[&](const std::vector<ReportRange>& input,const std::string& space,bool base){
            auto sorted=input;std::ranges::sort(sorted,{},&ReportRange::start);std::uint64_t end=0,total=0;
            for(const auto& r:sorted){
                if(!r.size||r.start<end||r.size>UINT64_MAX-r.start)throw ValidationError("Invalid native report coordinate range"+where(s));
                end=r.start+r.size;total=add(total,r.size);
                if(space.empty())throw ValidationError("Native report range has no coordinate space"+where(s));
                if(s.disposition==ReportDisposition::Included){auto& events=spaces[space];events.push_back({r.start,i,true,base});events.push_back({end,i,false,base});}
            }
            if(total>(base?s.base_bytes:s.target_bytes))throw ValidationError("Native report ranges exceed the extent read from the input"+where(s));
        };
        install(s.target_ranges,s.target_space,false);install(s.base_only_ranges,s.base_only_space,true);
        ++result.dispositions[static_cast<std::size_t>(s.disposition)];
        if(s.disposition!=ReportDisposition::Included)continue;
        if(s.state==ReportState::Omitted){++result.states[static_cast<std::size_t>(s.state)];continue;}
        // Listed and counted apart, with their rebuilt bytes; neither a finding nor scored.
        if(set_aside){
            ++result.states[static_cast<std::size_t>(s.state)];
            auto& bytes=s.state==ReportState::DiscardedDuplicate?result.discarded_duplicate_bytes:result.not_in_original_bytes;
            bytes=add(bytes,s.base_bytes);
            continue;
        }
        {
            using enum ReportState;
            const bool found=s.state==ValueDiff||s.state==RelocationDiff||s.state==SizeDiff||s.state==PlacementOnly
                ||s.state==Incomplete||s.state==TargetOnly||s.state==BaseOnly;
            const bool settled=s.state==PaddingOnly||(s.kind==ReportKind::Padding&&s.ignore_padding_findings);
            result.findings+=found||(!settled&&(!s.analysis_complete||!s.placement_matches));
        }
        ++result.included_scopes;all_analysis&=s.analysis_complete;all_extents&=s.extent_confirmed;all_exact&=s.state==ReportState::Exact || (s.kind==ReportKind::Padding && s.ignore_padding_findings);
        if(s.count_symbol){
            ++result.symbols;++result.states[static_cast<std::size_t>(s.state)];
            result.matched_symbols+=s.state==ReportState::Exact;result.zero_size_symbols+=s.target_bytes==0&&s.base_bytes==0;
            const auto score=s.analysis_complete?s.strict_percent:std::optional<double>{};
            ++result.buckets[!score?4:*score==100?0:*score>=90?1:*score>=50?2:3];
        }
    }
    for(auto& [space,events]:spaces){
        (void)space;detail::task_checkpoint(control);
        std::ranges::sort(events,{},&Event::at);Active target,base;
        std::uint64_t at=0;std::size_t index=0;
        while(index<events.size()){
            detail::task_checkpoint(control);const auto next=events[index].at;const auto bytes=next-at;
            const Active& current=target.empty()?base:target;const bool is_base=target.empty();
            if(bytes && (target.probable || base.probable))result.probable_padding_bytes=add(result.probable_padding_bytes,bytes);
            // Bytes only an omitted member covers stay in the total and their own count, never matched or weighed.
            if(bytes&&target.empty()&&target.omits()){
                auto& category=target.omitted[0]?result.code:result.data;
                category.target_bytes=add(category.target_bytes,bytes);category.omitted_bytes=add(category.omitted_bytes,bytes);
            }
            if(bytes&&!current.empty()&&!(is_base&&target.omits())){
                const auto kinds=std::ranges::count_if(current.kinds,[](auto n){return n!=0;});
                if(kinds>1){result.conflicting_bytes=add(result.conflicting_bytes,bytes);all_exact=false;all_analysis=false;}
                else if(current.kinds[2])result.padding_bytes=add(result.padding_bytes,bytes);
                else{
                    auto& category=current.kinds[0]?result.code:result.data;
                    auto& count=is_base?category.base_only_bytes:category.target_bytes;count=add(count,bytes);
                    if(!is_base&&current.bad==0)category.matched_bytes=add(category.matched_bytes,bytes);
                    if(!is_base){category.strict_weight+=static_cast<long double>(bytes)*(*current.strict.begin()/100.0L);
                        category.code_only_weight+=static_cast<long double>(bytes)*(*current.code_only.begin()/100.0L);}
                }
            }
            at=next;
            while(index<events.size()&&events[index].at==next){const auto& event=events[index++];
                (event.base?base:target).update(samples[event.sample],event.begin);}
        }
    }
    result.denominator=add(add(result.code.target_bytes-result.code.omitted_bytes,result.data.target_bytes-result.data.omitted_bytes),
        add(result.data.base_only_bytes,result.conflicting_bytes));
    if(result.denominator){result.strict_percent=static_cast<double>(100*(result.code.strict_weight+result.data.strict_weight)/result.denominator);
        result.code_only_percent=static_cast<double>(100*(result.code.code_only_weight+result.data.code_only_weight)/result.denominator);}
    result.analysis_complete=result.included_scopes!=0&&all_analysis;
    result.extent_confirmed=result.included_scopes!=0&&all_extents;
    result.findings+=result.conflicting_bytes!=0;
    result.fully_matched=result.included_scopes!=0&&all_exact&&result.analysis_complete&&result.extent_confirmed&&result.conflicting_bytes==0;
    detail::task_progress(control,"report-complete",samples.size(),samples.size());return result;
}
ReportTotals aggregate_report(std::span<const ReportSample> samples,ReportLimits limits,const NativeTaskControl* control){
    return report_detail::aggregate_geometry(samples,limits,control,false);
}
} // namespace diffzilla::diff
