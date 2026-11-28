#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "../src/named_index.hpp"
#include "diff_latency_fixture.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/coff.hpp"
#include "json.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <cmath>

namespace {
using namespace diffzilla;namespace d=diffzilla::diff;using Json=nlohmann::json;using Clock=std::chrono::steady_clock;
void require(bool value,const char* why){if(!value)throw std::runtime_error(why);}
double elapsed(Clock::time_point start){return std::chrono::duration<double,std::milli>(Clock::now()-start).count();}
#ifdef NDEBUG
constexpr bool release_gate=true;
#else
constexpr bool release_gate=false;
#endif
double timing_scale()
{
    std::string value;
#ifdef _WIN32
    char* text=nullptr;std::size_t count=0;
    if(_dupenv_s(&text,&count,"DIFFZILLA_TIMING_GATE_SCALE")==0&&text){value=text;std::free(text);}
#else
    if(const char* text=std::getenv("DIFFZILLA_TIMING_GATE_SCALE"))value=text;
#endif
    if(value.empty())return 1;
    std::size_t used=0;const auto factor=std::stod(value,&used);
    require(used==value.size()&&std::isfinite(factor)&&factor>=1,"Invalid timing scale; use a finite value at least one");return factor;
}
Json receipt(std::string_view name,const std::vector<double>& samples,double limit,double factor)
{
    auto sorted=samples;std::ranges::sort(sorted);
    const auto p95=sorted[static_cast<std::size_t>(std::ceil(sorted.size()*0.95))-1];
    return {{"case",name},{"samples_ms",samples},{"cold_ms",samples.front()},{"median_ms",sorted[sorted.size()/2]},
        {"p95_ms",p95},{"maximum_ms",sorted.back()},{"limit_ms",limit},{"scale",factor},{"gate_active",release_gate},
        {"passed",!release_gate||p95<limit*factor}};
}
d::SymbolInput program(bool branches=false,bool inserted=false,bool changed=false)
{
    d::SymbolInput input;input.name="Entry";input.extent_source=d::ExtentSource::Mapping;
    std::vector<std::size_t> fixups;
    const auto add=[&](unsigned value){input.bytes.push_back(std::byte(value));};
    for(unsigned n=0;n<1999;++n){
        if(inserted&&n==1000)add(0x90);
        if(branches&&n%20==0){add(0x0f);add(0x85);fixups.push_back(input.bytes.size());for(unsigned k=0;k<4;++k)add(0);}
        else if(n%3==0){add(0xb8+n%4);const auto value=n+(changed&&n==999?1:0);for(unsigned k=0;k<4;++k)add((value>>(8*k))&255);}
        else if(n%3==1){add(0x83);add(0xc0+n%4);add(n%100);}
        else{add(0x33);add(0xc0+(n%4)*9);}
    }
    const auto target=input.bytes.size();add(0xc3);
    for(const auto at:fixups){const auto displacement=static_cast<std::uint32_t>(target-at-4);for(unsigned n=0;n<4;++n)input.bytes[at+n]=std::byte((displacement>>(8*n))&255);}
    input.size=input.bytes.size();return input;
}
Json kernel(double factor)
{
    Json rows=Json::array();
    for(const auto* name:{"identical","immediate-edit","insertion","branch-insertion"}){
        const std::string_view label=name;const bool branch=label=="branch-insertion",insert=branch||label=="insertion",changed=label=="immediate-edit";
        const auto left=program(branch),right=program(branch,insert,changed);std::vector<double> times;
        for(unsigned i=0;i<12;++i){
            const auto start=Clock::now();const auto result=d::compare(left,right);times.push_back(elapsed(start));
            require(result.complete&&result.extent_confirmed,"Latency case returned incomplete comparison");
            require(result.rows.size()==(insert?2001:2000),"Latency case lost instruction rows");
            require((result.strict_percent<100)==(insert||changed),"Latency case has wrong match verdict");
            if(branch){std::size_t branches=0;for(const auto& row:result.rows)if(row.target&&row.target->branch_row){++branches;require(row.change==d::Change::Equal,"Shifted branch acquired a false operand difference");}
                require(branches==100,"Latency fixture lost its branch destinations");}
        }
        auto result=receipt(name,times,30,factor);result["target_instructions"]=2000;result["base_instructions"]=insert?2001:2000;rows.push_back(std::move(result));
    }
    return rows;
}
Json padding_kernel(double factor)
{
    Json cases=Json::array();
    for(const bool masked:{false,true}) {
        auto left=program(true),right=program(true,false,masked);
        const auto declare=[](auto& input,std::byte fill,std::uint32_t count) {
            input.storage_ranges.push_back({static_cast<std::uint32_t>(input.bytes.size()),count,d::StorageRangeKind::Padding});
            input.bytes.insert(input.bytes.end(),count,fill);input.size=input.bytes.size();
        };
        declare(left,std::byte{0xcc},16);declare(right,std::byte{0x90},24);
        d::CompareOptions options;
        if(masked) {
            options.target_masks.push_back({left.storage_ranges[0].offset,16});
            const auto probe=d::compare(left,right);
            for(const auto& row:probe.policy->rows)
                if(row.change!=d::Change::Equal && row.target)options.target_masks.push_back({row.target->offset+1,1});
            require(options.target_masks.size()==2,"Padded timing case lost its real operand edit");
        }
        std::vector<double> times;
        for(unsigned i=0;i<12;++i) {
            const auto start=Clock::now();const auto physical=d::compare(left,right,options);times.push_back(elapsed(start));
            require(physical.policy && physical.strict_percent<100 && d::strict_score(physical)==100,
                    "Padded timing case lost physical/logical separation");
            const auto& logical=d::scored_result(physical);
            require(logical.complete && logical.extent_confirmed && logical.rows.size()==2000 && !logical.policy,
                    "Padded timing case lost its logical scope");
            std::size_t branches=0;
            for(const auto& row:logical.rows)if(row.target && row.target->branch_row) {
                ++branches;require(row.target->branch_row==1999u && row.base && row.base->branch_row==1999u,
                                   "Padded timing case changed a branch destination");
            }
            require(branches==100,"Padded timing case lost branch rows");
            if(masked)require(logical.masked && logical.masked->target_masked_bytes==17 &&
                              logical.masked->target_assessments[0].state==d::MaskUseState::NoDifference,
                              "Padded timing case lost own mask counts or usefulness");
        }
        auto value=receipt(masked?"masked-declared-padding-policy":"declared-padding-policy",times,30,factor);
        value["target_instructions"]=2000;value["base_instructions"]=2000;value["target_padding_bytes"]=16;
        value["base_padding_bytes"]=24;value["comparison_passes"]=2;value["mask_ranges"]=masked?2:0;
        cases.push_back(std::move(value));
    }
    d::SymbolInput target;target.name="large-data";target.storage=d::Storage::ReadOnlyData;
    target.bytes.resize(1024*1024,std::byte{0});target.size=target.bytes.size();target.extent_source=d::ExtentSource::Inferred;
    auto base=target;base.bytes.resize(base.bytes.size()-16);base.size=base.bytes.size();base.extent_source=d::ExtentSource::CoffDataAllocation;
    d::CompareOptions options;options.row_limit=0;std::vector<double> times;
    for(unsigned i=0;i<12;++i) {
        const auto start=Clock::now();const auto result=d::compare(target,base,options);times.push_back(elapsed(start));
        require(result.policy && result.strict_percent<100 && d::strict_score(result)==100 &&
                !result.policy->extent_confirmed && result.policy->scored_data &&
                result.policy->scored_data->compared_bytes==base.size && result.policy->rows.empty(),
                "Large data-tail timing case lost coverage or uncertainty");
    }
    auto value=receipt("one-mib-target-tail-policy",times,100,factor);value["target_bytes"]=target.size;
    value["base_bytes"]=base.size;value["target_padding_bytes"]=16;value["comparison_passes"]=2;value["row_limit"]=0;
    cases.push_back(std::move(value));return cases;
}
Json masked_kernel(double factor)
{
    const auto left=program(false),right=program(false,false,true);
    const auto raw=d::compare(left,right);d::CompareOptions options;
    for(std::size_t i=0;i<raw.rows.size();++i) {
        const auto& row=raw.rows[i];
        if(i%10==0)options.target_masks.push_back({row.target->offset+row.target->length-1,1});
        if(row.change!=d::Change::Equal)options.target_masks.push_back({row.target->offset+1,1});
    }
    require(options.target_masks.size()==201,"Masked timing fixture changed its range count");
    std::vector<double> times;
    for(unsigned i=0;i<12;++i) {
        const auto start=Clock::now();const auto result=d::compare(left,right,options);times.push_back(elapsed(start));
        require(result.complete && result.extent_confirmed && result.strict_percent<100
            && result.masked && result.masked->strict_percent==100,"Masked timing case lost raw or effective verdict");
    }
    auto result=receipt("masked-immediate-edit",times,30,factor);
    result["target_instructions"]=2000;result["base_instructions"]=2000;result["mask_ranges"]=201;
    return result;
}
Json retained(const std::filesystem::path& directory,double factor)
{
    const auto fixture=testing::make_diff_latency_fixture(directory);
    const auto image=load_pe(fixture.image);detail::RevisionEditor editor(load_project_snapshot(fixture.project));
    const auto initializing=Clock::now();Listing listing(editor.draft(),&image);const auto listing_ms=elapsed(initializing);
    const auto object=d::load_coff(fixture.object);
    const auto start=Clock::now();const auto cold=d::project_symbol_input(editor.draft(),image,listing,"entry",{},nullptr,true);const auto cold_ms=elapsed(start);
    require(cold.references.size()==1&&cold.bytes.size()==6,"Cold retained read lost the selected scope");
    std::vector<double> times,edits;
    for(unsigned n=0;n<12;++n){
        const bool changed=n%2==0;SymbolPatch patch;patch.name=changed?"_mapped_s0":"_s0";
        const std::vector<Operation> changes{SymbolOperation{"s0",EditMode::Update,patch}};
        const auto editing=Clock::now();require(editor.apply(changes,"Latency rename").changed,"Latency edit did not change");edits.push_back(elapsed(editing));
        const auto computing=Clock::now();const auto model=editor.draft();listing.reset(model,&image);
        const auto target=d::project_symbol_input(model,image,listing,"entry",{},nullptr,true);
        const auto pair=d::select_base_pair(object,model,target);auto base=d::read_rebuilt_symbol(object,pair.index);
        d::resolve_reference_addresses(base,model);const auto result=d::compare(target,base,d::configured_options(model.diff_configuration()));
        times.push_back(elapsed(computing));
        require(result.complete&&result.extent_confirmed&&(result.strict_percent<100)==changed,"Retained latency result is stale or incomplete");
        require(model.work_stats().legacy_materializations==0&&editor.work().materializations==0,"Hot diff path materialized the project");
    }
    auto result=receipt("retained-after-adoption",times,100,factor);
    result["listing_initialization_ms"]=listing_ms;result["cold_capture_ms"]=cold_ms;result["cold_total_ms"]=listing_ms+cold_ms;
    result["cold_passed"]=!release_gate||listing_ms+cold_ms<100*factor;result["passed"]=result["passed"].get<bool>()&&result["cold_passed"].get<bool>();result["edit_ms"]=edits;result["symbols"]=editor.draft().symbols().size();
    result["references"]=editor.draft().references().size();result["contributions"]=editor.draft().contributions().size();
    result["materializations"]=editor.work().materializations;result["not_measured"]={"file refresh","GUI delivery/repaint","fold/type validation"};return result;
}
// The same project with names only: no module owns anything, so the symbol pairs by name and its
// end comes from discovery. Each edit is a new revision, so each sample builds that revision's named index.
Json no_module(const std::filesystem::path& directory,double factor)
{
    std::filesystem::create_directories(directory);const auto fixture=testing::make_diff_latency_fixture(directory);
    {
        auto project=load_project(fixture.project);project.modules.clear();project.contributions.clear();project.references.clear();
        for(auto& symbol:project.symbols){symbol.contribution_id.clear();if(symbol.kind==SymbolKind::Function)symbol.size.reset();}
        std::filesystem::remove_all(fixture.project);save_project_new(project,fixture.project);
    }
    const auto image=load_pe(fixture.image);detail::RevisionEditor editor(load_project_snapshot(fixture.project));
    const auto object=d::load_coff(fixture.object);
    const auto initializing=Clock::now();Listing listing(editor.draft(),&image);const auto listing_ms=elapsed(initializing);
    const auto start=Clock::now();
    const auto first=editor.draft();const auto first_index=detail::shared_named_index(first,image);
    const auto cold=d::ownerless_symbol_input(first,image,listing,"entry",*first_index);const auto cold_ms=elapsed(start);
    require(cold->extent=="discovered"&&cold->input.size==6&&cold->input.references.size()==1,"Cold no-module read lost the symbol's own end");
    std::vector<double> times;
    for(unsigned n=0;n<12;++n){
        const bool changed=n%2==0;SymbolPatch patch;patch.name=changed?"_mapped_s0":"_s0";
        const std::vector<Operation> changes{SymbolOperation{"s0",EditMode::Update,patch}};
        require(editor.apply(changes,"Latency rename").changed,"Latency edit did not change");
        const auto computing=Clock::now();const auto model=editor.draft();listing.reset(model,&image);
        const auto index=detail::shared_named_index(model,image);
        const auto original=d::ownerless_symbol_input(model,image,listing,"entry",*index);
        const auto pair=d::select_base_pair_by_name(object,model,original->input,"object:rebuilt.obj");
        const auto inputs=d::no_module_inputs(model,image,listing,*index,"entry",object,pair.index);
        const auto result=d::compare(inputs.original,inputs.yours,d::configured_options(model.diff_configuration()));
        times.push_back(elapsed(computing));
        require(result.complete&&(result.strict_percent<100)==changed,"No-module latency result is stale or incomplete");
        require(model.work_stats().legacy_materializations==0&&editor.work().materializations==0,"No-module diff path materialized the project");
    }
    auto result=receipt("no-module-after-edit",times,30,factor);
    result["listing_initialization_ms"]=listing_ms;result["cold_capture_ms"]=cold_ms;result["cold_total_ms"]=listing_ms+cold_ms;
    result["symbols"]=editor.draft().symbols().size();result["not_measured"]={"file refresh","GUI delivery/repaint"};return result;
}
}
int main()
{
    try{
        const auto factor=timing_scale();Json result{{"schema_version",1},{"kernel",kernel(factor)},{"masked_kernel",masked_kernel(factor)},{"padding_kernel",padding_kernel(factor)}};
        const auto root=std::filesystem::temp_directory_path()/("diffzilla-diff-latency-"+std::to_string(Clock::now().time_since_epoch().count()));
        require(std::filesystem::create_directory(root),"Cannot create latency fixture directory");
        struct Cleanup{std::filesystem::path path;~Cleanup(){std::error_code ignored;std::filesystem::remove_all(path,ignored);}} cleanup{root};
        result["retained"]=retained(root,factor);bool passed=result["retained"]["passed"].get<bool>()&&result["masked_kernel"]["passed"].get<bool>();
        result["no_module"]=no_module(root/"names-only",factor);passed&=result["no_module"]["passed"].get<bool>();
        for(const auto& row:result["kernel"])passed&=row["passed"].get<bool>();
        for(const auto& row:result["padding_kernel"])passed&=row["passed"].get<bool>();
        result["passed"]=passed;
        std::cout<<result.dump(2)<<'\n';return passed?0:1;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
