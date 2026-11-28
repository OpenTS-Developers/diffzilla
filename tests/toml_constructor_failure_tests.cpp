#include "toml.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#include <map>
#include <memory>
#include <type_traits>
#ifdef _DEBUG
#error Run constructor allocation injection only in Release.
#endif
namespace {
using Map=std::map<toml::key,std::unique_ptr<toml::node>,std::less<>>;
static_assert(std::is_nothrow_default_constructible_v<toml::table> == std::is_nothrow_default_constructible_v<Map>);
static_assert(std::is_nothrow_move_constructible_v<toml::table> == std::is_nothrow_move_constructible_v<Map>);
void require(bool valid,const char* message) {if(!valid) throw std::runtime_error(message);}
}
int main() {
    try {
        using namespace diffzilla::benchmark;
        begin_allocations();{toml::table candidate;}
        const auto defaults=end_allocations();
        const toml::table expected{{"answer",42},{"name","Retained table value"}};
        auto input=expected;
        begin_allocations();{toml::table moved(std::move(input));}
        const auto moves=end_allocations();
        std::uint64_t recovered=0;
        for(unsigned kind=0;kind<2;++kind) {
            const auto count=kind?moves.calls:defaults.calls;
            for(std::uint64_t point=0;point<count;++point) {
                input=expected;fail_allocation_after(point);bool refused=false;
                try {
                    if(kind) {toml::table candidate(std::move(input));}
                    else {toml::table candidate;}
                } catch(const std::bad_alloc&) {refused=true;}
                catch(...) {end_allocation_failure();throw;}
                const bool injected=end_allocation_failure();require(refused && injected,"Constructor did not propagate a mandatory allocation failure");
                require(input==expected,"Failed constructor changed source values");
                toml::table retry(std::move(input));require(retry==expected,"Constructor retry changed values");
                ++recovered;
            }
        }
        for(const bool named:{false,true}) {
            const std::string_view text="answer = 42\nname = 'Retained parse value'\n";
            const std::string_view path=named?"fixture/retained-source.toml":"";
            begin_allocations();{auto parsed=toml::parse(text,path);}
            const auto parse_work=end_allocations();
            for(std::uint64_t point=0;point<parse_work.calls;++point) {
                fail_allocation_after(point);bool refused=false;
                try {auto parsed=toml::parse(text,path);}
                catch(const std::bad_alloc&) {refused=true;}
                catch(...) {end_allocation_failure();throw;}
                const bool injected=end_allocation_failure();
                require(refused && injected,"Parse allocation failure did not propagate");
                const auto retry=toml::parse(text,path);
                require(retry["answer"].value_or(0)==42 && retry["name"].value_or(std::string_view{})=="Retained parse value",
                    "Parse retry changed values");
                ++recovered;
            }
            std::cout<<"TOML parse allocation recovery named="<<named<<" cases="<<parse_work.calls<<'\n';
        }
        std::cout<<"TOML constructor allocation recovery: "<<recovered<<" cases; default requests="<<defaults.calls
            <<" move requests="<<moves.calls<<'\n';return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
