#include "allocation_counter.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include <iostream>
#include <stdexcept>
#include <cstdio>
#include <exception>
#include <cstdlib>
#ifdef _MSC_VER
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")
#endif
#ifdef _DEBUG
#error Run allocation injection in Release only.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace {
void diagnose() noexcept {
    end_allocation_failure();end_allocations();
#ifdef _MSC_VER
    const auto process=GetCurrentProcess();
    if(SymInitialize(process,nullptr,TRUE)) {
        void* frames[48];const auto count=CaptureStackBackTrace(0,48,frames,nullptr);
        alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO)+1024]{};
        auto* symbol=reinterpret_cast<SYMBOL_INFO*>(storage);symbol->SizeOfStruct=sizeof(SYMBOL_INFO);symbol->MaxNameLen=1024;
        for(unsigned n=0;n<count;++n){DWORD64 displacement=0;if(SymFromAddr(process,reinterpret_cast<DWORD64>(frames[n]),&displacement,symbol))std::fprintf(stderr,"%s + 0x%llx\n",symbol->Name,static_cast<unsigned long long>(displacement));}
        SymCleanup(process);
    }
#endif
    std::_Exit(134);
}

void require(bool value,const std::string& message){if(!value)throw std::runtime_error(message);}
void faulted_object_index_is_not_published() {
    const auto config=parse_diff_configuration({{"diff.toml",
        "schema_version=2\n[objects.\"folder/first\"]\nsource='first-source.cpp'\ncomplete=true\n"
        "[objects.\"folder/second\"]\nsource='second-source.cpp'\ncomplete=false\n"}});
    const auto reset=[] { (void)settings_for_object({},"unused","reset.obj"); };
    reset();begin_allocations();
    (void)settings_for_object(config,"first-id","folder/first.obj");
    const auto count=end_allocations().calls;
    require(count>0,"No allocations in object settings index");
    for(std::uint64_t at=0;at<count;++at) {
        reset();fail_allocation_after(at);
        try {(void)settings_for_object(config,"first-id","folder/first.obj");}
        catch(const std::bad_alloc&) {}
        (void)end_allocation_failure();
        const auto first=settings_for_object(config,"first-id","folder/first.obj");
        const auto second=settings_for_object(config,"second-id","folder/second.obj");
        require(first && first->source_path=="first-source.cpp" && first->complete,
            "First object settings lost after allocation "+std::to_string(at));
        require(second && second->source_path=="second-source.cpp" && !second->complete,
            "Second object settings lost after allocation "+std::to_string(at));
    }
    std::cout<<"object settings index: "<<count<<" refusal positions\n";
}
}
int main(){std::set_terminate(diagnose);try{faulted_object_index_is_not_published();return 0;}catch(const std::exception& e){(void)end_allocation_failure();std::cerr<<e.what()<<'\n';return 1;}}
