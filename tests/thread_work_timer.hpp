#pragma once
#include <cstdint>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#pragma push_macro("pascal")
#include <windows.h>
#pragma pop_macro("pascal")
#else
#include <time.h>
#endif
namespace diffzilla::testing {
// CPU used by this thread excludes time that other test processes own the CPU.
class ThreadWorkTimer {
    std::uint64_t start_=now();
    static std::uint64_t now() {
#ifdef _WIN32
        FILETIME created{},ended{},kernel{},user{};
        if(!GetThreadTimes(GetCurrentThread(),&created,&ended,&kernel,&user))throw std::runtime_error("Cannot measure thread work");
        const auto ticks=[](FILETIME time){return(std::uint64_t(time.dwHighDateTime)<<32)|time.dwLowDateTime;};
        return(ticks(kernel)+ticks(user))*100;
#else
        timespec time{};if(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&time)!=0)throw std::runtime_error("Cannot measure thread work");
        return std::uint64_t(time.tv_sec)*1000000000+time.tv_nsec;
#endif
    }
public:
    void restart(){start_=now();}
    double elapsed()const{return double(now()-start_)/1000000.0;}
};
}
