#include "record_table_experiment.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <atomic>
#include <iostream>
#include <ranges>
#include <string>
#include <stdexcept>
#include <thread>
#ifdef _WIN32
#include <Windows.h>
#endif
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

namespace {
thread_local std::size_t copies = 0;
struct Record {
    std::size_t key = 0;
    std::string name;
    Record() = default;
    explicit Record(std::size_t k) : key(k), name(64, static_cast<char>('a' + k % 26)) {}
    Record(const Record& other) : key(other.key), name(other.name) { ++copies; }
    Record& operator=(const Record& other) { key=other.key; name=other.name; ++copies; return *this; }
    Record(Record&&) noexcept = default;
    Record& operator=(Record&&) noexcept = default;
    bool operator==(const Record&) const = default;
};
#ifdef FLAT_CONTROL
template<class T> using Table = diffzilla::experiment::FlatTable<T>;
#else
template<class T> using Table = diffzilla::experiment::RecordTable<T>;
#endif
static_assert(std::ranges::forward_range<const Table<Record>>);
static_assert(std::is_same_v<std::ranges::range_reference_t<const Table<Record>>, const Record&>);
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
std::vector<Record> records(std::size_t count) {
    std::vector<Record> result; result.reserve(count);
    for (std::size_t i=0; i<count; ++i) result.emplace_back(i);
    return result;
}
void equivalent(const Table<Record>& table, const std::vector<Record>& oracle) {
    require(table.size()==oracle.size(), "Size differs from independent vector");
    require(std::ranges::equal(table,oracle), "Record ordering or values differ");
    for (std::size_t i=0;i<oracle.size();++i) require(table.at(i)==oracle[i], "Indexed record differs");
}
void semantics() {
    for (const std::size_t size : {0u,1u,127u,128u,129u,4096u,4097u,131073u}) {
        auto input=records(size); const auto original=input;
        auto table=Table<Record>::seal(input);
        if (size) input[0].name="escaped input change";
        equivalent(table,original);
        bool refused=false;
        try { table.at(size); } catch(const std::out_of_range&) { refused=true; }
        require(refused,"Out of range read accepted");
        refused=false;
        try { table.replace(size,Record{}); } catch(const std::out_of_range&) { refused=true; }
        require(refused,"Out of range replacement accepted");
        if (!size) continue;
        auto oracle=original; const auto retained=table;
        for (const auto index : {std::size_t{0},size/2,size-1}) {
            Record changed=oracle[index]; changed.name="Changed record";
            table=table.replace(index,changed); oracle[index]=changed;
            equivalent(table,oracle); equivalent(retained,original);
        }
        auto moved=std::move(table); equivalent(moved,oracle);
        require(table.empty() && table.begin()==table.end(), "Moved-from table is not empty");
        table={}; equivalent(retained,original);
    }
    auto input=records(4097); auto stable=Table<Record>::seal(input);
    std::atomic<bool> failed=false;
    std::vector<std::thread> readers;
    for (unsigned t=0;t<4;++t) readers.emplace_back([stable,&failed] {
        for (unsigned i=0;i<100;++i) if (stable.at(i*37).key!=i*37) failed=true;
    });
    auto changed=stable;
    for (unsigned i=0;i<100;++i) { auto record=changed.at(i);record.name="Edited";changed=changed.replace(i,record); }
    for (auto& reader:readers) reader.join();
    require(!failed,"Concurrent immutable reader changed"); equivalent(stable,input);
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
    for (unsigned boundary=0;boundary<8;++boundary) {
        auto value=stable.at(2048); value.name="Retry";
        diffzilla::benchmark::fail_allocation_after(boundary);
        bool refused=false;
        try { auto discarded=stable.replace(2048,value); }
        catch(const std::bad_alloc&) { refused=true; }
        const auto injected=diffzilla::benchmark::end_allocation_failure();
        require(refused && injected,"Requested allocation boundary was not exercised");
        equivalent(stable,input);
        const auto retry=stable.replace(2048,value);
        auto expected=input; expected[2048]=value; equivalent(retry,expected);
        require(retry.at(2048).name=="Retry" && stable.at(2048).name==input[2048].name,"Failed replacement cannot retry exactly");
        std::cout << "Injected boundary refused and retried: " << boundary << '\n';
    }
#endif
    std::cout << "Independent ordering, boundary, alias, retention, concurrency and refusal checks passed\n";
}
}
int main() {
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE); _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE); _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        semantics(); bool bounded=true;
        for (const std::size_t size : {64u,4096u,65536u,1048576u}) {
            auto input=records(size);
            diffzilla::benchmark::begin_allocations();
            auto table=Table<Record>::seal(input);
            const auto sealing=diffzilla::benchmark::end_allocations();
            auto value=table.at(size/2); value.name="Changed";
            copies=0; diffzilla::benchmark::begin_allocations();
            const auto updated=table.replace(size/2,value);
            const auto allocations=diffzilla::benchmark::end_allocations();
            const auto cloned=copies;
            require(updated.at(size/2).name=="Changed" && table.at(size/2)==input[size/2],"Measured replacement changed retained input");
            // At most one 128-record leaf plus the by-value argument. No global copy.
            bounded=bounded && cloned<=129 && allocations.requested_bytes<=65536;
            if (size>128) bounded=bounded && &table.at(0)==&updated.at(0);
            std::cout << "{\"records\":" << size << ",\"record_copies\":" << cloned
                << ",\"sealing_bytes\":" << sealing.requested_bytes << ",\"requested_bytes\":" << allocations.requested_bytes << "}\n" << std::flush;
        }
        require(bounded,"Single update copied project-sized record storage");
        std::cout << "Bounded immutable replacement gate passed\n";return 0;
    } catch(const std::exception& error) {
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
        diffzilla::benchmark::end_allocation_failure();
#endif
        std::cerr << error.what() << '\n';return 1;
    }
}
