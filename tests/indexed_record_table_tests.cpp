#include "indexed_record_table.hpp"
#include "query_records.hpp"
#include "allocation_counter.hpp"
#include "diffzilla/model.hpp"
#include <atomic>
#include <iostream>
#include <map>
#include <thread>
#include <unordered_map>
#ifdef _WIN32
#include <Windows.h>
#endif
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

namespace diffzilla::detail {
struct IndexedTableInspection {
    template<class T, class Key> static void check(const IndexedRecordTable<T,Key>& table, const std::vector<T>& expected) {
        using N = typename RecordTableAccess::Node<T>;
        std::unordered_map<const N*,const N*> parents;
        std::unordered_map<const N*,std::size_t> leaves;
        const auto walk = [&](const auto& self, const N* node, const N* parent, std::size_t start) -> void {
            if (!node) return;
            if (!parents.emplace(node,parent).second) throw std::runtime_error("Duplicate node inside one table root");
            if (node->leaf()) {
                leaves.emplace(node,start);
                for (std::size_t i=0;i<node->rows().size();++i)
                    if (!(node->rows()[i]==expected.at(start+i))) throw std::runtime_error("Leaf/rank payload differs from independent vector");
            } else {
                self(self,node->children().left.get(),node,start);
                self(self,node->children().right.get(),node,start+node->children().left->count);
            }
        };
        walk(walk,RecordTableAccess::root(table.records_),nullptr,0);
        if (table.parents_.size()!=(parents.empty()?0:parents.size()-1)) throw std::runtime_error("Retired or missing parent entries");
        const N* previous=nullptr;bool first=true;
        for (const auto& entry:table.parents_.entries()) {
            const auto expected_parent=parents.find(entry.key);
            if (expected_parent==parents.end() || !expected_parent->second || expected_parent->second!=entry.value)
                throw std::runtime_error("Parent index does not describe current root");
            if (!first && !std::less<const N*>{}(previous,entry.key)) throw std::runtime_error("Parent keys are not strictly ordered");
            first=false;previous=entry.key;
        }
        if (table.ids_.size()!=expected.size()) throw std::runtime_error("Identity index cardinality differs");
        std::string_view previous_id;
        first=true;
        for (const auto& entry:table.ids_.entries()) {
            const auto found=leaves.find(entry.value.leaf);
            if (found==leaves.end() || entry.value.slot>=entry.value.leaf->rows().size())
                throw std::runtime_error("Locator references a retired leaf or invalid slot");
            const auto& row=entry.value.leaf->rows()[entry.value.slot];const auto id=table.key_(row);
            // Check provenance before reading potentially dangling key bytes.
            if (entry.key.data()!=id.data() || entry.key.size()!=id.size()) throw std::runtime_error("Identity key still borrows a retired record");
            if (!first && !(previous_id<entry.key)) throw std::runtime_error("Identity keys are not strictly ordered");
            if (!(row==expected.at(found->second+entry.value.slot))) throw std::runtime_error("Identity/rank payload differs");
            previous_id=entry.key;first=false;
        }
    }
};
}
namespace {
using namespace diffzilla;
void require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
thread_local std::size_t copies=0;
struct Row {
    std::string id,name;
    std::optional<Rva> rva;
    std::uint64_t payload=0;
    Row()=default;
    Row(const Row& row):id(row.id),name(row.name),rva(row.rva),payload(row.payload) { ++copies; }
    Row& operator=(const Row& row) { ++copies;id=row.id;name=row.name;rva=row.rva;payload=row.payload;return *this; }
    Row(Row&&) noexcept=default;
    Row& operator=(Row&&) noexcept=default;
    bool operator==(const Row& row) const { return id==row.id && name==row.name && rva==row.rva && payload==row.payload; }
};
using Indexed=detail::IndexedRecordTable<Row>;
std::vector<Row> fixture(unsigned size) {
    std::vector<Row> rows;rows.reserve(size);
    for(unsigned i=0;i<size;++i) {
        Row row;row.id=std::string(40,'i')+std::to_string(i);row.name=std::string(24,'n')+std::to_string(i%7);
        row.payload=i;if(i%3) row.rva=Rva{i%97};rows.push_back(std::move(row));
    }
    return rows;
}
// Same row storage and lookup contract, but reconstruct all revision indexes
// after every changed root. This is an intentional semantic-green/work-red control.
class Rebuilt : public std::ranges::view_interface<Rebuilt> {
    Indexed value_;
    explicit Rebuilt(Indexed value):value_(std::move(value)) {}
public:
    Rebuilt()=default;
    static Rebuilt seal(std::span<const Row> rows) { return Rebuilt(Indexed::seal(rows)); }
    const auto& inner() const noexcept { return value_; }
    const auto& records() const noexcept { return value_.records(); }
    const auto& last_work() const noexcept { return value_.last_work(); }
    std::size_t size() const noexcept { return value_.size(); }
    bool empty() const noexcept { return value_.empty(); }
    const Row& at(std::size_t i) const { return value_.at(i); }
    const Row* find(std::string_view id) const { return value_.find(id); }
    std::size_t position(std::string_view id) const { return value_.position(id); }
    template<class Value> Rebuilt replace(std::string_view id,Value&& row) const {
        if(row.id!=id) throw std::invalid_argument("Stable ID changed");
        const auto index=position(id);
        return Rebuilt(Indexed::from_records(records().replace(index,std::forward<Value>(row))));
    }
    Rebuilt insert(std::size_t index,Row row) const {
        if(row.id.empty() || find(row.id)) throw std::invalid_argument("Duplicate or empty ID");
        return Rebuilt(Indexed::from_records(records().insert(index,std::move(row))));
    }
    Rebuilt erase(std::string_view id) const { return Rebuilt(Indexed::from_records(records().erase(position(id)))); }
    Rebuilt move(std::string_view id,std::size_t to) const {
        const auto from=position(id);
        if(from==to) return Rebuilt(value_.move(id,to));
        return Rebuilt(Indexed::from_records(records().move(from,to)));
    }
    auto begin() const { return value_.begin(); }
    auto end() const { return value_.end(); }
};
#ifdef DIFFZILLA_INDEX_REBUILD_CONTROL
using Table=Rebuilt;
const Indexed& inner(const Table& table) { return table.inner(); }
#else
using Table=Indexed;
const Indexed& inner(const Table& table) { return table; }
#endif
static_assert(detail::StableRecordRange<Table,Row> && std::ranges::view<Table>);
void same(const Table& table,const std::vector<Row>& expected) {
    require(table.size()==expected.size() && std::ranges::equal(table,expected),"Iteration/payload differs from independent vector");
    detail::IndexedTableInspection::check(inner(table),expected);
    const auto stride=expected.size()<=257?1:std::max<std::size_t>(1,expected.size()/32);
    for(std::size_t i=0;i<expected.size();i+=stride) {
        require(table.position(expected[i].id)==i,"Public stable-ID rank differs from vector position");
        require(table.find(expected[i].id)==&table.at(i),"Public identity lookup does not borrow exact current record");
    }
    if(!expected.empty()) require(table.position(expected.back().id)==expected.size()-1,"Last rank differs");
    require(!table.find("absent"),"Missing identity was invented");
}
void map_oracle() {
    std::vector<std::string> keys;keys.reserve(512);
    for(unsigned i=0;i<512;++i) keys.push_back("key-"+std::to_string(i));
    detail::RecordIndex<std::string_view,unsigned> index;std::map<std::string_view,unsigned> expected;
    for(unsigned step=0;step<2048;++step) {
        const auto id=(step*97)%512;const auto key=std::string_view(keys[id]);
        if(step%3) { index=index.put(key,step);expected[key]=step; }
        else { index=index.erase(key);expected.erase(key); }
        require(index.size()==expected.size(),"Persistent key index cardinality differs from std::map");
        auto actual=index.entries().begin();
        for(const auto& [name,value]:expected) {
            require(actual->key==name && actual->value==value,"Persistent key index ordering/value differs from std::map");
            require(index.find(name) && *index.find(name)==value,"Persistent key lookup differs from std::map");++actual;
        }
    }
}
struct LiveRow {
    inline static std::atomic<std::size_t> alive=0;
    std::string id;
    unsigned value=0;
    LiveRow() { ++alive; }
    LiveRow(const LiveRow& row):id(row.id),value(row.value) { ++alive; }
    LiveRow(LiveRow&& row) noexcept:id(std::move(row.id)),value(row.value) { ++alive; }
    LiveRow& operator=(const LiveRow&)=default;
    LiveRow& operator=(LiveRow&&) noexcept=default;
    ~LiveRow() { --alive; }
    bool operator==(const LiveRow&) const=default;
};
void lifetime_plateau() {
    using Life=detail::IndexedRecordTable<LiveRow>;
    std::vector<LiveRow> input(257);
    for(unsigned i=0;i<input.size();++i) input[i].id="live-"+std::to_string(i);
    auto table=Life::seal(input);auto retained=table;
    for(unsigned step=0;step<512;++step) {
        auto row=input[step%input.size()];row.value=step;
        table=table.replace(row.id,std::move(row));
        table=table.move(input[(step+1)%input.size()].id,0);
        require(LiveRow::alive<=3*input.size()+1,"Indexed edits retained an unbounded model chain");
    }
    retained={};require(LiveRow::alive==input.size()+table.size(),"Retired indexed-reader payloads remain alive");
    std::vector<LiveRow> expected(table.begin(),table.end());
    detail::IndexedTableInspection::check(table,expected);
    expected.clear();table={};require(LiveRow::alive==input.size(),"Released indexed table left payloads alive");
    input.clear();require(LiveRow::alive==0,"Indexed storage leaked live payloads");
}
struct PathRow { std::string path;std::vector<std::string> fields;bool operator==(const PathRow&) const=default; };
struct PathKey { std::string_view operator()(const PathRow& row) const noexcept { return row.path; } };
void projected_keys() {
    std::vector<PathRow> input{{"sources.csv",{"original"}},{"aliases.csv",{"alias"}}};
    const auto table=detail::IndexedRecordTable<PathRow,PathKey>::seal(input);
    input[0].path="changed.csv";input[0].fields[0]="external mutation";
    require(table.find("sources.csv") && table.find("sources.csv")->fields[0]=="original","Projected key/value borrowed mutable input");
    auto changed=table.at(0);changed.fields[0]="edited";const auto after=table.replace("sources.csv",changed);
    changed.path="other.csv";changed.fields[0]="mutated after replace";
    require(after.find("sources.csv")->fields[0]=="edited" && table.find("sources.csv")->fields[0]=="original","Projected replacement retained a mutable alias");
    const std::vector<PathRow> expected{{"sources.csv",{"edited"}},{"aliases.csv",{"alias"}}};
    detail::IndexedTableInspection::check(after,expected);
}
void semantics() {
    lifetime_plateau();projected_keys();
    auto short_input=fixture(2);short_input[0].id="short-a";short_input[1].id="short-b";
    const auto short_table=Table::seal(short_input);
    auto short_value=short_input[0];short_value.name="Moved short ID";
    auto short_expected=short_input;short_expected[0]=short_value;
    const auto short_result=short_table.replace(short_value.id,std::move(short_value));
    same(short_result,short_expected);same(short_table,short_input);
    map_oracle();
    for(const unsigned count:{0u,1u,127u,128u,129u,257u,4096u}) {
        auto expected=fixture(count);auto table=Table::seal(expected);
        if(count) { const auto original=expected[0].name;expected[0].name="external mutation";require(table.at(0).name==original,"Seal borrowed mutable input");expected[0].name=original; }
        std::vector<std::pair<Table,std::vector<Row>>> readers;std::uint64_t random=count+1;
        for(unsigned step=0;step<64;++step) {
            if(step%16==0) readers.emplace_back(table,expected);
            random=random*6364136223846793005ull+1442695040888963407ull;
            const auto index=expected.empty()?0:static_cast<std::size_t>((random>>16)%expected.size());
            const auto kind=random%4;
            Row value;value.id="new-"+std::to_string(step);value.name="Changed";value.payload=random;
            if(expected.empty() || kind==0) { table=table.insert(index,value);expected.insert(expected.begin()+index,value); }
            else if(kind==1) { table=table.erase(expected[index].id);expected.erase(expected.begin()+index); }
            else if(kind==2) { value.id=expected[index].id;table=table.replace(value.id,value);expected[index]=value; }
            else {
                const auto to=static_cast<std::size_t>((random>>32)%expected.size());
                table=table.move(expected[index].id,to);auto row=expected[index];expected.erase(expected.begin()+index);expected.insert(expected.begin()+to,std::move(row));
            }
            same(table,expected);
        }
        table={};for(const auto& old:readers) same(old.first,old.second);
    }
    for(const bool prepend:{false,true}) {
        Table table;std::vector<Row> expected;
        for(unsigned i=0;i<1025;++i) {
            Row row;row.id="edge-"+std::to_string(i);row.payload=i;
            const auto at=prepend?0:expected.size();table=table.insert(at,row);expected.insert(expected.begin()+at,row);
            if(i%31==0) same(table,expected);
        }
        const auto retained=table;const auto original=expected;unsigned step=0;
        while(!expected.empty()) {
            const auto at=step%3==0?0:step%3==1?expected.size()/2:expected.size()-1;
            table=table.erase(expected[at].id);expected.erase(expected.begin()+at);if(step++%31==0) same(table,expected);
        }
        same(table,expected);same(retained,original);
    }
    const auto expected=fixture(257);auto table=Table::seal(expected);const auto source=table;
    for(unsigned kind=0;kind<6;++kind) {
        bool refused=false;Row row;row.id=kind==0?expected[0].id:kind==1?"changed-id":"absent";
        try {
            if(kind==0) (void)table.insert(0,row);
            if(kind==1) (void)table.replace(expected[0].id,row);
            if(kind==2) (void)table.replace("absent",row);
            if(kind==3) (void)table.erase("absent");
            if(kind==4) (void)table.move("absent",0);
            if(kind==5) (void)table.move(expected[0].id,table.size());
        } catch(const std::invalid_argument&) { refused=true; } catch(const std::out_of_range&) { refused=true; }
        require(refused && table.records().same_storage(source.records()),"Invalid named operation changed source or was accepted");same(table,expected);
    }
    auto duplicate=expected;duplicate[1].id=duplicate[0].id;bool refused=false;
    try { (void)Table::seal(duplicate); } catch(const std::invalid_argument&) { refused=true; }
    require(refused,"Duplicate sealed identities were accepted");
    auto alias_value=expected[0];alias_value.name="Moved replacement";
    auto alias_expected=expected;alias_expected[0]=alias_value;
    const auto alias_result=table.replace(alias_value.id,std::move(alias_value));
    same(alias_result,alias_expected);same(table,expected);
    copies=0;benchmark::begin_allocations();const auto noop=table.move(expected[0].id,0);const auto allocation=benchmark::end_allocations();
    require(noop.records().same_storage(table.records()) && copies==0 && allocation.calls==0 && noop.last_work().records_indexed==0,"No-op move rebuilt indexes or changed storage");
    std::atomic<bool> good=true;std::vector<std::thread> threads;
    for(unsigned worker=0;worker<8;++worker) threads.emplace_back([&,reader=table,worker] {
        try {
            for(unsigned i=0;i<128;++i) { const auto at=(i+worker)%expected.size();if(reader.position(expected[at].id)!=at) good=false; }
            auto row=expected[worker];row.name="branch";const auto branch=reader.replace(row.id,row);
            if(branch.find(row.id)->name!="branch" || reader.find(row.id)->name!=expected[worker].name) good=false;
        } catch(...) { good=false; }
    });
    for(auto& thread:threads) thread.join();require(good,"Concurrent indexes/readers/branches diverged");
    detail::QueryOrderedRecords<Row> ordered(table,[](const Row& row){return std::string_view(row.name);},[](const Row& row){return row.rva;});
    auto moved=std::move(table);require(table.empty(),"Moved-from indexed table is not empty");moved={};
    auto oracle=expected;std::sort(oracle.begin(),oracle.end(),[](const Row& a,const Row& b){return a.id<b.id;});
    const auto& ids=ordered.for_order(0);require(ids.size()==oracle.size(),"Deferred query lost owned indexed records");
    for(std::size_t i=0;i<ids.size();++i) require(*ids[i]==oracle[i],"Deferred query payload differs");
    std::cout<<"Independent key/vector, locator/edge, alias, retained, refusal, no-op, concurrency and query oracles passed\n";
}
#ifdef DIFFZILLA_INDEXED_RECORD_TABLE_FAILURES
#ifndef NDEBUG
#error Build the indexed allocation-failure gate in Release; Debug STL allocation can terminate in noexcept.
#endif
void allocation_failures() {
    const auto input=fixture(4096);const auto source=Table::seal(input);const auto original=source;
    unsigned recovered=0;
    for(unsigned kind=0;kind<5;++kind) for(const unsigned point:{0u,1u,31u,127u,258u,300u,512u}) {
        Row change;change.id=kind==2?"new-fault-id":input[2048].id;change.name=std::string(32,'f');change.payload=987;
        const auto produce=[&](Row value) {
            if(kind==0) return Table::seal(input);
            if(kind==1) return source.replace(input[2048].id,std::move(value));
            if(kind==2) return source.insert(2048,std::move(value));
            if(kind==3) return source.erase(input[2048].id);
            return source.move(input[2048].id,0);
        };
        Row value=change;bool refused=false;
        benchmark::fail_allocation_after(point);
        try { (void)produce(std::move(value)); }
        catch(const std::bad_alloc&) { refused=true; }
        catch(...) { benchmark::end_allocation_failure();throw; }
        const auto injected=benchmark::end_allocation_failure();
        require(injected && refused,"Mandatory indexed allocation refusal did not occur");
        require(source.records().same_storage(original.records()),"Indexed allocation refusal changed source storage");same(source,input);
        auto expected=input;
        if(kind==1) expected[2048]=change;
        if(kind==2) expected.insert(expected.begin()+2048,change);
        if(kind==3) expected.erase(expected.begin()+2048);
        if(kind==4) { auto row=expected[2048];expected.erase(expected.begin()+2048);expected.insert(expected.begin(),std::move(row)); }
        same(produce(Row{change}),expected);++recovered;
    }
    require(recovered==35,"Indexed allocation failure coverage changed");
    std::cout<<"Indexed allocation failure recovery passed: 35 cases\n";
}
#endif
bool work() {
    bool bounded=true;
    for(const unsigned count:{129u,4096u,65536u,1048576u}) {
        const auto input=fixture(count);copies=0;benchmark::begin_allocations();const auto source=Table::seal(input);const auto seal=benchmark::end_allocations();
        require(copies==count,"Indexed seal copied data records more than once");
        std::cout<<"{\"rows\":"<<count<<",\"phase\":\"seal\",\"bytes\":"<<seal.requested_bytes<<",\"calls\":"<<seal.calls<<"}\n"<<std::flush;
        same(source,input);
        const auto mid=count/2;
        for(unsigned kind=0;kind<4;++kind) {
            Row value;value.id=kind==1?"inserted":input[mid].id;value.name="replacement";value.payload=123;
            auto expected=input;
            if(kind==0) expected[mid]=value;
            if(kind==1) expected.insert(expected.begin()+mid,value);
            if(kind==2) expected.erase(expected.begin()+mid);
            if(kind==3) { auto row=expected[mid];expected.erase(expected.begin()+mid);expected.insert(expected.begin(),std::move(row)); }
            copies=0;benchmark::begin_allocations();
            const auto result=kind==0?source.replace(input[mid].id,std::move(value)):kind==1?source.insert(mid,std::move(value)):
                kind==2?source.erase(input[mid].id):source.move(input[mid].id,0);
            const auto allocation=benchmark::end_allocations();const auto copied=copies;const auto stats=result.last_work();
            same(result,expected);require(source.at(mid)==input[mid],"Measured operation mutated source");
            bounded=bounded && copied<=1024 && allocation.requested_bytes<=8*1024*1024 && stats.records_indexed<=2048 && stats.nodes_examined<=4096;
            std::cout<<"{\"rows\":"<<count<<",\"operation\":"<<kind<<",\"copies\":"<<copied
                <<",\"bytes\":"<<allocation.requested_bytes<<",\"calls\":"<<allocation.calls
                <<",\"nodes_examined\":"<<stats.nodes_examined<<",\"records_indexed\":"<<stats.records_indexed
                <<",\"identity_updates\":"<<stats.identity_updates<<",\"parent_updates\":"<<stats.parent_updates
                <<",\"rank_steps\":"<<stats.rank_steps<<"}\n"<<std::flush;
        }
    }
    return bounded;
}
}
int main() {
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
#endif
#ifdef _MSC_VER
    _CrtSetReportMode(_CRT_ASSERT,_CRTDBG_MODE_FILE);_CrtSetReportFile(_CRT_ASSERT,_CRTDBG_FILE_STDERR);
    _set_abort_behavior(0,_WRITE_ABORT_MSG|_CALL_REPORTFAULT);
#endif
    try {
        semantics();
#ifdef DIFFZILLA_INDEXED_RECORD_TABLE_FAILURES
        allocation_failures();
#endif
        const auto bounded=work();
        std::cout<<"All complete index/payload/order oracles passed\n"<<std::flush;
        require(bounded,"Named updates still rebuild project-wide identity/parent indexes");
        std::cout<<"Bounded named immutable table updates passed\n";return 0;
    } catch(const std::exception& error) { benchmark::end_allocations();std::cerr<<error.what()<<'\n';return 1; }
}
