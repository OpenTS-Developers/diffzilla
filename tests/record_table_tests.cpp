#include "record_table.hpp"
#include "query_records.hpp"
#include "allocation_counter.hpp"
#include "diffzilla/project.hpp"
#include <atomic>
#include <iostream>
#include <numeric>
#include <thread>
#include <tuple>

namespace diffzilla::detail {
// Inspect invariants independently of the implementation's cached metadata.
struct RecordTableInspection {
    template<class T> static void check(const RecordTable<T>& table) {
        const auto walk = [&](const auto& self, const auto& node) -> std::pair<std::size_t, unsigned> {
            if (!node) return {0,0};
            std::size_t count; unsigned height;
            if (node->leaf()) {
                count=node->rows().size();height=1;
                if (!count || count>128) throw std::runtime_error("Invalid leaf occupancy");
            } else {
                const auto& c=node->children();
                if (!c.left || !c.right) throw std::runtime_error("Unary branch retained");
                const auto left=self(self,c.left),right=self(self,c.right);
                count=left.first+right.first;height=1+std::max(left.second,right.second);
                if (left.second>right.second+1 || right.second>left.second+1) throw std::runtime_error("Unbalanced table");
            }
            if(count!=node->count || height!=node->height) throw std::runtime_error("Incorrect cached tree metadata");
            const auto* rightmost=node.get();
            while(!rightmost->leaf()) rightmost=rightmost->children().right.get();
            if(node->last!=&rightmost->rows().back()) throw std::runtime_error("Cached boundary does not belong to current subtree");
            return {count,height};
        };
        walk(walk,table.root_);
    }
};
}
namespace {
using namespace diffzilla;
void require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
thread_local std::size_t copies=0;
thread_local int copy_budget=-1;
struct CopyFailure {};
void copied() { ++copies;if(copy_budget==0) throw CopyFailure{};if(copy_budget>0) --copy_budget; }
struct Row {
    std::string id,name;
    std::optional<Rva> rva;
    std::uint64_t payload=0;
    Row()=default;
    Row(const Row& r):id(r.id),name(r.name),rva(r.rva),payload(r.payload) { copied(); }
    Row& operator=(const Row& r) { copied();id=r.id;name=r.name;rva=r.rva;payload=r.payload;return *this; }
    Row(Row&&) noexcept=default;
    Row& operator=(Row&&) noexcept=default;
    bool operator==(const Row& r) const { return std::tie(id,name,rva,payload)==std::tie(r.id,r.name,r.rva,r.payload); }
};
std::vector<Row> fixture(std::size_t size) {
    std::vector<Row> rows;rows.reserve(size);
    for(std::size_t i=0;i<size;++i) {
        Row r;r.id=std::string(40,'i')+std::to_string(i);r.name=std::string(24,'n')+std::to_string(i%7);
        if(i%3) r.rva=Rva{static_cast<std::uint32_t>(i%97)};
        r.payload=i;rows.push_back(std::move(r));
    }
    return rows;
}
// Independent immutable flat-vector implementation for the intentional red gate.
class Flat : public std::ranges::view_interface<Flat> {
    std::shared_ptr<const std::vector<Row>> rows_;
    const std::vector<Row>& rows() const { static const std::vector<Row> empty;return rows_?*rows_:empty; }
    explicit Flat(std::vector<Row> rows):rows_(std::make_shared<const std::vector<Row>>(std::move(rows))) {}
public:
    Flat()=default;
    static Flat seal(std::span<const Row> rows) { return Flat({rows.begin(),rows.end()}); }
    std::size_t size() const { return rows().size(); }
    bool empty() const { return rows().empty(); }
    template<class Predicate> std::size_t partition_point(Predicate predicate) const {
        return static_cast<std::size_t>(std::partition_point(rows().begin(),rows().end(),predicate)-rows().begin());
    }
    bool same_storage(const Flat& other) const { return rows_==other.rows_; }
    const Row& at(std::size_t i) const { return rows().at(i); }
    auto begin() const { return rows().begin(); }
    auto end() const { return rows().end(); }
    Flat replace(std::size_t i,Row r) const { auto v=rows();v.at(i)=std::move(r);return Flat(std::move(v)); }
    Flat insert(std::size_t i,Row r) const {
        if(i>size()) throw std::out_of_range("insert");
        auto v=rows();v.insert(v.begin()+static_cast<std::ptrdiff_t>(i),std::move(r));return Flat(std::move(v));
    }
    Flat erase(std::size_t i) const {
        if(i>=size()) throw std::out_of_range("erase");
        auto v=rows();v.erase(v.begin()+static_cast<std::ptrdiff_t>(i));return Flat(std::move(v));
    }
    Flat move(std::size_t from,std::size_t to) const {
        if(from>=size() || to>=size()) throw std::out_of_range("move");
        if(from==to) return *this;
        auto v=rows();
        if(from<to) std::rotate(v.begin()+from,v.begin()+from+1,v.begin()+to+1);
        else std::rotate(v.begin()+to,v.begin()+from,v.begin()+from+1);
        return Flat(std::move(v));
    }
};
#ifdef DIFFZILLA_RECORD_TABLE_COPY_CONTROL
using Table=Flat;
#else
using Table=detail::RecordTable<Row>;
#endif
static_assert(detail::StableRecordRange<Table,Row> && std::ranges::view<Table>);
template<class T> void structure(const T&) {}
template<class T> void structure(const detail::RecordTable<T>& t) { detail::RecordTableInspection::check(t); }
void same(const Table& table,const std::vector<Row>& expected) {
    require(table.size()==expected.size(),"Table size differs from vector oracle");
    std::size_t i=0;
    for(const auto& row:table) { require(row==expected.at(i) && table.at(i)==row,"Ordered payload differs from vector oracle");++i; }
    require(i==expected.size(),"Iteration ended early");structure(table);
}
struct LiveRow {
    inline static std::atomic<std::size_t> alive=0;
    unsigned value=0;
    LiveRow() { ++alive; }
    LiveRow(const LiveRow& r):value(r.value) { ++alive; }
    LiveRow(LiveRow&& r) noexcept:value(r.value) { ++alive; }
    LiveRow& operator=(const LiveRow&)=default;
    LiveRow& operator=(LiveRow&&) noexcept=default;
    ~LiveRow() { --alive; }
};
void released_owners() {
    using Owned=detail::RecordTable<LiveRow>;
    std::vector<LiveRow> input(257);
    auto table=Owned::seal(input);auto retained=table;
    for(unsigned i=0;i<2048;++i) {
        LiveRow changed;changed.value=i;
        table=table.replace(i%table.size(),std::move(changed));
        table=table.insert(i%table.size(),LiveRow{}).erase((i+1)%table.size());
        table=table.move(0,table.size()-1);
        require(LiveRow::alive<=3*input.size()+1,"Repeated edits retained an unbounded model chain");
    }
    retained={};
    require(LiveRow::alive==input.size()+table.size(),"Released reader left old record owners alive");
    table={};require(LiveRow::alive==input.size(),"Released table left record owners alive");
    input.clear();require(LiveRow::alive==0,"Immutable record storage leaked live payloads");
}
void adversarial() {
    released_owners();
    for(const bool prepend:{false,true}) {
        Table table;std::vector<Row> expected;
        for(unsigned i=0;i<2049;++i) {
            Row row;row.id="edge-"+std::to_string(i);row.payload=i;
            const auto position=prepend?0:expected.size();
            table=table.insert(position,row);expected.insert(expected.begin()+position,row);
            structure(table);if(i%31==0) same(table,expected);
        }
        auto retained=table;const auto original=expected;
        unsigned step=0;
        while(!expected.empty()) {
            const auto position=step%3==0?0:step%3==1?expected.size()/2:expected.size()-1;
            table=table.erase(position);expected.erase(expected.begin()+position);
            structure(table);if(step++%31==0) same(table,expected);
        }
        require(table.empty() && table.begin()==table.end(),"Complete deletion retained rows");same(retained,original);
        auto moved=std::move(retained);require(retained.empty(),"Move construction retained the source root");
        retained=std::move(moved);require(moved.empty(),"Move assignment retained the source root");same(retained,original);
    }
    const auto expected=fixture(129);const auto source=Table::seal(expected);
    for(const unsigned from:{0u,1u,63u,64u,127u,128u}) for(const unsigned to:{0u,1u,63u,64u,127u,128u}) {
        auto oracle=expected;auto row=oracle[from];oracle.erase(oracle.begin()+from);oracle.insert(oracle.begin()+to,std::move(row));
        same(source.move(from,to),oracle);same(source,expected);
    }
    std::vector<CsvDocument> input{{"sources.csv",{"id","path"},{{"source","original"}}}};
    const auto sealed=detail::RecordTable<CsvDocument>::seal(input);
    input[0].header[0]="changed";input[0].rows[0][1]="changed";
    require(sealed.at(0).header[0]=="id" && sealed.at(0).rows[0][1]=="original","Seal retained a nested mutable input alias");
}
void semantics() {
    adversarial();
    for(const unsigned population:{0u,1u,2u,63u,64u,127u,128u,129u,255u,256u,257u,4096u}) {
        auto expected=fixture(population);auto table=Table::seal(expected);
        if(population) { auto original=expected[0];expected[0].name="external mutation";require(table.at(0)==original,"Seal retained mutable input");expected[0]=std::move(original); }
        std::vector<std::pair<Table,std::vector<Row>>> retained;
        std::uint64_t random=population+1;
        for(unsigned step=0;step<512;++step) {
            if(step%97==0) retained.emplace_back(table,expected);
            random=random*6364136223846793005ull+1442695040888963407ull;
            const auto kind=static_cast<unsigned>(random%4);
            const auto index=expected.empty()?0:static_cast<std::size_t>((random>>16)%expected.size());
            Row value;value.id="new-"+std::to_string(step);value.name="changed";value.payload=random;
            if(expected.empty() || kind==0) { table=table.insert(index,value);expected.insert(expected.begin()+index,value); }
            else if(kind==1) { table=table.erase(index);expected.erase(expected.begin()+index); }
            else if(kind==2) { table=table.replace(index,value);expected[index]=value; }
            else {
                const auto to=static_cast<std::size_t>((random>>32)%expected.size());
                table=table.move(index,to);auto moved=expected[index];expected.erase(expected.begin()+index);expected.insert(expected.begin()+to,std::move(moved));
            }
            same(table,expected);
        }
        table=Table{};
        for(const auto& old:retained) same(old.first,old.second);
    }
    auto expected=fixture(257);auto table=Table::seal(expected);const auto stable=table;
    for(unsigned kind=0;kind<4;++kind) {
        bool refused=false;
        try {
            if(kind==0) (void)table.replace(table.size(),Row{});
            if(kind==1) (void)table.insert(table.size()+1,Row{});
            if(kind==2) (void)table.erase(table.size());
            if(kind==3) (void)table.move(0,table.size());
        } catch(const std::out_of_range&) { refused=true; }
        require(refused && table.same_storage(stable),"Invalid operation changed root or was accepted");same(table,expected);
    }
    for(const int budget:{0,31,127}) for(unsigned kind=0;kind<4;++kind) {
        bool refused=false;copy_budget=budget;
        try {
            if(kind==0) (void)table.replace(128,Row{});
            if(kind==1) (void)table.insert(128,Row{});
            if(kind==2) (void)table.erase(128);
            if(kind==3) (void)table.move(128,0);
        } catch(const CopyFailure&) { refused=true; }
        copy_budget=-1;
        require(refused && table.same_storage(stable),"Throwing copy changed retained root");same(table,expected);
    }
    copies=0;benchmark::begin_allocations();const auto noop=table.move(128,128);const auto traffic=benchmark::end_allocations();
    require(noop.same_storage(table) && copies==0 && traffic.calls==0,"Identity move allocated or changed storage");
    std::atomic<bool> good=true;std::vector<std::thread> readers;
    for(unsigned worker=0;worker<8;++worker) readers.emplace_back([&,root=table,worker] {
        try {
            for(unsigned i=0;i<512;++i) if(!(root.at((i+worker)%root.size())==expected[(i+worker)%expected.size()])) good=false;
            Row r;r.id="private";const auto changed=root.replace(worker,std::move(r));
            if(changed.at(worker).id!="private" || root.at(worker).id!=expected[worker].id) good=false;
        } catch(...) { good=false; }
    });
    for(auto& thread:readers) thread.join();require(good,"Concurrent retained readers/branches diverged");
    detail::QueryOrderedRecords<Row> ordered(table,[](const Row& r){return std::string_view(r.name);},[](const Row& r){return r.rva;});
    table=Table{};
    auto oracle=expected;std::sort(oracle.begin(),oracle.end(),[](const Row& a,const Row& b){return a.id<b.id;});
    const auto& order=ordered.for_order(0);require(order.size()==oracle.size(),"Deferred owned view lost rows");
    for(std::size_t i=0;i<oracle.size();++i) require(*order[i]==oracle[i],"Deferred owned view lost retained payload");
    std::cout<<"Independent vector, retained lifetime, alias, refusal, no-op, concurrency and deferred query checks passed\n";
}
#ifdef DIFFZILLA_RECORD_TABLE_FAILURES
#ifndef NDEBUG
#error Build the allocation failure gate in Release; Debug STL allocation can terminate in noexcept.
#endif
void allocation_failures() {
    const auto input=fixture(4096);const auto source=Table::seal(input);const auto original=source;
    Row change;change.id="fault-value";change.name="fault replacement";change.payload=987;
    unsigned recovered=0;
    for(unsigned kind=0;kind<5;++kind) for(const unsigned point:{0u,1u,2u,31u,127u,258u}) {
        const auto produce=[&](Row value) {
            if(kind==0) return Table::seal(input);
            if(kind==1) return source.replace(2048,std::move(value));
            if(kind==2) return source.insert(2048,std::move(value));
            if(kind==3) return source.erase(2048);
            return source.move(2048,0);
        };
        Row value=change;bool refused=false;
        benchmark::fail_allocation_after(point);
        try { (void)produce(std::move(value)); }
        catch(const std::bad_alloc&) { refused=true; }
        catch(...) { benchmark::end_allocation_failure();throw; }
        const auto injected=benchmark::end_allocation_failure();
        require(injected && refused,"Required allocation refusal point was not exercised");
        require(source.same_storage(original),"Allocation refusal changed source root");same(source,input);
        auto expected=input;
        if(kind==1) expected[2048]=change;
        if(kind==2) expected.insert(expected.begin()+2048,change);
        if(kind==3) expected.erase(expected.begin()+2048);
        if(kind==4) { auto row=expected[2048];expected.erase(expected.begin()+2048);expected.insert(expected.begin(),std::move(row)); }
        same(produce(Row{change}),expected);++recovered;
    }
    require(recovered==30,"Allocation failure recovery coverage changed");
    std::cout<<"Immutable table allocation failure recovery passed: 30 cases\n";
}
#endif
bool bounded_work() {
    bool bounded=true;
    for(const unsigned population:{128u,4096u,65536u,1048576u}) {
        const auto input=fixture(population);copies=0;benchmark::begin_allocations();
        const auto table=Table::seal(input);const auto seal=benchmark::end_allocations();const auto seal_copies=copies;
        require(seal_copies==population && std::ranges::equal(table,input),"Copying seal changed input or duplicated record copies");
        structure(table);
        std::cout<<"{\"rows\":"<<population<<",\"phase\":\"seal\",\"copies\":"<<seal_copies
            <<",\"bytes\":"<<seal.requested_bytes<<",\"calls\":"<<seal.calls<<"}\n"<<std::flush;
        for(const std::size_t bound:{std::size_t{0},std::size_t{1},std::size_t{128},std::size_t{population/2},std::size_t{population},std::size_t{population}+1}) {
            std::size_t examined=0;copies=0;benchmark::begin_allocations();
            const auto found=table.partition_point([&](const Row& row) { ++examined;return row.payload<bound; });
            const auto lookup=benchmark::end_allocations();
            require(found==std::min(bound,std::size_t{population}) && examined<=2*std::numeric_limits<std::size_t>::digits,
                "Partition lookup differs from independently known prefix");
            require(copies==0 && lookup.calls==0,"Partition lookup copied rows or allocated");
        }
        const auto mid=population/2;
        Row change;change.id="bounded";change.name=std::string(24,'x');change.payload=77;
        for(unsigned kind=0;kind<4;++kind) {
            Row value=change;copies=0;benchmark::begin_allocations();
            auto result=kind==0?table.replace(mid,std::move(value)):kind==1?table.insert(mid,std::move(value)):
                kind==2?table.erase(mid):table.move(population/3,2*population/3);
            const auto allocation=benchmark::end_allocations();const auto copied_rows=copies;
            const auto count=population+(kind==1?1:0)-(kind==2?1:0);
            require(result.size()==count,"Measured operation changed size incorrectly");
            std::size_t index=0;
            for(const auto& row:result) {
                const Row* expected=nullptr;
                if(kind==0) expected=index==mid?&change:&input[index];
                if(kind==1) expected=index==mid?&change:&input[index-(index>mid)];
                if(kind==2) expected=&input[index+(index>=mid)];
                if(kind==3) {
                    const auto from=population/3,to=2*population/3;
                    expected=&input[index==to?from:index>=from&&index<to?index+1:index];
                }
                require(row==*expected,"Measured result differs from independent full payload oracle");++index;
            }
            structure(result);require(table.at(mid)==input[mid],"Measured operation changed retained source");
            bounded=bounded && copied_rows<=1024 && allocation.requested_bytes<=262144;
            std::cout<<"{\"rows\":"<<population<<",\"operation\":"<<kind<<",\"copies\":"<<copied_rows
                <<",\"bytes\":"<<allocation.requested_bytes<<",\"calls\":"<<allocation.calls<<"}\n"<<std::flush;
        }
    }
    return bounded;
}
}
int main() {
    try {
        semantics();
#ifdef DIFFZILLA_RECORD_TABLE_FAILURES
        allocation_failures();
#endif
        const auto bounded=bounded_work();
        std::cout<<"All semantic and complete measured result oracles passed\n"<<std::flush;
        require(bounded,"Record updates still copy or allocate with table population");
        std::cout<<"Bounded immutable table update work passed\n";return 0;
    } catch(const std::exception& error) { copy_budget=-1;benchmark::end_allocations();std::cerr<<error.what()<<'\n';return 1; }
    catch(...) { copy_budget=-1;benchmark::end_allocations();std::cerr<<"Unexpected copy failure\n";return 1; }
}
