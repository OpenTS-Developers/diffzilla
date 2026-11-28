#include "diffzilla/query.hpp"
#include "query_records.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <span>

namespace {
using namespace diffzilla;
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
std::vector<ProjectSymbol> fixture()
{
    std::vector<ProjectSymbol> rows;
    for (unsigned i=0; i<4096; ++i) {
        ProjectSymbol row;
        row.id=std::string(80,'i')+std::to_string(4096-i);
        row.name="Name "+std::to_string(i%7);
        if (i%3) row.rva=Rva{i%101};
        rows.push_back(std::move(row));
    }
    return rows;
}
std::array<std::vector<std::string>,3> oracles(const std::vector<ProjectSymbol>& rows)
{
    std::array<std::vector<std::string>,3> expected;
    std::vector<const ProjectSymbol*> sorted;
    for (const auto& row:rows) sorted.push_back(&row);
    for (unsigned order=0;order<3;++order) {
        std::sort(sorted.begin(),sorted.end(),[&](const auto* a,const auto* b) {
            if (order==1 && a->name!=b->name) return a->name<b->name;
            if (order==2) {
                if (a->rva.has_value()!=b->rva.has_value()) return a->rva.has_value();
                if (a->rva && a->rva->value!=b->rva->value) return a->rva->value<b->rva->value;
            }
            return a->id<b->id;
        });
        for (const auto* row:sorted) expected[order].push_back(row->id);
    }
    return expected;
}
void exact(const std::vector<const ProjectSymbol*>& actual,const std::vector<std::string>& expected)
{
    require(actual.size()==expected.size(),"Prepared order lost records");
    for (std::size_t i=0;i<expected.size();++i)
        require(actual[i]->id==expected[i],"Prepared order differs from independent oracle");
}
}
int main()
{
    try {
        const auto rows=fixture(); const auto expected=oracles(rows); bool bounded=true;
        for (unsigned requested=0;requested<3;++requested) {
            std::size_t names=0,addresses=0;
            benchmark::begin_allocations();
            detail::QueryOrderedRecords<ProjectSymbol> ordering(rows,
                [&](const ProjectSymbol& row) { ++names;return std::string_view{row.name}; },
                [&](const ProjectSymbol& row) { ++addresses;return row.rva; });
            const auto constructor_names=names,constructor_addresses=addresses;
            const auto& first=ordering.for_order(requested);
            const auto allocation=benchmark::end_allocations();
            exact(first,expected[requested]);
            const auto first_names=names,first_addresses=addresses;
            require(&first==&ordering.for_order(requested),"Repeated order replaced its prepared storage");
            bounded=bounded && !constructor_names && !constructor_addresses
                && names==first_names && addresses==first_addresses
                && (requested==1 ? names>0 : names==0)
                && (requested==2 ? addresses>0 : addresses==0)
                && allocation.requested_bytes<=16*rows.size()+8192;
            for (unsigned order=0;order<3;++order) exact(ordering.for_order(order),expected[order]);
            bool refused=false;
            try { ordering.for_order(3); } catch(const std::out_of_range&) { refused=true; }
            require(refused,"Invalid order accepted");
            exact(ordering.for_order(requested),expected[requested]);
            std::cout<<"{\"requested_order\":"<<requested<<",\"constructor_names\":"<<constructor_names
                <<",\"constructor_addresses\":"<<constructor_addresses<<",\"first_names\":"<<first_names
                <<",\"first_addresses\":"<<first_addresses<<",\"requested_bytes\":"<<allocation.requested_bytes<<"}\n";
        }
        // The records stay alive while the caller reassigns/destroys its view.
        std::span<const ProjectSymbol> view{rows};
        detail::QueryOrderedRecords<ProjectSymbol> span_order(view,
            [](const ProjectSymbol& row) { return std::string_view{row.name}; },
            [](const ProjectSymbol& row) { return row.rva; });
        view = {};
        for (unsigned order=0;order<3;++order) exact(span_order.for_order(order),expected[order]);
        const auto escaped = [&] {
            return std::make_unique<detail::QueryOrderedRecords<ProjectSymbol>>(
                std::span<const ProjectSymbol>{rows},
                [](const ProjectSymbol& row) { return std::string_view{row.name}; },
                [](const ProjectSymbol& row) { return row.rva; });
        }();
        for (unsigned order=0;order<3;++order) exact(escaped->for_order(order),expected[order]);
        detail::QueryOrderedRecords<ProjectSymbol> concurrent(rows,
            [](const ProjectSymbol& row) { return std::string_view{row.name}; },
            [](const ProjectSymbol& row) { return row.rva; });
        std::atomic<bool> failed=false;
        std::vector<std::thread> workers;
        for (unsigned thread=0;thread<8;++thread) workers.emplace_back([&,thread] {
            try { for(unsigned i=0;i<16;++i) {
                const auto order=(thread+i)%3;exact(concurrent.for_order(order),expected[order]);
            }} catch(...) { failed=true; }
        });
        for(auto& worker:workers) worker.join();
        require(!failed,"Concurrent order preparation mixed results");
        std::cout<<"Independent ordering, refusal, retained-order and concurrency checks passed\n";
        require(bounded,"First requested order prepared unrelated sorting work");
        std::cout<<"Per-order preparation work and allocation bounds passed\n";
        return 0;
    } catch(const std::exception& error) {
        benchmark::end_allocations();std::cerr<<error.what()<<'\n';return 1;
    }
}
