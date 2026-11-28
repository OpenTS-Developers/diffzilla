#include "query_fixture.hpp"
#include "query_records.hpp"
#include <algorithm>
#include "allocation_counter.hpp"
#include <cstdlib>
#include <iostream>
#include <new>
#ifdef _WIN32
#include <Windows.h>
#endif
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

namespace {
using namespace diffzilla;
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void cache_failure(unsigned kind)
{
    const auto model = testing::query_fixture();
    ProjectQueries query(model);
    ModuleQuery empty_module, module;
    empty_module.name = "absent"; module.name = "same";
    SymbolQuery empty_symbol, symbol;
    empty_symbol.name = "absent"; symbol.name = "same";
    ReferenceCatalogQuery empty_reference, reference;
    empty_reference.target_id = "absent"; reference.target_id = "s-array";
    MetadataQuery empty_alias, alias;
    empty_alias.kind = alias.kind = MetadataKind::Alias;
    empty_alias.name = "absent"; alias.name = "ArrayAlias";
    const auto request = [&](bool positive) {
        switch (kind) {
        case 0: return query.modules(positive ? module : empty_module).total;
        case 1: return query.symbols(positive ? symbol : empty_symbol).total;
        case 2: return query.references(positive ? reference : empty_reference).total;
        default: return query.metadata(positive ? alias : empty_alias).total;
        }
    };
    require(request(false) == 0, "Zero-match cache setup failed");
    const auto before = query.work_stats();
    benchmark::fail_allocation_after(0);
    bool threw = false;
    try { request(true); }
    catch (const std::bad_alloc&) { threw = true; }
    const bool injected = benchmark::end_allocation_failure();
    require(threw && injected, "Mandatory match allocation did not refuse");
    require(request(false) == 0, "Failed preparation damaged previous result");
    const auto preserved = query.work_stats();
    require(preserved.candidate_rows == before.candidate_rows
        && preserved.prepared_queries == before.prepared_queries,
        "Failed preparation discarded previous cache");
    const std::size_t expected = kind == 2 ? 3 : 2;
    require(request(true) == expected, "Failed preparation could not retry");
    const auto retry = query.work_stats();
    require(request(true) == expected
        && query.work_stats().candidate_rows == retry.candidate_rows,
        "Retried result did not remain prepared");
    std::cout << "Cache allocation failure preserved prior result and retried: " << kind << '\n';
}
void order_failure(unsigned failed)
{
    const auto model=testing::query_fixture();
    detail::QueryOrderedRecords<ProjectSymbol> ordering(model.symbols,
        [](const ProjectSymbol& row) { return std::string_view{row.name}; },
        [](const ProjectSymbol& row) { return row.rva; });
    const auto preserved=(failed+1)%3;
    const auto* original=&ordering.for_order(preserved);
    benchmark::fail_allocation_after(0);
    bool threw=false;
    try { ordering.for_order(failed); } catch(const std::bad_alloc&) { threw=true; }
    const auto injected=benchmark::end_allocation_failure();
    require(threw && injected,"Order preparation allocation did not refuse");
    require(&ordering.for_order(preserved)==original,"Order failure discarded prior prepared storage");
    const auto& retry=ordering.for_order(failed);
    std::vector<const ProjectSymbol*> expected;
    for(const auto& row:model.symbols) expected.push_back(&row);
    std::sort(expected.begin(),expected.end(),[&](const auto* a,const auto* b) {
        if (failed==1 && a->name!=b->name) return a->name<b->name;
        if (failed==2) {
            if (a->rva.has_value()!=b->rva.has_value()) return a->rva.has_value();
            if (a->rva && a->rva->value!=b->rva->value) return a->rva->value<b->rva->value;
        }
        return a->id<b->id;
    });
    require(retry==expected,"Order preparation failed exact retry");
    require(&ordering.for_order(failed)==&retry,"Retried order was not retained");
    std::cout<<"Order failure preserved prior storage and retried: "<<failed<<'\n';
}
}

int main()
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
#if (defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0) || defined(_GLIBCXX_DEBUG)
    std::cerr << "This fault-injection gate requires a Release standard library; "
                 "Debug iterator proxies can allocate inside noexcept constructors.\n";
    return 2;
#else
    try {
        for (unsigned kind = 0; kind != 4; ++kind) cache_failure(kind);
        for (unsigned order = 0; order != 3; ++order) order_failure(order);
        return 0;
    } catch (const std::exception& error) {
        benchmark::end_allocation_failure();
        std::cerr << error.what() << '\n';
        return 1;
    }
#endif
}
