#include "text_format.hpp"
#include "diffzilla/discovery.hpp"
#include "diffzilla/scan.hpp"
#include "allocation_counter.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
#error Run text formatting allocation injection only in Release.
#endif
#endif

namespace {
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
template<class Produce>
void exact(const char* name, Produce produce, const std::string& expected)
{
    using namespace diffzilla::benchmark;
    begin_allocations();
    const auto result = produce();
    const auto work = end_allocations();
    require(result == expected, "Normal formatting differs from literal expectation");
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
    std::uint64_t refusals = 0, correct = 0;
    for (std::uint64_t point = 0; point < work.calls; ++point) {
        std::string actual;
        bool refused = false;
        fail_allocation_after(point);
        try { actual = produce(); }
        catch (const std::exception&) { refused = true; }
        catch (...) { end_allocation_failure(); throw; }
        const auto injected = end_allocation_failure();
        require(injected, "Required formatting failure position was not reached");
        if (refused) ++refusals;
        else {
            if (actual != expected) std::cerr << "Incorrect formatting success: " << name << " position=" << point
                << " expected_bytes=" << expected.size() << " actual_bytes=" << actual.size() << '\n';
            require(actual == expected, "Formatting swallowed allocation failure and returned a prefix");
            ++correct;
        }
        require(produce() == expected, "Formatting retry differs from literal expectation");
    }
    std::cout << name << " positions=" << work.calls << " refusals=" << refusals << " correct=" << correct << '\n';
#else
    (void)name; (void)work;
#endif
}
}

int main()
{
    try {
        using namespace diffzilla;
        using namespace std::string_literals;
        ScanSummary summary;
        summary.contributions=1; summary.instructions=2; summary.added=3; summary.unbound=4;
        summary.updated=5; summary.unchanged=6; summary.withdrawn=7; summary.differing=8;
        summary.unproposed=9; summary.skipped=10; summary.unmapped=11;
        exact("scan_report", [&] {return scan_report(summary);},
            "Scanned 1 allocations and 2 instructions: 3 new relocations (4 without a target), 6 unchanged, 5 updated, 7 withdrawn, 8 differing, 9 unproposed, 10 skipped, 11 unmapped values");

        FunctionProposal proposal;
        proposal.primary={Rva{0x1000},0x100000000ull};
        proposal.executable={{{0x1000},0x1001}};
        proposal.analyzed_bytes=17; proposal.complete=true; proposal.safe_layout=true;
        proposal.tables={{{Rva{0x1001},0x100000000ull},Rva{0x1000},{Rva{1},Rva{2}},true},
                         {{Rva{0x2000},0x2004},Rva{0x1000},{Rva{3}},false}};
        proposal.reused={Rva{0xffffffff}}; proposal.detached={Rva{0}};
        proposal.exits={{Rva{0x1000},std::nullopt,DiscoveryExitKind::Return},
                        {Rva{0x1001},Rva{0xffffffff},DiscoveryExitKind::Limit},
                        {Rva{0x1002},std::nullopt,static_cast<DiscoveryExitKind>(99)}};
        proposal.diagnostics={std::string(1024,'X')}; proposal.limited=true; proposal.frontier={Rva{0},Rva{1}};
        proposal.edges={{Rva{0x1000},Rva{0xffffffff},DiscoveryEdgeKind::Call},
                        {Rva{0x1001},Rva{0},DiscoveryEdgeKind::Branch}};
        const std::string report="Primary RVA 0x1000..0x100000000\n1 instructions, 17 unique bytes\n"
            "Supported exploration complete; verified inline layout\nCode 0x1000..0x1001\n"
            "Confirmed DWORD table 0x1001..0x100000000; 2 entries\nTentative DWORD table 0x2000..0x2004; 1 entries\n"
            "Reused/shared target 0xffffffff\nDetached target (unchecked) 0x0\nExit 0x1000 return\n"
            "Exit 0x1001 resource limit target 0xffffffff\nExit 0x1002 unknown exit\n";
        exact("discovery_report", [&] {return discovery_report(proposal);}, report+std::string(1024,'X')+
            "\nResource limit reached; 2 frontier starts recorded\nCall evidence 0x1000 -> 0xffffffff\n");
        FunctionProposal empty;
        exact("empty_discovery", [&] {return discovery_report(empty);},
            "Primary RVA 0x0..0x0\n0 instructions, 0 unique bytes\nIncomplete exploration; storage layout requires review\n");

        exact("hex_zero", [] {return detail::hex(0);}, "0x0");
        exact("hex_max", [] {return detail::hex(std::numeric_limits<std::uint64_t>::max());}, "0xffffffffffffffff");
        exact("hex_signed_zero", [] {return detail::signed_hex(0);}, "0x0");
        exact("hex_negative", [] {return detail::signed_hex(-1);}, "-0x1");
        exact("hex_signed_max", [] {return detail::signed_hex(std::numeric_limits<std::int64_t>::max());}, "0x7fffffffffffffff");
        exact("hex_signed_min", [] {return detail::signed_hex(std::numeric_limits<std::int64_t>::min());}, "-0x8000000000000000");
        exact("quote_empty", [] {return detail::quote_toml_string("");}, "\"\"");
        const std::string escaped_input="\0\1\b\t\n\r\x1f\x7f\"\\"s;
        exact("quote_controls", [&] {return detail::quote_toml_string(escaped_input);},
            "\"\\u0000\\u0001\\u0008\\u0009\\u000a\\u000d\\u001f\\u007f\\\"\\\\\"");
        exact("quote_utf8", [] {return detail::quote_toml_string("caf\xc3\xa9 / text");}, "\"caf\xc3\xa9 / text\"");
        const auto long_text=std::string(1024,'a');
        exact("quote_long", [&] {return detail::quote_toml_string(long_text);}, "\""+long_text+"\"");
        std::cout << "Exact formatting gates passed\n";
        return 0;
    } catch(const std::exception& e) {std::cerr << e.what() << '\n'; return 1;}
}
