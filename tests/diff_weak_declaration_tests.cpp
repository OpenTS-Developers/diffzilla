#include "diffzilla/coff.hpp"
#include "diffzilla/diff_weak_declarations.hpp"
#include <algorithm>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected declaration admission refusal");
}
std::vector<std::byte> object_bytes(std::string primary = "E", std::string fallback = "G", std::uint32_t search = 2,
                                    bool defined = false)
{
    std::vector<Section> sections;
    if (defined)
        sections.push_back({"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}});
    Symbol g{"fallback", std::move(fallback), SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{}, {}};
    if (defined)
        g.location = DefinedSymbol{"code", 0};
    std::vector<Symbol> symbols{g,
                                {"weak",
                                 std::move(primary),
                                 SymbolBinding::External,
                                 SymbolKind::Function,
                                 WeakUndefinedSymbol{"fallback", search},
                                 {}}};
    return emit_coff(ExportPlan(std::move(sections), std::move(symbols), {})).bytes;
}
auto declarations(std::string primary = "E", std::string fallback = "G", std::uint32_t search = 2, bool defined = false)
{
    return d::object_weak_declarations(
        d::parse_coff(object_bytes(std::move(primary), std::move(fallback), search, defined)));
}
bool bit(std::uint32_t mask, d::WeakContractDifference value)
{
    return (mask & static_cast<std::uint32_t>(value)) != 0;
}
void comparisons()
{
    const auto empty = d::compare_weak_declarations({}, {});
    need(empty.analysis_complete && empty.all_contracts_match && empty.rows.empty(), "Empty contract sets disagree");
    const auto raw = d::parse_coff(object_bytes());
    need(raw.sections().empty(), "Declaration-only fixture unexpectedly owns storage");
    const auto a = declarations();
    need(a.size() == 1 && a.front().raw_symbol_index && a.front().raw_fallback_index &&
             a.front().contract.fallback_name == "G",
         "Unreferenced declaration was lost");
    const auto equal = d::compare_weak_declarations(a, a);
    need(equal.all_contracts_match && equal.analysis_complete && equal.matched == 1 && equal.target.size() == 1 &&
             equal.base.size() == 1,
         "Same declarations do not match");
    for (const auto change : {0, 1}) {
        const auto b = change == 0 ? declarations("E", "G", 1) : declarations("E", "OtherG");
        const auto diff = d::compare_weak_declarations(a, b);
        need(diff.analysis_complete && !diff.all_contracts_match && diff.different == 1,
             "Resolver difference was hidden");
        need(bit(diff.rows.front().differences,
                 change == 0 ? d::WeakContractDifference::Search : d::WeakContractDifference::FallbackName),
             "Wrong resolver difference");
    }
    const auto decorated = declarations("??_EBase@@UAEPAXI@Z", "??_GBase@@UAEPAXI@Z");
    need(decorated.front().name == "??_EBase@@UAEPAXI@Z" &&
             decorated.front().contract.fallback_name == "??_GBase@@UAEPAXI@Z" &&
             decorated.front().raw_symbol_index == std::uint32_t{1} &&
             decorated.front().raw_fallback_index == std::uint32_t{0},
         "Decorated names or raw primary slots were normalized");
    need(d::compare_weak_declarations(declarations("_E"), declarations("_e")).rows.size() == 2,
         "Raw-name pairing ignored case");
    const auto other = declarations("OtherE");
    const auto unpaired = d::compare_weak_declarations(a, other);
    need(unpaired.target_only == 1 && unpaired.base_only == 1 && unpaired.analysis_complete &&
             !unpaired.all_contracts_match,
         "Different raw primaries were paired");
    auto b = declarations("E", "G", 2, true);
    need(d::compare_weak_declarations(a, b).all_contracts_match, "External relaxation did not apply");
    need(!d::compare_weak_declarations(a, b, {true, false}).all_contracts_match, "External relaxation was forced");
    auto defined = a;
    defined.front().contract.fallback_location = d::Location::Defined;
    defined.front().contract.fallback_storage = d::Storage::Bss;
    need(!d::compare_weak_declarations(defined, b).all_contracts_match, "Known storage mismatch was relaxed");
    need(d::compare_weak_declarations(defined, b, {false, false}).all_contracts_match, "Storage checkbox was ignored");
    auto hint = a;
    hint.front().contract.fallback_type ^= 0x20;
    need(d::compare_weak_declarations(a, hint).all_contracts_match, "Function type hint changed resolver equality");
    const auto literal = declarations("E", "__real@3fa00000");
    const auto named = declarations("E", "UserFloat");
    need(d::compare_weak_declarations(literal, named).different == 1, "Value-looking names gained fuzzy aliases");
    auto duplicated = a;
    auto duplicate = a.front();
    duplicate.id = "another";
    duplicate.raw_symbol_index = 900;
    duplicated.push_back(duplicate);
    const auto ambiguous = d::compare_weak_declarations(duplicated, a);
    need(!ambiguous.analysis_complete && !ambiguous.all_contracts_match && ambiguous.ambiguous == 1 &&
             ambiguous.rows.front().target.size() == 2 && ambiguous.rows.front().base.size() == 1,
         "Duplicate raw names chose an arbitrary record");
    for (unsigned change = 0; change < 5; ++change) {
        auto unsupported = a;
        auto& c = unsupported.front().contract;
        if (change == 0) {
            c.fallback_location = d::Location::Absolute;
            c.fallback_value = 0;
        }
        if (change == 1) {
            c.fallback_location = d::Location::Common;
            c.fallback_value = 4;
        }
        if (change == 2) {
            c.fallback_storage_class = 105;
            c.fallback_weak = true;
        }
        if (change == 3)
            c.fallback_storage_class = 3;
        if (change == 4) {
            c.fallback_location = d::Location::Defined;
            c.fallback_storage = d::Storage::Metadata;
        }
        const auto r = d::compare_weak_declarations(unsupported, unsupported);
        need(!r.analysis_complete && !r.all_contracts_match && r.incomplete == 1,
             "Unsupported dependency became exact");
    }
}
void admission_and_ownership()
{
    auto a = declarations(), b = a;
    d::WeakDeclarationLimits bounds;
    bounds.declarations = 0;
    refuses([&] { (void)d::compare_weak_declarations(a, b, {}, bounds); });
    bounds = {};
    bounds.name_bytes = 1;
    need(d::compare_weak_declarations(a, a, {}, bounds).all_contracts_match,
         "A short-name quota incorrectly bounded the producer identity");
    need(d::object_weak_declarations(d::parse_coff(object_bytes()), bounds).size() == 1,
         "Short COFF names exceeded their quota because of the input hash");
    b.front().name = "too-long";
    refuses([&] { (void)d::compare_weak_declarations(a, b, {}, bounds); });
    b = a;
    bounds = {};
    bounds.retained_bytes = 16;
    refuses([&] { (void)d::compare_weak_declarations(a, b, {}, bounds); });
    b.front().id.assign(4097, 'i');
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    b.front().name = std::string("E\0x", 3);
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    b.front().contract.fallback_name = std::string("G\0x", 3);
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    b.front().contract.search = 0;
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    b.front().contract.fallback_storage = d::Storage::Data;
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    b.push_back(b.front());
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b = a;
    auto extra = b.front();
    extra.id = "different-id";
    extra.name = "different-name";
    b.push_back(extra);
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
    b.back().raw_symbol_index = 900;
    bounds = {};
    bounds.declarations = 1;
    refuses([&] { (void)d::compare_weak_declarations(a, b, {}, bounds); });
    b = a;
    b.front().contract.fallback_location = static_cast<d::Location>(999);
    refuses([&] { (void)d::compare_weak_declarations(a, b); });
}
void ownership()
{
    auto a = declarations(), b = a;
    NativeTaskControl control;
    bool called = false;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "compare-weak-declarations" && !called) {
            called = true;
            a.clear();
            b.clear();
        }
    };
    const auto r = d::compare_weak_declarations(a, b, {}, {}, &control);
    need(called && r.all_contracts_match && r.target.size() == 1 && r.base.size() == 1,
         "Comparison borrowed caller records");
    auto object = d::parse_coff(object_bytes());
    const auto ordinary = d::parse_coff(emit_coff(ExportPlan({}, {}, {})).bytes);
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.completed == 0)
            object = ordinary;
    };
    const auto records = d::object_weak_declarations(object, {}, &control);
    need(records.size() == 1 && object.symbols().empty(), "Capture borrowed the caller's object handle");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::compare_weak_declarations(records, records, {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancellation was ignored");
    std::stop_source mid;
    control = {};
    control.stop_token = mid.get_token();
    control.progress = [&](const NativeTaskProgress&) { mid.request_stop(); };
    cancelled = false;
    try {
        (void)d::compare_weak_declarations(records, records, {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && records.size() == 1, "Mid-comparison cancellation was ignored or changed its input");
}
void reserved_auxiliary()
{
    auto raw = object_bytes();
    const auto original = d::parse_coff(raw);
    const auto weak = std::ranges::find_if(original.symbols(), [](const auto& s) { return s.weak.has_value(); });
    need(weak != original.symbols().end(), "Missing raw weak fixture");
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<unsigned>(raw.at(8 + n)) << (8 * n);
    raw.at(table + weak->raw_index * 18 + 26) = std::byte{1};
    const auto records = d::object_weak_declarations(d::parse_coff(raw));
    need(records.size() == 1 && !records.front().diagnostics.empty(), "Reserved weak auxiliary bytes were hidden");
    need(!d::compare_weak_declarations(records, records).analysis_complete,
         "Unknown auxiliary metadata became complete");
    refuses([&] { (void)d::read_weak_contract(original, original.symbols().size()); });
    const auto plain = std::ranges::find_if(original.symbols(), [](const auto& s) { return !s.weak; });
    need(plain != original.symbols().end(), "Missing fallback fixture");
    refuses(
        [&] { (void)d::read_weak_contract(original, static_cast<std::size_t>(plain - original.symbols().begin())); });
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"comparisons", comparisons},
        {"admission_and_ownership", admission_and_ownership},
        {"ownership", ownership},
        {"reserved_auxiliary", reserved_auxiliary},
    });
}
