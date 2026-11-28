#include "diffzilla/diff.hpp"

#include <chrono>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::require;
d::SymbolInput input(std::initializer_list<unsigned> bytes)
{
    d::SymbolInput result;
    result.name = "Policy fixture"; result.extent_source = d::ExtentSource::Mapping;
    for (auto byte : bytes) result.bytes.push_back(std::byte(byte));
    result.size = result.bytes.size();
    return result;
}
void tests()
{
    require(d::format_percent(100) == "100.00" && d::format_percent(99.9995) == "99.99"
        && d::format_percent(0) == "0.00", "Display rounding advertised an imperfect score as 100 percent");
    auto recursive = input({0xe8, 0, 0, 0, 0, 0xc3});
    d::Reference self; self.offset = 1; self.type = 20; self.target_name = "FirstDeclaration"; self.local_target_offset = 0;
    recursive.references.push_back(self);
    auto other_recursive = recursive; other_recursive.references.front().target_name = "SecondDeclaration";
    require(d::compare(recursive, other_recursive).strict_percent < 100,
        "Call identity was bypassed by internal branch-row alignment");
    require(d::compare(recursive, recursive).strict_percent == 100, "Identical recursive calls failed relocation comparison");

    auto jump = input({0xe9, 0, 0, 0, 0, 0xc3});
    d::Reference local; local.offset = 1; local.type = 20; local.target_name = ".text"; local.addend = 5; local.local_target_offset = 5;
    jump.references.push_back(local);
    auto unresolved_jump = jump; unresolved_jump.references.front().state = d::ReferenceState::Unresolved;
    require(d::compare(unresolved_jump, jump).strict_percent < 100, "Branch-row alignment erased an unresolved reference decision");

    auto reserved = input({}); reserved.storage = d::Storage::Bss; reserved.size = 8;
    auto initialized = input({0, 0, 0, 0, 0, 0, 0, 0}); initialized.storage = d::Storage::Data;
    const auto mismatch = d::compare(reserved, initialized);
    require(mismatch.strict_percent == 0 && !mismatch.placement_matches && mismatch.rows.size() == 1,
        "Initialized bytes were advertised as matched BSS geometry");
    auto smaller = reserved; smaller.size = 4;
    const auto geometry = d::compare(reserved, smaller);
    require(geometry.strict_percent == 50 && geometry.rows.size() == 1 && reserved.bytes.empty(),
        "BSS comparison synthesized bytes or omitted its geometry row");
    d::Reference unsupported; unsupported.offset = 0; unsupported.type = 6;
    reserved.references.push_back(unsupported);
    require(!d::compare(reserved, smaller).complete, "Unbacked BSS references were ignored");

    auto left = input({0xa1, 0, 0, 0, 0, 0xc3}), right = left;
    d::Reference a, b;
    a.offset = b.offset = 1; a.type = b.type = 6;
    a.target_name = "Mapped"; b.target_name = "Rebuilt";
    a.target_address = b.target_address = 0x401000;
    a.target_storage = d::Storage::Code; b.target_storage = d::Storage::Data;
    left.references = {a}; right.references = {b};
    require(d::compare(left, right).code_only_percent < 100, "Mapping causes bypassed an enabled storage check");
    d::CompareOptions options;
    options.criteria.name = false; options.criteria.data_value = true;
    options.criteria.storage = false;
    auto result = d::compare(left, right, options);
    require(!result.complete && result.code_only_percent < 100, "Unavailable value-only evidence was silently excused");
    left.references.front().target_name = right.references.front().target_name;
    options.criteria.name = true;
    require(d::compare(left, right, options).complete, "An available OR criterion failed because another lacked evidence");
    left = input({0, 0x10, 0x40, 0}); right = input({0, 0, 0, 0});
    left.storage = right.storage = d::Storage::Data;
    a.offset = b.offset = 0; a.state = d::ReferenceState::Rejected;
    b.target_address = 0x401000; b.addend = 0;
    left.references = {a}; right.references = {b};
    require(d::compare(left, right).code_only_percent < 100, "Rejected data field was treated as missing pointer evidence");
    require(d::compare(input({}), input({0xc3})).strict_percent == 0, "A base-only function scored 100 percent");

    left = input({}); right = input({});
    for (unsigned n = 0; n < 2000; ++n) {
        for (auto* value : {&left, &right}) {
            value->bytes.push_back(std::byte{0xb8});
            value->bytes.push_back(std::byte(n & 255));
            value->bytes.insert(value->bytes.end(), 3, std::byte{0});
        }
    }
    left.size = left.bytes.size(); right.size = right.bytes.size();
    right.bytes[5001] = std::byte{0xff};
    const auto started = std::chrono::steady_clock::now();
    result = d::compare(left, right);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    require(result.complete && result.rows.size() == 2000 && result.strict_percent < 100,
        "Bounded large-function comparison lost rows or changes");
    require(elapsed < 10000, "Large-function comparison exceeded its coarse regression bound");
    std::cout << "2000 instructions: " << elapsed << " ms\n";
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
