#include "../src/diff_records_json.hpp"
#include "allocation_counter.hpp"
#include "diff_test_signatures.hpp"
#include "diffzilla/diff_records.hpp"
#include <iostream>
#ifdef _DEBUG
#error Run allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
using diffzilla::testing::diff_test::signature;
namespace d = diffzilla::diff;
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw std::runtime_error(text);
}
template <class Operation, class Validate, class Check>
void failures(const char* label, Operation operation, Validate validate, Check unchanged)
{
    begin_allocations();
    auto baseline = operation();
    const auto count = end_allocations().calls;
    validate(baseline);
    need(count != 0, "Fault operation performed no allocations");
    std::uint64_t recovered = 0;
    for (std::uint64_t index = 0; index < count; ++index) {
        using Output = decltype(operation());
        std::optional<Output> output;
        fail_allocation_after(index);
        bool refused = false;
        try {
            output.emplace(operation());
        } catch (const std::bad_alloc&) {
            refused = true;
        } catch (const ValidationError&) {
            refused = true;
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Allocation refusal position did not run");
        if (!refused) {
            need(output.has_value(), "Recovery lost its output");
            validate(*output);
            ++recovered;
        }
        unchanged();
    }
    validate(operation());
    unchanged();
    std::cout << label << ": " << count << " positions; " << (count - recovered) << " refused; " << recovered
              << " identical recoveries\n";
}
void tests()
{
    d::SymbolInput target;
    target.name = "??_R3Base@@8";
    target.storage = d::Storage::ReadOnlyData;
    target.size = 32;
    target.bytes.resize(32);
    target.extent_source = d::ExtentSource::Inferred;
    target.address = 0x402100;
    target.native_symbol = "record_symbol_with_a_long_stable_identifier";
    target.native_owner = "record_owner_with_a_long_identifier";
    target.annotations = {std::string(96, 'A')};
    d::Reference field;
    field.offset = 12;
    field.type = 6;
    field.target_name = "??_R2ReferenceTargetWithALongLinkageName@@8";
    field.native_id = "reference_field_with_a_long_stable_identifier";
    field.native_target = "target_symbol_with_a_long_identifier";
    field.target_address = 0x402180;
    target.references = {field};
    auto base = target;
    base.size = 16;
    base.bytes.resize(16);
    base.extent_source = d::ExtentSource::CoffDataAllocation;
    const auto original_target = signature(target), original_base = signature(base);
    const auto unchanged = [&] {
        need(signature(target) == original_target && signature(base) == original_base,
             "Allocation refusal changed source input");
    };
    failures(
        "record capture", [&] { return d::capture_data_record_scope(target, "msvc6"); },
        [&](const auto& result) {
            need(result && result->trailing_size() == 16 && signature(result->allocation()) == original_target,
                 "Incomplete record capture");
        },
        unchanged);
    const auto captured = d::capture_data_record_scope(target, "msvc6");
    const auto expected_record = signature(captured->record_input()),
               expected_trailing = signature(*captured->trailing_input());
    failures(
        "record projection", [&] { return captured->record_input(); },
        [&](const auto& result) { need(signature(result) == expected_record, "Partial record projection"); },
        unchanged);
    failures(
        "unclassified projection", [&] { return captured->trailing_input(); },
        [&](const auto& result) {
            need(result && signature(*result) == expected_trailing, "Partial allocation context");
        },
        unchanged);
    failures(
        "paired capture", [&] { return d::DataRecordPair::capture(target, base, "msvc6"); },
        [&](const auto& result) {
            need(result && result->base().profile().empty() &&
                     signature(result->target().allocation()) == original_target &&
                     signature(result->base().allocation()) == original_base,
                 "Incomplete or borrowed paired capture");
        },
        unchanged);
    const auto pair = d::DataRecordPair::capture(target, base, "msvc6");
    d::CompareOptions options;
    options.mask_settings_resolved = true;
    options.target_masks = {{20, 4}};
    const auto measured = d::compare_data_record_pair(*pair, options);
    const auto expected_allocation = signature(measured.allocation), expected_comparison = signature(measured.record),
               expected_tail = signature(*measured.trailing);
    failures(
        "record/allocation comparison", [&] { return d::compare_data_record_pair(*pair, options); },
        [&](const auto& result) {
            need(signature(result.allocation) == expected_allocation &&
                     signature(result.record) == expected_comparison && result.trailing &&
                     signature(*result.trailing) == expected_tail,
                 "Incomplete recovered record comparison");
        },
        unchanged);
    const auto expected_json = d::data_record_comparison_json(measured).dump();
    failures(
        "record JSON", [&] { return d::data_record_comparison_json(measured).dump(); },
        [&](const auto& result) { need(result == expected_json, "Partial or different recovered record JSON"); },
        unchanged);
    need(pair->target().allocation().bytes == target.bytes && pair->base().allocation().bytes == base.bytes,
         "Failure replay changed a retained record allocation");
}
void typed_failures()
{
    d::SymbolInput target;
    target.name = "user_char";
    target.storage = d::Storage::Data;
    target.extent_source = d::ExtentSource::Mapping;
    target.address = 0x402000;
    target.size = 1;
    target.bytes = {std::byte{0x41}};
    auto base = target;
    base.extent_source = d::ExtentSource::CoffDataAllocation;
    base.address = 0;
    base.size = 8;
    base.bytes.resize(8);
    d::DebugDataType type;
    type.type_index = 0x1000;
    type.size = 1;
    type.type_name = "UserTypeWithAnOwnedNameBeyondSmallStringStorage";
    type.layout_complete = true;
    d::DebugField member;
    member.name = "MemberWithAnOwnedNameBeyondSmallStringStorage";
    member.type_name = "char";
    member.size = 1;
    type.fields.push_back(member);
    base.debug_type = type;
    const auto original_target = signature(target), original_base = signature(base);
    const auto has_type = [&](const d::SymbolInput& input) {
        need(input.debug_type && input.debug_type->type_index == type.type_index && input.debug_type->size == 1 &&
                 input.debug_type->type_name == type.type_name && input.debug_type->layout_complete &&
                 input.debug_type->fields.size() == 1 && input.debug_type->fields[0].name == member.name &&
                 input.debug_type->fields[0].type_name == member.type_name &&
                 input.debug_type->fields[0].size == member.size,
             "Type metadata was lost during allocation recovery");
    };
    const auto unchanged = [&] {
        need(signature(target) == original_target && signature(base) == original_base,
             "Typed allocation refusal changed source input");
        has_type(base);
    };
    failures(
        "typed paired capture", [&] { return d::DataRecordPair::capture(target, base, ""); },
        [&](const auto& result) {
            need(result && result->base().state() == d::RecordScopeState::Typed &&
                     result->base().comparison_size() == 1 && result->base().trailing_size() == 7 &&
                     signature(result->target().allocation()) == original_target &&
                     signature(result->base().allocation()) == original_base,
                 "Partial typed allocation capture");
            has_type(result->base().allocation());
        },
        unchanged);
    const auto pair = d::DataRecordPair::capture(target, base, "");
    const auto expected_record = signature(pair->base().record_input());
    failures(
        "typed object projection", [&] { return pair->base().record_input(); },
        [&](const auto& result) {
            need(signature(result) == expected_record, "Partial typed object projection");
            has_type(result);
        },
        unchanged);
    const auto expected = d::data_record_comparison_json(d::compare_data_record_pair(*pair)).dump();
    failures(
        "typed comparison and JSON",
        [&] { return d::data_record_comparison_json(d::compare_data_record_pair(*pair)).dump(); },
        [&](const auto& result) { need(result == expected, "Partial recovered typed measurements"); }, unchanged);
}
} // namespace
int main()
{
    try {
        tests();
        typed_failures();
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
