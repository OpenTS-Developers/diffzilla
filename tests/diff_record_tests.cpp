#include "../src/diff_records_json.hpp"
#include "diff_record_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "diffzilla/diff_records.hpp"
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
using diffzilla::testing::diff_test::signature;
namespace
{
using ::diffzilla::test::need;
d::SymbolInput fixture(std::string name = "??_R1A@?0A@A@Base@@8", std::uint32_t size = 32)
{
    d::SymbolInput input;
    input.name = std::move(name);
    input.native_symbol = "record";
    input.native_owner = "owner";
    input.native_member = "member";
    input.native_emission = "emission";
    input.native_unit = "unit";
    input.address = 0x402000;
    input.size = size;
    input.storage = d::Storage::ReadOnlyData;
    input.extent_source = d::ExtentSource::Inferred;
    for (std::uint32_t n = 0; n < size; ++n)
        input.bytes.push_back(std::byte(n & 255));
    return input;
}
d::Reference reference(std::uint32_t offset)
{
    d::Reference ref;
    ref.offset = offset;
    ref.type = 6;
    ref.target_name = "Target";
    ref.native_id = "field";
    ref.coff_target_location = d::Location::Undefined;
    ref.coff_undefined_external = true;
    return ref;
}
void tests()
{
    for (const auto* profile : {"msvc5", "msvc6"})
        for (const auto& [name, size] :
             {std::pair{"??_R1A@?0A@A@Base@@8", 24u}, {"??_R3Base@@8", 16u}, {"??_R4Base@@6B@", 20u}}) {
            auto input = fixture(name, size + 8);
            input.references = {reference(0), reference(size - 4), reference(size)};
            input.references[1].state = d::ReferenceState::Rejected;
            input.references.back().coff_target_location = d::Location::Absolute;
            input.references.back().coff_undefined_external = false;
            input.references.back().target_absolute_value = 0;
            input.pending_masks = true;
            const auto before = signature(input);
            const auto scope = d::capture_data_record_scope(input, profile);
            need(scope && scope->state() == d::RecordScopeState::Profile && scope->fixed_size() == size &&
                     scope->comparison_size() == size && scope->trailing_size() == 8,
                 "Fixed record geometry was not adopted");
            const auto record = scope->record_input();
            const auto trailing = scope->trailing_input();
            need(record.size == size && record.extent_source == d::ExtentSource::ProfileRecord &&
                     record.native_symbol == "record" && record.native_emission == "emission" && record.pending_masks,
                 "Record projection lost source identity or extent evidence");
            need(trailing && trailing->size == 8 && trailing->address == input.address + size &&
                     trailing->native_symbol.empty() && trailing->native_member.empty() &&
                     trailing->native_emission.empty() && trailing->native_owner == "owner" &&
                     trailing->native_unit == "unit" && trailing->extent_source == d::ExtentSource::Inferred &&
                     trailing->pending_masks,
                 "Unclassified tail became a definition or lost physical identity");
            auto reconstructed = record.bytes;
            reconstructed.insert(reconstructed.end(), trailing->bytes.begin(), trailing->bytes.end());
            need(reconstructed == input.bytes && record.references.size() == 2 && trailing->references.size() == 1 &&
                     record.references[1].state == d::ReferenceState::Rejected && trailing->references[0].offset == 0 &&
                     trailing->references[0].target_absolute_value == 0u &&
                     !trailing->references[0].coff_undefined_external,
                 "Record split lost bytes, reference decisions or absolute evidence");
            need(!d::compare(record, record).complete, "Record projection silently ignored declared but unbound masks");
            auto comparable = record;
            comparable.pending_masks = false;
            auto result = d::compare(comparable, comparable);
            need(result.complete && result.extent_confirmed && result.strict_percent == 100 &&
                     result.equal_bytes == size && result.data_statistics->fields == 1,
                 "Scoped record did not compare with fixed extent and atomic fields");
            comparable = *trailing;
            comparable.pending_masks = false;
            result = d::compare(comparable, comparable);
            need(!result.extent_confirmed && !result.data_statistics->fully_matched() &&
                     comparable.storage_ranges.empty(),
                 "Unclassified tail became established padding or a fully matched object");
            need(signature(input) == before && signature(scope->allocation()) == before,
                 "Record capture mutated or replaced its allocation");
            auto copy = *scope;
            auto copied_from_rvalue = std::move(copy);
            need(&copy.allocation() == &scope->allocation() && &copied_from_rvalue.allocation() == &scope->allocation(),
                 "Record handle copy invalidated another retained capture");
        }
    for (const auto* name : {"ordinary", "??_R0?AVBase@@@8", "??_R2Base@@8", "??_7Base@@6B@", "??_R1bogus@@8",
                             "??_R3@@8", "??_R4Base@", "??_R4Base@@6E@", "??_R3Base@@9", "??_R3?$Template@H@@8"})
        need(!d::capture_data_record_scope(fixture(name), "msvc6"),
             "Unconfirmed or malformed name acquired a fixed record extent");
    for (const auto* profile : {"", "generic", "msvc7", "vc5"})
        need(!d::capture_data_record_scope(fixture(), profile), "Unknown profile supplied a fixed extent");
    need(d::capture_data_record_scope(fixture("??_R3Base@Namespace@@8"), "msvc6").has_value(),
         "Qualified class name was rejected");
    for (const auto source : {d::ExtentSource::Mapping, d::ExtentSource::PackageMetadata, d::ExtentSource::DebugType,
                              d::ExtentSource::ValueName}) {
        auto input = fixture();
        input.extent_source = source;
        const auto before = signature(input);
        const auto scope = d::capture_data_record_scope(input, "msvc6");
        need(scope && scope->state() == d::RecordScopeState::Declared && !scope->trailing_input() &&
                 scope->comparison_size() == input.size,
             "A profile shrank an explicit declaration");
        auto preserved = scope->record_input();
        preserved.annotations.pop_back();
        need(signature(preserved) == before, "Explicit declaration geometry changed");
    }
    auto inferred = fixture();
    inferred.extent_source = d::ExtentSource::CoffDataAllocation;
    need(d::capture_data_record_scope(inferred, "msvc6")->trailing_size() == 8,
         "COFF allocation was confused with its logical record");
    auto short_input = fixture("??_R3Base@@8", 12);
    auto scope = d::capture_data_record_scope(short_input, "msvc6");
    need(scope->state() == d::RecordScopeState::BoundaryConflict && scope->record_input().size == 12 &&
             !scope->trailing_input(),
         "Profile extent crossed the next symbol or source owner");
    for (const auto state : {d::ReferenceState::Accepted, d::ReferenceState::Unresolved, d::ReferenceState::Rejected,
                             d::ReferenceState::Observed}) {
        auto crossing = fixture();
        crossing.references = {reference(22)};
        crossing.references[0].state = state;
        scope = d::capture_data_record_scope(crossing, "msvc6");
        need(scope->state() == d::RecordScopeState::BoundaryConflict &&
                 scope->record_input().references[0].state == state && scope->record_input().size == 32 &&
                 !scope->trailing_input(),
             "Record boundary split or reopened a captured reference");
    }
    auto missing = fixture();
    missing.diagnostics = {"Unsupported relocation at +25"};
    scope = d::capture_data_record_scope(missing, "msvc6");
    need(scope->state() == d::RecordScopeState::EvidenceIncomplete && scope->record_input().size == 32,
         "A profile hid missing source evidence");
    missing = fixture();
    missing.bytes.resize(12);
    scope = d::capture_data_record_scope(missing, "msvc6");
    need(scope->record_input().bytes.size() == 12 &&
             !d::compare(scope->record_input(), scope->record_input()).complete &&
             scope->trailing_input()->bytes.empty(),
         "Missing backing was fabricated or declared complete");
    for (const auto storage : {d::Storage::Bss, d::Storage::Metadata, d::Storage::Code}) {
        auto unsupported = fixture();
        unsupported.storage = storage;
        if (storage == d::Storage::Bss)
            unsupported.bytes.clear();
        scope = d::capture_data_record_scope(unsupported, "msvc6");
        need(scope->state() == d::RecordScopeState::UnsupportedStorage && scope->comparison_size() == 32,
             "RTTI spelling changed storage interpretation");
    }
    auto executable_data = fixture();
    executable_data.storage = d::Storage::Code;
    executable_data.storage_ranges = {{0, 32, d::StorageRangeKind::Data}};
    scope = d::capture_data_record_scope(executable_data, "msvc6");
    need(scope->record_input().storage_ranges[0].size == 24 && scope->trailing_input()->storage_ranges[0].size == 8,
         "Declared data in executable storage lost range boundaries");
    auto full = fixture();
    full.annotations.assign(1024, "Existing note");
    scope = d::capture_data_record_scope(full, "msvc6");
    need(scope->record_input().annotations.size() == 1024 && scope->trailing_input()->annotations.size() == 1024 &&
             !scope->explanation().empty(),
         "Optional record explanation exceeded input annotation capacity");
    auto mutable_input = fixture();
    const auto before = signature(mutable_input);
    NativeTaskControl mutation;
    mutation.progress = [&](const auto&) { mutable_input = {}; };
    scope = d::capture_data_record_scope(mutable_input, "msvc6", &mutation);
    need(signature(scope->allocation()) == before && scope->record_input().size == 24 &&
             scope->trailing_input()->size == 8,
         "Progress callback changed a borrowed record capture");
    std::stop_source stop;
    NativeTaskControl cancellation{stop.get_token()};
    stop.request_stop();
    bool cancelled = false;
    try {
        (void)d::capture_data_record_scope(fixture(), "msvc6", &cancellation);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Record capture ignored cancellation");
    const auto refuses = [](const auto& input) {
        bool refused = false;
        try {
            (void)d::capture_data_record_scope(input, "msvc6");
        } catch (const ValidationError&) {
            refused = true;
        }
        need(refused, "Malformed record input was accepted");
    };
    auto left = fixture(), right = fixture("??_R1A@?0A@A@Base@@8", 24);
    left.bytes.assign(32, std::byte{0});
    right.bytes.assign(24, std::byte{0});
    right.extent_source = d::ExtentSource::CoffDataAllocation;
    auto paired = d::DataRecordPair::capture(left, right, "msvc6");
    need(paired.has_value() && paired->record_view_available(), "Record pair was not captured");
    auto measured = d::compare_data_record_pair(*paired);
    need(measured.allocation.strict_percent == 75 && !measured.allocation.policy && !measured.allocation.padding &&
             measured.record.strict_percent == 100 && measured.record.extent_confirmed && measured.trailing &&
             measured.trailing->compared_bytes == 8 && measured.trailing->strict_percent == 0 &&
             !measured.trailing->extent_confirmed && !measured.trailing->padding && !measured.trailing->policy,
         "Record score hid zero-valued unclassified allocation bytes");
    const auto document = d::data_record_comparison_json(measured);
    need(document["target"]["profile"] == "msvc6" && document["base"]["profile"].is_null() &&
             document["record_comparison"]["strict_percent"] == 100 &&
             document["allocation_comparison"]["strict_percent"] == 75,
         "Structured record comparison lost independent profile or allocation measures");
    d::CompareOptions masks;
    masks.mask_settings_resolved = true;
    masks.target_masks = {{24, 4}};
    measured = d::compare_data_record_pair(*paired, masks);
    need(!measured.record.masked && measured.trailing->masked && measured.trailing->masked->target_masked_bytes == 4,
         "Record/trailing masks used allocation offsets after slicing");
    auto different_compiler = fixture("??_R1A@?0A@A@Base@@8", 28);
    different_compiler.extent_source = d::ExtentSource::CoffDataAllocation;
    different_compiler.bytes.assign(28, std::byte{0});
    const auto unknown_rebuilt = d::DataRecordPair::capture(left, different_compiler, "msvc6");
    need(unknown_rebuilt->base().state() == d::RecordScopeState::Untyped &&
             unknown_rebuilt->base().comparison_size() == 28 && !unknown_rebuilt->base().fixed_size() &&
             unknown_rebuilt->base().profile().empty(),
         "Original compiler profile was borrowed to trim a rebuilt allocation");
    const auto different_layout = d::compare_data_record_pair(*unknown_rebuilt);
    need(different_layout.record.strict_percent < 100 && different_layout.record.data_statistics->base_bytes == 28,
         "Unknown rebuilt RTTI layout was silently normalized to the original ABI");
    const auto known_rebuilt = d::DataRecordPair::capture(left, different_compiler, "msvc6", "msvc6");
    need(known_rebuilt->base().state() == d::RecordScopeState::Profile &&
             known_rebuilt->base().comparison_size() == 24 && known_rebuilt->base().trailing_size() == 4,
         "Independent rebuilt profile could not establish its own record");
    right.name = "UserNamedData";
    right.extent_source = d::ExtentSource::Inferred;
    paired = d::DataRecordPair::capture(left, right, "msvc6");
    need(paired->base().state() == d::RecordScopeState::Untyped && !paired->base().kind() &&
             !paired->base().fixed_size() && paired->base().record_input().extent_source == d::ExtentSource::Inferred,
         "Target profile supplied an unconfirmed base type or extent");
    const auto left_before = signature(left), right_before = signature(right);
    NativeTaskControl pair_mutation;
    pair_mutation.progress = [&](const auto&) {
        left = {};
        right = {};
    };
    paired = d::DataRecordPair::capture(left, right, "msvc6", &pair_mutation);
    need(signature(paired->target().allocation()) == left_before &&
             signature(paired->base().allocation()) == right_before,
         "A callback changed the other side before paired capture was sealed");
    need(!d::DataRecordPair::capture(fixture("ordinary"), fixture("other"), "msvc6") &&
             !d::DataRecordPair::capture(fixture(), fixture(), "generic"),
         "Ordinary data incurred a typed scope");
    auto invalid = fixture();
    invalid.size = 0;
    refuses(invalid);
    invalid = fixture();
    invalid.address = UINT64_MAX;
    refuses(invalid);
    invalid = fixture();
    invalid.references = {reference(31)};
    refuses(invalid);
    invalid = fixture();
    invalid.annotations = {std::string(4097, 'x')};
    refuses(invalid);
}
void typed_allocations()
{
    auto original = fixture("user_char", 1);
    original.bytes.assign(1, std::byte{0x41});
    original.extent_source = d::ExtentSource::Mapping;
    auto rebuilt = fixture("user_char", 8);
    rebuilt.bytes.assign(8, std::byte{0x41});
    rebuilt.extent_source = d::ExtentSource::CoffDataAllocation;
    d::DebugDataType type;
    type.type_index = 0x70;
    type.size = 1;
    type.type_name = "char";
    type.layout_complete = true;
    rebuilt.debug_type = type;
    const auto pair = d::DataRecordPair::capture(original, rebuilt, "");
    need(pair && pair->record_view_available() && pair->base().state() == d::RecordScopeState::Typed &&
             pair->base().trailing_size() == 7 && pair->target().comparison_size() == 1,
         "CodeView allocation not split independently");
    const auto split = d::compare_data_record_pair(*pair);
    need(split.record.strict_percent == 100 && split.record.extent_confirmed &&
             split.allocation.strict_percent == 12.5 && split.trailing && split.trailing->compared_bytes == 7 &&
             !split.trailing->extent_confirmed,
         "Typed scope hid allocation measures");
    need(pair->base().record_input().debug_type &&
             pair->base().record_input().extent_source == d::ExtentSource::DebugType &&
             !pair->base().trailing_input()->debug_type,
         "Projection lost logical type or applied it to unclassified bytes");
    const auto json = d::data_record_comparison_json(split);
    need(json["version"] == 2 && json["base"]["state"] == "codeview-object" &&
             json["base"]["codeview_object_bytes"] == 1,
         "Typed scope provenance not reported");
    auto uncertain = rebuilt;
    uncertain.extent_source = d::ExtentSource::Inferred;
    const auto unknown = d::DataRecordPair::capture(uncertain, rebuilt, "");
    const auto compared = d::compare_data_record_pair(*unknown);
    need(unknown->target().comparison_size() == 8 && compared.record.strict_percent == 12.5 &&
             !compared.record.extent_confirmed,
         "Rebuilt type trimmed uncertain original bytes");
    auto plain = rebuilt;
    plain.debug_type.reset();
    need(!d::DataRecordPair::capture(uncertain, plain, ""), "Original type hypothesis supplied a rebuilt extent");
    auto conflict = rebuilt;
    conflict.references = {reference(0)};
    const auto crossing = d::DataRecordPair::capture(original, conflict, "");
    need(crossing->base().state() == d::RecordScopeState::BoundaryConflict && crossing->base().record_input().size == 8,
         "Type boundary split an atomic field");
    conflict = rebuilt;
    conflict.diagnostics = {"incomplete backing"};
    need(d::DataRecordPair::capture(original, conflict, "")->base().state() == d::RecordScopeState::EvidenceIncomplete,
         "Diagnostic allocation acquired a logical boundary");
    conflict = rebuilt;
    conflict.debug_type->size = 9;
    need(d::DataRecordPair::capture(original, conflict, "")->base().state() == d::RecordScopeState::BoundaryConflict,
         "Type crossed allocation bounds");
    const auto invalid_geometry = d::DataRecordPair::capture(original, conflict, "");
    need(!d::compare_data_record_pair(*invalid_geometry).allocation.complete,
         "Contradictory type evidence became a complete allocation comparison");
    conflict.debug_type->size = 0;
    need(!d::DataRecordPair::capture(original, conflict, ""), "Zero type erased allocation");
    auto bss_left = original, bss_right = rebuilt;
    bss_left.storage = bss_right.storage = d::Storage::Bss;
    bss_left.bytes.clear();
    bss_right.bytes.clear();
    const auto geometry = d::compare_data_record_pair(*d::DataRecordPair::capture(bss_left, bss_right, ""));
    need(geometry.record.strict_percent == 100 && geometry.record.data_statistics->bss_geometry && geometry.trailing,
         "Typed BSS geometry was not retained separately");
    auto large_bss = bss_right;
    large_bss.size = 0xfffffff0;
    large_bss.address = 0;
    const auto large_geometry = d::DataRecordPair::capture(bss_left, large_bss, "");
    need(large_geometry && large_geometry->base().trailing_size() == 0xffffffef &&
             large_geometry->base().allocation().bytes.empty() &&
             d::compare_data_record_pair(*large_geometry).record.strict_percent == 100,
         "Large BSS geometry required synthesized storage bytes");
    bool bad_profile = false;
    try {
        (void)d::DataRecordPair::capture(original, rebuilt, std::string(65, 'x'));
    } catch (const ValidationError&) {
        bad_profile = true;
    }
    need(bad_profile, "Oversized profile bypassed typed-scope capture budget");
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        original = {};
        rebuilt = {};
    };
    const auto sealed = d::DataRecordPair::capture(original, rebuilt, "", &control);
    need(sealed->base().record_input().size == 1 && sealed->target().allocation().size == 1,
         "Callback mutation changed sealed typed scope");
}
} // namespace
void historical_records(const std::filesystem::path& directory, std::string_view profile)
{
    std::size_t objects = 0, records = 0, arrays = 0;
    for (const auto& file : std::filesystem::directory_iterator(directory)) {
        if (file.path().extension() != ".obj")
            continue;
        need(++objects <= 64, "Historical record object limit exceeded");
        const auto object = d::load_coff(file.path());
        for (std::size_t index = 0; index < object.symbols().size(); ++index) {
            const auto& symbol = object.symbols()[index];
            if (!symbol.section || symbol.section_symbol || symbol.function())
                continue;
            const auto input = d::read_rebuilt_symbol(object, index);
            const auto record = d::capture_data_record_scope(input, profile);
            if (symbol.name.starts_with("??_R2")) {
                need(!record, "Variable RTTI array acquired a fixed pointer-count extent");
                ++arrays;
            }
            if (!record)
                continue;
            need(record->state() == d::RecordScopeState::Profile && record->comparison_size() == input.size &&
                     !record->trailing_input(),
                 "Historical fixed record differs from observed allocation geometry");
            const auto part = record->record_input();
            const auto compared = d::compare(part, part);
            need(compared.complete && compared.extent_confirmed && compared.strict_percent == 100,
                 "Historical RTTI record failed symbolic data comparison");
            ++records;
        }
    }
    need(records && arrays, "Historical corpus has no fixed records or variable arrays");
    std::cout << profile << ": " << objects << " objects; " << records << " fixed records; " << arrays
              << " variable arrays retained\n";
}

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 4 && std::string_view(argv[1]) == "--historical") {
                historical_records(argv[2], argv[3]);
                return 0;
            }
            if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
                testing::DiffRecordFixture fixture{argv[2]};
                return 0;
            }
            if (argc != 1)
                throw std::runtime_error("Usage: record tests [--emit-fixture DIRECTORY | --historical DIRECTORY PROFILE]");
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
        {"typed_allocations", typed_allocations},
    });
}
