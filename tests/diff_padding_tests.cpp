#include "diff_padding_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_padding.hpp"
#include <iostream>
#include <random>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using ::diffzilla::test::need;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        f();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid padding geometry accepted");
}
SymbolInput data(std::uint64_t size, ExtentSource extent = ExtentSource::Mapping)
{
    SymbolInput input;
    input.storage = Storage::ReadOnlyData;
    input.size = size;
    input.extent_source = extent;
    input.bytes.resize(static_cast<std::size_t>(size), std::byte{0});
    return input;
}
void tests()
{
    auto original = data(16, ExtentSource::Inferred), base = data(13, ExtentSource::CoffDataAllocation);
    const auto baseline = analyze_padding(original, base);
    need(baseline.paired_data_scope && baseline.target.unconfirmed_tail == MaskSpan{13, 3} &&
             baseline.target.probable_zero_tail == MaskSpan{13, 3} && baseline.base.established.empty(),
         "No probable target tail");
    const auto before = compare(original, base);
    need(before.strict_percent == 81.25 && !before.extent_confirmed &&
             before.data_statistics->state == DataState::ExtentUnconfirmed,
         "Observation changed comparison policy");
    need(before.padding && *before.padding == baseline && !before.annotations.empty(),
         "Comparison did not retain padding evidence");
    need(format_padding_analysis(baseline).find("extent is still unconfirmed") != std::string::npos,
         "Tail label lost uncertainty");
    auto embedded = original, embedded_base = base;
    embedded.bytes[0] = embedded_base.bytes[0] = std::byte{'a'};
    embedded.bytes[2] = embedded_base.bytes[2] = std::byte{'b'};
    need(analyze_padding(embedded, embedded_base).target.probable_zero_tail == MaskSpan{13, 3},
         "First NUL truncated an embedded string");
    auto changed = original;
    changed.bytes.back() = std::byte{0xcc};
    const auto nonzero = analyze_padding(changed, base);
    need(nonzero.target.unconfirmed_tail && !nonzero.target.probable_zero_tail &&
             nonzero.target.unconfirmed_tail_nonzero_bytes == 1,
         "Nonzero fill was guessed as padding");
    // An inferred rebuilt size reaches its next symbol, so it bounds an unconfirmed tail. An unknown one doesn't.
    for (const auto source : {ExtentSource::Unknown, ExtentSource::Inferred}) {
        auto unconfirmed = base;
        unconfirmed.extent_source = source;
        need(bool(analyze_padding(original, unconfirmed).target.unconfirmed_tail) == (source == ExtentSource::Inferred),
             "Unconfirmed base established a tail boundary");
    }
    changed = original;
    changed.extent_source = ExtentSource::Mapping;
    need(!analyze_padding(changed, base).target.unconfirmed_tail, "Established char extent was trimmed");
    changed = original;
    changed.bytes.resize(15);
    need(!analyze_padding(changed, base).target.probable_zero_tail &&
             !analyze_padding(changed, base).target.unconfirmed_tail_backed,
         "Missing backing was treated as zeros");
    changed = original;
    changed.bytes.push_back(std::byte{0});
    need(!analyze_padding(changed, base).target.probable_zero_tail && !compare(changed, base).complete,
         "Extra captured bytes became a probable tail or changed incomplete-input admission");
    for (const auto state : {diffzilla::diff::ReferenceState::Accepted, diffzilla::diff::ReferenceState::Observed,
                             diffzilla::diff::ReferenceState::Unresolved, diffzilla::diff::ReferenceState::Rejected}) {
        changed = original;
        Reference field;
        field.offset = 12;
        field.width = 4;
        field.state = state;
        changed.references.push_back(field);
        const auto observed = analyze_padding(changed, base);
        need(observed.target.unconfirmed_tail_has_fields && !observed.target.probable_zero_tail,
             "Crossing or rejected field was hidden");
    }
    changed = original;
    Reference unknown;
    unknown.width = 0;
    changed.references.push_back(unknown);
    need(!analyze_padding(changed, base).target.probable_zero_tail, "Unknown-width field permitted tail inference");
    changed = original;
    Reference invalid;
    invalid.offset = 100;
    changed.references.push_back(invalid);
    const auto uncertain = analyze_padding(changed, base);
    need(!uncertain.target.probable_zero_tail && uncertain.target.unconfirmed_tail_fields_uncertain,
         "Out-of-range field permitted padding inference");
    for (auto* input : {&original, &base})
        input->storage = Storage::Bss;
    need(!analyze_padding(original, base).target.unconfirmed_tail, "BSS reservation was called byte padding");
    original = data(16, ExtentSource::Inferred);
    base = data(13, ExtentSource::CoffDataAllocation);
    changed = original;
    changed.storage = Storage::Code;
    need(!analyze_padding(changed, base).target.unconfirmed_tail, "Code zero run was trimmed as data");
    changed.storage_ranges = {{0, 16, StorageRangeKind::Data}};
    need(analyze_padding(changed, base).target.probable_zero_tail.has_value(),
         "Independently declared code-storage data was ignored");
    changed.storage_ranges = {{0, 13, StorageRangeKind::Data}, {13, 3, StorageRangeKind::Padding}};
    auto explicit_padding = analyze_padding(changed, base);
    need(explicit_padding.target.established == std::vector<MaskSpan>{{13, 3}} &&
             explicit_padding.target.established_bytes == 3 &&
             explicit_padding.target.established_initialized_bytes == 3 && !explicit_padding.paired_data_scope,
         "Declared padding established ordinary data semantics");
    // A self MOV / NOP sequence remains code, including independent filler evidence.
    auto filler = data(4);
    filler.storage = Storage::Code;
    filler.bytes = {std::byte{0x8b}, std::byte{0xc0}, std::byte{0x90}, std::byte{0xc3}};
    filler.unreachable_filler = {{0, 3}};
    need(analyze_padding(filler, filler).empty(), "No-effect instruction evidence became declared padding");
    changed.bytes.resize(14);
    explicit_padding = analyze_padding(changed, base);
    need(explicit_padding.target.established_bytes == 3 && explicit_padding.target.established_initialized_bytes == 1,
         "Unbacked declared padding geometry was fabricated or dropped");
    changed.storage_ranges = {{13, 4, StorageRangeKind::Padding}};
    refuses([&] { (void)analyze_padding(changed, base); });
    changed.storage_ranges = {{13, 3, StorageRangeKind::Padding}, {14, 1, StorageRangeKind::Data}};
    refuses([&] { (void)analyze_padding(changed, base); });
    changed.storage_ranges = {{13, 3, StorageRangeKind::Padding}};
    Reference in_padding;
    in_padding.offset = 12;
    changed.references = {in_padding};
    refuses([&] { (void)analyze_padding(changed, base); });
    changed = original;
    changed.diagnostics = {"Unavailable evidence"};
    need(!analyze_padding(changed, base).target.probable_zero_tail, "Incomplete input created probable padding");
    auto empty = data(0);
    need(!analyze_padding(original, empty).target.unconfirmed_tail, "Empty base erased an unknown allocation");
    const auto mirrored = analyze_padding(base, original);
    need(mirrored.base == baseline.target && mirrored.target == baseline.base,
         "Side swap changed independent tail evidence");
    auto large = data(0);
    large.size = UINT64_MAX;
    large.extent_source = ExtentSource::Inferred;
    const auto huge = analyze_padding(large, base);
    need(huge.target.unconfirmed_tail && !huge.target.unconfirmed_tail_backed && !huge.target.probable_zero_tail,
         "Large unbacked geometry was allocated or guessed");
    // Independent byte oracle: inspect each generated suffix without using analysis helpers.
    std::mt19937 random(0x504144);
    for (unsigned n = 0; n < 1000; ++n) {
        const auto logical = 1 + random() % 64, tail = 1 + random() % 32;
        auto a = data(logical + tail, ExtentSource::Inferred), b = data(logical, ExtentSource::Mapping);
        bool zero = true;
        for (std::size_t at = logical; at < a.bytes.size(); ++at) {
            a.bytes[at] = (random() % 9 == 0) ? std::byte{1} : std::byte{0};
            zero &= a.bytes[at] == std::byte{0};
        }
        const bool field = random() % 3 == 0;
        if (field) {
            Reference f;
            f.offset = logical;
            f.state = diffzilla::diff::ReferenceState::Rejected;
            a.references.push_back(f);
        }
        const auto observed = analyze_padding(a, b);
        need(observed.target.unconfirmed_tail == MaskSpan{logical, tail} &&
                 observed.target.probable_zero_tail.has_value() == (zero && !field),
             "Seeded suffix result disagreed with independent oracle");
    }
    auto a = original, b = base;
    bool consumed = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) {
        consumed = true;
        a = {};
        b = {};
    };
    need(analyze_padding(a, b, &control) == baseline && consumed, "Callback changed captured observation");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)analyze_padding(original, base, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Padding analysis ignored cancellation");
    need(original.bytes.size() == 16 && base.bytes.size() == 13 &&
             compare(original, base).strict_percent == before.strict_percent,
         "Padding analysis mutated comparison inputs");
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            const std::filesystem::path root(argv[2]);
            std::filesystem::create_directories(root);
            testing::DiffPaddingFixture fixture(root);
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
