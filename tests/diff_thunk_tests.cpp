#include "diffzilla/diff_thunks.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <array>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected thunk limit refusal");
}
std::vector<std::byte> bytes()
{
    auto out = testing::SyntheticPe{}.build();
    const auto at = [](std::uint32_t rva) { return rva - 0x1000 + 0x200; };
    const auto jump = [&](std::uint32_t from, std::uint32_t to) {
        out[at(from)] = std::byte{0xe9};
        testing::put32(out, at(from) + 1, to - from - 5);
    };
    const auto imported = [&](std::uint32_t from, std::uint32_t slot) {
        out[at(from)] = std::byte{0xff};
        out[at(from) + 1] = std::byte{0x25};
        testing::put32(out, at(from) + 2, 0x400000 + slot);
    };
    out[at(0x1100)] = std::byte{0xc3};
    jump(0x1000, 0x1100);
    out[at(0x1020)] = std::byte{0xeb};
    out[at(0x1020) + 1] = std::byte{0x0e};
    jump(0x1030, 0x1100);
    imported(0x1040, testing::SyntheticPe::kernel_slots_rva);
    imported(0x1050, testing::SyntheticPe::kernel_slots_rva);
    imported(0x1060, testing::SyntheticPe::socket_slots_rva);
    imported(0x1080, testing::SyntheticPe::kernel_slots_rva + 4);
    jump(0x10a0, 0x1040);
    jump(0x10b0, 0x1050);
    jump(0x10c0, 0x10c0);
    jump(0x10d0, 0x1100);
    jump(0x10e0, 0x1100);
    out[at(0x11fc)] = std::byte{0xe9};
    out[testing::SyntheticPe::at(0x2100)] = std::byte{0xe9};
    return out;
}
void original_call_jump()
{
    constexpr Rva call{0x10f0};
    const auto inspect = [&](std::uint32_t target, auto change) {
        auto raw = bytes();
        raw[0x2f0] = std::byte{0xe8};
        testing::put32(raw, 0x2f1, target - call.value - 5);
        change(raw);
        const auto image = parse_pe(std::move(raw));
        return d::inspect_original_call_jump(image, call, image.read(call, 5));
    };
    const auto unchanged = [](auto&) {};
    const auto jump = inspect(0x1000, unchanged);
    need(jump && jump->call_target.value == 0x1000 && jump->jump_destination.value == 0x1100,
         "The physical call target was replaced by its destination");
    const auto short_jump = inspect(0x1020, [](auto& raw) { raw[0x230] = std::byte{0xc3}; });
    need(short_jump && short_jump->call_target.value == 0x1020 && short_jump->jump_destination.value == 0x1030,
         "A verified short direct jump was not shown");
    for (auto rejected : {0x1020u, 0x1040u, 0x10c0u, 0x11fcu, 0x2100u, 0x4000u, 0x10f1u, 0x1100u})
        need(!inspect(rejected, unchanged), "Incompatible or unbacked target produced a direct-jump inspection");
    need(!inspect(0x1000, [](auto& raw) { raw[0x200] = std::byte{0x75}; }), "A conditional jump was shown as direct");
    need(!inspect(0x1000, [](auto& raw) { raw[0x2f0] = std::byte{0xe9}; }), "A jump was mistaken for a call");
    need(!inspect(0x1000, [](auto& raw) { testing::put32(raw, 0x201, 0x2100 - 0x1005); }),
         "A jump into non-executable storage supplied a navigation target");
    need(!inspect(call.value - 1, [](auto& raw) { raw[0x2ef] = std::byte{0xeb}; raw[0x2d9] = std::byte{0xc3}; }),
         "A short jump whose displacement overlaps the call opcode was accepted");
    const auto image = parse_pe(bytes());
    const std::array mismatched{std::byte{0xe8}, std::byte{}, std::byte{}, std::byte{}, std::byte{}};
    need(!d::inspect_original_call_jump(image, call, mismatched), "A different displayed byte source was trusted");
}
constexpr std::uint32_t text_file(std::uint32_t rva) { return rva - 0x1000 + 0x200; }
void put_direct(std::vector<std::byte>& raw, std::uint32_t from, std::uint32_t to, std::byte opcode = std::byte{0xe9})
{
    raw.at(text_file(from)) = opcode;
    testing::put32(raw, text_file(from) + 1, to - from - 5);
}
void incremental_link_candidate()
{
    constexpr Rva first{0x1003}, last{first.value + 11 * 5}, end{last.value + 5}, call{0x1090};
    constexpr std::uint32_t body = 0x10c0;
    const auto make = [&](Rva target) {
        auto raw = testing::SyntheticPe{.imports = false}.build();
        std::fill(raw.begin() + 0x200, raw.begin() + 0x400, std::byte{0xcc});
        for (unsigned n = 0; n < 12; ++n) put_direct(raw, first.value + n * 5, body + 3 * (n % 5));
        for (unsigned n = 0; n < 5; ++n) raw[text_file(body + 3 * n)] = std::byte{0xc3};
        put_direct(raw, call.value, target.value, std::byte{0xe8});
        // Intentionally before the end of the slot range. The PE entry is not a scan bound.
        testing::put32(raw, testing::SyntheticPe::optional + 16, first.value);
        return raw;
    };
    const auto image = parse_pe(make(first));
    const auto candidate = d::detect_incremental_link_table(image);
    need(candidate && candidate->slot_range() == ImageRange{first, end.value} && candidate->slot_count() == 12 &&
         candidate->distinct_destinations() == 5 && candidate->leading_padding() == 3 &&
         candidate->trailing_padding() == call.value - end.value, "Candidate evidence lost entries or included padding");
    need(candidate->destination_at(first) == Rva{body} && candidate->destination_at(Rva{first.value + 25}) == Rva{body} &&
         candidate->destination_at(last) == Rva{body + 3}, "Repeated destinations collapsed physically distinct slots");
    for (const auto not_slot : {Rva{first.value - 1}, Rva{first.value + 1}, Rva{last.value + 4}, end, call, Rva{body}})
        need(!candidate->destination_at(not_slot), "An interior byte or padding looked like a slot");
    const auto displayed = image.read(call, 5);
    const auto proved = candidate->inspect_call(image, call, displayed);
    need(proved && proved->call_target == first && proved->jump_destination == Rva{body}, "Verified call lost physical jump evidence");
    auto changed = displayed;
    changed[1] ^= std::byte{1};
    need(!candidate->inspect_call(image, call, changed), "Mismatched displayed bytes were accepted");
    const auto image2 = parse_pe(make(last));
    need(!candidate->inspect_call(image2, call, image2.read(call, 5)), "A cached candidate was applied to a different image");
    const auto last_candidate = d::detect_incremental_link_table(image2);
    const auto last_proof = last_candidate ? last_candidate->inspect_call(image2, call, image2.read(call, 5)) : std::nullopt;
    need(last_proof && last_proof->call_target == last && last_proof->jump_destination == Rva{body + 3}, "Last slot was lost");
    for (auto target : {end, Rva{first.value + 1}, Rva{body}}) {
        const auto other = parse_pe(make(target));
        const auto table = d::detect_incremental_link_table(other);
        need(table && !table->inspect_call(other, call, other.read(call, 5)), "A call outside exact table slots was annotated");
    }
    const auto reject = [&](auto edit, const char* reason) {
        auto raw = make(first);
        edit(raw);
        need(!d::detect_incremental_link_table(parse_pe(std::move(raw))), reason);
    };
    reject([](auto& raw) { raw[0x200] = std::byte{0xc3}; }, "An interior run was treated as a prefix");
    reject([&](auto& raw) { raw[text_file(end.value)] = std::byte{0x90}; }, "Unbounded run without a separator was accepted");
    reject([&](auto& raw) { raw[text_file(first.value + 2 * 5)] = std::byte{0xcc}; }, "Short or discontiguous run was accepted");
    reject([&](auto& raw) { put_direct(raw, end.value + 1, body); }, "A following jump run was mistaken for code after the separator");
    reject([&](auto& raw) { for (unsigned n = 0; n < 12; ++n) put_direct(raw, first.value + n * 5, body); },
           "A run without distinct destinations was called a candidate");
    reject([](auto& raw) { testing::put32(raw, testing::SyntheticPe::section_table + 36, 0x40000040); }, "Non-executable .text was accepted");
    reject([](auto& raw) {
        testing::put_text(raw, testing::SyntheticPe::section_table + 40, std::string_view(".text\0", 6));
    }, "Ambiguous .text section identity was accepted");
    for (const auto bad : {0x1002u, first.value, last.value + 2, end.value, 0x2000u, 0x4000u}) {
        reject([&](auto& raw) { put_direct(raw, last.value, bad); }, "An overlapping, backward, or non-code destination supplied evidence");
    }
    reject([&](auto& raw) {
        testing::put32(raw, testing::SyntheticPe::section_table + 8, 0x300);
        put_direct(raw, last.value, 0x1200);
    }, "A destination in zero fill supplied evidence");
    reject([&](auto& raw) {
        testing::put32(raw, testing::SyntheticPe::section_table + 8, 0xc0);
    }, "A destination in the file alignment tail supplied evidence");
    reject([&](auto& raw) {
        put_direct(raw, last.value, 0x11ff);
        raw[0x3ff] = std::byte{0x8b};
    }, "An incomplete instruction was treated as a backed destination");
    reject([&](auto& raw) {
        testing::put32(raw, testing::SyntheticPe::section_table + 8, last.value - 0x1000 + 4);
    }, "A partially backed final slot supplied evidence");
    reject([&](auto& raw) {
        const auto section = testing::SyntheticPe::section_table;
        testing::put32(raw, section + 16, 0);
        testing::put32(raw, section + 20, 0xfffffe00u);
    }, "A section without file backing supplied evidence");
    need(!d::detect_incremental_link_table(parse_pe(bytes())), "Ordinary jump inspection became a table claim");
}
void incremental_link_candidate_work_bound()
{
    const auto make = [](unsigned lead, unsigned count, unsigned separator) {
        auto raw = testing::SyntheticPe{.imports = false}.build();
        raw.resize(0x8200);
        testing::put16(raw, testing::SyntheticPe::pe + 6, 1);
        testing::put32(raw, testing::SyntheticPe::optional + 56, 0x10000);
        testing::put_section(raw, 0, ".text", 0x1000, 0x8000, 0x200, 0x8000, 0x60000020);
        std::fill(raw.begin() + 0x200, raw.end(), std::byte{0xcc});
        const auto entry = 0x1000 + lead + 5 * count + separator;
        for (unsigned n = 0; n < count; ++n) put_direct(raw, 0x1000 + lead + 5 * n, entry + n % 4);
        for (unsigned n = 0; n < 4; ++n) raw[text_file(entry + n)] = std::byte{0xc3};
        put_direct(raw, entry + 4, 0x1000 + lead + 5 * (count - 1), std::byte{0xe8});
        return parse_pe(std::move(raw));
    };
    const auto image = make(32, 4096, 4096);
    const auto candidate = d::detect_incremental_link_table(image);
    need(candidate && candidate->slot_count() == 4096 && candidate->distinct_destinations() == 4,
         "The complete run at the scan bounds was lost");
    const Rva call{static_cast<std::uint32_t>(candidate->slot_range().end) + candidate->trailing_padding() + 4};
    const auto call_bytes = image.read(call, 5);
    for (unsigned i = 0; i < 8192; ++i) {
        auto jump = candidate->inspect_call(image, call, call_bytes);
        need(jump && jump->call_target.value == candidate->slot_range().end - 5, "Lookup at the last slot was unstable");
        need(candidate->destination_at(Rva{candidate->slot_range().start.value + (i % 4096) * 5}).has_value(), "Slot lookup lost an entry");
    }
    need(!d::detect_incremental_link_table(make(33, 8, 1)) && !d::detect_incremental_link_table(make(2, 4097, 1)) &&
         !d::detect_incremental_link_table(make(2, 8, 4097)), "A bound silently truncated the evidence");
}
void bound_storage_and_observers()
{
    auto raw = bytes();
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor, testing::SyntheticPe::kernel_slots_rva);
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor + 4, 1);
    testing::put32(raw, testing::SyntheticPe::kernel_slots + 4, 0x80000017u);
    const auto bound = d::capture_link_thunks(parse_pe(raw));
    const auto proof = bound.compare(0x1040, 0x1050);
    need(proof.equivalent() && proof.actual().imported && proof.actual().imported->name.empty() &&
             !proof.actual().imported->ordinal &&
             proof.actual().imported->identity_basis == d::PeImportIdentityBasis::AddressStorageAlias &&
             proof.actual().imported->bound_value == testing::SyntheticPe::handle_name_rva,
         "Explicit lookup aliased bound IAT storage and manufactured a name");
    const auto other_slot = bound.compare(0x1080, 0x1050);
    need(other_slot.actual().imported && other_slot.actual().imported->name.empty() &&
             !other_slot.actual().imported->ordinal && !other_slot.equivalent(),
         "Bound ordinal bits supplied identity or merged separate slots");

    raw = bytes();
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor, 0);
    testing::put32(raw, testing::SyntheticPe::optional + 96 + 11 * 8, 0x2100);
    testing::put32(raw, testing::SyntheticPe::optional + 96 + 11 * 8 + 4, 8);
    const auto bound_directory = d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1050);
    need(bound_directory.equivalent() && bound_directory.actual().imported &&
             bound_directory.actual().imported->name.empty() && !bound_directory.actual().imported->ordinal,
         "Missing timestamp made bound-directory fallback look unbound");

    raw = bytes();
    testing::put32(raw, testing::SyntheticPe::kernel_lookup, testing::SyntheticPe::handle_name_rva);
    testing::put32(raw, testing::SyntheticPe::kernel_lookup + 4, testing::SyntheticPe::handle_name_rva);
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor + 4, 1);
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor + 16, testing::SyntheticPe::kernel_lookup_rva + 4);
    testing::put32(raw, testing::SyntheticPe::kernel_lookup + 12, 0);
    // Arrange the IAT one DWORD after the INT. The first lookup remains safe;
    // the second overlaps bound address storage.
    const auto code_at = [](std::uint32_t rva) { return rva - 0x1000 + 0x200; };
    testing::put32(raw, code_at(0x1040) + 2, 0x400000 + testing::SyntheticPe::kernel_lookup_rva + 4);
    testing::put32(raw, code_at(0x1050) + 2, 0x400000 + testing::SyntheticPe::kernel_lookup_rva + 4);
    testing::put32(raw, code_at(0x1080) + 2, 0x400000 + testing::SyntheticPe::kernel_lookup_rva + 8);
    const auto partial = d::capture_link_thunks(parse_pe(raw));
    const auto safe = partial.compare(0x1040, 0x1050);
    const auto opaque = partial.compare(0x1080, 0x1050);
    need(safe.actual().imported && safe.actual().imported->name == "GetStdHandle" && opaque.actual().imported &&
             opaque.actual().imported->name.empty(),
         "Partial bound alias lost a safe name or promoted an address");

    NativeTaskControl control;
    control.progress = [](const NativeTaskProgress& progress) {
        if (progress.phase == "pe-import-identities")
            throw ValidationError("import observer failed");
    };
    bool observed = false;
    try {
        (void)d::capture_link_thunks(parse_pe(bytes()), {}, &control);
    } catch (const ValidationError& error) {
        observed = std::string_view(error.what()) == "import observer failed";
    }
    need(observed, "Thunk capture swallowed a caller exception as an import diagnostic");
}
void run()
{
    auto source = parse_pe(bytes());
    const auto hash = source.sha256();
    const auto reader = d::capture_link_thunks(source);
    need(reader.import_problem().empty() && reader.import_slots() == 3 && reader.image_sha256() == hash,
         "Declared import catalog changed");
    const auto relative = reader.compare(0x1000, 0x1100);
    need(relative.equivalent() && relative.relation() == d::ThunkRelation::ActualToExpected &&
             relative.actual().steps.size() == 1 && relative.actual().steps[0].destination_rva == 0x1100 &&
             relative.image_sha256() == hash,
         "Relative JMP was not tied to the declared entry");
    const auto reverse = reader.compare(0x1100, 0x1000);
    need(reverse.equivalent() && reverse.relation() == d::ThunkRelation::ExpectedToActual, "Reverse thunk path lost");
    const auto chain = reader.compare(0x1020, 0x1100);
    need(chain.equivalent() && chain.actual().steps.size() == 2 &&
             chain.actual().steps[0].kind == d::ThunkStepKind::Relative8,
         "Short/near chain lost");
    const auto imported = reader.compare(0x1040, 0x1050);
    need(imported.equivalent() && imported.relation() == d::ThunkRelation::SameImportSlot &&
             imported.actual().imported &&
             imported.actual().imported->slot_rva == testing::SyntheticPe::kernel_slots_rva &&
             imported.actual().imported->name == "GetStdHandle",
         "IAT alias did not use the declared slot");
    need(reader.compare(0x10a0, 0x10b0).equivalent(), "Relative paths into identical IAT slot lost");
    const auto ordinal = reader.compare(0x1060, 0x1060);
    need(ordinal.equivalent(), "Same code entry failed");
    const auto ordinal_fact = reader.compare(0x1060, 0x1040);
    need(!ordinal_fact.equivalent() && ordinal_fact.actual().imported && ordinal_fact.actual().imported->ordinal == 23,
         "Ordinal import became a named/unknown byte pointer");
    need(!reader.compare(0x1040, 0x1080).equivalent(), "Different import functions matched");
    const auto shared_tail = reader.compare(0x10d0, 0x10e0);
    need(!shared_tail.equivalent() && shared_tail.actual().terminal_rva == shared_tail.expected().terminal_rva,
         "Distinct declarations merged because their tails converge");
    need(reader.compare(0x10c0, 0x1100).actual().stop == d::ThunkStop::Cycle, "Cyclic JMP accepted");
    need(reader.compare(0x11fc, 0x1100).actual().stop == d::ThunkStop::MissingCode, "JMP crossed executable backing");
    need(reader.compare(0x2100, 0x1100).actual().stop == d::ThunkStop::MissingCode, "Data bytes became a thunk");
    need(reader.compare(0x4000, 0x1100).actual().stop == d::ThunkStop::OutsideImage, "Out-of-image entry became code");
    auto limits = d::LinkThunkLimits{};
    limits.hops = 1;
    need(d::capture_link_thunks(source, limits).compare(0x1020, 0x1100).actual().stop == d::ThunkStop::HopLimit,
         "Hop budget silently truncated a proof");
    auto raw = bytes();
    testing::put32(raw, testing::SyntheticPe::kernel_slots, 0);
    need(d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1050).equivalent(),
         "Raw IAT word was used as runtime function address");
    raw = bytes();
    testing::put32(raw, testing::SyntheticPe::socket_lookup, testing::SyntheticPe::handle_name_rva);
    testing::put32(raw, testing::SyntheticPe::socket_descriptor + 12, testing::SyntheticPe::kernel_library_rva);
    const auto duplicated_name = d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1060);
    need(!duplicated_name.equivalent() && duplicated_name.actual().imported && duplicated_name.expected().imported &&
             duplicated_name.actual().imported->name == duplicated_name.expected().imported->name,
         "Same import name merged separate writable IAT slots");
    raw = bytes();
    std::copy_n(raw.begin() + testing::SyntheticPe::kernel_descriptor, 20,
                raw.begin() + testing::SyntheticPe::socket_descriptor);
    need(d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1050).actual().stop == d::ThunkStop::AmbiguousImport,
         "Duplicate import declarations collapsed");
    raw = bytes();
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor, 0);
    testing::put32(raw, testing::SyntheticPe::kernel_descriptor + 4, 0x12345678);
    testing::put32(raw, testing::SyntheticPe::kernel_slots, 0x81234567);
    testing::put32(raw, testing::SyntheticPe::kernel_slots + 4, 0x76543210);
    const auto bound = d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1050);
    need(bound.equivalent() && bound.actual().imported && bound.actual().imported->bound_value == 0x81234567u &&
             bound.actual().imported->name.empty() && !bound.actual().imported->ordinal,
         "Bound IAT address became an ordinal, name or runtime jump target");
    limits = {};
    limits.imports = 1;
    const auto limited = d::capture_link_thunks(source, limits);
    need(!limited.import_problem().empty() && limited.compare(0x1000, 0x1100).equivalent() &&
             !limited.compare(0x1040, 0x1050).equivalent(),
         "Partial catalog manufactured import equivalence or disabled unrelated relative paths");
    raw = bytes();
    testing::put32(raw, testing::SyntheticPe::import_directory + 4, 20);
    need(!d::capture_link_thunks(parse_pe(raw)).import_problem().empty(),
         "Import descriptor escaped its declared directory");
    raw = bytes();
    raw[testing::SyntheticPe::kernel_library] = std::byte{0xe9};
    const auto named_bytes = d::capture_link_thunks(parse_pe(raw)).compare(0x1040, 0x1050);
    need(named_bytes.equivalent() && named_bytes.actual().imported &&
             static_cast<unsigned char>(named_bytes.actual().imported->library[0]) == 0xe9,
         "Raw legacy import-name bytes were transcoded");
    auto live = source;
    NativeTaskControl control;
    control.progress = [&](const auto&) { live = parse_pe(testing::SyntheticPe{}.build()); };
    const auto sealed = d::capture_link_thunks(live, {}, &control);
    need(sealed.image_sha256() == hash && sealed.compare(0x1000, 0x1100).equivalent(),
         "Capture callback changed owned bytes");
    auto mutable_reader = reader;
    control.progress = [&](const auto&) { mutable_reader = d::capture_link_thunks(live); };
    need(mutable_reader.compare(0x1000, 0x1100, &control).image_sha256() == hash,
         "Compare callback changed retained thunk reader");
    auto copied = reader;
    auto moved = std::move(copied);
    need(copied.image_sha256() == moved.image_sha256(), "Move invalidated immutable reader");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)reader.compare(0x1000, 0x1100, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Thunk trace ignored cancellation");
    limits = {};
    limits.input_bytes = 1;
    refuses([&] { (void)d::capture_link_thunks(source, limits); });
    limits = {};
    limits.retained_bytes = 1;
    refuses([&] { (void)d::capture_link_thunks(source, limits); });
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", run},
        {"bound_storage_and_observers", bound_storage_and_observers},
        {"original_call_jump", original_call_jump},
        {"incremental_link_candidate", incremental_link_candidate},
        {"incremental_link_candidate_work_bound", incremental_link_candidate_work_bound},
    });
}
