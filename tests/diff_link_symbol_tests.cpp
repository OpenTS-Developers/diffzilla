#include "diffzilla/diff_link_symbol.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_project.hpp"
#include "diff_object_data.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template <class F> void refused(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected linked symbol refusal");
}
std::size_t definition(const d::Object& object, std::string_view name)
{
    const auto value = d::find_definition(object, name);
    need(value.has_value(), "Fixture definition is missing");
    return *value;
}
void run(const fs::path& root)
{
    const auto folder = root / "case";
    testing::emit_link_symbol_fixture(folder);
    const auto model = load_project_read_view(folder / "project");
    const auto original = load_pe(folder / "original.exe");
    testing::LinkObjectsFixture f;
    const auto map = d::parse_link_map(f.map_text);
    const auto input = f.input();
    const auto placed = d::analyze_linked_objects(map, f.image, std::span(&input, 1));
    const auto symbol = definition(input.object, "Entry");
    auto capture = d::read_linked_symbol(placed, f.image, 0, symbol);
    need(capture.payload_available && capture.rva == 0x1000u && capture.file_offset == 0x200u &&
             capture.verified_fields == 3 && !capture.unavailable_fields && !capture.literal_different &&
             capture.input.references.size() == 3 && capture.input.bytes == f.image.read(Rva{0x1000}, 17),
         "Linked capture substituted COFF bytes or lost verified fields");
    need(capture.input.address == 0x401000u && capture.input.references[2].target_absolute_value == 0u,
         "Real linked address/absolute zero lost");
    Listing listing(model, &original);
    const auto target = d::project_symbol_input(model, original, listing, "entry");
    d::resolve_reference_addresses(capture.input, model, nullptr, "unit");
    auto options = d::configured_options(model.diff_configuration());
    options.toolchain = model.toolchain();
    options.mask_settings_resolved = true;
    const auto compared = d::compare(target, capture.input, options);
    need(compared.complete && compared.extent_confirmed && compared.strict_percent == 100 &&
             compared.code_only_percent == 100,
         "Shifted linked pointers/calls did not normalize to the mapping");
    need(model.work_stats().legacy_materializations == 0, "Linked comparison flattened mapping");
    {
        // An undefined external the link bound to another input's absolute
        // definition (the CRT's __except_list) compares as that absolute value.
        auto external = f.coff_bytes;
        std::uint32_t table = 0;
        for (unsigned n = 0; n != 4; ++n)
            table |= std::to_integer<std::uint32_t>(external[8 + n]) << (n * 8);
        const auto absolute = std::ranges::find(input.object.symbols(), "__except_list", &d::Symbol::name);
        need(absolute != input.object.symbols().end(), "Fixture absolute symbol missing");
        testing::put16(external, table + 18 * absolute->raw_index + 12, 0);
        auto external_input = input;
        external_input.object = d::parse_coff(external);
        std::vector<d::LinkObjectInput> providers{external_input, f.input("absolute-provider", "not-listed.obj")};
        const auto provided = d::analyze_linked_objects(map, f.image, providers);
        auto linked = d::read_linked_symbol(provided, f.image, 0, definition(external_input.object, "Entry"));
        const auto& field = linked.input.references[2];
        need(linked.verified_fields == 3 && field.target_absolute_value == 0u &&
                 field.coff_target_location == d::Location::Absolute && !field.coff_undefined_external,
             "Provided absolute definition was not captured as the linked absolute value");
        d::resolve_reference_addresses(linked.input, model, nullptr, "unit");
        const auto same = d::compare(target, linked.input, options);
        need(same.complete && same.strict_percent == 100, "Provided absolute zero did not compare as absolute zero");
    }
    auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[0x201] ^= std::byte{1};
    auto changed_image = parse_pe(bytes);
    auto changed = d::analyze_linked_objects(map, changed_image, std::span(&input, 1));
    auto numeric = d::read_linked_symbol(changed, changed_image, 0, symbol);
    need(numeric.input.bytes[1] == bytes[0x201] && numeric.verified_fields == 2 && numeric.unavailable_fields == 1 &&
             numeric.input.references.size() == 2 && numeric.input.references[0].offset == 6,
         "A failed equation was displayed using the intended COFF target");
    d::resolve_reference_addresses(numeric.input, model, nullptr, "unit");
    const auto wrong = d::compare(target, numeric.input, options);
    need(!wrong.complete && !wrong.extent_confirmed && wrong.strict_percent < 100 && wrong.code_only_percent < 100,
         "Wrong linked field was excused as mapping-only equality");
    refused([&] { (void)d::read_linked_symbol(placed, changed_image, 0, symbol); });
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[0x210] = std::byte{0x90};
    changed_image = parse_pe(bytes);
    changed = d::analyze_linked_objects(map, changed_image, std::span(&input, 1));
    numeric = d::read_linked_symbol(changed, changed_image, 0, symbol);
    need(numeric.literal_different == 1 && numeric.input.bytes.back() == std::byte{0x90} &&
             numeric.input.extent_source == d::ExtentSource::Inferred && !numeric.input.diagnostics.empty(),
         "Stale COFF body manufactured linked bytes or a confirmed extent");
    std::vector duplicates{input, input};
    duplicates.back().id = "duplicate";
    const auto ambiguous = d::analyze_linked_objects(map, f.image, duplicates);
    const auto missing = d::read_linked_symbol(ambiguous, f.image, 0, symbol);
    need(!missing.payload_available && !missing.rva && missing.input.bytes.empty() && missing.input.references.empty(),
         "Ambiguous placement borrowed COFF payload");
    for (const auto name : {"Data", "Bss"}) {
        const auto part = d::read_linked_symbol(placed, f.image, 0, definition(input.object, name));
        need(part.payload_available && part.input.extent_source == d::ExtentSource::Inferred,
             "MAP point/section end confirmed an ordinary data extent");
        if (std::string_view(name) == "Bss")
            need(part.input.bytes.empty() && part.input.size == 64, "BSS synthesized initialized payload");
    }
    auto common_bytes = f.coff_bytes;
    const auto bss = definition(input.object, "Bss");
    const auto table = std::to_integer<std::uint32_t>(common_bytes[8]) |
                       (std::to_integer<std::uint32_t>(common_bytes[9]) << 8) |
                       (std::to_integer<std::uint32_t>(common_bytes[10]) << 16) |
                       (std::to_integer<std::uint32_t>(common_bytes[11]) << 24);
    const auto at = table + 18 * input.object.symbols()[bss].raw_index;
    testing::put32(common_bytes, at + 8, 64);
    testing::put16(common_bytes, at + 12, 0);
    auto common_input = input;
    common_input.object = d::parse_coff(common_bytes);
    const auto common_placed = d::analyze_linked_objects(map, f.image, std::span(&common_input, 1));
    const auto common = d::read_linked_symbol(common_placed, f.image, 0, bss);
    need(common.payload_available && common.rva == 0x3200u && common.input.extent_source == d::ExtentSource::Inferred &&
             !common.input.diagnostics.empty(),
         "Common declaration size became final linked allocation proof");
    for (const bool named : {false, true}) {
        const auto name = named ? "?UserFloat@@3MB" : "__real@3f800000";
        for (const auto bits : {0x3f800000u, 0x40000000u}) {
            const auto scalar = testing::linked_named_float(name, bits);
            const auto scalar_map = d::parse_link_map(scalar.map_text);
            const auto scalar_input = scalar.input();
            const auto scalar_placed = d::analyze_linked_objects(scalar_map, scalar.image, std::span(&scalar_input, 1));
            const auto value =
                d::read_linked_symbol(scalar_placed, scalar.image, 0, definition(scalar_input.object, "Entry"));
            need(value.verified_fields == 3 && !value.literal_different &&
                     value.input.references[0].target_name == name,
                 "Linked scalar changed a user/compiler name or tainted unrelated code bytes");
            const auto self = d::compare(value.input, value.input, options);
            if (named) {
                need(!value.input.references[0].target_value_hash && self.complete,
                     "User-named float acquired compiler value-name identity");
            } else {
                need(value.input.references[0].target_value_hash == sha256(scalar.image.read(Rva{0x3000}, 4)) &&
                         value.input.references[0].addend == 4,
                     "Linked literal hash came from the COFF or from S+A instead of S");
                need(self.complete == (bits == 0x3f800000u), "Wrong linked float bytes passed the encoded value name");
            }
        }
    }

    for (const bool imported : {false, true}) {
        const auto thunk = testing::linked_entry_thunk(imported);
        const auto thunk_map = d::parse_link_map(thunk.map_text);
        const auto thunk_input = thunk.input();
        const auto projection = d::analyze_linked_objects(thunk_map, thunk.image, std::span(&thunk_input, 1));
        const auto& field = projection.objects[0].fields[1];
        need(projection.matched_fields == 2 && projection.thunk_fields == 1 && !projection.mismatched_fields &&
                 field.state == d::LinkFieldState::ThunkEquivalent && field.thunk && field.actual != field.expected &&
                 !field.thunk_named_conflict &&
                 field.thunk->relation() ==
                     (imported ? d::ThunkRelation::SameImportSlot : d::ThunkRelation::ActualToExpected),
             "Entry redirect lost its raw equation or accepted path evidence");
        auto redirected = d::read_linked_symbol(projection, thunk.image, 0, symbol);
        need(redirected.verified_fields == 3 && redirected.thunk_fields == 1 && !redirected.unavailable_fields &&
                 redirected.input.bytes == thunk.image.read(Rva{0x1000}, 17),
             "Verified thunk did not retain actual symbol bytes");
        d::resolve_reference_addresses(redirected.input, model, nullptr, "unit");
        const auto equal = d::compare(target, redirected.input, options);
        need(equal.complete && equal.extent_confirmed && equal.strict_percent == 100,
             "Verified code entry redirect did not normalize symbolically");
        const auto conflicting =
            d::parse_link_map(thunk.map_text + " 0001:00000040 OtherFunction 00401040 f other.obj\n");
        const auto blocked = d::analyze_linked_objects(conflicting, thunk.image, std::span(&thunk_input, 1));
        const auto& rejected = blocked.objects[0].fields[1];
        need(rejected.thunk && rejected.thunk->equivalent() && rejected.thunk_named_conflict &&
                 rejected.state == d::LinkFieldState::Mismatch && !blocked.thunk_fields,
             "Physical path merged a distinct named entry");
        auto unknown = d::read_linked_symbol(blocked, thunk.image, 0, symbol);
        need(unknown.verified_fields == 2 && unknown.unavailable_fields == 1 && !unknown.thunk_fields,
             "Named entry conflict was silently normalized");
        auto bad_bytes = std::vector<std::byte>(thunk.image.bytes().begin(), thunk.image.bytes().end());
        if (imported)
            testing::put32(bad_bytes, 0x242, 0x400000 + testing::SyntheticPe::kernel_slots_rva + 4);
        else
            testing::put32(bad_bytes, 0x241, 0xfffffffb); // self-cycle
        const auto invalid_image = parse_pe(std::move(bad_bytes));
        const auto invalid = d::analyze_linked_objects(thunk_map, invalid_image, std::span(&thunk_input, 1));
        need(invalid.mismatched_fields == 1 && !invalid.thunk_fields && invalid.objects[0].fields[1].thunk &&
                 !invalid.objects[0].fields[1].thunk->equivalent(),
             "Different import slot or cyclic path became equality");
        auto offset_input = thunk_input;
        auto offset_bytes = thunk.coff_bytes;
        const auto code = std::ranges::find(offset_input.object.sections(), ".text", &d::Section::name);
        need(code != offset_input.object.sections().end(), "Missing thunk source section");
        testing::put32(offset_bytes, code->raw_offset + 6, 4);
        offset_input.object = d::parse_coff(offset_bytes);
        const auto interior = d::analyze_linked_objects(thunk_map, thunk.image, std::span(&offset_input, 1));
        need(interior.mismatched_fields == 1 && !interior.objects[0].fields[1].thunk && !interior.thunk_fields,
             "Nonzero addend was excused using an entry-only path");
    }

    {
        auto pointer = testing::linked_entry_thunk();
        auto object = d::parse_coff(pointer.coff_bytes);
        auto raw32 = [&](std::size_t at) {
            std::uint32_t out = 0;
            for (unsigned n = 0; n != 4; ++n)
                out |= std::to_integer<std::uint32_t>(pointer.coff_bytes[at + n]) << (n * 8);
            return out;
        };
        const auto relocation_table = raw32(20 + 24);
        const auto payload = object.sections()[0].raw_offset;
        pointer.coff_bytes[payload + 5] = std::byte{0xb8}; // mov eax, function
        testing::put16(pointer.coff_bytes, relocation_table + 10 + 8, 6);
        auto pointer_bytes = std::vector<std::byte>(pointer.image.bytes().begin(), pointer.image.bytes().end());
        pointer_bytes[0x205] = std::byte{0xb8};
        testing::put32(pointer_bytes, 0x206, 0x401040);
        pointer.image = parse_pe(std::move(pointer_bytes));
        auto pointer_input = pointer.input();
        const auto pointer_map = d::parse_link_map(pointer.map_text);
        const auto value = d::analyze_linked_objects(pointer_map, pointer.image, std::span(&pointer_input, 1));
        need(value.thunk_fields == 1 && value.objects[0].fields[1].state == d::LinkFieldState::ThunkEquivalent,
             "Typed DIR32 function entry lost verified redirect evidence");
        const auto callee = definition(pointer_input.object, "Callee");
        const auto symbol_at = raw32(8) + pointer_input.object.symbols()[callee].raw_index * 18;
        testing::put16(pointer.coff_bytes, symbol_at + 14, 0);
        pointer_input = pointer.input();
        const auto untyped = d::analyze_linked_objects(pointer_map, pointer.image, std::span(&pointer_input, 1));
        need(untyped.mismatched_fields == 1 && !untyped.thunk_fields && !untyped.objects[0].fields[1].thunk,
             "An arbitrary data/address relocation acquired function identity from numeric coincidence");
    }

    auto mutable_evidence = placed;
    auto mutable_image = f.image;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        mutable_evidence.objects.clear();
        mutable_image = changed_image;
    };
    const auto sealed = d::read_linked_symbol(mutable_evidence, mutable_image, 0, symbol, {}, &control);
    need(sealed.input.bytes == f.image.read(Rva{0x1000}, 17) && sealed.verified_fields == 3,
         "Callback changed sealed linked symbol inputs");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::read_linked_symbol(placed, f.image, 0, symbol, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Linked symbol ignored cancellation");
    auto bounds = d::LinkSymbolLimits{};
    bounds.initialized_bytes = 1;
    refused([&] { (void)d::read_linked_symbol(placed, f.image, 0, symbol, bounds); });
    bounds = {};
    bounds.retained_bytes = 1;
    refused([&] { (void)d::read_linked_symbol(placed, f.image, 0, symbol, bounds); });
    refused([&] { (void)d::read_linked_symbol(placed, f.image, 2, symbol); });
    refused([&] { (void)d::read_linked_symbol(placed, f.image, 0, input.object.symbols().size()); });
}
// Entry calls Helper, the next function in its section, with no relocation. A linked capture verifies only the
// linker's fields, so it reads no symbol there and has no note of one, also where it has no placement.
void linked_captures_read_no_call_without_a_relocation()
{
    std::vector<std::byte> body;
    for (const unsigned b : {0xa1u, 0u, 0u, 0u, 0u, 0xe8u, 7u, 0u, 0u, 0u, 0x64u, 0xa1u, 0u, 0u, 0u, 0u, 0xc3u, 0xc3u})
        body.push_back(std::byte(b));
    std::vector<diffzilla::Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 17},
        {"helper", "Helper", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 17}, 1},
        {"data", "Data", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}},
        {"absolute", "__except_list", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}};
    auto bytes = emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}},
                                       {"data", ".data", Rva{0x3000}, 1, SectionKind::Data, InitializedData{std::vector<std::byte>(8)}}},
                                      std::move(symbols),
                                      {{"pointer", "code", 1, RelocationKind::Dir32, "data", 4},
                                       {"seh", "code", 12, RelocationKind::Dir32, "absolute", 0}}))
                     .bytes;
    testing::LinkObjectsFixture::make_absolute(bytes, "__except_list");
    testing::LinkObjectsFixture f;
    const d::LinkObjectInput input{"unit", "unit.obj", d::parse_coff(bytes), {}, {}};
    const auto symbol = definition(input.object, "Entry");
    const auto read = d::read_rebuilt_symbol(input.object, symbol);
    need(std::ranges::any_of(read.references, &d::Reference::assembled_branch)
             && std::ranges::count(read.annotations, d::assembled_branch_note(1)) == 1,
         "The fixture's call without a relocation was not read as Helper");
    const auto map = d::parse_link_map(f.map_text);
    std::vector duplicates{input, input};
    duplicates.back().id = "duplicate";
    for (const auto& inputs : {std::vector{input}, duplicates}) {
        const auto placed = d::analyze_linked_objects(map, f.image, inputs);
        const auto capture = d::read_linked_symbol(placed, f.image, 0, symbol);
        need(inputs.size() == 1 || !capture.rva, "Ambiguous placement was placed");
        need(std::ranges::none_of(capture.input.references, &d::Reference::assembled_branch)
                 && std::ranges::none_of(capture.input.annotations,
                        [](const std::string& text) { return text.find("no relocation") != std::string::npos; }),
             "A linked capture kept a call read as a symbol, or its note");
    }
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit") {
            testing::emit_link_symbol_fixture(argv[2]);
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-crt") {
            testing::emit_crt_link_fixture(argv[2]);
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"run", [] { ::diffzilla::test::TempDir root; run(root.path()); }},
        {"linked_captures_read_no_call_without_a_relocation", linked_captures_read_no_call_without_a_relocation},
    });
}
