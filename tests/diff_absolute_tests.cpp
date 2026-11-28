#include "../src/diff_project.hpp"
#include "diff_absolute_fixture.hpp"
#include "diffzilla/diff_package.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
using ::diffzilla::test::need;
d::SymbolInput input(std::initializer_list<unsigned> bytes)
{
    d::SymbolInput value;
    value.name = "Entry";
    value.extent_source = d::ExtentSource::Mapping;
    for (auto byte : bytes)
        value.bytes.push_back(std::byte(byte));
    value.size = value.bytes.size();
    return value;
}
void tests()
{
    const auto check = [](d::SymbolInput raw, std::uint32_t offset, bool expected) {
        const auto object = d::parse_coff(testing::absolute_object(raw.bytes, offset));
        const auto rebuilt = d::read_symbol(object, *d::find_definition(object, "Entry"));
        need(rebuilt.references[0].coff_target_location == d::Location::Undefined &&
                 !rebuilt.references[0].target_absolute_value && !rebuilt.references[0].target_address,
             "Undefined external was invented as ABS zero");
        need(d::compare(raw, rebuilt).code_only_percent < 100, "Unknown profile supplied an absolute rule");
        for (const auto* profile : {"msvc5", "msvc6"}) {
            d::CompareOptions options;
            options.toolchain = profile;
            const auto result = d::compare(raw, rebuilt, options);
            need(result.complete && result.strict_percent < 100 && (result.code_only_percent == 100) == expected,
                 "Closed profile SEH comparison rule disagrees with operand evidence");
            if (expected) {
                need(result.established_causes == 1 &&
                         result.rows.front().causes.front().find("Missing absolute reference") != std::string::npos,
                     "Missing absolute reference was not explained");
                auto rejected = rebuilt;
                rejected.references[0].state = d::ReferenceState::Rejected;
                raw.references = rejected.references;
                need(d::compare(raw, rebuilt, options).code_only_percent < 100,
                     "Rejected numeric field reopened as an absolute reference");
                raw.references.clear();
            }
        }
        const auto defined = d::parse_coff(testing::absolute_object(raw.bytes, offset, 0));
        const auto absolute = d::read_symbol(defined, *d::find_definition(defined, "Entry"));
        need(absolute.references[0].target_absolute_value == 0u && !absolute.references[0].target_address,
             "COFF ABS zero became a mapped image address");
        need((d::compare(raw, absolute).code_only_percent == 100) == expected,
             "Actual ABS evidence escaped the closed rule");
    };
    check(input({0x64, 0xa1, 0, 0, 0, 0, 0xc3}), 2, true);
    check(input({0x64, 0x64, 0xa1, 0, 0, 0, 0, 0xc3}), 3, false); // Unconfirmed redundant prefix.
    check(input({0x64, 0x8b, 0x0d, 0, 0, 0, 0, 0xc3}), 3, true);
    check(input({0x64, 0xa3, 0, 0, 0, 0, 0xc3}), 2, true);
    check(input({0x64, 0x89, 0x25, 0, 0, 0, 0, 0xc3}), 3, true);
    check(input({0x64, 0xff, 0x35, 0, 0, 0, 0, 0xc3}), 3, false);       // PUSH needs its own compiler fixture.
    check(input({0x65, 0xa1, 0, 0, 0, 0, 0xc3}), 2, false);             // GS
    check(input({0xa1, 0, 0, 0, 0, 0xc3}), 1, false);                   // ordinary address
    check(input({0x64, 0xa1, 0x18, 0, 0, 0, 0xc3}), 2, false);          // TEB self
    check(input({0x64, 0x8b, 0x85, 0, 0, 0, 0, 0xc3}), 3, false);       // base
    check(input({0x64, 0x8b, 0x04, 0x85, 0, 0, 0, 0, 0xc3}), 4, false); // index
    check(input({0x64, 0xc7, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0xc3}), 3, false); // unconfirmed immediate MOV
    check(input({0x64, 0x03, 0x05, 0, 0, 0, 0, 0xc3}), 3, false);       // unconfirmed opcode
    check(input({0x64, 0x8f, 0x05, 0, 0, 0, 0, 0xc3}), 3, false);       // unconfirmed POP
    auto raw = input({0x64, 0xa1, 0, 0, 0, 0, 0xc3});
    const auto object = d::parse_coff(testing::absolute_object(raw.bytes, 2, 0));
    auto absolute = d::read_symbol(object, *d::find_definition(object, "Entry"));
    d::CompareOptions options;
    options.toolchain = "msvc6";
    const auto ordinary_object = d::parse_coff(testing::absolute_object(raw.bytes, 2));
    const auto ordinary = d::read_symbol(ordinary_object, *d::find_definition(ordinary_object, "Entry"));
    auto claimed = ordinary;
    claimed.references[0].native_target = "unallocated-claim";
    need(d::compare(raw, claimed, options).code_only_percent < 100,
         "A mapping name claim was replaced with CRT profile knowledge");
    claimed = ordinary;
    claimed.references[0].coff_undefined_external = false;
    need(d::compare(raw, claimed, options).code_only_percent < 100,
         "A nonexternal unresolved record acquired CRT profile knowledge");
    // Construct an actual weak record with a separate unresolved fallback.
    auto weak_bytes = testing::absolute_object(raw.bytes, 2);
    const auto get = [&](std::size_t at, unsigned width = 4) {
        std::uint32_t n = 0;
        for (unsigned i = 0; i < width; ++i)
            n |= std::to_integer<std::uint32_t>(weak_bytes.at(at + i)) << (8 * i);
        return n;
    };
    const auto put = [&](std::size_t at, std::uint32_t value, unsigned width = 4) {
        for (unsigned i = 0; i < width; ++i)
            weak_bytes.at(at + i) = std::byte((value >> (8 * i)) & 255);
    };
    const auto table = get(8), count = get(12), end = table + 18 * count;
    const auto external =
        std::ranges::find(ordinary_object.symbols(), std::string("__except_list"), &d::Symbol::name)->raw_index;
    std::vector<std::byte> records(36);
    std::copy_n(weak_bytes.begin() + table + 18 * external, 18, records.begin());
    records[16] = std::byte{105};
    records[17] = std::byte{1};
    for (unsigned n = 0; n < 4; ++n)
        records[18 + n] = std::byte((external >> (8 * n)) & 255);
    records[22] = std::byte{2};
    weak_bytes.insert(weak_bytes.begin() + end, records.begin(), records.end());
    put(12, count + 2);
    put(get(20 + 24) + 4, count);
    const std::string fallback = "fallback";
    for (unsigned n = 0; n < 8; ++n)
        weak_bytes.at(table + 18 * external + n) = std::byte(fallback[n]);
    const auto weak_object = d::parse_coff(weak_bytes);
    const auto weak = d::read_symbol(weak_object, *d::find_definition(weak_object, "Entry"));
    need(!weak.references[0].coff_undefined_external &&
             weak.references[0].coff_target_location == d::Location::Undefined &&
             weak.references[0].target_name == "__except_list" &&
             d::compare(raw, weak, options).code_only_percent < 100,
         "A weak external bypassed its unresolved link context through the CRT profile");
    auto allocated = absolute;
    allocated.references[0].target_absolute_value.reset();
    allocated.references[0].coff_target_location = d::Location::Defined;
    allocated.references[0].target_storage = d::Storage::Data;
    auto storage_result = d::compare(allocated, absolute);
    need(storage_result.complete && storage_result.strict_percent < 100 && storage_result.code_only_percent < 100,
         "Defined storage and ABS were externally relaxed without mapped-address evidence");
    d::CompareOptions address_only;
    address_only.criteria.name = false;
    address_only.criteria.mapped_address = true;
    storage_result = d::compare(allocated, absolute, address_only);
    need(storage_result.complete && storage_result.strict_percent < 100 && storage_result.code_only_percent < 100,
         "Known address-domain disagreement became missing evidence");
    address_only = {};
    address_only.criteria.storage = false;
    need(d::compare(allocated, absolute, address_only).strict_percent == 100,
         "Disabled storage policy still enforced target domains through names");
    need(d::compare(ordinary, absolute).strict_percent == 100, "External relaxation rejected an unresolved CRT symbol");
    address_only = {};
    address_only.criteria.relax_externals = false;
    storage_result = d::compare(ordinary, absolute, address_only);
    need(storage_result.strict_percent < 100 && storage_result.code_only_percent < 100,
         "Extern-to-ABS relaxation was forced or bypassed by code-only");
    auto mapped_external = ordinary;
    mapped_external.references[0].target_absolute_value = 0;
    mapped_external.references[0].native_target = "absolute-zero";
    need(d::compare(mapped_external, absolute).strict_percent == 100,
         "Mapped fixed value lost ordinary external relaxation");
    need(d::compare(mapped_external, absolute, address_only).strict_percent < 100,
         "Fixed mapping erased the explicit extern-to-ABS storage policy");
    auto changed = absolute;
    changed.references[0].target_absolute_value = 4;
    need(d::compare(raw, changed, options).code_only_percent < 100,
         "Contradictory ABS definition was overridden by a profile");
    changed = absolute;
    changed.references[0].addend = 1;
    need(d::compare(raw, changed, options).code_only_percent < 100, "Nonzero SEH addend was relaxed");
    changed = absolute;
    changed.references[0].target_name = "UnrelatedZero";
    need(d::compare(raw, changed, options).code_only_percent < 100,
         "Arbitrary zero-valued symbol became an SEH mapping cause");
    changed = absolute;
    changed.references[0].type = 20;
    need(d::compare(raw, changed, options).code_only_percent < 100,
         "REL32 absolute expression became an SEH mapping cause");
    changed = absolute;
    changed.references[0].target_absolute_value.reset();
    changed.references[0].coff_target_location = d::Location::Defined;
    changed.references[0].target_address = 0;
    need(d::compare(raw, changed, options).code_only_percent < 100,
         "A thread-relative offset was excused as a coincident image address");
    auto gs = raw;
    gs.bytes[0] = std::byte{0x65};
    auto gs_base = changed;
    gs_base.bytes[0] = std::byte{0x65};
    need(d::compare(gs, gs_base, options).code_only_percent < 100, "GS offset acquired image-address arithmetic");
    changed = absolute;
    changed.storage = d::Storage::Data;
    raw.storage = d::Storage::Data;
    need(d::compare(raw, changed, options).code_only_percent < 100,
         "Zero data acquired an absolute pointer explanation");
    options = {};
    options.criteria.name = false;
    options.criteria.mapped_address = true;
    auto mapped = absolute;
    mapped.references[0].target_absolute_value.reset();
    mapped.references[0].coff_target_location = d::Location::Defined;
    mapped.references[0].coff_undefined_external = false;
    mapped.references[0].target_address = 0;
    auto result = d::compare(mapped, absolute, options);
    need(result.complete && result.strict_percent < 100 && result.code_only_percent < 100,
         "ABS and image VA domains collapsed at zero");
    mapped = absolute;
    mapped.references[0].target_name = "DifferentName";
    need(d::compare(mapped, absolute, options).strict_percent == 100,
         "Equal fixed values failed the address criterion");
    mapped.references[0].target_absolute_value = 1;
    result = d::compare(mapped, absolute, options);
    need(result.complete && result.code_only_percent < 100,
         "Known unequal ABS values became missing evidence or a mapping cause");
    mapped = absolute;
    mapped.references[0].target_address = 0;
    bool refused = false;
    try {
        (void)d::compare(mapped, absolute);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Conflicting absolute and image evidence was accepted");
    options = {};
    options.criteria.name = false;
    options.criteria.data_value = true;
    raw.storage = d::Storage::Code;
    need(d::compare(raw, absolute, options).code_only_percent < 100,
         "Value-only policy invented value evidence from an SEH rule");
}
void historical(const std::filesystem::path& root, std::string profile)
{
    std::size_t functions = 0, fields = 0, objects = 0;
    for (const auto& file : std::filesystem::directory_iterator(root)) {
        if (file.path().extension() != ".obj")
            continue;
        need(++objects <= 64, "Historical fixture directory limit exceeded");
        const auto object = d::load_coff(file.path());
        for (std::size_t index = 0; index < object.symbols().size(); ++index) {
            const auto& symbol = object.symbols()[index];
            if (!symbol.function() || !symbol.section || symbol.section_symbol)
                continue;
            const auto base = d::read_symbol(object, index);
            auto target = base;
            const auto count = std::erase_if(target.references, [](const auto& field) {
                return field.target_name == "__except_list" && field.type == 6;
            });
            if (!count)
                continue;
            d::CompareOptions options;
            options.toolchain = profile;
            const auto result = d::compare(target, base, options);
            need(result.complete && result.strict_percent < 100 && result.code_only_percent == 100 &&
                     result.established_causes == count,
                 "Historical direct SEH fields disagree with the closed rule");
            ++functions;
            fields += count;
        }
    }
    need(functions != 0 && fields != 0, "Historical fixture has no direct SEH fields");
    std::cout << profile << ": " << objects << " objects, " << functions << " functions, " << fields
              << " direct SEH fields verified\n";
}
void capture(const std::filesystem::path& root)
{
    testing::DiffAbsoluteFixture fixture(root);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    Listing listing(model, &image);
    const auto target = d::project_symbol_input(model, image, listing, "entry");
    const auto object = d::load_coff(fixture.object_path);
    const auto base = d::read_rebuilt_symbol(object, *d::find_definition(object, "Entry"));
    d::CompareOptions options;
    options.toolchain = model.toolchain();
    need(d::compare(target, base, options).code_only_percent == 100 && !target.references.size(),
         "Live original capture lost the missing absolute reference");
    const auto package = d::load_package(fixture.package_path);
    const auto& symbol = package.select("unit", "entry");
    const auto original = package.input(symbol);
    need(d::compare(original, base).code_only_percent < 100, "Package inherited compiler-profile knowledge");
    auto fixed = base;
    fixed.references[0].target_name = "Entry";
    fixed.references[0].target_absolute_value = 0;
    fixed.references[0].coff_target_location = d::Location::Absolute;
    fixed.references[0].coff_undefined_external = false;
    auto undefined = fixed.references[0];
    undefined.target_absolute_value.reset();
    undefined.coff_target_location = d::Location::Undefined;
    undefined.coff_undefined_external = true;
    fixed.references.push_back(undefined); // Same requested name must not overwrite ABS in the second resolver pass.
    auto native = fixed;
    d::resolve_reference_addresses(native, model);
    package.resolve_references(fixed, "unit");
    for (const auto* resolved : {&native, &fixed}) {
        need(resolved->references[0].target_absolute_value == 0u && !resolved->references[0].target_address &&
                 resolved->references[0].native_target.empty() && resolved->references[1].target_address == 0x401000u,
             "Name resolution mixed absolute and image domains");
    }
    need(model.work_stats().legacy_materializations == 0, "Absolute capture flattened the project");
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
    try {
        if (argc == 4 && std::string_view(argv[1]) == "--historical") {
            historical(argv[2], argv[3]);
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            testing::DiffAbsoluteFixture fixture{argv[2]};
            return 0;
        }
        if (argc != 1)
            throw std::runtime_error(
                "Usage: absolute tests [--emit-fixture DIRECTORY | --historical DIRECTORY PROFILE]");
        tests();
        const auto root =
            std::filesystem::temp_directory_path() /
            ("diffzilla-absolute-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create absolute fixture directory");
        struct Cleanup {
            std::filesystem::path path;
            ~Cleanup()
            {
                std::error_code ec;
                std::filesystem::remove_all(path, ec);
            }
        } cleanup{root};
        capture(root);
        std::cout << "Absolute reference comparisons passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
        {"capture", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); capture(root); }},
    });
}
