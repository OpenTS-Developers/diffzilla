#include "../src/diff_project.hpp"
#include "diff_generated_fixture.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_package.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
using ::diffzilla::test::need;
void tests()
{
    for (unsigned value = 0; value <= static_cast<unsigned>(d::GeneratedKind::Vtable); ++value)
        need(d::generated_kind_id(static_cast<d::GeneratedKind>(value)) != "unknown",
             "Missing stable generated-hint identifier");
    const auto check = [](std::string_view name, d::GeneratedKind kind, std::string_view profile = {}) {
        const auto hint = d::inspect_generated_symbol(name, profile);
        need(hint && hint->kind == kind, "Generated spelling classified incorrectly");
        return *hint;
    };
    check("$SG278", d::GeneratedKind::StringLiteral);
    check("??_C@_05CJBACGMB@alpha?$AA@", d::GeneratedKind::StringLiteral);
    check("__real@8@3fffa000000000000000", d::GeneratedKind::ValueNamedConstant);
    check("__real@3ff0000000000000", d::GeneratedKind::ValueNamedConstant);
    check("??__Eglobal@@YAXXZ", d::GeneratedKind::Initializer);
    check("??__Fglobal@@YAXXZ", d::GeneratedKind::Terminator);
    check("_$E7", d::GeneratedKind::LifetimeHelper, "msvc5");
    check("_$S5$S255", d::GeneratedKind::StaticGuard, "msvc5");
    check("_$S5", d::GeneratedKind::StaticGuard, "msvc6");
    check("$T423", d::GeneratedKind::NumberedTemporary, "msvc6");
    check("?local@?1??static_instance@@YAPAUConstructed@@XZ@4U2@A", d::GeneratedKind::StaticLocal);
    // A static guard has the function it guards after its number, with any block number and a COFF underscore.
    check("?$S6@?1??static_instance@@YAPAUConstructed@@XZ@4EA", d::GeneratedKind::StaticGuard);
    check("_?$S150@?BJ@??Sync_Delay@@YIXXZ@4EA", d::GeneratedKind::StaticGuard);
    need(d::static_guard_scope("_?$S150@?BJ@??Sync_Delay@@YIXXZ@4EA") == "?Sync_Delay@@YIXXZ@4EA" &&
             d::static_guard_scope("?$S6@?7??f@@YAXXZ@4EA") == "?f@@YAXXZ@4EA" &&
             d::static_guard_scope("_?$S6@?1??f@@YAXXZ@4EA$S261") == "?f@@YAXXZ@4EA",
         "A static guard's scope is the function after the block number, without a VC5 suffix");
    for (auto name : {"?$S@?1??f@@YAXXZ@4EA", "?$S6x@?1??f@@YAXXZ@4EA", "?$S6@?1?f@@YAXXZ@4EA", "?$S6@?AB??f@@YAXXZ@4EA",
                      "?$S6@?1??", "?local@?1??f@@YAXXZ@4HA", "_$S5"})
        need(!d::static_guard_scope(name), "Only a numbered guard with a block number and a function is a static guard");
    check("__ehfuncinfo$?function@@YAXXZ", d::GeneratedKind::EhInfo);
    check("__unwindtable$?function@@YAXXZ", d::GeneratedKind::UnwindTable);
    check("__tryblocktable$?function@@YAXXZ", d::GeneratedKind::TryBlockTable);
    check("__ehhandler$?function@@YAXXZ", d::GeneratedKind::EhHandler);
    check("__unwindfunclet$?function@@YAXXZ", d::GeneratedKind::UnwindFunclet);
    check("__catch$?function@@YAXXZ", d::GeneratedKind::CatchFunclet);
    check("??_R0?AUBase@@@8", d::GeneratedKind::RttiType);
    need(check("??_R1A@?0A@A@Base@@8", d::GeneratedKind::RttiBase, "msvc5").record_bytes == 24u,
         "VC5 RTTI record observation lost");
    need(check("??_R3Base@@8", d::GeneratedKind::RttiHierarchy, "msvc6").record_bytes == 16u,
         "VC6 hierarchy record observation lost");
    need(check("??_R4Base@@6B@", d::GeneratedKind::RttiLocator, "msvc6").record_bytes == 20u,
         "VC6 locator record observation lost");
    need(!check("??_R2Base@@8", d::GeneratedKind::RttiArray, "msvc6").record_bytes,
         "Array pointer count became complete allocation extent");
    need(!check("??_R1A@?0A@A@Base@@8", d::GeneratedKind::RttiBase, "another-compiler").record_bytes,
         "Unknown profile inherited MSVC record geometry");
    need(!check("??_7Base@@6B@", d::GeneratedKind::Vtable, "msvc6").record_bytes,
         "Vtable spelling invented a slot count");
    for (auto name : {"kRatio", "ONE_RAD", "function", "$SG", "$SG12x", "$T423", "_$S5", "_$E7", "__real@garbage",
                      "__ehfuncinfo$", "prefix??__Eglobal@@YAXXZ", "??__Eglobal"})
        need(!d::inspect_generated_symbol(name), "Ordinary, ambiguous or malformed name acquired a role");
    need(!d::inspect_generated_symbol("??_EBase@@UAEPAXI@Z", "msvc6") &&
             !d::inspect_generated_symbol("??_GBase@@UAEPAXI@Z", "msvc6"),
         "Deleting-destructor spellings became initializer/cleanup role evidence");
    need(!d::inspect_generated_symbol("_$S5$S255", "msvc6"), "VC5 guard suffix guessed under VC6");
    need(!d::inspect_generated_symbol("_$E7", "other"), "Unknown compiler acquired a numbered helper convention");
    need(!d::inspect_generated_symbol(std::string(4097, '?')) && !d::inspect_generated_symbol("__ehfuncinfo$bad\nname"),
         "Unbounded/control-bearing name was admitted");
    d::SymbolInput input;
    input.name = "??_R3Base@@8";
    input.storage = d::Storage::Data;
    input.size = 4;
    input.bytes.resize(4);
    input.extent_source = d::ExtentSource::Inferred;
    input.annotations = {"Retain independent observation"};
    d::Reference rejected;
    rejected.offset = 0;
    rejected.type = 6;
    rejected.width = 4;
    rejected.state = d::ReferenceState::Rejected;
    rejected.native_id = "rejected-field";
    rejected.target_name = "_Numeric";
    input.references.push_back(rejected);
    input.native_symbol = "rtti-record";
    const auto bytes = input.bytes;
    need(d::annotate_generated_symbol(input, "msvc6") && input.size == 4 && input.bytes == bytes &&
             input.extent_source == d::ExtentSource::Inferred && input.diagnostics.empty(),
         "Hint changed bytes, extent or analysis evidence");
    need(input.native_symbol == "rtti-record" && input.references.front().state == d::ReferenceState::Rejected &&
             input.references.front().native_id == "rejected-field",
         "Generated hint changed identity or reopened a numeric decision");
    need(input.annotations.size() == 2 && input.annotations[1].find("16 bytes") != std::string::npos,
         "Profile hint was not explained");
    const auto annotations = input.annotations;
    d::annotate_generated_symbol(input, "msvc6");
    need(input.annotations == annotations, "Repeated hint duplicated output");
    d::annotate_generated_symbol(input, "other");
    need(input.annotations.size() == 2 && input.annotations[1].find("16 bytes") == std::string::npos,
         "Stale profile geometry survived refresh");
    input.name = "kRatio";
    need(!d::annotate_generated_symbol(input, "msvc6") &&
             input.annotations == std::vector<std::string>{"Retain independent observation"},
         "Rename retained an obsolete generated role");
    auto full = input;
    full.annotations.assign(1024, "Independent note");
    need(!d::annotate_generated_symbol(full, "msvc6") && full.annotations.size() == 1024,
         "Optional hint exceeded annotation capacity");
    auto plain = input;
    plain.bytes = {std::byte{0}, std::byte{0}, std::byte{0xa0}, std::byte{0x3f}};
    need(!d::annotate_generated_symbol(plain, "msvc6"), "Named float acquired a literal role from bytes");
    input.name = "??_R3Base@@8";
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        d::annotate_generated_symbol(input, "msvc6", &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && input.annotations.size() == 1, "Cancelled annotation mutated input");
    const auto artifact =
        emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
                             {{"initializer", "??__Eglobal@@YAXXZ", SymbolBinding::External, SymbolKind::Function,
                               DefinedSymbol{"code", 0}, 1}},
                             {}));
    const auto object = d::parse_coff(artifact.bytes);
    const auto index = *d::find_definition(object, "??__Eglobal@@YAXXZ");
    const auto captured = d::read_rebuilt_symbol(object, index);
    need(std::ranges::any_of(captured.annotations,
                             [](const auto& value) { return value.find("Dynamic initializer") != value.npos; }),
         "Rebuilt-object capture omitted generated-role hint");
    const auto compared = d::compare(captured, captured);
    need(compared.complete && compared.strict_percent == 100 && captured.size == 1,
         "Role hint affected matching or extent");
}
} // namespace
void project_capture(const std::filesystem::path& directory, std::string name, bool legacy)
{
    testing::DiffGeneratedFixture fixture(directory, std::move(name));
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    Listing listing(model, &image);
    const auto target = d::project_symbol_input(model, image, listing, "entry");
    const auto object = d::load_coff(fixture.object_path);
    auto base = d::read_rebuilt_symbol(object, *d::find_definition(object, fixture.linkage));
    const auto before = base.annotations;
    d::resolve_reference_addresses(base, model);
    need(base.annotations == before, "Address resolution acquired unrelated presentation mutations");
    d::annotate_generated_symbol(base, model.toolchain());
    const auto label = legacy ? "initialization/cleanup helper" : "Dynamic initializer";
    const auto contains = [&](const auto& annotations) {
        return std::ranges::any_of(annotations, [&](const auto& value) { return value.find(label) != value.npos; });
    };
    need(contains(target.annotations) && contains(base.annotations),
         "Project capture omitted configured-profile role hints");
    const auto compared = d::compare(target, base);
    need(compared.complete && compared.extent_confirmed && compared.strict_percent == 100 &&
             target.name == fixture.linkage && target.size == 6 && base.size == 6 && target.bytes == base.bytes,
         "Generated-role display changed comparison semantics");
    const auto package = d::load_package(fixture.package_path);
    const auto& symbol = package.select("unit", "entry");
    const auto original = package.input(symbol);
    const auto rebuilt = package.read_base(symbol, object, *d::find_definition(object, fixture.linkage));
    if (!legacy)
        need(contains(original.annotations) && contains(rebuilt.annotations),
             "Package capture omitted generic spelling hints");
    else
        need(!contains(original.annotations) && !contains(rebuilt.annotations),
             "Package guessed an unavailable compiler profile");
    need(d::compare(original, rebuilt).strict_percent == 100 && original.size == 6 && original.name == fixture.linkage,
         "Package hints changed captured name or extent");
    const auto after = load_project_snapshot(fixture.root);
    need(after.project().digest == model.digest() && after.project().mapping_digest == model.mapping_digest() &&
             model.work_stats().legacy_materializations == 0,
         "Recognition wrote project metadata or flattened capture");
}
static int run_all_as_before(int argc, char** argv)
{
    try {
        if ((argc == 3 || (argc == 4 && std::string_view(argv[3]) == "--legacy")) &&
            std::string_view(argv[1]) == "--emit-fixture") {
            testing::DiffGeneratedFixture fixture{std::filesystem::path(argv[2]),
                                                  argc == 4 ? "_$E7" : "??__Eglobal@@YAXXZ"};
            return 0;
        }
        if (argc != 1)
            throw std::runtime_error("Usage: generated tests [--emit-fixture DIRECTORY [--legacy]]");
        tests();
        const auto root =
            std::filesystem::temp_directory_path() /
            ("diffzilla-generated-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create generated-name fixture directory");
        struct Cleanup {
            std::filesystem::path path;
            ~Cleanup()
            {
                std::error_code ignored;
                std::filesystem::remove_all(path, ignored);
            }
        } cleanup{root};
        project_capture(root / "modern", "??__Eglobal@@YAXXZ", false);
        project_capture(root / "legacy", "_$E7", true);
        std::cout << "Generated symbol hints passed\n";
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
        {"project_capture", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); project_capture(root / "modern", "??__Eglobal@@YAXXZ", false); }},
        {"project_capture_2", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); project_capture(root / "legacy", "_$E7", true); }},
    });
}
