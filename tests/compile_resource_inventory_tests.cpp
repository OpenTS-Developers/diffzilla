#include "../src/compile_resource_inventory.hpp"
#include "../src/process_environment.hpp"
#include "json.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include "test_case.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace diffzilla;
using namespace diffzilla::build;
namespace
{
using ::diffzilla::test::require;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Expected invalid or over-budget inventory refusal");
}
std::vector<ExpandedOption> words(std::initializer_list<std::string_view> values)
{
    std::vector<ExpandedOption> result;
    for (const auto value : values)
        result.push_back({std::string(value), {OptionOrigin::CommandLine, result.size(), 0, value.size(), 1}});
    return result;
}
CompileResourceInventory inventory(std::initializer_list<std::string_view> values,
                                   LegacyResponseProfile profile = LegacyResponseProfile::Vc6)
{
    const auto input = words(values);
    return inventory_legacy_compile_options(input, profile);
}
bool has(const CompileResourceInventory& value, CompileResourceKind kind, std::string_view path,
         CompileResourceAccess access = CompileResourceAccess::Write)
{
    return std::ranges::any_of(value.resources(), [&](const auto& row) {
        return row.kind == kind && row.path == path && row.access == access;
    });
}
void checks()
{
    auto value = inventory({"/c", "/Foobj/unit.obj", "missing/unit.cpp"});
    require(value.options_supported() && value.resources().size() == 2 &&
                has(value, CompileResourceKind::Object, "obj/unit.obj") &&
                has(value, CompileResourceKind::Source, "missing/unit.cpp", CompileResourceAccess::Read),
            "Plain compile inventory lost paths or tried to require existing source files");
    const auto old = value;
    value = inventory({"/c", "/P", "unit.c"});
    require(old.options_supported() && old.resources().size() == 2 && value.options_supported() &&
                has(value, CompileResourceKind::Preprocessed, "unit.i"),
            "Inventory copy or preprocessing changed");
    for (auto mode : {"/E", "/Zs"}) {
        auto input = words({"/c", mode, "unit.c"});
        const auto result = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6);
        require(result.options_supported() && result.resources().size() == 1,
                "Non-object success mode invented an object");
    }
    for (const auto profile : {LegacyResponseProfile::Vc5, LegacyResponseProfile::Vc6}) {
        const auto stem = profile == LegacyResponseProfile::Vc5 ? "vc50" : "vc60";
        const auto debug = inventory({"/c", "/Zi", "unit.c"}, profile);
        require(debug.options_supported() &&
                    has(debug, CompileResourceKind::Pdb, std::string(stem) + ".pdb", CompileResourceAccess::ReadWrite),
                "Wrong default profile PDB");
        const auto inc = inventory({"/c", "/Gi", "/Fdpdb/shared.pdb", "unit.cpp"}, profile);
        require(inc.options_supported() &&
                    has(inc, CompileResourceKind::Idb, "pdb/shared.idb", CompileResourceAccess::ReadWrite) ==
                        (profile == LegacyResponseProfile::Vc5),
                "Incremental IDB profile distinction lost");
    }
    const auto default_debug = inventory({"/c", "/Gm", "/Zi", "unit.cpp"});
    for (const auto& resource : default_debug.resources()) {
        if (resource.kind == CompileResourceKind::Pdb)
            require(resource.option == 2, "Default PDB lost its enabling debug-option provenance");
        if (resource.kind == CompileResourceKind::Idb)
            require(resource.option == 1, "Default IDB lost its enabling minimal-rebuild provenance");
    }
    const auto preprocess = inventory({"/c", "/P", "unit.cpp"});
    for (const auto& resource : preprocess.resources())
        if (resource.kind == CompileResourceKind::Preprocessed)
            require(resource.option == 1 && resource.source_option == 2, "Preprocessor option/source provenance lost");
    const auto minimum = inventory({"/c", "/Gm", "/Zi", "/Fdpdb/shared", "unit.cpp"});
    require(minimum.options_supported() &&
                has(minimum, CompileResourceKind::Pdb, "pdb/shared.pdb", CompileResourceAccess::ReadWrite) &&
                has(minimum, CompileResourceKind::Idb, "pdb/shared.idb", CompileResourceAccess::ReadWrite),
            "Shared PDB/IDB writers were omitted");
    for (const auto options :
         {words({"/c", "/Ycpch.h", "/Yupch.h", "unit.c"}), words({"/c", "/Yupch.h", "/Ycpch.h", "unit.c"})}) {
        const auto result = inventory_legacy_compile_options(options, LegacyResponseProfile::Vc6);
        require(result.options_supported() && result.pch_mode() == CompilePchMode::Create &&
                    has(result, CompileResourceKind::Pch, "pch.pch"),
                "PCH creation precedence changed");
    }
    const auto use = inventory({"/c", "/Yupch.h", "/Fppch/shared", "unit.c"});
    require(use.options_supported() && use.pch_mode() == CompilePchMode::Use &&
                has(use, CompileResourceKind::Pch, "pch/shared.pch", CompileResourceAccess::Read),
            "PCH consumer became a writer");
    const auto automatic = inventory({"/c", "/YX", "unit.c"});
    require(automatic.options_supported() && automatic.pch_mode() == CompilePchMode::Automatic &&
                has(automatic, CompileResourceKind::Pch, "vc60.pch", CompileResourceAccess::ReadWrite),
            "Automatic PCH is not a possible writer");
    const auto ignored = inventory({"/c", "/Yupch.h", "/Y-", "unit.c"});
    require(!ignored.options_supported() && ignored.pch_mode() == CompilePchMode::Use &&
                has(ignored, CompileResourceKind::Pch, "pch.pch", CompileResourceAccess::Read),
            "Ignored /Y- disabled the PCH");
    const auto names = inventory({"/c", "/Foobj/first.obj", "/Foobj/last.obj", "/Fppch/first.pch", "/Fppch/last.pch",
                                  "/Ycpch.h", "/Zi", "/Fdpdb/first.pdb", "/Fdpdb/last.pdb", "unit.c"});
    require(names.options_supported() && has(names, CompileResourceKind::Object, "obj/last.obj") &&
                has(names, CompileResourceKind::Pch, "pch/last.pch") &&
                has(names, CompileResourceKind::Pdb, "pdb/last.pdb", CompileResourceAccess::ReadWrite),
            "Observed path-option precedence changed");
    const auto auxiliary = inventory({"/c", "/FRsbr/", "/Faasm/unit.asm", "/FIpch.h", "unit.c"});
    require(auxiliary.options_supported() && has(auxiliary, CompileResourceKind::Browse, "sbr/unit.sbr") &&
                has(auxiliary, CompileResourceKind::Listing, "asm/unit.asm") &&
                has(auxiliary, CompileResourceKind::ForcedInclude, "pch.h", CompileResourceAccess::Read),
            "Auxiliary or forced-include resources omitted");
    const auto multi = inventory({"/c", "/Foobj/", "first.c", "second.cpp"});
    require(multi.options_supported() && has(multi, CompileResourceKind::Object, "obj/first.obj") &&
                has(multi, CompileResourceKind::Object, "obj/second.obj"),
            "Multi-source directory outputs lost");
    require(!inventory({"/c", "/Foone.obj", "first.c", "second.c"}).options_supported(),
            "Invalid multi-source file output was called supported");
    for (const auto option :
         {"/link", "/Fo", "/Yc", "/FA", "/Gm", "/TC", "/Y-", "/Fo\"quoted.obj\"", "/FoNUL.obj", "/FoC:relative.obj",
          "/Fo\\\\server\\share\\unit.obj", "/Foobj/unit.other", "/Foobj/evil.obj:stream", "/unknown"}) {
        const auto input = words({"/c", option, "unit.cpp"});
        require(!inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6).options_supported(),
                "Unsupported command form was silently accepted");
    }
    require(!inventory({"unit.c"}).options_supported(), "Implicit link outputs were ignored");
    require(!inventory({"/c", "/Zi", "/Z7", "unit.c"}).options_supported(), "Mixed debug modes silently normalized");
    require(!inventory({"/c", "/Gi", "/Zi", "unit.cpp"}).options_supported(),
            "Unobserved incremental debug mix accepted");
    require(!inventory({"/c", "/YX", "/Yupch.h", "unit.c"}).options_supported(), "Mixed PCH modes silently normalized");
    auto input = words({"/c", "/Foobj/../unit.obj", "unit.cpp"});
    const auto relative = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6);
    require(has(relative, CompileResourceKind::Object, "obj/../unit.obj"),
            "Compiler paths were normalized by host rules");
    NativeTaskControl control;
    control.progress = [&](const auto&) { input.clear(); };
    const auto retained = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, {}, &control);
    require(input.empty() && retained.input_fingerprint() == relative.input_fingerprint() &&
                retained.options().size() == 3,
            "Input not sealed before callbacks");
    input = words({"/c", "unit.cpp"});
    const auto normal = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6);
    auto limits = CompileInventoryLimits{};
    limits.options = 1;
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits); });
    limits = {};
    limits.input_bytes = 2;
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits); });
    limits = {};
    limits.resources = 1;
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits); });
    limits = {};
    limits.retained_bytes = normal.retained_bytes() - 1;
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits); });
    refuses([&] { (void)inventory_legacy_compile_options(input, static_cast<LegacyResponseProfile>(99)); });
    input[0].source.line = 0;
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6); });
    input = words({"/c", "unit.cpp"});
    input[0].value.push_back('\0');
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6); });
    input = words({"/c", "/unknown", "/unknown", "/unknown", "/unknown", "unit.cpp"});
    limits = {};
    limits.diagnostics = 2;
    const auto bounded = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits);
    require(!bounded.options_supported() && bounded.diagnostics_truncated() && bounded.diagnostics().size() == 2,
            "Diagnostic budget did not remain bounded");
    auto too_many = std::vector<ExpandedOption>(CompileInventoryLimits{}.options + 1);
    limits = {};
    limits.options = static_cast<std::size_t>(-1);
    refuses([&] { (void)inventory_legacy_compile_options(too_many, LegacyResponseProfile::Vc6, limits); });
    input = words({"/c", "/unknown"});
    limits = {};
    limits.diagnostics = 0;
    const auto silent = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, limits);
    require(!silent.options_supported() && silent.diagnostics().empty() && silent.diagnostics_truncated(),
            "Zero diagnostic budget hid incomplete coverage");
    input = words({"/c", "unit.cpp"});
    input[1].source.origin = static_cast<OptionOrigin>(99);
    refuses([&] { (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6); });
    input = words({"/c", "unit.cpp"});
    std::stop_source stop;
    control.progress = [&](const auto&) { stop.request_stop(); };
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Inventory ignored cancellation");
    std::mt19937 random(0x523af);
    for (unsigned i = 0; i < 200; ++i) {
        input = words({"/c", "unit.cpp"});
        std::string token;
        for (unsigned j = 0; j < 32; ++j)
            token.push_back(static_cast<char>(1 + random() % 255));
        input.push_back({token, {OptionOrigin::CommandLine, 2, 0, token.size(), 1}});
        const auto result = inventory_legacy_compile_options(input, LegacyResponseProfile::Vc6);
        require(result.retained_bytes() <= CompileInventoryLimits{}.retained_bytes, "Corruption escaped byte budget");
    }
}
const char* kind(CompileResourceKind k)
{
    switch (k) {
    case CompileResourceKind::Source:
        return "source";
    case CompileResourceKind::ForcedInclude:
        return "forced_include";
    case CompileResourceKind::Object:
        return "object";
    case CompileResourceKind::Pch:
        return "pch";
    case CompileResourceKind::Pdb:
        return "pdb";
    case CompileResourceKind::Idb:
        return "idb";
    case CompileResourceKind::Browse:
        return "browse";
    case CompileResourceKind::Listing:
        return "listing";
    case CompileResourceKind::Preprocessed:
        return "preprocessed";
    }
    throw std::runtime_error("Unknown resource kind");
}
void request(const std::filesystem::path& file)
{
    const auto bytes = std::filesystem::file_size(file);
    require(bytes <= 8 * 1024 * 1024, "Over-budget inventory test request");
    std::ifstream stream(file, std::ios::binary);
    std::string text(static_cast<std::size_t>(bytes), '\0');
    stream.read(text.data(), static_cast<std::streamsize>(text.size()));
    require(stream.good() && stream.peek() == std::char_traits<char>::eof(), "Cannot read inventory test request");
    const auto json = nlohmann::json::parse(text);
    const auto name = json.at("profile").get<std::string>();
    require(name == "msvc5" || name == "msvc6", "Unknown test profile");
    std::vector<ExpandedOption> options;
    for (const auto& item : json.at("options")) {
        const auto value = item.at("value").get<std::string>();
        const auto origin = item.value("origin", 0u);
        options.push_back({value, {static_cast<OptionOrigin>(origin), options.size(), 0, value.size(), 1}});
    }
    const auto result = inventory_legacy_compile_options(options, name == "msvc5" ? LegacyResponseProfile::Vc5
                                                                                  : LegacyResponseProfile::Vc6);
    auto resources = nlohmann::json::array(), diagnostics = nlohmann::json::array();
    for (const auto& resource : result.resources())
        resources.push_back({{"kind", kind(resource.kind)},
                             {"path", resource.path},
                             {"option", resource.option},
                             {"access", resource.access == CompileResourceAccess::Read    ? "read"
                                        : resource.access == CompileResourceAccess::Write ? "write"
                                                                                          : "read_write"}});
    for (const auto& diagnostic : result.diagnostics())
        diagnostics.push_back(diagnostic.message);
    std::cout << nlohmann::json{{"supported", result.options_supported()},
                                {"pch_mode", static_cast<unsigned>(result.pch_mode())},
                                {"resources", resources},
                                {"diagnostics", diagnostics},
                                {"input_fingerprint", result.input_fingerprint()}}
                     .dump()
              << '\n';
}
void capture_bridge(const std::filesystem::path& self)
{
#ifdef _WIN32
    if (GetACP() != 1251)
        ::diffzilla::test::skip("the legacy response capture needs Windows code page 1251");
    CommandSpecification spec;
    spec.project_root = std::filesystem::current_path();
    spec.process.executable = self;
    spec.process.working_directory = spec.project_root;
    spec.process.arguments = {"/c", "/Zi", "/Fdpdb/argv.pdb", "unit.cpp"};
    spec.process.environment.inherit = false;
    spec.process.environment.variables = {{L"CL", L"/Fdpdb/prefix.pdb"}, {L"_CL_", L"/Fdpdb/suffix.pdb"}};
    const auto command = propose_command(spec);
    const auto capture = capture_legacy_msvc_responses(command, LegacyResponseProfile::Vc6);
    const auto result = inventory_legacy_compile_resources(capture);
    require(result.options_supported() &&
                has(result, CompileResourceKind::Pdb, "pdb/suffix.pdb", CompileResourceAccess::ReadWrite) &&
                capture.source().configuration_key() == command.configuration_key(),
            "Captured CL/argv/_CL_ bridge altered the invocation or lost precedence");
#else
    (void)self;
#endif
}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 3 && std::string_view(argv[1]) == "--inventory-json") {
                request(argv[2]);
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"checks", checks},
        {"capture_bridge", [argv] { capture_bridge(std::filesystem::absolute(argv[0])); }},
    });
}
