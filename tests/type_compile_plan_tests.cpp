#include "../src/process_environment.hpp"
#include "../src/type_compile_plan.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif
using namespace diffzilla;
using namespace diffzilla::build;
namespace fs = std::filesystem;
namespace
{
void need(bool value, const char* why)
{
    if (!value)
        throw std::runtime_error(why);
}
template <class F> void refuses(F action)
{
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Expected an unsupported type-build refusal");
}
#ifdef _WIN32
void checks(const fs::path& executable)
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-type-plan-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    need(fs::create_directory(root), "Cannot create test work directory");
    struct Cleanup {
        fs::path root;
        ~Cleanup()
        {
            std::error_code error;
            fs::remove_all(root, error);
        }
    } cleanup{root};
    const auto source = [&](std::vector<fs::path> arguments,
                            LegacyResponseProfile profile = LegacyResponseProfile::Vc6) {
        CommandSpecification spec;
        spec.project_root = root;
        spec.process.executable = executable;
        spec.process.working_directory = root;
        spec.process.arguments = std::move(arguments);
        spec.process.environment.inherit = false;
        spec.process.environment.variables = {{L"CL", L"/DPREFIX=1 /Foprefix.obj"},
                                              {L"_cl_", L"/DSUFFIX=2 /Fosuffix.obj"},
                                              {L"KEEP_ME", L"same-value"},
                                              {L"TEMP", (root / "real-temp").native()},
                                              {L"Tmp", (root / "real-temp").native()}};
        return capture_legacy_msvc_responses(propose_command(std::move(spec)), profile);
    };
    auto original = source({"/c", "/O2", "/Zi", "/Foargv.obj", "/Frbrowse.sbr", "/Falist.asm", "unit.cpp"});
    const auto captured_fingerprint = original.fingerprint();
    const auto plan = plan_legacy_type_compile(original, root / "type space");
    need(!fs::exists(root / "type space"), "Planning created a directory");
    need(original.fingerprint() == captured_fingerprint && plan.capture().fingerprint() == captured_fingerprint,
         "Planning modified original capture");
    need(plan.requires_exclusive_execution() && !plan.physical_isolation_checked() && !plan.freshness_checked() &&
             !plan.compiler_identity_checked(),
         "Planning claimed unperformed execution checks");
    const auto& process = plan.command().specification().process;
    need(process.executable == original.source().specification().process.executable &&
             process.working_directory == root,
         "Compiler or working directory changed");
    std::vector<std::string> options;
    for (const auto& word : process.arguments)
        options.push_back(word.string());
    const auto has = [&](std::string_view text) { return std::ranges::find(options, text) != options.end(); };
    need(has("/DPREFIX=1") && has("/DSUFFIX=2") && has("/O2") && has("unit.cpp") && has("/Z7") && !has("/Zi"),
         "Original effective options or new debug mode lost");
    need(options[0] == "/DPREFIX=1" &&
             std::ranges::find(options, "/DSUFFIX=2") > std::ranges::find(options, "unit.cpp"),
         "CL/argv/_CL_ precedence changed");
    need(std::ranges::any_of(options, [](const auto& o) { return o.starts_with("/Fr") && o.ends_with("types.sbr"); }) &&
             !std::ranges::any_of(options, [](const auto& o) { return o.starts_with("/FR"); }),
         "Browse semantics changed");
    const auto listing = std::ranges::find_if(options, [](const auto& o) { return o.starts_with("/Fa"); });
    const auto browsing = std::ranges::find_if(options, [](const auto& o) { return o.starts_with("/Fr"); });
    need(browsing < listing && listing < std::ranges::find(options, "unit.cpp"),
         "Output switches moved across original compiler options");
    const auto mixed = plan_legacy_type_compile(
        source({"/c", "/Frsame.sbr", "/FAs", "/Fasame.asm", "/FRsame.sbr", "unit.cpp"}), root / "mixed-browse");
    std::vector<std::string> modes;
    for (const auto& o : mixed.command().specification().process.arguments) {
        const auto word = o.string();
        if (word.starts_with("/FR") || word.starts_with("/Fr") || word.starts_with("/Fa") || word == "/FAs")
            modes.push_back(word.substr(0, 3));
    }
    need(modes == std::vector<std::string>{"/Fr", "/FA", "/Fa", "/FR"}, "Browse/listing state was merged or reordered");
    need(plan.inventory().options_supported() && plan.inventory().resources().size() == 4,
         "Type output inventory was incomplete");
    for (const auto& r : plan.inventory().resources())
        if (r.access != CompileResourceAccess::Read)
            need(r.path.find("types-v1-") != r.path.npos, "Output kept a real-build path");
    const auto& environment = process.environment;
    need(!environment.inherit && environment.snapshot && environment.variables.empty(),
         "Type environment was not sealed");
    const auto entries = environment.snapshot->entries();
    need(std::ranges::none_of(
             entries,
             [](const auto& e) { return e.starts_with(L"CL=") || e.starts_with(L"_CL_=") || e.starts_with(L"_cl_="); }),
         "CL or _CL_ would be applied twice");
    need(std::ranges::find(entries, L"KEEP_ME=same-value") != entries.end(), "Unrelated environment changed");
    need(std::ranges::find(entries, L"TEMP=" + plan.directory().native()) != entries.end() &&
             std::ranges::find(entries, L"TMP=" + plan.directory().native()) != entries.end(),
         "Type command retained real temporary directories");
    detail::ProcessEnvironment original_environment;
    need(!detail::freeze_process_environment(original.source().specification().process.environment,
                                             original_environment),
         "Cannot inspect original environment");
    const auto original_entries = original_environment.snapshot->entries();
    need(std::ranges::find(original_entries, L"TEMP=" + (root / "real-temp").native()) != original_entries.end(),
         "Type planning mutated original temporary-directory policy");
    LocalCommandApprovals approvals;
    const auto grant = approvals.approve(original.source());
    need(!approvals.approved(plan.command(), &grant), "Real command approval authorized type command");
    const auto copy = plan;
    need(copy.fingerprint() == plan.fingerprint() && copy.command().fingerprint() == plan.command().fingerprint(),
         "Plan copy lost identity");
    need(plan_legacy_type_compile(original, root / "type space").fingerprint() == plan.fingerprint(),
         "Nondeterministic type plan");
    need(plan_legacy_type_compile(original, root / "other types").fingerprint() != plan.fingerprint(),
         "Root not fingerprinted");
    for (const auto& args : std::vector<std::vector<fs::path>>{{"/c", "/Zi", "/Gm", "unit.cpp"},
                                                               {"/c", "/Gi", "unit.cpp"},
                                                               {"/c", "/YX", "/Yustdafx.h", "unit.cpp"},
                                                               {"/c", "/Ycone.h", "/Yutwo.h", "unit.cpp"},
                                                               {"/c", "/P", "unit.cpp"},
                                                               {"/c", "/E", "unit.cpp"},
                                                               {"/c", "/Zs", "unit.cpp"},
                                                               {"/c", "one.cpp", "two.cpp"},
                                                               {"/c", "/unknown", "unit.cpp"},
                                                               {"/c", "/Zi", "/Zd", "unit.cpp"},
                                                               {"/c", "/link", "unit.cpp"}})
        refuses([&] { plan_legacy_type_compile(source(args), root / "types"); });
    // PCH groups: the PCH is rebuilt privately from this unit, never read from the real build.
    const auto words = [](const TypeCompilePlan& p) {
        std::vector<std::string> out;
        for (const auto& word : p.command().specification().process.arguments)
            out.push_back(word.string());
        return out;
    };
    const auto private_pch = [&](const TypeCompilePlan& p) {
        const auto w = words(p);
        return std::ranges::any_of(w, [&](const auto& o) {
            return o.starts_with("/Fp") && o.find("types-v1-") != o.npos && o.ends_with("types.pch");
        });
    };
    for (const auto* option : {"/Yustdafx.h", "/Ycstdafx.h"}) {
        const auto pch = plan_legacy_type_compile(source({"/c", "/Zi", option, "/Fpreal.pch", "unit.cpp"}), root / "pch");
        const auto w = words(pch);
        need(std::ranges::find(w, "/Ycstdafx.h") != w.end() &&
                 std::ranges::none_of(w, [](const auto& o) { return o.starts_with("/Yu"); }) && private_pch(pch),
             "A PCH group did not rebuild its PCH privately");
        need(pch.inventory().pch_mode() == CompilePchMode::Create, "Rewritten PCH mode is not a private create");
        for (const auto& r : pch.inventory().resources())
            need(r.path.find("real.pch") == r.path.npos, "The type build names the real PCH");
    }
    const auto automatic = plan_legacy_type_compile(source({"/c", "/YX", "unit.cpp"}), root / "pch");
    need(std::ranges::none_of(words(automatic), [](const auto& o) { return o.starts_with("/Y"); }) &&
             automatic.inventory().pch_mode() == CompilePchMode::None,
         "Automatic PCH was kept");
    for (const auto& bad : std::vector<fs::path>{"relative", "C:relative", "\\\\server\\share\\types",
                                                 root / ".." / "types", root / "NUL"})
        refuses([&] { plan_legacy_type_compile(original, bad); });
    refuses([&] { plan_legacy_type_compile(original, root / "suffix.obj"); });
    refuses([&] { plan_legacy_type_compile(original, root / "unit.cpp"); });
    refuses([&] { plan_legacy_type_compile(original, root / "types", {0}); });
    refuses([&] { plan_legacy_type_compile(original, root / "types", {64 * 1024 * 1024 + 1}); });
    const auto exact = plan_legacy_type_compile(original, root / "type space", {plan.retained_bytes()});
    need(exact.fingerprint() == plan.fingerprint(), "Exact memory allowance changed plan");
    refuses([&] { plan_legacy_type_compile(original, root / "type space", {plan.retained_bytes() - 1}); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        plan_legacy_type_compile(original, root / "types", {}, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Type planning ignored cancellation");
    auto changing = original;
    bool replaced = false;
    NativeTaskControl callback;
    callback.progress = [&](const NativeTaskProgress&) {
        if (!replaced) {
            replaced = true;
            changing = source({"/c", "different.cpp"});
        }
    };
    const auto held = plan_legacy_type_compile(changing, root / "callback-types", {}, &callback);
    need(replaced && changing.fingerprint() != original.fingerprint() &&
             held.capture().fingerprint() == original.fingerprint(),
         "Callback replaced the captured type-build input");
    const auto response_file = root / "type-flags.rsp";
    {
        std::ofstream stream(response_file, std::ios::binary);
        stream << "/O1 /FIheader.h /Foresponse.obj";
        stream.flush();
        need(bool(stream), "Cannot create response fixture");
    }
    const auto response_capture = source({"/c", "@type-flags.rsp", "unit.cpp"});
    need(fs::remove(response_file), "Capture kept its response file open");
    const auto from_deleted = plan_legacy_type_compile(response_capture, root / "deleted-response-types");
    const auto& expanded = from_deleted.command().specification().process.arguments;
    need(std::ranges::find(expanded, fs::path("/O1")) != expanded.end() &&
             std::ranges::find(expanded, fs::path("/FIheader.h")) != expanded.end() &&
             std::ranges::none_of(expanded, [](const auto& a) { return a.native().starts_with(L"@"); }),
         "Type proposal lost captured response options or reopened a deleted input");
    need(!fs::exists(root / "deleted-response-types"), "Planning from a deleted response wrote files");
    const auto vc5 =
        plan_legacy_type_compile(source({"/c", "/Zd", "unit.c"}, LegacyResponseProfile::Vc5), root / "vc5-types");
    need(vc5.capture().profile() == LegacyResponseProfile::Vc5,
         "Caller profile replaced by a fixed compiler assumption");
    need(!fs::exists(root / "type space") && !fs::exists(root / "vc5-types"), "Planning wrote outputs");
}
#endif
} // namespace
int main(int argc, char** argv)
{
    try {
#ifdef _WIN32
        need(argc >= 1, "Missing test executable");
        if (GetACP() != 1251) {
            std::cout << "Type-build planner requires Windows ACP1251\n";
            return 77;
        }
        checks(fs::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows legacy type-build adapter unavailable on this host\n";
        return 77;
#endif
        std::cout
            << "Type-build proposals: option precedence, output redirection, refusal and approval separation checked\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
