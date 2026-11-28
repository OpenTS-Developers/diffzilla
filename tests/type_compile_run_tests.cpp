#include "../src/process_environment.hpp"
#include "../src/type_compile_run.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace diffzilla;
using namespace diffzilla::build;
namespace fs = std::filesystem;
namespace
{
void need(bool v, const char* why)
{
    if (!v)
        throw std::runtime_error(why);
}
void put(const fs::path& p, std::string_view bytes)
{
    std::ofstream f(p, std::ios::binary);
    f << bytes;
    f.flush();
    need(bool(f), "Cannot write runner fixture");
}
struct Work {
    fs::path root = fs::temp_directory_path() /
                    ("diffzilla-type-run-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Work() { need(root.is_absolute() && fs::create_directory(root), "Cannot create runner fixture"); }
    ~Work()
    {
        std::error_code e;
        fs::remove_all(root, e);
    }
};
#ifdef _WIN32
int compiler(int argc, wchar_t** argv)
{
    bool fail = false, hold = false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"/DFAIL=1")
            fail = true;
        if (a == L"/DHOLD=1")
            hold = true;
        if (a.starts_with(L"/Fo"))
            put(fs::path(a.substr(3)), "abc");
    }
    std::cout << "TYPE-READY\n" << std::flush;
    if (hold)
        std::this_thread::sleep_for(std::chrono::seconds(30));
    return fail ? 7 : 0;
}
void checks(const fs::path& self)
{
    Work work;
    const auto root = work.root, coord = root / "coord", private_root = root / "types";
    need(fs::create_directory(coord) && fs::create_directory(private_root), "Cannot prepare runner parents");
    put(root / "unit.cpp", "int data;\n");
    const auto plan_for = [&](std::vector<fs::path> extra = {}) {
        CommandSpecification s;
        s.project_root = root;
        s.process.executable = self;
        s.process.working_directory = root;
        detail::ProcessEnvironment inherited, frozen;
        inherited.variables = {{L"CL", std::nullopt}, {L"_CL_", std::nullopt}};
        need(!detail::freeze_process_environment(inherited, frozen), "Cannot freeze fixture environment");
        s.process.environment = std::move(frozen);
        s.process.arguments = {"/c", "/Zi"};
        for (auto& p : extra)
            s.process.arguments.push_back(p);
        s.process.arguments.push_back("unit.cpp");
        return plan_legacy_type_compile(capture_legacy_msvc_responses(propose_command(s), LegacyResponseProfile::Vc6),
                                        private_root);
    };
    const auto plan = plan_for();
    LocalCommandApprovals approvals;
    const auto deadline = [] { return std::chrono::steady_clock::now() + std::chrono::seconds(15); };
    const auto run = [&](const TypeCompilePlan& p, const CommandApproval* grant,
                         std::function<void(const NativeTaskProgress&)> progress = {}) {
        return run_listed_type_compile(p, approvals, grant, coord, {}, {}, deadline(), {}, {}, std::move(progress));
    };
    bool called = false;
    auto denied = run(plan, nullptr, [&](const auto&) { called = true; });
    need(denied.process.status == detail::ProcessStatus::InvalidInput && !called && fs::is_empty(coord) &&
             !fs::exists(plan.directory()),
         "Unapproved type runner performed preparation IO");
    auto original = approvals.approve(plan.capture().source());
    denied = run(plan, &original);
    need(denied.process.status == detail::ProcessStatus::InvalidInput && fs::is_empty(coord),
         "Original grant authorized type run");
    auto approved = approvals.approve(plan.command());
    {
        auto real = try_acquire_build_gate(coord, BuildGateMode::RealBuild);
        auto busy = run(plan, &approved);
        need(busy.process.status == detail::ProcessStatus::InvalidInput && !busy.outputs &&
                 !fs::exists(plan.directory()),
             "Type runner ignored a real build");
    }
    bool prepared = false, captured = false;
    auto completed = run(plan, &approved, [&](const NativeTaskProgress& p) {
        need(approvals.has_active_runs(), "Accepted registration ended before completion");
        if (p.phase == "type-output-ready" || p.phase == "type-output-sealed")
            need(!try_acquire_build_gate(coord, BuildGateMode::RealBuild), "Type run lost exclusive gate");
        if (p.phase == "type-output-ready")
            prepared = true;
        if (p.phase == "type-output-sealed")
            captured = true;
    });
    need(prepared && captured && completed.process.status == detail::ProcessStatus::Completed &&
             completed.process.exit_code == 0 && completed.outputs && completed.cleanup &&
             completed.cleanup->complete() && !fs::exists(plan.directory()) && !approvals.has_active_runs(),
         "Successful type run did not complete atomically");
    need(completed.outputs->files()[0].sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" &&
             !completed.outputs->freshness_checked(),
         "Type result bytes or provenance flags wrong");
    const auto failed_plan = plan_for({"/DFAIL=1"});
    auto failed_grant = approvals.approve(failed_plan.command());
    const auto failed = run(failed_plan, &failed_grant);
    need(failed.process.exit_code == 7 && !failed.outputs && failed.cleanup && failed.cleanup->complete(),
         "Nonzero compiler produced type capture");
    for (bool revoke : {false, true}) {
        auto grant = approvals.approve(plan.command());
        std::stop_source stop;
        bool observed = false;
        const auto cancelled = run_listed_type_compile(plan, approvals, &grant, coord, {}, stop.get_token(), deadline(),
                                                       {}, {}, [&](const NativeTaskProgress& p) {
                                                           if (p.phase == "type-output-sealed") {
                                                               observed = true;
                                                               if (revoke)
                                                                   approvals.revoke(plan.command());
                                                               else
                                                                   stop.request_stop();
                                                           }
                                                       });
        need(observed && cancelled.process.status == detail::ProcessStatus::Cancelled && !cancelled.outputs &&
                 !fs::exists(plan.directory()) && !approvals.has_active_runs(),
             "Post-process cancellation/revocation escaped accepted scope");
        need(try_acquire_build_gate(coord, BuildGateMode::TypeBuild).has_value(), "Cancellation retained exclusion");
    }
    approved = approvals.approve(plan.command());
    bool threw = false;
    try {
        run(plan, &approved, [](const NativeTaskProgress& p) {
            if (p.phase == "type-output-sealed")
                throw std::runtime_error("observer");
        });
    } catch (const std::runtime_error& e) {
        threw = std::string_view(e.what()) == "observer";
    }
    need(threw && !approvals.has_active_runs() && !fs::exists(plan.directory()) &&
             try_acquire_build_gate(coord, BuildGateMode::TypeBuild).has_value(),
         "Observer exception leaked run resources");
    for (const char* phase : {"type-output-ready", "type-output-sealed"}) {
        bool allocation = false;
        try {
            run(plan, &approved, [&](const NativeTaskProgress& p) {
                if (p.phase == phase)
                    throw std::bad_alloc{};
            });
        } catch (const std::bad_alloc&) {
            allocation = true;
        }
        need(allocation && !approvals.has_active_runs() && !fs::exists(plan.directory()) &&
                 try_acquire_build_gate(coord, BuildGateMode::TypeBuild).has_value(),
             "Preparation/capture allocation exception leaked resources");
    }
    {
        put(root / "header.h", "// explicitly listed header\n");
        std::vector<TypeDependencyFile> extra{{TypeInputRole::Header, root / "header.h"}};
        auto selected = plan;
        bool replaced = false;
        const auto owned = run_listed_type_compile(selected, approvals, &approved, coord, extra, {}, deadline(), {}, {},
                                                   [&](const NativeTaskProgress&) {
                                                       if (!replaced) {
                                                           replaced = true;
                                                           selected = failed_plan;
                                                           extra[0].path = root / "missing.h";
                                                       }
                                                   });
        need(replaced && owned.outputs && owned.process.exit_code == 0 &&
                 owned.outputs->plan_fingerprint() == plan.fingerprint() &&
                 owned.outputs->listed_inputs().files().size() == 3,
             "Callback changed the owned command or declaration list");
    }
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        bool after_process = false;
        const auto late = run_listed_type_compile(
            plan, approvals, &approved, coord, {}, {}, until, {}, {}, [&](const NativeTaskProgress& p) {
                if (p.phase == "type-output-sealed") {
                    after_process = true;
                    std::this_thread::sleep_until(until + std::chrono::milliseconds(1));
                }
            });
        need(after_process && late.process.status == detail::ProcessStatus::TimedOut && !late.outputs &&
                 !approvals.has_active_runs() && !fs::exists(plan.directory()),
             "Post-process deadline returned late or partial type outputs");
    }
    const auto hold = plan_for({"/DHOLD=1"});
    auto hold_grant = approvals.approve(hold.command());
    std::stop_source stop;
    const auto cancelled = run_listed_type_compile(hold, approvals, &hold_grant, coord, {}, stop.get_token(),
                                                   deadline(), {}, [&](const auto& chunk) {
                                                       if (!chunk.bytes.empty())
                                                           stop.request_stop();
                                                   });
    need(cancelled.process.status == detail::ProcessStatus::Cancelled && !cancelled.outputs &&
             !fs::exists(hold.directory()),
         "Running-child cancellation leaked outputs");
    approved = approvals.approve(plan.command());
    auto expired = run_listed_type_compile(plan, approvals, &approved, coord, {}, {},
                                           std::chrono::steady_clock::time_point::min());
    need(expired.process.status == detail::ProcessStatus::TimedOut && !expired.outputs, "Expired type run launched");
    TypeRunLimits short_capture;
    short_capture.capture.output_bytes = 2;
    const auto bounded = run_listed_type_compile(plan, approvals, &approved, coord, {}, {}, deadline(), short_capture);
    need(bounded.process.status == detail::ProcessStatus::InvalidInput && !bounded.outputs &&
             bounded.process.exit_code == 0 && bounded.process.stdout_text.find("TYPE-READY") != std::string::npos &&
             !bounded.cleanup && !fs::exists(plan.directory()),
         "Capture limit returned partial output");
    // Completion still observes revocation/deadline after the process returned.
    auto spec = plan.capture().source().specification();
    spec.process.arguments = {"--success"};
    const auto command = propose_command(spec);
    auto grant = approvals.approve(command);
    bool completion = false;
    const auto direct = approvals.run(command, &grant, {}, deadline(), {}, {},
                                      [&](const detail::ProcessResult& process, std::stop_token accepted,
                                          auto) -> std::optional<detail::ProcessResult> {
                                          need(process.exit_code == 0 && approvals.has_active_runs(),
                                               "Completion ran outside accepted scope");
                                          approvals.revoke(command);
                                          need(accepted.stop_requested(), "Completion missed revocation");
                                          completion = true;
                                          return {};
                                      });
    need(completion && direct.exit_code == 0 && !approvals.has_active_runs(), "Completion leaked registration");
}
#endif
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
#ifdef _WIN32
        if (argc >= 2 && fs::path(argv[1]) == "/c")
            return compiler(argc, argv);
        if (argc == 2 && fs::path(argv[1]) == "--success")
            return 0;
        if (GetACP() != 1251) {
            std::cout << "Windows ACP1251 runner unavailable\n";
            return 77;
        }
        need(argc == 1, "Unexpected runner arguments");
        checks(fs::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows type runner unavailable\n";
        return 77;
#endif
        std::cout << "Coordinated type runner: authorization, execution, completion and cleanup checked\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
