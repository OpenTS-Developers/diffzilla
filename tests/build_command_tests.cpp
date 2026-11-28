#include "../src/simple_run_in.hpp"
#include "../src/build_command.hpp"
#include "../src/build_settings.hpp"
#include "../src/process_environment.hpp"
#include "../src/path_probe.hpp"
#include "diffzilla/task.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include "test_case.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace
{
namespace fs = std::filesystem;
using namespace diffzilla::build;
using namespace diffzilla::detail;
using namespace std::chrono_literals;
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid command proposal was accepted");
}
struct Fixture {
    fs::path root, other, marker;
    Fixture()
    {
        root = fs::temp_directory_path() /
               fs::path("diffzilla-build-approval-" +
                        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Cannot create isolated command test root");
        other = root / "second";
        fs::create_directory(other);
        marker = root / "ran.txt";
    }
    ~Fixture()
    {
        std::error_code error;
        fs::remove_all(root, error);
    }
};
CommandSpecification specification(const fs::path& self, const Fixture& fixture)
{
    CommandSpecification out;
    out.project_root = fixture.root;
    out.process.executable = self;
    out.process.working_directory = fixture.root;
    out.process.arguments = {"--marker", fixture.marker};
    out.process.output_policy = ProcessOutputPolicy::RetainTail;
    return out;
}
void snapshot_approval(const fs::path& self, const Fixture& f)
{
    auto spec = specification(self, f);
    ProcessEnvironment source;
    source.inherit = false;
    source.variables = {{fs::path("DIFFZILLA_CAPTURED_VALUE").native(), fs::path("first").native()}};
    need(!freeze_process_environment(source, spec.process.environment), "Missing snapshot approval fixture");
    const auto first = propose_command(spec);
    LocalCommandApprovals registry;
    const auto grant = registry.approve(first);
    source.variables[0].value = fs::path("second").native();
    need(!freeze_process_environment(source, spec.process.environment), "Cannot replace captured environment");
    const auto second = propose_command(spec);
    need(second.fingerprint() != first.fingerprint() && !registry.approved(second, &grant),
         "Changed captured environment retained approval");
    need(registry.run(second, &grant, {}, std::chrono::steady_clock::now() + 5s).status ==
                 ProcessStatus::InvalidInput &&
             !fs::exists(f.marker),
         "Changed snapshot executed with a stale grant");
    std::shared_ptr<const CapturedProcessEnvironment> restored;
    need(!read_process_environment_snapshot(first.specification().process.environment.snapshot->encoded(), restored),
         "Cannot restore captured approval fixture");
    spec.process.environment = {};
    spec.process.environment.inherit = false;
    spec.process.environment.snapshot = restored;
    const auto same = propose_command(spec);
    need(same.configuration_key() == first.configuration_key() && registry.approved(same, &grant),
         "Exact snapshot restoration lost approval identity");
}
void admission(const fs::path& self, const Fixture& f)
{
    const auto initial = specification(self, f);
    auto bad = initial;
    bad.project_root = "relative";
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.executable = "compiler.exe";
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.working_directory.reset();
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.working_directory = f.root / "..";
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.arguments.push_back(fs::path(ProcessString(1, 0)));
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.arguments.resize(4097);
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.stdout_limit = 16 * 1024 * 1024 + 1;
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.output_policy = static_cast<ProcessOutputPolicy>(3);
    refuses([&] { propose_command(bad); });
    bad = initial;
    bad.process.environment.variables.push_back({fs::path("BAD=NAME").native(), {}});
    refuses([&] { propose_command(bad); });
    std::stop_source stopped;
    stopped.request_stop();
    try {
        propose_command(initial, stopped.get_token());
        throw std::runtime_error("Cancelled proposal was accepted");
    } catch (const diffzilla::TaskCancelled&) {
    }
}
void verbatim(const fs::path& self, const Fixture& f)
{
#ifdef _WIN32
    const auto printer = f.root / "raw printer.exe";
    fs::copy_file(self.parent_path() / "diffzilla_command_line_printer.exe", printer);
    auto spec = specification(printer, f);
    spec.process.arguments.clear();
    const std::wstring line = L"\"" + printer.native() + L"\" --raw-line  \"quote\\\"inside\" %PATH% ^ & tail\\";
    spec.process.command_line = line;
    const auto first = propose_command(spec);
    spec.process.command_line->push_back(L' ');
    const auto changed = propose_command(spec);
    LocalCommandApprovals local;
    const auto approval = local.approve(first);
    const auto result = local.run(first, &approval, {}, std::chrono::steady_clock::now() + 5s);
    need(result.status == ProcessStatus::Completed && result.exit_code == 0,
         "Verbatim printer did not run");
    const std::string expected(reinterpret_cast<const char*>(line.data()), line.size() * sizeof(wchar_t));
    need(result.stdout_text == expected, "Verbatim native command line changed bytes");
    need(first.configuration_key() != changed.configuration_key() &&
             first.fingerprint() != changed.fingerprint() && !local.approved(changed, &approval),
         "Verbatim command line did not change command identity");
    need(first.configuration_key().starts_with("diffzilla/local-build-command/windows/v3"),
         "Verbatim identity did not use domain version 3");
    for (const auto& raw : {std::wstring(L"different-argv0 \"\" %literal% ^caret &value tail\\"),
                            std::wstring(L"  \"quoted argv0\" \"\\\\\\\"\" \u00e9 \u5b57"), std::wstring(32766, L'x')}) {
        spec.process.command_line = raw;
        const auto command = propose_command(spec);
        const auto token = local.approve(command);
        const auto output = local.run(command, &token, {}, std::chrono::steady_clock::now() + 5s);
        need(output.status == ProcessStatus::Completed && output.exit_code == 0 &&
                 output.stdout_text == std::string(reinterpret_cast<const char*>(raw.data()), raw.size() * sizeof(wchar_t)),
             "Verbatim line changed whitespace, quoting, UTF-16 bytes, or argv[0]");
    }
#else
    (void)self;
    (void)f;
    diffzilla::test::skip("Verbatim process command lines require Windows");
#endif
}
void simple_through_cmd(const fs::path& self,const Fixture& f)
{
#ifdef _WIN32
    const auto printer=f.root/"raw printer.exe";fs::copy_file(self.parent_path()/"diffzilla_command_line_printer.exe",printer);
    const auto prefix=L"\""+printer.native()+L"\" --raw-line ";
    // Observed on Windows: cmd adds a separator space after the quoted program.
    const auto child_prefix=L"\""+printer.native()+L"\"  --raw-line ";
    for(const auto& [input,expected]:{std::pair{prefix+L"\"a b\" 100% ^& tail\\",child_prefix+L"\"a b\" 100% & tail\\"},
        std::pair{prefix+L"\"quote\"\"inside\" \"percent%caret^amp&\" \"tail\\\\\"",child_prefix+L"\"quote\"\"inside\" \"percent%caret^amp&\" \"tail\\\\\""}}) {
        const auto utf8=fs::path(input).u8string();
        const auto proposal=simple_command_proposal(std::string_view(reinterpret_cast<const char*>(utf8.data()),utf8.size()),".",f.root);
        LocalCommandApprovals approvals;const auto approval=approvals.approve(proposal);
        const auto result=approvals.run(proposal,&approval,{},std::chrono::steady_clock::now()+5s);
        need(result.status==ProcessStatus::Completed&&result.exit_code==0,"System cmd did not launch the command-line printer");
        if(result.stdout_text!=std::string(reinterpret_cast<const char*>(expected.data()),expected.size()*sizeof(wchar_t))) {
            std::wstring actual;for(std::size_t n=0;n+1<result.stdout_text.size();n+=2)actual.push_back(static_cast<wchar_t>(static_cast<unsigned char>(result.stdout_text[n])|(static_cast<unsigned char>(result.stdout_text[n+1])<<8)));
            std::cerr<<"cmd printer actual: ["<<fs::path(actual).string()<<"]\nexpected: ["<<fs::path(expected).string()<<"]\n";
        }
        need(result.stdout_text==std::string(reinterpret_cast<const char*>(expected.data()),expected.size()*sizeof(wchar_t)),"cmd.exe passed a different command line to the printer");
    }
#else
    (void)self;(void)f;diffzilla::test::skip("System cmd.exe requires Windows");
#endif
}
void verbatim_admission(const fs::path& self, const Fixture& f)
{
    auto spec = specification(self, f);
    spec.process.arguments.clear();
    for (const auto& line : {ProcessString{}, ProcessString(32767, 'x'), ProcessString(1, 0)}) {
        spec.process.command_line = line;
        refuses([&] { propose_command(spec); });
        std::stop_source cancelled;
        cancelled.request_stop();
        need(run_process(spec.process, cancelled.get_token(), std::chrono::steady_clock::now() + 5s).status ==
                 ProcessStatus::InvalidInput,
             "Runner admitted an invalid verbatim command line");
    }
    spec.process.command_line = fs::path("native line").native();
    spec.process.arguments = {"ambiguous"};
    refuses([&] { propose_command(spec); });
}
void verbatim_batch_refusal(const fs::path& self, const Fixture& f, bool runner_only = false)
{
    (void)self;
#ifdef _WIN32
    const std::string message = "For a verbatim command that runs a batch file, set the program to the command interpreter.";
    for (const auto* suffix : {L".bat", L".CMD", L".BaT. ", L".cMd ...", L".bat   "}) {
        auto spec = specification(f.root / (std::wstring(L"never-run") + suffix), f);
        spec.process.arguments.clear();
        spec.process.command_line = L"never execute this";
        if (!runner_only) {
            bool refused = false;
            try { (void)propose_command(spec); }
            catch (const std::invalid_argument& error) { refused = error.what() == message; }
            need(refused, "Verbatim batch program was not rejected before proposal hashing");
        }
        std::stop_source stopped;
        stopped.request_stop();
        const auto result = run_process(spec.process, stopped.get_token(), std::chrono::steady_clock::now() + 5s);
        need(result.status == ProcessStatus::InvalidInput && result.message == message && !fs::exists(f.marker),
             "Runner did not reject a batch program before any executable lookup or launch");
    }
#else
    (void)self; (void)f;
    diffzilla::test::skip("Windows batch launch rules");
#endif
}
void suspended_image_identity(const fs::path& self, const Fixture& f)
{
#ifdef _WIN32
    auto spec = specification(self, f);
    const auto result = run_process(spec.process, {}, std::chrono::steady_clock::now() + 5s, {}, ProcessImageIdentity{});
    need(result.status == ProcessStatus::InvalidInput && !fs::exists(f.marker) &&
             result.program_check == ProgramCheckFailure::ImageMismatch,
         "A different suspended image was resumed before its file identity was checked");
#else
    (void)self; (void)f;
    diffzilla::test::skip("Windows suspended image check");
#endif
}
void program_open_for_writing(const fs::path& self, const Fixture& f)
{
#ifdef _WIN32
    const auto program = f.root / "busy-host.exe";
    fs::copy_file(self, program);
    const auto command = propose_command(specification(program, f));
    LocalCommandApprovals approvals;
    const auto grant = approvals.approve(command);
    std::ofstream writer(program, std::ios::binary | std::ios::app);
    need(bool(writer), "Cannot hold a writable test program");
    const auto result = approvals.run(command, &grant, {}, std::chrono::steady_clock::now() + 5s);
    need(!fs::exists(f.marker) && result.program_check == ProgramCheckFailure::InUse &&
             result.message == "The program is in use by another process. Close it and build again.",
         "A writable program did not get a retryable in-use refusal");
#else
    (void)self; (void)f;
    diffzilla::test::skip("Windows file sharing rules");
#endif
}
void program_is_held_during_run(const fs::path& self, const Fixture& f)
{
#ifdef _WIN32
    const auto directory = f.root / "program";
    fs::create_directory(directory);
    const auto program = directory / "held-host.exe";
    fs::copy_file(self, program);
    auto spec = specification(program, f);
    spec.process.arguments = {"--await", f.marker};
    const auto command = propose_command(spec);
    LocalCommandApprovals approvals;
    const auto grant = approvals.approve(command);
    bool checked = false;
    const auto result = approvals.run(command, &grant, {}, std::chrono::steady_clock::now() + 5s,
        [&](const ProcessOutput&) {
            if (checked) return;
            checked = true;
            std::ofstream writer(program, std::ios::binary | std::ios::app);
            need(!writer, "The running program could be opened for writing");
            std::error_code renamed;
            fs::rename(directory, f.root / "moved-program", renamed);
            need(bool(renamed), "The checked program's parent could be renamed during the run");
            std::ofstream ready(f.marker); ready << "ready";
        });
    need(checked && result.status == ProcessStatus::Completed, "Held program did not finish");
    std::ofstream released(program, std::ios::binary | std::ios::app);
    need(bool(released), "The program stayed held after the run");
    released.close();
    auto rewrite = specification(program, f);
    rewrite.process.arguments = {"--rewrite-self"};
    const auto replacement = propose_command(rewrite);
    const auto token = approvals.approve(replacement);
    const auto failed = approvals.run(replacement, &token, {}, std::chrono::steady_clock::now() + 5s);
    need(failed.status == ProcessStatus::Failed, "A build rewrote its held program");
#else
    (void)self; (void)f;
    diffzilla::test::skip("Windows file sharing rules");
#endif
}
void missing_program(const fs::path& self, const Fixture& f)
{
    const auto program = f.root / self.filename();
    fs::copy_file(self, program);
    const auto spec = specification(program, f);
    const auto approved = propose_command(spec);
    LocalCommandApprovals local;
    const auto token = local.approve(approved);
    fs::remove(program);
    const auto result = local.run(approved, &token, {}, std::chrono::steady_clock::now() + 5s);
    need(result.status == ProcessStatus::InvalidInput && !fs::exists(f.marker) &&
             result.message == "The program cannot be checked before building. Choose an available program and approve the command again.",
         "Missing approved program was not refused with a recovery action");
    const auto unreadable = propose_command(spec);
    const auto unreadable_token = local.approve(unreadable);
    need(local.run(unreadable, &unreadable_token, {}, std::chrono::steady_clock::now() + 5s).status ==
             ProcessStatus::InvalidInput,
         "Unreadable program identity was treated as checked");
}
void ordinary_failure_does_not_blame_program_hold(const fs::path& self, const Fixture& f)
{
    auto spec = specification(self, f); spec.process.arguments = {"--exit-2"};
    const auto command = propose_command(spec); LocalCommandApprovals approvals;
    const auto token = approvals.approve(command);
    const auto failed = approvals.run(command, &token, {}, std::chrono::steady_clock::now() + 5s);
    need(failed.status == ProcessStatus::Failed && failed.exit_code == 2
        && failed.message.find("held while") == std::string::npos,
        "An ordinary compile failure blamed the held program");
}
void replaced_during_preparation(const fs::path& self, const Fixture& f)
{
    const auto program = f.root / self.filename();
    fs::copy_file(self, program);
    const auto approved = propose_command(specification(program, f));
    LocalCommandApprovals local;
    const auto token = local.approve(approved);
    const auto result = local.run(approved, &token, {}, std::chrono::steady_clock::now() + 5s, {},
        [&](auto, auto) -> std::optional<ProcessResult> {
            std::ofstream changed(program, std::ios::binary | std::ios::app);
            changed << "replacement after preparation";
            need(bool(changed), "Cannot change test program during preparation");
            return {};
        });
    need(result.status == ProcessStatus::InvalidInput && !fs::exists(f.marker) && !local.has_active_runs(),
         "Preparation replacement escaped launch verification or leaked registration");
}
void replaced_program(const fs::path& self, const Fixture& f)
{
    const auto program = f.root / self.filename();
    fs::copy_file(self, program);
    const auto spec = specification(program, f);
    const auto approved = propose_command(spec);
    LocalCommandApprovals local;
    const auto token = local.approve(approved);
    // A valid host executable with an inert overlay still runs if the check is missing.
    {
        std::ofstream changed(program, std::ios::binary | std::ios::app);
        changed << "replacement";
        need(bool(changed), "Cannot replace test program bytes");
    }
    const auto result = local.run(approved, &token, {}, std::chrono::steady_clock::now() + 5s);
    need(result.status == ProcessStatus::InvalidInput && !fs::exists(f.marker) &&
             result.message == "The program changed since you approved it. Review and approve the command again.",
         "Replaced program ran with a stale proposal and approval");
}
void approvals(const fs::path& self, Fixture& f)
{
    static_assert(!std::is_default_constructible_v<CommandApproval>);
    static_assert(!std::is_copy_constructible_v<LocalCommandApprovals>);
    auto source = specification(self, f);
    const auto proposal = propose_command(source);
    source.process.arguments.clear();
    need(proposal.specification().process.arguments.size() == 2, "Proposal borrowed mutable arguments");
    LocalCommandApprovals local, foreign;
    const auto run = [&](const CommandProposal& p, const CommandApproval* token) {
        return local.run(p, token, {}, std::chrono::steady_clock::now() + 5s);
    };
    need(!local.approved(proposal, nullptr) && run(proposal, nullptr).status == ProcessStatus::InvalidInput &&
             !fs::exists(f.marker),
         "Unapproved command executed");
    auto token = local.approve(proposal);
    need(local.approved(proposal, &token), "Local approval was not recognized");
    auto foreign_token = foreign.approve(proposal);
    need(!local.approved(proposal, &foreign_token) &&
             run(proposal, &foreign_token).status == ProcessStatus::InvalidInput,
         "Foreign registry authorized execution");
    const auto equal = propose_command(specification(self, f));
    need(equal.fingerprint() == proposal.fingerprint() && local.approved(equal, &token),
         "Exact reimport lost identity");
    const auto altered = [&](CommandSpecification changed) {
        const auto p = propose_command(std::move(changed));
        need(p.fingerprint() != proposal.fingerprint() && !local.approved(p, &token) &&
                 run(p, &token).status == ProcessStatus::InvalidInput && !fs::exists(f.marker),
             "Changed configuration retained approval");
    };
    auto changed = specification(self, f);
    changed.project_root = f.other;
    altered(changed);
    changed = specification(self, f);
    changed.process.working_directory = f.other;
    altered(changed);
    changed = specification(self, f);
    changed.process.executable = f.root / "other.exe";
    altered(changed);
    changed = specification(self, f);
    changed.process.arguments.push_back("");
    altered(changed);
    changed = specification(self, f);
    changed.process.arguments[0] = "changed";
    altered(changed);
    changed = specification(self, f);
    changed.process.environment.inherit = false;
    altered(changed);
    changed = specification(self, f);
    changed.process.environment.variables = {{fs::path("DIFFZILLA_BUILD_VALUE").native(), fs::path("").native()}};
    altered(changed);
    auto empty = propose_command(changed);
    changed.process.environment.variables[0].value.reset();
    need(empty.fingerprint() != propose_command(changed).fingerprint(),
         "Empty and removed environment variables collide");
    altered(changed);
    changed = specification(self, f);
    --changed.process.stdout_limit;
    altered(changed);
    changed = specification(self, f);
    --changed.process.stderr_limit;
    altered(changed);
    changed = specification(self, f);
    changed.process.output_policy = ProcessOutputPolicy::HardLimit;
    altered(changed);
    changed = specification(self, f);
    changed.process.arguments = {"ab", "c"};
    const auto first = propose_command(changed);
    changed.process.arguments = {"a", "bc"};
    need(first.fingerprint() != propose_command(changed).fingerprint(), "Argument framing is ambiguous");
    std::stop_source cancelled;
    cancelled.request_stop();
    need(local.run(proposal, &token, cancelled.get_token(), std::chrono::steady_clock::now() + 5s).status ==
                 ProcessStatus::Cancelled &&
             !fs::exists(f.marker),
         "Pre-cancelled approved command executed");
    need(local.run(proposal, &token, {}, std::chrono::steady_clock::now() - 1s).status == ProcessStatus::TimedOut &&
             !fs::exists(f.marker),
         "Expired approved command executed");
    auto result = run(proposal, &token);
    need(result.status == ProcessStatus::Completed && result.exit_code == 0 && fs::exists(f.marker),
         "Approved host test did not execute");
    auto unavailable_specification = specification(self, f);
    unavailable_specification.project_root = f.marker;
    const auto unavailable = propose_command(unavailable_specification);
    auto unavailable_token = local.approve(unavailable);
    need(run(unavailable, &unavailable_token).status == ProcessStatus::InvalidInput,
         "A file was admitted as an approved project root");
    std::error_code link_error;
    const auto link = f.root / "scope-link";
    fs::create_directory_symlink(f.other, link, link_error);
    if (!link_error) {
        auto linked_specification = specification(self, f);
        linked_specification.project_root = link;
        const auto linked = propose_command(linked_specification);
        auto linked_token = local.approve(linked);
        need(run(linked, &linked_token).status == ProcessStatus::InvalidInput, "A linked project scope was admitted");
        fs::remove(link);
    }
    fs::remove(f.marker);
    local.revoke(proposal);
    need(!local.approved(proposal, &token) && run(proposal, &token).status == ProcessStatus::InvalidInput &&
             !fs::exists(f.marker),
         "Revoked command executed");
    auto replacement = local.approve(proposal);
    need(local.approved(proposal, &replacement) && !local.approved(proposal, &token),
         "Reapproval revived an old capability");
    local.revoke_all();
    need(!local.approved(proposal, &replacement) && run(proposal, &replacement).status == ProcessStatus::InvalidInput,
         "Revoke-all retained an approval");
}
void approval_budget(const fs::path& self, const Fixture& fixture)
{
    LocalCommandApprovals approvals;
    std::vector<CommandApproval> live;
    for (unsigned i = 0; i < 128; ++i) {
        auto source = specification(self, fixture);
        source.process.arguments = {std::to_string(i)};
        const auto proposal = propose_command(source);
        auto token = approvals.approve(proposal);
        need(approvals.approved(proposal, &token), "Approval budget lost an earlier grant");
        live.push_back(token);
    }
    const auto extra = propose_command(specification(self, fixture));
    refuses([&] { approvals.approve(extra); });
    approvals.revoke_all();
    auto token = approvals.approve(extra);
    need(approvals.approved(extra, &token), "Approval budget failed to release grants");
}
void invalidation(const fs::path& self, const Fixture& f)
{
    LocalCommandApprovals local;
    const auto initial = propose_command(specification(self, f));
    auto old = local.approve(initial);
    local.invalidate_all();
    need(!local.approved(initial, &old) &&
             local.run(initial, &old, {}, std::chrono::steady_clock::now() + 1s).status == ProcessStatus::InvalidInput,
         "Invalidation retained future authority");
    auto replacement = local.approve(initial);
    need(local.approved(initial, &replacement) && !local.approved(initial, &old), "Invalidation revived an old token");
    local.invalidate_all();
    for (unsigned i = 0; i < 128; ++i) {
        auto s = specification(self, f);
        s.process.arguments = {std::to_string(i)};
        (void)local.approve(propose_command(std::move(s)));
    }
    local.invalidate_all();
    (void)local.approve(initial);
    // Retiring an accepted run cannot cancel it or let its token start another.
    auto source = specification(self, f);
    const auto release = f.root / "release.txt";
    source.process.arguments = {"--await", release};
    const auto command = propose_command(source);
    auto token = local.approve(command);
    bool observed = false;
    std::optional<CommandApproval> next;
    const auto result =
        local.run(command, &token, {}, std::chrono::steady_clock::now() + 5s, [&](const ProcessOutput& output) {
            if (observed || output.stream != ProcessStream::Stdout || output.bytes.empty())
                return;
            observed = true;
            local.invalidate_all();
            next = local.approve(command);
            need(!local.approved(command, &token) && local.approved(command, &*next),
                 "Retired/current grants were confused");
            need(local.run(command, &token, {}, std::chrono::steady_clock::now() + 1s).status ==
                     ProcessStatus::InvalidInput,
                 "Retired running token launched another child");
            std::ofstream ready(release);
            ready << "release";
        });
    need(observed && result.status == ProcessStatus::Completed && result.exit_code == 0 && next &&
             local.approved(command, &*next),
         "Invalidation stopped an accepted command or removed its replacement");
    need(!local.has_active_runs(), "Completed run retained active registration");
    auto throwing_spec = specification(self, f);
    throwing_spec.process.arguments = {"--hold"};
    const auto throwing = propose_command(throwing_spec);
    auto throwing_token = local.approve(throwing);
    bool escaped = false;
    try {
        (void)local.run(throwing, &throwing_token, {}, std::chrono::steady_clock::now() + 5s,
                        [&](const ProcessOutput&) {
                            local.invalidate_all();
                            need(local.has_active_runs(), "Accepted run was lost before observer failure");
                            throw std::runtime_error("observer failure");
                        });
    } catch (const std::runtime_error& error) {
        escaped = std::string_view(error.what()) == "observer failure";
    }
    need(escaped && !local.has_active_runs() && !local.approved(throwing, &throwing_token),
         "Observer failure leaked an accepted retired run");
}
void retired_revocation(const fs::path& self, const Fixture& f, bool all)
{
    auto source = specification(self, f);
    source.process.arguments = {"--hold"};
    const auto command = propose_command(source);
    LocalCommandApprovals local;
    auto token = local.approve(command);
    bool observed = false;
    std::optional<CommandApproval> next;
    const auto result =
        local.run(command, &token, {}, std::chrono::steady_clock::now() + 5s, [&](const ProcessOutput& output) {
            if (observed || output.stream != ProcessStream::Stdout || output.bytes.empty())
                return;
            observed = true;
            local.invalidate_all();
            next = local.approve(command);
            need(local.approved(command, &*next) && !local.approved(command, &token),
                 "Replacement authority incorrect");
            if (all)
                local.revoke_all();
            else
                local.revoke(command);
        });
    need(observed && result.status == ProcessStatus::Cancelled && next && !local.approved(command, &*next),
         "Explicit revocation missed a retired running grant or its replacement");
}
void active_revocation(const fs::path& self, const Fixture& f)
{
    auto source = specification(self, f);
    source.process.arguments = {"--hold"};
    const auto proposal = propose_command(source);
    LocalCommandApprovals local;
    auto token = local.approve(proposal);
    bool observed = false;
    auto result =
        local.run(proposal, &token, {}, std::chrono::steady_clock::now() + 5s, [&](const ProcessOutput& output) {
            if (output.stream == ProcessStream::Stdout && !output.bytes.empty()) {
                observed = true;
                local.revoke(proposal);
            }
        });
    need(observed && result.status == ProcessStatus::Cancelled && !local.approved(proposal, &token),
         "Revocation did not cancel a running child");
}
} // namespace
#ifdef _WIN32
static int run_all_as_before(int argc, wchar_t** argv)
#else
static int run_all_as_before(int argc, char** argv)
#endif
{
    try {
        if (argc == 3 && fs::path(argv[1]) == "--marker") {
            std::ofstream marker(fs::path(argv[2]), std::ios::binary);
            marker << "approved-host-test";
            return marker ? 0 : 2;
        }
        if (argc == 2 && fs::path(argv[1]) == "--exit-2") return 2;
        if (argc == 2 && fs::path(argv[1]) == "--rewrite-self") {
            std::ofstream writer(fs::path(argv[0]), std::ios::binary | std::ios::app);
            return writer ? 0 : 7;
        }
        if (argc == 3 && fs::path(argv[1]) == "--await") {
            std::cout << "ready" << std::flush;
            for (unsigned i = 0; i < 500 && !fs::exists(fs::path(argv[2])); ++i)
                std::this_thread::sleep_for(10ms);
            return fs::exists(fs::path(argv[2])) ? 0 : 4;
        }
        if (argc == 2 && fs::path(argv[1]) == "--hold") {
            std::cout << "ready" << std::flush;
            std::this_thread::sleep_for(30s);
            return 0;
        }
        need(argc == 1, "Unexpected build-command test arguments");
        Fixture fixture;
        const auto self = fs::absolute(fs::path(argv[0]));
        snapshot_approval(self, fixture);
        admission(self, fixture);
        verbatim(self, fixture);
        verbatim_admission(self, fixture);
        replaced_program(self, fixture);
        missing_program(self, fixture);
        replaced_during_preparation(self, fixture);
        approvals(self, fixture);
        active_revocation(self, fixture);
        invalidation(self, fixture);
        retired_revocation(self, fixture, false);
        retired_revocation(self, fixture, true);
        approval_budget(self, fixture);
        std::cout << "build_command_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"verbatim_batch_refusal", [argv] { Fixture f; verbatim_batch_refusal(fs::absolute(argv[0]), f); }},
        {"verbatim_batch_runner_refusal", [argv] { Fixture f; verbatim_batch_refusal(fs::absolute(argv[0]), f, true); }},
        {"suspended_image_identity", [argv] { Fixture f; suspended_image_identity(fs::absolute(argv[0]), f); }},
        {"program_open_for_writing", [argv] { Fixture f; program_open_for_writing(fs::absolute(argv[0]), f); }},
        {"program_is_held_during_run", [argv] { Fixture f; program_is_held_during_run(fs::absolute(argv[0]), f); }},
        {"ordinary_failure_does_not_blame_program_hold", [argv] { Fixture f; ordinary_failure_does_not_blame_program_hold(fs::absolute(argv[0]), f); }},
        {"verbatim", [argv] { Fixture fixture; verbatim(fs::absolute(fs::path(argv[0])), fixture); }},
        {"simple_through_cmd", [argv] { Fixture fixture; simple_through_cmd(fs::absolute(fs::path(argv[0])), fixture); }},
        {"verbatim_admission", [argv] { Fixture fixture; verbatim_admission(fs::absolute(fs::path(argv[0])), fixture); }},
        {"replaced_program", [argv] { Fixture fixture; replaced_program(fs::absolute(fs::path(argv[0])), fixture); }},
        {"missing_program", [argv] { Fixture fixture; missing_program(fs::absolute(fs::path(argv[0])), fixture); }},
        {"replaced_during_preparation", [argv] { Fixture fixture; replaced_during_preparation(fs::absolute(fs::path(argv[0])), fixture); }},
        {"snapshot_approval", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; snapshot_approval(self, fixture); }},
        {"admission", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; admission(self, fixture); }},
        {"approvals", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; approvals(self, fixture); }},
        {"active_revocation", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; active_revocation(self, fixture); }},
        {"invalidation", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; invalidation(self, fixture); }},
        {"retired_revocation", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; retired_revocation(self, fixture, false); }},
        {"retired_revocation_2", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; retired_revocation(self, fixture, true); }},
        {"approval_budget", [argv] { const auto self = fs::absolute(fs::path(argv[0])); Fixture fixture; approval_budget(self, fixture); }},
    });
}

TEST_CASE(remote_drive_run_in_is_refused_before_path_resolution)
{
    unsigned checks = 0;
    const auto remote = [&](const fs::path &folder) {
        ++checks;
        need(folder == fs::path(L"Z:/work") || folder == fs::path(L"Z:/project"), "Wrong remote folder checked");
        return true;
    };
    for (const auto &folder : {fs::path(L"Z:/work"), fs::path(L"Z:/project")}) {
        bool refused = false;
        try { validate_simple_run_in(folder, remote); }
        catch (const std::invalid_argument &error) {
            refused = std::string(error.what()) == "Network folders are not supported for Run in.";
        }
        need(refused, "Mapped drive or project folder was not refused clearly");
    }
    need(checks == 2, "Remote-drive check was bypassed");
    checks = 0;
    refuses([&] { validate_simple_run_in(fs::path(L"//synthetic.invalid/share/work"), remote); });
    need(checks == 0, "UNC refusal reached the drive check");
}

TEST_CASE(simple_proposal_refuses_a_network_folder_before_probing)
{
#ifdef _WIN32
    path_probe_observer = +[](const fs::path &) { throw std::runtime_error("Run in was probed"); };
    struct Reset { ~Reset() { path_probe_observer = nullptr; } } reset;
    const auto expect = [](std::string_view run_in, const fs::path &root, std::string_view message) {
        try {
            simple_command_proposal("echo harmless", run_in, root);
        } catch (const std::invalid_argument &error) {
            need(error.what() == message, error.what());
            return;
        }
        need(false, "The network folder was accepted");
    };
    expect("//synthetic.invalid/share/work", fs::path(L"D:/synthetic"),
           "Network folders are not supported for Run in.");
    expect({}, fs::path(L"//synthetic.invalid/share/project"),
           "The project folder is on a network drive. Set Run in to a local folder.");
#endif
}
