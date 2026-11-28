#include "../src/compile_records.hpp"
#include "../src/compile_response_capture.hpp"
#include "../src/compile_responses.hpp"
#include "../src/process_environment.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#include <optional>
#include <stdexcept>
#ifdef _DEBUG
#error Run build-command allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla::build;
using namespace diffzilla::benchmark;
namespace fs = std::filesystem;
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
// Execution is pre-cancelled or stopped during preparation; no fault replay may launch a child.
std::size_t import_failures()
{
    const std::string raw =
        R"([{"directory":"/synthetic/build","file":"unit.cc","output":"unit.obj","arguments":["cl.exe","/c","/O2","/Fpunit.pch","/Fdunit.pdb","","unit.cc"]}])";
    const auto baseline = parse_compile_database(raw);
    begin_allocations();
    auto measured = parse_compile_database(raw);
    const auto count = end_allocations().calls;
    need(measured.sha256() == baseline.sha256() && count, "Import allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<CompileDatabase> result;
        fail_allocation_after(i);
        try {
            result = parse_compile_database(raw);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Import allocation position did not run");
        if (result)
            need(result->sha256() == baseline.sha256() && result->records().size() == 1 &&
                     result->records()[0].arguments[5].empty(),
                 "Allocation recovery published a partial compile record");
        need(parse_compile_database(raw).sha256() == baseline.sha256(), "Import refusal broke retry");
    }
    return static_cast<std::size_t>(count);
}
std::size_t response_failures()
{
    const std::string source = "/DVALUE=11 \"/DTEXT=\\\"two words\\\"\"\r\n@child.rsp \"\"";
    const auto original = lex_legacy_msvc_options(source, LegacyOptionSource::ResponseFile);
    begin_allocations();
    const auto measured = lex_legacy_msvc_options(source, LegacyOptionSource::ResponseFile);
    const auto count = end_allocations().calls;
    need(count && measured == original, "Response lexer allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<std::vector<LegacyOptionWord>> result;
        fail_allocation_after(i);
        try {
            result = lex_legacy_msvc_options(source, LegacyOptionSource::ResponseFile);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Response lexer allocation position did not run");
        need(!result || *result == original, "Response lexer published partial words");
        need(lex_legacy_msvc_options(source, LegacyOptionSource::ResponseFile) == original,
             "Response lexer refusal changed input or broke retry");
    }
    return static_cast<std::size_t>(count);
}
std::size_t capture_failures(const fs::path& self)
{
#ifdef _WIN32
    if (GetACP() != 1251)
        return 0;
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-response-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directory(root);
    struct Cleanup {
        fs::path root;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } cleanup{root};
    const auto write = [&](std::string_view text) {
        std::ofstream out(root / "input.rsp", std::ios::binary | std::ios::trunc);
        out << text;
        need(bool(out), "Response capture leaked a read lease");
    };
    write("/DVALUE=11 \"\"");
    CommandSpecification spec;
    spec.project_root = root;
    spec.process.executable = self;
    spec.process.working_directory = root;
    spec.process.environment.inherit = false;
    spec.process.arguments = {"@input.rsp", "@input.rsp"};
    const auto source = propose_command(spec);
    const auto baseline = capture_legacy_msvc_responses(source, LegacyResponseProfile::Vc6);
    begin_allocations();
    const auto measured = capture_legacy_msvc_responses(source, LegacyResponseProfile::Vc6);
    const auto count = end_allocations().calls;
    need(count && measured.fingerprint() == baseline.fingerprint(), "Response capture allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<ResponseCapture> result;
        fail_allocation_after(i);
        try {
            result = capture_legacy_msvc_responses(source, LegacyResponseProfile::Vc6);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Response capture allocation position did not run");
        need(!result || (result->fingerprint() == baseline.fingerprint() && result->options().size() == 4 &&
                         result->occurrences().size() == 2),
             "Response capture published a partial graph");
        write("/DVALUE=11 \"\"");
        need(capture_legacy_msvc_responses(source, LegacyResponseProfile::Vc6).fingerprint() == baseline.fingerprint(),
             "Response capture refusal broke retry");
    }
    fs::remove(root / "input.rsp");
    return static_cast<std::size_t>(count);
#else
    (void)self;
    return 0;
#endif
}
std::size_t proposal_failures(const fs::path& self, bool captured = false, bool verbatim = false)
{
    CommandSpecification source;
    source.project_root = fs::temp_directory_path();
    source.process.executable = self;
    source.process.working_directory = source.project_root;
    source.process.arguments = {"--never-executed", "", "/Foexact.obj"};
    if (verbatim) {
        source.process.arguments.clear();
        source.process.command_line = fs::path("raw command with quotes \" % ^ & trailing\\").native();
    }
    source.process.environment.inherit = false;
    source.process.environment.variables = {
        {fs::path("DIFFZILLA_LOCAL_BUILD_TEST").native(), fs::path("literal value").native()}};
    if (captured) {
        diffzilla::detail::ProcessEnvironment frozen;
        need(!diffzilla::detail::freeze_process_environment(source.process.environment, frozen),
             "Missing snapshot proposal fault fixture");
        source.process.environment = std::move(frozen);
    }
    const auto original = propose_command(source);
    begin_allocations();
    auto measured = propose_command(source);
    const auto count = end_allocations().calls;
    need(measured.fingerprint() == original.fingerprint() && count, "Proposal allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<CommandProposal> result;
        fail_allocation_after(i);
        try {
            result = propose_command(source);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Proposal allocation position did not run");
        if (result)
            need(result->fingerprint() == original.fingerprint() &&
                     result->specification().process.arguments == source.process.arguments &&
                     result->specification().process.command_line == source.process.command_line,
                 "Allocation recovery changed the approved configuration");
        need(propose_command(source).fingerprint() == original.fingerprint(),
             "Proposal refusal changed caller inputs or broke retry");
    }
    return static_cast<std::size_t>(count);
}
void cleanup_without_allocations(const CommandProposal& proposal)
{
    auto local = std::make_unique<LocalCommandApprovals>();
    auto grant = local->approve(proposal);
    fail_allocation_after(0);
    local->invalidate_all();
    const auto invalidated = end_allocation_failure();
    need(!invalidated && !local->approved(proposal, &grant), "Approval invalidation attempted an allocation");
    grant = local->approve(proposal);
    fail_allocation_after(0);
    local->revoke(proposal);
    const auto single = end_allocation_failure();
    need(!single && !local->approved(proposal, &grant), "Single-command revocation attempted an allocation");
    grant = local->approve(proposal);
    fail_allocation_after(0);
    local->revoke_all();
    const auto revoked = end_allocation_failure();
    need(!revoked && !local->approved(proposal, &grant), "Revocation cleanup attempted an allocation");
    grant = local->approve(proposal);
    auto scoped = local->approve(proposal, "unit-context");
    fail_allocation_after(0);
    local->invalidate(proposal, "unit-context");
    const auto retired = end_allocation_failure();
    need(!retired && !local->approved(proposal, &scoped), "Scoped approval retirement attempted an allocation");
    fail_allocation_after(0);
    local.reset();
    const auto destroyed = end_allocation_failure();
    need(!destroyed, "Approval destruction attempted an allocation");
}
std::size_t approval_failures(const fs::path& self, std::string_view context = {})
{
    CommandSpecification source;
    source.project_root = fs::temp_directory_path();
    source.process.executable = self;
    source.process.working_directory = source.project_root;
    source.process.environment.inherit = false;
    const auto proposal = propose_command(source);
    cleanup_without_allocations(proposal);
    LocalCommandApprovals baseline;
    begin_allocations();
    auto token = baseline.approve(proposal, context);
    const auto count = end_allocations().calls;
    need(count && baseline.approved(proposal, &token), "Approval allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        LocalCommandApprovals local;
        std::optional<CommandApproval> grant;
        fail_allocation_after(i);
        try {
            grant = local.approve(proposal, context);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Approval allocation position did not run");
        need(!local.approved(proposal, nullptr), "Failed approval produced an ambient execution grant");
        if (grant)
            need(local.approved(proposal, &*grant), "Returned approval is incomplete");
        auto retry = local.approve(proposal, context);
        need(local.approved(proposal, &retry), "Approval refusal broke retry");
        local.revoke_all();
        need(!local.approved(proposal, &retry), "Allocation replay broke revocation");
    }
    return static_cast<std::size_t>(count);
}
std::size_t run_registration_failures(const fs::path& self)
{
    CommandSpecification source;
    source.project_root = fs::temp_directory_path();
    source.process.executable = self;
    source.process.working_directory = source.project_root;
    source.process.arguments = {"--never-executed"};
    const auto proposal = propose_command(source);
    LocalCommandApprovals local;
    auto approval = local.approve(proposal);
    std::stop_source cancelled;
    cancelled.request_stop();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    begin_allocations();
    const auto baseline = local.run(proposal, &approval, cancelled.get_token(), deadline);
    const auto count = end_allocations().calls;
    need(count && baseline.status == diffzilla::detail::ProcessStatus::Cancelled && !local.has_active_runs(),
         "Cancelled registration allocation baseline failed");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<diffzilla::detail::ProcessResult> result;
        fail_allocation_after(i);
        try {
            result = local.run(proposal, &approval, cancelled.get_token(), deadline);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Run registration allocation position did not execute");
        if (result)
            need(result->status == diffzilla::detail::ProcessStatus::Cancelled,
                 "Pre-cancelled command did not remain cancelled");
        need(!local.has_active_runs() && local.approved(proposal, &approval),
             "Run registration failure leaked activity or lost unchanged approval");
    }
    local.invalidate_all();
    need(!local.approved(proposal, &approval), "Run failure prevented grant retirement");
    auto retry = local.approve(proposal);
    need(local.approved(proposal, &retry), "Run failure prevented reapproval");
    return static_cast<std::size_t>(count);
}
#ifdef _WIN32
std::size_t verbatim_run_failures(const fs::path& self)
{
    const auto root = fs::temp_directory_path() /
                      ("diffzilla-verbatim-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directory(root);
    struct Cleanup {
        fs::path root;
        ~Cleanup() { std::error_code error; fs::remove_all(root, error); }
    } cleanup{root};
    const auto printer = root / "printer.exe";
    fs::copy_file(self.parent_path() / "diffzilla_command_line_printer.exe", printer);
    CommandSpecification source;
    source.project_root = root;
    source.process.executable = printer;
    source.process.working_directory = root;
    source.process.environment.inherit = false;
    const std::wstring line = L"different argv0 \"quoted\" %percent% ^caret &amp trailing\\";
    source.process.command_line = line;
    const auto proposal = propose_command(source);
    LocalCommandApprovals local;
    const auto token = local.approve(proposal);
    const auto operation = [&] {
        return local.run(proposal, &token, {}, std::chrono::steady_clock::now() + std::chrono::seconds(15));
    };
    const auto validate = [&](const diffzilla::detail::ProcessResult& result) {
        need(result.status == diffzilla::detail::ProcessStatus::Completed && result.exit_code == 0 &&
                 result.stdout_text == std::string(reinterpret_cast<const char*>(line.data()), line.size() * sizeof(wchar_t)),
             "Verbatim allocation recovery changed raw command bytes");
    };
    validate(operation());
    DWORD handles = 0;
    need(GetProcessHandleCount(GetCurrentProcess(), &handles), "Cannot count command handles");
    begin_allocations();
    const auto baseline = operation();
    const auto count = end_allocations().calls;
    validate(baseline);
    need(count != 0, "No verbatim launch allocation positions");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<diffzilla::detail::ProcessResult> result;
        fail_allocation_after(i);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Verbatim launch allocation position did not run");
        if (result && result->status == diffzilla::detail::ProcessStatus::Completed)
            validate(*result);
        DWORD after = 0;
        need(GetProcessHandleCount(GetCurrentProcess(), &after) && after == handles,
             "Verbatim launch refusal leaked process or program-check handles");
        need(!local.has_active_runs() && local.approved(proposal, &token) &&
                 proposal.specification().process.command_line == source.process.command_line,
             "Verbatim launch failure changed approval, command bytes or registration");
    }
    validate(operation());
    return static_cast<std::size_t>(count);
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
        need(argc == 1, "Unexpected build-command failure-test argument");
        const auto self = fs::absolute(fs::path(argv[0]));
        const auto captures = capture_failures(self);
        std::cout << "response capture positions: " << captures << '\n';
        const auto responses = response_failures();
        std::cout << "response lexer positions: " << responses << '\n';
        const auto imports = import_failures(), proposals = proposal_failures(self),
                   approvals = approval_failures(self), registrations = run_registration_failures(self);
        const auto captured_proposals = proposal_failures(self, true);
#ifdef _WIN32
        const auto verbatim_proposals = proposal_failures(self, false, true);
        const auto captured_verbatim_proposals = proposal_failures(self, true, true);
        const auto verbatim_runs = verbatim_run_failures(self);
        std::cout << "verbatim proposal positions: " << verbatim_proposals
                  << "; captured verbatim positions: " << captured_verbatim_proposals
                  << "; verbatim launch positions: " << verbatim_runs << '\n';
#endif
        const auto scoped_approvals = approval_failures(self, std::string(64, 'u'));
        std::cout << "scoped approval positions: " << scoped_approvals << '\n';
        std::cout << "captured proposal positions: " << captured_proposals << '\n';
        std::cout << "import positions: " << imports << "; proposal positions: " << proposals
                  << "; approval positions: " << approvals << "; run registration positions: " << registrations << '\n';
        std::cout << "build_command_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
