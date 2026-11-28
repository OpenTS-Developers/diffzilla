#include "../src/process_environment.hpp"
#include "../src/type_compile_run.hpp"
#ifdef DIFFZILLA_TYPE_OUTPUT_FAILURE_TEST
#include "../tools/allocation_counter.hpp"
#endif
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <stdexcept>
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
    throw std::runtime_error("Expected private output-workspace refusal");
}
#ifdef _WIN32
void put(const fs::path& path, std::string_view bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    need(bool(out), "Cannot write output fixture");
}
std::string read(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    need(bool(in), "Cannot read output fixture");
    return {std::istreambuf_iterator<char>(in), {}};
}
struct Work {
    fs::path root =
        fs::temp_directory_path() /
        ("diffzilla-type-workspace-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Work() { need(fs::create_directory(root), "Cannot create workspace test directory"); }
    ~Work()
    {
        std::error_code error;
        fs::remove_all(root, error);
    }
};
bool delete_denied(const fs::path& path, bool directory)
{
    const auto handle = CreateFileW(
        path.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
    const auto error = GetLastError();
    if (handle != INVALID_HANDLE_VALUE)
        CloseHandle(handle);
    return handle == INVALID_HANDLE_VALUE && error == ERROR_SHARING_VIOLATION;
}
CommandProposal source(const fs::path& executable, const fs::path& root)
{
    CommandSpecification spec;
    spec.project_root = root;
    spec.process.executable = executable;
    spec.process.working_directory = root;
    spec.process.environment.inherit = false;
    spec.process.arguments = {"/nologo",     "/c",   "/O2",         "/Zi",         "/Zl",         "/Foreal.obj",
                              "/FRreal.sbr", "/FAs", "/Fareal.asm", "/Fdreal.pdb", "/Fpreal.pch", "unit.cpp"};
    return propose_command(spec);
}
void checks(const fs::path& executable)
{
    Work work;
    const auto& root = work.root;
    const auto private_root = root / "types";
    need(fs::create_directory(private_root), "Cannot create private parent");
    put(root / "unit.cpp", "int value;\n");
    put(root / "real.obj", "original object");
    const auto capture = capture_legacy_msvc_responses(source(executable, root), LegacyResponseProfile::Vc6);
    const auto plan = plan_legacy_type_compile(capture, private_root);
    std::size_t retained = 0;
    {
        auto workspace = create_type_output_workspace(plan);
        retained = workspace.retained_bytes();
        need(workspace.active() && workspace.files().size() == 3 &&
                 workspace.plan().fingerprint() == plan.fingerprint(),
             "Workspace lost its exact plan or output set");
        need(delete_denied(plan.directory(), true), "Created directory can be renamed");
        for (const auto& file : workspace.files()) {
            need(file.path.parent_path() == plan.directory() && !file.physical_identity.empty() &&
                     fs::file_size(file.path) == 0 && delete_denied(file.path, false),
                 "Output does not have fresh reserved backing");
            put(file.path, "compiler writes in place");
            need(read(file.path) == "compiler writes in place", "Read guard prevented compiler-compatible writes");
        }
        refuses([&] { create_type_output_workspace(plan); });
        auto moved = std::move(workspace);
        need(!workspace.active() && moved.active(), "Move did not transfer workspace leases");
        auto report = moved.cleanup();
        if (!report.complete() || report.files_marked_for_deletion != 3 || fs::exists(plan.directory()))
            std::cerr << "Cleanup: marked=" << report.files_marked_for_deletion << " retained=" << report.files_retained
                      << " directory=" << report.directory_marked_for_deletion << " error=" << report.first_system_error
                      << " exists=" << fs::exists(plan.directory()) << '\n';
        need(report.complete() && report.files_marked_for_deletion == 3 && !moved.active() &&
                 !fs::exists(plan.directory()) && moved.cleanup().complete(),
             "Explicit cleanup left private outputs");
    }
    need(read(root / "real.obj") == "original object", "Workspace modified real outputs");
    {
        const auto other_parent = root / "other-types";
        need(fs::create_directory(other_parent), "Cannot create move-assignment parent");
        const auto other_plan = plan_legacy_type_compile(capture, other_parent);
        auto first = create_type_output_workspace(plan);
        auto second = create_type_output_workspace(other_plan);
        first = std::move(second);
        need(!second.active() && first.active() && first.plan().fingerprint() == other_plan.fingerprint() &&
                 !fs::exists(plan.directory()),
             "Move assignment lost leases or retained the previous workspace");
        need(first.cleanup().complete() && !fs::exists(other_plan.directory()), "Moved lease did not clean up");
    }
    {
        auto workspace = create_type_output_workspace(plan);
        const auto reader = CreateFileW(workspace.files()[0].path.c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        need(reader != INVALID_HANDLE_VALUE, "Cannot open compatible-reader control");
        const auto deferred = workspace.cleanup();
        need(deferred.files_marked_for_deletion == 3 && !deferred.files_retained,
             "Compatible reader prevented deletion marks");
        CloseHandle(reader);
        need(workspace.cleanup().complete() && !fs::exists(plan.directory()),
             "Delayed physical deletion did not complete after reader release");
    }

    {
        auto exact = create_type_output_workspace(plan, {3, 4096, retained});
        need(exact.retained_bytes() == retained, "Exact budget changed output reservation");
    }
    refuses([&] { create_type_output_workspace(plan, {3, 4096, retained - 1}); });
    for (const auto limits : std::vector<TypeOutputWorkspaceLimits>{{0}, {3, 0}, {3, 4096, 0}, {4}, {3, 4097}}) {
        refuses([&] { create_type_output_workspace(plan, limits); });
        need(!fs::exists(plan.directory()), "Invalid budget created outputs");
    }
    need(fs::create_directory(plan.directory()), "Cannot create existing-directory control");
    refuses([&] { create_type_output_workspace(plan); });
    need(fs::is_empty(plan.directory()), "Existing empty directory was changed");
    put(plan.directory() / "foreign.txt", "keep");
    refuses([&] { create_type_output_workspace(plan); });
    need(read(plan.directory() / "foreign.txt") == "keep", "Existing nonempty directory was changed");
    fs::remove(plan.directory() / "foreign.txt");
    fs::remove(plan.directory());
    const auto missing = plan_legacy_type_compile(capture, root / "absent" / "nested");
    refuses([&] { create_type_output_workspace(missing); });
    need(!fs::exists(root / "absent"), "Workspace created unrequested missing parents");

    for (const auto phase : {"type-output-path", "type-output-directory", "type-output-file", "type-output-ready"}) {
        std::stop_source stop;
        NativeTaskControl control{stop.get_token()};
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == phase)
                stop.request_stop();
        };
        bool cancelled = false;
        try {
            create_type_output_workspace(plan, {}, &control);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        need(cancelled && !fs::exists(plan.directory()), "Cancellation left an owned output behind");
    }
    {
        NativeTaskControl control;
        control.progress = [](const NativeTaskProgress& p) {
            if (p.phase == "type-output-file")
                throw std::runtime_error("observer-break");
        };
        bool threw = false;
        try {
            create_type_output_workspace(plan, {}, &control);
        } catch (const std::runtime_error& e) {
            threw = std::string_view(e.what()) == "observer-break";
        }
        need(threw && !fs::exists(plan.directory()), "Observer failure swallowed or leaked outputs");
    }
    {
        auto changing = plan;
        bool changed = false;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress&) {
            if (!changed) {
                changed = true;
                changing = plan_legacy_type_compile(capture, root / "different");
            }
        };
        auto owned = create_type_output_workspace(changing, {}, &control);
        need(changed && owned.plan().fingerprint() == plan.fingerprint() &&
                 changing.fingerprint() != plan.fingerprint(),
             "Callback replaced the workspace plan");
    }
    // A foreign hardlink inserted before output creation must never be truncated
    // or treated as this workspace's own file during rollback.
    {
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "type-output-directory")
                need(CreateHardLinkW((plan.directory() / "types.obj").c_str(), (root / "real.obj").c_str(), nullptr),
                     "Cannot create hardlink refusal control");
        };
        refuses([&] { create_type_output_workspace(plan, {}, &control); });
        need(read(root / "real.obj") == "original object" && read(plan.directory() / "types.obj") == "original object",
             "Foreign hardlink was removed or overwritten");
        fs::remove(plan.directory() / "types.obj");
        fs::remove(plan.directory());
    }
    {
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "type-output-ready")
                put(plan.directory() / "foreign.txt", "preserve");
        };
        refuses([&] { create_type_output_workspace(plan, {}, &control); });
        need(read(plan.directory() / "foreign.txt") == "preserve" &&
                 std::distance(fs::directory_iterator(plan.directory()), fs::directory_iterator{}) == 1,
             "Rollback removed a foreign entry or left owned outputs");
        fs::remove(plan.directory() / "foreign.txt");
        fs::remove(plan.directory());
    }
    {
        auto workspace = create_type_output_workspace(plan);
        const auto file = workspace.files()[0].path;
        const auto writer =
            CreateFileW(file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        need(writer != INVALID_HANDLE_VALUE, "Cannot open competing-writer control");
        const auto failed = workspace.cleanup();
        need(!failed.complete() && failed.files_retained == 1 && !workspace.active(),
             "Cleanup deleted a live writer or claimed success");
        CloseHandle(writer);
        need(workspace.cleanup().complete() && !fs::exists(plan.directory()), "Cleanup retry lost original references");
    }
    {
        auto workspace = create_type_output_workspace(plan);
        const auto file = workspace.files()[0].path, moved = root / "moved-original.obj";
        put(file, "owned original");
        const auto writer =
            CreateFileW(file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        need(writer != INVALID_HANDLE_VALUE, "Cannot open rename control");
        need(workspace.cleanup().files_retained == 1, "Writer did not postpone file cleanup");
        need(MoveFileExW(file.c_str(), moved.c_str(), 0), "Cannot relocate original after admission ended");
        put(file, "foreign replacement");
        CloseHandle(writer);
        const auto refused = workspace.cleanup();
        need(!refused.complete() && refused.files_retained == 1 && read(file) == "foreign replacement" &&
                 read(moved) == "owned original",
             "Cleanup used a replaced pathname or deleted an out-of-scope original");
    }
    // Previous intentional refusal leaves foreign entries. They belong to this
    // test's own temporary tree and are removed here after all leases close.
    fs::remove(plan.directory() / "types.obj");
    fs::remove(plan.directory());
    {
        auto workspace = create_type_output_workspace(plan);
        put(plan.directory() / "foreign.txt", "foreign child");
        need(!workspace.cleanup().complete(), "Cleanup removed an unknown child");
        const auto moved = root / "moved-empty-directory";
        need(MoveFileExW(plan.directory().c_str(), moved.c_str(), 0), "Cannot relocate released directory control");
        need(fs::create_directory(plan.directory()), "Cannot create replacement directory");
        fs::remove(moved / "foreign.txt");
        need(!workspace.cleanup().complete() && fs::is_directory(plan.directory()) && fs::is_directory(moved),
             "Directory cleanup used a replaced pathname or out-of-scope reference");
    }
    fs::remove(plan.directory());
    unsigned reparses = 0;
    const auto linked_parent = root / "linked-parent";
    if (CreateSymbolicLinkW(linked_parent.c_str(), private_root.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        const auto linked = plan_legacy_type_compile(capture, linked_parent);
        refuses([&] { create_type_output_workspace(linked); });
        need(fs::is_empty(private_root), "Reparse-parent refusal wrote to its target");
        ++reparses;
    }
    const auto dangling = root / "never-created-target";
    if (CreateSymbolicLinkW(plan.directory().c_str(), dangling.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        refuses([&] { create_type_output_workspace(plan); });
        need(!fs::exists(dangling), "Dangling final reparse redirected creation outside the private directory");
        fs::remove(plan.directory());
        ++reparses;
    }
    const auto target = root / "existing-target";
    need(fs::create_directory(target), "Cannot create reparse final target");
    put(target / "foreign.txt", "untouched");
    if (CreateSymbolicLinkW(plan.directory().c_str(), target.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        refuses([&] { create_type_output_workspace(plan); });
        need(read(target / "foreign.txt") == "untouched", "Final reparse target changed");
        fs::remove(plan.directory());
        ++reparses;
    }
    std::cout << "Workspace reparse refusal controls exercised: " << reparses << "/3\n";
#ifdef DIFFZILLA_TYPE_OUTPUT_FAILURE_TEST
    std::uint64_t count = 0;
    {
        benchmark::begin_allocations();
        auto measured = create_type_output_workspace(plan);
        count = benchmark::end_allocations().calls;
    }
    need(count && count < 10000, "Invalid output allocation baseline");
    const auto renamed = root / "types-renamed";
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<TypeOutputWorkspace> candidate;
        benchmark::fail_allocation_after(i);
        try {
            candidate.emplace(create_type_output_workspace(plan));
        } catch (const std::bad_alloc&) {
        }
        const auto failed = benchmark::end_allocation_failure();
        need(!failed || !candidate, "Allocation failure published an incomplete workspace");
        candidate.reset();
        need(!fs::exists(plan.directory()) && fs::is_empty(private_root), "Allocation failure leaked private outputs");
        need(MoveFileExW(private_root.c_str(), renamed.c_str(), 0) &&
                 MoveFileExW(renamed.c_str(), private_root.c_str(), 0),
             "Allocation failure leaked directory guards");
        auto retry = create_type_output_workspace(plan);
        need(retry.active() && retry.files().size() == 3, "Output reservation retry failed");
    }
    std::cout << "Workspace allocation positions checked: " << count << '\n';
#endif
}
void compiler_case(const fs::path& compiler, const fs::path& support, const fs::path& profile, const fs::path& root)
{
    need(compiler.is_absolute() && support.is_absolute() && root.is_absolute() && !fs::exists(root),
         "Compiler case needs explicit tools and a new absolute output directory");
    need(profile == "msvc5" || profile == "msvc6", "Unsupported compiler-case profile");
    need(fs::create_directory(root), "Cannot create compiler-case root");
    put(root / "unit.cpp",
        "struct Record { char tag; int value; }; Record data;\nint function(int v) { return data.value + v; }\n");
    need(fs::create_directory(root / "real-temp") && fs::create_directory(root / "types"),
         "Cannot create compiler-case parents");
    auto spec = source(compiler, root).specification();
    std::wstring windows(32768, L'\0');
    const auto n = GetWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    need(n && n < windows.size(), "Cannot choose system directory");
    windows.resize(n);
    spec.process.environment.variables = {{L"PATH", compiler.parent_path().native() + L";" + support.native() + L";" +
                                                        (fs::path(windows) / "System32").native() + L";" + windows},
                                          {L"SystemRoot", windows},
                                          {L"WINDIR", windows},
                                          {L"TEMP", (root / "real-temp").native()},
                                          {L"TMP", (root / "real-temp").native()}};
    const auto original = propose_command(std::move(spec));
    const auto capture = capture_legacy_msvc_responses(original, profile == "msvc5" ? LegacyResponseProfile::Vc5
                                                                                    : LegacyResponseProfile::Vc6);
    const auto plan = plan_legacy_type_compile(capture, root / "types");
    LocalCommandApprovals approvals;
    const auto real_approval = approvals.approve(original);
    const auto deadline = [] { return std::chrono::steady_clock::now() + std::chrono::seconds(60); };
    const auto built = approvals.run(original, &real_approval, {}, deadline());
    put(root / "original-compile.log", built.stdout_text + built.stderr_text);
    need(built.status == detail::ProcessStatus::Completed && built.exit_code == 0, "Real synthetic compile failed");
    std::map<fs::path, std::string> real_bytes;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (entry.is_regular_file())
            real_bytes.emplace(entry.path(), read(entry.path()));
    }
    need(!approvals.approved(plan.command(), &real_approval), "Real approval authorized the type compile");
    const auto approved = approvals.approve(plan.command());
    need(fs::create_directory(root / "coordination"), "Cannot create compiler coordination root");
    const auto typed = run_listed_type_compile(plan, approvals, &approved, root / "coordination", {}, {}, deadline());
    put(root / "type-compile.log", typed.process.stdout_text + typed.process.stderr_text);
    need(typed.process.status == detail::ProcessStatus::Completed && typed.process.exit_code == 0 && typed.outputs &&
             typed.cleanup && typed.cleanup->complete(),
         "Coordinated private type compile failed");
    for (const auto& [file, bytes] : real_bytes)
        need(read(file) == bytes, "Type compile modified real outputs or source");
    const auto& frozen = *typed.outputs;
    need(!frozen.freshness_checked() && !frozen.listed_inputs().dependency_coverage_checked(),
         "Listed observations claimed current build provenance");
    const auto object =
        std::ranges::find_if(frozen.files(), [](const auto& f) { return f.kind == CompileResourceKind::Object; });
    need(object != frozen.files().end(), "Type compile lost frozen object");
    const auto& bytes = object->bytes;
    need(bytes.size() >= 20 && bytes[0] == std::byte{0x4c} && bytes[1] == std::byte{1}, "No private i386 COFF output");
    put(root / "inspection-only-types.obj",
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    need(frozen.cleanup().complete() && !fs::exists(plan.directory()), "Frozen compiler outputs did not clean up");
    put(root / "capture-fingerprint.txt", frozen.fingerprint() + "\n");
    put(root / "proof.txt", "real_outputs_unchanged=true\nprivate_outputs_cleaned=true\n");
    std::cout << "Native private compiler workspace: passed\n";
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
#if defined(DIFFZILLA_TYPE_OUTPUT_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
        std::cout << "MSVC checked-iterator allocation injection is unsupported; use Release\n";
        return 77;
#endif
#ifdef _WIN32
        if (GetACP() != 1251) {
            std::cout << "Windows ACP1251 workspace adapter unavailable\n";
            return 77;
        }
        if (argc == 6 && fs::path(argv[1]) == "--compiler-case") {
            compiler_case(fs::path(argv[2]), fs::path(argv[3]), fs::path(argv[4]), fs::path(argv[5]));
            return 0;
        }
        need(argc == 1, "Unexpected workspace test arguments");
        checks(fs::absolute(fs::path(argv[0])));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows private type workspace unavailable\n";
        return 77;
#endif
        std::cout << "Private type workspace: reservations, compiler-compatible writes, rollback and cleanup checked\n";
        return 0;
    } catch (const std::exception& e) {
#ifdef DIFFZILLA_TYPE_OUTPUT_FAILURE_TEST
        benchmark::end_allocation_failure();
        benchmark::end_allocations();
#endif
        std::cerr << e.what() << '\n';
        return 1;
    }
}
