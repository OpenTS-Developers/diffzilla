#include "../src/type_input_capture.hpp"
#ifdef DIFFZILLA_TYPE_INPUT_FAILURE_TEST
#include "../tools/allocation_counter.hpp"
#endif
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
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
    throw std::runtime_error("Expected invalid type-input refusal");
}
#ifdef _WIN32
void put(const fs::path& path, std::string_view text)
{
    std::ofstream out(path, std::ios::binary);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.flush();
    need(bool(out), "Cannot write type-input fixture");
}
bool writable(const fs::path& path)
{
    const auto h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    CloseHandle(h);
    return true;
}
void checks(const fs::path& executable)
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-type-inputs-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    need(root.is_absolute() && fs::create_directory(root), "Cannot create type-input test root");
    struct Cleanup {
        fs::path root;
        ~Cleanup()
        {
            std::error_code e;
            fs::remove_all(root, e);
        }
    } cleanup{root};
    const auto source = root / "unit.cpp", forced = root / "forced.h", header = root / "header.h",
               support = root / "support.dll";
    put(source, "#include \"header.h\"\nint value;\n");
    put(forced, "// forced\n");
    put(header, "typedef int Item;\n");
    put(support, "synthetic support bytes");
    CommandSpecification spec;
    spec.project_root = root;
    spec.process.executable = executable;
    spec.process.working_directory = root;
    spec.process.environment.inherit = false;
    spec.process.arguments = {"/c", "/Zi", "/FIforced.h", "unit.cpp"};
    const auto capture = capture_legacy_msvc_responses(propose_command(spec), LegacyResponseProfile::Vc6);
    const auto plan = plan_legacy_type_compile(capture, root / "types");
    std::vector<TypeDependencyFile> extra = {{TypeInputRole::Header, header},
                                             {TypeInputRole::CompilerSupport, support}};
    // Check the directory before its compiler file has been opened. A file
    // descendant's read lease must not conceal a metadata-only directory pin.
    bool directory_checked = false;
    NativeTaskControl directory_control;
    const auto relative_parent = executable.parent_path().relative_path();
    const auto compiler_depth =
        1 + static_cast<std::size_t>(std::distance(relative_parent.begin(), relative_parent.end()));
    directory_control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "type-input-path" && p.completed == compiler_depth) {
            const auto h = CreateFileW(executable.parent_path().c_str(), DELETE,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            const auto error = GetLastError();
            if (h != INVALID_HANDLE_VALUE)
                CloseHandle(h);
            need(h == INVALID_HANDLE_VALUE && error == ERROR_SHARING_VIOLATION,
                 "Directory pin allowed delete access before any descendant file lease");
            directory_checked = true;
        }
    };
    {
        auto lease = capture_listed_type_inputs(plan, extra, {}, &directory_control);
        need(directory_checked, "Directory reservation control did not run");
    }
    std::optional<TypeInputSnapshot> original;
    {
        auto lease = capture_listed_type_inputs(plan, extra);
        original = lease.snapshot();
        need(original->files().size() == 5 && original->plan_fingerprint() == plan.fingerprint(),
             "Required source/compiler roles missing");
        need(!original->dependency_coverage_checked() && !original->compiler_support_coverage_checked(),
             "Listed hashes claimed dependency closure");
        need(!writable(source) && !writable(forced) && !writable(header) && !writable(support),
             "Read leases allowed competing writes");
        auto shared = capture_listed_type_inputs(plan, extra);
        need(same_listed_type_inputs(*original, shared.snapshot()), "Compatible readers observed different inputs");
        auto moved = std::move(shared);
        need(same_listed_type_inputs(*original, moved.snapshot()), "Lease move lost snapshot");
        need(!MoveFileExW(header.c_str(), (root / "renamed.h").c_str(), 0), "Leased input name was replaced");
    }
    need(writable(source) && writable(forced) && writable(header), "Read leases survived scope exit");
    {
        auto same = capture_listed_type_inputs(plan, extra);
        need(same_listed_type_inputs(*original, same.snapshot()), "Unchanged inputs failed reobservation");
    }
    put(header, "typedef long long Item;\n");
    {
        auto changed = capture_listed_type_inputs(plan, extra);
        need(!same_listed_type_inputs(*original, changed.snapshot()), "Changed header retained input fingerprint");
        const auto at =
            std::ranges::find_if(changed.snapshot().files(), [&](const auto& f) { return f.path == header; });
        const auto before = std::ranges::find_if(original->files(), [&](const auto& f) { return f.path == header; });
        need(at != changed.snapshot().files().end() && before != original->files().end() &&
                 at->sha256 != before->sha256,
             "Content change was only a metadata observation");
    }
    {
        auto reordered = extra;
        std::ranges::reverse(reordered);
        auto a = capture_listed_type_inputs(plan, extra);
        auto b = capture_listed_type_inputs(plan, reordered);
        need(same_listed_type_inputs(a.snapshot(), b.snapshot()), "Declaration order changed identity");
        const auto exact = capture_listed_type_inputs(plan, extra, {8192, 32768, a.snapshot().retained_bytes()});
        need(same_listed_type_inputs(a.snapshot(), exact.snapshot()), "Exact budget changed capture");
    }
    std::size_t used = 0;
    {
        auto lease = capture_listed_type_inputs(plan, extra);
        used = lease.snapshot().retained_bytes();
    }
    refuses([&] { capture_listed_type_inputs(plan, extra, {8192, 32768, used - 1}); });
    for (auto limits : std::vector<TypeInputCaptureLimits>{{0},
                                                           {8192, 0},
                                                           {8192, 32768, 0},
                                                           {8192, 32768, 64 * 1024 * 1024, 0},
                                                           {8192, 32768, 64 * 1024 * 1024, 128 * 1024 * 1024, 0},
                                                           {8193}}) {
        refuses([&] { capture_listed_type_inputs(plan, extra, limits); });
        need(writable(source) && writable(header), "Budget failure retained leases");
    }
    auto duplicate = extra;
    duplicate.push_back(duplicate.front());
    refuses([&] { capture_listed_type_inputs(plan, duplicate); });
    for (auto request :
         std::vector<TypeDependencyFile>{{TypeInputRole::Compiler, header},
                                         {TypeInputRole::Header, root / "missing.h"},
                                         {TypeInputRole::Header, root},
                                         {TypeInputRole::Header, root / ".." / "header.h"},
                                         {TypeInputRole::Header, plan.directory() / "types.obj"},
                                         {TypeInputRole::Header, fs::path(L"\\\\server\\share\\header.h")},
                                         {TypeInputRole::Header, root / "header.h:stream"}}) {
        refuses([&] { capture_listed_type_inputs(plan, std::span(&request, 1)); });
        need(writable(source) && writable(header), "Invalid input retained leases");
    }
    auto changing = extra;
    auto current_plan = plan;
    bool swapped = false;
    NativeTaskControl callback;
    callback.progress = [&](const NativeTaskProgress&) {
        if (!swapped) {
            swapped = true;
            changing[0].path = root / "missing.h";
            current_plan = plan_legacy_type_compile(capture, root / "different-types");
        }
    };
    {
        auto owned = capture_listed_type_inputs(current_plan, changing, {}, &callback);
        need(swapped && owned.snapshot().plan_fingerprint() == plan.fingerprint() &&
                 std::ranges::any_of(owned.snapshot().files(), [&](const auto& f) { return f.path == header; }),
             "Progress callback replaced owned capture requests");
    }
    std::stop_source stop;
    NativeTaskControl cancelled{stop.get_token()};
    cancelled.progress = [&](const NativeTaskProgress& p) {
        if (p.completed >= 2)
            stop.request_stop();
    };
    bool stopped = false;
    try {
        capture_listed_type_inputs(plan, extra, {}, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && writable(source), "Cancellation retained source leases");
    NativeTaskControl throwing;
    throwing.progress = [](const NativeTaskProgress& p) {
        if (p.completed >= 2)
            throw std::runtime_error("observer exception");
    };
    bool propagated = false;
    try {
        capture_listed_type_inputs(plan, extra, {}, &throwing);
    } catch (const std::runtime_error& e) {
        propagated = std::string_view(e.what()) == "observer exception";
    }
    need(propagated && writable(source), "Observer failure was swallowed or retained leases");
    const auto alias = root / "alias.h";
    if (CreateHardLinkW(alias.c_str(), header.c_str(), nullptr)) {
        auto aliases = extra;
        aliases.push_back({TypeInputRole::Header, alias});
        auto lease = capture_listed_type_inputs(plan, aliases);
        const auto rows = lease.snapshot().files();
        const auto a = std::ranges::find_if(rows, [&](const auto& f) { return f.path == header; });
        const auto b = std::ranges::find_if(rows, [&](const auto& f) { return f.path == alias; });
        need(a != rows.end() && b != rows.end() && a->physical_identity == b->physical_identity &&
                 a->sha256 == b->sha256,
             "Hardlink aliases did not share content identity");
    }
    unsigned reparses = 0;
    const auto file_link = root / "linked-header.h";
    if (CreateSymbolicLinkW(file_link.c_str(), header.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        TypeDependencyFile request{TypeInputRole::Header, file_link};
        refuses([&] { capture_listed_type_inputs(plan, std::span(&request, 1)); });
        ++reparses;
    }
    const auto directory_link = root / "linked-dir", actual = root / "actual-headers";
    need(fs::create_directory(actual), "Cannot create reparse target");
    put(actual / "real.h", "// header");
    if (CreateSymbolicLinkW(directory_link.c_str(), actual.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        TypeDependencyFile request{TypeInputRole::Header, directory_link / "real.h"};
        refuses([&] { capture_listed_type_inputs(plan, std::span(&request, 1)); });
        ++reparses;
    }
    std::cout << "Reparse refusal fixtures exercised: " << reparses << "/2\n";
    if (reparses != 2)
        std::cout << "Remaining reparse fixture requires host symlink capability\n";
    TypeDependencyFile oversized{TypeInputRole::Header, root / std::wstring(40000, L'x')};
    refuses([&] { capture_listed_type_inputs(plan, std::span(&oversized, 1)); });
#ifdef DIFFZILLA_TYPE_INPUT_FAILURE_TEST
    std::optional<TypeInputSnapshot> expected;
    std::uint64_t count = 0;
    {
        benchmark::begin_allocations();
        auto measured = capture_listed_type_inputs(plan, extra);
        count = benchmark::end_allocations().calls;
        expected = measured.snapshot();
    }
    need(count && count < 10000, "Invalid input-capture allocation baseline");
    const auto moved_root = root.parent_path() / (root.filename().native() + L"-retry");
    need(moved_root.parent_path() == root.parent_path() && !fs::exists(moved_root),
         "Unsafe failure-test rename target");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<TypeInputLease> candidate;
        benchmark::fail_allocation_after(i);
        try {
            candidate.emplace(capture_listed_type_inputs(plan, extra));
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = benchmark::end_allocation_failure();
        need(!triggered || !candidate, "Allocation failure published a partial input lease");
        candidate.reset();
        need(writable(source) && writable(forced) && writable(header) && writable(support),
             "Allocation failure leaked input handles");
        need(MoveFileExW(root.c_str(), moved_root.c_str(), 0) && MoveFileExW(moved_root.c_str(), root.c_str(), 0),
             "Allocation failure leaked directory pins");
        auto retry = capture_listed_type_inputs(plan, extra);
        need(same_listed_type_inputs(*expected, retry.snapshot()), "Allocation refusal corrupted retry");
    }
    std::cout << "Type-input allocation positions checked: " << count << "\n";
#endif
    need(!fs::exists(plan.directory()), "Input capture created type outputs");
}
#endif
} // namespace
int main(int argc, char** argv)
{
    try {
#if defined(DIFFZILLA_TYPE_INPUT_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
        std::cout << "MSVC checked-iterator global allocation injection is unsupported; use Release\n";
        return 77;
#endif
#ifdef _WIN32
        if (GetACP() != 1251) {
            std::cout << "Windows ACP1251 capture adapter unavailable\n";
            return 77;
        }
        need(argc > 0, "Missing test executable");
        checks(fs::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows type-input leases unavailable\n";
        return 77;
#endif
        std::cout
            << "Listed type inputs: content identities, read leases, cancellation, ownership and budgets passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
