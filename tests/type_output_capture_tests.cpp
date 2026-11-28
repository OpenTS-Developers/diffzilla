#include "../src/output_reads.hpp"
#include "../src/sha256.hpp"
#include "../src/type_output_capture.hpp"
#ifdef DIFFZILLA_TYPE_CAPTURE_FAILURE_TEST
#include "../tools/allocation_counter.hpp"
#endif
#include <chrono>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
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
template <class F> void refuses(F f)
{
    try {
        f();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Expected output capture refusal");
}
#ifdef _WIN32
// One thread captures here, so the counter needs no lock.
std::vector<std::string> captured_reads;
void observe_read(diffzilla::detail::OutputRead kind, const fs::path& path)
{
    captured_reads.push_back((kind == diffzilla::detail::OutputRead::Object ? "object " : "other ") + path.filename().string());
}
void put(const fs::path& p, std::string_view text)
{
    std::ofstream out(p, std::ios::binary);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.flush();
    need(bool(out), "Cannot write capture fixture");
}
struct Work {
    fs::path root =
        fs::temp_directory_path() /
        ("diffzilla-type-capture-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Work() { need(root.is_absolute() && fs::create_directory(root), "Cannot create capture fixture"); }
    ~Work()
    {
        std::error_code e;
        fs::remove_all(root, e);
    }
};
void checks(const fs::path& self)
{
    Work work;
    const auto root = work.root;
    need(fs::create_directory(root / "types"), "Cannot create private capture parent");
    put(root / "unit.cpp", "int data;\n");
    CommandSpecification spec;
    spec.project_root = root;
    spec.process.executable = self;
    spec.process.working_directory = root;
    spec.process.environment.inherit = false;
    spec.process.arguments = {"/c", "/Zi", "unit.cpp"};
    const auto original = capture_legacy_msvc_responses(propose_command(spec), LegacyResponseProfile::Vc6);
    const auto plan = plan_legacy_type_compile(original, root / "types");
    const auto other = plan_legacy_type_compile(original, root / "other");
    auto leased = capture_listed_type_inputs(plan);
    const auto snapshot = leased.snapshot();
    const auto ready = [&] {
        auto w = create_type_output_workspace(plan);
        need(w.files().size() == 1, "Unexpected fixture output set");
        put(w.files()[0].path, "abc");
        return w;
    };
    std::size_t retained = 0;
    std::optional<FrozenTypeOutputs> saved;
    {
        auto workspace = ready();
        const auto path = workspace.files()[0].path;
        auto mutable_inputs = snapshot;
        auto other_inputs = capture_listed_type_inputs(other);
        bool checked = false;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "type-output-sealed") {
                const auto writer =
                    CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                const auto error = GetLastError();
                if (writer != INVALID_HANDLE_VALUE)
                    CloseHandle(writer);
                need(writer == INVALID_HANDLE_VALUE && error == ERROR_SHARING_VIOLATION,
                     "Capture allowed an ordinary writer");
                mutable_inputs = other_inputs.snapshot();
                checked = true;
            }
        };
        saved.emplace(freeze_type_outputs(std::move(workspace), mutable_inputs, {}, &control));
        retained = saved->retained_bytes();
        need(checked && !workspace.active() && saved->cleanup().complete() && !fs::exists(plan.directory()),
             "Capture lost ownership or cleanup");
        need(saved->plan_fingerprint() == plan.fingerprint() &&
                 saved->command_fingerprint() == plan.command().fingerprint() &&
                 saved->listed_inputs().fingerprint() == snapshot.fingerprint(),
             "Capture tuple was replaced by callback");
        need(!saved->freshness_checked() && !saved->listed_inputs().dependency_coverage_checked() &&
                 !saved->listed_inputs().compiler_support_coverage_checked(),
             "Capture claimed complete/current type evidence");
        const auto& file = saved->files()[0];
        need(file.bytes == std::vector<std::byte>{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}} &&
                 file.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" &&
                 !file.physical_identity.empty(),
             "Captured bytes or independent known hash disagree");
    }
    const auto copy = *saved;
    {
        auto workspace = ready();
        std::string payload(131079, 'x');
        payload[65536] = 'y';
        payload.back() = 'z';
        put(workspace.files()[0].path, payload);
        // The read counter sees the object capture once, however many chunks it takes.
        captured_reads.clear();
        diffzilla::detail::set_output_read_observer(&observe_read);
        std::optional<FrozenTypeOutputs> counted;
        try {
            counted.emplace(freeze_type_outputs(std::move(workspace), snapshot));
        } catch (...) {
            diffzilla::detail::set_output_read_observer(nullptr);
            throw;
        }
        diffzilla::detail::set_output_read_observer(nullptr);
        need(captured_reads == std::vector<std::string>{"object types.obj"}, "The type-object capture was not counted once");
        const auto& captured = *counted;
        need(captured.files()[0].bytes.size() == payload.size() &&
                 captured.files()[0].sha256 == "e298a0ecb2a8ebfff68c6c961f2df8d683520f5c8b32eec16c036221215ac4f1",
             "Chunked capture disagrees with independently generated hash");
    }
    {
        auto workspace = ready();
        put(workspace.files()[0].path, "");
        const auto captured = freeze_type_outputs(std::move(workspace), snapshot);
        need(captured.files()[0].bytes.empty() &&
                 captured.files()[0].sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
             "Empty output observation was misread");
    }
    {
        auto workspace = ready();
        std::stop_source stop;
        stop.request_stop();
        NativeTaskControl control{stop.get_token()};
        bool cancelled = false;
        try {
            freeze_type_outputs(std::move(workspace), snapshot, {}, &control);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        need(cancelled && !fs::exists(plan.directory()), "Early cancellation leaked a consumed workspace");
    }

    {
        auto captured = freeze_type_outputs(ready(), snapshot, {64 * 1024 * 1024, 64 * 1024 * 1024, retained});
        need(captured.retained_bytes() == retained, "Exact capture budget changed accounting");
    }
    refuses([&] { freeze_type_outputs(ready(), snapshot, {64 * 1024 * 1024, 64 * 1024 * 1024, retained - 1}); });
    refuses([&] { freeze_type_outputs(ready(), snapshot, {2}); });
    refuses([&] { freeze_type_outputs(ready(), snapshot, {64 * 1024 * 1024, 2}); });
    refuses([&] { freeze_type_outputs(ready(), snapshot, {64 * 1024 * 1024 + 1}); });
    {
        auto different = capture_listed_type_inputs(other);
        refuses([&] { freeze_type_outputs(ready(), different.snapshot()); });
        need(!fs::exists(plan.directory()), "Wrong-plan refusal leaked workspace");
    }
    {
        auto inactive = ready();
        need(inactive.cleanup().complete(), "Cannot retire fixture workspace");
        refuses([&] { freeze_type_outputs(std::move(inactive), snapshot); });
    }
    for (const char* phase : {"type-output-sealed", "type-output-read", "type-output-captured"}) {
        std::stop_source stop;
        NativeTaskControl control{stop.get_token()};
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == phase)
                stop.request_stop();
        };
        bool caught = false;
        try {
            freeze_type_outputs(ready(), snapshot, {}, &control);
        } catch (const TaskCancelled&) {
            caught = true;
        }
        need(caught && !fs::exists(plan.directory()), "Capture cancellation left outputs");
    }
    {
        NativeTaskControl control;
        control.progress = [](const NativeTaskProgress&) { throw std::runtime_error("observer"); };
        bool caught = false;
        try {
            freeze_type_outputs(ready(), snapshot, {}, &control);
        } catch (const std::runtime_error& e) {
            caught = std::string_view(e.what()) == "observer";
        }
        need(caught && !fs::exists(plan.directory()), "Capture observer failure leaked outputs");
    }
    {
        auto workspace = ready();
        const auto path = workspace.files()[0].path;
        const auto writer =
            CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        need(writer != INVALID_HANDLE_VALUE, "Cannot open competing writer fixture");
        refuses([&] { freeze_type_outputs(std::move(workspace), snapshot); });
        CloseHandle(writer);
        // The failed constructor preserves the busy object. These are only
        // the test's own known paths, after all native leases have closed.
        need(fs::remove(path) && fs::remove(plan.directory()), "Cannot remove own refused writer fixture");
    }
    {
        auto workspace = ready();
        const auto alias = root / "alias.obj";
        need(CreateHardLinkW(alias.c_str(), workspace.files()[0].path.c_str(), nullptr), "Cannot create alias control");
        refuses([&] { freeze_type_outputs(std::move(workspace), snapshot); });
        need(fs::exists(alias) && fs::file_size(alias) == 3 && !fs::exists(plan.directory()),
             "Alias refusal deleted foreign name");
        fs::remove(alias);
    }
    {
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "type-output-captured")
                put(plan.directory() / "foreign", "keep");
        };
        refuses([&] { freeze_type_outputs(ready(), snapshot, {}, &control); });
        need(fs::exists(plan.directory() / "foreign"), "Capture rollback removed unknown entry");
        fs::remove(plan.directory() / "foreign");
        fs::remove(plan.directory());
    }
    need(copy.fingerprint() == saved->fingerprint() && copy.files()[0].bytes == saved->files()[0].bytes,
         "Captured copy changed after workspace reuse");
#ifdef DIFFZILLA_TYPE_CAPTURE_FAILURE_TEST
    std::uint64_t count = 0;
    {
        auto w = ready();
        benchmark::begin_allocations();
        auto result = freeze_type_outputs(std::move(w), snapshot);
        count = benchmark::end_allocations().calls;
    }
    need(count && count < 10000, "Invalid capture allocation baseline");
    for (std::uint64_t i = 0; i < count; ++i) {
        auto w = ready();
        std::optional<FrozenTypeOutputs> candidate;
        benchmark::fail_allocation_after(i);
        try {
            candidate.emplace(freeze_type_outputs(std::move(w), snapshot));
        } catch (const std::bad_alloc&) {
        }
        const auto failed = benchmark::end_allocation_failure();
        need(!failed || !candidate, "Allocation failure returned partial capture");
        candidate.reset();
        need(!fs::exists(plan.directory()), "Allocation failure leaked output workspace");
        auto retry = freeze_type_outputs(ready(), snapshot);
        need(retry.files()[0].sha256 == saved->files()[0].sha256, "Capture retry bytes changed");
    }
    std::cout << "Output capture allocation positions checked: " << count << '\n';
#endif
}
#endif
} // namespace
int main(int argc, char** argv)
{
    try {
#if defined(DIFFZILLA_TYPE_CAPTURE_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
        std::cout << "Checked-iterator allocation injection unsupported; use Release\n";
        return 77;
#endif
#ifdef _WIN32
        if (GetACP() != 1251) {
            std::cout << "Windows ACP1251 capture adapter unavailable\n";
            return 77;
        }
        need(argc == 1, "Unexpected capture arguments");
        checks(fs::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows output capture unavailable\n";
        return 77;
#endif
        std::cout << "Frozen output bytes, input binding, read admission and rollback checked\n";
        return 0;
    } catch (const std::exception& e) {
#ifdef DIFFZILLA_TYPE_CAPTURE_FAILURE_TEST
        benchmark::end_allocation_failure();
        benchmark::end_allocations();
#endif
        std::cerr << e.what() << '\n';
        return 1;
    }
}
