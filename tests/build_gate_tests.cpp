#include "../src/build_gate.hpp"
#include "../src/process_runner.hpp"
#ifdef DIFFZILLA_BUILD_GATE_FAILURE_TEST
#include "../tools/allocation_counter.hpp"
#endif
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
template <class F> void refuses(F f)
{
    try {
        f();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid gate input was accepted");
}
void put(const fs::path& p, const char* text)
{
    std::ofstream out(p, std::ios::binary);
    out << text;
    need(bool(out), "Cannot write gate fixture");
}
struct Work {
    fs::path root =
        fs::temp_directory_path() /
        ("diffzilla-build-gate-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Work() { need(root.is_absolute() && fs::create_directory(root), "Cannot create gate fixture"); }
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
    {
        auto a = try_acquire_build_gate(root, BuildGateMode::RealBuild);
        auto b = try_acquire_build_gate(root, BuildGateMode::RealBuild);
        need(a && b && a->owns_lock() && a->mode() == BuildGateMode::RealBuild, "Real builds failed to share gate");
        need(!try_acquire_build_gate(root, BuildGateMode::TypeBuild), "Type build overlapped real builds");
        a.reset();
        need(!try_acquire_build_gate(root, BuildGateMode::TypeBuild), "One shared release dropped another lease");
    }
    {
        auto a = try_acquire_build_gate(root, BuildGateMode::TypeBuild);
        need(a && !try_acquire_build_gate(root, BuildGateMode::RealBuild) &&
                 !try_acquire_build_gate(root, BuildGateMode::TypeBuild),
             "Type build was not exclusive");
        auto moved = std::move(*a);
        need(!a->owns_lock() && moved.owns_lock(), "Gate move lost ownership");
    }
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool caught = false;
    try {
        try_acquire_build_gate(root, BuildGateMode::TypeBuild, &cancelled);
    } catch (const TaskCancelled&) {
        caught = true;
    }
    need(caught, "Gate ignored cancellation");
    {
        std::stop_source late;
        NativeTaskControl control{late.get_token()};
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "build-gate-acquired")
                late.request_stop();
        };
        bool stopped = false;
        try {
            try_acquire_build_gate(root, BuildGateMode::TypeBuild, &control);
        } catch (const TaskCancelled&) {
            stopped = true;
        }
        need(stopped && try_acquire_build_gate(root, BuildGateMode::TypeBuild).has_value(),
             "Cancellation after acquisition leaked the gate");
    }
    {
        auto requested = root;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress&) { requested = root / "absent"; };
        auto held = try_acquire_build_gate(requested, BuildGateMode::TypeBuild, &control);
        need(held && !try_acquire_build_gate(root, BuildGateMode::RealBuild),
             "Callback replaced the owned gate location");
#ifdef _WIN32
        const auto original = root / "all-builds-v1.gate", moved = root / "moved.gate";
        need(!MoveFileExW(original.c_str(), moved.c_str(), 0), "Gate namespace could be replaced while reserved");
#endif
    }
    for (const char* phase : {"build-gate-path", "build-gate-acquired"}) {
        NativeTaskControl observer;
        observer.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == phase)
                throw std::runtime_error("observer");
        };
        caught = false;
        try {
            try_acquire_build_gate(root, BuildGateMode::TypeBuild, &observer);
        } catch (const std::runtime_error& e) {
            caught = std::string_view(e.what()) == "observer";
        }
        need(caught && try_acquire_build_gate(root, BuildGateMode::TypeBuild).has_value(), "Observer leaked gate lock");
    }
    refuses([&] { try_acquire_build_gate("relative", BuildGateMode::RealBuild); });
    refuses([&] { try_acquire_build_gate(root / ".." / "bad", BuildGateMode::RealBuild); });
    refuses([&] { try_acquire_build_gate(root / "absent", BuildGateMode::RealBuild); });
    refuses([&] { try_acquire_build_gate(root, static_cast<BuildGateMode>(42)); });
    const auto file = root / "all-builds-v1.gate";
    need(fs::remove(file), "Cannot replace test gate after lease release");
    put(file, "foreign");
    refuses([&] { try_acquire_build_gate(root, BuildGateMode::RealBuild); });
    need(fs::file_size(file) == 7, "Gate truncated foreign contents");
    fs::remove(file);
    need(fs::create_directory(file), "Cannot make directory gate control");
    refuses([&] { try_acquire_build_gate(root, BuildGateMode::RealBuild); });
    fs::remove(file);
    const auto linked = root / "linked";
#ifdef _WIN32
    unsigned links = 0;
    const auto target = root / "target";
    need(fs::create_directory(target), "Cannot make link target");
    if (CreateSymbolicLinkW(linked.c_str(), target.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        refuses([&] { try_acquire_build_gate(linked, BuildGateMode::RealBuild); });
        need(!fs::exists(target / "all-builds-v1.gate"), "Linked parent redirected gate creation");
        ++links;
    }
    const auto outside = root / "outside";
    put(outside, "");
    if (CreateSymbolicLinkW(file.c_str(), outside.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        refuses([&] { try_acquire_build_gate(root, BuildGateMode::RealBuild); });
        fs::remove(file);
        ++links;
    }
    std::cout << "Gate reparse controls exercised: " << links << "/2\n";
#else
    fs::create_directory_symlink(root, linked);
    refuses([&] { try_acquire_build_gate(linked, BuildGateMode::RealBuild); });
    const auto outside = root / "outside";
    put(outside, "");
    fs::create_symlink(outside, file);
    refuses([&] { try_acquire_build_gate(root, BuildGateMode::RealBuild); });
    fs::remove(file);
#endif
    for (const auto mode : {"real", "type"}) {
        const auto marker = root / (std::string("ready-") + mode);
        detail::ProcessCommand command;
        command.executable = self;
        command.arguments = {"--hold", root, mode, marker};
        std::optional<detail::ProcessResult> result;
        std::jthread child([&](std::stop_token token) {
            result = detail::run_process(command, token, std::chrono::steady_clock::now() + std::chrono::seconds(15));
        });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!fs::exists(marker) && std::chrono::steady_clock::now() < until)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        need(fs::exists(marker), "Child did not acquire cross-process gate");
        if (std::string_view(mode) == "real") {
            need(try_acquire_build_gate(root, BuildGateMode::RealBuild).has_value(),
                 "Cross-process shared gate refused");
            need(!try_acquire_build_gate(root, BuildGateMode::TypeBuild), "Type overlapped real child");
        } else {
            need(!try_acquire_build_gate(root, BuildGateMode::RealBuild) &&
                     !try_acquire_build_gate(root, BuildGateMode::TypeBuild),
                 "Type child did not exclude parent");
        }
        child.request_stop();
        child.join();
        need(result && result->status == detail::ProcessStatus::Cancelled, "Child did not cancel");
        bool released = false;
        const auto release_until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        do {
            released = try_acquire_build_gate(root, BuildGateMode::TypeBuild).has_value();
            if (!released)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
        } while (!released && std::chrono::steady_clock::now() < release_until);
        need(released, "Process cleanup left gate owned");
    }
#ifdef DIFFZILLA_BUILD_GATE_FAILURE_TEST
    std::uint64_t count = 0;
    {
        benchmark::begin_allocations();
        auto lease = try_acquire_build_gate(root, BuildGateMode::TypeBuild);
        count = benchmark::end_allocations().calls;
        need(lease.has_value(), "Allocation baseline failed");
    }
    need(count && count < 4096, "Invalid gate allocation baseline");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::optional<BuildGateLease> candidate;
        benchmark::fail_allocation_after(i);
        try {
            candidate = try_acquire_build_gate(root, BuildGateMode::TypeBuild);
        } catch (const std::bad_alloc&) {
        }
        const bool failed = benchmark::end_allocation_failure();
        need(!failed || !candidate, "Allocation failure returned partial gate");
        candidate.reset();
        need(try_acquire_build_gate(root, BuildGateMode::TypeBuild).has_value(), "Allocation failure leaked gate");
    }
    std::cout << "Build gate allocation positions checked: " << count << '\n';
#endif
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
#if defined(DIFFZILLA_BUILD_GATE_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
        std::cout << "MSVC checked-iterator allocation injection unsupported; use Release\n";
        return 77;
#endif
        if (argc == 5 && fs::path(argv[1]) == "--hold") {
            const auto mode = fs::path(argv[3]);
            need(mode == "real" || mode == "type", "Invalid child mode");
            auto lease = try_acquire_build_gate(fs::path(argv[2]),
                                                mode == "real" ? BuildGateMode::RealBuild : BuildGateMode::TypeBuild);
            need(lease.has_value(), "Child gate unavailable");
            put(fs::path(argv[4]), "ready");
            std::this_thread::sleep_for(std::chrono::seconds(30));
            return 0;
        }
        need(argc == 1, "Unexpected gate test arguments");
        checks(fs::absolute(fs::path(argv[0])));
        std::cout << "Build gate: sharing, exclusion, cancellation and process cleanup checked\n";
        return 0;
    } catch (const std::exception& e) {
#ifdef DIFFZILLA_BUILD_GATE_FAILURE_TEST
        benchmark::end_allocation_failure();
        benchmark::end_allocations();
#endif
        std::cerr << e.what() << '\n';
        return 1;
    }
}
