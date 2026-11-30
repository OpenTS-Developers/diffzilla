#include "../src/project_transaction.hpp"
#include "diffzilla/model.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/project.hpp"
#include "allocation_counter.hpp"
#include "portable_path.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace diffzilla;
using namespace diffzilla::detail;
namespace fs = std::filesystem;
fs::path executable;

void require(bool condition, std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}
template<class Function>
void rejects(Function&& function, std::string_view text)
{
    try { function(); }
    catch (const std::exception& error) {
        require(std::string_view(error.what()).find(text) != std::string_view::npos,
                "Unexpected rejection: " + std::string(error.what()));
        return;
    }
    throw std::runtime_error("Expected rejection: " + std::string(text));
}
std::string path_text(const fs::path& path)
{
    const auto value = path.generic_u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}
void write(const fs::path& path, std::string_view bytes)
{
    fs::create_directories(physical_path(path.parent_path()));
    std::ofstream stream(physical_path(path), std::ios::binary | std::ios::trunc);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    require(static_cast<bool>(stream), "Cannot write synthetic file");
}
std::string read(const fs::path& path)
{
    std::ifstream stream(physical_path(path), std::ios::binary | std::ios::ate);
    require(static_cast<bool>(stream), "Cannot read synthetic file");
    const auto size = stream.tellg();
    require(size >= 0, "Cannot size synthetic file");
    std::string bytes(static_cast<std::size_t>(size), '\0');
    stream.seekg(0);
    if (!bytes.empty()) stream.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    require(static_cast<bool>(stream), "Truncated synthetic file");
    return bytes;
}
struct Temporary {
    fs::path path;
    Temporary()
        : path(fs::temp_directory_path() / ("diffzilla-transaction-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}())))
    {
        require(fs::create_directory(path), "Temporary collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(physical_path(path), ignored);
    }
};
ProjectFiles before_files()
{
    return {{"main.meta", "main before\n"}, {"remove.meta", "remove before\n"}, {"unchanged.meta", "keep\n"}};
}
ProjectFiles after_files()
{
    return {{"main.meta", "main after\n"}, {"nested/create.meta", "created\n"}, {"unchanged.meta", "keep\n"}};
}
std::vector<FileChange> changes()
{
    return {{"main.meta", "main before\n", "main after\n"},
            {"nested/create.meta", std::nullopt, "created\n"},
            {"remove.meta", "remove before\n", std::nullopt}};
}
void populate(const fs::path& root)
{
    fs::create_directory(physical_path(root));
    for (const auto& [name, bytes] : before_files()) write(root / name, bytes);
}
ProjectFiles files(const fs::path& root)
{
    ProjectFiles result;
    const auto io_root = physical_path(root);
    for (fs::recursive_directory_iterator item(io_root), end; item != end; ++item) {
        const auto relative = item->path().lexically_relative(io_root);
        const auto first = path_text(*relative.begin());
        if (first == ".local" || first == ".git" || first == "out") {
            if (item->is_directory()) item.disable_recursion_pending();
            continue;
        }
        if (item->is_regular_file()) result.emplace(path_text(relative), read(item->path()));
    }
    return result;
}
void validate(const ProjectFiles& values)
{
    if (!values.contains("main.meta")) throw ValidationError("main metadata is required");
    for (const auto& [path, bytes] : values) {
        if (!path.ends_with(".meta") || bytes == "INVALID") throw ValidationError("invalid synthetic metadata");
    }
}
auto reader(const fs::path& root) { return [root] { return files(root); }; }
void no_pending(const fs::path& root)
{
    const auto state = physical_path(root / ".local" / "diffzilla");
    require(!fs::exists(state / "pending"), "Pending journal was not cleared");
    for (const auto& item : fs::directory_iterator(state))
        require(!path_text(item.path().filename()).starts_with("staging-"), "Staging directory was not cleared");
}
std::size_t receipt_count(const fs::path& root)
{
    std::size_t count = 0;
    for (const auto& entry : fs::directory_iterator(physical_path(root / ".local" / "diffzilla" / "history"))) {
        require(entry.is_directory(), "Unexpected history entry");
        ++count;
    }
    return count;
}
// Under a root of about 200 characters, journal and history paths exceed
// MAX_PATH; the transaction performs physical I/O through extended-length paths.
void deep_root_commits_and_recovers(std::size_t root_length = 0)
{
    Temporary temporary;
    auto root = temporary.path;
    if (!root_length) {
        while (path_text(root).size() < 190) root /= std::string(40, 'd');
    } else {
        require(root_length > path_text(root).size() + 9, "Explicit deep root is too short");
        while (root_length - path_text(root).size() - 8 > 41) root /= std::string(40, 'd');
        const auto remaining = root_length - path_text(root).size() - 8;
        if (remaining > 1) root /= std::string(remaining - 1, 'd');
        else if (remaining == 1) root += "d";
    }
    root /= "project";
    if (root_length) require(path_text(root).size() == root_length, "Wrong explicit deep-root length");
    fs::create_directories(physical_path(root.parent_path()));
    populate(root);
    require(path_text(root).size() + 110 > 260, "Deep root does not exceed MAX_PATH below its journal");
    std::vector<FileChange> reverse;
    for (const auto& change : changes()) reverse.push_back({change.path, change.after, change.before});
    {
        std::size_t observed = 0;
        SnapshotRefreshObserver observer{[&](const fs::directory_entry& entry) {
            const auto relative = entry.path().lexically_relative(physical_path(root));
            require(!relative.empty() && *relative.begin() != ".." && entry.is_regular_file(),
                    "Deep-root observer lost a readable metadata entry");
            ++observed;
        }, {}};
        ProjectTransaction transaction(root, reader(root), validate, {}, nullptr, &observer);
        require(observed == before_files().size(), "Deep-root preflight skipped metadata entries");
        transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
        require(transaction.read_current() == after_files() && receipt_count(root) == 1, "Deep-root commit lost metadata or history");
        transaction.commit(project_files_digest(after_files()), project_files_digest(before_files()), reverse);
        require(transaction.read_current() == before_files() && receipt_count(root) == 2, "Deep-root reversal lost metadata or history");
    }
    no_pending(root);
    std::error_code ignored;
    fs::remove_all(physical_path(temporary.path), ignored);
}
void grouped_commit_and_history()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    ProjectTransaction transaction(root, reader(root), validate);
    const auto before = project_files_digest(before_files()), after = project_files_digest(after_files());
    const auto plan = changes();
    const auto receipt = transaction.commit(before, after, plan);
    require(receipt.id.size() == 64 && transaction.read_current() == after_files(), "Grouped change did not commit");
    const auto stored = transaction.read_receipt(receipt.id);
    require(stored.changes == plan && stored.before_digest == before && stored.after_digest == after,
            "History lost exact before/after data");
    require(read(root / "unchanged.meta") == "keep\n", "Unrelated bytes changed");
    auto inverse = plan;
    for (auto& change : inverse) std::swap(change.before, change.after);
    const auto undone = transaction.commit(after, before, inverse);
    require(undone.id != receipt.id && transaction.read_current() == before_files(), "Receipt reversal failed");
    const auto redo = transaction.commit(before, after, plan);
    require(redo.id == receipt.id && receipt_count(root) == 2, "Identical redo did not reuse its content-derived receipt");
    const auto noop = transaction.commit(after, after, {});
    require(noop.id.empty() && receipt_count(root) == 2, "No-op created a receipt");
    no_pending(root);
}
void canonical_digest_allocation_bound()
{
    const auto legacy = [](const ProjectFiles& files) {
        std::string frame;
        const auto field = [&](std::string_view value) {
            for (unsigned i = 0; i < 8; ++i) frame.push_back(static_cast<char>(std::uint64_t{value.size()} >> (i * 8)));
            frame.append(value);
        };
        for (const auto& [path, value] : files) { field(path); field(value); }
        return sha256(frame);
    };
    ProjectFiles short_input{{"entry", std::string(2048, 'a')}}, long_input{{"entry", std::string(2 * 1024 * 1024 + 17, 'a')}};
    std::string legacy_result, small_result, large_result;
    benchmark::begin_allocations(); legacy_result = legacy(long_input); const auto control = benchmark::end_allocations();
    require(control.requested_bytes > long_input.begin()->second.size(), "Allocation control did not observe the legacy frame buffer");
    benchmark::begin_allocations(); small_result = project_files_digest(short_input); const auto first = benchmark::end_allocations();
    benchmark::begin_allocations(); large_result = project_files_digest(long_input); const auto second = benchmark::end_allocations();
    require(small_result == legacy(short_input) && large_result == legacy_result, "Bounded digest changed canonical byte framing");
    require(second.calls <= first.calls + 2 && second.requested_bytes <= first.requested_bytes + 256
            && second.requested_bytes < 4096, "Digest allocations grew with metadata bytes");
    std::cout << "Digest allocation proof: " << first.calls << '/' << first.requested_bytes << " short_input, "
              << second.calls << '/' << second.requested_bytes << " long_input; legacy bytes " << control.requested_bytes << '\n';
}

void canonical_digest_streaming_and_cancellation()
{
    ProjectFiles fields{{"a", "first"}, {"nested/z", std::string{char{}, static_cast<char>(255)}}, {"zero", ""}};
    require(project_files_digest(fields) == "4bef043dc1ed35e6b9fa70e26aa543ff6c64f03c7ccd54c7ed525f7b72e943c3", "Streamed canonical framing differs from independent hashlib oracle");
    ProjectFiles large{{"payload", std::string(131089, 'x')}};
    std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
    std::size_t observed = 0;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "metadata-hash" && p.completed >= 65536) { observed = p.completed; stop.request_stop(); }
    };
    bool cancelled = false;
    try { (void)project_files_digest(large, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && observed >= 65536 && observed < large.begin()->second.size(), "Digest cancellation did not stop inside a large field");
    require(project_files_digest(fields) == "4bef043dc1ed35e6b9fa70e26aa543ff6c64f03c7ccd54c7ed525f7b72e943c3", "Cancelled digest poisoned a fresh operation");
}

void validation_and_stale_before()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    ProjectTransaction transaction(root, reader(root), validate);
    const auto before = project_files_digest(before_files()), after = project_files_digest(after_files());
    auto plan = changes();
    rejects([&] { transaction.commit(before, before, plan); }, "after digest");
    auto invalid = after_files(); invalid["main.meta"] = "INVALID"; plan[0].after = "INVALID";
    rejects([&] { transaction.commit(before, project_files_digest(invalid), plan); }, "invalid synthetic");
    plan = changes(); plan[0].path = "../escape.meta";
    rejects([&] { transaction.commit(before, after, plan); }, "relative path");
    plan[0].path = ".LOCAL/escape.meta";
    rejects([&] { transaction.commit(before, after, plan); }, "internal or ignored");
    require(files(root) == before_files(), "Rejected plans changed metadata");
    write(root / "unchanged.meta", "outside edit\n");
    plan = changes();
    rejects([&] { transaction.commit(before, after, plan); }, "Project changed on disk; reload before saving.");
    require(read(root / "unchanged.meta") == "outside edit\n", "Stale rejection overwrote outside edit");
    require(receipt_count(root) == 0, "Rejected plan created history");
    no_pending(root);
}
void caught_failure_rolls_back()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    ProjectTransaction transaction(root, reader(root), validate, [](TransactionPoint point, std::size_t index) {
        if (point == TransactionPoint::FileApplied && index == 0) throw std::runtime_error("injected write failure");
    });
    rejects([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); },
            "injected write failure");
    require(transaction.read_current() == before_files(), "Caught failure did not restore all original bytes");
    require(receipt_count(root) == 0, "Rolled-back operation created committed history");
    no_pending(root);
}
void external_conflicts_are_retained()
{
    for (const std::string mode : {"affected", "modified", "added", "removed"}) {
        Temporary temporary;
        const auto root = temporary.path / "project";
        populate(root);
        const auto name = mode == "affected" ? "main.meta" : mode == "added" ? "foreign.meta" : "unchanged.meta";
        const auto path = root / name;
        {
            ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t) {
                if (point != TransactionPoint::Prepared) return;
                if (mode == "removed") fs::remove(path);
                else write(path, "external divergent bytes\n");
            });
            rejects([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); },
                    "transaction conflict");
        }
        const auto conflicted = files(root);
        rejects([&] { ProjectTransaction blocked(root, reader(root), validate); }, "transaction conflict");
        require(files(root) == conflicted, "Recovery changed an external edit, addition, or removal");
        require(fs::exists(root / ".local" / "diffzilla" / "pending"), "Conflict discarded its journal");
        if (mode == "added") fs::remove(path);
        else write(path, before_files().at(name));
        ProjectTransaction recovered(root, reader(root), validate);
        require(recovered.recovery_status() == RecoveryStatus::RolledForward && recovered.read_current() == after_files(),
                "Resolved conflict did not resume prepared commit");
        no_pending(root);
    }
}


void prepared_backup_integrity_is_required()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    const auto blob = root / ".local" / "diffzilla" / "pending" / "after" / "0.bin";
    {
        ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t) {
            if (point == TransactionPoint::Prepared) write(blob, "tampered staged bytes\n");
        });
        rejects([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); },
                "backup or staged bytes differ");
    }
    require(files(root) == before_files(), "Corrupt prepared bytes were applied");
    rejects([&] { ProjectTransaction blocked(root, reader(root), validate); }, "backup or staged bytes differ");
    write(blob, *changes()[0].after);
    ProjectTransaction recovered(root, reader(root), validate);
    require(recovered.read_current() == after_files(), "Corrected prepared backup did not recover");
    no_pending(root);
}

void receipt_integrity()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    ProjectTransaction transaction(root, reader(root), validate);
    const auto receipt = transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
    write(root / ".local" / "diffzilla" / "history" / receipt.id / "after" / "0.bin", "tampered\n");
    rejects([&] { transaction.read_receipt(receipt.id); }, "backup or staged bytes differ");
    require(transaction.read_current() == after_files(), "Tampered history altered current metadata");
}

// A journal or receipt whose first line is not this version's marker is refused with its path and what to do.
void foreign_journals_are_explained()
{
    const auto foreign = [](const fs::path& manifest) {
        auto bytes = read(manifest);
        bytes.replace(0, bytes.find('\n') + 1, "OTHER-TRANSACTION-1\n");
        write(manifest, bytes);
    };
    {
        Temporary temporary;
        const auto root = temporary.path / "project";
        populate(root);
        const auto pending = root / ".local" / "diffzilla" / "pending";
        const auto expected = "pending save journal " + path_text(pending);
        {
            ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t) {
                if (point == TransactionPoint::Prepared) foreign(pending / "manifest.bin");
            });
            rejects([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); },
                    expected);
        }
        rejects([&] { ProjectTransaction blocked(root, reader(root), validate); }, expected);
        rejects([&] { ProjectTransaction blocked(root, reader(root), validate); }, "or remove the folder to abandon the save");
        require(files(root) == before_files() && fs::exists(physical_path(pending)), "A foreign journal was applied or discarded");
        fs::remove_all(physical_path(pending));
        ProjectTransaction abandoned(root, reader(root), validate);
        require(abandoned.read_current() == before_files(), "Removing a foreign journal did not abandon its save");
    }
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    ProjectTransaction transaction(root, reader(root), validate);
    const auto receipt = transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
    const auto directory = root / ".local" / "diffzilla" / "history" / receipt.id;
    foreign(directory / "manifest.bin");
    rejects([&] { transaction.read_receipt(receipt.id); }, "undo receipt " + path_text(directory));
    rejects([&] { transaction.read_receipt(receipt.id); }, "or remove the folder to give up undoing it");
    require(transaction.read_current() == after_files(), "A foreign receipt altered current metadata");
}

struct Child {
#ifdef _WIN32
    HANDLE process = nullptr;
#else
    pid_t process = -1;
#endif
    Child(const fs::path& root, const std::string& mode)
    {
#ifdef _WIN32
        auto command = L"\"" + executable.wstring() + L"\" --worker \"" + root.wstring()
            + L"\" " + std::wstring(mode.begin(), mode.end());
        STARTUPINFOW startup{}; startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                               nullptr, nullptr, &startup, &info) != 0, "Cannot start transaction worker");
        process = info.hProcess;
        CloseHandle(info.hThread);
#else
        process = ::fork();
        require(process >= 0, "Cannot fork transaction worker");
        if (process == 0) {
            ::execl(executable.c_str(), executable.c_str(), "--worker", root.c_str(), mode.c_str(), nullptr);
            ::_exit(127);
        }
#endif
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child() { stop(); }
    bool alive()
    {
#ifdef _WIN32
        return process && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
#else
        if (process < 0) return false;
        int status = 0;
        const auto result = ::waitpid(process, &status, WNOHANG);
        if (result == 0) return true;
        if (result == process) process = -1;
        return false;
#endif
    }
    void wait_ready(const fs::path& root)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!fs::exists(root.parent_path() / "ready")) {
            if (!alive()) {
                const auto error = root.parent_path() / "worker-error";
                throw std::runtime_error(fs::exists(error) ? read(error) : "Worker exited before checkpoint");
            }
            require(std::chrono::steady_clock::now() < deadline, "Worker checkpoint timed out");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    void stop()
    {
#ifdef _WIN32
        if (process) {
            if (alive()) TerminateProcess(process, 99);
            WaitForSingleObject(process, 10000);
            CloseHandle(process); process = nullptr;
        }
#else
        if (process >= 0) {
            ::kill(process, SIGKILL);
            int status = 0;
            while (::waitpid(process, &status, 0) < 0 && errno == EINTR) {}
            process = -1;
        }
#endif
    }
};
[[noreturn]] void hold(const fs::path& root)
{
    write(root.parent_path() / "ready", "ready\n");
    for (;;) std::this_thread::sleep_for(std::chrono::milliseconds(50));
}
int worker(const fs::path& root, const std::string& mode)
{
    try {
        ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t index) {
            if ((mode == "rollback" || mode == "rollback-retired") && point == TransactionPoint::FileApplied && index == 0)
                throw std::runtime_error("injected apply failure");
            if ((mode == "staged" && point == TransactionPoint::Staged)
                || (mode == "prepared" && point == TransactionPoint::Prepared)
                || (mode == "file" && point == TransactionPoint::FileApplied && index == 0)
                || (mode == "metadata" && point == TransactionPoint::MetadataApplied)
                || (mode == "history" && point == TransactionPoint::HistoryPublished)
                || (mode == "rollback" && point == TransactionPoint::RollbackPrepared)
                || ((mode == "rollback-retired" || mode == "redo-retired") && point == TransactionPoint::JournalRetired)) hold(root);
        });
        if (mode == "lock") hold(root);
        transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
        throw std::runtime_error("Worker did not reach its requested checkpoint");
    } catch (const std::exception& error) {
        write(root.parent_path() / "worker-error", error.what());
        return 1;
    }
}
#ifdef _WIN32
void junction_preflight_preserves_public_and_pending_state()
{
    const auto junction = [](const fs::path& link, const fs::path& target) {
        wchar_t system_path[MAX_PATH]{};
        const auto length = GetSystemDirectoryW(system_path, MAX_PATH);
        require(length && length < MAX_PATH, "Cannot locate trusted command processor");
        const auto command_processor = fs::path(system_path) / L"cmd.exe";
        const std::wstring command = L"\"" + command_processor.native() + L"\" /d /c mklink /J \""
            + link.native() + L"\" \"" + target.native() + L"\"";
        std::vector<wchar_t> arguments(command.begin(), command.end()); arguments.push_back(L'\0');
        STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
        require(CreateProcessW(command_processor.c_str(), arguments.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
            nullptr, nullptr, &startup, &process) != 0, "Cannot start synthetic junction setup");
        const auto waited = WaitForSingleObject(process.hProcess, 10000);
        if (waited != WAIT_OBJECT_0) { TerminateProcess(process.hProcess, 1); WaitForSingleObject(process.hProcess, 10000); }
        DWORD code = 1; const auto status = GetExitCodeProcess(process.hProcess, &code);
        CloseHandle(process.hThread); CloseHandle(process.hProcess);
        require(waited == WAIT_OBJECT_0 && status && code == 0, "Cannot create synthetic junction");
    };
    for (const bool prepared : {false, true}) {
        Temporary temporary; const auto root = temporary.path / "project"; populate(root);
        const auto outside = temporary.path / "outside"; fs::create_directory(outside);
        write(outside / "guard.bin", "outside bytes remain untouched\n");
        if (prepared) { Child child(root, "prepared"); child.wait_ready(root); child.stop(); }
        const auto pending = root / ".local" / "diffzilla" / "pending";
        const auto journal = [&] {
            ProjectFiles bytes;
            if (prepared) for (const auto& entry : fs::recursive_directory_iterator(pending))
                if (entry.is_regular_file()) bytes.emplace(path_text(entry.path().lexically_relative(pending)), read(entry.path()));
            return bytes;
        };
        const auto before_journal = journal(); const auto linked = root / "linked"; junction(linked, outside);
        unsigned reads = 0, validations = 0;
        rejects([&] {
            ProjectTransaction refused(root, [&] { ++reads; return files(root); },
                [&](const ProjectFiles& value) { ++validations; validate(value); });
        }, "reparse");
        require(reads == 0 && validations == 0 && fs::exists(root / ".local") == prepared,
            "Junction refusal entered recovery or created private state");
        for (const auto& [name, bytes] : before_files()) require(read(root / name) == bytes, "Junction refusal changed public metadata");
        require(journal() == before_journal && read(outside / "guard.bin") == "outside bytes remain untouched\n",
            "Junction refusal changed pending or outside bytes");
        require(fs::remove(linked), "Cannot remove synthetic junction");
        ProjectTransaction retry(root, reader(root), validate);
        require(retry.read_current() == (prepared ? after_files() : before_files()), "Junction refusal poisoned retry/recovery");
        no_pending(root);
    }
}
#endif

void admission_cancellation_precedes_private_state_and_lock()
{
    for (const bool at_lock : {false, true}) {
        Temporary temporary; const auto root = temporary.path / "project"; populate(root);
        for (unsigned i = 0; i < 128; ++i) fs::create_directory(root / ("directory-" + std::to_string(i)));
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        bool observed = false; unsigned read_calls = 0, validate_calls = 0;
        control.progress = [&](const NativeTaskProgress& p) {
            if ((!at_lock && p.phase == "transaction-preflight" && p.completed == 32)
                || (at_lock && p.phase == "transaction-admission")) { observed = true; stop.request_stop(); }
        };
        bool cancelled = false;
        try {
            ProjectTransaction transaction(root, [&] { ++read_calls; return files(root); },
                [&](const ProjectFiles&) { ++validate_calls; }, {}, &control);
        } catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled && observed, "Admission stop did not cancel at the requested traversal/lock boundary");
        require(read_calls == 0 && validate_calls == 0 && !fs::exists(root / ".local") && files(root) == before_files(),
            "Pre-admission cancellation entered recovery or changed input/private state");
        ProjectTransaction retry(root, reader(root), validate);
        require(retry.read_current() == before_files(), "Cancelled admission leaked a lock or poisoned retry");
    }
}
void pending_recovery_waits_for_admission_but_finishes_after_stop()
{
    Temporary temporary; const auto root = temporary.path / "project"; populate(root);
    for (unsigned i = 0; i < 64; ++i) fs::create_directory(root / ("directory-" + std::to_string(i)));
    { Child child(root, "prepared"); child.wait_ready(root); child.stop(); }
    const auto pending = root / ".local" / "diffzilla" / "pending";
    const auto journal_bytes = [&] {
        ProjectFiles result;
        for (const auto& item : fs::recursive_directory_iterator(pending))
            if (item.is_regular_file()) result.emplace(path_text(item.path().lexically_relative(pending)), read(item.path()));
        return result;
    };
    const auto original = journal_bytes();
    std::stop_source before; NativeTaskControl control; control.stop_token = before.get_token();
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "transaction-preflight" && p.completed == 16) before.request_stop();
    };
    bool cancelled = false;
    try { ProjectTransaction blocked(root, reader(root), validate, {}, &control); }
    catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && fs::exists(pending) && journal_bytes() == original && files(root) == before_files(),
        "Cancelled admission changed or consumed the prepared recovery journal");
    std::stop_source admitted; control.stop_token = admitted.get_token(); control.progress = {};
    bool read_during_recovery = false;
    ProjectTransaction recovered(root, [&] { read_during_recovery = true; admitted.request_stop(); return files(root); },
        validate, {}, &control);
    require(read_during_recovery && admitted.stop_requested() && recovered.recovery_status() == RecoveryStatus::RolledForward
        && recovered.read_current() == after_files(), "Admitted stop interrupted recovery");
    no_pending(root);
    bool read_cancelled = false;
    try { (void)recovered.read_current([&] { task_checkpoint(&control); return files(root); }); }
    catch (const TaskCancelled&) { read_cancelled = true; }
    require(read_cancelled && recovered.read_current() == after_files(), "Post-recovery stop poisoned recovered state");
}
void process_death_releases_lock()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    Child child(root, "lock");
    child.wait_ready(root);
    bool busy = false;
    try { ProjectTransaction contender(root, reader(root), validate); }
    catch (const ProjectBusyError& error) {
        busy = std::string_view(error.what()) == "project transaction: project is busy; another cooperating process owns the lock";
    }
    require(busy, "Lock refusal lost its typed admission error or original diagnostic");
#ifdef _WIN32
    require(DeleteFileW((root / ".local" / "diffzilla" / "lock").c_str()) == 0,
            "Active OS-owned lock file allowed deletion");
#endif
    child.stop();
    ProjectTransaction recovered(root, reader(root), validate);
    require(recovered.read_current() == before_files(), "Reopening after lock owner death changed metadata");
}
void process_interruption_boundaries()
{
    for (const std::string mode : {"staged", "prepared", "file", "metadata", "history", "rollback"}) {
        Temporary temporary;
        const auto root = temporary.path / "project";
        populate(root);
        Child child(root, mode);
        child.wait_ready(root);
        child.stop();
        ProjectTransaction recovered(root, reader(root), validate);
        const bool commit = mode != "staged" && mode != "rollback";
        require(recovered.read_current() == (commit ? after_files() : before_files()),
                "Process interruption recovered to the wrong complete snapshot: " + mode);
        const auto status = mode == "rollback" ? RecoveryStatus::RolledBack
            : (mode == "staged" || mode == "history") ? RecoveryStatus::None : RecoveryStatus::RolledForward;
        require(recovered.recovery_status() == status, "Wrong recovery outcome: " + mode);
        require(receipt_count(root) == (commit ? 1u : 0u), "Wrong recovered receipt count: " + mode);
        no_pending(root);
    }
}

void completed_journals_retire_before_cleanup()
{
    for (const std::string mode : {"rollback-retired", "redo-retired"}) {
        Temporary temporary;
        const auto root = temporary.path / "project";
        populate(root);
        const bool redo = mode == "redo-retired";
        if (redo) {
            ProjectTransaction setup(root, reader(root), validate);
            setup.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
            auto inverse = changes();
            for (auto& change : inverse) std::swap(change.before, change.after);
            setup.commit(project_files_digest(after_files()), project_files_digest(before_files()), inverse);
        }
        Child child(root, mode);
        child.wait_ready(root);
        require(!fs::exists(root / ".local" / "diffzilla" / "pending"), "Completed journal remained active during cleanup");
        child.stop();
        ProjectTransaction reopened(root, reader(root), validate);
        require(reopened.recovery_status() == RecoveryStatus::None, "Retired journal required active recovery");
        require(reopened.read_current() == (redo ? after_files() : before_files()), "Interrupted retirement damaged completed metadata");
        require(receipt_count(root) == (redo ? 2u : 0u), "Retirement changed receipt history");
        no_pending(root);
    }
}

void interrupted_scratch_and_recovery_are_repeatable()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    {
        Child child(root, "prepared");
        child.wait_ready(root);
        child.stop();
    }
    fs::remove(root.parent_path() / "ready");
    write(root / ".local" / "diffzilla" / "pending" / "apply-0.tmp", "partial replacement");
    {
        Child recovery(root, "file");
        recovery.wait_ready(root);
        recovery.stop();
    }
    ProjectTransaction recovered(root, reader(root), validate);
    require(recovered.recovery_status() == RecoveryStatus::RolledForward && recovered.read_current() == after_files(),
            "Repeated recovery or partial scratch blocked the prepared operation");
    no_pending(root);
}
#ifdef _WIN32
struct DenyDeleteHandle {
    HANDLE value = INVALID_HANDLE_VALUE;
    DenyDeleteHandle() = default;
    DenyDeleteHandle(const DenyDeleteHandle&) = delete;
    DenyDeleteHandle& operator=(const DenyDeleteHandle&) = delete;
    ~DenyDeleteHandle() { close(); }
    void close() noexcept { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); value = INVALID_HANDLE_VALUE; }
    void open(const fs::path& path, bool directory = false) {
        require(value == INVALID_HANDLE_VALUE, "Denial handle already open");
        value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, directory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL, nullptr);
        require(value != INVALID_HANDLE_VALUE, "Cannot hold synthetic target against deletion");
    }
};
template<class Function>
std::string rejection_message(Function&& function)
{
    try { function(); }
    catch (const std::exception& error) { return error.what(); }
    throw std::runtime_error("Expected publication refusal");
}
void require_publication_diagnostic(std::string_view message, const fs::path& root,
                                    std::string_view operation, bool replace, bool entry)
{
    constexpr std::string_view marker = "atomic publication failed: ";
    const auto at = message.find(marker);
    require(at != std::string_view::npos, "Publication diagnostic lost the native error");
    unsigned long error = 0;
    const auto start = message.data() + at + marker.size();
    const auto parsed = std::from_chars(start, message.data() + message.size(), error);
    require(parsed.ec == std::errc{} && error != 0, "Publication diagnostic lost its numeric OS error");
    require(message.find("operation=" + std::string(operation)) != std::string_view::npos,
            "Publication diagnostic lost the failed operation");
    require(message.find(replace ? "replace=1" : "replace=0") != std::string_view::npos,
            "Publication diagnostic lost replacement mode");
    if (entry) require(message.find("entry=0") != std::string_view::npos, "Publication diagnostic lost metadata entry ordinal");
    require(message.find(path_text(root)) == std::string_view::npos
            && message.find(root.string()) == std::string_view::npos, "Publication diagnostic disclosed a physical path");
}
void denied_metadata_move_has_context_and_retries()
{
    Temporary temporary;
    const auto root = temporary.path / "project"; populate(root);
    std::string message;
    {
        DenyDeleteHandle held; held.open(root / "main.meta");
        ProjectTransaction transaction(root, reader(root), validate);
        message = rejection_message([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); });
        require(transaction.read_current() == before_files() && receipt_count(root) == 0,
                "Denied metadata replacement changed published metadata/history");
        no_pending(root);
    }
    {
        ProjectTransaction retry(root, reader(root), validate);
        retry.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
        require(retry.read_current() == after_files() && receipt_count(root) == 1, "Released metadata denial prevented exact retry");
        no_pending(root);
    }
    require_publication_diagnostic(message, root, "apply-metadata", true, true);
    // Restart Manager names the process holding the refused file: this one.
    require(message.find("holders=") != std::string::npos
            && message.find("(" + std::to_string(GetCurrentProcessId()) + ")") != std::string::npos,
            "Denied metadata move did not name the process using the file");
}
void denied_history_move_preserves_both_failures_and_recovery()
{
    Temporary temporary;
    const auto root = temporary.path / "project"; populate(root);
    const auto pending = root / ".local" / "diffzilla" / "pending";
    std::string message;
    {
        DenyDeleteHandle held;
        ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t) {
            if (point == TransactionPoint::MetadataApplied) held.open(pending, true);
        });
        message = rejection_message([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); });
        require(files(root) == before_files() && receipt_count(root) == 0,
                "Denied history publication did not roll public metadata back");
        require(fs::exists(pending / "rollback"), "Denied journal retirement lost its recovery marker");
    }
    {
        ProjectTransaction recovery(root, reader(root), validate);
        require(recovery.recovery_status() == RecoveryStatus::RolledBack && recovery.read_current() == before_files(),
                "Released directory denial did not recover exact before bytes");
        no_pending(root);
        recovery.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
        require(recovery.read_current() == after_files() && receipt_count(root) == 1, "Recovered history denial prevented retry");
    }
    require(message.find("requires recovery") != std::string::npos && message.find("original={") != std::string::npos
            && message.find("recovery={") != std::string::npos, "Recovery refusal lost original/recovery publication context");
    require_publication_diagnostic(message, root, "publish-history", false, false);
    require(message.find("operation=retire-journal") != std::string::npos, "Recovery refusal lost the retirement error");
}
void denied_rollback_move_has_context_and_recovers()
{
    Temporary temporary;
    const auto root = temporary.path / "project"; populate(root);
    std::string message;
    {
        DenyDeleteHandle held;
        ProjectTransaction transaction(root, reader(root), validate, [&](TransactionPoint point, std::size_t index) {
            if (point == TransactionPoint::FileApplied && index == 0) {
                held.open(root / "main.meta");
                throw std::runtime_error("force rollback after first metadata file");
            }
        });
        message = rejection_message([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); });
        auto partial = before_files(); partial["main.meta"] = "main after\n";
        require(files(root) == partial && receipt_count(root) == 0, "Denied rollback changed unexpected public bytes/history");
        require(fs::exists(root / ".local" / "diffzilla" / "pending" / "rollback"), "Denied rollback lost its recovery marker");
    }
    {
        ProjectTransaction recovery(root, reader(root), validate);
        require(recovery.recovery_status() == RecoveryStatus::RolledBack && recovery.read_current() == before_files(),
                "Released rollback denial did not restore exact before bytes");
        no_pending(root);
        recovery.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes());
        require(recovery.read_current() == after_files() && receipt_count(root) == 1, "Recovered rollback denial prevented retry");
    }
    require(message.find("requires recovery") != std::string::npos && message.find("recovery={") != std::string::npos,
            "Rollback refusal lost recovery context");
    require_publication_diagnostic(message, root, "rollback-metadata", true, true);
}

void denied_replacement_rolls_back_group()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    populate(root);
    struct HeldFile {
        HANDLE value;
        ~HeldFile() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    } held{CreateFileW((root / "remove.meta").c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    require(held.value != INVALID_HANDLE_VALUE, "Cannot lock synthetic removal target");
    ProjectTransaction transaction(root, reader(root), validate);
    rejects([&] { transaction.commit(project_files_digest(before_files()), project_files_digest(after_files()), changes()); },
            "remove transaction file");
    require(transaction.read_current() == before_files(), "Denied last-file removal did not restore the earlier files");
    require(receipt_count(root) == 0, "Failed group created a committed receipt");
    no_pending(root);
}
#endif
int tests()
{
    unsigned failed = 0;
    const std::vector<std::pair<std::string_view, std::function<void()>>> cases{
        {"grouped commit and reversible history", grouped_commit_and_history},
        {"deep root uses extended-length paths", [] { deep_root_commits_and_recovers(); }},
        {"deep root length 201", [] { deep_root_commits_and_recovers(201); }},
        {"deep root length 237", [] { deep_root_commits_and_recovers(237); }},
        // The history iterator's search pattern crosses MAX_PATH at these lengths.
        {"deep root length 232", [] { deep_root_commits_and_recovers(232); }},
        {"deep root length 233", [] { deep_root_commits_and_recovers(233); }},
        {"deep root length 234", [] { deep_root_commits_and_recovers(234); }},
        {"deep root length 259", [] { deep_root_commits_and_recovers(259); }},
        {"deep root length 260", [] { deep_root_commits_and_recovers(260); }},
        {"deep root length 261", [] { deep_root_commits_and_recovers(261); }},
        {"deep root length 300", [] { deep_root_commits_and_recovers(300); }},
        {"canonical digest allocation bound", canonical_digest_allocation_bound},
        {"canonical digest streaming and cancellation", canonical_digest_streaming_and_cancellation},
        {"validation and stale snapshots", validation_and_stale_before},
        {"caught apply failure rolls back", caught_failure_rolls_back},
        {"third-party conflicts retain journal", external_conflicts_are_retained},
        {"prepared backup integrity", prepared_backup_integrity_is_required},
        {"receipt integrity", receipt_integrity},
        {"foreign journals are explained", foreign_journals_are_explained},
#ifdef _WIN32
        {"junction admission preserves public/pending state", junction_preflight_preserves_public_and_pending_state},
#endif
        {"pre-admission traversal/lock cancellation", admission_cancellation_precedes_private_state_and_lock},
        {"pre-admission journal versus admitted recovery", pending_recovery_waits_for_admission_but_finishes_after_stop},
        {"process death releases OS lock", process_death_releases_lock},
        {"process interruption boundaries", process_interruption_boundaries},
        {"completed journal retirement", completed_journals_retire_before_cleanup},
        {"partial scratch and repeated recovery", interrupted_scratch_and_recovery_are_repeatable},
#ifdef _WIN32
        {"denied metadata move context and retry", denied_metadata_move_has_context_and_retries},
        {"denied history move context and recovery", denied_history_move_preserves_both_failures_and_recovery},
        {"denied rollback move context and recovery", denied_rollback_move_has_context_and_recovers},
        {"denied removal rolls back group", denied_replacement_rolls_back_group},
#endif
    };
    for (const auto& [name, run] : cases) {
        try { run(); std::cout << "PASS: " << name << '\n'; }
        catch (const std::exception& error) { ++failed; std::cerr << "FAIL: " << name << ": " << error.what() << '\n'; }
    }
    return failed ? 1 : 0;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
{
    executable = fs::absolute(argv[0]);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--worker") {
        std::string mode;
        for (const wchar_t character : std::wstring_view(argv[3])) {
            if (static_cast<unsigned int>(character) > 0x7f) {
                std::cerr << "Worker mode must contain ASCII characters only.\n";
                return 1;
            }
            mode.push_back(static_cast<char>(character));
        }
        return worker(fs::path(argv[2]), mode);
    }
    return tests();
}
#else
int main(int argc, char** argv)
{
    executable = fs::absolute(argv[0]);
    if (argc == 4 && std::string_view(argv[1]) == "--worker") return worker(fs::path(argv[2]), argv[3]);
    return tests();
}
#endif
