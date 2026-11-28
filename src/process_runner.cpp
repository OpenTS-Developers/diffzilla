#include "process_runner.hpp"
#include "process_environment.hpp"
#include "process_output.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <system_error>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace diffzilla::detail {
namespace {
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

ProcessResult failure(ProcessStatus status, std::string message)
{
    ProcessResult result;
    result.status = status;
    result.message = std::move(message);
    return result;
}

bool verbatim_batch_program(const ProcessCommand& command)
{
#ifdef _WIN32
    if (!command.command_line) return false;
    auto name = command.executable.filename().native();
    while (!name.empty() && (name.back() == L'.' || name.back() == L' ')) name.pop_back();
    for (auto& c : name) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
    return name.ends_with(L".bat") || name.ends_with(L".cmd");
#else
    (void)command;
    return false;
#endif
}

bool ordinary_absolute_path(const fs::path& path, bool directory = false)
{
    if (!path.is_absolute() || path.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
        return false;
    std::error_code error;
    fs::path current;
    for (const auto& part : path) {
        if (part == "..") return false;
#ifdef _WIN32
        if (part != path.root_name() && part.native().find(L':') != std::wstring::npos) return false;
#endif
        current /= part;
        const auto status = fs::symlink_status(current, error);
        if (error || fs::is_symlink(status)) return false;
#ifdef _WIN32
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
#endif
    }
    return (directory ? fs::is_directory(path, error) : fs::is_regular_file(path, error)) && !error;
}

void finish_output(ProcessResult& result, CapturedOutput& out, CapturedOutput& err) noexcept
{
    result.stdout_discarded_bytes = out.discarded();
    result.stderr_discarded_bytes = err.discarded();
    result.stdout_text = out.take();
    result.stderr_text = err.take();
}

bool interrupted(ProcessResult& result, std::stop_token stop, Clock::time_point deadline)
{
    if (stop.stop_requested()) {
        result.status = ProcessStatus::Cancelled;
        result.message = "Process cancelled";
        return true;
    }
    if (Clock::now() >= deadline) {
        result.status = ProcessStatus::TimedOut;
        result.message = "Process timed out";
        return true;
    }
    return false;
}

void completed(ProcessResult& result, int exit_code)
{
    result.exit_code = exit_code;
    if (exit_code != 0) {
        result.status = ProcessStatus::Failed;
        result.message = "process exited unsuccessfully";
    } else {
        result.status = ProcessStatus::Completed;
        result.message = "Process completed";
    }
}

#ifdef _WIN32
class Handle {
public:
    Handle() = default;
    explicit Handle(HANDLE value) : value_(value) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const { return value_; }
    void reset(HANDLE value = nullptr)
    {
        if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = value;
    }
private:
    HANDLE value_ = nullptr;
};

class ProcessJob {
public:
    ProcessJob(HANDLE job, HANDLE process) : job_(job), process_(process) {}
    ~ProcessJob() { if (!attempted_) finish(); }
    bool finish() noexcept
    {
        if (attempted_) return confirmed_;
        attempted_ = true;
        const auto deadline = Clock::now() + 2s;
        // Job accounting can reach zero before descendant handle teardown finishes.
        // Hold waitable handles before termination, rather than treating zero as a reap.
        struct ProcessIds {
            DWORD assigned = 0;
            DWORD listed = 0;
            ULONG_PTR ids[64]{};
        } ids;
        std::array<Handle, 64> descendants;
        bool captured = QueryInformationJobObject(job_, JobObjectBasicProcessIdList,
            &ids, sizeof(ids), nullptr) != FALSE && ids.listed <= std::size(ids.ids);
        if (captured) {
            const auto root_id = GetProcessId(process_);
            for (DWORD i = 0; i < ids.listed; ++i) {
                if (ids.ids[i] == root_id) continue;
                descendants[i].reset(OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(ids.ids[i])));
                if (!descendants[i].get() && GetLastError() != ERROR_INVALID_PARAMETER) captured = false;
            }
        }
        const bool terminated = TerminateJobObject(job_, 1) != FALSE;
        const auto state = WaitForSingleObject(process_, 0);
        // Also covers an exception before the suspended process has entered the job,
        // and provides a direct-process fallback if job termination failed.
        if (state != WAIT_OBJECT_0 && (!terminated || state == WAIT_TIMEOUT))
            TerminateProcess(process_, 1);
        const auto remaining = [&] {
            const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
            return static_cast<DWORD>(std::max<std::int64_t>(0, milliseconds));
        };
        if (WaitForSingleObject(process_, remaining()) != WAIT_OBJECT_0) return false;
        for (const auto& descendant : descendants)
            if (descendant.get() && WaitForSingleObject(descendant.get(), remaining()) != WAIT_OBJECT_0)
                return false;
        if (!captured) return false;
        for (;;) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
            if (!QueryInformationJobObject(job_, JobObjectBasicAccountingInformation,
                &accounting, sizeof(accounting), nullptr)) return false;
            if (accounting.ActiveProcesses == 0) { confirmed_ = true; return true; }
            if (Clock::now() >= deadline) return false;
            Sleep(1);
        }
    }
private:
    HANDLE job_;
    HANDLE process_;
    bool attempted_ = false;
    bool confirmed_ = false;
};

class LaunchErrorMode {
public:
    ~LaunchErrorMode() { if (changed_) SetThreadErrorMode(previous_, nullptr); }
    bool suppress()
    {
        const auto mode = GetThreadErrorMode() | SEM_FAILCRITICALERRORS
            | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
        changed_ = SetThreadErrorMode(mode, &previous_) != FALSE;
        return changed_;
    }
private:
    DWORD previous_ = 0;
    bool changed_ = false;
};

std::string windows_error(const char* operation, DWORD code = GetLastError())
{
    return std::string(operation) + " (Windows error " + std::to_string(code) + ")";
}

bool pipe(Handle& read, Handle& write)
{
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE r = nullptr, w = nullptr;
    if (!CreatePipe(&r, &w, &security, 64 * 1024)) return false;
    read.reset(r);
    write.reset(w);
    return SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0) != 0;
}

std::wstring quote(const std::wstring& argument)
{
    std::wstring result = L"\"";
    std::size_t backslashes = 0;
    for (const auto character : argument) {
        if (character == L'\\') { ++backslashes; continue; }
        if (character == L'\"') {
            result.append(backslashes * 2 + 1, L'\\');
            result += character;
        } else {
            result.append(backslashes, L'\\');
            result += character;
        }
        backslashes = 0;
    }
    result.append(backslashes * 2, L'\\');
    result += L'\"';
    return result;
}

class Attributes {
public:
    ~Attributes() { if (initialized_) DeleteProcThreadAttributeList(get()); }
    bool initialize(HANDLE* handles, std::size_t count)
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        storage_.resize(size);
        if (!InitializeProcThreadAttributeList(get(), 1, 0, &size)) return false;
        initialized_ = true;
        return UpdateProcThreadAttribute(get(), 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, count * sizeof(HANDLE), nullptr, nullptr) != 0;
    }
    LPPROC_THREAD_ATTRIBUTE_LIST get()
    {
        return reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
    }
private:
    std::vector<unsigned char> storage_;
    bool initialized_ = false;
};

bool drain(HANDLE handle, CapturedOutput& output, bool& eof, ProcessResult& result, ProcessStream stream,
           const ProcessOutputObserver& observer)
{
    std::array<char, 8192> buffer;
    // Limit each sweep so a continuously writable pipe cannot starve cancellation.
    for (unsigned count = 0; count < 8 && !eof; ++count) {
        DWORD available = 0;
        if (!PeekNamedPipe(handle, nullptr, 0, nullptr, &available, nullptr)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) { eof = true; return true; }
            result.status = ProcessStatus::Failed;
            result.message = windows_error("Could not check the process output pipe");
            return false;
        }
        if (!available) return true;
        DWORD read = 0;
        if (!ReadFile(handle, buffer.data(), std::min(available, static_cast<DWORD>(buffer.size())), &read, nullptr)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) { eof = true; return true; }
            result.status = ProcessStatus::Failed;
            result.message = windows_error("Cannot read process pipe");
            return false;
        }
        const bool kept = output.append(buffer.data(), read);
        if (observer)
            observer({stream, std::string_view(buffer.data(), read)});
        if (!kept) {
            result.status = ProcessStatus::OutputLimit;
            result.message = "process output exceeded the configured hard limit";
            return false;
        }
    }
    return true;
}

ProcessResult execute_process(const ProcessCommand& command, const PreparedProcessEnvironment& environment,
                              std::stop_token stop, Clock::time_point deadline, const ProcessOutputObserver& observer,
                              std::optional<ProcessImageIdentity> expected_image)
{
    const auto& executable = command.executable;
    Handle stdout_read, stdout_write, stderr_read, stderr_write;
    if (!pipe(stdout_read, stdout_write) || !pipe(stderr_read, stderr_write))
        return failure(ProcessStatus::Failed, windows_error("Cannot create process pipes"));
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle input(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (input.get() == INVALID_HANDLE_VALUE)
        return failure(ProcessStatus::Failed, windows_error("Cannot open process stdin"));
    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.get()) return failure(ProcessStatus::Failed, windows_error("Cannot create process process job"));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        return failure(ProcessStatus::Failed, windows_error("Cannot configure process process job"));

    HANDLE inherited[] = {input.get(), stdout_write.get(), stderr_write.get()};
    Attributes attributes;
    if (!attributes.initialize(inherited, std::size(inherited)))
        return failure(ProcessStatus::Failed, windows_error("Cannot restrict process inherited handles"));
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = stdout_write.get();
    startup.StartupInfo.hStdError = stderr_write.get();
    startup.lpAttributeList = attributes.get();
    auto command_line = windows_process_command_line(command);
    if (command_line.size() >= 32767)
        return failure(ProcessStatus::InvalidInput, "Encoded Windows process command line exceeds 32766 characters");
    PROCESS_INFORMATION process_info{};
    BOOL launched = FALSE;
    DWORD launch_error = 0;
    {
        // A malformed executable can otherwise open a modal error dialog inside
        // CreateProcessW, before the timeout loop or process job can contain it.
        LaunchErrorMode error_mode;
        if (!error_mode.suppress())
            return failure(ProcessStatus::Failed, windows_error("Cannot suppress process launch error dialogs"));
        launched = CreateProcessW(executable.c_str(), command_line.data(), nullptr, nullptr, TRUE,
                                  CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT |
                                      CREATE_UNICODE_ENVIRONMENT,
                                  environment.custom ? const_cast<wchar_t*>(environment.block.data()) : nullptr,
                                  command.working_directory ? command.working_directory->c_str() : nullptr,
                                  &startup.StartupInfo, &process_info);
        if (!launched) launch_error = GetLastError();
    }
    if (!launched)
        return failure(ProcessStatus::Unavailable, windows_error("Cannot launch configured process executable", launch_error));
    Handle process(process_info.hProcess), thread(process_info.hThread);
    ProcessJob process_job(job.get(), process.get());
    if (!AssignProcessToJobObject(job.get(), process.get())) {
        auto message = windows_error("Cannot contain process process in job");
        if (!process_job.finish()) message += "; process cleanup could not be confirmed";
        return failure(ProcessStatus::Failed, message);
    }
    if (expected_image) {
        std::wstring image_path(32768, L'\0');
        DWORD length = static_cast<DWORD>(image_path.size());
        bool matches = QueryFullProcessImageNameW(process.get(), 0, image_path.data(), &length) != FALSE;
        image_path.resize(length);
        Handle image(matches ? CreateFileW(image_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr) : INVALID_HANDLE_VALUE);
        FILE_ID_INFO identity{};
        matches = matches && image.get() != INVALID_HANDLE_VALUE &&
                  GetFileInformationByHandleEx(image.get(), FileIdInfo, &identity, sizeof(identity));
        if (matches) {
            ProcessImageIdentity observed;
            observed.volume = identity.VolumeSerialNumber;
            std::copy(std::begin(identity.FileId.Identifier), std::end(identity.FileId.Identifier),
                      reinterpret_cast<unsigned char*>(observed.file.data()));
            matches = observed == *expected_image;
        }
        if (!matches) {
            auto result = failure(ProcessStatus::InvalidInput,
                "The launched program could not be matched to the checked program. Review and approve the command again.");
            result.program_check = ProgramCheckFailure::ImageMismatch;
            if (!process_job.finish()) result.message += " Process cleanup could not be confirmed.";
            return result;
        }
    }
    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        auto message = windows_error("Cannot start process process");
        if (!process_job.finish()) message += "; process cleanup could not be confirmed";
        return failure(ProcessStatus::Failed, message);
    }
    thread.reset();
    stdout_write.reset();
    stderr_write.reset();
    input.reset();

    ProcessResult result;
    CapturedOutput captured_stdout(command.stdout_limit, command.output_policy),
        captured_stderr(command.stderr_limit, command.output_policy);
    bool stdout_eof = false, stderr_eof = false;
    bool killed = false, root_exited = false;
    for (;;) {
        if (interrupted(result, stop, deadline) ||
            !drain(stdout_read.get(), captured_stdout, stdout_eof, result, ProcessStream::Stdout, observer) ||
            !drain(stderr_read.get(), captured_stderr, stderr_eof, result, ProcessStream::Stderr, observer)) {
            killed = true;
            break;
        }
        const auto state = WaitForSingleObject(process.get(), 0);
        if (state == WAIT_OBJECT_0) { root_exited = true; break; }
        if (state == WAIT_FAILED) {
            result = failure(ProcessStatus::Failed, windows_error("Cannot wait for process process"));
            killed = true;
            break;
        }
        std::this_thread::sleep_for(1ms);
    }
    // Also kill descendants on ordinary root exit; they must not retain pipes or outlive a job.
    if (!process_job.finish()) {
        result.status = ProcessStatus::Failed;
        result.message = "process process cleanup could not be confirmed within the 2-second grace period";
        finish_output(result, captured_stdout, captured_stderr);
        return result;
    }
    if (root_exited && !killed) {
        while (!stdout_eof || !stderr_eof) {
            if (interrupted(result, stop, deadline) ||
                !drain(stdout_read.get(), captured_stdout, stdout_eof, result, ProcessStream::Stdout, observer) ||
                !drain(stderr_read.get(), captured_stderr, stderr_eof, result, ProcessStream::Stderr, observer)) {
                killed = true;
                break;
            }
            if (!stdout_eof || !stderr_eof) std::this_thread::sleep_for(1ms);
        }
    }
    DWORD exit_code = 0;
    if (GetExitCodeProcess(process.get(), &exit_code)) {
        result.exit_code = static_cast<int>(exit_code);
        if (!killed) completed(result, static_cast<int>(exit_code));
    } else if (!killed) {
        result.status = ProcessStatus::Failed;
        result.message = windows_error("Cannot obtain process exit code");
    }
    // Closing the job ensures descendants are terminated even on all failure paths.
    finish_output(result, captured_stdout, captured_stderr);
    return result;
}
#else
class Descriptor {
public:
    Descriptor() = default;
    explicit Descriptor(int value) : value_(value) {}
    ~Descriptor() { reset(); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    int get() const { return value_; }
    void reset(int value = -1) { if (value_ >= 0) close(value_); value_ = value; }
private:
    int value_ = -1;
};

bool pipe(Descriptor& read, Descriptor& write)
{
    int descriptors[2];
#if defined(__linux__)
    if (pipe2(descriptors, O_CLOEXEC) != 0) return false;
#else
    if (::pipe(descriptors) != 0) return false;
#endif
    // Keep pipe descriptors away from stdio even if the host has closed its own stdio.
    for (unsigned i = 0; i < 2; ++i) {
        if (descriptors[i] <= STDERR_FILENO) {
            const int replacement = fcntl(descriptors[i], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
            close(descriptors[i]);
            descriptors[i] = replacement;
        }
    }
    read.reset(descriptors[0]);
    write.reset(descriptors[1]);
    return descriptors[0] >= 0 && descriptors[1] >= 0
        && fcntl(read.get(), F_SETFD, FD_CLOEXEC) == 0
        && fcntl(write.get(), F_SETFD, FD_CLOEXEC) == 0
        && fcntl(read.get(), F_SETFL, O_NONBLOCK) == 0;
}

class ProcessGroup {
public:
    explicit ProcessGroup(pid_t pid) : pid_(pid) {}
    ~ProcessGroup()
    {
        if (pid_ < 0) return;
        kill(-pid_, SIGKILL);
        int status = 0;
        while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
    }
    void reaped() { pid_ = -1; }
private:
    pid_t pid_;
};

class SpawnActions {
public:
    SpawnActions() : error(posix_spawn_file_actions_init(&value)) {}
    ~SpawnActions() { if (!error) posix_spawn_file_actions_destroy(&value); }
    posix_spawn_file_actions_t value{};
    int error;
};
class SpawnAttributes {
public:
    SpawnAttributes() : error(posix_spawnattr_init(&value)) {}
    ~SpawnAttributes() { if (!error) posix_spawnattr_destroy(&value); }
    posix_spawnattr_t value{};
    int error;
};

bool drain(int descriptor, CapturedOutput& output, bool& eof, ProcessResult& result, ProcessStream stream,
           const ProcessOutputObserver& observer)
{
    std::array<char, 8192> buffer;
    for (unsigned count = 0; count < 8 && !eof; ++count) {
        const auto size = read(descriptor, buffer.data(), buffer.size());
        if (size == 0) { eof = true; return true; }
        if (size < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
            if (errno == EINTR) continue;
            result.status = ProcessStatus::Failed;
            result.message = "Cannot read process pipe";
            return false;
        }
        const bool kept = output.append(buffer.data(), static_cast<std::size_t>(size));
        if (observer)
            observer({stream, std::string_view(buffer.data(), static_cast<std::size_t>(size))});
        if (!kept) {
            result.status = ProcessStatus::OutputLimit;
            result.message = "process output exceeded the configured hard limit";
            return false;
        }
    }
    return true;
}

ProcessResult execute_process(const ProcessCommand& command, const PreparedProcessEnvironment& environment,
                              std::stop_token stop, Clock::time_point deadline, const ProcessOutputObserver& observer,
                              std::optional<ProcessImageIdentity> expected_image)
{
    (void)expected_image;
    const auto& executable = command.executable;
    Descriptor stdout_read, stdout_write, stderr_read, stderr_write;
    if (!pipe(stdout_read, stdout_write) || !pipe(stderr_read, stderr_write))
        return failure(ProcessStatus::Failed, "Cannot create process pipes");
    SpawnActions actions;
    SpawnAttributes attributes;
    if (actions.error || attributes.error)
        return failure(ProcessStatus::Failed, "Cannot initialize process spawn controls");
    if (posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        || posix_spawn_file_actions_adddup2(&actions.value, stdout_write.get(), STDOUT_FILENO)
        || posix_spawn_file_actions_adddup2(&actions.value, stderr_write.get(), STDERR_FILENO)
        || posix_spawn_file_actions_addclose(&actions.value, stdout_read.get())
        || posix_spawn_file_actions_addclose(&actions.value, stdout_write.get())
        || posix_spawn_file_actions_addclose(&actions.value, stderr_read.get())
        || posix_spawn_file_actions_addclose(&actions.value, stderr_write.get()))
        return failure(ProcessStatus::Failed, "Cannot configure process standard streams");
#ifdef __GLIBC__
#if __GLIBC_PREREQ(2, 34)
    if (posix_spawn_file_actions_addclosefrom_np(&actions.value, STDERR_FILENO + 1))
        return failure(ProcessStatus::Failed, "Cannot restrict process inherited descriptors");
#endif
#elif defined(__FreeBSD__)
    if (posix_spawn_file_actions_addclosefrom_np(&actions.value, STDERR_FILENO + 1))
        return failure(ProcessStatus::Failed, "Cannot restrict process inherited descriptors");
#endif
    if (command.working_directory) {
#if defined(DIFFZILLA_HAVE_SPAWN_CHDIR)
        if (posix_spawn_file_actions_addchdir(&actions.value, command.working_directory->c_str()))
            return failure(ProcessStatus::Failed, "Cannot configure child working directory");
#elif defined(DIFFZILLA_HAVE_SPAWN_CHDIR_NP)
        if (posix_spawn_file_actions_addchdir_np(&actions.value, command.working_directory->c_str()))
            return failure(ProcessStatus::Failed, "Cannot configure child working directory");
#else
        return failure(ProcessStatus::Unavailable,
                       "Child working-directory overrides are unavailable on this platform");
#endif
    }
    sigset_t mask, defaults;
    sigemptyset(&mask);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGPIPE);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGINT);
    short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    if (posix_spawnattr_setpgroup(&attributes.value, 0)
        || posix_spawnattr_setsigmask(&attributes.value, &mask)
        || posix_spawnattr_setsigdefault(&attributes.value, &defaults)
        || posix_spawnattr_setflags(&attributes.value, flags))
        return failure(ProcessStatus::Failed, "Cannot configure process process group");

    std::vector<std::string> arguments{executable.native()};
    for (const auto& argument : command.arguments) arguments.push_back(argument.native());
    std::vector<char*> argv;
    for (auto& argument : arguments) argv.push_back(argument.data());
    argv.push_back(nullptr);
    std::vector<char*> envp;
    if (environment.custom) {
        envp.reserve(environment.entries.size() + 1);
        for (const auto& entry : environment.entries)
            envp.push_back(const_cast<char*>(entry.c_str()));
        envp.push_back(nullptr);
    }
    pid_t pid = -1;
    const int error = posix_spawn(&pid, executable.c_str(), &actions.value, &attributes.value, argv.data(),
                                  environment.custom ? envp.data() : environ);
    if (error) return failure(ProcessStatus::Unavailable,
        "Cannot launch configured process executable: " + std::error_code(error, std::generic_category()).message());
    ProcessGroup group(pid);
    stdout_write.reset();
    stderr_write.reset();

    ProcessResult result;
    CapturedOutput captured_stdout(command.stdout_limit, command.output_policy),
        captured_stderr(command.stderr_limit, command.output_policy);
    bool stdout_eof = false, stderr_eof = false, killed = false;
    int status = 0;
    bool root_exited = false;
    for (;;) {
        if (interrupted(result, stop, deadline) ||
            !drain(stdout_read.get(), captured_stdout, stdout_eof, result, ProcessStream::Stdout, observer) ||
            !drain(stderr_read.get(), captured_stderr, stderr_eof, result, ProcessStream::Stderr, observer)) {
            killed = true;
            break;
        }
        // Observe without reaping: its PID/group cannot be reused before descendant cleanup.
        siginfo_t info{};
        if (waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (info.si_pid == pid) { root_exited = true; break; }
        } else if (errno != EINTR) {
            result.status = ProcessStatus::Failed;
            result.message = "Cannot wait for process process";
            killed = true;
            break;
        }
        pollfd streams[] = {{stdout_read.get(), POLLIN, 0}, {stderr_read.get(), POLLIN, 0}};
        poll(streams, 2, 10);
    }
    kill(-pid, SIGKILL);
    // The direct process is always reaped. Descendants remain the OS/parent's reap responsibility.
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    group.reaped();
    if (root_exited && !killed) {
        while (!stdout_eof || !stderr_eof) {
            if (interrupted(result, stop, deadline) ||
                !drain(stdout_read.get(), captured_stdout, stdout_eof, result, ProcessStream::Stdout, observer) ||
                !drain(stderr_read.get(), captured_stderr, stderr_eof, result, ProcessStream::Stderr, observer)) {
                killed = true;
                break;
            }
            if (!stdout_eof || !stderr_eof) std::this_thread::sleep_for(1ms);
        }
    }
    if (waited == pid) {
        const int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        result.exit_code = exit_code;
        if (!killed) completed(result, exit_code);
    } else if (!killed) {
        result.status = ProcessStatus::Failed;
        result.message = "Cannot reap process process";
    }
    finish_output(result, captured_stdout, captured_stderr);
    return result;
}
#endif
} // namespace

#ifdef _WIN32
std::wstring windows_process_command_line(const ProcessCommand& command)
{
    if (command.command_line)
        return *command.command_line;
    auto line = quote(command.executable.native());
    for (const auto& argument : command.arguments) {
        line += L" ";
        line += quote(argument.native());
    }
    return line;
}
#endif

bool ordinary_process_file(const fs::path& path) { return ordinary_absolute_path(path); }
bool process_working_directory_supported() noexcept
{
#if defined(_WIN32) || defined(DIFFZILLA_HAVE_SPAWN_CHDIR) || defined(DIFFZILLA_HAVE_SPAWN_CHDIR_NP)
    return true;
#else
    return false;
#endif
}

ProcessResult run_process(const ProcessCommand& command, std::stop_token stop, Clock::time_point deadline,
                          ProcessOutputObserver observer, std::optional<ProcessImageIdentity> expected_image)
{
    if (verbatim_batch_program(command))
        return failure(ProcessStatus::InvalidInput,
            "For a verbatim command that runs a batch file, set the program to the command interpreter.");
#ifndef _WIN32
    if (expected_image)
        return failure(ProcessStatus::InvalidInput, "Suspended image verification requires Windows");
#endif
    if (!ordinary_absolute_path(command.executable))
        return failure(ProcessStatus::Unavailable, "Use the full path to an existing executable. The path cannot contain links or parent folder steps (..)");
#ifndef _WIN32
    if (access(command.executable.c_str(), X_OK) != 0)
        return failure(ProcessStatus::Unavailable, "Configured executable is not executable");
#endif
    const auto now = Clock::now();
    if (deadline > now && deadline - now > std::chrono::hours(24))
        return failure(ProcessStatus::InvalidInput, "Process deadline must be at most 24 hours away");
    constexpr std::size_t output_limit = 16 * 1024 * 1024;
    if (command.stdout_limit > output_limit || command.stderr_limit > output_limit || command.arguments.size() > 4096)
        return failure(ProcessStatus::InvalidInput, "Process argument or output budget exceeded");
    if (command.command_line) {
#ifdef _WIN32
        const auto& line = *command.command_line;
        if (line.empty() || line.size() >= 32767 || line.find(wchar_t{}) != line.npos || !command.arguments.empty())
            return failure(ProcessStatus::InvalidInput,
                           "A verbatim command needs a nonempty Windows command line without NUL or separate arguments, at most 32766 characters");
#else
        return failure(ProcessStatus::InvalidInput, "Verbatim command lines require Windows");
#endif
    }
    std::size_t size = command.executable.native().size() + 1;
    for (const auto& argument : command.arguments) {
        const auto& value = argument.native();
        if (value.size() > 16384 || size > 16384 - value.size() || value.find(fs::path::value_type{}) != value.npos)
            return failure(ProcessStatus::InvalidInput, "Invalid or oversized process arguments");
        size += value.size();
    }
    if (command.output_policy != ProcessOutputPolicy::HardLimit &&
        command.output_policy != ProcessOutputPolicy::RetainTail)
        return failure(ProcessStatus::InvalidInput, "Invalid process output retention policy");
    if (command.working_directory && !ordinary_absolute_path(*command.working_directory, true))
        return failure(ProcessStatus::InvalidInput,
                       "Use the full path to an existing working folder. The path cannot contain links or parent folder steps (..)");
    if (command.working_directory && !process_working_directory_supported())
        return failure(ProcessStatus::Unavailable,
                       "Child working-directory overrides are unavailable on this platform");
    ProcessResult result;
    if (interrupted(result, stop, deadline)) return result;
    PreparedProcessEnvironment environment;
    if (auto failed = prepare_process_environment(command.environment, environment, stop))
        return std::move(*failed);
    const auto owned = command;
    if (interrupted(result, stop, deadline))
        return result;
    return execute_process(owned, environment, stop, deadline, observer, expected_image);
}

} // namespace diffzilla::detail
