#include "build_command.hpp"
#include "diffzilla/task.hpp"
#include "process_environment.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <mutex>
#include <span>
#include <stdexcept>
#include <type_traits>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::build
{
struct CommandData {
    CommandSpecification specification;
    std::string identity, fingerprint;
    bool program_checked = false;
};
struct CommandGrant {
    std::shared_ptr<const CommandData> command;
    std::string context;
    std::stop_source revoked;
    bool eligible = true;        // guarded by ApprovalState::mutex
    std::size_t active_runs = 0; // accepted calls, including launch preparation
};
struct ApprovalState {
    mutable std::mutex mutex;
    std::vector<std::shared_ptr<CommandGrant>> grants;
};
namespace
{
namespace fs = std::filesystem;
constexpr std::size_t grant_limit = 128;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
void checkpoint(std::stop_token stop)
{
    if (stop.stop_requested())
        throw TaskCancelled{};
}
void absolute_path(const fs::path& path)
{
    need(!path.empty() && path.is_absolute() && path.native().size() <= 16384 &&
             path.native().find(fs::path::value_type{}) == fs::path::string_type::npos,
         "Use absolute paths for the project, executable and working folder. Each must fit within the path length limit");
    for (const auto& component : path)
        need(component != ".." && component != ".", "Build command paths must not contain dot components");
}
bool ordinary_directory(const fs::path& path)
{
    std::error_code error;
    fs::path current = path.root_path();
    for (const auto& component : path.relative_path()) {
        current /= component;
        const auto status = fs::symlink_status(current, error);
        if (error || !fs::is_directory(status) || fs::is_symlink(status))
            return false;
#ifdef _WIN32
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return false;
#endif
    }
    return fs::is_directory(path, error) && !error;
}
void integer(std::string& out, std::uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out.push_back(static_cast<char>((value >> (8 * i)) & 255));
}
void frame(std::string& out, const detail::ProcessString& value)
{
    integer(out, value.size());
    for (const auto unit : value) {
        using U = std::make_unsigned_t<detail::ProcessString::value_type>;
        const auto number = static_cast<U>(unit);
        for (unsigned i = 0; i < sizeof(U); ++i)
            out.push_back(static_cast<char>((number >> (8 * i)) & 255));
    }
}
// Unreadable proposals can be reviewed, but cannot authorize a launch.
std::string program_digest(const fs::path& program, std::stop_token stop)
{
    std::ifstream in(program, std::ios::binary);
    if (!in) return "unreadable";
    detail::Sha256 hash;
    std::array<char, 65536> buffer{};
    while (in) {
        checkpoint(stop);
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (!got) break;
        hash.update(std::as_bytes(std::span{buffer.data(), got}));
    }
    if (in.bad()) return "unreadable";
    return hash.finish();
}
std::string identity(const CommandSpecification& specification)
{
#ifdef _WIN32
    std::string out = "diffzilla/local-build-command/windows/v1";
#else
    std::string out = "diffzilla/local-build-command/posix/v1";
#endif
    const auto& command = specification.process;
    if (command.command_line) {
        out.back() = '3';
        frame(out, *command.command_line);
        integer(out, command.environment.snapshot != nullptr);
        if (command.environment.snapshot) {
            integer(out, command.environment.snapshot->encoded().size());
            out += command.environment.snapshot->encoded();
        }
    } else if (command.environment.snapshot) {
        out.back() = '2'; // A captured environment without a command line; v1 has neither.
        integer(out, command.environment.snapshot->encoded().size());
        out += command.environment.snapshot->encoded();
    }
    frame(out, specification.project_root.native());
    frame(out, command.executable.native());
    frame(out, command.working_directory->native());
    integer(out, command.arguments.size());
    for (const auto& argument : command.arguments)
        frame(out, argument.native());
    integer(out, command.environment.inherit);
    integer(out, command.environment.variables.size());
    for (const auto& variable : command.environment.variables) {
        frame(out, variable.name);
        integer(out, variable.value.has_value());
        if (variable.value)
            frame(out, *variable.value);
    }
    integer(out, command.stdout_limit);
    integer(out, command.stderr_limit);
    integer(out, static_cast<unsigned>(command.output_policy));
    return out;
}
void discard_inactive_grants(ApprovalState& state)
{
    std::erase_if(state.grants, [](const auto& grant) { return !grant->eligible && !grant->active_runs; });
}
struct RunningApproval {
    std::shared_ptr<ApprovalState> state;
    std::shared_ptr<CommandGrant> grant;
    ~RunningApproval()
    {
        std::lock_guard lock(state->mutex);
        --grant->active_runs;
        discard_inactive_grants(*state);
    }
};
detail::ProcessResult refusal(const char* message)
{
    detail::ProcessResult result;
    result.status = detail::ProcessStatus::InvalidInput;
    result.message = message;
    return result;
}
} // namespace
CommandProposal::CommandProposal(std::shared_ptr<const CommandData> data) : data_(std::move(data)) {}
const CommandSpecification& CommandProposal::specification() const noexcept { return data_->specification; }
const std::string& CommandProposal::fingerprint() const noexcept { return data_->fingerprint; }
const std::string& CommandProposal::configuration_key() const noexcept { return data_->identity; }
CommandProposal propose_command(CommandSpecification specification, std::stop_token stop)
{
    checkpoint(stop);
    auto& command = specification.process;
    absolute_path(specification.project_root);
    absolute_path(command.executable);
    need(command.working_directory.has_value(), "Set the build's working folder");
    absolute_path(*command.working_directory);
    need(command.arguments.size() <= 4096, "Build command argument count exceeds the process budget");
    if (command.command_line) {
#ifdef _WIN32
        auto name = command.executable.filename().native();
        while (!name.empty() && (name.back() == L'.' || name.back() == L' ')) name.pop_back();
        for (auto& c : name) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        need(!name.ends_with(L".bat") && !name.ends_with(L".cmd"),
             "For a verbatim command that runs a batch file, set the program to the command interpreter.");
        const auto& line = *command.command_line;
        need(!line.empty() && line.size() < 32767 && line.find(wchar_t{}) == line.npos && command.arguments.empty(),
             "A verbatim command needs a nonempty Windows command line without NUL or separate arguments, at most 32766 characters");
#else
        throw std::invalid_argument("Verbatim command lines require Windows");
#endif
    }
    std::size_t size = command.executable.native().size() + 1;
    for (const auto& argument : command.arguments) {
        checkpoint(stop);
        const auto& value = argument.native();
        need(value.size() <= 16384 && size <= 16384 - value.size() && value.find(fs::path::value_type{}) == value.npos,
             "Build command arguments exceed the process budget or contain NUL");
        size += value.size();
    }
    need(command.stdout_limit <= 16 * 1024 * 1024 && command.stderr_limit <= 16 * 1024 * 1024,
         "Build command output exceeds the process budget");
    need(command.output_policy == detail::ProcessOutputPolicy::HardLimit ||
             command.output_policy == detail::ProcessOutputPolicy::RetainTail,
         "Build command has an invalid output policy");
    detail::PreparedProcessEnvironment environment;
    if (auto error = detail::prepare_process_environment(command.environment, environment, stop)) {
        checkpoint(stop);
        throw std::invalid_argument(error->message);
    }
    checkpoint(stop);
    auto staged = std::make_shared<CommandData>();
    staged->specification = std::move(specification);
    staged->identity = identity(staged->specification);
    detail::Sha256 hash;
    hash.update(staged->identity);
    // An approval covers the program's bytes too, so a program replaced in place (a pull, a rebuild) asks again.
    // Headers and other files the program reads are not covered.
    hash.update("\nprogram-sha256\n");
    const auto program = program_digest(staged->specification.process.executable, stop);
    staged->program_checked = program != "unreadable";
    hash.update(program);
    staged->fingerprint = hash.finish();
    return CommandProposal(std::move(staged));
}
CommandApproval::CommandApproval(std::shared_ptr<ApprovalState> owner, std::shared_ptr<CommandGrant> grant)
    : owner_(std::move(owner)), grant_(std::move(grant))
{
}
LocalCommandApprovals::LocalCommandApprovals() : state_(std::make_shared<ApprovalState>()) {}
LocalCommandApprovals::~LocalCommandApprovals() { revoke_all(); }
CommandApproval LocalCommandApprovals::approve(const CommandProposal& proposal, std::string_view context)
{
    need(context.size() <= 4096, "Local command approval context exceeds its budget");
    std::lock_guard lock(state_->mutex);
    std::erase_if(state_->grants, [](const auto& grant) { return grant->active_runs == 0 && grant.use_count() == 1; });
    for (const auto& grant : state_->grants) {
        if (grant->context != context || grant->command->fingerprint != proposal.fingerprint())
            continue;
        need(grant->command->identity == proposal.data_->identity, "Build command fingerprint collision");
        if (grant->eligible)
            return CommandApproval(state_, grant);
    }
    need(state_->grants.size() < grant_limit, "Local command approval budget exceeded");
    auto grant = std::make_shared<CommandGrant>();
    grant->command = proposal.data_;
    grant->context = context;
    state_->grants.push_back(grant);
    return CommandApproval(state_, std::move(grant));
}
bool LocalCommandApprovals::approved(const CommandProposal& proposal, const CommandApproval* approval) const
{
    if (!approval || approval->owner_.lock() != state_ || !approval->grant_)
        return false;
    std::lock_guard lock(state_->mutex);
    const auto found = std::find(state_->grants.begin(), state_->grants.end(), approval->grant_);
    return found != state_->grants.end() && (*found)->eligible &&
           (*found)->command->fingerprint == proposal.fingerprint() &&
           (*found)->command->identity == proposal.data_->identity && !(*found)->revoked.stop_requested();
}
void LocalCommandApprovals::invalidate(const CommandProposal& proposal, std::string_view context)
{
    std::lock_guard lock(state_->mutex);
    for (const auto& grant : state_->grants)
        if (grant->context == context && grant->command->fingerprint == proposal.fingerprint() &&
            grant->command->identity == proposal.data_->identity)
            grant->eligible = false;
    discard_inactive_grants(*state_);
}
void LocalCommandApprovals::invalidate_all()
{
    std::lock_guard lock(state_->mutex);
    for (const auto& grant : state_->grants)
        grant->eligible = false;
    discard_inactive_grants(*state_);
}
bool LocalCommandApprovals::has_active_runs() const
{
    std::lock_guard lock(state_->mutex);
    return std::any_of(state_->grants.begin(), state_->grants.end(),
                       [](const auto& grant) { return grant->active_runs != 0; });
}
void LocalCommandApprovals::revoke(const CommandProposal& proposal)
{
    // A replacement grant can coexist with a retired accepted run of the same
    // command. Detach the entire matching set atomically, without allocating.
    std::array<std::shared_ptr<CommandGrant>, grant_limit> revoked;
    std::size_t count = 0;
    {
        std::lock_guard lock(state_->mutex);
        std::erase_if(state_->grants, [&](const auto& grant) {
            if (grant->command->fingerprint != proposal.fingerprint() ||
                grant->command->identity != proposal.data_->identity)
                return false;
            revoked[count++] = grant;
            return true;
        });
    }
    for (std::size_t i = 0; i < count; ++i)
        revoked[i]->revoked.request_stop();
}
void LocalCommandApprovals::revoke_all()
{
    std::vector<std::shared_ptr<CommandGrant>> revoked;
    {
        std::lock_guard lock(state_->mutex);
        revoked.swap(state_->grants);
    }
    for (const auto& grant : revoked) {
        grant->revoked.request_stop();
    }
}
detail::ProcessResult LocalCommandApprovals::run(const CommandProposal& input, const CommandApproval* approval,
                                                 std::stop_token stop, std::chrono::steady_clock::time_point deadline,
                                                 detail::ProcessOutputObserver observer, CommandPreparation preparation,
                                                 CommandCompletion completion)
{
    const auto proposal = input; // Preparation callbacks cannot replace the authorized handle.
    if (!approval || approval->owner_.lock() != state_ || !approval->grant_)
        return refusal("Approve this build configuration on this machine before running it");
    const auto grant = approval->grant_;
    {
        std::lock_guard lock(state_->mutex);
        const auto found = std::find(state_->grants.begin(), state_->grants.end(), grant);
        if (found == state_->grants.end() || !grant->eligible || grant->revoked.stop_requested() ||
            grant->command->fingerprint != proposal.fingerprint() ||
            grant->command->identity != proposal.data_->identity)
            return refusal("Approve this build configuration on this machine before running it");
        ++grant->active_runs;
    }
    // Registration and authorization share one lock. Invalidation can retire
    // this accepted call; explicit revocation remains attached through launch.
    RunningApproval running{state_, grant};
    std::stop_source combined;
    std::stop_callback caller(stop, [&] { combined.request_stop(); });
    std::stop_callback revoked(grant->revoked.get_token(), [&] { combined.request_stop(); });
    if (!ordinary_directory(proposal.specification().project_root))
        return refusal("Approved build project root is no longer available");
    if (preparation) {
        if (combined.stop_requested()) {
            auto result = refusal("Approved build was cancelled before preparation");
            result.status = detail::ProcessStatus::Cancelled;
            return result;
        }
        if (deadline <= std::chrono::steady_clock::now()) {
            auto result = refusal("Approved build deadline expired before preparation");
            result.status = detail::ProcessStatus::TimedOut;
            return result;
        }
        if (auto problem = preparation(combined.get_token(), deadline))
            return std::move(*problem);
        if (!ordinary_directory(proposal.specification().project_root))
            return refusal("Approved build project root is no longer available");
    }
    if (combined.stop_requested()) {
        auto result = refusal("Process cancelled");
        result.status = detail::ProcessStatus::Cancelled;
        return result;
    }
    if (deadline <= std::chrono::steady_clock::now()) {
        auto result = refusal("Process timed out");
        result.status = detail::ProcessStatus::TimedOut;
        return result;
    }
    const auto program_refusal = [](const char* message, detail::ProgramCheckFailure reason) {
        auto result = refusal(message);
        result.program_check = reason;
        return result;
    };
    constexpr auto unavailable =
        "The program cannot be checked before building. Choose an available program and approve the command again.";
    const auto& executable = proposal.specification().process.executable;
    if (!proposal.data_->program_checked || !detail::ordinary_process_file(executable))
        return program_refusal(unavailable, detail::ProgramCheckFailure::Unavailable);
    std::optional<detail::ProcessImageIdentity> expected_image;
#ifdef _WIN32
    // Keep the checked file from being written or replaced until process cleanup.
    struct ProgramRead {
        HANDLE handle;
        ~ProgramRead() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } pinned{CreateFileW(executable.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (pinned.handle == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        if (error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION)
            return program_refusal("The program is in use by another process. Close it and build again.",
                                   detail::ProgramCheckFailure::InUse);
        return program_refusal(unavailable, detail::ProgramCheckFailure::Unavailable);
    }
    BY_HANDLE_FILE_INFORMATION info{};
    FILE_ID_INFO file_id{};
    if (!GetFileInformationByHandle(pinned.handle, &info) ||
        !GetFileInformationByHandleEx(pinned.handle, FileIdInfo, &file_id, sizeof(file_id)) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        return program_refusal(unavailable, detail::ProgramCheckFailure::Unavailable);
    expected_image.emplace();
    expected_image->volume = file_id.VolumeSerialNumber;
    std::copy(std::begin(file_id.FileId.Identifier), std::end(file_id.FileId.Identifier),
              reinterpret_cast<unsigned char*>(expected_image->file.data()));
#endif
    try {
        std::string digest;
#ifdef _WIN32
        detail::Sha256 bytes;
        std::array<std::byte, 65536> buffer{};
        for (;;) {
            checkpoint(combined.get_token());
            DWORD got = 0;
            if (!ReadFile(pinned.handle, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr))
                return program_refusal(unavailable, detail::ProgramCheckFailure::Unavailable);
            if (!got) break;
            bytes.update(std::span{buffer.data(), static_cast<std::size_t>(got)});
        }
        digest = bytes.finish();
#else
        digest = program_digest(executable, combined.get_token());
        if (digest == "unreadable")
            return program_refusal(unavailable, detail::ProgramCheckFailure::Unavailable);
#endif
        detail::Sha256 current;
        current.update(proposal.data_->identity);
        current.update("\nprogram-sha256\n");
        current.update(digest);
        if (current.finish() != proposal.fingerprint())
            return program_refusal("The program changed since you approved it. Review and approve the command again.",
                                   detail::ProgramCheckFailure::Changed);
    } catch (const TaskCancelled&) {
        auto result = refusal("Process cancelled");
        result.status = detail::ProcessStatus::Cancelled;
        return result;
    }
    auto result =
        detail::run_process(proposal.specification().process, combined.get_token(), deadline, std::move(observer), expected_image);
    if (completion)
        if (auto replacement = completion(result, combined.get_token(), deadline))
            return std::move(*replacement);
    return result;
}
} // namespace diffzilla::build
