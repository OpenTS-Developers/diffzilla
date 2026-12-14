#include "project_transaction.hpp"
#include "sha256.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/project.hpp"

#include "portable_path.hpp"
#include "diffzilla/image.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iterator>
#include <cstdio>
#include <fstream>
#include <limits>
#include <random>
#include <set>
#include <system_error>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "path_inspection.hpp"

#ifdef _WIN32
#include <RestartManager.h>
#endif

namespace diffzilla::detail {
namespace {
namespace fs = std::filesystem;
constexpr std::string_view journal_magic = "DIFFZILLA-TRANSACTION-1\n";
constexpr std::string_view staging_magic = "DIFFZILLA-STAGING-1\n";
constexpr std::string_view rollback_magic = "DIFFZILLA-ROLLBACK-1\n";

[[noreturn]] void fail(std::string_view message)
{
    throw ValidationError("project transaction: " + std::string(message));
}
struct Conflict : ValidationError {
    explicit Conflict(std::string_view message)
        : ValidationError("project transaction conflict: " + std::string(message)) {}
};
void require(bool condition, std::string_view message)
{
    if (!condition) fail(message);
}
fs::path native_path(std::string_view value)
{
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
std::string path_text(const fs::path& path)
{
    const auto value = path.generic_u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}
bool path_exists(const fs::path& path)
{
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (error == std::errc::no_such_file_or_directory) return false;
    if (error) fail("cannot check " + path_text(path) + ": " + error.message());
    return fs::exists(status);
}
void no_link(const fs::path& path)
{
#ifdef _WIN32
    if (has_non_reparse_attributes(path)) return;
#endif
    if (!path_exists(path)) return;
    if (fs::is_symlink(fs::symlink_status(path))) fail("symlinks are not supported: " + path_text(path));
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) fail("cannot read path attributes");
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) fail("reparse points are not supported: " + path_text(path));
#endif
}
void checked_directory(const fs::path& path, bool create)
{
    no_link(path);
    if (!path_exists(path) && create) {
        fs::create_directory(path);
        no_link(path);
    }
    require(fs::is_directory(path), "expected an existing directory: " + path_text(path));
}
void check_tree(const fs::path& path)
{
    no_link(path);
    for (const auto& item : fs::recursive_directory_iterator(path)) no_link(item.path());
}
void admission_progress(const NativeTaskControl* control, std::string_view phase, std::size_t visited)
{
    task_progress(control, phase, visited);
}
void preflight(const fs::path& root, const NativeTaskControl* admission, const SnapshotRefreshObserver* observer)
{
    std::size_t visited = 0;
    admission_progress(admission, "transaction-preflight", visited);
    const auto io_root = physical_path(root);
    checked_directory(io_root, false);
    for (fs::recursive_directory_iterator item(io_root), end; item != end; ++item) {
        const auto relative = item->path().lexically_relative(io_root);
        const auto first = path_text(*relative.begin());
        if (first == ".git" || first == ".local" || first == "out") {
            if (item->is_directory()) item.disable_recursion_pending();
            continue;
        }
        no_link(item->path());
        if (observer && observer->entry) observer->entry(*item);
        admission_progress(admission, "transaction-preflight", ++visited);
    }
    if (observer && observer->complete) observer->complete();
    admission_progress(admission, "transaction-admission", visited);
}
void validate_relative(std::string_view path)
{
    const auto error = portable_path_error(path);
    if (!error.empty()) fail(error);
    auto first = std::string(path.substr(0, path.find('/')));
    for (auto& character : first) if (character >= 'A' && character <= 'Z') character += 'a' - 'A';
    if (first == ".git" || first == ".local" || first == "out" || first.starts_with(".diffzilla"))
        fail("transaction changes cannot target internal or ignored paths");
}
fs::path checked_target(const fs::path& root, std::string_view relative, bool create_parents)
{
    validate_relative(relative);
    const auto path = native_path(relative);
    auto current = root;
    for (auto item = path.begin(); item != path.end(); ++item) {
        current /= *item;
        no_link(current);
        if (std::next(item) != path.end()) {
            if (path_exists(current)) checked_directory(current, false);
            else if (create_parents) checked_directory(current, true);
        }
    }
    if (path_exists(current)) require(fs::is_regular_file(current), "metadata target is not a regular file");
    return current;
}
std::string read_file(const fs::path& path)
{
    no_link(path);
    require(fs::is_regular_file(path), "expected a regular transaction file");
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    require(static_cast<bool>(input), "cannot open transaction file");
    const auto length = input.tellg();
    require(length >= 0, "cannot determine transaction file size");
    const auto size = static_cast<std::uint64_t>(length);
    require(size <= std::string{}.max_size()
            && size <= static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max()), "transaction file is too large");
    std::string bytes(static_cast<std::size_t>(size), '\0');
    input.seekg(0);
    if (size) input.read(bytes.data(), static_cast<std::streamsize>(size));
    require(static_cast<bool>(input) && input.peek() == std::char_traits<char>::eof(), "transaction file changed while reading");
    return bytes;
}
std::optional<std::string> read_optional(const fs::path& path)
{
    return path_exists(path) ? std::optional<std::string>{read_file(path)} : std::nullopt;
}
#ifdef _WIN32
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
#else
struct Handle {
    int value = -1;
    ~Handle() { if (value >= 0) ::close(value); }
};
#endif
void flush_directory(const fs::path& path)
{
#ifndef _WIN32
    Handle handle{::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    require(handle.value >= 0 && ::fsync(handle.value) == 0, "cannot flush transaction directory");
#else
    (void)path; // Windows files are flushed before write-through publication.
#endif
}
void write_new(const fs::path& path, std::string_view bytes)
{
    no_link(path.parent_path());
#ifdef _WIN32
    Handle handle{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr)};
    require(handle.value != INVALID_HANDLE_VALUE, "cannot create transaction file");
    while (!bytes.empty()) {
        const auto size = static_cast<DWORD>(std::min(bytes.size(), static_cast<std::size_t>(MAXDWORD)));
        DWORD written = 0;
        require(WriteFile(handle.value, bytes.data(), size, &written, nullptr) && written == size,
                "cannot write complete transaction file");
        bytes.remove_prefix(written);
    }
    require(FlushFileBuffers(handle.value) != 0, "cannot flush transaction file");
#else
    Handle handle{::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    require(handle.value >= 0, "cannot create transaction file");
    while (!bytes.empty()) {
        const auto written = ::write(handle.value, bytes.data(), bytes.size());
        if (written < 0 && errno == EINTR) continue;
        require(written > 0, "cannot write transaction file");
        bytes.remove_prefix(static_cast<std::size_t>(written));
    }
    require(::fsync(handle.value) == 0, "cannot flush transaction file");
#endif
}
enum class PublicationOperation {
    ApplyMetadata, RollbackMetadata, ActivateJournal, PublishHistory, ActivateRollback, RetireJournal
};
std::string_view publication_name(PublicationOperation operation)
{
    switch (operation) {
    case PublicationOperation::ApplyMetadata: return "apply-metadata";
    case PublicationOperation::RollbackMetadata: return "rollback-metadata";
    case PublicationOperation::ActivateJournal: return "activate-journal";
    case PublicationOperation::PublishHistory: return "publish-history";
    case PublicationOperation::ActivateRollback: return "activate-rollback";
    case PublicationOperation::RetireJournal: return "retire-journal";
    }
    return "unknown";
}
struct PublicationFailure final : ValidationError { using ValidationError::ValidationError; };
[[noreturn]] void publication_failure(std::uint64_t error, PublicationOperation operation,
                                      bool replace, std::optional<std::size_t> entry, std::string_view holders = {})
{
    // Only fixed operation names, an entry ordinal and the names and IDs of
    // processes using the moved files leave this boundary. Do not disclose
    // physical paths or allocate diagnostic text on successful moves.
    auto message = "project transaction: atomic publication failed: " + std::to_string(error)
        + "; operation=" + std::string(publication_name(operation)) + "; replace=" + (replace ? "1" : "0");
    if (entry) message += "; entry=" + std::to_string(*entry);
    if (!holders.empty()) message += "; holders=" + std::string(holders);
    throw PublicationFailure(message);
}
#ifdef _WIN32
// Processes that Restart Manager reports using the files of a refused move
// (the files under a moved directory, or the moved file and its target), as
// "name(pid)" entries, "none", or "unavailable". Bounded to 64 files and eight
// processes. A handle on a directory itself is not reported.
std::string move_holders(const fs::path& source, const fs::path& target) noexcept
{
    try {
        std::vector<std::wstring> files;
        std::error_code error;
        if (fs::is_directory(source, error)) {
            for (fs::recursive_directory_iterator item(source, error), end; !error && item != end && files.size() < 64;
                 item.increment(error)) {
                if (item->is_regular_file(error)) files.push_back(item->path().wstring());
            }
        } else {
            files.push_back(source.wstring());
            if (fs::exists(target, error)) files.push_back(target.wstring());
        }
        if (files.empty()) return "none";
        DWORD session = 0;
        WCHAR key[CCH_RM_SESSION_KEY + 1]{};
        if (RmStartSession(&session, 0, key) != ERROR_SUCCESS) return "unavailable";
        std::string result = "unavailable";
        std::vector<LPCWSTR> names;
        for (const auto& file : files) names.push_back(file.c_str());
        if (RmRegisterResources(session, static_cast<UINT>(names.size()), names.data(), 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
            RM_PROCESS_INFO processes[8]{};
            UINT needed = 0, count = 8;
            DWORD reasons = 0;
            const auto status = RmGetList(session, &needed, &count, processes, &reasons);
            if (status == ERROR_SUCCESS || status == ERROR_MORE_DATA) {
                result = count ? std::string{} : std::string("none");
                for (UINT index = 0; index < count; ++index) {
                    const auto* name = processes[index].strAppName;
                    const auto length = WideCharToMultiByte(CP_UTF8, 0, name, -1, nullptr, 0, nullptr, nullptr);
                    std::string text(length > 1 ? static_cast<std::size_t>(length - 1) : 0, '\0');
                    if (length > 1) WideCharToMultiByte(CP_UTF8, 0, name, -1, text.data(), length, nullptr, nullptr);
                    if (!result.empty()) result += ',';
                    result += text + "(" + std::to_string(processes[index].Process.dwProcessId) + ")";
                }
                if (needed > count) result += ",+" + std::to_string(needed - count);
            }
        }
        RmEndSession(session);
        return result;
    } catch (...) {
        return "unavailable";
    }
}
#endif
std::string publication_context(const std::exception_ptr& failure)
{
    try { std::rethrow_exception(failure); }
    catch (const PublicationFailure& error) { return error.what(); }
    catch (...) { return {}; }
}
void move_file(const fs::path& source, const fs::path& target, bool replace,
               PublicationOperation operation, std::optional<std::size_t> entry = {})
{
#ifdef _WIN32
    if (!MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0))) {
        const auto error = GetLastError();
        // Access and sharing refusals record who was using the moved files.
        const auto holders = error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION
            ? move_holders(source, target) : std::string{};
        publication_failure(error, operation, replace, entry, holders);
    }
#elif defined(__linux__)
    const auto result = replace ? ::rename(source.c_str(), target.c_str())
        : static_cast<int>(::syscall(SYS_renameat2, AT_FDCWD, source.c_str(), AT_FDCWD, target.c_str(), 1u));
    if (result != 0) {
        const auto error = errno;
        publication_failure(static_cast<std::uint64_t>(error), operation, replace, entry);
    }
#else
    fail("atomic transactions are unsupported on this host");
#endif
    flush_directory(target.parent_path());
    if (source.parent_path() != target.parent_path()) flush_directory(source.parent_path());
}

void remove_file(const fs::path& path)
{
    no_link(path);
    std::error_code error;
    const auto removed = fs::remove(path, error);
    if (error || !removed) fail("cannot remove transaction file: " + error.message());
    flush_directory(path.parent_path());
}
void remove_owned_directory(const fs::path& path, const fs::path& parent)
{
    require(fs::weakly_canonical(path).parent_path() == fs::weakly_canonical(parent), "unsafe transaction cleanup path");
    check_tree(path);
    fs::remove_all(path);
    flush_directory(parent);
}
void append_u64(std::string& output, std::uint64_t value)
{
    for (unsigned index = 0; index < 8; ++index) output += static_cast<char>(value >> (index * 8));
}
void append_string(std::string& output, std::string_view value)
{
    append_u64(output, value.size());
    output += value;
}
bool digest_valid(std::string_view value)
{
    return value.size() == 64 && std::ranges::all_of(value, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
std::string encode_manifest(const TransactionReceipt& receipt)
{
    std::string result(journal_magic);
    append_string(result, receipt.before_digest);
    append_string(result, receipt.after_digest);
    append_u64(result, receipt.changes.size());
    for (const auto& change : receipt.changes) {
        append_string(result, change.path);
        for (const auto* value : {&change.before, &change.after}) {
            result += static_cast<char>(value->has_value());
            if (*value) {
                append_u64(result, (*value)->size());
                append_string(result, sha256(**value));
            }
        }
    }
    return result;
}
fs::path blob_path(const fs::path& directory, std::size_t index, bool after)
{
    return directory / (after ? "after" : "before") / (std::to_string(index) + ".bin");
}
struct Decoder {
    std::string_view remaining;
    std::uint64_t integer()
    {
        if (remaining.size() < 8) throw Conflict("truncated journal integer");
        std::uint64_t value = 0;
        for (unsigned i = 0; i < 8; ++i) value |= std::uint64_t{static_cast<unsigned char>(remaining[i])} << (8 * i);
        remaining.remove_prefix(8);
        return value;
    }
    std::string string()
    {
        const auto size = integer();
        if (size > remaining.size()) throw Conflict("truncated journal string");
        std::string value(remaining.substr(0, static_cast<std::size_t>(size)));
        remaining.remove_prefix(static_cast<std::size_t>(size));
        return value;
    }
    bool present()
    {
        if (remaining.empty() || (remaining.front() != 0 && remaining.front() != 1)) throw Conflict("invalid journal presence flag");
        const bool value = remaining.front() != 0;
        remaining.remove_prefix(1);
        return value;
    }
};
// A receipt is an installed history entry; anything else is the pending journal of an unfinished save.
TransactionReceipt read_plan(const fs::path& directory, bool history = false)
{
    check_tree(directory);
    const auto manifest = read_file(directory / "manifest.bin");
    if (!manifest.starts_with(journal_magic))
        throw Conflict(history
            ? "the undo receipt " + path_text(logical_path(directory)) + " was not written by this version of the program, so this "
              "version cannot undo that change. Undo it with the version that wrote it, or remove the folder to give "
              "up undoing it"
            : "the pending save journal " + path_text(logical_path(directory)) + " was not written by this version of the program, "
              "so this version cannot finish or roll back that save. Finish or roll it back with the version that "
              "wrote it, or remove the folder to abandon the save; files that save already replaced are unchanged");
    Decoder decoder{std::string_view(manifest).substr(journal_magic.size())};
    TransactionReceipt receipt{sha256(manifest), decoder.string(), decoder.string(), {}};
    if (!digest_valid(receipt.before_digest) || !digest_valid(receipt.after_digest)) throw Conflict("invalid journal snapshot digest");
    const auto count = decoder.integer();
    if (count > decoder.remaining.size()) throw Conflict("invalid journal record count");
    std::set<std::string, PortablePathLess> paths;
    for (std::uint64_t index = 0; index < count; ++index) {
        FileChange change{decoder.string(), {}, {}};
        validate_relative(change.path);
        if (!paths.insert(change.path).second) throw Conflict("duplicate journal path");
        for (bool after : {false, true}) {
            if (!decoder.present()) continue;
            const auto size = decoder.integer();
            const auto digest = decoder.string();
            auto data = read_file(blob_path(directory, static_cast<std::size_t>(index), after));
            if (data.size() != size || !digest_valid(digest) || sha256(data) != digest) throw Conflict("journal backup or staged bytes differ");
            (after ? change.after : change.before) = std::move(data);
        }
        if (change.before == change.after) throw Conflict("journal contains an unchanged file");
        receipt.changes.push_back(std::move(change));
    }
    if (!decoder.remaining.empty() || !std::ranges::is_sorted(receipt.changes, {}, &FileChange::path)
        || encode_manifest(receipt) != manifest) throw Conflict("noncanonical journal manifest");
    return receipt;
}
std::optional<std::string> value_at(const ProjectFiles& files, const std::string& path)
{
    const auto found = files.find(path);
    return found == files.end() ? std::nullopt : std::optional<std::string>{found->second};
}
void assign(ProjectFiles& files, const std::string& path, const std::optional<std::string>& value)
{
    if (value) files[path] = *value;
    else files.erase(path);
}
std::string nonce()
{
    std::random_device random;
    return sha256(std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())
                  + ":" + std::to_string(random()) + ":" + std::to_string(random()));
}
} // namespace

static std::string framed_files_digest(const ProjectFiles& files, const NativeTaskControl* control, bool mapping_only)
{
    Sha256 hash;
    std::size_t completed = 0;
    const auto field = [&](std::string_view value) {
        std::array<std::byte, 8> length{};
        for (unsigned i = 0; i < 8; ++i) length[i] = static_cast<std::byte>(std::uint64_t{value.size()} >> (i * 8));
        task_checkpoint(control); hash.update(length); completed += length.size();
        while (!value.empty()) {
            const auto count = std::min(value.size(), std::size_t{65536});
            task_checkpoint(control); hash.update(value.substr(0, count));
            value.remove_prefix(count); completed += count;
            task_progress(control, "metadata-hash", completed);
        }
    };
    task_progress(control, "metadata-hash", 0);
    for (const auto& [path, bytes] : files) {
        if (mapping_only && (path == "diff.toml" || path.starts_with("diff/"))) continue;
        field(path); field(bytes);
    }
    task_checkpoint(control);
    return hash.finish();
}

std::string project_files_digest(const ProjectFiles& files, const NativeTaskControl* control)
{
    return framed_files_digest(files, control, false);
}
std::string mapping_files_digest(const ProjectFiles& files, const NativeTaskControl* control)
{
    return framed_files_digest(files, control, true);
}

struct ProjectTransaction::Impl {
    // Retain the logical root for metadata; physical I/O and traversal use
    // the extended-length form, including paths below a short root.
    fs::path root, physical;
    fs::path state;
    fs::path pending;
    fs::path history;
    ReadProjectFiles read;
    ValidateProjectFiles validate;
    TransactionCheckpoint checkpoint;
    Handle lock;
    RecoveryStatus recovered = RecoveryStatus::None;
    bool read_only = false, overlaid = false;

    Impl(const fs::path& directory, ReadProjectFiles reader, ValidateProjectFiles validator,
         TransactionCheckpoint checkpoint_observer, const NativeTaskControl* admission,
         const SnapshotRefreshObserver* traversal_observer, TransactionOpen open)
        : read_only(open == TransactionOpen::ReadOnly), root(fs::absolute(directory).lexically_normal()), physical(physical_path(root)), state(physical / ".local" / "diffzilla"),
          pending(state / "pending"), history(state / "history"), read(std::move(reader)),
          validate(std::move(validator)), checkpoint(std::move(checkpoint_observer))
    {
        require(static_cast<bool>(read) && static_cast<bool>(validate), "reader and validator callbacks are required");
        preflight(root, admission, traversal_observer);
        checked_directory(physical / ".local", true);
        checked_directory(state, true);
        const auto lock_path = state / "lock";
        no_link(lock_path);
#ifdef _WIN32
        lock.value = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        require(lock.value != INVALID_HANDLE_VALUE, "cannot open project lock");
        task_checkpoint(admission);
        OVERLAPPED overlap{};
        if (!LockFileEx(lock.value, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap)) {
            if (GetLastError() == ERROR_LOCK_VIOLATION) throw ProjectBusyError{};
            fail("project is busy; another cooperating process owns the lock");
        }
#else
        lock.value = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        require(lock.value >= 0, "cannot open project lock");
        task_checkpoint(admission);
        if (::flock(lock.value, LOCK_EX | LOCK_NB) != 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) throw ProjectBusyError{};
            fail("project is busy; another cooperating process owns the lock");
        }
#endif
        checked_directory(history, true);
        if (read_only) return;
        recover();
        cleanup_staging();
    }

    // The files as the pending save, or its rollback, leaves them; nothing is written.
    ProjectFiles overlay(ProjectFiles files)
    {
        if (!path_exists(pending)) return files;
        checked_directory(pending, false);
        const auto saved = read_plan(pending);
        const auto rollback = read_optional(pending / "rollback");
        if (rollback && *rollback != rollback_magic) throw Conflict("invalid rollback marker");
        validate_changes(saved);
        for (const auto& change : saved.changes) {
            const auto value = value_at(files, change.path);
            if (value != change.before && value != change.after) throw Conflict("external bytes diverged at " + change.path);
            assign(files, change.path, rollback ? change.before : change.after);
        }
        if (project_files_digest(files) != (rollback ? saved.before_digest : saved.after_digest))
            throw Conflict("metadata outside the pending save differs from its snapshot");
        overlaid = true;
        return files;
    }

    ~Impl()
    {
#ifdef _WIN32
        if (lock.value != INVALID_HANDLE_VALUE) {
            OVERLAPPED overlap{};
            UnlockFileEx(lock.value, 0, 1, 0, &overlap);
        }
#else
        if (lock.value >= 0) ::flock(lock.value, LOCK_UN);
#endif
    }

    void notify(TransactionPoint point, std::size_t index = 0)
    {
        if (checkpoint) checkpoint(point, index);
    }

    void cleanup_staging()
    {
        std::vector<fs::path> stale;
        for (const auto& item : fs::directory_iterator(state)) {
            const auto name = path_text(item.path().filename());
            if (!name.starts_with("staging-") || name.size() != 72 || !digest_valid(std::string_view(name).substr(8))) continue;
            no_link(item.path());
            if (!fs::is_directory(item.path())) continue;
            const auto marker = item.path() / "owner";
            if (path_exists(marker) && read_file(marker) == staging_magic) {
                stale.push_back(item.path());
                continue;
            }
            // A save killed while it created its staging leaves the folder empty, or holding only a marker cut
            // short. Nothing in it is project data, so it is discarded like any other.
            bool unstarted = true;
            for (const auto& entry : fs::directory_iterator(item.path())) {
                no_link(entry.path());
                const bool partial_marker = entry.path().filename() == "owner" && fs::is_regular_file(entry.path()) &&
                                            staging_magic.starts_with(read_file(entry.path()));
                if (!partial_marker) unstarted = false;
            }
            if (unstarted) stale.push_back(item.path());
        }
        for (const auto& path : stale) remove_owned_directory(path, state);
    }

    TransactionReceipt receipt(std::string_view id)
    {
        require(digest_valid(id), "receipt ID must be 64 lowercase hexadecimal digits");
        const auto directory = history / native_path(id);
        require(path_exists(directory), "history receipt does not exist");
        if (path_exists(directory / "rollback")) throw Conflict("history contains an uncommitted rollback");
        auto result = read_plan(directory, true);
        if (result.id != id) throw Conflict("history receipt content differs from its ID");
        return result;
    }

    // Only the receipt's manifest: its ID, the digests before and after it, and no file bytes.
    std::optional<TransactionReceipt> receipt_manifest(std::string_view id)
    {
        require(digest_valid(id), "receipt ID must be 64 lowercase hexadecimal digits");
        const auto directory = history / native_path(id);
        if (!path_exists(directory)) return std::nullopt;
        no_link(directory);
        require(fs::is_directory(directory), "expected an existing directory: " + path_text(logical_path(directory)));
        if (path_exists(directory / "rollback")) throw Conflict("history contains an uncommitted rollback");
        if (!path_exists(directory / "manifest.bin"))
            throw Conflict("the undo receipt " + path_text(logical_path(directory)) + " has no manifest.bin");
        const auto manifest = read_file(directory / "manifest.bin");
        if (!manifest.starts_with(journal_magic))
            throw Conflict("the undo receipt " + path_text(logical_path(directory)) + " was not written by this version of the program");
        if (sha256(manifest) != id) throw Conflict("history receipt content differs from its ID");
        Decoder decoder{std::string_view(manifest).substr(journal_magic.size())};
        TransactionReceipt result{std::string(id), decoder.string(), decoder.string(), {}};
        if (!digest_valid(result.before_digest) || !digest_valid(result.after_digest)) throw Conflict("invalid journal snapshot digest");
        return result;
    }

    void validate_changes(const TransactionReceipt& receipt)
    {
        require(digest_valid(receipt.before_digest) && digest_valid(receipt.after_digest), "invalid expected snapshot digest");
        std::set<std::string, PortablePathLess> paths;
        for (const auto& change : receipt.changes) {
            validate_relative(change.path);
            checked_target(physical, change.path, false);
            require(paths.insert(change.path).second, "duplicate or case-equivalent change paths");
            require(change.before != change.after, "file change must alter bytes or presence");
        }
    }

    ProjectFiles inspect(const TransactionReceipt& receipt)
    {
        auto current = read();
        for (const auto& change : receipt.changes) {
            const auto value = value_at(current, change.path);
            if (value != change.before && value != change.after)
                throw Conflict("external bytes diverged at " + change.path);
            const auto target = checked_target(physical, change.path, false);
            if (read_optional(target) != value) throw Conflict("metadata changed while reading " + change.path);
        }
        auto reconstructed = current;
        for (const auto& change : receipt.changes) assign(reconstructed, change.path, change.before);
        if (project_files_digest(reconstructed) != receipt.before_digest)
            throw Conflict("metadata outside the transaction differs from the before snapshot");
        validate(reconstructed);
        for (const auto& change : receipt.changes) assign(reconstructed, change.path, change.after);
        if (project_files_digest(reconstructed) != receipt.after_digest)
            throw Conflict("metadata outside the transaction differs from the after snapshot");
        validate(reconstructed);
        return current;
    }

    void clean_candidate(const fs::path& candidate)
    {
        if (!path_exists(candidate)) return;
        // Replacement scratch may be partial after a failed write or process stop.
        no_link(candidate);
        require(fs::is_regular_file(candidate), "replacement scratch is not a regular file");
        remove_file(candidate);
    }

    void apply(const TransactionReceipt& receipt, bool forward)
    {
        validate_changes(receipt);
        inspect(receipt);
        for (std::size_t index = 0; index < receipt.changes.size(); ++index) {
            const auto& change = receipt.changes[index];
            const auto& desired = forward ? change.after : change.before;
            const auto target = checked_target(physical, change.path, desired.has_value());
            const auto current = read_optional(target);
            if (current != change.before && current != change.after)
                throw Conflict("external bytes diverged before replacement at " + change.path);
            const auto candidate = pending / ("apply-" + std::to_string(index) + ".tmp");
            clean_candidate(candidate);
            if (current != desired) {
                if (desired) {
                    write_new(candidate, *desired);
                    if (read_optional(target) != current) throw Conflict("external edit appeared before replacement at " + change.path);
                    move_file(candidate, target, current.has_value(), forward ? PublicationOperation::ApplyMetadata
                        : PublicationOperation::RollbackMetadata, index);
                } else {
                    if (read_optional(target) != current) throw Conflict("external edit appeared before removal at " + change.path);
                    remove_file(target);
                }
            }
            if (forward) notify(TransactionPoint::FileApplied, index);
        }
        const auto current = read();
        if (project_files_digest(current) != (forward ? receipt.after_digest : receipt.before_digest))
            throw Conflict("metadata changed during transaction application");
        validate(current);
        if (forward) notify(TransactionPoint::MetadataApplied);
    }

    void retire_pending()
    {
        const auto retired = state / ("staging-" + nonce());
        move_file(pending, retired, false, PublicationOperation::RetireJournal);
        // Retired scratch can be cleaned on a later open without blocking committed metadata.
        try {
            notify(TransactionPoint::JournalRetired);
            remove_owned_directory(retired, state);
        } catch (const std::exception&) {}
    }

    void publish(const TransactionReceipt& receipt)
    {
        const auto staged = read_plan(pending);
        if (staged.id != receipt.id || staged.changes != receipt.changes)
            throw Conflict("prepared receipt changed before history publication");
        const auto destination = history / native_path(receipt.id);
        if (path_exists(destination)) {
            const auto old = this->receipt(receipt.id);
            if (encode_manifest(old) != encode_manifest(receipt)) throw Conflict("existing history receipt differs");
            retire_pending();
        } else move_file(pending, destination, false, PublicationOperation::PublishHistory);
    }

    void recover()
    {
        if (!path_exists(pending)) return;
        checked_directory(pending, false);
        auto saved = read_plan(pending);
        const auto rollback = read_optional(pending / "rollback");
        if (rollback && *rollback != rollback_magic) throw Conflict("invalid rollback marker");
        apply(saved, !rollback.has_value());
        if (rollback) {
            retire_pending();
            recovered = RecoveryStatus::RolledBack;
        } else {
            publish(saved);
            recovered = RecoveryStatus::RolledForward;
        }
    }

    void prepare_rollback()
    {
        if (path_exists(pending / "rollback")) {
            if (read_file(pending / "rollback") != rollback_magic) throw Conflict("invalid rollback marker");
            return;
        }
        const auto candidate = pending / "rollback.tmp";
        clean_candidate(candidate);
        write_new(candidate, rollback_magic);
        move_file(candidate, pending / "rollback", false, PublicationOperation::ActivateRollback);
        notify(TransactionPoint::RollbackPrepared);
    }

    TransactionReceipt commit(std::string_view before_digest, std::string_view after_digest,
                              std::span<const FileChange> changes, const std::function<void()>& before_shared = {})
    {
        require(!read_only, "a read-only transaction cannot save");
        recover();
        TransactionReceipt saved{{}, std::string(before_digest), std::string(after_digest), {changes.begin(), changes.end()}};
        std::ranges::sort(saved.changes, {}, &FileChange::path);
        validate_changes(saved);
        auto current = read();
        if (project_files_digest(current) != before_digest)
            throw Conflict("Project changed on disk; reload before saving.");
        validate(current);
        for (const auto& change : saved.changes) {
            if (value_at(current, change.path) != change.before) throw Conflict("before bytes differ at " + change.path);
            if (read_optional(checked_target(physical, change.path, false)) != change.before)
                throw Conflict("metadata changed while checking " + change.path);
        }
#ifdef _WIN32
        // Windows replaces a read-only file without complaint, and someone marked it that way on purpose.
        for (const auto& change : saved.changes) {
            if (!change.before) continue;
            const auto attributes = GetFileAttributesW(checked_target(physical, change.path, false).c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY))
                fail("cannot save: " + change.path + " is read-only");
        }
#endif
        for (const auto& change : saved.changes) assign(current, change.path, change.after);
        if (project_files_digest(current) != after_digest) fail("requested after digest does not describe the complete changes");
        validate(current);
        if (saved.changes.empty()) {
            if (before_shared) before_shared();
            return saved;
        }
        const auto manifest = encode_manifest(saved);
        saved.id = sha256(manifest);
        if (path_exists(history / native_path(saved.id))) this->receipt(saved.id);
        // Refusal checks finish before This machine is written. Publication can still fail;
        // its retry accepts local bytes that already equal the requested result.
        if (before_shared) before_shared();
        const auto staging = state / ("staging-" + nonce());
        require(fs::create_directory(staging), "cannot create private transaction staging");
        bool published = false;
        try {
            write_new(staging / "owner", staging_magic);
            checked_directory(staging / "before", true);
            checked_directory(staging / "after", true);
            for (std::size_t index = 0; index < saved.changes.size(); ++index) {
                const auto& change = saved.changes[index];
                if (change.before) write_new(blob_path(staging, index, false), *change.before);
                if (change.after) write_new(blob_path(staging, index, true), *change.after);
            }
            write_new(staging / "manifest.bin", manifest);
            flush_directory(staging / "before");
            flush_directory(staging / "after");
            flush_directory(staging);
            notify(TransactionPoint::Staged);
            move_file(staging, pending, false, PublicationOperation::ActivateJournal);
            notify(TransactionPoint::Prepared);
            const auto staged = read_plan(pending);
            if (staged.id != saved.id || staged.changes != saved.changes)
                throw Conflict("prepared receipt changed before application");
            apply(saved, true);
            publish(saved);
            published = true;
            notify(TransactionPoint::HistoryPublished);
            return saved;
        } catch (const Conflict&) {
            if (path_exists(staging)) remove_owned_directory(staging, state);
            throw;
        } catch (...) {
            const auto failure = std::current_exception();
            if (path_exists(staging)) remove_owned_directory(staging, state);
            if (published) return saved;
            if (path_exists(pending)) {
                const auto journal = read_plan(pending);
                if (journal.id != saved.id) throw Conflict("pending transaction changed during commit");
                try {
                    prepare_rollback();
                    apply(saved, false);
                    retire_pending();
                } catch (const Conflict&) { throw; }
                catch (...) {
                    const auto recovery_failure = std::current_exception();
                    const auto original = publication_context(failure);
                    const auto recovery = publication_context(recovery_failure);
                    std::string context;
                    if (!original.empty()) context += "; original={" + original + "}";
                    if (!recovery.empty()) context += "; recovery={" + recovery + "}";
                    fail("commit failed; pending transaction requires recovery" + context);
                }
            }
            std::rethrow_exception(failure);
        }
    }
};

std::string transaction_receipt_id(const TransactionReceipt& receipt)
{
    return sha256(encode_manifest(receipt));
}

ProjectTransaction::ProjectTransaction(const fs::path& root, ReadProjectFiles read,
                                       ValidateProjectFiles validate, TransactionCheckpoint checkpoint,
                                       const NativeTaskControl* admission, const SnapshotRefreshObserver* observer,
                                       TransactionOpen open)
    : impl_(std::make_unique<Impl>(root, std::move(read), std::move(validate), std::move(checkpoint), admission, observer, open)) {}
ProjectTransaction::~ProjectTransaction() = default;
ProjectFiles ProjectTransaction::read_current(ReadProjectFiles read)
{
    if (impl_->read_only) return impl_->overlay(read ? read() : impl_->read());
    impl_->recover();
    return read ? read() : impl_->read();
}
TransactionReceipt ProjectTransaction::commit(std::string_view before_digest, std::string_view after_digest,
                                              std::span<const FileChange> changes)
{
    return impl_->commit(before_digest, after_digest, changes);
}
TransactionReceipt ProjectTransaction::commit_with_local_settings(std::string_view before_digest, std::string_view after_digest,
    std::span<const FileChange> changes, std::string_view local_before, std::string_view local_after)
{
    return impl_->commit(before_digest, after_digest, changes, [&] { write_local_settings(local_before, local_after); });
}
std::pair<std::string, std::string> ProjectTransaction::read_local_settings()
{
    try {
        auto bytes = read_optional(impl_->physical / ".local" / "diff.toml");
        if (bytes && bytes->empty())
            return {{}, ".local/diff.toml line 1: This machine's settings file is empty. Add schema_version = 1 or remove the file."};
        return {bytes.value_or(""), {}};
    }
    catch (const std::exception&) { return {{}, ".local/diff.toml line 1: Cannot read This machine's settings. Check the file and reload them."}; }
}
void ProjectTransaction::write_local_settings(std::string_view before, std::string_view after)
{
    require(!impl_->read_only, "a read-only transaction cannot save");
    if (before == after) return;
    const auto target = impl_->physical / ".local" / "diff.toml";
    const auto current = read_optional(target).value_or("");
    if (current != before && current != after)
        throw Conflict("This machine's settings changed on disk. Reload them before saving.");
    if (current != after) {
        if (after.empty()) {
            no_link(target);
            if (read_optional(target).value_or("") != current)
                throw Conflict("This machine's settings changed on disk. Reload them before saving.");
            fs::remove(target); flush_directory(target.parent_path());
        }
        else {
            const auto scratch = impl_->state / "local-settings.tmp";
            if (path_exists(scratch)) { no_link(scratch); fs::remove(scratch); }
            try {
                write_new(scratch, after);
                if (read_optional(target).value_or("") != current)
                    throw Conflict("This machine's settings changed on disk. Reload them before saving.");
                move_file(scratch, target, true, PublicationOperation::ApplyMetadata);
            } catch (...) {
                try { impl_->clean_candidate(scratch); } catch (...) {}
                throw;
            }
        }
    }
    const auto ignore = impl_->physical / ".local" / ".gitignore";
    if (!path_exists(ignore)) write_new(ignore, "*\n");
}
TransactionReceipt ProjectTransaction::read_receipt(std::string_view id)
{
    impl_->recover();
    return impl_->receipt(id);
}
std::optional<TransactionReceipt> ProjectTransaction::read_receipt_manifest(std::string_view id)
{
    impl_->recover();
    return impl_->receipt_manifest(id);
}
RecoveryStatus ProjectTransaction::recovery_status() const noexcept { return impl_->recovered; }
bool ProjectTransaction::pending_overlaid() const noexcept { return impl_->overlaid; }

} // namespace diffzilla::detail
