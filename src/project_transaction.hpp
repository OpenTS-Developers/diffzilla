#pragma once

#include "diffzilla/project_origin.hpp"

#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla { struct NativeTaskControl; struct SnapshotRefreshObserver; }

namespace diffzilla::detail {

using ProjectFiles = ProjectOriginFiles::Map;
struct FileChange {
    std::string path;
    std::optional<std::string> before;
    std::optional<std::string> after;
    bool operator==(const FileChange&) const = default;
};
struct TransactionReceipt {
    std::string id;
    std::string before_digest;
    std::string after_digest;
    std::vector<FileChange> changes;
};
enum class RecoveryStatus { None, RolledForward, RolledBack };
// Recover finishes an interrupted save on open. ReadOnly leaves it pending and reads the project as that save would
// leave it (or as its rollback would), writing nothing; the next save that opens with Recover finishes it.
enum class TransactionOpen { Recover, ReadOnly };
enum class TransactionPoint { Staged, Prepared, FileApplied, MetadataApplied, RollbackPrepared, HistoryPublished, JournalRetired };
using ReadProjectFiles = std::function<ProjectFiles()>;
using ValidateProjectFiles = std::function<void(const ProjectFiles&)>;
using TransactionCheckpoint = std::function<void(TransactionPoint, std::size_t)>;

std::string project_files_digest(const ProjectFiles& files, const NativeTaskControl* control = nullptr);
// Provenance only, after native family validation. Never a transaction guard.
std::string mapping_files_digest(const ProjectFiles& files, const NativeTaskControl* control = nullptr);
std::string transaction_receipt_id(const TransactionReceipt& receipt);

class ProjectTransaction {
public:
    // Read/validate/publication checkpoints run under the exclusive lock.
    // Admission progress runs before lock acquisition and must not reenter or
    // mutate the project. Admission control is not retained or consulted after
    // acquiring the lock: admitted recovery must finish before controlled reads.
    ProjectTransaction(const std::filesystem::path& root, ReadProjectFiles read,
                       ValidateProjectFiles validate, TransactionCheckpoint checkpoint = {},
                       const NativeTaskControl* admission = nullptr,
                       const SnapshotRefreshObserver* observer = nullptr, TransactionOpen open = TransactionOpen::Recover);
    ~ProjectTransaction();
    ProjectTransaction(const ProjectTransaction&) = delete;
    ProjectTransaction& operator=(const ProjectTransaction&) = delete;
    // Recovery uses the original callbacks; an override reads only afterward,
    // under the same lock, and may cooperate with task cancellation.
    ProjectFiles read_current(ReadProjectFiles read = {});
    TransactionReceipt commit(std::string_view before_digest, std::string_view after_digest,
                              std::span<const FileChange> changes);
    TransactionReceipt commit_with_local_settings(std::string_view before_digest, std::string_view after_digest,
                              std::span<const FileChange> changes, std::string_view local_before, std::string_view local_after);
    // Read under this transaction's lock. A bad local file is a nonfatal layer problem.
    std::pair<std::string, std::string> read_local_settings();
    void write_local_settings(std::string_view before, std::string_view after);
    TransactionReceipt read_receipt(std::string_view id);
    // The receipt's ID and its before and after digests, from manifest.bin alone: the file bytes it lists are
    // neither read nor checked (read_receipt checks them). nullopt when the history has no such receipt.
    std::optional<TransactionReceipt> read_receipt_manifest(std::string_view id);
    RecoveryStatus recovery_status() const noexcept;
    // ReadOnly: whether read_current laid a pending interrupted save over the files it read.
    bool pending_overlaid() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace diffzilla::detail
