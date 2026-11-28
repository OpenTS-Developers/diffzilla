#pragma once
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "directory_notifications.hpp"
#include "path_probe.hpp"
#include <windows.h>
#include <QWinEventNotifier>
#include <array>
#include <filesystem>
#include <functional>
#include <memory>
#include <utility>

namespace diffzilla::gui {
// Owns exactly one pending overlapped read. Notifier callbacks and destruction
// run on the owning thread. Cancellation never releases an in-flight buffer.
// changed(failed, rescan): the read could not be rearmed, or the notification
// could not be decoded, so names given to relevant may be incomplete.
class DirectoryRead final {
public:
    DirectoryRead(const std::filesystem::path& path, bool subtree, DWORD filters,
                  std::function<bool(const QString&, std::uint32_t)> relevant, std::function<void(bool, bool)> changed,
                  std::function<bool()> allow_rearm = {})
        : subtree_(subtree), filters_(filters), relevant_(std::move(relevant)), changed_(std::move(changed)),
          allow_rearm_(std::move(allow_rearm))
    {
        detail::note_path_probe(path);
        directory_ = CreateFileW(path.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (directory_ == INVALID_HANDLE_VALUE) { error_ = GetLastError(); return; }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(directory_, &info)) { error_ = GetLastError(); return; }
        if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            error_ = ERROR_ACCESS_DENIED; return;
        }
        operation_.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!operation_.hEvent) { error_ = GetLastError(); return; }
        notifier_ = std::make_unique<QWinEventNotifier>(operation_.hEvent);
        notifier_->setEnabled(false);
        QObject::connect(notifier_.get(), &QWinEventNotifier::activated, notifier_.get(), [this] { complete(); });
        arm();
    }
    ~DirectoryRead()
    {
        notifier_.reset();
        if (pending_) {
            CancelIoEx(directory_, &operation_);
            DWORD ignored = 0;
            GetOverlappedResult(directory_, &operation_, &ignored, TRUE);
        }
        if (operation_.hEvent) CloseHandle(operation_.hEvent);
        if (directory_ != INVALID_HANDLE_VALUE) CloseHandle(directory_);
    }
    bool active() const { return pending_; }
    DWORD error() const { return error_; }
private:
    bool arm()
    {
        const auto event = operation_.hEvent;
        operation_ = {}; operation_.hEvent = event;
        ResetEvent(event);
        const auto result = ReadDirectoryChangesW(directory_, bytes_.data(), static_cast<DWORD>(bytes_.size()),
            subtree_, filters_, nullptr, &operation_, nullptr);
        error_ = result ? ERROR_SUCCESS : GetLastError();
        pending_ = result || error_ == ERROR_IO_PENDING;
        if (pending_) error_ = ERROR_SUCCESS;
        notifier_->setEnabled(pending_);
        return pending_;
    }
    void complete()
    {
        notifier_->setEnabled(false);
        DWORD length = 0;
        const auto result = GetOverlappedResult(directory_, &operation_, &length, FALSE);
        const auto error = result ? ERROR_SUCCESS : GetLastError();
        if (!result && error == ERROR_IO_INCOMPLETE) { notifier_->setEnabled(true); return; }
        pending_ = false;
        const auto decoded = result && length <= bytes_.size()
            ? decode_directory_notifications(std::span(bytes_).first(length), relevant_) : DirectoryNotification::Rescan;
        const bool rearmed = (!allow_rearm_ || allow_rearm_()) && arm();
        if (!rearmed || decoded != DirectoryNotification::Ignored) changed_(!rearmed, decoded == DirectoryNotification::Rescan);
    }
    HANDLE directory_ = INVALID_HANDLE_VALUE;
    OVERLAPPED operation_{};
    alignas(DWORD) std::array<std::byte, 65536> bytes_{};
    std::unique_ptr<QWinEventNotifier> notifier_;
    bool subtree_ = false, pending_ = false;
    DWORD filters_ = 0, error_ = ERROR_SUCCESS;
    std::function<bool(const QString&, std::uint32_t)> relevant_;
    std::function<void(bool, bool)> changed_;
    std::function<bool()> allow_rearm_;
};
} // namespace diffzilla::gui
#endif
