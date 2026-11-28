#pragma once
#include <QString>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace diffzilla::gui {
enum class DirectoryNotification { Ignored, Changed, Rescan };
// Decode the bounded Windows FILE_NOTIFY_INFORMATION wire format. Empty or
// malformed input requires a full rescan; never trust partial event coverage.
DirectoryNotification decode_directory_notifications(std::span<const std::byte> bytes,
    const std::function<bool(const QString&, std::uint32_t)>& relevant);

} // namespace diffzilla::gui
