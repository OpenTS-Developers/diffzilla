#include "directory_notifications.hpp"
#include <QStringList>

namespace diffzilla::gui {
DirectoryNotification decode_directory_notifications(std::span<const std::byte> bytes,
    const std::function<bool(const QString&, std::uint32_t)>& relevant)
{
    if (bytes.empty() || bytes.size() > 65536) return DirectoryNotification::Rescan;
    const auto word = [&](std::size_t at) {
        std::uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(bytes[at + i]) << (8 * i);
        return value;
    };
    bool changed = false;
    for (std::size_t at = 0;;) {
        if (bytes.size() - at < 12) return DirectoryNotification::Rescan;
        const auto next = word(at), action = word(at + 4), length = word(at + 8);
        if (!length || length % 2 || length > bytes.size() - at - 12 || action < 1 || action > 5)
            return DirectoryNotification::Rescan;
        std::u16string name; name.reserve(length / 2);
        for (std::size_t i = 0; i < length; i += 2)
            name.push_back(static_cast<char16_t>(std::to_integer<unsigned>(bytes[at + 12 + i])
                | (std::to_integer<unsigned>(bytes[at + 13 + i]) << 8)));
        const auto path = QString::fromUtf16(name.data(), static_cast<qsizetype>(name.size()));
        if (path.startsWith('\\') || path.contains('/') || path.contains(':') || path.contains(QChar{0}) || path.split('\\').contains(".."))
            return DirectoryNotification::Rescan;
        changed = relevant(path, action) || changed;
        if (!next) return changed ? DirectoryNotification::Changed : DirectoryNotification::Ignored;
        if (next % 4 || next < 12 + length || next > bytes.size() - at - 12)
            return DirectoryNotification::Rescan;
        at += next;
    }
}
} // namespace diffzilla::gui
