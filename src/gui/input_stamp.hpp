#pragma once
#include "diffzilla/task.hpp"
#include "path_probe.hpp"
#include <QByteArray>
#include <QCryptographicHash>
#include <QString>
#include <algorithm>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace diffzilla::gui {
inline QByteArray input_stamp_line(const std::filesystem::path& file, std::uintmax_t size, std::int64_t written)
{
    return QString::fromStdU16String(file.generic_u16string()).toUtf8() + '|' + QByteArray::number(static_cast<qulonglong>(size)) + '|'
        + QByteArray::number(static_cast<qlonglong>(written));
}
inline QByteArray input_stamp(const std::filesystem::path& file, std::uintmax_t size, std::int64_t written)
{
    return QCryptographicHash::hash(input_stamp_line(file, size, written), QCryptographicHash::Sha256);
}
// What rebuilt inputs look like from outside, without opening them: paths, sizes and write times.
// Coming back to the application compares these before anything is read again.
inline std::optional<QByteArray> input_stamp(std::span<const std::filesystem::path> files, const std::filesystem::path& tree, const NativeTaskControl* control)
{
    std::vector<QByteArray> lines;
    std::error_code error;
    const auto add = [&](const std::filesystem::path& file) {
        detail::note_path_probe(file);
        const auto size = std::filesystem::file_size(file, error);
        if (error) return false;
        const auto written = std::filesystem::last_write_time(file, error);
        if (error) return false;
        lines.push_back(input_stamp_line(file, size, static_cast<std::int64_t>(written.time_since_epoch().count())));
        return true;
    };
    for (const auto& file : files)
        if (!file.empty() && !add(file)) return {};
    if (!tree.empty()) {
        detail::note_path_probe(tree);
        std::filesystem::recursive_directory_iterator at(tree, std::filesystem::directory_options::skip_permission_denied, error), end;
        if (error) return {};
        for (; at != end; at.increment(error)) {
            if (error) return {};
            detail::task_checkpoint(control);
            const auto extension = QString::fromStdU16String(at->path().extension().u16string()).toLower();
            if ((extension == QLatin1String(".obj") || extension == QLatin1String(".lib") || extension == QLatin1String(".a") || extension == QLatin1String(".pdb"))
                && at->is_regular_file(error) && !add(at->path())) return {};
        }
    }
    std::ranges::sort(lines);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const auto& line : lines) hash.addData(line);
    return hash.result();
}
} // namespace diffzilla::gui
