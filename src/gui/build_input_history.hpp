#pragma once
#include "diff_build_file_values.hpp"
#include <QHash>
#include <QDir>
#include <QSet>
namespace diffzilla::gui
{
struct BuildInputHistory
{
    QSet<QString> commands, directories;
    QHash<QString, unsigned> command_origins, directory_origins;
    std::string last_digest;
    bool last_unsaved = false;
    void remember(const DiffConfiguration &configuration, bool unsaved)
    {
        if (last_digest == configuration.digest() && last_unsaved == unsaved)
            return;
        const auto add = [unsaved](auto &values, auto &origins, const auto &entries) {
            for (const auto &entry : entries)
            {
                const auto text = QString::fromUtf8(entry.text);
                values.insert(text);
                if (unsaved)
                {
                    if (!origins.contains(text))
                        origins[text] = 4;
                }
                else
                    origins[text] =
                        (origins.value(text) & ~4u) | (entry.file == DiffSettingsFile::Shared ? 1u : 2u);
            }
        };
        add(commands, command_origins, detail::diff_build_file_values(configuration, "command"));
        add(directories, directory_origins, detail::diff_build_file_values(configuration, "run_in"));
        last_digest = configuration.digest();
        last_unsaved = unsaved;
    }
};
// GUI-thread state survives panel recreation and reload while this project is open.
// Closing the last Session for a place removes its history. No entry is an approval.
struct ProjectBuildInputHistory
{
    BuildInputHistory values;
    unsigned sessions = 0;
};
inline QHash<QString, ProjectBuildInputHistory> &project_build_input_histories()
{
    static QHash<QString, ProjectBuildInputHistory> histories;
    return histories;
}
inline QString build_input_history_key(const QString &root)
{
    auto key = QDir::cleanPath(QDir::fromNativeSeparators(root));
#ifdef Q_OS_WIN
    key = key.toLower();
#endif
    return key;
}
inline BuildInputHistory &build_input_history(const QString &root)
{
    return project_build_input_histories()[build_input_history_key(root)].values;
}
inline void retain_build_input_history(const QString &root)
{
    ++project_build_input_histories()[build_input_history_key(root)].sessions;
}
inline void release_build_input_history(const QString &root)
{
    auto &histories = project_build_input_histories();
    const auto entry = histories.find(build_input_history_key(root));
    if (entry != histories.end() && (entry->sessions == 0 || --entry->sessions == 0))
        histories.erase(entry);
}
} // namespace diffzilla::gui
