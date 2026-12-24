#include "source_change_watcher.hpp"
#include "directory_read.hpp"
#include "image_locations.hpp"
#include <QStringList>
#include <QThread>
#include <map>

namespace diffzilla::gui {
#if defined(_WIN32) || defined(Q_MOC_RUN)
namespace {
QString watch_problem(const std::filesystem::path& directory, const QString& reason)
{
    return QString("Cannot watch %1 (%2). Press Refresh to check for changes.")
        .arg(QString::fromStdU16String(directory.u16string()), reason);
}

using Changed = std::function<void(std::vector<std::filesystem::path>, bool)>;
using Report = std::function<void(QString)>;
std::unique_ptr<DirectoryRead> open_directory(const std::filesystem::path& directory, Changed notify, Report report,
                                              std::function<bool()> allow_rearm = {})
{
    auto names = std::make_shared<std::vector<std::filesystem::path>>();
    return std::make_unique<DirectoryRead>(directory, false,
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
        [names, directory](const QString& name, std::uint32_t) {
            names->push_back((directory / std::filesystem::path(name.toStdWString())).lexically_normal());
            return true;
        },
        [names, directory, notify = std::move(notify), report = std::move(report)](bool failed, bool rescan) {
            auto paths = std::move(*names);
            names->clear();
            const bool untrusted = failed || rescan || paths.empty();
            notify(std::move(paths), untrusted);
            if (failed && report)
                report(watch_problem(directory, "directory notifications stopped"));
        }, std::move(allow_rearm));
}
}

// Only queued connections cross into the GUI. Destruction of the watcher
// disconnects its receiver, even if the remote open is still blocked.
class RemoteDirectoryWatch final : public QObject {
    Q_OBJECT
public:
    void start(const std::vector<std::filesystem::path>& directories)
    {
        for (const auto& directory : directories) {
            if (thread()->isInterruptionRequested())
                return;
            try {
                auto read = open_directory(directory, [this](const auto& paths, bool rescan) {
                    QStringList names;
                    for (const auto& path : paths)
                        names.push_back(QString::fromStdU16String(path.u16string()));
                    emit changed(names, rescan);
                }, [this](const QString& reason) { emit failed(reason); });
                if (read->active())
                    reads_.push_back(std::move(read));
                else
                    emit failed(watch_problem(directory, QString("error %1").arg(read->error())));
            } catch (const std::exception& error) {
                emit failed(watch_problem(directory, QString::fromUtf8(error.what())));
            }
        }
        emit opened();
    }
signals:
    void changed(const QStringList& paths, bool rescan);
    void failed(const QString& problem);
    void opened();
private:
    std::vector<std::unique_ptr<DirectoryRead>> reads_;
};

struct SourceChangeWatcher::Impl {
    std::map<std::filesystem::path, std::unique_ptr<DirectoryRead>> reads;
    Changed changed;
    std::function<bool()> allow_rearm;
    QThread* remote_thread = nullptr;
};
void SourceChangeWatcher::watch_local(const std::filesystem::path &directory)
{
    auto read = open_directory(directory, impl_->changed, [this, directory](const QString &) {
        // Do not destroy the completed read from inside its notifier callback.
        QMetaObject::invokeMethod(this, [this, directory] { watch_local(directory); }, Qt::QueuedConnection);
    }, impl_->allow_rearm);
    if (read->active())
        impl_->reads.insert_or_assign(directory, std::move(read));
    else
    {
        impl_->reads.erase(directory);
        problem_ = watch_problem(directory, QString("error %1").arg(read->error()));
        emit problemChanged(problem_);
    }
}
SourceChangeWatcher::SourceChangeWatcher(const std::vector<std::filesystem::path>& directories,
    std::function<void(std::vector<std::filesystem::path>, bool)> changed, QObject* parent,
    std::function<bool()> allow_local_rearm)
    : QObject(parent), impl_(std::make_unique<Impl>())
{
    if (directories.size() > directory_limit) {
        problem_ = QString("The sources span %1 directories; at most %2 can be watched.")
                       .arg(directories.size()).arg(directory_limit);
        return;
    }
    const auto report = [this](QString problem) {
        if (problem_ != problem) {
            problem_ = std::move(problem);
            emit problemChanged(problem_);
        }
    };
    std::vector<std::filesystem::path> remote;
    impl_->changed = changed;
    impl_->allow_rearm = std::move(allow_local_rearm);
    for (const auto& requested : directories) {
        auto directory = requested.lexically_normal();
        if (!directory.has_filename() && directory.has_relative_path())
            directory = directory.parent_path();
        if (network_path(QString::fromStdU16String(directory.u16string()))) {
            remote.push_back(std::move(directory));
            continue;
        }
        watch_local(directory);
        if (!problem_.isEmpty()) {
            impl_->reads.clear();
            return;
        }
    }
    if (remote.empty())
        return;
    opening_ = true;
    auto* thread = new QThread;
    auto* worker = new RemoteDirectoryWatch;
    worker->moveToThread(thread);
    impl_->remote_thread = thread;
    connect(thread, &QThread::finished, worker, &QObject::deleteLater);
    connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    connect(worker, &RemoteDirectoryWatch::changed, this, [notify = std::move(changed)](const auto& names, bool rescan) {
        std::vector<std::filesystem::path> paths;
        paths.reserve(static_cast<std::size_t>(names.size()));
        for (const auto& name : names)
            paths.emplace_back(name.toStdU16String());
        notify(std::move(paths), rescan);
    }, Qt::QueuedConnection);
    connect(worker, &RemoteDirectoryWatch::failed, this, report, Qt::QueuedConnection);
    connect(worker, &RemoteDirectoryWatch::opened, this, [this] {
        opening_ = false;
        emit opened();
    }, Qt::QueuedConnection);
    connect(thread, &QThread::started, worker, [worker, remote = std::move(remote)] { worker->start(remote); }, Qt::QueuedConnection);
    thread->start();
}
#else
struct SourceChangeWatcher::Impl {};
SourceChangeWatcher::SourceChangeWatcher(const std::vector<std::filesystem::path>&,
    std::function<void(std::vector<std::filesystem::path>, bool)>, QObject* parent, std::function<bool()>)
    : QObject(parent), impl_(std::make_unique<Impl>()), problem_("Watching sources needs Windows directory notifications.")
{
}
#endif
SourceChangeWatcher::~SourceChangeWatcher()
{
#ifdef _WIN32
    if (auto* thread = impl_->remote_thread) {
        thread->requestInterruption();
        thread->quit();
    }
#endif
}
} // namespace diffzilla::gui
#ifdef _WIN32
#include "source_change_watcher.moc"
#endif
