#pragma once
// The Build panel: Build with its menu, Cancel, Build when a source file changes, Set up…, the line that runs for
// the open object, the status line, and the output. The commands live in the setup window.
#include "build_gate.hpp"
#include "build_setup.hpp"
#include "build_setup_window.hpp"
#include "include_scan.hpp"
#include "gui/build_diagnostics.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include <QPointer>
#include <QWidget>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stop_token>
#include <thread>
#include <vector>
class QAction;
class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QToolButton;
class QRadioButton;
class QTimer;
class QLockFile;
namespace diffzilla::build
{
struct SourceWatchIndex;
}
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui
{
class BuildCommandLine;
class BuildDiagnosticPane;
class SourceChangeWatcher;
struct SourceScanState;
struct BuildRunState;
struct BuildProjectContext {
    DiffConfiguration configuration;
    std::uint64_t generation = 0;
    // The object open on the Object or Symbol page.
    std::optional<build::SharedBuildUnit> unit;
    bool editable = false;
    bool stable = true;
    std::shared_ptr<const ResolvedObjectSettings> object_settings;
    std::uint64_t project_epoch = 0;
};
// Forget approvals on this machine for the project folder. Builds of the project that are running stop, and
// watches for source changes end. Throws when the application settings cannot be written.
void forget_build_approvals(const QString& project_root);

class BuildPanel final : public QWidget
{
    Q_OBJECT
  public:
    // ready() is a GUI-thread barrier: no child launches while it returns false.
    BuildPanel(QString project_root, std::function<bool()> ready, QWidget* parent = nullptr);
    ~BuildPanel() override;
    QSize minimumSizeHint() const override;
    bool running() const noexcept { return active_; }
    QString coordination_directory() const;
    const QString& project_root() const noexcept { return root_; }
    void set_project_context(BuildProjectContext);
    // Every object of the mapping, for Preview for in the setup window. Called when the window opens.
    void set_object_list(std::function<std::vector<BuildSetupObject>()>);
    // True while Build when a source file changes is watching.
    bool watching_sources() const noexcept { return bool(source_watcher_); }
    QString status_text() const;
    // The last build ended because it was cancelled.
    bool cancelled() const { return cancelled_; }
    // The last build's first error, when its command ran and exited with an error code; and everything the Output
    // tab shows. A cancelled or timed-out build has no first error: its status says what happened.
    std::optional<FirstBuildError> first_error() const;
    QString output_text() const;
    // The stable ID of the unit the last build's command built: This object only or Build one object, for the open
    // object. None when the project-wide Build everything command ran, whichever key started it.
    const std::optional<std::string>& built_unit() const noexcept { return built_unit_; }
    // The stable ID of the unit open on the Object or Symbol page, as the build commands see it.
    std::optional<std::string> open_unit() const;
    // The open object's source file, from its source_path and the source folder; else why there is none.
    std::optional<std::filesystem::path> source_file(QString* problem = nullptr) const;
    // The setup window this panel opened, while it is open.
    BuildSetupWindow* setup_window() const { return setup_.data(); }
  public slots:
    // F7: the open object, or Build everything with no object open.
    void run();
    // Ctrl+F7.
    void run_everything();
    void build(diffzilla::build::BuildAction);
    void cancel();
    void open_setup();
    void open_setup_at(diffzilla::gui::BuildSetupField);

  signals:
    void activeChanged(bool active);
    void finished(bool success);
    void projectConfigurationChanged(diffzilla::DiffConfiguration, std::uint64_t expected_generation);
    // Build needs the panel on screen: no command yet, or a problem to read.
    void showRequested();

  private:
    friend struct diffzilla::testing::compare::WorkerProbe;
    friend void forget_build_approvals(const QString&);
    // Test hooks: the lock folder, the watcher's rearm check, the folder picker and the approval question.
    QString coordination_root_;
    std::function<bool()> source_watch_rearm_;
    std::function<QString(const QString&)> directory_picker_;
    std::function<bool(const BuildApprovalRequest&)> ask_;
    void poll();
    void launch();
    void update_actions();
    void update_line();
    void acquire_locks(const build::CommandProposal&);
    void release_locks();
    const build::SharedBuildUnit* open_object() const;
    void update_strip();
    // The setup strip's line as Build one object, approved. Returns the settings to apply.
    std::optional<DiffConfiguration> save_strip();
    // Applies saved build settings; then builds once the project has them.
    void apply_settings(DiffConfiguration, std::uint64_t generation, std::optional<build::BuildAction> then);
    // The command approved on this machine, after asking when it came from a file. An automatic build never asks.
    std::optional<build::ApprovedBuildCommand> approve_for_use(const build::SelectedBuildCommand&, bool automatic);
    bool earlier_commands_found() const;
    void approvals_forgotten();
    bool source_watch_possible(QString& problem) const;
    // Build when a source file changes: the approved command and inputs it watches, or none.
    std::optional<std::string> source_watch_key() const;
    bool source_watch_settled() const;
    void set_source_watch(bool);
    void stop_source_watch(const QString& why);
    void start_source_scan();
    void source_scan_done(std::uint64_t generation);
    // from_build: the scan after a build found the changes, so the build may have made them.
    void source_changed(std::vector<std::filesystem::path>, bool rescan, bool from_build = false);
    // Reads the waiting changes on a worker, then calls start_source_build().
    void act_on_source_changes();
    struct SourceFile {
        std::optional<detail::FileContent> content;
        std::optional<std::filesystem::file_time_type> written;
    };
    using SourceContents = std::map<std::string, SourceFile>;
    // Starts a build when a waiting change differs from the last build, now or after a wait.
    void start_source_build(const SourceContents&);
    // Records which files changed during a build now differ from what the build started with.
    void check_changes_during_build();
    // Reads files on a worker, by include_scan_key. One read at a time; changes that wait are looked at again after it.
    void read_sources(std::map<std::string, std::filesystem::path>, std::function<void(const SourceContents&)> done);
    // Runs work on its own thread and returns what stops it. Never waits for an earlier thread, which can hang in a read
    // of a network share that is gone; the destructor joins them all.
    std::stop_source start_source_thread(std::function<void(std::stop_token)> work);
    // Drops the waiting changes, because the last build read what they contain.
    void forget_source_changes();
    // Shows that the next automatic build waits.
    void show_source_wait(const QString& status);
    // Looks at the waiting changes once the folders have been quiet for a while.
    void look_at_source_changes();
    // How long after a build the next one starts, when changes during a build started this many in a row.
    std::chrono::milliseconds source_build_wait(int repeats) const;
    void after_build();
    QString root_;
    std::function<bool()> ready_;
    std::function<std::vector<BuildSetupObject>()> objects_;
    std::shared_ptr<build::LocalCommandApprovals> approvals_;
    std::shared_ptr<BuildRunState> state_;
    std::jthread worker_;
    BuildProjectContext project_;
    bool project_ready_ = false;
    // The last build ran to the end and its command returned a non-zero exit code.
    bool exit_code_failure_ = false, cancelled_ = false;
    std::optional<std::string> built_unit_;
    // The build that is waiting for the output readers or running.
    struct Launch {
        build::BuildLaunch launch;
        std::string text, run_in;
        std::optional<std::filesystem::path> object_file;
        build::ObjectFileState before;
        // The unit a This object only or Build one object command built; none for Build everything.
        std::optional<std::string> unit;
    };
    std::optional<Launch> launch_;
    std::vector<std::unique_ptr<QLockFile>> locks_;
    std::optional<build::BuildGateLease> build_gate_;
    bool active_ = false, pending_ = false, asking_ = false;
    std::optional<DiffConfiguration> build_after_save_;
    std::uint64_t build_after_save_generation_ = 0;
    bool build_after_save_object_ = false;
    build::BuildAction build_after_save_action_ = build::BuildAction::OpenObject;
    mutable QString earlier_checked_root_;
    mutable bool earlier_found_ = false;
    QPointer<BuildSetupWindow> setup_;
    QLabel *status_ = nullptr, *strip_hint_ = nullptr, *strip_problem_ = nullptr, *strip_preview_ = nullptr,
           *strip_preview_label_ = nullptr;
    BuildCommandLine* line_ = nullptr;
    QWidget* strip_ = nullptr;
    QLineEdit *strip_command_ = nullptr, *strip_run_in_ = nullptr;
    QRadioButton *strip_this_machine_ = nullptr, *strip_shared_ = nullptr;
    QPushButton *run_ = nullptr, *cancel_ = nullptr, *set_up_ = nullptr;
    QToolButton* run_menu_ = nullptr;
    QAction *build_object_action_ = nullptr, *build_everything_action_ = nullptr;
    QPlainTextEdit* output_ = nullptr;
    BuildDiagnosticPane* diagnostics_ = nullptr;
    QTimer* timer_ = nullptr;
    QCheckBox* on_change_ = nullptr;
    QTimer* source_quiet_ = nullptr;
    std::unique_ptr<SourceChangeWatcher> source_watcher_;
    std::shared_ptr<SourceScanState> source_scan_;
    struct SourceThread {
        std::shared_ptr<std::atomic<bool>> done;
        std::jthread thread;
    };
    std::vector<SourceThread> source_threads_;
    // Stops the newest include scan, or the check after it.
    std::stop_source source_worker_{std::nostopstate};
    std::shared_ptr<const build::SourceWatchIndex> source_index_;
    std::string source_key_;
    bool source_object_ = false;
    std::uint64_t source_generation_ = 0;
    // Changes that no build has started for yet.
    struct SourcePending {
        std::vector<std::filesystem::path> changes;
        // By include_scan_key: those that arrived during a build or just after it, and those that had another content for a while. The
        // compiler may have read that content, so they need another build even when they are changed back.
        std::set<std::string> inside, middle;
        // A notification could not be read, so any watched file may have changed; and whether that was during a build.
        bool untrusted = false, untrusted_inside = false;
        bool empty() const { return changes.empty() && !untrusted; }
    } source_pending_;
    // What each watched file contained when the last automatic build started, or when it was first scanned.
    std::map<std::string, detail::FileContent> source_contents_;
    // Files that changed during the running build and are not compared yet.
    std::map<std::string, std::filesystem::path> source_during_;
    // The last automatic build started only because of SourcePending::middle.
    bool source_middle_build_ = false;
    QTimer* source_during_timer_ = nullptr;
    // Every path that can change what the watched objects are built from.
    std::set<std::string> source_known_;
    // Automatic builds in a row that changes during the build before each one started.
    int source_repeats_ = 0;
    // The status that says that the next automatic build waits; empty when none does.
    QString source_wait_status_;
    std::stop_source source_reader_{std::nostopstate};
    bool source_reading_ = false;
    std::uint64_t source_read_ = 0;
    // The start of the build that the running include scan follows.
    std::optional<std::filesystem::file_time_type> source_scan_build_;
    // Compared with file times only: this clock can be set back.
    std::filesystem::file_time_type build_started_{}, build_ended_{};
    std::optional<std::chrono::steady_clock::time_point> build_end_;
};
} // namespace diffzilla::gui
