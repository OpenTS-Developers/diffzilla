#pragma once
#include "diffzilla/diff_object_settings.hpp"
#include "build_gate.hpp"
#include "build_settings.hpp"
#include "build_command.hpp"
#include "unit_command_binding.hpp"
#include <QByteArray>
#include <QSet>
#include <QWidget>
#include <functional>
#include <memory>
#include <optional>
#include <thread>
class QCheckBox;
class QLabel;
class QComboBox;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTimer;
class QLockFile;
class QSettings;
class QLineEdit;
namespace diffzilla::build
{
struct SourceWatchIndex;
}
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui
{
class BuildDiagnosticPane;
class SourceChangeWatcher;
struct SourceScanState;
struct BuildRunState;
struct BuildResolveState;
struct BuildProjectContext {
    DiffConfiguration configuration;
    std::uint64_t generation = 0;
    std::optional<build::SharedBuildUnit> unit;
    bool editable = false;
    bool stable = true;
    std::string unit_selector;
    QString unit_problem;
    std::shared_ptr<const ResolvedObjectSettings> object_settings;
    std::uint64_t project_epoch = 0;
    bool settings_unsaved = false;
};
class BuildPanel final : public QWidget
{
    Q_OBJECT
  public:
    // ready() is a GUI-thread barrier: no child launches while it returns false.
    BuildPanel(QString project_root, std::function<bool()> ready, QWidget* parent = nullptr);
    ~BuildPanel() override;
    QSize minimumSizeHint() const override;
    bool running() const noexcept { return active_; }
    // True when an approved command for this scope can start now.
    bool can_run() const;
    QString coordination_directory() const;
    // A proposal is data, not an approval. Existing local approval is restored
    // only if every byte of its versioned configuration still matches.
    void set_proposal(build::CommandProposal);
    void set_project_context(BuildProjectContext);
    void review_shared(std::string scope);
    // True while Build on source change is watching for the approved command.
    bool watching_sources() const noexcept { return bool(source_watcher_); }
  public slots:
    void configure();
    void edit_project();
    void select_project_unit();
    void run();
    void cancel();
    void revoke();
    QString status_text() const;

  signals:
    void settingsRequested();
    void activeChanged(bool active);
    void finished(bool success);
    void projectConfigurationChanged(diffzilla::DiffConfiguration, std::uint64_t expected_generation);
    void projectUnitRequested(QString selector);

  private:
    friend struct diffzilla::testing::compare::WorkerProbe;
    QString coordination_root_;
    std::function<bool()> source_watch_rearm_;
    void poll();
    void poll_resolution();
    void review(std::optional<build::CommandProposal>, std::string scope = {}, std::string input_key = {});
    void adopt_proposal(build::CommandProposal, std::string scope, std::string input_key, std::string paths = {},
                        bool program_override = false);
    std::optional<std::string> current_project_key(std::string_view) const;
    bool shared_matches() const;
    // A reviewed shared command whose inputs no longer match: Build reviews it for the open object.
    bool needs_shared_review() const;
    bool locally_approved() const;
    void validate_launch_paths();
    void invalidate_shared_approval();
    void launch();
    void update_actions();
    void load_local();
    void acquire_locks(const build::CommandProposal&);
    QByteArray approval_key() const;
    std::string approval_context() const;
    void restore_local_approval();
    void save_local(bool approve);
    QString idle_hint() const;
    QString group() const;
    QString root_group() const;
    void set_command_scope(bool);
    bool prepare_simple();
    void sync_simple_fields();
    void remember_file_values();
    build::CommandProposal propose_simple(const QString &, const QString &) const;
    std::function<build::CommandProposal(const QString &, const QString &)> simple_proposer_;
    std::function<QString(const QString &)> simple_directory_picker_;
    void update_simple_directory();
    void update_simple_expansion();
    void save_simple_approval();
    void sync_unit_slot();
    void clear_command();
    std::optional<std::string> current_unit_key() const;
    bool unit_matches() const;
    void invalidate_unit_approval();
    void validate_unit_launch();
    void adopt_unit_binding(build::UnitCommandBinding);
    bool approval_epoch_matches(const QSettings&) const;
    // Build on source change: the identity of the approved unit command and
    // binding it may run, or none when it may not run.
    std::optional<std::string> source_watch_key() const;
    bool source_watch_settled() const;
    void set_source_watch(bool);
    void stop_source_watch(const QString& why);
    void start_source_scan();
    void source_scan_done(std::uint64_t generation);
    void source_changed(std::vector<std::filesystem::path>, bool rescan);
    void act_on_source_changes();
    void after_build();
    void release_locks();
    QString root_, local_problem_;
    QString root_group_;
    bool simple_approval_stored_ = false;
    QSet<QString> file_commands_, file_directories_;
    bool simple_mode_ = true;
    struct TypedField {
        bool eligible = true;
        std::optional<QString> edited;
        bool untrusted_history = false;
    } simple_command_typed_, simple_directory_typed_;
    QString simple_captured_command_, simple_captured_directory_;
    std::string simple_applied_settings_;
    QLineEdit *simple_command_ = nullptr, *simple_directory_ = nullptr;
    QLabel* simple_resolved_ = nullptr;
    QLabel* simple_expanded_ = nullptr;
    QWidget* simple_form_ = nullptr;
    std::function<bool()> ready_;
    std::optional<build::CommandProposal> proposal_;
    std::optional<build::CommandApproval> approval_;
    bool unit_mode_ = false, unit_launch_checked_ = false, reviewing_ = false;
    std::string unit_slot_;
    std::optional<build::UnitCommandBinding> unit_binding_;
    std::shared_ptr<build::LocalCommandApprovals> approvals_;
    std::shared_ptr<BuildRunState> state_;
    std::jthread worker_, resolver_;
    std::shared_ptr<BuildResolveState> resolving_;
    BuildProjectContext project_;
    bool project_ready_ = false, shared_invalidated_ = false;
    std::string shared_scope_, shared_inputs_, shared_paths_;
    bool shared_program_override_ = false, launch_paths_checked_ = false;
    std::vector<std::unique_ptr<QLockFile>> locks_;
    std::optional<build::BuildGateLease> build_gate_;
    bool active_ = false, pending_ = false;
    QLabel* status_ = nullptr;
    QComboBox* command_scope_ = nullptr;
    QPushButton *configure_ = nullptr, *run_ = nullptr, *cancel_ = nullptr, *revoke_ = nullptr;
    QPushButton *project_edit_ = nullptr, *project_all_ = nullptr, *project_unit_ = nullptr;
    QLabel* source_label_ = nullptr;
    QLabel* command_receipt_ = nullptr;
    QLabel* unit_label_ = nullptr;
    QPushButton* select_unit_ = nullptr;
    QSpinBox* timeout_ = nullptr;
    QPlainTextEdit* output_ = nullptr;
    BuildDiagnosticPane* diagnostics_ = nullptr;
    QTimer* timer_ = nullptr;
    QCheckBox* on_change_ = nullptr;
    QTimer* source_quiet_ = nullptr;
    std::unique_ptr<SourceChangeWatcher> source_watcher_;
    std::shared_ptr<SourceScanState> source_scan_;
    std::jthread source_worker_;
    std::shared_ptr<const build::SourceWatchIndex> source_index_;
    std::string source_key_;
    std::uint64_t source_generation_ = 0;
    std::vector<std::filesystem::path> source_changes_;
    bool source_untrusted_ = false, source_rebuild_after_ = false;
};
} // namespace diffzilla::gui
