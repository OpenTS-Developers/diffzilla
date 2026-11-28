#pragma once
#include "session.hpp"
#include <QDialog>
#include <QPointer>
#include <functional>
#include <map>
#include <optional>
#include <set>
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QMessageBox;
class QVBoxLayout;
namespace diffzilla::gui
{
class SettingsWindow final : public QDialog
{
    Q_OBJECT
  public:
    explicit SettingsWindow(Session &, QWidget *parent = nullptr);
    void refresh();
    void set_project_problems(QString);
    // Escape and closing the window ask before they discard a change that was not applied; with none they close at
    // once. Cancel discards without asking.
    void reject() override;
    // True when no unapplied change waits. Otherwise `answer` receives true after Discard and false on Keep editing.
    bool confirm_close(std::function<void(bool)> answer);
    bool asking_to_discard() const;

  protected:
    bool event(QEvent *) override;

  private:
    struct PathRow;
    // One section's change that waits for its Apply button or for OK.
    struct Commit
    {
        std::function<DiffConfiguration(const DiffConfiguration &)> edit;
        std::function<void()> accepted;
        QString problem;
        // The path row the problem is about, if any.
        const PathRow *row = nullptr;
    };
    Session &session_;
    std::vector<std::shared_ptr<PathRow>> paths_;
    const PathRow* footer_path_ = nullptr;
    QVBoxLayout *object_rows_;
    QLabel *problems_, *message_, *library_status_;
    QListWidget *libraries_;
    QLineEdit *library_input_;
    QComboBox *library_file_;
    bool library_dirty_ = false;
    bool library_use_shared_ = false;
    DiffConfiguration library_basis_;
    bool probe_paths_ = true;
    bool constructing_ = true;
    std::string pending_digest_;
    std::uint64_t pending_generation_ = 0;
    std::function<void()> accepted_;
    // Objects whose paths were added on this page and whose entry waits for Apply or OK.
    std::set<StableId> pending_objects_;
    // Changes outside the settings files, such as approving a chosen network path, that the edits of a commit collect.
    std::vector<std::function<void()>> commit_effects_;
    // The effects of the change sent to the project, run when the project accepts it and dropped when it refuses it.
    std::vector<std::function<void()>> accepted_effects_;
    // Sections other than the path rows: each returns its change when it has one waiting.
    std::vector<std::function<std::optional<Commit>()>> pending_;
    std::vector<std::function<void()>> discarders_;
    void refresh_metadata();
    void set_footer(const QString&, const PathRow* = nullptr);
    std::vector<std::function<void()>> refreshers_;
    void add_path(QVBoxLayout &, QString label, QString name, std::vector<std::string> key, int base, bool folder,
                  StableId object = {});
    void refresh_path(PathRow &);
    Commit path_commit(const std::shared_ptr<PathRow> &);
    std::optional<Commit> objects_commit();
    void apply_path(const std::shared_ptr<PathRow> &);
    void stage_path(PathRow &, bool shared);
    void browse(PathRow &);
    Commit library_commit();
    void apply_libraries();
    void stage_shared_libraries();
    void refresh_libraries();
    void apply_all(bool close);
    void discard();
    // Discards every change that was not applied and closes the window.
    void discard_and_close();
    bool has_pending_changes();
    // The same question can first come from Settings and later block a project action.
    void ask_discard();
    QPointer<QMessageBox> discard_question_;
    std::function<void(bool)> discard_answer_;
    // True while the change OK sent waits for the project: closing then discards at once.
    bool ok_in_flight_ = false;
    // Sends the change to the project; true when it was sent and waits for the project's answer.
    bool change(const std::function<DiffConfiguration(const DiffConfiguration &)> &,
                std::function<void()> accepted = {});
    // Once the session is idle, a change it did not accept waits no longer: clears what waited for it.
    void forget_unanswered_change();
    // True while This machine's values cannot be set: .local/diff.toml could not be read, or it changed on disk and
    // is not reloaded yet.
    bool local_unread() const;
    // The mapping's objects, read again only when the module list or the object settings change.
    struct ObjectIndex
    {
        QList<ModuleSummary> summaries;
        std::shared_ptr<const ResolvedObjectSettings> settings;
        // The objects the choice lists, in its order.
        std::vector<std::pair<StableId, QString>> listed;
        // Every module's and object's path by ID.
        std::map<StableId, QString> paths;
        bool read = false;
        // The object choice lists other objects than these.
        bool choice_stale = true;
    };
    ObjectIndex objects_;
    // Reads the objects again if the session's module list or object settings changed.
    void update_objects();
    std::optional<QString> object_path(const StableId &);
};
// The session's mapper is the lifetime anchor even when the comparison opens Settings.
void set_settings_owner(Session &, QWidget &);
// One non-modal page per session, whichever window opens it; all entry points use it.
SettingsWindow *open_settings(Session &, QWidget *owner);
// Asks, then reloads the saved project and This machine's settings. The mapper's Reload and the Settings page's
// Reload use it.
void reload_saved_project(Session &, QWidget *parent);
} // namespace diffzilla::gui
