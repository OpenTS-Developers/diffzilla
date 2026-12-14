#pragma once
// The Build commands window, the approval popup a command from a file shows at its first use, and the
// list of commands from the settings files that this machine has not approved.
#include "build_setup.hpp"
#include <QDialog>
#include <QString>
#include <functional>
#include <map>
#include <optional>
class QComboBox;
class QGridLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QScrollArea;
class QSpinBox;
class QToolButton;
class QVBoxLayout;

namespace diffzilla::gui
{
// An object Preview for offers.
struct BuildSetupObject {
    build::SharedBuildUnit unit;
    QString label;
};
struct BuildSetupInputs {
    QString root;
    DiffConfiguration configuration;
    std::uint64_t generation = 0;
    // False while the project is busy: nothing can be saved.
    bool editable = true;
    // The object open on the Object or Symbol page.
    std::optional<build::SharedBuildUnit> open_object;
    // Every object of the mapping, read when the window opens.
    std::function<std::vector<BuildSetupObject>()> objects;
    // Shows Save and build. A window opened from Settings has no panel to build in.
    bool can_build = true;
};
enum class BuildSetupField { OneObject, Everything };

// "Shared settings (diff.toml)" or "This machine's settings (.local/diff.toml)".
QString build_command_source_text(build::BuildCommandSource);
// Why a typed command cannot be saved: a bad brace, an unknown placeholder, a line break. Empty when it can.
QString build_command_refusal(const QString& value);

class BuildSetupWindow final : public QDialog
{
    Q_OBJECT
  public:
    explicit BuildSetupWindow(BuildSetupInputs, QWidget* parent = nullptr);
    void focus_field(BuildSetupField);
    // The panel's setup strip had a command typed in: start from it.
    void set_typed(const QString& command, const QString& run_in, bool shared);
    // The disk and environment the preview reads. Tests supply their own.
    void set_file_system(build::BuildFileSystem);

  signals:
    // The settings to apply. Every command typed here is already approved on this machine.
    void saved(diffzilla::DiffConfiguration configuration, std::uint64_t generation, bool build);

  protected:
    bool eventFilter(QObject*, QEvent*) override;

  private:
    struct CommandRow {
        QLineEdit* field = nullptr;
        QLabel *preview = nullptr, *program = nullptr, *problem = nullptr;
        build::BuildCommandSlot slot = build::BuildCommandSlot::OneObject;
        // The text the window put in the field: from a file, or from an earlier version.
        QString initial;
        QString refusal;
    };
    BuildSetupInputs inputs_;
    build::BuildFileSystem files_;
    std::vector<BuildSetupObject> objects_;
    std::optional<build::SharedBuildUnit> preview_;
    QLineEdit *run_in_ = nullptr, *toolchain_root_ = nullptr;
    QLineEdit* insert_target_ = nullptr;
    QLabel *run_in_resolved_ = nullptr, *placeholder_title_ = nullptr, *object_only_title_ = nullptr;
    QLabel *save_note_ = nullptr, *toolchain_problem_ = nullptr, *forget_done_ = nullptr, *footer_ = nullptr;
    // Beside the buttons: why Save is not available.
    QLabel* refusal_ = nullptr;
    QScrollArea* scroll_ = nullptr;
    CommandRow one_, all_, only_;
    std::vector<std::pair<QPushButton*, QLabel*>> placeholders_;
    QComboBox *preview_for_ = nullptr, *toolchain_ = nullptr;
    QRadioButton *this_machine_ = nullptr, *shared_ = nullptr, *inherit_ = nullptr, *derive_ = nullptr;
    QSpinBox* timeout_ = nullptr;
    QToolButton *object_only_toggle_ = nullptr, *environment_toggle_ = nullptr;
    QPushButton *approve_all_ = nullptr, *forget_ = nullptr, *save_ = nullptr, *save_build_ = nullptr;
    QVBoxLayout* earlier_rows_ = nullptr;
    QString run_in_initial_, run_in_refusal_, toolchain_refusal_;
    // This object only, by [units] key: the text to save, and the text the window put there.
    std::map<std::string, QString> unit_commands_, unit_initial_;
    std::string only_key_;
    bool earlier_shown_ = false;

    void add_earlier_offers(QVBoxLayout&);
    void use_offer(const build::BuildCommandOffer&, std::optional<build::BuildCommandSlot>, std::optional<DiffSettingsFile>);
    void choose_preview(int index);
    void update_preview();
    void update_row(CommandRow&);
    void update_actions();
    void update_approval_actions();
    void insert_placeholder(const QString&);
    void approve_all();
    void forget();
    void save(bool build);
    // As tall as the content, so nothing scrolls, unless the screen is smaller. With grow_only it never shrinks.
    void fit_height(bool grow_only);
    DiffSettingsFile target() const;
    std::string run_in_text() const;
};

struct BuildApprovalRequest {
    build::BuildCommandSlot slot = build::BuildCommandSlot::OneObject;
    build::BuildCommandSource source = build::BuildCommandSource::Shared;
    QString text, line, object_label, run_in, resolved_run_in;
    // The text this machine approved before, when it differs.
    std::optional<QString> earlier;
};
// Run or Cancel. Cancel is the default, and Enter cancels. True when the user pressed Run.
bool ask_build_approval(QWidget* parent, const BuildApprovalRequest&);
} // namespace diffzilla::gui
