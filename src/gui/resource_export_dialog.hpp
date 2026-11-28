#pragma once
#include "resource_export.hpp"
#include <QDialog>
#include <QPointer>
#include <optional>
class QComboBox;
class QLineEdit;
class QLabel;
class QPushButton;
class QPlainTextEdit;
class QTableWidget;
class QFileDialog;
namespace diffzilla::gui
{
class LatestTaskRunner;
class ResourceRecordDraft;
class ResourceExportDialog final : public QDialog
{
    Q_OBJECT
  public:
    ResourceExportDialog(std::shared_ptr<const diff::LinkedWorkbenchSource>, QWidget* parent = nullptr);
    ~ResourceExportDialog() override;
    bool uses_source(const std::shared_ptr<const diff::LinkedWorkbenchSource>&) const noexcept;
    void set_source(std::shared_ptr<const diff::LinkedWorkbenchSource>);
    void set_current(bool);
    void prepare();
    // Explicit output selected/confirmed by the caller; also used by the picker.
    void save_to(const QString&);
  signals:
    void preparationStarted();
    void saveStarted();

  protected:
    void closeEvent(QCloseEvent*) override;

  private:
    bool may_act() const;
    void invalidate(const QString&);
    void actions();
    void choose_save();
    DiffMaskSide selected_side() const noexcept;
    bool draft_current() const;
    ResourceHeaderDefaults default_headers() const;
    std::optional<ResourceRoute> selected_route() const;
    void render_records(std::optional<ResourceRoute> = {});
    void sync_order();
    void edit_record_headers();
    void inherit_record_headers();
    void omit_record();
    void move_record(int);
    void record_history(bool redo);
    void reset_record_draft();
    void order_changed();
    std::shared_ptr<const diff::LinkedWorkbenchSource> source_owner_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::shared_ptr<ResourceSaveGate> save_gate_;
    std::optional<PreparedResource> prepared_;
    std::unique_ptr<ResourceRecordDraft> record_draft_;
    std::uint64_t request_ = 0;
    bool current_ = false, suspended_ = false, closing_ = false, saving_ = false;
    QComboBox *side_, *order_;
    std::array<QLineEdit*, 4> fields_{};
    QLabel *status_, *summary_, *record_status_, *hashes_;
    QTableWidget* rows_;
    QPlainTextEdit* report_;
    QPushButton *prepare_, *save_, *cancel_, *copy_;
    QPushButton *record_edit_, *record_inherit_, *record_omit_, *record_up_, *record_down_, *record_reset_,
        *record_undo_, *record_redo_;
    QPointer<QFileDialog> chooser_;
    QPointer<QDialog> record_editor_;
};
} // namespace diffzilla::gui
