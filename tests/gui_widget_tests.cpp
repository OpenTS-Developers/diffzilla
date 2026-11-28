#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "gui/reference_browser.hpp"

#include <QAction>
#include <QApplication>
#include <QCommandLineParser>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDockWidget>
#include <QScrollArea>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QPointer>
#include <QSettings>
#include <QSignalSpy>
#include <QTableView>
#include <QTreeView>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QtTest>

#include <functional>
#include <stdexcept>

namespace {
using diffzilla::gui::MainWindow;
using diffzilla::gui::ReferenceTableModel;
using diffzilla::gui::Session;

struct Options {
    QString project, image, output, phase;
    bool screenshots = false;
};

void require(bool value, const QString& message)
{
    if (!value) throw std::runtime_error(message.toStdString());
}

class WidgetWorkflow final : public QObject {
    Q_OBJECT
public:
    explicit WidgetWorkflow(Options options) : options_(std::move(options)) {}

private:
    template<class T>
    T* control(MainWindow& window, const char* name)
    {
        auto* value = window.findChild<T*>(QString::fromLatin1(name));
        require(value != nullptr, "Missing widget: " + QString::fromLatin1(name));
        return value;
    }

    QString state() const
    {
        if (!window_) return "window unavailable";
        auto& session = window_->session();
        const auto& preview = session.preview();
        const auto query = window_->findChild<QLineEdit*>("targetSearch");
        const auto results = window_->findChild<QTableView*>("targetResults");
        const auto listing = window_->findChild<QTableView*>("listingView");
        const auto button = window_->findChild<QPushButton*>("applyRebind");
        const auto pick = window_->findChild<QToolButton*>("pickTarget");
        QStringList values{
            "busy=" + QString::number(session.busy()),
            "page=" + QString::number(session.page().requested.value, 16),
            "pending=" + QString::number(session.page().pending),
            "query=" + (query ? query->text() : "<missing>"),
            "selected-target=" + (results ? results->currentIndex().data(Qt::UserRole).toString() : "<missing>"),
            "target-rows=" + QString::number(results ? results->model()->rowCount() : -1),
            "selected-row=" + (listing ? listing->currentIndex().data(Qt::UserRole).toString() : "<missing>"),
            "apply=" + QString::number(button && button->isEnabled()),
            "pick=" + QString::number(pick && pick->isChecked()),
            "preview-reference=" + diffzilla::gui::text(preview.reference_id),
            "preview-target=" + diffzilla::gui::text(preview.target_id),
            "preview-addend=" + (preview.rebound ? QString::number(preview.rebound->addend) : "<none>"),
            "preview-problem=" + preview.problem};
        if (session.reference()) {
            const auto& reference = session.reference()->reference;
            values.push_back("reference=" + diffzilla::gui::text(reference.id));
            values.push_back("binding=" + diffzilla::gui::text(reference.target_id) + "+" + QString::number(reference.addend));
        } else values.push_back("reference=<none>");
        return values.join("; ");
    }

    void step(const QString& description)
    {
        qInfo().noquote() << "STEP" << ++step_ << description << "|" << state();
    }

    void wait_for(const std::function<bool()>& condition, const QString& description)
    {
        QElapsedTimer elapsed;
        elapsed.start();
        while (!condition()) {
            require(errors_.isEmpty(), "GUI reported: " + errors_.join('\n'));
            require(elapsed.elapsed() < 15000, "Timed out: " + description + "\n" + state());
            QTest::qWait(10);
        }
        require(errors_.isEmpty(), "GUI reported: " + errors_.join('\n'));
    }

    void idle(MainWindow& window)
    {
        wait_for([&] { return !window.session().busy(); }, "worker completion");
    }

    void enter(QLineEdit* edit, const char* value)
    {
        require(edit->isEnabled(), "Search field is disabled");
        QTest::mouseClick(edit, Qt::LeftButton);
        QTest::keyClick(edit, Qt::Key_A, Qt::ControlModifier);
        QTest::keyClicks(edit, value);
    }

    int result_row(QTableView* table, const QString& id)
    {
        for (int row = 0; row < table->model()->rowCount(); ++row)
            if (table->model()->index(row, 0).data(Qt::UserRole).toString() == id) return row;
        return -1;
    }

    void choose_result(QTableView* table, const QString& id, bool activate)
    {
        wait_for([&] { return result_row(table, id) >= 0; }, "search result " + id);
        const auto index = table->model()->index(result_row(table, id), 0);
        table->scrollTo(index);
        QTest::qWait(20);
        const auto position = table->visualRect(index).center();
        require(table->viewport()->rect().contains(position), "Search result is outside the viewport");
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, position);
        if (activate) QTest::mouseDClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, position);
    }

    void inspect(MainWindow& window)
    {
        step("inspect r-array-end");
        enter(control<QLineEdit>(window, "symbolSearch"), "r-array-end");
        choose_result(control<QTableView>(window, "symbolResults"), "r-array-end", true);
        wait_for([&] {
            const auto& reference = window.session().reference();
            return reference && reference->reference.id == "r-array-end";
        }, "relocation inspector");
        wait_for([&] { return !window.session().page().pending; }, "listing page");
        const auto* details = control<QTextBrowser>(window, "referenceDetails");
        require(details->toPlainText().contains("Stored observation"), "Inspector omits stored observation");
        require(details->toPlainText().contains("Image field target"), "Inspector omits image field target");
    }

    void binding(MainWindow& window, const char* target, std::int64_t addend)
    {
        wait_for([&] {
            const auto& value = window.session().reference();
            return value && value->reference.id == "r-array-end"
                && value->reference.target_id == target && value->reference.addend == addend;
        }, "expected binding");
        const auto& value = *window.session().reference();
        require(value.reference.observed_target == diffzilla::Rva{0x2040}, "Stored observation changed");
        require(value.image_target == diffzilla::Rva{0x2040}, "Decoded image target changed");
        require(value.intended == diffzilla::Rva{0x2040}, "Effective target changed");
        using namespace diffzilla::gui;
        const ReferenceQueryRequest identity{{ReferenceSubjectKind::Symbol, "s-next", diffzilla::Rva{0x2040}}, ReferenceMatch::Bound};
        window.session().query_references(identity, "r-array-end");
        wait_for([&] { return !window.session().reference_page().pending; }, "saved identity membership");
        const bool still_next = std::string_view(target) == "s-next";
        require(window.session().reference_page().total == (still_next ? 1u : 0u), "Rebinding did not update bound-symbol membership");
        require(window.session().reference_page().selection_missing == !still_next, "Bound query retained the wrong source selection");
        const ReferenceQueryRequest address{{ReferenceSubjectKind::Address, {}, diffzilla::Rva{0x2040}}, ReferenceMatch::Resolved};
        window.session().query_references(address, "r-array-end");
        wait_for([&] { return !window.session().reference_page().pending; }, "resolved address membership");
        const auto& page = window.session().reference_page();
        require(page.total == 1 && page.rows.size() == 1 && page.rows.front().reference.id == "r-array-end",
                "Rebinding changed the resolved-address membership");
        require(page.rows.front().reference.target_id == target && page.rows.front().reference.addend == addend,
                "Reference browser shows a stale saved binding");
        require(!page.selection_missing && page.selected_index.has_value(), "Address query lost the selected reference");
        window.session().clear_reference_query();
    }

    void open_target_picker(MainWindow& window)
    {
        auto* picker = control<QWidget>(window, "targetPicker");
        if (picker->isVisible()) return;
        auto* change = control<QPushButton>(window, "changeTargetButton");
        wait_for([&] { return change->isEnabled(); }, "Change target enabled");
        QTest::mouseClick(change, Qt::LeftButton);
        wait_for([&] { return picker->isVisible(); }, "target picker visible");
    }

    void select_target(MainWindow& window, const char* target, std::int64_t addend)
    {
        step("select target " + QString::fromLatin1(target));
        open_target_picker(window);
        enter(control<QLineEdit>(window, "targetSearch"), target);
        choose_result(control<QTableView>(window, "targetResults"), QString::fromLatin1(target), false);
        wait_for([&] {
            const auto& preview = window.session().preview();
            return preview.rebound && preview.target_id == target && preview.rebound->addend == addend;
        }, "calculated rebind preview");
        require(window.session().preview().intended == diffzilla::Rva{0x2040}, "Preview changed the effective target");
        require(control<QLabel>(window, "bindingPreview")->text().contains("0x00402040"),
                "Calculated preview is not visible");
        wait_for([&] { return control<QPushButton>(window, "applyRebind")->isEnabled(); }, "apply enabled");
    }

    void select_listing_row(MainWindow& window, std::uint32_t address)
    {
        step("select listing row " + QString::number(address, 16));
        auto* table = control<QTableView>(window, "listingView");
        int position = -1;
        wait_for([&] {
            const auto& rows = window.session().page().rows;
            for (std::size_t row = 0; row < rows.size(); ++row) {
                if (rows[row].start.value <= address && address < rows[row].end) {
                    position = static_cast<int>(row);
                    return true;
                }
            }
            return false;
        }, "listing row at " + QString::number(address, 16));
        const auto index = table->model()->index(position, 0);
        table->scrollTo(index);
        QTest::qWait(20);
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, table->visualRect(index).center());
    }

    void preview_controls(MainWindow& window)
    {
        auto* technical = control<QWidget>(window, "technicalDetails");
        auto* toggle = control<QToolButton>(window, "technicalDetailsToggle");
        require(!technical->isVisible() && !toggle->isChecked(), "Technical details should start collapsed");
        QTest::mouseClick(toggle, Qt::LeftButton);
        wait_for([&] { return technical->isVisible(); }, "technical details expanded");
        require(control<QTextBrowser>(window, "referenceDetails")->isVisible(), "Expanded technical details remain hidden");
        require(control<QTextBrowser>(window, "referenceDetails")->toPlainText().contains("Stored observation"),
                "Technical details lost the original observation");
        QTest::mouseClick(toggle, Qt::LeftButton);
        wait_for([&] { return !technical->isVisible(); }, "technical details collapsed");
        require(!control<QWidget>(window, "targetPicker")->isVisible(), "Target picker should start closed");
        select_target(window, "s-array", 0x40);
        QTest::mouseClick(control<QPushButton>(window, "cancelTargetButton"), Qt::LeftButton);
        wait_for([&] { return !control<QWidget>(window, "targetPicker")->isVisible()
            && !window.session().preview().rebound; }, "cancel clears target preview");
        require(!window.session().info().dirty, "Canceling a target preview changed the draft");
        require(window.session().reference() && window.session().reference()->reference.id == "r-array-end",
                "Canceling the target picker lost the inspected source");
        require(!control<QPushButton>(window, "applyRebind")->isEnabled(), "Canceled preview stayed actionable");
        select_target(window, "s-array", 0x40);
        select_listing_row(window, 0x1028);
        wait_for([&] { return !control<QPushButton>(window, "applyRebind")->isEnabled(); },
                 "unreferenced listing selection clears apply");
        inspect(window);
        select_target(window, "s-array", 0x40);
        enter(control<QLineEdit>(window, "targetSearch"), "s-next");
        wait_for([&] { return !control<QPushButton>(window, "applyRebind")->isEnabled(); },
                 "editing target search invalidates the old preview");
        auto* targets = control<QTableView>(window, "targetResults");
        wait_for([&] { return result_row(targets, "s-next") >= 0; }, "replacement target results");
        require(!control<QPushButton>(window, "applyRebind")->isEnabled(),
                "A hidden target preview stayed actionable without a selection");
        select_target(window, "s-array", 0x40);

        auto* pick = control<QToolButton>(window, "pickTarget");
        QTest::mouseClick(pick, Qt::LeftButton);
        require(pick->isChecked(), "Listing target picking did not activate");
        enter(control<QLineEdit>(window, "symbolSearch"), "s-array");
        choose_result(control<QTableView>(window, "symbolResults"), "s-array", true);
        wait_for([&] { return !window.session().page().pending
            && window.session().page().requested.value == 0x2000; }, "target listing navigation");
        select_listing_row(window, 0x2000);
        choose_result(targets, "s-array", false);
        wait_for([&] {
            const auto& preview = window.session().preview();
            return preview.rebound && preview.target_id == "s-array" && preview.rebound->addend == 0x40;
        }, "symbol selected from the actual target listing row");
        require(window.session().preview().reference_id == "r-array-end", "Picking a target lost the source reference");
        require(!window.session().info().dirty, "Preview-only interactions changed the draft");
        auto* source = control<QPushButton>(window, "backToSourceButton");
        require(source->isEnabled(), "Back to source is disabled while choosing a listing target");
        QTest::mouseClick(source, Qt::LeftButton);
        wait_for([&] { return !window.session().page().pending
            && window.session().page().requested == diffzilla::Rva{0x1008}; }, "return to the original operand");
        require(window.session().reference() && window.session().reference()->reference.id == "r-array-end",
                "Back to source changed the inspected reference");
        if (pick->isChecked()) QTest::mouseClick(pick, Qt::LeftButton);
        inspect(window);
    }

    void apply(MainWindow& window, const char* target, std::int64_t addend)
    {
        select_target(window, target, addend);
        QTest::mouseClick(control<QPushButton>(window, "applyRebind"), Qt::LeftButton);
        wait_for([&] { return !window.session().busy() && window.session().info().dirty; }, "dirty draft");
        binding(window, target, addend);
    }

    void shortcut(MainWindow& window, const char* action_name, QKeySequence key)
    {
        auto* action = control<QAction>(window, action_name);
        wait_for([&] { return action->isEnabled(); }, "enabled action " + QString::fromLatin1(action_name));
        auto* listing = control<QTableView>(window, "listingView");
        window.activateWindow();
        listing->setFocus();
        QTest::qWait(20);
        QSignalSpy triggered(action, &QAction::triggered);
        QTest::keySequence(listing, key);
        wait_for([&] { return triggered.count() == 1; }, "keyboard action " + QString::fromLatin1(action_name));
    }

    void save(MainWindow& window)
    {
        QSignalSpy saved(&window.session(), &Session::saved);
        shortcut(window, "saveAction", QKeySequence::Save);
        wait_for([&] { return saved.count() == 1 && !window.session().busy(); }, "save receipt");
        require(!window.session().info().dirty, "Save did not establish a clean snapshot");
        require(!saved.at(0).at(0).toString().isEmpty(), "Changed save omitted a receipt");
    }

    void capture(QWidget& widget, const QString& name)
    {
        if (options_.screenshots)
            require(widget.grab().save(QDir(options_.output).filePath(name + "-" + options_.phase + ".png")),
                    "Cannot save widget capture");
    }

    void create_project(MainWindow& window)
    {
        auto* action = control<QAction>(window, "newProjectAction");
        require(action->isEnabled(), "New project is disabled");
        const auto authored = diffzilla::load_pe(diffzilla::gui::native_path(options_.image));
        const auto descriptor = authored.file_offset(
            diffzilla::Rva{authored.directory(diffzilla::ImageDirectory::Import).rva}, 20);
        require(descriptor.has_value(), "Authored image has no import descriptor");
        auto bound_bytes = std::vector<std::byte>(authored.bytes().begin(), authored.bytes().end());
        std::uint32_t first_thunk = 0;
        for (unsigned byte = 0; byte != 4; ++byte)
            first_thunk |= std::to_integer<std::uint32_t>(bound_bytes.at(*descriptor + 16 + byte)) << (byte * 8);
        const auto put = [&](std::size_t offset, std::uint32_t value) {
            for (unsigned byte = 0; byte != 4; ++byte)
                bound_bytes.at(offset + byte) = static_cast<std::byte>((value >> (byte * 8)) & 255);
        };
        put(*descriptor, first_thunk);
        put(*descriptor + 4, 1);
        const auto bound_path = QDir(options_.output).filePath("bound-summary.exe");
        QFile bound_file(bound_path);
        require(bound_file.open(QIODevice::WriteOnly | QIODevice::NewOnly), "Cannot create bound import fixture");
        require(bound_file.write(reinterpret_cast<const char*>(bound_bytes.data()),
                                 static_cast<qint64>(bound_bytes.size())) == static_cast<qint64>(bound_bytes.size()),
                "Cannot write bound import fixture");
        bound_file.close();
        QString dialog_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "New project dialog did not open"; return; }
            auto* image = dialog->findChild<QLineEdit*>("newProjectImage");
            auto* destination = dialog->findChild<QLineEdit*>("newProjectDestination");
            auto* name = dialog->findChild<QLineEdit*>("newProjectName");
            auto* summary = dialog->findChild<QLabel*>("newProjectSummary");
            auto* seed = dialog->findChild<QCheckBox*>("seedImportsCheck");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!image || !destination || !name || !summary || !seed || !buttons) {
                dialog_error = "New project dialog controls are missing";
                dialog->reject();
                return;
            }
            if (!seed->isChecked()) { dialog_error = "Seeding is not offered by default"; dialog->reject(); return; }
            const auto fits = [&] {
                const QRect summary_rect(summary->mapTo(dialog, QPoint{}), summary->size());
                const QRect buttons_rect(buttons->mapTo(dialog, QPoint{}), buttons->size());
                return summary->height() >= summary->heightForWidth(summary->width())
                    && dialog->rect().contains(summary_rect) && summary_rect.bottom() < buttons_rect.top();
            };
            image->setText(QDir(options_.output).filePath(QStringLiteral("missing long folder ").repeated(12) + "missing.exe"));
            QTest::qWait(20);
            if (!summary->text().startsWith(QDir::toNativeSeparators(image->text()) + " does not exist. Choose the original executable.") || !fits()
                || summary->heightForWidth(summary->width()) <= summary->fontMetrics().height()) {
                dialog_error = "Wrapped executable error is missing or clipped"; dialog->reject(); return;
            }
            capture(*dialog, "new-project-error");
            image->setText(bound_path);
            if (!summary->text().contains("3 imported functions") ||
                !summary->text().contains("identities unavailable") || !fits()) {
                dialog_error = "Bound import observations were hidden or reported as known names: " + summary->text();
                dialog->reject(); return;
            }
            name->clear();
            image->setText(options_.image);
            if (!summary->text().contains("imported functions")) {
                dialog_error = "Dialog summary did not describe the image: " + summary->text();
                dialog->reject();
                return;
            }
            if (name->text().isEmpty()) { dialog_error = "Dialog proposed no project name"; dialog->reject(); return; }
            QTest::qWait(20);
            if (!summary->text().contains("0x00401000") || !fits()) {
                dialog_error = "New project summary has the wrong coordinate or is clipped";
                dialog->reject(); return;
            }
            capture(*dialog, "new-project");
            destination->setText(options_.output);
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
            QTest::qWait(20);
            if (!dialog->isVisible() || !summary->text().contains("already exists") || !fits()) {
                dialog_error = "New project validation message is missing or clipped";
                dialog->reject(); return;
            }
            destination->setText(QDir(options_.output).filePath("created"));
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        action->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return !errors_.isEmpty() || (window.session().info().loaded
            && window.session().info().has_image && !window.session().busy()); }, "project creation");
        require(errors_.isEmpty(), "Project creation failed: " + errors_.join("; "));
        const auto& info = window.session().info();
        require(!info.dirty, "A created project opened with unsaved changes");
        require(info.symbol_count == 3, "Creation did not seed the imports");
        require(info.contribution_count == 0, "Creation invented an allocation");
        require(info.undo_label == "Seed imports", "The seed group is missing from history");
        require(control<QAction>(window, "seedImportsAction")->isEnabled(), "Seeding stayed disabled");
    }

    void navigate_and_select(MainWindow& window, std::uint32_t address)
    {
        window.navigate(diffzilla::Rva{address});
        wait_for([&] { return !window.session().page().pending
            && window.session().page().requested.value == address; }, "listing at " + QString::number(address, 16));
        select_listing_row(window, address);
        wait_for([&] { return !window.session().contribution_view().pending
            && !window.session().symbol_view().pending; }, "inspection of " + QString::number(address, 16));
    }

    QDialog* opened_dialog(MainWindow& window, const char* name)
    {
        QDialog* dialog = nullptr;
        wait_for([&] {
            dialog = window.findChild<QDialog*>(QString::fromLatin1(name));
            return dialog && dialog->isVisible();
        }, QStringLiteral("the %1 dialog").arg(QString::fromLatin1(name)));
        return dialog;
    }

    void accept_dialog(QDialog* dialog)
    {
        auto* buttons = dialog->findChild<QDialogButtonBox*>();
        require(buttons != nullptr, "Dialog has no button box");
        QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    }

    void click_in_inspector(MainWindow& window, QAbstractButton* button, const char* scroll = "contributionScroll")
    {
        auto* area = control<QScrollArea>(window, scroll);
        if (area->widget()->isAncestorOf(button)) area->ensureWidgetVisible(button);
        else if (auto* edit = control<QToolButton>(window, "contributionEditToggle"); !edit->isChecked()) edit->click();
        QTest::qWait(20);
        require(button->isEnabled(), "The inspector control is disabled");
        QTest::mouseClick(button, Qt::LeftButton);
    }

    void allocate(MainWindow& window)
    {
        step("create a module");
        auto* modules = control<QDockWidget>(window, "modulesDock");
        modules->show(); modules->raise(); QTest::qWait(20);
        QString dialog_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "New module dialog did not open"; return; }
            auto* name = dialog->findChild<QLineEdit*>("moduleName");
            auto* path = dialog->findChild<QLineEdit*>("moduleObjectPath");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!name || !path || !buttons) { dialog_error = "New module dialog controls are missing"; dialog->reject(); return; }
            name->setText("Extra");
            if (path->text() != "Extra.obj") { dialog_error = "The object path was not proposed: " + path->text(); dialog->reject(); return; }
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        QTest::mouseClick(control<QPushButton>(window, "createModuleButton"), Qt::LeftButton);
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return !window.session().busy() && window.session().info().module_summaries.size() == 4; },
                 "the created module");
        auto* modules_view = control<QTreeView>(window, "modulesView");
        const auto count_modules = [](const auto& self, const QAbstractItemModel& model, const QModelIndex& parent) -> int {
            int modules = 0;
            for (int row = 0; row < model.rowCount(parent); ++row) {
                const auto index = model.index(row, 0, parent);
                modules += model.hasChildren(index) ? self(self, model, index) : 1;
            }
            return modules;
        };
        require(count_modules(count_modules, *modules_view->model(), {}) == 4, "The modules dock does not list every module");

        step("find the gap");
        auto* gaps = control<QDockWidget>(window, "gapsDock");
        gaps->show(); gaps->raise();
        window.resizeDocks({gaps}, {220}, Qt::Vertical);
        QTest::qWait(50);
        wait_for([&] { return !window.session().gaps().pending && !window.session().gaps().rows.empty(); }, "gap rows");
        auto* gaps_view = control<QTableView>(window, "gapsView");
        int gap_row = -1;
        for (int row = 0; row < gaps_view->model()->rowCount(); ++row) {
            if (gaps_view->model()->index(row, 0).data(Qt::UserRole).toUInt() == 0x1030) gap_row = row;
        }
        require(gap_row >= 0, "The unassigned span at 0x1030 is not listed");
        const auto gap_index = gaps_view->model()->index(gap_row, 0);
        gaps_view->scrollTo(gap_index); QTest::qWait(20);
        const auto gap_position = gaps_view->visualRect(gap_index).center();
        require(gaps_view->isVisible() && gaps_view->viewport()->rect().contains(gap_position),
                QStringLiteral("The gap row is not clickable: visible=%1 rect=%2x%3 point=%4,%5")
                    .arg(gaps_view->isVisible()).arg(gaps_view->viewport()->width()).arg(gaps_view->viewport()->height())
                    .arg(gap_position.x()).arg(gap_position.y()));
        QTest::mouseClick(gaps_view->viewport(), Qt::LeftButton, Qt::NoModifier, gap_position);
        QTest::mouseDClick(gaps_view->viewport(), Qt::LeftButton, Qt::NoModifier, gap_position);
        wait_for([&] { return !window.session().page().pending
            && window.session().page().requested.value == 0x1030; }, "navigation from the gaps view");

        step("create a contribution");
        dialog_error.clear();
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "Create contribution dialog did not open"; return; }
            auto* module = dialog->findChild<QComboBox*>("contributionModule");
            auto* section = dialog->findChild<QComboBox*>("contributionSection");
            auto* kind = dialog->findChild<QComboBox*>("contributionKind");
            auto* start = dialog->findChild<QLineEdit*>("contributionStart");
            auto* end = dialog->findChild<QLineEdit*>("contributionEnd");
            auto* conflicts = dialog->findChild<QCheckBox*>("allowConflictsCheck");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!module || !section || !kind || !start || !end || !conflicts || !buttons) {
                dialog_error = "Create contribution dialog controls are missing"; dialog->reject(); return;
            }
            if (conflicts->isChecked()) { dialog_error = "Conflicts are allowed by default"; dialog->reject(); return; }
            if (!section->currentText().startsWith(".text")) {
                dialog_error = "The containing section was not proposed: " + section->currentText();
                dialog->reject(); return;
            }
            const int chosen = module->findText("Extra");
            if (chosen < 0) { dialog_error = "The new module is not offered"; dialog->reject(); return; }
            module->setCurrentIndex(chosen);
            kind->setCurrentIndex(kind->findData(static_cast<int>(diffzilla::SectionKind::Code)));
            start->setText("0x00401040"); end->setText("0x00401080");
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        control<QAction>(window, "createContributionAction")->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 8; },
                 "the created contribution");

        step("set its alignment");
        navigate_and_select(window, 0x1040);
        auto* alignment = control<QComboBox>(window, "contributionAlignmentEdit");
        wait_for([&] { return alignment->isEnabled(); }, "the allocation editor");
        alignment->setCurrentIndex(alignment->findData(4));
        click_in_inspector(window, control<QPushButton>(window, "applyContributionButton"));
        wait_for([&] { return !window.session().busy() && window.session().contribution_view().contribution
            && window.session().contribution_view().contribution->alignment == 4u; }, "the applied alignment");

        step("split and merge it");
        navigate_and_select(window, 0x1060);
        auto* split = control<QPushButton>(window, "splitContributionButton");
        wait_for([&] { return split->isEnabled(); }, "split enabled");
        click_in_inspector(window, split);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 9; }, "the split");
        navigate_and_select(window, 0x1040);
        auto* merge = control<QPushButton>(window, "mergeContributionButton");
        wait_for([&] { return merge->isEnabled(); }, "merge enabled");
        click_in_inspector(window, merge);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 8; }, "the merge");
        navigate_and_select(window, 0x1040);
        const auto& view = window.session().contribution_view();
        require(view.contribution && view.contribution->rva.value == 0x1040 && view.end == 0x1080,
                "The merged allocation lost its extent");
        require(view.contribution->alignment == 4u, "The merged allocation lost the head's alignment");

        step("save the allocation edits");
        save(window);
        require(window.session().info().contribution_count == 8, "Saving changed the allocations");
    }

    void define_symbols(MainWindow& window)
    {
        step("create the module");
        QString module_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { module_error = "New module dialog did not open"; return; }
            auto* name = dialog->findChild<QLineEdit*>("moduleName");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!name || !buttons) { module_error = "New module dialog controls are missing"; dialog->reject(); return; }
            name->setText("entry");
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        control<QDockWidget>(window, "modulesDock")->show();
        QTest::mouseClick(control<QPushButton>(window, "createModuleButton"), Qt::LeftButton);
        require(module_error.isEmpty(), module_error);
        wait_for([&] { return !window.session().busy() && window.session().info().module_summaries.size() == 1; },
                 "the created module");

        step("decode the entry point");
        navigate_and_select(window, 0x1000);
        require(window.session().page().rows.front().kind == diffzilla::ListingRowKind::Gap,
                "A seeded project already decodes its unowned bytes");
        auto* compare_symbol = control<QAction>(window, "showDiffAction");
        require(!compare_symbol->isEnabled()
                && compare_symbol->toolTip() == "This row is a gap; there is no symbol to compare.",
                "Compare this symbol is offered on a gap: " + compare_symbol->toolTip());
        auto* decode = control<QAction>(window, "decodeAsCodeAction");
        require(decode->isEnabled() && !decode->isChecked(), "Decode as code is unavailable on an unowned row");
        const auto history = window.session().info().undo_label;
        decode->trigger();
        wait_for([&] { return !window.session().busy() && !window.session().page().pending
            && !window.session().page().rows.empty()
            && window.session().page().rows.front().kind == diffzilla::ListingRowKind::Instruction; }, "decoded rows");
        require(window.session().page().rows.front().tentative
                && window.session().page().rows.front().owners.empty(), "Decoded gap rows claim an owner");
        require(window.session().info().undo_label == history,
                "Decoding on request added an undo group");

        step("define the function it shows");
        navigate_and_select(window, 0x1000);
        require(control<QAction>(window, "defineFunctionAction")->isEnabled(), "Define function is unavailable");
        control<QAction>(window, "defineFunctionAction")->trigger();
        auto* definition = opened_dialog(window, "defineDialog");
        auto* proposed = definition->findChild<QLineEdit*>("defineEnd");
        auto* module = definition->findChild<QComboBox*>("defineModule");
        auto* name = definition->findChild<QLineEdit*>("defineName");
        auto* status = definition->findChild<QLabel*>("defineStatus");
        require(proposed && module && name && status, "Define dialog controls are missing");
        require(proposed->text() == "0x00401012", "The sweep proposed " + proposed->text());
        require(status->text().contains("instructions"), "The proposal did not explain itself: " + status->text());
        require(module->findText("entry") >= 0, "The new module is not offered");
        module->setCurrentIndex(module->findText("entry"));
        name->setText("_entry");
        auto* review = definition->findChild<QCheckBox*>("reviewDiscovery");
        auto* manual = definition->findChild<QCheckBox*>("manualDefinition");
        require(review && manual && !review->isChecked() && !manual->isChecked(), "Discovery review defaults claim approval");
        manual->setChecked(true);
        capture(*definition, "define-function");
        accept_dialog(definition);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 1
            && window.session().info().symbol_count == 4; }, "the defined function");

        step("rename it and record its size");
        navigate_and_select(window, 0x1000);
        require(window.session().symbol_view().symbol
                && window.session().symbol_view().symbol->name == "_entry", "The Symbol tab lost the definition");
        require(control<QAction>(window, "showDiffAction")->isEnabled()
                && control<QAction>(window, "showDiffAction")->toolTip() == "Compares a symbol or opens an export package.",
                "Compare this symbol stays disabled on a symbol");
        QString dialog_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "Rename dialog did not open"; return; }
            auto* linkage = dialog->findChild<QLineEdit*>("symbolName");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!linkage || !buttons) { dialog_error = "Rename dialog controls are missing"; dialog->reject(); return; }
            if (linkage->text() != "_entry") {
                dialog_error = "The rename dialog proposed " + linkage->text(); dialog->reject(); return;
            }
            if (!dialog->findChildren<QComboBox*>().isEmpty()) {
                dialog_error = "Rename has creation-only dropdowns"; dialog->reject(); return;
            }
            capture(*dialog, "rename-symbol");
            linkage->setText("_start");
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        control<QAction>(window, "renameSymbolAction")->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return !window.session().busy() && !window.session().symbol_view().pending
            && window.session().symbol_view().symbol
            && window.session().symbol_view().symbol->name == "_start"; }, "the renamed symbol");
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "Size dialog did not open"; return; }
            auto* size = dialog->findChild<QLineEdit*>("symbolSize");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!size || !buttons) { dialog_error = "Size dialog controls are missing"; dialog->reject(); return; }
            if (!size->text().isEmpty()) {
                dialog_error = "A defined function already claims a size"; dialog->reject(); return;
            }
            size->setText("0x12");
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        control<QAction>(window, "setSymbolSizeAction")->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return !window.session().busy() && !window.session().symbol_view().pending
            && window.session().symbol_view().symbol
            && window.session().symbol_view().symbol->size == std::uint64_t{0x12}; }, "the recorded size");

        step("define a datum");
        navigate_and_select(window, 0x3000);
        require(control<QAction>(window, "defineDataAction")->isEnabled(), "Define data is unavailable");
        control<QAction>(window, "defineDataAction")->trigger();
        auto* datum = opened_dialog(window, "defineDialog");
        auto* datum_name = datum->findChild<QLineEdit*>("defineName");
        auto* datum_end = datum->findChild<QLineEdit*>("defineEnd");
        auto* datum_module = datum->findChild<QComboBox*>("defineModule");
        require(datum_name && datum_end && datum_module, "Define dialog controls are missing");
        datum_module->setCurrentIndex(datum_module->findText("entry"));
        datum_name->setText("_flag");
        datum_end->setText("0x00403004");
        accept_dialog(datum);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 2
            && window.session().info().symbol_count == 5; }, "the defined datum");

        step("name it for display");
        navigate_and_select(window, 0x3000);
        auto* inspector = control<QDockWidget>(window, "inspectorDock"); inspector->show(); inspector->raise();
        control<QTabWidget>(window, "inspectorTabs")->setCurrentWidget(control<QScrollArea>(window, "symbolScroll"));
        auto* display = control<QLineEdit>(window, "symbolDisplayNameEdit");
        wait_for([&] { return display->isEnabled(); }, "the symbol editor");
        display->setText("flag word");
        click_in_inspector(window, control<QPushButton>(window, "applySymbolButton"), "symbolScroll");
        wait_for([&] { return !window.session().busy() && !window.session().symbol_view().pending
            && window.session().symbol_view().symbol
            && window.session().symbol_view().symbol->display_name == "flag word"; }, "the display name");

        step("save and export");
        save(window);
        auto* modules = control<QComboBox>(window, "moduleSelector");
        const int chosen = modules->findText("entry");
        require(chosen >= 0, "The defined module is not selectable");
        modules->setCurrentIndex(chosen);
        idle(window);
        export_package(window, "defined");
    }

    void scan_references(MainWindow& window)
    {
        step("define the helper the entry point calls");
        navigate_and_select(window, 0x1020);
        control<QAction>(window, "decodeAsCodeAction")->trigger();
        wait_for([&] { return !window.session().busy() && !window.session().page().pending
            && !window.session().page().rows.empty()
            && window.session().page().rows.front().tentative; }, "decoded helper rows");
        control<QAction>(window, "defineFunctionAction")->trigger();
        auto* definition = opened_dialog(window, "defineDialog");
        auto* end = definition->findChild<QLineEdit*>("defineEnd");
        auto* module = definition->findChild<QComboBox*>("defineModule");
        auto* name = definition->findChild<QLineEdit*>("defineName");
        require(end && module && name, "Define dialog controls are missing");
        require(end->text() == "0x00401027", "The sweep proposed " + end->text());
        module->setCurrentIndex(module->findText("entry"));
        name->setText("_helper");
        definition->findChild<QCheckBox*>("reviewDiscovery")->setChecked(true);
        accept_dialog(definition);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 3; },
                 "the defined helper");

        step("scan the module");
        auto* modules = control<QComboBox>(window, "moduleSelector");
        const int chosen = modules->findText("entry");
        require(chosen >= 0, "The defined module is not selectable");
        modules->setCurrentIndex(chosen);
        idle(window);
        auto* scan = control<QAction>(window, "scanModuleAction");
        require(scan->isEnabled(), "Scan module is unavailable");
        scan->trigger();
        wait_for([&] { return !window.session().busy() && window.session().info().reference_count == 3; },
                 "the proposed references");
        require((window.session().scan_result().summary.added + window.session().scan_result().summary.unchanged
                + window.session().scan_result().summary.updated) == 3
                && window.session().scan_result().summary.unbound == 0,
                "The scan proposed " + window.session().scan_result().text);

        step("read the marks it left in the listing");
        navigate_and_select(window, 0x1000);
        const auto& marked = window.session().page().rows.front();
        require(marked.fields.size() == 1 && marked.field_states.size() == 1,
                "The indirect call carries no reference field");
        require(marked.field_states.front() == diffzilla::ReferenceState::Accepted,
                "A code relocation is not stored");

        auto* dock = control<QDockWidget>(window, "candidatesDock");
        require(dock->isVisible(), "Scanning did not open the Candidates dock");
        auto* candidates = control<QTableView>(window, "candidateResults");
        auto* model = qobject_cast<ReferenceTableModel*>(candidates->model());
        require(model != nullptr, "The Candidates dock has no model");
        wait_for([&] { return model->rowCount() == 0; }, "no undecided code relocations");
        const auto strike = [&](std::uint32_t source) {
            navigate_and_select(window, source);
            wait_for([&] { return !window.session().busy() && window.session().reference()
                && window.session().reference()->reference.source.value == source; }, "the selected relocation");
            auto* inspector = control<QDockWidget>(window, "inspectorDock"); inspector->show(); inspector->raise();
            control<QTabWidget>(window, "inspectorTabs")->setCurrentWidget(control<QScrollArea>(window, "referenceScroll"));
            click_in_inspector(window, control<QPushButton>(window, "rejectReferenceButton"), "referenceScroll");
            idle(window);
        };
        step("strike out one relocation in the Reference tab");
        strike(0x1008);
        wait_for([&] { return model->rowCount() == 1; }, "the struck-out relocation");
        step("restore another relocation from the Reference tab");
        strike(0x1002);
        wait_for([&] { return model->rowCount() == 2; }, "two struck-out relocations");
        click_in_inspector(window, control<QPushButton>(window, "acceptReferenceButton"), "referenceScroll");
        wait_for([&] { return !window.session().busy() && model->rowCount() == 1; }, "the restored relocation");
        step("restore only the filtered rows shown in the dock");
        strike(0x100d);
        auto* search = control<QLineEdit>(window, "candidateSearch"); search->setText("_helper");
        wait_for([&] { return !window.session().busy() && model->rowCount() == 1
            && model->entry(0) && model->entry(0)->reference.source.value == 0x100d; }, "the shown relocation");
        dock->show(); dock->raise();
        QTest::mouseClick(control<QPushButton>(window, "acceptShownButton"), Qt::LeftButton);
        wait_for([&] { return !window.session().busy() && model->rowCount() == 0; }, "the shown restore");
        search->clear();
        wait_for([&] { return !window.session().busy() && model->rowCount() == 1
            && model->entry(0) && model->entry(0)->reference.source.value == 0x1008; }, "the hidden strike-out stays");

        step("save and export");
        save(window);
        export_package(window, "scanned");
    }

    void export_whole_project(MainWindow& window)
    {
        step("export every module through one dialog");
        idle(window);
        auto* action = control<QAction>(window, "exportProjectAction");
        require(action->isEnabled(), "Export project is disabled");
        QSignalSpy exported(&window.session(), &Session::exported);
        QString dialog_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "Export project dialog did not open"; return; }
            auto* directory = dialog->findChild<QLineEdit*>("exportDirectory");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!directory || !buttons) { dialog_error = "Export project dialog controls are missing"; return; }
            directory->setText(QDir(options_.output).filePath("whole"));
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        action->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return exported.count() == 1 && !window.session().busy(); }, "whole-project export");

        step("read the per-module result table");
        const auto& result = window.session().export_result();
        require(result.scope == "project", "The result does not describe a whole-project export");
        require(result.blocked == 0 && result.exported == result.units.size(),
                "A module did not export: " + QString::number(result.blocked) + " blocked");
        auto* dock = control<QDockWidget>(window, "exportDock");
        require(dock->isVisible(), "Exporting the project did not open the Export dock");
        auto* results = control<QTableView>(window, "exportResults");
        require(results->model() != nullptr
                && results->model()->rowCount() == static_cast<int>(result.units.size()),
                "The Export dock lists a different number of modules");
        require(results->model()->index(0, 1).data().toString() == "exported",
                "The Export dock does not name each result");
    }

    void report(const QString& phase, qint64 open_ms, qint64 total_ms)
    {
        QJsonObject value{{"phase", phase}, {"open_ms", open_ms},
            {"total_ms", total_ms}, {"screenshot", screenshot_size_}};
        QFile file(QDir(options_.output).filePath("widget-" + phase + ".json"));
        require(file.open(QIODevice::WriteOnly), "Cannot write widget report");
        const auto bytes = QJsonDocument(value).toJson(QJsonDocument::Indented);
        require(file.write(bytes) == bytes.size(), "Incomplete widget report");
    }

    void export_package(MainWindow& window, const QString& name)
    {
        idle(window);
        auto* action = control<QAction>(window, "exportAction");
        require(action->isEnabled(), "Export is disabled");
        QSignalSpy exported(&window.session(), &Session::exported);
        QString dialog_error;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) { dialog_error = "Export dialog did not open"; return; }
            auto* directory = dialog->findChild<QLineEdit*>("exportDirectory");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            if (!directory || !buttons) {
                dialog_error = "Export dialog controls are missing";
                dialog->reject();
                return;
            }
            directory->setText(QDir(options_.output).filePath(name));
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
        });
        action->trigger();
        require(dialog_error.isEmpty(), dialog_error);
        wait_for([&] { return exported.count() == 1 && !window.session().busy(); }, "export " + name);
        require(exported.at(0).at(0).toString().size() == 64, "Export omitted its content identity");
    }

    void switch_definition(MainWindow& window)
    {
        step("create a switch module");
        window.session().create_module("switch", "switch.obj");
        wait_for([&] { return !window.session().busy() && window.session().info().module_summaries.size() == 1; }, "switch module");
        save(window);
        navigate_and_select(window, 0x1000);
        const auto history = window.session().info().undo_label;
        control<QAction>(window, "defineFunctionAction")->trigger();
        auto* dialog = opened_dialog(window, "defineDialog");
        auto* end = dialog->findChild<QLineEdit*>("defineEnd");
        auto* status = dialog->findChild<QLabel*>("defineStatus");
        require(end && end->text() == "0x00401028" && status && status->text().contains("Confirmed inline DWORD table"),
            "Switch proposal omitted its cases/trailing table");
        require(!dialog->findChild<QCheckBox*>("reviewDiscovery")->isChecked()
            && !dialog->findChild<QCheckBox*>("manualDefinition")->isChecked(), "Switch review defaults approve uncertain ownership");
        capture(*dialog, "define-switch");
        dialog->reject();
        wait_for([&] { return !window.findChild<QDialog*>("defineDialog"); }, "canceled switch dialog");
        require(!window.session().info().dirty && window.session().info().contribution_count == 0
            && window.session().info().reference_count == 0 && window.session().info().undo_label == history,
            "Canceled switch discovery changed the project");
        control<QAction>(window, "defineFunctionAction")->trigger();
        dialog = opened_dialog(window, "defineDialog");
        dialog->findChild<QLineEdit*>("defineName")->setText("switch_function");
        accept_dialog(dialog);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 1
            && window.session().info().reference_count == 3; }, "reviewed switch group");
        navigate_and_select(window, 0x1023);
        require(window.session().page().rows.front().start.value == 0x1020
            && window.session().page().rows.front().text.startsWith("dd ")
            && window.session().page().rows.front().owners.size() == 1, "Native listing split or decoded the inline table");
        capture(window, "switch-table");
        shortcut(window, "undoAction", QKeySequence::Undo);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 0; }, "switch undo");
        require(window.session().info().reference_count == 0 && !window.session().info().dirty, "Switch undo left candidates behind");
        shortcut(window, "redoAction", QKeySequence::Redo);
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == 1; }, "switch redo");
        navigate_and_select(window, 0x1020); save(window);
    }

    void screenshot(MainWindow& window)
    {
        if (!options_.screenshots) return;
        const auto pixmap = window.grab();
        require(pixmap.save(QDir(options_.output).filePath("window-" + options_.phase + ".png")),
                "Cannot save widget screenshot");
        screenshot_size_ = QJsonObject{{"width", pixmap.width()}, {"height", pixmap.height()},
                                     {"device_pixel_ratio", pixmap.devicePixelRatio()}};
    }

private slots:
    void workflow()
    {
        try {
            QElapsedTimer elapsed;
            elapsed.start();
            MainWindow window;
            window_ = &window;
            connect(&window.session(), &Session::targetsChanged, this, [&] { qInfo().noquote() << "TARGETS" << state(); });
            connect(&window.session(), &Session::referenceChanged, this, [&] { qInfo().noquote() << "REFERENCE" << state(); });
            connect(&window.session(), &Session::previewChanged, this, [&] { qInfo().noquote() << "PREVIEW" << state(); });
            connect(&window.session(), &Session::errorOccurred, this, [&](const QString& error) { errors_.push_back(error); });
            window.show();
            QTest::qWait(50);
            window.activateWindow();
            if (options_.phase == "create") {
                create_project(window);
                const auto created_ms = elapsed.elapsed();
                screenshot(window);
                require(errors_.isEmpty(), "Unexpected GUI errors");
                require(window.close(), "Clean window did not close");
                report(options_.phase, created_ms, elapsed.elapsed());
                return;
            }
            window.open_project(options_.project, options_.phase == "reopen" ? QString{} : options_.image);
            wait_for([&] { return window.session().info().loaded && window.session().info().has_image
                && !window.session().busy(); }, "project/image open");
            const auto open_ms = elapsed.elapsed();
            require(!control<QWidget>(window, "targetPicker")->isVisible(), "Picker opens before a target change is requested");
            require(!control<QWidget>(window, "technicalDetails")->isVisible(), "Technical details are open by default");
            require(!control<QAction>(window, "showRawNamesAction")->isChecked(), "Raw symbol names are shown by default");
            auto* listing = control<QTableView>(window, "listingView");
            require(!listing->isColumnHidden(7), "Raw bytes column should start visible");
            if (options_.phase != "define" && options_.phase != "scan" && options_.phase != "project" && options_.phase != "switch") {
                auto* modules = control<QComboBox>(window, "moduleSelector");
                const int index = modules->findData("module-main");
                require(index >= 0, "Synthetic module is absent");
                modules->setCurrentIndex(index);
            }
            idle(window);
            if (options_.phase != "allocate" && options_.phase != "define" && options_.phase != "scan"
                && options_.phase != "project" && options_.phase != "switch")
                inspect(window);
            if (options_.phase == "exercise") {
                binding(window, "s-next", 0);
                preview_controls(window);
                select_target(window, "s-array", 0x40);
                screenshot(window);
                QTest::mouseClick(control<QPushButton>(window, "applyRebind"), Qt::LeftButton);
                wait_for([&] { return window.session().info().dirty && !window.session().busy(); }, "rebind");
                binding(window, "s-array", 0x40);
                require(control<QAction>(window, "undoAction")->text() == "Undo"
                    && control<QAction>(window, "redoAction")->text() == "Redo", "Undo/Redo toolbar labels grew with history IDs");
                shortcut(window, "undoAction", QKeySequence::Undo);
                wait_for([&] { return !window.session().info().dirty && !window.session().busy(); }, "draft undo");
                binding(window, "s-next", 0);
                shortcut(window, "redoAction", QKeySequence::Redo);
                wait_for([&] { return window.session().info().dirty && !window.session().busy(); }, "draft redo");
                binding(window, "s-array", 0x40);
                save(window);
                shortcut(window, "undoAction", QKeySequence::Undo);
                wait_for([&] { return window.session().info().dirty && !window.session().busy(); }, "undo after save");
                binding(window, "s-next", 0);
                save(window);
                export_package(window, "undo-saved");
                shortcut(window, "redoAction", QKeySequence::Redo);
                wait_for([&] { return window.session().info().dirty && !window.session().busy(); }, "redo after save");
                binding(window, "s-array", 0x40);
                save(window);
                export_package(window, "rebound");
                export_package(window, "repeat");
            } else if (options_.phase == "allocate") {
                allocate(window);
                screenshot(window);
            } else if (options_.phase == "define") {
                define_symbols(window);
                screenshot(window);
            } else if (options_.phase == "scan") {
                scan_references(window);
                screenshot(window);
            } else if (options_.phase == "switch") {
                switch_definition(window); screenshot(window);
            } else if (options_.phase == "project") {
                export_whole_project(window);
                screenshot(window);
            } else if (options_.phase == "reopen") {
                binding(window, "s-array", 0x40);
                require(!window.session().info().dirty, "Fresh process reopened a dirty draft");
                screenshot(window);
                export_package(window, "reopened");
            } else {
                binding(window, "s-array", 0x40);
                apply(window, "s-next", 0);
                save(window);
                binding(window, "s-next", 0);
                screenshot(window);
                export_package(window, "restored");
            }
            require(errors_.isEmpty(), "Unexpected GUI errors");
            require(window.close(), "Clean window did not close");
            report(options_.phase, open_ms, elapsed.elapsed());
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
    }

private:
    Options options_;
    QPointer<MainWindow> window_;
    unsigned step_ = 0;
    QStringList errors_;
    QJsonObject screenshot_size_;
};
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCommandLineParser parser;
    parser.setApplicationDescription("Synthetic GUI widget acceptance driver");
    parser.addHelpOption();
    for (const auto& name : {"project", "image", "out", "phase"})
        parser.addOption(QCommandLineOption(QString::fromLatin1(name), QString::fromLatin1(name), "value"));
    parser.addOption(QCommandLineOption("screenshots", "Save a screenshot for each phase"));
    parser.process(app);
    Options options{parser.value("project"), parser.value("image"), parser.value("out"), parser.value("phase"),
                    parser.isSet("screenshots")};
    if (options.project.isEmpty() || options.image.isEmpty() || options.output.isEmpty()
        || !QStringList{"create", "exercise", "reopen", "restore", "allocate", "define", "scan",
                        "project", "switch"}.contains(options.phase)) {
        parser.showHelp(2);
    }
    if (!QDir().mkpath(options.output)) return 2;
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("widgets");
    qunsetenv("DIFFZILLA_IMAGE");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, QDir(options.output).filePath("settings"));
    // Screenshots for the manual need the theme the app starts with.
    if (qEnvironmentVariableIsSet("DIFFZILLA_THEME")) diffzilla::gui::apply_saved_theme();
    const auto log_path = QDir(options.output).filePath("qt-test-" + options.phase + ".txt");
    WidgetWorkflow tests(std::move(options));
    return QTest::qExec(&tests, QStringList{QString::fromLocal8Bit(argv[0]), "-o", log_path + ",txt"});
}

#include "gui_widget_tests.moc"
