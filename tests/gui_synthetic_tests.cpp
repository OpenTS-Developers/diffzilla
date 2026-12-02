#include "gui/window.hpp"
#include "diffzilla/project.hpp"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QCommandLineParser>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QTableView>
#include <QTableWidget>
#include <QTextBrowser>
#include <QTimer>
#include <QtTest>

#include <algorithm>
#include <functional>
#include <map>
#include <stdexcept>

namespace {
using namespace diffzilla;
using namespace diffzilla::gui;

struct Options { QString project, image, output, phase; };
struct FunctionSpec { const char* key; const char* name; std::uint32_t start, end; bool uncertain; };
constexpr FunctionSpec functions[] = {
    {"main", "_demo_main", 0x1000, 0x1017, true},
    {"helper", "_demo_helper", 0x1040, 0x104c, false},
    {"switch", "_demo_switch", 0x1100, 0x1128, false},
};
void require(bool condition, const QString& message)
{
    if (!condition) throw std::runtime_error(message.toStdString());
}
QByteArray bytes(const QString& path)
{
    QFile file(path); require(file.open(QIODevice::ReadOnly), "Cannot read " + path); return file.readAll();
}
const ProjectReference& reference_at(const Project& project, std::uint32_t source)
{
    const auto found = std::ranges::find_if(project.references, [source](const auto& row) { return row.source.value == source; });
    require(found != project.references.end(), "Missing reference at RVA " + QString::number(source, 16)); return *found;
}
const ProjectSymbol& symbol_named(const Project& project, const char* name)
{
    const auto found = std::ranges::find_if(project.symbols, [name](const auto& row) { return row.name == name; });
    require(found != project.symbols.end(), "Missing symbol " + QString::fromLatin1(name)); return *found;
}
const Contribution& contribution_at(const Project& project, std::uint32_t start, std::uint32_t end)
{
    const auto found = std::ranges::find_if(project.contributions, [=](const auto& row) { return row.rva.value == start && row.size == end - start; });
    require(found != project.contributions.end(), "Missing contribution at RVA " + QString::number(start, 16)); return *found;
}

// The driver reads snapshots/session presentation for assertions. Every mutation
// is initiated by a shipped widget or QAction; no CLI edit or Session mutation
// method substitutes for the controls being tested.
class SyntheticWorkflow final : public QObject {
    Q_OBJECT
public:
    explicit SyntheticWorkflow(Options options) : options_(std::move(options)) {}
private:
    template<class T> T* control(QObject& parent, const char* name)
    {
        auto* result = parent.findChild<T*>(QString::fromLatin1(name));
        require(result, "Missing control " + QString::fromLatin1(name)); return result;
    }
    void step(const QString& message)
    {
        qInfo().noquote() << "STEP" << message; steps_.push_back(message);
    }
    void wait_for(const std::function<bool()>& ready, const QString& description, bool allow_error = false)
    {
        QElapsedTimer elapsed; elapsed.start();
        while (!ready()) {
            require(allow_error || errors_.isEmpty(), "GUI error: " + errors_.join('\n'));
            require(elapsed.elapsed() < 15000, "Timed out waiting for " + description);
            QTest::qWait(10);
        }
        require(allow_error || errors_.isEmpty(), "GUI error: " + errors_.join('\n'));
    }
    void idle(MainWindow& window)
    {
        wait_for([&] { return !window.session().busy(); }, "worker completion");
    }
    void enter(QLineEdit* edit, const QString& value)
    {
        require(edit->isEnabled(), "Text field is disabled");
        QTest::mouseClick(edit, Qt::LeftButton);
        QTest::keyClick(edit, Qt::Key_A, Qt::ControlModifier); QTest::keyClicks(edit, value);
    }
    void choose(QComboBox* combo, int index)
    {
        require(combo->isEnabled() && index >= 0, "Unavailable combo choice");
        // Select the final widget value atomically, matching the existing GUI
        // import tests. Stepping through intermediate values invokes the Match
        // modal before Evidence; native mutation still goes through Review/Apply.
        combo->setCurrentIndex(index);
        require(combo->currentIndex() == index, QStringLiteral("Combo %1 chose %2, expected %3")
            .arg(combo->objectName()).arg(combo->currentIndex()).arg(index));
    }
    void click(QPushButton* button)
    {
        require(button->isEnabled() && button->isVisible(), "Button not actionable: " + button->objectName());
        QTest::mouseClick(button, Qt::LeftButton);
    }
    void shortcut(MainWindow& window, const char* name, QKeySequence keys)
    {
        auto* action = control<QAction>(window, name);
        wait_for([&] { return action->isEnabled(); }, "action " + QString::fromLatin1(name));
        auto* listing = control<QTableView>(window, "listingView");
        window.activateWindow(); listing->setFocus(); QTest::qWait(20);
        QSignalSpy triggered(action, &QAction::triggered); QTest::keySequence(listing, keys);
        wait_for([&] { return triggered.count() == 1; }, "shortcut " + QString::fromLatin1(name));
    }
    void accept(QDialog& dialog)
    {
        auto* buttons = dialog.findChild<QDialogButtonBox*>(); require(buttons, "Dialog lacks buttons");
        click(buttons->button(QDialogButtonBox::Ok));
    }
    void navigate(MainWindow& window, std::uint32_t address)
    {
        QString problem;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "gotoDialog") { problem = "Go to dialog did not open"; return; }
            try {
                auto* input = control<QLineEdit>(*dialog, "addressInput");
                // Typing straight away replaces what is there.
                if (dialog->focusWidget() != input || !input->hasSelectedText()) problem = "Go to did not open ready to type";
                choose(control<QComboBox>(*dialog, "addressKind"), 0);
                enter(input, va_text(address, 0x400000)); accept(*dialog);
            } catch (const std::exception& error) { problem = QString::fromUtf8(error.what()); dialog->reject(); }
        });
        auto* go = control<QAction>(window, "gotoAction"); require(go->isEnabled(), "Go to action disabled"); go->trigger();
        require(problem.isEmpty(), problem);
        wait_for([&] { return !window.session().page().pending && window.session().page().requested.value == address
            && !window.session().contribution_view().pending && window.session().contribution_view().cursor.value == address
            && !window.session().symbol_view().pending; }, "listing/inspectors at " + QString::number(address, 16));
    }
    QDialog* dialog(MainWindow& window, const char* name)
    {
        QDialog* result = nullptr;
        wait_for([&] { result = window.findChild<QDialog*>(QString::fromLatin1(name)); return result && result->isVisible(); },
            "dialog " + QString::fromLatin1(name)); return result;
    }
    void close_dialog(MainWindow& window, QDialog* value)
    {
        QPointer<QDialog> guarded(value);
        auto* buttons = value->findChild<QDialogButtonBox*>(); require(buttons, "Review lacks close control");
        click(buttons->button(QDialogButtonBox::Cancel));
        wait_for([&] { return guarded.isNull(); }, "closed review dialog"); idle(window);
    }
    int result_row(QTableView* table, const QString& id)
    {
        for (int row = 0; row < table->model()->rowCount(); ++row)
            if (table->model()->index(row, 0).data(Qt::UserRole).toString() == id) return row;
        return -1;
    }
    void select_result(QTableView* table, const QString& id, bool activate = false, Qt::KeyboardModifiers modifiers = Qt::NoModifier)
    {
        wait_for([&] { return result_row(table, id) >= 0; }, "result " + id);
        const auto index = table->model()->index(result_row(table, id), 0); table->scrollTo(index); QTest::qWait(20);
        const auto point = table->visualRect(index).center();
        require(table->isVisible() && table->viewport()->rect().contains(point), "Result is outside the visible viewport");
        QTest::mouseClick(table->viewport(), Qt::LeftButton, modifiers, point);
        if (activate) QTest::mouseDClick(table->viewport(), Qt::LeftButton, modifiers, point);
    }
    void inspect_reference(MainWindow& window, const ProjectReference& row)
    {
        enter(control<QLineEdit>(window, "symbolSearch"), text(row.id));
        select_result(control<QTableView>(window, "symbolResults"), text(row.id), true);
        wait_for([&] { const auto& ref = window.session().reference(); return ref && ref->reference.id == row.id
            && !window.session().page().pending; }, "reference inspector");
    }
    void binding(MainWindow& window, const ProjectReference& original, const StableId& target, std::int64_t addend)
    {
        wait_for([&] { const auto& ref = window.session().reference(); return ref && ref->reference.id == original.id
            && ref->reference.target_id == target && ref->reference.addend == addend; }, "saved binding presentation");
        const auto& ref = *window.session().reference();
        require(ref.reference.observed_target == original.observed_target && ref.image_target == original.observed_target
            && ref.intended == original.observed_target && ref.reference.state == original.state,
            "Rebind changed original observation, decoded field, state or effective address");
    }
    void rebind(MainWindow& window, const ProjectReference& original, const StableId& target, std::int64_t addend)
    {
        inspect_reference(window, original);
        click(control<QPushButton>(window, "changeTargetButton"));
        wait_for([&] { return control<QWidget>(window, "targetPicker")->isVisible(); }, "target picker");
        enter(control<QLineEdit>(window, "targetSearch"), text(target));
        select_result(control<QTableView>(window, "targetResults"), text(target));
        wait_for([&] { const auto& preview = window.session().preview(); return preview.rebound && preview.target_id == target
            && preview.rebound->addend == addend; }, "calculated target/addend preview");
        require(window.session().preview().intended == original.observed_target, "Preview altered effective address");
        require(control<QLabel>(window, "bindingPreview")->text().contains(va_text(original.observed_target->value, 0x400000)),
            "Calculated target VA is not shown");
        click(control<QPushButton>(window, "applyRebind")); idle(window); binding(window, original, target, addend);
    }
    void save(MainWindow& window, bool expect_receipt = true)
    {
        QSignalSpy saved(&window.session(), &Session::saved);
        shortcut(window, "saveAction", QKeySequence::Save);
        wait_for([&] { return saved.count() == 1 && !window.session().busy(); }, "Save receipt");
        require(!window.session().info().dirty && window.session().info().save_problem.isEmpty(), "Save did not establish clean snapshot");
        require(!expect_receipt || !saved.at(0).at(0).toString().isEmpty(), "Changed Save omitted a receipt");
        ++saves_;
    }
    Project saved_project()
    {
        // The window's own work after a save can hold the project lock for a moment; the window's reads wait for it too.
        QElapsedTimer waited; waited.start();
        for (;;) {
            try { return load_project_snapshot(native_path(options_.project)).project(); }
            catch (const ProjectBusyError&) { if (waited.elapsed() > 5000) throw; }
            QTest::qWait(10);
        }
    }
    void capture(QWidget& widget, const QString& name)
    {
        if (auto* window = qobject_cast<MainWindow*>(&widget)) {
            wait_for([&] { const auto& session = window->session(); return !session.busy() && !session.page().pending
                && !session.symbol_catalog_page().pending && !session.contribution_view().pending && !session.symbol_view().pending; },
                "settled window capture");
            QTest::qWait(20);
        }
        const auto image = widget.grab(); require(!image.isNull(), "Empty window capture");
        const auto file = name + ".png"; require(image.save(QDir(options_.output).filePath(file), "PNG"), "Cannot save capture");
        captures_.push_back(QJsonObject{{"file", file}, {"width", image.width()}, {"height", image.height()},
            {"device_pixel_ratio", image.devicePixelRatio()}});
    }
    void verify_references(const Project& before, const Project& after, const std::map<std::uint32_t, std::pair<StableId, std::int64_t>>& changes)
    {
        require(after.references.size() == before.references.size(), "Reference count changed");
        for (const auto& old : before.references) {
            const auto& now = reference_at(after, old.source.value); const auto change = changes.find(old.source.value);
            require(now.id == old.id && now.contribution_id == old.contribution_id && now.kind == old.kind
                && now.observed_target == old.observed_target && now.state == old.state && now.provenance == old.provenance,
                "Reference identity/state/observation changed");
            require(now.target_id == (change == changes.end() ? old.target_id : change->second.first)
                && now.addend == (change == changes.end() ? old.addend : change->second.second), "Unexpected saved binding");
        }
    }
    void rebind_phase(MainWindow& window, const Project& original)
    {
        step("Read reviewed references from native project");
        require(original.references.size() == 14, "Expected 13 true rows and rejected magic");
        require(std::ranges::count_if(original.references, [](const auto& row) { return row.state == ReferenceState::Accepted; }) == 13,
            "The starting references are not reviewed");
        const auto& first = reference_at(original, 0x4044); const auto& second = reference_at(original, 0x4048);
        const auto& dispatch = reference_at(original, 0x1108);
        const auto array = symbol_named(original, "_demo_array").id; const auto next = symbol_named(original, "_demo_next").id;
        const auto switch_anchor = anchor_id(contribution_at(original, 0x1100, 0x1128).id);
        step("Actual target controls rebind array-end to array +0x40"); rebind(window, first, array, 0x40); save(window);
        verify_references(original, saved_project(), {{0x4044, {array, 0x40}}}); capture(window, "rebind-array-end");
        step("Keyboard Undo after Save, Save inverse, Redo, Save rebound");
        shortcut(window, "undoAction", QKeySequence::Undo); idle(window); binding(window, first, first.target_id, first.addend); save(window);
        verify_references(original, saved_project(), {});
        shortcut(window, "redoAction", QKeySequence::Redo); idle(window); binding(window, first, array, 0x40); save(window);
        step("Actual target controls rebind backward next -0x40 and explicit contribution anchor +0x20");
        rebind(window, second, next, -0x40); capture(window, "rebind-negative-addend");
        rebind(window, dispatch, switch_anchor, 0x20); save(window);
        const std::map<std::uint32_t, std::pair<StableId, std::int64_t>> changes{
            {0x4044, {array, 0x40}}, {0x4048, {next, -0x40}}, {0x1108, {switch_anchor, 0x20}}};
        verify_references(original, saved_project(), changes);
        capture(window, "rebind-contribution-anchor");
        step("Actual split/merge actions on spare data");
        navigate(window, 0x4088); const auto count = window.session().info().contribution_count;
        auto* split = control<QAction>(window, "splitContributionAction"); require(split->isEnabled(), "Split is disabled"); split->trigger();
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == count + 1; }, "spare split");
        navigate(window, 0x4080); auto* merge = control<QAction>(window, "mergeContributionAction");
        wait_for([&] { return merge->isEnabled(); }, "merge enabled"); merge->trigger();
        wait_for([&] { return !window.session().busy() && window.session().info().contribution_count == count; }, "spare merge");
        save(window, false); const auto before_refusal = saved_project();
        require(contribution_at(before_refusal, 0x4080, 0x4090).id == contribution_at(original, 0x4080, 0x4090).id,
            "Split/merge replaced the spare head identity");
        step("Actual split action refuses byte RVA 0x4045 inside a four-byte field");
        navigate(window, 0x4045); const auto generation = window.session().info().generation;
        const auto history = window.session().info().undo_label;
        require(split->isEnabled(), "Straddling-field split is unavailable"); split->trigger();
        wait_for([&] { return !window.session().busy() && !errors_.isEmpty(); }, "field split refusal", true);
        require(errors_.size() == 1 && errors_.front().contains("field", Qt::CaseInsensitive), "Unexpected split refusal: " + errors_.join('\n'));
        refusal_ = errors_.front(); errors_.clear();
        require(window.session().info().generation == generation && window.session().info().undo_label == history
            && !window.session().info().dirty && window.session().info().contribution_count == count,
            "Refused split changed draft/history");
        require(saved_project().digest == before_refusal.digest, "Refused split changed canonical files");
        verify_references(original, saved_project(), changes); capture(window, "rebind-field-refusal");
    }
    void verify_functions(const Project& project)
    {
        for (const auto& spec : functions) {
            const auto& symbol = symbol_named(project, spec.name); const auto& owner = contribution_at(project, spec.start, spec.end);
            require(symbol.kind == SymbolKind::Function && symbol.rva == Rva{spec.start} && symbol.contribution_id == owner.id,
                "Function lacks exact native ownership");
            require(resolve_module(project, owner.module_id).name == "Workshop", "Function has wrong module");
        }
    }
    void define_phase(MainWindow& window, const Project& original)
    {
        require(original.references.empty(), "Definition phase starts with reference rows");
        for (const auto& spec : functions) {
            step("Keyboard P discovery and reviewed definition of " + QString::fromLatin1(spec.key));
            navigate(window, spec.start); shortcut(window, "defineFunctionAction", QKeySequence(Qt::Key_P));
            auto* definition = dialog(window, "defineDialog");
            const auto& proposal = window.session().discovery_result().proposal;
            require(proposal.primary.end == spec.end && proposal.complete == !spec.uncertain,
                "Native discovery extent/completeness differs from authored fixture");
            auto* review = control<QCheckBox>(*definition, "reviewDiscovery");
            require(!review->isChecked() && !control<QCheckBox>(*definition, "manualDefinition")->isChecked(), "Definition preapproved review/manual mode");
            require(control<QLineEdit>(*definition, "defineEnd")->text() == va_text(spec.end, 0x400000), "Wrong displayed End VA");
            auto* module = control<QComboBox>(*definition, "defineModule"); choose(module, module->findText("Workshop"));
            enter(control<QLineEdit>(*definition, "defineName"), QString::fromLatin1(spec.name));
            if (spec.uncertain) {
                accept(*definition);
                require(definition->isVisible() && control<QLabel>(*definition, "defineStatus")->text().contains("Review"),
                    "Main uncertainty was not gated by explicit review");
                QTest::mouseClick(review, Qt::LeftButton);
            }
            require(review->isChecked() == spec.uncertain, "Only main should acknowledge uncertainty");
            capture(*definition, "define-" + QString::fromLatin1(spec.key));
            QPointer<QDialog> guarded(definition); const auto before = window.session().info().contribution_count; accept(*definition);
            wait_for([&] { return !window.session().busy() && guarded.isNull()
                && window.session().info().contribution_count == before + 1; }, "defined native function");
        }
        step("Save native discovery groups with eight relocations without targets"); save(window);
        const auto saved = saved_project(); verify_functions(saved);
        require(saved.references.size() == 8 && std::ranges::all_of(saved.references, [](const auto& row) { return row.state == ReferenceState::Accepted; }),
            "Function discovery did not retain eight relocations without targets");
        navigate(window, 0x1123);
        require(window.session().page().rows.front().start.value == 0x1120 && window.session().page().rows.front().text.startsWith("dd "),
            "Inline switch table is decoded as instructions or split at byte navigation");
        capture(window, "define-native-switch-table");
    }
private slots:
    void workflow()
    {
        try {
            QElapsedTimer elapsed; elapsed.start(); const auto original_bytes = bytes(options_.image); const auto original = saved_project();
            const auto physical_image = load_pe(native_path(options_.image));
            require(original.image.image_base == 0x400000 && original.image.image_size == 0x7000 && physical_image.sections().size() == 6
                && physical_image.sha256() == original.image.sha256,
                "Driver requires the six-section synthetic image");
            MainWindow window; connect(&window.session(), &Session::errorOccurred, this, [&](const QString& error) { errors_.push_back(error); });
            window.resize(1440, 960); window.show(); window.activateWindow(); QTest::qWait(50);
            window.open_project(options_.project, options_.image);
            wait_for([&] { return window.session().info().loaded && window.session().info().has_image && !window.session().busy(); }, "native project/image open");
            require(!window.session().info().dirty, "Starting snapshot is dirty");
            const auto open_ms = elapsed.elapsed();
            if (options_.phase == "rebind") rebind_phase(window, original);
            else if (options_.phase == "define") define_phase(window, original);
            require(errors_.isEmpty() && !window.session().info().dirty, "Phase left errors or unsaved changes");
            require(bytes(options_.image) == original_bytes && saved_project().id == original.id, "Original image bytes/project identity changed");
            capture(window, "window-" + options_.phase); require(window.close(), "Clean window did not close");
            QJsonObject report{{"phase", options_.phase}, {"open_ms", open_ms}, {"total_ms", elapsed.elapsed()}, {"saves", saves_},
                {"steps", steps_}, {"captures", captures_}, {"original_image_unchanged", true}, {"actual_qt_controls", true}, {"expected_refusal", refusal_}};
            QFile file(QDir(options_.output).filePath("gui-synthetic-" + options_.phase + ".json")); require(file.open(QIODevice::WriteOnly | QIODevice::NewOnly), "Cannot publish driver report");
            const auto data = QJsonDocument(report).toJson(QJsonDocument::Indented); require(file.write(data) == data.size(), "Incomplete driver report");
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
private:
    Options options_;
    QStringList errors_;
    QJsonArray steps_, captures_;
    QString refusal_;
    int saves_ = 0;
};
}
int main(int argc, char** argv)
{
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv); QCommandLineParser parser; parser.addHelpOption();
    parser.setApplicationDescription("Actual Qt-control acceptance driver for the synthetic fixture (never executes the PE)");
    for (const auto& name : {"project", "image", "out", "phase"}) parser.addOption(QCommandLineOption(name, name, "value"));
    parser.process(app); Options options{parser.value("project"), parser.value("image"), parser.value("out"), parser.value("phase")};
    if (options.project.isEmpty() || options.image.isEmpty() || options.output.isEmpty()
        || !QStringList{"rebind", "define"}.contains(options.phase)) parser.showHelp(2);
    if (QDir(options.output).exists() || !QDir().mkpath(options.output)) { qCritical("Output must be a new directory"); return 2; }
    QCoreApplication::setOrganizationName("diffzilla-tests"); QCoreApplication::setApplicationName("gui-synthetic"); qunsetenv("DIFFZILLA_IMAGE");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, QDir(options.output).filePath("settings"));
    const auto log = QDir(options.output).filePath("qt-synthetic-" + options.phase + ".txt"); SyntheticWorkflow tests(std::move(options));
    return QTest::qExec(&tests, QStringList{QString::fromLocal8Bit(argv[0]), "-o", log + ",txt"});
}
#include "gui_synthetic_tests.moc"
