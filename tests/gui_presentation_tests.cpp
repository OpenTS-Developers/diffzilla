#include "gui/window.hpp"
#include "gui_reachability_probe.hpp"
#include "synthetic_pe.hpp"
#include "diffzilla/seed.hpp"
#include "gui/theme.hpp"
#include "gui/cursor_status.hpp"
#include "gui/icons.hpp"

#include <QAction>
#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QScrollArea>
#include <QStatusBar>
#include <QTimer>
#include <QBrush>
#include <QColor>
#include <QComboBox>
#include <QDockWidget>
#include <QDir>
#include <QFont>
#include <QFontInfo>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScreen>
#include <QHeaderView>
#include <QLabel>
#include <QRegularExpression>
#include <QScrollBar>
#include <QStyle>
#include <QStyleOptionViewItem>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QTableView>
#include <QTreeView>
#include <QTemporaryDir>
#include <QTabWidget>
#include <QTest>
#include <QTextBrowser>
#include <QTextDocument>
#include <QSemaphore>
#include <QToolButton>
#include <QToolBar>
#include <QImage>
#include <QCheckBox>
#include <QItemSelectionModel>
#include <QHelpEvent>
#include <QToolTip>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <cmath>
#include <fstream>
#include <functional>
#include <limits>
#include <iterator>
#include <set>
#include <stdexcept>
#include <thread>

namespace {
using namespace diffzilla;
using namespace diffzilla::gui;

constexpr std::string_view reference_id = "12345678-1111-2222-3333-444444444444";
constexpr std::string_view source_id = "87654321-1111-2222-3333-444444444444";
constexpr std::string_view main_contribution = "aaaaaaaa-1111-2222-3333-444444444444";

void require(bool value, std::string_view message)
{
    if (!value) throw std::runtime_error(std::string(message));
}

// GUI idle does not imply its read-only filesystem probe released the native
// lock. Retry only that bounded admission conflict.
ProjectSnapshot read_project(const QString& path)
{
    for (unsigned attempt = 0;; ++attempt) {
        try { return load_project_snapshot(native_path(path)); }
        catch (const ProjectBusyError&) {
            if (attempt == 1000) throw;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
}

class ReferenceWorkerGate {
public:
    explicit ReferenceWorkerGate(Session& session) : state_(std::make_shared<State>())
    {
        session.enqueue([state = state_] { state->entered = true; state->resume.acquire(); });
    }
    ~ReferenceWorkerGate() { release(); }
    bool entered() const { return state_->entered.load(); }
    void release() { if (!released_) { released_ = true; state_->resume.release(); } }
private:
    struct State { std::atomic_bool entered{false}; QSemaphore resume; };
    std::shared_ptr<State> state_;
    bool released_ = false;
};

template<class T> T* control(MainWindow& window, const char* name)
{
    auto* value = window.findChild<T*>(QString::fromLatin1(name));
    require(value != nullptr, std::string("Missing presentation control: ") + name);
    return value;
}

int row_for(QAbstractItemView& table, std::string_view id)
{
    for (int row = 0; row < table.model()->rowCount(); ++row) {
        if (table.model()->index(row, 0).data(Qt::UserRole).toString() == text(id)) return row;
    }
    return -1;
}

void search(MainWindow& window, const QString& query, bool targets = false)
{
    auto* input = control<QLineEdit>(window, targets ? "targetSearch" : "symbolSearch");
    QSignalSpy reply(&window.session(), targets ? &Session::targetsChanged : &Session::symbolCatalogChanged);
    if (input->text() == query) input->setText({});
    input->setText(query);
    reply.clear();
    require(QTest::qWaitFor([&] { return reply.count() != 0 && (targets || !window.session().symbol_catalog_page().pending); }, 10000), "Presentation search timed out");
}

void choose(MainWindow& window, QTableView& table, std::string_view id, bool activate)
{
    require(row_for(table, id) >= 0, "Expected stable ID is missing from presentation results");
    auto index = table.model()->index(row_for(table, id), 0);
    table.scrollTo(index);
    QTest::qWait(20);
    index = table.model()->index(row_for(table, id), 0);
    const auto point = table.visualRect(index).center();
    require(table.viewport()->rect().contains(point), "Presentation result is outside the viewport");
    QTest::mouseClick(table.viewport(), Qt::LeftButton, Qt::NoModifier, point);
    if (activate) QTest::mouseDClick(table.viewport(), Qt::LeftButton, Qt::NoModifier, point);
    (void)window;
}

Project fixture()
{
    Project p;
    p.id = "presentation-project"; p.name = "Synthetic presentation";
    p.image = {"presentation-image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x3000};
    p.sections = {{"section", ".text", Rva{0x1000}, 0x3000}};
    p.modules = {{"module-main", "Main", "main.obj", "modules/main.toml"},
                 {"module-other", "Other", "other.obj", "modules/other.toml"}};
    p.contributions = {{std::string(main_contribution), "module-main", "section", Rva{0x1000}, 0x100, SectionKind::Code, 1},
                       {"contribution-other", "module-other", "section", Rva{0x2000}, 0x100, SectionKind::Code, 1}};
    p.symbols = {{"symbol-main", "_CreateFileA@28", {}, std::string(main_contribution), Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                 {"symbol-member", "?End@Benchmark@@QAEXXZ", {}, std::string(main_contribution), Rva{0x1010}, SymbolBinding::External, SymbolKind::Function},
                 {"symbol-other", "_Other@4", {}, "contribution-other", Rva{0x2000}, SymbolBinding::External, SymbolKind::Function}};
    p.references = {{std::string(reference_id), std::string(main_contribution), Rva{0x1040}, RelocationKind::Dir32,
                    "symbol-main", 0, Rva{0x1000}, ReferenceState::Accepted, std::string(source_id) + ":1"}};
    p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
        {{std::string(source_id), "Generated presentation CSV", std::string(64, 'b'), "1"}}}};
    return p;
}

std::vector<std::byte> double_reference_image()
{
    std::vector<std::byte> bytes(0x600);
    const auto put16 = [&](std::size_t offset, std::uint16_t value) {
        for (unsigned i = 0; i < 2; ++i) bytes[offset + i] = static_cast<std::byte>(value >> (i * 8));
    };
    const auto put32 = [&](std::size_t offset, std::uint32_t value) {
        for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = static_cast<std::byte>(value >> (i * 8));
    };
    constexpr std::size_t pe = 0x80, optional = pe + 24, table = optional + 224;
    put16(0, 0x5a4d); put32(0x3c, pe); put32(pe, 0x4550);
    put16(pe + 4, 0x14c); put16(pe + 6, 2); put16(pe + 20, 224); put16(pe + 22, 0x102);
    put16(optional, 0x10b); put32(optional + 28, 0x400000);
    put32(optional + 32, 0x1000); put32(optional + 36, 0x200);
    put32(optional + 56, 0x3000); put32(optional + 60, 0x200); put32(optional + 92, 16);
    const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva, std::uint32_t raw, std::uint32_t flags) {
        const auto offset = table + index * 40;
        for (std::size_t i = 0; i < name.size(); ++i) bytes[offset + i] = static_cast<std::byte>(name[i]);
        put32(offset + 8, 0x200); put32(offset + 12, rva); put32(offset + 16, 0x200);
        put32(offset + 20, raw); put32(offset + 36, flags);
    };
    section(0, ".text", 0x1000, 0x200, 0x60000020);
    section(1, ".data", 0x2000, 0x400, 0xc0000040);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x300, std::byte{0x90});
    bytes[0x200] = std::byte{0xc7}; bytes[0x201] = std::byte{0x05};
    put32(0x202, 0x402000); put32(0x206, 0x402010);
    bytes[0x210] = std::byte{0xa1}; put32(0x211, 0x402000);
    return bytes;
}

std::uint64_t status_number(const QString& status, const QString& label)
{
    const auto match = QRegularExpression(label + " 0x([0-9a-fA-F]+)").match(status);
    require(match.hasMatch(), "Cursor status is missing a numeric address");
    bool valid = false;
    const auto value = match.captured(1).toULongLong(&valid, 16);
    require(valid, "Cursor status address is malformed");
    return value;
}

void seek(MainWindow& window, Rva address)
{
    window.navigate(address);
    require(QTest::qWaitFor([&] {
        return window.session().page().requested == address && !window.session().page().pending
            && !window.session().busy() && !window.session().page().rows.empty();
    }, 10000), "Cursor navigation timed out");
}

void click_byte(QTableView& view, Rva row_address, unsigned byte)
{
    auto* model = dynamic_cast<ListingModel*>(view.model());
    require(model != nullptr, "Expected actual listing model");
    const auto index = model->index(model->row_for_address(row_address), 7);
    require(index.isValid(), "Byte source row is missing");
    view.scrollTo(index, QAbstractItemView::PositionAtCenter);
    require(QTest::qWaitFor([&] { return view.viewport()->rect().contains(view.visualRect(index).center()); }, 1000),
        "Byte source row is outside the viewport");
    QStyleOptionViewItem option;
    option.initFrom(&view); option.widget = &view; option.font = view.font(); option.fontMetrics = view.fontMetrics();
    option.rect = listing_body_rect(index, view.visualRect(index), view.fontMetrics());
    option.features = QStyleOptionViewItem::HasDisplay;
    option.text = index.data().toString();
    const auto rect = view.style()->subElementRect(QStyle::SE_ItemViewItemText, &option, &view).adjusted(view.style()->pixelMetric(QStyle::PM_FocusFrameHMargin, &option, &view) + 1, 0, 0, 0);
    const auto prefix = option.text.left(static_cast<qsizetype>(byte * 3));
    const QPoint point(rect.left() + view.fontMetrics().horizontalAdvance(prefix)
        + view.fontMetrics().horizontalAdvance(option.text.mid(static_cast<qsizetype>(byte * 3), 1)) / 2, rect.center().y());
    require(view.viewport()->rect().contains(point), "Requested byte glyph is clipped");
    require(listing_byte_offset_at(&view, index, point) == byte, "Byte hit test disagrees with the rendered glyph center");
    QTest::mouseClick(view.viewport(), Qt::LeftButton, Qt::NoModifier, point);
}

void dialog_action(MainWindow& window, const char* action_name, const std::function<void(QDialog&)>& callback)
{
    QString failure;
    bool completed = false;
    QTimer::singleShot(0, &window, [&] {
        auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        try {
            require(dialog != nullptr, "Expected a modal editing dialog");
            callback(*dialog);
        } catch (const std::exception& error) {
            failure = QString::fromUtf8(error.what());
            if (dialog) dialog->reject();
        }
        completed = true;
    });
    auto* action = control<QAction>(window, action_name);
    require(action->isEnabled(), "Editing action is disabled");
    action->trigger();
    require(QTest::qWaitFor([&] { return completed; }, 10000), "Editing dialog callback timed out");
    require(failure.isEmpty(), utf8(failure));
}

void capture_feedback(MainWindow& window, const QString& name)
{
    const auto root = qEnvironmentVariable("DIFFZILLA_GUI_CAPTURE_DIR");
    if (root.isEmpty()) return;
    require(QDir().mkpath(root), "Cannot create private GUI capture directory");
    const auto path = QDir(root).filePath(name + ".png");
    require(!QFile::exists(path), "Refusing an existing GUI feedback capture");
    QTest::qWait(150); window.repaint(); QApplication::processEvents();
    require(window.grab().save(path), "Cannot save actual GUI feedback capture");
}

class PresentationTests final : public QObject {
    Q_OBJECT
    QTemporaryDir directory_;
private slots:
    void initTestCase()
    {
        QVERIFY(directory_.isValid());
        qunsetenv("DIFFZILLA_IMAGE");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("gui-presentation-tests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory_.filePath("settings"));
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, directory_.filePath("settings"));
    }

    void mapping_check_activity_has_an_independent_cancel_control()
    {
        QSettings().clear(); const auto path = directory_.filePath("check-activity-project");
        save_project_new(fixture(), native_path(path)); MainWindow window; window.show(); window.open_project(path);
        QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
        auto* action = control<QAction>(window, "checkAction");
        auto* label = control<QLabel>(window, "checkActivity");
        auto* cancel = control<QPushButton>(window, "cancelCheckButton");
        action->trigger();
        QVERIFY(window.session().check_status().pending); QVERIFY(!window.session().busy());
        QVERIFY(label->isVisible() && cancel->isVisible() && cancel->isEnabled());
        QCOMPARE(label->text(), QString("Checking mapping…"));
        cancel->click();
        QVERIFY(window.session().check_status().cancel_requested);
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().check_status().pending, 10000);
        QVERIFY(label->isHidden() && cancel->isHidden());
        QVERIFY(!window.session().info().dirty); QVERIFY(window.close());
    }

    void repeated_diagnostics_fold_until_asked_for()
    {
        QSettings().clear(); auto project = fixture(); const auto path = directory_.filePath("repeated-diagnostics");
        project.contributions.push_back({"first-unknown", "module-main", "section", Rva{0x1100}, 0x10, SectionKind::Data, std::nullopt});
        project.contributions.push_back({"second-unknown", "module-main", "section", Rva{0x1120}, 0x10, SectionKind::Data, std::nullopt});
        save_project_new(project, native_path(path)); MainWindow window; window.show(); window.open_project(path);
        QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
        control<QAction>(window, "checkAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().check_status().pending, 10000);
        auto* view = control<QTableView>(window, "diagnosticsView");
        const auto matching = [&] {
            QList<QModelIndex> rows;
            for (int row = 0; row < view->model()->rowCount(); ++row) {
                const auto message = view->model()->index(row, 2);
                if (message.data().toString().startsWith("Comparison export uses alignment 1")) rows.push_back(message);
            }
            return rows;
        };
        QTRY_COMPARE_WITH_TIMEOUT(matching().size(), 1, 10000);
        QVERIFY(matching().front().data().toString().endsWith("(2 places)"));
        emit view->doubleClicked(matching().front());
        QTRY_COMPARE(matching().size(), 2);
        for (const auto& row : matching()) QVERIFY(!row.data().toString().contains("places"));
        QVERIFY(!window.session().info().dirty); QVERIFY(window.close());
    }

    void reference_commands_survive_pending_presentation()
    {
        try {
            QSettings().clear(); const auto path = directory_.filePath("pending-reference-presentation");
            save_project_new(fixture(), native_path(path));
            MainWindow window; auto& session = window.session(); window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            auto* dock = control<QDockWidget>(window, "inspectorDock"); dock->hide(); seek(window, Rva{0x1041});
            QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == reference_id, 10000);
            ReferenceWorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
            control<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(1); dock->show();
            QVERIFY(control<QPushButton>(window, "changeTargetButton")->isEnabled());
            QTest::keyClick(control<QTableView>(window, "listingView"), Qt::Key_Return);
            QVERIFY(!session.reference()); // Navigation clears the selection before its queued page is delivered.
            gate.release(); QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested == Rva{0x1000}, 10000);
            QVERIFY(!session.info().dirty); QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void closing_with_reference_presentation_and_navigation_queued()
    {
        try {
            QSettings().clear(); const auto path = directory_.filePath("queued-reference-close");
            save_project_new(fixture(), native_path(path));
            for (unsigned iteration = 0; iteration < 20; ++iteration) {
                MainWindow window; auto& session = window.session(); window.show(); window.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
                auto* dock = control<QDockWidget>(window, "inspectorDock"); dock->hide(); seek(window, Rva{0x1041});
                QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == reference_id, 10000);
                ReferenceWorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
                control<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(1); dock->show();
                window.navigate(Rva{0x1000});
                const bool closed = window.close(); gate.release();
                QVERIFY(closed); // Destruction intentionally precedes queued native/delivery completion.
            }
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void destroying_visible_window_with_reference_work_queued()
    {
        try {
            QSettings().clear(); const auto path = directory_.filePath("visible-reference-destruction");
            save_project_new(fixture(), native_path(path));
            for (unsigned iteration = 0; iteration < 20; ++iteration) {
                auto window = std::make_unique<MainWindow>(); auto& session = window->session();
                window->show(); window->open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
                auto* dock = control<QDockWidget>(*window, "inspectorDock"); dock->hide(); seek(*window, Rva{0x1041});
                QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == reference_id, 10000);
                ReferenceWorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
                control<QTabWidget>(*window, "inspectorTabs")->setCurrentIndex(1); dock->show();
                window->navigate(Rva{0x1000}); gate.release();
                window.reset(); // Keep the dock visible until actual widget destruction.
            }
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void switching_hidden_references_hides_stale_presentation()
    {
        try {
            QSettings().clear(); auto project = fixture();
            project.references.push_back({"second-binding", std::string(main_contribution), Rva{0x1050}, RelocationKind::Dir32,
                "symbol-other", 0, Rva{0x2000}, ReferenceState::Accepted});
            const auto path = directory_.filePath("switch-hidden-reference"); save_project_new(project, native_path(path));
            MainWindow window; auto& session = window.session(); window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            auto* dock = control<QDockWidget>(window, "inspectorDock"); auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* summary = control<QTextBrowser>(window, "referenceSummary");
            seek(window, Rva{0x1041}); tabs->setCurrentIndex(1); dock->show();
            QTRY_VERIFY_WITH_TIMEOUT(summary->toPlainText().contains("CreateFileA"), 10000);
            dock->hide(); seek(window, Rva{0x1051});
            QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == "second-binding", 10000);
            ReferenceWorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
            tabs->setCurrentIndex(1); dock->show();
            const bool previous_binding_hidden = !summary->toPlainText().contains("CreateFileA");
            const bool commands_ready = control<QPushButton>(window, "changeTargetButton")->isEnabled();
            gate.release(); QTRY_VERIFY_WITH_TIMEOUT(summary->toPlainText().contains("Other"), 10000);
            dock->hide(); seek(window, Rva{0x1041});
            QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == reference_id, 10000);
            QSignalSpy full(&session, &Session::referenceChanged); session.inspect_reference(std::string(reference_id));
            QTRY_VERIFY_WITH_TIMEOUT(full.count() != 0, 10000);
            ReferenceWorkerGate cached_gate(session); QTRY_VERIFY_WITH_TIMEOUT(cached_gate.entered(), 10000);
            session.inspect_reference(std::string(reference_id)); tabs->setCurrentIndex(1); dock->show();
            const bool complete_cached_binding_displayed = summary->toPlainText().contains("CreateFileA")
                && !summary->toPlainText().contains("Other");
            cached_gate.release(); QTRY_VERIFY_WITH_TIMEOUT(full.count() >= 2, 10000);
            dock->hide(); seek(window, Rva{0x2001}); QTRY_VERIFY_WITH_TIMEOUT(!session.reference(), 10000);
            tabs->setCurrentIndex(1); dock->show();
            const bool empty_selection_displayed = summary->toPlainText().contains("Choose a row in the listing to see where its relocation points.")
                && !summary->toPlainText().contains("CreateFileA");
            QVERIFY(window.close());
            QVERIFY(previous_binding_hidden); QVERIFY(commands_ready); QVERIFY(complete_cached_binding_displayed); QVERIFY(empty_selection_displayed);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void reference_presentation_waits_for_visible_tab()
    {
        try {
            QSettings().clear(); const auto path = directory_.filePath("lazy-reference");
            save_project_new(fixture(), native_path(path));
            std::vector<RequestTiming> timings; int document_changes = 0;
            MainWindow window; auto& session = window.session(); session.set_performance_tracing(true);
            connect(&session, &Session::requestMeasured, &window, [&](const RequestTiming& value) { timings.push_back(value); });
            auto* summary = control<QTextBrowser>(window, "referenceSummary");
            connect(summary->document(), &QTextDocument::contentsChanged, &window, [&] { ++document_changes; });
            auto drain = [&] {
                const auto begin = timings.size(); session.enqueue([] {});
                require(QTest::qWaitFor([&] { return std::any_of(timings.begin() + begin, timings.end(), [](const auto& row) {
                    return row.operation.contains("Session::enqueue") && row.outcome == "delivered";
                }); }, 10000), "Reference worker barrier timed out");
            };
            auto full_requests = [&] { return std::count_if(timings.begin(), timings.end(), [](const auto& row) {
                return row.operation.contains("Session::inspect_reference(") && row.native_outcome == "completed";
            }); };
            window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            auto* dock = control<QDockWidget>(window, "inspectorDock"); auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            dock->hide(); seek(window, Rva{0x1041}); drain();
            QTRY_VERIFY_WITH_TIMEOUT(session.reference() && session.reference()->reference.id == reference_id, 10000);
            QCOMPARE(full_requests(), 0); QCOMPARE(document_changes, 0);
            auto* listing = control<QTableView>(window, "listingView");
            QTest::keyClick(listing, Qt::Key_Return);
            QTRY_VERIFY_WITH_TIMEOUT(session.page().requested == Rva{0x1000} && !session.page().pending, 10000);
            control<QAction>(window, "backAction")->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(session.page().requested == Rva{0x1041} && !session.page().pending, 10000); drain();
            QVERIFY(session.reference() && session.reference()->reference.id == reference_id);
            QCOMPARE(full_requests(), 0); QCOMPARE(document_changes, 0);
            session.rename_module("module-main", "Hidden reference owner");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
            seek(window, Rva{0x1041}); drain(); QCOMPARE(full_requests(), 0); QCOMPARE(document_changes, 0);
            tabs->setCurrentIndex(1); dock->show(); dock->raise(); drain();
            QTRY_VERIFY_WITH_TIMEOUT(summary->toPlainText().contains("Points to"), 10000);
            QCOMPARE(full_requests(), 1); QVERIFY(document_changes > 0);
            const auto rendered = document_changes; const auto html = summary->toHtml();
            tabs->setCurrentIndex(0); tabs->setCurrentIndex(1); drain();
            QCOMPARE(full_requests(), 1); QCOMPARE(document_changes, rendered); QCOMPARE(summary->toHtml(), html);
            dock->hide(); session.inspect_reference(std::string(reference_id)); drain();
            QCOMPARE(full_requests(), 2); QCOMPARE(document_changes, rendered);
            dock->show(); drain(); QCOMPARE(full_requests(), 2); QVERIFY(document_changes > rendered);
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000); drain();
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void hidden_inspector_commands_use_the_latest_selection()
    {
        try {
            QSettings().clear();
            const auto path = directory_.filePath("hidden-inspector-project");
            save_project_new(fixture(), native_path(path));
            std::vector<RequestTiming> measurements;
            MainWindow window;
            auto& session = window.session();
            session.set_performance_tracing(true);
            connect(&session, &Session::requestMeasured, &window,
                [&](const RequestTiming& value) { measurements.push_back(value); });
            window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            auto* dock = control<QDockWidget>(window, "inspectorDock");
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto drain = [&] {
                const auto begin = measurements.size();
                session.enqueue([] {});
                require(QTest::qWaitFor([&] {
                    return std::any_of(measurements.begin() + begin, measurements.end(), [](const auto& value) {
                        return value.operation.contains("Session::enqueue") && value.outcome == "delivered";
                    });
                }, 10000), "Inspector worker barrier timed out");
            };
            seek(window, Rva{0x1000}); drain();
            QCOMPARE(tabs->currentIndex(), 0);
            QVERIFY(!tabs->widget(2)->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(control<QAction>(window, "renameSymbolAction")->isEnabled(), 10000);
            dock->hide();
            const auto begin = measurements.size();
            seek(window, Rva{0x2000});
            seek(window, Rva{0x1010}); drain();
            QVERIFY(!dock->isVisible());
            const auto generation = session.info().generation;
            QTRY_VERIFY_WITH_TIMEOUT(control<QAction>(window, "renameSymbolAction")->isEnabled(), 10000);
            dialog_action(window, "renameSymbolAction", [](QDialog& dialog) {
                require(dialog.objectName() == "renameSymbolDialog", "Hidden symbol command must edit the selected symbol");
                const auto* name = dialog.findChild<QLineEdit*>("symbolName");
                require(name && name->text() == "?End@Benchmark@@QAEXXZ", "Hidden symbol command used an older cursor");
                dialog.reject();
            });
            QCOMPARE(session.info().generation, generation);
            QVERIFY(!session.info().dirty);
            dock->show(); dock->raise(); tabs->setCurrentIndex(2);
            QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending && session.symbol_view().symbol
                && session.symbol_view().symbol->id == "symbol-member", 10000);
            tabs->setCurrentIndex(0);
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().contribution
                && session.contribution_view().contribution->id == main_contribution, 10000);
            std::size_t symbols = 0, contributions = 0, references = 0;
            for (auto i = begin; i < measurements.size(); ++i) {
                const auto& operation = measurements[i].operation;
                symbols += operation.contains("Session::inspect_symbol");
                contributions += operation.contains("Session::inspect_contribution");
                references += operation.contains("Session::inspect_reference");
            }
            // Diagnostic counts establish the baseline without requiring eager work.
            qInfo() << "hidden-inspector selection/command requests:" << symbols << contributions << references;
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void contribution_presentation_waits_for_visible_tab()
    {
        try {
            QSettings().clear(); auto project = fixture();
            for (unsigned i = 0; i < 512; ++i)
                project.symbols.push_back({"lazy-owned-" + std::to_string(i), "Owned " + std::to_string(i), {},
                    std::string(main_contribution), Rva{0x1000}, SymbolBinding::Local, SymbolKind::Data});
            const auto path = directory_.filePath("lazy-contribution-project"); save_project_new(project, native_path(path));
            MainWindow window; auto& session = window.session(); session.set_performance_tracing(true);
            unsigned full_requests = 0;
            connect(&session, &Session::requestStarted, &window, [&](qulonglong, const QString& operation) {
                if (operation.contains("Session::inspect_contribution(")) ++full_requests;
            });
            window.show(); auto* dock = control<QDockWidget>(window, "inspectorDock"); dock->hide(); window.open_project(path);
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* symbols = control<QTableView>(window, "contributionSymbols");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.contribution_view().request_id
                && !session.contribution_view().pending && session.contribution_view().contribution, 10000);
            QCOMPARE(session.contribution_view().symbols.size(), std::size_t{0}); QCOMPARE(full_requests, 0u);
            seek(window, Rva{0x2000}); seek(window, Rva{0x1010});
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().cursor == Rva{0x1010}
                && session.contribution_view().contribution && session.contribution_view().contribution->id == main_contribution, 10000);
            QVERIFY(control<QAction>(window, "splitContributionAction")->isEnabled());
            QVERIFY(control<QAction>(window, "deleteContributionAction")->isEnabled());
            QVERIFY(!control<QAction>(window, "mergeContributionAction")->isEnabled());
            tabs->setCurrentIndex(1); dock->show(); dock->raise();
            QCOMPARE(full_requests, 0u); QCOMPARE(symbols->model()->rowCount(), 0);
            tabs->setCurrentIndex(0);
            // The cursor's symbol sorts last of the 514, so its page holds the final two.
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().symbol_total == 514
                && symbols->model()->rowCount() == 2, 10000);
            QCOMPARE(full_requests, 1u);
            auto* start = control<QLineEdit>(window, "contributionStartEdit"); const auto original_start = start->text();
            start->setText("Unapplied VA"); tabs->setCurrentIndex(1); tabs->setCurrentIndex(0);
            QCOMPARE(start->text(), QString("Unapplied VA")); QCOMPARE(full_requests, 1u); start->setText(original_start);
            dock->hide(); session.rename_module("module-main", "Latest contribution module");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && !session.contribution_view().pending
                && session.contribution_view().generation == session.info().generation && session.contribution_view().contribution, 10000);
            QCOMPARE(full_requests, 1u); QCOMPARE(symbols->model()->rowCount(), 0);
            // Explicit full callers retain their contract, but hidden delivery must not render it.
            session.inspect_contribution(Rva{0x1010}, std::string(main_contribution));
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().symbol_total == 514, 10000);
            QCOMPARE(symbols->model()->rowCount(), 0); QCOMPARE(full_requests, 2u);
            dock->show(); dock->raise();
            QTRY_VERIFY_WITH_TIMEOUT(symbols->model()->rowCount() == 256 && session.contribution_view().module == "Latest contribution module", 10000);
            QCOMPARE(full_requests, 2u);
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000); QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void the_cursors_symbol_is_found_on_a_later_page()
    {
        try {
            QSettings().clear(); auto project = fixture();
            project.contributions[0].size = 0x400;
            project.symbols.erase(project.symbols.begin() + 1);
            for (unsigned i = 1; i < 512; ++i)
                project.symbols.push_back({"paged-" + std::to_string(i), "Paged " + std::to_string(i), {},
                    std::string(main_contribution), Rva{0x1000 + i}, SymbolBinding::Local, SymbolKind::Data});
            const auto path = directory_.filePath("paged-contribution-project"); save_project_new(project, native_path(path));
            MainWindow window; auto& session = window.session();
            window.show(); window.open_project(path);
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* symbols = control<QTableView>(window, "contributionSymbols");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.contribution_view().request_id && !session.contribution_view().pending, 10000);
            tabs->setCurrentIndex(0);
            seek(window, Rva{0x1000 + 300});
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().symbol_offset == 256
                && symbols->currentIndex().isValid(), 10000);
            const auto& here = session.contribution_view().here;
            QVERIFY(here); QCOMPARE(here->position, std::size_t{300});
            QCOMPARE(symbols->currentIndex().row(), 300 - 256);
            // Paging away stays where the user went.
            control<QPushButton>(window, "contributionSymbolsPrevious")->click();
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().symbol_offset == 0, 10000);
            QTest::qWait(50);
            QCOMPARE(session.contribution_view().symbol_offset, std::size_t{0});
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void hidden_contribution_commands_split_merge_delete_and_undo()
    {
        try {
            QSettings().clear(); auto project = fixture(); project.contributions[0].kind = SectionKind::Data;
            for (auto& symbol : project.symbols) symbol.kind = SymbolKind::Data;
            project.contributions.push_back({"merge-next", "module-main", "section", Rva{0x1100}, 0x20, SectionKind::Data, 1});
            const auto path = directory_.filePath("hidden-contribution-commands"); save_project_new(project, native_path(path));
            MainWindow window; auto& session = window.session(); session.set_performance_tracing(true);
            unsigned full_requests = 0;
            connect(&session, &Session::requestStarted, &window, [&](qulonglong, const QString& operation) {
                if (operation.contains("Session::inspect_contribution(")) ++full_requests;
            });
            window.show(); control<QDockWidget>(window, "inspectorDock")->hide(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000); seek(window, Rva{0x1010});
            auto* split = control<QAction>(window, "splitContributionAction"); auto* merge = control<QAction>(window, "mergeContributionAction");
            auto* remove = control<QAction>(window, "deleteContributionAction");
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().cursor == Rva{0x1010}
                && split->isEnabled() && merge->isEnabled(), 10000);
            split->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 4 && !session.contribution_view().pending
                && session.contribution_view().contribution && session.contribution_view().contribution->rva == Rva{0x1010}
                && merge->isEnabled(), 10000);
            QVERIFY(!split->isEnabled()); merge->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 3 && !session.contribution_view().pending
                && session.contribution_view().contribution && session.contribution_view().contribution->size == 0x110, 10000);
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 4, 10000);
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 3 && !session.info().dirty, 10000);
            seek(window, Rva{0x1100});
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending && session.contribution_view().contribution
                && session.contribution_view().contribution->id == "merge-next" && remove->isEnabled(), 10000);
            QVERIFY(!merge->isEnabled()); remove->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 2 && !session.contribution_view().pending
                && !session.contribution_view().contribution, 10000);
            QVERIFY(!remove->isEnabled() && !merge->isEnabled() && !split->isEnabled());
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 3 && !session.info().dirty
                && !session.contribution_view().pending && session.contribution_view().contribution
                && session.contribution_view().contribution->id == "merge-next", 10000);
            QCOMPARE(full_requests, 0u); QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void symbol_presentation_waits_for_visible_tab()
    {
        try {
            QSettings().clear(); auto project = fixture();
            for (unsigned i = 0; i < 512; ++i) project.types.push_back({"lazy-type-" + std::to_string(i), "Type " + std::to_string(i)});
            project.symbols[1].type_id = "lazy-type-511";
            const auto path = directory_.filePath("lazy-symbol-project"); save_project_new(project, native_path(path));
            MainWindow window; auto& session = window.session(); session.set_performance_tracing(true);
            unsigned full_requests = 0;
            connect(&session, &Session::requestStarted, &window, [&](qulonglong, const QString& operation) {
                if (operation.contains("Session::inspect_symbol(")) ++full_requests;
            });
            window.show(); window.open_project(path);
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* dock = control<QDockWidget>(window, "inspectorDock");
            auto* choices = control<QComboBox>(window, "symbolTypeEdit");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.symbol_view().request_id && !session.symbol_view().pending, 10000);
            QCOMPARE(tabs->currentIndex(), 0);
            QCOMPARE(choices->count(), 0); QCOMPARE(full_requests, 0u);
            dock->hide();
            seek(window, Rva{0x2000}); seek(window, Rva{0x1010});
            QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending && session.symbol_view().symbol
                && session.symbol_view().symbol->id == "symbol-member", 10000);
            QVERIFY(session.symbol_view().types.empty()); QVERIFY(session.symbol_view().candidates.empty());
            tabs->setCurrentIndex(2);
            QCOMPARE(choices->count(), 0); QCOMPARE(full_requests, 0u);
            dock->show(); dock->raise();
            QTRY_VERIFY_WITH_TIMEOUT(choices->count() == 513 && choices->currentData().toString() == "lazy-type-511", 10000);
            QCOMPARE(full_requests, 1u);
            tabs->setCurrentIndex(0); tabs->setCurrentIndex(2);
            QCOMPARE(full_requests, 1u);
            dock->hide(); session.rename_module("module-main", "Latest module");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && !session.page().pending
                && !session.symbol_view().pending && session.symbol_view().symbol
                && session.symbol_view().module == "Latest module", 10000);
            QCOMPARE(full_requests, 1u);
            dock->show(); dock->raise();
            QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending && choices->currentData().toString() == "lazy-type-511"
                && !session.symbol_view().types.empty(), 10000);
            QCOMPARE(full_requests, 2u);
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void hidden_symbol_creation_preserves_ordered_default_owner()
    {
        try {
            QSettings().clear(); auto project = fixture();
            project.contributions.push_back({"0-short", "module-main", "section", Rva{0x1000}, 0x10, SectionKind::Data, 1});
            project.contributions.push_back({"0-long", "module-main", "section", Rva{0x1000}, 0x80, SectionKind::Data, 1});
            project.contributions.push_back({"00-later-start", "module-main", "section", Rva{0x1020}, 0x20, SectionKind::Data, 1});
            const auto path = directory_.filePath("ordered-default-owner"); save_project_new(project, native_path(path));
            MainWindow window; window.show(); control<QDockWidget>(window, "inspectorDock")->hide(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            seek(window, Rva{0x1030});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().symbol_view().pending && !window.session().symbol_view().symbol
                && window.session().symbol_view().cursor == Rva{0x1030}
                && control<QAction>(window, "renameSymbolAction")->isEnabled(), 10000);
            QCOMPARE(window.session().symbol_view().owners.front().id, std::string("0-long"));
            dialog_action(window, "renameSymbolAction", [](QDialog& dialog) {
                require(dialog.objectName() == "newSymbolDialog", "Expected a create-symbol dialog");
                auto* name = dialog.findChild<QLineEdit*>("symbolName"); require(name != nullptr, "Missing symbol name");
                name->setText("Created in ordered owner"); dialog.accept();
            });
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
                && !window.session().symbol_view().pending && window.session().symbol_view().symbol
                && window.session().symbol_view().symbol->name == "Created in ordered owner", 10000);
            QCOMPARE(window.session().symbol_view().symbol->contribution_id, std::string("0-long"));
            QCOMPARE(window.session().symbol_view().symbol->rva, std::optional<Rva>{Rva{0x1030}});
            window.session().undo(); QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void hidden_symbol_rename_preserves_unedited_fields()
    {
        try {
            QSettings().clear(); auto project = fixture();
            project.types.push_back({"hidden-type", "Hidden type"});
            auto& original = project.symbols[1]; original.type_id = "hidden-type";
            original.size = 8; original.display_name = "Display before rename"; original.binding = SymbolBinding::Local;
            const auto path = directory_.filePath("hidden-symbol-rename"); save_project_new(project, native_path(path));
            MainWindow window; window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            control<QDockWidget>(window, "inspectorDock")->hide(); seek(window, Rva{0x1010});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().symbol_view().pending && window.session().symbol_view().symbol
                && window.session().symbol_view().symbol->id == original.id, 10000);
            dialog_action(window, "renameSymbolAction", [](QDialog& dialog) {
                auto* name = dialog.findChild<QLineEdit*>("symbolName"); require(name != nullptr, "Missing symbol name");
                name->setText("Renamed while hidden"); dialog.accept();
            });
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
                && !window.session().symbol_view().pending && window.session().symbol_view().symbol
                && window.session().symbol_view().symbol->name == "Renamed while hidden", 10000);
            const auto& actual = *window.session().symbol_view().symbol;
            QCOMPARE(actual.id, original.id); QCOMPARE(actual.display_name, original.display_name);
            QCOMPARE(actual.rva, original.rva); QCOMPARE(actual.contribution_id, original.contribution_id);
            QCOMPARE(actual.binding, original.binding); QCOMPARE(actual.kind, original.kind);
            QCOMPARE(actual.size, original.size); QCOMPARE(actual.type_id, original.type_id);
            window.session().undo(); QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void type_choices_reuse_the_revision_model()
    {
        QSettings().clear();
        auto project = fixture();
        for (unsigned i = 0; i < 512; ++i) project.types.push_back({"type-" + std::to_string(i), i ? "Type " + std::to_string(i) : ""});
        project.symbols[0].type_id = "type-511"; project.symbols[1].type_id = "type-0";
        const auto path = directory_.filePath("type-choice-project"); save_project_new(project, native_path(path));
        MainWindow window; window.show(); window.open_project(path);
        auto* choices = control<QComboBox>(window, "symbolTypeEdit");
        auto* tabs = control<QTabWidget>(window, "inspectorTabs");
        QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
        tabs->setCurrentIndex(2);
        QTRY_VERIFY_WITH_TIMEOUT(choices->count() == 513 && choices->currentData().toString() == "type-511", 10000);
        QSignalSpy resets(choices->model(), &QAbstractItemModel::modelReset);
        QSignalSpy inserted(choices->model(), &QAbstractItemModel::rowsInserted);
        QSignalSpy removed(choices->model(), &QAbstractItemModel::rowsRemoved);
        window.activate_symbol("symbol-member", Rva{0x1010}); tabs->setCurrentIndex(2);
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().symbol_view().pending && window.session().symbol_view().symbol
            && window.session().symbol_view().symbol->id == "symbol-member" && choices->currentData().toString() == "type-0", 10000);
        QCOMPARE(choices->currentText(), QString("type-0"));
        QCOMPARE(resets.count(), 0); QCOMPARE(inserted.count(), 0); QCOMPARE(removed.count(), 0);
        window.session().rename_module("module-main", "Changed");
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
            && choices->currentData().toString() == "type-0", 10000);
        // Type rows are unchanged by a module rename: the shared type catalog and its model survive.
        QCOMPARE(resets.count(), 0); QCOMPARE(inserted.count(), 0); QCOMPARE(removed.count(), 0);
        window.session().undo(); QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
        const auto empty_path = directory_.filePath("type-choice-empty-project");
        save_project_new(fixture(), native_path(empty_path)); window.open_project(empty_path);
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && QFileInfo(window.session().info().root).canonicalFilePath()
            == QFileInfo(empty_path).canonicalFilePath(), 10000);
        tabs->setCurrentIndex(2);
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && choices->count() == 1
            && choices->currentData().toString().isEmpty(), 10000);
        QCOMPARE(QFileInfo(window.session().info().root).canonicalFilePath(), QFileInfo(empty_path).canonicalFilePath());
        QCOMPARE(choices->itemText(0), QString("No type"));
        QVERIFY(window.close());
    }

    void module_selector_tracks_rename_undo_redo()
    {
        QSettings().clear();
        const auto path = directory_.filePath("module-rename-project");
        save_project_new(fixture(), native_path(path));
        MainWindow window;
        QSignalSpy errors(&window.session(), &Session::errorOccurred);
        window.show(); window.open_project(path);
        QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
        auto* selector = control<QComboBox>(window, "moduleSelector");
        const auto label = [&] { return selector->itemText(selector->findData(QStringLiteral("module-main"))); };
        QCOMPARE(label(), QStringLiteral("Main"));
        selector->setCurrentIndex(selector->findData(QStringLiteral("module-main")));
        // Selecting a module starts its explicit check on the session worker.
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy(), 10000);
        window.session().rename_module("module-main", "Other");
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty, 10000);
        QCOMPARE(label(), QStringLiteral("Other [module-main]"));
        QCOMPARE(selector->currentData().toString(), QStringLiteral("module-main"));
        window.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
        QCOMPARE(label(), QStringLiteral("Main"));
        window.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty, 10000);
        QCOMPARE(label(), QStringLiteral("Other [module-main]"));
        window.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(window.close());
    }

    void hexadecimal_va_helpers_preserve_wide_endpoints()
    {
        QCOMPARE(parse_hexadecimal("  0XabcDEF  ").value(), std::uint64_t{0xabcdef});
        QCOMPARE(parse_hexadecimal("ffffffffffffffff").value(), std::numeric_limits<std::uint64_t>::max());
        for (const auto* invalid : {"", " ", "0x", "-1", "+1", "0x12gg", "0x10 00", "10000000000000000"})
            QVERIFY(!parse_hexadecimal(QString::fromLatin1(invalid)));
        QVERIFY(!parse_hexadecimal(QString(QChar(0xff11))));
        QCOMPARE(rva_from_va("0x00401000", 0x400000).value(), std::uint64_t{0x1000});
        QCOMPARE(rva_from_va("0x100000000", 0xffffe000).value(), std::uint64_t{0x2000});
        QVERIFY(!rva_from_va("0x003fffff", 0x400000));
        QCOMPARE(va_text(0x3000, 0xffffe000), QStringLiteral("0x100001000"));
        QCOMPARE(va_text(std::numeric_limits<std::uint64_t>::max(), 1), QStringLiteral("VA overflow"));
        QCOMPARE(va_text(0x40, 0), QStringLiteral("0x00000040"));
    }

    void allocation_creation_accepts_a_wide_exclusive_va_end()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            project.image.image_base = 0xffffd000;
            const auto path = directory_.filePath("wide-va-project");
            save_project_new(project, native_path(path));
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            seek(window, Rva{0x2200});
            dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                auto* start = dialog.findChild<QLineEdit*>("contributionStart");
                auto* end = dialog.findChild<QLineEdit*>("contributionEnd");
                auto* buttons = dialog.findChild<QDialogButtonBox*>();
                require(start && end && buttons, "Creation address controls are missing");
                end->setText("0x100000000");
                for (const auto* invalid : {"0xffffcfff", "-1", "0x10000000000000000", "0x100000001"}) {
                    start->setText(QString::fromLatin1(invalid));
                    QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
                    require(dialog.isVisible(), "Allocation accepted an invalid start VA");
                }
                start->setText("0XFFFFF200");
                end->setText("0x100000001");
                QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
                require(dialog.isVisible(), "Allocation accepted an end outside the image");
                end->setText("0x100000000");
                QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
            });
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().contribution_count == 3, 10000);
            seek(window, Rva{0x2200});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending
                && window.session().contribution_view().contribution
                && window.session().contribution_view().contribution->rva.value == 0x2200, 10000);
            QCOMPARE(window.session().contribution_view().contribution->size, std::uint64_t{0xe00});
            QCOMPARE(control<QLineEdit>(window, "contributionEndEdit")->text(), QStringLiteral("0x100000000"));
            QCOMPARE(errors.count(), 0);
            window.session().undo();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void defining_with_no_module_asks_for_one_first()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            project.modules.clear(); project.contributions.clear(); project.symbols.clear(); project.references.clear();
            const auto bytes = double_reference_image();
            project.image.sha256 = sha256(bytes);
            const auto path = directory_.filePath("moduleless-project");
            const auto image = directory_.filePath("moduleless-image.exe");
            std::ofstream stream(native_path(image), std::ios::binary);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close(); require(static_cast<bool>(stream), "Cannot write moduleless image");
            save_project_new(project, native_path(path));
            MainWindow window;
            window.resize(1400, 850); window.show(); window.open_project(path, image);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            seek(window, Rva{0x1100});
            const QString no_module = QStringLiteral("There is no module yet. Press New module… to make one.");
            // The dialog's own button makes one, and the dialog then chooses it.
            const auto make_module = [&](QDialog& owner, const char* button_name, const char* combo_name, const QString& name) {
                auto* button = owner.findChild<QPushButton*>(QString::fromLatin1(button_name));
                auto* combo = owner.findChild<QComboBox*>(QString::fromLatin1(combo_name));
                require(button && combo && button->isVisible(), "The New module button is missing");
                QString failure;
                QTimer::singleShot(0, &window, [&] {
                    auto* made = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                    if (!made || made->objectName() != "newModuleDialog") { failure = "New module did not open"; return; }
                    made->findChild<QLineEdit*>("moduleName")->setText(name);
                    QTest::mouseClick(made->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok), Qt::LeftButton);
                });
                QTest::mouseClick(button, Qt::LeftButton);
                require(failure.isEmpty(), utf8(failure));
                require(QTest::qWaitFor([&] { return !window.session().busy() && combo->currentText() == name; }, 10000),
                    utf8("The new module is not chosen: " + combo->currentText()));
            };
            const auto undo_module = [&] {
                window.session().undo();
                require(QTest::qWaitFor([&] { return !window.session().busy() && window.session().info().modules.empty(); }, 10000),
                    "Undo kept the module");
            };
            // The addresses are fine. What's missing is a module to put the bytes in.
            dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                auto* buttons = dialog.findChild<QDialogButtonBox*>();
                require(buttons != nullptr, "Creation buttons are missing");
                QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
                require(dialog.isVisible(), "A contribution was accepted without a module");
                QStringList said;
                for (const auto* label : dialog.findChildren<QLabel*>()) said << label->text();
                require(said.contains(no_module), utf8("Wrong answer: " + said.join(" | ")));
                make_module(dialog, "contributionNewModule", "contributionModule", "First");
                dialog.reject();
            });
            undo_module();
            auto* define = control<QAction>(window, "defineDataAction");
            QTRY_VERIFY_WITH_TIMEOUT(define->isEnabled(), 10000);
            testing::reachability::EffectReceipt define_effect(define);
            define->trigger();
            QPointer<QDialog> dialog;
            QTRY_VERIFY_WITH_TIMEOUT((dialog = window.findChild<QDialog*>("defineDialog")) && dialog->isVisible(), 10000);
            auto* buttons = dialog->findChild<QDialogButtonBox*>(); QVERIFY(buttons);
            QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
            QVERIFY(dialog->isVisible());
            auto* status = dialog->findChild<QLabel*>("defineStatus"); QVERIFY(status);
            QCOMPARE(status->text(), no_module);
            define_effect.write("Opened data definition for the selected bytes and required a module.");
            make_module(*dialog, "defineNewModule", "defineModule", "Second");
            dialog->reject();
            QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull(), 10000);
            undo_module();
            QVERIFY(!window.session().info().dirty);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void status_and_module_dock_use_existing_project_state()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            project.name = std::string(160, 'X');
            const auto path = directory_.filePath("status-module-project");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            window.resize(1000, 650); window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            auto* status = control<QLabel>(window, "projectStatus");
            QVERIFY(window.statusBar()->isAncestorOf(status));
            QVERIFY(status->isVisible());
            QVERIFY(status->text().contains("Saved"));
            QVERIFY(status->text().contains("href=\"image\""));
            QVERIFY(status->toolTip().contains(text(project.name)));
            QVERIFY(window.width() <= 1100);
            auto* dock = control<QDockWidget>(window, "modulesDock");
            dock->show(); dock->raise();
            auto* modules = control<QTreeView>(window, "modulesView");
            auto* selector = control<QComboBox>(window, "moduleSelector");
            QTRY_COMPARE(modules->model()->rowCount(), 2);
            const auto row = row_for(*modules, "module-other");
            QVERIFY(row >= 0);
            const auto index = modules->model()->index(row, 0);
            modules->scrollTo(index); QTest::qWait(20);
            QTest::mouseClick(modules->viewport(), Qt::LeftButton, {}, modules->visualRect(index).center());
            QTRY_COMPARE(selector->currentData().toString(), QStringLiteral("module-other"));
            // The session's background check holds the project lock, and this read would be refused during it.
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().external_check_pending(), 60000);
            QVERIFY(!window.session().info().dirty);
            QVERIFY(read_project(path).project().files == original.project().files);
            window.statusBar()->showMessage("Transient operation message");
            QTest::qWait(20);
            QVERIFY(status->isVisible());
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void metadata_allocation_edits_use_va_and_preserve_rva()
    {
        try {
            QSettings().clear();
            const auto path = directory_.filePath("va-edit-project");
            save_project_new(fixture(), native_path(path));
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            QVERIFY(!window.session().info().has_image);
            seek(window, Rva{0x1000});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending
                && window.session().contribution_view().contribution.has_value(), 10000);
            auto* start = control<QLineEdit>(window, "contributionStartEdit");
            auto* end = control<QLineEdit>(window, "contributionEndEdit");
            QCOMPARE(start->text(), QStringLiteral("0x00401000"));
            QCOMPARE(end->text(), QStringLiteral("0x00401100"));
            auto* form = start->parentWidget()->findChild<QFormLayout*>();
            QVERIFY(form);
            QCOMPARE(qobject_cast<QLabel*>(form->labelForField(start))->text(), QStringLiteral("Start VA"));
            QCOMPARE(qobject_cast<QLabel*>(form->labelForField(end))->text(), QStringLiteral("End VA (exclusive)"));
            control<QToolButton>(window, "contributionEditToggle")->click();
            auto* apply = control<QPushButton>(window, "applyContributionButton");
            start->setText("0x00001000");
            QTest::mouseClick(apply, Qt::LeftButton);
            QVERIFY(!window.session().info().dirty);
            start->setText("0x00401000"); end->setText("0x00401120");
            QTest::mouseClick(apply, Qt::LeftButton);
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
                && window.session().contribution_view().contribution
                && window.session().contribution_view().contribution->size == 0x120, 10000);
            QCOMPARE(window.session().contribution_view().contribution->rva.value, 0x1000u);
            window.session().save();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            const auto saved = read_project(path);
            const auto& allocations = saved.project().contributions;
            const auto changed = std::ranges::find(allocations, std::string(main_contribution), &Contribution::id);
            QVERIFY(changed != allocations.end());
            QCOMPARE(changed->rva.value, 0x1000u);
            QCOMPARE(changed->size, std::uint64_t{0x120});
            QCOMPARE(saved.project().references.front().addend, std::int64_t{0});
            QCOMPARE(errors.count(), 0);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void metadata_go_to_checks_va_bounds()
    {
        try {
            QSettings().clear();
            const auto path = directory_.filePath("va-navigation-project");
            save_project_new(fixture(), native_path(path));
            MainWindow window;
            window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            const auto initial = window.session().page().requested;
            dialog_action(window, "gotoAction", [&](QDialog& dialog) {
                auto* input = dialog.findChild<QLineEdit*>();
                auto* kind = dialog.findChild<QComboBox*>("addressKind");
                auto* buttons = dialog.findChild<QDialogButtonBox*>();
                require(input && kind && buttons, "Go To controls are missing");
                require(kind->currentText() == "Virtual address (VA)", "Go To no longer defaults to VA");
                for (const auto* invalid : {"bad address", "0x003fffff", "0x00403000"}) {
                    input->setText(QString::fromLatin1(invalid));
                    QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
                    require(dialog.isVisible(), "Go To accepted an invalid VA");
                }
                input->setText("0x00402010");
                QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
            });
            QTRY_VERIFY_WITH_TIMEOUT(window.session().page().requested == Rva{0x2010}
                && !window.session().page().pending && !window.session().busy(), 10000);
            QVERIFY(window.session().page().requested != initial);
            QVERIFY(!window.session().info().dirty);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void creation_defaults_are_local_and_do_not_override_records()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            project.sections = {{"text-section", ".text", Rva{0x1000}, 0x2000},
                                {"data-section", ".data", Rva{0x2000}, 0x3000}};
            project.contributions[0].section_id = "text-section";
            project.contributions[1].section_id = "data-section";
            project.contributions[1].kind = SectionKind::Data;
            project.symbols[2].kind = SymbolKind::Data;
            const auto path = directory_.filePath("creation-defaults-project");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            {
                MainWindow window;
                window.show(); window.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
                seek(window, Rva{0x1800});
                dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                    auto* module = dialog.findChild<QComboBox*>("contributionModule");
                    auto* kind = dialog.findChild<QComboBox*>("contributionKind");
                    auto* start = dialog.findChild<QLineEdit*>("contributionStart");
                    auto* end = dialog.findChild<QLineEdit*>("contributionEnd");
                    auto* buttons = dialog.findChild<QDialogButtonBox*>();
                    require(module && kind && start && end && buttons, "Creation controls are missing");
                    module->setCurrentIndex(module->findData("module-other"));
                    kind->setCurrentIndex(kind->findData(static_cast<int>(SectionKind::ReadOnlyData)));
                    start->setText("0x00401800"); end->setText("0x00401820");
                    QTest::mouseClick(buttons->button(QDialogButtonBox::Ok), Qt::LeftButton);
                });
                QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().contribution_count == 3, 10000);
                window.session().undo();
                QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
                QVERIFY(window.close());
            }
            {
                MainWindow window;
                window.show(); window.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
                auto* selector = control<QComboBox>(window, "moduleSelector");
                selector->setCurrentIndex(0);
                seek(window, Rva{0x1800});
                const auto remembered = [&](QDialog& dialog) {
                    auto* module = dialog.findChild<QComboBox*>("contributionModule");
                    auto* section = dialog.findChild<QComboBox*>("contributionSection");
                    auto* kind = dialog.findChild<QComboBox*>("contributionKind");
                    require(module && section && kind, "Remembered creation controls are missing");
                    require(module->currentData().toString() == "module-other", "Creation module was not remembered");
                    require(section->currentData().toString() == "text-section", "Creation section was not remembered");
                    require(kind->currentData().toInt() == static_cast<int>(SectionKind::ReadOnlyData),
                            "Creation storage kind was not remembered");
                    module->setCurrentIndex(module->findData("module-main"));
                    kind->setCurrentIndex(kind->findData(static_cast<int>(SectionKind::Code)));
                    dialog.reject();
                };
                dialog_action(window, "createContributionAction", remembered);
                dialog_action(window, "createContributionAction", remembered);
                selector->setCurrentIndex(selector->findData("module-main"));
                QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy(), 10000);
                dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                    auto* module = dialog.findChild<QComboBox*>("contributionModule");
                    require(module && module->currentData().toString() == "module-main",
                            "Remembered module overrode the explicitly selected module");
                    dialog.reject();
                });
                seek(window, Rva{0x2200});
                dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                    auto* section = dialog.findChild<QComboBox*>("contributionSection");
                    require(section && section->currentData().toString() == "data-section",
                            "Remembered section does not contain the proposed range");
                    dialog.reject();
                });
                seek(window, Rva{0x1000});
                QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending
                    && window.session().contribution_view().contribution.has_value(), 10000);
                QCOMPARE(control<QComboBox>(window, "contributionModuleEdit")->currentData().toString(),
                         QStringLiteral("module-main"));
                QCOMPARE(control<QComboBox>(window, "contributionKindEdit")->currentData().toInt(),
                         static_cast<int>(SectionKind::Code));
                QVERIFY(!window.session().info().dirty);
                QVERIFY(window.close());
            }
            QSettings settings;
            unsigned stale = 0;
            for (const auto& key : settings.allKeys()) {
                const auto value = settings.value(key).toString();
                if (value == "module-other" || value == "text-section") {
                    settings.setValue(key, "missing-identity"); ++stale;
                }
            }
            QVERIFY(stale >= 2);
            settings.sync();
            {
                MainWindow window;
                window.show(); window.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
                control<QComboBox>(window, "moduleSelector")->setCurrentIndex(0);
                seek(window, Rva{0x1800});
                dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                    auto* module = dialog.findChild<QComboBox*>("contributionModule");
                    auto* section = dialog.findChild<QComboBox*>("contributionSection");
                    require(module && !module->currentData().toString().isEmpty()
                        && module->currentData().toString() != "missing-identity", "Stale module was not rejected");
                    require(section && section->currentData().toString() == "text-section", "Stale section was not rejected");
                    dialog.reject();
                });
                QVERIFY(window.close());
            }
            const auto other_path = directory_.filePath("creation-defaults-other-project");
            save_project_new(project, native_path(other_path));
            MainWindow other;
            other.show(); other.open_project(other_path);
            QTRY_VERIFY_WITH_TIMEOUT(other.session().info().loaded && !other.session().busy(), 10000);
            seek(other, Rva{0x1800});
            dialog_action(other, "createContributionAction", [&](QDialog& dialog) {
                auto* kind = dialog.findChild<QComboBox*>("contributionKind");
                require(kind && kind->currentData().toInt() != static_cast<int>(SectionKind::ReadOnlyData),
                        "Creation preferences leaked into another project");
                dialog.reject();
            });
            QVERIFY(other.close());
            QVERIFY(read_project(path).project().files == original.project().files);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    // Past .data's stored bytes (SizeOfRawData) loading fills zeros: a new allocation there is proposed as BSS, and an
    // existing data allocation there says so with a link that sets its kind.
    void storage_past_stored_bytes_is_proposed_and_fixed_as_bss()
    {
        try {
            QSettings().clear();
            testing::SyntheticPe shape; shape.imports = false; shape.declare_table = false;
            auto bytes = shape.build();
            // .data: 0x200 stored bytes, loaded as 0x800.
            testing::put32(bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x800);
            auto project = create_project(parse_pe(bytes), "Zero-filled tail", "original.exe");
            const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
            require(data != project.sections.end(), "Missing synthetic data section");
            project.modules = {{"module-main", "Main", "main.obj", "modules/main.toml"}};
            project.contributions = {{"late-data", "module-main", data->id, Rva{0x3400}, 0x14, SectionKind::Data, 4},
                                     {"stored-data", "module-main", data->id, Rva{0x3080}, 0x10, SectionKind::Data, 4}};
            const auto path = directory_.filePath("zero-filled-tail");
            const auto image_path = directory_.filePath("zero-filled-tail.exe");
            {
                std::ofstream stream(native_path(image_path), std::ios::binary | std::ios::trunc);
                stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                require(static_cast<bool>(stream), "Cannot write synthetic zero-filled image");
            }
            save_project_new(project, native_path(path));
            MainWindow window;
            window.show(); window.open_project(path, image_path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            control<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(0);
            auto* summary = control<QTextBrowser>(window, "contributionSummary");
            const auto shown = [&](std::string_view id) {
                return !window.session().contribution_view().pending && window.session().contribution_view().contribution
                    && window.session().contribution_view().contribution->id == id;
            };
            seek(window, Rva{0x3080});
            QTRY_VERIFY_WITH_TIMEOUT(shown("stored-data"), 10000);
            QTRY_VERIFY(!summary->toPlainText().contains("SizeOfRawData"));
            seek(window, Rva{0x3600});
            dialog_action(window, "createContributionAction", [&](QDialog& dialog) {
                auto* kind = dialog.findChild<QComboBox*>("contributionKind");
                require(kind && kind->currentData().toInt() == static_cast<int>(SectionKind::Bss),
                        "A new allocation past SizeOfRawData was not proposed as BSS");
                dialog.reject();
            });
            seek(window, Rva{0x3400});
            QTRY_VERIFY_WITH_TIMEOUT(shown("late-data"), 10000);
            QTRY_VERIFY(summary->toPlainText().contains("Set its kind to BSS"));
            emit summary->anchorClicked(QUrl("kind:bss"));
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty && shown("late-data")
                && window.session().contribution_view().contribution->kind == SectionKind::Bss, 10000);
            const auto& edited = *window.session().contribution_view().contribution;
            QCOMPARE(edited.rva, Rva{0x3400});
            QCOMPARE(edited.size, std::uint64_t{0x14});
            QCOMPARE(edited.alignment, std::optional<std::uint32_t>{4});
            QTRY_VERIFY(!summary->toPlainText().contains("Set its kind to BSS"));
            window.session().undo();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    // A string literal split over two allocations: the link in the Symbol tab names it from its bytes and merges
    // the free half in one undo step. A size past the allocation grows it, and an impossible size stops at the field.
    void symbol_inspector_names_string_literals_and_grows_allocations()
    {
        try {
            QSettings().clear();
            testing::SyntheticPe shape; shape.imports = false; shape.declare_table = false;
            auto bytes = shape.build();
            testing::put_text(bytes, 0x800 + 0x80, std::string_view("Unknown\0", 8));
            auto project = create_project(parse_pe(bytes), "String literal", "original.exe");
            project.toolchain = "msvc6";
            project.required_features["toolchain"] = 1;
            project.schema_version = std::max(3u, project.schema_version);
            const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
            require(data != project.sections.end(), "Missing synthetic data section");
            project.modules = {{"module-main", "Main", "main.obj", "modules/main.toml"}};
            project.contributions = {{"left", "module-main", data->id, Rva{0x3080}, 4, SectionKind::Data, 4},
                                     {"right", "module-main", data->id, Rva{0x3084}, 4, SectionKind::Data, 4},
                                     {"owned", "module-main", data->id, Rva{0x3090}, 8, SectionKind::Data, 4}};
            project.symbols = {{"unknown", "_UNKNOWN", {}, "left", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data},
                               {"owner", "_owned", {}, "owned", Rva{0x3090}, SymbolBinding::External, SymbolKind::Data, 8}};
            const auto path = directory_.filePath("string-literal");
            const auto image_path = directory_.filePath("string-literal.exe");
            {
                std::ofstream stream(native_path(image_path), std::ios::binary | std::ios::trunc);
                stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                require(static_cast<bool>(stream), "Cannot write synthetic string image");
            }
            save_project_new(project, native_path(path));
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.show(); window.open_project(path, image_path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            // Navigation opens the Allocation tab, so each seek opens the Symbol tab again.
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* summary = control<QTextBrowser>(window, "symbolSummary");
            auto* size = control<QLineEdit>(window, "symbolSizeEdit");
            auto* status = control<QLabel>(window, "symbolEditStatus");
            auto* apply = control<QPushButton>(window, "applySymbolButton");
            const auto shown = [&](std::string_view id) {
                const auto& view = window.session().symbol_view();
                return !view.pending && view.symbol && view.symbol->id == id;
            };
            const QString literal = "??_C@_07PCHH@Unknown?$AA@";

            seek(window, Rva{0x3080}); tabs->setCurrentIndex(2);
            QTRY_VERIFY2_WITH_TIMEOUT(shown("unknown") && summary->toPlainText().contains("Name as string literal"),
                                      qPrintable(summary->toPlainText()), 10000);
            QVERIFY(summary->toPlainText().contains(literal));
            QVERIFY(!summary->toPlainText().contains("Name as wide string literal"));
            const auto allocations = window.session().info().contribution_count;
            emit summary->anchorClicked(QUrl("literal:narrow"));
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
                && window.session().info().contribution_count == allocations - 1, 10000);
            QCOMPARE(window.statusBar()->currentMessage(), "Renamed the symbol to " + literal
                + ". Its size is now 8 bytes. The allocation grew by 4 bytes to fit the symbol.");
            QTRY_VERIFY_WITH_TIMEOUT(shown("unknown") && text(window.session().symbol_view().symbol->name) == literal, 10000);
            QCOMPARE(window.session().symbol_view().symbol->size, std::optional<std::uint64_t>{8});
            QVERIFY(!summary->toPlainText().contains("Name as string literal"));
            window.session().undo();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty
                && window.session().info().contribution_count == allocations, 10000);
            QTRY_VERIFY_WITH_TIMEOUT(shown("unknown") && window.session().symbol_view().symbol->name == "_UNKNOWN"
                && !window.session().symbol_view().symbol->size, 10000);

            // The free half and the gap fit; _owned does not, and the field says so before Apply.
            QTRY_VERIFY_WITH_TIMEOUT(size->isEnabled(), 10000);
            QVERIFY(size->toolTip().contains("At most 0x10 bytes fit"));
            size->selectAll(); QTest::keyClicks(size, "0x20");
            QVERIFY(status->text().contains("The size does not fit: at most 0x10 bytes can follow the address."));
            QVERIFY(status->text().contains("belong to _owned.") && status->text().contains("rva:12432"));
            QTest::mouseClick(apply, Qt::LeftButton);
            QTest::qWait(50);
            QVERIFY(!window.session().busy() && !window.session().info().dirty);
            // The session refuses the same size with the reason, for callers that skip the field.
            const auto& current = *window.session().symbol_view().symbol;
            SymbolEdit edit;
            edit.symbol_id = current.id; edit.name = text(current.name); edit.contribution_id = current.contribution_id;
            edit.rva = current.rva; edit.binding = current.binding; edit.kind = current.kind; edit.size = 0x20;
            window.session().update_symbol(edit);
            QTRY_COMPARE_WITH_TIMEOUT(errors.count(), 1, 10000);
            QCOMPARE(errors.first().first().toString(),
                     QString("The size does not fit the allocation. The 8 bytes at VA 0x403090 belong to _owned."));
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);

            // A size that runs into the gap grows the allocation and says so.
            seek(window, Rva{0x3090}); tabs->setCurrentIndex(2);
            QTRY_VERIFY_WITH_TIMEOUT(shown("owner") && size->isEnabled() && size->text() == "0x00000008", 10000);
            size->selectAll(); QTest::keyClicks(size, "0x10");
            QVERIFY(status->text().isEmpty());
            QTest::mouseClick(apply, Qt::LeftButton);
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty, 10000);
            QCOMPARE(window.statusBar()->currentMessage(), QString("The allocation grew by 8 bytes to fit the symbol."));
            QTRY_VERIFY_WITH_TIMEOUT(shown("owner") && window.session().symbol_view().owner
                && window.session().symbol_view().owner->size == 0x10, 10000);
            window.session().undo();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty, 10000);
            QCOMPARE(errors.count(), 1);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    // C++ names are read in every project. The underscore of a C name belongs to the compiler only in a Watcom project.
    void watcom_names_are_shown_and_found()
    {
        try {
            for (const bool watcom : {true, false}) {
                QSettings().clear();
                auto project = fixture();
                project.toolchain = watcom ? "watcom10.6" : "msvc6";
                project.symbols[0].name = "Start_";
                project.symbols[1].name = "W?Add$:List$::1n$Unit$$n(rnx$2$)v";
                derive_format_state(project);
                const auto path = directory_.filePath(watcom ? "watcom-names" : "microsoft-names");
                save_project_new(project, native_path(path));
                MainWindow window;
                window.show();
                window.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
                auto* browser = control<QTableView>(window, "symbolResults");
                const auto shown = [&](const QString& query, std::string_view id, int role = Qt::DisplayRole) {
                    search(window, query);
                    const auto row = row_for(*browser, id);
                    return row < 0 ? QString("not found") : browser->model()->index(row, 0).data(role).toString();
                };
                for (const auto* query : {"List<Unit>::Add", "Add(Unit const &)", "W?Add$:List$"})
                    QCOMPARE(shown(query, "symbol-member"), QString("List<Unit>::Add"));
                QVERIFY(shown("List<Unit>::Add", "symbol-member", Qt::ToolTipRole).contains("W?Add$:List$::1n$Unit$$n(rnx$2$)v"));
                QCOMPARE(shown("Start", "symbol-main"), QString(watcom ? "Start" : "Start_"));
                QCOMPARE(shown("Start_", "symbol-main"), QString(watcom ? "Start" : "Start_"));
                QVERIFY(window.close());
            }
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void friendly_names_preserve_identity_and_module_scope()
    {
        try {
            QSettings().clear();
            const auto path = directory_.filePath("project");
            save_project_new(fixture(), native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.show();
            window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            auto* modules = control<QComboBox>(window, "moduleSelector");
            modules->setCurrentIndex(modules->findData("module-main"));
            auto* browser = control<QTableView>(window, "symbolResults");
            auto* raw = control<QAction>(window, "showRawNamesAction");
            QVERIFY(!raw->isChecked());
            search(window, "CreateFileA");
            QVERIFY(row_for(*browser, "symbol-main") >= 0);
            auto index = browser->model()->index(row_for(*browser, "symbol-main"), 0);
            QCOMPARE(index.data().toString(), QStringLiteral("CreateFileA"));
            QVERIFY(index.data(Qt::ToolTipRole).toString().contains("_CreateFileA@28"));
            search(window, "_CreateFileA@28");
            QVERIFY(row_for(*browser, "symbol-main") >= 0);
            index = browser->model()->index(row_for(*browser, "symbol-main"), 0);
            QCOMPARE(index.data(Qt::UserRole).toString(), QStringLiteral("symbol-main"));
            raw->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(row_for(*browser, "symbol-main") >= 0
                && browser->model()->index(row_for(*browser, "symbol-main"), 0).data().toString() == "_CreateFileA@28", 10000);
            raw->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(row_for(*browser, "symbol-main") >= 0
                && browser->model()->index(row_for(*browser, "symbol-main"), 0).data().toString() == "CreateFileA", 10000);
#ifdef _WIN32
            search(window, "Benchmark::End");
            QVERIFY(row_for(*browser, "symbol-member") >= 0);
            search(window, "?End@Benchmark@@QAEXXZ");
            QVERIFY(row_for(*browser, "symbol-member") >= 0);
#endif
            search(window, "_Other@4");
            QCOMPARE(row_for(*browser, "symbol-other"), -1);
            search(window, "anchor:contribution-other");
            QCOMPARE(row_for(*browser, "anchor:contribution-other"), -1);
            search(window, text(reference_id));
            QVERIFY(row_for(*browser, reference_id) >= 0);
            QVERIFY(!browser->model()->index(row_for(*browser, reference_id), 0).data().toString().contains(text(reference_id)));
            choose(window, *browser, reference_id, true);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().reference()
                && window.session().reference()->reference.id == reference_id, 10000);
            auto* summary = control<QTextBrowser>(window, "referenceSummary");
            QTRY_VERIFY_WITH_TIMEOUT(summary->toPlainText().contains("CreateFileA"), 10000);
            for (const auto id : {reference_id, source_id, main_contribution})
                QVERIFY(!summary->toPlainText().contains(text(id)));
            QVERIFY(!control<QWidget>(window, "technicalDetails")->isVisible());
            auto* toggle = control<QToolButton>(window, "technicalDetailsToggle");
            QTest::mouseClick(toggle, Qt::LeftButton);
            QTRY_VERIFY(control<QWidget>(window, "technicalDetails")->isVisible());
            const auto details = control<QTextBrowser>(window, "referenceDetails")->toPlainText();
            QVERIFY(details.contains(text(reference_id)) && details.contains("_CreateFileA@28"));
            QVERIFY(details.contains("Stored observation") && details.contains("Generated presentation CSV"));
            QTest::mouseClick(toggle, Qt::LeftButton);
            QVERIFY(!control<QWidget>(window, "targetPicker")->isVisible());
            QTest::mouseClick(control<QPushButton>(window, "changeTargetButton"), Qt::LeftButton);
            QTRY_VERIFY(control<QWidget>(window, "targetPicker")->isVisible());
            search(window, "_Other@4", true);
            auto* targets = control<QTableView>(window, "targetResults");
            QVERIFY(row_for(*targets, "symbol-other") >= 0);
            choose(window, *targets, "symbol-other", false);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().preview().rebound.has_value(), 10000);
            QCOMPARE(window.session().preview().target_id, std::string("symbol-other"));
            QCOMPARE(window.session().preview().rebound->addend, std::int64_t{-0x1000});
            search(window, "anchor:contribution-other", true);
            QVERIFY(row_for(*targets, "anchor:contribution-other") >= 0);
            choose(window, *targets, "anchor:contribution-other", false);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().preview().rebound
                && window.session().preview().target_id == "anchor:contribution-other", 10000);
            QCOMPARE(window.session().preview().rebound->target_id, std::string("anchor:contribution-other"));
            QCOMPARE(window.session().preview().rebound->addend, std::int64_t{-0x1000});
            QVERIFY(!window.session().info().dirty);
            QTest::mouseClick(control<QPushButton>(window, "cancelTargetButton"), Qt::LeftButton);
            QTRY_VERIFY(!control<QWidget>(window, "targetPicker")->isVisible() && !window.session().preview().rebound);
            QVERIFY(!window.session().info().dirty);
            QCOMPARE(errors.count(), 0);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void picking_and_edit_refresh_retain_an_interior_reference()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            const auto bytes = double_reference_image();
            project.image.sha256 = sha256(bytes);
            project.symbols.push_back({"symbol-extra", "_Extra@4", {}, "contribution-other", Rva{0x2010},
                SymbolBinding::External, SymbolKind::Function});
            project.references = {
                {"reference-first", std::string(main_contribution), Rva{0x1002}, RelocationKind::Dir32, "symbol-other", 0, Rva{0x2000}},
                {"reference-second", std::string(main_contribution), Rva{0x1006}, RelocationKind::Dir32, "symbol-extra", 0, Rva{0x2010}},
                {"reference-other", std::string(main_contribution), Rva{0x1011}, RelocationKind::Dir32, "symbol-other", 0, Rva{0x2000}}};
            const auto path = directory_.filePath("multi-reference");
            const auto image_path = directory_.filePath("multi-reference.exe");
            std::ofstream stream(native_path(image_path), std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close();
            require(static_cast<bool>(stream), "Cannot write synthetic multi-reference image");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.show(); window.open_project(path, image_path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            window.navigate(Rva{0x1006});
            QTRY_VERIFY_WITH_TIMEOUT(window.session().reference()
                && window.session().reference()->reference.id == "reference-second", 10000);
            QVERIFY(std::ranges::any_of(window.session().page().rows, [](const auto& row) {
                return row.start == Rva{0x1000} && row.end == 0x100a && row.references.size() == 2;
            }));
            control<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(1);
            auto* references = control<QComboBox>(window, "referenceSelector");
            QVERIFY(references->isVisible() && references->count() == 2);
            QCOMPARE(references->currentData().toString(), QStringLiteral("reference-second"));
            QTest::mouseClick(control<QPushButton>(window, "changeTargetButton"), Qt::LeftButton);
            QTRY_VERIFY(control<QWidget>(window, "targetPicker")->isVisible());
            auto* pick = control<QToolButton>(window, "pickTarget");
            QTest::mouseClick(pick, Qt::LeftButton);
            QVERIFY(pick->isChecked());
            search(window, "reference-other");
            choose(window, *control<QTableView>(window, "symbolResults"), "reference-other", true);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().page().requested == Rva{0x1011}
                && !window.session().page().pending, 10000);
            QVERIFY(window.session().reference());
            QCOMPARE(window.session().reference()->reference.id, std::string("reference-second"));
            QCOMPARE(window.session().reference()->reference.source.value, 0x1006u);
            QTest::mouseClick(control<QPushButton>(window, "backToSourceButton"), Qt::LeftButton);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().page().requested == Rva{0x1006}
                && !window.session().page().pending, 10000);
            QCOMPARE(window.session().reference()->reference.id, std::string("reference-second"));
            if (pick->isChecked()) QTest::mouseClick(pick, Qt::LeftButton);
            search(window, "symbol-other", true);
            choose(window, *control<QTableView>(window, "targetResults"), "symbol-other", false);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().preview().rebound
                && window.session().preview().reference_id == "reference-second", 10000);
            QCOMPARE(window.session().preview().rebound->addend, std::int64_t{0x10});
            auto* apply = control<QPushButton>(window, "applyRebind");
            QTRY_VERIFY(apply->isEnabled());
            QTest::mouseClick(apply, Qt::LeftButton);
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && window.session().info().dirty
                && window.session().reference() && window.session().reference()->reference.target_id == "symbol-other", 10000);
            QCOMPARE(window.session().reference()->reference.id, std::string("reference-second"));
            QCOMPARE(references->currentData().toString(), QStringLiteral("reference-second"));
            control<QAction>(window, "undoAction")->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().info().dirty
                && window.session().reference() && window.session().reference()->reference.target_id == "symbol-extra", 10000);
            QCOMPARE(window.session().reference()->reference.id, std::string("reference-second"));
            QCOMPARE(references->currentData().toString(), QStringLiteral("reference-second"));
            QCOMPARE(errors.count(), 0);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void cursor_status_tracks_bytes_and_honest_backing()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            auto bytes = double_reference_image();
            const auto put32 = [&](std::size_t offset, std::uint32_t value) {
                for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = static_cast<std::byte>(value >> (8 * i));
            };
            put32(0x80 + 24 + 224 + 40 + 8, 0x280);
            project.sections = {{"section", ".text", Rva{0x1000}, 0x2000},
                                {"data-section", ".data", Rva{0x2000}, 0x3000}};
            project.contributions[1].section_id = "data-section";
            project.contributions[1].kind = SectionKind::Data;
            project.contributions.push_back({"table", "module-main", "data-section", Rva{0x2100}, 16, SectionKind::ReadOnlyData, 4});
            project.contributions.push_back({"table-next", "module-main", "data-section", Rva{0x2110}, 16, SectionKind::ReadOnlyData, 4});
            project.contributions.push_back({"overlap-a", "module-main", "data-section", Rva{0x2140}, 32, SectionKind::Data, 4});
            project.contributions.push_back({"overlap-b", "module-other", "data-section", Rva{0x2150}, 32, SectionKind::Data, 4});
            project.contributions.push_back({"storage", "module-main", "data-section", Rva{0x2200}, 32, SectionKind::Bss, 4});
            project.symbols.push_back({"symbol-extra", "Extra", {}, "contribution-other", Rva{0x2010}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-table", "SyntheticTable", {}, "table", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-table-alias", "InteriorAlias", {}, "table", Rva{0x2104}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-next", "NextTable", {}, "table-next", Rva{0x2110}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-overlap-a", "FirstClaim", {}, "overlap-a", Rva{0x2140}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-overlap-b", "SecondClaim", {}, "overlap-b", Rva{0x2150}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.push_back({"symbol-storage", "Scratch", {}, "storage", Rva{0x2200}, SymbolBinding::External, SymbolKind::Data});
            project.references = {
                {"reference-first", std::string(main_contribution), Rva{0x1002}, RelocationKind::Dir32, "symbol-other", 0, Rva{0x2000}},
                {"reference-second", std::string(main_contribution), Rva{0x1006}, RelocationKind::Dir32, "symbol-extra", 0, Rva{0x2010}}};
            const std::pair<std::string_view, std::uint32_t> targets[]{
                {"symbol-main", 0x1000}, {"symbol-member", 0x1010}, {"symbol-table", 0x2100}, {"symbol-extra", 0x2010}};
            for (unsigned i = 0; i < std::size(targets); ++i) {
                put32(0x500 + i * 4, 0x400000 + targets[i].second);
                project.references.push_back({"pointer-" + std::to_string(i), "table", Rva{0x2100 + i * 4},
                    RelocationKind::Dir32, std::string(targets[i].first), 0, Rva{targets[i].second}});
            }
            project.image.sha256 = sha256(bytes);
            const auto path = directory_.filePath("cursor-project");
            const auto image_path = directory_.filePath("cursor-image.exe");
            std::ofstream stream(native_path(image_path), std::ios::binary);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close(); require(static_cast<bool>(stream), "Cannot write cursor fixture image");
            save_project_new(project, native_path(path));
            MainWindow window;
            QSignalSpy errors(&window.session(), &Session::errorOccurred);
            window.resize(1400, 850); window.show(); window.open_project(path, image_path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            auto* status = control<QLabel>(window, "cursorStatus");
            auto* view = control<QTableView>(window, "listingView");
            auto* model = dynamic_cast<ListingModel*>(view->model());
            QVERIFY(model);
            seek(window, Rva{0x1006});
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "reference-second");
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x206});
            QCOMPARE(status_number(status->text(), "VA"), std::uint64_t{0x401006});
            QVERIFY(status->text().contains("Main / .text / CreateFileA +0x6"));
            const auto selected_status = status->text();
            QTRY_VERIFY(view->verticalScrollBar()->maximum() > 0);
            view->verticalScrollBar()->setValue(std::min(60, view->verticalScrollBar()->maximum()));
            QTest::qWait(50);
            QCOMPARE(status->text(), selected_status);
            click_byte(*view, Rva{0x1000}, 2);
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "reference-first");
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x202});
            click_byte(*view, Rva{0x1000}, 6);
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "reference-second");
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x206});

            seek(window, Rva{0x2100});
            for (unsigned i = 0; i < 4; ++i) {
                const auto address = Rva{0x2100 + i * 4};
                const auto row_index = model->row_for_address(address);
                const auto* row = model->row(row_index);
                QVERIFY(row && row->start == address && row->end == address.value + 4);
                QVERIFY(row->relocation_field && row->references.size() == 1);
                QCOMPARE(row->references.front(), "pointer-" + std::to_string(i));
                QVERIFY(!row->references_summary.isEmpty());
                QCOMPARE(model->index(row_index, 3).data(listing_group_begin_role).toBool(), i == 0);
                QCOMPARE(model->index(row_index, 3).data(listing_group_end_role).toBool(), i == 3);
                QCOMPARE(model->index(row_index, 3).data(listing_heading_role).toString().isEmpty(), i != 0);
                QVERIFY(!model->index(row_index, 3).data(listing_offset_role).toString().isEmpty());
            }
            const auto next_row = model->row_for_address(Rva{0x2110});
            QVERIFY(model->index(next_row, 3).data(listing_heading_role).toString().contains("NextTable"));
            QVERIFY(!view->isColumnHidden(7) && view->horizontalHeader()->visualIndex(7) == 1);
            QVERIFY(view->columnWidth(7) >= view->fontMetrics().horizontalAdvance("00 00 00 00") + 12);
            QVERIFY(view->columnWidth(3) >= view->fontMetrics().horizontalAdvance("+0x00  dd SyntheticTable") + 12);
            seek(window, Rva{0x2105});
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x505});
            QVERIFY(status->text().contains("SyntheticTable +0x5"));
            seek(window, Rva{0x1104});
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x304});
            QVERIFY(status->text().contains("Gap"));
            seek(window, Rva{0x2154});
            QCOMPARE(status_number(status->text(), "File"), std::uint64_t{0x554});
            QVERIFY(status->text().contains("Overlap:") && status->text().contains("FirstClaim +0x14")
                && status->text().contains("SecondClaim +0x4"));
            seek(window, Rva{0x2204});
            QVERIFY(status->text().contains("BSS") && status->text().contains("virtual", Qt::CaseInsensitive));
            QVERIFY(!QRegularExpression("File 0x").match(status->text()).hasMatch());
            QVERIFY(status->text().contains("Scratch +0x4"));
            QCOMPARE(errors.count(), 0);
            QVERIFY(!window.session().info().dirty);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void compact_docks_keep_long_values_reachable()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            project.modules[0].name = "Long module " + std::string(220, 'M');
            project.symbols[0].name = "Long symbol " + std::string(220, 'S');
            const auto path = directory_.filePath("compact-pane-project");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            window.resize(1000, 700); window.show(); window.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().loaded && !window.session().busy(), 10000);
            seek(window, Rva{0x1000});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending
                && window.session().contribution_view().contribution.has_value(), 10000);
            auto* modules = control<QDockWidget>(window, "modulesDock");
            auto* inspector = control<QDockWidget>(window, "inspectorDock");
            modules->show(); modules->raise(); inspector->show();
            auto* tabs = control<QTabWidget>(window, "inspectorTabs");
            auto* module = control<QComboBox>(window, "moduleSelector");
            QVERIFY(module->sizeHint().width() < 240);
            const int chosen = module->findData("module-main");
            QVERIFY(chosen >= 0);
            module->setCurrentIndex(chosen);
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy(), 10000);
            QHelpEvent module_tip(QEvent::ToolTip, QPoint(4, 4), module->mapToGlobal(QPoint(4, 4)));
            QApplication::sendEvent(module, &module_tip);
            QVERIFY(QToolTip::text().contains(text(project.modules[0].name)));
            QToolTip::hideText();
            for (auto* filter : {control<QCheckBox>(window, "ownerlessSymbolFilter"), control<QCheckBox>(window, "functionSymbolFilter")}) {
                QVERIFY(filter->width() <= filter->sizeHint().width() + 2);
            }
            QVERIFY(modules->minimumSizeHint().width() < 300);
            QVERIFY(inspector->minimumSizeHint().width() < 300);
            QVERIFY(control<QScrollArea>(window, "referenceScroll")->minimumWidth() < 310);
            window.resizeDocks({modules, inspector}, {240, 260}, Qt::Horizontal);
            QTest::qWait(50);
            for (int tab = 0; tab < tabs->count(); ++tab) {
                tabs->setCurrentIndex(tab);
                QTest::qWait(20);
                QVERIFY2(inspector->minimumSizeHint().width() < 300, "An inactive inspector page must not force a wide dock");
            }
            tabs->setCurrentIndex(0);
            auto* form = control<QLineEdit>(window, "contributionStartEdit")->parentWidget()->findChild<QFormLayout*>();
            QVERIFY(form && form->rowWrapPolicy() == QFormLayout::WrapLongRows);
            auto* module_edit = control<QComboBox>(window, "contributionModuleEdit");
            QHelpEvent edit_tip(QEvent::ToolTip, QPoint(4, 4), module_edit->mapToGlobal(QPoint(4, 4)));
            QApplication::sendEvent(module_edit, &edit_tip);
            QVERIFY(QToolTip::text().contains(text(project.modules[0].name)));
            QToolTip::hideText();
            auto* scroll = control<QScrollArea>(window, "contributionScroll");
            auto* apply = control<QPushButton>(window, "applyContributionButton");
            QVERIFY(!apply->isVisible());
            control<QToolButton>(window, "contributionEditToggle")->click();
            QTest::qWait(20);
            QVERIFY(apply->isVisible());
            QVERIFY(!scroll->isAncestorOf(apply));
            QVERIFY(!window.session().info().dirty);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void gui_icons_are_reachable_and_edit_actions_remain_accessible()
    {
        try {
            QSettings().clear();
            MainWindow window;
            QVERIFY(!window.windowIcon().isNull());
            for (const int size : {16, 32, 48, 64, 128, 256}) {
                const auto resource = QStringLiteral(":/diffzilla/icons/app-%1.png").arg(size);
                QVERIFY(QFile::exists(resource));
                const QImage image(resource);
                QCOMPARE(image.size(), QSize(size, size));
            }
            auto* undo = control<QAction>(window, "undoAction");
            auto* redo = control<QAction>(window, "redoAction");
            QVERIFY(!undo->icon().isNull() && !redo->icon().isNull());
            QCOMPARE(undo->text(), QStringLiteral("Undo"));
            QCOMPARE(redo->text(), QStringLiteral("Redo"));
            QCOMPARE(undo->shortcut(), QKeySequence(QKeySequence::Undo));
            QCOMPARE(redo->shortcut(), QKeySequence(QKeySequence::Redo));
            for (auto* button : {control<QToolButton>(window, "undoToolButton"), control<QToolButton>(window, "redoToolButton")}) {
                QCOMPARE(button->toolButtonStyle(), Qt::ToolButtonIconOnly);
                QVERIFY(!button->accessibleName().isEmpty());
                QVERIFY(!button->icon().isNull());
            }
            QVERIFY(!undo->isEnabled() && !redo->isEnabled());
            struct RestoreTheme { ~RestoreTheme() { ui::select_theme({}); } } restore;
            for (const auto& theme : ui::themes()) {
                ui::select_theme(theme.id);
                for (const auto& icon : {undo_icon(), redo_icon()}) {
                    const auto normal = icon.pixmap(QSize(24, 24), 1.5, QIcon::Normal).toImage();
                    const auto disabled = icon.pixmap(QSize(24, 24), 1.5, QIcon::Disabled).toImage();
                    QVERIFY(!normal.isNull() && !disabled.isNull());
                    QCOMPARE(normal.size(), QSize(36, 36));
                    QVERIFY(normal != disabled);
                }
            }
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void owned_unverified_code_does_not_offer_unassigned_actions()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            auto bytes = double_reference_image();
            bytes[0x20a] = std::byte{0xc3}; bytes[0x215] = std::byte{0xc3};
            project.image.sha256 = sha256(bytes); project.references.clear();
            const auto path = directory_.filePath("owned-unverified-project");
            const auto image = directory_.filePath("owned-unverified-image.exe");
            std::ofstream stream(native_path(image), std::ios::binary);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close(); require(static_cast<bool>(stream), "Cannot write unverified-code image");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            window.resize(1400, 850); window.show(); window.open_project(path, image);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            seek(window, Rva{0x100c});
            auto* view = control<QTableView>(window, "listingView");
            auto* listing = dynamic_cast<ListingModel*>(view->model());
            QVERIFY(listing);
            const auto* owned = listing->row(listing->row_for_address(Rva{0x100c}));
            QVERIFY(owned && owned->tentative && !listing_row_is_unassigned(*owned));
            QCOMPARE(listing->index(listing->row_for_address(Rva{0x100c}), 2).data().toString(), QStringLiteral("Padding"));
            QVERIFY(!control<QAction>(window, "decodeAsCodeAction")->isEnabled());
            QVERIFY(!control<QAction>(window, "decodeAsCodeAction")->isChecked());
            QVERIFY(!control<QAction>(window, "defineFunctionAction")->isEnabled());
            QVERIFY(!control<QAction>(window, "defineDataAction")->isEnabled());
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending, 10000);
            capture_feedback(window, "owned-unverified-code");
            seek(window, Rva{0x1104});
            auto* decode = control<QAction>(window, "decodeAsCodeAction");
            QVERIFY(decode->isEnabled());
            testing::reachability::EffectReceipt decode_effect(decode);
            decode->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().busy() && !window.session().page().pending, 10000);
            QTRY_VERIFY(listing->row(listing->row_for_address(Rva{0x1104}))
                && listing->row(listing->row_for_address(Rva{0x1104}))->tentative);
            QCOMPARE(listing->index(listing->row_for_address(Rva{0x1104}), 2).data().toString(), QStringLiteral("Code preview"));
            decode_effect.write("The unassigned bytes at RVA 0x1104 displayed as Code preview.");
            QVERIFY(control<QAction>(window, "defineFunctionAction")->isEnabled());
            QVERIFY(control<QAction>(window, "defineDataAction")->isEnabled());
            if (!qEnvironmentVariableIsEmpty("DIFFZILLA_ACTION_EFFECT_PROBE")) {
                auto* define = control<QAction>(window, "defineFunctionAction");
                testing::reachability::EffectReceipt function_effect(define);
                define->trigger();
                QPointer<QDialog> definition;
                QTRY_VERIFY_WITH_TIMEOUT((definition = window.findChild<QDialog*>("defineDialog")) &&
                                         definition->isVisible(), 10000);
                QCOMPARE(rva_from_va(definition->findChild<QLineEdit*>("defineStart")->text(),
                                      window.session().info().image_base).value(), std::uint64_t{0x1104});
                function_effect.write("Opened the native function definition review at RVA 0x1104.");
                definition->reject();
                QTRY_VERIFY(definition.isNull());
            }
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending, 10000);
            capture_feedback(window, "unassigned-code-preview");
            seek(window, Rva{0x1000});
            QTRY_VERIFY_WITH_TIMEOUT(!window.session().contribution_view().pending, 10000);
            if (!qEnvironmentVariable("DIFFZILLA_GUI_CAPTURE_DIR").isEmpty()) {
                auto* modules = control<QDockWidget>(window, "modulesDock");
                modules->show(); modules->raise();
            }
            capture_feedback(window, "mapped-code-ownership");
            QVERIFY(!window.session().info().dirty && !window.session().info().can_undo);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void programmatic_seeks_select_complete_listing_rows()
    {
        try {
            QSettings().clear();
            auto project = fixture();
            const auto bytes = double_reference_image();
            project.image.sha256 = sha256(bytes);
            project.references = {
                {"row-first", std::string(main_contribution), Rva{0x1002}, RelocationKind::Dir32, "symbol-other", 0, Rva{0x2000}},
                {"row-second", std::string(main_contribution), Rva{0x1006}, RelocationKind::Dir32, "symbol-other", 0x10, Rva{0x2010}}};
            const auto path = directory_.filePath("row-selection-project");
            const auto image = directory_.filePath("row-selection-image.exe");
            std::ofstream stream(native_path(image), std::ios::binary);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close(); require(static_cast<bool>(stream), "Cannot write row-selection image");
            save_project_new(project, native_path(path));
            const auto original = read_project(path);
            MainWindow window;
            window.resize(1400, 850); window.show(); window.open_project(path, image);
            QTRY_VERIFY_WITH_TIMEOUT(window.session().info().has_image && !window.session().busy(), 10000);
            auto* view = control<QTableView>(window, "listingView");
            QCOMPARE(view->selectionBehavior(), QAbstractItemView::SelectRows);
            seek(window, Rva{0x1006});
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "row-second");
            const auto row = view->currentIndex().row();
            QVERIFY(row >= 0);
            for (int column = 0; column < view->model()->columnCount(); ++column)
                QVERIFY2(view->selectionModel()->isSelected(view->model()->index(row, column)),
                         "An interior seek must select the complete row, including hidden columns");
            QCOMPARE(status_number(control<QLabel>(window, "cursorStatus")->text(), "VA"), std::uint64_t{0x401006});
            click_byte(*view, Rva{0x1000}, 2);
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "row-first");
            click_byte(*view, Rva{0x1000}, 6);
            QTRY_VERIFY(window.session().reference() && window.session().reference()->reference.id == "row-second");
            for (int column = 0; column < view->model()->columnCount(); ++column)
                QVERIFY(view->selectionModel()->isSelected(view->model()->index(view->currentIndex().row(), column)));
            QVERIFY(!window.session().info().dirty);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void contribution_grouping_does_not_invent_address_rows()
    {
        ListingModel model;
        ViewPage page;
        page.requested = Rva{0x2000}; page.next = Rva{0x2010};
        for (unsigned i = 0; i < 4; ++i) {
            ViewRow row;
            row.start = Rva{0x2000 + i * 4}; row.end = row.start.value + 4;
            row.kind = ListingRowKind::Bytes; row.backing = ListingBacking::FileBytes;
            row.text = "dd Target"; row.bytes = "00 10 40 00";
            row.owner_records = {{"table", "module-main", "Table", "_Table", "Main", ".rdata", Rva{0x2000}, 32, SectionKind::ReadOnlyData}};
            if (i == 1) row.labels = "Interior alias";
            page.rows.push_back(std::move(row));
        }
        model.set_page(page, 0x400000, "module-main");
        QCOMPARE(model.rowCount(), 4);
        QVERIFY(model.index(0, 3).data(listing_group_begin_role).toBool());
        QVERIFY(!model.index(0, 3).data(listing_group_continuation_role).toBool());
        QVERIFY(model.index(1, 3).data(listing_heading_role).toString().isEmpty());
        QCOMPARE(model.index(1, 3).data().toString(), QStringLiteral("dd Target"));
        QVERIFY(model.index(3, 3).data(listing_group_tail_role).toBool());
        page.rows.erase(page.rows.begin()); page.previous = Rva{0x2003};
        model.set_page(page, 0x400000, "module-main");
        QCOMPARE(model.rowCount(), 3);
        QCOMPARE(model.index(0, 0).data(Qt::UserRole).toUInt(), 0x2004u);
        QVERIFY(model.index(0, 3).data(listing_group_continuation_role).toBool());
        QVERIFY(!model.index(0, 3).data(listing_group_begin_role).toBool());
        QVERIFY(model.index(0, 3).data(listing_heading_role).toString().contains("continued"));
        const auto index = model.index(0, 3);
        const QFontMetrics metrics(QFont{});
        const QRect row_rect(0, 0, 400, listing_row_height(model, 0, metrics));
        const auto body = listing_body_rect(index, row_rect, metrics);
        QVERIFY(body.top() > row_rect.top() && body.height() >= metrics.height());
        QVERIFY(!body.contains(QPoint(20, row_rect.top() + 1)));
        auto metadata = page.rows.front(); metadata.backing = ListingBacking::NoImage;
        QVERIFY(cursor_status_text(metadata, Rva{0x2005}, 0x400000).contains("No executable"));
        metadata.backing = ListingBacking::Unbacked;
        QVERIFY(cursor_status_text(metadata, Rva{0x2005}, 0x400000).contains("none (unbacked)"));
        ViewRow headers = metadata;
        headers.text = text(listing_pe_headers);
        headers.owners.clear(); headers.owner_records.clear(); headers.owner_count = 0;
        QVERIFY(cursor_status_text(headers, Rva{0x2005}, 0x400000).contains("PE headers"));
        QVERIFY(!cursor_status_text(headers, Rva{0x2005}, 0x400000).contains("gap"));
        QVERIFY(explained_gap(QStringLiteral("unassigned image range")).name.isEmpty());
        QCOMPARE(explained_gap(text(listing_outside_sections)).name, QStringLiteral("Outside any section"));
    }

    void small_restored_window_keeps_the_listing_usable()
    {
        try {
            QSettings().clear();
            const auto path = directory_.filePath("small-window-project");
            save_project_new(fixture(), native_path(path));
            const auto original = read_project(path);
            {
                MainWindow first;
                first.show(); first.open_project(path);
                QTRY_VERIFY_WITH_TIMEOUT(first.session().info().loaded && !first.session().busy(), 10000);
                control<QAction>(first, "checkAction")->trigger();
                QTRY_VERIFY_WITH_TIMEOUT(!first.session().busy()
                    && control<QDockWidget>(first, "diagnosticsDock")->isVisible(), 10000);
                first.resize(669, 507);
                QTest::qWait(50);
                QVERIFY(first.close());
            }
            QWidget geometry_source;
            geometry_source.resize(669, 507);
            geometry_source.move(0, 0);
            const auto small_geometry = geometry_source.saveGeometry();
            QVERIFY(!small_geometry.isEmpty());
            QSettings settings;
            QVERIFY(!settings.value("window/state").toByteArray().isEmpty());
            settings.setValue("window/geometry", small_geometry);
            settings.sync();

            MainWindow reopened;
            QSignalSpy errors(&reopened.session(), &Session::errorOccurred);
            reopened.show(); reopened.open_project(path);
            QTRY_VERIFY_WITH_TIMEOUT(reopened.session().info().loaded && !reopened.session().busy()
                && !reopened.session().page().pending && !reopened.session().page().rows.empty(), 10000);
            QVERIFY(control<QDockWidget>(reopened, "diagnosticsDock")->isVisible());
            reopened.navigate(Rva{0x1000});
            QTRY_VERIFY_WITH_TIMEOUT(reopened.session().page().requested == Rva{0x1000}
                && !reopened.session().page().pending && !reopened.session().page().rows.empty(), 10000);
            auto* listing = control<QTableView>(reopened, "listingView");
            const auto usable = [&] {
                const auto index = listing->model()->index(0, 0);
                const auto cell = listing->visualRect(index);
                const auto viewport = listing->viewport()->rect();
                int four_rows = 0;
                for (int row = 0; row < std::min(4, listing->model()->rowCount()); ++row) four_rows += listing->rowHeight(row);
                return index.isValid() && !cell.isEmpty() && viewport.contains(cell)
                    && viewport.width() >= listing->columnWidth(0) + listing->columnWidth(2) + 120
                    && viewport.height() >= four_rows;
            };
            if (!QTest::qWaitFor(usable, 5000)) {
                const auto rectangle = [](const QRect& value) {
                    return QJsonObject{{"x", value.x()}, {"y", value.y()}, {"width", value.width()}, {"height", value.height()}};
                };
                const auto scrollbar = [](const QScrollBar* value) {
                    return QJsonObject{{"value", value->value()}, {"maximum", value->maximum()}, {"page_step", value->pageStep()}};
                };
                QJsonArray rows;
                int required_height = 0;
                for (int row = 0; row < std::min(4, listing->model()->rowCount()); ++row) {
                    const auto index = listing->model()->index(row, 0);
                    required_height += listing->rowHeight(row);
                    rows.push_back(QJsonObject{{"row", row}, {"rva", static_cast<qint64>(index.data(Qt::UserRole).toUInt())},
                        {"height", listing->rowHeight(row)}, {"cell", rectangle(listing->visualRect(index))},
                        {"heading", index.data(listing_heading_role).toString()}});
                }
                const QFontInfo font(listing->font());
                const auto capture = directory_.filePath("small-window-failure.png");
                const auto report = directory_.filePath("small-window-failure.json");
                QJsonObject geometry{{"window", rectangle(reopened.geometry())},
                    {"central", rectangle(reopened.centralWidget()->geometry())},
                    {"table", rectangle(listing->geometry())}, {"table_minimum_width", listing->minimumWidth()},
                    {"table_minimum_height", listing->minimumHeight()},
                    {"viewport", rectangle(listing->viewport()->rect())}, {"four_rows_height", required_height},
                    {"required_width", listing->columnWidth(0) + listing->columnWidth(2) + 120},
                    {"rows", rows}, {"current_row", listing->currentIndex().row()},
                    {"current_rva", static_cast<qint64>(listing->currentIndex().data(Qt::UserRole).toUInt())},
                    {"vertical_scroll", scrollbar(listing->verticalScrollBar())},
                    {"horizontal_scroll", scrollbar(listing->horizontalScrollBar())},
                    {"font_family", font.family()}, {"font_fixed_pitch", font.fixedPitch()},
                    {"font_point_size", font.pointSizeF()}, {"font_height", listing->fontMetrics().height()},
                    {"device_pixel_ratio", reopened.devicePixelRatioF()}, {"capture", capture}};
                if (reopened.screen()) geometry.insert("available_screen", rectangle(reopened.screen()->availableGeometry()));
                directory_.setAutoRemove(false);
                geometry.insert("capture_saved", reopened.grab().save(capture));
                const auto data = QJsonDocument(geometry).toJson(QJsonDocument::Indented);
                QFile output(report);
                if (output.open(QIODevice::WriteOnly)) { output.write(data); output.close(); }
                QFAIL(qPrintable("Small window cannot display four rows. " + report + "\n" + QString::fromUtf8(data)));
            }
            const auto point = listing->visualRect(listing->model()->index(0, 0)).center();
            QTest::mouseClick(listing->viewport(), Qt::LeftButton, Qt::NoModifier, point);
            QCOMPARE(listing->currentIndex().row(), 0);
            QCOMPARE(listing->currentIndex().data(Qt::UserRole).toUInt(), 0x1000u);
            QCOMPARE(errors.count(), 0);
            QVERIFY(!reopened.session().info().dirty);
            QVERIFY(read_project(path).project().files == original.project().files);
            QVERIFY(reopened.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void listing_kinds_have_text_and_color_cues()
    {
        QWidget palette_owner;
        ListingModel model(&palette_owner);
        ViewPage page;
        const ListingRowKind kinds[]{ListingRowKind::Instruction, ListingRowKind::Bytes, ListingRowKind::Bss,
            ListingRowKind::Gap, ListingRowKind::Overlap, ListingRowKind::Metadata};
        for (std::size_t i = 0; i < std::size(kinds); ++i) {
            ViewRow row;
            row.start = Rva{static_cast<std::uint32_t>(0x1000 + i * 0x10)}; row.end = row.start.value + 0x10;
            row.kind = kinds[i]; row.text = "Synthetic listing row";
            row.backing = kinds[i] == ListingRowKind::Bss ? ListingBacking::VirtualZeroFill
                : kinds[i] == ListingRowKind::Metadata ? ListingBacking::NoImage : ListingBacking::FileBytes;
            row.conflict = kinds[i] == ListingRowKind::Overlap;
            row.module_ids = {i == 0 ? "module-main" : "module-other"};
            row.ownership = "Same display name";
            row.references_summary = "CreateFileA + 0x4";
            row.raw_references_summary = "_CreateFileA@28 + 0x4";
            if (i == 0) { row.fields = {{1, 4}}; row.bytes = "e8 00 00 00 00"; }
            page.rows.push_back(std::move(row));
        }
        ViewRow preview;
        preview.start = Rva{0x1060}; preview.end = 0x1070;
        preview.kind = ListingRowKind::Instruction; preview.tentative = true;
        preview.text = "nop"; preview.bytes = "90"; preview.backing = ListingBacking::FileBytes;
        page.rows.push_back(preview);
        auto unverified = preview;
        unverified.start = Rva{0x1070}; unverified.end = 0x1080;
        unverified.owner_count = 1; unverified.owners = {"owned-code"};
        unverified.owner_records = {{"owned-code", "module-other", "Owned code", "_Owned", "Other", ".text", Rva{0x1070}, 0x10, SectionKind::Code}};
        page.rows.push_back(std::move(unverified));
        model.set_page(std::move(page), 0x400000, "module-main");
        QCOMPARE(model.columnCount(), 8);
        struct RestoreTheme { ~RestoreTheme() { ui::select_theme({}); } } restore_theme;
        for (const auto& theme : ui::themes()) {
            ui::select_theme(theme.id);
            std::set<QString> labels;
            std::set<QRgb> colors;
            for (int row = 0; row < model.rowCount(); ++row) {
                const auto index = model.index(row, 2);
                const auto label = index.data().toString();
                QVERIFY(!label.isEmpty()); labels.insert(label);
                const auto foreground = index.data(Qt::ForegroundRole).value<QBrush>().color();
                colors.insert(foreground.rgba());
                const auto supplied = index.data(Qt::BackgroundRole);
                const auto background = supplied.isValid() ? supplied.value<QBrush>().color() : ui::colors().base.color();
                QVERIFY(ui::contrast(foreground, background) >= 4.5);
                QCOMPARE(model.index(row, 0).data(Qt::UserRole).toUInt(), 0x1000u + static_cast<unsigned>(row) * 0x10u);
            }
            const auto legend = listing_legend();
            QVERIFY(legend.contains("<br>Underlined bytes:"));
            QVERIFY(!legend.contains("|&nbsp; Underlined bytes:"));
            QVERIFY(legend.indexOf("Code preview (unassigned)") < legend.indexOf("<br>Underlined bytes:"));
            QVERIFY(labels.size() >= 7);
            QVERIFY(colors.size() >= 4);
            QCOMPARE(model.index(6, 2).data().toString(), QStringLiteral("Code preview"));
            QCOMPARE(model.index(7, 2).data().toString(), QStringLiteral("Padding"));
            QVERIFY(model.index(6, 2).data(Qt::ForegroundRole) != model.index(3, 2).data(Qt::ForegroundRole));
            QVERIFY(model.index(6, 2).data(Qt::ForegroundRole) != model.index(0, 2).data(Qt::ForegroundRole));
        }
        const auto instruction = model.index(0, 3).data().toString();
        QCOMPARE(model.index(0, 4).data().toString(), QStringLiteral("CreateFileA + 0x4"));
        QSignalSpy changed(&model, &QAbstractItemModel::dataChanged);
        model.set_raw_names(true);
        QCOMPARE(model.index(0, 4).data().toString(), QStringLiteral("_CreateFileA@28 + 0x4"));
        QCOMPARE(model.index(0, 3).data().toString(), instruction);
        QCOMPARE(changed.count(), 1);
        QVERIFY(changed.at(0).at(0).value<QModelIndex>().column() <= 4
            && changed.at(0).at(1).value<QModelIndex>().column() >= 4);
        model.set_raw_names(false);
        QCOMPARE(model.index(0, 4).data().toString(), QStringLiteral("CreateFileA + 0x4"));
        QCOMPARE(model.index(0, 3).data().toString(), instruction);
        QVERIFY(model.index(2, 2).data().toString().contains("BSS", Qt::CaseInsensitive));
        QCOMPARE(model.index(0, 7).data(Qt::UserRole + 1).toList().size(), 1);
        QVERIFY(!model.index(0, 2).data(Qt::UserRole + 1).isValid());
        QVERIFY(model.index(0, 6).data(Qt::FontRole).value<QFont>().bold());
        QVERIFY(!model.index(1, 6).data(Qt::FontRole).value<QFont>().bold());
        QVERIFY(!model.index(0, 3).data(Qt::FontRole).value<QFont>().bold());
    }
};
} // namespace

QTEST_MAIN(PresentationTests)
#include "gui_presentation_tests.moc"
