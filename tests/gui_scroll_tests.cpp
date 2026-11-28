#include "gui/window.hpp"
#include "gui/listing_scroll.hpp"
#include "gui/combo_box.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QHeaderView>
#include <QScrollBar>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QTimer>
#include <QSemaphore>
#include <QSettings>
#include <QSignalSpy>
#include <QPushButton>
#include <QTableView>
#include <QTemporaryDir>
#include <QTest>
#include <QWheelEvent>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <tuple>

namespace {
using namespace diffzilla;
using namespace diffzilla::gui;

constexpr std::uint32_t code_start = 0x1000, code_size = 0x4000;
constexpr std::size_t main_symbol_count = 304;

void require(bool condition, const QString& message)
{
    if (!condition) throw std::runtime_error(utf8(message));
}

// Only a failure waits this long, and a full parallel test run can starve a window for seconds.
void wait_for(const std::function<bool()>& predicate, const QString& message)
{
    require(QTest::qWaitFor(predicate, 30000), message);
}

template<class T> T* child(MainWindow& window, const char* name = nullptr)
{
    auto* result = name ? window.findChild<T*>(QString::fromLatin1(name)) : window.findChild<T*>();
    require(result != nullptr, "Missing scroll-test component " + QString::fromLatin1(name ? name : "by type"));
    return result;
}

QString numbered(std::string_view prefix, unsigned value)
{
    return text(prefix) + QStringLiteral("%1").arg(value, 3, 10, QLatin1Char('0'));
}

struct Fixture {
    QString project_path, image_path;
    std::vector<std::pair<std::uint32_t, std::string>> symbols;
    std::map<std::uint32_t, std::uint32_t> instructions;

    explicit Fixture(const QString& root)
    {
        project_path = root + "/project"; image_path = root + "/scroll-input.exe";
        std::vector<std::byte> bytes(0x4400);
        const auto put16 = [&](std::size_t offset, std::uint16_t value) {
            for (unsigned i = 0; i < 2; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (i * 8));
        };
        const auto put32 = [&](std::size_t offset, std::uint32_t value) {
            for (unsigned i = 0; i < 4; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (i * 8));
        };
        constexpr std::size_t pe = 0x80, optional = pe + 24, table = optional + 224;
        put16(0, 0x5a4d); put32(0x3c, pe); put32(pe, 0x4550);
        put16(pe + 4, 0x14c); put16(pe + 6, 2); put16(pe + 20, 224); put16(pe + 22, 0x102);
        put16(optional, 0x10b); put32(optional + 28, 0x400000);
        put32(optional + 32, 0x1000); put32(optional + 36, 0x200);
        put32(optional + 56, 0x7000); put32(optional + 60, 0x200); put32(optional + 92, 16);
        const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva,
                                 std::uint32_t raw, std::uint32_t size, std::uint32_t flags) {
            const auto offset = table + index * 40;
            for (std::size_t i = 0; i < name.size(); ++i) bytes[offset + i] = static_cast<std::byte>(name[i]);
            put32(offset + 8, size); put32(offset + 12, rva); put32(offset + 16, size);
            put32(offset + 20, raw); put32(offset + 36, flags);
        };
        section(0, ".text", code_start, 0x200, code_size, 0x60000020);
        section(1, ".data", 0x6000, 0x4200, 0x200, 0xc0000040);
        // One-byte instructions that are not padding, so each stays its own row.
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x4200, std::byte{0x41});
        for (std::uint32_t offset = 0; offset < code_size; offset += 32) {
            const auto rva = code_start + offset;
            bytes[0x200 + offset] = std::byte{0xe8};
            put32(0x201 + offset, code_start - (rva + 5));
            bytes[0x205 + offset] = std::byte{0x83}; bytes[0x206 + offset] = std::byte{0xc0}; bytes[0x207 + offset] = std::byte{0x01};
            bytes[0x208 + offset] = std::byte{0x66};
            instructions.emplace(rva, rva + 5); instructions.emplace(rva + 5, rva + 8); instructions.emplace(rva + 8, rva + 10);
            for (std::uint32_t i = 10; i < 32; ++i) instructions.emplace(rva + i, rva + i + 1);
        }
        std::ofstream stream(native_path(image_path), std::ios::binary | std::ios::trunc);
        stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        stream.close(); require(static_cast<bool>(stream), "Cannot write generated scroll image");

        Project p;
        p.id = "scroll-project"; p.name = "Synthetic continuous listing";
        p.image = {"scroll-image", "scroll-input.exe", sha256(bytes), 0x400000, 0x7000};
        p.sections = {{"text", ".text", Rva{code_start}, code_start + code_size}, {"data", ".data", Rva{0x6000}, 0x6200}};
        p.modules = {{"main", "Main", "main.obj", "modules/main.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
        p.contributions = {{"code", "main", "text", Rva{code_start}, code_size, SectionKind::Code, 16},
                           {"data-main", "main", "data", Rva{0x6000}, 0x100, SectionKind::Data, 4},
                           {"data-other", "other", "data", Rva{0x6100}, 0x100, SectionKind::Data, 4}};
        for (unsigned i = 0; i < 300; ++i) {
            p.symbols.push_back({utf8(numbered("function-", i)), utf8(numbered("Name_", 999 - i)), {}, "code",
                Rva{code_start + i * 32}, SymbolBinding::External, SymbolKind::Function});
        }
        p.symbols.push_back({"alias-a", "ZZ alias", {}, "code", Rva{code_start}, SymbolBinding::External, SymbolKind::Function});
        p.symbols.push_back({"alias-z", "AA alias", {}, "code", Rva{code_start}, SymbolBinding::External, SymbolKind::Function});
        p.symbols.push_back({"data-z", "ZZ data", {}, "data-main", Rva{0x6000}});
        p.symbols.push_back({"data-a", "AA data", {}, "data-main", Rva{0x6004}});
        for (const auto& symbol : p.symbols) symbols.emplace_back(symbol.rva->value, symbol.id);
        std::ranges::sort(symbols);
        p.symbols.push_back({"other-symbol", "Other data", {}, "data-other", Rva{0x6100}});
        p.references = {{"selected-reference", "code", Rva{code_start + 1}, RelocationKind::Rel32,
            "function-000", 0, Rva{code_start}, ReferenceState::Accepted}};
        save_project_new(p, native_path(project_path));
    }
};

class WorkerGate {
public:
    explicit WorkerGate(Session& session) : state_(std::make_shared<State>())
    {
        session.enqueue([state = state_] { state->entered = true; state->release.acquire(); });
    }
    ~WorkerGate() { release(); }
    bool entered() const { return state_->entered.load(); }
    void release() { if (!released_) { released_ = true; state_->release.release(); } }
private:
    struct State { std::atomic_bool entered{false}; QSemaphore release; };
    std::shared_ptr<State> state_;
    bool released_ = false;
};

struct Anchor { Rva address; int offset; };

Anchor top_anchor(QTableView& view, ListingModel& model)
{
    const auto row = std::max(0, view.rowAt(0));
    const auto* record = model.row(row);
    require(record != nullptr, "Viewport has no anchor row");
    const auto index = model.index(row, 0);
    return {record->start, view.visualRect(index).top() + listing_heading_height(index, view.fontMetrics())};
}

void require_anchor(const Anchor& before, QTableView& view, ListingModel& model)
{
    const auto index = model.index(model.row_for_address(before.address), 0);
    require(index.isValid(), "Loading evicted the visible anchor");
    const Anchor after{model.row(index.row())->start, view.visualRect(index).top() + listing_heading_height(index, view.fontMetrics())};
    require(after.address == before.address && std::abs(after.offset - before.offset) <= 1,
            QStringLiteral("Loading moved anchor %1/%2 to %3/%4 (scroll %5)")
                .arg(before.address.value, 0, 16).arg(before.offset).arg(after.address.value, 0, 16).arg(after.offset)
                .arg(view.verticalScrollBar()->value()));
}

void wheel(QTableView& view, int direction)
{
    const QPoint center = view.viewport()->rect().center();
    QWheelEvent event(QPointF(center), QPointF(view.viewport()->mapToGlobal(center)), {},
                      QPoint(0, direction * 120), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
    QApplication::sendEvent(view.viewport(), &event);
}

class ScrollTests final : public QObject {
    Q_OBJECT
    QTemporaryDir directory_;
    std::unique_ptr<Fixture> fixture_;

    std::unique_ptr<MainWindow> open_window()
    {
        QSettings().clear();
        auto window = std::make_unique<MainWindow>();
        window->show(); window->open_project(fixture_->project_path, fixture_->image_path);
        auto* view = child<QTableView>(*window, "listingView");
        auto* model = dynamic_cast<ListingModel*>(view->model());
        auto* scroll = child<ListingScroll>(*window);
        require(model != nullptr, "Listing is not backed by the production rolling model");
        wait_for([&] { return window->session().info().has_image && !window->session().busy()
            && !window->session().page().pending && model->rowCount() != 0; }, "Initial listing did not load");
        auto* modules = child<QComboBox>(*window, "moduleSelector");
        require(modules->findData("main") >= 0, "Main module is absent");
        modules->setCurrentIndex(modules->findData("main"));
        wait_for([&] { const auto& page = window->session().symbol_catalog_page();
            return !window->session().busy() && !window->session().page().pending && !scroll->fetching()
                && !page.pending && page.total == main_symbol_count && !page.rows.empty()
                && page.rows.size() <= catalog_page_limit
                && child<QTableView>(*window, "symbolResults")->model()->rowCount() == static_cast<int>(page.rows.size()); },
            "Bounded module symbol page did not load");
        return window;
    }

    void boundaries(const ListingModel& model) const
    {
        require(model.rowCount() <= ListingModel::max_rows, "Rolling listing exceeded its row bound");
        for (int i = 0; i < model.rowCount(); ++i) {
            const auto& row = *model.row(i);
            if (i) require(model.row(i - 1)->end == row.start.value, "Continuous listing has a gap or duplicate instruction");
            if (row.start.value < code_start || row.start.value >= code_start + code_size) continue;
            // A row of folded padding spans whole instructions.
            auto at = std::uint64_t{row.start.value};
            for (std::size_t n = 0; n < std::max<std::size_t>(row.filler_rows, 1); ++n) {
                const auto expected = fixture_->instructions.find(static_cast<std::uint32_t>(at));
                require(expected != fixture_->instructions.end(), "Scrolling cut or re-decoded an instruction at the wrong boundary");
                at = expected->second;
            }
            require(at == row.end && row.kind == ListingRowKind::Instruction, "Scrolling cut or re-decoded an instruction at the wrong boundary");
        }
    }

private slots:
    void initTestCase()
    {
        QVERIFY(directory_.isValid());
        qunsetenv("DIFFZILLA_IMAGE");
        QCoreApplication::setOrganizationName("diffzilla-tests"); QCoreApplication::setApplicationName("gui-scroll-tests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory_.filePath("settings"));
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, directory_.filePath("settings"));
        fixture_ = std::make_unique<Fixture>(directory_.path());
    }

    void search_debounce_survives_unchanged_mutation_data()
    {
        QTest::addColumn<bool>("fail");
        QTest::addColumn<bool>("reentrant");
        QTest::newRow("failed") << true << false;
        QTest::newRow("no-op") << false << false;
        QTest::newRow("reentrant-no-op") << false << true;
    }

    void search_debounce_survives_unchanged_mutation()
    {
        QFETCH(bool, fail);
        QFETCH(bool, reentrant);
        try {
            auto window = open_window();
            auto& session = window->session();
            const auto generation = session.info().generation;
            const auto digest = session.info().digest;
            QSignalSpy errors(&session, &Session::errorOccurred);
            auto* search = child<QLineEdit>(*window, "symbolSearch");
            QList<QTimer*> timers;
            for (auto* timer : window->findChildren<QTimer*>())
                if (timer->isSingleShot() && timer->interval() == 40) timers.push_back(timer);
            QCOMPARE(timers.size(), 1);
            QSignalSpy timeout(timers.front(), &QTimer::timeout);
            bool second_admitted = false;
            connect(&session, &Session::busyChanged, window.get(), [&](bool busy) {
                if (!busy && reentrant && !second_admitted) {
                    second_admitted = true;
                    session.rename_module("main", "Main");
                }
            });
            WorkerGate gate(session);
            wait_for([&] { return gate.entered(); }, "Catalog gate was not entered");
            // The GUI event loop cannot deliver the debounce between these calls.
            search->setText("function-001");
            session.rename_module(fail ? "missing-module" : "main", "Main");
            QVERIFY(session.busy());
            search->setText("function-099");
            wait_for([&] { return timeout.count() == 1; }, "Search debounce did not expire while mutation was held");
            QVERIFY(session.busy());
            QVERIFY(!timers.front()->isActive());
            QVERIFY(session.symbol_catalog_page().rows.empty());
            gate.release();
            wait_for([&] { return !session.busy(); }, "Unchanged mutation did not complete");
            QCOMPARE(errors.count(), fail ? 1 : 0);
            if (fail) QVERIFY(errors.front().front().toString().contains("Module not found: missing-module"));
            QCOMPARE(session.info().generation, generation);
            QCOMPARE(session.info().digest, digest);
            QVERIFY(!session.info().dirty);
            wait_for([&] {
                const auto& page = session.symbol_catalog_page();
                return !page.pending && page.total == 1 && page.rows.size() == 1
                    && page.rows.front().id == "function-099"
                    && child<QTableView>(*window, "symbolResults")->model()->rowCount() == 1;
            }, "Latest search was lost after unchanged mutation");
            QCOMPARE(timeout.count(), 1);
            QCOMPARE(second_admitted, reentrant);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void closed_dropdowns_scroll_the_pane_without_changing_values()
    {
        QScrollArea area;
        area.setWidgetResizable(true);
        auto* content = new QWidget;
        auto* layout = new QVBoxLayout(content);
        auto* combo = new ComboBox(content);
        for (unsigned i = 0; i < 100; ++i) combo->addItem(QString::number(i));
        layout->addWidget(combo);
        for (unsigned i = 0; i < 20; ++i) {
            auto* label = new QLabel("Scroll content", content);
            label->setFixedHeight(32);
            layout->addWidget(label);
        }
        area.setWidget(content);
        area.resize(300, 180); area.show();
        QTRY_VERIFY(area.verticalScrollBar()->maximum() > 0);
        const auto send_wheel = [](QWidget* target) {
            const auto point = target->rect().center();
            QWheelEvent event(QPointF(point), QPointF(target->mapToGlobal(point)), {}, QPoint(0, -120),
                              Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
            QApplication::sendEvent(target, &event);
        };
        for (const bool focused : {false, true}) {
            area.verticalScrollBar()->setValue(0);
            combo->setCurrentIndex(10);
            if (focused) combo->setFocus(); else combo->clearFocus();
            send_wheel(combo);
            QCOMPARE(combo->currentIndex(), 10);
            QTRY_VERIFY(area.verticalScrollBar()->value() > 0);
        }
        area.verticalScrollBar()->setValue(0);
        combo->setFocus();
        QTest::keyClick(combo, Qt::Key_Down);
        QCOMPARE(combo->currentIndex(), 11);
        combo->showPopup();
        QTRY_VERIFY(combo->view()->isVisible());
        auto* popup_bar = combo->view()->verticalScrollBar();
        QTRY_VERIFY(popup_bar->maximum() > 0);
        popup_bar->setValue(0);
        send_wheel(combo->view()->viewport());
        QTRY_VERIFY(popup_bar->value() > 0);
        combo->hidePopup();
    }

    void module_dropdown_ignores_wheel_changes()
    {
        try {
            auto window = open_window();
            auto* modules = child<QComboBox>(*window, "moduleSelector");
            const auto selected = modules->currentData();
            modules->setFocus();
            const auto point = modules->rect().center();
            QWheelEvent event(QPointF(point), QPointF(modules->mapToGlobal(point)), {}, QPoint(0, -120),
                              Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
            QApplication::sendEvent(modules, &event);
            QCOMPARE(modules->currentData(), selected);
            QVERIFY(!window->session().info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void module_symbols_and_bytes_layout()
    {
        try {
            auto window = open_window();
            auto* browser = child<QTableView>(*window, "symbolResults");
            QCOMPARE(fixture_->symbols.size(), main_symbol_count);
            QCOMPARE(window->session().symbol_catalog_page().total, main_symbol_count);
            std::set<QString> ids;
            // Scrolling to the end keeps loading until every symbol is in the list.
            for (int loaded = 0; loaded < static_cast<int>(main_symbol_count);) {
                QVERIFY(window->session().symbol_catalog_page().rows.size() <= catalog_page_limit);
                loaded = browser->model()->rowCount();
                browser->scrollToBottom();
                if (loaded < static_cast<int>(main_symbol_count))
                    wait_for([&] { return !window->session().symbol_catalog_page().pending && browser->model()->rowCount() > loaded; }, "More symbols did not load");
            }
            QCOMPARE(browser->model()->rowCount(), static_cast<int>(main_symbol_count));
            for (int row = 0; row < browser->model()->rowCount(); ++row) {
                const auto id = browser->model()->index(row, 0).data(Qt::UserRole).toString();
                QCOMPARE(id, text(fixture_->symbols[static_cast<std::size_t>(row)].second));
                QVERIFY(ids.insert(id).second);
                QVERIFY(browser->model()->index(row, 2).data().toString() != "contribution");
            }
            QCOMPARE(ids.size(), main_symbol_count);
            QVERIFY(ids.contains("alias-a") && ids.contains("alias-z") && ids.contains("data-a") && ids.contains("data-z"));
            QVERIFY(!ids.contains("code") && !ids.contains("data-main") && !ids.contains("other-symbol"));
            auto* listing = child<QTableView>(*window, "listingView");
            QVERIFY(!listing->isColumnHidden(7)); QCOMPARE(listing->horizontalHeader()->visualIndex(7), 1);
            QVERIFY(!window->findChild<QAction*>("previousPageAction") && !window->findChild<QAction*>("nextPageAction"));
            QVERIFY(!window->session().info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void continuous_chunks_preserve_viewport_and_reference()
    {
        try {
            auto window = open_window();
            auto& session = window->session();
            QSignalSpy errors(&session, &Session::errorOccurred);
            auto* view = child<QTableView>(*window, "listingView");
            auto& model = *dynamic_cast<ListingModel*>(view->model());
            auto& scroll = *child<ListingScroll>(*window);
            wait_for([&] { return session.reference() && session.reference()->reference.id == "selected-reference"; }, "Initial reference was not selected");
            const auto initial_end = *model.end_address();
            QSignalSpy resets(&model, &QAbstractItemModel::modelReset);
            auto* bar = view->verticalScrollBar();
            const int before_wheel = bar->value(), loaded_bottom = bar->maximum();
            int first_tick = before_wheel, ticks = 0;
            while (bar->value() < loaded_bottom && ticks < model.rowCount() + 1) {
                const int previous = bar->value();
                wheel(*view, -1);
                if (ticks++ == 0) first_tick = bar->value();
                require(bar->value() > previous, "An ordinary wheel tick did not advance the scrollbar");
            }
            qInfo("Wheel positions: first tick %d -> %d; %d ticks reached %d (loaded maximum %d)",
                  before_wheel, first_tick, ticks, bar->value(), loaded_bottom);
            require(ticks > 0 && bar->value() == loaded_bottom, "Repeated ordinary wheel ticks did not reach the loaded edge");
            const auto first_anchor = top_anchor(*view, model);
            wait_for([&] { return !scroll.fetching() && model.end_address() && *model.end_address() > initial_end; },
                     "Wheel scrolling did not extend the initial 256 rows");
            require_anchor(first_anchor, *view, model); boundaries(model);
            QVERIFY(model.rowCount() > 256);
            for (unsigned i = 0; i < 10; ++i) {
                const auto end = *model.end_address();
                view->verticalScrollBar()->setValue(view->verticalScrollBar()->maximum());
                const auto anchor = top_anchor(*view, model);
                wait_for([&] { return !scroll.fetching() && model.end_address() && *model.end_address() > end; },
                         "Scrollbar scrolling stopped before the end of the generated code");
                require_anchor(anchor, *view, model); boundaries(model);
                require(session.reference() && session.reference()->reference.id == "selected-reference",
                        "Background chunk loading changed the inspected reference");
            }
            QVERIFY(model.first_address() && model.first_address()->value > code_start);
            QCOMPARE(model.rowCount(), ListingModel::max_rows);
            const auto first = *model.first_address();
            view->verticalScrollBar()->setValue(view->verticalScrollBar()->minimum());
            const auto anchor = top_anchor(*view, model);
            wait_for([&] { return !scroll.fetching() && model.first_address() && model.first_address()->value < first.value; },
                     "Scrolling upward did not load earlier instructions");
            require_anchor(anchor, *view, model); boundaries(model);
            wheel(*view, 1);
            wait_for([&] { return top_anchor(*view, model).address.value < first.value; }, "Upward wheel did not enter the preceding chunk");
            boundaries(model);
            QCOMPARE(resets.count(), 0);
            QCOMPARE(errors.count(), 0);
            QVERIFY(!session.info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void edge_key_extends_and_direct_seek_rejects_old_chunks()
    {
        try {
            auto window = open_window();
            auto& session = window->session();
            QSignalSpy errors(&session, &Session::errorOccurred);
            auto* view = child<QTableView>(*window, "listingView");
            auto& model = *dynamic_cast<ListingModel*>(view->model());
            auto& scroll = *child<ListingScroll>(*window);
            const auto next = static_cast<std::uint32_t>(*model.end_address());
            QStringList events;
            auto record = [&](const char* event) {
                if (events.size() >= 256) return;
                const auto& chunk = session.chunk();
                events.push_back(QString("%1 row=%2/%3 end=%4 fetching=%5 status=%6 busy=%7 page=%8/%9 chunk=%10/%11 edge=%12 enabled=%13 visible=%14 focus=%15")
                    .arg(QString::fromUtf8(event)).arg(view->currentIndex().row()).arg(model.rowCount())
                    .arg(model.end_address().value_or(0)).arg(scroll.fetching()).arg(scroll.status())
                    .arg(session.busy()).arg(session.page().requested.value).arg(session.page().pending)
                    .arg(chunk.request_id).arg(chunk.page.pending).arg(chunk.edge.value)
                    .arg(view->isEnabled()).arg(view->isVisible()).arg(view->hasFocus()));
            };
            QObject diagnostics;
            connect(&session, &Session::pageChanged, &diagnostics, [&] { record("page"); });
            connect(&session, &Session::chunkChanged, &diagnostics, [&] { record("chunk"); });
            connect(&scroll, &ListingScroll::stateChanged, &diagnostics, [&] { record("scroll"); });
            {
                WorkerGate gate(session);
                wait_for([&] { return gate.entered(); }, "Keyboard gate did not reach the worker");
                const auto last = model.index(model.rowCount() - 1, 0);
                view->setCurrentIndex(last); view->scrollTo(last, QAbstractItemView::PositionAtBottom); view->setFocus();
                record("before Down"); QTest::keyClick(view, Qt::Key_Down); record("after Down");
                const bool requested = QTest::qWaitFor([&] { return scroll.fetching(); }, 3000);
                if (!requested) qWarning().noquote() << events.join('\n');
                require(requested, "Down at the loaded edge did not request a chunk");
                QCOMPARE(*model.end_address(), std::uint64_t{next});
                gate.release();
                wait_for([&] { return !scroll.fetching() && view->currentIndex().data(Qt::UserRole).toUInt() == next; },
                         "Queued Down did not select the first newly loaded instruction");
                boundaries(model);
            }
            {
                WorkerGate gate(session);
                wait_for([&] { return gate.entered(); }, "Seek gate did not reach the worker");
                view->verticalScrollBar()->setValue(view->verticalScrollBar()->maximum());
                wait_for([&] { return scroll.fetching(); }, "Pending old chunk was not requested");
                window->navigate(Rva{0x4001});
                QVERIFY(!scroll.fetching());
                gate.release();
                wait_for([&] { return !session.page().pending && model.requested() == Rva{0x4001}
                    && model.first_address() == std::optional<Rva>{Rva{0x4000}}; }, "Direct seek did not replace the old chunk request");
                QVERIFY(scroll.status().isEmpty());
                QVERIFY(model.end_address() && *model.end_address() > 0x4001);
                for (int row = 0; row < model.rowCount(); ++row) QVERIFY(model.row(row)->start.value >= 0x4000);
                boundaries(model);
            }
            QCOMPARE(errors.count(), 0);
            QVERIFY(!session.info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
};
} // namespace

QTEST_MAIN(ScrollTests)
#include "gui_scroll_tests.moc"
