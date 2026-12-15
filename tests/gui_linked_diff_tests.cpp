#include "diff_link_symbol_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include <QPlainTextEdit>
#include <QMessageBox>
#include <QTimer>
#include "gui/linked_symbol_model.hpp"
#include "gui/function_diff_view.hpp"
#include "gui/theme.hpp"
#include "gui/linked_image_view.hpp"
#include "gui/linked_section_layout.hpp"
#include "gui/linked_import_view.hpp"
#include "gui/linked_resource_view.hpp"
#include "gui/diff_rows.hpp"
#include "gui/match_scores.hpp"
#include "pe_resources_fixture.hpp"
#include "diff_pe_imports_fixture.hpp"
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QClipboard>
#include <QHeaderView>
#include "../src/diff_linked_workbench.hpp"
#include "../src/diff_report_project.hpp"
#include "../src/diff_report_json.hpp"
#include "../src/diff_linked_todo.hpp"
#include "diffzilla/edit.hpp"
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonDocument>
#include "gui/output_read_coordinator.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QScopeGuard>
#include <QScrollBar>
#include <QTableView>
#include <QTableWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QToolButton>
#include <QTreeWidget>
#include <QtTest>
#include <QSemaphore>
#include <QAbstractItemModelTester>
#include <QPersistentModelIndex>
#include <atomic>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
QString path(const std::filesystem::path& p) { return QString::fromStdU16String(p.u16string()); }
std::vector<std::byte> sample_imports(std::initializer_list<std::uint32_t> words)
{
    using S = testing::SyntheticPe;
    auto bytes = testing::pe_imports_fixture();
    testing::put32(bytes, S::kernel_descriptor, 0x2100);
    testing::put32(bytes, S::kernel_descriptor + 16, 0x2140);
    testing::put32(bytes, S::table_directory, 0x2140);
    testing::put32(bytes, S::table_directory + 4, 0x18);
    testing::put_text(bytes, S::kernel_library, std::string_view("sample.dll\0", 11));
    for (unsigned n = 0; n < 4; ++n) {
        const char name = static_cast<char>('A' + n);
        const auto at = S::at(0x2180 + n * 0x10);
        testing::put16(bytes, at, static_cast<std::uint16_t>(n));
        testing::put_text(bytes, at + 2, std::string_view(&name, 1));
    }
    testing::put_text(bytes, S::at(0x21c2), "#7");
    unsigned n = 0;
    for (const auto word : words) {
        testing::put32(bytes, S::at(0x2100) + n * 4, word);
        testing::put32(bytes, S::at(0x2140) + n++ * 4, word);
    }
    return bytes;
}
void install_imports(LinkedImportView& view, const PeImage& original, const PeImage& linked)
{
    diff::PeImportEvidence evidence;
    evidence.target.layout = inspect_pe_imports(original);
    evidence.base.layout = inspect_pe_imports(linked);
    evidence.order = diff::compare_pe_imports(*evidence.target.layout, *evidence.base.layout);
    view.install(evidence, original.sha256(), linked.sha256());
    view.set_current(true);
}
QTreeWidgetItem* paired_symbol(QTreeWidgetItem& group, const QString& original, const QString& linked)
{
    for (int n = 0; n < group.childCount(); ++n) {
        auto* row = group.child(n);
        if (row->text(0) == original && row->text(2) == linked)
            return row;
    }
    return nullptr;
}
void activation(Qt::ApplicationState state)
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, state));
}
void prepare(const std::filesystem::path& root, bool original_jump = false)
{
    testing::emit_link_symbol_fixture(root, 64, original_jump);
    std::ofstream out(root / "inputs.json", std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
}
void prepare_candidate(const std::filesystem::path& root)
{
    prepare(root, true);
    auto original = read_binary(root / "original.exe");
    std::copy_n(original.begin() + 0x200, 17, original.begin() + 0x280);
    std::fill(original.begin() + 0x200, original.begin() + 0x280, std::byte{0xcc});
    for (std::uint32_t n = 0; n < 10; ++n) {
        const auto slot = 0x1003 + n * 5, body = 0x1190 + (n % 4) * 2;
        original[0x200 + slot - 0x1000] = std::byte{0xe9};
        testing::put32(original, 0x201 + slot - 0x1000, body - (slot + 5));
        original[0x200 + body - 0x1000] = std::byte{0xc3};
    }
    testing::put32(original, 0x286, 0x1003u - 0x108au);
    const auto image = parse_pe(original);
    auto project = load_project(root / "project");
    project.image.sha256 = image.sha256();
    std::ranges::find(project.contributions, "entry-code", &Contribution::id)->rva = Rva{0x1080};
    std::ranges::find(project.symbols, "entry", &ProjectSymbol::id)->rva = Rva{0x1080};
    for (auto& ref : project.references) ref.source.value += 0x80;
    project.symbols.push_back({"body", "OriginalBody", {}, {}, Rva{0x1190}, SymbolBinding::Local, SymbolKind::Function, 1});
    save_project_new(project, root / "candidate-project");
    testing::PdbDiffFixture::write(root / "original.exe", original);
}
FunctionDiffFrame candidate_function_frame(const std::filesystem::path& root)
{
    prepare_candidate(root);
    auto image = std::make_shared<const PeImage>(load_pe(root / "original.exe"));
    auto target = std::make_shared<diff::SymbolInput>();
    target->native_symbol = "entry";
    target->name = "Entry";
    target->address = 0x401080;
    target->size = 17;
    target->extent_source = diff::ExtentSource::Mapping;
    target->bytes = image->read(Rva{0x1080}, target->size);
    auto rebuilt = std::make_shared<diff::SymbolInput>(*target);
    testing::put32(rebuilt->bytes, 6, 0x200);
    FunctionDiffFrame frame;
    frame.original = target;
    frame.yours = rebuilt;
    frame.result = std::make_shared<const diff::Result>(diff::compare(*target, *rebuilt));
    frame.image = image;
    frame.revision = load_project_read_view(root / "candidate-project");
    return frame;
}
void prepare_two_units(const std::filesystem::path& root, bool numbered = false)
{
    prepare(root);
    auto project = load_project(root / "project");
    if (numbered) {
        // The first data word is referenced and gets a new number on the linked side.
        // The second word is a distinct definition with the old number.
        testing::PdbDiffFixture::write(root / "unit.obj", testing::LinkObjectsFixture::object_bytes(true));
        auto linked = read_binary(root / "linked.exe");
        testing::put32(linked, 0x201, 0x403000);
        testing::PdbDiffFixture::write(root / "linked.exe", linked);
        auto original = read_binary(root / "original.exe");
        testing::put32(original, 0x201, 0x403100);
        const auto image = parse_pe(original);
        project.image.sha256 = image.sha256();
        testing::PdbDiffFixture::write(root / "original.exe", original);
        auto* data = &*std::ranges::find(project.symbols, "data", &ProjectSymbol::id);
        data->name = "$T1";
        data->size = 4;
        auto* pointer = &*std::ranges::find(project.references, "pointer", &ProjectReference::id);
        pointer->addend = 0;
        pointer->observed_target = Rva{0x3100};
        auto map = testing::LinkObjectsFixture{}.map_text;
        map.replace(map.find(" Data "), 6, " $T8 ");
        std::ofstream out(root / "linked.map", std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out << map;
    }
    project.modules.push_back({"z-later", "Later", "later.obj", "modules/later.toml"});
    const auto owner = std::ranges::find_if(project.contributions, [](const auto& c) { return c.id == "bss-owner"; });
    if (owner == project.contributions.end())
        throw std::runtime_error("Missing fixture BSS owner");
    owner->module_id = "z-later";
    save_project_new(project, root / "two-project");
}
// Add only source-generated aliases. Existing relocation symbol indexes stay
// unchanged; names deliberately exceed the progress display budget in aggregate.
void prepare_large_unit(const std::filesystem::path& root, std::uint32_t aliases)
{
    prepare(root);
    auto bytes = read_binary(root / "unit.obj");
    const auto object = diff::parse_coff(bytes);
    const auto entry = diff::find_definition(object, "Entry");
    if (!entry || !object.symbols()[*entry].section)
        throw std::runtime_error("Missing fixture entry section");
    const auto section = *object.symbols()[*entry].section;
    const auto read32 = [&](std::size_t at) {
        std::uint32_t out = 0;
        for (unsigned n = 0; n != 4; ++n)
            out |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
        return out;
    };
    const auto table = read32(8), count = read32(12), strings = table + count * 18;
    const auto string_bytes = read32(strings);
    if (strings + string_bytes != bytes.size())
        throw std::runtime_error("Unexpected fixture string-table placement");
    constexpr std::uint32_t length = 1000000;
    bytes.insert(bytes.begin() + strings, aliases * 18, std::byte{});
    const auto new_strings = strings + aliases * 18;
    testing::put32(bytes, 12, count + aliases);
    for (std::uint32_t n = 0; n != aliases; ++n) {
        const auto at = strings + n * 18;
        testing::put32(bytes, at + 4, string_bytes + n * (length + 1));
        testing::put32(bytes, at + 8, object.sections()[section].size - 1);
        testing::put16(bytes, at + 12, static_cast<std::uint16_t>(section + 1));
        testing::put16(bytes, at + 14, 0x20);
        bytes[at + 16] = std::byte{2};
        bytes.insert(bytes.end(), length, std::byte{static_cast<unsigned char>('A' + n)});
        bytes.push_back(std::byte{});
    }
    testing::put32(bytes, new_strings, string_bytes + aliases * (length + 1));
    std::ofstream out(root / "unit.obj", std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
class ComparedUnitGate
{
  public:
    explicit ComparedUnitGate(const compare::Access& window) : state_(std::make_shared<State>())
    {
        connection_ = window.on_unitCompared(window.widget(),
            [state = state_](quint64, const QString& unit) {
                if (unit != "unit" || state->starts.fetch_add(1))
                    return;
                state->blocked.store(true);
                state->release.acquire();
                state->blocked.store(false);
            },
            Qt::DirectConnection);
    }
    ~ComparedUnitGate()
    {
        QObject::disconnect(connection_);
        release();
    }
    bool blocked() const { return state_->blocked.load(); }
    void release()
    {
        if (!released_) {
            released_ = true;
            state_->release.release();
        }
    }

  private:
    struct State {
        std::atomic_bool blocked{false};
        std::atomic_uint starts{0};
        QSemaphore release;
    };
    std::shared_ptr<State> state_;
    QMetaObject::Connection connection_;
    bool released_ = false;
};
class OverviewGate
{
  public:
    OverviewGate(const compare::Access& window, bool mapped) : state_(std::make_shared<State>())
    {
        connection_ = window.on_overviewStarted(window.widget(),
            [state = state_, mapped](quint64, bool stage) {
                if (stage != mapped || state->starts.fetch_add(1) != 0)
                    return;
                state->thread.store(QThread::currentThread());
                state->blocked.store(true);
                state->release.acquire();
                state->blocked.store(false);
            },
            Qt::DirectConnection);
    }
    ~OverviewGate()
    {
        QObject::disconnect(connection_);
        release();
    }
    bool blocked() const { return state_->blocked.load(); }
    QThread* thread() const { return state_->thread.load(); }
    void release()
    {
        if (!released_) {
            released_ = true;
            state_->release.release();
        }
    }

  private:
    struct State {
        std::atomic_uint starts{0};
        std::atomic_bool blocked{false};
        std::atomic<QThread*> thread{nullptr};
        QSemaphore release;
    };
    std::shared_ptr<State> state_;
    QMetaObject::Connection connection_;
    bool released_ = false;
};
compare::Access open(MainWindow& mapper, const std::filesystem::path& root, bool mapped = true)
{
    mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
    activation(Qt::ApplicationActive);
    auto window = compare::linked(mapper);
    window.open_inputs(path(root / "linked.exe"), mapped ? path(root / "linked.map") : QString{},
                        mapped ? path(root / "inputs.json") : QString{});
    return window;
}
SymbolEdit rename()
{
    SymbolEdit e;
    e.symbol_id = "entry";
    e.name = "Renamed";
    e.contribution_id = "entry-code";
    e.rva = Rva{0x1000};
    e.binding = SymbolBinding::External;
    e.kind = SymbolKind::Function;
    e.size = 17;
    return e;
}
} // namespace
class GuiLinkedDiffTests final : public QObject
{
    Q_OBJECT
  private slots:
    void several_objects_tip_handles_missing_groups_and_members()
    {
        const QJsonObject row{{"input", "objects.lib"}, {"member_identity", "name:part.obj"}};
        const auto tip = several_objects_tip(row, {});
        QVERIFY2(tip.contains("objects.lib(part.obj)") && !tip.contains("Defined in ."), qPrintable(tip));
        const auto empty = several_objects_tip(QJsonObject{{"defined_in", QJsonArray{"", 42}}}, {});
        QVERIFY2(!empty.contains("Defined in ."), qPrintable(empty));
        const QJsonObject selected{{"competition", "surviving"}};
        const QJsonObject manifest{{"competitions", QJsonArray{QJsonObject{{"id", "surviving"}, {"defined_in", QJsonArray{"left.obj", "right.obj"}}}}}};
        const auto grouped = several_objects_tip(selected, manifest);
        QVERIFY(grouped.contains("left.obj") && grouped.contains("right.obj"));
        const auto unknown = several_objects_tip({}, {});
        QVERIFY2(!unknown.contains("Defined in .") && unknown.contains("Remove the stale object"), qPrintable(unknown));
    }
    void mapper_preserves_bytes_match_state()
    {
        const nlohmann::json row{{"state", "bytes-match"}, {"strict_percent", 100.0},
                                  {"analysis_complete", true}, {"extent_confirmed", false}};
        QCOMPARE(report_row_score(row).state, QString("bytes-match"));
    }
    void bytes_match_tooltip_keeps_row_details()
    {
        const QJsonObject row{{"id", "definition:part"}, {"unit_id", "unit"}, {"name", "part"},
            {"state", "bytes-match"}, {"kind", "data"}, {"count_symbol", true},
            {"coverage_target_bytes", 3}, {"coverage_base_bytes", 3},
            {"diagnostics", QJsonArray{"Synthetic <detail>"}}};
        const QJsonObject document{{"schema", "diffzilla.diff-report"}, {"schema_version", 5}, {"mode", "linked"},
            {"project", QJsonObject{{"id", "p"}, {"project_digest", "r"}}},
            {"image", QJsonObject{{"sha256", "o"}}}, {"linked_inputs", QJsonObject{{"image_sha256", "b"}}},
            {"units", QJsonArray{QJsonObject{{"id", "unit"}}}}, {"symbols", QJsonArray{row}}};
        const auto snapshot = capture_linked_symbol_rows(QJsonDocument(document).toJson().toStdString(), {"p", "r", "o", "b"});
        LinkedSymbolModel model; model.install(snapshot);
        for (int column = 0; column < model.columnCount(); ++column) {
            const auto tip = model.index(0, column).data(Qt::ToolTipRole).toString();
            QVERIFY2(tip.contains(bytes_match_tip) && tip.contains("Synthetic &lt;detail&gt;"), qPrintable(tip));
        }
    }
    void resources_show_lossless_keys_independent_findings_and_retained_prefixes()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        auto original = testing::pe_resources_fixture(), rebuilt = original;
        rebuilt[testing::synthetic_at(0x2380)] = std::byte{0x12};
        const auto output = root / "linked.exe";
        {
            std::ofstream out(output, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(rebuilt.data()), static_cast<std::streamsize>(rebuilt.size()));
        }
        const auto source = std::make_shared<diff::LinkedWorkbenchSource>(
            diff::capture_linked_workbench(parse_pe(original), {output, {}, {}}));
        std::optional<Rva> navigated;
        LinkedResourceView view([&](Rva rva) { navigated = rva; });
        view.install(source);
        view.set_current(true);
        view.resize(1200, 850);
        view.show();
        auto* rows = view.findChild<QTableWidget*>("linkedDiffResources");
        auto* findings = view.findChild<QTableWidget*>("linkedDiffResourceComparisons");
        auto* stats = view.findChild<QTableWidget*>("linkedDiffResourceStatistics");
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffResourceStructure");
        auto* preview = view.findChild<QTableView*>("linkedDiffResourcePreview");
        auto* model = dynamic_cast<DiffModel*>(preview->model());
        QVERIFY(model);
        auto* caption = view.findChild<QLabel*>("linkedDiffResourcePreviewStatus");
        auto* show = view.findChild<QPushButton*>("linkedDiffResourceShow");
        QCOMPARE(rows->rowCount(), 3);
        QCOMPARE(findings->rowCount(), 10);
        QVERIFY(stats->rowCount() >= 20);
        QCOMPARE(tree->topLevelItemCount(), 2);
        QCOMPARE(tree->topLevelItem(0)->childCount(), 9);
        int changed = -1, named = -1;
        for (int n = 0; n < rows->rowCount(); ++n) {
            if (rows->item(n, 5)->text() == "different")
                changed = n;
            if (rows->item(n, 0)->text().contains("A\\u0000Z"))
                named = n;
        }
        QVERIFY(changed >= 0);
        QVERIFY(named >= 0);
        rows->setCurrentCell(changed, 0);
        QCOMPARE(model->rowCount(), 1);
        QVERIFY(model->result);
        QVERIFY(model->rows()[0].target);
        QVERIFY(model->rows()[0].base);
        QCOMPARE(model->rows()[0].target->tokens[0].text, std::string("11"));
        QCOMPARE(model->rows()[0].base->tokens[0].text, std::string("12"));
        QVERIFY(model->rows()[0].target->tokens[0].differs);
        QVERIFY(!model->rows()[0].target->tokens[2].differs);
        QVERIFY(caption->text().contains("4/4 declared bytes"));
        QVERIFY(view.findChild<QPlainTextEdit*>("linkedDiffResourceDetails")->toPlainText().contains("codepage 1252"));
        QVERIFY(show->isEnabled());
        show->click();
        QCOMPARE(navigated, std::optional<Rva>{Rva{0x2380}});
        view.set_current(false);
        QVERIFY(!show->isEnabled());
        QVERIFY(view.findChild<QLabel*>("linkedDiffResourceStatus")->text().startsWith("These resource results are out of date."));
        show->click();
        QCOMPARE(navigated, std::optional<Rva>{Rva{0x2380}});
        QVERIFY(std::filesystem::remove(output));
        view.set_current(true);
        rows->setCurrentCell(named, 0);
        rows->setCurrentCell(changed, 0);
        QCOMPARE(model->rows()[0].base->tokens[0].text, std::string("12"));
        auto* selected = rows->item(changed, 0);
        view.install(source);
        QCOMPARE(rows->item(changed, 0), selected);
        view.activateWindow();
        rows->setFocus();
        QTRY_COMPARE(QApplication::focusWidget(), rows);
        QVERIFY(view.copy_if_focused());
        QVERIFY(QApplication::clipboard()->text().contains("0x2380"));
        auto* filter = view.findChild<QLineEdit*>("linkedDiffResourceFilter");
        filter->setText("A\\u0000Z");
        QVERIFY(rows->isRowHidden(changed));
        QVERIFY(!rows->isRowHidden(named));
        filter->clear();
        rows->setCurrentCell(-1, -1);
        rows->setFocus();
        QVERIFY(view.difference_if_focused(true));
        QCOMPARE(rows->currentRow(), changed);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            QVERIFY(view.grab().save(shots + "/linked-resources.png"));
        }
    }
    void resource_preview_unknowns_truncation_and_invalid_extents_stay_explicit()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto output = native_path(temp.path()) / "linked.exe";
        const auto install = [&](LinkedResourceView& view, std::uint32_t rva, std::uint32_t size) {
            auto bytes = testing::pe_resources_fixture();
            testing::put32(bytes, testing::synthetic_at(0x22c0), rva);
            testing::put32(bytes, testing::synthetic_at(0x22c4), size);
            {
                std::ofstream out(output, std::ios::binary);
                out.exceptions(std::ios::badbit | std::ios::failbit);
                out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            }
            view.install(std::make_shared<diff::LinkedWorkbenchSource>(
                diff::capture_linked_workbench(parse_pe(bytes), {output, {}, {}})));
            auto* rows = view.findChild<QTableWidget*>("linkedDiffResources");
            for (int n = 0; n < rows->rowCount(); ++n)
                if (rows->item(n, 0)->text() == "#10/#101/#1033") {
                    rows->setCurrentCell(n, 0);
                    return true;
                }
            return false;
        };
        LinkedResourceView view({});
        view.set_current(true);
        QVERIFY(install(view, 0x23fe, 4));
        auto* preview = view.findChild<QTableView*>("linkedDiffResourcePreview");
        auto* model = dynamic_cast<DiffModel*>(preview->model());
        QVERIFY(model);
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(model->rows()[0].change, diff::Change::Unknown);
        QCOMPARE(model->rows()[0].target->tokens[4].text, std::string("??"));
        QVERIFY(!model->rows()[0].target->tokens[4].differs);
        QVERIFY(install(view, 0x1000, 4097));
        QCOMPARE(model->rowCount(), 256);
        QVERIFY(view.findChild<QLabel*>("linkedDiffResourcePreviewStatus")->text().contains("prefix truncated"));
        QVERIFY(install(view, 0x4000, 4));
        QCOMPARE(model->rowCount(), 0);
        QVERIFY(view.findChild<QLabel*>("linkedDiffResourcePreviewStatus")->text().contains("outside the image"));
        QVERIFY(!view.findChild<QPushButton*>("linkedDiffResourceShow")->isEnabled());
    }
    void imports_keep_raw_names_unknowns_and_independent_order_flags()
    {
        auto bytes = testing::pe_imports_fixture();
        bytes[testing::SyntheticPe::kernel_library] = std::byte{0xff};
        bytes[testing::SyntheticPe::kernel_library + 1] = std::byte{0x5c};
        const auto target = parse_pe(bytes);
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor, 0);
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor + 4, 1);
        const auto base = parse_pe(bytes);
        diff::PeImportEvidence evidence;
        evidence.target.layout = diff::inspect_pe_imports(target);
        evidence.base.layout = diff::inspect_pe_imports(base);
        evidence.order = diff::compare_pe_imports(*evidence.target.layout, *evidence.base.layout);
        std::optional<Rva> navigated;
        LinkedImportView view([&](Rva rva) { navigated = rva; });
        view.install(evidence, target.sha256(), base.sha256());
        view.set_current(true);
        view.resize(1100, 800);
        view.show();
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffImports");
        view.findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        auto* details = view.findChild<QPlainTextEdit*>("linkedDiffImportDetails");
        auto* show = view.findChild<QPushButton*>("linkedDiffImportShow");
        auto* status = view.findChild<QLabel*>("linkedDiffImportStatus");
        const auto find = [&](const QString& key) -> QTreeWidgetItem* {
            for (QTreeWidgetItemIterator it(tree); *it; ++it)
                if ((*it)->data(0, Qt::UserRole).toString() == key)
                    return *it;
            return nullptr;
        };
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        QVERIFY(pairs->topLevelItemCount() > 0);
        QCOMPARE(pairs->headerItem()->text(0), QString("Original"));
        QCOMPARE(pairs->headerItem()->text(2), QString("Linked exe"));
        QString pair_text;
        for (QTreeWidgetItemIterator it(pairs); *it; ++it)
            pair_text += QString("%1|%2|%3\n").arg((*it)->text(0), (*it)->text(2), (*it)->text(4));
        QVERIFY2(pair_text.contains("GetStdHandle"), qPrintable(pair_text));
        QVERIFY2(pair_text.contains("delay · "), qPrintable(pair_text));
        QVERIFY2(pair_text.contains("Some imports are unidentified in the linked exe"), qPrintable(pair_text));
        QVERIFY2(pair_text.contains("Identity unknown"), qPrintable(pair_text));
        auto* checks = view.findChild<QLabel*>("linkedDiffImportChecks");
        QVERIFY2(checks->text().contains("of 14 import checks"), qPrintable(checks->text()));
        QVERIFY(status->text().contains("Original: 3 normal, 2 delayed"));
        QVERIFY(status->toolTip().contains("normal: 2 DLL groups, 3 entries"));
        QVERIFY(status->toolTip().contains("delay: 1 DLL group, 2 entries"));
        QCOMPARE(order->rowCount(), 14);
        QCOMPARE(order->item(0, 1)->text(), QString("same"));
        QCOMPARE(order->item(6, 1)->text(), QString("different"));
        QCOMPARE(order->item(1, 1)->text(), QString("unknown"));
        QCOMPARE(order->item(4, 1)->text(), QString("same"));
        QCOMPARE(order->item(5, 1)->text(), QString("same"));
        auto* dll = find("base/normal/0");
        QVERIFY(dll);
        QVERIFY(dll->text(0).startsWith(QString::fromLatin1("\\xff\\\\")));
        auto* unknown = find("base/normal/0/0");
        QVERIFY(unknown);
        QCOMPARE(unknown->text(0), QString("Unknown import"));
        QCOMPARE(unknown->text(3), QString("0x2060"));
        tree->setCurrentItem(unknown);
        QVERIFY(!show->isEnabled());
        QVERIFY(details->toPlainText().contains("\"kind\": \"unknown\""));
        auto* target_slot = find("target/normal/0/0");
        QVERIFY(target_slot);
        QCOMPARE(target_slot->text(0), QString("GetStdHandle"));
        tree->setCurrentItem(target_slot);
        QVERIFY(show->isEnabled());
        show->click();
        QVERIFY(navigated && navigated->value == 0x2060);
        view.set_current(false);
        QVERIFY(status->text().startsWith("Out of date."));
        QVERIFY(!show->isEnabled());
        auto* query = view.findChild<QLineEdit*>("linkedDiffImportFilter");
        query->setText("DELAY.dll");
        QVERIFY(!find("target/delay/0/0")->isHidden());
        QVERIFY(find("target/normal/0/0")->isHidden());
        query->clear();
        view.install(evidence, target.sha256(), base.sha256());
        QCOMPARE(tree->currentItem()->data(0, Qt::UserRole).toString(), QString("target/normal/0/0"));
        auto partial = evidence;
        partial.base.layout.reset();
        partial.base.problem = "Synthetic input limit";
        partial.base.limited = true;
        partial.order.reset();
        partial.order_problem = "Both import layouts are required";
        view.install(partial, target.sha256(), base.sha256());
        QVERIFY(find("target/normal/0/0"));
        QVERIFY(!find("base/normal/0"));
        QCOMPARE(order->item(1, 1)->text(), QString("unknown"));
        QVERIFY(status->toolTip().contains("Synthetic input limit"));
        QVERIFY(pairs->topLevelItem(0)->text(4).contains("Import data unavailable in the linked exe"));
        const auto foreign = testing::LinkObjectsFixture::image_bytes();
        view.install(evidence, foreign.sha256(), base.sha256());
        QCOMPARE(tree->topLevelItemCount(), 0);
        QVERIFY(status->toolTip().contains("another executable snapshot"));
    }
    void imports_pair_names_ordinals_and_dll_spelling_without_guessing()
    {
        using S = testing::SyntheticPe;
        constexpr auto ordinal4 = 0x80000004u, ordinal7 = 0x80000007u;
        auto left_bytes = sample_imports({0x21c0, ordinal4});
        auto right_bytes = sample_imports({ordinal7, ordinal4});
        testing::put_text(right_bytes, S::kernel_library, "SAMPLE.DLL");
        // The same ordinal in a delayed group is not a counterpart for the normal group.
        testing::put_text(left_bytes, S::at(0x2280), "sample.dll");
        testing::put32(left_bytes, S::at(0x22a4), ordinal7);
        const auto original = parse_pe(left_bytes), rebuilt = parse_pe(right_bytes);
        const auto source_hash = original.sha256(), rebuilt_hash = rebuilt.sha256();
        LinkedImportView view({});
        install_imports(view, original, rebuilt);
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        auto* group = pairs->topLevelItem(0);
        QCOMPARE(group->text(0), QString("sample.dll"));
        QCOMPARE(group->text(2), QString("SAMPLE.DLL"));
        QVERIFY(group->text(4).contains("DLL spelling differs"));
        auto* name = paired_symbol(*group, "#7", {});
        auto* ordinal = paired_symbol(*group, {}, "Ordinal 7");
        auto* both = paired_symbol(*group, "Ordinal 4", "Ordinal 4");
        QVERIFY(name && ordinal && both);
        QVERIFY(name->text(4).contains("Not in this group in the linked exe"));
        QVERIFY(ordinal->text(4).contains("Not in this group in the original"));
        QCOMPARE(both->text(4), QString{});
        QCOMPARE(pairs->topLevelItem(2)->text(0), QString("delay · sample.dll"));
        const auto* details = view.findChild<QPlainTextEdit*>("linkedDiffImportDetails");
        pairs->setCurrentItem(name);
        QVERIFY(details->toPlainText().contains("\"kind\": \"name\""));
        QVERIFY(!details->toPlainText().contains("\"rebuilt\""));
        pairs->setCurrentItem(ordinal);
        QVERIFY(details->toPlainText().contains("\"ordinal\": 7"));
        QVERIFY(!details->toPlainText().contains("\"original\""));
        QCOMPARE(original.sha256(), source_hash);
        QCOMPARE(rebuilt.sha256(), rebuilt_hash);
        QVERIFY(std::ranges::equal(original.bytes(), left_bytes));
        QVERIFY(std::ranges::equal(rebuilt.bytes(), right_bytes));
    }
    void imports_align_a_move_insertion_and_duplicate_deletion()
    {
        constexpr auto a = 0x2180u, b = 0x2190u, c = 0x21a0u, d = 0x21b0u;
        const auto original = parse_pe(sample_imports({d, a, b, c}));
        auto moved = sample_imports({a, b, c, d});
        LinkedImportView view({});
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        auto* checks = view.findChild<QLabel*>("linkedDiffImportChecks");
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        auto* all = view.findChild<QCheckBox*>("linkedDiffImportAllRecords");
        const auto differs = ui::tone_color(ui::TextTone::Differs), warning = ui::tone_color(ui::TextTone::Warning);
        install_imports(view, original, parse_pe(moved));
        auto* group = pairs->topLevelItem(0);
        QCOMPARE(group->childCount(), 4);
        QCOMPARE(group->text(4), QString{});
        QCOMPARE(checks->text().count("Import order differs"), 1);
        QVERIFY(order->isHidden());
        auto* mover = paired_symbol(*group, "D", "D");
        QVERIFY(mover);
        QCOMPARE(mover->text(1), QString("0x2140"));
        QCOMPARE(mover->text(3), QString("0x214c"));
        QCOMPARE(mover->foreground(3).color(), warning);
        QVERIFY(mover->toolTip(3).contains("12 bytes"));
        for (int n = 0; n < group->childCount(); ++n) {
            QCOMPARE(group->child(n)->text(4), QString{});
            QVERIFY(group->child(n)->foreground(3).color() != differs);
        }
        all->setChecked(true);
        QVERIFY(!order->isRowHidden(2));
        QCOMPARE(order->item(2, 1)->text(), QString("different"));
        QCOMPARE(order->item(5, 1)->text(), QString("different"));
        all->setChecked(false);
        testing::put16(moved, testing::synthetic_at(c), 91);
        testing::put32(moved, testing::SyntheticPe::kernel_descriptor + 4, 8);
        testing::put32(moved, testing::synthetic_at(0x2144), 0x401040);
        install_imports(view, original, parse_pe(moved));
        group = pairs->topLevelItem(0);
        QVERIFY(group->text(4).contains("Timestamp differs"));
        auto* hint = paired_symbol(*group, "C", "C");
        QVERIFY(hint);
        QCOMPARE(hint->text(4), QString("Hint differs"));
        QCOMPARE(hint->foreground(4).color(), differs);
        auto* stored = paired_symbol(*group, "B", "B");
        QVERIFY(stored);
        QCOMPARE(stored->text(4), QString("Stored slot value differs"));
        QVERIFY(!order->isRowHidden(6));
        QVERIFY(order->isRowHidden(1) && order->isRowHidden(2));
        QVERIFY(!order->isRowHidden(5)); // Independently changed stored word.

        install_imports(view, parse_pe(sample_imports({a, b, c})), parse_pe(sample_imports({a, d, b, c})));
        group = pairs->topLevelItem(0);
        QCOMPARE(group->child(1)->text(0), QString{});
        QCOMPARE(group->child(1)->text(2), QString("D"));
        QCOMPARE(group->child(2)->text(4), QString{});
        QVERIFY(!checks->text().contains("Import order differs"));
        QVERIFY(!order->isRowHidden(4)); // The absolute set of IAT slots really changed.

        install_imports(view, parse_pe(sample_imports({a, b, a})), parse_pe(sample_imports({b, a})));
        group = pairs->topLevelItem(0);
        QCOMPARE(group->child(0)->text(4), QString("Extra occurrence"));
        QCOMPARE(group->child(1)->text(2), QString("B"));
        QCOMPARE(group->child(2)->text(2), QString("A"));
        QVERIFY(!checks->text().contains("Import order differs"));
    }
    void imports_distinguish_unreadable_opaque_and_hidden_counterparts()
    {
        using S = testing::SyntheticPe;
        constexpr auto ordinal7 = 0x80000007u, ordinal8 = 0x80000008u;
        const auto original = parse_pe(sample_imports({ordinal7}));
        LinkedImportView view({});
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        auto* status = view.findChild<QLabel*>("linkedDiffImportStatus");
        const auto warning = ui::tone_color(ui::TextTone::Warning);
        auto invalid = sample_imports({ordinal7});
        testing::put32(invalid, S::import_directory + 4, 20); // No descriptor terminator in this directory.
        install_imports(view, original, parse_pe(invalid));
        auto* group = pairs->topLevelItem(0);
        QCOMPARE(group->text(4), QString("Import data unavailable in the linked exe"));
        QCOMPARE(group->foreground(4).color(), warning);
        QVERIFY(pairs->topLevelItem(2)->text(2).contains("delay")); // Delay capture still worked.
        QVERIFY(status->text().contains("Some import data is unavailable"));
        QVERIFY(status->toolTip().contains("no terminator"));

        auto opaque = sample_imports({ordinal8});
        testing::put32(opaque, S::kernel_descriptor, 0);
        testing::put32(opaque, S::kernel_descriptor + 4, 1);
        // The other DLL is fully identified even though this one is not.
        testing::put32(opaque, S::socket_lookup, ordinal8);
        testing::put32(opaque, S::socket_slots, ordinal8);
        install_imports(view, original, parse_pe(opaque));
        group = pairs->topLevelItem(0);
        auto* known = paired_symbol(*group, "Ordinal 7", {});
        auto* unknown = paired_symbol(*group, {}, "Unknown import");
        QVERIFY(known && unknown);
        QCOMPARE(known->text(4), QString("Some imports are unidentified in the linked exe"));
        QCOMPARE(unknown->text(4), QString("Identity unknown"));
        auto* other = paired_symbol(*pairs->topLevelItem(1), {}, "Ordinal 8");
        QVERIFY(other);
        QCOMPARE(other->text(4), QString("Not in this group in the original"));
        auto* other_original = paired_symbol(*pairs->topLevelItem(1), "Ordinal 23", {});
        QVERIFY(other_original);
        QCOMPARE(other_original->text(4), QString("Not in this group in the linked exe"));

        auto many = sample_imports({});
        // One visible DLL group, with its last symbol outside the GUI prefix.
        std::fill_n(many.begin() + S::socket_descriptor, 20, std::byte{});
        many.resize(0x1200);
        testing::put32(many, S::section_table + 80 + 8, 0xa00);
        testing::put32(many, S::section_table + 80 + 16, 0xa00);
        testing::put32(many, S::kernel_descriptor, 0x3100);
        testing::put32(many, S::kernel_descriptor + 16, 0x3510);
        for (unsigned n = 0; n < 256; ++n) {
            const auto word = n == 255 ? ordinal7 : ordinal8;
            testing::put32(many, 0x900 + n * 4, word);
            testing::put32(many, 0xd10 + n * 4, word);
        }
        install_imports(view, original, parse_pe(many));
        group = pairs->topLevelItem(0);
        known = paired_symbol(*group, "Ordinal 7", {});
        other = paired_symbol(*group, {}, "Ordinal 8");
        QVERIFY(known && other);
        QCOMPARE(known->text(4), QString("More imports not shown in the linked exe"));
        QCOMPARE(other->text(4), QString("Not in this group in the original"));
        QCOMPARE(pairs->topLevelItem(1)->text(4), QString("Only in the original"));
        QCOMPARE(pairs->topLevelItem(2)->text(4), QString("More imports not shown in the linked exe"));
        QVERIFY(status->wordWrap());
        QVERIFY(status->text().contains("Some rows are not shown"));
        QVERIFY(status->text().contains("Linked exe: 256 normal, 2 delayed"));
        QVERIFY(!status->text().contains("MiB"));
    }
    void imports_use_contents_to_match_repeated_dlls_and_hints()
    {
        using S = testing::SyntheticPe;
        constexpr auto a = 0x2180u, b = 0x2190u;
        auto groups = sample_imports({a});
        testing::put32(groups, S::socket_descriptor, 0x2110);
        testing::put32(groups, S::socket_descriptor + 12, S::kernel_library_rva);
        testing::put32(groups, S::socket_descriptor + 16, 0x2150);
        testing::put32(groups, S::at(0x2110), b);
        testing::put32(groups, S::at(0x2150), b);
        auto retained = groups;
        std::copy_n(groups.begin() + S::socket_descriptor, 20, retained.begin() + S::kernel_descriptor);
        std::fill_n(retained.begin() + S::socket_descriptor, 20, std::byte{});
        LinkedImportView view({});
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        auto* checks = view.findChild<QLabel*>("linkedDiffImportChecks");
        install_imports(view, parse_pe(groups), parse_pe(retained));
        QCOMPARE(pairs->topLevelItem(0)->text(4), QString("Extra occurrence"));
        auto* second = pairs->topLevelItem(1);
        QCOMPARE(second->text(1), second->text(3));
        QVERIFY(paired_symbol(*second, "B", "B"));
        QVERIFY(!checks->text().contains("Import order differs"));
        auto reversed = groups;
        std::swap_ranges(reversed.begin() + S::kernel_descriptor, reversed.begin() + S::socket_descriptor,
                         reversed.begin() + S::socket_descriptor);
        install_imports(view, parse_pe(groups), parse_pe(reversed));
        QVERIFY(checks->text().contains("Import order differs"));
        for (int n = 0; n != 2; ++n) {
            auto* group = pairs->topLevelItem(n);
            QVERIFY(group);
            QVERIFY(paired_symbol(*group, n == 0 ? "A" : "B", n == 0 ? "A" : "B"));
            QCOMPARE(group->text(1), group->text(3));
            QVERIFY(!group->data(1, Qt::ForegroundRole).isValid());
            QVERIFY(!group->data(3, Qt::ForegroundRole).isValid());
        }

        // Same contents, but only the lower-case spelling has an exact counterpart.
        auto different_case = groups;
        testing::put_text(different_case, S::kernel_library, std::string_view("X.dll\0", 6));
        testing::put_text(different_case, S::socket_library, std::string_view("x.dll\0", 6));
        testing::put32(different_case, S::socket_descriptor + 12, S::socket_library_rva);
        testing::put32(different_case, S::at(0x2110), a);
        testing::put32(different_case, S::at(0x2150), a);
        auto lowercase_only = different_case;
        std::copy_n(different_case.begin() + S::socket_descriptor, 20, lowercase_only.begin() + S::kernel_descriptor);
        std::fill_n(lowercase_only.begin() + S::socket_descriptor, 20, std::byte{});
        install_imports(view, parse_pe(different_case), parse_pe(lowercase_only));
        auto* upper = pairs->topLevelItem(0);
        auto* lower = pairs->topLevelItem(1);
        QVERIFY(upper && lower);
        QCOMPARE(upper->text(0), QString("X.dll"));
        QVERIFY(upper->text(2).isEmpty());
        QCOMPARE(lower->text(0), QString("x.dll"));
        QCOMPARE(lower->text(2), QString("x.dll"));
        QCOMPARE(lower->text(4), QString{});
        QVERIFY(paired_symbol(*lower, "A", "A"));
        auto uppercase_only = lowercase_only;
        testing::put_text(uppercase_only, S::socket_library, "X.dll");
        install_imports(view, parse_pe(uppercase_only), parse_pe(lowercase_only));
        auto* case_only = pairs->topLevelItem(0);
        QVERIFY(case_only);
        QCOMPARE(case_only->text(4), QString("DLL spelling differs"));
        QVERIFY(paired_symbol(*case_only, "A", "A"));

        auto repeated = sample_imports({a, b});
        testing::put_text(repeated, S::at(b) + 2, "A");
        auto with_hint = sample_imports({b});
        testing::put_text(with_hint, S::at(b) + 2, "A");
        install_imports(view, parse_pe(repeated), parse_pe(with_hint));
        auto* group = pairs->topLevelItem(0);
        QCOMPARE(group->child(0)->text(4), QString("Extra occurrence"));
        QCOMPARE(group->child(1)->text(2), QString("A"));
        QCOMPARE(group->child(1)->text(4), QString{});
        testing::put16(with_hint, S::at(b), 3);
        install_imports(view, parse_pe(repeated), parse_pe(with_hint));
        group = pairs->topLevelItem(0);
        QCOMPARE(group->childCount(), 3);
        for (int n = 0; n != group->childCount(); ++n)
            QCOMPARE(group->child(n)->text(4), QString("No clear match among repeated imports"));
        QVERIFY(!checks->text().contains("Import order differs"));
    }
    void imports_keep_delay_group_and_optional_word_differences()
    {
        using S = testing::SyntheticPe;
        auto groups = sample_imports({0x2180});
        const auto first = S::at(0x2200), second = first + 32;
        testing::put32(groups, S::directories + 13 * 8 + 4, 96);
        std::copy_n(groups.begin() + first, 32, groups.begin() + second);
        testing::put32(groups, second + 8, 0);
        testing::put32(groups, second + 12, 0x3100);
        testing::put32(groups, second + 16, 0x22e0);
        testing::put32(groups, second + 20, 0);
        testing::put32(groups, second + 24, 0);
        testing::put32(groups, S::at(0x22e0), 0x80000008);
        testing::put32(groups, 0x900, 0x80000008);
        testing::put32(groups, 0x904, 0);
        auto retained = groups;
        std::copy_n(groups.begin() + second, 32, retained.begin() + first);
        std::fill_n(retained.begin() + second, 32, std::byte{});
        LinkedImportView view({});
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        install_imports(view, parse_pe(groups), parse_pe(retained));
        QCOMPARE(pairs->topLevelItem(2)->text(4), QString("Extra occurrence"));
        QVERIFY(paired_symbol(*pairs->topLevelItem(3), "Ordinal 8", "Ordinal 8"));
        QCOMPARE(pairs->topLevelItem(3)->text(4), QString{});

        auto original = sample_imports({0x2180}), changed = original;
        testing::put32(changed, 0x860, 0x71001001);
        testing::put32(changed, 0x884, 0x401061);
        install_imports(view, parse_pe(original), parse_pe(changed));
        auto* group = pairs->topLevelItem(2);
        QCOMPARE(group->child(0)->text(4), QString("Bound value differs"));
        QCOMPARE(group->child(1)->text(4), QString("Unload value differs"));
        auto* checks = view.findChild<QLabel*>("linkedDiffImportChecks");
        QVERIFY(checks->text().contains("positional import checks agree"));
        auto* all = view.findChild<QCheckBox*>("linkedDiffImportAllRecords");
        all->setChecked(true);
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffImports");
        auto* details = view.findChild<QPlainTextEdit*>("linkedDiffImportDetails");
        auto* delay = tree->topLevelItem(1)->child(1)->child(0);
        tree->setCurrentItem(delay->child(0));
        QVERIFY(details->toPlainText().contains("\"bound_value\": 1895829505"));
        tree->setCurrentItem(delay->child(1));
        QVERIFY(details->toPlainText().contains("\"unload_value\": 4198497"));
    }
    void imports_show_changed_raw_words_even_when_identities_are_opaque()
    {
        using S = testing::SyntheticPe;
        auto original = sample_imports({0x80000007}), changed = original;
        for (auto* bytes : {&original, &changed}) {
            testing::put32(*bytes, S::kernel_descriptor, 0);
            testing::put32(*bytes, S::kernel_descriptor + 4, 1);
        }
        testing::put32(changed, S::at(0x2140), 0x80000008);
        LinkedImportView view({});
        install_imports(view, parse_pe(original), parse_pe(changed));
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        QCOMPARE(pairs->headerItem()->text(1), QString("IAT RVA"));
        QCOMPARE(pairs->headerItem()->text(3), QString("IAT RVA"));
        auto* group = pairs->topLevelItem(0);
        QVERIFY(paired_symbol(*group, "Unknown import", {}));
        QVERIFY(paired_symbol(*group, {}, "Unknown import"));
        QVERIFY(!order->isRowHidden(5) && !order->isRowHidden(8));
        QCOMPARE(order->item(4, 1)->text(), QString("same"));
        QCOMPARE(order->item(5, 1)->text(), QString("different"));
        QCOMPARE(order->item(8, 1)->text(), QString("different"));
        view.findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        QCOMPARE(order->item(3, 1)->text(), QString("unknown"));
        QVERIFY(!order->isRowHidden(3));
    }
    void import_prefix_cannot_prove_a_move_or_exclude_a_hidden_dll_group()
    {
        using S = testing::SyntheticPe;
        constexpr auto a = 0x2180u, b = 0x2190u, c = 0x21a0u;
        auto capped = sample_imports({b, a, b});
        std::copy_n(capped.begin() + S::kernel_descriptor, 20, capped.begin() + S::socket_descriptor);
        testing::put32(capped, S::kernel_descriptor, 0x3100);
        testing::put32(capped, S::kernel_descriptor + 12, S::socket_library_rva);
        testing::put32(capped, S::kernel_descriptor + 16, 0x3510);
        capped.resize(0x1200);
        testing::put32(capped, S::section_table + 80 + 8, 0xa00);
        testing::put32(capped, S::section_table + 80 + 16, 0xa00);
        for (unsigned n = 0; n != 252; ++n) {
            testing::put32(capped, 0x900 + n * 4, 0x80000007);
            testing::put32(capped, 0xd10 + n * 4, 0x80000007);
        }
        LinkedImportView view({});
        auto* pairs = view.findChild<QTreeWidget*>("linkedDiffImportPairs");
        auto* checks = view.findChild<QLabel*>("linkedDiffImportChecks");
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        auto original = sample_imports({a, b});
        std::swap_ranges(original.begin() + S::kernel_descriptor, original.begin() + S::socket_descriptor,
                         original.begin() + S::socket_descriptor);
        install_imports(view, parse_pe(original), parse_pe(capped));
        QVERIFY(!checks->text().contains("Import order differs among the matches shown"));
        QVERIFY(paired_symbol(*pairs->topLevelItem(1), "B", "B"));
        QVERIFY(order->item(1, 1)->text() == "different"); // Full native check, not the visible prefix.
        // Now spend only one additional row on the preceding group. The first sample.dll group
        // is fully shown, but the next sample.dll group (with C) is not shown at all.
        testing::put32(capped, 0x900 + 252 * 4, 0x80000007);
        testing::put32(capped, 0xd10 + 252 * 4, 0x80000007);
        testing::put32(capped, S::at(0x2104), 0);
        testing::put32(capped, S::at(0x2144), 0);
        std::copy_n(capped.begin() + S::socket_descriptor, 20, capped.begin() + S::socket_descriptor + 20);
        std::fill_n(capped.begin() + S::socket_descriptor + 40, 20, std::byte{});
        testing::put32(capped, S::import_directory + 4, 80);
        testing::put32(capped, S::socket_descriptor + 20, 0x2120);
        testing::put32(capped, S::socket_descriptor + 36, 0x2160);
        testing::put32(capped, S::at(0x2120), c);
        testing::put32(capped, S::at(0x2160), c);
        install_imports(view, parse_pe(sample_imports({b, c})), parse_pe(capped));
        auto* missing = paired_symbol(*pairs->topLevelItem(0), "C", {});
        QVERIFY(missing);
        QCOMPARE(missing->text(4), QString("More imports not shown in the linked exe"));
        QVERIFY(!checks->text().contains("Import order differs among the matches shown"));

        // The visible A has hint 2, but the omitted group contains A with the unchanged hint 1.
        auto hint_one = sample_imports({a});
        testing::put16(hint_one, S::at(a), 1);
        testing::put16(capped, S::at(a), 1);
        testing::put16(capped, S::at(b), 2);
        testing::put_text(capped, S::at(b) + 2, "A");
        testing::put32(capped, S::at(0x2120), a);
        testing::put32(capped, S::at(0x2160), a);
        testing::put32(capped, S::socket_descriptor + 4, 7);
        install_imports(view, parse_pe(hint_one), parse_pe(capped));
        auto* group = pairs->topLevelItem(0);
        QVERIFY(group);
        auto* apparent = paired_symbol(*group, "A", "A");
        QVERIFY(apparent);
        QCOMPARE(apparent->text(4), QString("Import match not verified"));
        QCOMPARE(apparent->foreground(4).color(), ui::tone_color(ui::TextTone::Warning));
        QVERIFY(group->text(4).contains("DLL group match not verified"));
        QVERIFY(!group->text(4).contains("Timestamp differs"));
        QVERIFY(!order->isRowHidden(5));
        QCOMPARE(order->item(5, 1)->text(), QString("different"));
        auto* all = view.findChild<QCheckBox*>("linkedDiffImportAllRecords");
        all->setChecked(true);
        QVERIFY(!order->isRowHidden(2));
        QCOMPARE(order->item(2, 1)->text(), QString("different"));
        all->setChecked(false);

        auto hint_two = sample_imports({b});
        testing::put16(hint_two, S::at(b), 2);
        testing::put_text(hint_two, S::at(b) + 2, "A");
        testing::put32(hint_two, S::kernel_descriptor + 4, 7);
        install_imports(view, parse_pe(hint_one), parse_pe(hint_two));
        group = pairs->topLevelItem(0);
        QVERIFY(group);
        auto* confirmed = paired_symbol(*group, "A", "A");
        QVERIFY(confirmed);
        QCOMPARE(confirmed->text(4), QString("Hint differs"));
        QCOMPARE(confirmed->foreground(4).color(), ui::tone_color(ui::TextTone::Differs));
        QVERIFY(group->text(4).contains("Timestamp differs"));
    }
    void reserved_iat_values_stay_unavailable_in_the_import_view()
    {
        const auto image = parse_pe(testing::pe_reserved_iat_fixture());
        diff::PeImportEvidence evidence;
        evidence.target.layout = evidence.base.layout = diff::inspect_pe_imports(image);
        evidence.order = diff::compare_pe_imports(*evidence.target.layout, *evidence.base.layout);
        std::optional<Rva> navigated;
        LinkedImportView view([&](Rva rva) { navigated = rva; });
        view.install(evidence, image.sha256(), image.sha256());
        view.set_current(true);
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffImports");
        view.findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        QTreeWidgetItem* symbol = nullptr;
        for (QTreeWidgetItemIterator it(tree); *it; ++it)
            if ((*it)->data(0, Qt::UserRole).toString() == "target/normal/0/0")
                symbol = *it;
        QVERIFY(symbol);
        QCOMPARE(symbol->text(0), QString("GetStdHandle"));
        QCOMPARE(symbol->text(3), QString("0x3200"));
        QCOMPARE(symbol->text(6), QString("unavailable"));
        QCOMPARE(order->item(1, 1)->text(), QString("same"));
        QCOMPARE(order->item(4, 1)->text(), QString("same"));
        QCOMPARE(order->item(5, 1)->text(), QString("unknown"));
        QCOMPARE(order->item(8, 1)->text(), QString("unknown"));
        tree->setCurrentItem(symbol);
        const auto details = view.findChild<QPlainTextEdit*>("linkedDiffImportDetails")->toPlainText();
        QVERIFY(details.contains("\"iat_value\": null"));
        QVERIFY(view.findChild<QLabel*>("linkedDiffImportStatus")->toolTip().contains("IAT file values are unavailable"));
        auto* show = view.findChild<QPushButton*>("linkedDiffImportShow");
        QVERIFY(show->isEnabled());
        show->click();
        QVERIFY(navigated && navigated->value == 0x3200);
    }
    void bound_dll_groups_forwarders_and_independent_order_stay_visible()
    {
        auto bytes = testing::pe_bound_imports_fixture();
        const auto target = parse_pe(bytes);
        testing::put32(bytes, testing::synthetic_at(0x2300) + 8, 0x22222223);
        const auto base = parse_pe(bytes);
        diff::PeImportEvidence evidence;
        evidence.target.layout = inspect_pe_imports(target);
        evidence.base.layout = inspect_pe_imports(base);
        evidence.order = diff::compare_pe_imports(*evidence.target.layout, *evidence.base.layout);
        LinkedImportView view({});
        view.install(evidence, target.sha256(), base.sha256());
        view.set_current(true);
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffImports");
        view.findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        QTreeWidgetItem* forwarder = nullptr;
        for (QTreeWidgetItemIterator it(tree); *it; ++it)
            if ((*it)->data(0, Qt::UserRole).toString() == "target/bound/0/forwarder/0")
                forwarder = *it;
        QVERIFY(forwarder);
        QCOMPARE(forwarder->text(0), QString("NTDLL.dll"));
        QCOMPARE(forwarder->text(8), QString("0x22222222"));
        QCOMPARE(tree->headerItem()->text(8), QString("Timestamp"));
        QVERIFY(forwarder->text(2).isEmpty() && forwarder->text(5).isEmpty());
        QCOMPARE(forwarder->parent()->text(0), QString("KERNEL32.dll"));
        tree->setCurrentItem(forwarder);
        QVERIFY(!view.findChild<QPushButton*>("linkedDiffImportShow")->isEnabled());
        QVERIFY(
            view.findChild<QPlainTextEdit*>("linkedDiffImportDetails")->toPlainText().contains("\"name_offset\": 96"));
        QCOMPARE(order->rowCount(), 14);
        QCOMPARE(order->item(10, 1)->text(), QString("same"));
        QCOMPARE(order->item(11, 1)->text(), QString("same"));
        QCOMPARE(order->item(12, 1)->text(), QString("different"));
        QCOMPARE(order->item(13, 1)->text(), QString("different"));
        view.findChild<QLineEdit*>("linkedDiffImportFilter")->setText("NTDLL.dll");
        QVERIFY(!forwarder->isHidden());
        QVERIFY(!forwarder->parent()->isHidden());
        view.install(evidence, target.sha256(), base.sha256());
        QCOMPARE(tree->currentItem()->data(0, Qt::UserRole).toString(), QString("target/bound/0/forwarder/0"));
    }
    void import_display_limits_keep_complete_native_counts_and_order()
    {
        auto bytes = testing::pe_imports_fixture();
        testing::put32(bytes, testing::SyntheticPe::directories + 13 * 8, 0);
        testing::put32(bytes, testing::SyntheticPe::directories + 13 * 8 + 4, 0);
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor, 0x1000);
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor + 16, 0x3000);
        testing::put32(bytes, testing::SyntheticPe::socket_descriptor, 0);
        testing::put32(bytes, testing::SyntheticPe::socket_descriptor + 16, 0x2200);
        for (unsigned n = 0; n != 128; ++n) {
            const auto value = n == 127 ? 0u : 0x80000001u;
            testing::put32(bytes, 0x200 + n * 4, value);
            testing::put32(bytes, 0x800 + n * 4, value);
            testing::put32(bytes, 0x600 + n * 4, value);
        }
        const auto image = parse_pe(bytes);
        const auto capture = diff::inspect_pe_imports(image);
        QVERIFY(capture.normal().import_count == 254ull);
        diff::PeImportEvidence evidence;
        evidence.target.layout = evidence.base.layout = capture;
        evidence.order = diff::compare_pe_imports(capture, capture);
        LinkedImportView view({});
        view.install(evidence, image.sha256(), image.sha256());
        view.set_current(true);
        auto* status = view.findChild<QLabel*>("linkedDiffImportStatus");
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffImports");
        view.findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        auto* order = view.findChild<QTableWidget*>("linkedDiffImportOrder");
        QVERIFY(status->toolTip().contains("254 entries"));
        QVERIFY(status->text().contains("Some rows are not shown"));
        QCOMPARE(order->item(1, 1)->text(), QString("same"));
        QCOMPARE(tree->topLevelItem(0)->child(0)->child(1)->childCount(), 127);
        QCOMPARE(tree->topLevelItem(0)->child(2)->childCount(), 0);
    }
    void import_window_reuses_captured_records_after_mapping_changes()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        auto bytes = testing::pe_imports_fixture();
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor, 0);
        testing::put32(bytes, testing::SyntheticPe::kernel_descriptor + 4, 1);
        {
            std::ofstream out(root / "linked.exe", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root, false);
        auto* overall = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(overall->text().startsWith("Ready:"), 15000);
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        auto* view = window->findChild<QWidget*>("linkedImportView");
        tabs->setCurrentWidget(view);
        auto* tree = window->findChild<QTreeWidget*>("linkedDiffImports");
        window->findChild<QCheckBox*>("linkedDiffImportAllRecords")->setChecked(true);
        auto* status = window->findChild<QLabel*>("linkedDiffImportStatus");
        QVERIFY(status->toolTip().contains("Linked normal: 2 DLL groups, 3 entries"));
        auto* resource_status = window->findChild<QLabel*>("linkedDiffResourceStatus");
        QVERIFY(resource_status);
        QVERIFY(resource_status->text().contains("Neither the original nor the linked exe has resources."));
        auto* resource_structure = window->findChild<QTreeWidget*>("linkedDiffResourceStructure");
        auto* resource_root = resource_structure->topLevelItem(0);
        QVERIFY(resource_root);

        auto* slot = tree->topLevelItem(1)->child(0)->child(0)->child(0);
        QCOMPARE(slot->text(0), QString("Unknown import"));
        tree->setCurrentItem(slot);
        tree->expandAll();
        tree->setFocus();
        QTest::keyClick(tree, Qt::Key_C, Qt::ControlModifier);
        QVERIFY(QApplication::clipboard()->text().contains("0x2060"));
        auto* order = window->findChild<QTableWidget*>("linkedDiffImportOrder");
        QVERIFY(order->viewport()->height() >= order->rowHeight(0) * 4);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            QVERIFY(window->grab().save(shots + "/linked-imports.png"));
        }
        const auto before = window->findChild<QTableWidget*>("linkedDiffMeasures")->item(0, 1)->text();
        QVERIFY(std::filesystem::remove(root / "linked.exe"));
        const auto generation = mapper.session().info().generation;
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(overall->text().startsWith("Ready:") && overall->text().contains("reused"), 15000);
        QCOMPARE(tree->currentItem(), slot);
        QCOMPARE(resource_structure->topLevelItem(0), resource_root);
        QCOMPARE(slot->text(0), QString("Unknown import"));
        QCOMPARE(window->findChild<QTableWidget*>("linkedDiffMeasures")->item(0, 1)->text(), before);
        QObject build;
        output_reads().set_build_active(&build, true);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
        QVERIFY(status->text().startsWith("Out of date."));
        QVERIFY(resource_status->text().startsWith("These resource results are out of date."));
        QVERIFY(!window->findChild<QPushButton*>("linkedDiffImportShow")->isEnabled());
        output_reads().set_build_active(&build, false);
    }
    void section_layout_uses_captured_rvas_and_preserves_raw_geometry()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        auto bytes = read_binary(root / "linked.exe");
        constexpr auto table = testing::SyntheticPe::section_table;
        std::fill_n(bytes.begin() + table, 8, std::byte{});
        bytes[table] = std::byte{0xff};
        bytes[table + 1] = std::byte{0x5c};
        const auto payload = std::vector<std::byte>(bytes.begin() + 0x200, bytes.begin() + 0x400);
        bytes.insert(bytes.end(), payload.begin(), payload.end());
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0x99});
        testing::put32(bytes, table + 20, 0xa00);
        {
            std::ofstream out(root / "linked.exe", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root, false);
        auto* overall = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(overall->text().startsWith("Ready:"), 15000);
        auto* rows = window->findChild<QTableWidget*>("linkedDiffSectionLayout");
        auto* status = window->findChild<QLabel*>("linkedDiffSectionStatus");
        // One row per section, in the original's order, with what only the rebuilt file has last.
        QCOMPARE(rows->item(0, 0)->text(), QString(".text"));
        QCOMPARE(rows->item(0, 1)->text(), QString("0x1000"));
        QCOMPARE(rows->item(0, 2)->text(), QString("0x200"));
        QCOMPARE(rows->item(0, 7)->text(), QString("0x1002"));
        QCOMPARE(rows->item(0, 9)->text(), QString("only in the original"));
        const auto linked_only = rows->rowCount() - 1;
        int escaped_row = -1;
        for (int row = 0; row != rows->rowCount(); ++row)
            if (rows->item(row, 0)->text() == QString::fromLatin1("\\xFF\\x5C"))
                escaped_row = row;
        QVERIFY(escaped_row >= 1);
        QCOMPARE(rows->item(escaped_row, 2)->text(), QString("0xa00"));
        QCOMPARE(rows->item(escaped_row, 9)->text(), QString("only in the linked exe"));
        Q_UNUSED(linked_only);
        QVERIFY(status->isHidden());
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        tabs->setCurrentWidget(window->findChild<QWidget*>("linkedSectionLayoutView"));
        rows->setCurrentCell(escaped_row, 0);
        rows->setFocus();
        QTest::keyClick(rows, Qt::Key_C, Qt::ControlModifier);
        QVERIFY(QApplication::clipboard()->text().contains(QString::fromLatin1("\\xFF\\x5C")));
        QVERIFY(QApplication::clipboard()->text().contains("0xa00"));
        rows->horizontalHeader()->moveSection(2, 0);
        QTest::keyClick(rows, Qt::Key_C, Qt::ControlModifier);
        QVERIFY(QApplication::clipboard()->text().startsWith(rows->item(escaped_row, 2)->text()));
        rows->horizontalHeader()->moveSection(0, 2);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            QVERIFY(window->grab().save(shots + "/linked-section-layout.png"));
        }
        QVERIFY(std::filesystem::remove(root / "linked.exe"));
        const auto generation = mapper.session().info().generation;
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(overall->text().startsWith("Ready:") && overall->text().contains("reused"), 15000);
        QCOMPARE(rows->currentRow(), escaped_row);
        QCOMPARE(rows->item(escaped_row, 2)->text(), QString("0xa00"));
        QObject build;
        output_reads().set_build_active(&build, true);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
        QVERIFY(status->text().startsWith("Out of date."));
        output_reads().set_build_active(&build, false);
    }
    void section_layout_caps_both_sides_and_refuses_foreign_measures()
    {
        testing::SyntheticPe fixture;
        fixture.imports = false;
        fixture.declare_table = false;
        auto bytes = fixture.build();
        constexpr std::size_t headers = 0x1600, count = 129;
        bytes.insert(bytes.begin() + 0x200, headers - 0x200, std::byte{});
        testing::put16(bytes, testing::SyntheticPe::pe + 6, count);
        testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x84000);
        testing::put32(bytes, testing::SyntheticPe::optional + 60, headers);
        testing::put32(bytes, testing::SyntheticPe::optional + 16, 0x2000);
        const std::uint32_t offsets[]{0x200, 0x400, 0x800};
        for (unsigned index = 0; index != 3; ++index) {
            const auto at = testing::SyntheticPe::section_table + index * 40;
            testing::put32(bytes, at + 12, (index + 2) * 0x1000);
            testing::put32(bytes, at + 20, offsets[index] + headers - 0x200);
        }
        for (unsigned index = 3; index != count; ++index)
            testing::put_section(bytes, index, "empty", (index + 2) * 0x1000, 0, 0, 0, 0x40000040);
        const auto image = parse_pe(bytes);
        const auto report = diff::compare_linked_images(image, image);
        QCOMPARE(report.section_layout.size(), count * 2);
        LinkedSectionLayoutView view;
        view.install(image, image, nullptr);
        view.set_current(true);
        auto* rows = view.findChild<QTableWidget*>("linkedDiffSectionLayout");
        auto* status = view.findChild<QLabel*>("linkedDiffSectionStatus");
        QCOMPARE(rows->rowCount(), 128);
        QCOMPARE(rows->item(0, 6)->text(), QString("pending"));
        view.install(image, image, &report);
        QVERIFY(status->text().contains("256 of 258"));
        QCOMPARE(rows->item(3, 6)->text(), QString("unavailable"));
        QCOMPARE(rows->item(3, 9)->text(), QString());
        const auto small = parse_pe(fixture.build());
        const auto foreign = diff::compare_linked_images(small, small);
        view.install(image, image, &foreign);
        QVERIFY(status->text().contains("The section report is for different inputs"));
        QCOMPARE(rows->item(0, 6)->text(), QString("unavailable"));
        view.install(image, image, &report);
        view.set_current(false);
        QVERIFY(status->text().startsWith("Out of date."));
    }
    void mapped_units_say_what_is_missing_and_draft_it_from_the_map()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        auto* setup = window->findChild<QWidget*>("linkedDiffUnitsSetup");
        auto* draft = window->findChild<QPushButton*>("linkedDiffDraftInputs");
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        QVERIFY(setup && draft && units);
        // No MAP: nothing to draft from, and the page says what to choose.
        window.open_inputs(path(root / "linked.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(!setup->isHidden() && units->rowCount() > 0, 15000);
        QVERIFY(!draft->isEnabled());
        QVERIFY(setup->findChild<QLabel*>()->text().contains("Choose the MAP under Inputs"));
        QCOMPARE(units->item(0, 2)->text(), QString("Needs inputs"));
        QCOMPARE(units->item(0, 3)->text(), QString("-"));
        // With one but no object where the project expects it, it says so and writes nothing.
        const auto non_ascii = root / std::filesystem::path(u8"objects-非");
        std::filesystem::create_directory(non_ascii);
        DiffBuildPaths missing_paths; missing_paths.rebuilt_root = "../objects-非";
        const auto reopen_after_root_change = [&](const DiffBuildPaths& paths) {
            QPointer<QWidget> previous(setup);
            mapper.session().update_diff_configuration(with_diff_build_paths(mapper.session().info().diff_configuration, paths), mapper.session().info().generation);
            if (!QTest::qWaitFor([&] { return !mapper.session().busy() && previous.isNull(); }, 15000) ||
                !window || !window->isVisible())
                return false;
            mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
            setup = window.findChild<QWidget*>("linkedDiffUnitsSetup");
            draft = window.findChild<QPushButton*>("linkedDiffDraftInputs");
            units = window.findChild<QTableWidget*>("linkedDiffUnits");
            if (!setup || !draft || !units)
                return false;
            window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"));
            return true;
        };
        QVERIFY(reopen_after_root_change(missing_paths));
        std::ofstream(root / "linked.link-inputs.json", std::ios::binary) << "reviewed";
        QTRY_VERIFY_WITH_TIMEOUT(draft->isEnabled() && !setup->isHidden(), 15000);
        QTest::mouseClick(draft, Qt::LeftButton);
        QTRY_VERIFY_WITH_TIMEOUT(setup->findChild<QLabel*>()->text().contains("could not be drafted"), 15000);
        QVERIFY2(setup->findChild<QLabel*>()->text().contains(QString::fromUtf8("objects-非")),
                 qPrintable(setup->findChild<QLabel*>()->text()));
        QVERIFY(!std::filesystem::exists(root / "linked.link-inputs-2.json"));
        // Found: it writes beside the MAP, never over an earlier list, and is used right away.
        DiffBuildPaths paths;
        paths.rebuilt_root = "..";
        QVERIFY(reopen_after_root_change(paths));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().diff_configuration.rebuilt_root() == ".."
            && draft->isEnabled() && !setup->isHidden(), 15000);
        QTest::mouseClick(draft, Qt::LeftButton);
        auto* status = window->findChild<QLabel*>("linkedDiffUnitStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(setup->isHidden() && units->item(0, 3)->text() != "-", qPrintable(setup->findChild<QLabel*>()->text() + " | " + status->text()), 15000);
        QCOMPARE(read_binary(root / "linked.link-inputs.json").size(), std::size_t{8});
        QVERIFY(std::filesystem::exists(root / "linked.link-inputs-2.json"));
        // Every link writes a new MAP, so the draft does not pin this one.
        {
            const auto drafted = read_binary(root / "linked.link-inputs-2.json");
            QVERIFY(std::string(reinterpret_cast<const char*>(drafted.data()), drafted.size()).find("map_sha256") == std::string::npos);
        }
        QVERIFY2(status->text().contains("1 tied to objects"), qPrintable(status->text()));
        QVERIFY(status->text().contains("Review it under Inputs"));
        // Shown with one kind of separator; the path is the same file.
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffInputs")->text(), QDir::toNativeSeparators(path(root / "linked.link-inputs-2.json")));
        // Whole-file percentages say why they read low.
        QVERIFY(window->findChild<QLabel*>("linkedDiffRangesNote")->text().contains("When a function changes size"));
    }
    void drafted_list_names_a_c_runtime_library_it_left_out()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path()) / "case";
        testing::emit_crt_link_fixture(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        QPointer<QPushButton> draft;
        QPointer<QLabel> status;
        // Settings changes reopen the page, so each pass finds its controls again.
        const auto open = [&](const DiffConfiguration& configuration) {
            QPointer<QPushButton> previous(draft);
            mapper.session().update_diff_configuration(configuration, mapper.session().info().generation);
            if (!QTest::qWaitFor([&] { return !mapper.session().busy() && previous.isNull(); }, 15000))
                return false;
            mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
            activation(Qt::ApplicationActive);
            auto page = compare::linked(mapper);
            if (!page)
                return false;
            draft = page->findChild<QPushButton*>("linkedDiffDraftInputs");
            status = page->findChild<QLabel*>("linkedDiffUnitStatus");
            if (!draft || !status)
                return false;
            page.open_inputs(path(root / "linked.exe"), path(root / "linked.map"));
            return true;
        };
        // The comparison finished and offers the list, as it does after Refresh.
        const auto ready = [&] {
            auto page = compare::linked(mapper);
            auto* setup = page ? page->findChild<QWidget*>("linkedDiffUnitsSetup") : nullptr;
            auto* units = page ? page->findChild<QTableWidget*>("linkedDiffUnits") : nullptr;
            return draft && draft->isEnabled() && setup && !setup->isHidden() && units && units->rowCount() > 0;
        };
        // The page is open before the first change, so the wait below sees it rebuilt.
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        QVERIFY(compare::linked(mapper));
        draft = compare::linked(mapper)->findChild<QPushButton*>("linkedDiffDraftInputs");
        QVERIFY(draft);
        DiffBuildPaths paths;
        paths.rebuilt_root = "..";
        const auto objects = with_diff_build_paths(mapper.session().info().diff_configuration, paths);
        QVERIFY(open(objects));
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        draft->click(); // The Objects tab may not be the one in front.
        const auto shown = [&] {
            auto* setup = compare::linked(mapper)->findChild<QWidget*>("linkedDiffUnitsSetup");
            auto* label = setup ? setup->findChild<QLabel*>() : nullptr;
            return status->text() + " | " + (label ? label->text() : QString{});
        };
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("Wrote linked.link-inputs.json"), qPrintable(shown()), 15000);
        // The page text, not only the tooltip, says what is missing, what it costs and where to add it.
        QVERIFY2(status->text().contains("LIBC.lib was not found, so the list leaves it out."), qPrintable(status->text()));
        QVERIFY(status->text().contains("Functions with exception frames stay unfinished until it is in the list."));
        QVERIFY(status->text().contains(QString::fromUtf8("Add its folder to Library paths in Settings (Inputs… > Settings…)")));
        // With the library's folder in library_paths, the draft finds it and has nothing to say. The same
        // objects folder written another way reopens the page, as a library change alone does not.
        DiffBuildPaths again;
        again.rebuilt_root = "./..";
        QVERIFY(open(with_diff_setting(with_diff_build_paths(objects, again), {"library_paths"}, std::vector<std::string>{"../crt"},
                                       DiffSettingsFile::Shared)));
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        draft->click(); // The Objects tab may not be the one in front.
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("Wrote linked.link-inputs-2.json"), qPrintable(shown()), 15000);
        QVERIFY2(!status->text().contains("was not found"), qPrintable(status->text()));
        const auto drafted = read_binary(root / "linked.link-inputs-2.json");
        QVERIFY(std::string(reinterpret_cast<const char*>(drafted.data()), drafted.size()).find("LIBC:exsup.obj") != std::string::npos);
    }
    void refresh_shows_its_stage_on_every_tab()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        auto* panel = window->findChild<QWidget*>("linkedDiffRunPanel");
        auto* line = window->findChild<QLabel*>("linkedDiffRunLabel");
        auto* bar = window->findChild<QProgressBar*>("linkedDiffRunBar");
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        QVERIFY(panel && line && bar && status && tabs);
        QVERIFY(panel->isHidden());
        // The line is in the status line's place, so each tab shows it.
        const auto on_every_tab = [&](const QString& text) {
            for (int at = 0; at != tabs->count(); ++at) {
                tabs->setCurrentIndex(at);
                if (!panel->isVisible() || status->isVisible() || !line->text().startsWith(text))
                    return false;
            }
            return true;
        };
        {
            OverviewGate gate(window, false);
            window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
            QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
            QTRY_VERIFY2_WITH_TIMEOUT(on_every_tab("Comparing the whole file"), qPrintable(line->text()), 5000);
            ComparedUnitGate units(window);
            gate.release();
            QTRY_VERIFY_WITH_TIMEOUT(units.blocked(), 15000);
            QTRY_VERIFY2_WITH_TIMEOUT(on_every_tab("Comparing objects: 1 of 2 done"), qPrintable(line->text()), 5000);
            QCOMPARE(bar->maximum(), 1000);
            QCOMPARE(bar->value(), 500);
            units.release();
            // The run line goes; the summary comes back.
            QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        }
        QTRY_VERIFY_WITH_TIMEOUT(panel->isHidden() && !status->isHidden(), 5000);
    }
    // The page shows object progress at most every 100 ms and never makes the worker wait. What it shows on the
    // way is what the page showed after some object when it showed every object, and the end is the same.
    void object_progress_in_batches_shows_what_each_object_showed()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        const auto shown = [](const QWidget& window) {
            QString out;
            // Not the run line: what the whole-file stage last posted to it depends on timing.
            for (const auto* name : {"linkedDiffStatus", "linkedDiffUnitStatus", "linkedSymbolsCount"})
                out += window.findChild<QLabel*>(name)->text().remove(QRegularExpression("\\d\\d:\\d\\d")) + '\n';
            const auto* units = window.findChild<QTableWidget*>("linkedDiffUnits");
            for (int row = 0; row < units->rowCount(); ++row)
                for (int column = 0; column < units->columnCount(); ++column)
                    out += units->item(row, column)->text() + '|' + units->item(row, column)->toolTip() + '\n';
            const auto* view = window.findChild<QTableView*>("linkedSymbols");
            const auto* model = view->model();
            for (int row = 0; row < model->rowCount(); ++row) {
                for (int column = 0; column < model->columnCount(); ++column)
                    out += model->index(row, column).data().toString() + '|';
                out += '\n';
            }
            return out;
        };
        // Every state the page showed, from the inputs to the end. `lockstep` makes the worker wait after each
        // object until the page has shown it, as the page did before it showed progress in batches.
        const auto run = [&](std::chrono::milliseconds interval, bool lockstep) {
            MainWindow mapper;
            mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
            [&] { QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000); }();
            mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
            activation(Qt::ApplicationActive);
            auto window = compare::linked(mapper);
            auto* page = window->findChild<LinkedExePage*>();
            compare::WorkerProbe::unit_progress_interval(*page, interval);
            QStringList states;
            auto presented = std::make_shared<QSemaphore>();
            QObject::connect(page, &LinkedExePage::comparisonPresented, page, [&, presented] {
                states.push_back(shown(*window));
                presented->release();
            });
            std::atomic_bool waited{true};
            if (lockstep) {
                // The page shows the whole-file stage before the object worker starts; drop those.
                window.on_overviewStarted(window.widget(), [presented](quint64, bool mapped) {
                    if (mapped)
                        presented->tryAcquire(presented->available());
                }, Qt::DirectConnection);
                window.on_unitUpdateQueued(window.widget(), [presented, &waited](quint64, const QString&, bool) {
                    if (!presented->tryAcquire(1, 10000))
                        waited = false;
                }, Qt::DirectConnection);
            }
            window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
            auto* status = window->findChild<QLabel*>("linkedDiffStatus");
            [&] { QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000); }();
            [&] { QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::idle(*page), 15000); }();
            [&] { QVERIFY(waited); }();
            states.push_back(shown(*window));
            return states;
        };
        const auto each = run(std::chrono::milliseconds(0), true);
        QVERIFY(!QTest::currentTestFailed());
        const auto batched = run(std::chrono::milliseconds(100), false);
        QVERIFY(!QTest::currentTestFailed());
        const auto late = run(std::chrono::hours(1), false);
        QVERIFY(!QTest::currentTestFailed());
        // Two objects: started and compared, each shown on its own.
        QVERIFY2(each.size() >= 6, qPrintable(QString::number(each.size())));
        QVERIFY(each.back().contains("2 objects compared. Each match is for one object."));
        for (const auto* states : {&batched, &late}) {
            QCOMPARE(states->back(), each.back());
            QVERIFY(states->size() <= each.size());
            for (const auto& state : *states)
                QVERIFY2(each.contains(state), qPrintable(state));
        }
    }
    // A refresh reads the original again only after a full comparison or a mapping edit; the status line says which.
    void a_refresh_uses_the_original_read_before_until_a_full_comparison()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* refresh = window->findChild<QPushButton*>("linkedDiffRefresh");
        auto* full = window->findChild<QPushButton*>("linkedDiffFullCompare");
        auto* full_action = window->findChild<QAction*>("linkedDiffFullCompareAction");
        QVERIFY(status && refresh && full && full_action);
        QCOMPARE(full_action->shortcut(), QKeySequence(Qt::SHIFT | Qt::Key_F5));
        const auto ready = [&](const char* state) {
            return status->text().startsWith("Ready:") && status->text().contains(state);
        };
        // The first comparison reads the original for every symbol.
        QTRY_VERIFY2_WITH_TIMEOUT(ready("Full comparison: the original was read again for every symbol."),
                                  qPrintable(status->text()), 15000);
        QVERIFY2(status->text().contains("Last full comparison at "), qPrintable(status->text()));
        // A refresh on the same mapping takes all of it from that run. A new write time on the object makes
        // the refresh compare again rather than show the last results.
        std::filesystem::last_write_time(root / "unit.obj",
                                         std::filesystem::last_write_time(root / "unit.obj") + std::chrono::hours(1));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready("Every symbol compared now"), qPrintable(status->text()), 15000);
        const auto counts = QRegularExpression("for (\\d+) of (\\d+) the original was read by an earlier run")
                                .match(status->text());
        QVERIFY2(counts.hasMatch() && counts.captured(1) == counts.captured(2) && counts.captured(1).toInt() > 0,
                 qPrintable(status->text()));
        QVERIFY2(status->text().contains("Last full comparison at "), qPrintable(status->text()));
        // Full comparison reads it all again.
        full->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready("Full comparison: the original was read again for every symbol."),
                                  qPrintable(status->text()), 15000);
        // So does the comparison after a mapping edit.
        std::filesystem::last_write_time(root / "unit.obj",
                                         std::filesystem::last_write_time(root / "unit.obj") + std::chrono::hours(1));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready("Every symbol compared now"), qPrintable(status->text()), 15000);
        const auto generation = mapper.session().info().generation;
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY2_WITH_TIMEOUT(ready("Full comparison: the original was read again for every symbol.") &&
                                      status->text().contains(QString("generation %1;").arg(mapper.session().info().generation)),
                                  qPrintable(status->text()), 15000);
    }
    // A refresh that reads the same inputs shows the last results again instead of comparing; they are
    // the results a full comparison gives. Anything read differently, or another option, compares again.
    void an_unchanged_refresh_shows_the_last_comparison_again()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* refresh = window->findChild<QPushButton*>("linkedDiffRefresh");
        auto* full = window->findChild<QPushButton*>("linkedDiffFullCompare");
        auto* ignore_masks = window->findChild<QCheckBox*>("linkedDiffIgnoreMasks");
        QVERIFY(status && refresh && full && ignore_masks);
        auto& page = window.linked_page();
        // Everything the page shows of the results: every table, tree and report pane.
        const auto results = [&] {
            QStringList lines;
            const std::function<void(const QAbstractItemModel&, const QModelIndex&)> dump =
                [&](const QAbstractItemModel& model, const QModelIndex& parent) {
                    for (int row = 0; row < model.rowCount(parent); ++row) {
                        QStringList cells;
                        for (int column = 0; column < model.columnCount(parent); ++column)
                            cells << model.index(row, column, parent).data().toString();
                        lines << cells.join(u'|');
                        if (model.hasChildren(model.index(row, 0, parent)))
                            dump(model, model.index(row, 0, parent));
                    }
                };
            for (const auto* view : page.findChildren<QAbstractItemView*>())
                if (view->model()) {
                    lines << "view " + view->objectName();
                    dump(*view->model(), {});
                }
            for (const auto* pane : page.findChildren<QPlainTextEdit*>())
                lines << "pane " + pane->objectName() << pane->toPlainText();
            const auto todo = page.to_do_report();
            lines << QString("to do %1 items, %2 rows").arg(todo ? todo->items.size() : 0).arg(todo ? todo->rows.size() : 0);
            return lines.join(u'\n');
        };
        const auto ready = [&] { return status->text().startsWith("Ready:") && window.background_idle(); };
        auto overviews = window.watch_overviewStarted();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && status->text().contains("Full comparison:"), qPrintable(status->text()), 15000);
        const auto first = results();
        QVERIFY(page.to_do_report());
        // Nothing changed: the same results, and no comparison ran.
        overviews.clear();
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && status->text().contains("Nothing changed since the last comparison at "),
                                  qPrintable(status->text()), 15000);
        QVERIFY2(QRegularExpression("Nothing changed since the last comparison at \\d\\d:\\d\\d\\.").match(status->text()).hasMatch(),
                 qPrintable(status->text()));
        QCOMPARE(overviews.count(), 0);
        QCOMPARE(results(), first);
        // Full comparison always compares, and gives the same results.
        full->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && status->text().contains("Full comparison: the original was read again"),
                                  qPrintable(status->text()), 15000);
        QVERIFY(overviews.count() > 0);
        QVERIFY2(!status->text().contains("Nothing changed"), qPrintable(status->text()));
        QCOMPARE(results(), first);
        // The same bytes with a new write time: compared again.
        overviews.clear();
        std::filesystem::last_write_time(root / "unit.obj",
                                         std::filesystem::last_write_time(root / "unit.obj") + std::chrono::hours(1));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && status->text().contains("Every symbol compared now"),
                                  qPrintable(status->text()), 15000);
        QVERIFY(overviews.count() > 0);
        QCOMPARE(results(), first);
        // Another option: compared again.
        overviews.clear();
        ignore_masks->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && overviews.count() > 0 && !status->text().contains("Nothing changed"),
                                  qPrintable(status->text()), 15000);
        ignore_masks->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && !status->text().contains("Nothing changed"), qPrintable(status->text()), 15000);
        // Different object bytes: compared again, with other results.
        overviews.clear();
        auto object = read_binary(root / "unit.obj");
        const auto parsed = diff::parse_coff(object);
        const auto entry = diff::find_definition(parsed, "Entry");
        QVERIFY(entry && parsed.symbols()[*entry].section);
        const auto at = parsed.sections()[*parsed.symbols()[*entry].section].raw_offset;
        object[at] = std::byte{static_cast<unsigned char>(std::to_integer<unsigned>(object[at]) ^ 0x10)};
        testing::PdbDiffFixture::write(root / "unit.obj", object);
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(ready() && overviews.count() > 0 && !status->text().contains("Nothing changed"),
                                  qPrintable(status->text()), 15000);
        QVERIFY(results() != first);
    }
    void a_missing_or_refused_list_is_offered_again_on_each_tab()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        auto* list = window->findChild<QLineEdit*>("linkedDiffInputs");
        auto* refresh = window->findChild<QPushButton*>("linkedDiffRefresh");
        auto* banner = window->findChild<QWidget*>("linkedDiffBanner");
        QVERIFY(status && tabs && list && refresh && banner);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        // To do, Objects and Code / data offer it together; the other tabs do not need the list.
        const auto draft_controls = {std::pair{0, "linkedTodoDraftInputs"}, std::pair{1, "linkedDiffDraftInputs"},
                                     std::pair{2, "linkedSymbolsDraftInputs"}};
        const auto offered = [&](bool enabled) {
            for (const auto& [at, id] : draft_controls) {
                tabs->setCurrentIndex(at);
                auto* draft = tabs->currentWidget()->findChild<QPushButton*>(id);
                if (!draft || !draft->isVisible() || draft->isEnabled() != enabled)
                    return false;
            }
            return true;
        };
        const auto hidden = [&] {
            for (const auto& [at, id] : draft_controls) {
                tabs->setCurrentIndex(at);
                if (tabs->currentWidget()->findChild<QPushButton*>(id)->isVisible())
                    return false;
            }
            return true;
        };
        QVERIFY(hidden());
        // Cleared under Inputs…: offered at once, and usable after Refresh.
        list->clear();
        QVERIFY(offered(false));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:") && offered(true), qPrintable(status->text()), 15000);
        const auto inputs = read_binary(root / "inputs.json");
        auto manifest = QJsonDocument::fromJson(QByteArray(reinterpret_cast<const char*>(inputs.data()), static_cast<qsizetype>(inputs.size()))).object();
        manifest["map_sha256"] = QString(64, QLatin1Char('a'));
        const auto write = [&](const std::filesystem::path& file) {
            std::ofstream out(file, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << QJsonDocument(manifest).toJson().toStdString();
        };
        // A list written by hand that pins another MAP: refused, with what to do, and offered again.
        write(root / "pinned.json");
        list->setText(path(root / "pinned.json"));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:") && offered(true), qPrintable(status->text()), 15000);
        const auto message = banner->findChild<QLabel*>()->text();
        QVERIFY2(message.contains("The objects list pinned.json was made for an earlier build of linked.map") &&
                     message.contains("Prepare it again"), qPrintable(message));
        // A list written by hand stays as it is.
        const auto pinned = read_binary(root / "pinned.json");
        QVERIFY(std::string(reinterpret_cast<const char*>(pinned.data()), pinned.size()).find("map_sha256") != std::string::npos);
        // A list the page drafted before drafts stopped pinning the MAP applies to the new build.
        write(root / "linked.link-inputs-7.json");
        list->setText(path(root / "linked.link-inputs-7.json"));
        refresh->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        QVERIFY2(!status->text().contains("Optional inputs unavailable"), qPrintable(status->text()));
        QVERIFY(hidden());
        const auto unpinned = read_binary(root / "linked.link-inputs-7.json");
        QVERIFY(std::string(reinterpret_cast<const char*>(unpinned.data()), unpinned.size()).find("map_sha256") == std::string::npos);
        auto* units = window->findChild<QLabel*>("linkedDiffUnitStatus");
        QVERIFY2(units->text().contains("linked.link-inputs-7.json no longer pins one build"), qPrintable(units->text()));
        QVERIFY(!window->findChild<QWidget*>("linkedDiffChipChanged")->isVisible());
    }
    void unit_results_arrive_before_final_report_without_resetting_the_selected_diff()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        const auto original_bytes = read_binary(root / "original.exe");
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        ComparedUnitGate gate(window);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        auto* status = window->findChild<QLabel*>("linkedDiffUnitStatus");
        QCOMPARE(units->rowCount(), 2);
        // The page shows object progress at its own pace; the worker does not wait for it.
        QTRY_COMPARE_WITH_TIMEOUT(units->item(0, 2)->text(), QString("May change"), 5000);
        QCOMPARE(units->item(1, 2)->text(), QString("Pending"));
        QVERIFY(units->item(0, 3)->text() != "unavailable");
        QVERIFY(status->text().contains("Compared 1 of 2 objects."));
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        QCOMPARE(measures->item(3, 1)->text(), QString("pending"));
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        QVERIFY(window->findChild<QLabel*>("linkedSymbolsCount")->text().contains("Totals may change until the comparison finishes."));
        auto* query = window->findChild<QLineEdit*>("linkedSymbolsSearch");
        query->setText("Entry");
        QTest::keyClick(query, Qt::Key_Return);
        QTRY_COMPARE_WITH_TIMEOUT(browser->model()->rowCount(), 1, 5000);
        window->findChild<QPushButton*>("linkedSymbolsCompare")->click();
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Entry ↔ Entry"), 15000);
        auto* rows = window->findChild<QTableView*>("linkedDiffRows");
        QVERIFY(rows->model()->rowCount() > 0);
        QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
        auto* layout_rows = window->findChild<QTableWidget*>("linkedDiffSectionLayout");
        QSignalSpy layout_resets(layout_rows->model(), &QAbstractItemModel::modelReset);
        const auto selected = rows->currentIndex();
        for (const auto* file : {"linked.exe", "linked.map", "inputs.json", "unit.obj"})
            QVERIFY(std::filesystem::remove(root / file));
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            window->findChild<QTabWidget*>("linkedDiffTabs")->setCurrentIndex(0);
            QVERIFY(window->grab().save(shots + "/linked-unit-progress.png"));
        }
        gate.release();
        auto* overall = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(overall->text().startsWith("Ready:"), qPrintable(overall->text()), 15000);
        QVERIFY(status->text().contains("2 objects compared. Each match is for one object."));
        QVERIFY(units->item(0, 2)->text().contains(QRegularExpression("^(Matched|Differs)")));
        QVERIFY(units->item(1, 2)->text().contains(QRegularExpression("^(Matched|Differs)")));
        QCOMPARE(resets.count(), 0);
        QCOMPARE(layout_resets.count(), 0);
        QCOMPARE(rows->currentIndex(), selected);
        QVERIFY(symbol->text().contains("Entry ↔ Entry"));
        QCOMPARE(read_binary(root / "original.exe"), original_bytes);
    }
    void promotion_recompares_a_changed_linked_counterpart_data()
    {
        QTest::addColumn<bool>("pending");
        QTest::newRow("pending") << true;
        QTest::newRow("rendered") << false;
    }
    void promotion_recompares_a_changed_linked_counterpart()
    {
        QFETCH(bool, pending);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root, true);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        OverviewGate gate(window, true);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        auto* page = window->findChild<LinkedExePage*>();
        auto* query = window->findChild<QLineEdit*>("linkedSymbolsSearch");
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        auto* button = window->findChild<QPushButton*>("linkedSymbolsCompare");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* rows = window->findChild<FunctionDiffView*>("linkedSymbolView");
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        QVERIFY(page && query && browser && button && symbol && status && rows && base);
        query->setText("$T1");
        QTest::keyClick(query, Qt::Key_Return);
        QTRY_COMPARE_WITH_TIMEOUT(browser->model()->rowCount(), 1, 5000);
        auto started = std::make_shared<std::promise<void>>();
        auto started_future = started->get_future();
        std::promise<void> release;
        const auto unblocked = qScopeGuard([&]{ if (pending) release.set_value(); });
        if (pending) {
            compare::WorkerProbe::delay_comparison(*page, release.get_future().share(), started);
            QVERIFY(started_future.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        }
        button->click();
        QVERIFY(base->text().isEmpty());
        if (pending) {
            QVERIFY(symbol->text().startsWith("Comparing") && rows->row_count() == 0);
        } else {
            QTRY_VERIFY2_WITH_TIMEOUT(symbol->text().contains("$T1 ↔ $T1") && rows->row_count() > 0,
                                      qPrintable(symbol->text()), 15000);
        }
        gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(base->text(), QString("$T8"));
        if (pending) {
            release.set_value();
            pending = false;
        }
        QTRY_VERIFY2_WITH_TIMEOUT(symbol->text().contains("$T1 ↔ $T8") && rows->row_count() > 0,
                                  qPrintable(symbol->text()), 15000);
        QCOMPARE(browser->currentIndex().data(LinkedSymbolModel::Copy).toString(), QString("$T1"));
    }
    void promotion_clears_only_the_filtered_browser_preview_data()
    {
        QTest::addColumn<int>("mode");
        QTest::newRow("queued-browser") << 0;
        QTest::newRow("rendered-browser") << 1;
        QTest::newRow("manual") << 2;
        QTest::newRow("follow-mapper") << 3;
    }
    void promotion_clears_only_the_filtered_browser_preview()
    {
        QFETCH(int, mode);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        OverviewGate gate(window, true);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        auto* page = window->findChild<LinkedExePage*>();
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        auto* filter = window->findChild<QComboBox*>("linkedSymbolsState");
        auto* query = window->findChild<QLineEdit*>("linkedSymbolsSearch");
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        auto* button = window->findChild<QPushButton*>("linkedSymbolsCompare");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* rows = window->findChild<FunctionDiffView*>("linkedSymbolView");
        auto* score = window->findChild<QWidget*>("linkedDiffSymbolScore");
        auto* target = window->findChild<QLineEdit*>("linkedDiffTarget");
        auto* follow = window->findChild<QCheckBox*>("linkedDiffFollowMapper");
        auto* padding = window->findChild<QCheckBox*>("linkedDiffShowPadding");
        QVERIFY(page && tabs && filter && query && browser && button && symbol && status && rows && score && target && follow && padding);
        tabs->setCurrentIndex(2);
        follow->setChecked(false);
        filter->setCurrentIndex(filter->findData("pending"));
        query->setText("Entry");
        QTest::keyClick(query, Qt::Key_Return);
        QCOMPARE(browser->model()->rowCount(), 1);
        QVERIFY(browser->currentIndex().isValid() && button->isEnabled());
        auto started = std::make_shared<std::promise<void>>();
        auto started_future = started->get_future();
        std::promise<void> release;
        bool blocked = mode == 0;
        const auto unblocked = qScopeGuard([&]{ if (blocked) release.set_value(); });
        if (blocked) {
            compare::WorkerProbe::delay_comparison(*page, release.get_future().share(), started);
            QVERIFY(started_future.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        }
        if (mode == 2) {
            target->setText("Entry");
            QMetaObject::invokeMethod(target, "returnPressed");
        } else if (mode == 3) {
            follow->setChecked(true);
            window.follow_symbol("entry");
        } else {
            button->click();
        }
        if (blocked) {
            QVERIFY(symbol->text().startsWith("Comparing") && rows->row_count() == 0);
        } else {
            QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Entry ↔ Entry") && rows->row_count() > 0, 15000);
            QVERIFY(!score->isHidden());
            const auto lines = rows->projected_rows();
            const auto call = std::ranges::find_if(lines, [](const auto& row) { return row.target && row.target->offset == 5; });
            QVERIFY(call != lines.end());
            rows->select_row(static_cast<int>(call - lines.begin()));
            QVERIFY(rows->call_target_action());
        }
        gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(browser->model()->rowCount(), 0);
        QVERIFY(!browser->currentIndex().isValid() && !browser->selectionModel()->hasSelection() && !button->isEnabled());
        const auto cleared = [&] {
            return rows->row_count() == 0 && score->isHidden() && !rows->call_target_action() &&
                   symbol->text().startsWith("No selected-symbol comparison");
        };
        if (mode < 2) {
            QVERIFY(cleared());
            if (blocked) {
                release.set_value();
                blocked = false;
            }
            QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(), 15000);
            QVERIFY(cleared());
            padding->setChecked(!padding->isChecked());
            QVERIFY(cleared());
        } else {
            QVERIFY(symbol->text().contains("Entry ↔ Entry") && rows->row_count() > 0 && !score->isHidden());
            QVERIFY(rows->call_target_action());
        }
    }
    void stale_unit_delivery_cannot_replace_a_newer_mapping()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        ComparedUnitGate gate(window);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        window->findChild<QLineEdit*>("linkedDiffBase")->setText("Entry");
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        const auto generation = mapper.session().info().generation;
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        auto* units_status = window->findChild<QLabel*>("linkedDiffUnitStatus");
        QVERIFY(units_status->text().startsWith("Scores out of date."));
        gate.release();
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready:") &&
                status->text().contains(QString("generation %1;").arg(mapper.session().info().generation)),
            15000);
        QTRY_VERIFY_WITH_TIMEOUT(
            window->findChild<QLabel*>("linkedDiffSymbolStatus")->text().contains("Renamed ↔ Entry"), 15000);
        QVERIFY(!units_status->text().startsWith("Scores out of date."));
    }
    void close_while_unit_delivery_is_waiting_for_the_gui()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        OverviewGate gate(window, true);
        auto queued = std::make_shared<QSemaphore>();
        window.on_unitUpdateQueued( window,
            [queued](quint64, const QString&, bool) { queued->release(); }, Qt::DirectConnection);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        gate.release();
        // Deliberately keep the GUI event loop stopped until a delivery is queued.
        // Destruction must cancel its producer rather than wait for this event.
        QVERIFY(queued->tryAcquire(1, 15000));
        compare::Access guard(window);
        window.destroy();
        QVERIFY(!guard);
        QCoreApplication::processEvents();
        QVERIFY(mapper.session().info().loaded);
    }
    void interrupted_queued_unit_delivery_data()
    {
        QTest::addColumn<bool>("build");
        QTest::newRow("approved-build") << true;
        QTest::newRow("focus-loss") << false;
    }
    void interrupted_queued_unit_delivery()
    {
        QFETCH(bool, build);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        OverviewGate gate(window, true);
        auto queued = std::make_shared<QSemaphore>();
        window.on_unitUpdateQueued( window,
            [queued](quint64, const QString&, bool) { queued->release(); }, Qt::DirectConnection);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        gate.release();
        QVERIFY(queued->tryAcquire(1, 15000));
        QObject build_owner;
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        if (build) {
            // A build stops the run, since it can rewrite what the run is reading.
            output_reads().set_build_active(&build_owner, true);
            QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 15000);
            QCOMPARE(units->item(0, 2)->text(), QString("Pending"));
        QVERIFY(window->findChild<QLabel*>("linkedDiffUnitStatus")->text().startsWith("Scores out of date."));
            output_reads().set_build_active(&build_owner, false);
        } else {
            // Switching to another application doesn't: the started run finishes.
            activation(Qt::ApplicationInactive);
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("linkedDiffStatus")->text().startsWith("Ready:"), 15000);
            activation(Qt::ApplicationActive);
        }
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("linkedDiffStatus")->text().startsWith("Ready:"), 15000);
        QVERIFY(units->item(0, 2)->text().contains(QRegularExpression("^(Matched|Differs)")));
        QVERIFY(!window->findChild<QLabel*>("linkedDiffUnitStatus")->text().startsWith("Scores out of date."));
        units->setCurrentCell(0, 0);
        units->itemDoubleClicked(units->item(0, 0));
        QCOMPARE(window->findChild<QTabWidget*>("linkedDiffTabs")->currentIndex(), 2);
        QCOMPARE(window->findChild<QComboBox*>("linkedSymbolsUnit")->currentData().toString(), QString("unit"));
    }
    void units_read_as_folders_in_the_order_of_the_executable()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        auto project = load_project(root / "two-project");
        for (auto& module : project.modules)
            module.name = "Game/" + module.name;
        save_project_new(project, root / "folder-project");
        MainWindow mapper;
        mapper.open_project(path(root / "folder-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        QCOMPARE(units->rowCount(), 3);
        QVERIFY2(units->item(0, 0)->text().contains("Game  2"), qPrintable(units->item(0, 0)->text()));
        QVERIFY(units->item(0, 0)->data(Qt::UserRole).toString().isEmpty());
        QVERIFY(!units->item(0, 3)->text().isEmpty());
        // A unit reads by its last name, under its folder, and the whole name stays in the tooltip.
        QVERIFY(units->item(1, 0)->text().startsWith(" "));
        QVERIFY(!units->item(1, 0)->text().contains("Game"));
        QVERIFY(units->item(1, 0)->toolTip().contains("Game/"));
        QVERIFY(!units->item(1, 0)->data(Qt::UserRole).toString().isEmpty());
        QVERIFY(!units->item(1, 2)->text().isEmpty());
        emit units->cellClicked(0, 0);
        QVERIFY(units->isRowHidden(1));
        QVERIFY(units->isRowHidden(2));
        QVERIFY(units->item(0, 0)->text().contains("▸"));
        emit units->cellClicked(0, 0);
        QVERIFY(!units->isRowHidden(1));
    }
    void a_unit_no_object_made_says_how_it_got_there()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        auto project = load_project(root / "two-project");
        std::ranges::find(project.modules, "z-later", &Module::id)->origin = ModuleOrigin::Linker;
        save_project_new(project, root / "origin-project");
        MainWindow mapper;
        mapper.open_project(path(root / "origin-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        window.open_inputs(path(root / "linked.exe"));
        QStringList states;
        QTRY_VERIFY_WITH_TIMEOUT(units->rowCount() == 2, 15000);
        for (int row = 0; row != 2; ++row)
            states.push_back(units->item(row, 2)->text());
        QVERIFY2(states.contains("Linker"), qPrintable(states.join(", ")));
    }
    // An empty list says how to fill it; each Settings button says what Settings changes; the mapping choice has the
    // Symbol page's label.
    void an_empty_linked_page_says_how_to_start()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        auto window = compare::linked(mapper);
        const auto empty_text = [&](const char* name) {
            auto* view = window->findChild<QAbstractItemView*>(name);
            return view ? view->viewport()->property("diffzillaEmptyText").toString() : QString("no %1").arg(name);
        };
        const QString start("Nothing compared yet. Choose the linked exe and its map with Inputs…, then press Refresh.");
        QCOMPARE(empty_text("linkedTodo"), start);
        QCOMPARE(empty_text("linkedImageRows"), start);
        QCOMPARE(empty_text("linkedDiffArtifacts"),
                 QString("Nothing read yet. After Refresh, this lists the linked exe, its map and the lists that were read, with the state of each."));
        auto* source_label = window->findChild<QLabel*>("linkedDiffSourceLabel");
        QVERIFY(source_label);
        QCOMPARE(source_label->text(), QString("Compare against"));
        QCOMPARE(source_label->buddy(), static_cast<QWidget*>(window->findChild<QComboBox*>("linkedDiffSource")));
        // Its colour comes from the theme's text tones, not from the placeholder role.
        QCOMPARE(source_label->property("diffzillaTextTone").toInt(), static_cast<int>(ui::TextTone::Secondary));
        for (const auto* name : {"linkedDiffOpenSettings", "linkedDiffInputsSettings"}) {
            auto* reason = window->findChild<QLabel*>(QString(name) + "Reason");
            QVERIFY2(reason && !reason->text().isEmpty(), name);
            QCOMPARE(reason->parentWidget(), window->findChild<QPushButton*>(name)->parentWidget());
        }
    }
    void linked_inputs_explain_the_optional_lists()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        const auto open_inputs = [&] {
            for (const auto* name : {"linkedDiffInputsButton", "linkedDiffBannerInputs"}) {
                auto* button = window->findChild<QPushButton*>(name);
                if (button && button->isVisible()) {
                    button->click();
                    return true;
                }
            }
            return false;
        };
        QVERIFY(open_inputs());
        auto* dialog = window->findChild<QDialog*>("linkedInputsWindow");
        QVERIFY(dialog && dialog->isVisible());
        const auto check = [&](const QString& name, const QString& purpose, const QString& instruction) {
            const auto* words = dialog->findChild<QLabel*>(name + "Help");
            const auto* field = dialog->findChild<QLineEdit*>(name);
            QVERIFY(words && field && words->isVisible());
            QVERIFY(words->wordWrap());
            QVERIFY(words->text().contains(purpose) && words->text().contains(instruction));
            QCOMPARE(field->accessibleDescription(), words->text());
        };
        check("linkedDiffInputs", "Optional for comparing the executables", "Choose the linker map here, then press Refresh");
        check("linkedDiffInputs", "linker map to your .obj files and library members",
              "If the map identifies objects, use Prepare objects list on the To do, Objects, or Code / data tab");
        check("linkedDiffResourceInputs", ".res files passed to the linker", "Leave it blank");
        const auto* may_change = window->findChild<QLabel*>("linkedDiffChipMapped");
        QVERIFY(may_change);
        QCOMPARE(may_change->text(), QString("may change"));
        QVERIFY(may_change->toolTip().contains("scores could change after confirming symbol sizes"));
        QVERIFY(may_change->toolTip().contains("Objects tab"));
        dialog->findChild<QLineEdit*>("linkedDiffExe")->setText(path(root / "linked.exe"));
        dialog->close();
        auto* refresh = window->findChild<QPushButton*>("linkedDiffRefresh");
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        QVERIFY(refresh && refresh->isVisible() && status && tabs);
        QCOMPARE(refresh->text(), QString("Refresh"));
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(!status->text().contains("Whole-file results unavailable"));
        const auto draft_controls = {std::pair{"To do", "linkedTodoDraftInputs"},
                                     std::pair{"Objects", "linkedDiffDraftInputs"},
                                     std::pair{"Code / data", "linkedSymbolsDraftInputs"}};
        const auto check_draft = [&](bool available) {
            int at = 0;
            for (const auto& [tab, id] : draft_controls) {
                QCOMPARE(tabs->tabText(at), QString::fromLatin1(tab));
                tabs->setCurrentIndex(at++);
                auto* draft = tabs->currentWidget()->findChild<QPushButton*>(id);
                QVERIFY(draft);
                QCOMPARE(draft->text(), QString("Prepare objects list"));
                QCOMPARE(draft->isVisible() && draft->isEnabled(), available);
            }
        };
        check_draft(false);
        QVERIFY(open_inputs());
        dialog->findChild<QLineEdit*>("linkedDiffMap")->setText(path(root / "linked.map"));
        dialog->close();
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") &&
            window->findChild<QPushButton*>("linkedSymbolsDraftInputs")->isEnabled(), 15000);
        check_draft(true);
        QVERIFY(dialog->findChild<QLineEdit*>("linkedDiffInputs")->text().isEmpty());
    }
    void todo_lists_causes_and_opens_the_place()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_two_units(root);
        MainWindow mapper;
        mapper.open_project(path(root / "two-project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        QStringList titles;
        for (int n = 0; n != tabs->count(); ++n)
            titles.push_back(tabs->tabText(n));
        QCOMPARE(titles, QStringList({"To do", "Objects", "Code / data", "Whole image", "Imports", "Resources", "Headers", "Sections"}));
        // Whatever moved stays reachable from where the review put it.
        QCOMPARE(window->findChild<QCheckBox*>("linkedRule_overlay")->window()->objectName(), QString("linkedOptions"));
        QCOMPARE(window->findChild<QTableWidget*>("linkedDiffArtifacts")->window()->objectName(), QString("linkedInputsWindow"));
        QCOMPARE(window->findChild<QTableWidget*>("linkedDiffRuleFindings")->parentWidget()->parentWidget()->objectName(), tabs->widget(6)->objectName());
        // The header gives the verdict, from the raw file alone, and To do lists why.
        auto* verdict = window->findChild<QLabel*>("linkedDiffVerdict");
        QVERIFY2(verdict->text().contains("differs from the original"), qPrintable(verdict->text()));
        QVERIFY(window->findChild<QLabel*>("linkedTodoRawFile")->text().startsWith("Raw file "));
        QVERIFY(window->findChild<QLabel*>("linkedTodoSameAddress")->text().startsWith("Same-address "));
        QVERIFY(window->findChild<QLabel*>("linkedTodoMasked")->text().startsWith("Masked "));
        // Whole image has the headers and sections apart, and the old range list last.
        auto* sections = window->findChild<QComboBox*>("linkedImageSection");
        QVERIFY(sections->findText("Headers") >= 0);
        QVERIFY(sections->findText(".text") >= 0);
        QCOMPARE(sections->itemText(sections->count() - 1), QString("Raw ranges"));
        tabs->setCurrentIndex(3);
        sections->setCurrentIndex(sections->count() - 1);
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffRanges")->isVisible());
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffMeasures")->isVisible());
        sections->setCurrentIndex(sections->findText(".text"));
        auto* rows = window->findChild<QTableView*>("linkedImageRows");
        QVERIFY(rows->isVisible());
        QVERIFY(rows->model()->rowCount() > 0);
        auto* whole=dynamic_cast<LinkedImageView*>(window->findChild<QWidget*>("linkedImagePage"));QVERIFY(whole && whole->show_place(0x1000,0x1000));
        auto* show_original=window->findChild<QAction*>("linkedImageShowOriginal");QVERIFY(show_original && show_original->isEnabled());
        const auto original_row=rows->currentIndex();rows->setCurrentIndex({});QVERIFY(!show_original->isEnabled());
        rows->setCurrentIndex(original_row);QVERIFY(show_original->isEnabled());
        mapper.navigate(Rva{0x1180});QTRY_COMPARE(mapper.session().page().requested.value,std::uint32_t{0x1180});
        testing::reachability::EffectReceipt image_effect(show_original);
        show_original->trigger();QTRY_COMPARE(mapper.session().page().requested.value,std::uint32_t{0x1000});
        image_effect.write("Navigated to the original bytes at RVA 0x1000.");
        auto* position = window->findChild<QLabel*>("linkedImagePosition");
        QVERIFY2(position->text().contains("difference"), qPrintable(position->text()));
        window->findChild<QToolButton*>("linkedImageNext")->click();
        QVERIFY2(position->text().startsWith("difference 1 of ") || position->text() == "no differences", qPrintable(position->text()));
        // Opening a listed cause lands on it, not on a tab to search.
        auto* todo = window->findChild<QTreeWidget*>("linkedTodo");
        tabs->setCurrentIndex(0);
        QTreeWidgetItem* leaf = nullptr;
        for (int n = 0; n != todo->topLevelItemCount() && !leaf; ++n) {
            auto* group = todo->topLevelItem(n);
            if (group->childCount() && !group->child(0)->childCount() && !group->text(0).startsWith("Link settings"))
                leaf = group->child(0);
        }
        if (leaf) {
            todo->setCurrentItem(leaf);
            emit todo->itemActivated(leaf, 0);
            QVERIFY(tabs->currentIndex() == 2 || tabs->currentIndex() == 3);
        }
    }
    void oversized_unit_progress_preserves_totals_and_finishes_the_report_data()
    {
        QTest::addColumn<int>("aliases");
        QTest::addColumn<bool>("final_browser");
        QTest::newRow("final-browser-recovers") << 9 << true;
        QTest::newRow("final-browser-takes-a-large-report") << 34 << true;
    }
    void oversized_unit_progress_preserves_totals_and_finishes_the_report()
    {
        QFETCH(int, aliases);
        QFETCH(bool, final_browser);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare_large_unit(root, static_cast<std::uint32_t>(aliases));
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        ComparedUnitGate gate(window);
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 15000);
        auto* units = window->findChild<QTableWidget*>("linkedDiffUnits");
        QTRY_COMPARE_WITH_TIMEOUT(units->item(0, 2)->text(), QString("May change"), 5000);
        QVERIFY(units->item(0, 3)->text() != "unavailable");
        QVERIFY2(units->item(0, 9)->text().contains("Progress rows unavailable"),
                 qPrintable(units->item(0, 9)->text()));
        gate.release();
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        QVERIFY(units->item(0, 2)->text().contains(QRegularExpression("^(Matched|Differs)")));
        QVERIFY2(units->item(0, 9)->text().contains(final_browser ? "Earlier progress display"
                                                                  : "Progress rows unavailable"),
                 qPrintable(units->item(0, 9)->text()));
        const auto browser_status = window->findChild<QLabel*>("linkedSymbolsCount")->text();
        QVERIFY(!browser_status.contains("Totals may change until the comparison finishes."));
        if (final_browser)
            QVERIFY(window->findChild<QTableView*>("linkedSymbols")->model()->rowCount() >= aliases);
        else {
            QVERIFY2(browser_status.contains("symbols are waiting for scores"), qPrintable(browser_status));
            QVERIFY2(browser_status.contains("Some object rows unavailable"), qPrintable(browser_status));
        }
        QVERIFY(window->findChild<QPlainTextEdit*>("linkedDiffMappedReport")
                    ->toPlainText()
                    .contains("Native diff report:"));
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffMeasures")->item(3, 1)->text() != "pending");
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("linkedDiffSymbolStatus")->text().contains("Entry ↔ Entry"),
                                 15000);
    }
    void early_inventory_is_owned_unscored_bounded_and_uses_exact_unit_bindings()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        const diff::LinkedWorkbenchPaths paths{root / "linked.exe", root / "linked.map", root / "inputs.json"};
        const auto source = diff::capture_linked_workbench(image, paths);
        const auto raw_source = diff::capture_linked_workbench(image, {paths.image, {}, {}});
        auto caller_model = model;
        auto caller_source = source;
        NativeTaskControl control;
        control.progress = [&](const auto& p) {
            if (p.phase == "linked-inventory-owned") {
                caller_model = {};
                caller_source = raw_source;
            }
        };
        const auto snapshot = capture_linked_symbol_inventory(caller_model, caller_source, {}, &control);
        QVERIFY(snapshot->inventory());
        QCOMPARE(snapshot->logical_count(), std::size_t(0));
        QCOMPARE(snapshot->rows().size(), std::size_t(4));
        QCOMPARE(snapshot->units(), QStringList{"unit"});
        const auto selected = snapshot->find("unit", "definition:callee");
        QVERIFY(selected);
        const auto& row = snapshot->rows()[*selected];
        QCOMPARE(row.selector, QString("callee"));
        QCOMPARE(row.name, QString("Callee"));
        QCOMPARE(row.input, QString("actual"));
        QCOMPARE(row.state, QString("pending"));
        QVERIFY(row.details.contains("Defined, no score"));
        QVERIFY(row.details.contains("not compared yet"));
        QVERIFY(row.comparable && row.logical);
        QVERIFY(!row.strict && !row.code && !row.effective_strict && !row.effective_code);
        QVERIFY(!row.original_bytes && !row.linked_bytes && !row.mapping_causes);
        QVERIFY(!snapshot->find("other", "definition:callee"));
        LinkedSymbolModel table;
        table.install(snapshot);
        QCOMPARE(table.index(static_cast<int>(*selected), LinkedSymbolModel::Strict).data().toString(),
                 QString("unavailable"));
        QCOMPARE(table.index(static_cast<int>(*selected), LinkedSymbolModel::OriginalBytes).data().toString(),
                 QString("unavailable"));
        QCOMPARE(table.index(static_cast<int>(*selected), LinkedSymbolModel::OriginalBytes)
                     .data(LinkedSymbolModel::Sort)
                     .toLongLong(),
                 qint64(-1));
        LinkedSymbolFilter filter;
        filter.setSourceModel(&table);
        filter.set_filters({}, {}, "differences", {}, false);
        QCOMPARE(filter.rowCount(), 0);
        filter.set_filters({}, {}, "unknown", {}, false);
        QCOMPARE(filter.rowCount(), 4);
        filter.set_filters("Callee", "unit", "pending", "code", false);
        QCOMPARE(filter.rowCount(), 1);
        LinkedInventoryLimits limits;
        limits.rows = 0;
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_inventory(model, source, limits));
        limits = {};
        limits.rows = 1;
        QVERIFY_THROWS_EXCEPTION(ExportLimitError, capture_linked_symbol_inventory(model, source, limits));
        limits = {};
        limits.retained_bytes = 65535;
        QVERIFY_THROWS_EXCEPTION(ExportLimitError, capture_linked_symbol_inventory(model, source, limits));
        limits = {};
        limits.work = 1;
        QVERIFY_THROWS_EXCEPTION(ExportLimitError, capture_linked_symbol_inventory(model, source, limits));
        const auto flat = ProjectReadView::retain(ProjectRevision(load_project_snapshot(root / "project")));
        QVERIFY(!flat.contributions().has_id_index());
        const auto flat_snapshot = capture_linked_symbol_inventory(flat, source);
        QCOMPARE(flat_snapshot->rows().size(), snapshot->rows().size());
        limits = {};
        limits.work = 25;
        QCOMPARE(capture_linked_symbol_inventory(model, source, limits)->rows().size(), snapshot->rows().size());
        // The flat rows keep no ID index, but the project's index answers for them, so they cost no more work.
        QVERIFY(flat.fixed_name_index() != nullptr);
        QCOMPARE(capture_linked_symbol_inventory(flat, source, limits)->rows().size(), snapshot->rows().size());
        QCOMPARE(flat.work_stats().legacy_materializations, std::uint64_t(0));
        std::stop_source stop;
        control = {stop.get_token()};
        control.progress = [&](const auto& p) {
            if (p.phase == "linked-inventory-owned")
                stop.request_stop();
        };
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, capture_linked_symbol_inventory(model, source, {}, &control));
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_inventory(ProjectReadView{}, source));
        for (const auto* file : {"linked.exe", "linked.map", "inputs.json", "unit.obj", "original.exe"})
            QVERIFY(std::filesystem::remove(root / file));
        const auto retained = capture_linked_symbol_inventory(model, source);
        QCOMPARE(retained->rows().size(), snapshot->rows().size());
        QVERIFY(retained->find("unit", "definition:entry"));
        const auto unavailable = capture_linked_symbol_inventory(model, raw_source);
        QCOMPARE(unavailable->rows()[0].state, QString("input-unavailable"));
        QVERIFY(unavailable->rows()[0].details.contains("This object has no assigned linked input"));
        QCOMPARE(model.work_stats().legacy_materializations, std::uint64_t(0));
    }
    void unit_projection_shares_unchanged_rows_and_rejects_foreign_context()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        auto project = load_project(root / "project");
        project.modules.push_back({"z-later", "Later", "later.obj", "modules/later.toml"});
        const auto owner =
            std::ranges::find_if(project.contributions, [](const auto& c) { return c.id == "bss-owner"; });
        QVERIFY(owner != project.contributions.end());
        owner->module_id = "z-later";
        save_project_new(project, root / "two-project");
        const auto mapping = load_project_read_view(root / "two-project");
        const auto original = load_pe(root / "original.exe");
        const auto source =
            diff::capture_linked_workbench(original, {root / "linked.exe", root / "linked.map", root / "inputs.json"});
        QVERIFY(source.project_source());
        diff::ProjectReportOptions options;
        options.linked_source = *source.project_source();
        std::vector<diff::ProjectUnitUpdate> packets;
        options.unit_update = [&](diff::ProjectUnitUpdate p) {
            if (p.stage == diff::ProjectUnitStage::Compared)
                packets.push_back(std::move(p));
        };
        const auto final = diff::project_report(mapping, original, options);
        QCOMPARE(packets.size(), std::size_t(2));
        const LinkedSymbolIdentity context{mapping.id(), mapping.digest(), original.sha256(), source.image().sha256()};
        const auto inventory = capture_linked_symbol_inventory(mapping, source);
        QCOMPARE(inventory->units(), (QStringList{"unit", "z-later"}));
        const auto bss = inventory->find("z-later", "definition:bss");
        QVERIFY(bss);
        const auto* bss_row = &inventory->rows()[*bss];
        const auto a =
            capture_linked_symbol_rows(packets[0].json, context, nullptr, LinkedSymbolProjection::UnitProgress);
        QVERIFY(a->provisional());
        QCOMPARE(a->logical_count(), std::size_t(0));
        const auto partial = replace_linked_unit_rows(inventory, a);
        QVERIFY(partial->provisional() && !partial->inventory());
        QCOMPARE(partial->updated_units(), std::size_t(1));
        const auto retained_bss = partial->find("z-later", "definition:bss");
        QVERIFY(retained_bss);
        QCOMPARE(&partial->rows()[*retained_bss], bss_row);
        QCOMPARE(partial->rows()[*retained_bss].state, QString("input-unavailable"));
        const auto entry = partial->find("unit", "definition:entry");
        const auto leaf_entry = a->find("unit", "definition:entry");
        QVERIFY(entry && leaf_entry);
        QCOMPARE(&partial->rows()[*entry], &a->rows()[*leaf_entry]);
        QVERIFY(partial->rows()[*entry].strict.has_value());
        QVERIFY(partial->rows()[*entry].details.contains("This object's result may change until every object is compared."));
        std::size_t count = 0;
        for (const auto& row : partial->rows()) {
            QVERIFY(!row.id.isEmpty());
            ++count;
        }
        QCOMPARE(count, partial->rows().size());
        LinkedSymbolModel model;
        QAbstractItemModelTester tester(&model, QAbstractItemModelTester::FailureReportingMode::QtTest);
        model.install(partial);
        QCOMPARE(model.rowCount(), static_cast<int>(partial->rows().size()));
        const auto b =
            capture_linked_symbol_rows(packets[1].json, context, nullptr, LinkedSymbolProjection::UnitProgress);
        const auto both = replace_linked_unit_rows(partial, b);
        QCOMPARE(both->updated_units(), std::size_t(2));
        const auto retained_entry = both->find("unit", "definition:entry");
        QVERIFY(retained_entry);
        QCOMPARE(&both->rows()[*retained_entry], &a->rows()[*leaf_entry]);
        QSignalSpy model_resets(&model, &QAbstractItemModel::modelReset);
        QSignalSpy removed(&model, &QAbstractItemModel::rowsRemoved);
        QSignalSpy inserted(&model, &QAbstractItemModel::rowsInserted);
        QPersistentModelIndex persistent(model.index(static_cast<int>(*entry), LinkedSymbolModel::Name));
        model.install(both);
        QCOMPARE(model_resets.count(), 0);
        QCOMPARE(removed.count(), 1);
        QCOMPARE(inserted.count(), 1);
        QVERIFY(persistent.isValid());
        QCOMPARE(persistent.data().toString(), QString("Entry"));
        const auto later_first = replace_linked_unit_rows(inventory, b);
        model.install(later_first);
        const auto later_row = later_first->find("z-later", "definition:bss");
        QVERIFY(later_row);
        QPersistentModelIndex shifted(model.index(static_cast<int>(*later_row), LinkedSymbolModel::Name));
        const auto earlier_second = replace_linked_unit_rows(later_first, a);
        model_resets.clear();
        model.install(earlier_second);
        QCOMPARE(model_resets.count(), 0);
        QVERIFY(shifted.isValid());
        QCOMPARE(shifted.data().toString(), QString("Bss"));
        const auto report = capture_linked_symbol_rows(final.json, context);
        QVERIFY(!report->provisional() && !report->inventory());
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_rows(packets[0].json, context));
        QVERIFY_THROWS_EXCEPTION(ExportLimitError,
                                 capture_linked_symbol_rows(std::string(8 * 1024 * 1024 + 1, ' '), context, nullptr,
                                                            LinkedSymbolProjection::UnitProgress));
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_rows(packets[0].json, context, nullptr,
                                                                             static_cast<LinkedSymbolProjection>(99)));
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_rows(final.json, context, nullptr,
                                                                             LinkedSymbolProjection::UnitProgress));
        QVERIFY_THROWS_EXCEPTION(ValidationError, replace_linked_unit_rows(report, a));
        QVERIFY_THROWS_EXCEPTION(ValidationError, replace_linked_unit_rows(a, a));
        auto document = QJsonDocument::fromJson(QByteArray::fromStdString(packets[0].json)).object();
        document["threshold_ready"] = true;
        QVERIFY_THROWS_EXCEPTION(ValidationError,
                                 capture_linked_symbol_rows(QJsonDocument(document).toJson().toStdString(), context,
                                                            nullptr, LinkedSymbolProjection::UnitProgress));
        document["threshold_ready"] = false;
        document["unit_index"] = 1;
        document["completed_units"] = 2;
        const auto reordered = capture_linked_symbol_rows(QJsonDocument(document).toJson().toStdString(), context,
                                                          nullptr, LinkedSymbolProjection::UnitProgress);
        QVERIFY_THROWS_EXCEPTION(ValidationError, replace_linked_unit_rows(inventory, reordered));
        document = QJsonDocument::fromJson(QByteArray::fromStdString(packets[0].json)).object();
        auto foreign = context;
        foreign.project = "another";
        auto identity = document["project"].toObject();
        identity["id"] = "another";
        document["project"] = identity;
        const auto other = capture_linked_symbol_rows(QJsonDocument(document).toJson().toStdString(), foreign, nullptr,
                                                      LinkedSymbolProjection::UnitProgress);
        QVERIFY_THROWS_EXCEPTION(ValidationError, replace_linked_unit_rows(inventory, other));
        std::stop_source stop;
        NativeTaskControl control{stop.get_token()};
        control.progress = [&](const auto& p) {
            if (p.phase == "linked-unit-browser-ready")
                stop.request_stop();
        };
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, replace_linked_unit_rows(inventory, a, &control));
        auto caller_prior = inventory, caller_update = a;
        control = {};
        control.progress = [&](const auto&) {
            caller_prior.reset();
            caller_update.reset();
        };
        const auto owned = replace_linked_unit_rows(caller_prior, caller_update, &control);
        QVERIFY(owned->find("unit", "definition:entry"));
        QCOMPARE(mapping.work_stats().legacy_materializations, std::uint64_t(0));
    }
    // The page reads the symbol rows and the To do list from the report's tree. They are what the report's text
    // gave, also for values the text writes differently: bytes that are not UTF-8, numbers that are not finite,
    // whole numbers kept signed and fractions that are whole.
    void a_report_tree_gives_the_rows_and_to_do_its_text_gives()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        const auto mapping = load_project_read_view(root / "project");
        const auto original = load_pe(root / "original.exe");
        const auto source =
            diff::capture_linked_workbench(original, {root / "linked.exe", root / "linked.map", root / "inputs.json"});
        QVERIFY(source.project_source());
        diff::ProjectReportOptions options;
        options.linked_source = *source.project_source();
        const auto text = diff::project_report(mapping, original, options);
        options.keep_document = true;
        const auto tree = diff::project_report(mapping, original, options);
        QVERIFY(tree.document && tree.json.empty() && !text.document);
        QVERIFY(diff::report_json::dump(*tree.document, 2, "\n") == text.json);
        const LinkedSymbolIdentity context{mapping.id(), mapping.digest(), original.sha256(), source.image().sha256()};
        const auto number = [](const auto& n) {
            if constexpr (std::is_floating_point_v<std::remove_cvref_t<decltype(*n)>>)
                return n ? QString::number(*n, 'g', 17) : QString("none");
            else
                return n ? QString::number(*n) : QString("none");
        };
        const auto rows = [&](const auto& read) {
            try {
                const auto snapshot = read();
                QString out = QString::number(snapshot->logical_count()) + '|' + snapshot->units().join(',') + '\n';
                for (const auto& r : snapshot->rows())
                    out += QStringList{r.id, r.unit, r.name, r.base_name, r.selector, r.input, r.state, r.kind,
                                       r.disposition, r.details, number(r.strict), number(r.code),
                                       number(r.effective_strict), number(r.effective_code), number(r.original_rva),
                                       number(r.linked_rva), number(r.rva_delta), number(r.declared_size_delta),
                                       r.start_order, QString::number(r.layout_difference),
                                       QString::number(r.order_difference), number(r.original_bytes),
                                       number(r.linked_bytes), number(r.mapping_causes), QString::number(r.logical),
                                       QString::number(r.comparable), QString::number(r.paired_by_links),
                                       r.function_storage_owner, r.function_storage_owner_name}
                               .join('|') +
                           '\n';
                return out;
            } catch (const std::exception& error) {
                return QString("refused: ") + error.what();
            }
        };
        const auto todo = [&](const auto& read) {
            try {
                const diff::LinkedTodoSymbols symbols = read();
                QString out = number(symbols.code_percent) + '|' + number(symbols.exact_percent) + '|' +
                              number(symbols.functions) + '|' + number(symbols.functions_at_100) + '\n';
                for (const auto& r : symbols.rows)
                    out += QStringList{QString::fromStdString(r.id), QString::fromStdString(r.name),
                                       QString::fromStdString(r.unit), QString::fromStdString(r.kind),
                                       QString::fromStdString(r.state), QString::fromStdString(r.input),
                                       number(r.target_rva), number(r.base_rva), number(r.base_file_offset),
                                       QString::number(r.target_bytes), QString::number(r.base_bytes),
                                       number(r.strict), QString::number(r.own), QString::number(r.linked),
                                       QString::number(r.padding)}
                               .join('|') +
                           '\n';
                return out;
            } catch (const std::exception& error) {
                return QString("refused: ") + error.what();
            }
        };
        // Each reader on the tree and on the text that tree writes.
        const auto same = [&](const nlohmann::json& document, std::optional<bool> rows_read) {
            diff::ProjectReport kept, written;
            kept.document = document;
            written.json = diff::report_json::dump(document, 2, "\n");
            const auto from_tree = rows([&] { return capture_linked_symbol_rows(kept, context); });
            const auto from_text = rows([&] { return capture_linked_symbol_rows(written, context); });
            QCOMPARE(from_tree, from_text);
            if (rows_read)
                QVERIFY2(!from_tree.startsWith("refused") == *rows_read, qPrintable(from_tree.left(300)));
            // The CLI reads the text.
            QCOMPARE(todo([&] { return diff::linked_todo_symbols(kept); }),
                     todo([&] { return diff::linked_todo_symbols(written.json); }));
        };
        const auto& report = *tree.document;
        QVERIFY(report.at("symbols").size() > 1);
        same(report, true);
        if (QTest::currentTestFailed())
            return;
        auto changed = report;
        auto& first = changed["symbols"][0];
        first["name"] = std::string("Entry\xff\xfe tail \xc3");
        first["base_name"] = std::string("\xe2\x82");
        first["strict_percent"] = std::numeric_limits<double>::quiet_NaN();
        first["code_only_percent"] = std::numeric_limits<double>::infinity();
        first["target_rva"] = std::int64_t{0x1000};
        first["base_rva"] = 4096.0;
        first["coverage_base_bytes"] = std::int64_t{12};
        first["target_bytes"] = std::int64_t{17};
        first["base_file_offset"] = std::int64_t{-4};
        first["mapping_causes"] = 3.0;
        first["data_measures"] = {{"value_bytes", std::int64_t{4}}, {"equal_fields", 2.0}};
        changed["measured"]["match_percent"] = std::numeric_limits<double>::infinity();
        changed["measured"]["functions"] = std::int64_t{3};
        changed["units"][0]["name"] = std::string("unit\x80");
        same(changed, true);
        if (QTest::currentTestFailed())
            return;
        // The same refusals, for the same reasons.
        for (const auto& [key, value] :
             std::vector<std::pair<const char*, nlohmann::json>>{
                 {"mapping_causes", std::numeric_limits<std::uint64_t>::max()},
                 {"mapping_causes", 2.5},
                 {"mapping_causes", -1.0},
                 {"coverage_target_bytes", std::numeric_limits<double>::quiet_NaN()},
                 {"strict_percent", 100.5},
                 {"count_symbol", std::numeric_limits<double>::infinity()},
                 {"id", std::string("\xff")}}) {
            auto refused = report;
            refused["symbols"][0][key] = value;
            same(refused, std::string_view(key) == "id" ? std::nullopt : std::optional(false));
            if (QTest::currentTestFailed())
                return;
        }
    }
    void early_inventory_keeps_folded_emissions_separate_from_the_shared_body()
    {
        try {
            QTemporaryDir temp;
            QVERIFY(temp.isValid());
            const auto root = native_path(temp.path()) / "case";
            prepare(root);
            auto project = load_project(root / "project");
            project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
            project.comparison_units = {{"fold-a", "unit", "A", "unit.obj", "a", {}, {}},
                                        {"fold-b", "other", "B", "other.obj", "b", {}, {}}};
            project.fold_groups = {
                {"group", "entry", "entry-code", Rva{0x1000}, 17, "inventory-proof", "inventory-source:1", {}}};
            project.fold_members = {
                {"member-a", "group", "decl:a", "_Same", "a", SymbolBinding::Local, 17, NameEvidence::Documented,
                 DeclarationStatus::Reviewed, "inventory-proof", "inventory-source:1"},
                {"member-b", "group", "decl:b", "_Same", "b", SymbolBinding::Local, 17, NameEvidence::Documented,
                 DeclarationStatus::Reviewed, "inventory-proof", "inventory-source:1"}};
            project.fold_emissions = {{"emission-a", "member-a", "fold-a", {}, true, true, "inventory-source:1"},
                                      {"emission-b", "member-b", "fold-b", {}, true, true, "inventory-source:1"}};
            project.extra_tables = {{"sources.csv",
                                     {"id", "label", "sha256", "records"},
                                     {{"inventory-source", "Synthetic fold roles", sha256("roles"), "1"}}},
                                    {"evidence/idrange-00000000-100000000.csv",
                                     {"id", "kind", "entity", "source", "record", "detail"},
                                     {{"inventory-proof", "fold-correspondence", "entry", "inventory-source", "1",
                                       "Synthetic declarations"}}}};
            save_project_new(project, root / "folded");
            const auto model = load_project_read_view(root / "folded");
            const auto image = load_pe(root / "original.exe");
            const auto source = diff::capture_linked_workbench(image, {root / "linked.exe", {}, {}});
            const auto snapshot = capture_linked_symbol_inventory(model, source);
            QVERIFY(!snapshot->find("fold-a", "definition:entry"));
            const auto a = snapshot->find("fold-a", "definition:emission-a");
            const auto b = snapshot->find("fold-b", "definition:emission-b");
            QVERIFY(a && b);
            QCOMPARE(snapshot->rows()[*a].name, QString("_Same"));
            QCOMPARE(snapshot->rows()[*b].name, QString("_Same"));
            QCOMPARE(snapshot->rows()[*a].selector, QString("emission-a"));
            QCOMPARE(snapshot->rows()[*b].selector, QString("emission-b"));
            QVERIFY(snapshot->rows()[*a].input.isEmpty() && snapshot->rows()[*b].input.isEmpty());
            QCOMPARE(snapshot->units(), (QStringList{"fold-a", "fold-b"}));
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
    }
    void optional_artifact_failures_keep_raw_results_and_are_cached_until_refresh()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        testing::PdbDiffFixture::write(root / "bad.map", std::vector<std::byte>{std::byte{0}});
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root, false);
        window.open_inputs(path(root / "linked.exe"), path(root / "bad.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        auto* artifacts = window->findChild<QTableWidget*>("linkedDiffArtifacts");
        QCOMPARE(artifacts->rowCount(), 4);
        QCOMPARE(artifacts->item(1, 1)->text(), QString("refused"));
        QCOMPARE(artifacts->item(2, 1)->text(), QString("blocked"));
        QVERIFY(artifacts->item(2, 3)->text().contains("not read"));
        QVERIFY(status->text().contains("Optional inputs unavailable"));
        QCOMPARE(measures->item(0, 1)->text(), QString("different"));
        QCOMPARE(measures->item(3, 1)->text(), QString("unavailable"));
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffHeaders")->rowCount() > 0);
        QVERIFY(window->findChild<QComboBox*>("linkedDiffInput")->count() == 0);
        const auto raw = measures->item(0, 2)->text();
        const auto refusal = artifacts->item(1, 3)->text();
        testing::PdbDiffFixture::write(root / "bad.map", read_binary(root / "linked.map"));
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QCOMPARE(artifacts->item(1, 1)->text(), QString("refused"));
        QCOMPARE(artifacts->item(1, 3)->text(), refusal);
        QCOMPARE(measures->item(0, 2)->text(), raw);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && artifacts->item(1, 1)->text() == "read",
                                 15000);
        QCOMPARE(artifacts->item(2, 1)->text(), QString("read"));
        QVERIFY(window->findChild<QComboBox*>("linkedDiffInput")->count() == 1);
        const auto bad = std::vector<std::byte>{std::byte{'{'}};
        testing::PdbDiffFixture::write(root / "inputs.json", bad);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && artifacts->item(2, 1)->text() == "refused",
                                 15000);
        QCOMPARE(artifacts->item(1, 1)->text(), QString("read"));
        QCOMPARE(measures->item(0, 2)->text(), raw);
        QCOMPARE(measures->item(3, 1)->text(), QString("unavailable"));
        window.open_inputs(path(root / "linked.exe"), {}, path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && artifacts->item(2, 1)->text() == "blocked",
                                 15000);
        QCOMPARE(artifacts->item(1, 1)->text(), QString("not selected"));
        QCOMPARE(measures->item(0, 2)->text(), raw);
    }
    void symbol_mask_findings_remain_visible_without_optional_evidence()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        DiffMask original;
        original.id = "original-symbol";
        original.image_sha256 = sha256(read_binary(root / "original.exe"));
        original.unit = "unit";
        original.symbol = "entry";
        original.size = 1;
        original.note = "Synthetic original symbol byte";
        auto settings = with_diff_mask(mapper.session().info().diff_configuration, original);
        auto linked = original;
        linked.id = "linked-symbol";
        linked.image_sha256 = sha256(read_binary(root / "linked.exe"));
        linked.side = DiffMaskSide::Base;
        linked.note = "Synthetic unavailable linked symbol byte";
        settings = with_diff_mask(settings, linked);
        mapper.session().update_diff_configuration(settings, mapper.session().info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        auto window = open(mapper, root, false);
        window.open_inputs(path(root / "linked.exe"), path(root / "missing.map"), path(root / "inputs.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        QCOMPARE(measures->item(0, 1)->text(), QString("different"));
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffHeaders")->rowCount() > 0);
        auto* findings = window->findChild<QTableWidget*>("linkedDiffRuleFindings");
        bool target_applied = false, base_refused = false;
        for (int row = 0; row < findings->rowCount(); ++row) {
            const auto id = findings->item(row, 0)->text(), side = findings->item(row, 1)->text(),
                       state = findings->item(row, 2)->text();
            target_applied |= id == "Listed: original-symbol" && side == "Original" && state == "applied";
            base_refused |= id == "Listed: linked-symbol" && side == "Linked" && state != "applied";
        }
        QVERIFY(target_applied);
        QVERIFY(base_refused);
        const auto raw = measures->item(0, 2)->text();
        window->findChild<QCheckBox*>("linkedDiffIgnoreMasks")->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QCOMPARE(measures->item(0, 2)->text(), raw);
    }
    void browser_projection_preserves_identity_scores_and_scope_boundaries()
    {
        const LinkedSymbolIdentity expected{"project", "revision", "original", "linked"};
        const auto record = [](QString id, QString unit, QString name, QString symbol, double score, bool logical) {
            return QJsonObject{{"id", id},
                               {"unit_id", unit},
                               {"name", name},
                               {"symbol_id", symbol},
                               {"linked_input_id", "actual-" + unit},
                               {"state", "value-diff"},
                               {"kind", "code"},
                               {"count_symbol", logical},
                               {"strict_percent", score},
                               {"code_only_percent", score},
                               {"coverage_target_bytes", 16},
                               {"coverage_base_bytes", 16},
                               {"disposition", "included"},
                               {"analysis_complete", true},
                               {"extent_confirmed", true},
                               {"placement_matches", true}};
        };
        auto a = record("definition:same-a", "a", "Same", "same-a", 2, true);
        a["mapping_causes"] = 10;
        a["masked_measures"] = QJsonObject{
            {"strict_percent", 100}, {"code_only_percent", 100}, {"target_masked_bytes", 4}, {"base_masked_bytes", 4}};
        a["diagnostics"] = QJsonArray{"<b>Keep & raw</b>"};
        const auto layout = [](quint32 a, quint32 b, int size, bool inverted, int target_group, int base_group) {
            return QJsonObject{{"target", QJsonObject{{"rva", qint64{a}}, {"declared_bytes", 16}}},
                               {"base", QJsonObject{{"rva", qint64{b}}, {"declared_bytes", size}}},
                               {"paired", true},
                               {"rva_delta", qint64{b} - a},
                               {"declared_size_delta", size - 16},
                               {"size_equal", size == 16},
                               {"relative_order", QJsonObject{{"scope", "selected-paired-inventory"},
                                                              {"inverted", inverted},
                                                              {"start_ties_changed", false},
                                                              {"target_start_group", target_group},
                                                              {"base_start_group", base_group}}}};
        };
        a["linked_layout"] = layout(0x1000, 0x2000, 20, true, 0, 1);
        auto b = record("definition:same-b", "b", "Same", "same-b", 10, true);
        b["linked_layout"] = layout(0x2000, 0x1000, 16, true, 1, 0);
        b["kind"] = "data";
        auto emission = record("definition:emission", "a", QStringLiteral("Fold_\u2192"), "body", 100, true);
        emission["emission_id"] = "emission";
        emission["state"] = "exact";
        emission["linked_layout"] = layout(0x3000, 0x3100, 16, false, 2, 2);
        auto base_only = record("base:17", "a", "BaseOnly", "", 0, true);
        base_only["state"] = "base-only";
        auto scope = record("range:body:0", "a", "Owned bytes", "body", 50, false);
        scope["kind"] = "padding";
        QJsonArray rows{a, b, emission, base_only, scope};
        const QJsonObject doc{{"schema", "diffzilla.diff-report"},
                              {"schema_version", 5},
                              {"mode", "linked"},
                              {"project", QJsonObject{{"id", "project"}, {"project_digest", "revision"}}},
                              {"image", QJsonObject{{"sha256", "original"}}},
                              {"linked_inputs", QJsonObject{{"image_sha256", "linked"}}},
                              {"units", QJsonArray{QJsonObject{{"id", "a"}}, QJsonObject{{"id", "b"}}}},
                              {"symbols", rows}};
        auto payload = QJsonDocument(doc).toJson(QJsonDocument::Compact).toStdString();
        auto identity = expected;
        NativeTaskControl control;
        control.progress = [&](const auto& progress) {
            if (progress.phase == "linked-browser-input-sealed") {
                payload.clear();
                identity.project = "replaced";
            }
        };
        const auto captured = capture_linked_symbol_rows(payload, identity, &control);
        QCOMPARE(captured->rows().size(), std::size_t(5));
        QCOMPARE(captured->logical_count(), std::size_t(4));
        QCOMPARE(captured->rows()[0].strict.value(), 2.0);
        QCOMPARE(captured->rows()[0].effective_strict.value(), 100.0);
        QCOMPARE(captured->rows()[0].state, QString("value-diff"));
        QCOMPARE(captured->rows()[2].selector, QString("emission"));
        QVERIFY(captured->rows()[2].comparable);
        QVERIFY(!captured->rows()[3].comparable);
        QVERIFY(!captured->rows()[4].comparable);
        QCOMPARE(captured->rows()[2].name, QStringLiteral("Fold_\u2192"));
        {
            auto malformed = doc;
            malformed["symbols"] = QJsonArray{17};
            NativeTaskControl quiet;
            QString message;
            try {
                capture_linked_symbol_rows(QJsonDocument(malformed).toJson(QJsonDocument::Compact).toStdString(), expected, &quiet);
            } catch (const ValidationError& error) {
                message = QString::fromUtf8(error.what());
            }
            QVERIFY(message.startsWith("diffzilla hit an internal error."));
            QVERIFY(message.contains("Linked browser record is not an object"));
        }
        {
            // A compiler's number opens what links paired, and with nothing to say which one it is, nothing.
            auto table = record("definition:table", "a", "$T40", "table", 100, true);
            table["pairing_rule"] = "link";
            table["base_name"] = "$T1";
            auto unpaired = record("definition:other", "a", "$T7", "other", 0, true);
            unpaired["numbered_unpaired"] = true;
            auto numbered = doc;
            numbered["symbols"] = QJsonArray{table, unpaired};
            NativeTaskControl quiet;
            const auto rows_of = capture_linked_symbol_rows(QJsonDocument(numbered).toJson(QJsonDocument::Compact).toStdString(), expected, &quiet);
            QVERIFY(rows_of->rows()[0].comparable && rows_of->rows()[0].paired_by_links);
            QCOMPARE(rows_of->rows()[0].base_name, QString("$T1"));
            QVERIFY(!rows_of->rows()[1].comparable && !rows_of->rows()[1].paired_by_links);
        }
        LinkedSymbolModel model;
        model.install(captured);
        LinkedSymbolFilter proxy;
        proxy.setSourceModel(&model);
        QCOMPARE(proxy.rowCount(), 4);
        proxy.sort(LinkedSymbolModel::Strict, Qt::AscendingOrder);
        QCOMPARE(proxy.index(1, LinkedSymbolModel::Strict).data(LinkedSymbolModel::Sort).toDouble(), 2.0);
        QCOMPARE(proxy.index(2, LinkedSymbolModel::Strict).data(LinkedSymbolModel::Sort).toDouble(), 10.0);
        const auto tooltip = model.index(0, 0).data(Qt::ToolTipRole).toString();
        QVERIFY(tooltip.contains("&lt;b&gt;Keep &amp; raw&lt;/b&gt;"));
        QVERIFY(!tooltip.contains("<b>Keep"));
        proxy.set_filters("Same", {}, {}, {}, false);
        QCOMPARE(proxy.rowCount(), 2);
        proxy.set_filters("Same", "b", {}, "data", false);
        QCOMPARE(proxy.rowCount(), 1);
        proxy.set_filters("SAME", {}, {}, {}, false);
        QCOMPARE(proxy.rowCount(), 0);
        proxy.set_filters({}, {}, {}, "padding", true);
        QCOMPARE(proxy.rowCount(), 1);
        proxy.set_filters({}, {}, {}, "padding", false);
        QCOMPARE(proxy.rowCount(), 0);
        proxy.set_filters({}, {}, "exact", {}, true);
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(model.index(0, LinkedSymbolModel::OriginalRva).data().toString(), QString("0x1000"));
        QCOMPARE(model.index(0, LinkedSymbolModel::LinkedRva).data().toString(), QString("0x2000"));
        QCOMPARE(model.index(0, LinkedSymbolModel::RvaDelta).data().toString(), QString("+4096"));
        QCOMPARE(model.index(0, LinkedSymbolModel::DeclaredSizeDelta).data().toString(), QString("+4"));
        QVERIFY(model.headerData(LinkedSymbolModel::OriginalRva, Qt::Horizontal, Qt::ToolTipRole)
                    .toString()
                    .contains("addresses and sizes recorded in the PE images"));
        QCOMPARE(model.index(0, LinkedSymbolModel::OriginalBytes).data().toString(), QString("16"));
        QCOMPARE(model.index(2, LinkedSymbolModel::State).data().toString(), QString("exact"));
        proxy.set_filters({}, {}, "layout-differences", {}, false);
        QCOMPARE(proxy.rowCount(), 3);
        proxy.sort(LinkedSymbolModel::RvaDelta, Qt::AscendingOrder);
        QCOMPARE(proxy.index(0, LinkedSymbolModel::RvaDelta).data(LinkedSymbolModel::Sort).toLongLong(), qint64{-4096});
        QCOMPARE(proxy.index(1, LinkedSymbolModel::RvaDelta).data(LinkedSymbolModel::Sort).toLongLong(), qint64{256});
        const auto layout_shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!layout_shots.isEmpty()) {
            QVERIFY(QDir().mkpath(layout_shots));
            QTableView view;
            view.setModel(&proxy);
            for (int column = 0; column < LinkedSymbolModel::OriginalRva; ++column)
                if (column != LinkedSymbolModel::Name && column != LinkedSymbolModel::Strict &&
                    column != LinkedSymbolModel::State)
                    view.hideColumn(column);
            view.resize(1300, 250);
            view.resizeColumnsToContents();
            view.setColumnWidth(LinkedSymbolModel::Name, 180);
            view.show();
            QVERIFY(view.grab().save(layout_shots + "/linked-symbol-layout.png"));
        }
        proxy.set_filters({}, {}, "layout-order", {}, false);
        QCOMPARE(proxy.rowCount(), 2);
        payload = QJsonDocument(doc).toJson(QJsonDocument::Compact).toStdString();
        auto bad = doc;
        auto bad_delta = a;
        auto inconsistent = a["linked_layout"].toObject();
        inconsistent["rva_delta"] = 0;
        bad_delta["linked_layout"] = inconsistent;
        bad["symbols"] = QJsonArray{bad_delta};
        QVERIFY_THROWS_EXCEPTION(
            ValidationError,
            capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected));
        bad = doc;
        auto repeated = rows;
        repeated.append(a);
        bad["symbols"] = repeated;
        QVERIFY_THROWS_EXCEPTION(
            ValidationError,
            capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected));
        auto different_unit = a;
        different_unit["unit_id"] = "b";
        repeated = rows;
        repeated.append(different_unit);
        bad["symbols"] = repeated;
        QCOMPARE(capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected)
                     ->rows()
                     .size(),
                 std::size_t(6));
        bad = doc;
        bad["mode"] = "unit";
        QVERIFY_THROWS_EXCEPTION(
            ValidationError,
            capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected));
        identity = expected;
        identity.linked = "other";
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_rows(payload, identity));
        QVERIFY_THROWS_EXCEPTION(ValidationError, capture_linked_symbol_rows("{", expected));
        bad = doc;
        auto absent_counts = a;
        absent_counts.remove("coverage_target_bytes");
        bad["symbols"] = QJsonArray{absent_counts};
        QVERIFY_THROWS_EXCEPTION(
            ValidationError,
            capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected));
        auto long_selector = a;
        const auto selector = QString(4096, QLatin1Char('x')) + "-callee";
        long_selector["id"] = "definition:" + selector;
        long_selector["symbol_id"] = selector;
        bad["symbols"] = QJsonArray{long_selector};
        const auto complete_selector =
            capture_linked_symbol_rows(QJsonDocument(bad).toJson(QJsonDocument::Compact).toStdString(), expected);
        QCOMPARE(complete_selector->rows()[0].selector, selector);
        QVERIFY(complete_selector->rows()[0].comparable);
        std::stop_source stop;
        control = {stop.get_token()};
        control.progress = [&](const auto& p) {
            if (p.phase == "linked-browser-input-sealed")
                stop.request_stop();
        };
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, capture_linked_symbol_rows(payload, expected, &control));
        // Only a single unit's progress update has a fixed size. A whole report is as large as the project.
        QVERIFY_THROWS_EXCEPTION(ExportLimitError,
                                 capture_linked_symbol_rows(std::string(8 * 1024 * 1024 + 1, ' '), expected, nullptr,
                                                            LinkedSymbolProjection::UnitProgress));
    }
    void symbol_browser_selects_exact_bindings_without_output_reads_or_saved_pairs()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        auto window = open(mapper, root);
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffTarget")->text(), QString("entry"));
        window->findChild<QTabWidget*>()->setCurrentIndex(2);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        auto* query = window->findChild<QLineEdit*>("linkedSymbolsSearch");
        auto* units = window->findChild<QComboBox*>("linkedSymbolsUnit");
        auto* counts = window->findChild<QLabel*>("linkedSymbolsCount");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QVERIFY(browser && query && units && counts);
        QVERIFY2(browser->model()->rowCount() >= 4, qPrintable(counts->text()));
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        base->setText("NotAnAutomaticPair");
        query->setText("Callee");
        QTRY_COMPARE(browser->model()->rowCount(), 1);
        QTRY_COMPARE(browser->model()->index(0, LinkedSymbolModel::Name).data().toString(), QString("Callee"));
        browser->setCurrentIndex(browser->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Callee ↔ Callee"), 15000);
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffTarget")->text(), QString("callee"));
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffUnit")->text(), QString("unit"));
        QCOMPARE(window->findChild<QComboBox*>("linkedDiffInput")->currentData().toString(), QString("actual"));
        QVERIFY(base->text().isEmpty());
        query->setText("Data");
        QTRY_COMPARE(browser->model()->index(0, LinkedSymbolModel::Name).data().toString(), QString("Data"));
        browser->setCurrentIndex(browser->model()->index(0, 0)); // Starts a delayed preview.
        mapper.activate_symbol("entry", Rva{0x1000});            // This newer explicit navigation must win.
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Entry ↔ Entry"), 5000);
        QTest::qWait(200);
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffTarget")->text(), QString("entry"));
        query->setText("Callee");
        QTRY_COMPARE(browser->model()->index(0, LinkedSymbolModel::Name).data().toString(), QString("Callee"));
        browser->setCurrentIndex(browser->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Callee ↔ Callee"), 5000);
        QVERIFY(!mapper.session().info().dirty);
        auto* compare_action=window->findChild<QAction*>("linkedSymbolsCompareAction");QVERIFY(compare_action && compare_action->isEnabled());
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        testing::reachability::EffectReceipt compare_effect(compare_action);
        compare_action->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(window->findChild<QLineEdit*>("linkedDiffTarget")->text(),QString("callee"),15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Callee \u2194 Callee"),15000);
        compare_effect.write("Compared the selected exact callee binding on both sides.");
        auto* show = window->findChild<QPushButton*>("linkedSymbolsShowOriginal");
        QVERIFY(show->isEnabled());
        show->click();
        QTRY_COMPARE(mapper.session().page().requested.value, std::uint32_t{0x1180});
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffTarget")->text(), QString("callee"));
        for (const auto* name : {"linked.exe", "linked.map", "inputs.json", "unit.obj"})
            std::filesystem::rename(root / name, root / (std::string(name) + ".parked"));
        query->setText("Data");
        QVERIFY(!window->findChild<QPushButton*>("linkedSymbolsCompare")->isEnabled());
        QVERIFY(!show->isEnabled());
        QTest::keyClick(query, Qt::Key_Return);
        QCOMPARE(browser->model()->rowCount(), 1);
        QCOMPARE(browser->model()->index(0, LinkedSymbolModel::Name).data().toString(), QString("Data"));
        QTRY_VERIFY2_WITH_TIMEOUT(symbol->text().contains("Data ↔ Data") || symbol->text().startsWith("Unavailable:"),
                                  qPrintable(symbol->text() + "\n" +
                                             window->findChild<QPlainTextEdit*>("linkedSymbolsDetails")->toPlainText()),
                                  5000);
        QVERIFY2(symbol->text().contains("Data ↔ Data"),
                 qPrintable(symbol->text() + "\n" +
                            window->findChild<QPlainTextEdit*>("linkedSymbolsDetails")->toPlainText()));
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffTarget")->text(), QString("data"));
        units->setCurrentIndex(units->findData("unit"));
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QCOMPARE(query->text(), QString("Data"));
        QCOMPARE(units->currentData().toString(), QString("unit"));
        QCOMPARE(browser->model()->rowCount(), 1);
        activation(Qt::ApplicationInactive);
        browser->setCurrentIndex(browser->model()->index(0, 0));
        QVERIFY(!window->findChild<QPushButton*>("linkedSymbolsCompare")->isEnabled());
        QVERIFY(!window->findChild<QPushButton*>("linkedSymbolsShowOriginal")->isEnabled());
        QVERIFY(counts->text().startsWith("Scores out of date."));
    }
    void original_call_inspection_preserves_bytes_and_visits_both_addresses_data()
    {
        QTest::addColumn<int>("source_index");
        QTest::addColumn<bool>("candidate");
        QTest::newRow("applied-call-target") << 0 << false;
        QTest::newRow("saved-jump-destination") << 1 << false;
        QTest::newRow("candidate-call-target") << 0 << true;
        QTest::newRow("candidate-jump-destination") << 1 << true;
    }
    void original_call_inspection_preserves_bytes_and_visits_both_addresses()
    {
        QFETCH(int, source_index);
        QFETCH(bool, candidate);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        if (candidate) prepare_candidate(root);
        else prepare(root, true);
        MainWindow mapper;
        mapper.open_project(path(root / (candidate ? "candidate-project" : "project")), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{candidate ? 0x1080u : 0x1000u});
        auto window = open(mapper, root);
        window->findChild<QTabWidget*>()->setCurrentIndex(2);
        window->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(false);
        auto* status = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        auto* overall = window->findChild<QLabel*>("linkedDiffStatus");
        auto* source = window->findChild<QComboBox*>("linkedDiffSource");
        auto* view = window->findChild<FunctionDiffView*>("linkedSymbolView");
        auto* rows = window->findChild<QTableView*>("linkedDiffRows");
        QVERIFY(status && overall && source && view && rows);
        QTRY_VERIFY2_WITH_TIMEOUT(overall->text().startsWith("Ready: applied"), qPrintable(overall->text()), 15000);
        source->setCurrentIndex(source_index);
        activation(Qt::ApplicationActive);
        QTRY_VERIFY2_WITH_TIMEOUT(overall->text().startsWith(source_index ? "Ready: saved" : "Ready: applied"),
                                  qPrintable(overall->text()), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Entry ↔ Entry") && view->row_count() > 0, 15000);
        int row = -1;
        for (int i = 0; i < view->row_count(); ++i) {
            const auto& target = view->projected_rows()[static_cast<std::size_t>(i)].target;
            if (target && target->offset == 5) row = i;
        }
        QVERIFY(row >= 0);
        view->select_row(row);
        const auto original = rows->model()->index(row, 0).data().toString();
        const auto rebuilt = rows->model()->index(row, 1).data().toString();
        const auto change = view->projected_rows()[static_cast<std::size_t>(row)].change;
        const auto score = status->text();
        const auto stub_va = candidate ? "0x401003" : "0x401040";
        QVERIFY2(original.section('\n', 0, 0).contains(stub_va) && rebuilt.contains("Callee"), qPrintable(original + " / " + rebuilt));
        QCOMPARE(original.contains('\n'), candidate);
        QVERIFY(change != diff::Change::Equal);
        if (candidate) {
            QCOMPARE(original.section('\n', 1), QStringLiteral("0x401003 → 0x401190  OriginalBody"));
            QCOMPARE(rows->rowHeight(row), ui::diff_call_row_height);
            const auto left_rect = rows->visualRect(rows->model()->index(row, 0));
            const auto right_rect = rows->visualRect(rows->model()->index(row, 1));
            QCOMPARE(left_rect.top(), right_rect.top());
            QCOMPARE(left_rect.height(), right_rect.height());
            QVERIFY(!rebuilt.contains("OriginalBody"));
        }
        auto* inspect = view->call_target_action();
        QVERIFY(inspect);
        inspect->trigger();
        QPointer<QMessageBox> details = view->findChild<QMessageBox*>("originalCallTargetInspection");
        QVERIFY(details);
        QVERIFY(details->text().contains(stub_va));
        QVERIFY(details->text().contains(candidate ? "OriginalBody (0x401190)" : "Callee (0x401180)"));
        QCOMPARE(details->informativeText().contains("Candidate incremental-link table:"), candidate);
        if (candidate) QVERIFY(details->informativeText().contains("does not confirm the other side's destination"));
        auto* jump = details->findChild<QPushButton*>(source_index ? "showOriginalJumpDestination" : "showOriginalCallTarget");
        QVERIFY(jump);
        jump->click();
        const auto expected = candidate ? (source_index ? 0x1190u : 0x1003u) : (source_index ? 0x1180u : 0x1040u);
        QTRY_COMPARE(mapper.session().page().requested.value, expected);
        QTRY_VERIFY(!details);
        QCOMPARE(rows->model()->index(row, 0).data().toString(), original);
        QCOMPARE(rows->model()->index(row, 1).data().toString(), rebuilt);
        QCOMPARE(view->projected_rows()[static_cast<std::size_t>(row)].change, change);
        QCOMPARE(status->text(), score);
        QVERIFY(!mapper.session().info().dirty);
    }
    void incremental_link_rows_refresh_names_and_image_without_rescoring()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        auto frame = candidate_function_frame(root);
        const auto target = frame.original;
        const auto image = frame.image;
        const auto result = frame.result;
        QVERIFY(diff::strict_score(*result) && *diff::strict_score(*result) < 100);
        const auto bytes_equal = result->equal_bytes;
        FunctionDiffHost host;
        host.is_current = []{ return true; };
        FunctionDiffView view(host, nullptr);
        auto* rows = view.findChild<QTableView*>("diffRows");
        QVERIFY(rows);
        rows->setFixedHeight(ui::diff_call_row_height + ui::diff_row_height);
        view.resize(1100, 400);
        view.show();
        view.install(frame, true);
        const auto call = std::ranges::find_if(view.projected_rows(), [](const auto& row) { return row.target && row.target->offset == 5; });
        QVERIFY(call != view.projected_rows().end());
        const auto at = static_cast<int>(call - view.projected_rows().begin());
        const auto original = [&]{ return rows->model()->index(at, 0).data().toString(); };
        view.select_row(at);
        rows->scrollTo(rows->model()->index(at, 0), QAbstractItemView::PositionAtTop);
        const auto scroll = rows->verticalScrollBar()->value();
        const auto row_y = rows->visualRect(view.selection()).top();
        QVERIFY(scroll > 0);
        QCOMPARE(view.rendered_result(), result);
        QCOMPARE(result->equal_bytes, bytes_equal);
        QVERIFY(original().contains("OriginalBody"));
        const auto first_line = original().section('\n', 0, 0);
        view.copy_row();
        QVERIFY(!QApplication::clipboard()->text().contains("OriginalBody"));
        const auto original_bottom = rows->visualRect(rows->model()->index(at, 0));
        QVERIFY(!static_cast<DiffDelegate*>(rows->itemDelegate())->token_at(rows->model()->index(at, 0),
            QPoint(original_bottom.center().x(), original_bottom.bottom())));
        for (int row = 0; row < rows->model()->rowCount(); ++row)
            QCOMPARE(rows->rowHeight(row), row == at ? ui::diff_call_row_height : ui::diff_row_height);
        auto project = load_project(root / "candidate-project");
        auto body = std::ranges::find(project.symbols, "body", &ProjectSymbol::id);
        QVERIFY(body != project.symbols.end());
        body->name = "RenamedBody";
        save_project_new(project, root / "renamed");
        frame.revision = load_project_read_view(root / "renamed");
        view.install(frame, true);
        QCOMPARE(view.selection().row(), at);
        QCOMPARE(rows->verticalScrollBar()->value(), scroll);
        QCOMPARE(rows->visualRect(view.selection()).top(), row_y);
        QCOMPARE(original().section('\n', 0, 0), first_line);
        QVERIFY(original().contains("RenamedBody"));
        auto extended = frame;
        auto edited = std::make_shared<diff::SymbolInput>(*frame.yours);
        edited->bytes.insert(edited->bytes.begin(), 16, std::byte{0x43}); // inc ebx, before all paired instructions
        edited->size += 16;
        extended.yours = edited;
        extended.result = std::make_shared<const diff::Result>(diff::compare(*target, *edited));
        view.install(extended, true);
        QVERIFY(view.selection().row() > at);
        QCOMPARE(view.projected_rows()[view.selection().row()].target->offset, 5u);
        QVERIFY(rows->viewport()->rect().contains(rows->visualRect(view.selection())));
        QVERIFY(rows->verticalScrollBar()->value() > scroll);
        view.install(frame, true);
        QCOMPARE(view.selection().row(), at);
        QVERIFY(rows->viewport()->rect().contains(rows->visualRect(view.selection())));
        auto other = *body;
        other.id = "ambiguous";
        other.name = "OtherName";
        project.symbols.push_back(std::move(other));
        save_project_new(project, root / "ambiguous");
        frame.revision = load_project_read_view(root / "ambiguous");
        view.install(frame, true);
        QCOMPARE(original().section('\n', 1), QStringLiteral("0x401003 → 0x401190"));
        auto altered_display = std::make_shared<diff::SymbolInput>(*target);
        altered_display->bytes[6] ^= std::byte{1};
        frame.original = altered_display;
        view.install(frame, true);
        QCOMPARE(original(), first_line);
        QCOMPARE(rows->rowHeight(at), ui::diff_row_height);
        frame.original = target;
        auto raw = read_binary(root / "original.exe");
        raw[0x200] = std::byte{0xc3};
        frame.image = std::make_shared<const PeImage>(parse_pe(std::move(raw)));
        view.install(frame, true); // Image does not match the revision.
        QCOMPARE(original(), first_line);
        project.image.sha256 = frame.image->sha256();
        save_project_new(project, root / "new-image");
        frame.revision = load_project_read_view(root / "new-image");
        view.install(frame, true); // The new image matches, but there is no candidate.
        QCOMPARE(original(), first_line);
        QCOMPARE(rows->rowHeight(at), ui::diff_row_height);
        frame.image = image;
        frame.revision = load_project_read_view(root / "renamed");
        view.install(frame, true);
        QVERIFY(original().contains("RenamedBody"));
        QCOMPARE(view.selection().row(), at);
        QCOMPARE(view.rendered_result(), result);
        QCOMPARE(result->equal_bytes, bytes_equal);
        view.clear();
        QCOMPARE(rows->model()->rowCount(), 0);
    }
    void incremental_link_annotation_clicks_do_not_act_on_the_instruction()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto frame = candidate_function_frame(native_path(temp.path()) / "case");
        auto result = std::make_shared<diff::Result>(*frame.result);
        const auto call = std::ranges::find_if(result->rows, [](const auto& row) { return row.target && row.target->offset == 5; });
        QVERIFY(call != result->rows.end() && call != result->rows.begin() && result->rows.front().target);
        const auto at = static_cast<int>(call - result->rows.begin());
        // Give the annotated instruction an incoming arrow to exercise that hit area.
        result->rows.front().target->branch_row = static_cast<unsigned>(at);
        frame.result = result;
        FunctionDiffView view({}, nullptr);
        auto* table = view.findChild<QTableView*>("diffRows");
        QVERIFY(table);
        view.resize(1100, 420);
        view.show();
        view.install(frame, true);
        auto& delegate = *static_cast<DiffDelegate*>(table->itemDelegate());
        view.select_row(at);
        auto [arrow, token] = compare::WorkerProbe::instruction_hits(delegate, view.selection());
        const QPoint next_line(0, ui::diff_row_height);
        QVERIFY(table->viewport()->rect().contains(arrow + next_line));
        QVERIFY(table->viewport()->rect().contains(token + next_line));
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, arrow + next_line);
        QCOMPARE(view.selection().row(), at);
        QVERIFY(!compare::WorkerProbe::highlighted(delegate));
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, token + next_line);
        QCOMPARE(view.selection().row(), at);
        QVERIFY(!compare::WorkerProbe::highlighted(delegate));
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, arrow);
        QCOMPARE(view.selection().row(), 0);
        view.select_row(at);
        const auto first_line = compare::WorkerProbe::instruction_hits(delegate, view.selection()).second;
        QVERIFY(delegate.token_at(view.selection(), first_line));
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, first_line);
        QCOMPARE(view.selection().row(), at);
        QVERIFY(compare::WorkerProbe::highlighted(delegate));
    }
    void incremental_link_row_heights_follow_annotations_at_any_density()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        std::vector<bool> enabled_during_reset;
        FunctionDiffView view({}, nullptr);
        auto* rows = view.findChild<QTableView*>("diffRows");
        QVERIFY(rows);
        auto* header = rows->verticalHeader();
        const auto observe = [header, &enabled_during_reset] { enabled_during_reset.push_back(header->updatesEnabled()); };
        connect(rows->model(), &QAbstractItemModel::modelAboutToBeReset, &view, observe);
        connect(rows->model(), &QAbstractItemModel::modelReset, &view, observe);
        constexpr int count = 8192;
        int run = 0, previous_notes = 0;
        for (int notes : {128, 129, count / 2, count / 2 + 1, count, 129, 0}) {
            const auto annotated = [&](int row) { return (row + 1) * notes / count != row * notes / count; };
            auto raw = testing::SyntheticPe{.imports = false}.build();
            raw.resize(0xc200);
            testing::put16(raw, testing::SyntheticPe::pe + 6, 1);
            testing::put32(raw, testing::SyntheticPe::optional + 56, 0xd000);
            testing::put_section(raw, 0, ".text", 0x1000, 0xc000, 0x200, 0xc000, 0x60000020);
            std::fill(raw.begin() + 0x200, raw.end(), std::byte{0xcc});
            for (std::uint32_t n = 0; n < 8; ++n) {
                const auto stub = 0x1003 + 5 * n, dest = 0x1060 + 2 * (n % 4);
                raw[stub - 0xe00] = std::byte{0xe9};
                testing::put32(raw, stub - 0xe00 + 1, dest - (stub + 5));
                raw[dest - 0xe00] = std::byte{0xc3};
            }
            auto result = std::make_shared<diff::Result>();
            result->rows.reserve(count);
            result->row_count = count;
            constexpr std::uint32_t caller = 0x1080;
            auto at = caller;
            for (int row = 0; row < count; ++row) {
                const auto code = annotated(row);
                raw[at - 0xe00] = code ? std::byte{0xe8} : std::byte{0x40};
                if (code) testing::put32(raw, at - 0xe00 + 1, 0x1003u - (at + 5));
                const diff::Line line{at - caller, static_cast<std::uint8_t>(code ? 5 : 1)};
                result->rows.push_back({line, line});
                at += line.length;
            }
            auto image = std::make_shared<const PeImage>(parse_pe(std::move(raw)));
            const auto layout_path = root / std::to_string(run++);
            save_project_new(create_project(*image, "Call row heights", "original.exe"), layout_path);
            auto target = std::make_shared<diff::SymbolInput>();
            target->address = 0x400000 + caller;
            target->size = at - caller;
            target->bytes = image->read(Rva{caller}, target->size);
            FunctionDiffFrame frame;
            frame.image = image;
            frame.revision = load_project_read_view(layout_path);
            frame.original = frame.yours = target;
            frame.result = result;
            const bool enabled = run % 2 != 0;
            header->setUpdatesEnabled(enabled);
            const auto verify_install = [&](bool batch) {
                enabled_during_reset.clear();
                view.install(frame, true);
                QCOMPARE(enabled_during_reset.size(), 2u);
                QVERIFY(std::ranges::all_of(enabled_during_reset, [&](bool value) { return value == (enabled && !batch); }));
                QCOMPARE(header->updatesEnabled(), enabled);
                QCOMPARE(rows->model()->rowCount(), count);
                QCOMPARE(header->defaultSectionSize(), notes > count / 2 ? ui::diff_call_row_height : ui::diff_row_height);
                for (int row = 0; row < count; ++row)
                    QCOMPARE(rows->rowHeight(row), annotated(row) ? ui::diff_call_row_height : ui::diff_row_height);
            };
            verify_install(previous_notes != 0 || notes != 0);
            verify_install(notes != 0); // Refresh the same alignment, not just the initial install.
            previous_notes = notes;
        }
    }
    void linked_owner_parts_and_unavailable_selection_clear_incompatible_details_data()
    {
        QTest::addColumn<int>("source_index");
        QTest::newRow("applied") << 0;
        QTest::newRow("saved") << 1;
    }
    void linked_owner_parts_and_unavailable_selection_clear_incompatible_details()
    {
        QFETCH(int, source_index);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        try {
            const auto image = testing::emit_linked_switch_fixture(root);
            auto project = testing::lifecycle_proved_switch_project(image);
            project.modules.front().object_path = "unit.obj";
            project.contributions.push_back({"standalone-owner", "module", "text", Rva{0x1080}, 1, SectionKind::Code, 1});
            project.symbols.push_back({"standalone", "Standalone", {}, "standalone-owner", Rva{0x1080},
                                       SymbolBinding::External, SymbolKind::Function, 1});
            testing::reprove_switch_storage(project, image);
            save_project_new(project, root / "project");
            std::filesystem::copy_file(root / "linked.exe", root / "original.exe");
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
        {
            std::ofstream manifest(root / "inputs.json", std::ios::binary);
            manifest << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"module","map_object":"unit.obj","path":"unit.obj"}]})";
            manifest.flush();
            QVERIFY(manifest.good());
        }
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("function", Rva{0x1000});
        auto window = open(mapper, root);
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        QVERIFY(tabs);
        tabs->setCurrentIndex(2);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status && status->text().startsWith("Ready:"), 15000);
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        auto* view = window->findChild<FunctionDiffView*>("linkedSymbolView");
        auto* score = window->findChild<QWidget*>("linkedDiffSymbolScore");
        auto* position = window->findChild<QLabel*>("linkedDiffRowPosition");
        auto* compare = window->findChild<QAction*>("linkedSymbolsCompareAction");
        auto* data = window->findChild<QComboBox*>("linkedDiffDataMode");
        auto* explanation = window->findChild<QPlainTextEdit*>("linkedDiffExplain");
        auto* show = window->findChild<QPushButton*>("linkedSymbolsShowOriginal");
        QVERIFY(browser && symbol && view && score && position && compare && data && explanation && show);
        auto* source = window->findChild<QComboBox*>("linkedDiffSource");
        auto* padding = window->findChild<QCheckBox*>("linkedDiffShowPadding");
        auto* refresh = window->findChild<QPushButton*>("linkedDiffRefresh");
        auto* follow = window->findChild<QCheckBox*>("linkedDiffFollowMapper");
        QVERIFY(source && padding && refresh && follow);
        if (source_index) {
            source->setCurrentIndex(source_index);
            QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved"), 15000);
        }
        follow->setChecked(false);
        const auto row = [&](const QString& raw) {
            for (int i = 0; i < browser->model()->rowCount(); ++i) {
                const auto idx = browser->model()->index(i, LinkedSymbolModel::Name);
                if (idx.data(LinkedSymbolModel::Copy) == raw) return idx;
            }
            return QModelIndex{};
        };
        const auto function = row("_switch"), table = row("opaque-switch"), independent = row("Standalone");
        QVERIFY(function.isValid() && table.isValid() && independent.isValid());
        QVERIFY(table.data(SymbolListDelegate::note_role).toString().startsWith("Part of "));
        QVERIFY(!table.data(SymbolListDelegate::score_role).isValid());
        QVERIFY(independent.data(SymbolListDelegate::score_role).isValid());
        browser->setCurrentIndex(function);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("100.00% strict") && view->row_count() > 0, 15000);
        QVERIFY(!position->isHidden());
        browser->setCurrentIndex(table);
        QCOMPARE(view->row_count(), 0);
        QVERIFY(symbol->text().startsWith("Part of ") && explanation->toPlainText().isEmpty() && !data->isEnabled());
        QVERIFY(!score->isVisible() && !position->isVisible());
        QVERIFY(show->isEnabled());
        show->click();
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1024u);
        QCOMPARE(compare->text(), QString("Compare owning function"));
        padding->setChecked(!padding->isChecked());
        QVERIFY(symbol->text().startsWith("Part of ") && view->row_count() == 0);
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && symbol->text().startsWith("Part of "), 15000);
        QVERIFY(view->row_count() == 0 && !score->isVisible() && !data->isEnabled());
        QCOMPARE(browser->currentIndex().data(LinkedSymbolModel::Copy).toString(), QString("opaque-switch"));
        QCOMPARE(compare->text(), QString("Compare owning function"));
        compare->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("100.00% strict") && view->row_count() > 0, 15000);
        QCOMPARE(browser->currentIndex().row(), row("_switch").row());
        browser->setCurrentIndex(row("Standalone"));
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().startsWith("Unavailable:"), 15000);
        QCOMPARE(view->row_count(), 0);
        QVERIFY(!view->selection().isValid() && explanation->toPlainText().isEmpty() && !score->isVisible());
        compare->trigger();
        browser->setCurrentIndex(row("_switch"));
        compare->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("100.00% strict") && view->row_count() > 0, 15000);
        QCOMPARE(browser->currentIndex().row(), row("_switch").row());
        auto* target = window->findChild<QLineEdit*>("linkedDiffTarget");
        auto* unit = window->findChild<QLineEdit*>("linkedDiffUnit");
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        QVERIFY(target && unit && base);
        target->setText("opaque-switch");
        unit->setText("module");
        base->setText("No standalone counterpart");
        QMetaObject::invokeMethod(base, "returnPressed");
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().startsWith("Part of ") && view->row_count() == 0, 15000);
        follow->setChecked(true);
        window.follow_symbol("table");
        QCOMPARE(target->text(), QString("table"));
        QVERIFY(unit->text().isEmpty() && base->text().isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().startsWith("Part of ") && view->row_count() == 0, 15000);
        window.follow_symbol("function");
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("100.00% strict") && view->row_count() > 0, 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void long_rebuilt_names_are_not_truncated_to_another_definition()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        const auto before = read_binary(root / "original.exe");
        const auto old = diff::load_coff(root / "unit.obj");
        const auto code = std::ranges::find(old.sections(), ".text", &diff::Section::name);
        const auto data = std::ranges::find(old.sections(), ".data", &diff::Section::name);
        QVERIFY(code != old.sections().end() && data != old.sections().end());
        auto body = std::vector<std::byte>(old.bytes(*code).begin(), old.bytes(*code).end());
        body.push_back(std::byte{0xc3});
        const std::string prefix(4096, 'x'), selected_name = prefix + "-callee";
        auto bytes =
            emit_coff(
                ExportPlan(
                    {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}},
                     {"data", ".data", Rva{0x3000}, 1, SectionKind::Data,
                      InitializedData{std::vector<std::byte>(old.bytes(*data).begin(), old.bytes(*data).end())}},
                     {"bss", ".bss", Rva{0x3200}, 1, SectionKind::Bss, UninitializedData{64}}},
                    {{"entry", prefix, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 17},
                     {"callee", selected_name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 17},
                      1},
                     {"data", "Data", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}},
                     {"bss", "Bss", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"bss", 0}, {}},
                     {"absolute", "__except_list", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
                    {{"pointer", "code", 1, RelocationKind::Dir32, "data", 4},
                     {"call", "code", 6, RelocationKind::Rel32, "callee", 0},
                     {"seh", "code", 12, RelocationKind::Dir32, "absolute", 0}}))
                .bytes;
        const auto parsed = diff::parse_coff(bytes);
        const auto absolute = std::ranges::find(parsed.symbols(), "__except_list", &diff::Symbol::name);
        QVERIFY(absolute != parsed.symbols().end());
        std::uint32_t table = 0;
        for (unsigned n = 0; n < 4; ++n)
            table |= std::to_integer<std::uint32_t>(bytes[8 + n]) << (8 * n);
        const auto at = table + absolute->raw_index * 18;
        bytes[at + 12] = bytes[at + 13] = std::byte{0xff};
        testing::PdbDiffFixture::write(root / "unit.obj", bytes);
        auto image = read_binary(root / "linked.exe");
        image.at(0x211) = std::byte{0xc3};
        testing::put32(image, 0x206, 7); // Actual call now reaches .text+17.
        testing::PdbDiffFixture::write(root / "linked.exe", image);
        // One public proves the whole section. The longer unlisted body needs no
        // oversized MAP name, and no metadata/input guard is relaxed.
        const auto map =
            std::string(
                "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
                " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n 0003:00000000 00000240H .data DATA\n"
                " Address Publics by Value Rva+Base Lib:Object\n 0001:00000000 ") +
            prefix +
            " 00401000 f unit.obj\n 0003:00000000 Data 00403000 unit.obj\n"
            " 0003:00000200 Bss 00403200 unit.obj\n entry point at 0001:00000000\n Static symbols\n";
        {
            std::ofstream out(root / "linked.map", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(map.data(), static_cast<std::streamsize>(map.size()));
        }
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("callee");
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        base->setText(text(selected_name));
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(symbol->text().contains("verified fields 0"), qPrintable(symbol->text()), 10000);
        QCOMPARE(base->text(), text(selected_name));
        auto* rows = window->findChild<QTableView*>("linkedDiffRows");
        QCOMPARE(rows->model()->rowCount(), 1);
        QVERIFY(rows->model()->index(0, 1).data().toString().contains("ret"));
        QVERIFY(!mapper.session().info().dirty);
        QVERIFY(read_binary(root / "original.exe") == before);
    }
    void long_output_spelling_is_preserved_before_worker_resolution()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        QString chosen = path(root);
        for (int n = 0; n < 2200; ++n)
            chosen += "/.";
        chosen += "/linked.exe";
        QVERIFY(chosen.size() > 4096 && chosen.size() < 65536);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        window.open_inputs(chosen);
        QCOMPARE(window->findChild<QLineEdit*>("linkedDiffExe")->text(), QDir::toNativeSeparators(chosen));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 15000);
        const auto actual = sha256(read_binary(root / "linked.exe"));
        QVERIFY(window->findChild<QLabel*>("linkedDiffSummary")->text().contains(text(actual)));
    }
    void selected_symbol_does_not_wait_for_file_overview()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        OverviewGate gate(window, false);
        auto* target = window->findChild<QLineEdit*>("linkedDiffTarget");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        target->setText("entry");
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 10000);
        QVERIFY(gate.thread() != QThread::currentThread());
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        QCOMPARE(measures->rowCount(), 4);
        QCOMPARE(measures->item(0, 1)->text(), QString("pending"));
        QCOMPARE(measures->item(3, 1)->text(), QString("pending"));
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("verified fields 3"), 15000);
        QVERIFY(symbol->text().contains("100.00% strict"));
        auto* browser = window->findChild<QTableView*>("linkedSymbols");
        auto* query = window->findChild<QLineEdit*>("linkedSymbolsSearch");
        QVERIFY(browser && query);
        QVERIFY(window->findChild<QLabel*>("linkedSymbolsCount")->text().contains("symbols are waiting for scores"));
        query->setText("Callee");
        QTest::keyClick(query, Qt::Key_Return);
        QTRY_COMPARE_WITH_TIMEOUT(browser->model()->rowCount(), 1, 5000);
        QCOMPARE(browser->model()->index(0, LinkedSymbolModel::State).data().toString(), QString("pending"));
        QCOMPARE(browser->model()->index(0, LinkedSymbolModel::Strict).data().toString(), QString("unavailable"));
        window->findChild<QPushButton*>("linkedSymbolsCompare")->click();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Callee ↔ Callee"), 15000);
        QVERIFY(gate.blocked());
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            window->findChild<QTabWidget*>()->setCurrentIndex(2);
            window->resize(1440, 900);
            QTest::qWait(25);
            QVERIFY(window->grab().save(shots + "/linked-pending-symbol.png"));
        }
        auto* rows = window->findChild<QTableView*>("linkedDiffRows");
        QVERIFY(rows->model()->rowCount() > 0);
        QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
        const auto selected = rows->currentIndex();
        gate.release();
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(resets.count(), 0);
        QCOMPARE(rows->currentIndex(), selected);
        QVERIFY(symbol->text().contains("Callee ↔ Callee"));
        QVERIFY(browser->currentIndex().isValid());
        QCOMPARE(browser->model()->index(browser->currentIndex().row(), LinkedSymbolModel::Name).data().toString(),
                 QString("Callee"));
        QVERIFY(browser->model()->index(browser->currentIndex().row(), LinkedSymbolModel::State).data().toString() !=
                "pending");
    }
    void raw_results_arrive_before_mapping_overview_and_stale_results_are_refused()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        QVERIFY(window);
        OverviewGate gate(window, true);
        auto* target = window->findChild<QLineEdit*>("linkedDiffTarget");
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        target->setText("entry");
        base->setText("Entry");
        window.open_inputs(path(root / "linked.exe"), path(root / "linked.map"), path(root / "inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(), 10000);
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        QVERIFY(measures->item(0, 1)->text() != "pending");
        QCOMPARE(measures->item(3, 1)->text(), QString("pending"));
        QVERIFY(window->findChild<QTableWidget*>("linkedDiffHeaders")->rowCount() > 0);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("verified fields 3"), 15000);
        const auto before = mapper.session().info().generation;
        for (const auto* name : {"linked.exe", "linked.map", "inputs.json", "unit.obj"})
            std::filesystem::rename(root / name, root / (std::string(name) + ".parked"));
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > before, 15000);
        QVERIFY(gate.blocked());
        gate.release();
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Renamed ↔ Entry"), 15000);
        QVERIFY(status->text().contains(QString("generation %1;").arg(mapper.session().info().generation)));
        QVERIFY(!window->findChild<QPushButton*>("linkedDiffCancel")->isEnabled());
    }
    void retained_outputs_follow_mapping_and_saved_source()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root);
        QVERIFY(window);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* target = window->findChild<QLineEdit*>("linkedDiffTarget");
        auto* base = window->findChild<QLineEdit*>("linkedDiffBase");
        auto* compare = window->findChild<QPushButton*>("linkedDiffCompareSymbol");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(window->findChild<QTableWidget*>("linkedDiffMeasures")->rowCount(), 4);
        target->setText("entry");
        compare->click();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("verified fields 3"), 15000);
        QVERIFY(symbol->text().contains("100.00% strict"));
        QVERIFY(window->findChild<QTableView*>("linkedDiffRows")->model()->rowCount() > 0);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            auto* tabs = window->findChild<QTabWidget*>();
            tabs->setCurrentIndex(6);
            QTest::qWait(30);
            QVERIFY(window->grab().save(shots + "/linked-rules.png"));
            tabs->setCurrentIndex(2);
            QTest::qWait(30);
            QVERIFY(window->grab().save(shots + "/linked-symbol.png"));
        }
        compare->click();
        auto* cancel = window->findChild<QPushButton*>("linkedDiffCancel");
        cancel->click();
        QTRY_VERIFY_WITH_TIMEOUT(!cancel->isEnabled(), 5000);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("verified fields 3"), 15000);
        // Actual build files disappear. Mapping edits and source switching must use retained bytes.
        for (const auto* name : {"linked.exe", "linked.map", "inputs.json", "unit.obj"})
            std::filesystem::rename(root / name, root / (std::string(name) + ".parked"));
        mapper.session().update_symbol(rename());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().startsWith("Unavailable:"), 15000);
        QCOMPARE(target->text(), QString("entry"));
        base->setText("Entry");
        compare->click();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Renamed ↔ Entry"), 15000);
        auto* source = window->findChild<QComboBox*>("linkedDiffSource");
        source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved") && status->text().contains("reused"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("Entry ↔ Entry"), 15000);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Scores out of date.") &&
                                     !window->findChild<QPushButton*>("linkedDiffCancel")->isEnabled(),
                                 15000);
        QVERIFY(!window->findChild<QPushButton*>("linkedDiffShowOriginal")->isEnabled());
    }
    void shared_defaults_keep_this_machine_criteria_rules_and_paths()
    {
        QTemporaryDir temp; QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case"; prepare(root);
        std::filesystem::create_directories(root / "project/.local");
        { std::ofstream out(root / "project/.local/diff.toml");
          out << "schema_version=1\n[criteria]\nname=false\n[linked]\nimage_path='../linked.exe'\n[masks.rules]\ncoff_timestamp=true\n"; }
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root, false);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        // The path from the settings file is shown with one kind of separator.
        const auto shown = window->findChild<QLineEdit*>("linkedDiffExe")->text();
        QVERIFY2(shown.endsWith(QDir::toNativeSeparators("/linked.exe")) && shown == QDir::toNativeSeparators(shown), qPrintable(shown));
        auto* defaults = window->findChild<QPushButton*>("linkedDiffSaveDefaults");
        QTRY_VERIFY(defaults->isEnabled()); defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
        const auto config = mapper.session().info().diff_configuration;
        const auto shared = parse_diff_configuration(config.files());
        QVERIFY(shared.preferences().name && !shared.mask_rules().enabled[0] && shared.linked().image_path.empty());
        QVERIFY(!config.preferences().name && config.mask_rules().enabled[0]);
        window->findChild<QCheckBox*>("linkedCriterion_name")->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(), 15000); defaults->click();
        QVERIFY(status->text().contains("This machine"));
        QCOMPARE(mapper.session().info().diff_configuration, config);
    }
    void independent_rules_shared_history_and_build_barrier()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        const auto mapping = mapper.session().info().mapping_digest;
        auto window = open(mapper, root, false);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* measures = window->findChild<QTableWidget*>("linkedDiffMeasures");
        const auto raw = measures->item(0, 1)->text();
        auto* timestamp = window->findChild<QCheckBox*>("linkedRule_coff_timestamp");
        QVERIFY(timestamp);
        QVERIFY(!timestamp->isChecked());
        timestamp->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QCOMPARE(measures->item(0, 1)->text(), raw);
        auto* findings = window->findChild<QTableWidget*>("linkedDiffRuleFindings");
        QCOMPARE(findings->rowCount(), 22);
        QVERIFY(!window->findChild<QCheckBox*>("linkedRule_debug_data")->isChecked());
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        auto* cancel = window->findChild<QPushButton*>("linkedDiffCancel");
        cancel->click();
        QTRY_VERIFY_WITH_TIMEOUT(!cancel->isEnabled(), 5000);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* defaults = window->findChild<QPushButton*>("linkedDiffSaveDefaults");
        QTRY_VERIFY(defaults->isEnabled());
        defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QCOMPARE(mapper.session().info().mapping_digest, mapping);
        QVERIFY(mapper.session().info().diff_configuration.mask_rules().enabled[0]);
        QCOMPARE(mapper.session().info().diff_configuration.linked().image_path, (root / "linked.exe").generic_string());
        QCOMPARE(mapper.session().info().diff_configuration.origin("linked.image_path"), DiffSettingsFile::ThisMachine);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QObject build;
        output_reads().set_build_active(&build, true);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
        QVERIFY(status->text().startsWith("Scores out of date."));
        QTest::keyClick(window, Qt::Key_F5);
        QTest::qWait(150);
        QVERIFY(status->text().startsWith("Scores out of date."));
        output_reads().set_build_active(&build, false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        activation(Qt::ApplicationInactive);
        std::filesystem::rename(root / "linked.exe", root / "held.exe");
        QTest::keyClick(window, Qt::Key_F5);
        QTest::qWait(150);
        QVERIFY(status->text().startsWith("Scores out of date."));
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Scores out of date.") &&
                                     !window->findChild<QPushButton*>("linkedDiffCancel")->isEnabled(),
                                 15000);
    }
    void cancel_action_stops_a_running_linked_capture_data()
    {
        QTest::addColumn<bool>("menu");
        QTest::newRow("menu") << true;
        QTest::newRow("button") << false;
    }
    void cancel_action_stops_a_running_linked_capture()
    {
        QFETCH(bool, menu);
        QTemporaryDir temp;QVERIFY(temp.isValid());const auto root=native_path(temp.path())/"case";prepare(root);
        MainWindow mapper;mapper.open_project(path(root/"project"),path(root/"original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();activation(Qt::ApplicationActive);
        auto window=compare::linked(mapper);QVERIFY(window);ComparedUnitGate gate(window);
        window.open_inputs(path(root/"linked.exe"),path(root/"linked.map"),path(root/"inputs.json"));
        QTRY_VERIFY_WITH_TIMEOUT(gate.blocked(),15000);
        auto* cancel=window->findChild<QAction*>("linkedDiffCancelAction");QVERIFY(cancel && cancel->isEnabled());
        std::unique_ptr<testing::reachability::EffectReceipt> cancel_effect;
        if (menu) {
            cancel_effect = std::make_unique<testing::reachability::EffectReceipt>(cancel);
            cancel->trigger();
        } else {
            auto* button = window->findChild<QPushButton*>("linkedDiffCancel");
            QVERIFY(button && button->isEnabled());
            cancel_effect = std::make_unique<testing::reachability::EffectReceipt>(button);
            button->click();
        }
        gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::idle(*window->findChild<LinkedExePage*>())&&!cancel->isEnabled(),15000);
        QCOMPARE(window->findChild<QLabel*>("linkedDiffStatus")->text(),QString("Scores out of date. Cancelled."));
        cancel_effect->write("Cancelled the active unit capture and marked the results out of date.");
    }
    void captured_type_servers_survive_deleted_outputs()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        testing::PdbDiffFixture fixture(root);
        auto project = load_project_snapshot(fixture.root).project();
        project.symbols[0].size = 12;
        project.diff_configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\n[units.unit]\ntype_pdb_path='../selected.pdb'\n"}});
        const auto configured = root / "configured-project";
        save_project_new(project, configured);
        testing::PdbDiffFixture::write(root / "linked.exe", read_binary(fixture.image_path));
        {
            std::ofstream map(root / "linked.map", std::ios::binary);
            map << "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
                   " Start Length Name Class\n 0003:00000000 00000200H .data DATA\n Address Publics by Value Rva+Base "
                   "Lib:Object\n"
                   " 0003:00000080 _record 00403080 server.obj\n 0003:00000090 _tail 00403090 server.obj\n"
                   " entry point at 0001:00000000\n Static symbols\n";
            std::ofstream inputs(root / "inputs.json", std::ios::binary);
            inputs
                << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"record","map_object":"server.obj","path":"comdat.obj","unit":"unit"}]})";
        }
        MainWindow mapper;
        mapper.open_project(path(configured), path(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* symbol = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("record");
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().contains("_record ↔ _record"), 15000);
        const auto comparison = symbol->text();
        QVERIFY(std::filesystem::remove(fixture.pdb_path));
        window->findChild<QComboBox*>("linkedDiffSource")->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved") && status->text().contains("reused"), 15000);
        QTRY_COMPARE_WITH_TIMEOUT(symbol->text(), comparison, 15000);
        window->findChild<QComboBox*>("linkedDiffSource")->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: applied") && status->text().contains("reused"),
                                 15000);
        QTRY_COMPARE_WITH_TIMEOUT(symbol->text(), comparison, 15000);
        QVERIFY(!window->findChild<QPlainTextEdit*>("linkedDiffMappedReport")->toPlainText().contains("Cannot open"));
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(symbol->text().startsWith("Unavailable:"), 15000);
    }
    void declared_instruction_changes_stay_different_with_padding_hidden()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        auto object_bytes = read_binary(root / "unit.obj");
        const auto object = diff::parse_coff(object_bytes);
        const auto entry = diff::find_definition(object, "Entry");
        QVERIFY(entry.has_value());
        const auto& symbol = object.symbols()[*entry];
        QVERIFY(symbol.section.has_value());
        QVERIFY(symbol.size.has_value());
        const auto last = static_cast<std::size_t>(symbol.value + *symbol.size - 1);
        const auto at = object.sections()[*symbol.section].raw_offset + last;
        QVERIFY(object_bytes.at(at) == std::byte{0xc3});
        object_bytes[at] = std::byte{0xcc};
        testing::PdbDiffFixture::write(root / "unit.obj", object_bytes);
        auto linked = read_binary(root / "linked.exe");
        linked.at(0x200 + last) = std::byte{0xcc};
        testing::PdbDiffFixture::write(root / "linked.exe", linked);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = open(mapper, root);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        auto* label = window->findChild<QLabel*>("linkedDiffSymbolStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("entry");
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        QTRY_VERIFY_WITH_TIMEOUT(label->text().contains("verified fields 3"), 15000);
        QVERIFY(!label->text().contains("100.00% strict"));
        QVERIFY(!label->text().contains("100.00% code-only"));
        const auto scores = label->text();
        auto* rows = window->findChild<QTableView*>("linkedDiffRows");
        auto* view = window->findChild<FunctionDiffView*>("linkedSymbolView");
        QVERIFY(view);
        QCOMPARE(view->findChild<QTableView*>("linkedDiffRows"), rows);
        QCOMPARE(rows->model()->headerData(0, Qt::Horizontal).toString(), QString("Original"));
        QCOMPARE(rows->model()->headerData(1, Qt::Horizontal).toString(), QString("Linked exe"));
        bool breakpoint = false;
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            breakpoint |= rows->model()->index(n, 1).data().toString().contains("int3");
        QVERIFY(breakpoint);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
            QVERIFY(tabs);
            tabs->setCurrentIndex(2);
            QCOMPARE(tabs->tabText(tabs->currentIndex()), QString("Code / data"));
            window->resize(1440, 900);
            apply_theme("white");
            QTest::qWait(30);
            QVERIFY(window->grab().save(shots + "/linked-symbol-different.png"));
        }
        std::filesystem::remove(root / "linked.exe");
        std::filesystem::remove(root / "unit.obj");
        window->findChild<QCheckBox*>("linkedDiffShowPadding")->setChecked(true);
        QTRY_COMPARE_WITH_TIMEOUT(label->text(), scores, 15000);
        window->findChild<QLineEdit*>("linkedDiffTarget")->setText("data");
        window->findChild<QPushButton*>("linkedDiffCompareSymbol")->click();
        QTRY_VERIFY_WITH_TIMEOUT(label->text().contains("Data ↔ Data"), 15000);
        auto* data_mode = window->findChild<QComboBox*>("linkedDiffDataMode");
        QVERIFY(data_mode && data_mode->isEnabled());
        QSignalSpy projections(rows->model(), &QAbstractItemModel::modelReset);
        data_mode->setCurrentIndex(data_mode->currentIndex() == 1 ? 0 : 1);
        QTRY_VERIFY_WITH_TIMEOUT(projections.count() > 0 && rows->model()->rowCount() > 0, 15000);
        QVERIFY(view->rendered_result() && view->rendered_result()->data_statistics);
        if (!shots.isEmpty()) {
            auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
            QVERIFY(tabs);
            tabs->setCurrentIndex(2);
            QCoreApplication::processEvents();
            QVERIFY(window->grab().save(shots + "/linked-data.png"));
        }
    }
    void large_rule_confirmation_and_modal_teardown()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        auto bytes = read_binary(root / "linked.exe");
        bytes.resize(bytes.size() + 8192);
        testing::PdbDiffFixture::write(root / "linked.exe", bytes);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        compare::Access window = open(mapper, root, false);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        // The overlay is a named record row beside the header fields.
        auto* headers = window->findChild<QTableWidget*>("linkedDiffHeaders");
        bool overlay_row = false;
        for (int row = 0; row < headers->rowCount(); ++row)
            if (headers->item(row, 0)->text() == "Overlay.Size")
                overlay_row = headers->item(row, 1)->text() == "0x0" && headers->item(row, 2)->text() == "0x2000";
        QVERIFY(overlay_row);
        window->findChild<QTabWidget*>("linkedDiffTabs")->setCurrentIndex(6);
        auto* overlay = window->findChild<QCheckBox*>("linkedRule_overlay");
        overlay->setChecked(true);
        auto* confirm = window->findChild<QPushButton*>("linkedDiffConfirmRules");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && confirm->isEnabled(), 15000);
        QVERIFY(confirm->isVisible());
        bool saw_sizes = false;
        QTimer::singleShot(0, window, [&] {
            if (auto* dialog = window->findChild<QMessageBox*>()) {
                saw_sizes = dialog->text().contains("Linked overlay") && dialog->text().contains("8192 bytes");
                dialog->button(QMessageBox::Yes)->click();
            }
        });
        testing::reachability::EffectReceipt confirmation_effect(confirm);
        confirm->click();
        QVERIFY(saw_sizes);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:") && !confirm->isEnabled(),
                                  qPrintable(status->text()), 15000);
        auto* findings = window->findChild<QTableWidget*>("linkedDiffRuleFindings");
        bool applied = false;
        for (int row = 0; row < findings->rowCount(); ++row)
            if (findings->item(row, 0)->text() == "overlay" && findings->item(row, 1)->text() == "Linked")
                applied = findings->item(row, 2)->text() == "applied";
        QVERIFY(applied);
        confirmation_effect.write("Confirmed and applied the 8192-byte overlay rule.");
        overlay->setChecked(false);
        overlay->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && confirm->isEnabled(), 15000);
        auto* confirm_action=window->findChild<QAction*>("linkedDiffConfirmRulesAction");QVERIFY(confirm_action && confirm_action->isEnabled());
        bool alias_sizes=false;QTimer::singleShot(0,window,[&]{if(auto* dialog=window->findChild<QMessageBox*>()){alias_sizes=dialog->text().contains("Linked overlay")&&dialog->text().contains("8192 bytes");dialog->button(QMessageBox::Yes)->click();}});
        testing::reachability::EffectReceipt confirm_menu_effect(confirm_action);
        confirm_action->trigger();QVERIFY(alias_sizes);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && !confirm->isEnabled(),15000);
        confirm_menu_effect.write("Confirmed the 8192-byte overlay rule through its menu action.");
        overlay->setChecked(false);overlay->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && confirm->isEnabled(),15000);
        QTimer::singleShot(0, window, [window] {
            if (window)
                window->close();
        });
        confirm->click();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void linked_output_selection_preserves_directory_link_then_parent()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto remove_fixture = qScopeGuard([&] { QVERIFY(temp.remove()); });
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        std::filesystem::create_directories(root / "elsewhere/deep");
        const auto link = root / "hop";
        std::error_code error;
        std::filesystem::create_directory_symlink(root / "elsewhere/deep", link, error);
        if (error)
            QSKIP("Directory links are unavailable on this host");
        const auto remove_link = qScopeGuard([&] {
            const bool removed = std::filesystem::remove(link, error);
            QVERIFY2(removed && !error, error.message().c_str());
        });
        const auto actual = read_binary(root / "linked.exe");
        auto decoy = actual;
        decoy.at(0x210) = std::byte{0xcc};
        testing::PdbDiffFixture::write(root / "elsewhere/linked.exe", actual);
        testing::PdbDiffFixture::write(root / "linked.exe", decoy);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto window = compare::linked(mapper);
        window.open_inputs(path(root / "hop/../linked.exe"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        const auto summary = window->findChild<QLabel*>("linkedDiffSummary")->text();
        QVERIFY(summary.contains(text(sha256(actual))));
        QVERIFY(!summary.contains(text(sha256(decoy))));
        auto* defaults = window->findChild<QPushButton*>("linkedDiffSaveDefaults");
        QVERIFY(defaults->isEnabled());
        defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QCOMPARE(mapper.session().info().diff_configuration.linked().image_path, (root / "hop/../linked.exe").generic_string());
        QCOMPARE(mapper.session().info().diff_configuration.origin("linked.image_path"), DiffSettingsFile::ThisMachine);
        QVERIFY(read_binary(root / "elsewhere/linked.exe") == actual && read_binary(root / "linked.exe") == decoy);
    }
    void close_during_file_selection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        compare::Access window = open(mapper, root, false);
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QTimer::singleShot(0, window, [window] {
            if (window)
                window->close();
        });
        window->findChild<QPushButton*>("linkedDiffChoose0")->click();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
    }
    void close_while_capture_is_pending()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto root = native_path(temp.path()) / "case";
        prepare(root);
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        compare::Access window = open(mapper, root);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
    }
};
QTEST_MAIN(GuiLinkedDiffTests)
#include "gui_linked_diff_tests.moc"
