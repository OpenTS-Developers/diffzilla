#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/metadata.hpp"
#include "gui/unit_weak_dialog.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QtTest>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;

using namespace diffzilla;
using namespace diffzilla::gui;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
QString text(const fs::path& p)
{
    const auto s = p.generic_u8string();
    return QString::fromUtf8(reinterpret_cast<const char*>(s.data()), static_cast<qsizetype>(s.size()));
}
d::Object object(unsigned search = 2)
{
    return d::parse_coff(
        emit_coff(
            ExportPlan({},
                       {{"fallback", "Fallback", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}},
                        {"weak",
                         "Weak",
                         SymbolBinding::External,
                         SymbolKind::Data,
                         WeakUndefinedSymbol{"fallback", search},
                         {}}},
                       {}))
            .bytes);
}
void add_weak(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.symbols.push_back({"external", "_External", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    const auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Synthetic unit review", std::string(64, 'a'), "64"}}});
    else
        source->rows.push_back({"weak-source", "Synthetic unit review", std::string(64, 'a'), "64"});
    p.extra_tables.push_back(
        {"evidence/weak.csv",
         metadata_schema(MetadataKind::Evidence).header,
         {{"decl", "weak-external-v1", "external", "weak-source", "1",
           R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"}}});
}
} // namespace
class UnitWeakTests final : public QObject
{
    Q_OBJECT
  private slots:
    void raw_objects_and_policy()
    {
        UnitWeakDialog dialog([] {});
        dialog.setAttribute(Qt::WA_DeleteOnClose, false);
        dialog.show();
        UnitWeakInputs input;
        input.target = object();
        input.base = std::make_shared<const d::Object>(object(3));
        input.unit = "unit";
        input.source = "Synthetic captured objects";
        dialog.set_inputs(input);
        auto* status = dialog.findChild<QLabel*>("unitWeakStatus");
        QVERIFY(status);
        auto* rows = dialog.findChild<QTableWidget*>("unitWeakRows");
        QVERIFY(rows);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 different"), 10000);
        QCOMPARE(rows->rowCount(), 1);
        QCOMPARE(rows->item(0, 0)->text(), QString("Different"));
        auto* details = dialog.findChild<QPlainTextEdit*>("unitWeakDetails");
        QVERIFY(details);
        QVERIFY(details->toPlainText().contains("Raw primary slot: 1"));
        QVERIFY(details->toPlainText().contains("5765616b"));
        QVERIFY(details->toPlainText().contains("Differences: search characteristic"));
        QVERIFY(details->toPlainText().contains("Fallback storage class: 2"));
        auto* filter = dialog.findChild<QLineEdit*>("unitWeakFilter");
        QVERIFY(filter);
        filter->setText("weak");
        QCOMPARE(rows->rowCount(), 0);
        filter->setText("Weak");
        QCOMPARE(rows->rowCount(), 1);
        filter->clear();
        const auto screenshot = qEnvironmentVariable("DIFFZILLA_UNIT_WEAK_CAPTURE");
        if (!screenshot.isEmpty())
            QVERIFY(dialog.grab().save(screenshot));
        input.base = std::make_shared<const d::Object>(object());
        input.canonical_ids = {{1, "native-declaration"}};
        dialog.set_inputs(input);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 matched"), 10000);
        QCOMPARE(rows->rowCount(), 0);
        dialog.findChild<QCheckBox*>("unitWeakShowEqual")->setChecked(true);
        QCOMPARE(rows->rowCount(), 1);
        QVERIFY(details->toPlainText().contains("native-declaration"));
        dialog.findChild<QCheckBox*>("unitWeakExterns")->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 matched") && rows->isEnabled(), 10000);
        dialog.loading();
        dialog.findChild<QCheckBox*>("unitWeakStorage")->setChecked(false);
        QTest::qWait(20);
        QVERIFY(status->text().contains("Reading the selected object"));
        dialog.invalidate("Mapping changed");
        QVERIFY(status->text().contains("Declarations out of date. Mapping changed"));
        QVERIFY(!rows->isEnabled());
        QVERIFY(!dialog.findChild<QCheckBox*>("unitWeakStorage")->isEnabled());
    }
    void ambiguous_and_unsupported()
    {
        std::vector<Symbol> symbols{
            {"f", "Fallback", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}},
            {"a", "WeakA", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"f", 2}, {}},
            {"b", "WeakB", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"f", 2}, {}}};
        auto bytes = emit_coff(ExportPlan({}, std::move(symbols), {})).bytes;
        const auto parsed = d::parse_coff(bytes);
        std::optional<std::uint32_t> slot;
        for (const auto& symbol : parsed.symbols())
            if (symbol.name == "WeakB")
                slot = symbol.raw_index;
        QVERIFY(slot.has_value());
        std::uint32_t symbol_offset = 0;
        for (unsigned n = 0; n < 4; ++n)
            symbol_offset |= std::to_integer<std::uint32_t>(bytes[8 + n]) << (8 * n);
        const auto start = static_cast<std::size_t>(symbol_offset) + static_cast<std::size_t>(*slot) * 18;
        QVERIFY(start + 8 <= bytes.size());
        std::fill_n(bytes.begin() + static_cast<std::ptrdiff_t>(start), 8, std::byte{0});
        const std::string same = "WeakA";
        for (std::size_t n = 0; n < same.size(); ++n)
            bytes[start + n] = std::byte(static_cast<unsigned char>(same[n]));
        UnitWeakDialog dialog([] {});
        dialog.setAttribute(Qt::WA_DeleteOnClose, false);
        dialog.show();
        UnitWeakInputs input;
        input.target = d::parse_coff(bytes);
        input.base = std::make_shared<const d::Object>(*input.target);
        input.unit = "unit";
        input.source = "Duplicate raw COFF declarations";
        dialog.set_inputs(input);
        auto* status = dialog.findChild<QLabel*>("unitWeakStatus");
        auto* rows = dialog.findChild<QTableWidget*>("unitWeakRows");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 ambiguous"), 10000);
        QCOMPARE(rows->rowCount(), 1);
        QCOMPARE(rows->item(0, 0)->text(), QString("Ambiguous"));
        QVERIFY(rows->item(0, 1)->text().contains("2 original / 2 declarations in your object"));
        QCOMPARE(dialog.findChild<QPlainTextEdit*>("unitWeakDetails")->toPlainText().count("Original: WeakA"), 2);
        const auto plain = object();
        QVERIFY(!plain.symbols().empty() && plain.symbols().front().raw_index == 0 &&
                plain.symbols().front().name == "Fallback");
        std::vector<std::byte> common_bytes(plain.raw_bytes().begin(), plain.raw_bytes().end());
        std::uint32_t common_table = 0;
        for (unsigned n = 0; n < 4; ++n)
            common_table |= std::to_integer<std::uint32_t>(common_bytes[8 + n]) << (8 * n);
        const auto value_field = static_cast<std::size_t>(common_table) + 8;
        QVERIFY(value_field + 4 <= common_bytes.size());
        for (unsigned n = 0; n < 4; ++n)
            common_bytes[value_field + n] = n == 0 ? std::byte{4} : std::byte{0};
        const auto common = d::parse_coff(common_bytes);
        input.target = common;
        input.base = std::make_shared<const d::Object>(common);
        dialog.set_inputs(input);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 incomplete"), 10000);
        QCOMPARE(rows->item(0, 0)->text(), QString("Incomplete"));
        QVERIFY(dialog.findChild<QPlainTextEdit*>("unitWeakDetails")->toPlainText().contains("ABS/common only): 4"));
    }
    void unavailable_and_close()
    {
        int refreshes = 0;
        auto* dialog = new UnitWeakDialog([&] { ++refreshes; });
        QPointer<UnitWeakDialog> alive(dialog);
        UnitWeakInputs input;
        input.base = std::make_shared<const d::Object>(object());
        input.unit = "unit";
        input.source = "Unavailable target";
        input.problem = "Source capture refused";
        dialog->set_inputs(input);
        dialog->show();
        auto* status = dialog->findChild<QLabel*>("unitWeakStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("comparison unavailable"), 10000);
        auto* rows = dialog->findChild<QTableWidget*>("unitWeakRows");
        QCOMPARE(rows->rowCount(), 1);
        QCOMPARE(rows->item(0, 0)->text(), QString("Incomplete"));
        QVERIFY(status->text().contains("Source capture refused"));
        dialog->findChild<QPushButton*>("unitWeakRefresh")->click();
        QCOMPARE(refreshes, 1);
        dialog->set_inputs(input);
        dialog->invalidate("New source");
        QTest::qWait(30);
        QVERIFY(status->text().contains("Declarations out of date. New source"));
        dialog->set_inputs(input);
        dialog->close();
        QTRY_VERIFY_WITH_TIMEOUT(!alive, 10000);
    }
    void native_without_image()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto root = fs::path(temporary.path().toStdWString());
        testing::DiffFixture fixture(root);
        auto p = fixture.project;
        add_weak(p);
        const auto project = root / "weak";
        save_project_new(p, project);
        UnitWeakDialog dialog([] {});
        dialog.setAttribute(Qt::WA_DeleteOnClose, false);
        dialog.show();
        UnitWeakInputs input;
        input.revision = load_project_read_view(project);
        input.unit = "unit";
        input.source = "Applied draft";
        input.base = std::make_shared<const d::Object>(object());
        dialog.set_inputs(input);
        auto* status = dialog.findChild<QLabel*>("unitWeakStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("expected (inputs unavailable)"), 10000);
        QVERIFY(status->text().contains("Attach the verified original image"));
        QCOMPARE(dialog.findChild<QTableWidget*>("unitWeakRows")->rowCount(), 1);
        QCOMPARE(dialog.findChild<QTableWidget*>("unitWeakRows")->item(0, 0)->text(), QString("Incomplete"));
    }
    void independent_unit_capture()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto root = fs::path(temporary.path().toStdWString());
        testing::DiffFixture fixture(root);
        auto p = fixture.project;
        p.modules.front().name = "deleted-unit-name";
        const auto project = root / "named";
        save_project_new(p, project);
        Session session;
        session.open(text(project));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        bool done = false;
        DiffUnitCapture capture;
        session.read_diff_unit(
            "unit",
            [&](DiffUnitCapture value) {
                capture = std::move(value);
                done = true;
            },
            DiffTargetSource::Applied, true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY(capture.problem.isEmpty() && capture.unit && capture.unit->id == "unit" && capture.revision.valid() &&
                !capture.image);
        done = false;
        session.read_diff_unit(
            "deleted-unit-name",
            [&](DiffUnitCapture value) {
                capture = std::move(value);
                done = true;
            },
            DiffTargetSource::Applied, true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY(!capture.unit && !capture.problem.isEmpty());
        done = false;
        session.read_diff_unit("deleted-unit-name", [&](DiffUnitCapture value) {
            capture = std::move(value);
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY(capture.unit && capture.unit->id == "unit");
        session.attach_image(text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().has_image && !session.busy(), 15000);
        bool unit_done = false, symbol_done = false, build_done = false;
        session.read_diff_target(
            "entry", {}, [&](DiffTargetCapture value) { symbol_done = value.problem.isEmpty(); }, true);
        session.read_build_unit("unit", [&](BuildUnitCapture value) { build_done = value.problem.isEmpty(); }, true);
        session.read_diff_unit(
            "unit", [&](DiffUnitCapture value) { unit_done = value.problem.isEmpty() && bool(value.image); },
            DiffTargetSource::Saved, true);
        QTRY_VERIFY_WITH_TIMEOUT(unit_done && symbol_done && build_done, 15000);
        const auto generation = session.info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry";
        edit.name = "Renamed";
        edit.contribution_id = "code";
        edit.rva = Rva{0x1000};
        edit.binding = SymbolBinding::External;
        edit.kind = SymbolKind::Function;
        edit.size = 6;
        session.update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 15000);
        done = false;
        session.read_diff_unit(
            "unit",
            [&](DiffUnitCapture value) {
                capture = std::move(value);
                done = true;
            },
            DiffTargetSource::Applied, true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY(capture.revision.valid());
        const auto entry_name = [](const ProjectReadView& revision) {
            for (const auto& symbol : revision.symbols())
                if (symbol.id == "entry")
                    return symbol.name;
            return std::string{};
        };
        QCOMPARE(entry_name(capture.revision), std::string("Renamed"));
        const auto draft = capture.revision;
        done = false;
        session.read_diff_unit(
            "unit",
            [&](DiffUnitCapture value) {
                capture = std::move(value);
                done = true;
            },
            DiffTargetSource::Saved, true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY(capture.revision.valid());
        QCOMPARE(entry_name(capture.revision), std::string("Entry"));
        QCOMPARE(capture.revision.digest(), draft.digest());
        QCOMPARE(draft.work_stats().legacy_materializations, std::uint64_t{0});
    }
    void window_without_symbol_and_native_ids()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto root = fs::path(temporary.path().toStdWString());
        testing::DiffFixture fixture(root);
        auto p = fixture.project;
        add_weak(p);
        const auto project = root / "weak-project";
        save_project_new(p, project);
        const auto image = load_pe(fixture.image_path);
        const auto artifact = emit_coff(prepare_unit_export(p, "unit", image).plan);
        {
            std::ofstream out(fixture.object_path, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(artifact.bytes.data()),
                      static_cast<std::streamsize>(artifact.bytes.size()));
        }
        const auto packet = root / "packet";
        export_project(load_project_snapshot(project), image, packet);
        auto context = std::make_shared<ProjectContext>();
        context->session().open(text(project), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
        compare::Access window(compare::Kind::Object, context, [](Rva) {});
        window.setAttribute(Qt::WA_DeleteOnClose, false);
        window.show();
        window.findChild<QLineEdit*>("diffComparisonUnit")->setText("unit");
        window.open_object(text(fixture.object_path));
        auto* button = window.findChild<QAction*>("diffUnitWeakFromObject");
        QVERIFY(button);
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        auto* dialog = window.findChild<QDialog*>("diffUnitWeakDialog");
        QVERIFY(dialog);
        auto* status = dialog->findChild<QLabel*>("unitWeakStatus");
        QVERIFY(status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 matched"), 15000);
        dialog->findChild<QCheckBox*>("unitWeakShowEqual")->setChecked(true);
        auto* details = dialog->findChild<QPlainTextEdit*>("unitWeakDetails");
        QVERIFY(details->toPlainText().contains("ID: decl"));
        QVERIFY(!context->session().info().dirty);
        auto* target = window.findChild<QLineEdit*>("diffTargetSelector");
        target->setText("entry");
        QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(window.findChild<QLabel*>("diffStatus")->text().contains("strict"), 15000);
        QVERIFY(status->text().contains("1 matched") && !status->text().startsWith("Declarations out of date."));
        const auto generation = context->session().info().generation;
        SymbolEdit fallback;
        fallback.symbol_id = "external";
        fallback.name = "_ChangedFallback";
        fallback.rva = Rva{0x2000};
        fallback.binding = SymbolBinding::External;
        fallback.kind = SymbolKind::Data;
        context->session().update_symbol(fallback);
        QVERIFY(status->text().startsWith("Declarations out of date."));
        QTRY_VERIFY_WITH_TIMEOUT(!context->session().busy() && context->session().info().generation > generation,
                                 15000);
        dialog->findChild<QPushButton*>("unitWeakRefresh")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("1 different"), 10000);
        auto* source = window.findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Saved snapshot") && status->text().contains("1 matched"),
                                 15000);
        window.findChild<QLineEdit*>("diffComparisonUnit")->setText("missing");
        QVERIFY(status->text().contains("Declarations out of date. The selected object changed"));
        dialog->findChild<QPushButton*>("unitWeakRefresh")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("comparison unavailable"), 10000);
        window.findChild<QLineEdit*>("diffComparisonUnit")->setText("unit");
        window.open_package(text(packet));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled() &&
                                     window.findChild<QComboBox*>("diffTargetSource")->currentData().toInt() ==
                                         static_cast<int>(DiffTargetSource::Package),
                                 15000);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Export package") && status->text().contains("1 matched"),
                                 15000);
        QVERIFY(details->toPlainText().contains("ID: decl"));
        QVERIFY(!details->toPlainText().contains("Raw primary slot: unavailable"));
        window.open_object(text(root / "absent.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("comparison unavailable") &&
                                     status->text().contains("Your object:"),
                                 15000);
        window.close();
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("unit-weak-view");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    UnitWeakTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_unit_weak_tests.moc"
