#include "gui_saved_project.hpp"
#include "../src/revision_editor.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/weak.hpp"
#include "gui/theme.hpp"
#include "gui/unit_weak_dialog.hpp"
#include "gui/weak_declaration_dialog.hpp"
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QtTest>
#include <cstdlib>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>

#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
QString text(const fs::path& path)
{
    const auto s = path.generic_u8string();
    return QString::fromUtf8(reinterpret_cast<const char*>(s.data()), static_cast<qsizetype>(s.size()));
}
d::Object object(std::vector<std::string> names = {"_Unused"}, unsigned search = 2)
{
    std::vector<Symbol> symbols{
        {"fallback", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}}};
    for (std::size_t n = 0; n < names.size(); ++n)
        symbols.push_back({"weak-" + std::to_string(n),
                           names[n],
                           SymbolBinding::External,
                           SymbolKind::Data,
                           WeakUndefinedSymbol{"fallback", search},
                           {}});
    return d::parse_coff(emit_coff(ExportPlan({}, std::move(symbols), {})).bytes);
}
void write(const fs::path& path, const d::Object& object)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    const auto bytes = object.raw_bytes();
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
struct Fixture {
    testing::DiffFixture physical;
    fs::path root;
    std::shared_ptr<const PeImage> image;
    explicit Fixture(const fs::path& parent, bool stored = false)
        : physical(parent, true), root(parent / "review-project"),
          image(std::make_shared<const PeImage>(load_pe(physical.image_path)))
    {
        auto p = physical.project;
        p.contributions.clear();
        p.references.clear();
        std::erase_if(p.symbols, [](const auto& s) { return s.id == "entry"; });
        if (stored) {
            p.schema_version = 3;
            p.required_features["weak-externals"] = 1;
            p.extra_tables = {
                {"sources.csv",
                 metadata_schema(MetadataKind::Source).header,
                 {{"source", "Synthetic standalone GUI contracts", sha256("Standalone GUI"), "1"}}},
                {"evidence/declarations.csv",
                 metadata_schema(MetadataKind::Evidence).header,
                 {{"decl", "weak-external-v1", "external", "source", "1",
                   R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Unused","fallback_kind":"symbol","search":2})"}}}};
        }
        save_project_new(p, root);
    }
};
QPushButton* prepare(WeakDeclarationDialog& d) { return d.findChild<QPushButton*>("weakDeclarationPrepare"); }
QPushButton* apply(WeakDeclarationDialog& d) { return d.findChild<QPushButton*>("weakDeclarationApply"); }
QPlainTextEdit* summary(WeakDeclarationDialog& d) { return d.findChild<QPlainTextEdit*>("weakDeclarationSummary"); }
QPlainTextEdit* technical(WeakDeclarationDialog& d) { return d.findChild<QPlainTextEdit*>("weakDeclarationTechnical"); }
} // namespace
class WeakDeclarationTests final : public QObject
{
    Q_OBJECT
  private slots:
    void unused_record_without_functions()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        const auto base = object();
        WeakDeclarationDialog dialog(editor.draft(), f.image, base, "unit");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        QCOMPARE(dialog.findChild<QComboBox*>("weakDeclarationExisting")->currentIndex(), 0);
        QCOMPARE(dialog.findChild<QComboBox*>("weakDeclarationFallback")->currentText(), QString("external"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.review().has_value(), 15000);
        QVERIFY(dialog.review()->summary().changed && dialog.review()->summary().fields.empty());
        QVERIFY(summary(dialog)->toPlainText().contains("no projected fields"));
        QVERIFY(summary(dialog)->toPlainText().contains("The linked address of the weak primary is unknown"));
        QVERIFY(technical(dialog)->toPlainText().contains(QString::fromStdString(base.sha256())));
        QVERIFY(technical(dialog)->isHidden());
        QCOMPARE(dialog.findChild<QTableView*>("weakDeclarationFields")->model()->rowCount(), 0);
        QCOMPARE(dialog.findChild<QTableView*>("weakDeclarationProofs")->model()->rowCount(), 0);
        QVERIFY(!editor.is_dirty() && !editor.can_undo());
        const auto render = qEnvironmentVariable("DIFFZILLA_DECLARATION_GUI_RENDER");
        if (!render.isEmpty()) {
            diffzilla::gui::apply_theme("white");
            QTest::qWait(60);
            QVERIFY(dialog.grab().save(render));
        }
        QVERIFY(apply(dialog)->isEnabled());
        apply(dialog)->click();
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        QVERIFY(dialog.review());
        QVERIFY(d::apply_weak_declaration_repair(editor, *dialog.review(), f.image, base));
        QCOMPARE(editor.undo_labels().size(), std::size_t(1));
        QCOMPARE(weak_externals(editor.draft()).declarations.size(), std::size_t(1));
        QVERIFY(editor.undo() && !editor.is_dirty() && editor.redo());
    }
    void explicit_update_and_noop()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()), true);
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        const auto base = object({"_Unused"}, 3);
        WeakDeclarationDialog dialog(editor.draft(), f.image, base, "unit");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(summary(dialog)->toPlainText().contains("already exists"), 15000);
        QVERIFY(!dialog.review() && !apply(dialog)->isEnabled());
        auto* choice = dialog.findChild<QComboBox*>("weakDeclarationExisting");
        const int update = choice->findData("decl");
        QVERIFY(update > 0);
        choice->setCurrentIndex(update);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.review().has_value(), 15000);
        QCOMPARE(dialog.review()->summary().after.id, std::string("decl"));
        QCOMPARE(dialog.review()->summary().after.search, 3u);
        QVERIFY(summary(dialog)->toPlainText().contains("Before: _Unused"));
        QVERIFY(technical(dialog)->toPlainText().contains("Declaration before: decl"));
        QVERIFY(apply(dialog)->isEnabled());
        dialog.findChild<QComboBox*>("weakDeclarationFallback")->setEditText("missing");
        QVERIFY(!dialog.review() && !apply(dialog)->isEnabled());
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(summary(dialog)->toPlainText().contains("Review refused:"), 15000);
        QVERIFY(!dialog.review());
        dialog.reject();
        WeakDeclarationDialog noop(editor.draft(), f.image, object(), "unit", "decl");
        noop.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(noop)->isEnabled(), 15000);
        prepare(noop)->click();
        QTRY_VERIFY_WITH_TIMEOUT(noop.review().has_value(), 15000);
        QVERIFY(!noop.review()->summary().changed && !apply(noop)->isEnabled());
        QVERIFY(summary(noop)->toPlainText().contains("No changes."));
    }
    void raw_slots_filter_and_exact_selection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        WeakDeclarationDialog dialog(editor.draft(), f.image, object({"_One", "_Two"}), "unit");
        dialog.show();
        auto* rows = dialog.findChild<QTableView*>("weakDeclarationRecords");
        auto* filter = dialog.findChild<QLineEdit*>("weakDeclarationFilter");
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        QCOMPARE(rows->model()->rowCount(), 2);
        filter->setText("_Two");
        QVERIFY(!apply(dialog)->isEnabled() && !prepare(dialog)->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(rows->isEnabled() && rows->model()->rowCount() == 1, 15000);
        QVERIFY(!rows->currentIndex().isValid() && !prepare(dialog)->isEnabled());
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QCOMPARE(rows->currentIndex().data(Qt::UserRole).toUInt(), 3u);
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        filter->clear();
        QTRY_VERIFY_WITH_TIMEOUT(rows->isEnabled() && rows->model()->rowCount() == 2 && prepare(dialog)->isEnabled(),
                                 15000);
        QCOMPARE(rows->currentIndex().data(Qt::UserRole).toUInt(), 3u);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.review().has_value(), 15000);
        QCOMPARE(dialog.review()->summary().after.name, std::string("_Two"));
        QCOMPARE(dialog.review()->summary().primary_raw_index, 3u);
        dialog.invalidate("Captured input changed");
        QVERIFY(!dialog.review() && !prepare(dialog)->isEnabled() && !apply(dialog)->isEnabled());
        QVERIFY(summary(dialog)->toPlainText().contains("Captured input changed"));
    }
    void bounded_virtual_records_and_parent_close()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        std::vector<std::string> names;
        for (unsigned n = 0; n < 4096; ++n)
            names.push_back("_Unused" + std::to_string(n));
        const auto base = object(names);
        auto parent = std::make_unique<QWidget>();
        QPointer<WeakDeclarationDialog> dialog =
            new WeakDeclarationDialog(editor.draft(), f.image, base, "unit", {}, {}, parent.get());
        dialog->show();
        auto* rows = dialog->findChild<QTableView*>("weakDeclarationRecords");
        QTRY_VERIFY_WITH_TIMEOUT(rows->isEnabled() && rows->model()->rowCount() == 4096, 15000);
        QVERIFY(dialog->findChildren<QTableWidget*>().empty());
        rows->setCurrentIndex(rows->model()->index(4095, 0));
        prepare(*dialog)->click();
        parent.reset();
        QVERIFY(!dialog);
        QTest::qWait(50);
        QVERIFY(!editor.is_dirty() && !editor.can_undo());
    }
    void unavailable_and_unsupported_inputs()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        WeakDeclarationDialog no_image(editor.draft(), {}, object(), "unit");
        no_image.show();
        QTRY_VERIFY_WITH_TIMEOUT(no_image.findChild<QTableView*>("weakDeclarationRecords")->isEnabled(), 15000);
        QVERIFY(!prepare(no_image)->isEnabled());
        QVERIFY(no_image.findChild<QLabel*>("weakDeclarationStatus")->text().contains("Attach the verified"));
        no_image.reject();
        WeakDeclarationDialog no_records(editor.draft(), f.image, object({}), "unit");
        no_records.show();
        QTRY_VERIFY_WITH_TIMEOUT(no_records.findChild<QTableView*>("weakDeclarationRecords")->isEnabled(), 15000);
        QCOMPARE(no_records.findChild<QTableView*>("weakDeclarationRecords")->model()->rowCount(), 0);
        QVERIFY(!prepare(no_records)->isEnabled());
        no_records.reject();
        WeakDeclarationDialog value_name(editor.draft(), f.image, object({"__real@3f800000"}), "unit");
        value_name.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(value_name)->isEnabled(), 15000);
        prepare(value_name)->click();
        QTRY_VERIFY_WITH_TIMEOUT(summary(value_name)->toPlainText().contains("value-named weak primary"), 15000);
        QVERIFY(!value_name.review() && !apply(value_name)->isEnabled());
    }

    void original_fields_future_context_and_proof_roster()
    {
        try {
            QTemporaryDir temp;
            QVERIFY(temp.isValid());
            const auto root = fs::path(temp.path().toStdWString());
            testing::DiffRoutingFixture fixture(root);
            auto p = fixture.project;
            const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
            p.schema_version = 3;
            p.required_features["weak-externals"] = 1;
            p.extra_tables.push_back(
                {"evidence/declarations.csv",
                 metadata_schema(MetadataKind::Evidence).header,
                 {{"decl", "weak-external-v1", "target-a", "source", "1",
                   R"({"version":1,"unit_kind":"unit","unit":"unit-a","name":"_Unused","fallback_kind":"member","search":2})"},
                  {"projection", "weak-reference-v1", "call", "source", "1",
                   R"({"version":1,"declaration":"decl","context":"member","source":"caller-a","addend":0})"}}});
            testing::DiffRoutingFixture::reverify(p, *image);
            auto loads = std::ranges::find(p.fold_groups, std::string("loads"), &FoldGroup::id);
            QVERIFY(loads != p.fold_groups.end());
            loads->verification_digest = std::string(64, 'f');
            save_project_new(p, root / "review-project");
            detail::RevisionEditor editor(load_project_snapshot(root / "review-project"));
            const auto base = d::parse_coff(emit_coff(ExportPlan({},
                                                                 {{"fallback",
                                                                   "_target-a",
                                                                   SymbolBinding::External,
                                                                   SymbolKind::Function,
                                                                   UndefinedSymbol{Rva{0x1020}},
                                                                   {}},
                                                                  {"weak",
                                                                   "_Unused",
                                                                   SymbolBinding::External,
                                                                   SymbolKind::Function,
                                                                   WeakUndefinedSymbol{"fallback", 3},
                                                                   {}}},
                                                                 {}))
                                                .bytes);
            WeakDeclarationDialog dialog(editor.draft(), image, base, "unit-a", "decl");
            dialog.show();
            QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
            prepare(dialog)->click();
            QTRY_VERIFY_WITH_TIMEOUT(dialog.review().has_value(), 15000);
            auto* fields = dialog.findChild<QTableView*>("weakDeclarationFields");
            QCOMPARE(fields->model()->rowCount(), 1);
            fields->setCurrentIndex(fields->model()->index(0, 0));
            const auto details = dialog.findChild<QPlainTextEdit*>("weakDeclarationFieldDetails")->toPlainText();
            QVERIFY(details.contains("Relocation: call") && details.contains("File offset: 0x201"));
            QVERIFY(details.contains("Destination RVA: 0x1020") && details.contains("Relocation target in the mapping: target"));
            auto* effects = dialog.findChild<QTableView*>("weakDeclarationEffects");
            QVERIFY(effects && effects->model()->rowCount() >= 2);
            QVERIFY(dialog.review()->summary().effects.front().future_default);
            auto* proofs = dialog.findChild<QTableView*>("weakDeclarationProofs");
            QVERIFY(proofs->model()->rowCount() >= 1);
            bool cleared = false;
            for (int n = 0; n < proofs->model()->rowCount(); ++n)
                cleared |= proofs->model()->index(n, 0).data().toString() == "Out-of-date record cleared" &&
                           proofs->model()->index(n, 1).data().toString() == "loads";
            QVERIFY(cleared);
            const auto render = qEnvironmentVariable("DIFFZILLA_DECLARATION_CONTEXT_RENDER");
            if (!render.isEmpty()) {
                dialog.findChild<QTabWidget*>("weakDeclarationTabs")->setCurrentIndex(1);
                QTest::qWait(60);
                QVERIFY(dialog.grab().save(render));
            }
            QVERIFY(!editor.is_dirty() && !editor.can_undo());
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
    }

    void independent_capture_channels()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        Session session;
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        int completed = 0;
        std::vector<DiffUnitCapture> captures;
        const auto receive = [&](DiffUnitCapture capture) {
            captures.push_back(std::move(capture));
            ++completed;
        };
        session.read_weak_declaration_unit("unit", receive, true);
        session.read_weak_decision_unit("unit", receive, true);
        session.read_diff_unit("unit", receive, DiffTargetSource::Applied, true);
        QTRY_COMPARE_WITH_TIMEOUT(completed, 3, 15000);
        for (const auto& c : captures)
            QVERIFY(c.problem.isEmpty() && c.revision.valid() && c.image && c.unit && c.unit->id == "unit");
        QVERIFY(!session.info().dirty && !session.busy());
    }
    void window_function_free_entry_and_readonly_sources()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        const auto base = object();
        write(f.physical.object_path, base);
        auto context = std::make_shared<ProjectContext>();
        auto& session = context->session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        compare::Access window(compare::Kind::Object, context, [](Rva) {});
        window.setAttribute(Qt::WA_DeleteOnClose, false);
        window.show();
        window.findChild<QLineEdit*>("diffComparisonUnit")->setText("unit");
        window.open_object(text(f.physical.object_path));
        auto* entry = window.findChild<QAction*>("diffWeakDeclarationFromObject");
        QVERIFY(entry);
        QTRY_VERIFY_WITH_TIMEOUT(entry->isEnabled(), 15000);
        entry->trigger();
        QPointer<WeakDeclarationDialog> dialog;
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window.findChild<WeakDeclarationDialog*>()) && prepare(*dialog)->isEnabled(),
                                 15000);
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog->review().has_value(), 15000);
        const auto generation = session.info().generation;
        apply(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && session.info().generation > generation,
                                 15000);
        QTRY_VERIFY_WITH_TIMEOUT(!dialog, 15000);
        session.save("Save standalone declaration from GUI");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto saved = diffzilla::testing::read_saved_project(f.root);
        QCOMPARE(weak_externals(saved.project()).declarations.size(), std::size_t(1));
        QVERIFY(saved.project().references.empty() && saved.project().contributions.empty());
        auto* source = window.findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Saved)));
        QVERIFY(!entry->isEnabled());
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Applied)));
        write(f.physical.object_path, object({"_Unused"}, 3));
        window.open_object(text(f.physical.object_path));
        QTRY_VERIFY_WITH_TIMEOUT(entry->isEnabled(), 15000);
        entry->trigger();
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window.findChild<WeakDeclarationDialog*>()) && prepare(*dialog)->isEnabled(),
                                 15000);
        const auto declaration_id = weak_externals(saved.project()).declarations.front().id;
        auto* existing = dialog->findChild<QComboBox*>("weakDeclarationExisting");
        const int update = existing->findData(QString::fromStdString(declaration_id));
        QVERIFY(update > 0);
        existing->setCurrentIndex(update);
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog->review().has_value(), 15000);
        QVERIFY(dialog->review()->summary().changed && apply(*dialog)->isEnabled());
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Saved)));
        QVERIFY(!apply(*dialog)->isEnabled() && !prepare(*dialog)->isEnabled() && !dialog->review());
        dialog->reject();
        QTRY_VERIFY_WITH_TIMEOUT(!dialog, 15000);
        QVERIFY(errors.empty() && !session.info().dirty);
        const auto packet = f.physical.root.parent_path() / "package";
        QVERIFY(!export_project(saved, *f.image, packet).blocked);
        window.open_package(text(packet));
        auto* inventory = window.findChild<QAction*>("diffUnitWeakFromObject");
        QTRY_VERIFY_WITH_TIMEOUT(source->currentData().toInt() == static_cast<int>(DiffTargetSource::Package) &&
                                     inventory->isEnabled(),
                                 15000);
        QVERIFY(!entry->isEnabled());
        inventory->trigger();
        auto* view = window.findChild<QDialog*>("diffUnitWeakDialog");
        QVERIFY(view);
        QTRY_VERIFY_WITH_TIMEOUT(view->findChild<QTableWidget*>("unitWeakRows")->isEnabled(), 15000);
        QVERIFY(!view->findChild<QPushButton*>("unitWeakAuthor")->isEnabled());
        window.close();
    }
    void inventory_entry_uses_exact_record()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()), true);
        const auto base = object({"_Unused"}, 3);
        write(f.physical.object_path, base);
        auto context = std::make_shared<ProjectContext>();
        auto& session = context->session();
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        compare::Access window(compare::Kind::Object, context, [](Rva) {});
        window.setAttribute(Qt::WA_DeleteOnClose, false);
        window.show();
        window.findChild<QLineEdit*>("diffComparisonUnit")->setText("unit");
        window.open_object(text(f.physical.object_path));
        auto* inventory = window.findChild<QAction*>("diffUnitWeakFromObject");
        QTRY_VERIFY_WITH_TIMEOUT(inventory->isEnabled(), 15000);
        inventory->trigger();
        auto* view = window.findChild<QDialog*>("diffUnitWeakDialog");
        QVERIFY(view);
        auto* author = view->findChild<QPushButton*>("unitWeakAuthor");
        QVERIFY(author);
        QTRY_VERIFY_WITH_TIMEOUT(author->isEnabled(), 15000);
        author->click();
        QPointer<WeakDeclarationDialog> dialog;
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window.findChild<WeakDeclarationDialog*>()) && prepare(*dialog)->isEnabled(),
                                 15000);
        QCOMPARE(dialog->findChild<QComboBox*>("weakDeclarationExisting")->currentData().toString(), QString("decl"));
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog->review().has_value(), 15000);
        QCOMPARE(dialog->review()->summary().after.id, std::string("decl"));
        dialog->reject();
        QTRY_VERIFY_WITH_TIMEOUT(!dialog, 15000);
        window.findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(1);
        QVERIFY(!author->isEnabled());
        window.close();
    }
};
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("weak-declaration-authoring");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    WeakDeclarationTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_weak_declaration_tests.moc"
