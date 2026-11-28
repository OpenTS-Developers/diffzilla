#include "../src/diff_ordinary_repair.hpp"
#include "../src/diff_weak_declaration_repair.hpp"
#include "../src/diff_weak_repair.hpp"
#include "../src/revision_editor.hpp"
#include "../src/project_transaction.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "gui/theme.hpp"
#include "gui/weak_removal_dialog.hpp"
#include "gui/weak_repair_dialog.hpp"
#include <QAction>
#include <QApplication>
#include <iostream>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QTabWidget>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <chrono>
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
QString text(const fs::path& p)
{
    const auto s = p.generic_u8string();
    return QString::fromUtf8(reinterpret_cast<const char*>(s.data()), static_cast<qsizetype>(s.size()));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    const auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Synthetic GUI weak removal", sha256("GUI weak removal"), "64"}}});
    else
        source->rows.push_back({"weak-source", "Synthetic GUI weak removal", sha256("GUI weak removal"), "64"});
    p.extra_tables.push_back({"evidence/weak-gui.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string id, std::string name, std::string unit = "unit", bool member = false)
{
    p.extra_tables.back().rows.push_back({id, "weak-external-v1", member ? "target-a" : "external", "weak-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + std::string(member ? "unit" : "module") +
                                              "\",\"unit\":\"" + unit + "\",\"name\":\"" + name +
                                              "\",\"fallback_kind\":\"" + (member ? "member" : "symbol") +
                                              "\",\"search\":2}"});
}
void projection(Project& p, std::string id = "projection", std::string context = "canonical", std::string source = "")
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", context == "canonical" ? "field" : "call",
                                          "weak-source", "2",
                                          "{\"version\":1,\"declaration\":\"used\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
struct Fixture {
    testing::DiffFixture physical;
    fs::path root;
    std::shared_ptr<const PeImage> image;
    explicit Fixture(const fs::path& parent, unsigned extras = 0)
        : physical(parent, true), root(parent / "weak-project"),
          image(std::make_shared<const PeImage>(load_pe(physical.image_path)))
    {
        auto p = physical.project;
        enable(p);
        declaration(p, "used", "_Weak");
        declaration(p, "unused", "_Unused");
        projection(p);
        for (unsigned n = 0; n < extras; ++n)
            declaration(p, "extra-" + std::to_string(n), "_Extra" + std::to_string(n));
        save_project_new(p, root);
    }
};
bool select(QTableView* table, const QString& id)
{
    for (int n = 0; n < table->model()->rowCount(); ++n) {
        const auto at = table->model()->index(n, 0);
        if (at.data(Qt::UserRole).toString() == id) {
            table->setCurrentIndex(at);
            table->selectRow(n);
            return true;
        }
    }
    return false;
}
QTableView* records(WeakRemovalDialog& dialog) { return dialog.findChild<QTableView*>("weakRemovalRecords"); }
QPushButton* prepare(WeakRemovalDialog& dialog) { return dialog.findChild<QPushButton*>("weakRemovalPrepare"); }
QPushButton* apply(WeakRemovalDialog& dialog) { return dialog.findChild<QPushButton*>("weakRemovalApply"); }
ProjectSnapshot read_saved_ordinary(const fs::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        try {
            return load_project_snapshot(root);
        } catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw;
            QTest::qWait(5);
        }
    }
}
} // namespace
class WeakRemovalTests final : public QObject
{
    Q_OBJECT
  private slots:


    void declaration_authoring_session_history_and_fences()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        Session session;
        QSignalSpy errors(&session,&Session::errorOccurred);
        session.open(text(f.root),text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&session.info().has_image&&!session.busy(),15000);
        const auto object=d::parse_coff(emit_coff(ExportPlan({},
            {{"fallback","_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}},
             {"weak","_Unused",SymbolBinding::External,SymbolKind::Data,WeakUndefinedSymbol{"fallback",3},{}}},{})).bytes);
        const auto primary=std::ranges::find_if(object.symbols(),[](const auto& s){return s.weak.has_value();});
        QVERIFY(primary!=object.symbols().end());
        const d::WeakDeclarationRepairRequest request{"unit","unused","external",
            static_cast<std::size_t>(primary-object.symbols().begin())};
        DiffUnitCapture capture;bool done=false;
        const auto read=[&] {
            done=false;
            session.read_weak_decision_unit("unit",[&](DiffUnitCapture c){capture=std::move(c);done=true;},true);
        };
        read();
        QTRY_VERIFY_WITH_TIMEOUT(done,15000);
        QVERIFY(capture.problem.isEmpty()&&capture.revision.valid()&&capture.image);
        const auto review=d::prepare_weak_declaration_repair(capture.revision,capture.image,object,request);
        QVERIFY(review.summary().fields.empty()&&review.summary().changed);
        session.apply_weak_declaration_repair(review,object,capture.generation,capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().dirty&&
            session.info().generation>capture.generation,15000);
        auto generation=session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&!session.info().dirty&&session.info().generation>generation,15000);
        generation=session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().dirty&&session.info().generation>generation,15000);
        session.save("Save standalone declaration");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&!session.info().dirty,15000);
        const auto saved=read_saved_ordinary(f.root);
        const auto weak=weak_externals(saved.project());
        QCOMPARE(weak.declarations.size(),std::size_t(2));
        QCOMPARE(weak.projections.size(),std::size_t(1));
        const auto unused=std::ranges::find(weak.declarations,std::string("unused"),&WeakExternalDeclaration::id);
        QVERIFY(unused!=weak.declarations.end());
        QCOMPARE(unused->search,3u);
        read();
        QTRY_VERIFY_WITH_TIMEOUT(done,15000);
        const auto noop=d::prepare_weak_declaration_repair(capture.revision,capture.image,object,request);
        QVERIFY(!noop.summary().changed);
        generation=session.info().generation;
        session.apply_weak_declaration_repair(noop,object,capture.generation,capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),15000);
        QCOMPARE(session.info().generation,generation);
        QVERIFY(!session.info().dirty&&errors.empty());
        // A review sealed before Undo cannot be adopted against another generation.
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>generation,15000);
        session.apply_weak_declaration_repair(noop,object,capture.generation,capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&!errors.empty(),15000);
        QVERIFY(errors.back().front().toString().contains("The weak declaration review uses an out-of-date project or image"));
    }

    void ordinary_authoring_session_history_and_fences()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        DiffUnitCapture capture;
        bool done = false;
        const auto read = [&] {
            done = false;
            session.read_weak_decision_unit(
                "unit",
                [&](DiffUnitCapture c) {
                    capture = std::move(c);
                    done = true;
                },
                true);
        };
        read();
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY(capture.problem.isEmpty() && capture.revision.valid() && capture.image);
        const auto review = d::prepare_ordinary_repair(capture.revision, capture.image,
                                                       {"unit", "field", FoldSourceContext::Canonical, {}});
        QVERIFY(review.summary().replaced_projection);
        session.apply_ordinary_repair(review, capture.generation, capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(
            !session.busy() && session.info().generation > capture.generation && session.info().dirty, 15000);
        auto generation = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && !session.info().dirty,
                                 15000);
        generation = session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && session.info().dirty,
                                 15000);
        session.save("Save ordinary mapping intent");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto saved = read_saved_ordinary(f.root);
        const auto model = weak_externals(saved.project());
        QCOMPARE(model.ordinary_overrides.size(), std::size_t(1));
        QVERIFY(model.projections.empty());
        QCOMPARE(model.declarations.size(), std::size_t(2));
        QCOMPARE(saved.project().required_features.at("weak-externals"), 1u);
        QCOMPARE(saved.project().references[0].target_id, std::string("external"));
        QCOMPARE(saved.project().references[0].addend, std::int64_t(0));
        read();
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        const auto noop = d::prepare_ordinary_repair(capture.revision, capture.image,
                                                     {"unit", "field", FoldSourceContext::Canonical, {}});
        QVERIFY(!noop.summary().changed);
        generation = session.info().generation;
        session.apply_ordinary_repair(noop, capture.generation, capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
        QCOMPARE(session.info().generation, generation);
        QVERIFY(!session.info().dirty);
        QVERIFY(errors.isEmpty());
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 15000);
        session.apply_ordinary_repair(noop, capture.generation, capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.size() == 1, 15000);
        QVERIFY(errors.back().front().toString().contains("out-of-date project or image"));
        QCOMPARE(read_saved_ordinary(f.root).project().digest, saved.project().digest);
        const auto old_epoch = capture.epoch;
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        read();
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY(capture.epoch != old_epoch);
        session.apply_ordinary_repair(noop, capture.generation, old_epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.size() == 2, 15000);
        QVERIFY(errors.back().front().toString().contains("out-of-date project or image"));
        QVERIFY(!session.info().dirty);
    }

    void version_two_member_repair_shows_all_contexts()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        testing::DiffRoutingFixture fixture(root);
        const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
        auto expected = fixture.project;
        enable(expected);
        declaration(expected, "used", "_Weak", "unit-a", true);
        projection(expected, "expected", "emission", "caller-a-copy");
        testing::DiffRoutingFixture::reverify(expected, *image);
        const auto object = d::parse_coff(emit_coff(prepare_unit_export(expected, "unit-a", *image).plan).bytes);
        const auto definition = d::find_definition(object, "_caller-a");
        QVERIFY(definition.has_value());
        auto p = fixture.project;
        enable(p);
        p.required_features["weak-externals"] = 1;
        p.extra_tables.back().rows.push_back(
            {"ordinary", "weak-reference-v2", "call", "weak-source", "3",
             R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"member","source":"caller-a"})"});
        testing::DiffRoutingFixture::reverify(p, *image);
        save_project_new(p, root / "ordinary-project");
        detail::RevisionEditor editor(load_project_snapshot(root / "ordinary-project"));
        WeakRepairDialog dialog(editor.draft(), image, object, *definition, "caller-a-copy", "unit-a", true,
                                {{"call", "target-a", "call"}}, {{1, "captured weak field"}}, nullptr);
        dialog.show();
        auto* apply_button = dialog.findChild<QPushButton*>("weakRepairApply");
        QTRY_VERIFY_WITH_TIMEOUT(apply_button->isEnabled(), 15000);
        auto* scope = dialog.findChild<QComboBox*>("weakRepairScope");
        scope->setCurrentIndex(scope->findData(static_cast<int>(FoldSourceContext::Member)));
        QVERIFY(!apply_button->isEnabled() && !dialog.review());
        dialog.findChild<QPushButton*>("weakRepairPrepare")->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply_button->isEnabled(), 15000);
        QVERIFY(dialog.review() && dialog.review()->summary().replaced_ordinary);
        auto* effects = dialog.findChild<QTableView*>("weakRepairEffects");
        QCOMPARE(effects->model()->rowCount(), 2);
        QVERIFY(effects->model()->index(0, 1).data().toString().contains("future"));
        auto* summary = dialog.findChild<QPlainTextEdit*>("weakRepairDetails");
        QVERIFY(summary->toPlainText().contains("Replaced saved not-weak decision: ordinary"));
        effects->setCurrentIndex(effects->model()->index(1, 0));
        QVERIFY(dialog.findChild<QPlainTextEdit*>("weakRepairEffectDetails")
                    ->toPlainText()
                    .contains("Existing active occurrence."));
        QCOMPARE(effects->model()->index(1, 5).data().toString(), QString("Decision changes"));
        auto* tabs = dialog.findChild<QTabWidget*>("weakRepairTabs");
        tabs->setCurrentIndex(1);
        const auto render = qEnvironmentVariable("DIFFZILLA_WEAK_MEMBER_REPAIR_RENDER");
        if (!render.isEmpty()) {
            QTest::qWait(80);
            QVERIFY(dialog.grab().save(render));
        }
        QVERIFY(d::apply_weak_repair(editor, *dialog.review(), image, object));
        QVERIFY(editor.undo() && !editor.is_dirty());
        dialog.invalidate("The mapping changed");
        QVERIFY(!apply_button->isEnabled() && !dialog.review());
    }

    void version_two_shared_repair_contexts_data()
    {
        QTest::addColumn<bool>("disabled");
        QTest::newRow("ordinary-protected") << false;
        QTest::newRow("disabled-inheritance") << true;
    }
    void version_two_shared_repair_contexts()
    {
        QFETCH(bool, disabled);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        testing::DiffRoutingFixture fixture(root);
        const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
        auto p = fixture.project;
        enable(p);
        p.required_features["weak-externals"] = 1;
        declaration(p, "used", "_Weak", "unit-a", true);
        projection(p, "default", "member", "caller-a");
        p.extra_tables.back().rows.push_back(
            {"incoming-weak", "weak-reference-v1", "incoming-call", "weak-source", "2",
             R"({"version":1,"declaration":"used","context":"canonical","source":"","addend":0})"});
        if (disabled) {
            const auto occurrence =
                std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
            QVERIFY(occurrence != p.fold_emissions.end());
            occurrence->enabled = false;
            occurrence->required = false;
        } else {
            p.extra_tables.back().rows.push_back(
                {"ordinary", "weak-reference-v2", "call", "weak-source", "3",
                 R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"emission","source":"caller-a-copy"})"});
        }
        testing::DiffRoutingFixture::reverify(p, *image);
        save_project_new(p, root / "shared-project");
        auto expected = p;
        auto& descriptor = expected.extra_tables.back().rows.front()[5];
        const auto at = descriptor.find("\"search\":2");
        QVERIFY(at != std::string::npos);
        descriptor.replace(at, std::string("\"search\":2").size(), "\"search\":3");
        testing::DiffRoutingFixture::reverify(expected, *image);
        const auto object = d::parse_coff(emit_coff(prepare_unit_export(expected, "unit-a", *image).plan).bytes);
        const auto definition = d::find_definition(object, "_Incoming");
        QVERIFY(definition.has_value());
        WeakRepairDialog dialog(load_project_read_view(root / "shared-project"), image, object, *definition, "incoming",
                                "unit-a", false, {{"incoming-call", "target-a", "incoming-call"}},
                                {{1, "captured weak field"}}, nullptr);
        dialog.show();
        auto* apply_button = dialog.findChild<QPushButton*>("weakRepairApply");
        QTRY_VERIFY_WITH_TIMEOUT(apply_button->isEnabled(), 15000);
        QVERIFY(dialog.review());
        auto* effects = dialog.findChild<QTableView*>("weakRepairEffects");
        QCOMPARE(effects->model()->rowCount(), 3);
        bool found = false;
        for (int row = 0; row < effects->model()->rowCount(); ++row) {
            if (effects->model()->index(row, 2).data().toString() != "caller-a-copy")
                continue;
            found = true;
            QCOMPARE(effects->model()->index(row, 5).data().toString(),
                     QString(disabled ? "Decision changes" : "Unchanged override"));
            effects->setCurrentIndex(effects->model()->index(row, 0));
            const auto detail = dialog.findChild<QPlainTextEdit*>("weakRepairEffectDetails")->toPlainText();
            QVERIFY(detail.contains(disabled ? "Existing disabled occurrence." : "saved not-weak decision [ordinary]"));
        }
        QVERIFY(found);
    }

    void ordinary_override_reveals_weak_default()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        auto p = f.project;
        enable(p);
        p.required_features["weak-externals"] = 1;
        declaration(p, "used", "_Weak", "unit-a", true);
        projection(p, "default", "member", "caller-a");
        p.extra_tables.back().rows.push_back(
            {"ordinary", "weak-reference-v2", "call", "weak-source", "3",
             R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"emission","source":"caller-a-copy"})"});
        const auto image = std::make_shared<const PeImage>(load_pe(f.image_path));
        testing::DiffRoutingFixture::reverify(p, *image);
        save_project_new(p, root / "weak-project");
        detail::RevisionEditor editor(load_project_snapshot(root / "weak-project"));
        WeakRemovalDialog dialog(editor.draft(), image, "unit-a");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 3, 15000);
        auto* filter = dialog.findChild<QLineEdit*>("weakRemovalFilter");
        filter->setText("ordinary");
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 1, 15000);
        // Each alias is checked from the full list, so a filter that kept the previous rows cannot pass.
        // The kind column says "Not weak"; the earlier word "Non-weak" still finds the row.
        QVERIFY(select(records(dialog), "ordinary"));
        QCOMPARE(records(dialog)->model()->index(records(dialog)->currentIndex().row(), 0).data().toString(), QString("Not weak"));
        for (const char* alias : {"Not weak", "not weak", "Not-weak", "not-weak", "Non-weak", "non-weak"}) {
            filter->clear();
            QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 3, 15000);
            filter->setText(alias);
            QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 1, 15000);
        }
        QVERIFY(select(records(dialog), "ordinary"));
        QVERIFY(!dialog.findChild<QCheckBox*>("weakRemovalCascade")->isVisible());
        auto* detail = dialog.findChild<QPlainTextEdit*>("weakRemovalDetails");
        QVERIFY(detail->toPlainText().contains("Source of the not-weak decision: weak-source:3"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QCOMPARE(dialog.review()->summary().removed_ordinary_overrides, std::vector<StableId>{"ordinary"});
        auto* effects = dialog.findChild<QTableView*>("weakRemovalEffects");
        QCOMPARE(effects->model()->rowCount(), 1);
        QVERIFY(effects->model()->index(0, 3).data().toString().contains("saved not-weak decision [ordinary]"));
        QVERIFY(effects->model()->index(0, 4).data().toString().contains("[default]"));
        QCOMPARE(effects->model()->index(0, 5).data().toString(), QString("Inherited default applies"));
        auto* summary = dialog.findChild<QPlainTextEdit*>("weakRemovalSummary");
        QVERIFY(summary->toPlainText().contains("1 not-weak override(s)"));
        QCOMPARE(dialog.findChild<QTableView*>("weakRemovalRemoved")->model()->rowCount(), 1);
        const auto render = qEnvironmentVariable("DIFFZILLA_ORDINARY_REMOVAL_RENDER");
        if (!render.isEmpty()) {
            QTest::qWait(80);
            QVERIFY(dialog.grab().save(render));
        }
        QVERIFY(d::apply_weak_removal(editor, *dialog.review(), image));
        QVERIFY(editor.undo());
        QCOMPARE(weak_externals(editor.draft()).ordinary_overrides.size(), std::size_t(1));
        QVERIFY(!editor.is_dirty());
        dialog.reject();

        // A weak occurrence can instead reveal an explicit ordinary default.
        auto& rows = p.extra_tables.back().rows;
        rows[1][5] = R"({"version":1,"declaration":"used","context":"emission","source":"caller-a-copy","addend":0})";
        rows[2][5] =
            R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"member","source":"caller-a"})";
        testing::DiffRoutingFixture::reverify(p, *image);
        save_project_new(p, root / "inverted-project");
        WeakRemovalDialog inverted(load_project_read_view(root / "inverted-project"), image, "unit-a");
        inverted.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(inverted)->isEnabled() && records(inverted)->model()->rowCount() == 3, 15000);
        QVERIFY(select(records(inverted), "default"));
        prepare(inverted)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(inverted)->isEnabled(), 15000);
        auto* inherited = inverted.findChild<QTableView*>("weakRemovalEffects");
        QVERIFY(inherited->model()->index(0, 4).data().toString().contains("saved not-weak decision [ordinary]"));
        QVERIFY(inherited->model()->index(0, 4).data().toString().contains("Member default [caller-a]"));
        QCOMPARE(inherited->model()->index(0, 5).data().toString(),
                 QString("Inherited not-weak default applies"));
    }
    void saved_snapshot_read_waits_for_metadata_reader()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        testing::DiffFixture f(fs::path(temp.path().toStdWString()), true);
        const auto before = load_project_snapshot(f.root);
        auto held = std::make_shared<std::unique_ptr<detail::ProjectTransaction>>(
            std::make_unique<detail::ProjectTransaction>(
                f.root, [before] { return before.project().files.materialize(); },
                [](const detail::ProjectFiles&) {}));
        bool refused_while_busy = false;
        try {
            (void)load_project_snapshot(f.root);
        } catch (const ProjectBusyError&) {
            refused_while_busy = true;
        }
        QVERIFY(refused_while_busy);
        // Model the independent metadata reader releasing its transaction on
        // the next event turn. Only ProjectBusyError is retried by the helper.
        QTimer::singleShot(0, [held] { held->reset(); });
        const auto saved = read_saved_ordinary(f.root);
        QCOMPARE(saved.project().digest, before.project().digest);
        QVERIFY(!*held);
    }
    void ordinary_only_session_history_save_and_stale_review()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        testing::DiffFixture f(root, true);
        auto p = f.project;
        enable(p);
        p.required_features["weak-externals"] = 1;
        p.extra_tables.back().rows.push_back(
            {"ordinary", "weak-reference-v2", "field", "weak-source", "3",
             R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"});
        save_project_new(p, root / "ordinary-project");
        const auto saved_digest = load_project_snapshot(root / "ordinary-project").project().digest;
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(text(root / "ordinary-project"), text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        compare::Access window = compare::new_object(project, [](Rva) {});
        window->show();
        auto* button = window->findChild<QAction*>("diffWeakDecisionsFromObject");
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QPointer<WeakRemovalDialog> dialog;
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(records(*dialog)->isEnabled() && records(*dialog)->model()->rowCount() == 1, 15000);
        QVERIFY(select(records(*dialog), "ordinary"));
        auto* detail = dialog->findChild<QPlainTextEdit*>("weakRemovalDetails");
        QVERIFY(detail->toPlainText().contains("Expression: saved not-weak decision"));
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(*dialog)->isEnabled(), 15000);
        QVERIFY(dialog->review());
        QVERIFY(dialog->review()->summary().effects.front().after.ordinary_override.empty());
        apply(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull() && !session.busy() && session.info().dirty, 15000);
        QCOMPARE(read_saved_ordinary(root / "ordinary-project").project().digest, saved_digest);
        auto generation = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && !session.info().dirty,
                                 15000);
        generation = session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && session.info().dirty,
                                 15000);
        session.save("Save reviewed ordinary removal");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto saved = read_saved_ordinary(root / "ordinary-project");
        QVERIFY(weak_externals(saved.project()).ordinary_overrides.empty());
        // With no ordinary override left, weak records need version 1, and none need no feature.
        const auto weak = weak_externals(saved.project());
        const auto& features = saved.project().required_features;
        QCOMPARE(features.contains("weak-externals") ? features.at("weak-externals") : 0u,
                 weak.declarations.empty() && weak.projections.empty() ? 0u : 1u);
        QVERIFY(errors.isEmpty());
        generation = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && session.info().dirty,
                                 15000);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(records(*dialog)->isEnabled() && records(*dialog)->model()->rowCount() == 1, 15000);
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(*dialog)->isEnabled(), 15000);
        generation = session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(!apply(*dialog)->isEnabled() && !dialog->review(), 15000);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(window.isNull() && dialog.isNull(), 15000);
    }
    void unused_cascade_filter_and_exact_facts()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        const auto snapshot = read_saved_ordinary(f.root);
        const auto digest = snapshot.project().digest;
        WeakRemovalDialog dialog(load_project_read_view(f.root), f.image, "unit");
        dialog.show();
        auto* table = records(dialog);
        QVERIFY(table);
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 3, 15000);
        QVERIFY(select(table, "used"));
        QVERIFY(prepare(dialog)->isEnabled());
        prepare(dialog)->click();
        auto* status = dialog.findChild<QLabel*>("weakRemovalStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("still has projections"), 15000);
        QVERIFY(!apply(dialog)->isEnabled() && !dialog.review());
        auto* cascade = dialog.findChild<QCheckBox*>("weakRemovalCascade");
        QVERIFY(cascade && cascade->isEnabled() && !cascade->isChecked());
        cascade->setChecked(true);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QCOMPARE(dialog.review()->summary().removed_projections.size(), std::size_t(1));
        QCOMPARE(dialog.findChild<QTableView*>("weakRemovalRemoved")->model()->rowCount(), 2);
        QCOMPARE(dialog.review()->summary().effects.size(), std::size_t(1));
        const auto& effect = dialog.review()->summary().effects.front();
        QCOMPARE(effect.original.target_id, std::string("external"));
        QCOMPARE(effect.before.weak_name, std::string("_Weak"));
        QVERIFY(effect.after.projection.empty());
        auto* detail = dialog.findChild<QPlainTextEdit*>("weakRemovalDetails");
        QVERIFY(detail->toPlainText().contains("Relocation target ID (unchanged): external"));
        auto* filter = dialog.findChild<QLineEdit*>("weakRemovalFilter");
        filter->setText("_unused");
        QVERIFY(!apply(dialog)->isEnabled() && !dialog.review());
        QTRY_COMPARE_WITH_TIMEOUT(table->model()->rowCount(), 0, 15000);
        filter->setText("_Unused");
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 1, 15000);
        QVERIFY(select(table, "unused"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QVERIFY(dialog.review()->summary().effects.empty());
        QCOMPARE(dialog.findChild<QTableView*>("weakRemovalRemoved")->model()->rowCount(), 1);
        QVERIFY(detail->toPlainText().contains("Source of the declaration: weak-source:1"));
        QSignalSpy accepted(&dialog, &QDialog::accepted);
        apply(dialog)->click();
        QCOMPARE(accepted.size(), 1);
        QCOMPARE(read_saved_ordinary(f.root).project().digest, digest);
    }
    void inherited_default_and_future_effects()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        auto p = f.project;
        enable(p);
        declaration(p, "used", "_Weak", "unit-a", true);
        projection(p, "default", "member", "caller-a");
        projection(p, "override", "emission", "caller-a-copy");
        const auto image = std::make_shared<const PeImage>(load_pe(f.image_path));
        testing::DiffRoutingFixture::reverify(p, *image);
        save_project_new(p, root / "weak-project");
        detail::RevisionEditor editor(load_project_snapshot(root / "weak-project"));
        WeakRemovalDialog dialog(editor.draft(), image, "unit-a");
        dialog.show();
        auto* table = records(dialog);
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 3, 15000);
        QVERIFY(select(table, "override"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        auto* effects = dialog.findChild<QTableView*>("weakRemovalEffects");
        QCOMPARE(effects->model()->rowCount(), 1);
        QCOMPARE(effects->model()->index(0, 5).data().toString(), QString("Inherited default applies"));
        QVERIFY(effects->model()->index(0, 4).data().toString().contains("[default]"));
        auto reviewed = dialog.review();
        QVERIFY(reviewed);
        QVERIFY(d::apply_weak_removal(editor, *reviewed, image));
        dialog.reject();
        WeakRemovalDialog member(editor.draft(), image, "unit-a");
        member.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(member)->isEnabled() && records(member)->model()->rowCount() == 2, 15000);
        QVERIFY(select(records(member), "default"));
        prepare(member)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(member)->isEnabled(), 15000);
        QVERIFY(member.review());
        const auto summary = member.review()->summary();
        QCOMPARE(summary.effects.size(), std::size_t(2));
        QVERIFY(summary.effects.front().future_default);
        QCOMPARE(member.findChild<QTableView*>("weakRemovalEffects")->model()->index(0, 5).data().toString(),
                 QString("Future default removed"));
        QCOMPARE(member.findChild<QTableView*>("weakRemovalProofs")->model()->rowCount(),
                 static_cast<int>(summary.refreshed_proofs.size() + summary.cleared_proofs.size()));
        const auto render = qEnvironmentVariable("DIFFZILLA_WEAK_REMOVAL_RENDER");
        if (!render.isEmpty()) {
            diffzilla::gui::apply_saved_theme();
            QTest::qWait(80);
            QVERIFY(member.grab().save(render));
        }
    }
    void missing_image_exact_unit_and_invalidation()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        WeakRemovalDialog no_image(load_project_read_view(f.root), {}, "unit");
        no_image.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(no_image)->isEnabled() && records(no_image)->model()->rowCount() == 3, 15000);
        QVERIFY(!prepare(no_image)->isEnabled());
        QVERIFY(no_image.findChild<QLabel*>("weakRemovalStatus")->text().contains("verified original image"));
        no_image.reject();
        WeakRemovalDialog wrong(load_project_read_view(f.root), f.image, "Unit");
        wrong.show();
        QTRY_VERIFY_WITH_TIMEOUT(wrong.findChild<QLabel*>("weakRemovalStatus")->text().contains("unavailable"), 15000);
        QVERIFY(!prepare(wrong)->isEnabled());
        wrong.reject();
        WeakRemovalDialog dialog(load_project_read_view(f.root), f.image, "unit");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 3, 15000);
        QVERIFY(select(records(dialog), "projection"));
        prepare(dialog)->click();
        dialog.invalidate("Synthetic edit started");
        QTest::qWait(150);
        QVERIFY(!apply(dialog)->isEnabled() && !prepare(dialog)->isEnabled() && !dialog.review());
        QCOMPARE(dialog.findChild<QLabel*>("weakRemovalStatus")->text(), QString("Synthetic edit started"));
        dialog.reject();
        QPointer<WeakRemovalDialog> pending = new WeakRemovalDialog(load_project_read_view(f.root), f.image, "unit");
        pending->setAttribute(Qt::WA_DeleteOnClose);
        pending->show();
        pending->close();
        QTRY_VERIFY_WITH_TIMEOUT(pending.isNull(), 15000);
        const auto digest = read_saved_ordinary(f.root).project().digest;
        auto* owner = new QWidget;
        QPointer<WeakRemovalDialog> preparing =
            new WeakRemovalDialog(load_project_read_view(f.root), f.image, "unit", owner);
        owner->show();
        preparing->show();
        QTRY_VERIFY_WITH_TIMEOUT(records(*preparing)->isEnabled() && records(*preparing)->model()->rowCount() == 3,
                                 15000);
        QVERIFY(select(records(*preparing), "projection"));
        prepare(*preparing)->click();
        delete owner;
        QVERIFY(preparing.isNull());
        QTest::qWait(100);
        QCOMPARE(read_saved_ordinary(f.root).project().digest, digest);
    }
    void data_view_proof_rows_and_raw_canonical_name()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        const auto image = std::make_shared<const PeImage>(testing::diff_data_view_image());
        const auto project = testing::diff_data_view_project(*image);
        save_project_new(project, root / "project");
        Section allocation{"value",
                           ".rdata",
                           Rva{0x2100},
                           4,
                           SectionKind::ReadOnlyData,
                           InitializedData{image->read(Rva{0x2100}, 16)}};
        const auto object = d::parse_coff(
            emit_coff(
                ExportPlan(
                    {allocation},
                    {{"owner", "_owner", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"value", 0}, {}},
                     {"weak",
                      "_WeakOwner",
                      SymbolBinding::External,
                      SymbolKind::Data,
                      WeakUndefinedSymbol{"owner", 2},
                      {}}},
                    {{"inside", "value", 8, RelocationKind::Dir32, "weak", 0}}))
                .bytes);
        const auto owner = d::find_definition(object, "_owner");
        QVERIFY(owner.has_value());
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        const auto repair = d::prepare_weak_repair(editor.draft(), image, object,
                                                   {"owner", "owner-module", "inside", "owner", *owner, 8, {}});
        QVERIFY(d::apply_weak_repair(editor, repair, image, object));
        WeakRemovalDialog dialog(editor.draft(), image, "owner-module");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 2, 15000);
        QVERIFY(select(records(dialog), QString::fromStdString(repair.summary().projection)));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        const auto& summary = dialog.review()->summary();
        QVERIFY(std::ranges::find(summary.refreshed_proofs, std::string("view-proof")) !=
                summary.refreshed_proofs.end());
        auto* proofs = dialog.findChild<QTableView*>("weakRemovalProofs");
        QCOMPARE(proofs->model()->rowCount(),
                 static_cast<int>(summary.refreshed_proofs.size() + summary.cleared_proofs.size()));
        bool found = false;
        for (int n = 0; n < proofs->model()->rowCount(); ++n)
            found |= proofs->model()->index(n, 0).data().toString() == "Rechecked" &&
                     proofs->model()->index(n, 1).data().toString() == "view-proof";
        QVERIFY(found);
        auto* effects = dialog.findChild<QTableView*>("weakRemovalEffects");
        QCOMPARE(effects->model()->rowCount(), 1);
        QVERIFY(effects->model()->index(0, 4).data().toString().contains("_owner [owner]"));
    }
    void implicit_module_beside_explicit_units()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = fs::path(temp.path().toStdWString());
        Fixture f(root);
        auto p = read_saved_ordinary(f.root).project();
        p.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        p.comparison_units.push_back(
            {"other-tu", "other", "Other TU", "other.obj", "src/other.cpp", {}, "weak-source:1"});
        save_project_new(p, root / "mixed");
        WeakRemovalDialog dialog(load_project_read_view(root / "mixed"), f.image, "unit");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 3, 15000);
        QVERIFY(select(records(dialog), "unused"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QCOMPARE(dialog.review()->summary().removed_declaration_records.size(), std::size_t(1));
        QCOMPARE(dialog.review()->summary().removed_declaration_records.front().unit_kind, WeakUnitKind::Module);
    }
    void virtual_rows_filter_large_declaration_roster()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()), 1536);
        WeakRemovalDialog dialog(load_project_read_view(f.root), f.image, "unit");
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 1539, 30000);
        auto* filter = dialog.findChild<QLineEdit*>("weakRemovalFilter");
        filter->setText("_Extra1535");
        QTRY_VERIFY_WITH_TIMEOUT(records(dialog)->isEnabled() && records(dialog)->model()->rowCount() == 1, 15000);
        QVERIFY(select(records(dialog), "extra-1535"));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QCOMPARE(dialog.review()->summary().removed_declaration_records.size(), std::size_t(1));
        QCOMPARE(dialog.review()->summary().removed_declaration_records.front().name, std::string("_Extra1535"));
    }
    void independent_session_channels_history_save_and_stale_apply()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        bool unit_done = false, decision_done = false, build_done = false, symbol_done = false;
        DiffUnitCapture capture;
        session.read_diff_unit(
            "unit", [&](DiffUnitCapture c) { unit_done = c.problem.isEmpty(); }, DiffTargetSource::Saved, true);
        session.read_weak_decision_unit(
            "unit",
            [&](DiffUnitCapture c) {
                capture = std::move(c);
                decision_done = true;
            },
            true);
        session.read_build_unit("unit", [&](BuildUnitCapture c) { build_done = c.problem.isEmpty(); }, true);
        session.read_diff_target("entry", {}, [&](DiffTargetCapture c) { symbol_done = c.problem.isEmpty(); }, true);
        QTRY_VERIFY_WITH_TIMEOUT(unit_done && decision_done && build_done && symbol_done, 15000);
        QVERIFY(capture.problem.isEmpty() && capture.revision.valid() && capture.image && capture.unit);
        QCOMPARE(capture.source, DiffTargetSource::Applied);
        QCOMPARE(capture.revision.work_stats().legacy_materializations, std::uint64_t(0));
        const auto review = d::prepare_weak_removal(capture.revision, capture.image,
                                                    {d::WeakRemovalKind::Projection, "projection", false});
        session.apply_weak_removal(review, capture.generation, capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(
            !session.busy() && session.info().generation > capture.generation && session.info().dirty, 15000);
        auto generation = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && !session.info().dirty,
                                 15000);
        generation = session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && session.info().dirty,
                                 15000);
        session.save("Save reviewed weak removal");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto stored = weak_externals(read_saved_ordinary(f.root).project());
        QVERIFY(stored.projections.empty());
        QCOMPARE(stored.declarations.size(), std::size_t(2));
        decision_done = false;
        session.read_weak_decision_unit(
            "unit",
            [&](DiffUnitCapture c) {
                capture = std::move(c);
                decision_done = true;
            },
            true);
        QTRY_VERIFY_WITH_TIMEOUT(decision_done, 15000);
        const auto old = d::prepare_weak_removal(capture.revision, capture.image,
                                                 {d::WeakRemovalKind::Declaration, "unused", false});
        generation = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 15000);
        session.apply_weak_removal(old, capture.generation, capture.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !errors.isEmpty(), 15000);
        QVERIFY(errors.back().front().toString().contains("The weak removal review uses an out-of-date project or image"));
        const auto still_saved = weak_externals(read_saved_ordinary(f.root).project());
        QCOMPARE(still_saved.declarations.size(), std::size_t(2));
        QVERIFY(still_saved.projections.empty());
    }
    void session_epoch_fence_after_reopen()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        DiffUnitCapture before, after;
        bool done = false;
        session.read_weak_decision_unit(
            "unit",
            [&](DiffUnitCapture c) {
                before = std::move(c);
                done = true;
            },
            true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY(before.problem.isEmpty() && before.image);
        const auto review =
            d::prepare_weak_removal(before.revision, before.image, {d::WeakRemovalKind::Declaration, "unused", false});
        session.open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && session.info().has_image && !session.busy(), 15000);
        done = false;
        session.read_weak_decision_unit(
            "unit",
            [&](DiffUnitCapture c) {
                after = std::move(c);
                done = true;
            },
            true);
        QTRY_VERIFY_WITH_TIMEOUT(done, 15000);
        QVERIFY(after.problem.isEmpty());
        QVERIFY(after.epoch != before.epoch);
        QVERIFY(errors.isEmpty());
        // Match the current generation deliberately: the distinct epoch must
        // refuse before native source-identity adoption is attempted.
        session.apply_weak_removal(review, after.generation, before.epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.size() == 1, 15000);
        QVERIFY(errors.front().front().toString().contains("The weak removal review uses an out-of-date project or image"));
        QVERIFY(!session.info().dirty);
        QCOMPARE(weak_externals(read_saved_ordinary(f.root).project()).declarations.size(), std::size_t(2));
    }
    void window_no_function_or_object_and_readonly_sources()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        auto project = std::make_shared<ProjectContext>();
        project->session().open(text(f.root), text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(project->session().info().loaded && !project->session().busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        auto* button = window->findChild<QAction*>("diffWeakDecisionsFromObject");
        QVERIFY(button);
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QPointer<WeakRemovalDialog> dialog;
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(records(*dialog)->isEnabled() && records(*dialog)->model()->rowCount() == 3, 15000);
        QVERIFY(window->findChild<QLineEdit*>("diffTargetSelector")->text().isEmpty());
        QVERIFY(select(records(*dialog), "projection"));
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(*dialog)->isEnabled(), 15000);
        apply(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull() && project->session().info().dirty && !project->session().busy(),
                                 15000);
        auto* source = window->findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Saved)));
        QTRY_VERIFY_WITH_TIMEOUT(!button->isEnabled(), 15000);
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Applied)));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT((dialog = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(records(*dialog)->isEnabled() && records(*dialog)->model()->rowCount() == 2, 15000);
        QVERIFY(select(records(*dialog), "unused"));
        prepare(*dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(*dialog)->isEnabled(), 15000);
        window.follow_symbol("entry", "unit");
        QTest::qWait(100);
        QVERIFY(apply(*dialog)->isEnabled() && dialog->review());
        project->session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!apply(*dialog)->isEnabled() && !dialog->review(), 15000);
        dialog->reject();
        QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(!project->session().busy() && !project->session().info().dirty, 15000);
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Package)));
        QTRY_VERIFY_WITH_TIMEOUT(!button->isEnabled(), 15000);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
        QVERIFY(!project->session().info().dirty);
        QCOMPARE(weak_externals(read_saved_ordinary(f.root).project()).projections.size(), std::size_t(1));
    }
};
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("weak-removal");
    QTemporaryDir settings;
    if (!settings.isValid())
        return 2;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    WeakRemovalTests tests;
    try {
        return QTest::qExec(&tests, argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "Weak removal GUI exception: " << error.what() << std::endl;
        return 1;
    }
}
#include "gui_weak_removal_tests.moc"
