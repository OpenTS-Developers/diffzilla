#include "../src/diff_ordinary_repair.hpp"
#include "../src/revision_editor.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "gui/ordinary_repair_dialog.hpp"
#include "gui/weak_removal_dialog.hpp"
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QMenu>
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
#include <fstream>
#include <iostream>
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
QString path_text(const fs::path& p)
{
    const auto s = p.generic_u8string();
    return QString::fromUtf8(reinterpret_cast<const char*>(s.data()), static_cast<qsizetype>(s.size()));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    const auto it = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    const std::vector<std::string> row{"weak-source", "Synthetic ordinary GUI", sha256("ordinary gui"), "8"};
    if (it == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header, {row}});
    else
        it->rows.push_back(row);
    p.extra_tables.push_back({"evidence/weak-gui.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, bool folded = false, std::string id = "used", std::string name = "_Weak")
{
    p.extra_tables.back().rows.push_back({id, "weak-external-v1", folded ? "target-a" : "external", "weak-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + std::string(folded ? "unit" : "module") +
                                              "\",\"unit\":\"" + (folded ? "unit-a" : "unit") + "\",\"name\":\"" +
                                              name + "\",\"fallback_kind\":\"" + (folded ? "member" : "symbol") +
                                              "\",\"search\":2}"});
}
void projection(Project& p, std::string context = "canonical", std::string source = "", std::string id = "projection")
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", context == "canonical" ? "field" : "call",
                                          "weak-source", "2",
                                          "{\"version\":1,\"declaration\":\"used\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
void ordinary(Project& p, std::string context = "member", std::string source = "caller-a")
{
    p.required_features["weak-externals"] = 1;
    p.extra_tables.back().rows.push_back(
        {"ordinary", "weak-reference-v2", "call", "weak-source", "3",
         "{\"version\":2,\"expression\":\"ordinary\",\"unit_kind\":\"unit\",\"unit\":\"unit-a\",\"context\":\"" +
             context + "\",\"source\":\"" + source + "\"}"});
}
struct Fixture {
    testing::DiffFixture physical;
    fs::path root;
    std::shared_ptr<const PeImage> image;
    explicit Fixture(const fs::path& parent, bool weak = true)
        : physical(parent, true), root(parent / "gui-project"),
          image(std::make_shared<const PeImage>(load_pe(physical.image_path)))
    {
        auto p = physical.project;
        if (weak) {
            enable(p);
            declaration(p);
            declaration(p, false, "unused", "_Unused");
            projection(p);
        }
        save_project_new(p, root);
    }
};
QTableView* scopes(OrdinaryRepairDialog& d) { return d.findChild<QTableView*>("ordinaryRepairScopes"); }
QPushButton* prepare(OrdinaryRepairDialog& d) { return d.findChild<QPushButton*>("ordinaryRepairPrepare"); }
QPushButton* apply(OrdinaryRepairDialog& d) { return d.findChild<QPushButton*>("ordinaryRepairApply"); }
bool select_scope(QTableView* table, FoldSourceContext context, std::string_view source)
{
    const auto text = QString::fromUtf8(source.data(), static_cast<qsizetype>(source.size()));
    for (int row = 0; row < table->model()->rowCount(); ++row) {
        const auto i = table->model()->index(row, 0);
        if (i.data(Qt::UserRole + 1).toInt() == static_cast<int>(context) && i.data(Qt::UserRole).toString() == text) {
            table->setCurrentIndex(i);
            table->selectRow(row);
            return true;
        }
    }
    return false;
}
bool select_record(QTableView* table, const QString& id)
{
    for (int row = 0; row < table->model()->rowCount(); ++row) {
        const auto i = table->model()->index(row, 0);
        if (i.data(Qt::UserRole).toString() == id) {
            table->setCurrentIndex(i);
            table->selectRow(row);
            return true;
        }
    }
    return false;
}
bool wait_for(const std::function<bool()>& condition, int timeout = 15000)
{
    QElapsedTimer clock;
    clock.start();
    while (!condition() && clock.elapsed() < timeout)
        QTest::qWait(5);
    return condition();
}
ProjectSnapshot saved(const fs::path& root)
{
    QElapsedTimer clock;
    clock.start();
    for (;;)
        try {
            return load_project_snapshot(root);
        } catch (const ProjectBusyError&) {
            if (clock.elapsed() > 5000)
                throw;
            QTest::qWait(5);
        }
}
std::optional<DiffUnitCapture> capture(Session& session, const StableId& unit)
{
    auto value = std::make_shared<std::optional<DiffUnitCapture>>();
    session.read_weak_decision_unit(unit, [value](DiffUnitCapture c) { *value = std::move(c); }, true);
    if (!wait_for([&] { return value->has_value(); }))
        return {};
    return **value;
}
// The trigger enters a real nested modal loop. A bounded timer drives the
// child, including cancellation/parent destruction before queued work returns.
QString modal_from(QWidget* host, const std::function<void()>& trigger, const std::function<bool(OrdinaryRepairDialog&)>& step)
{
    QPointer<QWidget> alive(host);
    QTimer pulse;
    QElapsedTimer clock;
    clock.start();
    QString error;
    QObject::connect(&pulse, &QTimer::timeout, [&] {
        if (!alive) {
            pulse.stop();
            return;
        }
        auto* child = alive->findChild<OrdinaryRepairDialog*>("ordinaryRepairDialog");
        if (child && step(*child)) {
            pulse.stop();
            return;
        }
        if (clock.elapsed() > 15000) {
            error = "Ordinary modal step timed out";
            pulse.stop();
            if (child)
                child->reject();
            else if (auto* unexpected = qobject_cast<QDialog*>(QApplication::activeModalWidget()))
                unexpected->reject();
        }
    });
    pulse.start(10);
    trigger();
    pulse.stop();
    return error;
}
QString modal(QWidget* host, QPushButton* trigger, const std::function<bool(OrdinaryRepairDialog&)>& step)
{
    return modal_from(host, [trigger] { trigger->click(); }, step);
}
QString modal(QWidget* host, QAction* trigger, const std::function<bool(OrdinaryRepairDialog&)>& step)
{
    return modal_from(host, [trigger] { trigger->trigger(); }, step);
}
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
} // namespace
class OrdinaryGuiTests final : public QObject
{
    Q_OBJECT
  private slots:
    void canonical_review_is_explicit_and_noop_keeps_evidence()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()), false);
        const auto base = saved(f.root);
        detail::RevisionEditor editor(base);
        OrdinaryRepairDialog dialog(editor.draft(), f.image, {"unit", "field", FoldSourceContext::Canonical, {}});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled(), 15000);
        QCOMPARE(scopes(dialog)->model()->rowCount(), 1);
        QVERIFY(prepare(dialog)->isEnabled());
        QVERIFY(!apply(dialog)->isEnabled());
        // The mapping field has no source, so the summary names the scope without empty brackets.
        const auto chosen = dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText();
        QVERIFY2(chosen.startsWith("Selected scope: Mapping field\n") && !chosen.contains("[]"), qPrintable(chosen));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QVERIFY(dialog.review());
        QVERIFY(!editor.is_dirty());
        QVERIFY(!editor.can_undo());
        const auto summary = dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText();
        QVERIFY(summary.contains("0x1001"));
        QVERIFY(summary.contains("Original field VA: 0x401001"));
        QVERIFY(summary.contains("Owner ID (unchanged): code"));
        QVERIFY(summary.contains("0x201"));
        QVERIFY(summary.contains("0x00402000"));
        QVERIFY(summary.contains("_External"));
        QVERIFY(summary.contains("changes the mapping only"));
        QVERIFY(summary.contains("File > Save saves it"));
        const auto review = *dialog.review();
        apply(dialog)->click();
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        QVERIFY(d::apply_ordinary_repair(editor, review, f.image));
        QCOMPARE(editor.undo_labels().size(), std::size_t(1));
        QCOMPARE(saved(f.root).project().digest, base.project().digest);
        OrdinaryRepairDialog noop(editor.draft(), f.image, {"unit", "field", FoldSourceContext::Canonical, {}});
        noop.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(noop)->isEnabled(), 15000);
        prepare(noop)->click();
        QTRY_VERIFY_WITH_TIMEOUT(noop.review().has_value(), 15000);
        QVERIFY(!noop.review()->summary().changed);
        QVERIFY(!apply(noop)->isEnabled());
        QCOMPARE(noop.review()->summary().ordinary, review.summary().ordinary);
        QVERIFY(noop.findChild<QPlainTextEdit*>("ordinaryRepairSummary")
                    ->toPlainText()
                    .contains("Source of the current not-weak decision"));
        QVERIFY(editor.undo() && !editor.is_dirty() && editor.redo());
        noop.reject();
    }
    void scope_changes_cancel_preflight_and_filter_keeps_exact_selection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        const auto image = std::make_shared<const PeImage>(load_pe(f.image_path));
        save_project_new(f.project, root / "native");
        const auto before = saved(root / "native");
        OrdinaryRepairDialog dialog(load_project_read_view(root / "native"), image,
                                    {"unit-a", "call", FoldSourceContext::Emission, "caller-a-copy"});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        QCOMPARE(scopes(dialog)->model()->rowCount(), 3);
        prepare(dialog)->click();
        QVERIFY(select_scope(scopes(dialog), FoldSourceContext::Member, "caller-a"));
        // A scope with a source names it in brackets.
        const auto member = dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText();
        QVERIFY2(member.startsWith("Selected scope: ") && member.section('\n', 0, 0).endsWith(" [caller-a]"), qPrintable(member));
        QTest::qWait(100);
        QVERIFY(!dialog.review());
        QVERIFY(!apply(dialog)->isEnabled());
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        QCOMPARE(dialog.review()->summary().request.context, FoldSourceContext::Member);
        auto* filter = dialog.findChild<QLineEdit*>("ordinaryRepairFilter");
        filter->setText("emission");
        QVERIFY(!dialog.review());
        QVERIFY(!apply(dialog)->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 1, 15000);
        QVERIFY(!scopes(dialog)->currentIndex().isValid());
        QVERIFY(!prepare(dialog)->isEnabled());
        for (const auto* query : {"Mapping field", "canonical"}) {
            filter->setText(query);
            QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 1, 15000);
            QCOMPARE(scopes(dialog)->model()->index(0, 0).data(Qt::UserRole + 1).toInt(), int(FoldSourceContext::Canonical));
        }
        filter->clear();
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 3, 15000);
        QCOMPARE(scopes(dialog)->currentIndex().data(Qt::UserRole).toString(), QString("caller-a"));
        QCOMPARE(scopes(dialog)->currentIndex().data(Qt::UserRole + 1).toInt(), int(FoldSourceContext::Member));
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        dialog.invalidate("Captured generation changed");
        QVERIFY(!dialog.review());
        QVERIFY(!apply(dialog)->isEnabled());
        QVERIFY(!prepare(dialog)->isEnabled());
        QVERIFY(!filter->isEnabled());
        dialog.reject();
        QCOMPARE(saved(root / "native").project().digest, before.project().digest);
    }
    void scopes_without_image_and_many_disabled_occurrences()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        const auto prototype = *std::ranges::find(f.project.fold_members, std::string("caller-a"), &FoldMember::id);
        for (unsigned n = 0; n < 2048; ++n) {
            auto member = prototype;
            member.id = "extra-" + std::to_string(n);
            member.name = "_Extra" + std::to_string(n);
            member.declaration_key = "synthetic-extra-" + std::to_string(n);
            f.project.fold_members.push_back(member);
            f.project.fold_emissions.push_back(
                {"extra-copy-" + std::to_string(n), member.id, "unit-a", "", false, false, "source:1"});
        }
        const auto image = load_pe(f.image_path);
        testing::DiffRoutingFixture::reverify(f.project, image);
        save_project_new(f.project, root / "many");
        OrdinaryRepairDialog dialog(load_project_read_view(root / "many"), {},
                                    {"unit-a", "call", FoldSourceContext::Canonical, {}});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled(), 15000);
        QCOMPARE(scopes(dialog)->model()->rowCount(), 4099);
        QVERIFY(!prepare(dialog)->isEnabled());
        auto* filter = dialog.findChild<QLineEdit*>("ordinaryRepairFilter");
        filter->setText("extra-copy-2047");
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 1, 15000);
        QVERIFY(select_scope(scopes(dialog), FoldSourceContext::Emission, "extra-copy-2047"));
        QCOMPARE(scopes(dialog)->model()->index(0, 3).data().toString(), QString("Disabled"));
        QVERIFY(!prepare(dialog)->isEnabled());
        filter->setText("EXTRA-COPY-2047");
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 0, 15000);
        filter->clear();
        QTRY_VERIFY_WITH_TIMEOUT(scopes(dialog)->isEnabled() && scopes(dialog)->model()->rowCount() == 4099, 15000);
        QCOMPARE(scopes(dialog)->currentIndex().data(Qt::UserRole).toString(), QString("extra-copy-2047"));
        dialog.reject();
    }
    void folded_effects_data()
    {
        QTest::addColumn<QString>("variant");
        for (const auto* s : {"emission", "member", "protected", "disabled"})
            QTest::newRow(s) << QString(s);
    }
    void folded_effects()
    {
        QFETCH(QString, variant);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        const auto image = std::make_shared<const PeImage>(load_pe(f.image_path));
        auto p = f.project;
        enable(p);
        declaration(p, true);
        projection(p, "member", "caller-a", "default");
        if (variant == "protected")
            projection(p, "emission", "caller-a-copy", "protected");
        if (variant == "disabled") {
            auto i = std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
            i->enabled = false;
            i->required = false;
        }
        testing::DiffRoutingFixture::reverify(p, *image);
        if (variant == "protected") {
            auto group = std::ranges::find(p.fold_groups, std::string("loads"), &FoldGroup::id);
            QVERIFY(group != p.fold_groups.end());
            group->verification_digest = std::string(64, 'f');
        }
        save_project_new(p, root / "native");
        detail::RevisionEditor editor(saved(root / "native"));
        const bool member = variant != "emission";
        OrdinaryRepairDialog dialog(editor.draft(), image,
                                    {"unit-a", "call", member ? FoldSourceContext::Member : FoldSourceContext::Emission,
                                     member ? "caller-a" : "caller-a-copy"});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        const auto review = *dialog.review();
        const auto& s = review.summary();
        QCOMPARE(s.effects.size(), std::size_t(member ? 2 : 1));
        auto* effects = dialog.findChild<QTableView*>("ordinaryRepairEffects");
        QVERIFY(effects);
        QCOMPARE(effects->model()->rowCount(), member ? 2 : 1);
        if (member) {
            QVERIFY(effects->model()->index(0, 1).data().toString().contains("future"));
            QVERIFY(s.replaced_projection && s.retained_declaration);
            QVERIFY(
                dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText().contains("even if unused"));
            if (variant == "protected") {
                QVERIFY(!s.effects.back().effective_decision_changes);
                QCOMPARE(s.effects.back().after.projection, std::string("protected"));
            }
            if (variant == "disabled") {
                QVERIFY(!s.effects.back().active);
                QVERIFY(s.effects.back().effective_decision_changes);
                QVERIFY(effects->model()->index(1, 1).data().toString().contains("disabled"));
            }
        }
        effects->setCurrentIndex(effects->model()->index(effects->model()->rowCount() - 1, 0));
        const auto details = dialog.findChild<QPlainTextEdit*>("ordinaryRepairEffectDetails")->toPlainText();
        QVERIFY(details.contains("Original field RVA: 0x"));
        QVERIFY(details.contains("Original field VA: 0x401001"));
        QVERIFY(details.contains("Observed relocation target RVA"));
        QVERIFY(details.contains("Folded choice (unchanged):"));
        QVERIFY(details.contains("Raw folded target name (unchanged): _target-a"));
        QVERIFY(details.contains("Copied source raw name: _caller-a"));
        QVERIFY(details.contains("Source (unchanged)"));
        auto* proofs = dialog.findChild<QTableView*>("ordinaryRepairProofs");
        QCOMPARE(proofs->model()->rowCount(), int(s.refreshed_proofs.size() + s.cleared_proofs.size()));
        if (variant == "protected") {
            QVERIFY(std::ranges::find(s.cleared_proofs, std::string("loads")) != s.cleared_proofs.end());
            bool visible = false;
            for (int row = 0; row < proofs->model()->rowCount(); ++row)
                visible |= proofs->model()->index(row, 1).data().toString() == "loads" &&
                           proofs->model()->index(row, 0).data().toString() == "Out-of-date record cleared";
            QVERIFY(visible);
        }
        apply(dialog)->click();
        QVERIFY(d::apply_ordinary_repair(editor, review, image));
        const auto weak = weak_externals(editor.draft());
        QCOMPARE(weak.ordinary_overrides.size(), std::size_t(1));
        QCOMPARE(weak.declarations.size(), std::size_t(1));
        QCOMPARE(weak.projections.size(), std::size_t(member ? (variant == "protected" ? 1 : 0) : 1));
        QCOMPARE(editor.undo_labels().size(), std::size_t(1));
        QVERIFY(editor.undo() && !editor.is_dirty() && editor.redo());
    }
    void absolute_zero_has_a_fixed_domain()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffFixture f(root, true);
        const auto initial = load_pe(f.image_path);
        auto bytes = std::vector<std::byte>(initial.bytes().begin(), initial.bytes().end());
        const std::byte body[]{std::byte{0x64}, std::byte{0xa1}, std::byte{0},   std::byte{0},
                               std::byte{0},    std::byte{0},    std::byte{0xc3}};
        std::copy(std::begin(body), std::end(body), bytes.begin() + 0x200);
        const auto image = std::make_shared<const PeImage>(parse_pe(bytes));
        auto p = f.project;
        p.schema_version = 3;
        p.required_features["absolute-references"] = 1;
        p.image.sha256 = image->sha256();
        p.contributions[0].size = 7;
        p.symbols[0].size = 7;
        p.symbols[1].rva.reset();
        p.symbols[1].absolute_value = 0;
        p.symbols[1].name = "__except_list";
        p.references[0].source = Rva{0x1002};
        p.references[0].observed_target.reset();
        p.references[0].observed_absolute_value = 0;
        save_project_new(p, root / "absolute");
        OrdinaryRepairDialog dialog(load_project_read_view(root / "absolute"), image,
                                    {"unit", "field", FoldSourceContext::Canonical, {}});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(prepare(dialog)->isEnabled(), 15000);
        prepare(dialog)->click();
        QTRY_VERIFY_WITH_TIMEOUT(apply(dialog)->isEnabled(), 15000);
        const auto text = dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText();
        QVERIFY(text.contains("Intended fixed ABS value: 0x0"));
        QVERIFY(text.contains("Original field VA: 0x401002"));
        QVERIFY(text.contains("Observed fixed ABS (unchanged): 0x0"));
        QVERIFY(text.contains("__except_list"));
        QCOMPARE(dialog.review()->summary().original_word, std::uint32_t(0));
        dialog.reject();
    }
    void rejected_and_unresolved_fields_are_not_reopened_data()
    {
        QTest::addColumn<bool>("rejected");
        QTest::newRow("rejected") << true;
        QTest::newRow("unresolved") << false;
    }
    void rejected_and_unresolved_fields_are_not_reopened()
    {
        QFETCH(bool, rejected);
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        Fixture f(root, false);
        auto p = f.physical.project;
        p.references[0].state = rejected ? ReferenceState::Rejected : ReferenceState::Unresolved;
        save_project_new(p, root / "decision");
        OrdinaryRepairDialog dialog(load_project_read_view(root / "decision"), f.image,
                                    {"unit", "field", FoldSourceContext::Canonical, {}});
        dialog.show();
        QTRY_VERIFY_WITH_TIMEOUT(
            dialog.findChild<QPlainTextEdit*>("ordinaryRepairSummary")->toPlainText().contains(rejected ? "Restore relocation" : "convert-relocations"),
            15000);
        QVERIFY(!prepare(dialog)->isEnabled());
        QVERIFY(!apply(dialog)->isEnabled());
        QVERIFY(!dialog.review());
        dialog.reject();
    }
    void stored_projection_entry_needs_no_object_and_uses_shared_history()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        const auto before = saved(f.root);
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        auto* stored = window->findChild<QAction*>("diffWeakDecisionsFromObject");
        QTRY_VERIFY_WITH_TIMEOUT(stored->isEnabled(), 15000);
        stored->trigger();
        QPointer<WeakRemovalDialog> parent;
        QTRY_VERIFY_WITH_TIMEOUT((parent = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        auto* records = parent->findChild<QTableView*>("weakRemovalRecords");
        QTRY_VERIFY_WITH_TIMEOUT(records->isEnabled() && records->model()->rowCount() > 0, 15000);
        QVERIFY(select_record(records, "unused"));
        auto* button = parent->findChild<QPushButton*>("weakRemovalOrdinary");
        QVERIFY(!button->isEnabled());
        QVERIFY(select_record(records, "projection"));
        QVERIFY(button->isEnabled());
        QVERIFY(window->findChild<QLineEdit*>("diffTargetSelector")->text().isEmpty());
        const auto generation = session.info().generation;
        bool started = false, reviewed = false;
        const auto error = modal(parent, button, [&](OrdinaryRepairDialog& child) {
            if (!started && prepare(child)->isEnabled()) {
                started = true;
                prepare(child)->click();
            }
            if (apply(child)->isEnabled()) {
                reviewed = child.review()->summary().retained_declaration.has_value();
                apply(child)->click();
                return true;
            }
            return false;
        });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(parent.isNull() && !session.busy() && session.info().generation > generation, 15000);
        QVERIFY(session.info().dirty);
        QVERIFY(errors.isEmpty());
        QCOMPARE(saved(f.root).project().digest, before.project().digest);
        auto current = capture(session, "unit");
        QVERIFY(current && current->problem.isEmpty());
        QCOMPARE(weak_externals(current->revision).ordinary_overrides.size(), std::size_t(1));
        auto gen = session.info().generation;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > gen, 15000);
        QVERIFY(!session.info().dirty);
        gen = session.info().generation;
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > gen, 15000);
        QVERIFY(session.info().dirty);
        session.save("Save ordinary GUI");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto result = weak_externals(saved(f.root).project());
        QCOMPARE(result.declarations.size(), std::size_t(2));
        QVERIFY(result.projections.empty());
        QCOMPARE(result.ordinary_overrides.size(), std::size_t(1));
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
    }
    void stored_member_default_can_add_one_occurrence_without_object()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        const auto image = load_pe(f.image_path);
        auto p = f.project;
        enable(p);
        declaration(p, true);
        ordinary(p);
        testing::DiffRoutingFixture::reverify(p, image);
        save_project_new(p, root / "native");
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        session.open(path_text(root / "native"), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        window->findChild<QLineEdit*>("diffComparisonUnit")->setText("unit-a");
        auto* button = window->findChild<QAction*>("diffWeakDecisionsFromObject");
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        button->trigger();
        QPointer<WeakRemovalDialog> parent;
        QTRY_VERIFY_WITH_TIMEOUT((parent = window->findChild<WeakRemovalDialog*>("weakRemovalDialog")), 15000);
        auto* records = parent->findChild<QTableView*>("weakRemovalRecords");
        QTRY_VERIFY_WITH_TIMEOUT(records->isEnabled() && records->model()->rowCount() > 0, 15000);
        QVERIFY(select_record(records, "ordinary"));
        bool picked = false, started = false, reviewed = false;
        const auto generation = session.info().generation;
        const auto error =
            modal(parent, parent->findChild<QPushButton*>("weakRemovalOrdinary"), [&](OrdinaryRepairDialog& child) {
                if (!picked && scopes(child)->isEnabled()) {
                    picked = select_scope(scopes(child), FoldSourceContext::Emission, "caller-a-copy");
                }
                if (picked && !started && prepare(child)->isEnabled()) {
                    started = true;
                    prepare(child)->click();
                }
                if (apply(child)->isEnabled()) {
                    const auto& s = child.review()->summary();
                    reviewed = !s.replaced_projection && s.effects.size() == 1 &&
                               s.effects[0].before.ordinary_override == "ordinary" &&
                               s.effects[0].before.decision_context == FoldSourceContext::Member;
                    apply(child)->click();
                    return true;
                }
                return false;
            });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 15000);
        const auto current = capture(session, "unit-a");
        QVERIFY(current && current->problem.isEmpty());
        const auto model = weak_externals(current->revision);
        QCOMPARE(model.ordinary_overrides.size(), std::size_t(2));
        QCOMPARE(model.declarations.size(), std::size_t(1));
        QVERIFY(model.projections.empty());
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
    }
    void stored_parent_invalidation_retires_child_review()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        WeakRemovalDialog parent(load_project_read_view(f.root), f.image, "unit");
        parent.show();
        auto* records = parent.findChild<QTableView*>("weakRemovalRecords");
        QTRY_VERIFY_WITH_TIMEOUT(records->isEnabled() && records->model()->rowCount() > 0, 15000);
        QVERIFY(select_record(records, "projection"));
        bool started = false, retired = false;
        const auto error =
            modal(&parent, parent.findChild<QPushButton*>("weakRemovalOrdinary"), [&](OrdinaryRepairDialog& child) {
                if (!started && prepare(child)->isEnabled()) {
                    started = true;
                    prepare(child)->click();
                }
                if (apply(child)->isEnabled()) {
                    parent.invalidate("The mapping changed");
                    retired = !child.review() && !apply(child)->isEnabled() && !prepare(child)->isEnabled();
                    child.reject();
                    return true;
                }
                return false;
            });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(retired);
        QVERIFY(!parent.ordinary_review());
        QVERIFY(!parent.review());
        parent.reject();
    }
    void closing_parent_during_child_preflight_is_safe()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        auto* owner = new QWidget;
        QPointer<QWidget> alive(owner);
        QPointer<WeakRemovalDialog> parent =
            new WeakRemovalDialog(load_project_read_view(f.root), f.image, "unit", owner);
        parent->show();
        auto* records = parent->findChild<QTableView*>("weakRemovalRecords");
        QTRY_VERIFY_WITH_TIMEOUT(records->isEnabled() && records->model()->rowCount() > 0, 15000);
        QVERIFY(select_record(records, "projection"));
        bool closed = false;
        const auto error =
            modal(parent, parent->findChild<QPushButton*>("weakRemovalOrdinary"), [&](OrdinaryRepairDialog& child) {
                if (prepare(child)->isEnabled()) {
                    prepare(child)->click();
                    delete owner;
                    closed = true;
                    return true;
                }
                return false;
            });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(closed && alive.isNull() && parent.isNull());
        QTest::qWait(30);
    }
    void live_entry_and_saved_source_are_fenced()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()));
        const auto before = saved(f.root);
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        window.follow_symbol("entry", "unit");
        window.open_object(path_text(f.physical.object_path));
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* button = window->findChild<QAction*>("diffOrdinaryRepair");
        QVERIFY(button);
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        auto* source = window->findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(source->findData(int(DiffTargetSource::Saved)));
        QTRY_VERIFY_WITH_TIMEOUT(!button->isEnabled(), 15000);
        source->setCurrentIndex(source->findData(int(DiffTargetSource::Applied)));
        auto* rename = window->findChild<QAction*>("diffRenameSymbol");
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        bool started = false, reviewed = false;
        const auto gen = session.info().generation;
        const auto error = modal(window, button, [&](OrdinaryRepairDialog& child) {
            if (!started && prepare(child)->isEnabled()) {
                started = true;
                prepare(child)->click();
            }
            if (apply(child)->isEnabled()) {
                reviewed = child.review()->summary().request.reference == "field";
                apply(child)->click();
                return true;
            }
            return false;
        });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > gen, 15000);
        QVERIFY(session.info().dirty);
        QVERIFY(errors.isEmpty());
        QCOMPARE(saved(f.root).project().digest, before.project().digest);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
    }
    void weak_marks_are_grouped_and_not_weak_is_recorded_without_a_stored_decision()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        Fixture f(fs::path(temp.path().toStdWString()), false);
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.physical.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        window.follow_symbol("entry", "unit");
        window.open_object(path_text(f.physical.object_path));
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* weak = window->findChild<QAction*>("diffWeakRepair");
        auto* not_weak = window->findChild<QAction*>("diffOrdinaryRepair");
        auto* rebind = window->findChild<QAction*>("diffRebindReference");
        auto* rename = window->findChild<QAction*>("diffRenameSymbol");
        QVERIFY(rows && weak && not_weak && rebind && rename);
        // Two sides of one decision, named for what they record. Neither changes a target or addend.
        QCOMPARE(weak->text(), QString("Mark relocation as weak…"));
        QCOMPARE(not_weak->text(), QString("Mark relocation as not weak…"));
        QVERIFY(not_weak->toolTip().contains("not weak") && not_weak->toolTip().contains("target and addend are unchanged"));
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 1, 15000);
        // In the Mapping menu they sit together under their own separator, below Change relocation target.
        auto* mapping = window->findChild<QMenu*>("diffMappingMenu");
        QVERIFY(mapping);
        const auto grouped = [&](const QList<QAction*>& entries) {
            const auto at = entries.indexOf(weak);
            return at > 0 && at + 2 < entries.size() && entries[at - 1]->isSeparator() && entries[at + 1] == not_weak &&
                   entries[at + 2]->isSeparator() && entries.indexOf(rebind) >= 0 && entries.indexOf(rebind) < at;
        };
        QVERIFY(grouped(mapping->actions()));
        const auto row_menu = [&](int row) {
            rows->setCurrentIndex(rows->model()->index(row, 0));
            QList<QAction*> seen;
            QTimer closer;
            QObject::connect(&closer, &QTimer::timeout, [&] {
                if (auto* popup = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
                    seen = popup->actions();
                    closer.stop();
                    popup->close();
                }
            });
            closer.start(1);
            QMetaObject::invokeMethod(rows, "customContextMenuRequested", Qt::DirectConnection,
                                      Q_ARG(QPoint, rows->visualRect(rows->currentIndex()).center()));
            closer.stop();
            return seen;
        };
        // A row with an accepted relocation and no stored decision: Mark relocation as not weak is the only route.
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(not_weak->isEnabled(), 15000);
        auto entries = row_menu(0);
        QVERIFY(grouped(entries));
        QVERIFY(not_weak->isVisible() && not_weak->isEnabled());
        QVERIFY(!weak->isVisible());
        // Renaming the original symbol is about the whole page: the Mapping menu has it, the row menu does not.
        QVERIFY(!entries.contains(rename));
        QVERIFY(mapping->actions().contains(rename));
        QCOMPARE(rename->text(), QString("Rename Entry in the mapping…"));
        QCOMPARE(rename->toolTip(), QString("Changes the raw linkage name of Entry in the mapping."));
        // A row with no relocation offers neither.
        entries = row_menu(1);
        QVERIFY(!entries.isEmpty());
        QVERIFY(!not_weak->isVisible() && !not_weak->isEnabled());
        QVERIFY(!weak->isVisible());
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(not_weak->isEnabled(), 15000);
        bool started = false, reviewed = false;
        const auto gen = session.info().generation;
        const auto error = modal(window, not_weak, [&](OrdinaryRepairDialog& child) {
            if (child.windowTitle() != "Mark relocation as not weak")
                return false;
            if (!started && prepare(child)->isEnabled()) {
                started = true;
                prepare(child)->click();
            }
            if (apply(child)->isEnabled()) {
                const auto& s = child.review()->summary();
                reviewed = s.request.reference == "field" && !s.existing_ordinary && !s.replaced_projection && s.changed;
                apply(child)->click();
                return true;
            }
            return false;
        });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > gen, 15000);
        QVERIFY(errors.isEmpty());
        const auto current = capture(session, "unit");
        QVERIFY(current && current->problem.isEmpty());
        const auto recorded = weak_externals(current->revision);
        QCOMPARE(recorded.projections.size(), std::size_t(0));
        QCOMPARE(recorded.ordinary_overrides.size(), std::size_t(1));
        QCOMPARE(recorded.ordinary_overrides[0].reference_id, std::string("field"));
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
    }
    void live_copied_field_uses_its_emission_scope()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const fs::path root(temp.path().toStdWString());
        testing::DiffRoutingFixture f(root);
        const auto image = load_pe(f.image_path);
        auto p = f.project;
        enable(p);
        declaration(p, true);
        projection(p, "member", "caller-a", "default");
        testing::DiffRoutingFixture::reverify(p, image);
        save_project_new(p, root / "native");
        auto project = std::make_shared<ProjectContext>();
        auto& session = project->session();
        session.open(path_text(root / "native"), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = compare::new_object(project, [](Rva) {});
        compare::Access alive(window);
        window->show();
        window->findChild<QLineEdit*>("diffComparisonUnit")->setText("unit-a");
        window.follow_symbol("caller-a-copy", "unit");
        window.open_object(path_text(f.package / "objects/unit.obj"));
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* button = window->findChild<QAction*>("diffOrdinaryRepair");
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        bool started = false, reviewed = false;
        const auto gen = session.info().generation;
        const auto error = modal(window, button, [&](OrdinaryRepairDialog& child) {
            if (!started && prepare(child)->isEnabled()) {
                started = true;
                prepare(child)->click();
            }
            if (apply(child)->isEnabled()) {
                const auto& s = child.review()->summary();
                reviewed = s.request.context == FoldSourceContext::Emission && s.request.source == "caller-a-copy" &&
                           !s.replaced_projection && s.effects.size() == 1 &&
                           s.effects[0].before.projection == "default";
                apply(child)->click();
                return true;
            }
            return false;
        });
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > gen, 15000);
        const auto current = capture(session, "unit-a");
        QVERIFY(current && current->problem.isEmpty());
        const auto weak = weak_externals(current->revision);
        QCOMPARE(weak.projections.size(), std::size_t(1));
        QCOMPARE(weak.ordinary_overrides.size(), std::size_t(1));
        QCOMPARE(weak.ordinary_overrides[0].source_id, std::string("caller-a-copy"));
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(alive.isNull(), 15000);
    }
};
namespace
{
int render_entry(const fs::path& path)
{
    QTemporaryDir temp;
    if (!temp.isValid())
        return 2;
    Fixture f(fs::path(temp.path().toStdWString()));
    auto project = std::make_shared<ProjectContext>();
    auto& session = project->session();
    session.open(path_text(f.root), path_text(f.physical.image_path));
    if (!wait_for([&] { return session.info().loaded && !session.busy(); }))
        return 3;
    auto window = compare::new_object(project, [](Rva) {});
    compare::Access alive(window);
    window->show();
    window.follow_symbol("entry", "unit");
    window.open_object(path_text(f.physical.object_path));
    auto* rows = window->findChild<QTableView*>("diffRows");
    auto* button = window->findChild<QAction*>("diffOrdinaryRepair");
    if (!wait_for([&] { return rows->model()->rowCount() > 0; })) {
        window->close();
        return 4;
    }
    rows->setCurrentIndex(rows->model()->index(0, 0));
    if (!wait_for([&] { return button->isEnabled(); })) {
        window->close();
        return 5;
    }
    QTest::qWait(50);
    const bool ok = window->grab().save(path_text(path), "PNG");
    window->close();
    if (!wait_for([&] { return alive.isNull(); }))
        return 6;
    return ok ? 0 : 7;
}
int render(const fs::path& path)
{
    QTemporaryDir temp;
    if (!temp.isValid())
        return 2;
    const fs::path root(temp.path().toStdWString());
    testing::DiffRoutingFixture f(root);
    const auto image = std::make_shared<const PeImage>(load_pe(f.image_path));
    auto p = f.project;
    enable(p);
    declaration(p, true);
    projection(p, "member", "caller-a", "default");
    auto it = std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    it->enabled = false;
    it->required = false;
    testing::DiffRoutingFixture::reverify(p, *image);
    save_project_new(p, root / "native");
    OrdinaryRepairDialog dialog(load_project_read_view(root / "native"), image,
                                {"unit-a", "call", FoldSourceContext::Member, "caller-a"});
    dialog.show();
    if (!wait_for([&] { return prepare(dialog)->isEnabled(); }))
        return 3;
    prepare(dialog)->click();
    if (!wait_for([&] { return apply(dialog)->isEnabled(); }))
        return 4;
    QTest::qWait(50);
    const auto summary = path.parent_path() / (path.stem().string() + "-summary.png");
    if (!dialog.grab().save(path_text(summary), "PNG"))
        return 5;
    dialog.findChild<QTabWidget*>("ordinaryRepairTabs")->setCurrentIndex(1);
    auto* effects = dialog.findChild<QTableView*>("ordinaryRepairEffects");
    effects->setCurrentIndex(effects->model()->index(1, 0));
    QTest::qWait(50);
    return dialog.grab().save(path_text(path), "PNG") ? 0 : 6;
}
} // namespace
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
    QCoreApplication::setApplicationName("ordinary-repair");
    QTemporaryDir settings;
    if (!settings.isValid())
        return 2;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    if (argc == 3 && std::string_view(argv[1]) == "--render")
        return render(fs::path(argv[2]));
    if (argc == 3 && std::string_view(argv[1]) == "--render-entry")
        return render_entry(fs::path(argv[2]));
    OrdinaryGuiTests tests;
    try {
        return QTest::qExec(&tests, argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "Ordinary GUI fixture exception: " << e.what() << "\n";
        return 1;
    }
}
#include "gui_ordinary_repair_tests.moc"
