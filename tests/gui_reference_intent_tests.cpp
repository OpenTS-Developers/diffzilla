#include "gui/weak_context_view.hpp"
#include <QAbstractItemModel>
#include <QApplication>
#include <QPlainTextEdit>
#include <QTableView>
#include <QtTest>
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
diff::WeakDecisionEffect effect()
{
    diff::WeakDecisionEffect result;
    result.unit = "unit";
    result.original = {"field", "owner", Rva{0x2000}, RelocationKind::Dir32, "native", -4, Rva{0x1000}};
    FoldReferenceChoice choice{"choice", "field", "unit", FoldSourceContext::Canonical, {}, "member", {}, {}};
    FoldMember member;
    member.id = "member";
    member.group_id = "fold";
    member.name = "_Logical";
    FoldGroup group;
    group.id = "fold";
    group.start = Rva{0xff0};
    result.ordinary_choice = choice;
    result.before_intent =
        detail::resolve_reference_intent(result.original, TargetValue{Rva{0x1004}}, &choice, &member, &group);
    result.after.projection = "projection";
    result.after.weak_name = "_Weak";
    result.after.fallback_name = "_Logical";
    result.after.addend = 16;
    result.after.search = 2;
    result.effective_decision_changes = true;
    return result;
}
} // namespace
class ReferenceIntentViewTests : public QObject
{
    Q_OBJECT
  private slots:
    void logical_and_original_addends()
    {
        auto row = effect();
        WeakContextView view("intent");
        view.resize(1120, 500);
        view.install(std::make_shared<const std::vector<diff::WeakDecisionEffect>>(std::vector{row}));
        auto* table = view.findChild<QTableView*>("intentEffects");
        QVERIFY(table);
        const auto before = table->model()->index(0, 3).data().toString();
        QVERIFY2(before.contains("_Logical + (16)"), qPrintable(before));
        QVERIFY(before.contains("original [native] + (-4)"));
        QVERIFY(table->model()->index(0, 4).data().toString().contains("_Weak -> _Logical + (16); search 2"));
        auto* details = view.findChild<QPlainTextEdit*>();
        QVERIFY(details);
        QVERIFY(details->toPlainText().contains("Addend (unchanged): -4"));
        const auto output = qEnvironmentVariable("DIFFZILLA_REFERENCE_INTENT_PREVIEW");
        if (!output.isEmpty()) {
            view.show();
            QApplication::processEvents();
            QVERIFY(view.grab().save(output));
        }
    }
    void invalid_before_remains_visible()
    {
        auto row = effect();
        row.before_intent.reset();
        row.before_intent_problem = "weak-fold-choice: conflicting saved fallback";
        WeakContextView view("problem");
        view.install(std::make_shared<const std::vector<diff::WeakDecisionEffect>>(std::vector{row}));
        auto* table = view.findChild<QTableView*>("problemEffects");
        QVERIFY(table);
        const auto before = table->model()->index(0, 3).data(Qt::ToolTipRole).toString();
        QVERIFY2(before.contains("unavailable: weak-fold-choice: conflicting saved fallback"), qPrintable(before));
        QVERIFY(table->model()->index(0, 4).data(Qt::ToolTipRole).toString().contains("_Weak"));
    }
};
QTEST_MAIN(ReferenceIntentViewTests)
#include "gui_reference_intent_tests.moc"
