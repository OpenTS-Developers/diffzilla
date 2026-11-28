#include "gui_compare_access.hpp"
#include "gui/diff_rows.hpp"
#include <QScopeGuard>
#include <QSignalSpy>
#include <QComboBox>
#include <QPushButton>
#include <QtTest>
using namespace diffzilla;
using namespace diffzilla::gui;
class FunctionDiffViewTests : public QObject {
    Q_OBJECT
private slots:
    void owns_header_layout_and_reports_requests_without_host_widgets() {
        unsigned changed=0,reloads=0,builds=0;
        FunctionDiffHost callbacks;callbacks.source_changed=[&]{++changed;};callbacks.reload=[&]{++reloads;};callbacks.build=[&]{++builds;};
        FunctionDiffView view(std::move(callbacks),nullptr);
        QVERIFY(view.layout());QVERIFY(view.isAncestorOf(testing::compare::WorkerProbe::view_rows(view)));
        auto* source=view.findChild<QComboBox*>("diffTargetSource");QVERIFY(source);
        QVERIFY(view.isAncestorOf(source));view.set_source(1);QCOMPARE(changed,1u);
        view.findChild<QPushButton*>("diffRefresh")->click();view.findChild<QPushButton*>("diffBuild")->click();
        QCOMPARE(reloads,1u);QCOMPARE(builds,1u);
        QVERIFY(!view.findChild<QLabel*>("diffChipBuild"));QVERIFY(!view.findChild<QLabel*>("diffChipUnsaved"));
        QVERIFY(!view.findChild<QLabel*>("diffChipCriteria"));QVERIFY(!view.findChild<QLabel*>("diffChipMasks"));
        FunctionDiffFrame frame;FunctionDiffPresentation state;state.file="synthetic.obj";
        view.present(frame,state);QCOMPARE(view.findChild<QLabel*>("diffTargetName")->text(),QString("No symbol selected"));
        QCOMPARE(view.findChild<QLabel*>("diffBaseFile")->text(),QString("synthetic.obj"));
    }
    void may_change_explains_the_score_without_renaming_the_state() {
        MayChangeIndicator indicator("syntheticMayChange", nullptr);
        indicator.set_reasons({{MayChange::SizeUnconfirmed, "The end of the symbol was inferred."},
                               {MayChange::ComparisonUnfinished, "Some instructions could not be lined up."}});
        QCOMPARE(indicator.text(), QString("may change: size unconfirmed +1"));
        QCOMPARE(indicator.level(), ChipLevel::Warning);
        QVERIFY(indicator.toolTip().contains("This score is based on what could be compared."));
        QVERIFY(indicator.toolTip().contains("The end of the symbol was inferred."));
        QVERIFY(indicator.toolTip().contains("Some instructions could not be lined up."));
    }
    void name_notice_does_not_move_the_selected_instruction() {
        FunctionDiffView view({}, nullptr);
        auto input = std::make_shared<diff::SymbolInput>();
        input->name = "synthetic-code";
        input->bytes.assign(60, std::byte{0x90});
        input->bytes.back() = std::byte{0xc3};
        input->size = static_cast<std::uint32_t>(input->bytes.size());
        const auto result = std::make_shared<const diff::Result>(diff::compare(*input, *input));
        view.install({input, input, result, {}, {}}, true);
        view.resize(800, 400);
        view.show();
        auto* rows = testing::compare::WorkerProbe::view_rows(view);
        auto* notice = view.findChild<QWidget*>("diffNameFix");
        auto* words = view.findChild<QLabel*>("diffNameFixText");
        auto* apply = view.findChild<QPushButton*>("diffApplyNameFix");
        QVERIFY(rows && notice && words && apply);
        QVERIFY(rows->model()->rowCount() > 20);
        const auto index = rows->model()->index(rows->model()->rowCount() - 2, 0);
        rows->setCurrentIndex(index);
        rows->scrollToBottom();
        QApplication::processEvents();
        const auto rect = [&] {
            const auto visual = rows->visualRect(index);
            return QRect(rows->viewport()->mapTo(&view, visual.topLeft()), visual.size());
        };
        const auto before = rect();
        const auto table_geometry = rows->geometry();
        QVERIFY(notice->isHidden());
        const auto verify_position = [&] {
            QCOMPARE(rows->currentIndex(), index);
            QCOMPARE(rows->geometry(), table_geometry);
            QCOMPARE(rect(), before);
        };
        view.set_name_fix(4, "the relocation has no name in the original.", true);
        QApplication::processEvents();
        QVERIFY(notice->isVisible() && apply->isEnabled());
        qInfo() << "Selected instruction (hidden, shown):" << before << rect();
        verify_position();
        const QString long_name(250, u'X');
        view.set_name_fix(4, QString("the original calls this address %1, your object calls it %2.").arg(long_name, long_name), false);
        QApplication::processEvents();
        QVERIFY(notice->isVisible() && !apply->isEnabled());
        QVERIFY(words->text().contains(long_name));
        verify_position();
        view.set_name_fix(-1, {}, false);
        QApplication::processEvents();
        QVERIFY(notice->isHidden());
        verify_position();
    }
    void delayed_data_render_discards_previous_follow_request() {
        std::uint64_t request=1;
        FunctionDiffHost callbacks;callbacks.is_current=[]{return true;};callbacks.suspended=[]{return false;};
        callbacks.presentation_changed=[](const QString&,bool){};callbacks.request=[&]{return request;};
        FunctionDiffView view(std::move(callbacks),nullptr);
        auto input=std::make_shared<diff::SymbolInput>();input->name="synthetic-data";input->storage=diff::Storage::Data;
        input->bytes={std::byte{1},std::byte{2},std::byte{3},std::byte{4}};input->size=4;
        auto result=std::make_shared<const diff::Result>(diff::compare(*input,*input));
        QVERIFY(result->data_statistics);view.install({input,input,result,{},{}},false);
        std::promise<void> started,released;auto release=released.get_future().share();
        auto finish=qScopeGuard([&]{released.set_value();});
        testing::compare::WorkerProbe::delay_render(view,release,started);
        QVERIFY(started.get_future().wait_for(std::chrono::seconds(5))==std::future_status::ready);
        QSignalSpy resets(testing::compare::WorkerProbe::view_model(view),&QAbstractItemModel::modelReset);
        view.render_data();++request;
        // The new capture has not arrived yet; the old frame remains installed.
        released.set_value();finish.dismiss();
        QVERIFY(QTest::qWaitFor([&]{return view.idle();},5000));
        QCOMPARE(resets.count(),0);
        QVERIFY(!view.findChild<QLabel*>("diffDataViewStatus")->text().startsWith("Showing"));
    }
    void masked_data_summary_counts_the_scored_bytes() {
        FunctionDiffView view({}, nullptr);
        auto original = std::make_shared<diff::SymbolInput>();
        original->name = "synthetic-data";
        original->storage = diff::Storage::Data;
        original->bytes = {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        original->size = 4;
        auto object = std::make_shared<diff::SymbolInput>(*original);
        object->bytes[0] = std::byte{0};
        diff::CompareOptions options;
        options.target_masks = {{0, 1}};
        const auto result = std::make_shared<const diff::Result>(diff::compare(*original, *object, options));
        const auto& scored = diff::scored_result(*result);
        QVERIFY(scored.masked && scored.masked->strict_percent == 100.0);
        view.present_data({original, object, result, {}, {}}, {}, {}, {}, {});
        QCOMPARE(view.findChild<QLabel*>("diffDataSummary")->text(), QString("3 of 3 scored bytes equal"));
    }
};
QTEST_MAIN(FunctionDiffViewTests)
#include "gui_function_diff_view_tests.moc"
