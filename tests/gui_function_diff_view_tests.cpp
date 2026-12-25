#include "gui_compare_access.hpp"
#include "gui/diff_rows.hpp"
#include "gui/theme.hpp"
#include <QScopeGuard>
#include <QSignalSpy>
#include <QComboBox>
#include <QPushButton>
#include <QClipboard>
#include <QDir>
#include <QHelpEvent>
#include <QPainter>
#include <QTableView>
#include <QToolTip>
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
    void an_unknown_size_says_what_the_mapping_needs() {
        FunctionDiffView view({}, nullptr);
        const auto tip = [&](QJsonObject missing) {
            FunctionDiffFrame frame;
            missing["next_name"] = "_next<1>";
            frame.size_missing = std::move(missing);
            view.present(frame, {});
            return view.findChild<QLabel*>("diffChipBytesMatch")->toolTip();
        };
        QCOMPARE(tip({}), QString(bytes_match_tip));
        const auto bytes = tip({{"reason", "unnamed-bytes"}, {"rva", 0x100c}, {"bytes", 4}});
        QVERIFY2(bytes.startsWith(bytes_match_tip) && bytes.contains("4 bytes at ") && bytes.contains("100c", Qt::CaseInsensitive)
                     && bytes.contains("_next&lt;1&gt;"), qPrintable(bytes));
        QVERIFY(tip({{"reason", "unnamed-bytes"}, {"rva", 0x100c}, {"bytes", 1}}).contains("1 byte at "));
        QVERIFY(tip({{"reason", "jump-tables"}, {"rva", 0x100c}, {"bytes", 8}}).contains("symbol-leads"));
        QVERIFY(tip({{"reason", "next-unused"}}).contains("found no call or pointer to"));
        const auto unclear = tip({{"reason", "next-unclear"}, {"rva", 0x3084}});
        QVERIFY2(unclear.contains("The code at ") && unclear.contains("3084") && unclear.contains("may call or point to"), qPrintable(unclear));
        QVERIFY(tip({{"reason", "no-relocations"}}).contains("has no relocations"));
        // Neither a call nor a pointer leads to the next function, so only a match helps.
        for (const auto* reason : {"next-unused", "no-relocations"}) QVERIFY(tip({{"reason", reason}}).contains("Match the next function"));
        // The name of a place that the function jumps to doesn't help.
        const auto own = tip({{"reason", "own-jump"}, {"rva", 0x3084}});
        QVERIFY2(own.contains("_next&lt;1&gt;") && own.contains("could be a part of it") && !own.contains("Match") && !own.contains("Add"), qPrintable(own));
        // A call or a pointer of the function itself is not counted, so the text doesn't say that there is none.
        for (const auto* reason : {"next-unused", "no-relocations", "own-jump"}) QVERIFY(tip({{"reason", reason}}).contains("from another function"));
        // Every reason says something of its own, and where.
        QStringList all;
        for (const auto* reason : {"next-tables", "next-other", "fill-used", "name-inside", "start-inside", "inside-unclear", "own-tables",
                                   "code-unread", "code-ends-before", "code-goes-on", "not-a-function"}) {
            const auto text = tip({{"reason", reason}, {"rva", 0x3084}});
            QVERIFY2(text.size() > QString(bytes_match_tip).size() + 20 && !all.contains(text) && !text.contains('%'), qPrintable(text));
            all.push_back(text);
        }
        QVERIFY(tip({{"reason", "start-inside"}, {"rva", 0x3084}}).contains("3084"));
    }
    void different_names_that_read_the_same_stay_raw() {
        FunctionDiffView view({}, nullptr);
        const auto shown = [&](const char* original, const char* yours) {
            const auto input = [](const char* name) { auto made = std::make_shared<diff::SymbolInput>(); made->name = name; return made; };
            FunctionDiffFrame frame;
            frame.original = input(original);
            frame.yours = input(yours);
            view.present(frame, {});
            return view.findChild<QLabel*>("diffTargetName")->text() + " | " + view.findChild<QLabel*>("diffBaseName")->text();
        };
        QCOMPARE(shown("_Open@8", "_Open@8"), QString("Open | Open"));
        QCOMPARE(shown("_Open@8", "_Close@8"), QString("Open | Close"));
        QCOMPARE(shown("_Open@8", "@Open@8"), QString("_Open@8 | @Open@8"));
        // The same for the targets in a data row.
        const auto line = [](const char* name) {
            diff::Line made;
            made.kind = diff::Line::Kind::Data;
            diff::Token token;
            token.text = name;
            token.kind = diff::TokenKind::Symbol;
            token.field = 0;
            made.tokens.push_back(token);
            return made;
        };
        const auto open = line("_Open@8"), close = line("_Close@8"), fast = line("@Open@8");
        const auto target = [](const diff::Line& own, const diff::Line* other) { return testing::compare::WorkerProbe::target_text(own, other); };
        QCOMPARE(target(open, nullptr), QString("Open"));
        QCOMPARE(target(open, &open), QString("Open"));
        QCOMPARE(target(open, &close), QString("Open"));
        QCOMPARE(target(open, &fast), QString("_Open@8"));
        QCOMPARE(target(fast, &open), QString("@Open@8"));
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
        // The page saves the line for a function with a suggestion on any row.
        view.reserve_name_fix(true);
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
    void function_without_a_suggestion_has_no_empty_line_under_the_chips() {
        auto input = std::make_shared<diff::SymbolInput>();
        input->name = "synthetic-code";
        input->bytes.assign(60, std::byte{0x90});
        input->bytes.back() = std::byte{0xc3};
        input->size = static_cast<std::uint32_t>(input->bytes.size());
        const auto result = std::make_shared<const diff::Result>(diff::compare(*input, *input));
        // The same view with the suggestion's widget taken out of the header is the height to match.
        FunctionDiffView view({}, nullptr), without({}, nullptr);
        delete without.findChild<QWidget*>("diffNameFix");
        QVERIFY(!without.findChild<QWidget*>("diffNameFix"));
        for (auto* each : {&view, &without}) {
            each->install({input, input, result, {}, {}}, true);
            each->resize(800, 400);
            each->show();
        }
        QApplication::processEvents();
        auto* notice = view.findChild<QWidget*>("diffNameFix");
        QVERIFY(notice && notice->isHidden() && !view.name_fix_reserved());
        const auto table_top = [](FunctionDiffView& of) {
            auto* rows = testing::compare::WorkerProbe::view_rows(of);
            return rows->mapTo(&of, QPoint{}).y();
        };
        const auto plain = table_top(without);
        qInfo() << "Table top (no suggestion, widget removed):" << table_top(view) << plain;
        QCOMPARE(table_top(view), plain);
        view.reserve_name_fix(true);
        QVERIFY(view.name_fix_reserved());
        QTRY_VERIFY(table_top(view) >= plain + notice->sizeHint().height());
        QVERIFY(notice->isHidden());
        qInfo() << "Table top with the line saved:" << table_top(view);
        view.reserve_name_fix(false);
        QTRY_COMPARE(table_top(view), plain);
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
    void row_hover_shows_addresses_and_decimal_values_and_copies_them() {
        if(!qEnvironmentVariableIsEmpty("DIFFZILLA_DIFF_AIDS_CAPTURE"))apply_theme("white");
        QStringList messages;
        FunctionDiffHost callbacks;callbacks.message=[&](const QString& text,int){messages.push_back(text);};
        FunctionDiffView view(std::move(callbacks),nullptr);
        const auto code=[](std::initializer_list<unsigned> bytes){std::vector<std::byte> out;for(const auto b:bytes)out.push_back(std::byte(b));return out;};
        auto original=std::make_shared<diff::SymbolInput>();original->name="synthetic-hover";original->address=0x401000;
        // mov eax, 0x40 · sub esp, 0x18 · mov ecx, 0x80000000 · and eax, -0x10 · and ax, -0x10 · and al, 0xf0 ·
        // mov eax, [ebp-0x18] · ret
        original->bytes=code({0xb8,0x40,0,0,0, 0x83,0xec,0x18, 0xb9,0,0,0,0x80, 0x83,0xe0,0xf0, 0x66,0x83,0xe0,0xf0,
                              0x24,0xf0, 0x8b,0x45,0xe8, 0xc3});original->size=original->bytes.size();
        auto object=std::make_shared<diff::SymbolInput>(*original);object->address=0x20;object->section_name=".text";
        object->bytes[1]=std::byte{0x41};
        object->source_lines={{0,10},{5,12}};
        const auto result=std::make_shared<const diff::Result>(diff::compare(*original,*object));
        view.install({original,object,result,{},{}},false);
        view.resize(900,400);view.show();
        auto* rows=testing::compare::WorkerProbe::view_rows(view);QVERIFY(rows&&rows->model()->rowCount()>=4);
        QCOMPARE(view.place_lines(0),(QStringList{"Original address 0x401000","Your object section offset .text+0x20"}));
        QCOMPARE(view.place_lines(1),(QStringList{"Original address 0x401005","Your object section offset .text+0x25"}));
        QCOMPARE(view.decimal_lines(0),(QStringList{"Original decimal: 0x40 = 64","Your object decimal: 0x41 = 65"}));
        QCOMPARE(view.decimal_lines(1),QStringList{"Decimal: 0x18 = 24"});
        QCOMPARE(view.decimal_lines(2),QStringList{"Decimal: -0x80000000 = -2147483648 (0x80000000 unsigned)"});
        // The unsigned form uses the operation's width; a displacement is an offset and has none.
        QCOMPARE(view.decimal_lines(3),QStringList{"Decimal: -0x10 = -16 (0xfffffff0 unsigned)"});
        QCOMPARE(view.decimal_lines(4),QStringList{"Decimal: -0x10 = -16 (0xfff0 unsigned)"});
        QCOMPARE(view.decimal_lines(5),QStringList{"Decimal: -0x10 = -16 (0xf0 unsigned)"});
        QCOMPARE(view.decimal_lines(6),QStringList{"Decimal: -0x18 = -24"});
        QVERIFY(view.decimal_lines(7).isEmpty());
        // The hover the user sees has both.
        rows->setCurrentIndex(rows->model()->index(1,0));
        QHelpEvent help(QEvent::ToolTip,rows->visualRect(rows->model()->index(1,0)).center(),rows->viewport()->mapToGlobal(rows->visualRect(rows->model()->index(1,0)).center()));
        QApplication::sendEvent(rows->viewport(),&help);
        QVERIFY2(QToolTip::text().contains("Decimal: 0x18 = 24")&&QToolTip::text().contains("Original address 0x401005"),qPrintable(QToolTip::text()));
        // For review: the view with its tooltip drawn where it shows.
        if(const auto folder=qEnvironmentVariable("DIFFZILLA_DIFF_AIDS_CAPTURE");!folder.isEmpty()) {
            const auto mask=rows->visualRect(rows->model()->index(3,0)).center();
            QHelpEvent mask_help(QEvent::ToolTip,mask,rows->viewport()->mapToGlobal(mask));
            QApplication::sendEvent(rows->viewport(),&mask_help);
            QVERIFY(QToolTip::text().contains("0xfffffff0 unsigned"));
            QWidget* tip=nullptr;for(auto* widget:QApplication::topLevelWidgets())if(widget->inherits("QTipLabel")&&widget->isVisible())tip=widget;
            QVERIFY(tip);
            const QRect area=QRect(view.mapToGlobal(QPoint{}),view.size()).united(tip->geometry());
            QPixmap shot(area.size());shot.fill(view.palette().window().color());
            QPainter painter(&shot);painter.drawPixmap(view.mapToGlobal(QPoint{})-area.topLeft(),view.grab());
            painter.drawPixmap(tip->pos()-area.topLeft(),tip->grab());painter.end();
            QVERIFY(shot.save(QDir(folder).filePath("row-hover.png")));
        }
        QToolTip::hideText();
        view.copy_bytes();QCOMPARE(QApplication::clipboard()->text(),QString("83 EC 18"));
        view.copy_address();QCOMPARE(QApplication::clipboard()->text(),QString("0x401005"));
        rows->setCurrentIndex(rows->model()->index(0,1));
        view.copy_bytes();QCOMPARE(QApplication::clipboard()->text(),QString("B8 41 00 00 00"));
        view.copy_address();QCOMPARE(QApplication::clipboard()->text(),QString("0x20"));
        QCOMPARE(messages.back(),QString("Copied your object section offset: .text+0x20."));
        // The source line is that of the selected row's own instruction in your object.
        rows->setCurrentIndex(rows->model()->index(2,0));
        QCOMPARE(view.selected_source_line(),std::optional<std::uint32_t>(12));
        QVERIFY(!view.selected_original_only());
        rows->setCurrentIndex({});
        QCOMPARE(view.selected_source_line(),std::optional<std::uint32_t>(10));
    }
    void a_row_only_in_the_original_has_no_source_line() {
        FunctionDiffView view({},nullptr);
        auto original=std::make_shared<diff::SymbolInput>();original->name="synthetic-gap";original->address=0x401000;
        // push ebp · mov ebp, esp · nop · pop ebp · ret, against the same code without the nop.
        original->bytes={std::byte{0x55},std::byte{0x8b},std::byte{0xec},std::byte{0x90},std::byte{0x5d},std::byte{0xc3}};
        original->size=original->bytes.size();
        auto object=std::make_shared<diff::SymbolInput>(*original);object->address=0;object->section_name=".text";
        object->bytes={std::byte{0x55},std::byte{0x8b},std::byte{0xec},std::byte{0x5d},std::byte{0xc3}};object->size=object->bytes.size();
        object->source_lines={{0,3},{3,4}};
        const auto result=std::make_shared<const diff::Result>(diff::compare(*original,*object));
        view.install({original,object,result,{},{}},false);
        auto* rows=testing::compare::WorkerProbe::view_rows(view);QVERIFY(rows);
        int gap=-1;
        for(int row=0;row<rows->model()->rowCount();++row){rows->setCurrentIndex(rows->model()->index(row,0));if(view.selected_original_only())gap=row;}
        QVERIFY(gap>0);
        // Not the line of the object instruction above the gap.
        rows->setCurrentIndex(rows->model()->index(gap,0));
        QCOMPARE(view.selected_source_line(),std::optional<std::uint32_t>{});
        rows->setCurrentIndex(rows->model()->index(gap+1,0));
        QCOMPARE(view.selected_source_line(),std::optional<std::uint32_t>(4));
    }
    void an_ignored_flag_is_marked_on_its_row() {
        auto original = std::make_shared<diff::SymbolInput>();
        original->name = "??_R3Child@@8";
        original->storage = diff::Storage::Data;
        original->bytes.resize(16);
        original->bytes[4] = std::byte{1};
        original->bytes[8] = std::byte{3};
        original->size = 16;
        auto object = std::make_shared<diff::SymbolInput>(*original);
        object->bytes[4] = std::byte{5};
        const auto show = [&](FunctionDiffView& view, bool ignored) {
            original->repeated_base_flag = diff::RepeatedBaseFlag{ignored, ignored ? "" : "the class has no base class more than once"};
            const auto result = std::make_shared<const diff::Result>(diff::compare(*original, *object));
            view.install({std::make_shared<diff::SymbolInput>(*original), object, result, {}, {}}, false);
            view.project_rows(std::make_shared<const diff::DataView>(diff::render_data_view(*original, *object, *result, {})));
            view.resize(700, 260); // As narrow as beside other panels.
            view.show();
        };
        FunctionDiffView view({}, nullptr);
        show(view, true);
        const auto rows = view.projected_rows();
        QVERIFY(!rows.empty());
        QVERIFY(rows[0].causes.empty()); // M would say that the mapping causes a difference.
        QVERIFY(diff_rows_detail::ignored_flag(rows[0]));
        QVERIFY(view.row_lines(0).join('\n').contains("doesn't count"));
        // It can be seen on the row, without a selection or the pointer there. Your object's bytes are the same both times.
        auto* table = testing::compare::WorkerProbe::view_rows(view);
        table->setCurrentIndex({});
        const auto marked = table->viewport()->grab().toImage();
        original->bytes[4] = std::byte{5};
        FunctionDiffView equal({}, nullptr);
        show(equal, true);
        auto* plain = testing::compare::WorkerProbe::view_rows(equal);
        plain->setCurrentIndex({});
        QVERIFY(!diff_rows_detail::ignored_flag(equal.projected_rows()[0]));
        const auto unmarked = plain->viewport()->grab().toImage();
        const auto area = [&](const QTableView& shown, const QImage& image) {
            const auto cell = shown.visualRect(shown.model()->index(0, 1));
            const auto scale = image.devicePixelRatio();
            return image.copy(QRect((cell.topLeft().toPointF() * scale).toPoint(), (cell.size().toSizeF() * scale).toSize()));
        };
        QCOMPARE(area(*table, marked).size(), area(*plain, unmarked).size());
        QVERIFY(area(*table, marked) != area(*plain, unmarked));
        original->bytes[4] = std::byte{1};
        FunctionDiffView counts({}, nullptr);
        show(counts, false);
        QVERIFY(counts.projected_rows()[0].change != diff::Change::Equal);
        QVERIFY(!diff_rows_detail::ignored_flag(counts.projected_rows()[0]));
        QVERIFY(counts.row_lines(0).join('\n').contains("This difference counts"));
        if (const auto folder = qEnvironmentVariable("DIFFZILLA_DIFF_AIDS_CAPTURE"); !folder.isEmpty()) {
            QVERIFY(view.grab().save(QDir(folder).filePath("flag-ignored.png")));
            QVERIFY(counts.grab().save(QDir(folder).filePath("flag-counts.png")));
        }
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
