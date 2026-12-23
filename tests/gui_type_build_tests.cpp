#include "build_gate.hpp"
#include "diff_fixture.hpp"
#include "gui/type_build_dialog.hpp"
#include "gui/build_panel.hpp"
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QInputDialog>
#include <QListWidget>
#include <QPointer>
#include <QTimer>
#include "diffzilla/coff.hpp"
#include "json.hpp"
#include <QApplication>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QtTest>
#include <fstream>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace fs = std::filesystem;
namespace
{
void put(const fs::path& p, std::string_view bytes)
{
    std::ofstream f(p, std::ios::binary);
    f << bytes;
}
fs::path native(const QString& text) { return fs::path(text.toStdWString()); }
// Stand-in compiler: an ordinary COFF object, without debug types, at /Fo.
// Type-build paths are ASCII, so narrow arguments carry them unchanged.
int compiler(int argc, char** argv)
{
    Section text{"text", ".text", Rva{0x1000}, 16, SectionKind::Code, InitializedData{{std::byte{0xc3}}}};
    std::vector<Symbol> symbols{
        {"function", "_unit_function", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 1}};
    const auto bytes = emit_coff(ExportPlan({text}, symbols, {})).bytes;
    for (int i = 1; i < argc; ++i)
        if (const std::string a = argv[i]; a.starts_with("/Fo"))
            put(fs::path(a.substr(3)), std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    return 0;
}
} // namespace

class TypeBuildDialogTests : public QObject
{
    Q_OBJECT
private slots:
    void review_then_run_publishes_a_hint_only_type_object()
    {
#ifdef _WIN32
        if (GetACP() != 1251)
            QSKIP("Windows ACP1251 type build unavailable");
#else
        QSKIP("Windows type build unavailable");
#endif
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native(dir.path());
        put(root / "unit.cpp", "int data;\n");
        const auto self = native(QCoreApplication::applicationFilePath());
        const nlohmann::json database = nlohmann::json::array(
            {{{"directory", root.string()}, {"file", "unit.cpp"}, {"arguments", {self.string(), "/c", "/Zi", "unit.cpp"}}}});
        put(root / "compile_commands.json", database.dump());
        TypeBuildRequest request;
        request.database = root / "compile_commands.json";
        request.out = root / "types";
        request.coordination = root / "coord";
        fs::create_directories(request.coordination);

        TypeBuildDialog dialog(request);
        auto* review = dialog.findChild<QPlainTextEdit*>("typeBuildReview");
        auto* run = dialog.findChild<QPushButton*>("typeBuildRun");
        auto* status = dialog.findChild<QLabel*>("typeBuildStatus");
        QVERIFY(review && run && status);
        // Opening the dialog only reviews: the command and fingerprint, nothing ran.
        QVERIFY2(review->toPlainText().contains("command fingerprint: "), qPrintable(review->toPlainText()));
        QVERIFY(run->isEnabled() && status->text() == "Nothing ran yet.");
        QVERIFY(!fs::exists(request.out) && !fs::exists(root / "unit.obj"));
        const auto capture = qEnvironmentVariable("DIFFZILLA_TYPE_BUILD_CAPTURE");
        if (!capture.isEmpty()) {
            diffzilla::gui::apply_theme("white");
            dialog.show();
            QTest::qWait(60);
            QVERIFY(dialog.grab().save(capture));
        }
        {
            // A running real build refuses the type build; nothing is published.
            auto real = build::try_acquire_build_gate(request.coordination, build::BuildGateMode::RealBuild);
            QVERIFY(real.has_value());
            run->click();
            QTRY_VERIFY_WITH_TIMEOUT(!dialog.running(), 30000);
            QVERIFY(dialog.type_object().empty() && run->isEnabled());
            QVERIFY(status->text().contains("did not publish"));
        }
        run->click();
        QTRY_VERIFY_WITH_TIMEOUT(!dialog.running(), 30000);
        QVERIFY2(!dialog.type_object().empty(), qPrintable(review->toPlainText()));
        QVERIFY(fs::is_regular_file(dialog.type_object()) && !fs::exists(root / "unit.obj"));
        QVERIFY(status->text().contains("Published"));
        const auto hint = type_hint_text(dialog.type_object(), "_unit_function");
        QVERIFY2(hint.contains("no CodeView type"), qPrintable(hint));
        auto receipt = dialog.type_object();
        receipt.replace_extension(".types.json");
        fs::remove(receipt);
        QVERIFY(type_hint_text(dialog.type_object(), "_unit_function").contains("cannot be used"));

        // Close while a run is going is not ignored: it stops the run, and the dialog closes once the run ends.
        TypeBuildDialog stopping(request);
        stopping.show();
        auto* again = stopping.findChild<QPushButton*>("typeBuildRun");
        auto* close = stopping.findChild<QPushButton*>("typeBuildClose");
        QVERIFY(again && close && again->isEnabled());
        again->click();
        QVERIFY(stopping.running() && close->isEnabled());
        close->click();
        QTRY_VERIFY_WITH_TIMEOUT(!stopping.running() && !stopping.isVisible(), 30000);
        QCOMPARE(stopping.result(), int(QDialog::Rejected));
    }
    // A type build runs Visual C++, so a project of another compiler gets a reason instead of the file dialog.
    void a_watcom_project_refuses_a_type_build()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native(dir.path()));
        f.project.toolchain = "watcom10.6";
        derive_format_state(f.project);
        const auto root = native(dir.path()) / "watcom";
        save_project_new(f.project, root);
        MainWindow mapper;
        mapper.open_project(QString::fromStdWString(root.native()), QString::fromStdWString(f.image_path.native()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        window.open_object(QString::fromStdWString(f.object_path.native()));
        auto* button = window->findChild<QAction*>("diffBuildTypes");
        auto* hint = window->findChild<QLabel*>("diffTypeHint");
        auto* status = window->findChild<QLabel*>("diffStatus");
        QVERIFY(button && hint && status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QString::fromUtf8("\u2194")), 15000);
        // A dialog would block the trigger: close it, and fail on the hint below.
        QTimer dialogs;
        connect(&dialogs, &QTimer::timeout, this, [] { if (auto* modal = QApplication::activeModalWidget()) modal->close(); });
        dialogs.start(50);
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
        button->trigger();
        QCOMPARE(hint->text(), QString("Type build: this runs Visual C++ 5 or 6, and the compiler of this project is watcom10.6."));
        QVERIFY(hint->isVisible());
    }
    // The diff window's button: database, record and profile choices, the
    // reviewed dialog, Run, and the hint line for the displayed rebuilt symbol.
    void diff_window_build_types_shows_the_hint()
    {
#ifdef _WIN32
        if (GetACP() != 1251)
            QSKIP("Windows ACP1251 type build unavailable");
#else
        QSKIP("Windows type build unavailable");
#endif
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native(dir.path());
        testing::DiffFixture f(base);
        put(base / "unit.cpp", "int data;\n");
        const auto self = native(QCoreApplication::applicationFilePath());
        const nlohmann::json records = nlohmann::json::array(
            {{{"directory", base.string()}, {"file", "unit.cpp"}, {"arguments", {self.string(), "/c", "/Zi", "unit.cpp"}}}});
        const auto database = base / "compile_commands.json";
        put(database, records.dump());
        MainWindow mapper;
        mapper.open_project(QString::fromStdWString(f.root.native()), QString::fromStdWString(f.image_path.native()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        auto* panel = window.findChild<BuildPanel*>();
        QVERIFY(panel);
        compare::WorkerProbe::coordination_root(*panel, dir.filePath("coordination"));
        window.follow_symbol("entry", "unit");
        window.open_object(QString::fromStdWString(f.object_path.native()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* button = window->findChild<QAction*>("diffBuildTypes");
        auto* hint = window->findChild<QLabel*>("diffTypeHint");
        QVERIFY(status && button && hint && button->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QString::fromUtf8("\u2194")) && !status->property("outOfDate").toBool(),
                                 15000);
        QVERIFY(hint->isHidden());
        QStringList seen;
        QString build_status;
        bool ran = false;
        QTimer driver;
        connect(&driver, &QTimer::timeout, this, [&] {
            auto* modal = QApplication::activeModalWidget();
            if (!modal)
                return;
            if (auto* files = qobject_cast<QFileDialog*>(modal)) {
                seen << "file";
                files->selectFile(QString::fromStdWString(database.native()));
                static_cast<QDialog*>(files)->accept();
            } else if (modal->objectName() == "buildCompileRecordPicker") {
                seen << "record";
                modal->findChild<QListWidget*>("buildCompileRecords")->setCurrentRow(0);
                qobject_cast<QDialog*>(modal)->accept();
            } else if (auto* input = qobject_cast<QInputDialog*>(modal)) {
                seen << "profile";
                input->accept();
            } else if (auto* types = dynamic_cast<TypeBuildDialog*>(modal)) {
                if (types->running())
                    return;
                if (!ran) {
                    seen << "run";
                    ran = true;
                    types->findChild<QPushButton*>("typeBuildRun")->click();
                } else {
                    seen << "close";
                    if (const auto* result = types->findChild<QLabel*>("typeBuildStatus"))
                        build_status = result->text();
                    if (const auto* review = types->findChild<QPlainTextEdit*>("typeBuildReview"))
                        build_status += '\n' + review->toPlainText();
                    types->findChild<QPushButton*>("typeBuildClose")->click();
                }
            }
        });
        driver.start(50);
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
        button->trigger();
        driver.stop();
        QCOMPARE(seen, (QStringList{"file", "record", "profile", "run", "close"}));
        QTRY_VERIFY2_WITH_TIMEOUT(hint->isVisible() && hint->text().contains("declares no CodeView type for"),
                                  qPrintable(build_status + '\n' + hint->text()), 15000);
        bool published = false;
        for (const auto& entry : fs::directory_iterator(f.root / ".local" / "diffzilla" / "types"))
            published |= entry.path().extension() == ".obj";
        QVERIFY(published && !fs::exists(base / "unit.obj"));
    }
};

int main(int argc, char** argv)
{
    if (argc >= 2 && std::string_view(argv[1]) == "/c")
        return compiler(argc, argv);
    QApplication app(argc, argv);
    QStandardPaths::setTestModeEnabled(true);
    TypeBuildDialogTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_type_build_tests.moc"
