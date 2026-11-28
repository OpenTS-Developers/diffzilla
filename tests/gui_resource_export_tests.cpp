#include "resource_inputs_fixture.hpp"
#include "gui/resource_export_dialog.hpp"
#include "gui/resource_record_draft.hpp"
#include "gui/linked_resource_view.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/session.hpp"
#include "gui/theme.hpp"
#include "diffzilla/resource_file.hpp"
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDir>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <fstream>
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
QString path(const std::filesystem::path& p) { return QString::fromStdU16String(p.u16string()); }
void activate()
{
    QCoreApplication::processEvents();
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
}
void write(const std::filesystem::path& p, std::span<const std::byte> bytes)
{
    std::ofstream file(p, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
QByteArray read(const QString& p)
{
    QFile file(p);
    if (!file.open(QIODevice::ReadOnly))
        throw std::runtime_error("Cannot read test output");
    return file.readAll();
}
QByteArray bytes(std::span<const std::byte> data)
{
    return {reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size())};
}
std::shared_ptr<const diff::LinkedWorkbenchSource> capture(const std::filesystem::path& root)
{
    const auto original = testing::resource_inputs_image_fixture();
    auto rebuilt = original;
    rebuilt[testing::synthetic_at(0x2380)] ^= std::byte{1};
    write(root / "linked.exe", rebuilt);
    return std::make_shared<diff::LinkedWorkbenchSource>(
        diff::capture_linked_workbench(parse_pe(original), {root / "linked.exe", {}, {}, {}}));
}
ResourceExportOptions options()
{
    ResourceExportOptions result;
    result.headers = {0x12345678, 0xabcdef01, 0x10203040, 0x30};
    return result;
}
std::shared_ptr<const diff::LinkedWorkbenchSource> capture_bytes(const std::filesystem::path& root,
                                                                 const std::vector<std::byte>& original)
{
    write(root / "large.exe", original);
    return std::make_shared<diff::LinkedWorkbenchSource>(
        diff::capture_linked_workbench(parse_pe(original), {root / "large.exe", {}, {}, {}}));
}
std::vector<std::byte> many_resources()
{
    constexpr std::uint32_t count = 600, languages = 0x30 + 8 * count;
    constexpr auto descriptions = languages + 24 * count, payloads = descriptions + 16 * count;
    constexpr auto total = payloads + 4 * count, raw = (0x200 + total + 511) & ~511u;
    const auto original = testing::SyntheticPe{.imports = false}.build();
    std::vector<std::byte> bytes(0x400 + raw + 0x200);
    std::copy_n(original.begin(), 0x400, bytes.begin());
    testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x21000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 8, raw);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 16, raw);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 12, 0x20000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 20, 0x400 + raw);
    testing::put32(bytes, testing::SyntheticPe::directories + 16, 0x2200);
    testing::put32(bytes, testing::SyntheticPe::directories + 20, total);
    constexpr auto root = testing::synthetic_at(0x2200);
    testing::put16(bytes, root + 14, 1);
    testing::put32(bytes, root + 16, 10);
    testing::put32(bytes, root + 20, 0x80000020);
    testing::put16(bytes, root + 0x20 + 14, count);
    for (std::uint32_t n = 0; n < count; ++n) {
        const auto language = languages + 24 * n, description = descriptions + 16 * n;
        testing::put32(bytes, root + 0x30 + 8 * n, 1000 + n);
        testing::put32(bytes, root + 0x34 + 8 * n, 0x80000000 | language);
        testing::put16(bytes, root + language + 14, 1);
        testing::put32(bytes, root + language + 16, 1033);
        testing::put32(bytes, root + language + 20, description);
        testing::put32(bytes, root + description, 0x2200 + payloads + 4 * n);
        testing::put32(bytes, root + description + 4, 4);
        testing::put32(bytes, root + payloads + 4 * n, n);
    }
    return bytes;
}
template <class T> T* child(QObject* owner, const char* name)
{
    auto* value = owner->findChild<T*>(name);
    if (!value)
        throw std::runtime_error(std::string("Missing test control: ") + name);
    return value;
}
QPushButton* save(ResourceExportDialog* dialog) { return child<QPushButton>(dialog, "resourceExportSave"); }
QString status(ResourceExportDialog* dialog) { return child<QLabel>(dialog, "resourceExportStatus")->text(); }
void defaults(ResourceExportDialog* dialog)
{
    child<QLineEdit>(dialog, "resourceExportDataVersion")->setText("0x12345678");
    child<QLineEdit>(dialog, "resourceExportVersion")->setText("0xabcdef01");
    child<QLineEdit>(dialog, "resourceExportCharacteristics")->setText("0x10203040");
}
void header_edit(ResourceExportDialog* dialog, std::uint32_t version, std::uint16_t flags)
{
    QTimer::singleShot(0, dialog, [dialog, version, flags] {
        auto* editor = child<QDialog>(dialog, "resourceRecordHeaderDialog");
        child<QLineEdit>(editor, "resourceHeaderDataVersion")->setText(QString::number(version));
        child<QLineEdit>(editor, "resourceHeaderFlags")->setText(QString::number(flags));
        child<QDialogButtonBox>(editor, "resourceHeaderButtons")->button(QDialogButtonBox::Ok)->click();
    });
    child<QPushButton>(dialog, "resourceRecordEdit")->click();
}
} // namespace
class GuiResourceExportTests final : public QObject
{
    Q_OBJECT
  private slots:
    void initTestCase() { QApplication::setAttribute(Qt::AA_DontUseNativeDialogs); }
    void cleanup() { QVERIFY(output_reads().readers_idle()); }
    void record_draft_preserves_unrendered_routes_and_bounds_local_history()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto source = capture_bytes(native_path(temp.path()), many_resources());
        const auto prepared = prepare_resource_export(source, options());
        QCOMPARE(prepared.routes().size(), std::size_t{600});
        QCOMPARE(prepared.rows().size(), std::size_t{512});
        QVERIFY(!prepared.rows_complete());
        ResourceRecordDraft draft(prepared, DiffMaskSide::Target, ResourceExtractionOrder::DeclaredRva);
        const auto first = draft.routes().front(), last = draft.routes().back();
        QVERIFY(draft.set_header(first, ResourceHeaderDefaults{1, 2, 3, 0x1030}));
        QVERIFY(draft.move(first, 1));
        QVERIFY(draft.omit(first));
        QCOMPARE(draft.routes().size(), std::size_t{599});
        QVERIFY(!draft.header(first));
        QVERIFY(draft.routes().back() == last);
        auto selected = options();
        draft.apply(selected);
        const auto omitted = prepare_resource_export(source, selected);
        QCOMPARE(omitted.record_count(), std::size_t{599});
        QVERIFY(omitted.routes().back() == last);
        draft.observe(omitted, DiffMaskSide::Target);
        QVERIFY(draft.undo());
        QVERIFY(draft.header(first).has_value());
        QVERIFY(draft.undo());
        QVERIFY(draft.routes().front() == first);
        QVERIFY(draft.undo());
        QVERIFY(!draft.header(first));
        QVERIFY(draft.redo());
        for (std::uint32_t n = 0; n < 100; ++n)
            draft.set_header(first, ResourceHeaderDefaults{n + 10, 2, 3, 0x30});
        QVERIFY(draft.retained_bytes() < 24 * 1024 * 1024);
        unsigned undo_count = 0;
        while (draft.undo())
            ++undo_count;
        QCOMPARE(undo_count, 32u);
        auto wrong = options();
        wrong.side = DiffMaskSide::Base;
        QVERIFY_THROWS_EXCEPTION(ValidationError, draft.apply(wrong));
        QVERIFY_THROWS_EXCEPTION(ValidationError, draft.observe(prepared, DiffMaskSide::Base));
    }
    void batched_record_headers_omission_order_and_history_produce_the_reviewed_bytes()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto source = capture(native_path(temp.path()));
        QWidget owner;
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(source, &owner);
        dialog->show();
        activate();
        dialog->set_current(true);
        defaults(dialog);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        auto* rows = child<QTableWidget>(dialog, "resourceExportRows");
        rows->setCurrentCell(0, 0);
        header_edit(dialog, 41, 0x1030);
        QVERIFY(!save(dialog)->isEnabled());
        QVERIFY(child<QPushButton>(dialog, "resourceRecordEdit")->isEnabled());
        rows->setCurrentCell(1, 0);
        header_edit(dialog, 42, 0);
        rows->setCurrentCell(2, 0);
        child<QPushButton>(dialog, "resourceRecordOmit")->click();
        QCOMPARE(rows->rowCount(), 2);
        rows->setCurrentCell(1, 0);
        child<QPushButton>(dialog, "resourceRecordUp")->click();
        QCOMPARE(rows->item(0, 0)->text(), QString("#10/#101/#1033"));
        for (unsigned n = 0; n < 3; ++n)
            child<QPushButton>(dialog, "resourceRecordUndo")->click();
        QCOMPARE(rows->rowCount(), 3);
        for (unsigned n = 0; n < 3; ++n)
            child<QPushButton>(dialog, "resourceRecordRedo")->click();
        QCOMPARE(rows->rowCount(), 2);
        QCOMPARE(child<QComboBox>(dialog, "resourceExportOrder")->currentIndex(), 2);
        dialog->prepare();
        QTRY_VERIFY2_WITH_TIMEOUT(save(dialog)->isEnabled(), qPrintable(status(dialog)), 10000);
        dialog->save_to(temp.filePath("edited.res"));
        QTRY_VERIFY_WITH_TIMEOUT(status(dialog).startsWith("Saved RES proposal:"), 10000);
        const auto raw = read(temp.filePath("edited.res"));
        const auto parsed =
            parse_resource_file({reinterpret_cast<const std::byte*>(raw.data()), static_cast<std::size_t>(raw.size())});
        QCOMPARE(parsed.records().size(), std::size_t{2});
        QCOMPARE(parsed.records()[0].name.id, std::uint32_t{101});
        QCOMPARE(parsed.records()[0].data_version, std::uint32_t{42});
        QCOMPARE(parsed.records()[0].memory_flags, std::uint16_t{0});
        QCOMPARE(parsed.records()[1].name.id, std::uint32_t{302});
        QCOMPARE(parsed.records()[1].data_version, std::uint32_t{41});
        QCOMPARE(parsed.records()[1].memory_flags, std::uint16_t{0x1030});
        rows->setCurrentCell(0, 0);
        child<QPushButton>(dialog, "resourceRecordInherit")->click();
        QVERIFY(rows->item(0, 8)->text().contains("Inherit"));
        child<QPushButton>(dialog, "resourceRecordUndo")->click();
        QVERIFY(rows->item(0, 8)->text().contains("Override"));
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            diffzilla::gui::apply_theme("white");
            QTest::qWait(60);
            QVERIFY(dialog->grab().save(shots + "/resource-record-authoring.png"));
        }
        dialog->close();
        QTRY_VERIFY(dialog.isNull());
    }
    void changed_source_keeps_old_record_pin_until_explicit_reset()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        QWidget owner;
        auto source = capture(root);
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(source, &owner);
        dialog->show();
        activate();
        dialog->set_current(true);
        defaults(dialog);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        header_edit(dialog, 77, 0x30);
        dialog->set_source(capture(root));
        dialog->set_current(true);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QVERIFY(child<QTableWidget>(dialog, "resourceExportRows")->item(0, 8)->text().contains("77"));
        auto changed = testing::resource_inputs_image_fixture();
        testing::put32(changed, testing::SyntheticPe::pe + 8, 0x123);
        dialog->set_source(capture_bytes(root, changed));
        dialog->set_current(true);
        QVERIFY(!child<QPushButton>(dialog, "resourceRecordEdit")->isEnabled());
        dialog->prepare();
        QVERIFY(status(dialog).contains("another source"));
        QVERIFY(!save(dialog)->isEnabled());
        child<QPushButton>(dialog, "resourceRecordReset")->click();
        QCOMPARE(child<QLineEdit>(dialog, "resourceExportDataVersion")->text(), QString("0x12345678"));
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QVERIFY(!child<QPushButton>(dialog, "resourceRecordUndo")->isEnabled());
        QCOMPARE(child<QTableWidget>(dialog, "resourceExportRows")->rowCount(), 3);
        dialog->close();
        QTRY_VERIFY(dialog.isNull());
    }
    void header_editor_validates_fields_and_parent_teardown_discards_its_result()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto owner = std::make_unique<QWidget>();
        QPointer<ResourceExportDialog> dialog =
            new ResourceExportDialog(capture(native_path(temp.path())), owner.get());
        dialog->show();
        activate();
        dialog->set_current(true);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        bool validation_seen = false;
        QTimer::singleShot(0, dialog, [&] {
            auto* editor = child<QDialog>(dialog, "resourceRecordHeaderDialog");
            auto* flags = child<QLineEdit>(editor, "resourceHeaderFlags");
            auto* ok = child<QDialogButtonBox>(editor, "resourceHeaderButtons")->button(QDialogButtonBox::Ok);
            flags->setText("65536");
            ok->click();
            validation_seen = child<QLabel>(editor, "resourceHeaderError")->text().contains("unsigned decimal");
            flags->setText("0x1030");
            ok->click();
        });
        child<QPushButton>(dialog, "resourceRecordEdit")->click();
        QVERIFY(validation_seen);
        QVERIFY(!save(dialog)->isEnabled());
        QVERIFY(child<QTableWidget>(dialog, "resourceExportRows")->item(0, 8)->text().contains("1030"));
        bool opened = false;
        QTimer::singleShot(0, qApp, [&] {
            opened = dialog && dialog->findChild<QDialog*>("resourceRecordHeaderDialog");
            owner.reset();
        });
        child<QPushButton>(dialog, "resourceRecordEdit")->click();
        QVERIFY(opened);
        QVERIFY(dialog.isNull());
        QVERIFY(output_reads().readers_idle());
    }
    void source_change_during_header_modal_cannot_apply_to_the_new_capture()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        QWidget owner;
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(capture(root), &owner);
        dialog->show();
        activate();
        dialog->set_current(true);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        auto changed = testing::resource_inputs_image_fixture();
        testing::put32(changed, testing::SyntheticPe::pe + 8, 0x456);
        const auto replacement = capture_bytes(root, changed);
        QTimer::singleShot(0, dialog, [dialog, replacement] {
            auto* editor = child<QDialog>(dialog, "resourceRecordHeaderDialog");
            child<QLineEdit>(editor, "resourceHeaderDataVersion")->setText("1234");
            dialog->set_source(replacement);
            dialog->set_current(true);
            child<QDialogButtonBox>(editor, "resourceHeaderButtons")->button(QDialogButtonBox::Ok)->click();
        });
        child<QPushButton>(dialog, "resourceRecordEdit")->click();
        QVERIFY(status(dialog).contains("not applied"));
        QVERIFY(!save(dialog)->isEnabled());
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QVERIFY(child<QTableWidget>(dialog, "resourceExportRows")->item(0, 8)->text().contains("Inherit"));
        dialog->close();
        QTRY_VERIFY(dialog.isNull());
    }
    void prepared_proposal_owns_exact_bytes_and_separates_authored_defaults()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        auto source = capture(root);
        QVERIFY(std::filesystem::remove(root / "linked.exe"));
        auto settings = options();
        const auto expected = testing::resource_file_fixture();
        const auto prepared = prepare_resource_export(source, settings);
        QCOMPARE(bytes(prepared.bytes()), bytes(expected));
        QCOMPARE(prepared.source_sha256(), source->original().sha256());
        QCOMPARE(prepared.record_count(), std::size_t{3});
        QCOMPARE(prepared.payload_bytes(), std::uint64_t{12});
        QVERIFY(prepared.rows_complete());
        const auto report = QJsonDocument::fromJson(prepared.report().toUtf8()).object();
        QCOMPARE(report["schema"].toString(), QString("diffzilla.resource-export-proposal"));
        QVERIFY(!report["original_order_established"].toBool(true));
        QVERIFY(!report["link_selection_established"].toBool(true));
        QVERIFY(!report["original_image_reproduction_established"].toBool(true));
        QCOMPARE(report["header_defaults"].toObject()["data_version"].toInteger(), qint64{0x12345678});
        QCOMPARE(report["pe_only_metadata"].toObject()["nonzero_codepages"].toInt(), 3);
        QCOMPARE(report["pe_only_metadata"].toObject()["nonzero_reserved_words"].toInt(), 1);
        QCOMPARE(report["records"].toArray().size(), 3);
        QCOMPARE(prepared.rows()[0].columns[0], QString("#10/#302/#1033"));
        QCOMPARE(prepared.rows()[0].columns[1], QString("0x2380"));
        QCOMPARE(prepared.rows()[0].columns[4], QString("1252"));
        QCOMPARE(prepared.sha256(),
                 QCryptographicHash::hash(bytes(expected), QCryptographicHash::Sha256).toHex().toStdString());
        settings.side = DiffMaskSide::Base;
        const auto linked = prepare_resource_export(source, settings);
        QVERIFY(linked.sha256() != prepared.sha256());
        auto invalid = settings;
        invalid.order = ResourceExtractionOrder::Explicit;
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        invalid = settings;
        invalid.side = static_cast<DiffMaskSide>(99);
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        settings = options();
        bool replaced = false;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "resource-extraction-owned") {
                source.reset();
                settings = {};
                control = {};
                replaced = true;
            }
        };
        const auto retained = prepare_resource_export(source, settings, &control);
        QVERIFY(replaced);
        QCOMPARE(bytes(retained.bytes()), bytes(expected));
    }
    void authored_selection_and_headers_keep_source_binding_and_provenance()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto source = capture(native_path(temp.path()));
        const auto baseline = prepare_resource_export(source, options());
        QCOMPARE(baseline.routes().size(), std::size_t{3});
        auto selected = options();
        selected.order = ResourceExtractionOrder::Explicit;
        selected.image_sha256 = baseline.source_sha256();
        selected.paths = {baseline.routes()[2], baseline.routes()[0]};
        selected.header_overrides = {{selected.paths[0], {1, 2, 3, 0x1030}}};
        const auto authored = prepare_resource_export(source, selected);
        QCOMPARE(authored.record_count(), std::size_t{2});
        QVERIFY(authored.routes()[0] == selected.paths[0]);
        const auto parsed = parse_resource_file(authored.bytes());
        QCOMPARE(parsed.records()[0].name.text, std::u16string(u"ALPHA"));
        QCOMPARE(parsed.records()[0].data_version, std::uint32_t{1});
        QCOMPARE(parsed.records()[0].version, std::uint32_t{2});
        QCOMPARE(parsed.records()[0].characteristics, std::uint32_t{3});
        QCOMPARE(parsed.records()[0].memory_flags, std::uint16_t{0x1030});
        QCOMPARE(parsed.records()[1].name.id, std::uint32_t{302});
        QCOMPARE(parsed.records()[1].data_version, options().headers.data_version);
        QVERIFY(authored.rows()[0].header_override && !authored.rows()[1].header_override);
        QVERIFY(authored.rows()[0].headers == ResourceHeaderDefaults(1, 2, 3, 0x1030));
        const auto report = QJsonDocument::fromJson(authored.report().toUtf8()).object();
        QCOMPARE(report["order_basis"].toString(), QString("explicit"));
        QCOMPARE(report["record_edits"].toObject()["header_overrides"].toInt(), 1);
        QCOMPARE(report["records"].toArray()[0].toObject()["res_headers"].toObject()["memory_flags"].toInt(), 0x1030);
        auto invalid = selected;
        invalid.image_sha256.clear();
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        invalid = selected;
        invalid.side = DiffMaskSide::Base;
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        invalid = selected;
        invalid.header_overrides.front().route = baseline.routes()[1];
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        invalid = selected;
        invalid.header_overrides.push_back(invalid.header_overrides.front());
        QVERIFY_THROWS_EXCEPTION(ValidationError, prepare_resource_export(source, invalid));
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "resource-extraction-owned") {
                source.reset();
                selected = {};
                control = {};
            }
        };
        const auto retained = prepare_resource_export(source, selected, &control);
        QCOMPARE(bytes(retained.bytes()), bytes(authored.bytes()));
        QCOMPARE(retained.routes().size(), std::size_t{2});
    }
    void atomic_publication_preserves_old_output_on_cancellation_and_errors()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        const auto source = capture(root);
        auto prepared = prepare_resource_export(source, options());
        const auto expected = bytes(prepared.bytes());
        const auto output = temp.filePath("reviewed.res");
        {
            QFile old(output);
            QVERIFY(old.open(QIODevice::WriteOnly));
            QCOMPARE(old.write("old"), qint64{3});
        }
        const auto inventory = QDir(temp.path()).entryList(QDir::Files | QDir::Hidden);
        auto gate = std::make_shared<ResourceSaveGate>();
        QVERIFY_THROWS_EXCEPTION(TaskCancelled,
                                 save_prepared_resource(prepared, output, gate, {}, [&](std::string_view phase) {
                                     QCOMPARE(gate->phase(), ResourceSavePhase::Writing);
                                     if (phase == "resource-save-before-publication")
                                         gate->cancel();
                                 }));
        QCOMPARE(gate->phase(), ResourceSavePhase::Cancelled);
        QCOMPARE(read(output), QByteArray("old"));
        QCOMPARE(QDir(temp.path()).entryList(QDir::Files | QDir::Hidden), inventory);
        gate = std::make_shared<ResourceSaveGate>();
        QVERIFY_THROWS_EXCEPTION(std::runtime_error,
                                 save_prepared_resource(prepared, output, gate, {}, [](std::string_view phase) {
                                     if (phase == "resource-save-writing")
                                         throw std::runtime_error("Injected write observer failure");
                                 }));
        QCOMPARE(gate->phase(), ResourceSavePhase::Failed);
        QCOMPARE(read(output), QByteArray("old"));
        QCOMPARE(QDir(temp.path()).entryList(QDir::Files | QDir::Hidden), inventory);
        std::stop_source stop;
        stop.request_stop();
        gate = std::make_shared<ResourceSaveGate>();
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, save_prepared_resource(prepared, output, gate, stop.get_token()));
        QCOMPARE(gate->phase(), ResourceSavePhase::Cancelled);
        QCOMPARE(read(output), QByteArray("old"));
        gate = std::make_shared<ResourceSaveGate>();
        QVERIFY_THROWS_EXCEPTION(ValidationError, save_prepared_resource(prepared, temp.path(), gate));
        QCOMPARE(gate->phase(), ResourceSavePhase::Failed);
        gate = std::make_shared<ResourceSaveGate>();
        bool nested = false;
        save_prepared_resource(prepared, output, gate, {}, [&](std::string_view phase) {
            QCOMPARE(gate->phase(), ResourceSavePhase::Writing);
            if (phase == "resource-save-before-open") {
                QVERIFY_THROWS_EXCEPTION(ValidationError, save_prepared_resource(prepared, output, gate));
                QVERIFY_THROWS_EXCEPTION(ValidationError,
                                         save_prepared_resource(prepared, output, gate, stop.get_token()));
                QCOMPARE(gate->phase(), ResourceSavePhase::Writing);
                auto settings = options();
                settings.side = DiffMaskSide::Base;
                prepared = prepare_resource_export(source, settings);
                nested = true;
            }
        });
        QVERIFY(nested);
        QCOMPARE(gate->phase(), ResourceSavePhase::Committed);
        QCOMPARE(read(output), expected);
        QVERIFY_THROWS_EXCEPTION(ValidationError, save_prepared_resource(prepared, output, gate));
        QCOMPARE(gate->phase(), ResourceSavePhase::Committed);
        QCOMPARE(read(output), expected);
    }
    void dialog_reviews_defaults_side_order_and_saves_only_the_prepared_snapshot()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto source = capture(native_path(temp.path()));
        QWidget owner;
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(source, &owner);
        dialog->show();
        dialog->activateWindow();
        activate();
        dialog->set_current(true);
        defaults(dialog);
        dialog->prepare();
        QTRY_VERIFY2_WITH_TIMEOUT(save(dialog)->isEnabled(), qPrintable(status(dialog)), 10000);
        QCOMPARE(child<QTableWidget>(dialog, "resourceExportRows")->rowCount(), 3);
        child<QPushButton>(dialog, "resourceExportCopy")->click();
        QCOMPARE(QApplication::clipboard()->text(),
                 child<QPlainTextEdit>(dialog, "resourceExportReport")->toPlainText());
        dialog->save_to(temp.filePath("proposal.res"));
        QTRY_VERIFY_WITH_TIMEOUT(status(dialog).startsWith("Saved RES proposal:"), 10000);
        QCOMPARE(read(temp.filePath("proposal.res")), bytes(testing::resource_file_fixture()));
        child<QComboBox>(dialog, "resourceExportSide")->setCurrentIndex(1);
        QVERIFY(!save(dialog)->isEnabled());
        QVERIFY(child<QLabel>(dialog, "resourceExportSummary")->text().startsWith("OUT OF DATE:"));
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        dialog->save_to(temp.filePath("linked.res"));
        QTRY_VERIFY_WITH_TIMEOUT(status(dialog).startsWith("Saved RES proposal:"), 10000);
        auto linked_options = options();
        linked_options.side = DiffMaskSide::Base;
        QCOMPARE(read(temp.filePath("linked.res")), bytes(prepare_resource_export(source, linked_options).bytes()));
        child<QComboBox>(dialog, "resourceExportOrder")->setCurrentIndex(1);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QCOMPARE(child<QTableWidget>(dialog, "resourceExportRows")->item(0, 0)->text(),
                 QString("#10/name:\"ALPHA\"/#1033"));
        auto* flags = child<QLineEdit>(dialog, "resourceExportFlags");
        for (const auto& invalid : {QString("65536"), QString("-1"), QString("garbage")}) {
            flags->setText(invalid);
            dialog->prepare();
            QVERIFY(status(dialog).contains("unsigned decimal"));
            QVERIFY(!save(dialog)->isEnabled());
        }
        flags->setText("0x30");
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        dialog->save_to(temp.path());
        QTRY_VERIFY_WITH_TIMEOUT(child<QPushButton>(dialog, "resourceExportPrepare")->isEnabled(), 10000);
        QVERIFY(!status(dialog).startsWith("Saved"));
        dialog->save_to(temp.filePath("retry.res"));
        QTRY_VERIFY_WITH_TIMEOUT(status(dialog).startsWith("Saved RES proposal:"), 10000);
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            diffzilla::gui::apply_theme("white");
            QTest::qWait(60);
            QVERIFY(dialog->grab().save(shots + "/resource-export-review.png"));
        }
        dialog->close();
        QTRY_VERIFY(dialog.isNull());
    }
    void stale_focus_build_and_parent_teardown_fence_worker_results()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto source = capture(native_path(temp.path()));
        QWidget owner;
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(source, &owner);
        dialog->show();
        activate();
        dialog->set_current(true);
        const auto connection = connect(dialog, &ResourceExportDialog::preparationStarted, dialog,
                                        [dialog] { dialog->set_current(false); });
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 10000);
        QVERIFY(!save(dialog)->isEnabled());
        QVERIFY(status(dialog).contains("out of date"));
        disconnect(connection);
        dialog->set_current(true);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QObject build;
        output_reads().set_build_active(&build, true);
        QVERIFY(!save(dialog)->isEnabled());
        QVERIFY(!child<QPushButton>(dialog, "resourceExportPrepare")->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 10000);
        output_reads().set_build_active(&build, false);
        QVERIFY(!child<QPushButton>(dialog, "resourceExportPrepare")->isEnabled());
        dialog->set_current(true);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive));
        QVERIFY(!save(dialog)->isEnabled());
        activate();
        QVERIFY(!child<QPushButton>(dialog, "resourceExportPrepare")->isEnabled());
        dialog->set_current(true);
        connect(dialog, &ResourceExportDialog::preparationStarted, dialog, [dialog] { delete dialog.data(); });
        dialog->prepare();
        QVERIFY(dialog.isNull());
        QVERIFY(output_reads().readers_idle());
    }
    void parent_close_joins_save_and_leaves_only_complete_output()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto source = capture(native_path(temp.path()));
        auto owner = std::make_unique<QWidget>();
        QPointer<ResourceExportDialog> dialog = new ResourceExportDialog(source, owner.get());
        dialog->show();
        activate();
        dialog->set_current(true);
        defaults(dialog);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        const auto output = temp.filePath("close.res");
        {
            QFile old(output);
            QVERIFY(old.open(QIODevice::WriteOnly));
            QCOMPARE(old.write("old"), qint64{3});
        }
        const auto inventory = QDir(temp.path()).entryList(QDir::Files | QDir::Hidden);
        connect(dialog, &ResourceExportDialog::saveStarted, qApp, [&] { owner.reset(); });
        dialog->save_to(output);
        QVERIFY(dialog.isNull());
        QVERIFY(output_reads().readers_idle());
        const auto actual = read(output);
        QVERIFY(actual == QByteArray("old") || actual == bytes(testing::resource_file_fixture()));
        QCOMPARE(QDir(temp.path()).entryList(QDir::Files | QDir::Hidden), inventory);
    }
    void parent_resource_page_retains_defaults_on_refresh_and_modal_close_is_safe()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        auto owned_page = std::make_unique<LinkedResourceView>(std::function<void(Rva)>{});
        auto* page = owned_page.get();
        page->install(capture(root));
        page->set_current(true);
        page->show();
        activate();
        child<QPushButton>(page, "linkedDiffResourceExport")->click();
        QPointer<ResourceExportDialog> dialog = page->findChild<ResourceExportDialog*>();
        QVERIFY(dialog);
        defaults(dialog);
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        page->set_current(false);
        QVERIFY(!save(dialog)->isEnabled());
        const auto refreshed = capture(root);
        page->install(refreshed);
        page->set_current(true);
        QVERIFY(dialog->uses_source(refreshed));
        QCOMPARE(child<QLineEdit>(dialog, "resourceExportVersion")->text(), QString("0xabcdef01"));
        QVERIFY(!save(dialog)->isEnabled());
        dialog->prepare();
        QTRY_VERIFY_WITH_TIMEOUT(save(dialog)->isEnabled(), 10000);
        bool picker_seen = false;
        QTimer::singleShot(0, qApp, [&] {
            picker_seen = dialog && dialog->findChild<QFileDialog*>("resourceExportFileDialog");
            owned_page.reset();
        });
        save(dialog)->click();
        QVERIFY(picker_seen);
        QVERIFY(dialog.isNull());
        QVERIFY(output_reads().readers_idle());
        QCOMPARE(QDir(temp.path()).entryList(QDir::Files), QStringList{"linked.exe"});
    }
};
QTEST_MAIN(GuiResourceExportTests)
#include "gui_resource_export_tests.moc"
