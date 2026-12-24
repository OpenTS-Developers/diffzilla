#include "gui/metadata_watcher.hpp"
#include "gui/session.hpp"
#include "gui/image_locations.hpp"
#include "gui/symbol_catalog.hpp"
#include "gui/latest_task_runner.hpp"
#include "gui/background_check.hpp"
#include "gui/metadata_probe.hpp"
#include "../src/portable_path.hpp"

#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/allocation.hpp"
#include "gui_operation_probe.hpp"
#include "diffzilla/seed.hpp"

#include "synthetic_pe.hpp"
#include "claim_fixture.hpp"
#include "discovery_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/export.hpp"

#include "path_probe.hpp"
#include "gui/image_locations.hpp"
#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QPointer>
#include <QProcess>
#include <QSemaphore>
#include <QSettings>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <map>
#include <thread>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

namespace {
using namespace diffzilla;
using namespace diffzilla::gui;
namespace fs = std::filesystem;

void require(bool value, std::string_view message)
{
    if (!value) throw std::runtime_error(std::string(message));
}

void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned i = 0; i < 2; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (i * 8));
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (i * 8));
}

std::vector<std::byte> image_bytes()
{
    constexpr std::size_t pe = 0x80, optional = pe + 24, table = optional + 224;
    std::vector<std::byte> bytes(0x600);
    put16(bytes, 0, 0x5a4d); put32(bytes, 0x3c, pe); put32(bytes, pe, 0x4550);
    put16(bytes, pe + 4, 0x14c); put16(bytes, pe + 6, 2); put16(bytes, pe + 20, 224); put16(bytes, pe + 22, 0x102);
    put16(bytes, optional, 0x10b); put32(bytes, optional + 28, 0x400000);
    put32(bytes, optional + 32, 0x1000); put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, 0x3000); put32(bytes, optional + 60, 0x200); put32(bytes, optional + 92, 16);
    const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva,
                             std::uint32_t raw, std::uint32_t size, std::uint32_t flags) {
        const auto offset = table + index * 40;
        for (std::size_t i = 0; i < name.size(); ++i) bytes.at(offset + i) = static_cast<std::byte>(name[i]);
        put32(bytes, offset + 8, size); put32(bytes, offset + 12, rva);
        put32(bytes, offset + 16, 0x200); put32(bytes, offset + 20, raw); put32(bytes, offset + 36, flags);
    };
    section(0, ".text", 0x1000, 0x200, 0x200, 0x60000020);
    section(1, ".data", 0x2000, 0x400, 0x280, 0xc0000040);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x230, std::byte{0x90});
    bytes[0x200] = std::byte{0xe8};
    put32(bytes, 0x201, 0x2040 - 0x1005);
    put32(bytes, 0x208, 0x402040);
    put32(bytes, 0x210, 0x402207);
    for (unsigned i = 0; i < 0x50; ++i) bytes[0x400 + i] = static_cast<std::byte>(i);
    return bytes;
}

void write_bytes(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    require(static_cast<bool>(stream), "Cannot write synthetic session fixture");
}

std::string read_bytes(const fs::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    require(static_cast<bool>(stream), "Cannot read synthetic session result");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

std::map<std::string, std::string> package_files(const fs::path& root)
{
    std::map<std::string, std::string> result;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (entry.is_regular_file()) result.emplace(entry.path().lexically_relative(root).generic_string(), read_bytes(entry.path()));
    }
    return result;
}

ProjectSnapshot read_session_snapshot(const QString& path)
{
    for (unsigned attempt = 0;; ++attempt) {
        try { return load_project_snapshot(native_path(path)); }
        catch (const ValidationError& error) {
            if (attempt == 1000 || !std::string_view(error.what()).starts_with("project transaction: project is busy;")) throw;
            // GUI idle does not imply its read-only filesystem probe released
            // the native lock. Retry only that bounded admission conflict.
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
}

struct Fixture {
    QTemporaryDir temporary;
    QString project_path, image_path, wrong_image_path;
    std::map<std::string, std::string> original_files;
    // A second module makes the project exportable as a whole: it owns one
    // allocation whose reference nobody has decided yet.
    // labels adds that many one-byte data symbols named _label_N, for searches that match many.
    // pointers 1 gives _array a relocation at its start and one in-image word at 0x2008 that no
    // relocation covers, and _next a relocation; pointers 2 is the same without _next's relocation.
    explicit Fixture(bool second_module = false, std::size_t labels = 0, int pointers = 0)
    {
        require(temporary.isValid(), "Cannot create session test directory");
        project_path = temporary.filePath("project");
        image_path = temporary.filePath("synthetic.exe");
        wrong_image_path = temporary.filePath("different.exe");
        auto bytes = image_bytes();
        if (pointers) {
            put32(bytes, 0x400, 0x402040);
            put32(bytes, 0x408, 0x401000);
            put32(bytes, 0x440, 0x402000);
        }
        write_bytes(native_path(image_path), bytes);
        auto wrong = bytes; wrong[0x220] = std::byte{0xcc};
        write_bytes(native_path(wrong_image_path), wrong);
        Project p;
        p.id = "project"; p.name = "Synthetic GUI session";
        p.image = {"image", "Synthetic PE32", sha256(bytes), 0x400000, 0x3000};
        p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2200},
                      {"bss", ".bss", Rva{0x2200}, 0x2280}};
        p.modules = {{"module", "Fixture main", "fixture/main.obj", "modules/main.toml"}};
        if (second_module)
            p.modules.push_back({"module-extra", "Fixture extra", "extra.obj", "modules/extra.toml"});
        p.contributions = {{"c-text", "module", "text", Rva{0x1000}, 0x30, SectionKind::Code, 1},
                           {"c-array", "module", "data", Rva{0x2000}, 0x40, SectionKind::Data, 16},
                           {"c-next", "module", "data", Rva{0x2040}, 0x10, SectionKind::Data, 1},
                           {"c-bss", "module", "bss", Rva{0x2200}, 0x20, SectionKind::Bss, 4}};
        p.symbols = {{"s-entry", "_entry", {}, "c-text", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                     {"s-array", "_array", {}, "c-array", Rva{0x2000}},
                     {"s-next", "_next", {}, "c-next", Rva{0x2040}},
                     {"s-bss", "_scratch", {}, "c-bss", Rva{0x2207}}};
        p.references = {{"ref-call", "c-text", Rva{0x1001}, RelocationKind::Rel32, "s-next", 0, Rva{0x2040}},
                        {"ref-data", "c-text", Rva{0x1008}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}},
                        {"ref-bss", "c-text", Rva{0x1010}, RelocationKind::Dir32, "s-bss", 0, Rva{0x2207}}};
        if (labels) {
            p.contributions.push_back({"c-labels", "module", "text", Rva{0x1100}, 0x100, SectionKind::Data, 1});
            for (std::size_t n = 0; n < labels; ++n)
                p.symbols.push_back({"s-label-" + std::to_string(n), "_label_" + std::to_string(n), {}, "c-labels",
                                     Rva{static_cast<std::uint32_t>(0x1100 + n)}});
        }
        if (pointers) {
            p.references.push_back({"ref-array", "c-array", Rva{0x2000}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}});
            if (pointers == 1)
                p.references.push_back({"ref-next", "c-next", Rva{0x2040}, RelocationKind::Dir32, "s-array", 0, Rva{0x2000}});
        }
        if (second_module) {
            p.contributions.push_back({"c-extra", "module-extra", "data", Rva{0x2050}, 0x10, SectionKind::Data, 4});
            p.symbols.push_back({"s-extra", "_extra", {}, "c-extra", Rva{0x2050}});
            p.references.push_back({"ref-extra", "c-extra", Rva{0x2050}, RelocationKind::Dir32, {}, 0,
                                    std::nullopt, ReferenceState::Accepted});
        }
        save_project_new(p, native_path(project_path));
        original_files = load_project_snapshot(native_path(project_path)).project().files.materialize();
    }
    ProjectSnapshot snapshot() const { return read_session_snapshot(project_path); }

};

// A project whose allocations hold one relative call and two stored pointers,
// so a scan has something to propose and something to leave unbound.
struct ScanFixture {
    QTemporaryDir temporary;
    QString project_path, image_path;
    explicit ScanFixture(bool with_target = true)
    {
        require(temporary.isValid(), "Cannot create scan test directory");
        project_path = temporary.filePath("project");
        image_path = temporary.filePath("synthetic.exe");
        auto bytes = image_bytes();
        bytes[0x207] = std::byte{0xc3}; // The code path ends before its separately owned pointer data.
        write_bytes(native_path(image_path), bytes);
        Project p;
        p.id = "project"; p.name = "Synthetic scan";
        p.image = {"image", "Synthetic PE32", sha256(bytes), 0x400000, 0x3000};
        p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2200},
                      {"bss", ".bss", Rva{0x2200}, 0x2280}};
        p.modules = {{"module", "Fixture main", "fixture/main.obj", "modules/main.toml"}};
        p.contributions = {{"c-text", "module", "text", Rva{0x1000}, 8, SectionKind::Code, 1},
                           {"c-pointers", "module", "text", Rva{0x1008}, 0xc, SectionKind::Data, 4},
                           {"c-bss", "module", "bss", Rva{0x2200}, 0x20, SectionKind::Bss, 4}};
        p.symbols = {{"s-entry", "_entry", {}, "c-text", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                     {"s-pointers", "_pointers", {}, "c-pointers", Rva{0x1008}},
                     {"s-bss", "_scratch", {}, "c-bss", Rva{0x2207}}};
        if (with_target) {
            p.contributions.push_back({"c-next", "module", "data", Rva{0x2040}, 0x10, SectionKind::Data, 1});
            p.symbols.push_back({"s-next", "_next", {}, "c-next", Rva{0x2040}});
        }
        save_project_new(p, native_path(project_path));
    }
};

// The image and project for discovery cases.
struct DiscoveryFixture {
    QTemporaryDir temporary;
    QString project_path, image_path;
    DiscoveryFixture()
    {
        require(temporary.isValid(), "Cannot create import session fixture");
        project_path = temporary.filePath("project"); image_path = temporary.filePath("fixture.exe");
        auto bytes = testing::switch_bytes(true);
        // The next known entry (0x1100) is a hard native discovery bound. A long
        // jump to the unlabelled RET at 0x1120 is genuine detached evidence;
        // the old switch destinations at 0x1028/0x1030 were simply inline.
        bytes[0x200] = std::byte{0xe9}; put32(bytes, 0x201, 0x1120 - 0x1005);
        bytes[0x300] = bytes[0x320] = std::byte{0xc3};
        put32(bytes, 0x340, 0x401100); put32(bytes, 0x344, 0x401000);
        write_bytes(native_path(image_path), bytes);
        const auto image = load_pe(native_path(image_path)); auto project = testing::discovery_project(image);
        project.contributions.push_back({"pointer-owner", "module", "text", Rva{0x1140}, 8, SectionKind::Data, 4});
        project.symbols.push_back({"native-leaf", "leaf", "Leaf display", {}, Rva{0x1100}, SymbolBinding::External, SymbolKind::Function, 7});
        project.references.push_back({"inbound-leaf", "pointer-owner", Rva{0x1140}, RelocationKind::Dir32, "native-leaf", 0, Rva{0x1100}});
        save_project_new(project, native_path(project_path));
    }
    ProjectSnapshot snapshot() const { return read_session_snapshot(project_path); }
};

void add_watch_directories(const QString& root)
{
    for (unsigned i = 0; i < 300; ++i)
        fs::create_directory(native_path(root) / ("watch-" + std::to_string(i)));
}

class WorkerGate {
public:
    explicit WorkerGate(Session& session) : state_(std::make_shared<State>())
    {
        session.enqueue([state = state_] { state->entered = true; state->release.acquire(); });
    }
    ~WorkerGate() { release(); }
    bool entered() const { return state_->entered.load(); }
    void release()
    {
        if (!released_) { released_ = true; state_->release.release(); }
    }
private:
    struct State { std::atomic_bool entered{false}; QSemaphore release; };
    std::shared_ptr<State> state_;
    bool released_ = false;
};

bool drain(Session& session)
{
    // Only a hang reaches this. Root checks run on a low priority thread, which a loaded machine starves for seconds.
    constexpr int deadline_ms = 120000;
    auto reached = std::make_shared<std::atomic_bool>(false);
    session.enqueue([reached] { *reached = true; });
    // Mutation admission can defer its native enqueue until root cancellation.
    // The interactive barrier alone may therefore precede the mutation.
    if (!QTest::qWaitFor([&] { return reached->load() && !session.busy() && !session.external_check_pending(); }, deadline_ms)) return false;
    QCoreApplication::sendPostedEvents(&session, QEvent::MetaCall);
    // Flushing a coalesced notification may have started another root check.
    return QTest::qWaitFor([&] { return !session.busy() && !session.external_check_pending(); }, deadline_ms);
}

class CheckGate {
public:
    explicit CheckGate(Session& session) : state_(std::make_shared<State>())
    {
        session.set_performance_tracing(true);
        connection_ = QObject::connect(&session, &Session::requestStarted, &session,
            [state = state_](qulonglong, const QString& operation) {
                if (!operation.contains("Session::check(") || state->entered.exchange(true)) return;
                state->release.acquire();
            }, Qt::DirectConnection);
    }
    ~CheckGate() { QObject::disconnect(connection_); release(); }
    bool entered() const { return state_->entered.load(); }
    void release() { if (!released_) { released_ = true; state_->release.release(); } }
private:
    struct State { std::atomic_bool entered{false}; QSemaphore release; };
    std::shared_ptr<State> state_;
    QMetaObject::Connection connection_;
    bool released_ = false;
};

class MetadataGate {
public:
    explicit MetadataGate(Session& session) : state_(std::make_shared<State>())
    {
        session.set_performance_tracing(true);
        connection_ = QObject::connect(&session, &Session::requestStarted, &session,
            [state = state_](qulonglong, const QString& operation) {
                if (!operation.contains("Session::check_external_changes(")) return;
                if (++state->starts == 1) state->release.acquire();
            }, Qt::DirectConnection);
    }
    ~MetadataGate() { QObject::disconnect(connection_); release(); }
    bool entered() const { return state_->starts.load() != 0; }
    unsigned starts() const { return state_->starts.load(); }
    void release() { if (!released_) { released_ = true; state_->release.release(); } }
private:
    struct State { std::atomic_uint starts{0}; QSemaphore release; };
    std::shared_ptr<State> state_;
    QMetaObject::Connection connection_;
    bool released_ = false;
};

class MetadataWatchGate {
public:
    explicit MetadataWatchGate(Session& session) : state_(std::make_shared<State>())
    {
        state_->gui = QThread::currentThread(); session.set_performance_tracing(true);
        connection_ = QObject::connect(&session, &Session::metadataWatchProgress, &session,
            [state = state_](qulonglong sequence, qulonglong done, qulonglong total) {
                if (state->seen.exchange(true)) return;
                state->sequence = sequence; state->done = done; state->total = total;
                state->wrong_thread = QThread::currentThread() == state->gui;
                state->entered = true;
                if (!state->wrong_thread) state->release.acquire();
            }, Qt::DirectConnection);
    }
    ~MetadataWatchGate() { QObject::disconnect(connection_); release(); }
    bool entered() const { return state_->entered.load(); }
    bool wrong_thread() const { return state_->wrong_thread; }
    qulonglong sequence() const { return state_->sequence; }
    void release() { if (!released_) { released_ = true; state_->release.release(); } }
private:
    struct State {
        std::atomic_bool seen{false}, entered{false}; QSemaphore release;
        QThread* gui = nullptr; bool wrong_thread = false;
        qulonglong sequence = 0, done = 0, total = 0;
    };
    std::shared_ptr<State> state_;
    QMetaObject::Connection connection_; bool released_ = false;
};

#ifdef _WIN32
class LockedFile {
public:
    explicit LockedFile(const fs::path& path)
    {
        handle_ = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        require(handle_ != INVALID_HANDLE_VALUE, "Cannot lock synthetic relocation file");
    }
    ~LockedFile() { CloseHandle(handle_); }
private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};
#endif

class SessionTests : public QObject {
    Q_OBJECT
    QTemporaryDir settings_directory_;
    QByteArray original_image_environment_;
    bool had_image_environment_ = false;
private slots:
    void original_setting_does_not_add_a_discovery_probe() {
        Fixture fixture;
        {std::ofstream out(native_path(fixture.project_path)/"diff.toml");out<<"original='settings-only-original.exe'\n";}
        static std::atomic<unsigned> probes;probes=0;
        detail::path_probe_observer=+[](const fs::path& path){if(path.filename()=="settings-only-original.exe")++probes;};
        struct Reset{~Reset(){detail::path_probe_observer=nullptr;}}reset;
        Session session;session.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&!session.busy(),10000);
        QCOMPARE(session.info().diff_configuration.original(),std::string("settings-only-original.exe"));
        QCOMPARE(probes.load(),0u);
    }
    void writer_comment_notice_is_not_a_bad_local_file() {
        Fixture fixture;Session session;session.open(fixture.project_path,fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&!session.busy(),10000);
        // Replacing an old [build.all] table rewrites the whole file, so the comment goes.
        const auto before=parse_diff_configuration(session.info().diff_configuration.files(),"# keep my note\n[build.all]\nprogram = 'tool'\narguments = ['old']\n");
        DiffBuildSetup setup;setup.command="tool one two";
        const auto changed=with_diff_build_setup(before,setup,DiffSettingsFile::ThisMachine);
        session.update_diff_configuration(changed,session.info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().diff_configuration==changed,10000);
        QCOMPARE(session.info().replacing_bad_local,false);
        QCOMPARE(session.info().diff_configuration.local_problem(),std::string{});
        QVERIFY(session.info().diff_configuration.problem().find("Changing these settings may have removed comments. Undo to restore them.")!=std::string::npos);
    }
    void settings_network_paths_are_not_probed_on_open()
    {
        Fixture fixture;
        std::filesystem::create_directories(native_path(fixture.project_path) / ".local");
        { std::ofstream out(native_path(fixture.project_path) / ".local/diff.toml");
          out << "schema_version=1\nrebuilt_root='//synthetic/share/objects'\nsource_root='//synthetic/share/source'\n[linked]\nimage_path='//synthetic/share/linked.exe'\n"; }
        static std::atomic<unsigned> network_probes;
        network_probes = 0;
        detail::path_probe_observer = +[](const fs::path& path) {
            if (network_path(QString::fromStdU16String(path.u16string()))) { ++network_probes; throw ValidationError("Synthetic network probe stopped"); }
        };
        struct Reset { ~Reset() { detail::path_probe_observer = nullptr; } } reset;
        Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
        QCOMPARE(network_probes.load(), 0u);
        QCOMPARE(blocked_network_paths(session.info().diff_configuration, fixture.project_path).size(), 3);
        QSettings settings;
        remember_network_path(settings, QDir::toNativeSeparators(fixture.project_path), "//synthetic/share/objects");
        QCOMPARE(blocked_network_paths(session.info().diff_configuration, fixture.project_path).size(), 2);
        QCOMPARE(blocked_network_paths(session.info().diff_configuration, fixture.project_path + "-other").size(), 3);
        const QString digest(64, 'c');
        settings.setValue("images/by-sha256/" + digest, fixture.image_path);
        QCOMPARE(image_location_candidates(settings, fixture.project_path, "original.exe", digest).front(), fixture.image_path);
        QCOMPARE(network_probes.load(), 0u);
        Fixture shared_fixture;
        { std::ofstream out(native_path(shared_fixture.project_path) / "diff.toml");
          out << "schema_version=1\nrebuilt_root='//synthetic/share/objects'\n"; }
        Session shared_session;
        QSignalSpy errors(&shared_session, &Session::errorOccurred);
        shared_session.open(shared_fixture.project_path, shared_fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!shared_session.busy() && shared_session.info().loaded, 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(shared_session.info().diff_configuration.rebuilt_root().empty());
        const auto message = QString::fromStdString(shared_session.info().diff_configuration.problem());
        QVERIFY(message.contains("diff.toml") && message.contains("rebuilt_root") && message.contains(".local/diff.toml"));
        QCOMPARE(network_probes.load(), 0u);
    }
    void network_discovery_candidates_keep_memory_project_and_environment_order()
    {
        QTemporaryDir directory;
        QSettings settings(directory.filePath("gui.ini"), QSettings::IniFormat);
        const QString digest(64, 'a');
        settings.setValue("images/by-sha256/" + digest, "//synthetic/share/original.exe");
        const auto candidates = image_location_candidates(settings, "//synthetic/project", "original.exe", digest, {}, "//synthetic/environment/original.exe");
        QCOMPARE(candidates, QStringList({"//synthetic/share/original.exe", "//synthetic/project/original.exe", "//synthetic/environment/original.exe"}));
    }

    void initTestCase()
    {
        QVERIFY(settings_directory_.isValid());
        had_image_environment_ = qEnvironmentVariableIsSet("DIFFZILLA_IMAGE");
        original_image_environment_ = qgetenv("DIFFZILLA_IMAGE");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("gui-session-tests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings_directory_.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings_directory_.path());
    }

    void init()
    {
        QSettings settings; settings.clear(); settings.sync();
        qunsetenv("DIFFZILLA_IMAGE");
    }

    void cleanupTestCase()
    {
        if (had_image_environment_) qputenv("DIFFZILLA_IMAGE", original_image_environment_);
        else qunsetenv("DIFFZILLA_IMAGE");
    }

    void optional_request_timing_separates_queue_and_execution()
    {
        Session session;
        std::vector<RequestTiming> measurements;
        connect(&session, &Session::requestMeasured, this, [&](const RequestTiming& value) { measurements.push_back(value); });
        std::vector<qulonglong> starts;
        connect(&session, &Session::requestStarted, this, [&](qulonglong sequence, const QString&) { starts.push_back(sequence); });
        session.set_performance_tracing(true);
        QSemaphore gate;
        std::atomic_bool released = false;
        session.enqueue([&] { released = gate.tryAcquire(1, 2000); });
        session.enqueue([] {});
        QTimer::singleShot(30, &session, [&] { gate.release(); });
        QTRY_COMPARE(measurements.size(), std::size_t{2});
        QVERIFY(released.load());
        for (const auto& value : measurements) {
            QCOMPARE(value.outcome, QStringLiteral("delivered"));
            QVERIFY(value.operation.contains(QStringLiteral("Session::enqueue")));
            QVERIFY(value.queue_ms >= 0 && value.operation_ms >= 0 && value.info_ms >= 0);
            QVERIFY(value.delivery_queue_ms >= 0 && value.delivery_ms >= 0);
        }
        QVERIFY(measurements[0].queue_ms + measurements[0].operation_ms >= 10);
        QVERIFY(measurements[1].queue_ms >= 10);
        QCOMPARE(measurements[0].sequence, std::uint64_t{1});
        QCOMPARE(measurements[1].sequence, std::uint64_t{2});
        QCOMPARE(starts.size(), std::size_t{2});
        session.set_performance_tracing(false);
        std::atomic_bool completed = false;
        session.enqueue([&] { completed = true; });
        // Drain through the worker before destroying captured locals.
        QTRY_VERIFY(completed.load());
        QCoreApplication::processEvents();
        QCOMPARE(measurements.size(), std::size_t{2});
        QCOMPARE(starts.size(), std::size_t{2});
    }

    void latest_task_runner_context_owns_worker_facilities_until_shutdown()
    {
        struct State { std::atomic_bool created{false}, destroyed{false}, correct_thread{false}; };
        auto state = std::make_shared<State>(); bool completed = false;
        auto runner = std::make_unique<LatestTaskRunner>();
        runner->submit_with_context([state](std::stop_token, QObject& context) {
            auto* child = new QObject(&context);
            state->created = child->thread() == QThread::currentThread();
            QObject::connect(child, &QObject::destroyed, [state, owner = QThread::currentThread()] {
                state->correct_thread = QThread::currentThread() == owner; state->destroyed = true;
            });
        }, [&](std::exception_ptr error, auto) { QVERIFY(!error); completed = true; });
        QTRY_VERIFY(completed); QVERIFY(state->created.load()); QVERIFY(!state->destroyed.load());
        runner.reset(); QVERIFY(state->destroyed.load()); QVERIFY(state->correct_thread.load());
    }

    void latest_task_runner_retirement_survives_cancellation_and_precedes_new_work()
    {
        struct State {
            std::atomic_bool entered{false}, old_deleted{false}, new_deleted{false}, correct_thread{false};
            std::atomic_bool clean_before_new{false};
        };
        auto state = std::make_shared<State>();
        auto gate = std::make_shared<QSemaphore>();
        auto runner = std::make_unique<LatestTaskRunner>();
        bool old_completed = false, next_completed = false;
        runner->submit_with_context([state, gate](std::stop_token stop, QObject& context) {
            auto* child = new QObject(&context);
            QObject::connect(child, &QObject::destroyed, [state, owner = QThread::currentThread()] {
                state->correct_thread = QThread::currentThread() == owner; state->old_deleted = true;
            });
            std::stop_callback release(stop, [gate] { gate->release(); });
            state->entered = true; gate->acquire();
            NativeTaskControl control; control.stop_token = stop; detail::task_checkpoint(&control);
        }, [&](std::exception_ptr error, auto) { QVERIFY(error); old_completed = true; });
        QTRY_VERIFY_WITH_TIMEOUT(state->entered.load(), 10000);
        runner->retire_context();
        runner->cancel(); // Must not discard an already requested retirement.
        runner->submit_with_context([state](std::stop_token, QObject& context) {
            state->clean_before_new = context.children().isEmpty() && state->old_deleted.load();
            auto* child = new QObject(&context);
            QObject::connect(child, &QObject::destroyed, [state] { state->new_deleted = true; });
        }, [&](std::exception_ptr error, auto) { QVERIFY(!error); next_completed = true; });
        QTRY_VERIFY_WITH_TIMEOUT(old_completed && next_completed, 10000);
        QVERIFY(state->clean_before_new.load()); QVERIFY(state->correct_thread.load());
        QVERIFY(!state->new_deleted.load());
        runner->retire_context(); // An idle cache must also be released without joining.
        QTRY_VERIFY_WITH_TIMEOUT(state->new_deleted.load(), 10000);
    }

    void latest_task_runner_retirement_precedes_reentrant_work()
    {
        LatestTaskRunner runner; auto gate = std::make_shared<QSemaphore>();
        std::atomic_bool entered{false}, clean{false}; bool completed = false, nested_completed = false;
        runner.submit_with_context([gate, &entered](std::stop_token stop, QObject& context) {
            (void)new QObject(&context);
            std::stop_callback release(stop, [gate] { gate->release(); });
            entered = true; gate->acquire();
        }, [](std::exception_ptr, auto) {});
        QTRY_VERIFY_WITH_TIMEOUT(entered.load(), 10000);
        runner.submit([](std::stop_token) {}, [&](std::exception_ptr error, auto) {
            QVERIFY(error);
            runner.submit_with_context([&clean](std::stop_token, QObject& context) {
                clean = context.children().isEmpty();
            }, [&](std::exception_ptr next_error, auto) { QVERIFY(!next_error); completed = true; });
            // Reentrant event delivery must not run new work against old caches.
            nested_completed = QTest::qWaitFor([&] { return completed; }, 10000);
        });
        runner.retire_context();
        QVERIFY(nested_completed); QVERIFY(clean.load());
    }

    void latest_task_runner_retirement_can_lose_its_owner_in_a_cancel_callback()
    {
        auto runner = std::make_unique<LatestTaskRunner>();
        auto gate = std::make_shared<QSemaphore>();
        std::atomic_bool entered{false}; bool discarded = false;
        runner->submit([gate, &entered](std::stop_token stop) {
            std::stop_callback release(stop, [gate] { gate->release(); });
            entered = true; gate->acquire();
        }, [](std::exception_ptr, auto) {});
        QTRY_VERIFY_WITH_TIMEOUT(entered.load(), 10000);
        runner->submit([](std::stop_token) {}, [&](std::exception_ptr error, auto) {
            QVERIFY(error); runner.reset(); discarded = true;
        });
        runner->retire_context();
        QVERIFY(discarded); QVERIFY(!runner);
        QCoreApplication::processEvents();
    }

    void replaced_project_releases_diff_reader_image_and_compiler_cache()
    {
        Fixture first, second;
        auto snapshot = first.snapshot(); ProjectEditor editor(snapshot);
        editor.apply("Record compiler bytes", [](Project& p) { testing::add_post_link_fixture(p); });
        const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Record compiler bytes"));
        editor.mark_saved(saved.snapshot);
        const auto before = first.snapshot().project().digest;
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(first.project_path, first.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        std::weak_ptr<const PeImage> retired; bool captured = false;
        session.read_diff_target("s-array", "module", [&](DiffTargetCapture value) {
            QVERIFY(value.problem.isEmpty()); QVERIFY(value.input);
            QVERIFY(!value.compiler_patch_set_sha256.empty());
            retired = value.image; captured = true;
        }, true);
        QTRY_VERIFY_WITH_TIMEOUT(captured, 10000); QVERIFY(!retired.expired());
        session.open(second.project_path, second.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(retired.expired(), 10000);
        QCOMPARE(errors.count(), 0); QCOMPARE(first.snapshot().project().digest, before);
        QCOMPARE(second.snapshot().project().files.materialize(), second.original_files);
    }

    void latest_task_runner_coalesces_and_releases_inputs()
    {
        auto entered = std::make_shared<std::atomic_bool>(false);
        auto release = std::make_shared<QSemaphore>();
        std::vector<unsigned> completed;
        std::atomic_uint executed{0};
        LatestTaskRunner runner;
        struct Release { std::shared_ptr<QSemaphore> gate; ~Release() { gate->release(); } } guard{release};
        auto payload = std::make_shared<int>(7); const std::weak_ptr<int> first = payload;
        runner.submit([payload, entered, release, &executed](std::stop_token stop) {
            ++executed; *entered = true; release->acquire();
            if (*payload != 7) throw std::runtime_error("Retained task input changed");
            NativeTaskControl control; control.stop_token = stop; detail::task_checkpoint(&control);
        }, [&](std::exception_ptr error, auto) { QVERIFY(error != nullptr); completed.push_back(0); });
        payload.reset(); QTRY_VERIFY(entered->load()); QVERIFY(!first.expired());
        std::weak_ptr<int> replaced;
        for (unsigned i = 1; i <= 100; ++i) {
            auto value = std::make_shared<int>(static_cast<int>(i));
            if (i == 1) replaced = value;
            runner.submit([value, &executed](std::stop_token stop) {
                NativeTaskControl control; control.stop_token = stop; detail::task_checkpoint(&control);
                ++executed; if (*value != 100) throw std::runtime_error("Superseded task executed");
            }, [&, i](std::exception_ptr error, auto) {
                if (i < 100) QVERIFY(error != nullptr); else QVERIFY(error == nullptr);
                completed.push_back(i);
            });
        }
        QVERIFY(replaced.expired()); QVERIFY(runner.active() && runner.pending()); QCOMPARE(executed.load(), 1u);
        release->release(); QTRY_VERIFY_WITH_TIMEOUT(!runner.active() && completed.size() == 101, 10000);
        QCOMPARE(executed.load(), 2u); QVERIFY(first.expired());
    }

    void latest_task_runner_completion_can_destroy_its_owner()
    {
        auto runner = std::make_unique<LatestTaskRunner>();
        bool completed = false;
        runner->submit([](std::stop_token) {},
                       [&](std::exception_ptr error, auto) {
                           QVERIFY(!error);
                           runner.reset();
                           completed = true;
                       });
        QTRY_VERIFY_WITH_TIMEOUT(completed, 10000);
        QVERIFY(!runner);
        QCoreApplication::processEvents();
    }

    void latest_task_runner_shutdown_stops_and_discards_callbacks()
    {
        std::atomic_bool entered{false}, stopped{false}, completed{false}; QSemaphore gate;
        {
            LatestTaskRunner runner;
            runner.submit([&](std::stop_token token) {
                std::stop_callback release(token, [&] { gate.release(); });
                entered = true; gate.acquire(); stopped = token.stop_requested();
            }, [&](std::exception_ptr, auto) { completed = true; });
            QTRY_VERIFY_WITH_TIMEOUT(entered.load(), 10000);
        }
        QCoreApplication::processEvents(); QVERIFY(stopped.load()); QVERIFY(!completed.load());
    }

    void check_capture_coalesces_without_preparing_every_request()
    {
        Fixture fixture(true); Session session; session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
        std::vector<RequestTiming> traces; QObject lifetime;
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::check(")) traces.push_back(value);
        });
        session.set_performance_tracing(true); QSignalSpy errors(&session, &Session::errorOccurred);
        WorkerGate gate(session); QTRY_VERIFY(gate.entered());
        for (unsigned i = 0; i < 100; ++i) session.check(i == 99 ? "module-extra" : "missing-module");
        QVERIFY(session.check_status().pending && !session.busy()); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.check_status().pending && traces.size() == 100, 10000);
        QCOMPARE(std::ranges::count_if(traces, [](const auto& row) { return row.native_started_ns != 0; }), std::ptrdiff_t{1});
        QCOMPARE(traces.back().native_outcome, QString("completed")); QCOMPARE(errors.count(), 0);
        QVERIFY(std::ranges::any_of(session.diagnostics(), [](const auto& row) { return row.diagnostic.entity_id == "ref-extra"; }));
    }

    void check_results_cannot_cross_project_epochs()
    {
        Fixture fixture(true); auto next = fixture.snapshot().project(); next.name = "Second check project";
        std::ranges::find(next.references, std::string("ref-extra"), &ProjectReference::id)->state = ReferenceState::Rejected;
        const auto path = fixture.temporary.filePath("second-check-project"); save_project_new(next, native_path(path));
        Session session; session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
        std::vector<RequestTiming> traces; QObject lifetime;
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::check(")) traces.push_back(value);
        });
        CheckGate gate(session); QSignalSpy errors(&session, &Session::errorOccurred);
        session.check(); QTRY_VERIFY(gate.entered());
        session.open(path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().name == "Second check project", 10000);
        session.check("module-extra"); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.check_status().pending && traces.size() == 2, 10000);
        QCOMPARE(traces.front().outcome, QString("old-epoch")); QCOMPARE(traces.back().outcome, QString("delivered"));
        QVERIFY(session.diagnostics().empty()); QCOMPARE(errors.count(), 0); QVERIFY(!session.info().dirty);
    }

    void check_diagnostic_addresses_preserve_native_precedence()
    {
        Fixture fixture;
        auto project = fixture.snapshot().project();
        project.symbols.push_back({"unknown", "Unknown", {}, {}, {}});
        project.contributions.push_back({"unknown", "module", "data", Rva{0x2000}, 0, SectionKind::Data});
        std::vector<Diagnostic> input;
        for (const auto* id : {"s-next", "c-next", "ref-call", "anchor:c-next", "anchor:anchor:c-next", "missing", "unknown"})
            input.push_back({Severity::Warning, "address-probe", id, "module", "Preserved message"});
        const auto result = present_check_diagnostics(project, input, nullptr);
        const std::optional<Rva> expected[]{Rva{0x2040}, Rva{0x2040}, Rva{0x1001}, Rva{0x2040}, Rva{0x2040}, {}, {}};
        QCOMPARE(result.size(), input.size());
        for (std::size_t i = 0; i < result.size(); ++i) {
            QCOMPARE(result[i].rva, expected[i]); QCOMPARE(result[i].diagnostic.entity_id, input[i].entity_id);
            QCOMPARE(result[i].diagnostic.message, input[i].message);
        }
        std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, present_check_diagnostics(project, input, &control));
    }

    void admitted_mapping_check_cancellation_reaches_native_checkpoints()
    {
        Fixture fixture(true); Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        QVERIFY(drain(session));
        std::vector<RequestTiming> checks; QObject lifetime;
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::check(")) checks.push_back(value);
        });
        CheckGate gate(session);
        QSignalSpy diagnostics(&session, &Session::diagnosticsChanged), errors(&session, &Session::errorOccurred);
        const auto generation = session.info().generation;
        session.check("module-extra"); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        const auto cancelled_id = session.check_status().request_id;
        session.cancel_check();
        QVERIFY(session.check_status().pending && session.check_status().cancel_requested);
        QVERIFY(!session.busy());
        gate.release(); QTRY_COMPARE_WITH_TIMEOUT(checks.size(), std::size_t{1}, 10000);
        QCOMPARE(checks[0].native_outcome, QString("cancelled"));
        QVERIFY(checks[0].outcome != "delivered");
        QVERIFY(!session.check_status().pending && session.check_status().cancel_requested);
        QCOMPARE(diagnostics.count(), 0); QCOMPARE(errors.count(), 0);
        session.check("module-extra");
        QVERIFY(session.check_status().request_id > cancelled_id);
        QVERIFY(!session.check_status().cancel_requested);
        QTRY_COMPARE_WITH_TIMEOUT(checks.size(), std::size_t{2}, 10000);
        QCOMPARE(checks[1].native_outcome, QString("completed"));
        QCOMPARE(checks[1].outcome, QString("delivered"));
        QCOMPARE(diagnostics.count(), 1); QCOMPARE(errors.count(), 0);
        QVERIFY(!session.check_status().pending && !session.check_status().cancel_requested);
        QVERIFY(std::ranges::any_of(session.diagnostics(), [](const auto& row) {
            return row.diagnostic.entity_id == "ref-extra" && row.rva == Rva{0x2050};
        }));
        QCOMPARE(session.info().generation, generation); QVERIFY(!session.info().dirty);
    }

    void mapping_checks_do_not_occupy_the_interactive_worker()
    {
        Fixture fixture(true); Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        QVERIFY(drain(session));
        std::vector<RequestTiming> checks; QObject lifetime;
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::check(")) checks.push_back(value);
        });
        CheckGate gate(session);
        QSignalSpy diagnostics(&session, &Session::diagnosticsChanged), errors(&session, &Session::errorOccurred);
        session.check(); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        QVERIFY2(!session.busy(), "Mapping check blocks interactive work");
        session.navigate(Rva{0x2040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested == Rva{0x2040}
            && !session.page().rows.empty(), 10000);
        const auto generation = session.info().generation;
        session.rename_module("module", "Changed during check");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation && session.info().dirty, 10000);
        gate.release(); QTRY_COMPARE_WITH_TIMEOUT(checks.size(), std::size_t{1}, 10000);
        QVERIFY(checks[0].outcome != "delivered");
        QCOMPARE(diagnostics.count(), 0);
        session.check("module-extra"); QTRY_COMPARE_WITH_TIMEOUT(diagnostics.count(), 1, 10000);
        QVERIFY(std::ranges::any_of(session.diagnostics(), [](const auto& row) {
            return row.diagnostic.entity_id == "ref-extra" && row.rva == Rva{0x2050};
        }));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        QCOMPARE(errors.count(), 0);
    }

    void request_timing_preserves_native_failure()
    {
        Session session; std::vector<RequestTiming> traces; QObject lifetime;
        QSignalSpy errors(&session, &Session::errorOccurred);
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) { traces.push_back(value); });
        session.set_performance_tracing(true);
        session.enqueue([] { throw std::runtime_error("Native tracing failure probe"); });
        QTRY_VERIFY_WITH_TIMEOUT(traces.size() == 1 && errors.count() == 1, 10000);
        QCOMPARE(errors.first().first().toString(), QString("Native tracing failure probe"));
        QCOMPARE(traces[0].native_outcome, QString("failed")); QCOMPARE(traces[0].outcome, QString("error"));
        QVERIFY(traces[0].native_started_ns > 0 && traces[0].native_finished_ns >= traces[0].native_started_ns);
        QVERIFY(drain(session));
    }

    void admitted_discovery_cancellation_reaches_native_checkpoints()
    {
        Fixture fixture; Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        QVERIFY(drain(session));
        std::vector<RequestTiming> traces;
        std::atomic_bool routed = false, intercepted = false;
        QObject lifetime;
        QSignalSpy errors(&session, &Session::errorOccurred);
        connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::discover_function")) traces.push_back(value);
        });
        // Deterministically cancel an admitted operation before its first native
        // checkpoint, without a sleep or a CPU-speed assumption. Only the
        // blocking invocation's GUI callback accesses Session state.
        const auto hook = connect(&session, &Session::requestStarted, &lifetime,
            [&](qulonglong, const QString& operation) {
                if (!operation.contains("Session::discover_function") || intercepted.exchange(true)) return;
                routed = QMetaObject::invokeMethod(&session, [&] { session.cancel_discovery(); }, Qt::BlockingQueuedConnection);
            }, Qt::DirectConnection);
        session.set_performance_tracing(true);
        session.discover_function(Rva{0x1000});
        QTRY_COMPARE_WITH_TIMEOUT(traces.size(), std::size_t{1}, 10000);
        QObject::disconnect(hook);
        QVERIFY(routed.load());
        QCOMPARE(traces[0].outcome, QString("superseded-at-delivery"));
        QCOMPARE(traces[0].native_outcome, QString("cancelled"));
        QVERIFY(traces[0].native_started_ns > 0 && traces[0].native_finished_ns >= traces[0].native_started_ns);
        QCOMPARE(session.discovery_result().request_id, std::uint64_t{0});
        QVERIFY(!session.info().dirty);
        session.discover_function(Rva{0x1000});
        QTRY_VERIFY_WITH_TIMEOUT(traces.size() == 2 && !session.discovery_result().pending, 10000);
        QCOMPARE(traces[1].native_outcome, QString("completed"));
        QVERIFY(session.discovery_result().request_id != 0);
        {
            WorkerGate gate(session); QTRY_VERIFY(gate.entered());
            session.discover_function(Rva{0x1000}); session.cancel_discovery(); gate.release();
            QTRY_COMPARE_WITH_TIMEOUT(traces.size(), std::size_t{3}, 10000);
        }
        QCOMPARE(traces[2].outcome, QString("superseded-before-execution"));
        QCOMPARE(traces[2].native_outcome, QString("not-started"));
        QCOMPARE(traces[2].native_started_ns, std::int64_t{0});
        QVERIFY(drain(session)); QCOMPARE(errors.count(), 0);
    }

    void symbol_catalog_prepares_once_and_preserves_native_order()
    {
        std::vector<ProjectSymbol> symbols;
        std::vector<CatalogEntry> rows;
        std::vector<QString> folded;
        for (unsigned i = 0; i < 600; ++i) {
            const auto id = "symbol-" + std::to_string(i);
            const auto name = "raw_" + std::to_string(i % 300);
            const auto address = i % 5 ? std::optional<Rva>{Rva{0x1000 + i % 17}} : std::nullopt;
            symbols.push_back({id, name, {}, {}, address});
            rows.push_back({id, QStringLiteral("München"), QStringLiteral("Owner"), "symbol", address,
                text(name), i % 2 ? "module-b" : "module-a", {}, i % 3 == 0, i % 7 == 0});
            folded.push_back((text(id) + '\n' + rows.back().name + '\n' + text(name) + "\nOwner").toCaseFolded());
        }
        SymbolCatalogIndex catalog(symbols, rows, folded);
        const auto first = catalog.page({}, {}, false, false, {0, 256});
        QCOMPARE(first.total, std::size_t{600}); QCOMPARE(first.entries.size(), std::size_t{256});
        QCOMPARE(catalog.examined(), std::uint64_t{600});
        std::vector<StableId> actual;
        for (std::size_t offset = 0; offset < 600; offset += 256) {
            const auto page = catalog.page({}, {}, false, false, {offset, 256});
            for (const auto& row : page.entries) actual.push_back(row.id);
        }
        QCOMPARE(catalog.examined(), std::uint64_t{600});
        std::ranges::sort(symbols, [](const auto& a, const auto& b) {
            return std::tuple{!a.rva.has_value(), a.rva ? a.rva->value : 0, a.id}
                < std::tuple{!b.rva.has_value(), b.rva ? b.rva->value : 0, b.id};
        });
        for (std::size_t i = 0; i < actual.size(); ++i) QCOMPARE(actual[i], symbols[i].id);
        auto page = catalog.page(QStringLiteral("MÜNCHEN"), {}, false, false, {0, 256});
        QCOMPARE(page.total, std::size_t{600}); QCOMPARE(catalog.examined(), std::uint64_t{1200});
        page = catalog.page(QStringLiteral("münchen"), {}, false, false, {256, 256});
        QCOMPARE(page.entries.size(), std::size_t{256}); QCOMPARE(catalog.examined(), std::uint64_t{1200});
        page = catalog.page({}, "module-a", false, true, {0, 256});
        QCOMPARE(page.total, std::size_t{100}); QCOMPARE(catalog.examined(), std::uint64_t{1800});
        page = catalog.page({}, {}, true, true, {0, 256});
        QCOMPARE(page.total, std::size_t{29});
        page = catalog.page(QStringLiteral("missing"), {}, false, false, {0, 256});
        QVERIFY(page.entries.empty()); QCOMPARE(page.total, std::size_t{0});
        const auto examined = catalog.examined();
        QVERIFY_THROWS_EXCEPTION(QueryError, catalog.page(QStringLiteral("missing"), {}, false, false, {1, 256}));
        QCOMPARE(catalog.examined(), examined);
        QVERIFY_THROWS_EXCEPTION(QueryError, catalog.page({}, {}, false, false, {0, 257}));
    }

    void symbol_catalog_search_invalidates_on_rename_undo_redo()
    {
        Fixture fixture(true); Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        const auto matches = [&](const QString& search, std::size_t count) {
            session.query_symbol_catalog(search);
            return QTest::qWaitFor([&] {
                return !session.symbol_catalog_page().pending && session.symbol_catalog_page().problem.isEmpty()
                    && session.symbol_catalog_page().total == count;
            }, 10000);
        };
        QVERIFY(matches("Fixture main", 4));
        session.rename_module("module", "Renamed owner");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(matches("Fixture main", 0)); QVERIFY(matches("Renamed owner", 4));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(matches("Renamed owner", 0)); QVERIFY(matches("Fixture main", 4));
        session.redo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(matches("Renamed owner", 4));
        session.query_symbol_catalog({}, "missing-module");
        QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_catalog_page().pending, 10000);
        QVERIFY(session.symbol_catalog_page().problem.contains("Module not found"));
        QVERIFY(matches("Renamed owner", 4));
    }

    void ownerless_symbol_catalog_is_paged()
    {
        DiscoveryFixture fixture; const auto snapshot = load_project_snapshot(native_path(fixture.project_path)); auto project = snapshot.project();
        for (unsigned i = 0; i < 300; ++i)
            project.symbols.push_back({"ownerless-" + std::to_string(i), "unassigned_function_" + std::to_string(i), {}, {}, std::nullopt, SymbolBinding::External, SymbolKind::Function});
        const auto path = fixture.temporary.filePath("many"); save_project_new(project, native_path(path));
        Session session; session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.query_symbol_catalog({}, {}, true, true); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_catalog_page().pending, 10000);
        QCOMPARE(session.symbol_catalog_page().total, std::size_t{301}); QCOMPARE(session.symbol_catalog_page().rows.size(), std::size_t{256});
        ProjectQueries native(project); SymbolQuery query; query.unassigned = true; query.kind = SymbolKind::Function;
        const auto expected_first = native.symbols(query, {0, 256});
        for (std::size_t i = 0; i < expected_first.entries.size(); ++i)
            QCOMPARE(session.symbol_catalog_page().rows[i].id, expected_first.entries[i].id);
        session.query_symbol_catalog({}, {}, true, true, 256); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_catalog_page().pending, 10000);
        QCOMPARE(session.symbol_catalog_page().rows.size(), std::size_t{45});
        const auto expected_last = native.symbols(query, {256, 256});
        for (std::size_t i = 0; i < expected_last.entries.size(); ++i)
            QCOMPARE(session.symbol_catalog_page().rows[i].id, expected_last.entries[i].id);

    }

    void opening_prepares_one_revision_with_or_without_an_image()
    {
        Fixture fixture;
        const auto symbol_count = fixture.snapshot().project().symbols.size();
        for (const auto mode : {"attached", "missing", "mismatch", "automatic", "metadata"}) {
            QSettings settings; settings.clear(); settings.sync();
            if (std::string_view(mode) == "automatic")
                remember_verified_image_location(settings,
                    text(fixture.snapshot().project().image.sha256), fixture.image_path);
            Session session; session.set_performance_tracing(true);
            QSignalSpy errors(&session, &Session::errorOccurred);
            std::vector<RequestTiming> opened; QObject lifetime;
            connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
                if (value.operation.contains("Session::open(")) opened.push_back(value);
            });
            QString image;
            if (std::string_view(mode) == "attached") image = fixture.image_path;
            if (std::string_view(mode) == "missing") image = fixture.temporary.filePath("missing.exe");
            if (std::string_view(mode) == "mismatch") image = fixture.wrong_image_path;
            session.open(fixture.project_path, image);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded && opened.size() == 1, 10000);
            QCOMPARE(session.info().has_image, std::string_view(mode) == "attached" || std::string_view(mode) == "automatic");
            QCOMPARE(errors.count(), std::string_view(mode) == "missing" || std::string_view(mode) == "mismatch" ? 1 : 0);
            QCOMPARE(opened[0].revision_preparations, std::uint64_t{1});
            QVERIFY(opened[0].revision_preparation_ms > 0);
            session.navigate(Rva{0x2040});
            QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested == Rva{0x2040}
                && !session.page().rows.empty(), 10000);
            session.query_symbol_catalog({});
            QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_catalog_page().pending
                && session.symbol_catalog_page().total == symbol_count, 10000);
            QVERIFY(!session.info().dirty);
        }
    }

    void image_discovery_verifies_candidates_and_respects_explicit_choice()
    {
        Fixture fixture;
        const auto digest = text(fixture.snapshot().project().image.sha256);
        {
            QSettings settings;
            remember_verified_image_location(settings, digest, fixture.wrong_image_path);
            settings.sync();
        }
        qputenv("DIFFZILLA_IMAGE", fixture.image_path.toUtf8());
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QVERIFY(session.info().has_image);
        QCOMPARE(session.info().image_sha256, digest);
        QCOMPARE(session.info().image_path, fixture.image_path);
        QCOMPARE(errors.count(), 0);
        {
            QSettings settings;
            const auto candidates = image_location_candidates(settings, session.info().root, "Synthetic PE32", digest);
            QVERIFY(!candidates.empty()); QCOMPARE(candidates.front(), fixture.image_path);
        }
        Session explicit_bad;
        QSignalSpy rejected(&explicit_bad, &Session::errorOccurred);
        explicit_bad.open(fixture.project_path, fixture.wrong_image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!explicit_bad.busy() && explicit_bad.info().loaded, 10000);
        QVERIFY(!explicit_bad.info().has_image); QCOMPARE(rejected.count(), 1);
        QVERIFY(rejected.at(0).at(0).toString().contains("does not match"));
        {
            QSettings settings;
            QCOMPARE(image_location_candidates(settings, session.info().root, "Synthetic PE32", digest).front(), fixture.image_path);
        }
        Session explicit_missing;
        QSignalSpy missing(&explicit_missing, &Session::errorOccurred);
        explicit_missing.open(fixture.project_path, fixture.temporary.filePath("missing.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(!explicit_missing.busy() && explicit_missing.info().loaded, 10000);
        QVERIFY(!explicit_missing.info().has_image); QCOMPARE(missing.count(), 1);
    }

    void image_discovery_reports_existing_rejections_but_ignores_missing_paths()
    {
        Fixture fixture;
        const auto digest = text(fixture.snapshot().project().image.sha256);
        QSettings settings;
        remember_verified_image_location(settings, digest, fixture.temporary.filePath("gone.exe"));
        settings.sync();
        Session metadata;
        QSignalSpy errors(&metadata, &Session::errorOccurred);
        metadata.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(!metadata.busy() && metadata.info().loaded, 10000);
        QVERIFY(!metadata.info().has_image); QCOMPARE(errors.count(), 0);
        remember_verified_image_location(settings, digest, fixture.wrong_image_path);
        settings.sync();
        Session rejected;
        QSignalSpy failures(&rejected, &Session::errorOccurred);
        rejected.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(!rejected.busy() && rejected.info().loaded, 10000);
        QVERIFY(!rejected.info().has_image); QCOMPARE(failures.count(), 1);
        QCOMPARE(image_location_candidates(settings, fixture.project_path, "Synthetic PE32", digest).front(), fixture.wrong_image_path);
    }

    void chunks_preserve_the_navigation_page_and_reference()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.inspect_reference("ref-data");
        QTRY_VERIFY_WITH_TIMEOUT(session.reference().has_value(), 10000);
        QSignalSpy pages(&session, &Session::pageChanged), inspected(&session, &Session::referenceChanged);
        session.request_chunk(Rva{0x1030}, true);
        QTRY_VERIFY_WITH_TIMEOUT(session.chunk().request_id && !session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty());
        QVERIFY(!session.chunk().page.rows.empty() && session.chunk().page.rows.size() <= 256);
        QCOMPARE(session.chunk().page.rows.back().end, std::uint64_t{0x1030});
        QCOMPARE(session.chunk().generation, session.info().generation);
        QVERIFY(session.page().rows.empty()); QCOMPARE(pages.count(), 0); QCOMPARE(inspected.count(), 0);
        QCOMPARE(session.reference()->reference.id, std::string("ref-data"));
        session.request_chunk(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty() && !session.chunk().page.rows.empty());
        QCOMPARE(session.chunk().page.rows.front().start.value, 0x1030u);
        session.request_chunk(Rva{0x1002}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().page.rows.empty());
        QVERIFY(session.chunk().problem.contains("inside a decoded instruction"));
        QCOMPARE(errors.count(), 1);
        WorkerGate gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 3000);
        session.request_chunk(Rva{0x2200}, true);
        session.navigate(Rva{0x2000});
        gate.release();
        QVERIFY(drain(session));
        QCOMPARE(session.chunk().request_id, std::uint64_t{0});
        QCOMPARE(session.page().requested.value, 0x2000u);
        QCOMPARE(session.reference()->reference.id, std::string("ref-data"));
        QCOMPARE(inspected.count(), 0);
        const auto generation = session.info().generation;
        bool start_on_release = true;
        const auto release_connection = connect(&session, &Session::busyChanged, this, [&](bool busy) {
            if (!busy && start_on_release) { start_on_release = false; session.request_chunk(Rva{0x1030}); }
        });
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        disconnect(release_connection);
        QVERIFY(drain(session));
        QCOMPARE(session.chunk().request_id, std::uint64_t{0});
        QVERIFY(!session.chunk().page.pending);
    }

    void backward_chunks_preserve_readonly_pointer_fields()
    {
        Fixture fixture;
        auto project = fixture.snapshot().project();
        project.contributions = {{"table", "module", "data", Rva{0x2000}, 0x200, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"s-table", "Table", {}, "table", Rva{0x2000}}};
        project.references.clear();
        for (unsigned i = 0; i < 128; ++i)
            project.references.push_back({"pointer-" + std::to_string(i), "table", Rva{0x2000 + i * 4},
                RelocationKind::Dir32, "s-table", 0, Rva{0x2000}});
        const auto path = fixture.temporary.filePath("pointer-project");
        save_project_new(project, native_path(path));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.inspect_reference("pointer-63");
        QTRY_VERIFY_WITH_TIMEOUT(session.reference().has_value(), 10000);
        QSignalSpy pages(&session, &Session::pageChanged), inspected(&session, &Session::referenceChanged);
        session.request_chunk(Rva{0x2200}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty());
        QCOMPARE(session.chunk().page.rows.size(), std::size_t{128});
        for (unsigned i = 0; i < 128; ++i) {
            const auto& row = session.chunk().page.rows[i];
            QCOMPARE(row.start.value, 0x2000u + i * 4);
            QCOMPARE(row.end, std::uint64_t{0x2004u + i * 4});
            QVERIFY(row.relocation_field && row.references.size() == 1);
        }
        QCOMPARE(errors.count(), 0);
        session.request_chunk(Rva{0x2102}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().page.rows.empty());
        QVERIFY(session.chunk().problem.contains("inside a reference field"));
        QCOMPARE(errors.count(), 1);
        QVERIFY(session.page().rows.empty());
        QCOMPARE(pages.count(), 0); QCOMPARE(inspected.count(), 0);
        QCOMPARE(session.reference()->reference.id, std::string("pointer-63"));
        QVERIFY(!session.info().dirty);
    }

    void backward_chunks_handle_uncached_gap_and_partial_bss()
    {
        Fixture fixture;
        Session session;
        session.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QVERIFY(!session.info().has_image);
        session.request_chunk(Rva{0x2210}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty());
        QCOMPARE(session.chunk().page.rows.size(), std::size_t{1});
        const auto& bss = session.chunk().page.rows.front();
        QCOMPARE(bss.start.value, 0x2200u); QCOMPARE(bss.end, std::uint64_t{0x2210});
        QCOMPARE(bss.kind, ListingRowKind::Bss);
        QVERIFY(std::ranges::find(bss.symbols, "s-bss") != bss.symbols.end());
        session.request_chunk(Rva{0x1000}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty());
        QCOMPARE(session.chunk().page.rows.size(), std::size_t{1});
        QCOMPARE(session.chunk().page.rows.front().kind, ListingRowKind::Gap);
        QCOMPARE(session.chunk().page.rows.front().start.value, 0u);
        QCOMPARE(session.chunk().page.rows.back().end, std::uint64_t{0x1000});
        session.request_chunk(Rva{0}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 10000);
        QVERIFY(session.chunk().problem.isEmpty() && session.chunk().page.rows.empty());
        QVERIFY(session.page().rows.empty());

        auto bytes = image_bytes(); bytes[0x5f8] = std::byte{0x77};
        const auto backed_image = fixture.temporary.filePath("backed.exe");
        write_bytes(native_path(backed_image), bytes);
        auto project = fixture.snapshot().project();
        project.image.sha256 = sha256(bytes);
        project.contributions.push_back({"backed", "module", "data", Rva{0x21f0}, 0x10, SectionKind::Bss, 1});
        const auto backed_project = fixture.temporary.filePath("backed-project");
        save_project_new(project, native_path(backed_project));
        Session backed;
        backed.open(backed_project, backed_image);
        QTRY_VERIFY_WITH_TIMEOUT(!backed.busy() && backed.info().has_image, 10000);
        backed.request_chunk(Rva{0x21f4}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!backed.chunk().page.pending, 10000);
        QVERIFY(backed.chunk().problem.isEmpty());
        QCOMPARE(backed.chunk().page.rows.size(), std::size_t{1});
        const auto& clipped = backed.chunk().page.rows.front();
        QCOMPARE(clipped.end, std::uint64_t{0x21f4});
        QCOMPARE(clipped.bytes, QStringLiteral("00 00 00 00"));
        QVERIFY(!clipped.kind_notes.contains("nonzero bytes"));
    }

    void long_backward_decode_is_bounded_and_asynchronous()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        auto bytes = image_bytes();
        constexpr std::uint32_t length = 0x40000, end = 0x1000 + length;
        bytes.resize(0x200 + length);
        constexpr std::byte nop[] = {std::byte{0x0f}, std::byte{0x1f}, std::byte{0x84}, std::byte{0x00},
                                     std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
        for (std::size_t offset = 0x200; offset < bytes.size(); offset += 8)
            std::copy(std::begin(nop), std::end(nop), bytes.begin() + static_cast<std::ptrdiff_t>(offset));
        put16(bytes, 0x80 + 6, 1);
        put32(bytes, 0x98 + 56, 0x42000);
        put32(bytes, 0x98 + 224 + 8, length); put32(bytes, 0x98 + 224 + 16, length);
        const auto image_path = temporary.filePath("long.exe");
        const auto project_path = temporary.filePath("project");
        write_bytes(native_path(image_path), bytes);
        Project project;
        project.id = "long"; project.name = "Long chunk fixture";
        project.image = {"image", "long.exe", sha256(bytes), 0x400000, 0x42000};
        project.sections = {{"text", ".text", Rva{0x1000}, end}};
        project.modules = {{"module", "Long", "long.obj", "modules/long.toml"}};
        project.contributions = {{"code", "module", "text", Rva{0x1000}, length, SectionKind::Code, 1}};
        save_project_new(project, native_path(project_path));
        Session session;
        session.open(project_path, image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        int pending_updates = 0, heartbeats = 0;
        bool exposed_partial = false;
        connect(&session, &Session::chunkChanged, this, [&] {
            if (session.chunk().page.pending) {
                ++pending_updates;
                exposed_partial |= !session.chunk().page.rows.empty();
            }
        });
        QTimer timer;
        connect(&timer, &QTimer::timeout, this, [&] { ++heartbeats; });
        timer.start(1);
        session.request_chunk(Rva{end}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.chunk().page.pending, 30000);
        QVERIFY2(session.chunk().problem.isEmpty(), qPrintable(session.chunk().problem));
        QCOMPARE(session.chunk().page.rows.size(), std::size_t{256});
        QCOMPARE(session.chunk().page.rows.front().start.value, end - 256 * 8);
        QCOMPARE(session.chunk().page.rows.back().end, std::uint64_t{end});
        QVERIFY(pending_updates > 2 && heartbeats > 1 && !exposed_partial);
        QVERIFY(session.page().rows.empty());
    }

    // Rule: a list cut short says how many it shows of how many (caps policy, "showing N of M").
    void target_search_says_how_many_matches_it_leaves_out()
    {
        Fixture fixture(false, 250);
        Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.search("_label_", true);
        QVERIFY(drain(session));
        QCOMPARE(session.targets().size(), std::size_t{200});
        // 250 labels, and their contribution, which is named after its first label.
        QCOMPARE(session.target_matches(), std::size_t{251});
        session.search("_label_24", true);
        QVERIFY(drain(session));
        // _label_24 and _label_240 to _label_249: all shown, so nothing is left out.
        QCOMPARE(session.targets().size(), std::size_t{11});
        QCOMPARE(session.target_matches(), std::size_t{11});
    }

    void worker_is_responsive_and_supersedes_results()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QVERIFY(session.info().has_image);
        QSignalSpy pages(&session, &Session::pageChanged), searches(&session, &Session::catalogChanged);
        QSignalSpy references(&session, &Session::referenceChanged), targets(&session, &Session::targetsChanged);
        int heartbeats = 0;
        QTimer timer;
        connect(&timer, &QTimer::timeout, this, [&] { ++heartbeats; });
        timer.start(10);
        WorkerGate gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 3000);
        session.navigate(Rva{0x1000}); session.navigate(Rva{0x2000});
        session.search("_entry"); session.search("_array");
        session.inspect_reference("ref-call"); session.inspect_reference("ref-data");
        session.search("_entry", true); session.search("_array", true);
        session.preview_rebind("ref-call", "s-next"); session.preview_rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(heartbeats >= 3, 3000);
        QCOMPARE(pages.count(), 0); QCOMPARE(searches.count(), 0); QCOMPARE(references.count(), 0);
        gate.release();
        QVERIFY(drain(session));
        QCOMPARE(pages.count(), 1); QCOMPARE(searches.count(), 1); QCOMPARE(references.count(), 1);
        QCOMPARE(targets.count(), 1);
        QVERIFY(!session.targets().empty()); QCOMPARE(session.targets().front().id, std::string("s-array"));
        QVERIFY(session.preview().rebound.has_value());
        QCOMPARE(session.preview().reference_id, std::string("ref-data"));
        QCOMPARE(session.preview().rebound->addend, std::int64_t{0x40});
        QVERIFY(session.preview().intended.has_value() && session.preview().anchor.has_value());
        QCOMPARE(session.preview().intended->value, 0x2040u);
        QCOMPARE(session.preview().anchor->value, 0x2000u);
        QCOMPARE(session.page().requested.value, 0x2000u);
        QVERIFY(!session.catalog().empty()); QCOMPARE(session.catalog().front().id, std::string("s-array"));
        QVERIFY(session.reference().has_value()); QCOMPARE(session.reference()->reference.id, std::string("ref-data"));
        QCOMPARE(errors.count(), 0);
    }

    void old_generation_results_are_discarded()
    {
        Fixture fixture;
        Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QSignalSpy errors(&session, &Session::errorOccurred), pages(&session, &Session::pageChanged);
        QSignalSpy searches(&session, &Session::catalogChanged), references(&session, &Session::referenceChanged);
        const auto generation = session.info().generation;
        WorkerGate gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 3000);
        session.rebind("ref-data", "s-array");
        session.navigate(Rva{0x1000}); session.search("_next"); session.inspect_reference("ref-data");
        gate.release();
        QVERIFY(drain(session));
        QVERIFY(!session.busy() && session.info().dirty && session.info().generation > generation);
        QCOMPARE(pages.count(), 0); QCOMPARE(searches.count(), 0); QCOMPARE(references.count(), 0);
        session.navigate(Rva{0x1000}); session.search("_array"); session.inspect_reference("ref-data");
        QVERIFY(drain(session));
        QCOMPARE(pages.count(), 1); QCOMPARE(searches.count(), 1); QCOMPARE(references.count(), 1);
        QVERIFY(session.reference().has_value());
        QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
        QCOMPARE(session.reference()->reference.addend, std::int64_t{0x40});
        QCOMPARE(errors.count(), 0);
    }

    void opening_another_document_discards_old_replies()
    {
        Fixture first, second;
        const auto initial = second.snapshot();
        auto changed = initial.project();
        changed.name = "Second document";
        for (auto& symbol : changed.symbols) if (symbol.id == "s-entry") symbol.name = "_second_entry";
        (void)commit_project_changes(initial, prepare_project_changes(initial, changed, "Set second fixture names"));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(first.project_path, first.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        WorkerGate gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 3000);
        session.navigate(Rva{0x1000}); session.search("_entry"); session.inspect_reference("ref-call");
        session.open(second.project_path, second.image_path);
        gate.release();
        QVERIFY(drain(session));
        QVERIFY(!session.busy() && session.info().loaded);
        QCOMPARE(session.info().name, QStringLiteral("Second document"));
        QVERIFY(session.page().rows.empty() && session.catalog().empty() && !session.reference());
        session.search("_second_entry");
        QVERIFY(drain(session));
        QVERIFY(!session.catalog().empty());
        QCOMPARE(session.catalog().front().name, QStringLiteral("_second_entry"));
        QCOMPARE(errors.count(), 0);
    }

    void metadata_only_session_attaches_verified_bytes()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QVERIFY(!session.info().has_image);
        session.navigate(Rva{0x1000});
        QVERIFY(drain(session));
        QVERIFY(!session.page().rows.empty());
        QVERIFY(session.page().rows.front().bytes.isEmpty());
        session.attach_image(fixture.wrong_image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(!session.info().has_image);
        session.attach_image(fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.navigate(Rva{0x1000});
        QVERIFY(drain(session));
        QVERIFY(!session.page().rows.empty() && !session.page().rows.front().bytes.isEmpty());
        QCOMPARE(errors.count(), 1);
    }


    void local_settings_save_and_external_change()
    {
        Fixture fixture; Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto root = native_path(fixture.project_path);
        QVERIFY(!fs::exists(root / ".local/diff.toml") && !fs::exists(root / ".local/.gitignore"));
        auto config = with_diff_build_paths(session.info().diff_configuration, {"", "../shared", {}, {}, {}});
        config = with_diff_build_paths(config, {"", "../machine", {}, {}, {}}, DiffSettingsFile::ThisMachine);
        session.update_diff_configuration(config, session.info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
        QVERIFY(!session.info().dirty);
        QCOMPARE(fixture.snapshot().project().diff_configuration, config);
        QVERIFY(fs::exists(root / "diff.toml") && fs::exists(root / ".local/diff.toml") && fs::exists(root / ".local/.gitignore"));
        config = with_diff_build_paths(config, {"", "../machine2", {}, {}, {}}, DiffSettingsFile::ThisMachine);
        session.update_diff_configuration(config, session.info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 2, 10000);
        QVERIFY(!session.info().dirty);
        QCOMPARE(fixture.snapshot().project().diff_configuration, config);
        const auto digest = session.info().digest, mapping = session.info().mapping_digest;
        { std::ofstream output(root / ".local/diff.toml", std::ios::binary); output << "schema_version=1\nrebuilt_root='../outside'\n"; }
        session.check_external_changes(true);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().local_stale && !session.busy(), 10000);
        QVERIFY(!session.info().stale);
        QCOMPARE(session.info().digest, digest); QCOMPARE(session.info().mapping_digest, mapping);
        session.rename_module("module", "Shared rename");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 3, 10000);
        QVERIFY(session.info().local_stale);
        QCOMPARE(errors.count(), 0);
    }
    void malformed_local_settings_open_and_confirm_replacement()
    {
        Fixture fixture;
        const auto root = native_path(fixture.project_path);
        { std::ofstream output(root / ".local/diff.toml", std::ios::binary); output << "[broken"; }
        Session session; QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QVERIFY(!session.info().local_problem.isEmpty());
        QVERIFY(session.info().local_problem.contains(".local/diff.toml line 1"));
        QCOMPARE(errors.count(), 0);
        const auto repaired = with_local_text(session.info().diff_configuration, "schema_version=1\nrebuilt_root='../repaired'\n");
        session.update_diff_configuration(repaired, session.info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        QVERIFY(session.info().replacing_bad_local);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(session.info().dirty && saved.isEmpty());
        session.save("Repair This machine settings", true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
        QVERIFY(!session.info().dirty && session.info().local_problem.isEmpty());
        QCOMPARE(fixture.snapshot().project().diff_configuration, repaired);
    }
    void save_keeps_undo_and_redo()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
        QVERIFY(!session.info().dirty && session.info().can_undo);
        QVERIFY(!saved.at(0).at(0).toString().isEmpty());
        const auto rebound_files = fixture.snapshot().project().files;
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && session.info().can_redo, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 2, 10000);
        QVERIFY(!session.info().dirty && session.info().can_redo);
        QVERIFY(fixture.snapshot().project().files == fixture.original_files);
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 3, 10000);
        QVERIFY(fixture.snapshot().project().files == rebound_files);
        QCOMPARE(saved.at(2).at(0).toString(), saved.at(0).at(0).toString());
        QCOMPARE(errors.count(), 0);
    }

    void failed_open_and_image_attachment_preserve_draft()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        const auto before = session.info();
        session.attach_image(fixture.wrong_image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(session.info().dirty && session.info().can_undo && session.info().has_image);
        QCOMPARE(session.info().image_path, before.image_path);
        session.open(fixture.temporary.filePath("missing-project"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(session.info().loaded && session.info().dirty && session.info().can_undo);
        QCOMPARE(session.info().digest, before.digest);
        session.inspect_reference("ref-data");
        QVERIFY(drain(session));
        QVERIFY(session.reference().has_value());
        QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
        QVERIFY(fixture.snapshot().project().files == fixture.original_files);
    }

    void stale_save_reconciles_without_losing_draft()
    {
        try {
            Fixture fixture;
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
            session.open(fixture.project_path, fixture.image_path);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
            session.rebind("ref-data", "s-array");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
            QVERIFY(drain(session));
            WorkerGate external_gate(session);
            QTRY_VERIFY_WITH_TIMEOUT(external_gate.entered(), 10000);
            const auto original = fixture.snapshot();
            auto outside = original.project(); outside.name = "External rename";
            const auto external_changes = prepare_project_changes(original, outside, "External edit");
            const auto external = commit_project_changes(original, external_changes);
            external_gate.release();
            session.save();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
            QVERIFY(session.info().dirty && session.info().can_undo && session.info().save_problem.isEmpty());
            QVERIFY(session.info().stale);
            QCOMPARE(saved.count(), 0);
            QVERIFY(fixture.snapshot().project().files == external.snapshot.project().files);
            session.undo();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().can_redo, 10000);
            QCOMPARE(errors.count(), 1);
            session.redo();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && session.info().can_undo, 10000);
            session.inspect_reference("ref-data");
            QVERIFY(drain(session));
            QVERIFY(session.reference().has_value());
            QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
            QVERIFY(drain(session));
            WorkerGate reverse_gate(session);
            QTRY_VERIFY_WITH_TIMEOUT(reverse_gate.entered(), 10000);
            (void)commit_project_changes(external.snapshot, reverse_project_changes(external_changes));
            reverse_gate.release();
            session.save();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
            QVERIFY(!session.info().dirty && session.info().save_problem.isEmpty() && session.info().can_undo);
            QCOMPARE(fixture.snapshot().project().name, original.project().name);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void external_detection_retains_draft_views_and_history_until_reload()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), reloaded(&session, &Session::reloaded);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.rebind("ref-call", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().can_redo, 10000);
        session.inspect_reference("ref-data"); session.navigate(Rva{0x2000});
        QVERIFY(drain(session));
        const auto before = session.info();
        QSignalSpy info(&session, &Session::infoChanged), pages(&session, &Session::pageChanged);
        QSignalSpy references(&session, &Session::referenceChanged), notices(&session, &Session::externalChangeChanged);
        QVERIFY(drain(session));
        WorkerGate external_gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(external_gate.entered(), 10000);
        const auto original = fixture.snapshot();
        auto outside = original.project(); outside.name = "Native writer changed the project";
        const auto external = commit_project_changes(original, prepare_project_changes(original, outside, "Outside GUI"));
        external_gate.release();
        session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(session.info().stale, 10000);
        QCOMPARE(session.info().generation, before.generation);
        QCOMPARE(std::data(session.info().modules), std::data(before.modules));
        QCOMPARE(std::data(session.info().module_summaries), std::data(before.module_summaries));
        QCOMPARE(std::data(session.info().sections), std::data(before.sections));
        QCOMPARE(session.info().digest, before.digest);
        QCOMPARE(session.info().name, before.name);
        QCOMPARE(session.info().external_digest, text(external.snapshot.project().digest));
        QVERIFY(session.info().dirty && session.info().can_undo && session.info().can_redo);
        QCOMPARE(session.info().undo_label, before.undo_label); QCOMPARE(session.info().redo_label, before.redo_label);
        QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
        QCOMPARE(session.page().requested, Rva{0x2000});
        QCOMPARE(info.count(), 0); QCOMPARE(pages.count(), 0); QCOMPARE(references.count(), 0);
        QVERIFY(notices.count() > 0);
        session.reload();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && reloaded.count() == 1, 10000);
        QCOMPARE(session.info().digest, text(external.snapshot.project().digest));
        QCOMPARE(session.info().name, QStringLiteral("Native writer changed the project"));
        QVERIFY(!session.info().stale && !session.info().dirty && !session.info().can_undo && !session.info().can_redo);
        QVERIFY(session.info().has_image); QCOMPARE(session.info().image_path, before.image_path);
        session.inspect_reference("ref-data"); QVERIFY(drain(session));
        QCOMPARE(session.reference()->reference.target_id, std::string("s-next"));
        QCOMPARE(errors.count(), 0);
    }

    void filesystem_reconciliation_does_not_occupy_interactive_worker()
    {
        Fixture fixture; Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        QVERIFY(drain(session)); session.set_performance_tracing(true);
        auto state = std::make_shared<std::pair<std::atomic_bool, QSemaphore>>();
        const auto connection = connect(&session, &Session::requestStarted, &session,
            [state](qulonglong, const QString& operation) {
                if (!operation.contains("Session::check_external_changes(") || state->first.exchange(true)) return;
                state->second.acquire();
            }, Qt::DirectConnection);
        struct Release {
            QMetaObject::Connection connection; std::shared_ptr<std::pair<std::atomic_bool, QSemaphore>> state;
            ~Release() { QObject::disconnect(connection); state->second.release(); }
        } release{connection, state};
        session.check_external_changes(); QTRY_VERIFY_WITH_TIMEOUT(state->first.load(), 10000);
        QVERIFY(!session.busy());
        session.navigate(Rva{0x2040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested == Rva{0x2040}
            && !session.page().rows.empty(), 1000);
    }

    void metadata_legacy_watch_groups_reconcile_partial_sets()
    {
        Fixture first, second; add_watch_directories(first.project_path);
        const auto paths = probe_metadata(first.snapshot(), {}, true).watch_paths;
        auto wanted = probe_metadata(second.snapshot(), {}, true).watch_paths;
        QFileSystemWatcher watcher; MetadataWatchTiming timing;
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        const auto progress = [&](std::uint64_t, std::uint64_t) { stop.request_stop(); };
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, synchronize_metadata_watches(watcher, paths, &control, &timing, progress));
        QCOMPARE(timing.backend, QStringLiteral("qt-paths")); QCOMPARE(timing.groups, std::uint64_t{1});
        QVERIFY(timing.completed_adds > 0 && timing.completed_adds < timing.added_paths);
        synchronize_metadata_watches(watcher, wanted, nullptr, &timing);
        QCOMPARE(timing.completed_removes, timing.removed_paths); QCOMPARE(timing.completed_adds, timing.added_paths);
        QVERIFY(timing.max_group_operations <= 64);
        auto actual = watcher.files() + watcher.directories(); actual.sort(); wanted.sort(); QCOMPARE(actual, wanted);
    }

    void metadata_notification_decoder_requires_complete_bounded_frames()
    {
        const auto frame = [](const QString& path) {
            const auto name = path.toStdU16String();
            std::vector<std::byte> bytes((12 + name.size() * 2 + 3) & ~std::size_t{3});
            put32(bytes, 4, 1); put32(bytes, 8, static_cast<std::uint32_t>(name.size() * 2));
            for (std::size_t i = 0; i < name.size(); ++i) {
                bytes[12 + i * 2] = static_cast<std::byte>(name[i] & 255);
                bytes[13 + i * 2] = static_cast<std::byte>(name[i] >> 8);
            }
            return bytes;
        };
        const auto relevant = [](const QString& name, std::uint32_t) { return !name.startsWith(".local\\"); };
        auto ignored = frame(".local\\cache.csv"), changed = frame("modules\\new.toml");
        QCOMPARE(decode_directory_notifications(ignored, relevant), DirectoryNotification::Ignored);
        QCOMPARE(decode_directory_notifications(changed, relevant), DirectoryNotification::Changed);
        auto combined = ignored; put32(combined, 0, static_cast<std::uint32_t>(combined.size()));
        combined.insert(combined.end(), changed.begin(), changed.end());
        QCOMPARE(decode_directory_notifications(combined, relevant), DirectoryNotification::Changed);
        QCOMPARE(decode_directory_notifications({}, relevant), DirectoryNotification::Rescan);
        QCOMPARE(decode_directory_notifications(std::span(changed).first(11), relevant), DirectoryNotification::Rescan);
        auto broken = combined; put32(broken, 0, 4);
        QCOMPARE(decode_directory_notifications(broken, relevant), DirectoryNotification::Rescan);
        broken = changed; put32(broken, 8, 3);
        QCOMPARE(decode_directory_notifications(broken, relevant), DirectoryNotification::Rescan);
        broken = changed; put32(broken, 4, 99);
        QCOMPARE(decode_directory_notifications(broken, relevant), DirectoryNotification::Rescan);
        broken = changed; put32(broken, 8, 0xffffffffu);
        QCOMPARE(decode_directory_notifications(broken, relevant), DirectoryNotification::Rescan);
        const std::vector<std::byte> oversized(65537);
        QCOMPARE(decode_directory_notifications(oversized, relevant), DirectoryNotification::Rescan);
        for (const auto* path : {"..\\escape", "C:\\escape", "nested/../escape"})
            QCOMPARE(decode_directory_notifications(frame(path), relevant), DirectoryNotification::Rescan);
    }
    void metadata_recursive_monitor_notifications_replacement_and_fallback()
    {
#ifdef _WIN32
        Fixture fixture; const auto root = native_path(fixture.project_path);
        const auto paths = probe_metadata(fixture.snapshot(), {}, true).watch_paths;
        unsigned changed = 0; MetadataWatcher watcher([&] { ++changed; }); MetadataWatchTiming timing;
        watcher.synchronize(root, paths, nullptr, &timing);
        QCOMPARE(timing.backend, QStringLiteral("windows-recursive")); QCOMPARE(timing.active_roots, std::uint64_t{2});
        fs::create_directory(root / "events"); QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000);
        QTest::qWait(100); changed = 0;
        { std::ofstream file(root / "events" / "new.csv"); file << "event"; }
        QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000); QTest::qWait(100); changed = 0;
        { std::ofstream file(root / ".local" / "ignored.csv"); file << "ignored"; }
        QTest::qWait(150); QCOMPARE(changed, 0u);
        { std::ofstream file(root / ".local" / "diff.toml"); file << "schema_version=1\nrebuilt_root='../local'\n"; }
        QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000); QTest::qWait(100); changed = 0;
        QVERIFY(!fs::exists(root / ".local" / ".gitignore"));
        const auto moved = root.parent_path() / "moved-project";
        fs::rename(root, moved); QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000);
        watcher.synchronize(root, paths, nullptr, &timing);
        QCOMPARE(timing.backend, QStringLiteral("polling")); QCOMPARE(timing.active_roots, std::uint64_t{0}); QVERIFY(timing.native_error != 0);
        fs::rename(moved, root); watcher.synchronize(root, paths, nullptr, &timing);
        QCOMPARE(timing.backend, QStringLiteral("windows-recursive")); QCOMPARE(timing.active_roots, std::uint64_t{2});
        QTest::qWait(100); changed = 0;
        // Replace the inode at the same path before servicing parent events.
        fs::rename(root, moved); fs::create_directory(root); fs::create_directory(root / "replacement");
        QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000);
        watcher.synchronize(root, QStringList{fixture.project_path}, nullptr, &timing);
        QCOMPARE(timing.active_roots, std::uint64_t{2});
        QTest::qWait(100); changed = 0;
        { std::ofstream file(moved / "old-root.csv"); file << "old"; }
        QTest::qWait(100); QCOMPARE(changed, 0u);
        { std::ofstream file(root / "replacement" / "current.csv"); file << "new"; }
        QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000);
        watcher.synchronize(root, paths, nullptr, &timing, {}, false);
        QCOMPARE(timing.backend, QStringLiteral("polling")); QCOMPARE(timing.active_roots, std::uint64_t{0});
#else
        QSKIP("Windows recursive backend");
#endif
    }
    void metadata_recursive_monitor_switch_discards_old_events_and_bounds_handles()
    {
#ifdef _WIN32
        Fixture first, second; add_watch_directories(first.project_path);
        const auto a = native_path(first.project_path), b = native_path(second.project_path);
        const auto paths = probe_metadata(first.snapshot(), {}, true).watch_paths;
        unsigned changed = 0;
        { MetadataWatcher warm([] {}); warm.synchronize(a, paths); }
        DWORD before = 0; QVERIFY(GetProcessHandleCount(GetCurrentProcess(), &before));
        {
            MetadataWatcher watcher([&] { ++changed; }); MetadataWatchTiming timing;
            watcher.synchronize(a, paths, nullptr, &timing);
            DWORD opened = 0; QVERIFY(GetProcessHandleCount(GetCurrentProcess(), &opened));
            QVERIFY(static_cast<std::int64_t>(opened) - before <= 8);
            fs::create_directory(a / "queued-old-event");
            watcher.synchronize(b, QStringList{second.project_path}, nullptr, &timing);
            QTest::qWait(150); QCOMPARE(changed, 0u);
            { std::ofstream file(a / "old.csv"); file << "old"; }
            QTest::qWait(100); QCOMPARE(changed, 0u);
            { std::ofstream file(b / "new.csv"); file << "new"; }
            QTRY_VERIFY_WITH_TIMEOUT(changed > 0, 2000);
        }
        QCoreApplication::processEvents(); DWORD after = 0;
        QVERIFY(GetProcessHandleCount(GetCurrentProcess(), &after));
        QVERIFY(static_cast<std::int64_t>(after) - before <= 4);
#else
        QSKIP("Windows recursive backend");
#endif
    }

    void metadata_watch_registration_runs_off_gui_and_interactive_worker()
    {
        Fixture fixture; add_watch_directories(fixture.project_path);
        Session session; MetadataWatchGate gate(session); std::optional<RequestTiming> measured;
        connect(&session, &Session::requestMeasured, &session, [&](const RequestTiming& value) {
            if (value.operation.contains("Session::check_external_changes(") && value.outcome == "delivered"
                && value.metadata_watch && value.metadata_watch->input_paths >= 300) measured = value;
        });
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000); QVERIFY(!gate.wrong_thread());
        QVERIFY(session.external_check_pending() && !session.busy());
        session.navigate(Rva{0x2040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested == Rva{0x2040}
            && !session.page().rows.empty(), 1000);
        QVERIFY(!measured); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(measured, 10000);
        const auto& watch = *measured->metadata_watch;
#ifdef _WIN32
        QCOMPARE(watch.backend, QStringLiteral("windows-recursive"));
        QCOMPARE(watch.active_roots, std::uint64_t{2});
        QCOMPARE(watch.groups, std::uint64_t{1}); QVERIFY(watch.max_group_operations <= 2);
#else
        QVERIFY(watch.groups > 1 && watch.max_group_operations <= 64);
#endif
        QCOMPARE(watch.completed_adds, watch.added_paths); QCOMPARE(watch.completed_removes, watch.removed_paths);
        QCOMPARE(measured->metadata_delivery.gui_turns, std::uint64_t{1});
    }

    void metadata_watch_update_cancels_before_mutation_handoff()
    {
        Fixture fixture; add_watch_directories(fixture.project_path);
        Session session; MetadataWatchGate gate(session); QSignalSpy errors(&session, &Session::errorOccurred);
        std::optional<RequestTiming> cancelled;
        connect(&session, &Session::requestMeasured, &session, [&](const RequestTiming& value) {
            if (gate.entered() && value.sequence == gate.sequence()) cancelled = value;
        });
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000); QVERIFY(!gate.wrong_thread());
        session.rebind("ref-data", "s-array"); QVERIFY(session.busy()); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(cancelled && !session.busy() && session.info().dirty, 10000);
        QCOMPARE(cancelled->outcome, QStringLiteral("superseded-at-delivery"));
        QCOMPARE(cancelled->native_outcome, QStringLiteral("cancelled")); QVERIFY(cancelled->metadata_watch);
        QCOMPARE(cancelled->metadata_watch->groups, std::uint64_t{1});
        QVERIFY(cancelled->metadata_watch->completed_adds > 0);
#ifdef _WIN32
        QCOMPARE(cancelled->metadata_watch->active_roots, std::uint64_t{2});
        QCOMPARE(cancelled->metadata_watch->completed_adds, cancelled->metadata_watch->added_paths);
#else
        QVERIFY(cancelled->metadata_watch->completed_adds < cancelled->metadata_watch->added_paths);
#endif
        QVERIFY(drain(session)); QCOMPARE(errors.count(), 0);
        session.inspect_reference("ref-data"); QVERIFY(drain(session));
        QVERIFY(session.reference()); QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
    }

    void metadata_watch_switches_fence_old_work_and_bound_removals()
    {
        for (const bool partial : {false, true}) {
            Fixture first, second; add_watch_directories(first.project_path); add_watch_directories(second.project_path);
            Session session; session.set_performance_tracing(true); QSignalSpy errors(&session, &Session::errorOccurred);
            std::unique_ptr<MetadataWatchGate> gate;
            if (partial) gate = std::make_unique<MetadataWatchGate>(session);
            std::optional<RequestTiming> old, replacement; bool switched = false;
            connect(&session, &Session::requestMeasured, &session, [&](const RequestTiming& value) {
                if (!value.operation.contains("Session::check_external_changes(")) return;
                if (partial && gate->entered() && gate->sequence() == value.sequence) old = value;
                if (!partial && !switched && value.outcome == "delivered" && value.metadata_watch
                    && value.metadata_watch->input_paths >= 300) old = value;
                // The first delivered check for the second project is the switch; later checks of the same folder remove nothing.
                if (switched && !replacement && value.outcome == "delivered" && value.metadata_watch && value.metadata_watch->input_paths >= 300
                    && QDir(session.info().root).absolutePath() == QDir(second.project_path).absolutePath()) replacement = value;
            });
            session.open(first.project_path, first.image_path);
            if (partial) { QTRY_VERIFY_WITH_TIMEOUT(gate->entered(), 10000); QVERIFY(!gate->wrong_thread()); }
            else { QTRY_VERIFY_WITH_TIMEOUT(old, 10000); }
            switched = true; session.open(second.project_path, second.image_path);
            if (partial) gate->release();
            QTRY_VERIFY_WITH_TIMEOUT(old && replacement && !session.busy(), 10000);
            if (partial) {
                QCOMPARE(old->outcome, QStringLiteral("superseded-at-delivery")); QVERIFY(old->metadata_watch);
                QCOMPARE(old->metadata_watch->groups, std::uint64_t{1});
#ifdef _WIN32
                QCOMPARE(old->metadata_watch->active_roots, std::uint64_t{2});
                QCOMPARE(old->metadata_watch->completed_adds, old->metadata_watch->added_paths);
#else
                QVERIFY(old->metadata_watch->completed_adds < old->metadata_watch->added_paths);
#endif
            }
#ifdef _WIN32
            QCOMPARE(replacement->metadata_watch->removed_paths, std::uint64_t{2});
#else
            else QVERIFY(replacement->metadata_watch->removed_paths >= 300);
#endif
            const auto& watch = *replacement->metadata_watch;
            QVERIFY(watch.completed_removes > 0);
            QCOMPARE(watch.completed_removes, watch.removed_paths); QCOMPARE(watch.completed_adds, watch.added_paths);
            QVERIFY(watch.max_group_operations <= 64); QVERIFY(drain(session)); QCOMPARE(errors.count(), 0);
            QVERIFY(session.info().external_problem.isEmpty() && !session.info().stale);
        }
    }

    void metadata_watch_shutdown_joins_owner_and_discards_completion()
    {
        Fixture fixture; add_watch_directories(fixture.project_path);
        auto session = std::make_unique<Session>(); MetadataWatchGate gate(*session);
        session->open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000); QVERIFY(!gate.wrong_thread());
        std::thread release([&] { std::this_thread::sleep_for(std::chrono::milliseconds(20)); gate.release(); });
        session.reset(); release.join(); QCoreApplication::processEvents();
    }

    void mandatory_metadata_polls_reuse_preflight_and_keep_retry_and_cancel_rules()
    {
        Fixture fixture; const auto base = fixture.snapshot(); const auto& root = base.project().root;
        for (unsigned i = 0; i < 24; ++i) fs::create_directories(root / "mandatory" / std::to_string(i));
        SnapshotRefreshStats statistics; std::uint64_t hints = 999;
        const auto initial = probe_metadata(base, {}, false, nullptr, &statistics, &hints);
        QVERIFY(initial.problem.isEmpty() && !initial.stale && initial.recursive_watch_safe);
        QCOMPARE(hints, std::uint64_t{0}); QVERIFY(statistics.preflight_paths_visited > 24);
        const auto expected_paths = statistics.preflight_paths_visited;
        QCOMPARE(statistics.metadata_paths_visited, expected_paths);
        QCOMPARE(statistics.files_read, static_cast<std::uint64_t>(base.project().files.size()));
        const auto bytes = base.project().files.at("project.toml");
        write_bytes(root / "project.toml", std::as_bytes(std::span("invalid metadata", std::size_t{16})));
        const auto broken = probe_metadata(base, initial, true);
        QVERIFY(!broken.problem.isEmpty() && broken.recursive_watch_safe && broken.hints);
        const auto retry = probe_metadata(base, broken, false, nullptr, &statistics, &hints);
        QVERIFY(!retry.problem.isEmpty() && retry.recursive_watch_safe);
        QCOMPARE(hints, std::uint64_t{0}); QCOMPARE(statistics.preflight_paths_visited, expected_paths);
        // Locked preflight still walks every path; malformed manifest content is
        // now rejected before admitting/reading the remaining metadata families.
        QCOMPARE(statistics.metadata_paths_visited, std::uint64_t{0}); QCOMPARE(retry.watch_paths, initial.watch_paths);
        write_bytes(root / "project.toml", std::as_bytes(std::span(bytes.data(), bytes.size())));
        const auto repaired = probe_metadata(base, retry, false, nullptr, &statistics, &hints);
        QVERIFY(repaired.problem.isEmpty() && !repaired.stale && repaired.recursive_watch_safe);
        QCOMPARE(hints, std::uint64_t{0}); QCOMPARE(statistics.preflight_paths_visited, expected_paths);
        QCOMPARE(statistics.metadata_paths_visited, expected_paths);
        const auto unchanged = probe_metadata(base, repaired, false, nullptr, &statistics, &hints);
        QCOMPARE(hints, expected_paths); QCOMPARE(statistics.preflight_paths_visited, std::uint64_t{0});
        QCOMPARE(statistics.metadata_paths_visited, std::uint64_t{0}); QCOMPARE(statistics.files_read, std::uint64_t{0});
        QCOMPARE(unchanged.hints, repaired.hints); QCOMPARE(unchanged.watch_paths, repaired.watch_paths);
        for (const auto& prior : {MetadataProbeState{}, broken}) {
            std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token(); bool observed = false;
            control.progress = [&](const NativeTaskProgress& p) {
                if (p.phase == "transaction-preflight" && p.completed == 5) { observed = true; stop.request_stop(); }
            };
            const auto retained_hints = prior.hints; const auto retained_problem = prior.problem;
            QVERIFY_THROWS_EXCEPTION(TaskCancelled, probe_metadata(base, prior, false, &control)); QVERIFY(observed);
            QCOMPARE(prior.hints, retained_hints); QCOMPARE(prior.problem, retained_problem);
            QCOMPARE(read_bytes(root / "project.toml"), bytes);
        }
    }

    void metadata_poll_uses_extended_paths_at_boundaries()
    {
        Fixture fixture; const auto base = fixture.snapshot(); const auto root = base.project().root;
        for (const std::size_t length : {259u, 260u, 261u})
            fs::create_directories(detail::physical_path(root / std::string(length - root.native().size() - 1, 'd')));
        const auto first = probe_metadata(base, {}, true);
        QVERIFY2(first.problem.isEmpty(), qPrintable(first.problem));
        std::uint64_t paths = 0; SnapshotRefreshStats stats;
        const auto poll = probe_metadata(base, first, false, nullptr, &stats, &paths);
        QVERIFY2(poll.problem.isEmpty(), qPrintable(poll.problem));
        QCOMPARE(poll.hints, first.hints); QVERIFY(paths >= 3); QCOMPARE(stats.files_read, std::uint64_t{0});
    }

    void forced_metadata_probe_reuses_preflight_and_preserves_polling_and_repair()
    {
        Fixture fixture; const auto base = fixture.snapshot(); const auto& root = base.project().root;
        for (unsigned i = 0; i < 40; ++i) fs::create_directories(root / "extra" / std::to_string(i));
        SnapshotRefreshStats statistics; std::uint64_t hint_paths = 999;
        const auto forced = probe_metadata(base, {}, true, nullptr, &statistics, &hint_paths);
        QVERIFY(forced.problem.isEmpty() && !forced.stale && forced.recursive_watch_safe);
        QCOMPARE(hint_paths, std::uint64_t{0}); QVERIFY(statistics.preflight_paths_visited > 40);
        QCOMPARE(statistics.metadata_paths_visited, statistics.preflight_paths_visited);
        QCOMPARE(statistics.files_read, static_cast<std::uint64_t>(base.project().files.size()));
        const auto expected_paths = statistics.preflight_paths_visited;
        const auto polled = probe_metadata(base, forced, false, nullptr, &statistics, &hint_paths);
        QVERIFY(polled.problem.isEmpty() && !polled.stale && polled.recursive_watch_safe);
        QCOMPARE(hint_paths, expected_paths);
        QVERIFY(hint_paths > 40); QCOMPARE(statistics.preflight_paths_visited, std::uint64_t{0});
        QCOMPARE(statistics.metadata_paths_visited, std::uint64_t{0}); QCOMPARE(statistics.files_read, std::uint64_t{0});
        QCOMPARE(polled.hints, forced.hints); QCOMPARE(polled.watch_paths, forced.watch_paths);
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        bool observed = false;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == "transaction-preflight" && p.completed == 5) { observed = true; stop.request_stop(); }
        };
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, probe_metadata(base, forced, true, &control)); QVERIFY(observed);
        const auto bytes = base.project().files.at("project.toml");
        write_bytes(root / "project.toml", std::as_bytes(std::span("invalid metadata", std::size_t{16})));
        const auto broken = probe_metadata(base, forced, true);
        QVERIFY(!broken.problem.isEmpty() && broken.recursive_watch_safe && broken.hints);
        QCOMPARE(broken.watch_paths, forced.watch_paths);
        write_bytes(root / "project.toml", std::as_bytes(std::span(bytes.data(), bytes.size())));
        const auto repaired = probe_metadata(base, broken, true);
        QVERIFY(repaired.problem.isEmpty() && !repaired.stale && repaired.recursive_watch_safe);
        auto outside = base.project(); outside.name = "Observed external edit";
        const auto committed = commit_project_changes(base, prepare_project_changes(base, outside, "Observed edit"));
        const auto stale = probe_metadata(base, repaired, true);
        const auto unchanged_stale = probe_metadata(base, stale, false);
        QVERIFY(stale.stale && unchanged_stale.stale && unchanged_stale.problem.isEmpty());
        QCOMPARE(unchanged_stale.digest, text(committed.snapshot.project().digest));
        QCOMPARE(unchanged_stale.hints, stale.hints);
    }

    void metadata_probe_owns_results_and_preserves_cancelled_inputs()
    {
        Fixture fixture;
        const auto base = fixture.snapshot();
        const auto state = probe_metadata(base, {}, true);
        QVERIFY(state.problem.isEmpty() && !state.stale && state.hints && !state.hints->empty());
        const auto hints = state.hints;
        std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
        QVERIFY_THROWS_EXCEPTION(TaskCancelled, probe_metadata(base, state, true, &control));
        QCOMPARE(state.hints, hints); QVERIFY(state.problem.isEmpty() && !state.stale);
        auto outside = base.project(); outside.name = "Probe external edit";
        const auto committed = commit_project_changes(base, prepare_project_changes(base, outside, "Probe edit"));
        const auto changed = probe_metadata(base, state, true);
        QVERIFY(changed.problem.isEmpty() && changed.stale);
        QCOMPARE(changed.digest, text(committed.snapshot.project().digest));
        QVERIFY(!state.stale); QCOMPARE(state.digest, text(base.project().digest));
    }

    void metadata_cancellation_hands_off_to_save_before_native_publication()
    {
        Fixture fixture; Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        QVERIFY(drain(session));
        MetadataGate gate(session); session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        QCOMPARE(session.external_check_priority(), QThread::LowPriority);
        session.save("Save after background root cancellation"); QVERIFY(session.busy());
        // The save waits on this worker now, so a busy machine mustn't starve it.
        QCOMPARE(session.external_check_priority(), QThread::NormalPriority);
        auto reached = std::make_shared<std::atomic_bool>(false);
        session.enqueue([reached] { *reached = true; });
        QTRY_VERIFY_WITH_TIMEOUT(reached->load(), 1000);
        QCOMPARE(saved.count(), 0); QVERIFY(session.busy());
        gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
        QVERIFY(drain(session)); QCOMPARE(errors.count(), 0); QVERIFY(!session.info().dirty && !session.info().stale);
        QCOMPARE(session.external_check_priority(), QThread::LowPriority);
        const auto snapshot = fixture.snapshot();
        const auto reference = std::ranges::find(snapshot.project().references, std::string("ref-data"), &ProjectReference::id);
        QVERIFY(reference != snapshot.project().references.end()); QCOMPARE(reference->target_id, std::string("s-array"));
    }

    void metadata_deferred_mutation_preserves_read_delivery_generation_fences()
    {
        for (const unsigned mode : {0u, 1u, 2u}) {
            const bool fail = mode == 1;
            Fixture fixture; Session session;
            session.open(fixture.project_path, fixture.image_path);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
            const auto generation = session.info().generation;
            QSignalSpy errors(&session, &Session::errorOccurred), pages(&session, &Session::pageChanged);
            QSignalSpy searches(&session, &Session::catalogChanged), references(&session, &Session::referenceChanged);
            bool nested = false;
            if (mode == 2) connect(&session, &Session::busyChanged, &session, [&](bool busy) {
                if (!busy && !nested) { nested = true; session.rebind("ref-call", "s-array"); }
            });
            MetadataGate gate(session); session.check_external_changes();
            QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
            session.rebind(fail ? "missing-reference" : "ref-data", "s-array");
            session.navigate(Rva{0x2040}); session.search("_next"); session.inspect_reference("ref-data");
            auto reached = std::make_shared<std::atomic_bool>(false);
            session.enqueue([reached] { *reached = true; });
            QTRY_VERIFY_WITH_TIMEOUT(reached->load(), 1000);
            QCoreApplication::sendPostedEvents(&session, QEvent::MetaCall);
            QCOMPARE(pages.count(), 0); QCOMPARE(searches.count(), 0); QCOMPARE(references.count(), 0);
            gate.release(); QVERIFY(drain(session));
            QCOMPARE(errors.count(), fail ? 1 : 0);
            if (fail) {
                QCOMPARE(session.info().generation, generation);
                QCOMPARE(pages.count(), 1); QCOMPARE(searches.count(), 1); QCOMPARE(references.count(), 1);
                QVERIFY(session.reference()); QCOMPARE(session.reference()->reference.target_id, std::string("s-next"));
            } else {
                QVERIFY(session.info().generation > generation);
                if (mode == 2) { QVERIFY(nested); QCOMPARE(session.info().generation, generation + 2); }
                QCOMPARE(pages.count(), 0); QCOMPARE(searches.count(), 0); QCOMPARE(references.count(), 0);
                session.navigate(Rva{0x2040}); session.search("_array"); session.inspect_reference("ref-data"); QVERIFY(drain(session));
                QCOMPARE(pages.count(), 1); QCOMPARE(searches.count(), 1); QCOMPARE(references.count(), 1);
                QVERIFY(session.reference()); QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
            }
        }
    }

    void metadata_cancelled_during_capture_still_releases_mutation()
    {
        Fixture fixture; Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
        WorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        session.check_external_changes(); QVERIFY(session.external_check_pending());
        session.rebind("ref-data", "s-array"); QVERIFY(session.busy()); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        QVERIFY(drain(session)); QCOMPARE(errors.count(), 0);
        session.inspect_reference("ref-data"); QVERIFY(drain(session));
        QVERIFY(session.reference()); QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
    }

    void metadata_shutdown_stops_worker_and_discards_completion()
    {
        Fixture fixture; auto session = std::make_unique<Session>();
        session->open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session->busy() && session->info().has_image, 10000); QVERIFY(drain(*session));
        MetadataGate gate(*session); session->check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        std::thread release([&] { std::this_thread::sleep_for(std::chrono::milliseconds(20)); gate.release(); });
        session.reset(); release.join();
        QCoreApplication::processEvents(); // Queued completion must have no surviving receiver.
    }

    void metadata_notifications_coalesce_while_root_is_running()
    {
        Fixture fixture; Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
        MetadataGate gate(session); session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        for (unsigned i = 0; i < 1000; ++i) session.check_external_changes(i % 2 == 0);
        QCOMPARE(gate.starts(), 1u); QVERIFY(session.external_check_pending() && !session.busy());
        gate.release();
        QTRY_COMPARE_WITH_TIMEOUT(gate.starts(), 2u, 10000);
        QVERIFY(drain(session)); QCOMPARE(gate.starts(), 2u);
    }

    void metadata_old_root_cannot_contaminate_new_project()
    {
        Fixture first, second; Session session;
        session.open(first.project_path, first.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000); QVERIFY(drain(session));
        MetadataGate gate(session); session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        { std::ofstream broken(native_path(first.project_path) / "project.toml", std::ios::trunc); broken << "not TOML ["; }
        session.open(second.project_path, second.image_path); QVERIFY(session.busy());
        session.check_external_changes(); gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && QDir(session.info().root).absolutePath() == QDir(second.project_path).absolutePath(), 10000);
        QVERIFY(drain(session));
        QVERIFY(!session.info().stale && session.info().external_problem.isEmpty());
        QCOMPARE(session.info().external_digest, session.info().digest);
        QCOMPARE(session.info().digest, text(second.snapshot().project().digest));
    }

    void clean_session_detects_without_adopting_and_ignores_private_files()
    {
        Fixture fixture;
        Session session;
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.check_external_changes(); QVERIFY(drain(session));
        const auto before = session.info();
        for (const auto* directory : {".local", ".git", "out"}) {
            const auto root = native_path(fixture.project_path) / directory;
            fs::create_directories(root);
            std::ofstream ignored(root / "broken.csv"); ignored << "not canonical metadata";
        }
        session.check_external_changes(); QVERIFY(drain(session));
        QVERIFY(session.info().external_problem.isEmpty() && !session.info().stale);
        QVERIFY(drain(session));
        WorkerGate external_gate(session);
        QTRY_VERIFY_WITH_TIMEOUT(external_gate.entered(), 10000);
        const auto base = fixture.snapshot();
        auto outside = base.project(); outside.name = "Changed while clean";
        const auto committed = commit_project_changes(base, prepare_project_changes(base, outside, "Native clean-session edit"));
        external_gate.release();
        session.check_external_changes(false);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().stale, 10000);
        QCOMPARE(session.info().name, before.name); QCOMPARE(session.info().generation, before.generation);
        QCOMPARE(session.info().digest, before.digest); QVERIFY(!session.info().dirty && !session.info().can_undo);
        QCOMPARE(session.info().external_digest, text(committed.snapshot.project().digest));
        session.reload();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().name == "Changed while clean", 10000);
        QVERIFY(!session.info().stale && !session.info().dirty);
    }

    void external_hints_refuse_junctions_and_linked_ancestors()
    {
#ifndef _WIN32
        QSKIP("Windows directory-junction hint fence test");
#else
        try {
            Fixture fixture;
            const auto outside = fixture.temporary.filePath("outside");
            QVERIFY(QDir().mkpath(outside));
            auto junction = [&](const QString& path, const QString& target) {
                QProcess process;
                process.start("cmd.exe", {"/c", "mklink", "/J", QDir::toNativeSeparators(path), QDir::toNativeSeparators(target)});
                require(process.waitForFinished(10000) && process.exitCode() == 0, "Cannot create synthetic directory junction");
            };
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred);
            session.open(fixture.project_path, fixture.image_path);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
            session.rebind("ref-data", "s-array");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
            const auto before = session.info();
            const auto nested = QDir(fixture.project_path).filePath("linked-metadata");
            junction(nested, outside);
            session.check_external_changes();
            QTRY_VERIFY_WITH_TIMEOUT(session.info().external_problem.contains("reparse"), 10000);
            QCOMPARE(session.info().generation, before.generation); QVERIFY(session.info().dirty && session.info().can_undo);
            QVERIFY(fs::remove(native_path(nested)));
            const auto ancestor = fixture.temporary.filePath("linked-parent");
            junction(ancestor, fixture.temporary.path());
            QVERIFY(drain(session));
            WorkerGate original_gate(session);
            QTRY_VERIFY_WITH_TIMEOUT(original_gate.entered(), 10000);
            Session alias;
            QSignalSpy alias_errors(&alias, &Session::errorOccurred);
            alias.open(QDir(ancestor).filePath("project"), fixture.image_path);
            QTRY_VERIFY_WITH_TIMEOUT(!alias.busy() && alias.info().has_image, 10000);
            alias.check_external_changes();
            QTRY_VERIFY_WITH_TIMEOUT(alias.info().external_problem.contains("reparse"), 10000);
            QVERIFY(alias.info().external_problem.contains("linked-parent"));
            const auto generation = alias.info().generation;
            alias.reload();
            QTRY_VERIFY_WITH_TIMEOUT(!alias.busy() && alias_errors.count() == 1, 10000);
            QCOMPARE(alias.info().generation, generation); QVERIFY(alias.info().has_image);
            QCOMPARE(errors.count(), 0);
            QVERIFY(fs::remove(native_path(ancestor)));
        } catch (const std::exception& error) { QFAIL(error.what()); }
#endif
    }

    void failed_reload_keeps_draft_history_and_views()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), reloaded(&session, &Session::reloaded);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().has_image, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.inspect_reference("ref-data"); session.navigate(Rva{0x2000}); QVERIFY(drain(session));
        const auto before = session.info();
        const auto path = native_path(fixture.project_path) / "project.toml";
        const auto bytes = read_bytes(path);
        { std::ofstream corrupt(path, std::ios::binary | std::ios::trunc); corrupt << "not TOML ["; }
        session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(!session.info().external_problem.isEmpty(), 10000);
        session.reload();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QCOMPARE(reloaded.count(), 0);
        QCOMPARE(session.info().digest, before.digest); QCOMPARE(session.info().generation, before.generation);
        QVERIFY(session.info().dirty && session.info().can_undo && session.info().has_image);
        QCOMPARE(session.page().requested, Rva{0x2000});
        QCOMPARE(session.reference()->reference.target_id, std::string("s-array"));
        { std::ofstream restore(path, std::ios::binary | std::ios::trunc); restore << bytes; }
        session.check_external_changes();
        QTRY_VERIFY_WITH_TIMEOUT(session.info().external_problem.isEmpty(), 10000);
        session.reload();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && reloaded.count() == 1, 10000);
        QVERIFY(!session.info().dirty && !session.info().can_undo);
    }

    void locked_save_can_be_retried()
    {
#ifndef _WIN32
        QSKIP("Windows destination-sharing failure test");
#else
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        const auto snapshot = fixture.snapshot();
        const auto& reference = *std::ranges::find(snapshot.project().references, "ref-data", &ProjectReference::id);
        {
            LockedFile lock(native_path(fixture.project_path) / reference.file);
            session.save();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
            QVERIFY(session.info().dirty && session.info().can_undo);
            QVERIFY(fixture.snapshot().project().files == fixture.original_files);
            QCOMPARE(saved.count(), 0);
        }
        session.save();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && saved.count() == 1, 10000);
        QVERIFY(!session.info().dirty && session.info().can_undo && session.info().save_problem.isEmpty());
#endif
    }

    void whole_project_export_reports_every_module()
    {
        Fixture fixture(true);
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), exported(&session, &Session::exported);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto output = fixture.temporary.filePath("whole-export");
        session.export_project(output);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && exported.count() == 1, 10000);
        QCOMPARE(errors.count(), 0);

        const auto& result = session.export_result();
        QCOMPARE(result.scope, QStringLiteral("project"));
        QCOMPARE(result.units.size(), std::size_t{2});
        QCOMPARE(result.exported, std::size_t{1});
        QCOMPARE(result.blocked, std::size_t{1});
        QCOMPARE(result.units[0].name, QStringLiteral("Fixture main"));
        QCOMPARE(result.units[0].status, QStringLiteral("exported"));
        QCOMPARE(result.units[1].status, QStringLiteral("blocked"));
        QVERIFY(result.units[1].detail.startsWith("relocation-without-target"));
        QCOMPARE(result.export_id.size(), 64);

        const auto files = package_files(native_path(output));
        QVERIFY(files.contains("objects/fixture/main.obj") && !files.contains("objects/extra.obj"));
        const auto expected = fixture.temporary.filePath("direct-export");
        const auto image = load_pe(native_path(fixture.image_path));
        diffzilla::export_project(fixture.snapshot(), image, native_path(expected));
        QVERIFY(files == package_files(native_path(expected)));
        QCOMPARE(fixture.snapshot().project().files, fixture.original_files);
    }

    void exported_module_detail_shows_the_pointer_warning()
    {
        for (const int pointers : {1, 2}) {
            Fixture fixture(true, 0, pointers);
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred), exported(&session, &Session::exported);
            session.open(fixture.project_path, fixture.image_path);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
            session.export_project(fixture.temporary.filePath("pointer-export"));
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && exported.count() == 1, 10000);
            QCOMPARE(errors.count(), 0);
            const auto& result = session.export_result();
            QCOMPARE(result.units.size(), std::size_t{2});
            QCOMPARE(result.units[0].status, QStringLiteral("exported"));
            const QString pointer = "possible-pointers-without-relocation: 1 possible pointer in _array exports as a number. "
                                    "Review it in the mapper's Possible pointers panel.";
            if (pointers == 1) {
                QCOMPARE(result.units[0].detail, pointer);
                QVERIFY(result.units[0].detail_tip.isEmpty());
            } else {
                const QString raw = "data-without-relocation-evidence: 1 data symbol has no relocation records; "
                                    "its pointers export as numbers";
                QCOMPARE(result.units[0].detail, raw);
                QCOMPARE(result.units[0].detail_tip, raw + "\n" + pointer);
            }
            QCOMPARE(result.units[1].status, QStringLiteral("blocked"));
            QVERIFY(result.units[1].detail.startsWith("relocation-without-target"));
        }
    }

    void export_preserves_complete_core_package()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
        QSignalSpy exported(&session, &Session::exported);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.rebind("ref-data", "s-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        const auto rejected = fixture.temporary.filePath("unsaved-export");
        session.export_module("module", rejected);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(!fs::exists(native_path(rejected)));
        const auto input = load_pe(native_path(fixture.image_path));
        const auto rebuilt = fixture.temporary.filePath("rebuilt.obj");
        write_bytes(native_path(rebuilt), write_coff(build_export_plan(fixture.snapshot().project(), "module", input)));
        const auto output = fixture.temporary.filePath("gui-export");
        session.export_module("module", output, rebuilt, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && exported.count() == 1, 10000);
        QCOMPARE(saved.count(), 1); QVERIFY(!session.info().dirty && session.info().can_undo);
        const auto current = fixture.snapshot();
        const auto expected = fixture.temporary.filePath("direct-export");
        diffzilla::export_module(current, input, "module", native_path(expected), native_path(rebuilt));
        const auto files = package_files(native_path(output));
        QVERIFY(files == package_files(native_path(expected)));
        QVERIFY(files.contains("export.toml") && !files.contains("objdiff.json") && files.contains("rebuilt/fixture/main.obj"));
        const auto& manifest = files.at("export.toml");
        QVERIFY(manifest.find(current.project().digest) != std::string::npos);
        QVERIFY(manifest.find(input.sha256()) != std::string::npos);
        const auto id = exported.at(0).at(0).toString();
        QCOMPARE(id.size(), 64);
        QVERIFY(manifest.find("export_id = \"" + utf8(id) + "\"") != std::string::npos);
        QCOMPARE(exported.at(0).at(1).toString(), output);
        QCOMPARE(errors.count(), 1);
    }

    void creating_a_project_seeds_its_imports_and_opens_at_the_entry_point()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto image = temporary.filePath("imports.exe");
        write_bytes(native_path(image), testing::SyntheticPe{}.build());
        const auto destination = temporary.filePath("created");

        Session session;
        QSignalSpy saved(&session, &Session::saved);
        QSignalSpy failed(&session, &Session::errorOccurred);
        session.create(image, destination, "Created", true);
        QVERIFY(drain(session));
        QVERIFY2(failed.isEmpty(), failed.isEmpty() ? "" : qPrintable(failed.first().first().toString()));

        const auto& info = session.info();
        QVERIFY(info.loaded && info.has_image && !info.dirty);
        QCOMPARE(info.name, QString("Created"));
        QCOMPARE(saved.size(), 1);
        QCOMPARE(info.undo_label, QString("Seed imports"));
        QCOMPARE(info.symbol_count, std::size_t{3});
        QCOMPARE(info.contribution_count, std::size_t{0});
        QCOMPARE(info.first_address, std::optional<Rva>(Rva{testing::SyntheticPe::entry_point}));

        const auto reopened = load_project_snapshot(native_path(destination)).project();
        QCOMPARE(reopened.symbols.size(), std::size_t{3});
        QVERIFY(std::ranges::any_of(reopened.sections, [](const LogicalSection& section) {
            return section.name == ".idata$5";
        }));
        QVERIFY(check_project(reopened, {}, nullptr).empty());
    }

    void refused_import_creation_preserves_the_project_and_destination()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto original_image = temporary.filePath("original.exe");
        const auto original_root = temporary.filePath("original");
        const auto destination = temporary.filePath("refused");
        write_bytes(native_path(original_image), testing::SyntheticPe{}.build());
        Session session;
        QSignalSpy failed(&session, &Session::errorOccurred);
        QSignalSpy saved(&session, &Session::saved);
        session.create(original_image, original_root, "Original", false);
        QVERIFY(drain(session));
        QVERIFY(failed.isEmpty());
        const auto before = session.info();
        saved.clear();

        auto bytes = testing::SyntheticPe{}.build();
        put32(bytes, testing::SyntheticPe::kernel_descriptor, testing::SyntheticPe::kernel_slots_rva);
        put32(bytes, testing::SyntheticPe::kernel_descriptor + 4, 1);
        const auto bound_image = temporary.filePath("bound.exe");
        write_bytes(native_path(bound_image), bytes);
        session.create(bound_image, destination, "Refused", true);
        QVERIFY(drain(session));
        QCOMPARE(failed.size(), 1);
        QVERIFY(failed.first().first().toString().contains("identities are unavailable"));
        QVERIFY(!fs::exists(native_path(destination)));
        QCOMPARE(saved.size(), 0);
        QCOMPARE(session.info().root, before.root);
        QCOMPARE(session.info().digest, before.digest);
        QCOMPARE(session.info().generation, before.generation);
        QCOMPARE(session.info().image_sha256, before.image_sha256);
        QVERIFY(session.info().loaded && session.info().has_image && !session.info().dirty);
        QCOMPARE(load_project_snapshot(native_path(original_root)).project().digest, utf8(before.digest));

        session.create(bound_image, destination, "Manual", false);
        QVERIFY(drain(session));
        QCOMPARE(failed.size(), 1);
        QVERIFY(session.info().loaded && session.info().has_image && !session.info().dirty);
        QCOMPARE(session.info().symbol_count, std::size_t{0});
        QVERIFY(fs::exists(native_path(destination)));
        QCOMPARE(session.info().image_sha256, text(parse_pe(bytes).sha256()));
    }

    void creating_without_seeding_leaves_the_import_step_to_the_editor()
    {
        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        const auto image = temporary.filePath("imports.exe");
        write_bytes(native_path(image), testing::SyntheticPe{}.build());

        Session session;
        QSignalSpy failed(&session, &Session::errorOccurred);
        session.create(image, temporary.filePath("bare"), "Bare", false);
        QVERIFY(drain(session));
        QVERIFY(failed.isEmpty());
        QVERIFY(session.info().loaded && !session.info().dirty && !session.info().can_undo);
        QCOMPARE(session.info().symbol_count, std::size_t{0});

        session.seed_imports();
        QVERIFY(drain(session));
        QVERIFY(failed.isEmpty());
        QVERIFY(session.info().dirty && session.info().can_undo);
        QCOMPARE(session.info().symbol_count, std::size_t{3});

        session.save("Seed imports");
        QVERIFY(drain(session));
        QVERIFY(!session.info().dirty);
        session.seed_imports();
        QVERIFY(drain(session));
        QCOMPARE(failed.size(), 1);
        QVERIFY(failed.first().first().toString().contains("already describes"));

        Session refused;
        QSignalSpy occupied(&refused, &Session::errorOccurred);
        refused.create(image, temporary.filePath("bare"), "Again", false);
        QVERIFY(drain(refused));
        QCOMPARE(occupied.size(), 1);
        QVERIFY(!refused.info().loaded);
    }

    void a_record_is_named_only_by_a_symbol_at_its_start()
    {
        Fixture fixture; auto project = fixture.snapshot().project();
        // The fixture's _scratch sits 7 bytes into its BSS record.
        project.contributions.push_back({"c-gap", "module", "data", Rva{0x2100}, 0x20, SectionKind::Data});
        const auto path = fixture.temporary.filePath("record-names"); save_project_new(project, native_path(path));
        Session session;
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto name_at = [&](Rva address) {
            session.inspect_contribution(address);
            [&] { QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000); }();
            return session.contribution_view().name;
        };
        QCOMPARE(name_at(Rva{0x2200}), QString("Unnamed BSS"));
        QCOMPARE(name_at(Rva{0x2100}), QString("Unnamed data"));
        QCOMPARE(name_at(Rva{0x2000}), QString("_array"));
        // Editing goes by the same rule: one further in changes nothing, one at the start names it.
        SymbolEdit edit; edit.contribution_id = "c-gap"; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Data;
        edit.name = "_later"; edit.rva = Rva{0x2110};
        session.create_symbol(edit); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(name_at(Rva{0x2100}), QString("Unnamed data"));
        edit.name = "_first"; edit.rva = Rva{0x2100};
        session.create_symbol(edit); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(name_at(Rva{0x2100}), QString("_first"));
    }

    void a_record_says_which_symbol_the_cursor_is_in()
    {
        Fixture fixture; auto project = fixture.snapshot().project();
        // One record with a function, its jump table, another function and a stated size that ends early.
        project.contributions = {{"c-text", "module", "text", Rva{0x1000}, 0x40, SectionKind::Code, 1}};
        project.symbols = {{"s-one", "_one", {}, "c-text", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                           {"s-table", "jpt_401010", {}, "c-text", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Data, 8},
                           {"s-two", "_two", {}, "c-text", Rva{0x1020}, SymbolBinding::External, SymbolKind::Function, 0x10}};
        project.references = {{"ref-in-one", "c-text", Rva{0x1001}, RelocationKind::Rel32, "s-two", 0, Rva{0x1020}},
                              {"ref-in-two", "c-text", Rva{0x1021}, RelocationKind::Rel32, "s-one", 0, Rva{0x1000}},
                              {"ref-in-two-b", "c-text", Rva{0x1026}, RelocationKind::Rel32, "s-two", 0, Rva{0x1020}}};
        const auto path = fixture.temporary.filePath("record-here"); save_project_new(project, native_path(path));
        Session session;
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto at = [&](Rva address) -> const ContributionView& {
            session.inspect_contribution(address);
            [&] { QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000); }();
            return session.contribution_view();
        };
        const auto* view = &at(Rva{0x1004});
        QCOMPARE(view->symbol_total, std::size_t{3});
        QVERIFY(view->here);
        QCOMPARE(view->here->symbol.id, StableId{"s-one"});
        QCOMPARE(view->here->position, std::size_t{0});
        // A function runs up to the next function, past its jump table.
        QCOMPARE(view->here->end, std::uint64_t{0x1020});
        QCOMPARE(view->here->incoming, std::size_t{1});
        QCOMPARE(view->here->outgoing, std::size_t{1});
        QCOMPARE(view->symbols[0].note, QString("Function"));
        QCOMPARE(view->symbols[1].note, QString("Jump table"));
        view = &at(Rva{0x1012});
        QCOMPARE(view->here->symbol.id, StableId{"s-table"});
        QCOMPARE(view->here->end, std::uint64_t{0x1018});
        // Past the table's stated size the cursor is back in the function around it.
        view = &at(Rva{0x1018});
        QCOMPARE(view->here->symbol.id, StableId{"s-one"});
        view = &at(Rva{0x1022});
        QCOMPARE(view->here->symbol.id, StableId{"s-two"});
        QCOMPARE(view->here->incoming, std::size_t{2});
        QCOMPARE(view->here->outgoing, std::size_t{2});
        // Past a stated end, nothing covers it.
        view = &at(Rva{0x1030});
        QVERIFY(!view->here);
        // The function's outgoing references are one query away, and only its own.
        ReferenceQueryRequest request; request.subject = {ReferenceSubjectKind::Symbol, "s-two", Rva{0x1020}}; request.match = ReferenceMatch::Owned;
        session.query_references(request);
        QTRY_VERIFY_WITH_TIMEOUT(!session.reference_page().pending && !session.busy(), 10000);
        QCOMPARE(session.reference_page().total, std::size_t{2});
    }

    void contribution_command_facts_preserve_selection_without_presentation()
    {
        Fixture fixture; auto project = fixture.snapshot().project();
        project.contributions.push_back({"overlap", "module", "data", Rva{0x2010}, 0x10, SectionKind::Data});
        project.contributions.push_back({"empty-marker", "module", "data", Rva{0x2010}, 0, SectionKind::Data});
        const auto path = fixture.temporary.filePath("contribution-command-facts"); save_project_new(project, native_path(path));
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.inspect_contribution_commands(Rva{0x2000}); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(!session.contribution_view().presentation_ready);
        QVERIFY(session.contribution_view().contribution && session.contribution_view().contribution->id == "c-array");
        QCOMPARE(session.contribution_view().end, std::uint64_t{0x2040});
        QVERIFY(session.contribution_view().next && session.contribution_view().next->id == "c-next" && session.contribution_view().mergeable);
        QVERIFY(session.contribution_view().owners.empty() && session.contribution_view().symbols.empty());
        QCOMPARE(session.contribution_view().symbol_total, std::size_t{0});
        session.inspect_contribution_commands(Rva{0x2010}); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(!session.contribution_view().contribution); // Overlap is not an implicit selection.
        session.inspect_contribution_commands(Rva{0x2010}, "c-array"); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(session.contribution_view().contribution && session.contribution_view().contribution->id == "c-array");
        session.inspect_contribution_commands(Rva{0x2010}, "c-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(!session.contribution_view().contribution); // Stale choice falls back to the ambiguous cursor.
        session.inspect_contribution(Rva{0x2000}); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(session.contribution_view().presentation_ready); QCOMPARE(session.contribution_view().symbol_total, std::size_t{1});
        QVERIFY(!session.contribution_view().owners.empty() && !session.contribution_view().symbols.empty());
        session.inspect_contribution(Rva{0x2000}); session.inspect_contribution_commands(Rva{0x2040}); QVERIFY(drain(session));
        QVERIFY(!session.contribution_view().pending && !session.contribution_view().presentation_ready);
        QVERIFY(session.contribution_view().contribution && session.contribution_view().contribution->id == "c-next");
        session.inspect_contribution(Rva{0x2040}); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        const auto incoming = session.contribution_view().incoming_count; QVERIFY(incoming != 0);
        session.inspect_contribution_commands(Rva{0x2040}); QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QCOMPARE(session.contribution_view().incoming_count, std::size_t{0});
        QVERIFY(!session.info().dirty); QCOMPARE(errors.count(), 0);
    }

    void allocation_editing_reaches_the_draft_and_undoes()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QCOMPARE(session.info().module_summaries.size(), qsizetype{1});
        QCOMPARE(session.info().module_summaries.front().contributions, std::size_t{4});
        QCOMPARE(session.info().module_summaries.front().bytes, std::uint64_t{0xa0});
        QCOMPARE(session.info().sections.size(), qsizetype{3});

        session.create_module("Extra", "extra.obj");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().module_summaries.size() == 2, 10000);
        QVERIFY(session.info().dirty);
        const auto found = std::ranges::find(session.info().module_summaries, QString("Extra"), &diffzilla::gui::ModuleSummary::name);
        QVERIFY(found != session.info().module_summaries.end());
        QCOMPARE(found->contributions, std::size_t{0});
        // Every reply replaces the published info, so keep the identity rather than the record.
        const auto extra = found->id;

        session.create_contribution(extra, "text", Rva{0x1100}, 0x1140, SectionKind::Code, false);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 5, 10000);
        QCOMPARE(errors.count(), 0);

        session.create_contribution(extra, "data", Rva{0x2010}, 0x2020, SectionKind::Data, false);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("would overlap"));
        QCOMPARE(session.info().contribution_count, std::size_t{5});

        session.split_contribution("c-array", Rva{0x2020});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 6, 10000);
        session.inspect_contribution(Rva{0x2000});
        QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(session.contribution_view().next.has_value());
        QVERIFY(session.contribution_view().mergeable);
        QCOMPARE(session.contribution_view().end, std::uint64_t{0x2020});

        session.merge_contribution("c-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 5, 10000);
        session.inspect_contribution(Rva{0x2000});
        QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QCOMPARE(session.contribution_view().end, std::uint64_t{0x2040});
        QVERIFY(session.contribution_view().next && session.contribution_view().next->id == "c-next");

        session.request_gaps();
        QTRY_VERIFY_WITH_TIMEOUT(!session.gaps().pending, 10000);
        QVERIFY(session.gaps().problem.isEmpty());
        const auto gap = std::ranges::find_if(session.gaps().rows, [](const GapEntry& entry) {
            return !entry.conflict && entry.start == Rva{0x1030};
        });
        QVERIFY(gap != session.gaps().rows.end());
        QCOMPARE(gap->end, std::uint64_t{0x1100});
        QVERIFY(std::ranges::none_of(session.gaps().rows, [](const GapEntry& entry) { return entry.conflict; }));

        for (int step = 0; step < 4; ++step) {
            session.undo();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        }
        QVERIFY(!session.info().dirty);
        QCOMPARE(session.info().contribution_count, std::size_t{4});
        QCOMPARE(session.info().module_summaries.size(), qsizetype{1});
        QCOMPARE(errors.count(), 1);
    }

    void edits_of_a_section_with_a_claim_use_the_original()
    {
        Fixture fixture(false, 0, 1);
        testing::save_claims(native_path(fixture.project_path), load_pe(native_path(fixture.image_path)),
            {testing::unrelated_claim(load_pe(native_path(fixture.image_path)), "text", Rva{0x1180}),
             testing::unrelated_claim(load_pe(native_path(fixture.image_path)), "data", Rva{0x2180})});
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        QStringList failed;
        const auto edit = [&](const char* what, const std::function<void()>& run) {
            const auto before = session.info().generation;
            const auto count = errors.count();
            run();
            if (!QTest::qWaitFor([&] { return !session.busy(); }, 10000)) failed << QString("%1: did not end").arg(what);
            else if (errors.count() != count) failed << QString("%1: %2").arg(what, errors.back().at(0).toString());
            else if (session.info().generation == before) failed << QString("%1: changed nothing").arg(what);
        };
        edit("change a target", [&] { session.rebind("ref-data", "s-array"); });
        edit("strike out a relocation", [&] { session.decide_references({"ref-data"}, ReferenceState::Rejected); });
        edit("delete a relocation", [&] { session.delete_reference("ref-data"); });
        session.query_candidates({"module", {}});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.candidate_page().pending, 10000);
        QVERIFY(!session.candidate_page().rows.empty());
        const auto pointer = session.candidate_page().rows[0].reference.id;
        edit("make a relocation", [&] { session.decide_references({pointer}, ReferenceState::Accepted); });
        edit("create an allocation", [&] { session.create_contribution("module", "text", Rva{0x1100}, 0x1120, SectionKind::Code, false); });
        const auto created = [&] { session.inspect_contribution(Rva{0x1100}); };
        created();
        QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        if (session.contribution_view().contribution) {
            const auto id = session.contribution_view().contribution->id;
            ContributionEdit change;
            change.contribution_id = id; change.module_id = "module"; change.section_id = "text";
            change.kind = SectionKind::Code; change.start = Rva{0x1100}; change.end = 0x1130;
            edit("edit an allocation", [&] { session.update_contribution(change); });
            edit("split an allocation", [&] { session.split_contribution(id, Rva{0x1110}); });
            edit("merge allocations", [&] { session.merge_contribution(id); });
            edit("delete an allocation", [&] { session.delete_contribution(id); });
        } else failed << "no allocation to edit";
        SymbolEdit symbol;
        symbol.name = "_added"; symbol.contribution_id = "c-array"; symbol.rva = Rva{0x2010};
        edit("create a symbol", [&] { session.create_symbol(symbol); });
        const auto added = [&] {
            session.inspect_symbol(Rva{0x2010}, {});
            (void)QTest::qWaitFor([&] { return !session.symbol_view().pending; }, 10000);
            return session.symbol_view().symbol ? session.symbol_view().symbol->id : StableId{};
        }();
        edit("delete a symbol", [&] { session.delete_symbol(added); });
        Definition definition;
        definition.module_id = "module"; definition.section_id = "text"; definition.name = "_defined";
        definition.start = Rva{0x1140}; definition.end = 0x1150;
        edit("define a function", [&] { session.define(definition); });
        QVERIFY2(failed.isEmpty(), qPrintable(failed.join('\n')));
        // The claim is checked and not only passed over.
        definition.name = "_over_the_claim"; definition.start = Rva{0x1178}; definition.end = 0x1188; definition.size = 0x10;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY2(errors.at(0).at(0).toString().contains("Claim overlaps"), qPrintable(errors.at(0).at(0).toString()));
    }

    void allocation_removal_refuses_while_records_point_at_it()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);

        session.delete_contribution("c-array");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("symbols still declare"));
        QVERIFY(!session.info().dirty);
        QCOMPARE(session.info().contribution_count, std::size_t{4});

        session.delete_module("module");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(errors.at(1).at(0).toString().contains("allocations still belong to"));

        session.merge_contribution("c-bss");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 3, 10000);
        QVERIFY(errors.at(2).at(0).toString().contains("No allocation starts where this one ends"));
        QVERIFY(!session.info().dirty);
    }

    void changing_an_allocation_keeps_its_symbols_inside()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);

        ContributionEdit edit;
        edit.contribution_id = "c-text";
        edit.module_id = "module";
        edit.section_id = "text";
        edit.kind = SectionKind::Code;
        edit.alignment = 8;
        edit.start = Rva{0x1000};
        edit.end = 0x1004;
        session.update_contribution(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("would fall outside"));
        QVERIFY(!session.info().dirty);

        edit.start = Rva{0x1008};
        edit.end = 0x1030;
        session.update_contribution(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(errors.at(1).at(0).toString().contains("symbol s-entry would fall outside"));

        edit.start = Rva{0x1000};
        session.update_contribution(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.inspect_contribution(Rva{0x1000});
        QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
        QVERIFY(session.contribution_view().contribution);
        QCOMPARE(session.contribution_view().contribution->alignment, std::optional<std::uint32_t>{8});
        QCOMPARE(session.contribution_view().end, std::uint64_t{0x1030});
        QCOMPARE(errors.count(), 2);
    }

    void discovery_requests_tables_and_epoch_fences()
    {
        QTemporaryDir temporary; QVERIFY(temporary.isValid());
        const auto image_path = temporary.filePath("switch.exe"), project_path = temporary.filePath("project");
        const auto bytes = testing::switch_bytes(); const auto image = parse_pe(bytes);
        write_bytes(native_path(image_path), bytes);
        save_project_new(testing::discovery_project(image), native_path(project_path));
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(project_path, image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto generation = session.info().generation;
        WorkerGate gate(session); QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 10000);
        session.discover_function(Rva{0x1000}); session.sweep(Rva{0x1000}, true); session.discover_function(Rva{0x1010});
        gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.discovery_result().pending && !session.sweep_result().pending, 10000);
        QCOMPARE(session.discovery_result().start, Rva{0x1010});
        QCOMPARE(session.discovery_result().proposal.primary.end, std::uint64_t{0x1011});
        QVERIFY(session.discovery_result().problem.isEmpty());
        QCOMPARE(session.sweep_result().end, std::uint64_t{0x100c});
        QVERIFY(!session.info().dirty && !session.info().can_undo);
        session.discover_function(Rva{0x1000}); QTRY_VERIFY_WITH_TIMEOUT(!session.discovery_result().pending, 10000);
        const auto proposal = session.discovery_result().proposal;
        QCOMPARE(proposal.primary.end, std::uint64_t{0x1028});
        QVERIFY(proposal.tables.size() == 1 && proposal.tables[0].confirmed);
        QCOMPARE(session.info().generation, generation);
        Definition definition;
        definition.start = Rva{0x1000}; definition.end = 0x1028; definition.name = "switch_function";
        definition.module_id = "module"; definition.section_id = "text";
        definition.proposal = proposal; definition.proposal_generation = generation;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 1, 10000);
        QCOMPARE(session.info().reference_count, std::size_t{3});
        session.navigate(Rva{0x1023});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && !session.page().rows.empty(), 10000);
        QCOMPARE(session.page().rows.front().start, Rva{0x1020});
        QVERIFY(session.page().rows.front().text.startsWith("dd "));
        QCOMPARE(session.page().rows.front().owners.size(), std::size_t{1});
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 0, 10000);
        QVERIFY(!session.info().dirty);
        session.define(definition); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors[0][0].toString().contains("out of date"));
        WorkerGate obsolete(session); QTRY_VERIFY_WITH_TIMEOUT(obsolete.entered(), 10000);
        QSignalSpy deliveries(&session, &Session::discoveryChanged);
        session.discover_function(Rva{0x1000}); const auto initial_deliveries = deliveries.count();
        session.open(project_path, image_path);
        obsolete.release(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(drain(session)); QCOMPARE(deliveries.count(), initial_deliveries);
        QVERIFY(!session.discovery_result().pending && !session.info().dirty);
    }

    void decoding_on_request_stays_out_of_the_draft()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.navigate(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && session.page().requested.value == 0x1030, 10000);
        QCOMPARE(session.page().rows.front().kind, ListingRowKind::Gap);
        const auto generation = session.info().generation;

        session.decode_from(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation != generation, 10000);
        QVERIFY(!session.info().dirty);
        QVERIFY(!session.info().can_undo);
        session.navigate(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && !session.page().rows.empty()
            && session.page().rows.front().kind == ListingRowKind::Instruction, 10000);
        const auto& decoded = session.page().rows.front();
        QCOMPARE(decoded.start, Rva{0x1030});
        QVERIFY(decoded.tentative && decoded.owners.empty());
        QVERIFY(decoded.kind_notes.contains("Decoded on request"));

        session.decode_from(Rva{0x1000});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("bytes in the original file that no module owns"));

        session.sweep(Rva{0x1000}, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.sweep_result().pending, 10000);
        QVERIFY(session.sweep_result().problem.isEmpty());
        QCOMPARE(session.sweep_result().end, std::uint64_t{0x1030});
        QCOMPARE(session.sweep_result().reason, SweepEnd::Boundary);
        QVERIFY(session.sweep_result().instructions > 1);
        QVERIFY(session.sweep_result().summary.contains("instructions"));

        session.create_contribution("module", "text", Rva{0x1030}, 0x1040, SectionKind::Code, false);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 5, 10000);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 4, 10000);
        session.navigate(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && !session.page().rows.empty()
            && session.page().rows.front().kind == ListingRowKind::Gap, 10000);

        session.decode_from(Rva{0x1040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.clear_decode(Rva{0x1048});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.navigate(Rva{0x1040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && !session.page().rows.empty()
            && session.page().rows.front().kind == ListingRowKind::Gap
            && session.page().rows.front().start == Rva{0x1040}, 10000);
        QCOMPARE(errors.count(), 1);
        QVERIFY(!session.info().dirty);
    }

    void symbol_command_facts_preserve_selection_without_presentation()
    {
        Fixture fixture; auto project = fixture.snapshot().project();
        project.types.push_back({"command-type", "Command type"});
        std::ranges::find(project.symbols, std::string("s-next"), &ProjectSymbol::id)->type_id = "command-type";
        project.symbols.push_back({"s-alias", "Alias", {}, "c-next", Rva{0x2040}});
        const auto path = fixture.temporary.filePath("command-facts"); save_project_new(project, native_path(path));
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.inspect_symbol_commands(Rva{0x2040}); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(!session.symbol_view().symbol); // Ambiguous aliases require an explicit choice.
        QVERIFY(!session.symbol_view().presentation_ready); QVERIFY(session.symbol_view().types.empty());
        QVERIFY(session.symbol_view().candidates.empty()); QCOMPARE(session.symbol_view().owners.size(), std::size_t{1});
        session.inspect_symbol_commands(Rva{0x2040}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-next");
        QCOMPARE(session.symbol_view().symbol->type_id, std::string("command-type"));
        QCOMPARE(session.symbol_view().bound_references, std::size_t{0});
        session.inspect_symbol_commands(Rva{0x2000}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-array");
        session.inspect_symbol_commands({}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-next");
        session.inspect_symbol(Rva{0x2040}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().presentation_ready); QCOMPARE(session.symbol_view().types.size(), 1);
        QCOMPARE(session.symbol_view().candidates.size(), std::size_t{2});
        QCOMPARE(session.symbol_view().bound_references, std::size_t{2});
        // A later command request supersedes a full request through the same token.
        session.inspect_symbol(Rva{0x2040}, "s-next"); session.inspect_symbol_commands(Rva{0x2000});
        QVERIFY(drain(session)); QVERIFY(!session.symbol_view().pending && !session.symbol_view().presentation_ready);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-array");
        QCOMPARE(errors.count(), 0); QVERIFY(!session.info().dirty);
    }

    // Recorded generated roles nest under their owner in the symbol view.
    void generated_symbols_nest_under_their_owner()
    {
        Fixture fixture; auto project = fixture.snapshot().project();
        project.schema_version = 3;
        project.required_features["generated-symbol-roles"] = 1;
        const auto table = [&](std::string_view prefix, std::string path, std::vector<std::string> header) -> auto& {
            for (auto& document : project.extra_tables)
                if (document.path.starts_with(prefix)) return document.rows;
            project.extra_tables.push_back({std::move(path), std::move(header), {}});
            return project.extra_tables.back().rows;
        };
        table("sources.csv", "sources.csv", {"id", "label", "sha256", "records"})
            .push_back({"roles", "Reviewed roles", std::string(64, 'a'), "2"});
        auto& evidence = table("evidence/", "evidence/idrange-00000000-100000000.csv",
                               {"id", "kind", "entity", "source", "record", "detail"});
        evidence.push_back({"role-array", "generated-role-v1", "s-array", "roles", "1",
                            R"({"version":1,"role":"static-local","owner":"s-entry"})"});
        evidence.push_back({"role-next", "generated-role-v1", "s-next", "roles", "2",
                            R"({"version":1,"role":"eh-data","owner":"s-entry"})"});
        const auto path = fixture.temporary.filePath("generated-roles");
        try { save_project_new(project, native_path(path)); } catch (const std::exception& error) { QFAIL(error.what()); }
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.inspect_symbol(Rva{0x1000}, "s-entry"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        const auto& owner = session.symbol_view();
        QVERIFY(owner.generated_role.isEmpty() && !owner.generated_owner);
        QCOMPARE(owner.generated_total, std::size_t{2});
        QStringList children;
        for (const auto& [role, child] : owner.generated) children << role + " " + text(child.id);
        children.sort();
        QCOMPARE(children, (QStringList{"eh-data s-next", "static-local s-array"}));
        session.inspect_symbol(Rva{0x2000}, "s-array"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QCOMPARE(session.symbol_view().generated_role, QString("static-local"));
        QVERIFY(session.symbol_view().generated_owner && session.symbol_view().generated_owner->id == "s-entry");
        QCOMPARE(session.symbol_view().generated_total, std::size_t{0});
        QCOMPARE(errors.count(), 0);
    }

    void unchanged_requests_reuse_information_snapshot()
    {
        Fixture fixture; Session session; std::vector<RequestTiming> timings;
        session.set_performance_tracing(true);
        connect(&session, &Session::requestMeasured, &session, [&](const RequestTiming& value) { timings.push_back(value); });
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy()
            && session.info().external_digest == session.info().digest && !session.info().external_digest.isEmpty(), 10000);
        QSignalSpy changed(&session, &Session::infoChanged);
        const auto* stable_info = &session.info(); const auto retained = session.info();
        for (unsigned i = 0; i < 8; ++i) {
            const auto start = timings.size(); session.enqueue([] {});
            QTRY_VERIFY_WITH_TIMEOUT(std::any_of(timings.begin() + start, timings.end(), [](const auto& row) {
                return row.operation.contains("Session::enqueue") && row.outcome == "delivered";
            }), 10000);
            const auto found = std::find_if(timings.begin() + start, timings.end(), [](const auto& row) {
                return row.operation.contains("Session::enqueue") && row.outcome == "delivered";
            });
            QCOMPARE(found->info_snapshots_prepared, std::uint64_t{0});
            QCOMPARE(found->info_catalog_records, std::uint64_t{0}); QCOMPARE(found->info_history_labels, std::uint64_t{0});
            QCOMPARE(&session.info(), stable_info); QCOMPARE(std::data(retained.modules), std::data(session.info().modules));
        }
        QCOMPARE(changed.count(), 0);
        session.rename_module("module", session.info().modules.front().name);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000); QVERIFY(!session.info().dirty); QCOMPARE(changed.count(), 0);
        session.rename_module("module", "Changed snapshot");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().modules.front().name == "Changed snapshot", 10000);
        QVERIFY(session.info().can_undo && !session.info().undo_label.isEmpty());
        QCOMPARE(&session.info(), stable_info); QVERIFY(std::data(retained.modules) != std::data(session.info().modules));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        QVERIFY(session.info().can_redo && !session.info().redo_label.isEmpty());
    }

    void information_catalogs_share_immutable_storage()
    {
        Fixture fixture; Session session; session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
        const auto retained = session.info();
        QVERIFY2(std::data(retained.modules) == std::data(session.info().modules), "Information copies duplicate the module catalog");
        QVERIFY2(std::data(retained.module_summaries) == std::data(session.info().module_summaries), "Information copies duplicate module summaries");
        QVERIFY2(std::data(retained.sections) == std::data(session.info().sections), "Information copies duplicate section rows");
        const auto original_name = retained.modules.front().name;
        session.rename_module("module", "New information name");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty && session.info().modules.front().name == "New information name", 10000);
        QCOMPARE(retained.modules.front().name, original_name);
        QVERIFY(std::data(retained.modules) != std::data(session.info().modules));
        auto editable = session.info(); editable.modules.front().name = "Private copy";
        QCOMPARE(session.info().modules.front().name, QString("New information name"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        QCOMPARE(session.info().modules.front().name, original_name);
        QCOMPARE(retained.modules.front().name, original_name);
    }

    void bounded_symbol_command_choices_match_full_ordering()
    {
        try {
            Fixture fixture; auto project = fixture.snapshot().project();
            project.contributions.push_back({"a-short", "module", "data", Rva{0x2000}, 8, SectionKind::Data});
            project.contributions.push_back({"b-long", "module", "data", Rva{0x2000}, 0x80, SectionKind::Data});
            project.contributions.push_back({"0-later", "module", "data", Rva{0x2010}, 0x20, SectionKind::Data});
            for (unsigned i = 0; i < 512; ++i)
                project.symbols.push_back({"dense-" + std::to_string(i), "Alias", {}, "c-next", Rva{0x2040}});
            const auto path = fixture.temporary.filePath("bounded-symbol-commands"); save_project_new(project, native_path(path));
            Session session; QSignalSpy errors(&session, &Session::errorOccurred);
            session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
            for (const auto cursor : {Rva{0x2010}, Rva{0x2040}}) {
                session.inspect_symbol(cursor); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
                QVERIFY(!session.symbol_view().owners.empty()); const auto expected = session.symbol_view().owners.front().id;
                session.inspect_symbol_commands(cursor); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
                QVERIFY(!session.symbol_view().symbol && !session.symbol_view().presentation_ready);
                QCOMPARE(session.symbol_view().owners.size(), std::size_t{1}); QCOMPARE(session.symbol_view().owners.front().id, expected);
                QVERIFY(session.symbol_view().candidates.empty() && session.symbol_view().types.empty());
            }
            QCOMPARE(session.symbol_view().owners.front().id, std::string("b-long"));
            session.inspect_symbol_commands(Rva{0x2040}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
            QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-next");
            QVERIFY(session.symbol_view().owners.empty()); // Explicit editing needs no cursor-owner list.
            session.inspect_symbol_commands(Rva{0x2010}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
            QVERIFY(!session.symbol_view().symbol); QCOMPARE(session.symbol_view().owners.front().id, std::string("b-long"));
            QVERIFY(!session.info().dirty); QCOMPARE(errors.count(), 0);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }


    void symbol_inspection_shares_revision_types_and_preserves_candidates()
    {
        Fixture fixture;
        auto project = fixture.snapshot().project();
        for (unsigned i = 0; i < 512; ++i) project.types.push_back({"type-" + std::to_string(i), i ? "Type " + std::to_string(i) : ""});
        std::ranges::find(project.symbols, std::string("s-next"), &ProjectSymbol::id)->type_id = "type-511";
        project.symbols.push_back({"s-alias", "Alpha", {}, "c-next", Rva{0x2040}});
        const auto path = fixture.temporary.filePath("typed"); save_project_new(project, native_path(path));
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.inspect_symbol(Rva{0x2040}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        const auto retained = session.symbol_view();
        QCOMPARE(retained.candidates.size(), std::size_t{2}); QCOMPARE(retained.candidates.front().id, std::string("s-alias"));
        QVERIFY(retained.symbol && retained.symbol->id == "s-next"); QCOMPARE(retained.type_name, QString("Type 511"));
        QCOMPARE(retained.types.size(), 512); QCOMPARE(retained.types.front().name, QString("type-0"));
        session.inspect_symbol(Rva{0x2000}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-array");
        QVERIFY2(std::data(retained.types) == std::data(session.symbol_view().types), "Inspection reconstructs the complete type catalog");
        session.rename_module("module", "Changed"); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.inspect_symbol(Rva{0x2040}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        // A module rename leaves type rows unchanged, so their shared catalog survives.
        QVERIFY2(std::data(retained.types) == std::data(session.symbol_view().types), "Unchanged type rows rebuilt their catalog");
        QCOMPARE(std::ranges::find(retained.types, std::string("type-511"), &CatalogEntry::id)->name, QString("Type 511"));
        QCOMPARE(retained.module, QString("Fixture main"));
        QCOMPARE(session.symbol_view().module, QString("Changed"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        session.inspect_symbol({}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-next");
        QCOMPARE(session.symbol_view().type_name, QString("Type 511")); QCOMPARE(errors.count(), 0);
    }


    // In-place catalog relabelling must equal a full preparation of the same revision.
    void incremental_catalog_matches_a_reopened_revision()
    {
        Fixture fixture;
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto observe = [](Session& s) {
            QStringList out;
            const auto entry = [&](const CatalogEntry& e) {
                out << QStringLiteral("%1|%2|%3|%4|%5|%6|%7|%8|%9").arg(text(e.id), e.name, e.owner, e.kind,
                    e.rva ? QString::number(e.rva->value) : QStringLiteral("-"), e.raw_name, text(e.module_id), e.signature)
                    .arg(e.function ? 1 : 0) + (e.ownerless ? "|ownerless" : "");
            };
            for (const auto* query : {"", "fixture", "renamed", "_", "displayed", "@"}) {
                s.query_symbol_catalog(query);
                if (!QTest::qWaitFor([&] { return !s.busy() && !s.symbol_catalog_page().pending; }, 10000)) return QStringList{"timeout"};
                out << QStringLiteral("catalog %1 %2").arg(query).arg(s.symbol_catalog_page().total);
                for (const auto& row : s.symbol_catalog_page().rows) entry(row);
                // An empty search keeps the previous results rather than listing everything.
                if (!*query) continue;
                // Searches are debounced: wait for this query's catalog delivery.
                QSignalSpy delivered(&s, &Session::catalogChanged);
                s.search(query);
                if (!QTest::qWaitFor([&] { return delivered.count() > 0 && !s.busy(); }, 10000)) return QStringList{"timeout"};
                out << QStringLiteral("search %1").arg(query);
                for (const auto& row : s.catalog()) entry(row);
                // Target searches also list contributions under their primary labels.
                QSignalSpy targets(&s, &Session::targetsChanged);
                s.search(query, true);
                if (!QTest::qWaitFor([&] { return targets.count() > 0 && !s.busy(); }, 10000)) return QStringList{"timeout"};
                out << QStringLiteral("targets %1").arg(query);
                for (const auto& row : s.targets()) entry(row);
            }
            // Symbol inspection reads the owner presentation (size, kind, section).
            s.query_symbol_catalog("");
            if (!QTest::qWaitFor([&] { return !s.busy() && !s.symbol_catalog_page().pending; }, 10000)) return QStringList{"timeout"};
            const auto rows = s.symbol_catalog_page().rows;
            for (const auto& row : rows) {
                s.inspect_symbol({}, row.id);
                if (!QTest::qWaitFor([&] { return !s.busy() && !s.symbol_view().pending; }, 10000)) return QStringList{"timeout"};
                const auto& view = s.symbol_view();
                out << QStringLiteral("inspect %1").arg(text(row.id));
                for (const auto* owner : {view.owner ? &*view.owner : nullptr}) if (owner)
                    out << QStringLiteral("owner %1|%2|%3|%4|%5|%6|%7|%8").arg(text(owner->id), owner->name, owner->raw_name, owner->module,
                        owner->section, QString::number(owner->start.value), QString::number(owner->size)).arg(int(owner->kind));
            }
            for (const auto& module : s.info().modules) entry(module);
            for (const auto& module : s.info().module_summaries) out << text(module.id) + "=" + module.name;
            return out;
        };
        const auto compare_with_reopened = [&](const char* step) {
            const auto incremental = observe(session);
            // Save the same revision, then prepare it from scratch in a separate copy.
            session.save(QStringLiteral("Oracle %1").arg(step));
            if (!QTest::qWaitFor([&] { return !session.busy() && !session.info().dirty; }, 10000)) return false;
            const auto saved = fixture.temporary.filePath(QStringLiteral("reopened-%1").arg(step));
            std::filesystem::copy(native_path(fixture.project_path), native_path(saved), std::filesystem::copy_options::recursive);
            Session fresh; fresh.open(saved, fixture.image_path);
            if (!QTest::qWaitFor([&] { return !fresh.busy() && fresh.info().loaded; }, 10000)) return false;
            const auto full = observe(fresh);
            if (incremental != full) qWarning() << step << incremental << full;
            return incremental == full;
        };
        session.rename_module("module", "Renamed owner"); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        QVERIFY(compare_with_reopened("module"));
        session.inspect_symbol({}, "s-next"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol);
        const auto current = *session.symbol_view().symbol;
        SymbolEdit edit;
        edit.symbol_id = current.id; edit.name = "_renamed_next"; edit.display_name = "Displayed next";
        edit.contribution_id = current.contribution_id; edit.rva = current.rva; edit.size = current.size;
        edit.binding = current.binding; edit.kind = current.kind; edit.type_id = current.type_id;
        auto generation = session.info().generation;
        session.update_symbol(edit); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(compare_with_reopened("symbol"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(compare_with_reopened("undo"));
        session.redo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(compare_with_reopened("redo"));
        // Appended contributions and symbols extend the catalog in place.
        const auto contributions = session.info().contribution_count;
        session.create_contribution("module", "text", Rva{0x1030}, 0x1040, SectionKind::Code, false);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == contributions + 1, 10000);
        QVERIFY(compare_with_reopened("contribution"));
        const auto symbols = session.info().symbol_count;
        SymbolEdit created;
        created.symbol_id = "created-interior"; created.name = "_created_interior"; created.contribution_id = "c-text"; created.rva = Rva{0x1010};
        created.binding = SymbolBinding::Local; created.kind = SymbolKind::Function;
        session.create_symbol(created);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 1, 10000);
        QVERIFY(compare_with_reopened("created"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols, 10000);
        QVERIFY(compare_with_reopened("created-undo"));
        session.redo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 1, 10000);
        QVERIFY(compare_with_reopened("created-redo"));
        // A symbol appended to the new contribution becomes its primary label.
        session.navigate(Rva{0x1030});
        QTRY_VERIFY_WITH_TIMEOUT(!session.page().pending && !session.page().rows.empty(), 10000);
        QCOMPARE(session.page().rows.front().owners.size(), std::size_t{1});
        created.symbol_id.clear(); created.name = "_created_primary"; created.contribution_id = session.page().rows.front().owners.front();
        created.rva = Rva{0x1030};
        session.create_symbol(created);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 2, 10000);
        QVERIFY(compare_with_reopened("created-primary"));
        // Its Undo removes the trailing symbol and the contribution's primary label.
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 1, 10000);
        QVERIFY(compare_with_reopened("created-primary-undo"));
        // Deleting a symbol before a later one shifts positions; Undo inserts it
        // back. The later symbol labels the new contribution, and renaming it
        // afterwards relabels through the shifted catalog positions.
        created.symbol_id = "created-tail"; created.name = "_created_tail"; created.rva = Rva{0x1030};
        session.create_symbol(created);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 2, 10000);
        session.delete_symbol("created-interior");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 1, 10000);
        QVERIFY(compare_with_reopened("deleted-middle"));
        SymbolEdit tail = created;
        tail.name = "_renamed_tail";
        generation = session.info().generation;
        session.update_symbol(tail); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(compare_with_reopened("renamed-after-delete"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == symbols + 2, 10000);
        QVERIFY(compare_with_reopened("deleted-middle-undo"));
        tail.name = "_renamed_again";
        generation = session.info().generation;
        session.update_symbol(tail); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(compare_with_reopened("renamed-after-undo"));
        // Moving the new allocation's primary symbol to another owner relabels both owners.
        tail.contribution_id = "c-text";
        generation = session.info().generation;
        session.update_symbol(tail); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().generation > generation || errors.count()), 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(compare_with_reopened("moved-owner"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(compare_with_reopened("moved-owner-undo"));
        // A split shortens the code allocation and moves its later symbols to a
        // new tail; Undo removes the tail and moves them back.
        const auto allocations = session.info().contribution_count;
        session.split_contribution("c-text", Rva{0x1008});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().contribution_count == allocations + 1 || errors.count()), 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(compare_with_reopened("split"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == allocations, 10000);
        QVERIFY(compare_with_reopened("split-undo"));
        session.redo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == allocations + 1, 10000);
        QVERIFY(compare_with_reopened("split-redo"));
        // Editing an allocation at its address (kind and size) relabels it in place.
        ContributionEdit allocation;
        allocation.contribution_id = created.contribution_id; allocation.module_id = "module"; allocation.section_id = "text";
        allocation.kind = SectionKind::Data; allocation.start = Rva{0x1030}; allocation.end = 0x103c;
        generation = session.info().generation;
        session.update_contribution(allocation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().generation > generation || errors.count()), 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(compare_with_reopened("edited-allocation"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(compare_with_reopened("edited-allocation-undo"));
        // With another allocation after the split tail, merging the tail back
        // erases a row mid-table; Undo inserts it again.
        const auto before_extra = session.info().contribution_count;
        session.create_contribution("module", "text", Rva{0x1040}, 0x1048, SectionKind::Code, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().contribution_count == before_extra + 1 || errors.count()), 10000);
        QCOMPARE(errors.count(), 0);
        session.merge_contribution("c-text");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().contribution_count == before_extra || errors.count()), 10000);
        QCOMPARE(errors.count(), 0);
        QVERIFY(compare_with_reopened("merged-mid-table"));
        // Relabelling every allocation of the module reads the shifted search positions.
        session.rename_module("module", "Merged owner"); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QVERIFY(compare_with_reopened("renamed-after-merge"));
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == before_extra + 1, 10000);
        QVERIFY(compare_with_reopened("merged-mid-table-undo"));
        QCOMPARE(errors.count(), 0);
    }

    void unmatched_object_settings_have_an_action_notice()
    {
        Fixture fixture(true);auto project=fixture.snapshot().project();
        project.diff_configuration=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"fixture/missing\"]\ncomplete=true\n"}});
        const auto root=fixture.temporary.filePath("unused-settings");save_project_new(project,native_path(root));
        Session session;session.open(root,fixture.image_path);QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded,10000);
        QVERIFY(session.info().settings_problem.contains("diff.toml line 2"));
        QVERIFY(session.info().settings_problem.contains("fixture/main.obj"));
    }

    void own_mark_rename_collision_keeps_the_draft_unchanged()
    {
        Fixture fixture(true);auto project=fixture.snapshot().project();
        project.diff_configuration=parse_diff_configuration({{"diff/own.csv","id,object,symbol,note\nold,object:fixture/main.obj,OwnFn,Old mark\nnew,object:shifted/new.obj,OwnFn,New mark\n"}});
        const auto root=fixture.temporary.filePath("own-collision");save_project_new(project,native_path(root));
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);session.open(root,fixture.image_path);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().loaded,10000);
        const auto before=session.info().diff_configuration;const auto generation=session.info().generation;
        session.rename_module("module","Moved","shifted/new.obj");QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),10000);
        QCOMPARE(errors.count(),1);QCOMPARE(session.info().generation,generation);QCOMPARE(session.info().diff_configuration.files(),before.files());QVERIFY(!session.info().dirty);
    }
    void renaming_object_moves_relative_library_paths_in_one_undo()
    {
        Fixture fixture(true);auto project=fixture.snapshot().project();
        project.modules.push_back({"peer","Peer","fixture/peer.obj","modules/peer.toml"});
        const std::string shared="\xef\xbb\xbf# keep Shared\r\nschema_version=2\r\nobjects_folder='objects'\r\nlibrary_paths=['objects/fixture/vendor.lib','elsewhere/fixed.lib'] # keep libraries\r\n[objects.\"fixture/main\"]\r\ncomplete=true\r\n";
        const std::string local="# keep machine\r\nlibrary_paths=['objects/fixture/local.lib']\r\n";
        auto config=parse_diff_configuration({{"diff.toml",shared},{"diff/own.csv","id,object,symbol,note\nmark,object:fixture/main.obj,OwnFn,Keep note\n"}},local);
        project.diff_configuration=config;const auto root=fixture.temporary.filePath("rename-all");save_project_new(project,native_path(root));
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);session.open(root,fixture.image_path);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().loaded,10000);
        session.update_diff_configuration(config,session.info().generation);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().diff_configuration.local_text()==local,10000);
        const auto before=session.info().diff_configuration;const auto generation=session.info().generation;
        session.rename_module("module","Moved","shifted/new.obj");QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>generation,10000);QCOMPARE(errors.count(),0);
        const auto after=session.info().diff_configuration;
        QCOMPARE(parse_diff_configuration(after.files()).library_paths().front(),std::string("objects/fixture/vendor.lib"));
        QCOMPARE(after.library_paths().front(),std::string("objects/fixture/local.lib"));
        QCOMPARE(session.info().module_summaries.size(),3);
        QVERIFY(after.files().at("diff.toml").find("elsewhere/fixed.lib")!=std::string::npos);
        QCOMPARE(read_session_snapshot(root).project().diff_configuration.files(),before.files());
        session.undo();QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),10000);QCOMPARE(session.info().diff_configuration.files(),before.files());QCOMPARE(session.info().diff_configuration.local_text(),before.local_text());
    }

    void renaming_object_moves_library_paths_and_own_marks_in_one_undo()
    {
        Fixture fixture(true);auto project=fixture.snapshot().project();
        project.modules.push_back({"peer","Peer","fixture/peer.obj","modules/peer.toml"});
        const std::string shared="\xef\xbb\xbf# keep Shared\r\nschema_version=2\r\nobjects_folder='objects'\r\nlibrary_paths=['objects/fixture/vendor.lib','elsewhere/fixed.lib'] # keep libraries\r\n[objects.\"fixture/main\"]\r\ncomplete=true\r\n";
        const std::string local="# keep machine\r\nlibrary_paths=['objects/fixture/local.lib']\r\n";
        auto config=parse_diff_configuration({{"diff.toml",shared},{"diff/own.csv","id,object,symbol,note\nmark,object:fixture/main.obj,OwnFn,Keep note\n"}},local);
        project.diff_configuration=config;const auto root=fixture.temporary.filePath("rename-all");save_project_new(project,native_path(root));
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);session.open(root,fixture.image_path);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().loaded,10000);
        session.update_diff_configuration(config,session.info().generation);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().diff_configuration.local_text()==local,10000);
        const auto before=session.info().diff_configuration;const auto generation=session.info().generation;
        session.rename_module("module","Moved","shifted/new.obj");QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>generation,10000);QCOMPARE(errors.count(),0);
        const auto after=session.info().diff_configuration;
        QCOMPARE(after.own().front().object,std::string("object:shifted/new.obj"));
        QCOMPARE(parse_diff_configuration(after.files()).library_paths().front(),std::string("objects/fixture/vendor.lib"));
        QCOMPARE(after.library_paths().front(),std::string("objects/fixture/local.lib"));
        QCOMPARE(session.info().module_summaries.size(),3);
        QVERIFY(after.files().at("diff.toml").find("elsewhere/fixed.lib")!=std::string::npos);
        QCOMPARE(read_session_snapshot(root).project().diff_configuration.files(),before.files());
        session.undo();QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),10000);QCOMPARE(session.info().diff_configuration.files(),before.files());QCOMPARE(session.info().diff_configuration.local_text(),before.local_text());
        auto files=before.files();files["diff.toml"]+="path='fixture/main.obj'\r\n";
        const auto fixed=parse_diff_configuration(files,before.local_text());auto next=session.info().generation;
        session.update_diff_configuration(fixed,next);QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>next,10000);
        next=session.info().generation;session.rename_module("module","Fixed input","shifted/new.obj");QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>next,10000);
        QCOMPARE(errors.count(),0);QCOMPARE(session.info().diff_configuration.own().front().object,std::string("object:fixture/main.obj"));
        QCOMPARE(session.info().diff_configuration.units().at("shifted/new").object_path,std::string("fixture/main.obj"));
        session.undo();QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),10000);QCOMPARE(session.info().diff_configuration.files(),fixed.files());
        next=session.info().generation;session.rename_module("module","Name only");QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().generation>next,10000);
        QCOMPARE(session.info().diff_configuration.files(),fixed.files());

    }

    void renaming_object_rekeys_settings_and_restores_text_in_one_undo()
    {
        Fixture fixture(true);auto project=fixture.snapshot().project();
        const std::string shared="\xef\xbb\xbf# Shared object\r\nschema_version=2\r\n[objects.\"fixture/main\"] # keep header\r\nsource='main.cpp' # keep value\r\n";
        const std::string local="\xef\xbb\xbf# Local object\r\nschema_version=2\r\n[objects.\"fixture/main.obj\"]\r\ncomplete=true\r\n";
        project.diff_configuration=parse_diff_configuration({{"diff.toml",shared}},local);
        const auto root=fixture.temporary.filePath("path-settings");save_project_new(project,native_path(root));
        // Save as excludes This machine, so attach the local layer as an ordinary user's draft edit.
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);
        session.open(root,fixture.image_path);QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded,10000);
        session.update_diff_configuration(parse_diff_configuration(session.info().diff_configuration.files(),local),session.info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().diff_configuration.local_text()==local,10000);
        const auto before=session.info().diff_configuration;
        const auto generation=session.info().generation;
        session.rename_module("module","Moved object","shifted/new.obj");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation>generation,10000);QCOMPARE(errors.count(),0);
        const auto after=session.info().diff_configuration;
        QVERIFY(after.units().contains("shifted/new") && after.units().contains("shifted/new.obj"));
        QVERIFY(after.files().at("diff.toml").find("# keep header")!=std::string::npos);
        QCOMPARE(read_session_snapshot(root).project().diff_configuration.files().at("diff.toml"),shared);
        session.undo();QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),10000);
        QCOMPARE(session.info().diff_configuration.files(),before.files());QCOMPARE(session.info().diff_configuration.local_text(),local);
    }

    void renaming_a_module_moves_its_object_path_and_layout_unit_in_one_step()
    {
        Fixture fixture(true);
        auto project = fixture.snapshot().project();
        project.schema_version = 2;
        project.comparison_units = {{"tu-main", "module", "Main TU", "fixture/main.obj", {}, {}, {}},
                                    {"tu-other", "module", "Other TU", "fixture/other.obj", {}, {}, {}}};
        const auto path = fixture.temporary.filePath("units"); save_project_new(project, native_path(path));
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        const auto module = [&]() -> diffzilla::gui::ModuleSummary {
            for (const auto& summary : session.info().module_summaries) if (summary.id == "module") return summary;
            return {};
        };
        struct Layout { std::map<std::string, std::string> paths; bool comparable = false; };
        const auto layout = [&] {
            std::optional<ImageContextCapture> capture;
            session.read_image_context([&](ImageContextCapture value) { capture = std::move(value); });
            Layout result;
            if (!QTest::qWaitFor([&] { return capture.has_value(); }, 10000)) return result;
            for (const auto& unit : capture->revision.comparison_units()) result.paths[unit.id] = unit.object_path;
            // Without one unit at the module's path, comparing either unit is refused.
            try {
                result.comparable = comparison_unit_owns_layout(capture->revision, resolve_comparison_unit(capture->revision, "tu-main"))
                    && !comparison_unit_owns_layout(capture->revision, resolve_comparison_unit(capture->revision, "tu-other"));
            } catch (const std::exception&) {}
            return result;
        };
        QVERIFY(layout().comparable);
        auto generation = session.info().generation;
        session.rename_module("module", "Renamed main", "fixture/Renamed_main.obj");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QCOMPARE(errors.count(), 0);
        QCOMPARE(module().name, QStringLiteral("Renamed main"));
        QCOMPARE(module().object_path, QStringLiteral("fixture/Renamed_main.obj"));
        auto renamed = layout();
        QCOMPARE(renamed.paths.at("tu-main"), std::string("fixture/Renamed_main.obj"));
        QCOMPARE(renamed.paths.at("tu-other"), std::string("fixture/other.obj"));
        QVERIFY(renamed.comparable);
        // One undo puts the name, the path and the unit back.
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        QCOMPARE(module().name, QStringLiteral("Fixture main"));
        QCOMPARE(module().object_path, QStringLiteral("fixture/main.obj"));
        QCOMPARE(layout().paths.at("tu-main"), std::string("fixture/main.obj"));
        // A rename without a path keeps the path the module has.
        generation = session.info().generation;
        session.rename_module("module", "Only the name");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QCOMPARE(module().object_path, QStringLiteral("fixture/main.obj"));
        QCOMPARE(layout().paths.at("tu-main"), std::string("fixture/main.obj"));
        // Another module's path is refused, and nothing changes.
        generation = session.info().generation;
        session.rename_module("module", "Taken", "EXTRA.obj");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY2(errors.at(0).at(0).toString().contains("duplicate object path"), qPrintable(errors.at(0).at(0).toString()));
        QCOMPARE(session.info().generation, generation);
        QCOMPARE(module().name, QStringLiteral("Only the name"));
        QCOMPARE(module().object_path, QStringLiteral("fixture/main.obj"));
    }
    void typed_gui_updates_match_callback_bytes_and_clear_optionals()
    {
        const auto calls_before = testing::gui_operation_counts();
        Fixture fixture;
        auto project = fixture.snapshot().project();
        auto& original = *std::ranges::find(project.symbols, std::string("s-array"), &ProjectSymbol::id);
        original.size = 0x10; original.display_name = "Original array"; original.type_id = "array-type";
        project.types.push_back({"array-type", "Array", 0x10, 1, "types/shared.toml"});
        const auto path = fixture.temporary.filePath("gui-typed"); save_project_new(project, native_path(path));
        const auto baseline = load_project_snapshot(native_path(path));
        ProjectEditor oracle(baseline);
        Session session; QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path, fixture.image_path); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        auto generation = session.info().generation;
        session.rename_module("module", "Typed owner");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(oracle.apply("Rename module Typed owner", [](Project& p) { p.modules[0].name = "Typed owner"; }));
        generation = session.info().generation;
        session.rename_module("module", "Typed owner"); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(session.info().generation, generation);
        session.rename_module("missing-module", "Must fail");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("Module not found: missing-module"));
        QCOMPARE(session.info().generation, generation);

        SymbolEdit edit;
        edit.symbol_id = "s-array"; edit.name = "  _external_array  "; edit.display_name = "  Displayed array  ";
        edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Data;
        session.update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(oracle.apply("Rename symbol Original array", [](Project& p) {
            auto replacement = *std::ranges::find(p.symbols, std::string("s-array"), &ProjectSymbol::id);
            replacement.name = "_external_array"; replacement.display_name = "Displayed array";
            replacement.contribution_id.clear(); replacement.rva.reset(); replacement.size.reset(); replacement.type_id.clear();
            replacement.binding = SymbolBinding::External; replacement.kind = SymbolKind::Data;
            diffzilla::update_symbol(p, replacement);
        }));
        session.inspect_symbol({}, "s-array"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol);
        const auto& changed = *session.symbol_view().symbol;
        QCOMPARE(changed.name, std::string("_external_array")); QCOMPARE(changed.display_name, std::string("Displayed array"));
        QVERIFY(!changed.rva && !changed.size && changed.type_id.empty() && changed.contribution_id.empty());
        generation = session.info().generation;
        session.update_symbol(edit); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(session.info().generation, generation);
        session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(oracle.undo());
        session.inspect_symbol({}, "s-array"); QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->rva == Rva{0x2000}
                && session.symbol_view().symbol->size == 0x10 && session.symbol_view().symbol->type_id == "array-type");
        generation = session.info().generation;
        session.redo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation > generation, 10000);
        QVERIFY(oracle.redo());
        auto expected = baseline.project().files.materialize();
        const auto changes = oracle.prepare_save("GUI typed parity");
        for (const auto& change : changes.files()) {
            if (change.after) expected[change.path] = *change.after; else expected.erase(change.path);
        }
        session.save("GUI typed parity"); QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 10000);
        QVERIFY(read_session_snapshot(path).project().files == expected);
        QCOMPARE(errors.count(), 1);
        const auto calls_after = testing::gui_operation_counts();
        QCOMPARE(calls_after.modules - calls_before.modules, std::uint64_t{2});
        QCOMPARE(calls_after.symbols - calls_before.symbols, std::uint64_t{2});
        QCOMPARE(calls_after.clear_rva - calls_before.clear_rva, std::uint64_t{2});
        QCOMPARE(calls_after.clear_size - calls_before.clear_size, std::uint64_t{2});
    }

    void symbol_editing_reaches_the_draft_and_undoes()
    {
        Fixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);

        session.inspect_symbol(Rva{0x2040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QCOMPARE(session.symbol_view().candidates.size(), std::size_t{1});
        QVERIFY(session.symbol_view().symbol && session.symbol_view().symbol->id == "s-next");
        QCOMPARE(session.symbol_view().bound_references, std::size_t{2});
        QCOMPARE(session.symbol_view().foreign_references, std::size_t{0});
        QVERIFY(session.symbol_view().owner && session.symbol_view().owner->id == "c-next");

        SymbolEdit edit;
        edit.symbol_id = "s-next"; edit.name = "_renamed"; edit.contribution_id = "c-next";
        edit.rva = Rva{0x2040}; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Data;
        edit.size = 0x10;
        session.update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
        session.inspect_symbol(Rva{0x2040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QCOMPARE(session.symbol_view().symbol->name, std::string{"_renamed"});
        QCOMPARE(session.symbol_view().symbol->size, std::optional<std::uint64_t>{0x10});

        auto outside = edit;
        outside.rva = Rva{0x1000};
        session.update_symbol(outside);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(errors.at(0).at(0).toString().contains("is outside"));

        SymbolEdit created;
        created.name = "_interior"; created.contribution_id = "c-text"; created.rva = Rva{0x1010};
        created.binding = SymbolBinding::Local; created.kind = SymbolKind::Function;
        session.create_symbol(created);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == 5, 10000);

        session.delete_symbol("s-next");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(errors.at(1).at(0).toString().contains("references are bound"));
        QCOMPARE(session.info().symbol_count, std::size_t{5});

        Definition definition;
        definition.module_id = "module"; definition.section_id = "text";
        definition.start = Rva{0x1040}; definition.end = 0x1050;
        definition.storage = SectionKind::Code; definition.name = "_defined";
        definition.binding = SymbolBinding::External; definition.kind = SymbolKind::Function;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().contribution_count == 5, 10000);
        QCOMPARE(session.info().symbol_count, std::size_t{6});
        session.inspect_symbol(Rva{0x1040});
        QTRY_VERIFY_WITH_TIMEOUT(!session.symbol_view().pending, 10000);
        QCOMPARE(session.symbol_view().symbol->name, std::string{"_defined"});
        QVERIFY(session.symbol_view().owner && session.symbol_view().owner->kind == SectionKind::Code);

        for (int step = 0; step < 3; ++step) {
            session.undo();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        }
        QVERIFY(!session.info().dirty);
        QCOMPARE(session.info().symbol_count, std::size_t{4});
        QCOMPARE(session.info().contribution_count, std::size_t{4});
        QCOMPARE(errors.count(), 2);
    }

    void scan_proposes_candidates_and_decisions_reach_the_draft()
    {
        ScanFixture fixture;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        ScanRequest request; request.module_id = "module";
        session.scan(request);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().reference_count == 1, 10000);
        QCOMPARE(session.scan_result().summary.added, std::size_t{1});
        QCOMPARE(session.scan_result().summary.contributions, std::size_t{3});
        ReferenceQueryRequest query; query.subject.kind = ReferenceSubjectKind::Contribution; query.subject.id = "c-text"; query.match = ReferenceMatch::Owned;
        session.query_references(query);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.reference_page().pending, 10000);
        const auto page = session.reference_page();
        QCOMPARE(page.total, std::size_t{1});
        QCOMPARE(page.rows[0].reference.source.value, 0x1001u);
        QCOMPARE(page.rows[0].reference.target_id, StableId{"s-next"});
        QVERIFY(std::ranges::all_of(page.rows, [](const ReferenceRow& r) { return r.reference.state == ReferenceState::Accepted; }));
        const auto id = page.rows[0].reference.id;
        session.decide_references({id, id}, ReferenceState::Rejected);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(session.info().undo_label, QString("Strike out 1 relocation"));
        session.decide_references({id}, ReferenceState::Accepted);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(session.info().undo_label, QString("Restore 1 relocation"));
        for (int step = 0; step < 3; ++step) {
            session.undo(); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        }
        QCOMPARE(session.info().reference_count, std::size_t{0});
        QVERIFY(!session.info().dirty);
        QCOMPARE(errors.count(), 0);
    }

    void an_unbound_candidate_cannot_be_accepted()
    {
        ScanFixture fixture(false);
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        ScanRequest request; request.contribution_id = "c-text";
        session.scan(request);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().reference_count == 1, 10000);
        QCOMPARE(session.scan_result().summary.unbound, std::size_t{1});
        ReferenceQueryRequest query; query.subject.kind = ReferenceSubjectKind::Contribution; query.subject.id = "c-text"; query.match = ReferenceMatch::Owned;
        session.query_references(query);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.reference_page().pending, 10000);
        QCOMPARE(session.reference_page().total, std::size_t{1});
        const auto id = session.reference_page().rows[0].reference.id;
        QVERIFY(session.reference_page().rows[0].reference.target_id.empty());
        QCOMPARE(session.reference_page().rows[0].reference.state, ReferenceState::Accepted);
        session.check();
        QTRY_VERIFY_WITH_TIMEOUT(!session.check_status().pending, 10000);
        QVERIFY(std::ranges::any_of(session.diagnostics(), [](const DiagnosticEntry& e) { return e.diagnostic.code == "relocation-without-target"; }));
        session.decide_references({id}, ReferenceState::Rejected);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        session.delete_reference(id);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().reference_count == 0, 10000);
        QCOMPARE(errors.count(), 0);
    }

    void candidate_queries_cache_hint_work_at_two_sizes()
    {
        try {
            for (const std::size_t size : {30000u, 300000u}) {
                ScanFixture fixture;
                auto p = load_project_snapshot(native_path(fixture.project_path)).project(); p.references.clear();
                auto bytes = image_bytes(); bytes[0x207] = std::byte{0xc3};
                constexpr auto optional = 0x80 + 24, section = optional + 224 + 2 * 40;
                const auto extent = static_cast<std::uint32_t>(size * 4);
                const auto image_size = (0x10000u + extent + 0xfffu) & ~0xfffu;
                put16(bytes, 0x80 + 6, 3); put32(bytes, optional + 56, image_size);
                put32(bytes, section + 8, extent); put32(bytes, section + 12, 0x10000);
                put32(bytes, section + 36, 0xc0000080);
                write_bytes(native_path(fixture.image_path), bytes);
                p.image.sha256 = sha256(bytes); p.image.image_size = image_size;
                p.modules.push_back({"unrelated", "Unrelated", "unrelated.obj", "modules/unrelated.toml"});
                p.contributions.push_back({"unrelated-data", "unrelated", "data", Rva{0x2000}, 0x40, SectionKind::Data, 4});
                p.sections.push_back({"scale", ".scale", Rva{0x10000}, 0x10000u + extent});
                p.contributions.push_back({"scale-owner", "module", "scale", Rva{0x10000}, extent, SectionKind::Bss, 4});
                for (std::size_t i = 0; i < size; ++i)
                    p.references.push_back({"field-" + std::to_string(i), "scale-owner", Rva{0x10000 + static_cast<std::uint32_t>(i * 4)}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}});
                const auto path = fixture.temporary.filePath("scale-project"); save_project_new(p, native_path(path));
                Session session; session.open(path, fixture.image_path);
                QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
                session.query_candidates({"module", {}});
                QTRY_VERIFY_WITH_TIMEOUT(!session.candidate_page().pending && session.candidate_page().request_id != 0, 10000);
                QVERIFY2(session.candidate_page().problem.isEmpty(), qPrintable(session.candidate_page().problem));
                QCOMPARE(session.candidate_page().total, std::size_t{2});
                QCOMPARE(session.candidate_page().candidate_work.references_examined, size);
                QCOMPARE(session.candidate_page().candidate_work.words_examined, std::size_t{7});
                QCOMPARE(session.candidate_page().candidate_work.identity_records_examined, std::size_t{0});
                const auto request = session.candidate_page().request_id;
                session.query_candidates({"module", "next"});
                QTRY_VERIFY_WITH_TIMEOUT(!session.candidate_page().pending && session.candidate_page().request_id != request, 10000);
                QCOMPARE(session.candidate_page().candidate_work.references_examined, std::size_t{0});
                QCOMPARE(session.candidate_page().candidate_work.words_examined, std::size_t{0});
                QCOMPARE(session.candidate_page().candidate_work.identity_records_examined, std::size_t{0});
            }
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void possible_pointers_enter_the_mapping_only_on_request()
    {
        ScanFixture fixture;
        const auto before = load_project_snapshot(native_path(fixture.project_path)).project().digest;
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(fixture.project_path, fixture.image_path);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().loaded, 10000);
        session.query_candidates({"module", {}});
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.candidate_page().pending, 10000);
        QCOMPARE(session.candidate_page().total, std::size_t{2});
        QCOMPARE(session.info().reference_count, std::size_t{0});
        QCOMPARE(read_session_snapshot(fixture.project_path).project().digest, before);
        const auto hint = session.candidate_page().rows[0].reference;
        session.decide_references({hint.id}, ReferenceState::Accepted);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(errors.count(), 0);
        QCOMPARE(session.info().reference_count, std::size_t{1});
        QCOMPARE(read_session_snapshot(fixture.project_path).project().digest, before);
        ReferenceQueryRequest query; query.subject.kind = ReferenceSubjectKind::Contribution;
        query.subject.id = "c-pointers"; query.match = ReferenceMatch::Owned;
        session.query_references(query);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.reference_page().pending, 10000);
        QCOMPARE(session.reference_page().total, std::size_t{1});
        QCOMPARE(session.reference_page().rows[0].reference.state, ReferenceState::Accepted);
        QCOMPARE(session.reference_page().rows[0].reference.target_id, hint.target_id);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 10000);
        QCOMPARE(session.info().reference_count, std::size_t{0});
        QVERIFY(!session.info().dirty);
    }

    void destruction_joins_inflight_work()
    {
        auto session = std::make_unique<Session>();
        QPointer<Session> pointer(session.get());
        auto entered = std::make_shared<std::atomic_bool>(false);
        auto release = std::make_shared<QSemaphore>();
        session->enqueue([entered, release] { *entered = true; release->acquire(); });
        const bool started = QTest::qWaitFor([&] { return entered->load(); }, 3000);
        std::thread unblock([release] { release->release(); });
        session.reset();
        unblock.join();
        QVERIFY(started && pointer.isNull());
        QCoreApplication::processEvents();
    }
};
} // namespace

QTEST_GUILESS_MAIN(SessionTests)
#include "gui_session_tests.moc"
