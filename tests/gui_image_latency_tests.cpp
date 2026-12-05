#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "synthetic_pe.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include "json.hpp"
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QLabel>
#include <QSettings>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;

namespace
{
using namespace diffzilla;
using namespace diffzilla::gui;
using namespace diffzilla::testing;
using Json = nlohmann::json;

constexpr unsigned definitions = 6144;
constexpr std::uint32_t bytes_per_definition = 0x10;

void require(bool value, const char* why)
{
    if (!value)
        throw std::runtime_error(why);
}
struct Fixture {
    std::filesystem::path project, image, objects;
};
Fixture make_fixture(const std::filesystem::path& directory)
{
    constexpr std::uint32_t data_raw = 0x800, data_size = definitions * bytes_per_definition;
    SyntheticPe builder;
    builder.imports = false;
    builder.declare_table = false;
    auto bytes = builder.build();
    bytes.resize(data_raw + data_size);
    put_section(bytes, 2, ".data", 0x3000, data_size, data_raw, data_size, 0xc0000040);
    put32(bytes, SyntheticPe::optional + 56, 0x3000 + data_size);
    put32(bytes, SyntheticPe::optional + 8, 0x400 + data_size);
    std::vector<std::byte> body(data_size);
    for (std::uint32_t n = 0; n < data_size; ++n)
        body[n] = std::byte(n * 13 / bytes_per_definition);
    std::ranges::copy(body, bytes.begin() + data_raw);
    auto project = create_project(parse_pe(bytes), "Image diff latency", "synthetic.exe");
    const auto data = std::ranges::find_if(project.sections, [](const auto& section) { return section.start.value == 0x3000; })->id;
    project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
    project.contributions.clear();
    project.symbols.clear();
    project.references.clear();
    std::vector<Symbol> exported;
    for (unsigned n = 0; n < definitions; ++n) {
        const auto suffix = std::to_string(n), owner = "c" + suffix, name = "_s" + suffix;
        const auto offset = n * bytes_per_definition;
        project.contributions.push_back({owner, "unit", data, Rva{0x3000 + offset}, bytes_per_definition, SectionKind::Data, 4});
        project.symbols.push_back({"s" + suffix, name, {}, owner, Rva{0x3000 + offset}, SymbolBinding::External, SymbolKind::Data});
        exported.push_back({"s" + suffix, name, SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", offset}, {}});
    }
    const Fixture result{directory / "project", directory / "original.exe", directory / "objects"};
    save_project_new(project, result.project);
    const auto write = [](const auto& path, const auto& content) {
        std::ofstream output(path, std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(reinterpret_cast<const char*>(content.data()), static_cast<std::streamsize>(content.size()));
    };
    write(result.image, bytes);
    std::filesystem::create_directory(result.objects);
    Section section{"data", ".data", Rva{0x3000}, 4, SectionKind::Data, InitializedData{body}};
    write(result.objects / "unit.obj", emit_coff(ExportPlan({section}, std::move(exported), {})).bytes);
    return result;
}
bool wait_until(const std::function<bool()>& ready, int milliseconds)
{
    QEventLoop loop;
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (ready())
            loop.quit();
    });
    poll.start(5);
    QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
    if (!ready())
        loop.exec();
    return ready();
}
Json run()
{
    QTemporaryDir directory;
    require(directory.isValid(), "Cannot create image latency fixture");
    const auto fixture = make_fixture(native_path(directory.path()));
    MainWindow mapper;
    auto& session = mapper.session();
    mapper.open_project(text(fixture.project.generic_string()), text(fixture.image.generic_string()));
    require(wait_until([&] { return session.info().loaded && !session.busy(); }, 60000), "Image latency mapping did not open");
    mapper.findChild<QAction*>("showImageDiffAction")->trigger();
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection, Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    auto window = compare::project(mapper);
    require(window != nullptr, "Missing image diff window");
    window->show();
    auto* status = window.status();
    auto* rows = window.project_rows();
    require(status && rows, "Missing image diff widgets");

    auto* refresh = window->findChild<QAction*>("imageDiffRefreshAction");
    require(refresh, "Missing image diff refresh action");
    quint64 interrupted_request = 0, completed_request = 0;
    qsizetype first_boundary = 0, next_boundary = 0;
    bool interrupted_delivered = false;
    QElapsedTimer slice;
    const auto boundary = window.on_normalizationBoundary(&mapper, [&](quint64 request, qsizetype,
                                                                      qsizetype completed, bool current) {
        if (!current || (interrupted_request && request != interrupted_request))
            return;
        if (!first_boundary) {
            interrupted_request = request;
            first_boundary = completed;
            slice.start();
        } else if (!next_boundary) {
            next_boundary = completed;
            refresh->trigger();
        }
    });
    const auto delivery = window.on_inputCompared(&mapper, [&](quint64 request, qsizetype, qsizetype) {
        if (request == interrupted_request)
            interrupted_delivered = true;
        completed_request = request;
    });
    window.open_root(text(fixture.objects.generic_string()));
    require(wait_until([&] { return next_boundary != 0; }, 30000), "Long object did not yield during comparison");
    require(first_boundary == 1 && next_boundary > 2 && next_boundary < definitions,
            "The long object did not batch definitions after its first boundary");
    require(slice.elapsed() < 1000, "Long object did not yield promptly after its first boundary");

    // How long the window stops answering is what a user notices while the rows arrive.
    QElapsedTimer run, gap;
    qint64 longest = 0, blocked = 0;
    QTimer ticks;
    QObject::connect(&ticks, &QTimer::timeout, &ticks, [&] {
        const auto waited = gap.restart();
        longest = std::max(longest, waited);
        if (waited > 100)
            blocked += waited;
    });
    run.start();
    gap.start();
    ticks.start(5);
    require(wait_until([&] { return status->text().startsWith("Ready:"); }, 150000), "Image comparison did not finish");
    ticks.stop();
    require(!interrupted_delivered && completed_request > interrupted_request,
            "The interrupted request delivered the object or its replacement did not");
    QObject::disconnect(boundary);
    QObject::disconnect(delivery);
    require(rows->model()->rowCount() == definitions, "Image latency fixture lost its rows");
    const auto scale_text = qgetenv("DIFFZILLA_TIMING_GATE_SCALE").toStdString();
    double scale = 1;
    if (!scale_text.empty()) {
        std::size_t used = 0;
        scale = std::stod(scale_text, &used);
        require(used == scale_text.size() && std::isfinite(scale) && scale >= 1, "Invalid timing scale");
    }
#ifdef NDEBUG
    constexpr bool gate = true;
#else
    constexpr bool gate = false;
#endif
    constexpr int limit = 150;
    return {{"schema_version", 1},
            {"definitions", definitions},
            {"elapsed_ms", run.elapsed()},
            {"blocked_ms", blocked},
            {"longest_stall_ms", longest},
            {"limit_ms", limit},
            {"scale", scale},
            {"gate_active", gate},
            {"passed", !gate || longest < limit * scale},
            {"scope", "Longest gap between event loop turns from opening a rebuilt tree until the complete report shows"}};
}
} // namespace
int main(int argc, char** argv)
{
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    try {
        QTemporaryDir settings;
        require(settings.isValid(), "Cannot isolate image latency preferences");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("image-latency");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        apply_saved_theme();
        const auto result = run();
        std::cout << result.dump(2) << '\n';
        return result.at("passed").get<bool>() ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
