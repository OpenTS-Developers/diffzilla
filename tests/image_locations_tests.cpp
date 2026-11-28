#include "gui/image_locations.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QTemporaryDir>

#include <functional>
#include <iostream>
#include <stdexcept>
#include "test_case.hpp"

namespace {
using namespace diffzilla::gui;

using ::diffzilla::test::require;

void equal(const QStringList& actual, const QStringList& expected, const char* message)
{
    if (actual != expected) throw std::runtime_error(std::string(message) + ": expected ["
        + expected.join("; ").toStdString() + "] but received [" + actual.join("; ").toStdString() + "]");
}

template<class Function> void rejects(Function operation)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { operation(); }
    catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("Invalid remembered image location was accepted");
}

struct Fixture {
    QTemporaryDir directory;
    QSettings settings;
    const QString hash{64, u'a'};
    const QString other_hash{64, u'b'};
    Fixture() : settings(directory.filePath("settings.ini"), QSettings::IniFormat)
    {
        require(directory.isValid(), "Cannot create isolated image-location settings");
    }
    QString path(const QString& name) const { return directory.filePath(name); }
};

void candidate_order_and_explicit_override()
{
    Fixture fixture;
    const auto project = fixture.path("mapping");
    const auto cached = fixture.path("cached.exe"), environment = fixture.path("environment.exe");
    fixture.settings.setValue("images/by-sha256/" + fixture.hash, cached);
    const auto keys = fixture.settings.allKeys();
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, {}, environment),
          {cached, project + "/game.exe", environment}, "Implicit image priority changed");
    const auto explicit_path = fixture.path("manual.exe");
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, explicit_path, environment),
          {explicit_path}, "Explicit image did not exclude every fallback");
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, "relative-image.exe"),
          {QDir::current().absoluteFilePath("relative-image.exe")}, "Explicit relative image did not use the caller's working directory");
    require(fixture.settings.allKeys() == keys, "Candidate discovery changed settings");
    for (const auto& path : {cached, explicit_path, environment})
        require(!QFileInfo::exists(path), "Fixture unexpectedly created an executable");
}

void verified_identity_reuses_locations_across_project_copies()
{
    Fixture fixture;
    const auto first = fixture.path("first-mapping"), second = fixture.path("second-mapping");
    const auto image = fixture.path("inputs/original.exe"), replacement = fixture.path("moved/original.exe");
    fixture.settings.setValue("unrelated/preference", "keep");
    remember_verified_image_location(fixture.settings, fixture.hash.toUpper(), image);
    require(fixture.settings.value("images/by-sha256/" + fixture.hash).toString() == image, "Verified image was not indexed by normalized SHA-256");
    auto keys = fixture.settings.allKeys();
    keys.sort();
    require(keys == QStringList({"images/by-sha256/" + fixture.hash, "unrelated/preference"}),
            "Remembering an image wrote a key other than its SHA-256 entry");
    equal(image_location_candidates(fixture.settings, second, "game.exe", fixture.hash),
          {image, second + "/game.exe"}, "Copied mapping did not reuse its image identity");
    equal(image_location_candidates(fixture.settings, second, "game.exe", fixture.other_hash),
          {second + "/game.exe"}, "A different image identity reused the cached executable");
    remember_verified_image_location(fixture.settings, fixture.hash, replacement);
    equal(image_location_candidates(fixture.settings, first, "game.exe", fixture.hash),
          {replacement, first + "/game.exe"}, "The latest verified copy of an image was not offered first");
    require(fixture.settings.value("unrelated/preference").toString() == "keep", "Remembering an image changed unrelated settings");
}

void normalized_paths_deduplicate_without_opening_images()
{
    Fixture fixture;
    const auto project = fixture.path("mapping");
    const auto image = project + "/game.exe";
    fixture.settings.setValue("images/by-sha256/" + fixture.hash, project + "/unused/../game.exe");
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, {}, image),
          {image}, "Equivalent normalized candidates were not deduplicated");
#ifdef Q_OS_WIN
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, {}, image.toUpper()),
          {image}, "Windows case-equivalent candidates were repeated");
#else
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, {}, image.toUpper()),
          {image, image.toUpper()}, "Case-sensitive host paths were merged");
#endif
    const auto unknown = fixture.path("not-created.bin");
    equal(image_location_candidates(fixture.settings, {}, {}, {}, {}, unknown), {unknown},
          "The resolver filtered an unprobed candidate");
    require(!QFileInfo::exists(image) && !QFileInfo::exists(unknown), "Location helpers created an input file");
}

void safe_basename_and_invalid_settings()
{
    Fixture fixture;
    const auto project = fixture.path("mapping"), environment = fixture.path("fallback.exe");
    const QStringList invalid_names{{}, ".", "..", "../game.exe", "folder/game.exe", "folder\\game.exe",
        "C:game.exe", "game.exe.", "game.exe ", QString::fromLatin1("game\0tail", 9), "game\nname.exe"};
    for (const auto& name : invalid_names)
        equal(image_location_candidates(fixture.settings, project, name, fixture.hash, {}, environment),
              {environment}, "Non-basename image label escaped bounded discovery");
    equal(image_location_candidates(fixture.settings, project, "my game.exe", fixture.hash),
          {project + "/my game.exe"}, "A legitimate basename containing spaces was ignored");
    const auto unicode_name = QStringLiteral("\u0438\u0433\u0440\u0430.exe");
    equal(image_location_candidates(fixture.settings, project, unicode_name, fixture.hash),
          {project + '/' + unicode_name}, "Unicode basename was changed");
    fixture.settings.setValue("images/by-sha256/" + fixture.hash, QString::fromLatin1("bad\0path", 8));
    fixture.settings.setValue("images/by-sha256/not-a-digest", "unused.exe");
    equal(image_location_candidates(fixture.settings, project, "game.exe", "not-a-digest"),
          {project + "/game.exe"}, "Malformed settings became usable image candidates");
    equal(image_location_candidates(fixture.settings, project, "game.exe", fixture.hash),
          {project + "/game.exe"}, "A remembered path containing NUL became a candidate");
    const auto before = fixture.settings.allKeys();
    rejects([&] { remember_verified_image_location(fixture.settings, "invalid", environment); });
    rejects([&] { remember_verified_image_location(fixture.settings, fixture.hash, {}); });
    rejects([&] { (void)image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, "   "); });
    try { (void)image_location_candidates(fixture.settings, project, "game.exe", fixture.hash, "//?/C:/image.exe");
        throw std::runtime_error("Explicit device path was accepted");
    } catch (const std::invalid_argument& error) {
        require(std::string_view(error.what()).find("device") != std::string_view::npos,
            "Explicit path refusal hid the device-path reason");
    }
    require(fixture.settings.allKeys() == before, "Rejected image location changed settings");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"candidate_order_and_explicit_override", candidate_order_and_explicit_override},
        {"verified_identity_reuses_locations_across_project_copies", verified_identity_reuses_locations_across_project_copies},
        {"normalized_paths_deduplicate_without_opening_images", normalized_paths_deduplicate_without_opening_images},
        {"safe_basename_and_invalid_settings", safe_basename_and_invalid_settings},
    });
}
