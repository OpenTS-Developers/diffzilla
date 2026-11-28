#pragma once
#include "diffzilla/diff_settings.hpp"
#include "theme.hpp"
#include <QLabel>
#include <QLineEdit>
#include <algorithm>
namespace diffzilla::gui
{
inline QString settings_path_problem(const QString& value, DiffSettingsFile file)
{
    if (value.isEmpty())
        return {};
    try {
        settings_path(value.toUtf8().toStdString(), file);
        return {};
    } catch (const std::exception& error) {
        if (QStringView(value).contains(u'?') || QStringView(value).contains(u'<') ||
            QStringView(value).contains(u'>'))
            return "File and folder names cannot contain ?, < or >. Choose another path.";
        if (file == DiffSettingsFile::Shared && value.startsWith("//"))
            return "Network paths can only be saved on This machine.";
        return QString("This path is invalid. Choose a file or folder path.\nDetails: %1")
            .arg(QString::fromUtf8(error.what()));
    }
}

inline void set_input_problem(QLineEdit& field, QLabel& label, const QString& problem)
{
    field.setProperty("invalidInput", !problem.isEmpty());
    field.update();
    ui::set_text_tone(label, problem.isEmpty() ? ui::TextTone::Default : ui::TextTone::Error);
    label.setText(problem);
}

// New Shared choices stay portable. An existing full Shared path stays as written.
inline std::string settings_path_choice(std::string_view input, DiffSettingsFile file,
                                        const std::filesystem::path &base, std::string_view before, bool already_shared,
                                        std::string_view key)
{
    if (input.empty())
        return {};
    auto value = settings_path(input, file);
    if (file != DiffSettingsFile::Shared || (already_shared && value == before))
        return value;
    const auto native =
        std::filesystem::path(std::u8string(reinterpret_cast<const char8_t *>(value.data()), value.size()));
    if (!native.is_absolute())
        return value;
    auto resolved = resolve_settings_path(base, value).lexically_normal();
    const auto parent = base.lexically_normal();
#ifdef _WIN32
    auto a = resolved.root_name().native(), b = parent.root_name().native();
    for (auto &c : a)
        if (c >= L'A' && c <= L'Z')
            c += L'a' - L'A';
    for (auto &c : b)
        if (c >= L'A' && c <= L'Z')
            c += L'a' - L'A';
    if (a == b)
        resolved = parent.root_name() / resolved.root_directory() / resolved.relative_path();
#endif
    const auto relative = resolved.lexically_relative(parent);
    if (relative.empty() || std::ranges::find(relative, std::filesystem::path("..")) != relative.end())
        throw ValidationError("diff.toml: " + std::string(key) +
                              ": This folder can only be saved on This machine (.local/diff.toml). Choose a folder "
                              "inside the project for Shared.");
    const auto bytes = relative.generic_u8string();
    return {reinterpret_cast<const char *>(bytes.data()), bytes.size()};
}
} // namespace diffzilla::gui
