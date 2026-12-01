#include "settings_window.hpp"
#include "build_settings.hpp"
#include "build_input_history.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "image_locations.hpp"
#include "path_probe.hpp"
#include "settings_path_choice.hpp"
#include <QDesktopServices>
#include <QUrl>
#include "../diff_setting_presence.hpp"
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QSettings>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <set>
#include <tuple>
namespace diffzilla::gui
{
namespace
{
QString path_text(const std::filesystem::path &path)
{
    return display_path(QString::fromStdU16String(path.u16string()));
}
// A scroll area as tall as its text up to its maximum height, then scrolling. A plain scroll area asks for the same
// height whatever its contents, so one line got the full maximum.
class FittedScrollArea : public QScrollArea
{
public:
    using QScrollArea::QScrollArea;
    QSize sizeHint() const override
    {
        auto hint = QScrollArea::sizeHint();
        if (const auto *content = widget())
        {
            const int frame = 2 * frameWidth();
            const int height = content->hasHeightForWidth() ? content->heightForWidth(width() - frame)
                                                            : content->sizeHint().height();
            hint.setHeight(std::min(maximumHeight(), height + frame));
        }
        return hint;
    }
    QSize minimumSizeHint() const override
    {
        return {QScrollArea::minimumSizeHint().width(), sizeHint().height()};
    }

protected:
    void resizeEvent(QResizeEvent *event) override
    {
        QScrollArea::resizeEvent(event);
        // Wrapped text is taller when narrower.
        if (event->size().width() != event->oldSize().width())
            updateGeometry();
    }
};
QString settings_text(std::string_view value)
{
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}
std::string bytes(const QString &value)
{
    return value.toUtf8().toStdString();
}
void set_program_text(QLineEdit &field, const QString &value)
{
    field.setProperty("typedEligible", value.isEmpty());
    field.setProperty("programHistory", !value.isEmpty());
    field.setProperty("editedValue", {});
    field.setProperty("chosenHere", {});
    field.setText(value);
}
void track_input(QLineEdit &field, std::function<bool(const QString &)> from_file = {})
{
    field.setProperty("typedEligible", true);
    QObject::connect(&field, &QLineEdit::textEdited, &field, [&field, from_file](const QString &value) {
        const bool file_value = from_file && from_file(value);
        bool eligible = field.property("typedEligible").toBool();
        if (field.property("programHistory").toBool() || !eligible || (file_value && !value.isEmpty()))
        {
            const auto cursor = field.cursorPosition();
            const QSignalBlocker blocker(field);
            field.setText(value);
            field.setCursorPosition(cursor);
        }
        if (value.isEmpty())
            eligible = true;
        else if (file_value)
            eligible = false;
        field.setProperty("typedEligible", eligible);
        field.setProperty("programHistory", !eligible);
        field.setProperty("editedValue", eligible && !file_value ? QVariant(value) : QVariant{});
        field.setProperty("chosenHere", eligible && !file_value ? QVariant(value) : QVariant{});
    });
    QObject::connect(&field, &QLineEdit::textChanged, &field, [&field](const QString &value) {
        if (!field.property("editedValue").isValid() || field.property("editedValue").toString() != value)
        {
            field.setProperty("typedEligible", value.isEmpty());
            field.setProperty("programHistory", !value.isEmpty());
            field.setProperty("editedValue", {});
            field.setProperty("chosenHere", {});
        }
    });
}
QComboBox *destination(QWidget *parent, const QString &name, DiffSettingsFile file)
{
    auto *combo = new QComboBox(parent);
    combo->setObjectName(name);
    combo->addItems({"This machine (.local/diff.toml)", "Shared (diff.toml)"});
    combo->setCurrentIndex(file == DiffSettingsFile::Shared ? 1 : 0);
    return combo;
}
DiffSettingsFile destination(QComboBox *combo)
{
    return combo->currentIndex() ? DiffSettingsFile::Shared : DiffSettingsFile::ThisMachine;
}
// Where the value in use is set. OK and Apply change the project; Save writes the files.
QString provenance(DiffSettingsFile file)
{
    return file == DiffSettingsFile::Shared ? "Set in Shared (diff.toml)"
                                            : "Set on This machine (.local/diff.toml)";
}
// A value that is not set; with a draft waiting for it, where Apply or OK sets it.
QString unset_provenance(DiffSettingsFile file, bool draft)
{
    if (!draft)
        return "Not set";
    return file == DiffSettingsFile::Shared ? "Not set; Apply or OK sets it in Shared (diff.toml)"
                                            : "Not set; Apply or OK sets it in This machine (.local/diff.toml)";
}
// The footer for a path that cannot be applied. The rows of an object say which object they belong to.
QString check_path_text(const QString &label, const std::optional<QString> &object)
{
    return object ? QString("Check the path in %1 for %2.").arg(label, *object) : QString("Check the path in %1.").arg(label);
}
std::string origin_key(const std::vector<std::string> &key)
{
    std::string result;
    for (const auto &part : key)
    {
        if (!result.empty())
            result += '.';
        result += part;
    }
    return result;
}
std::string path_value(const DiffConfiguration &config, const std::vector<std::string> &key)
{
    if (key.size() == 1)
    {
        if (key[0] == "original")
            return config.original();
        if (key[0] == "source_root")
            return config.source_root();
        return config.rebuilt_root();
    }
    if (key[0] == "linked")
    {
        const auto &p = config.linked();
        if (key[1] == "image_path")
            return p.image_path;
        if (key[1] == "map_path")
            return p.map_path;
        if (key[1] == "inputs_path")
            return p.inputs_path;
        return p.resource_inputs_path;
    }
    if (key[0] == "build")
        return config.run_in();
    const auto found = config.units().find(key[1]);
    if (found == config.units().end())
        return {};
    return key[2] == "object_path"   ? found->second.object_path
           : key[2] == "source_path" ? found->second.source_path
                                     : found->second.type_pdb_path;
}
bool has_value(const DiffConfiguration &config, const std::vector<std::string> &key)
{
    // origin() defaults to Shared; an empty effective value has no destination yet.
    return !path_value(config, key).empty();
}
// What Apply or OK does to a path that is removed, given the settings after the removal: another file's value is used
// again, or nothing is left.
QString removal_text(const DiffConfiguration &after, const std::vector<std::string> &key)
{
    if (!has_value(after, key))
        return "Apply or OK clears the saved value.";
    return after.origin(origin_key(key)) == DiffSettingsFile::Shared ? "Apply or OK removes this machine's value."
                                                                      : "Apply or OK removes the Shared value.";
}
std::filesystem::path path_base(const DiffConfiguration &config, const QString &root, int parent)
{
    auto base = native_path(root);
    const auto &value = parent == 1 ? config.rebuilt_root() : config.source_root();
    if (parent && !value.empty())
        base = resolve_settings_path(base, value);
    return base;
}
std::vector<std::pair<StableId, QString>> setting_objects(const SessionInfo &info)
{
    std::vector<std::pair<StableId, QString>> result;
    for (const auto &module : info.module_summaries)
    {
        if (module.units.empty())
            result.emplace_back(module.id, module.object_path);
        else
        {
            result.insert(result.end(), module.units.begin(), module.units.end());
            if (info.object_settings && info.object_settings->keys.contains(module.id))
                result.emplace_back(module.id, module.object_path);
        }
    }
    return result;
}
bool criterion_value(const DiffConfiguration &c, std::string_view key)
{
    const auto &p = c.preferences();
    return key == "name"             ? p.name
           : key == "mapped_address" ? p.mapped_address
           : key == "data_value"     ? p.data_value
           : key == "addend"         ? p.addend
           : key == "storage"        ? p.storage
           : key == "type"           ? p.type
           : key == "enabled"        ? !c.mask_policy().enabled
                                     : p.relax_externals;
}
// Why This machine's values cannot be set now, and what to do.
QString local_blocked(const SessionInfo &info)
{
    return info.local_stale && info.diff_configuration.local_problem().empty()
        ? QString("This machine's settings changed on disk. Reload them before setting a value for this machine.")
        : QString("Fix .local/diff.toml before saving a value for this machine.");
}
// A row's state while This machine's file cannot be used: it could not be read, or it was read and changed on disk
// since. Short is the form beside a path that has a problem of its own.
QString local_unread_text(const SessionInfo &info, bool short_form = false)
{
    if (info.local_stale && info.diff_configuration.local_problem().empty())
        return short_form ? QString("Changed on disk; reload first")
                          : QString("Changed on disk (.local/diff.toml); reload first.");
    return short_form ? QString("Not read") : QString("Not read (.local/diff.toml).");
}
} // namespace
struct SettingsWindow::PathRow
{
    // What Apply or OK does with this row: save the typed value, or remove a saved one.
    enum class Draft
    {
        Typed,
        UseShared,
        Remove
    };
    QString name, label;
    std::vector<std::string> key;
    StableId object;
    int base = 0;
    bool folder = false, dirty = false, gone = false;
    Draft draft = Draft::Typed;
    QWidget *box = nullptr;
    QLineEdit *input;
    QComboBox *file;
    QLabel *status, *saved, *identity;
    QPushButton *apply, *use, *network, *remove = nullptr;
};
SettingsWindow::SettingsWindow(Session &session, QWidget *parent)
    : QDialog(parent), session_(session), message_(nullptr)
{
    probe_paths_ = false;
    setObjectName("settingsWindow");
    setWindowTitle("Settings");
    resize(960, 780);
    setModal(false);
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(ui::header_margins);
    outer->setSpacing(ui::spacing_group);
    auto* malformed = new SetupBanner("settingsMalformedFile", this);
    malformed->set_error(true);
    auto* open_file = new QPushButton("Open the file", malformed);
    malformed->add_button(open_file);
    connect(open_file, &QPushButton::clicked, this, [this, malformed] {
        QDesktopServices::openUrl(QUrl::fromLocalFile(QDir(session_.info().root).filePath(
            malformed->property("settingsFilePath").toString())));
    });
    auto* check_again = new QPushButton("Recheck file", malformed);
    malformed->add_button(check_again);
    connect(check_again, &QPushButton::clicked, this, [this] {
        session_.check_external_changes(true);
        refresh();
    });
    outer->addWidget(malformed);
    problems_ = new QLabel(this);
    problems_->setObjectName("settingsProblems");
    problems_->setWordWrap(true);
    problems_->setContentsMargins(ui::banner_margins);
    problems_->setTextFormat(Qt::PlainText);
    ui::set_text_tone(*problems_, ui::TextTone::Error);
    auto *problems_area = new FittedScrollArea(this);
    problems_area->setObjectName("settingsProblemsArea");
    problems_area->setWidgetResizable(true);
    problems_area->setMaximumHeight(ui::text_panel_height);
    problems_area->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    problems_area->setWidget(problems_);
    // The mapper's Reload, beside the problem it fixes.
    auto *problems_row = new QWidget(this);
    problems_row->setObjectName("settingsProblemsRow");
    auto *problems_layout = new QHBoxLayout(problems_row);
    problems_layout->setContentsMargins(ui::flush_margins);
    problems_layout->addWidget(problems_area, 1, Qt::AlignTop);
    auto *reload = new QPushButton("Reload…", problems_row);
    reload->setObjectName("settingsReload");
    reload->setToolTip("Reloads the saved project and This machine's settings. Changes not saved are lost.");
    problems_layout->addWidget(reload, 0, Qt::AlignTop);
    connect(reload, &QPushButton::clicked, this, [this] { reload_saved_project(session_, this); });
    outer->addWidget(problems_row);
    auto *bar = new QHBoxLayout;
    auto *refresh_button = new QPushButton("Check paths again", this);
    refresh_button->setObjectName("settingsRefresh");
    refresh_button->setToolTip("Checks again whether each path on this page exists.");
    bar->addWidget(refresh_button);
    auto *undo = new QPushButton("Undo", this);
    undo->setObjectName("settingsUndo");
    bar->addWidget(undo);
    auto *save = new QPushButton("Save", this);
    save->setObjectName("settingsSave");
    bar->addWidget(save);
    bar->addStretch();
    outer->addLayout(bar);
    connect(refresh_button, &QPushButton::clicked, this, &SettingsWindow::refresh);
    connect(undo, &QPushButton::clicked, &session_, &Session::undo);
    connect(save, &QPushButton::clicked, this, [this] { session_.save(); });
    auto *scroll = new QScrollArea(this);
    scroll->setObjectName("settingsBody");
    scroll->setWidgetResizable(true);
    outer->addWidget(scroll);
    auto *body = new QWidget(scroll);
    auto *layout = new QVBoxLayout(body);
    layout->setSpacing(ui::spacing_section);
    scroll->setWidget(body);
    const auto section = [&](const QString &title) {
        auto *box = new QGroupBox(title, body);
        auto *rows = new QVBoxLayout(box);
        rows->setSpacing(ui::spacing_row);
        layout->addWidget(box);
        return rows;
    };
    auto *original = section("Original Executable");
    add_path(*original, "Original Executable", "original", {"original"}, 0, false);
    auto *objects = section("Objects folder");
    add_path(*objects, "Objects folder", "objects_folder", {"rebuilt_root"}, 0, true);
    auto *linked = section("Linked exe");
    for (const auto &[label, key] : {std::pair{"Executable file", "image_path"},
                                     {"Linker map", "map_path"},
                                     {"Objects list (JSON)", "inputs_path"},
                                     {"Resources list (JSON)", "resource_inputs_path"}})
        add_path(*linked, label, key, {"linked", key}, 1, false);
    auto *library = section("Library paths");
    library_file_ =
        destination(this, "settingsLibraryFile", session_.info().diff_configuration.origin("library_paths"));
    auto* library_destination = new QHBoxLayout;
    library_destination->addWidget(library_file_);
    library_destination->addStretch();
    library->addLayout(library_destination);
    library_status_ = new QLabel(this);
    library_status_->setObjectName("settingsLibraryStatus");
    library_status_->setWordWrap(true);
    library_status_->setTextFormat(Qt::PlainText);
    library->addWidget(library_status_);
    libraries_ = new QListWidget(this);
    libraries_->setObjectName("settingsLibraries");
    set_empty_text(*libraries_, "No library paths. Add a .lib file or a folder.");
    libraries_->setTextElideMode(Qt::ElideMiddle);
    libraries_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    library->addWidget(libraries_);
    library_input_ = new QLineEdit(this);
    library_input_->setObjectName("settingsLibraryPath");
    track_input(*library_input_);
    library_input_->setPlaceholderText("File or folder");
    library->addWidget(library_input_);
    auto* library_problem = new QLabel(this);
    library_problem->setTextFormat(Qt::PlainText);
    library_problem->setWordWrap(true);
    library->addWidget(library_problem);
    auto *buttons = new QGridLayout;
    buttons->setSpacing(ui::spacing_row);
    library->addLayout(buttons);
    int button_number = 0;
    const auto button = [&](const char *label, const char *name, auto fn) {
        auto *b = new QPushButton(label, this);
        b->setObjectName(name);
        buttons->addWidget(b, button_number / 4, button_number % 4);
        ++button_number;
        connect(b, &QPushButton::clicked, this, fn);
    };
    button("Add", "settingsLibraryAdd", [this] {
        try
        {
            const auto value = settings_path(bytes(library_input_->text()), destination(library_file_));
            libraries_->addItem(settings_text(value));
            libraries_->item(libraries_->count() - 1)
                ->setData(Qt::UserRole + 1,
                          library_input_->property("chosenHere").toString() == library_input_->text());
            libraries_->setCurrentRow(libraries_->count() - 1);
            library_dirty_ = true;
            library_use_shared_ = false;
            refresh_libraries();
        }
        catch (const std::exception &error)
        {
            set_footer(settings_text(error.what()));
        }
    });
    button("Remove", "settingsLibraryRemove", [this] {
        delete libraries_->takeItem(libraries_->currentRow());
        library_dirty_ = true;
        library_use_shared_ = false;
        refresh_libraries();
    });
    for (const auto &[label, offset] : {std::pair{"Move up", -1}, {"Move down", 1}})
        button(label, offset < 0 ? "settingsLibraryUp" : "settingsLibraryDown", [this, offset] {
            const auto n = libraries_->currentRow();
            if (n < 0 || n + offset < 0 || n + offset >= libraries_->count())
                return;
            auto *item = libraries_->takeItem(n);
            libraries_->insertItem(n + offset, item);
            libraries_->setCurrentRow(n + offset);
            library_dirty_ = true;
            library_use_shared_ = false;
            refresh_libraries();
        });
    const auto choose_library = [this](bool folder) {
        const auto path =
            folder ? QFileDialog::getExistingDirectory(this, "Choose a library folder", session_.info().root)
                   : QFileDialog::getOpenFileName(this, "Choose a library file", session_.info().root);
        if (!path.isEmpty())
        {
            set_program_text(*library_input_, path);
            library_input_->setProperty("chosenHere", path);
        }
    };
    button("Choose file\u2026", "settingsLibraryBrowseFile",
           [choose_library] { choose_library(false); });
    button("Choose folder\u2026", "settingsLibraryBrowseFolder",
           [choose_library] { choose_library(true); });
    button("Apply", "settingsLibraryApply", [this] { apply_libraries(); });
    button("Use the Shared value", "settingsLibraryShared", [this] { stage_shared_libraries(); });
    button("Use it", "settingsLibraryUse", [this] {
        if (destination(library_file_) != DiffSettingsFile::ThisMachine)
            return;
        if (auto *item = libraries_->currentItem())
        {
            try
            {
                QSettings s;
                const auto value = item->data(Qt::UserRole).toString();
                remember_network_path(s, session_.info().root, value);
                remember_network_path(
                    s, session_.info().root,
                    path_text(resolve_settings_path(native_path(session_.info().root), bytes(value))));
                refresh();
            }
            catch (const std::exception &e)
            {
                set_footer(settings_text(e.what()));
            }
        }
    });
    auto* reload_library = new QPushButton("Reload list", this);
    reload_library->setObjectName("settingsLibraryReload");
    library_destination->insertWidget(1, reload_library);
    connect(reload_library, &QPushButton::clicked, this, [this] {
        library_dirty_ = false;
        library_use_shared_ = false;
        refresh_libraries();
    });
    const auto library_controls = [this, library_problem] {
        const auto problem = settings_path_problem(library_input_->text(), destination(library_file_));
        const bool unread = destination(library_file_) == DiffSettingsFile::ThisMachine && local_unread();
        auto* apply = findChild<QPushButton*>("settingsLibraryApply");
        apply->setEnabled(!session_.busy() && (!unread || library_use_shared_));
        apply->setToolTip(unread && !library_use_shared_ ? local_blocked(session_.info()) : QString{});
        set_input_problem(*library_input_, *library_problem, problem);
        library_problem->setVisible(!problem.isEmpty());
        findChild<QPushButton*>("settingsLibraryAdd")->setEnabled(!library_input_->text().isEmpty() && problem.isEmpty());
        const auto row = libraries_->currentRow();
        const auto chosen = row >= 0;
        for (const auto *name : {"settingsLibraryRemove", "settingsLibraryUp", "settingsLibraryDown"})
        {
            auto *button = findChild<QPushButton *>(name);
            button->setEnabled(
                chosen && (std::string_view(name) != "settingsLibraryUp" || row > 0) &&
                (std::string_view(name) != "settingsLibraryDown" || row + 1 < libraries_->count()));
            button->setToolTip("Choose a library path to remove it or change its order.");
        }
        auto *shared = findChild<QPushButton *>("settingsLibraryShared");
        shared->setEnabled(session_.info().diff_configuration.origin("library_paths") ==
                           DiffSettingsFile::ThisMachine);
        shared->setToolTip("Shows the Shared list here. Apply or OK removes this machine's list.");
        bool blocked = false;
        if (chosen)
        {
            QSettings s;
            try
            {
                const auto raw = libraries_->item(row)->data(Qt::UserRole).toString();
                blocked = !may_probe_network_path(
                    s, session_.info().root,
                    path_text(resolve_settings_path(native_path(session_.info().root), bytes(raw))));
            }
            catch (const std::exception &)
            {
            }
        }
        auto *use = findChild<QPushButton *>("settingsLibraryUse");
        use->setVisible(blocked);
        use->setEnabled(blocked && destination(library_file_) == DiffSettingsFile::ThisMachine);
        use->setToolTip("Choose This machine before using a network path.");
        auto *reload = findChild<QPushButton *>("settingsLibraryReload");
        reload->setEnabled(library_dirty_);
        reload->setToolTip("Discards edits to the list that have not been applied.");
    };
    connect(libraries_, &QListWidget::currentRowChanged, this, library_controls);
    connect(library_input_, &QLineEdit::textChanged, this, library_controls);
    connect(library_file_, &QComboBox::currentIndexChanged, this, [this, library_controls] {
        library_dirty_ = true;
        library_use_shared_ = false;
        library_controls();
    });
    refreshers_.push_back(library_controls);
    pending_.push_back([this]() -> std::optional<Commit> {
        if (!library_dirty_)
            return {};
        return library_commit();
    });
    discarders_.push_back([this] {
        library_dirty_ = false;
        library_use_shared_ = false;
        const QSignalBlocker blocker(library_input_);
        set_program_text(*library_input_, {});
    });
    auto *source = section("Source folder");
    add_path(*source, "Source folder", "source_folder", {"source_root"}, 0, true);
    auto *build_section = section("Build");
    auto *build_box = new QWidget(this);
    auto *build_rows = new QVBoxLayout(build_box);
    build_rows->setContentsMargins(ui::flush_margins);
    build_rows->setSpacing(ui::spacing_row);
    build_section->addWidget(build_box);
    build_rows->addWidget(new QLabel("Command", build_box));
    auto *build_command = new QLineEdit(build_box);
    build_command->setObjectName("settingsBuildCommand");
    build_command->setToolTip("Build checks this command line before running it.");
    track_input(*build_command,
                [this](const QString &value) { return build_input_history(session_.info().root).commands.contains(value); });
    build_command->setMaxLength(32001);
    build_command->setFont(ui::code_font());
    build_rows->addWidget(build_command);
    build_rows->addWidget(new QLabel("Run in", build_box));
    auto *build_directory_row = new QHBoxLayout;
    build_rows->addLayout(build_directory_row);
    auto *build_directory = new QLineEdit(build_box);
    build_directory->setObjectName("settingsBuildRunIn");
    track_input(*build_directory,
                [this](const QString &value) { return build_input_history(session_.info().root).directories.contains(value); });
    build_directory->setMaxLength(4096);
    build_directory->setPlaceholderText("Project folder");
    build_directory_row->addWidget(build_directory, 1);
    auto *build_browse = new QPushButton("Choose\u2026", build_box);
    build_browse->setObjectName("settingsBuildBrowse");
    build_directory_row->addWidget(build_browse);
    auto *build_resolved = new QLabel(build_box);
    build_resolved->setObjectName("settingsBuildResolved");
    build_resolved->setWordWrap(true);
    build_resolved->setTextFormat(Qt::PlainText);
    build_rows->addWidget(build_resolved);
    auto *build_saved = new QLabel(build_box);
    build_saved->setObjectName("settingsBuildSaved");
    build_rows->addWidget(build_saved);
    auto *build_controls = new QHBoxLayout;
    build_rows->addLayout(build_controls);
    auto *build_file = destination(build_box, "settingsBuildFile", DiffSettingsFile::ThisMachine);
    build_controls->addWidget(build_file);
    auto *build_apply = new QPushButton("Apply", build_box);
    build_apply->setObjectName("settingsBuildApply");
    build_controls->addWidget(build_apply);
    auto *build_shared = new QPushButton("Use the Shared value", build_box);
    build_shared->setObjectName("settingsBuildShared");
    build_controls->addWidget(build_shared);
    auto *build_use = new QPushButton("Use it", build_box);
    build_use->setObjectName("settingsBuildUse");
    build_controls->addWidget(build_use);
    const auto resolve_build = [this, build_box, build_command, build_directory, build_file, build_resolved,
                                build_saved, build_use, build_apply] {
        const auto problem = settings_path_problem(build_directory->text(), destination(build_file));
        const bool blocked = destination(build_file) == DiffSettingsFile::ThisMachine &&
            local_unread();
        build_apply->setEnabled(!session_.busy() && problem.isEmpty() && !blocked);
        build_apply->setToolTip(blocked ? local_blocked(session_.info()) : QString{});
        build_saved->show();
        {
            const auto &c = session_.info().diff_configuration;
            const auto directory_values = detail::diff_build_file_values(c, "run_in");
            const bool directory_is_set = !c.command().empty() &&
                std::ranges::any_of(directory_values, [&](const auto &entry) {
                    return entry.file == c.origin("build.run_in") && entry.text == c.run_in();
                });
            // Apply or OK sets a value only for a typed command, and a Run in only with it.
            const bool draft = build_box->property("dirty").toBool() && !build_command->text().isEmpty();
            const auto unset = [&](bool typed) {
                return blocked ? local_unread_text(session_.info()) : unset_provenance(destination(build_file), typed);
            };
            build_saved->setText("Command: " +
                                 (c.command().empty() ? unset(draft) : provenance(c.origin("build.command"))) +
                                 "\nRun in: " +
                                 (!directory_is_set ? unset(draft && !build_directory->text().isEmpty())
                                                    : provenance(c.origin("build.run_in"))));
            if (build_box->property("useShared").toBool())
                build_saved->setText("Apply or OK removes this machine's command and Run in.");
        }
        if (!problem.isEmpty() || build_directory->property("invalidInput").toBool())
            set_input_problem(*build_directory, *build_resolved, problem);
        if (!problem.isEmpty()) {
            const auto& config = session_.info().diff_configuration;
            const auto file = config.origin("build.run_in");
            const auto current = config.run_in().empty() ? QString(".") : settings_text(config.run_in());
            build_saved->setText(QString("In use: %1 (%2)").arg(current,
                file == DiffSettingsFile::Shared ? "Shared" : "This machine"));
            build_use->hide();
            return;
        }
        try
        {
            const auto value = build_directory->text();
            const auto path = resolve_settings_path(native_path(session_.info().root),
                                                    value.isEmpty() ? "." : bytes(value));
            QSettings settings;
            const bool blocked = !may_probe_network_path(settings, session_.info().root, path_text(path));
            build_use->setVisible(blocked);
            build_use->setEnabled(destination(build_file) == DiffSettingsFile::ThisMachine);
            if (blocked)
            {
                build_resolved->setText("Network path from the settings file. Use it to check this path.");
                return;
            }
            if (!probe_paths_) {
                if (build_box->property("dirty").toBool())
                    build_resolved->setText(path_text(path));
                return;
            }
            detail::note_path_probe(path);
            const QFileInfo folder(path_text(path));
            ui::set_text_tone(*build_resolved, folder.isDir() ? ui::TextTone::Default : ui::TextTone::Warning);
            if (!folder.isDir()) {
                build_resolved->setText(QString("%1 is not an available folder. Choose a folder to run the command in.")
                    .arg(QDir::toNativeSeparators(folder.filePath())));
                build_saved->hide();
            } else {
                build_resolved->setText(path_text(path) + " — found");
            }
        }
        catch (const std::exception &e)
        {
            build_resolved->setText(settings_text(e.what()));
        }
    };
    for (auto *field : {build_command, build_directory})
        connect(field, &QLineEdit::textChanged, this, [build_box, resolve_build] {
            build_box->setProperty("dirty", true);
            build_box->setProperty("useShared", false);
            resolve_build();
        });
    connect(build_file, &QComboBox::currentIndexChanged, this, [build_box, resolve_build] {
        build_box->setProperty("dirty", true);
        build_box->setProperty("useShared", false);
        resolve_build();
    });
    connect(build_browse, &QPushButton::clicked, this, [this, build_directory] {
        const auto path = QFileDialog::getExistingDirectory(this, "Choose Run in", session_.info().root);
        if (!path.isEmpty())
        {
            set_program_text(*build_directory, path);
            build_directory->setProperty("chosenHere", path);
        }
    });
    connect(build_use, &QPushButton::clicked, this, [this, build_directory, build_file, resolve_build] {
        try
        {
            if (destination(build_file) != DiffSettingsFile::ThisMachine)
                return;
            QSettings s;
            const auto value = build_directory->text();
            remember_network_path(s, session_.info().root, value);
            remember_network_path(
                s, session_.info().root,
                path_text(resolve_settings_path(native_path(session_.info().root), bytes(value))));
            refresh();
        }
        catch (const std::exception &e)
        {
            set_footer(settings_text(e.what()));
        }
    });
    const auto build_commit = [this, build_box, build_command, build_directory, build_file]() -> Commit {
        Commit commit;
        const auto command_draft = build_command->text(), directory_draft = build_directory->text();
        const auto file_index = build_file->currentIndex();
        const bool use_shared = build_box->property("useShared").toBool();
        const auto file = destination(build_file);
        if (!use_shared && !settings_path_problem(directory_draft, file).isEmpty())
            commit.problem = "Check the Run in folder.";
        else if (!use_shared && file == DiffSettingsFile::ThisMachine &&
                 local_unread())
            commit.problem = local_blocked(session_.info());
        const bool chosen = build_directory->property("chosenHere").toString() == directory_draft;
        commit.edit = [this, use_shared, file, command_draft, directory_draft, chosen](const DiffConfiguration &before) {
            if (use_shared)
            {
                auto result = with_diff_setting(before, {"build", "command"}, {}, DiffSettingsFile::ThisMachine);
                return with_diff_setting(result, {"build", "run_in"}, {}, DiffSettingsFile::ThisMachine);
            }
            auto c = before;
            const auto command = bytes(command_draft);
            if (QString::fromUtf8(command) != command_draft)
                throw std::invalid_argument("The command has a character that is not valid Unicode. Delete it and type it again.");
            if (!command.empty())
                build::validate_simple_command_text(command);
            const auto directory = settings_path_choice(
                bytes(directory_draft), file, native_path(session_.info().root), before.run_in(),
                before.origin("build.run_in") == DiffSettingsFile::Shared, "build.run_in");
            if (file == DiffSettingsFile::Shared)
            {
                c = with_diff_setting(c, {"build", "command"}, {}, DiffSettingsFile::ThisMachine);
                c = with_diff_setting(c, {"build", "run_in"}, {}, DiffSettingsFile::ThisMachine);
            }
            c = with_diff_setting(c, {"build", "command"},
                                  command.empty() ? DiffSettingValue{} : DiffSettingValue{command}, file);
            c = with_diff_setting(c, {"build", "run_in"},
                                  command.empty() || directory.empty() ? DiffSettingValue{}
                                                                       : DiffSettingValue{directory},
                                  file);
            if (file == DiffSettingsFile::ThisMachine && chosen)
                commit_effects_.push_back([this, directory_draft] {
                    QSettings s;
                    remember_network_path(s, session_.info().root, directory_draft);
                });
            return c;
        };
        commit.accepted = [build_box, build_command, build_directory, build_file, command_draft, directory_draft,
                           file_index, use_shared] {
            if (build_command->text() == command_draft && build_directory->text() == directory_draft &&
                build_file->currentIndex() == file_index &&
                build_box->property("useShared").toBool() == use_shared)
            {
                build_box->setProperty("dirty", false);
                build_box->setProperty("useShared", false);
            }
        };
        return commit;
    };
    connect(build_apply, &QPushButton::clicked, this, [this, build_commit] {
        const auto commit = build_commit();
        if (!commit.problem.isEmpty())
            return set_footer(commit.problem);
        change(commit.edit, commit.accepted);
    });
    connect(build_shared, &QPushButton::clicked, this,
            [this, build_box, build_command, build_directory, build_file] {
                try
                {
                    auto preview = with_diff_setting(session_.info().diff_configuration, {"build", "command"}, {},
                                                     DiffSettingsFile::ThisMachine);
                    preview = with_diff_setting(preview, {"build", "run_in"}, {}, DiffSettingsFile::ThisMachine);
                    {
                        const QSignalBlocker a(build_command), b(build_directory), d(build_file);
                        set_program_text(*build_command, settings_text(preview.command()));
                        set_program_text(*build_directory, settings_text(preview.run_in()));
                        build_directory->setProperty("chosenHere", {});
                        build_file->setCurrentIndex(1);
                    }
                    build_box->setProperty("dirty", true);
                    build_box->setProperty("useShared", true);
                    refresh_metadata();
                }
                catch (const std::exception &e)
                {
                    set_footer(settings_text(e.what()));
                }
            });
    pending_.push_back([build_box, build_commit]() -> std::optional<Commit> {
        if (!build_box->property("dirty").toBool())
            return {};
        return build_commit();
    });
    discarders_.push_back([build_box] {
        build_box->setProperty("dirty", false);
        build_box->setProperty("useShared", false);
    });
    build_shared->setToolTip("Shows the Shared command and Run in here. Apply or OK removes this machine's values.");
    refreshers_.push_back([this, build_box, build_command, build_directory, build_file, build_saved,
                           build_apply, build_shared, resolve_build] {
        const auto &c = session_.info().diff_configuration;
        build_apply->setEnabled(!session_.busy());
        build_shared->setEnabled(!session_.busy() &&
                                 (c.origin("build.command") == DiffSettingsFile::ThisMachine ||
                                  c.origin("build.run_in") == DiffSettingsFile::ThisMachine));
        if (!build_box->property("dirty").toBool())
        {
            const QSignalBlocker a(build_command), b(build_directory), d(build_file);
            set_program_text(*build_command, settings_text(c.command()));
            set_program_text(*build_directory, settings_text(c.run_in()));
            build_directory->setProperty("chosenHere", {});
            build_file->setCurrentIndex(
                !c.command().empty() && c.origin("build.command") == DiffSettingsFile::Shared ? 1 : 0);
        }
        resolve_build();
    });
    auto *object_body = new QWidget(body);
    object_rows_ = new QVBoxLayout(object_body);
    layout->addWidget(
        make_disclosure("Objects read from elsewhere", "settingsObjectsDisclosure", *object_body, body));
    layout->addWidget(object_body);
    auto* object_hint = new QLabel("If an object is outside the objects folder, choose it here and set the paths to its object and source files.", object_body);
    object_hint->setWordWrap(true);
    object_rows_->addWidget(object_hint);
    auto *object_controls = new QHBoxLayout;
    object_rows_->addLayout(object_controls);
    auto *object_choice = new QComboBox(object_body);
    object_choice->setObjectName("settingsObjectChoice");
    object_choice->setPlaceholderText("No objects in the mapping");
    object_controls->addWidget(new QLabel("Object", object_body));
    object_controls->addWidget(object_choice, 1);
    auto *add_object = new QPushButton("Add paths for this object", object_body);
    add_object->setObjectName("settingsObjectAdd");
    object_controls->addWidget(add_object);
    connect(object_choice, &QComboBox::currentIndexChanged, add_object,
            [add_object](int index) { add_object->setEnabled(index >= 0); });
    add_object->setEnabled(object_choice->currentIndex() >= 0);
    connect(add_object, &QPushButton::clicked, this, [this, object_choice] {
        const auto id = object_choice->currentData().toString().toStdString();
        const auto path = object_path(id);
        if (!path)
            return;
        if (!session_.info().object_settings || !session_.info().object_settings->keys.contains(id))
        {
            try
            {
                // Checked now so a problem shows at once; the entry itself waits for Apply or OK.
                (void)with_diff_object_entry(session_.info().diff_configuration, bytes(*path),
                                             DiffSettingsFile::ThisMachine);
            }
            catch (const std::exception &e)
            {
                set_footer(settings_text(e.what()));
                return;
            }
            pending_objects_.insert(id);
        }
        const auto name = QString::fromStdString(id) + "_object_path";
        if (!findChild<QLineEdit *>("settings_" + name))
            for (const auto &[label, key, base] : {std::tuple{"Object file", "object_path", 1},
                                                   {"Source file", "source_path", 2},
                                                   {"Type PDB", "type_pdb_path", 1}})
                add_path(*object_rows_, label, QString::fromStdString(id) + "_" + key,
                         {"units", object_settings_path_key(bytes(*path)), key}, base, false, id);
        findChild<QLineEdit *>("settings_" + name)->setFocus();
    });
    add_object->setToolTip("Shows path rows for this object. Apply or OK adds them to the settings.");
    auto *comparison = section("Comparison defaults");
    for (const auto &[label, key] : {std::pair{"Relocation target name", "name"},
                                     {"Mapped address", "mapped_address"},
                                     {"Data value", "data_value"},
                                     {"Addend", "addend"},
                                     {"Section", "storage"},
                                     {"Relocation type", "type"},
                                     {"Relax externals", "relax_externals"},
                                     {"Ignore masks", "enabled"}})
    {
        const std::vector<std::string> setting{std::string(key) == "enabled" ? "masks" : "criteria", key};
        auto *row = new QHBoxLayout;
        comparison->addLayout(row);
        auto *check = new QCheckBox(label, this);
        check->setObjectName(QString("settingsCriterion_%1").arg(key));
        row->addWidget(check);
        check->setChecked(criterion_value(session_.info().diff_configuration, key));
        auto *file = destination(this, QString("settingsCriterionFile_%1").arg(key),
                                 session_.info().diff_configuration.origin(origin_key(setting)));
        row->addWidget(file);
        auto *apply = new QPushButton("Apply", this);
        apply->setObjectName(QString("settingsCriterionApply_%1").arg(key));
        row->addWidget(apply);
        // Shown while Use the Shared value waits for Apply or OK.
        auto *pending = new QLabel("Apply or OK removes this machine's value.", this);
        pending->setObjectName(QString("settingsCriterionPending_%1").arg(key));
        pending->hide();
        connect(check, &QCheckBox::clicked, this, [check, pending] {
            check->setProperty("settingsDirty", true);
            check->setProperty("useShared", false);
            pending->hide();
        });
        connect(file, &QComboBox::currentIndexChanged, this, [check, pending] {
            check->setProperty("settingsDirty", true);
            check->setProperty("useShared", false);
            pending->hide();
        });
        const auto commit = [setting, check, file, pending]() -> Commit {
            Commit result;
            const bool use_shared = check->property("useShared").toBool(), value = check->isChecked();
            const auto target = destination(file);
            const auto file_index = file->currentIndex();
            result.edit = [setting, use_shared, value, target](const DiffConfiguration &c) {
                if (use_shared)
                    return with_diff_setting(c, setting, {}, DiffSettingsFile::ThisMachine);
                auto next = c;
                if (target == DiffSettingsFile::Shared)
                    next = with_diff_setting(next, setting, {}, DiffSettingsFile::ThisMachine);
                return with_diff_setting(next, setting, setting.front() == "masks" ? !value : value, target);
            };
            result.accepted = [check, file, pending, use_shared, value, file_index] {
                if (check->isChecked() == value && file->currentIndex() == file_index &&
                    check->property("useShared").toBool() == use_shared)
                {
                    check->setProperty("settingsDirty", false);
                    check->setProperty("useShared", false);
                    pending->hide();
                }
            };
            return result;
        };
        connect(apply, &QPushButton::clicked, this, [this, commit] {
            const auto c = commit();
            change(c.edit, c.accepted);
        });
        auto *use = new QPushButton("Use the Shared value", this);
        use->setObjectName(QString("settingsCriterionShared_%1").arg(key));
        use->setToolTip("Shows the Shared value here. Apply or OK removes this machine's value.");
        row->addWidget(use);
        row->addWidget(pending);
        connect(use, &QPushButton::clicked, this, [this, setting, check, file, pending, key = std::string(key)] {
            try
            {
                const auto preview =
                    with_diff_setting(session_.info().diff_configuration, setting, {}, DiffSettingsFile::ThisMachine);
                const QSignalBlocker a(check), b(file);
                check->setChecked(criterion_value(preview, key));
                file->setCurrentIndex(1);
                check->setProperty("settingsDirty", true);
                check->setProperty("useShared", true);
                pending->show();
            }
            catch (const std::exception &e)
            {
                set_footer(settings_text(e.what()));
            }
        });
        pending_.push_back([check, commit]() -> std::optional<Commit> {
            if (!check->property("settingsDirty").toBool())
                return {};
            return commit();
        });
        discarders_.push_back([check, pending] {
            check->setProperty("settingsDirty", false);
            check->setProperty("useShared", false);
            pending->hide();
        });
        refreshers_.push_back([this, check, file, apply, use, setting, key = std::string(key)] {
            apply->setEnabled(!session_.busy());
            use->setEnabled(!session_.busy() && session_.info().diff_configuration.origin(origin_key(setting)) == DiffSettingsFile::ThisMachine);
            if (check->property("settingsDirty").toBool())
                return;
            const auto &c = session_.info().diff_configuration;
            const QSignalBlocker a(check), b(file);
            check->setChecked(criterion_value(c, key));
            file->setCurrentIndex(c.origin(origin_key(setting)) == DiffSettingsFile::Shared ? 1 : 0);
        });
    }
    auto *padding_row = new QHBoxLayout;
    comparison->addLayout(padding_row);
    auto *padding = add_padding_choice(*padding_row, this, "settingsPadding");
    auto *padding_file =
        destination(this, "settingsPaddingFile", session_.info().diff_configuration.origin("padding"));
    padding_row->addWidget(padding_file);
    auto *padding_apply = new QPushButton("Apply", this);
    padding_apply->setObjectName("settingsPaddingApply");
    padding_row->addWidget(padding_apply);
    auto *padding_shared = new QPushButton("Use the Shared value", this);
    padding_shared->setObjectName("settingsPaddingShared");
    padding_shared->setToolTip("Shows the Shared value here. Apply or OK removes this machine's value.");
    padding_row->addWidget(padding_shared);
    // Shown while Use the Shared value waits for Apply or OK.
    auto *padding_pending = new QLabel("Apply or OK removes this machine's value.", this);
    padding_pending->setObjectName("settingsPaddingPending");
    padding_pending->hide();
    padding_row->addWidget(padding_pending);
    auto* padding_problem = new QLabel(this);
    padding_problem->setWordWrap(true);
    padding_problem->setTextFormat(Qt::PlainText);
    ui::set_text_tone(*padding_problem, ui::TextTone::Warning);
    comparison->addWidget(padding_problem);
    for (auto *combo : {padding, padding_file})
        connect(combo, &QComboBox::currentIndexChanged, this, [padding, padding_pending] {
            padding->setProperty("dirty", true);
            padding->setProperty("useShared", false);
            padding_pending->hide();
        });
    const auto padding_commit = [padding, padding_file, padding_pending]() -> Commit {
        Commit result;
        const bool use_shared = padding->property("useShared").toBool();
        const auto value = bytes(padding->currentData().toString());
        const auto target = destination(padding_file);
        const auto index = padding->currentIndex(), file_index = padding_file->currentIndex();
        result.edit = [use_shared, value, target](const DiffConfiguration &c) {
            if (use_shared)
                return with_diff_setting(c, {"padding"}, {}, DiffSettingsFile::ThisMachine);
            auto next = c;
            if (target == DiffSettingsFile::Shared)
                next = with_diff_setting(next, {"padding"}, {}, DiffSettingsFile::ThisMachine);
            return with_diff_setting(next, {"padding"}, value, target);
        };
        result.accepted = [padding, padding_file, padding_pending, use_shared, index, file_index] {
            if (padding->currentIndex() == index && padding_file->currentIndex() == file_index &&
                padding->property("useShared").toBool() == use_shared)
            {
                padding->setProperty("dirty", false);
                padding->setProperty("useShared", false);
                padding_pending->hide();
            }
        };
        return result;
    };
    connect(padding_apply, &QPushButton::clicked, this, [this, padding_commit] {
        const auto c = padding_commit();
        change(c.edit, c.accepted);
    });
    connect(padding_shared, &QPushButton::clicked, this, [this, padding, padding_file, padding_pending] {
        try
        {
            const auto preview =
                with_diff_setting(session_.info().diff_configuration, {"padding"}, {}, DiffSettingsFile::ThisMachine);
            const QSignalBlocker a(padding), b(padding_file);
            padding->setCurrentIndex(padding->findData(settings_text(preview.preferences().padding)));
            padding_file->setCurrentIndex(1);
            padding->setProperty("dirty", true);
            padding->setProperty("useShared", true);
            padding_pending->show();
        }
        catch (const std::exception &e)
        {
            set_footer(settings_text(e.what()));
        }
    });
    pending_.push_back([padding, padding_commit]() -> std::optional<Commit> {
        if (!padding->property("dirty").toBool())
            return {};
        return padding_commit();
    });
    discarders_.push_back([padding, padding_pending] {
        padding->setProperty("dirty", false);
        padding->setProperty("useShared", false);
        padding_pending->hide();
    });
    refreshers_.push_back([this, padding, padding_file, padding_apply, padding_shared, padding_problem] {
        const auto &c = session_.info().diff_configuration;
        const auto rejected_padding = std::ranges::any_of(c.problems(), [](const auto& problem) {
            return problem.code == DiffSettingsProblemCode::InvalidPadding;
        });
        padding_problem->setText("The saved padding choice is invalid. Choose a padding policy to use.");
        padding_problem->setVisible(rejected_padding);
        padding_apply->setEnabled(!session_.busy());
        padding_shared->setEnabled(!session_.busy() && c.origin("padding") == DiffSettingsFile::ThisMachine);
        if (!padding->property("dirty").toBool())
        {
            const QSignalBlocker a(padding), b(padding_file);
            padding->setCurrentIndex(padding->findData(settings_text(c.preferences().padding)));
            padding_file->setCurrentIndex(c.origin("padding") == DiffSettingsFile::Shared ? 1 : 0);
        }
    });
    message_ = new QLabel(this);
    message_->setTextFormat(Qt::PlainText);
    message_->setWordWrap(true);
    message_->setObjectName("settingsMessage");
    ui::set_text_tone(*message_, ui::TextTone::Warning);
    outer->addWidget(message_);
    auto *closing = new QHBoxLayout;
    closing->addStretch();
    auto *ok = new QPushButton("OK", this);
    ok->setObjectName("settingsOk");
    ok->setAutoDefault(false);
    ok->setToolTip("Applies every change on this page and closes Settings. Save writes the changes to the files.");
    closing->addWidget(ok);
    auto *cancel = new QPushButton("Cancel", this);
    cancel->setObjectName("settingsCancel");
    cancel->setAutoDefault(false);
    cancel->setToolTip("Closes Settings and discards every change that was not applied.");
    closing->addWidget(cancel);
    outer->addLayout(closing);
    connect(ok, &QPushButton::clicked, this, [this] { apply_all(true); });
    connect(cancel, &QPushButton::clicked, this, &SettingsWindow::discard_and_close);
    connect(&session_, &Session::errorOccurred, this, [this](const QString &error) {
        accepted_ = {};
        accepted_effects_.clear();
        pending_digest_.clear();
        ok_in_flight_ = false;
        set_footer(error);
    });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (accepted_ && session_.info().generation > pending_generation_ &&
            session_.info().diff_configuration.digest() == pending_digest_)
        {
            auto accepted = std::move(accepted_);
            pending_digest_.clear();
            for (const auto &effect : std::exchange(accepted_effects_, {}))
                effect();
            accepted();
        }
        refresh_metadata();
    });
    connect(&session_, &Session::externalChangeChanged, this, &SettingsWindow::refresh_metadata);
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        refresh_metadata();
        // The session answers a change after it is no longer busy: accepted by then, or never.
        if (!busy && (accepted_ || ok_in_flight_))
            QTimer::singleShot(0, this, [this] { forget_unanswered_change(); });
    });
    // Reloading the saved project discards the changes that wait here, as the Reload question says.
    connect(&session_, &Session::reloaded, this, &SettingsWindow::discard);
    refresh_metadata();
    constructing_ = false;
    probe_paths_ = false;
}
void SettingsWindow::add_path(QVBoxLayout &layout, QString label, QString name, std::vector<std::string> key,
                              int base, bool folder, StableId object)
{
    auto row = std::make_shared<PathRow>();
    row->name = name;
    row->label = label;
    row->key = std::move(key);
    row->base = base;
    row->folder = folder;
    row->object = std::move(object);
    auto *box = new QWidget(this);
    row->box = box;
    auto *rows = new QVBoxLayout(box);
    rows->setContentsMargins(ui::compact_margins);
    rows->setSpacing(ui::spacing_row);
    layout.addWidget(box);
    row->identity = new QLabel(label, box);
    row->identity->setTextFormat(Qt::PlainText);
    rows->addWidget(row->identity);
    row->identity->setVisible(name != "original" && name != "objects_folder" && name != "source_folder");
    auto *input = new QHBoxLayout;
    rows->addLayout(input);
    row->input = new QLineEdit(box);
    row->input->setObjectName("settings_" + name);
    row->input->setAccessibleName(label);
    track_input(*row->input);
    row->input->setMaxLength(4096);
    row->input->setPlaceholderText(name == "source_folder" ? "Project folder" : "Not set");
    input->addWidget(row->input, 1);
    auto *browse_button = new QPushButton("Choose\u2026", box);
    browse_button->setObjectName("settingsBrowse_" + name);
    input->addWidget(browse_button);
    connect(browse_button, &QPushButton::clicked, this, [this, row] { browse(*row); });
    row->status = new QLabel(box);
    row->status->setTextFormat(Qt::PlainText);
    row->status->setWordWrap(true);
    row->status->setObjectName("settingsResolved_" + name);
    rows->addWidget(row->status);
    row->saved = new QLabel(box);
    row->saved->setObjectName("settingsSaved_" + name);
    rows->addWidget(row->saved);
    auto *controls = new QHBoxLayout;
    rows->addLayout(controls);
    const auto &c = session_.info().diff_configuration;
    row->file =
        destination(box, "settingsFile_" + name,
                    has_value(c, row->key) ? c.origin(origin_key(row->key)) : DiffSettingsFile::ThisMachine);
    controls->addWidget(row->file);
    row->apply = new QPushButton("Apply", box);
    row->apply->setObjectName("settingsApply_" + name);
    controls->addWidget(row->apply);
    row->use = new QPushButton("Use the Shared value", box);
    row->use->setObjectName("settingsShared_" + name);
    controls->addWidget(row->use);
    if (!row->object.empty())
    {
        auto *remove = new QPushButton("Remove", box);
        row->remove = remove;
        remove->setObjectName("settingsRemove_" + name);
        controls->addWidget(remove);
        remove->setToolTip("Clears this value here. Apply or OK removes it from the settings.");
        connect(remove, &QPushButton::clicked, this, [this, row] { stage_path(*row, false); });
    }
    auto *use = new QPushButton("Use it", box);
    row->network = use;
    use->setObjectName("settingsUse_" + name);
    controls->addWidget(use);
    connect(use, &QPushButton::clicked, this, [this, row] {
        try
        {
            if (destination(row->file) != DiffSettingsFile::ThisMachine)
                return;
            QSettings s;
            remember_network_path(s, session_.info().root, row->input->text());
            remember_network_path(
                s, session_.info().root,
                path_text(resolve_settings_path(
                    path_base(session_.info().diff_configuration, session_.info().root, row->base),
                    bytes(row->input->text()))));
            refresh();
        }
        catch (const std::exception &e)
        {
            set_footer(settings_text(e.what()));
        }
    });
    connect(row->input, &QLineEdit::textChanged, this, [this, row] {
        row->dirty = true;
        row->draft = PathRow::Draft::Typed;
        refresh_path(*row);
    });
    connect(row->file, &QComboBox::currentIndexChanged, this, [this, row] {
        row->dirty = true;
        row->draft = PathRow::Draft::Typed;
        refresh_path(*row);
    });
    connect(row->apply, &QPushButton::clicked, this, [this, row] { apply_path(row); });
    connect(row->use, &QPushButton::clicked, this, [this, row] { stage_path(*row, true); });
    paths_.push_back(row);
    refresh_path(*row);
}
bool SettingsWindow::change(const std::function<DiffConfiguration(const DiffConfiguration &)> &edit,
                            std::function<void()> accepted)
{
    if (session_.busy() || !session_.info().loaded)
        return false;
    commit_effects_.clear();
    try
    {
        const auto c = edit(session_.info().diff_configuration);
        // The network paths chosen on this page are approved only once the project accepted the whole change.
        auto effects = std::exchange(commit_effects_, {});
        if (c == session_.info().diff_configuration)
        {
            for (const auto &effect : effects)
                effect();
            if (accepted)
                accepted();
            refresh_metadata();
            return false;
        }
        pending_digest_ = c.digest();
        pending_generation_ = session_.info().generation;
        accepted_ = std::move(accepted);
        accepted_effects_ = std::move(effects);
        session_.update_diff_configuration(c, session_.info().generation);
        set_footer({});
        return true;
    }
    catch (const std::exception &e)
    {
        commit_effects_.clear();
        set_footer(settings_text(e.what()));
        return false;
    }
}
void SettingsWindow::forget_unanswered_change()
{
    // The project answered the change this page sent, or dropped it, without accepting it: nothing waits for it now.
    if (session_.busy() || (!accepted_ && !ok_in_flight_))
        return;
    accepted_ = {};
    accepted_effects_.clear();
    pending_digest_.clear();
    ok_in_flight_ = false;
}
void SettingsWindow::refresh_path(PathRow &row)
{
    ui::set_text_tone(*row.status, ui::TextTone::Default);
    const auto &c = session_.info().diff_configuration;
    if (!row.object.empty())
    {
        const auto path = object_path(row.object);
        row.gone = !path;
        if (!row.gone)
        {
            auto key = object_settings_path_key(bytes(*path));
            if (session_.info().object_settings)
            {
                const auto found = session_.info().object_settings->keys.find(row.object);
                if (found != session_.info().object_settings->keys.end())
                    key = found->second;
            }
            row.key[1] = key;
            row.identity->setText(*path + " · " + row.label);
        }
    }
    if (!row.dirty)
    {
        const QSignalBlocker blocker(row.file);
        set_program_text(*row.input, settings_text(path_value(c, row.key)));
        row.dirty = false;
        row.draft = PathRow::Draft::Typed;
        row.input->setProperty("chosenHere", {});
        row.file->setCurrentIndex(
            has_value(c, row.key) && c.origin(origin_key(row.key)) == DiffSettingsFile::Shared ? 1 : 0);
    }
    row.saved->setText(has_value(c, row.key)
                           ? provenance(c.origin(origin_key(row.key)))
                           : unset_provenance(destination(row.file), row.dirty && row.draft == PathRow::Draft::Typed &&
                                                                         !row.input->text().isEmpty()));
    if (!has_value(c, row.key) && local_unread())
        row.saved->setText(local_unread_text(session_.info()));
    const bool typed = row.draft == PathRow::Draft::Typed;
    // What removing this row's value from a file leaves; for Shared, This machine's value goes too, as Apply does. A
    // removal that changes nothing leaves the row's text as it is.
    const auto removed = [&](DiffSettingsFile file, bool both) {
        try
        {
            auto after = c;
            if (both && file == DiffSettingsFile::Shared)
                after = with_diff_setting(after, row.key, {}, DiffSettingsFile::ThisMachine);
            after = with_diff_setting(after, row.key, {}, file);
            return after == c ? row.saved->text() : removal_text(after, row.key);
        }
        catch (const std::exception &)
        {
            return removal_text({}, row.key);
        }
    };
    if (row.dirty && !typed)
        row.saved->setText(row.draft == PathRow::Draft::UseShared ? removed(DiffSettingsFile::ThisMachine, false)
                                                                   : removed(destination(row.file), false));
    row.apply->setEnabled(!session_.busy() && !row.gone);
    if (row.remove)
        row.remove->setEnabled(!session_.busy() && !row.gone);
    row.use->setEnabled(!session_.busy() && !row.gone &&
                        c.origin(origin_key(row.key)) == DiffSettingsFile::ThisMachine);
    row.use->setToolTip(!has_value(c, row.key) ? "No value is set."
                        : row.use->isEnabled()
                            ? "Shows the Shared value here. Apply or OK removes this machine's value."
                            : "This value already uses Shared.");
    row.network->hide();
    const auto problem = settings_path_problem(row.input->text(), destination(row.file));
    row.saved->show();
    if (!problem.isEmpty() || row.input->property("invalidInput").toBool())
        set_input_problem(*row.input, *row.status, problem);
    if (typed && destination(row.file) == DiffSettingsFile::ThisMachine && local_unread()) {
        row.apply->setEnabled(false);
        row.apply->setToolTip(local_blocked(session_.info()));
    }
    if (!problem.isEmpty()) {
        row.apply->setEnabled(false);
        const auto used = settings_text(path_value(c, row.key));
        row.saved->setText(local_unread() ? local_unread_text(session_.info(), true)
            : used.isEmpty() ? QString("Nothing saved yet.")
                             : QString("In use: %1 (%2)").arg(used, c.origin(origin_key(row.key)) == DiffSettingsFile::Shared ? "Shared" : "This machine"));
        if (message_ && (message_->text().isEmpty() || footer_path_))
            set_footer(check_path_text(row.label, row.object.empty() ? std::nullopt : object_path(row.object)), &row);
        return;
    }
    if (message_ && footer_path_ == &row)
        set_footer({});
    try
    {
        const auto base = path_base(c, session_.info().root, row.base);
        auto value = bytes(row.input->text());
        const bool project_source = row.name == "source_folder" && value.empty();
        if (value.empty())
        {
            if (row.name != "source_folder")
            {
                row.status->setText("Not set");
                if (typed && row.dirty && has_value(c, row.key) && row.apply->isEnabled())
                    row.saved->setText(removed(destination(row.file), true));
                // The status line already says "Not set".
                row.saved->setVisible(row.saved->text() != "Not set");
                return;
            }
            value = ".";
        }
        const auto path = resolve_settings_path(base, value);
        if (project_source) {
            row.saved->hide();
            row.status->setText(QString("Uses the project folder (%1).").arg(QDir::toNativeSeparators(path_text(path))));
            return;
        }
        QSettings settings;
        const auto normalized = settings_text(settings_path(value, DiffSettingsFile::ThisMachine));
        if (!may_probe_network_path(settings, session_.info().root, path_text(path)))
        {
            row.network->show();
            row.network->setEnabled(destination(row.file) == DiffSettingsFile::ThisMachine);
            row.network->setToolTip("Choose This machine before using a network path.");
            row.status->setText("Network path from the settings file. Use it to check this path.");
            return;
        }
        if (!probe_paths_)
        {
            if (row.dirty)
                row.status->setText(path_text(path));
            return;
        }
        detail::note_path_probe(path);
        const QFileInfo resolved(path_text(path));
        const auto found = resolved.exists();
        const QString portability = destination(row.file) == DiffSettingsFile::Shared && path.is_absolute() &&
            native_path(normalized).is_absolute() ? "\nOther people may not have this path." : QString{};
        if (row.name == "objects_folder" && !resolved.isDir()) {
            ui::set_text_tone(*row.status, ui::TextTone::Warning);
            row.status->setText(QString(found ? "%1 is a file. Choose an objects folder."
                                              : "%1 does not exist. Choose an existing folder or create it.")
                .arg(QDir::toNativeSeparators(path_text(path))) + portability);
            row.saved->hide();
            if (message_ && (message_->text().isEmpty() || footer_path_))
                set_footer("Check the path in Objects folder.", &row);
            return;
        }
        ui::set_text_tone(*row.status, ui::TextTone::Default);
        row.status->setText(path_text(path) + (found ? " — found" : " — not found") + portability);
    }
    catch (const std::exception &e)
    {
        row.status->setText(settings_text(e.what()));
    }
}
SettingsWindow::Commit SettingsWindow::path_commit(const std::shared_ptr<PathRow> &shared_row)
{
    auto &row = *shared_row;
    Commit commit;
    const auto kind = row.draft;
    const auto draft = row.input->text();
    const auto file_index = row.file->currentIndex();
    const auto file = destination(row.file);
    if (kind == PathRow::Draft::Typed)
    {
        if (!settings_path_problem(draft, file).isEmpty())
        {
            commit.problem =
                check_path_text(row.label, row.object.empty() ? std::nullopt : object_path(row.object));
            // The row clears this message once its path is corrected.
            commit.row = &row;
        }
        else if (file == DiffSettingsFile::ThisMachine && local_unread())
            commit.problem = local_blocked(session_.info());
    }
    std::optional<QString> entry;
    if (!row.object.empty() && pending_objects_.contains(row.object))
        entry = object_path(row.object);
    const bool chosen = row.input->property("chosenHere").toString() == draft;
    const auto key = row.key;
    const auto base = row.base;
    commit.edit = [this, kind, draft, file, entry, chosen, key, base](const DiffConfiguration &config) {
        auto c = config;
        if (entry)
            c = with_diff_object_entry(c, bytes(*entry), DiffSettingsFile::ThisMachine);
        if (kind == PathRow::Draft::UseShared)
            return with_diff_setting(c, key, {}, DiffSettingsFile::ThisMachine);
        if (kind == PathRow::Draft::Remove)
            return with_diff_setting(c, key, {}, file);
        const auto value = settings_path_choice(bytes(draft), file, path_base(c, session_.info().root, base),
                                                path_value(c, key),
                                                c.origin(origin_key(key)) == DiffSettingsFile::Shared,
                                                origin_key(key));
        if (file == DiffSettingsFile::Shared)
            c = with_diff_setting(c, key, {}, DiffSettingsFile::ThisMachine);
        c = with_diff_setting(c, key, value.empty() ? DiffSettingValue{} : DiffSettingValue{value}, file);
        if (file == DiffSettingsFile::ThisMachine && chosen)
            commit_effects_.push_back([this, value] {
                QSettings s;
                remember_network_path(s, session_.info().root, settings_text(value));
            });
        return c;
    };
    commit.accepted = [this, weak = std::weak_ptr<PathRow>(shared_row), draft, file_index, kind, entry] {
        auto row = weak.lock();
        if (!row)
            return;
        if (entry)
            pending_objects_.erase(row->object);
        if (row->input->text() == draft && row->file->currentIndex() == file_index && row->draft == kind)
        {
            row->dirty = false;
            row->draft = PathRow::Draft::Typed;
        }
    };
    return commit;
}
std::optional<SettingsWindow::Commit> SettingsWindow::objects_commit()
{
    std::vector<std::pair<StableId, QString>> entries;
    for (const auto &id : pending_objects_)
        if (const auto path = object_path(id))
            entries.emplace_back(id, *path);
    if (entries.empty())
        return {};
    Commit commit;
    commit.edit = [entries](const DiffConfiguration &config) {
        auto c = config;
        for (const auto &[id, path] : entries)
            c = with_diff_object_entry(c, bytes(path), DiffSettingsFile::ThisMachine);
        return c;
    };
    commit.accepted = [this, entries] {
        for (const auto &[id, path] : entries)
            pending_objects_.erase(id);
    };
    return commit;
}
void SettingsWindow::apply_path(const std::shared_ptr<PathRow> &row)
{
    if (row->gone)
        return;
    const auto commit = path_commit(row);
    if (!commit.problem.isEmpty())
        return set_footer(commit.problem, row.get());
    change(commit.edit, commit.accepted);
}
void SettingsWindow::stage_path(PathRow &row, bool shared)
{
    if (row.gone)
        return;
    try
    {
        const auto preview = with_diff_setting(session_.info().diff_configuration, row.key, {},
                                               shared ? DiffSettingsFile::ThisMachine : destination(row.file));
        {
            const QSignalBlocker a(row.input), b(row.file);
            set_program_text(*row.input, settings_text(path_value(preview, row.key)));
            row.input->setProperty("chosenHere", {});
            if (shared)
                row.file->setCurrentIndex(1);
        }
        row.dirty = true;
        row.draft = shared ? PathRow::Draft::UseShared : PathRow::Draft::Remove;
        refresh_path(row);
    }
    catch (const std::exception &e)
    {
        set_footer(settings_text(e.what()));
    }
}
void SettingsWindow::browse(PathRow &row)
{
    auto initial = session_.info().root;
    QSettings s;
    if (!row.input->text().isEmpty() && may_probe_network_path(s, initial, row.input->text()))
    {
        try
        {
            const auto path = resolve_settings_path(
                path_base(session_.info().diff_configuration, session_.info().root, row.base),
                bytes(row.input->text()));
            if (may_probe_network_path(s, session_.info().root, path_text(path)))
                initial = path_text(path);
        }
        catch (const std::exception &)
        {
        }
    }
    const auto path = row.folder ? QFileDialog::getExistingDirectory(this, "Choose " + row.label, initial)
                                 : QFileDialog::getOpenFileName(this, "Choose " + row.label, initial);
    if (path.isEmpty())
        return;
    set_program_text(*row.input, path);
    row.input->setProperty("chosenHere", path);
    if (row.name == "original")
    {
        set_footer({});
        // A chosen image that is refused, or not checked, does not wait as a change for OK: the row shows the saved
        // value again.
        const auto forget = [this, &row, path] {
            if (row.input->text() != path || row.draft != PathRow::Draft::Typed)
                return;
            row.dirty = false;
            refresh_path(row);
        };
        if (session_.busy())
        {
            forget();
            return set_footer("The original was not checked: the last request is still running. Try again when it finishes.");
        }
        const QPointer<SettingsWindow> page(this);
        const auto *chosen = &row;
        session_.attach_image(path, [page, chosen, forget](const QString &error) {
            if (error.isEmpty() || !page)
                return;
            if (std::ranges::any_of(page->paths_, [chosen](const auto &candidate) { return candidate.get() == chosen; }))
                forget();
        });
    }
}
void SettingsWindow::refresh_libraries()
{
    const auto &c = session_.info().diff_configuration;
    if (!library_dirty_)
    {
        const QSignalBlocker a(libraries_), b(library_file_);
        const auto selected = libraries_->currentRow();
        libraries_->clear();
        for (const auto &value : c.library_paths())
            libraries_->addItem(settings_text(value));
        libraries_->setCurrentRow(std::min(selected, libraries_->count() - 1));
        library_file_->setCurrentIndex(c.origin("library_paths") == DiffSettingsFile::Shared ? 1 : 0);
        library_basis_ = c;
    }
    QStringList statuses;
    QSettings settings;
    for (int n = 0; n < libraries_->count(); ++n)
    {
        auto *item = libraries_->item(n);
        const auto value =
            item->data(Qt::UserRole).isValid() ? item->data(Qt::UserRole).toString() : item->text();
        item->setData(Qt::UserRole, value);
        try
        {
            const auto path = resolve_settings_path(native_path(session_.info().root), bytes(value));
            const auto resolved = path_text(path);
            QString state;
            if (!may_probe_network_path(settings, session_.info().root, resolved))
                state = "Network path from the settings file. Use it to check this path.";
            else if (probe_paths_)
            {
                detail::note_path_probe(path);
                state = QFileInfo::exists(resolved) ? QString("found") : QString("not found");
            }
            else
                state = "not looked for yet; press Check paths again";
            item->setText(
                value + " — " + resolved + " — " + state +
                (destination(library_file_) == DiffSettingsFile::Shared && native_path(value).is_absolute()
                     ? " — Other people may not have this path."
                     : ""));
        }
        catch (const std::exception &e)
        {
            item->setText(value + " — " + settings_text(e.what()));
        }
    }
    const auto library_unset = destination(library_file_) == DiffSettingsFile::ThisMachine && local_unread()
        ? local_unread_text(session_.info()) : unset_provenance(destination(library_file_), library_dirty_ && libraries_->count() > 0);
    library_status_->setText(diffzilla::detail::diff_library_paths_are_set(c) ? provenance(c.origin("library_paths")) : library_unset);
    if (library_use_shared_)
        library_status_->setText("Apply or OK removes this machine's list.");
    findChild<QPushButton *>("settingsLibraryReload")->setEnabled(library_dirty_);
}
SettingsWindow::Commit SettingsWindow::library_commit()
{
    Commit commit;
    const bool use_shared = library_use_shared_;
    const auto file = destination(library_file_);
    if (!use_shared && file == DiffSettingsFile::ThisMachine &&
        local_unread())
        commit.problem = local_blocked(session_.info());
    QStringList draft, chosen;
    for (int n = 0; n < libraries_->count(); ++n)
    {
        draft << libraries_->item(n)->data(Qt::UserRole).toString();
        if (libraries_->item(n)->data(Qt::UserRole + 1).toBool())
            chosen << draft.back();
    }
    if (library_input_->property("chosenHere").toString() == library_input_->text())
        chosen << library_input_->text();
    const auto file_index = library_file_->currentIndex();
    const bool dirty = library_dirty_;
    const auto basis = library_basis_.library_paths();
    commit.edit = [this, use_shared, file, draft, chosen, dirty, basis](const DiffConfiguration &config) {
        auto c = config;
        if (use_shared)
            return with_diff_setting(c, {"library_paths"}, {}, DiffSettingsFile::ThisMachine);
        if (dirty && !std::ranges::equal(c.library_paths(), basis))
            throw ValidationError("Library paths changed. Reload list before applying this list.");
        std::vector<std::string> paths;
        for (const auto &item : draft)
        {
            const auto value = bytes(item);
            const bool existing = c.origin("library_paths") == DiffSettingsFile::Shared &&
                                  std::ranges::find(c.library_paths(), value) != c.library_paths().end();
            paths.push_back(
                settings_path_choice(value, file, native_path(session_.info().root), value, existing, "library_paths"));
        }
        if (file == DiffSettingsFile::Shared)
            c = with_diff_setting(c, {"library_paths"}, {}, DiffSettingsFile::ThisMachine);
        c = with_diff_setting(c, {"library_paths"}, paths, file);
        if (file == DiffSettingsFile::ThisMachine)
            commit_effects_.push_back([this, chosen] {
                QSettings s;
                for (const auto &path : chosen)
                    remember_network_path(s, session_.info().root, path);
            });
        return c;
    };
    commit.accepted = [this, draft, file_index, use_shared] {
        QStringList now;
        for (int n = 0; n < libraries_->count(); ++n)
            now << libraries_->item(n)->data(Qt::UserRole).toString();
        if (now == draft && library_file_->currentIndex() == file_index && library_use_shared_ == use_shared)
        {
            library_dirty_ = false;
            library_use_shared_ = false;
        }
    };
    return commit;
}
void SettingsWindow::apply_libraries()
{
    const auto commit = library_commit();
    if (!commit.problem.isEmpty())
        return set_footer(commit.problem);
    change(commit.edit, commit.accepted);
}
void SettingsWindow::stage_shared_libraries()
{
    try
    {
        const auto &c = session_.info().diff_configuration;
        const auto preview = with_diff_setting(c, {"library_paths"}, {}, DiffSettingsFile::ThisMachine);
        {
            const QSignalBlocker a(libraries_), b(library_file_);
            libraries_->clear();
            for (const auto &value : preview.library_paths())
                libraries_->addItem(settings_text(value));
            library_file_->setCurrentIndex(1);
        }
        library_basis_ = c;
        library_dirty_ = true;
        library_use_shared_ = true;
        refresh_metadata();
    }
    catch (const std::exception &e)
    {
        set_footer(settings_text(e.what()));
    }
}
void SettingsWindow::apply_all(bool close)
{
    if (session_.busy())
        return;
    std::vector<Commit> commits;
    QString problem;
    const PathRow *problem_row = nullptr;
    const auto take = [&](std::optional<Commit> commit) {
        if (!commit)
            return;
        if (problem.isEmpty() && !commit->problem.isEmpty())
        {
            problem = commit->problem;
            problem_row = commit->row;
        }
        commits.push_back(std::move(*commit));
    };
    take(objects_commit());
    for (const auto &row : paths_)
        if (row->dirty && !row->gone)
            take(path_commit(row));
    for (const auto &pending : pending_)
        take(pending());
    if (!problem.isEmpty())
        return set_footer(problem, problem_row);
    if (commits.empty())
    {
        set_footer({});
        if (close)
            accept();
        return;
    }
    std::vector<std::function<DiffConfiguration(const DiffConfiguration &)>> edits;
    std::vector<std::function<void()>> accepted;
    for (auto &commit : commits)
    {
        edits.push_back(std::move(commit.edit));
        if (commit.accepted)
            accepted.push_back(std::move(commit.accepted));
    }
    // One change to the project, so one Undo step reverses everything OK applied.
    ok_in_flight_ = false;
    const bool sent = change(
        [edits](const DiffConfiguration &config) {
            auto c = config;
            for (const auto &edit : edits)
                c = edit(c);
            return c;
        },
        [this, accepted, close] {
            ok_in_flight_ = false;
            for (const auto &done : accepted)
                done();
            if (close)
                accept();
        });
    // Only a change that was sent waits for the project; one it needed no change for was accepted already.
    ok_in_flight_ = close && sent;
}
void SettingsWindow::discard()
{
    accepted_ = {};
    accepted_effects_.clear();
    pending_digest_.clear();
    ok_in_flight_ = false;
    pending_objects_.clear();
    const auto &info = session_.info();
    update_objects();
    const StableId first = objects_.listed.empty() ? StableId{} : objects_.listed.front().first;
    std::erase_if(paths_, [&](const std::shared_ptr<PathRow> &row) {
        if (row->object.empty() || row->object == first ||
            (info.object_settings && info.object_settings->keys.contains(row->object)))
            return false;
        delete row->box;
        return true;
    });
    for (const auto &row : paths_)
    {
        row->dirty = false;
        row->draft = PathRow::Draft::Typed;
    }
    for (const auto &reset : discarders_)
        reset();
    set_footer({});
    refresh_metadata();
}
void SettingsWindow::discard_and_close()
{
    if (discard_question_)
        discard_question_->close();
    discard();
    QDialog::reject();
}
bool SettingsWindow::has_pending_changes()
{
    if (!pending_objects_.empty() || library_dirty_ ||
        std::ranges::any_of(paths_, [](const auto &row) { return row->dirty && !row->gone; }))
        return true;
    return std::ranges::any_of(pending_, [](const auto &pending) {
        try
        {
            return pending().has_value();
        }
        catch (const std::exception &)
        {
            return true;
        }
    });
}
void SettingsWindow::reject()
{
    if (discard_question_ && discard_question_->isVisible())
    {
        discard_question_->raise();
        return;
    }
    // Only while OK's own change is being applied does closing discard at once; any other mapping change that runs
    // leaves the question. Once the session is idle again, OK's change was answered, so it waits no longer.
    forget_unanswered_change();
    if (ok_in_flight_ || !has_pending_changes())
        return discard_and_close();
    ask_discard();
}
bool SettingsWindow::asking_to_discard() const
{
    return discard_question_ && discard_question_->isVisible();
}
bool SettingsWindow::confirm_close(std::function<void(bool)> answer)
{
    forget_unanswered_change();
    const bool asking = asking_to_discard();
    if (!asking && (ok_in_flight_ || !has_pending_changes())) return true;
    discard_answer_ = std::move(answer);
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
    if (asking) discard_question_->raise();
    else ask_discard();
    return false;
}
void SettingsWindow::ask_discard()
{
    auto *question = new QMessageBox(QMessageBox::Question, "Settings", "Discard the changes that were not applied?",
                                     QMessageBox::NoButton, this);
    question->setObjectName("settingsDiscardQuestion");
    question->setAttribute(Qt::WA_DeleteOnClose);
    question->setWindowModality(Qt::WindowModal);
    // Shown over this window only; it does not take focus from another application.
    question->setAttribute(Qt::WA_ShowWithoutActivating, !isActiveWindow());
    auto *discard_button = question->addButton("Discard", QMessageBox::DestructiveRole);
    discard_button->setObjectName("settingsDiscardChanges");
    auto *keep = question->addButton("Keep editing", QMessageBox::RejectRole);
    keep->setObjectName("settingsKeepEditing");
    question->setDefaultButton(keep);
    question->setEscapeButton(keep);
    discard_question_ = question;
    connect(question, &QMessageBox::finished, this, [this, question, discard_button] {
        const bool discarded = question->clickedButton() == discard_button;
        auto answer = std::exchange(discard_answer_, {});
        discard_question_.clear();
        if (discarded) discard_and_close();
        else if (answer) { raise(); activateWindow(); }
        if (answer) answer(discarded);
    });
    question->open();
}
void SettingsWindow::refresh()
{
    if (!constructing_ && !isVisible())
        return;
    probe_paths_ = true;
    refresh_metadata();
    probe_paths_ = false;
}
void SettingsWindow::set_footer(const QString& text, const PathRow* path)
{
    footer_path_ = path;
    message_->setText(text);
}
void SettingsWindow::set_project_problems(QString problems)
{
    session_.setProperty("projectSettingsProblems", std::move(problems));
    refresh_metadata();
}
void SettingsWindow::refresh_metadata()
{
    if (!constructing_ && !isVisible())
        return;
    const auto &info = session_.info();
    QStringList problems;
    if (info.local_stale)
        problems << "This machine's settings changed on disk. Reload them before saving.";
    if (info.stale)
        problems << "The project changed on disk. Reload the saved project before saving.";
    for (const auto &path : blocked_network_paths(info.diff_configuration, info.root))
        problems << "Network path from the settings file: " + path + ". Use it to check this path.";
    problems << session_.property("projectSettingsProblems").toString().split('\n', Qt::SkipEmptyParts);
    update_objects();
    // Filled again only when the objects changed: a mapping edit that leaves them alone keeps the list as it is.
    if (auto *choice = findChild<QComboBox *>("settingsObjectChoice"); choice && objects_.choice_stale)
    {
        objects_.choice_stale = false;
        const auto selected = choice->currentData();
        const QSignalBlocker blocker(choice);
        choice->clear();
        for (const auto &[id, path] : objects_.listed)
            choice->addItem(path, settings_text(id));
        const auto n = choice->findData(selected);
        choice->setCurrentIndex(n >= 0 ? n : choice->count() ? 0 : -1);
        // Add paths follows the choice; the blocker kept its signal from it.
        if (auto *add = findChild<QPushButton *>("settingsObjectAdd"))
            add->setEnabled(choice->currentIndex() >= 0);
    }
    const DiffSettingsProblem* malformed_problem = nullptr;
    const auto add_problem = [&](const DiffSettingsProblem& problem) {
        if (problem.code == DiffSettingsProblemCode::MalformedToml) {
            malformed_problem = &problem;
            return;
        }
        const auto location = problem.file.empty() ? QString{} :
            settings_text(problem.file) + " line " + QString::number(problem.line) + ": ";
        problems << location + settings_text(problem.message);
    };
    for (const auto& problem : info.diff_configuration.problems())
        add_problem(problem);
    for (const auto& problem : info.local_settings_configuration.problems())
        if (problem.file == ".local/diff.toml")
            add_problem(problem);
    for (const auto* configuration : {&info.diff_configuration, &info.local_settings_configuration})
        if (!configuration->local_read_problem().empty())
            problems << settings_text(configuration->local_read_problem());
    if (info.object_settings)
        for (const auto& problem : info.object_settings->problems)
            add_problem(problem);
    problems.removeDuplicates();
    auto* malformed = static_cast<SetupBanner*>(findChild<QWidget*>("settingsMalformedFile"));
    QString malformed_message;
    if (malformed_problem) {
        const auto file = settings_text(malformed_problem->file);
        malformed->setProperty("settingsFilePath", file);
        malformed_message = QString("%1 could not be read. Line %2, column %3 is invalid TOML. Fix the file, then press Recheck file.")
            .arg(file).arg(malformed_problem->line).arg(malformed_problem->column);
    }
    malformed->set_message(malformed_message);
    malformed->setVisible(!malformed_message.isEmpty());
    problems_->setText(problems.join('\n'));
    findChild<QWidget *>("settingsProblemsArea")->updateGeometry();
    findChild<QWidget *>("settingsProblemsRow")->setVisible(!problems.isEmpty());
    // The same button, words and question as the mapper's banner.
    auto *reload = findChild<QPushButton *>("settingsReload");
    reload->setVisible(info.local_stale || info.stale);
    reload->setText(info.local_stale ? QString("Reload them") : QString("Reload…"));
    reload->setEnabled(info.loaded && !session_.busy());
    findChild<QPushButton *>("settingsUndo")->setEnabled(info.can_undo && !session_.busy());
    findChild<QPushButton *>("settingsSave")->setEnabled(info.dirty && !session_.busy());
    findChild<QPushButton *>("settingsOk")->setEnabled(!session_.busy());
    std::set<StableId> visible;
    for (const auto &row : paths_)
        visible.insert(row->object);
    const auto &objects = objects_.listed;
    for (std::size_t n = 0; n < objects.size(); ++n)
    {
        const auto &[id, path] = objects[n];
        if (visible.contains(id) ||
            (n != 0 && (!info.object_settings || !info.object_settings->keys.contains(id))))
            continue;
        for (const auto &[label, key, base] : {std::tuple{"Object file", "object_path", 1},
                                               {"Source file", "source_path", 2},
                                               {"Type PDB", "type_pdb_path", 1}})
            add_path(*object_rows_, label, QString::fromStdString(id) + "_" + key,
                     {"units", object_settings_path_key(bytes(path)), key}, base, false, id);
    }
    for (auto &row : paths_)
        refresh_path(*row);
    refresh_libraries();
    for (auto &update : refreshers_)
        update();
}
bool SettingsWindow::event(QEvent *e)
{
    if (e->type() == QEvent::WindowActivate || e->type() == QEvent::Show)
        refresh();
    return QDialog::event(e);
}
bool SettingsWindow::local_unread() const
{
    const auto &info = session_.info();
    return !info.diff_configuration.local_problem().empty() || info.local_stale;
}
void SettingsWindow::update_objects()
{
    const auto &info = session_.info();
    if (objects_.read && objects_.summaries.isSharedWith(info.module_summaries) &&
        objects_.settings == info.object_settings)
        return;
    objects_.read = true;
    objects_.summaries = info.module_summaries;
    objects_.settings = info.object_settings;
    // The first match wins, as a search through the modules in order finds it.
    objects_.paths.clear();
    for (const auto &module : info.module_summaries)
    {
        objects_.paths.try_emplace(module.id, module.object_path);
        for (const auto &[unit, path] : module.units)
            objects_.paths.try_emplace(unit, path);
    }
    auto listed = setting_objects(info);
    if (listed != objects_.listed)
    {
        objects_.listed = std::move(listed);
        objects_.choice_stale = true;
    }
}
std::optional<QString> SettingsWindow::object_path(const StableId &id)
{
    update_objects();
    const auto found = objects_.paths.find(id);
    return found == objects_.paths.end() ? std::nullopt : std::optional<QString>(found->second);
}
namespace
{
// Without a mapper, the page belongs to the window that opened it. When that window closes, the page leaves it and
// stays as it is, so changes that were not applied still wait for OK or for the discard question. The session deletes
// such a page when it goes.
class DetachedSettingsPage final : public QObject
{
  public:
    DetachedSettingsPage(SettingsWindow &page, Session &session) : QObject(&session), page_(&page) {}
    ~DetachedSettingsPage() override
    {
        if (page_)
            QObject::disconnect(page_, nullptr, this, nullptr);
        if (page_ && !page_->parentWidget())
            delete page_.data();
    }
    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() == QEvent::Close && page_ && watched == page_->parentWidget())
        {
            const bool shown = page_->isVisible();
            page_->setParent(nullptr, page_->windowFlags());
            if (shown)
                page_->show();
        }
        return false;
    }

  private:
    QPointer<SettingsWindow> page_;
};
}
void set_settings_owner(Session &session, QWidget &owner)
{
    session.setProperty("settingsOwner", QVariant::fromValue<QObject *>(&owner));
    QObject::connect(&owner, &QObject::destroyed, &session,
                     [&session] { session.setProperty("settingsOwner", QVariant{}); });
}
SettingsWindow *open_settings(Session &session, QWidget *owner)
{
    // One page for the session, whichever window opens it, so every entry point shows the same changes.
    auto *page = qobject_cast<SettingsWindow *>(session.property("settingsPage").value<QObject *>());
    if (!page)
    {
        auto *anchor = qobject_cast<QWidget *>(session.property("settingsOwner").value<QObject *>());
        auto *top = anchor ? anchor : owner->window();
        while (!anchor && top->parentWidget())
            top = top->parentWidget()->window();
        page = new SettingsWindow(session, top);
        session.setProperty("settingsPage", QVariant::fromValue<QObject *>(page));
        QObject::connect(page, &QObject::destroyed, &session,
                         [&session] { session.setProperty("settingsPage", QVariant{}); });
        if (!anchor && !top->inherits("diffzilla::gui::MainWindow"))
        {
            auto *detached = new DetachedSettingsPage(*page, session);
            top->installEventFilter(detached);
            QObject::connect(page, &QObject::destroyed, detached, &QObject::deleteLater);
        }
    }
    page->show();
    page->raise();
    page->activateWindow();
    return page;
}
void reload_saved_project(Session &session, QWidget *parent)
{
    if (session.busy() || !session.info().loaded)
        return;
    QMessageBox question(QMessageBox::Warning, "Reload saved project",
        "Reload the saved project? Unsaved changes, the undo history and values you have yet to apply will be lost.",
        QMessageBox::Discard | QMessageBox::Cancel, parent);
    question.setObjectName("reloadProjectConfirmation");
    question.button(QMessageBox::Discard)->setText("Reload");
    question.setDefaultButton(QMessageBox::Cancel);
    if (question.exec() == QMessageBox::Discard)
        session.reload();
}
} // namespace diffzilla::gui
