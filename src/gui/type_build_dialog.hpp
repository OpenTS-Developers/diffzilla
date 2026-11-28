#pragma once
#include <QDialog>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>

class QLabel;
class QPlainTextEdit;
class QPushButton;
namespace diffzilla::gui
{
struct TypeBuildRequest {
    std::filesystem::path database, out, coordination;
    std::size_t record = 0;
    QString profile = QStringLiteral("msvc6"); // msvc5 or msvc6
    std::optional<std::filesystem::path> compiler;
};
// The GUI form of diffzilla type-build. Opening it only plans the isolated
// type compile and shows the command and its fingerprint; nothing runs until
// Run type build, which approves exactly that fingerprint for one run on a
// worker, under the machine-local build reservation. Closing while it runs stops it.
class TypeBuildDialog : public QDialog
{
public:
    TypeBuildDialog(TypeBuildRequest request, QWidget* parent = nullptr);
    ~TypeBuildDialog() override;
    // The published type object, once a run succeeded.
    const std::filesystem::path& type_object() const noexcept { return type_object_; }
    bool running() const noexcept { return running_; }

protected:
    void reject() override;

private:
    void run();
    void finished(int code, QString text, std::filesystem::path object);
    TypeBuildRequest request_;
    std::string fingerprint_;
    std::filesystem::path type_object_;
    QPlainTextEdit* review_ = nullptr;
    QLabel* status_ = nullptr;
    QPushButton *run_ = nullptr, *close_ = nullptr;
    bool running_ = false, closing_ = false;
    std::jthread worker_;
};
// One line for the type a published type object declares for a rebuilt
// linkage name, or why there is none. Display only: it changes no extent,
// data scope, mask or score.
QString type_hint_text(const std::filesystem::path& type_object, const std::string& linkage_name);
} // namespace diffzilla::gui
