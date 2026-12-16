#pragma once
#include "../build_diagnostics.hpp"
#include <QString>
#include <QWidget>
#include <deque>
#include <functional>
class QLabel;
class QTableWidget;
class QUrl;
namespace diffzilla::gui
{
// The first error of a build's output: an MSVC error line if there is one, else the first line with the word
// "error". file is set when the line gives a source file.
struct FirstBuildError {
    QString text;
    // "unit.cpp:12", or the file alone when the line has no line number. Empty when the line gives no source file.
    QString location;
    std::optional<std::filesystem::path> file;
    std::uint32_t line = 0;
};
// Opens a source file with the program the system uses for its type. The system has no way to pass a line, so
// the caller says the line. Returns why the file was not opened, or an empty string.
QString open_source_file(const std::filesystem::path&);
// Tests replace the opener so that no editor starts. Returns the previous one.
std::function<bool(const QUrl&)> set_source_opener(std::function<bool(const QUrl&)>);
// The file name and line as the banner and status bar show them: "unit.cpp:12".
QString source_location(const std::filesystem::path&, std::uint32_t line);

class BuildDiagnosticPane final : public QWidget
{
    Q_OBJECT
  public:
    explicit BuildDiagnosticPane(QWidget* parent = nullptr);
    void reset(std::filesystem::path working_directory);
    void append(bool stderr_stream, const QString&);
    void gap();
    void finish();
    void add_build_failure(const QString& message);
    // Render once per delivered output batch; append/gap only change owned rows.
    void flush();
    std::optional<FirstBuildError> first_error() const;

  signals:
    void countChanged(int count);

  private:
    void line(QString&);
    void open_source(int row);
    void update_summary();
    std::filesystem::path directory_;
    QString partial_[2];
    bool discard_[2]{};
    bool dirty_ = false;
    std::size_t omitted_ = 0, characters_ = 0;
    std::deque<build::CompilerDiagnostic> rows_;
    // A copy of the first error: rows_ drops its oldest rows when the output is long.
    std::optional<build::CompilerDiagnostic> first_error_;
    QString first_error_text_, first_error_like_;
    QLabel* summary_;
    QTableWidget* table_;
};
} // namespace diffzilla::gui
