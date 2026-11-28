#pragma once
#include "../build_diagnostics.hpp"
#include <QWidget>
#include <deque>
class QLabel;
class QTableWidget;
namespace diffzilla::gui
{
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
    QLabel* summary_;
    QTableWidget* table_;
};
} // namespace diffzilla::gui
