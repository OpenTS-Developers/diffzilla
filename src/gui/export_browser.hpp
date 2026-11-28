#pragma once

#include "session.hpp"

#include <QWidget>

class QLabel;
class QTableView;

namespace diffzilla::gui {

/// <summary>
/// What the last export produced, one row per module. Rows stay until another
/// project is opened, so a module that failed its gate can be worked on while
/// the list is still in front of the reader.
/// </summary>
class ExportBrowser final : public QWidget {
    Q_OBJECT
public:
    explicit ExportBrowser(Session& session, QWidget* parent = nullptr);
    // Adopts the session's latest export result.
    void receive();
    void clear();
    QTableView* view() const noexcept { return view_; }
signals:
    void moduleActivated(const StableId& id);
private:
    Session& session_;
    QTableView* view_ = nullptr;
    QLabel* summary_ = nullptr;
};

} // namespace diffzilla::gui
