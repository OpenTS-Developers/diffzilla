#pragma once

#include "session.hpp"

#include <QLabel>

namespace diffzilla::gui {

QString cursor_status_text(const ViewRow& row, Rva cursor, std::uint32_t image_base, bool raw_names = false);

class CursorStatus final : public QLabel {
public:
    explicit CursorStatus(QWidget* parent = nullptr);
    void set_position(const ViewRow& row, Rva cursor, std::uint32_t image_base, bool raw_names = false);
    QSize minimumSizeHint() const override;
    QSize sizeHint() const override;
protected:
    void paintEvent(QPaintEvent* event) override;
private:
    QString coordinates_, context_;
};

} // namespace diffzilla::gui
