#pragma once

#include "listing_models.hpp"

#include <QObject>
#include <QPersistentModelIndex>

class QTableView;

namespace diffzilla::gui {

class ListingScroll final : public QObject {
    Q_OBJECT
public:
    ListingScroll(Session& session, ListingModel& model, QTableView& view, QObject* parent = nullptr);
    void begin_seek();
    void set_page(const ViewPage& page, std::uint32_t base, const QString& module);
    QString status() const;
    bool fetching() const noexcept { return fetching_; }
signals:
    void stateChanged();
protected:
    bool eventFilter(QObject* object, QEvent* event) override;
private:
    void schedule_prefetch(bool before);
    void prefetch(bool before, bool force = false);
    void receive_chunk();
    Session& session_;
    ListingModel& model_;
    QTableView& view_;
    bool seeking_ = true, fetching_ = false, merging_ = false, before_ = false;
    Rva edge_;
    QString problem_;
    std::optional<Rva> blocked_before_, blocked_after_;
    std::uint64_t seek_serial_ = 0;
    int last_scroll_ = 0;
    int queued_key_ = 0;
    Qt::KeyboardModifiers queued_modifiers_{};
};

} // namespace diffzilla::gui
