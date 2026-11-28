#pragma once
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QString>
#include <map>
#include <functional>

class QTimer;
namespace diffzilla::gui
{
// GUI-thread coordination of all diff output readers and GUI builds in this
// process, including separate projects. No approval or process-launch authority.
class OutputReadCoordinator final : public QObject
{
    Q_OBJECT
  public:
    explicit OutputReadCoordinator(QObject* parent = nullptr);
    void register_reader(QObject* owner, std::function<bool()> idle);
    void remove_reader(QObject* owner);
    void set_build_active(QObject* owner, bool active);
    bool building() const noexcept { return !builds_.empty() || outside_; }
    bool gui_building() const noexcept { return !builds_.empty(); }
    bool readers_idle() const;
    // Another program compiling is looked for only when a read is about to happen, so it costs nothing until
    // then. Reads wait as they do for a build here, and start again when it ends. True while they wait.
    bool check_outside_compile();
    bool waiting_for_outside_compile() const noexcept { return outside_; }
    // Asked for by hand while waiting: reads go ahead, and this compile isn't waited for again. True if it was waiting.
    bool read_despite_outside_compile();
    QString wait_text() const;
    // What says a compiler is running. Replaced in tests.
    void set_compile_probe(std::function<bool()> probe);
  signals:
    void buildActivityChanged(bool active);

  private:
    struct Reader {
        QPointer<QObject> owner;
        std::function<bool()> idle;
    };
    std::map<QObject*, Reader> readers_;
    QSet<QObject*> known_builds_, builds_;
    std::function<bool()> probe_;
    QTimer* outside_poll_ = nullptr;
    bool outside_ = false, ignoring_outside_ = false;
    unsigned outside_quiet_ = 0;
};
OutputReadCoordinator& output_reads();
} // namespace diffzilla::gui
