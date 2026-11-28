#include "build_unit_binding_review.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QPointer>
#include <QTimer>
#include <QVBoxLayout>
#include <exception>
#include <mutex>
#include <thread>
namespace diffzilla::gui
{
std::optional<build::UnitCommandBinding> capture_unit_command_binding(const build::CommandProposal& input,
                                                                      CompilePickerUnit unit, QWidget* parent)
{
    const auto command = input;
    QPointer<QWidget> owner(parent);
    QPointer<QDialog> dialog = new QDialog(parent);
    dialog->setObjectName("unitCommandPathCapture");
    dialog->setWindowTitle("Validate object command paths");
    auto* layout = new QVBoxLayout(dialog);
    layout->addWidget(new QLabel("Resolving the reviewed object, program and working-directory paths…", dialog));
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    struct State {
        std::mutex mutex;
        std::optional<build::UnitCommandBinding> binding;
        std::exception_ptr error;
        bool done = false;
    };
    const auto state = std::make_shared<State>();
    std::jthread worker([state, command, unit](std::stop_token stop) {
        try {
            NativeTaskControl control;
            control.stop_token = stop;
            auto binding = build::bind_unit_command(unit.configuration, command.specification().project_root, unit.unit,
                                                    command, &control);
            std::lock_guard lock(state->mutex);
            state->binding = binding;
            state->done = true;
        } catch (...) {
            std::lock_guard lock(state->mutex);
            state->error = std::current_exception();
            state->done = true;
        }
    });
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, dialog, [state, dialog] {
        std::lock_guard lock(state->mutex);
        if (state->done && dialog)
            dialog->accept();
    });
    timer.start(20);
    const auto outcome = dialog->exec();
    timer.stop();
    if (!dialog || outcome != QDialog::Accepted)
        worker.request_stop();
    worker.join();
    delete dialog.data();
    if (!owner || outcome != QDialog::Accepted)
        return {};
    if (state->error)
        std::rethrow_exception(state->error);
    return state->binding;
}
} // namespace diffzilla::gui
