#include "about.hpp"
#include "theme.hpp"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QMainWindow>
#include <QPushButton>
#include <QVariant>
#include <QVBoxLayout>

namespace diffzilla::gui {
QAction* about_action(QMainWindow& window)
{
    if (auto* existing = window.findChild<QAction*>("aboutDiffzilla", Qt::FindDirectChildrenOnly))
        return existing;
    auto* action = new QAction("About diffzilla", &window);
    action->setObjectName("aboutDiffzilla");
    QObject::connect(action, &QAction::triggered, &window, [&window] {
        QStringList lines;
        const auto append = [&](const QString& label, const QString& value) {
            if (!value.isEmpty())
                lines << label + value;
        };
        append("diffzilla ", QCoreApplication::applicationVersion());
        append("Commit: ", qApp->property("buildCommit").toString());
        append("Built: ", qApp->property("buildDate").toString());
        append("Qt ", QString::fromLatin1(qVersion()));
        const auto text = lines.join('\n');

        auto* dialog = new QDialog(&window);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle("About diffzilla");
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(ui::dialog_margins);
        layout->setSpacing(ui::spacing_section);
        auto* label = new QLabel(text, dialog);
        label->setTextFormat(Qt::PlainText);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        layout->addWidget(label);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
        auto* copy = buttons->addButton("Copy", QDialogButtonBox::ActionRole);
        QObject::connect(copy, &QPushButton::clicked, dialog, [text] { QApplication::clipboard()->setText(text); });
        QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog->open();
    });
    return action;
}
}
