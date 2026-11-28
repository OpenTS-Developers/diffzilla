#pragma once

#include "session.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QSettings>

#include <algorithm>

namespace diffzilla::gui {

class CreationDefaults {
public:
    CreationDefaults(const QString& root, const QString& action)
    {
        auto path = QDir::cleanPath(QDir::fromNativeSeparators(QDir(root).absolutePath()));
#ifdef Q_OS_WIN
        path = path.toCaseFolded();
#endif
        settings_.beginGroup("creation/v1/" + QString::fromLatin1(
            QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha256).toHex()));
        action_ = action + "/";
    }
    QString module(const SessionInfo& info, const QString& active) const
    {
        const auto exists = [&](const QString& id) {
            return !id.isEmpty() && std::ranges::any_of(info.modules,
                [&](const auto& entry) { return text(entry.id) == id; });
        };
        if (exists(active)) return active;
        const auto saved = settings_.value("module").toString();
        if (exists(saved)) return saved;
        return info.modules.empty() ? QString{} : text(info.modules.front().id);
    }
    QString section(const SessionInfo& info, Rva start, std::uint64_t end) const
    {
        const auto saved = settings_.value(action_ + "section").toString();
        QString inferred;
        for (const auto& entry : info.sections) {
            if (entry.start.value > start.value || end > entry.end) continue;
            if (text(entry.id) == saved) return saved;
            inferred = text(entry.id);
        }
        return inferred;
    }
    int choice(const QString& key, int fallback) const
    {
        bool valid = false;
        const auto value = settings_.value(action_ + key).toInt(&valid);
        return valid ? value : fallback;
    }
    void remember(const QString& module, const QString& section, SectionKind storage, SymbolBinding binding)
    {
        settings_.setValue("module", module);
        settings_.setValue(action_ + "section", section);
        settings_.setValue(action_ + "storage", static_cast<int>(storage));
        settings_.setValue(action_ + "binding", static_cast<int>(binding));
    }
    SymbolKind symbol_kind(SectionKind storage) const
    {
        const auto fallback = storage == SectionKind::Code ? SymbolKind::Function : SymbolKind::Data;
        const auto context = choice("allocationKind", -1);
        const auto saved = choice("kind", static_cast<int>(fallback));
        if (context != static_cast<int>(storage)) return fallback;
        if (saved == static_cast<int>(SymbolKind::Data)) return SymbolKind::Data;
        return storage == SectionKind::Code && saved == static_cast<int>(SymbolKind::Function)
            ? SymbolKind::Function : fallback;
    }
    void remember_symbol(SymbolKind kind, SymbolBinding binding, SectionKind storage)
    {
        settings_.setValue(action_ + "kind", static_cast<int>(kind));
        settings_.setValue(action_ + "binding", static_cast<int>(binding));
        settings_.setValue(action_ + "allocationKind", static_cast<int>(storage));
    }
private:
    QSettings settings_;
    QString action_;
};

} // namespace diffzilla::gui
