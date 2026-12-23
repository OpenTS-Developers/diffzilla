#include "gui/symbol_names.hpp"
#include "gui/watcom_names.hpp"

#include <atomic>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define DBGHELP_TRANSLATE_TCHAR
#include <windows.h>
#include <dbghelp.h>
#endif

namespace diffzilla::gui {
namespace {

constexpr qsizetype input_limit = 4096;
std::atomic<bool> watcom_c_names = false;

bool identifier(const QString& name)
{
    if (name.isEmpty()) return false;
    for (qsizetype i = 0; i < name.size(); ++i) {
        const auto value = name[i].unicode();
        const bool letter = (value >= u'A' && value <= u'Z') || (value >= u'a' && value <= u'z');
        if (!letter && value != u'_' && !(i != 0 && value >= u'0' && value <= u'9')) return false;
    }
    return true;
}

struct CName {
    QString name;
    QString convention;
    QString argument_bytes;
};

std::optional<CName> c_name(const QString& raw)
{
    if (!raw.startsWith(u'_') && !raw.startsWith(u'@')) return std::nullopt;
    const auto separator = raw.lastIndexOf(u'@');
    if (separator <= 1) return std::nullopt;
    const auto name = raw.mid(1, separator - 1);
    const auto bytes = raw.mid(separator + 1);
    if (!identifier(name) || bytes.isEmpty() || (bytes.size() > 1 && bytes.startsWith(u'0'))) return std::nullopt;
    for (const auto value : bytes) if (value < u'0' || value > u'9') return std::nullopt;
    bool valid = false;
    const auto count = bytes.toULongLong(&valid);
    if (!valid || count > std::numeric_limits<std::uint32_t>::max() || count % 4 != 0) return std::nullopt;
    return CName{name, raw.startsWith(u'_') ? QStringLiteral("__stdcall") : QStringLiteral("__fastcall"), bytes};
}

// Watcom C writes main_ for a function of its own convention and _count for data or a __cdecl function.
std::optional<QString> watcom_c_name(const QString& raw)
{
    // Segments have such names too.
    if (raw == QStringLiteral("_TEXT") || raw == QStringLiteral("_DATA") || raw == QStringLiteral("_BSS")) return std::nullopt;
    const bool before = raw.startsWith(u'_'), after = raw.endsWith(u'_');
    // With both, one underscore belongs to the name, and nothing says which.
    if (before == after) return std::nullopt;
    auto name = before ? raw.mid(1) : raw.chopped(1);
    // The runtime has its own names with two underscores, such as __CHK, and the compiler adds nothing to them.
    if (before && name.startsWith(u'_')) return std::nullopt;
    return identifier(name) ? std::optional(std::move(name)) : std::nullopt;
}

QString cpp_name(const QString& raw, bool signature)
{
    if (raw.startsWith(QStringLiteral("W?"))) {
        const auto read = read_watcom_name(raw.toStdString());
        return read ? QString::fromStdString(signature ? read->signature : read->name) : raw;
    }
#ifdef _WIN32
    if (!raw.startsWith(u'?') || !raw.contains(u'@')) return raw;
    constexpr DWORD output_limit = 32768;
    std::vector<wchar_t> buffer(output_limit);
    static std::mutex dbghelp_mutex;
    // DbgHelp is single-threaded; all calls in this application share this lock.
    const std::lock_guard lock(dbghelp_mutex);
    const auto decode = [&](DWORD flags) -> QString {
        const auto length = UnDecorateSymbolNameW(reinterpret_cast<const wchar_t*>(raw.utf16()),
            buffer.data(), output_limit, flags | UNDNAME_32_BIT_DECODE);
        // DbgHelp can report success after filling a shortened output buffer.
        if (length == 0 || length >= output_limit - 2) return {};
        return QString::fromWCharArray(buffer.data(), static_cast<qsizetype>(length));
    };
    const auto full = decode(UNDNAME_COMPLETE);
    if (full.isEmpty() || full == raw || full.contains(QStringLiteral("??")) || full.startsWith(u'?')) return raw;
    // Every string literal undecorates to the same text; the raw name at least holds its contents.
    if (full == QStringLiteral("`string'")) return raw;
    if (signature) return full;
    const auto name = decode(UNDNAME_NAME_ONLY);
    return name.isEmpty() || name.startsWith(u'?') ? raw : name;
#else
    (void)signature;
    return raw;
#endif
}

QString present(const QString& raw, bool signature)
{
    if (raw.isEmpty() || raw.size() > input_limit || raw.contains(QChar(u'\0'))) return raw;
    for (const auto value : raw) if (value.unicode() < 0x20 || value.unicode() == 0x7f) return raw;

    const bool imported = raw.startsWith(QStringLiteral("__imp_"));
    const auto symbol = imported ? raw.mid(6) : raw;
    auto result = cpp_name(symbol, signature);
    if (result == symbol) {
        if (const auto decorated = c_name(symbol)) {
            result = signature
                ? decorated->convention + u' ' + decorated->name + QStringLiteral(" [")
                    + decorated->argument_bytes + QStringLiteral(" argument bytes]")
                : decorated->name;
        } else if (const auto c = watcom_c_names ? watcom_c_name(symbol) : std::nullopt) {
            result = *c;
        } else if (!imported || !identifier(symbol)) {
            return raw;
        }
    }
    return imported ? QStringLiteral("import ") + result : result;
}

} // namespace

void use_watcom_c_names(bool use)
{
    watcom_c_names = use;
}

QString readable_symbol_name(const QString& raw)
{
    return present(raw, false);
}

std::pair<QString, QString> readable_symbol_names(const QString& first, const QString& second)
{
    auto shown = std::pair(readable_symbol_name(first), readable_symbol_name(second));
    if (first != second && shown.first == shown.second) return {first, second};
    return shown;
}

QString printable_symbol_name(const QString& raw)
{
    QString result;
    for (qsizetype i = 0; i < raw.size(); ++i) {
        if (raw[i].category() != QChar::Other_Control) {
            if (!result.isNull()) result += raw[i];
            continue;
        }
        if (result.isNull()) result = raw.left(i);
        result += QStringLiteral("\\x%1").arg(static_cast<uint>(raw[i].unicode()), 2, 16, QChar(u'0'));
    }
    return result.isNull() ? raw : result;
}

QString full_symbol_signature(const QString& raw)
{
    return present(raw, true);
}

} // namespace diffzilla::gui
