#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <algorithm>
#include <array>
#include <string>
#include <utility>

namespace diffzilla::diff
{
namespace
{
constexpr std::string_view prefix = "[Generated symbol hint] ";
bool digits(std::string_view value) noexcept
{
    return !value.empty() && std::ranges::all_of(value, [](unsigned char c) { return c >= '0' && c <= '9'; });
}
bool numbered(std::string_view name, std::string_view start) noexcept
{
    return name.starts_with(start) && digits(name.substr(start.size()));
}
} // namespace
std::optional<std::string_view> static_guard_scope(std::string_view name) noexcept
{
    if (name.starts_with('_')) name.remove_prefix(1);
    if (!name.starts_with("?$S")) return {};
    name.remove_prefix(3);
    const auto end = name.find('@');
    if (end == name.npos || !digits(name.substr(0, end))) return {};
    name.remove_prefix(end + 1);
    // The block number: `?1?` for one digit, `?BJ@?` for a longer one in letters.
    if (!name.starts_with('?') || name.size() < 2) return {};
    if (name[1] >= '0' && name[1] <= '9') name.remove_prefix(2);
    else {
        const auto close = name.find('@');
        if (close == name.npos || close < 2 ||
            !std::ranges::all_of(name.substr(1, close - 1), [](char c) { return c >= 'A' && c <= 'P'; }))
            return {};
        name.remove_prefix(close + 1);
    }
    if (!name.starts_with("??") || name.size() < 3) return {};
    name.remove_prefix(1);
    // VC5 adds a number the object counts at the end.
    if (const auto split = name.rfind("$S"); split != name.npos && digits(name.substr(split + 2))) name = name.substr(0, split);
    return name;
}
std::string_view generated_kind_id(GeneratedKind kind) noexcept
{
    static constexpr std::array<std::string_view, 20> ids = {
        "string-literal",  "value-named-constant", "initializer",        "terminator",    "lifetime-helper",
        "static-local",    "static-guard",         "numbered-temporary", "eh-info",       "unwind-table",
        "try-block-table", "eh-handler",           "unwind-funclet",     "catch-funclet", "rtti-type",
        "rtti-base",       "rtti-base-array",      "rtti-hierarchy",     "rtti-locator",  "vtable"};
    static_assert(ids.size() == static_cast<unsigned>(GeneratedKind::Vtable) + 1);
    const auto index = static_cast<unsigned>(kind);
    return index < ids.size() ? ids[index] : std::string_view("unknown");
}
std::string_view generated_kind_name(GeneratedKind kind) noexcept
{
    switch (kind) {
    case GeneratedKind::StringLiteral:
        return "String-literal spelling";
    case GeneratedKind::ValueNamedConstant:
        return "Value-named constant";
    case GeneratedKind::Initializer:
        return "Dynamic initializer";
    case GeneratedKind::Terminator:
        return "Dynamic terminator";
    case GeneratedKind::LifetimeHelper:
        return "Numbered initialization/cleanup helper (role unresolved)";
    case GeneratedKind::StaticLocal:
        return "Function-local static spelling";
    case GeneratedKind::StaticGuard:
        return "Static guard spelling";
    case GeneratedKind::NumberedTemporary:
        return "Numbered compiler temporary (role unresolved)";
    case GeneratedKind::EhInfo:
        return "EH function-info spelling";
    case GeneratedKind::UnwindTable:
        return "EH unwind-table spelling";
    case GeneratedKind::TryBlockTable:
        return "EH try-block-table spelling";
    case GeneratedKind::EhHandler:
        return "EH handler spelling";
    case GeneratedKind::UnwindFunclet:
        return "EH unwind-funclet spelling";
    case GeneratedKind::CatchFunclet:
        return "EH catch-funclet spelling";
    case GeneratedKind::RttiType:
        return "RTTI type descriptor";
    case GeneratedKind::RttiBase:
        return "RTTI base-class descriptor";
    case GeneratedKind::RttiArray:
        return "RTTI base-class array (complete extent unresolved)";
    case GeneratedKind::RttiHierarchy:
        return "RTTI class-hierarchy descriptor";
    case GeneratedKind::RttiLocator:
        return "RTTI complete-object locator";
    case GeneratedKind::Vtable:
        return "Vtable spelling (slot count unresolved)";
    }
    return "Unknown generated spelling";
}
std::optional<GeneratedSymbolHint> inspect_generated_symbol(std::string_view name, std::string_view profile) noexcept
{
    if (name.empty() || name.size() > 4096 ||
        std::ranges::any_of(name, [](unsigned char c) { return c < 32 || c == 127; }))
        return {};
    const auto compiler = toolchain_profile(profile);
    if (compiler.names == NameScheme::Watcom) return {};
    const bool records = compiler.fixed_rtti_records;
    const auto hint = [](GeneratedKind kind, bool specific = false, std::optional<std::uint32_t> bytes = {}) {
        return std::optional{GeneratedSymbolHint{kind, bytes, specific}};
    };
    if (name.starts_with("__real@")) {
        if (parse_real_literal_name(name).status == RealNameStatus::Value)
            return hint(GeneratedKind::ValueNamedConstant);
        return {};
    }
    if (numbered(name, "$SG") || (name.starts_with("??_C@") && name.size() > 6 && name.ends_with('@')))
        return hint(GeneratedKind::StringLiteral);
    if (name.starts_with("??__E") && name.ends_with("YAXXZ") && name.find("@@") != name.npos)
        return hint(GeneratedKind::Initializer);
    if (name.starts_with("??__F") && name.ends_with("YAXXZ") && name.find("@@") != name.npos)
        return hint(GeneratedKind::Terminator);
    if (compiler.names == NameScheme::Microsoft) {
        if (numbered(name, "_$E"))
            return hint(GeneratedKind::LifetimeHelper, true);
        if (numbered(name, "$T"))
            return hint(GeneratedKind::NumberedTemporary, true);
        if (numbered(name, "_$S"))
            return hint(GeneratedKind::StaticGuard, true);
        if (compiler.vc5_numbering && name.starts_with("_$S")) {
            const auto tail = name.substr(3);
            const auto split = tail.find("$S");
            if (split != tail.npos && digits(tail.substr(0, split)) && digits(tail.substr(split + 2)))
                return hint(GeneratedKind::StaticGuard, true);
        }
    }
    if (static_guard_scope(name))
        return hint(GeneratedKind::StaticGuard);
    if (name.starts_with('?') && !name.starts_with("??") && name.find("@?1??") != name.npos)
        return hint(GeneratedKind::StaticLocal);
    for (const auto& [start, kind] : {std::pair{std::string_view("__ehfuncinfo$"), GeneratedKind::EhInfo},
                                      {"__unwindtable$", GeneratedKind::UnwindTable},
                                      {"__tryblocktable$", GeneratedKind::TryBlockTable},
                                      {"__ehhandler$", GeneratedKind::EhHandler},
                                      {"__unwindfunclet$", GeneratedKind::UnwindFunclet},
                                      {"__catch$", GeneratedKind::CatchFunclet}})
        if (name.starts_with(start) && name.size() > start.size())
            return hint(kind);
    if (name.starts_with("??_R") && name.size() > 8) {
        switch (name[4]) {
        case '0':
            if (name.ends_with("@8"))
                return hint(GeneratedKind::RttiType);
            break;
        case '1':
            if (name.ends_with("@8"))
                return hint(GeneratedKind::RttiBase, records, records ? std::optional<std::uint32_t>{24} : std::nullopt);
            break;
        case '2':
            if (name.ends_with("@8"))
                return hint(GeneratedKind::RttiArray);
            break;
        case '3':
            if (name.ends_with("@8"))
                return hint(GeneratedKind::RttiHierarchy, records,
                            records ? std::optional<std::uint32_t>{16} : std::nullopt);
            break;
        case '4':
            if (name.ends_with('@'))
                return hint(GeneratedKind::RttiLocator, records,
                            records ? std::optional<std::uint32_t>{20} : std::nullopt);
            break;
        }
    }
    if (name.starts_with("??_7") && name.ends_with('@') &&
        (name.find("@@6B") != name.npos || name.find("@@6E") != name.npos))
        return hint(GeneratedKind::Vtable);
    return {};
}
bool annotate_generated_symbol(SymbolInput& input, std::string_view profile, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto hint = inspect_generated_symbol(input.name, profile);
    const auto owned = [](const std::string& value) { return value.starts_with(prefix); };
    const auto count = static_cast<std::size_t>(std::ranges::count_if(input.annotations, owned));
    if (!hint && !count)
        return false;
    if (hint && !count && input.annotations.size() >= 1024)
        return false;
    std::string message;
    if (hint) {
        message = std::string(prefix) + std::string(generated_kind_name(hint->kind));
        if (hint->profile_specific)
            message += "; profile " + std::string(profile);
        else
            message += "; raw MSVC-style name pattern";
        if (hint->record_bytes)
            message += "; observed record size " + std::to_string(*hint->record_bytes) + " bytes";
        message += ". Hint only: owner and extent read from the input are unchanged.";
        if (count == 1 && std::ranges::find(input.annotations, message) != input.annotations.end())
            return true;
    }
    std::vector<std::string> next;
    next.reserve(input.annotations.size() - count + (hint ? 1 : 0));
    for (const auto& annotation : input.annotations) {
        detail::task_checkpoint(control);
        if (!owned(annotation))
            next.push_back(annotation);
    }
    if (hint)
        next.push_back(std::move(message));
    detail::task_checkpoint(control);
    input.annotations.swap(next);
    return hint.has_value();
}
} // namespace diffzilla::diff
