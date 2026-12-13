#pragma once
#include "diffzilla/task.hpp"
#include <cstdint>
#include <optional>
#include <string_view>

namespace diffzilla::diff
{
struct SymbolInput;
inline constexpr std::uint32_t generated_name_hint_version = 2;
enum class GeneratedKind {
    StringLiteral,
    ValueNamedConstant,
    Initializer,
    Terminator,
    LifetimeHelper,
    StaticLocal,
    StaticGuard,
    NumberedTemporary,
    EhInfo,
    UnwindTable,
    TryBlockTable,
    EhHandler,
    UnwindFunclet,
    CatchFunclet,
    RttiType,
    RttiBase,
    RttiArray,
    RttiHierarchy,
    RttiLocator,
    Vtable
};
struct GeneratedSymbolHint {
    GeneratedKind kind;
    // Observed VC5/VC6 record geometry, never an adopted symbol extent.
    std::optional<std::uint32_t> record_bytes;
    bool profile_specific = false;
    bool operator==(const GeneratedSymbolHint&) const = default;
};
std::string_view generated_kind_name(GeneratedKind) noexcept;
std::string_view generated_kind_id(GeneratedKind) noexcept;
// Bounded raw-name observation. No demangling, pairing, value/type inference,
// owner resolution, renaming or extent changes. Unknown profiles stay generic.
std::optional<GeneratedSymbolHint> inspect_generated_symbol(std::string_view name,
                                                            std::string_view profile = {}) noexcept;
// `?$S3@?1??f@@YAXXZ@4EA`: the guard of a function's static locals. The object counts the number, so it changes
// between builds. Gives the rest of the name after the block number: the function and the guard's type. A COFF name
// can start with `_`, and a VC5 name can end in another `$S` number, which the result leaves out.
std::optional<std::string_view> static_guard_scope(std::string_view name) noexcept;
// Refresh one owned informational annotation. All other input fields remain
// unchanged. Allocation/cancellation refusal leaves the input unchanged. Full
// annotation capacity may omit an optional hint; callers can inspect it directly.
bool annotate_generated_symbol(SymbolInput&, std::string_view profile = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
