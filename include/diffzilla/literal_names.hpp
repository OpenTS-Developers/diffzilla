#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/symbol_growth.hpp"

namespace diffzilla
{
enum class LiteralNameStatus { Renamed, Current, Duplicate, Refused };
std::string_view literal_name_status(LiteralNameStatus) noexcept;

struct LiteralNameResult {
    StableId symbol;
    std::string before, after;
    LiteralNameStatus status = LiteralNameStatus::Refused;
    std::string reason;
    bool string = false; // A ??_C@ string literal name, not a __real@ value name.
};
struct LiteralNameCounts {
    std::size_t total = 0, renamed = 0, current = 0, duplicates = 0, refused = 0;
};
struct LiteralNameSummary {
    std::vector<LiteralNameResult> literals;
    std::size_t renamed = 0, current = 0, duplicates = 0, refused = 0;
    LiteralNameCounts reals, strings;
    // Empty when string literal names were checked; otherwise why they were not.
    std::string strings_unsupported;
};

// Checks every data symbol with a reserved __real@ value name against the
// original image bytes it names, keeping the name's own encoding (VC6 extended
// or raw bits). A mismatching name is replaced by the name computed from the
// stored bits (6.12, verified by the bytes). Unbacked storage, a relocated field,
// a width/size mismatch, or a computed name another symbol already uses is
// reported and left unchanged.
// Under the msvc5 or msvc6 compiler profile it also checks every data symbol with
// a ??_C@_0 or ??_C@_1 string literal name against the bytes of its size, in the
// same way. No size, a size that differs from the length in the name, storage
// without file bytes, a reference field inside, and a computed name another symbol
// has are reported and left unchanged. Other profiles leave string names unchecked
// and say so in strings_unsupported. A project of a Watcom compiler is refused.
LiteralNameSummary review_literal_names(const Project&, const PeImage&, std::string_view module_id = {},
                                        const NativeTaskControl* = nullptr);
void apply_literal_names(Project& draft, const PeImage&, const LiteralNameSummary&);
std::string literal_names_report(const LiteralNameSummary&);

// Why a project's compiler profile has no string literal names, or empty for msvc5 and msvc6.
std::string string_literal_support(std::string_view toolchain);

// One data symbol named as a string literal from its original bytes.
struct StringLiteralNaming {
    StableId symbol;
    std::string before, after;
    bool wide = false;
    std::uint64_t length = 0;  // Bytes the name covers, terminator included.
    bool records_size = false; // The symbol had no size, so the plan records the length.
    bool text = false;         // The bytes before the terminator are printable text.
    std::uint64_t grown = 0;   // Bytes the allocation grows by.
    // The claims the growth removes, as symbol_growth_claims_text gives them. Empty when it removes none.
    std::string removed_claims;
    std::string refusal;       // Empty when the plan can be applied.
    std::optional<GrowthBlocker> blocker;
    // The whole group: allocation growth, the rename and size, and the evidence rows.
    std::vector<Operation> operations;
};
// Computes the VC5/VC6 string literal name of a data symbol from the original bytes.
// The length is the symbol's size, or else runs through the first terminator (a zero
// byte, or a zero word for wide text), and the size is then recorded too. When that
// length runs past the allocation, the allocation grows by the rule of plan_symbol_growth.
// It refuses with a reason when the profile is not msvc5 or msvc6, the bytes are not in
// the file, a reference field lies inside, another symbol has the name, or the growth is
// not safe. A symbol that already has the name gets no operations and no refusal.
StringLiteralNaming plan_string_literal_name(const ProjectReadView&, const PeImage&, std::string_view symbol_id,
                                             bool wide);
StringLiteralNaming plan_string_literal_name(const Project&, const PeImage&, std::string_view symbol_id, bool wide);
std::string string_literal_naming_report(const StringLiteralNaming&);
} // namespace diffzilla
