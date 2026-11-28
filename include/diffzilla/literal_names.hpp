#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"

namespace diffzilla
{
enum class LiteralNameStatus { Renamed, Current, Duplicate, Refused };
std::string_view literal_name_status(LiteralNameStatus) noexcept;

struct LiteralNameResult {
    StableId symbol;
    std::string before, after;
    LiteralNameStatus status = LiteralNameStatus::Refused;
    std::string reason;
};
struct LiteralNameSummary {
    std::vector<LiteralNameResult> literals;
    std::size_t renamed = 0, current = 0, duplicates = 0, refused = 0;
};

// Checks every data symbol with a reserved __real@ value name against the
// original image bytes it names, keeping the name's own encoding (VC6 extended
// or raw bits). A mismatching name is replaced by the name computed from the
// stored bits (6.12, verified by the bytes). Unbacked storage, a relocated field,
// a width/size mismatch, or a computed name another symbol already uses is
// reported and left unchanged.
LiteralNameSummary review_literal_names(const Project&, const PeImage&, std::string_view module_id = {},
                                        const NativeTaskControl* = nullptr);
void apply_literal_names(Project& draft, const PeImage&, const LiteralNameSummary&);
std::string literal_names_report(const LiteralNameSummary&);
} // namespace diffzilla
