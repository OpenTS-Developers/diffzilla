#include "diffzilla/diff_mask.hpp"

#include <algorithm>
#include <limits>

namespace diffzilla
{
std::string_view diff_mask_location_name(DiffMaskLocation value) noexcept
{
    switch (value) {
    case DiffMaskLocation::File:
        return "file";
    case DiffMaskLocation::Rva:
        return "rva";
    case DiffMaskLocation::Symbol:
        return "symbol";
    }
    return {};
}
std::string_view diff_mask_side_name(DiffMaskSide value) noexcept
{
    switch (value) {
    case DiffMaskSide::Target:
        return "target";
    case DiffMaskSide::Base:
        return "base";
    case DiffMaskSide::Both:
        return "both";
    }
    return {};
}
std::string_view diff_mask_kind_name(DiffMaskKind value) noexcept
{
    switch (value) {
    case DiffMaskKind::Timestamp:
        return "timestamp";
    case DiffMaskKind::Debug:
        return "debug";
    case DiffMaskKind::HeaderSlack:
        return "header-slack";
    case DiffMaskKind::CompilerJunk:
        return "compiler-junk";
    case DiffMaskKind::Unsolved:
        return "unsolved";
    case DiffMaskKind::PostLinkPatch:
        return "post-link-patch";
    }
    return {};
}
namespace
{
void need(bool condition, const char* message)
{
    if (!condition)
        throw ValidationError(std::string("Diff mask: ") + message);
}
void text(std::string_view value, bool required)
{
    need(value.size() <= 4096, "field exceeds 4 KiB");
    need(!required || std::ranges::any_of(value, [](unsigned char c) { return c > 32; }), "required field is empty");
    for (unsigned char c : value)
        need(c >= 32 && c != 127, "control character in field");
}
} // namespace
void validate_diff_mask_policy(const DiffMaskPolicy& policy)
{
    need(policy.confirmation_bytes > 0 && policy.confirmation_bytes <= 64 * 1024 * 1024,
         "confirmation threshold must be between 1 byte and 64 MiB");
}
void validate_diff_mask(const DiffMask& mask, const DiffMaskPolicy& policy)
{
    validate_diff_mask_policy(policy);
    text(mask.id, true);
    text(mask.note, true);
    text(mask.unit, false);
    text(mask.symbol, false);
    text(mask.patch, false);
    need(mask.image_sha256.size() == 64 &&
             std::ranges::all_of(mask.image_sha256,
                                 [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
         "original image SHA-256 must be 64 lowercase hexadecimal digits");
    need(!diff_mask_location_name(mask.location).empty() && !diff_mask_side_name(mask.side).empty() &&
             !diff_mask_kind_name(mask.kind).empty(),
         "invalid enum value");
    need(mask.size > 0 && mask.offset <= std::numeric_limits<std::uint64_t>::max() - mask.size,
         "empty or overflowing range");
    need(mask.location != DiffMaskLocation::Rva || mask.offset + mask.size <= (std::uint64_t{1} << 32),
         "RVA range exceeds PE32");
    need((mask.location == DiffMaskLocation::Symbol) == !mask.symbol.empty(),
         "symbol ID is required only for symbol-relative masks");
    need((mask.kind == DiffMaskKind::PostLinkPatch) == !mask.patch.empty(),
         "patch ID is required only for post-link-patch masks");
    need(mask.size <= policy.confirmation_bytes || mask.confirmed_large, "Confirm the large range before applying it");
}
} // namespace diffzilla
