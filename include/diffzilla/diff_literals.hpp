#pragma once
#include "diffzilla/diff.hpp"
#include <array>

namespace diffzilla {
class PeImage;
}
namespace diffzilla::diff {
enum class RealNameFormat { RawBits, Extended };
enum class RealNameStatus { Ordinary, Value, Unsupported };
struct RealLiteralName {
  RealNameStatus status = RealNameStatus::Ordinary;
  RealNameFormat format = RealNameFormat::RawBits;
  std::uint8_t width = 0;
  std::array<std::byte, 8> value{};
  std::string_view problem;
  // A legacy __real@4@ or __real@8@ name with bits below the stored width:
  // value is the name's 80-bit value rounded to nearest, ties to even, as
  // VC6 stores it. The exact spelling of the same bytes is a different name.
  bool rounded = false;
  std::span<const std::byte> bytes() const noexcept {
    return {value.data(), width};
  }
};
// Decode a reserved value-name spelling. This does not establish that any
// definition contains these bytes. Modern bit names need not have float type.
RealLiteralName parse_real_literal_name(std::string_view) noexcept;
// Compute the exact spelling from actual stored bits, infinity and NaN
// included. No host floating-point arithmetic or decimal conversion is used.
std::optional<std::string> real_literal_name(std::span<const std::byte>,
                                             RealNameFormat);
// The VC5/VC6 string literal name of a literal's bytes, terminator included:
// ??_C@_0 for narrow text or ??_C@_1 for wide text, the length, a checksum of
// every byte, and up to 32 bytes (narrow) or 20 UTF-16 code units (wide).
std::string string_literal_name(std::span<const std::byte>, bool wide);
struct StringLiteralName {
  bool wide = false;
  std::uint32_t length = 0;
  std::uint16_t checksum = 0;
};
// The width, length and checksum a ??_C@_0 or ??_C@_1 name spells. Any other
// spelling has none. This does not check the name against any bytes.
std::optional<StringLiteralName> parse_string_literal_name(std::string_view) noexcept;
// Raw observations from an already identity-checked original image. Does not
// clear structural/conflict diagnostics supplied by its caller.
void capture_real_literal_values(SymbolInput &, const PeImage &,
                                 const NativeTaskControl * = nullptr);
// Checks a recognized defined value-name against local initialized bytes.
// Undefined names have no local payload to check; no linked value is inferred.
// work is a shared relocation-visit ledger, capped at four million.
std::optional<std::string> real_literal_definition_problem(const Object&, std::size_t symbol_index,
    std::size_t& work, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
