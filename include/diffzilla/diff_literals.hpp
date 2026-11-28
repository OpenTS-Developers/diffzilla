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
  std::span<const std::byte> bytes() const noexcept {
    return {value.data(), width};
  }
};
// Decode a reserved value-name spelling. This does not establish that any
// definition contains these bytes. Modern bit names need not have float type.
RealLiteralName parse_real_literal_name(std::string_view) noexcept;
// Compute spelling from actual stored bits. Legacy non-finite forms remain
// unsupported; no host floating-point arithmetic or decimal conversion is used.
std::optional<std::string> real_literal_name(std::span<const std::byte>,
                                             RealNameFormat);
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
