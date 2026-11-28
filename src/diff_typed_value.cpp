#include "diff_typed_value.hpp"
#include <bit>
#include <charconv>
#include <limits>

namespace diffzilla::diff
{
namespace
{
std::string hex(std::uint64_t value, unsigned width)
{
    std::string result(width, '0');
    for (unsigned n = 0; n < width; ++n) {
        result[width - n - 1] = "0123456789ABCDEF"[value & 15];
        value >>= 4;
    }
    return result;
}
template <class Float, class Bits> std::optional<std::string> real(Bits bits)
{
    if constexpr (sizeof(Float) == sizeof(Bits) && std::numeric_limits<Float>::is_iec559) {
        constexpr unsigned fraction = sizeof(Bits) == 4 ? 23 : 52;
        constexpr unsigned exponent = sizeof(Bits) == 4 ? 8 : 11;
        constexpr Bits fraction_mask = (Bits{1} << fraction) - 1;
        constexpr Bits exponent_mask = (Bits{1} << exponent) - 1;
        const bool negative = (bits >> (fraction + exponent)) != 0;
        if (((bits >> fraction) & exponent_mask) == exponent_mask) {
            if (bits & fraction_mask)
                return "NaN(0x" + hex(bits, sizeof(Bits) * 2) + ")";
            return negative ? "-inf" : "+inf";
        }
        if ((bits & ~(Bits{1} << (fraction + exponent))) == 0)
            return negative ? "-0" : "0";
        char buffer[128];
        const auto converted = std::to_chars(buffer, buffer + sizeof(buffer), std::bit_cast<Float>(bits),
                                             std::chars_format::general, std::numeric_limits<Float>::max_digits10);
        if (converted.ec == std::errc{}) {
            Float roundtrip = 0;
            const auto parsed = std::from_chars(buffer, converted.ptr, roundtrip);
            if (parsed.ec == std::errc{} && parsed.ptr == converted.ptr && std::bit_cast<Bits>(roundtrip) == bits)
                return std::string(buffer, converted.ptr);
        }
    }
    return {};
}
// An x87 extended value: 64-bit significand with an explicit integer bit, a
// 15-bit exponent and a sign. A value that a double holds exactly prints as that
// double; any other prints exactly as a hexadecimal float. Encodings the FPU
// does not produce (unnormals, pseudo-NaN/infinity) keep their raw bytes.
std::string real80(std::span<const std::byte> bytes)
{
    std::uint64_t significand = 0;
    for (std::size_t n = 0; n < 8; ++n)
        significand |= std::uint64_t(std::to_integer<unsigned>(bytes[n])) << (8 * n);
    const auto top = std::to_integer<unsigned>(bytes[8]) | std::to_integer<unsigned>(bytes[9]) << 8;
    const bool negative = top & 0x8000;
    const int exponent = static_cast<int>(top & 0x7FFF);
    const bool integer = significand >> 63;
    const auto raw = [&] {
        return "0x" + hex(top, 4) + hex(significand, 16);
    };
    if (exponent == 0x7FFF) {
        if (!integer)
            return "invalid (raw " + raw() + ")";
        if (significand << 1)
            return "NaN(" + raw() + ")";
        return negative ? "-inf" : "+inf";
    }
    if (exponent != 0 && !integer)
        return "unnormal (raw " + raw() + ")";
    if (significand == 0)
        return negative ? "-0" : "0";
    if (exponent == 0 && integer)
        return "pseudo-denormal (raw " + raw() + ")";
    // Exact double: in the normal double range with at most 53 significant bits.
    const int unbiased = exponent - 16383;
    if (exponent != 0 && unbiased >= -1022 && unbiased <= 1023 && (significand & 0x7FF) == 0) {
        const std::uint64_t bits = (negative ? std::uint64_t{1} << 63 : 0) | std::uint64_t(unbiased + 1023) << 52
            | ((significand << 1) >> 12);
        if (auto text = real<double>(bits))
            return *text;
    }
    // Hexadecimal float: leading digit, fraction digits without trailing zeros.
    auto fraction = hex(significand << 1, 16);
    while (!fraction.empty() && fraction.back() == '0')
        fraction.pop_back();
    const int power = exponent == 0 ? -16382 : unbiased;
    return std::string(negative ? "-" : "") + (integer ? "0x1" : "0x0") + (fraction.empty() ? "" : "." + fraction)
        + "p" + (power < 0 ? "-" : "+") + std::to_string(power < 0 ? -power : power);
}
} // namespace
std::optional<std::string> format_debug_value(DebugValueKind kind, std::span<const std::byte> bytes,
                                              std::optional<std::uint8_t> bit_offset,
                                              std::optional<std::uint8_t> bit_size)
{
    if (kind == DebugValueKind::Float80)
        return bytes.size() == 10 && !bit_offset && !bit_size ? std::optional<std::string>{real80(bytes)} : std::nullopt;
    if (bytes.size() != 1 && bytes.size() != 2 && bytes.size() != 4 && bytes.size() != 8)
        return {};
    std::uint64_t value = 0;
    for (std::size_t n = 0; n < bytes.size(); ++n)
        value |= std::uint64_t(std::to_integer<unsigned>(bytes[n])) << (8 * n);
    unsigned width = static_cast<unsigned>(bytes.size() * 8);
    if (bit_offset.has_value() != bit_size.has_value())
        return {};
    if (bit_size) {
        if (!*bit_size || *bit_offset >= width || *bit_size > width - *bit_offset ||
            (kind != DebugValueKind::SignedInteger && kind != DebugValueKind::UnsignedInteger &&
             kind != DebugValueKind::Boolean))
            return {};
        width = *bit_size;
        value >>= *bit_offset;
        if (width < 64)
            value &= (std::uint64_t{1} << width) - 1;
    }
    switch (kind) {
    case DebugValueKind::SignedInteger:
        if (value & (std::uint64_t{1} << (width - 1))) {
            const auto mask = width == 64 ? UINT64_MAX : (std::uint64_t{1} << width) - 1;
            return "-" + std::to_string((~value & mask) + 1);
        }
        return std::to_string(value);
    case DebugValueKind::UnsignedInteger:
        return std::to_string(value);
    case DebugValueKind::Boolean:
        if (value < 2)
            return value ? "true" : "false";
        return "true (raw 0x" + hex(value, static_cast<unsigned>(bytes.size() * 2)) + ")";
    case DebugValueKind::Character8:
        if (bytes.size() != 1)
            return {};
        switch (value) {
        case 0:
            return "'\\0'";
        case 9:
            return "'\\t'";
        case 10:
            return "'\\n'";
        case 13:
            return "'\\r'";
        case 39:
            return "'\\''";
        case 92:
            return "'\\\\'";
        }
        return value >= 32 && value < 127 ? "'" + std::string(1, static_cast<char>(value)) + "'"
                                          : "'\\x" + hex(value, 2) + "'";
    case DebugValueKind::Character16:
        return bytes.size() == 2 ? std::optional<std::string>{"code unit 0x" + hex(value, 4)} : std::nullopt;
    case DebugValueKind::Float32:
        return bytes.size() == 4 ? real<float>(static_cast<std::uint32_t>(value)) : std::nullopt;
    case DebugValueKind::Float64:
        return bytes.size() == 8 ? real<double>(value) : std::nullopt;
    case DebugValueKind::Pointer32:
        return bytes.size() == 4 ? std::optional<std::string>{"0x" + hex(value, 8)} : std::nullopt;
    default:
        return {};
    }
}
} // namespace diffzilla::diff
