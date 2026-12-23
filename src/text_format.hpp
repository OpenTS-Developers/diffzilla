#pragma once

#include <array>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace diffzilla::detail {
// Bounded conversion cannot swallow allocation failures. Only constructing the
// returned string allocates, and that operation propagates its exception.
inline std::string hex(std::uint64_t value)
{
    std::array<char, 18> buffer{};
    buffer[0] = '0'; buffer[1] = 'x';
    const auto result = std::to_chars(buffer.data() + 2, buffer.data() + buffer.size(), value, 16);
    return {buffer.data(), static_cast<std::size_t>(result.ptr - buffer.data())};
}

inline std::string signed_hex(std::int64_t value)
{
    if (value >= 0) return hex(static_cast<std::uint64_t>(value));
    // Unsigned subtraction also represents the magnitude of INT64_MIN.
    std::array<char, 19> buffer{};
    buffer[0] = '-'; buffer[1] = '0'; buffer[2] = 'x';
    const auto magnitude = std::uint64_t{0} - static_cast<std::uint64_t>(value);
    const auto result = std::to_chars(buffer.data() + 3, buffer.data() + buffer.size(), magnitude, 16);
    return {buffer.data(), static_cast<std::size_t>(result.ptr - buffer.data())};
}

inline std::string quote_toml_string(std::string_view text)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string output = "\"";
    for (unsigned char c : text) {
        if (c == '\\' || c == '"') { output += '\\'; output += static_cast<char>(c); }
        else if (c < 32 || c == 127) {
            output += "\\u00";
            output += digits[c >> 4]; output += digits[c & 15];
        } else output += static_cast<char>(c);
    }
    output += '"';
    return output;
}
// A name of an object or library for a message: each byte that is not printable ASCII becomes \xNN.
inline std::string printable_name(std::string_view name)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    for (unsigned char c : name) {
        if (c >= 32 && c < 127) output += static_cast<char>(c);
        else { output += "\\x"; output += digits[c >> 4]; output += digits[c & 15]; }
    }
    return output;
}
} // namespace diffzilla::detail
