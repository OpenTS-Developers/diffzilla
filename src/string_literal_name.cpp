#include "diffzilla/diff_literals.hpp"

#include <array>
#include <cstdint>

namespace diffzilla::diff {
namespace {
// The checksum tables of the VC5/VC6 string literal name.
constexpr std::array<std::uint8_t, 256> low_table{
      0,   1,   3,   2,   6,   7,   5,   4,  13,  12,  14,  15,  11,  10,   8,   9,
     26,  27,  25,  24,  28,  29,  31,  30,  23,  22,  20,  21,  17,  16,  18,  19,
     52,  53,  55,  54,  50,  51,  49,  48,  57,  56,  58,  59,  63,  62,  60,  61,
     46,  47,  45,  44,  40,  41,  43,  42,  35,  34,  32,  33,  37,  36,  38,  39,
    105, 104, 106, 107, 111, 110, 108, 109, 100, 101, 103, 102,  98,  99,  97,  96,
    115, 114, 112, 113, 117, 116, 118, 119, 126, 127, 125, 124, 120, 121, 123, 122,
     93,  92,  94,  95,  91,  90,  88,  89,  80,  81,  83,  82,  86,  87,  85,  84,
     71,  70,  68,  69,  65,  64,  66,  67,  74,  75,  73,  72,  76,  77,  79,  78,
    210, 211, 209, 208, 212, 213, 215, 214, 223, 222, 220, 221, 217, 216, 218, 219,
    200, 201, 203, 202, 206, 207, 205, 204, 197, 196, 198, 199, 195, 194, 192, 193,
    230, 231, 229, 228, 224, 225, 227, 226, 235, 234, 232, 233, 237, 236, 238, 239,
    252, 253, 255, 254, 250, 251, 249, 248, 241, 240, 242, 243, 247, 246, 244, 245,
    187, 186, 184, 185, 189, 188, 190, 191, 182, 183, 181, 180, 176, 177, 179, 178,
    161, 160, 162, 163, 167, 166, 164, 165, 172, 173, 175, 174, 170, 171, 169, 168,
    143, 142, 140, 141, 137, 136, 138, 139, 130, 131, 129, 128, 132, 133, 135, 134,
    149, 148, 150, 151, 147, 146, 144, 145, 152, 153, 155, 154, 158, 159, 157, 156,
};
constexpr std::array<std::uint8_t, 256> high_table{
      0, 165,  74, 239, 148,  49, 222, 123,  40, 141,  98, 199, 188,  25, 246,  83,
     80, 245,  26, 191, 196,  97, 142,  43, 120, 221,  50, 151, 236,  73, 166,   3,
    161,   4, 235,  78,  53, 144, 127, 218, 137,  44, 195, 102,  29, 184,  87, 242,
    241,  84, 187,  30, 101, 192,  47, 138, 217, 124, 147,  54,  77, 232,   7, 162,
     66, 231,   8, 173, 214, 115, 156,  57, 106, 207,  32, 133, 254,  91, 180,  17,
     18, 183,  88, 253, 134,  35, 204, 105,  58, 159, 112, 213, 174,  11, 228,  65,
    227,  70, 169,  12, 119, 210,  61, 152, 203, 110, 129,  36,  95, 250,  21, 176,
    179,  22, 249,  92,  39, 130, 109, 200, 155,  62, 209, 116,  15, 170,  69, 224,
    133,  32, 207, 106,  17, 180,  91, 254, 173,   8, 231,  66,  57, 156, 115, 214,
    213, 112, 159,  58,  65, 228,  11, 174, 253,  88, 183,  18, 105, 204,  35, 134,
     36, 129, 110, 203, 176,  21, 250,  95,  12, 169,  70, 227, 152,  61, 210, 119,
    116, 209,  62, 155, 224,  69, 170,  15,  92, 249,  22, 179, 200, 109, 130,  39,
    199,  98, 141,  40,  83, 246,  25, 188, 239,  74, 165,   0, 123, 222,  49, 148,
    151,  50, 221, 120,   3, 166,  73, 236, 191,  26, 245,  80,  43, 142,  97, 196,
    102, 195,  44, 137, 242,  87, 184,  29,  78, 235,   4, 161, 218, 127, 144,  53,
     54, 147, 124, 217, 162,   7, 232,  77,  30, 187,  84, 241, 138,  47, 192, 101,
};
constexpr std::array<std::uint8_t, 256> byte_table{
      0, 151,  46, 185,  92, 203, 114, 229, 184,  47, 150,   1, 228, 115, 202,  93,
    112, 231,  94, 201,  44, 187,   2, 149, 200,  95, 230, 113, 148,   3, 186,  45,
    224, 119, 206,  89, 188,  43, 146,   5,  88, 207, 118, 225,   4, 147,  42, 189,
    144,   7, 190,  41, 204,  91, 226, 117,  40, 191,   6, 145, 116, 227,  90, 205,
    192,  87, 238, 121, 156,  11, 178,  37, 120, 239,  86, 193,  36, 179,  10, 157,
    176,  39, 158,   9, 236, 123, 194,  85,   8, 159,  38, 177,  84, 195, 122, 237,
     32, 183,  14, 153, 124, 235,  82, 197, 152,  15, 182,  33, 196,  83, 234, 125,
     80, 199, 126, 233,  12, 155,  34, 181, 232, 127, 198,  81, 180,  35, 154,  13,
    128,  23, 174,  57, 220,  75, 242, 101,  56, 175,  22, 129, 100, 243,  74, 221,
    240, 103, 222,  73, 172,  59, 130,  21,  72, 223, 102, 241,  20, 131,  58, 173,
     96, 247,  78, 217,  60, 171,  18, 133, 216,  79, 246,  97, 132,  19, 170,  61,
     16, 135,  62, 169,  76, 219,  98, 245, 168,  63, 134,  17, 244,  99, 218,  77,
     64, 215, 110, 249,  28, 139,  50, 165, 248, 111, 214,  65, 164,  51, 138,  29,
     48, 167,  30, 137, 108, 251,  66, 213, 136,  31, 166,  49, 212,  67, 250, 109,
    160,  55, 142,  25, 252, 107, 210,  69,  24, 143,  54, 161,  68, 211, 106, 253,
    208,  71, 254, 105, 140,  27, 162,  53, 104, 255,  70, 209,  52, 163,  26, 141,
};

std::uint16_t checksum(std::span<const std::byte> bytes) noexcept
{
    std::uint8_t low = 0, high = 0;
    for (const auto value : bytes) {
        const auto mixed = static_cast<std::uint8_t>(low_table[low] ^ high_table[high]);
        low = high;
        high = byte_table[std::to_integer<std::uint8_t>(value) ^ mixed];
    }
    return static_cast<std::uint16_t>((high << 8) | low);
}

void put_number(std::string& out, std::uint32_t number)
{
    if (number == 0) { out += "A@"; return; }
    if (number <= 10) { out += static_cast<char>('0' + number - 1); return; }
    std::string digits;
    for (; number; number >>= 4) digits.insert(digits.begin(), static_cast<char>('A' + (number & 0xf)));
    out += digits;
    out += '@';
}

bool letter(std::uint8_t value) noexcept { return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z'); }

void put_character(std::string& out, std::uint8_t value)
{
    if (value < 0x80 && (letter(value) || (value >= '0' && value <= '9') || value == '_' || value == '$')) {
        out += static_cast<char>(value);
        return;
    }
    out += '?';
    if (letter(value & 0x7f)) { out += static_cast<char>(value & 0x7f); return; }
    constexpr std::string_view special = ",/\\:. \n\t'-";
    if (const auto digit = special.find(static_cast<char>(value)); value < 0x80 && digit != special.npos) {
        out += static_cast<char>('0' + digit);
        return;
    }
    out += '$';
    out += static_cast<char>('A' + (value >> 4));
    out += static_cast<char>('A' + (value & 0xf));
}

// One number as the name spells it: a digit for 1 to 10, else hex letters A to P and '@'.
std::optional<std::uint32_t> take_number(std::string_view& text) noexcept
{
    if (text.empty()) return std::nullopt;
    if (text.front() >= '0' && text.front() <= '9') {
        const auto value = static_cast<std::uint32_t>(text.front() - '0' + 1);
        text.remove_prefix(1);
        return value;
    }
    std::uint64_t value = 0;
    std::size_t used = 0;
    for (; used < text.size() && text[used] != '@'; ++used) {
        if (text[used] < 'A' || text[used] > 'P' || used == 8) return std::nullopt;
        value = value << 4 | static_cast<std::uint64_t>(text[used] - 'A');
    }
    if (used == 0 || used == text.size()) return std::nullopt;
    text.remove_prefix(used + 1);
    return static_cast<std::uint32_t>(value);
}
} // namespace

std::string string_literal_name(std::span<const std::byte> bytes, bool wide)
{
    std::string out = wide ? "??_C@_1" : "??_C@_0";
    put_number(out, static_cast<std::uint32_t>(bytes.size()));
    put_number(out, checksum(bytes));
    if (!wide) {
        for (std::size_t n = 0; n < bytes.size() && n < 32; ++n) put_character(out, std::to_integer<std::uint8_t>(bytes[n]));
    } else {
        for (std::size_t n = 0; n < bytes.size() / 2 && n < 20; ++n) {
            put_character(out, std::to_integer<std::uint8_t>(bytes[2 * n + 1]));
            put_character(out, std::to_integer<std::uint8_t>(bytes[2 * n]));
        }
    }
    out += '@';
    return out;
}

std::optional<StringLiteralName> parse_string_literal_name(std::string_view name) noexcept
{
    if (!name.starts_with("??_C@_") || name.size() < 8 || (name[6] != '0' && name[6] != '1') || !name.ends_with('@'))
        return std::nullopt;
    auto rest = name.substr(7);
    const auto length = take_number(rest);
    const auto crc = length ? take_number(rest) : std::nullopt;
    if (!crc || *crc > 0xffff || rest.empty()) return std::nullopt;
    return StringLiteralName{name[6] == '1', *length, static_cast<std::uint16_t>(*crc)};
}
} // namespace diffzilla::diff
