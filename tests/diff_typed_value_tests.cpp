#include "../src/diff_typed_value.hpp"
#include "codeview_fixture.hpp"
#include "diffzilla/diff_data_view.hpp"
#include <array>
#include <bit>
#include <charconv>
#include <cfenv>
#include <iostream>
#include <limits>
#include <locale>
#include <random>
#include "test_case.hpp"

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
using ::diffzilla::test::need;
std::vector<std::byte> bytes(std::uint64_t value, unsigned width)
{
    std::vector<std::byte> out;
    for (unsigned n = 0; n < width; ++n)
        out.push_back(std::byte((value >> (n * 8)) & 255));
    return out;
}
void relocation_capture_diagnostics()
{
    using namespace diffzilla::testing::codeview;
    for (unsigned mode = 0; mode < 5; ++mode) {
        RawSection payload{".data", {}, 0xc0300040, {}};
        payload.data.resize(12);
        payload.data[6] = std::byte{0xa0};
        payload.data[7] = std::byte{0x3f}; // _scalar is 1.25f.
        const auto offset = mode == 2 ? 2u : mode == 3 ? 4u : mode == 4 ? 8u : 0u;
        const auto kind = mode == 1 ? 1u : mode == 2 ? 6u : mode == 3 ? 7u : 0x99u;
        payload.relocations.push_back({offset, 3, static_cast<std::uint16_t>(kind)});
        RawSection types{".debug$T", {}, 0x42100040, {}};
        types.data.u(2, 4);
        RawSection symbols{".debug$S", {}, 0x42100040, {}};
        symbols.data.u(2, 4);
        Bytes declaration;
        declaration.u(0x40, 4);
        declaration.u(0, 4);
        declaration.u(0, 2);
        declaration.pascal("scalar");
        const auto at = record(symbols.data, 0x1008, declaration);
        symbols.relocations = {{static_cast<std::uint32_t>(at + 8), 1, 0x0b},
                               {static_cast<std::uint32_t>(at + 12), 1, 0x0a}};
        const auto object = d::parse_coff(
            coff({payload, types, symbols},
                 {{"_earlier", 0, 1, 2}, {"_scalar", 4, 1, 2}, {"_tail", 8, 1, 2}, {"_external", 0, 0, 2}}));
        const auto input = d::read_rebuilt_symbol(object, 1);
        // Mode 3 is a DIR32NB inside the symbol: a reference the comparer reads now (B10), not an unsupported one.
        const bool diagnosed = mode == 0 || mode == 2;
        need(input.size == 4 && input.debug_type && input.debug_type->value_kind == d::DebugValueKind::Float32,
             "Scalar test lost its independent type/byte evidence");
        need(!input.diagnostics.empty() == diagnosed, "Unsupported/crossing relocation diagnostics lost scope");
        const auto result = d::compare(input, input);
        need(result.complete == !diagnosed, "Unknown relocation became a complete comparison");
        d::DataViewOptions options;
        options.mode = d::DataViewMode::Typed;
        const auto view = d::render_data_view(input, input, result, options);
        std::string text;
        for (const auto& row : view.rows)
            for (const auto& token : row.base->tokens)
                text += token.text;
        // A relocated field, DIR32NB included, holds a target and is never shown as the scalar its placeholder spells.
        need((text.find("= 1.25") == std::string::npos) == (diagnosed || mode == 3),
             "Unsupported/crossing relocation placeholder became a literal scalar value");
        need(view.rows.size() == 1 && view.rows.front().base->length == 4, "Diagnostic projection lost raw bytes");
    }
}

void tests()
{
    using K = d::DebugValueKind;
    const auto check = [](K kind, std::uint64_t value, unsigned width, const char* expected,
                          std::optional<std::uint8_t> offset = {}, std::optional<std::uint8_t> count = {}) {
        need(d::format_debug_value(kind, bytes(value, width), offset, count) == expected, "Wrong typed scalar value");
    };
    check(K::SignedInteger, 0x80, 1, "-128");
    check(K::SignedInteger, 0xffff, 2, "-1");
    check(K::SignedInteger, 0x80000000, 4, "-2147483648");
    check(K::SignedInteger, 0x8000000000000000ull, 8, "-9223372036854775808");
    check(K::SignedInteger, 0x7fffffffffffffffull, 8, "9223372036854775807");
    check(K::UnsignedInteger, UINT64_MAX, 8, "18446744073709551615");
    check(K::SignedInteger, 0xb8, 4, "-1", std::uint8_t{3}, std::uint8_t{3});
    check(K::UnsignedInteger, 0xb8, 4, "7", std::uint8_t{3}, std::uint8_t{3});
    check(K::UnsignedInteger, UINT64_MAX, 8, "18446744073709551615", std::uint8_t{0}, std::uint8_t{64});
    check(K::Boolean, 0, 1, "false");
    check(K::Boolean, 1, 1, "true");
    check(K::Boolean, 2, 1, "true (raw 0x02)");
    const auto escaped = [](std::string_view value) {
        return std::string(1, char(39)) + char(92) + std::string(value) + char(39);
    };
    check(K::Character8, 0, 1, escaped("0").c_str());
    check(K::Character8, 10, 1, escaped("n").c_str());
    check(K::Character8, 39, 1, escaped(std::string(1, char(39))).c_str());
    check(K::Character8, 92, 1, escaped(std::string(1, char(92))).c_str());
    check(K::Character8, 'A', 1, "'A'");
    check(K::Character8, 0xff, 1, escaped("xFF").c_str());
    check(K::Character16, 0xd800, 2, "code unit 0xD800");
    check(K::Pointer32, 0x401230, 4, "0x00401230");
    check(K::Float32, 0x3fa00000, 4, "1.25");
    check(K::Float64, 0x3ff4000000000000ull, 8, "1.25");
    check(K::Float32, 0x80000000, 4, "-0");
    check(K::Float64, 0, 8, "0");
    check(K::Float32, 0x7f800000, 4, "+inf");
    check(K::Float64, 0xfff0000000000000ull, 8, "-inf");
    check(K::Float32, 0x7fa00001, 4, "NaN(0x7FA00001)"); // Signalling payload is never evaluated.
    check(K::Float64, 0xfff8000000000042ull, 8, "NaN(0xFFF8000000000042)");
    // long double: exact doubles print as doubles, others as exact hex floats.
    const auto real80 = [](std::uint16_t top, std::uint64_t significand) {
        std::vector<std::byte> out;
        for (unsigned n = 0; n < 8; ++n) out.push_back(std::byte((significand >> (8 * n)) & 255));
        out.push_back(std::byte(top & 255));
        out.push_back(std::byte(top >> 8));
        return d::format_debug_value(K::Float80, out).value_or("<none>");
    };
    need(real80(0x3FFF, 0xA000000000000000ull) == "1.25", "Exact long double did not print as a double");
    need(real80(0xBFFF, 0x8000000000000000ull) == "-1", "Negative long double");
    need(real80(0x3FFF, 0x8000000000000001ull) == "0x1.0000000000000002p+0", "Inexact long double was not exact hex");
    need(real80(0x7FFE, 0x8000000000000000ull) == "0x1p+16383", "Out-of-double-range long double");
    need(real80(0x0000, 0x0000000000000001ull) == "0x0.0000000000000002p-16382", "Denormal long double");
    need(real80(0x8000, 0) == "-0" && real80(0x7FFF, 0x8000000000000000ull) == "+inf", "Signed zero or infinity");
    need(real80(0x7FFF, 0xC000000000000000ull) == "NaN(0x7FFFC000000000000000)", "Long double NaN");
    need(real80(0x3FFF, 0x2000000000000000ull) == "unnormal (raw 0x3FFF2000000000000000)", "Unnormal admitted");
    need(real80(0x0000, 0x8000000000000000ull) == "pseudo-denormal (raw 0x00008000000000000000)", "Pseudo-denormal");
    need(!d::format_debug_value(K::Float80, bytes(1, 8)), "Eight bytes became a long double");
    for (const auto kind : {K::Unknown, K::Float64, K::Character16, K::Pointer32})
        need(!d::format_debug_value(kind, bytes(1, 1)), "Unsupported width became a scalar");
    need(!d::format_debug_value(K::SignedInteger, bytes(1, 4), {}, std::uint8_t{1}),
         "Incomplete bit geometry admitted");
    need(!d::format_debug_value(K::SignedInteger, bytes(1, 4), std::uint8_t{31}, std::uint8_t{2}),
         "Crossing bit geometry admitted");
    need(!d::format_debug_value(K::Float32, bytes(1, 4), std::uint8_t{0}, std::uint8_t{1}), "Float bitfield admitted");
    need(!d::format_debug_value(K::UnsignedInteger, bytes(1, 4), std::uint8_t{0}, std::uint8_t{0}),
         "Empty bitfield admitted");
    need(!d::format_debug_value(K::SignedInteger, std::span<const std::byte>{}), "Empty backing interpreted");
    std::feclearexcept(FE_ALL_EXCEPT);
    check(K::Float32, 0x7fa00001, 4, "NaN(0x7FA00001)");
    check(K::Float64, 0x7ff0000000000001ull, 8, "NaN(0x7FF0000000000001)");
    need(!std::fetestexcept(FE_INVALID), "Formatting evaluated a signalling NaN");
    struct Comma : std::numpunct<char> {
        char do_decimal_point() const override { return ','; }
    };
    const auto previous_locale = std::locale();
    struct Restore {
        std::locale locale;
        ~Restore() { std::locale::global(locale); }
    } restore{previous_locale};
    std::locale::global(std::locale(previous_locale, new Comma));
    check(K::Float32, 0x3fa00000, 4, "1.25");
    check(K::Float64, 0x3ff4000000000000ull, 8, "1.25");
    // Independent integer oracle across every signed 8-bit value and bit range.
    for (unsigned value = 0; value < 256; ++value) {
        const auto expected = std::to_string(value < 128 ? int(value) : int(value) - 256);
        need(d::format_debug_value(K::SignedInteger, bytes(value, 1)) == expected, "Signed byte oracle disagrees");
        for (unsigned width = 1; width <= 8; ++width)
            for (unsigned offset = 0; offset + width <= 8; ++offset) {
                const auto extracted = (value >> offset) % (1u << width);
                const auto expected_signed =
                    extracted < (1u << (width - 1)) ? int(extracted) : int(extracted) - int(1u << width);
                need(d::format_debug_value(K::SignedInteger, bytes(value, 1), static_cast<std::uint8_t>(offset),
                                           static_cast<std::uint8_t>(width)) == std::to_string(expected_signed),
                     "Signed bitfield oracle disagrees");
            }
    }
    // Decimal roundtrips cover finite normals and subnormals without host locale.
    std::mt19937_64 random(0x6734);
    for (unsigned n = 0; n < 2000; ++n) {
        const auto raw = random();
        if (((raw >> 52) & 0x7ff) == 0x7ff)
            continue;
        const auto printed = d::format_debug_value(K::Float64, bytes(raw, 8));
        need(printed.has_value(), "Finite double formatting failed");
        double roundtrip = 0;
        const auto parsed = std::from_chars(printed->data(), printed->data() + printed->size(), roundtrip);
        need(parsed.ec == std::errc{} && parsed.ptr == printed->data() + printed->size() &&
                 std::bit_cast<std::uint64_t>(roundtrip) == raw,
             "Double decimal roundtrip lost bits");
        const auto single = static_cast<std::uint32_t>(raw);
        if (((single >> 23) & 0xff) == 0xff)
            continue;
        const auto single_text = d::format_debug_value(K::Float32, bytes(single, 4));
        float single_roundtrip = 0;
        need(single_text.has_value(), "Finite float formatting failed");
        const auto single_parsed =
            std::from_chars(single_text->data(), single_text->data() + single_text->size(), single_roundtrip);
        need(single_parsed.ec == std::errc{} && single_parsed.ptr == single_text->data() + single_text->size() &&
                 std::bit_cast<std::uint32_t>(single_roundtrip) == single,
             "Float decimal roundtrip lost bits");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
        {"relocation_capture_diagnostics", relocation_capture_diagnostics},
    });
}
