#include "diffzilla/diff_literals.hpp"

#include <string>
#include <vector>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
using ::diffzilla::test::require;

std::vector<std::byte> bytes(std::string_view hex)
{
    std::vector<std::byte> out;
    for (std::size_t at = 0; at + 1 < hex.size(); at += 2)
        out.push_back(static_cast<std::byte>(std::stoi(std::string(hex.substr(at, 2)), nullptr, 16)));
    return out;
}

void check(std::string_view hex, bool wide, std::string_view expected)
{
    const auto name = diff::string_literal_name(bytes(hex), wide);
    require(name == expected, "Expected " + std::string(expected) + ", got " + name);
    const auto parsed = diff::parse_string_literal_name(name);
    require(parsed && parsed->wide == wide && parsed->length == hex.size() / 2, "The name did not parse back: " + name);
}

// Names and bytes from a retail VC6 build.
void narrow_names_match_the_compiler()
{
    check("556e6b6e6f776e00", false, "??_C@_07PCHH@Unknown?$AA@");
    check("6f776e00", false, "??_C@_03MBEK@own?$AA@");
    check("4261642064796e616d69635f636173742100", false, "??_C@_0BC@OEMP@Bad?5dynamic_cast?$CB?$AA@");
}

void a_zero_inside_is_part_of_the_name()
{
    check("556e6b6e6f776e0055", false, "??_C@_08LGPC@Unknown?$AAU@");
}

void long_text_spells_only_32_bytes()
{
    check("5b5075626c69634b65795d0a313d41696852764e6f4962546e3835465a52594e5a5263542b69364b70552b6d614373457172335135712b4c444235744837547a3271513338560a0a00",
          false, "??_C@_0EJ@NPIK@?$FLPublicKey?$FN?61?$DNAihRvNoIbTn85FZRYN@");
}

void wide_names_spell_each_unit_high_byte_first()
{
    check("28006e0075006c006c0029000000", true, "??_C@_1O@POHA@?$AA?$CI?$AAn?$AAu?$AAl?$AAl?$AA?$CJ?$AA?$AA@");
}

void numbers_follow_the_compiler_encoding()
{
    const auto empty = diff::string_literal_name({}, false);
    require(empty.starts_with("??_C@_0A@"), "A zero length is not A@: " + empty);
    const auto parsed = diff::parse_string_literal_name("??_C@_0BA@ABCD@x@");
    require(parsed && parsed->length == 16 && parsed->checksum == 0x0123, "Hex numbers did not parse");
    require(!diff::parse_string_literal_name("??_C@_2A@A@@") && !diff::parse_string_literal_name("__real@3f800000")
            && !diff::parse_string_literal_name("??_C@_0Q@A@x@") && !diff::parse_string_literal_name("??_C@_03ABCDEFGHI@x@"),
            "A malformed name parsed");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"narrow_names_match_the_compiler", narrow_names_match_the_compiler},
        {"a_zero_inside_is_part_of_the_name", a_zero_inside_is_part_of_the_name},
        {"long_text_spells_only_32_bytes", long_text_spells_only_32_bytes},
        {"wide_names_spell_each_unit_high_byte_first", wide_names_spell_each_unit_high_byte_first},
        {"numbers_follow_the_compiler_encoding", numbers_follow_the_compiler_encoding},
    });
}
