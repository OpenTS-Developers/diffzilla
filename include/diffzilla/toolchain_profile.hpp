#pragma once
#include "diffzilla/model.hpp"
#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace diffzilla
{
// The rules a compiler writes the names in its objects by.
enum class NameScheme {
    Unconfirmed, // No compiler, or one this program has no rules for. A name is still read when it has a Microsoft form.
    Microsoft,   // As VC5 and VC6 write them.
    Watcom,      // No name has a Microsoft form, so one that looks like it is not read as one.
};
enum class JumpTables {
    InFunction,     // After the code of the function that uses the table, inside that function.
    BeforeFunction, // Directly before the function that uses the table, outside the one before it.
};

// The instructions that fill the space from the end of a function to the next multiple of `alignment`, one or more of
// them. Alignment 0 and empty entries: no forms are known.
struct FunctionFill {
    unsigned alignment = 0;
    std::array<std::string_view, 11> forms{};
    friend constexpr bool operator==(const FunctionFill&, const FunctionFill&) = default;
};

// What the project's compiler ([toolchain] compiler in project.toml) says about the original. The compiler that a
// build command runs is another setting, build.environment in the comparison settings, and has no part in this.
struct ToolchainProfile {
    NameScheme names = NameScheme::Unconfirmed;
    // VC5 numbers its float literals ($T12) and gives a static guard a second number (_$S3$S56).
    bool vc5_numbering = false;
    // RTTI base, hierarchy and locator records have the fixed sizes seen in VC5 and VC6 objects.
    bool fixed_rtti_records = false;
    // Value 4 of `attributes` in an RTTI hierarchy record, which marks a class with a repeated base class, is set or left
    // out regardless of the class. Results repeat between identical compiles, but an unrelated change can flip it, and what
    // decides it is unknown. The rule applies to VC6. VC5 (11.00.7022) also leaves the value out, but isn't covered.
    bool unreliable_repeated_base_flag = false;
    // Code reaches fs:[0] through the absolute symbol __except_list.
    bool except_list = false;
    JumpTables jump_tables = JumpTables::InFunction;
    // The fill in code built as the game was, and in the compiler's own libraries, which are aligned further.
    FunctionFill function_fill, library_fill;
    // In an image the linker can add fewer zeros than this after that fill, or after a function without any, in front of
    // the next module or COMDAT. They end at a multiple of the function alignment. 0: unknown.
    unsigned module_alignment = 0;
    // The version of the `toolchain` feature that a project with this compiler needs.
    unsigned feature_version = 1;
    friend constexpr bool operator==(const ToolchainProfile&, const ToolchainProfile&) = default;
};

constexpr ToolchainProfile toolchain_profile(std::string_view compiler) noexcept
{
    using namespace std::string_view_literals;
    ToolchainProfile profile;
    if (compiler == "msvc5" || compiler == "msvc6") {
        profile.names = NameScheme::Microsoft;
        profile.vc5_numbering = compiler == "msvc5";
        profile.fixed_rtti_records = profile.except_list = true;
        profile.unreliable_repeated_base_flag = compiler == "msvc6";
    } else if (compiler == "watcom10.5" || compiler == "watcom10.6") {
        profile.names = NameScheme::Watcom;
        profile.jump_tables = JumpTables::BeforeFunction;
        // nop; mov eax, eax; lea eax, [eax+0]
        profile.function_fill = {4, {"\x90"sv, "\x8b\xc0"sv, "\x8d\x40\x00"sv}};
        // The same, and mov and lea of other registers, also with a scaled index or a four-byte zero.
        profile.library_fill = {16, {"\x90"sv, "\x8b\xc0"sv, "\x8d\x40\x00"sv, "\x8b\xd2"sv, "\x8b\xdb"sv, "\x8b\xc9"sv,
                                     "\x8d\x52\x00"sv, "\x8d\x54\x22\x00"sv, "\x8d\x44\x20\x00"sv,
                                     "\x8d\x80\x00\x00\x00\x00"sv, "\x8d\x92\x00\x00\x00\x00"sv}};
        profile.module_alignment = 16;
        profile.feature_version = 2;
    }
    return profile;
}

// Whether a compiler ID says Watcom, in any case.
constexpr bool watcom_id(std::string_view id) noexcept
{
    constexpr std::string_view prefix = "watcom";
    return id.size() >= prefix.size() && std::ranges::equal(id.substr(0, prefix.size()), prefix, {}, [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
}

inline constexpr char toolchain_feature[] = "toolchain";
// Builds before the Watcom profiles accept any compiler ID and would compare such a project by Microsoft's rules. The
// project declares this key in project.toml, with the version above, so they refuse it.
inline constexpr char toolchain_marker[] = "toolchain_version";
constexpr bool supported_toolchain_version(unsigned version) noexcept { return version == 1 || version == 2; }

// Refuses work on Microsoft's generated names in a project whose compiler writes others.
inline void require_microsoft_names(std::string_view compiler, std::string_view work)
{
    if (toolchain_profile(compiler).names == NameScheme::Watcom)
        throw ValidationError(std::string(work) + " works on the names that Microsoft compilers generate. The compiler of this project is "
                              + std::string(compiler) + ".");
}
} // namespace diffzilla
