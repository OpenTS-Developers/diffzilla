#include "compiler_fill.hpp"
#include <algorithm>

namespace diffzilla::detail
{
namespace
{
bool same(std::span<const std::byte> bytes, std::string_view form)
{
    return std::ranges::equal(bytes, form, {}, {}, [](char c) { return static_cast<std::byte>(c); });
}
bool only_forms(std::span<const std::byte> bytes, const FunctionFill& fill)
{
    while (!bytes.empty()) {
        // No form is the start of another, so the first that matches is the one.
        const auto form = std::ranges::find_if(fill.forms, [&](std::string_view f) {
            return !f.empty() && bytes.size() >= f.size() && same(bytes.first(f.size()), f);
        });
        if (form == fill.forms.end()) return false;
        bytes = bytes.subspan(form->size());
    }
    return true;
}
std::uint64_t aligned(std::uint64_t at, unsigned alignment) { return (at + alignment - 1) / alignment * alignment; }
} // namespace

bool compiler_fill(std::span<const std::byte> bytes, std::uint64_t begin, const ToolchainProfile& profile, bool image)
{
    if (bytes.empty() || !profile.function_fill.alignment) return false;
    const auto rest_is_zero = [&](std::uint64_t used) {
        const auto rest = bytes.subspan(static_cast<std::size_t>(used));
        return rest.empty() ? used != 0
            : image && rest.size() < profile.module_alignment && (begin + bytes.size()) % profile.function_fill.alignment == 0
                && std::ranges::all_of(rest, [](std::byte b) { return b == std::byte{}; });
    };
    // The linker starts a COMDAT at an alignment of its own, with nothing but zeros in front of it.
    if (rest_is_zero(0)) return true;
    for (const auto* fill : {&profile.function_fill, &profile.library_fill}) {
        const auto size = aligned(begin, fill->alignment) - begin;
        if (size && size <= bytes.size() && only_forms(bytes.first(static_cast<std::size_t>(size)), *fill) && rest_is_zero(size)) return true;
    }
    return false;
}

std::size_t compiler_fill_size(std::span<const std::byte> bytes, std::uint64_t begin, const ToolchainProfile& profile, bool image)
{
    const auto step = profile.function_fill.alignment;
    if (!step) return 0;
    const auto first = aligned(begin + 1, step) - begin;
    const auto limit = std::min<std::uint64_t>(bytes.size(), first + std::uint64_t{2} * profile.module_alignment);
    std::size_t found = 0;
    for (auto size = first; size <= limit; size += step)
        if (compiler_fill(bytes.first(static_cast<std::size_t>(size)), begin, profile, image)) found = static_cast<std::size_t>(size);
    return found;
}

bool compiler_fill_form(std::span<const std::byte> instruction, const ToolchainProfile& profile)
{
    const auto known = [&](const FunctionFill& fill) {
        return std::ranges::any_of(fill.forms, [&](std::string_view f) { return !f.empty() && same(instruction, f); });
    };
    return known(profile.function_fill) || known(profile.library_fill);
}
} // namespace diffzilla::detail
