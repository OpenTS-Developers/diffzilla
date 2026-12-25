#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include <string>
#include <string_view>

namespace diffzilla::diff
{
// VC6 sets value 4 of `attributes` in an RTTI class hierarchy descriptor (??_R3) for a class that has the same base
// class more than once, but not always: it depends on the state of the compiler and not on the source. When the two
// sides differ in that value, this reads the base classes of both and records in target.repeated_base_flag whether each
// side has such a base class. The original's are read from `image`. Yours are read from `object` through its
// relocations, or from `linked` if `base` is from a linked executable.
// It does nothing for other compilers. `index` is the symbol of `base` in `object`.
void match_repeated_bases(SymbolInput& target, const SymbolInput& base, const Object& object, std::size_t index,
                          const PeImage* image, std::string_view toolchain, const NativeTaskControl* control = nullptr,
                          const PeImage* linked = nullptr);
// The byte of the record that has the value.
inline constexpr std::uint32_t repeated_base_flag_offset = 4;
// Whether both sides are such records and their `attributes` differ in value 4 and nothing else.
bool only_repeated_base_flag_differs(const SymbolInput& target, const SymbolInput& base) noexcept;
// What a row says about the difference.
std::string repeated_base_flag_note(const SymbolInput& target, const SymbolInput& base);
// The line of a text report. Empty for no records.
std::string repeated_base_flags_text(std::size_t records);
} // namespace diffzilla::diff
