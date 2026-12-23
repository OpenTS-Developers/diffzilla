#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace diffzilla::gui {

struct WatcomName {
    std::string name;      // DynamicVectorClass<int>::Count
    std::string signature; // int DynamicVectorClass<int>::Count() const
};

// Reads a C++ name of the Watcom compilers (W?...). Empty when any part of it is not understood.
std::optional<WatcomName> read_watcom_name(std::string_view raw);

} // namespace diffzilla::gui
