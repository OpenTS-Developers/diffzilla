#pragma once

#include "diffzilla/task.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// The library form of the Relocatable Object Module Format: a header, modules on page boundaries, an end
// record and a dictionary. This layer finds the modules and reads what a library says about them. It reads
// no code or data, so a module that omf::read_module refuses is still found.
// Facts: docs/development/omf-objects.md.
namespace diffzilla::omf {

// An import definition comment: symbol is resolved by the DLL and not by code in the library.
struct ImportDefinition {
    std::string symbol, dll, import_name; // import_name is empty for an import by ordinal.
    std::optional<std::uint16_t> ordinal;
};
struct LibraryModule {
    enum class Kind { Object, Import, Unsupported };
    std::string name;
    std::size_t offset = 0, size = 0; // Through the module's end record, without the filler after it.
    Kind kind = Kind::Object;
    std::optional<ImportDefinition> import;
};

// True for an OMF library, and for a damaged one that starts like one. A PowerPC COFF object starts with
// F0 01, which can't be a library: no page size gives that length.
bool is_library(std::span<const std::byte> bytes) noexcept;
// Calls found once per module, in file order. Throws when the modules can't be told apart.
void read_library(std::span<const std::byte> bytes, const std::function<void(LibraryModule&&)>& found,
                  const NativeTaskControl* control = nullptr);
// True when the module gives other modules a definition of symbol: a public name, a COMDAT, communal data or
// an alias. Throws when the module's records can't be read that far.
bool module_defines(std::span<const std::byte> module, std::string_view symbol,
                    const NativeTaskControl* control = nullptr);

} // namespace diffzilla::omf
