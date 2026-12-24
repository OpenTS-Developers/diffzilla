#pragma once
#include "diffzilla/task.hpp"
#include "diffzilla/model.hpp"
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
namespace diffzilla::detail
{
struct ImportDescriptorRefusal : ValidationError {
    ImportDescriptorRefusal(std::string name, const char* problem) : ValidationError(problem), symbol(std::move(name))
    {
    }
    // Empty when the bounded candidate cannot establish its definition scope.
    std::string symbol;
};
struct ImportDllDescriptor {
    std::string symbol, library;
};
// The descriptor of a DLL. Watcom's libraries before 10.6 have the DLL in front.
inline bool import_descriptor_name(std::string_view name) noexcept
{
    constexpr std::string_view suffix = "_IMPORT_DESCRIPTOR";
    return name.starts_with("__IMPORT_DESCRIPTOR_") ||
           (name.ends_with(suffix) && name != "NULL_IMPORT_DESCRIPTOR" && name != "__NULL_IMPORT_DESCRIPTOR");
}
// Metadata only: accepts the observed i386 descriptor optional header and
// section-class records. It never creates a comparable Object or an address
// from a section-class symbol's characteristics value.
std::optional<ImportDllDescriptor> inspect_import_descriptor(std::span<const std::byte>,
                                                             const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
