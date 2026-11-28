#pragma once
#include "diffzilla/task.hpp"
#include "diffzilla/model.hpp"
#include <cstddef>
#include <optional>
#include <span>
#include <string>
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
// Metadata only: accepts the observed i386 descriptor optional header and
// section-class records. It never creates a comparable Object or an address
// from a section-class symbol's characteristics value.
std::optional<ImportDllDescriptor> inspect_import_descriptor(std::span<const std::byte>,
                                                             const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
