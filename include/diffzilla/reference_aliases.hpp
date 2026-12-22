#pragma once
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla
{
class PeImage;
struct NativeTaskControl;

enum class ReferenceAliasStatus { Set, Recorded, OwnName, Differs, Suggested, Skipped };
std::string_view reference_alias_status(ReferenceAliasStatus) noexcept;

// One accepted relocation whose target is at the address of a library alias's default.
struct ReferenceAliasRow {
    StableId reference, module_id, function;
    std::string module, function_name;
    Rva source;
    std::optional<std::uint32_t> offset, your_offset; // In the function, on each side.
    std::string target, your_name;                    // The mapping's target, and what your object refers to.
    StableId recorded_id, alias_id;                   // The alias of the mapping, and the one your object uses.
    std::string recorded, alias;
    ReferenceAliasStatus status = ReferenceAliasStatus::Skipped;
    bool applied = false; // operations has a change for it
    std::string reason;
};
struct ReferenceAliasPlan {
    std::vector<ReferenceAliasRow> rows; // By module name, then address.
    std::vector<std::string> unread;     // Objects that cannot be read. Nothing is applied when there are any.
    std::size_t modules_without_object = 0, relocations_without_object = 0;
    std::size_t unmatched = 0; // References of your objects to an alias or default name that no row stands for.
    std::size_t objects = 0, functions = 0; // Objects read, and functions compared.
    std::vector<Operation> operations;
};
struct ReferenceAliasOptions {
    std::optional<std::filesystem::path> rebuilt_root; // Replaces the configured objects folder.
    StableId module;                                   // Only this module's relocations. Empty for all.
    bool replace = false;                              // Also change aliases that the mapping has already.
};
// Compares each function with such a relocation with your object, and plans to record the alias that your object
// uses at the same place. A place your object has at another offset is only suggested.
ReferenceAliasPlan plan_reference_aliases(const ProjectReadView& model, const PeImage& image, const ReferenceAliasOptions& options,
                                          const NativeTaskControl* control = nullptr);
std::string reference_aliases_report(const ReferenceAliasPlan&, std::uint32_t image_base);
// change is the ID of the saved change, or empty when nothing was saved.
std::string reference_aliases_json(const ReferenceAliasPlan&, std::uint32_t image_base, std::string_view change = {});
} // namespace diffzilla
