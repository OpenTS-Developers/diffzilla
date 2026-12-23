#pragma once
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project.hpp"
#include <filesystem>
#include <set>

namespace diffzilla
{
enum class LinkAliasStatus { Add, Recorded, Unresolved, AliasSpelling, Conflict };
std::string_view link_alias_status(LinkAliasStatus) noexcept;

// One weak alias that a library member declares, such as OLDNAMES.LIB's _open -> __open, or a second name that a member
// of an OMF library gives to one place, such as clib3r.lib's free_ and _nfree_.
struct LinkAliasRow {
    std::string alias, fallback, member, module_name;
    std::uint32_t search = 0;
    LinkAliasStatus status = LinkAliasStatus::Add;
    StableId symbol; // The default's symbol, or for AliasSpelling the symbol with the alias's name.
    std::string reason;
};
struct LinkAliasPlan {
    std::string library_sha256, archive;
    std::size_t members = 0;      // Members that define no external and declare weak aliases.
    std::size_t sharing_members = 0; // Members of an OMF library that define two or more names at one place.
    std::size_t unreferenced = 0; // Aliases no rebuilt object refers to.
    std::size_t unread_objects = 0;
    std::vector<LinkAliasRow> rows;
    // Source, one module per member, its library-module-v1 record and one module-scoped weak-external-v1 per alias.
    // Identities are derived from the image and the archive, so a second run adds nothing.
    std::vector<Operation> operations;
};
// The names your objects under root refer to as plain undefined externals. Objects that do not read are counted.
std::set<std::string, std::less<>> rebuilt_plain_externals(const std::filesystem::path& root, std::size_t* unread = nullptr,
                                                           const NativeTaskControl* control = nullptr);
// Reads the library's members that define no external symbol and declare weak aliases, and in an OMF library also those
// that define several names at one place. There the name that the mapping has is the default of the others, and the
// original must have the member's bytes at its address. Plans the records for
// the aliases in referenced (every alias when referenced is null). An alias whose default is not exactly one
// external mapping symbol with an address is left out, as is one whose name the mapping already gives an address.
LinkAliasPlan plan_link_aliases(const Project& project, const PeImage& image, const diff::Archive& library,
                                std::string_view archive_name, const std::set<std::string, std::less<>>* referenced,
                                const NativeTaskControl* control = nullptr);
std::string link_aliases_report(const LinkAliasPlan&);
} // namespace diffzilla
