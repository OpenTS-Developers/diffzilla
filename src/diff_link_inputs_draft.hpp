#pragma once
#include "diffzilla/diff_link_map.hpp"
#include "diffzilla/project_read.hpp"
#include <filesystem>
#include <string>
#include <vector>
namespace diffzilla::diff
{
struct LinkInputsDraftOptions {
    std::filesystem::path rebuilt_root, library_root;
    // Looked in after library_root, first match wins: LIB's output often sits beside the MAP, outside the objects.
    std::vector<std::filesystem::path> more_library_roots;
};
struct LinkInputsDraft {
    std::string json; // diffzilla.link-inputs version 1. It does not pin the MAP, so it applies after a relink.
    std::vector<std::string> notes;
    std::size_t origins = 0, bound = 0, unbound = 0, skipped = 0;
};
// Where a draft looks unless told otherwise: the project's rebuilt root, and for
// archives also its parent and the MAP's folder.
LinkInputsDraftOptions default_link_inputs_options(const ProjectReadView&, const std::filesystem::path& map);
// Drafts a linked-input manifest (plan P7) from the object origins in a relink's
// MAP, for review before use. A LIB:member origin binds to the module whose
// reviewed library record names that archive and member; the input is that
// member of the archive under library_root. An object origin binds to the one
// unit whose object path has that file name, taking the path from diff.toml
// when it gives one; the input is that object under rebuilt_root. A member of
// an archive with no library record binds to the unit whose object has the
// member's file name, or failing a single one, the one in a folder named after
// the archive. With neither it is listed without a unit. A unit a member took is
// no candidate for an object origin of the same file name.
// Origins whose input file does not exist are skipped with a note, because the
// manifest refuses missing inputs. Reads no input bytes and runs nothing.
LinkInputsDraft draft_link_inputs(const ProjectReadView&, const LinkMap&, const LinkInputsDraftOptions&,
                                  const NativeTaskControl* = nullptr);
// Drafts from 0.4.3 and earlier pinned the MAP hash, so the next link refused them.
// A list that the page drafted (beside the MAP, named <map stem>.link-inputs[-N].json,
// with only the keys a draft writes) loses its map_sha256 here. Returns true when the
// file was written again; a list written by hand is never changed.
bool unpin_drafted_link_inputs(const std::filesystem::path& inputs, const std::filesystem::path& map,
                               const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
