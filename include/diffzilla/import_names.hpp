#pragma once
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"

namespace diffzilla
{
enum class ImportNameStatus { Renamed, Current, Unmatched, Ambiguous, Conflict, Unmapped };
std::string_view import_name_status(ImportNameStatus) noexcept;

struct ImportNameResult {
    Rva slot;
    std::string library, imported; // imported is empty for an ordinal import
    std::optional<std::uint16_t> ordinal;
    StableId symbol;
    std::string before, after; // after is the library-verified linkage name, when one exists
    ImportNameStatus status = ImportNameStatus::Unmatched;
    std::string member; // identity of the matching import declaration member
};
struct ImportNameSummary {
    std::string library_sha256;
    std::vector<ImportNameResult> imports;
    std::size_t renamed = 0, current = 0, unmatched = 0, ambiguous = 0, conflicts = 0, unmapped = 0;
};

// Renames seeded IAT symbols to raw __imp_ linkage declared by an explicit
// i386 import library, in COFF or OMF form. Complete DLL names compare ASCII case-insensitively;
// import names and ordinals compare exactly. Long records require a uniquely
// resolved DLL descriptor from the same captured archive. Captured records
// support each rename and its library-digest provenance. Unmatched, ambiguous
// and conflicting imports keep their names.
// Archive, label, image identity and observer are retained before callbacks.
// Observer errors propagate; malformed records remain non-evidence.
// Nothing is linked, extracted or executed.
ImportNameSummary rename_imports(Project& draft, const PeImage& image, const diff::Archive& library,
                                 std::string_view library_label, const NativeTaskControl* control = nullptr);
std::string import_names_report(const ImportNameSummary&);
} // namespace diffzilla
