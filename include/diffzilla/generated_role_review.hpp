#pragma once
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include <filesystem>
#include <set>

namespace diffzilla
{
enum class GeneratedRoleStatus { Proposed, Recorded, Conflict, NeedsOwner };
std::string_view generated_role_status(GeneratedRoleStatus) noexcept;

struct GeneratedRoleProposal {
    StableId symbol;
    std::string name;
    GeneratedRole role = GeneratedRole::Label;
    StableId owner;
    GeneratedRoleStatus status = GeneratedRoleStatus::NeedsOwner;
    std::string reason;
};
struct GeneratedRoleSummary {
    std::vector<GeneratedRoleProposal> symbols;
    std::size_t proposed = 0, recorded = 0, conflicts = 0, needs_owner = 0;
};

// Pairs found by content instead of a saved manual pair (6.12): within one
// unit, a rebuilt literal (??_C@, $SG, __real@, and under msvc5 a 4- or 8-byte
// $T) and a mapped data symbol of the unit's module whose name spells nothing
// generated, with no saved pair, pair when their bytes agree up to a zero tail
// and each is the other's only match. Ambiguous and unreadable cases are
// counted, never guessed. This and the reviews below refuse a project of a Watcom compiler, whose names they cannot read.
struct GeneratedContentPair {
    StableId symbol;
    std::string base_symbol;
};
struct GeneratedContentPairs {
    std::vector<GeneratedContentPair> pairs;
    std::size_t ambiguous = 0;
    std::vector<std::string> notes; // units whose rebuilt object is missing or unreadable
};
GeneratedContentPairs generated_content_pairs(const Project&, const PeImage&, const std::filesystem::path& rebuilt_root,
                                              std::string_view module_id = {}, const NativeTaskControl* = nullptr);

// Suggests a generated-symbol role (6.12) for every symbol whose raw name has a
// recognized compiler spelling under the project toolchain. An owner is proposed
// only when exactly one symbol of the required kind is spelled inside the name.
// Symbols that already carry a role are reported as recorded or conflicting.
// Content pairs, when given, are read like saved pairs.
GeneratedRoleSummary review_generated_roles(const Project&, std::string_view module_id = {},
                                            const NativeTaskControl* = nullptr,
                                            const GeneratedContentPairs* content = nullptr);
// Records the proposals for the named symbols only (suggested fixes are never
// applied in bulk). Naming a symbol without a proposal is refused.
void apply_generated_roles(Project& draft, const GeneratedRoleSummary&, const std::set<StableId, std::less<>>& symbols);
std::string generated_roles_report(const GeneratedRoleSummary&);
std::string generated_content_pairs_report(const GeneratedContentPairs&);

// Export naming (6.12): how a symbol with a recorded role is written to an
// exported object so that it links like the compiler's own copy.
enum class GeneratedNamingStatus { Proposed, Current, Refused };
std::string_view generated_naming_status(GeneratedNamingStatus) noexcept;

struct GeneratedNamingProposal {
    StableId symbol;
    std::string name;
    GeneratedRole role = GeneratedRole::Label;
    std::optional<std::string> rename;     // the paired rebuilt spelling
    std::optional<SymbolBinding> binding;  // the compiler's binding for the spelling
    std::optional<StableId> comdat;        // the contribution to mark COMDAT ANY
    GeneratedNamingStatus status = GeneratedNamingStatus::Current;
    std::string reason;
};
struct GeneratedNamingSummary {
    std::vector<GeneratedNamingProposal> symbols;
    std::size_t proposed = 0, current = 0, refused = 0;
};

// For every symbol with a recorded role: a saved manual pair whose rebuilt
// spelling has the same role and is not a per-object numbered name proposes that
// spelling as the name. The final spelling then proposes the compiler's binding:
// local for the numbered $SG, $T and _$E names when no other module references
// the symbol, and external for ??_C@ strings, whose allocation is proposed as a
// COMDAT ANY contribution when the string is its only external symbol and starts
// it. Nothing else is changed.
GeneratedNamingSummary review_generated_naming(const Project&, std::string_view module_id = {},
                                               const NativeTaskControl* = nullptr,
                                               const GeneratedContentPairs* content = nullptr);
// Applies the proposals for the named symbols only. Naming a symbol without a
// proposal is refused.
void apply_generated_naming(Project& draft, const GeneratedNamingSummary&,
                            const std::set<StableId, std::less<>>& symbols);
std::string generated_naming_report(const GeneratedNamingSummary&);
} // namespace diffzilla
