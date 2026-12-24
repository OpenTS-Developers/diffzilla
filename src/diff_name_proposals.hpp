#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/names_list.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/toolchain_profile.hpp"

namespace diffzilla { class Listing; }

namespace diffzilla::detail { struct MappingRecordDigests; }

namespace diffzilla::diff {
// Resolve mapping, folder-walk and kept-result spellings to the same file identity.
std::filesystem::path name_review_object_path(const std::filesystem::path& inventory,
    const std::filesystem::path& project, std::string spelling);
std::string name_review_missing_note(std::string_view symbol, std::span<const std::string> objects);
struct NameEvidence {
    std::string function, instruction;
    std::uint64_t field_address = 0;
    std::size_t row = 0;
};
struct NameProposal {
    std::uint32_t rva = 0;
    std::string proposed, current_name;
    SymbolKind kind = SymbolKind::Data;
    std::optional<StableId> current;
    // Size: the mapping has the name without a size. SecondName: another name for a place that has one.
    enum class Action { Name, Rename, Conflict, Size, SecondName } action = Action::Name;
    // What shows the address: a relocation of a matching function, the code of the function itself, or the definition of a
    // symbol that the mapping has.
    enum class Source { Relocation, Code, Definition } source = Source::Relocation;
    std::string conflict;
    std::vector<NameEvidence> evidence;
    std::size_t occurrences = 0;
    std::shared_ptr<const std::vector<StableId>> rebinds;
    using ObjectStamp = NamesListObjectStamp;
    std::vector<ObjectStamp> objects;
    std::vector<std::pair<StableId,std::uint32_t>> prior_targets;
    bool ticked = true;
    bool selectable = true;
    SymbolBinding binding = SymbolBinding::External;
    std::optional<std::uint64_t> size; // Of data, and only if an object states it.
    std::string second_name_of;
    bool at_start = false; // A relocation without an addend leads to it, so its start does not depend on where a member is.
};
// These are candidates, not edits. The original's decoded field, never a COFF offset, gives the address.
std::vector<NameProposal> name_proposals(const SymbolInput&, const SymbolInput&, const Result&,
                                         const PeImage&, CompareOptions = {}, std::string* withheld = nullptr, std::size_t* work = nullptr);
std::vector<NameProposal> merge_name_proposals(std::span<const std::vector<NameProposal>>, std::size_t* work = nullptr);
// The mapping and the reports are UTF-8. Takes out the names that are not, and says so in the list.
void withhold_names_that_are_no_text(std::vector<NameProposal>&, std::vector<std::string>& withheld);
struct NameProposalPlan {
    std::vector<NameProposal> rows;
    std::string digest, mapping_digest, mapping_guard, image_sha256;
    std::vector<std::string> withheld;
    std::vector<NameProposal::ObjectStamp> comparison_objects;
    std::string comparison_root;
    std::size_t work = 0;
};
// A session fences its retained plan with generation and epoch at Apply. Exported plans need the full snapshot guard.
enum class NameMappingGuard { Snapshot, SessionGeneration };
NameProposalPlan plan_name_proposals(const ProjectReadView&, const PeImage&, std::vector<NameProposal>,
                                    NameMappingGuard = NameMappingGuard::Snapshot, const Listing* = nullptr, const detail::MappingRecordDigests* = nullptr);
struct NameComparisonRange { std::uint32_t rva; std::uint64_t size; std::string name; };
// A new name must not turn another compared extent into a shorter one.
void protect_name_proposals(NameProposalPlan&, std::span<const NameComparisonRange>);
// The size of the original's side that no other name may be in. In a Watcom program, code can run into the next
// function. If your definition is the start of the original's, byte for byte except for operands with a relocation, the
// bytes after its end belong to something else.
std::uint64_t claimed_size(const SymbolInput& original, const SymbolInput& yours, const ToolchainProfile&);
void guard_name_proposals(NameProposalPlan&, std::vector<NameProposal::ObjectStamp>, std::string root = {});
std::string name_proposals_csv(const NameProposalPlan&, const PeImage&);
// Selection is the reviewed row indices. Rechecks file stamps only; never opens compiler outputs.
NamesListPlan selected_names(const Project&, const PeImage&, const NameProposalPlan&, std::span<const std::size_t>);
bool apply_names(ProjectEditor&, const PeImage&, const NameProposalPlan&, std::span<const std::size_t>);
} // namespace diffzilla::diff
