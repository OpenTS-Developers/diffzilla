#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include "table_leads.hpp"

namespace diffzilla {
class ProjectReadView;
}

namespace diffzilla::detail
{
// A relocation-stripped image (IMAGE_FILE_RELOCS_STRIPPED or no directory) records no HIGHLOW fields to require.
bool has_base_relocations(const PeImage&);
// The RVA of each HIGHLOW field, ascending.
std::vector<std::uint32_t> highlow_fields(const PeImage&);

// Where a symbol starts in the original.
struct ImageStart {
    std::uint32_t rva = 0;
    bool function = false;
};
// The jump tables in front of functions in the code of an original, in RVAs. For a Watcom project only.
TableLeads image_table_leads(const PeImage&, std::span<const ImageStart>, const NativeTaskControl* = nullptr);
// Nothing if the project's compiler puts no jump tables in front of functions.
TableLeads image_table_leads(const ProjectReadView&, const PeImage&, const NativeTaskControl* = nullptr);

// Why the tables in the original make the range of this function uncertain, or nothing. `lead` is the one in the mapping.
std::string table_lead_problem(const TableLeads&, std::uint32_t image_base, std::uint32_t entry, std::uint32_t lead, std::uint64_t end);

// One function whose tables are proven, but not in the mapping yet.
struct TableLeadProposal {
    StableId symbol;
    std::string name;
    std::uint32_t entry = 0, lead = 0;
    std::uint64_t end = 0; // The entry if the mapping gives no size.
    std::vector<std::uint32_t> tables;
    std::string blocked; // The reason, as in the symbol-leads report. Empty: the lead can be recorded.
    StableId conflict;   // For an overlap: what is on the table, and where.
    std::uint64_t conflict_start = 0, conflict_end = 0;
    std::vector<StableId> rebinds; // References to a table that the mapping gives to another symbol.
};
struct TableLeadProposals {
    std::vector<TableLeadProposal> rows; // By entry.
    std::vector<UnprovenTable> unproven;
    std::size_t recorded = 0;
};
// `changed` are the symbols that the caller is about to add, or to replace by ID.
TableLeadProposals propose_table_leads(const Project&, const PeImage&, std::span<const ProjectSymbol> changed = {},
                                       const NativeTaskControl* = nullptr);

// The ranges that symbols and claims take in the original.
class Occupancy
{
public:
    struct Range {
        std::uint64_t start = 0, end = 0;
        StableId id;
    };
    explicit Occupancy(const Project&, std::span<const ProjectSymbol> changed = {});
    // A range in [start, end) that belongs to something other than this symbol.
    const Range* conflict(std::uint64_t start, std::uint64_t end, std::string_view symbol) const;

private:
    std::vector<Range> ranges_;
    std::vector<std::uint64_t> ends_;
};
} // namespace diffzilla::detail
