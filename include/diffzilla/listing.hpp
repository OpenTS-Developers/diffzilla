#pragma once

#include "diffzilla/project.hpp"
#include "diffzilla/discovery.hpp"
#include "diffzilla/project_read.hpp"

#include <functional>
#include <memory>

namespace diffzilla {
namespace detail {
struct TableLeads;
}

enum class ListingRowKind { Instruction, Bytes, Bss, Gap, Overlap, Metadata };
enum class ListingBacking { FileBytes, VirtualZeroFill, Unbacked, NoImage };
enum class ListingTargetKind { All, Symbol, Contribution };

struct ListingLabel {
    StableId id;
    std::string name;
    Rva rva;
};

struct ListingInstructionTarget {
    std::uint64_t va = 0;
    std::optional<Rva> rva;
    std::uint8_t operand_index = 0;
    std::optional<std::uint8_t> field_offset;
    std::uint8_t field_size = 0;
    bool relative = false;
};

// What an unowned row is, when the file itself explains it. It isn't unmapped.
inline constexpr std::string_view listing_pe_headers = "PE headers";
inline constexpr std::string_view listing_section_padding = "section padding";
inline constexpr std::string_view listing_alignment_fill = "alignment fill";
inline constexpr std::string_view listing_outside_sections = "outside any section";

struct ListingRow {
    Rva start;
    std::uint64_t end = 0;
    ListingRowKind kind = ListingRowKind::Bytes;
    ListingBacking backing = ListingBacking::NoImage;
    std::optional<std::uint32_t> file_offset;
    std::vector<std::byte> bytes;
    std::string text;
    // What the file's own tables say these bytes are, or the text in them. Empty when nothing says.
    std::string preview;
    std::vector<ListingLabel> labels;
    std::vector<StableId> owner_ids;
    std::vector<StableId> reference_ids;
    std::vector<ListingInstructionTarget> instruction_targets;
    std::vector<std::string> notes;
    std::size_t label_count = 0;
    std::size_t owner_count = 0;
    std::size_t reference_count = 0;
    bool annotations_truncated = false;
    bool relocation_field = false;
    bool inline_table = false;
    // Decode preview, or owned storage outside verified executable spans; ownership is separate.
    bool tentative = false;
    // The walk ran out before it could say whether anything reaches this row. It may well be in use.
    bool analysis_stopped = false;
};

struct ListingCursor {
    std::uint64_t generation = 0;
    std::uint64_t token = 0;
};

struct ListingPage {
    Rva requested;
    std::uint64_t generation = 0;
    std::vector<ListingRow> rows;
    std::optional<ListingCursor> continuation;
    std::optional<Rva> previous;
    bool pending = false;
    bool at_end = false;
    std::size_t decoded_bytes = 0;
};

enum class SweepEnd { Transfer, Padding, Invalid, Backing, Boundary, Budget, Table };

struct ListingSweep {
    Rva start;
    std::uint64_t end = 0;
    std::size_t instructions = 0;
    SweepEnd reason = SweepEnd::Boundary;
};

struct ListingTarget {
    StableId id;
    std::string name;
    std::optional<Rva> rva;
    ListingTargetKind kind = ListingTargetKind::Symbol;
    StableId owner_id;
};

struct ListingReferenceInfo {
    ProjectReference reference;
    std::string target_name;
    std::optional<Rva> intended_target;
    std::optional<std::uint32_t> absolute_anchor, absolute_intended;
    bool target_overflow = false;
    std::optional<Rva> anchor;
    bool target_outside_image = false;
    StableId source_module_id;
    StableId target_contribution_id;
    StableId target_module_id;
    bool source_owner_missing = false;
    bool source_field_outside_owner = false;
    bool source_ownership_overlap = false;
};

enum class ReferenceQueryMode {
    TargetIdentity, TargetContribution, TargetAddress, TargetRange,
    SourceOwner, SourceFieldsTouching
};

struct ListingRebindPreview {
    ProjectReference reference;
    TargetValue anchor;
    TargetValue intended;
};

struct ReferenceQuery {
    ReferenceQueryMode mode = ReferenceQueryMode::TargetIdentity;
    StableId id;
    Rva begin;
    std::uint64_t end = 0;
    std::optional<ReferenceState> state;
    StableId source_module_id;
    bool operator==(const ReferenceQuery&) const = default;
};

class ListingQueryHandle {
public:
    ListingQueryHandle() = default;
    std::uint64_t generation() const noexcept { return generation_; }
    std::size_t total() const noexcept { return matches_ ? matches_->size() : 0; }

private:
    enum class Kind { References, Symbols, Contributions };
    std::uint64_t generation_ = 0;
    Kind kind_ = Kind::References;
    std::shared_ptr<const std::vector<std::size_t>> matches_;
    friend class Listing;
};

template<class T> struct ListingQueryPage {
    std::uint64_t generation = 0;
    std::size_t total = 0;
    std::size_t offset = 0;
    std::vector<T> entries;
    std::optional<std::size_t> next_offset;
};
using ListingReferencePage = ListingQueryPage<ListingReferenceInfo>;
using ListingSymbolPage = ListingQueryPage<ProjectSymbol>;
using ListingContributionPage = ListingQueryPage<Contribution>;

struct ListingReferenceCounts {
    std::size_t relocations = 0;
    std::size_t no_target = 0;
    std::size_t struck_out = 0;
    std::size_t undecided = 0;
    std::size_t total() const noexcept { return relocations + struck_out + undecided; }
};

struct ListingSymbolReferenceCounts {
    std::size_t bound = 0;
    std::size_t foreign_accepted = 0;
};

struct ListingContributionInfo {
    Contribution contribution;
    Module module;
    LogicalSection section;
    std::uint64_t end = 0;
    std::size_t symbol_count = 0;
    std::size_t overlapping_contribution_count = 0;
    ListingReferenceCounts incoming;
    ListingReferenceCounts outgoing;
    ListingReferenceCounts touching;
    bool image_attached = false;
    std::optional<std::uint32_t> file_offset;
    std::uint64_t file_backed_bytes = 0;
    std::uint64_t virtual_zero_fill_bytes = 0;
    std::uint64_t unbacked_bytes = 0;
    std::uint64_t outside_image_bytes = 0;
};

struct ListingStats {
    std::size_t cached_bytes = 0;
    std::uint64_t decode_calls = 0;
    std::uint64_t decoded_bytes = 0;
    // Revision-owned count arrays, separate from the decoder/cache budget.
    std::size_t reference_summary_bytes = 0;
    std::uint64_t symbol_address_records_examined = 0;
    // Native table row-pointer positions, shared with ownership metadata where
    // applicable. Contiguous compatibility inputs allocate no row-pointer map.
    std::size_t record_position_bytes = 0;
    std::uint64_t record_positions_prepared = 0;
    // The last reset kept reference/ownership/data-layout state from the previous
    // revision (unchanged image, sections, contributions, references and symbol
    // geometry) and relabelled only these targets.
    bool reused_derived_state = false;
    std::uint64_t retargeted_records = 0;
    // References whose state, target, addend or observed target changed in place.
    std::uint64_t updated_references = 0;
    // Contributions appended to, and symbols inserted into, the previous revision's tables.
    std::uint64_t appended_records = 0;
    // Symbols erased from the previous revision's table (deletions, Undo of creations).
    std::uint64_t removed_records = 0;
};

class Listing {
public:
    // Project and image are borrowed; reset after every project edit or image replacement.
    explicit Listing(const Project& project, const PeImage* image = nullptr);
    // Retains the validated project; image remains borrowed. No repeated structural validation.
    explicit Listing(ProjectRevision revision, const PeImage* image = nullptr);
    explicit Listing(ProjectReadView model,const PeImage* image = nullptr);
    ~Listing();
    // Changes on reset; zero means initialization failed.
    std::uint64_t generation() const noexcept;
    Listing(const Listing&) = delete;
    Listing& operator=(const Listing&) = delete;
    void reset(const Project& project, const PeImage* image = nullptr);
    void reset(ProjectRevision revision, const PeImage* image = nullptr);
    void reset(ProjectReadView model,const PeImage* image = nullptr);

    ListingPage page(Rva start, std::size_t row_limit = 256);
    ListingPage resume(ListingCursor cursor, std::size_t row_limit = 256);
    std::optional<Rva> previous(Rva current) const;
    // Addresses to decode from although no allocation owns them. Only unowned,
    // file-backed addresses are kept, so an edit that claims a seed drops it.
    void set_decode_seeds(std::vector<Rva> seeds);
    std::vector<Rva> decode_seeds() const;
    std::optional<Rva> decode_seed(Rva address) const;
    // Decodes forward from an address; it neither reads nor writes a seed.
    ListingSweep sweep(Rva start, bool stop_at_transfer);
    FunctionProposal discover_function(Rva start, DiscoveryLimits limits = {},
                                       const NativeTaskControl* control = nullptr) const;
    std::vector<ListingTarget> search(std::string_view query, ListingTargetKind kind = ListingTargetKind::All,
                                      std::size_t limit = 100) const;
    std::optional<ListingReferenceInfo> reference(std::string_view id) const;
    // A reference's position in this revision's reference rows.
    std::optional<std::size_t> reference_row(std::string_view id) const;
    // Exact known RVA matches, in stable-ID order. Returned IDs are owned.
    std::vector<StableId> symbol_ids_at(Rva address) const;
    // Bounded prefix in the same order; zero limit does not examine symbol rows.
    std::vector<StableId> symbol_ids_at(Rva address, std::size_t limit) const;
    // The last address at or before this one where a symbol starts.
    std::optional<Rva> symbol_start_before(Rva address) const;
    // Missing reference returns no preview; invalid bindings throw. The listing
    // indexes one validated revision and the returned preview owns its fields.
    std::optional<ListingRebindPreview> preview_rebind(std::string_view reference_id,
                                                     std::string_view target_id) const;
    // The rebound record alone, under the same rules, for adopting a rebind.
    std::optional<ProjectReference> rebound_reference(std::string_view reference_id, std::string_view target_id) const;
    std::vector<StableId> references_to(std::string_view target_id, std::size_t limit = 256) const;
    // Bound identity counts, independent of observed/intended addresses. Every
    // accepted reference is foreign to an ownerless symbol. Reads precomputed
    // revision facts without visiting or materializing reference records.
    ListingSymbolReferenceCounts symbol_reference_counts(std::string_view symbol_id) const;
    ListingQueryHandle query_references(
        const ReferenceQuery& query,
        const std::function<bool(const ProjectReference&)>& predicate = {}) const;
    ListingReferencePage reference_page(const ListingQueryHandle& handle,
                                        std::size_t offset = 0, std::size_t limit = 128) const;
    std::optional<std::size_t> reference_position(const ListingQueryHandle& handle,
                                                 std::string_view id) const;
    ListingQueryHandle query_owned_symbols(
        std::string_view contribution_id,
        const std::function<bool(const ProjectSymbol&)>& predicate = {}) const;
    ListingSymbolPage symbol_page(const ListingQueryHandle& handle,
                                  std::size_t offset = 0, std::size_t limit = 128) const;
    ListingQueryHandle query_owners(Rva address) const;
    ListingContributionPage contribution_page(const ListingQueryHandle& handle,
                                               std::size_t offset = 0, std::size_t limit = 128) const;
    std::optional<ListingContributionInfo> contribution(std::string_view id) const;
    // Owned result from this revision: first nonempty exact-start match in model order.
    // An end outside the RVA domain, including 2^32, has no following contribution.
    std::optional<Contribution> contribution_starting_at(std::uint64_t address) const;
    // Owned unique nonempty owner; a gap or ambiguity returns no record.
    // Stops at two claims instead of enumerating or sorting overlapping owners.
    std::optional<Contribution> unique_contribution_at(Rva address) const;
    // First nonempty containing owner in query_owners' RVA/ID order, without paging.
    std::optional<Contribution> first_contribution_at(Rva address) const;
    ListingStats stats() const noexcept;
    // The jump tables in front of functions in this image, found once per revision. Empty unless the project's
    // compiler puts them there.
    std::shared_ptr<const detail::TableLeads> table_leads(const PeImage& image, const NativeTaskControl* control = nullptr) const;

private:
    void check_query(const ListingQueryHandle& handle, ListingQueryHandle::Kind kind) const;
    std::size_t query_page_end(const ListingQueryHandle& handle, std::size_t offset,
                               std::size_t limit) const;
    std::optional<std::pair<ProjectReference, TargetValue>> rebind_preview_parts(std::string_view reference_id,
                                                                         std::string_view target_id) const;
    struct Impl;
    void reset_impl(ProjectReadView,const PeImage*);
    std::unique_ptr<Impl> impl_;
};

} // namespace diffzilla
