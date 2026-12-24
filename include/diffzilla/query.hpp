#pragma once

#include "diffzilla/edit.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/metadata.hpp"

#include <map>

namespace diffzilla {

enum class QueryErrorCode { InvalidQuery, NotFound, ImageMismatch, InvalidDefinition, ValidationFailed };

class QueryError : public ValidationError {
public:
    QueryError(QueryErrorCode code, std::string message);
    QueryErrorCode code() const noexcept { return code_; }

private:
    QueryErrorCode code_;
};

inline constexpr std::size_t catalog_page_limit = 256;
struct PageRequest {
    std::size_t offset = 0;
    std::size_t limit = 128;
};
template<class T> struct CatalogPage {
    std::size_t total = 0;
    std::size_t offset = 0;
    std::vector<T> entries;
    std::optional<std::size_t> next_offset;
};

using FoldRecord=std::variant<FoldGroup,FoldMember,ComparisonUnit,FoldEmission,FoldReferenceChoice>;
struct FoldQuery {
    StableId id,group,member,unit,reference;
    std::string text,status;
};
CatalogPage<FoldRecord> query_fold_records(const Project&,std::string_view family,const FoldQuery& = {},PageRequest = {});

enum class CatalogOrder { Id, Name, Address };
struct AddressFilter {
    std::optional<bool> known;
    std::optional<Rva> begin;
    std::optional<std::uint64_t> end;
    bool operator==(const AddressFilter&) const = default;
};

struct ModuleSummary {
    StableId id;
    std::string name;
    std::string object_path;
    std::string file;
    std::size_t allocation_count = 0;
    std::uint64_t allocated_bytes = 0;
    bool allocated_bytes_overflow = false;
    std::optional<Rva> first_address;
};
struct ModuleQuery {
    StableId id;
    std::string name;
    CatalogOrder order = CatalogOrder::Name;
    AddressFilter address;
    bool operator==(const ModuleQuery&) const = default;
};
struct SectionQuery {
    StableId id;
    std::string name;
    CatalogOrder order = CatalogOrder::Address;
    AddressFilter address;
    bool operator==(const SectionQuery&) const = default;
};
struct ContributionQuery {
    StableId id;
    StableId module_id;
    StableId section_id;
    std::optional<SectionKind> kind;
    CatalogOrder order = CatalogOrder::Address;
    AddressFilter address;
    bool operator==(const ContributionQuery&) const = default;
};
struct SymbolQuery {
    StableId id;
    StableId module_id;
    StableId section_id;
    StableId contribution_id;
    StableId type_id;
    std::string name;
    std::optional<SymbolKind> kind;
    std::optional<SymbolBinding> binding;
    std::optional<bool> unassigned;
    CatalogOrder order = CatalogOrder::Address;
    AddressFilter address;
    bool operator==(const SymbolQuery&) const = default;
};
struct TypeQuery {
    StableId id;
    std::string name;
    std::string bundle;
    CatalogOrder order = CatalogOrder::Name;
    bool operator==(const TypeQuery&) const = default;
};
struct ReferenceCatalogQuery {
    StableId id;
    StableId module_id;
    StableId section_id;
    StableId contribution_id;
    StableId target_id;
    std::string name;
    std::optional<ReferenceState> state;
    std::optional<RelocationKind> kind;
    AddressFilter address;
    std::optional<ReferenceQuery> relation;
    bool operator==(const ReferenceCatalogQuery&) const = default;
};
struct DiagnosticQuery {
    StableId entity_id;
    StableId module_id;
    std::string code;
    std::string message;
    std::optional<Severity> severity;
    bool operator==(const DiagnosticQuery&) const = default;
};
struct MetadataRecord {
    MetadataKind kind = MetadataKind::Source;
    StableId id;
    std::map<std::string, std::string> fields;
    std::string path;
    std::size_t row = 0;
};
struct MetadataQuery {
    MetadataKind kind = MetadataKind::Source;
    StableId id;
    std::string name;
    StableId source_id;
    StableId entity_id;
    StableId module_id;
    StableId section_id;
    AddressFilter address;
    bool operator==(const MetadataQuery&) const = default;
};

// Cumulative work for this query object; relaxed counters are independently read.
// Candidate rows count completed filtered preparations (or predicate scans).
// Identity rows count successful ID-index builds. Validation, ordering, Listing
// preparation and failed partial work are outside these counters.
struct CatalogWorkStats {
    std::uint64_t candidate_rows = 0;
    std::uint64_t prepared_queries = 0;
    std::uint64_t identity_rows = 0;
};

// The project and image must remain unchanged and alive for the query object's lifetime.
class ProjectQueries {
public:
    explicit ProjectQueries(const Project& project, const PeImage* image = nullptr);
    // Retains structurally validated immutable storage; image remains borrowed.
    explicit ProjectQueries(ProjectRevision revision, const PeImage* image = nullptr);
    // Retains native/contiguous row owners for catalogs, Listing and analysis;
    // immutable reads do not materialize a mutable legacy Project.
    explicit ProjectQueries(ProjectReadView model, const PeImage* image = nullptr);
    ~ProjectQueries();
    CatalogWorkStats work_stats() const noexcept;
    ProjectQueries(const ProjectQueries&) = delete;
    ProjectQueries& operator=(const ProjectQueries&) = delete;

    CatalogPage<ModuleSummary> modules(const ModuleQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<LogicalSection> sections(const SectionQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<Contribution> contributions(const ContributionQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<ProjectSymbol> symbols(const SymbolQuery& query = {}, PageRequest page = {},
                                       const std::function<bool(const ProjectSymbol&)>& predicate = {}) const;
    CatalogPage<OpaqueType> types(const TypeQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<ListingReferenceInfo> references(const ReferenceCatalogQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<Diagnostic> diagnostics(const DiagnosticQuery& query = {}, PageRequest page = {}) const;
    CatalogPage<MetadataRecord> metadata(const MetadataQuery& query, PageRequest page = {}) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

void verify_project_image(const ProjectImage& expected, const PeImage& image);
std::vector<ModuleSummary> summarize_modules(const Project& project);
std::vector<ModuleSummary> summarize_modules(const ProjectReadView& model);

// Retained binding facts and refusal policy, without project-wide presentation metadata.
struct ReferenceBindingInspection {
    ListingReferenceInfo facts;
    std::string rebind_problem;
};
ReferenceBindingInspection inspect_reference_binding(const Listing& listing, std::string_view id);
struct ReferenceInspection {
    ListingReferenceInfo facts;
    std::optional<std::uint32_t> original_field;
    std::optional<Rva> image_target;
    std::optional<std::uint32_t> absolute_image_target;
    std::optional<std::int64_t> source_offset;
    std::string source_label;
    std::string provenance_label;
    std::string rebind_problem;
};
struct SymbolInspection {
    ProjectSymbol symbol;
    std::optional<ListingContributionInfo> owner;
    std::optional<OpaqueType> type;
    std::size_t bound_references = 0;
    std::size_t foreign_accepted_references = 0;
};
struct ContributionInspection {
    ListingContributionInfo facts;
    std::optional<Contribution> next;
    bool mergeable = false;
};

// The listing must index the supplied project.
ReferenceInspection inspect_project_reference(const Project& project, const Listing& listing,
                                               std::string_view id, const PeImage* image = nullptr);
SymbolInspection inspect_project_symbol(const Project& project, const Listing& listing, std::string_view id);
ContributionInspection inspect_project_contribution(const Project& project, const Listing& listing,
                                                     std::string_view id);
// Retained read-view forms for interactive readers; no legacy materialization.
ReferenceInspection inspect_project_reference(const ProjectReadView& model, const Listing& listing,
                                               std::string_view id, const PeImage* image = nullptr);
ContributionInspection inspect_project_contribution(const ProjectReadView& model, const Listing& listing,
                                                     std::string_view id);
ProjectReference preview_reference_rebind(const Project& project, std::string_view reference_id,
                                          std::string_view target_id);
ListingRebindPreview preview_reference_rebind(const Listing& listing, std::string_view reference_id,
                                              std::string_view target_id);
// The adoptable rebound record under the same rules and errors as the preview.
ProjectReference rebound_project_reference(const Listing& listing, std::string_view reference_id,
                                           std::string_view target_id);

struct DefineDescriptor {
    SymbolKind kind = SymbolKind::Function;
    SymbolBinding binding = SymbolBinding::External;
    Rva start;
    std::uint64_t end = 0;
    StableId module_id;
    StableId section_id;
    std::string name;
    SectionKind storage = SectionKind::Code;
    std::optional<std::uint64_t> size;
    bool deliberate = false;
};
struct DefineResult {
    bool changed = false;
    StableId contribution_id;
    StableId symbol_id;
};

// An edit in a section with a claim needs the original image.
DefineResult define_project_record(ProjectEditor& editor, const DefineDescriptor& definition, const PeImage* image = nullptr);

struct ReviewedFunctionDefinition {
    FunctionProposal proposal;
    DefineDescriptor definition;
    bool review_uncertainty = false;
    // Explicit opt-in roots; unselected detached targets acquire no ownership.
    std::vector<Rva> detached_roots;
    // Attach an ownerless Function at entry without changing its identity or metadata.
    std::optional<StableId> existing_symbol_id;
};
DefineResult promote_function_proposal(ProjectEditor&, const PeImage&, const ReviewedFunctionDefinition&,
                                       const NativeTaskControl* = nullptr);

} // namespace diffzilla
