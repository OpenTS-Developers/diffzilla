#pragma once

#include "diffzilla/service.hpp"

#include <json.hpp>

#include <limits>

namespace diffzilla::rpc {
nlohmann::json encode(const Claim&);
nlohmann::json encode(const ClaimOrigin&);
nlohmann::json encode(const Grade&);
nlohmann::json encode(const NamesListGradeChange&);
nlohmann::json annotation_grades(const Project&, GradeSubject, std::string_view, const PeImage*);


using Json = nlohmann::json;
enum class AddressSpace { Va, Rva };
enum class CodecErrorCategory { InvalidRequest };

class CodecError : public ValidationError {
public:
    explicit CodecError(std::string message);
    CodecErrorCategory category() const noexcept { return CodecErrorCategory::InvalidRequest; }
};

inline constexpr std::size_t operation_batch_limit = 1024;
inline constexpr std::size_t switch_reproof_selection_limit = 64;
inline constexpr std::size_t reference_id_limit = 4096;
inline constexpr std::size_t text_field_limit = 4096;

Operation decode_operation(const Json& value, const ProjectImage& image,
                           AddressSpace default_space = AddressSpace::Va);
std::vector<Operation> decode_operation_batch(const Json& value, const ProjectImage& image,
                                              AddressSpace default_space = AddressSpace::Va);
Json encode_operation(const Operation& operation);
Json encode_operations(std::span<const Operation> operations);

// Canonical payloads preserve typed operations in RVA coordinates and the caller's base context.
std::string canonical_operation_payload(std::span<const Operation> operations, std::string_view label,
                                        const Json& base_context = Json::object());

PageRequest decode_page_request(const Json& value);
FoldQuery decode_fold_query(const Json& value);
ExportOptions decode_export_options(const Json& value);
Json encode(const ExportOptions& value);
ModuleQuery decode_module_query(const Json& value, const ProjectImage& image,
                                AddressSpace default_space = AddressSpace::Va);
SectionQuery decode_section_query(const Json& value, const ProjectImage& image,
                                  AddressSpace default_space = AddressSpace::Va);
ContributionQuery decode_contribution_query(const Json& value, const ProjectImage& image,
                                            AddressSpace default_space = AddressSpace::Va);
SymbolQuery decode_symbol_query(const Json& value, const ProjectImage& image,
                                AddressSpace default_space = AddressSpace::Va);
TypeQuery decode_type_query(const Json& value);
ReferenceCatalogQuery decode_reference_query(const Json& value, const ProjectImage& image,
                                              AddressSpace default_space = AddressSpace::Va);
DiagnosticQuery decode_diagnostic_query(const Json& value);
MetadataQuery decode_metadata_query(const Json& value, const ProjectImage& image,
                                    AddressSpace default_space = AddressSpace::Va);
DefineDescriptor decode_definition(const Json& value, const ProjectImage& image,
                                    AddressSpace default_space = AddressSpace::Va);
DiscoveryLimits decode_discovery_limits(const Json& value);
FunctionCollection decode_function_collection(const Json& value);
FunctionReview decode_function_review(const Json& value, const ProjectImage& image,
                                      AddressSpace default_space = AddressSpace::Va);
NamesListRows decode_names_list_rows(const Json& value);
Json encode(const NamesListPreview& value);
Json encode(const CreateModulesPreview& value);
Json encode(const CreateModulesApplyResult& value);


std::vector<SwitchStorageReproofSelection> decode_switch_storage_reproof_roots(const Json& value);
Json encode(const SwitchStorageReproofSelection& value);
Json encode(const SwitchStorageReproofPreview& value);
Json encode(const SwitchStoragePreview& value);
Json encode(const DataViewPreview& value);
Json encode(const DiscoveryLimits& value);
Json encode(const DiscoverySpan& value);
Json encode(const FunctionProposalInfo& value);
Json encode(const FunctionEvidenceRow& value);
Json encode(const FunctionEvidencePage& value);
Json encode(FunctionCollection value);

Json encode(Rva value);
Json encode(const ProjectImage& value);
Json encode(const FoldRecord& value);
Json encode(const FoldGroup& value);
Json encode(const FoldMember& value);
Json encode(const ComparisonUnit& value);
Json encode(const FoldEmission& value);
Json encode(const FoldReferenceChoice& value);

Json encode(const Module& value);
Json encode(const ModuleSummary& value);
Json encode(const LogicalSection& value);
Json encode(const Contribution& value);
Json encode(const ProjectSymbol& value);
Json encode(const OpaqueType& value);
Json encode(const ProjectReference& value);
Json encode(const Diagnostic& value);
Json encode(const MetadataRecord& value);
Json encode(const ListingReferenceInfo& value);
Json encode(const ListingReferenceCounts& value);
Json encode(const ListingContributionInfo& value);
Json encode(const ReferenceInspection& value);
Json encode(const SymbolInspection& value);
Json encode(const ContributionInspection& value);
Json encode(const OperationEffect& value);
Json encode(const OperationResult& value);
Json encode(const DefineDescriptor& value);
Json encode(const DefineResult& value);
Json encode(const ListingLabel& value);
Json encode(const ListingInstructionTarget& value);
Json encode(const ListingRow& value);
Json encode(const ListingSweep& value);
// Continuations are caller-registered IDs; native cursor generation/token values are never encoded.
Json encode(const ListingPage& value, std::optional<std::string_view> continuation_id = std::nullopt);

std::string hex_quantity(std::uint64_t value);
std::uint64_t decode_quantity(const Json& value,
                              std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max());
AddressSpace decode_address_space(const Json& value, AddressSpace fallback = AddressSpace::Va);
Rva decode_address(const Json& value, const ProjectImage& image, AddressSpace default_space = AddressSpace::Va);

namespace codec_detail {

template<class T> Json page(std::size_t total, std::size_t offset, std::span<const T> values,
                            std::optional<std::size_t> next_offset)
{
    if (values.size() > catalog_page_limit) throw CodecError("Catalog output exceeds the page limit");
    Json entries = Json::array();
    for (const auto& entry : values) entries.push_back(encode(entry));
    return {{"total", hex_quantity(total)}, {"offset", hex_quantity(offset)}, {"entries", std::move(entries)},
            {"next_offset", next_offset ? Json(hex_quantity(*next_offset)) : Json(nullptr)}};
}

} // namespace codec_detail

template<class T> Json encode(const CatalogPage<T>& value)
{
    return codec_detail::page(value.total, value.offset, std::span<const T>{value.entries}, value.next_offset);
}

template<class T> Json encode(const ListingQueryPage<T>& value)
{
    Json result = codec_detail::page(value.total, value.offset, std::span<const T>{value.entries}, value.next_offset);
    result["generation"] = hex_quantity(value.generation);
    return result;
}

} // namespace diffzilla::rpc
