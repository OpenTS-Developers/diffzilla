#pragma once
#include <cstdint>
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_link_map.hpp"
#include "diffzilla/diff_thunks.hpp"
namespace diffzilla::diff
{
struct LinkArchiveOrigin {
    std::string sha256, member_identity, member_name;
    std::uint64_t header_offset = 0, data_offset = 0;
};
struct LinkObjectInput {
    std::string id, map_object;
    Object object;
    std::vector<std::size_t> map_lines;
    std::optional<LinkArchiveOrigin> archive;
    StableId comparison_unit; // Explicit project binding; ID/origin never implies ownership.
    // The file it was read from (the archive for a member), for decisions kept by object key. Empty when unknown.
    std::filesystem::path path;
};
// Every object of the link is an input, so all of these grow with the project; by default only memory
// bounds them, and a caller may set lower limits.
struct LinkObjectLimits {
    std::size_t retained_bytes = SIZE_MAX;
    std::size_t inputs = SIZE_MAX, sections = SIZE_MAX, symbols = SIZE_MAX, relocations = SIZE_MAX;
    std::size_t work = SIZE_MAX;
};
// The objects, their index and the results need more memory than retained_bytes allows. `needed` is what
// they need, or at least that much when `partial` (counting stopped at the input that went over).
class LinkObjectsMemoryError : public ExportLimitError
{
  public:
    LinkObjectsMemoryError(std::uint64_t needed, std::uint64_t allowed, bool partial);
    std::uint64_t needed = 0, allowed = 0;
    bool partial = false;
};
// Bytes as whole MiB, rounded up, for messages.
std::string link_memory_text(std::uint64_t bytes);
enum class LinkSectionState {
    Metadata,
    Unplaced,
    Ambiguous,
    MissingBacking,
    Mismatch,
    Partial,
    Consistent,
    ReservedConsistent
};
enum class LinkFieldState {
    Matched,
    Mismatch,
    Unplaced,
    MissingBacking,
    Unresolved,
    Ambiguous,
    WeakUnsupported,
    Unsupported,
    Overlap,
    ThunkEquivalent
};
// SelectedComdat: the field names a public COMDAT whose copy in this object the
// linker discarded; it resolves to the single MAP public of that name, the copy
// the linker kept.
// FieldPlaced: the target's section has no MAP line. Every field naming it agreed
// on one address and its bytes match the image there, which is weaker than a MAP line.
// WeakDefault: the field names a weak external that the MAP does not list; it takes
// the address of the weak external's default symbol.
enum class LinkTargetSource {
    Unknown,
    ObjectAbsolute,
    SectionRelative,
    MapPublic,
    ProvidedAbsolute,
    SelectedComdat,
    FieldPlaced,
    WeakDefault
};
// What the fields naming a section with no MAP line said about it.
enum class LinkFieldPlacement { None, Placed, Disagree, BytesDiffer };
std::string_view link_section_state_name(LinkSectionState) noexcept;
std::string_view link_field_state_name(LinkFieldState) noexcept;
std::string_view link_target_source_name(LinkTargetSource) noexcept;
std::string_view link_field_placement_name(LinkFieldPlacement) noexcept;
struct LinkSectionAnchor {
    std::size_t symbol = 0, map_symbol = 0;
};
struct LinkSectionPlacement {
    LinkSectionState state = LinkSectionState::Unplaced;
    std::optional<std::uint32_t> rva;
    std::vector<LinkSectionAnchor> anchors;
    LinkFieldPlacement field_placement = LinkFieldPlacement::None;
    std::uint64_t literal_equal = 0, literal_different = 0, relocated_bytes = 0;
    std::size_t field_begin = 0, field_count = 0;
};
struct LinkFieldProjection {
    std::size_t section = 0, relocation = 0;
    LinkFieldState state = LinkFieldState::Unplaced;
    LinkTargetSource target_source = LinkTargetSource::Unknown;
    std::optional<std::uint32_t> source_rva, file_offset, target_value, expected, actual;
    std::optional<std::size_t> target_map_symbol, target_input, target_symbol;
    std::optional<LinkThunkEquivalence> thunk;
    std::optional<std::size_t> thunk_named_conflict;
};
struct LinkObjectPlacement {
    LinkObjectInput input;
    std::vector<LinkSectionPlacement> sections;
    std::vector<LinkFieldProjection> fields;
};
struct LinkObjectEvidence {
    explicit LinkObjectEvidence(LinkMap value) : map(std::move(value)) {}
    LinkMap map;
    std::string image_sha256;
    std::vector<LinkObjectPlacement> objects;
    std::size_t consistent_sections = 0, reserved_sections = 0, partial_sections = 0;
    std::size_t mismatched_sections = 0, unplaced_sections = 0, ambiguous_sections = 0, metadata_sections = 0;
    std::size_t matched_fields = 0, mismatched_fields = 0, unresolved_fields = 0, unsupported_fields = 0;
    std::size_t thunk_fields = 0;
    std::size_t field_placed_sections = 0, field_placement_disagreed = 0, field_placement_bytes_differ = 0;
    std::uint64_t consistent_initialized_bytes = 0, consistent_reserved_bytes = 0;
};
// Observed COFF expressions projected through unique MAP anchors. Consistency
// describes the provided inputs, not final weak/archive resolution or original
// mapping intent. All names are raw; no inferred targets from pointer values.
LinkObjectEvidence analyze_linked_objects(const LinkMap&, const PeImage&, std::span<const LinkObjectInput>,
                                          LinkObjectLimits = {}, const NativeTaskControl* = nullptr,
                                          const LinkMapVariant* = nullptr);
} // namespace diffzilla::diff
