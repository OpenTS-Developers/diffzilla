#pragma once

#include "diffzilla/diff.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/grouped_sections.hpp"
#include <functional>
#include <map>
#include <set>

namespace diffzilla::detail {
class FunctionStorageReads;
class NamedSymbolIndex;
class NameOwnership;
// One 4-byte address field of your data symbol, set against the original's bytes at the same offset. The comparison
// of a symbol no module owns reads its fields from this, and Create module reads it to decide what it stores.
struct DataFieldEvidence {
    std::uint32_t offset = 0;
    std::uint32_t original_value = 0; // The original's 4 bytes at the offset.
    // Your relocation, as resolving your object's names left it.
    std::string your_target;
    StableId your_target_id;
    std::int64_t your_addend = 0;
    std::optional<std::uint64_t> your_target_address;
    std::optional<std::uint32_t> your_absolute_value;
    // The original's value is your target plus your addend.
    bool agrees = false;
    // Your target is a section of your own object, not a symbol.
    bool own_section = false;
    // The original's value read as an address: inside the image, and the name the mapping gives it, if any. The
    // name is read only for a field that does not agree; for one that agrees it is your target plus your addend.
    bool original_is_address = false;
    std::string original_target;
    StableId original_target_id;
    std::int64_t original_addend = 0;
    bool operator==(const DataFieldEvidence&) const = default;
};
// Every DIR32 field of 4 bytes that lies inside the original's bytes, in your object's order. Yours must already
// have its reference addresses resolved.
std::vector<DataFieldEvidence> data_field_evidence(std::span<const std::byte> original_bytes, std::uint64_t original_size,
                                                   const diff::SymbolInput& yours, const PeImage& image,
                                                   const NamedSymbolIndex& index,
                                                   const NativeTaskControl* control = nullptr);
}

namespace diffzilla::diff {

class Archive;
class ProjectByteCache;
class ImageDecisionIndex;
struct ProjectWeakReads;

struct ProjectCaptureLimits {
    std::size_t initialized_bytes = 1024 * 1024;
    std::size_t reference_fields = 65536;
    static constexpr std::size_t maximum_bytes = 64 * 1024 * 1024;
    static constexpr std::size_t maximum_fields = 100000;
    static constexpr ProjectCaptureLimits batch() noexcept { return {maximum_bytes, maximum_fields}; }
};
// Physical bounds observed before byte/reference admission. This contains no
// comparison input or proof authority. A later refusal can retain these bytes
// as incomplete coverage without copying payloads or declaring an empty object.
struct ProjectSymbolBounds {
    std::uint64_t address = 0, size = 0;
    Storage storage = Storage::Code;
    ExtentSource extent_source = ExtentSource::Unknown;
    bool available = false;
};

// Reviewed single-policy replica routing for comparison inputs: the export
// projection of the current reviewed source, retained without the image. A
// null result means the model has no replicated definitions. Refusals carry
// replicated-diff-unavailable.
class ReplicatedDiffUnavailable : public ValidationError {
    static constexpr std::string_view prefix = "replicated-diff-unavailable: ";
public:
    explicit ReplicatedDiffUnavailable(std::string_view detail)
        : ValidationError(std::string(prefix) + std::string(detail)) {}
    std::string_view detail() const { return std::string_view(what()).substr(prefix.size()); }
};
struct ProjectReplicaRoutes;
struct ReplicaRouteRead;
using ReplicaRouteReads = std::set<ReplicaRouteRead>;
std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   const NativeTaskControl* control = nullptr);
// The same, with the units an export in this mode names (modules when physical).
std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   ExportMode mode, const NativeTaskControl* control);
// Where the policy sends a reference to a copy or a placed alias: its home output, under the name the rebuilt
// program gives it. Every surface applies the same target, so they read one verdict (Model D, D24 and D25).
struct ReplicaTarget {
    StableId symbol, group, output_symbol, home_unit, home_owner;
    std::string name;
    Storage storage = Storage::Data;
    Rva home_start;
    bool alias = false;
};
// Keyed by the original copy or alias symbol a reference names.
std::vector<std::pair<StableId, ReplicaTarget>> replica_targets(const ProjectReplicaRoutes& routes);
// Points the field at the target's home, keeping its signed addend. The storage is known only inside the home unit.
void apply_replica_target(Reference& field, const ReplicaTarget& target, std::string_view unit,
                          std::uint32_t image_base, const std::function<void(std::string_view)>& diagnose);
// A weak field keeps its own target; only where its fallback is defined changes.
void apply_replica_weak_fallback(Reference& field, const ReplicaTarget& target, std::string_view unit);
// True when the unit's emitted object has no definition of this original
// symbol: an omitted nonhome copy, a symbol inside its span, or a placed alias
// that is not this unit's own output.
bool replica_symbol_hidden(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                           std::string_view unit, std::string_view symbol);
// Placed aliases whose original lies outside this unit but whose reviewed
// output this unit defines.
std::vector<StableId> replica_moved_outputs(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                                            const ComparisonUnit& unit);
// True when a reviewed replica weak contract covers this declaration and its
// canonical target is a routed copy or placed alias.
bool replica_weak_context(const ProjectReplicaRoutes& routes, std::string_view declaration, std::string_view target);
// A replicated member an adopted Single policy leaves out of a unit: a nonhome copy, or one of its initializers,
// destructors, helpers or slots. Its bytes are owned and by design have no rebuilt counterpart (Model D, D15).
struct ReplicaOmission {
    StableId entity, unit, owner, group;
    bool reference = false, code = false;
    std::string_view role;
    Rva start;
    std::uint64_t size = 0;
    std::string name, reason;
    StableId home_unit;
    std::string linkage_name;
    // The owner's section and module, where a package says them; a project looks them up.
    StableId section, module;
};
// Every omission, or only one unit's, in mapping order.
std::vector<ReplicaOmission> replica_omissions(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                                               std::string_view unit = {});

// Internal GUI/CLI adapter. Listing, model and image must describe the same
// retained revision; the serialized GUI worker enforces that relationship.
// Produces observations only, never an ExportPlan or a mutation capability.
// Explicit units must own physical layout or agree with an emitted occurrence.
SymbolInput project_symbol_input(const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                 std::string_view selector, std::string_view module = {},
                                 const NativeTaskControl* control = nullptr, bool exact_id = false,
                                 std::string_view comparison_unit = {}, ProjectCaptureLimits limits = {},
                                 ProjectSymbolBounds* observed_bounds = nullptr,
                                 const ProjectReplicaRoutes* replicas = nullptr,
                                 const GroupedSectionNames* grouped = nullptr,
                                 ProjectByteCache* compiler_bytes = nullptr,
                                 detail::FunctionStorageReads* storage_reads = nullptr,
                                 ProjectWeakReads* weak_reads = nullptr, ReplicaRouteReads* replica_reads = nullptr);

// Two definitions of the original image, such as repeated inline code or two
// template instantiations. Selectors are names or, with exact_id, stable IDs.
// No rebuilt object, pair or mask is involved; options are the caller's.
struct OriginalPair {
    SymbolInput target, base;
    Result result;
    bool compiler_bytes = false;
};
OriginalPair compare_original_pair(const ProjectReadView& model, const PeImage& image, std::string_view target,
                                   std::string_view base, std::string_view module, const CompareOptions& options,
                                   bool exact_id = false, const NativeTaskControl* control = nullptr);
// Either side can instead be an address range without a symbol. A range lies
// inside one contribution, or wholly outside every contribution; it compares
// exactly the bytes it names.
struct OriginalRange {
    Rva start;
    std::uint32_t size = 0;
};
struct OriginalSelection {
    std::string symbol;
    std::optional<OriginalRange> range;
};
// RVA+SIZE, both hexadecimal with an optional 0x and a nonzero size, such as
// 0x1000+0x20. Anything else is not a range.
std::optional<OriginalRange> parse_original_range(std::string_view text);
OriginalPair compare_original_pair(const ProjectReadView& model, const PeImage& image, const OriginalSelection& target,
                                   const OriginalSelection& base, std::string_view module, const CompareOptions& options,
                                   bool exact_id = false, const NativeTaskControl* control = nullptr);

// Exact report unit policy: explicit units replace their module's implicit
// unit. Results are sorted by stable ID, bounded, and require no filesystem IO.
std::vector<ComparisonUnit> project_comparison_units(const ProjectReadView&,
                                                     const NativeTaskControl* = nullptr);
// One selection inventory for reports and cross-definition linked masks. Uses
// reviewed emitted occurrences and replica routes, never names inferred from RVA.
std::vector<StableId> project_definition_selectors(const ProjectReadView&, const ComparisonUnit&,
                                                   const ProjectReplicaRoutes*, bool owns_layout,
                                                   const NativeTaskControl* = nullptr);
// A data label already counted in another required definition is a view.
std::optional<StableId> project_definition_view_owner(const ProjectReadView&, const PeImage&, const ProjectSymbol&,
                                                      const NativeTaskControl* = nullptr,
                                                      detail::FunctionStorageReads* = nullptr);
std::string_view selection_id(const SymbolInput& input) noexcept;
std::string_view pair_id(const SymbolInput& input) noexcept;
StableId symbol_unit(const ProjectReadView& model, const SymbolInput& input);
// The unit whose module a static of your object belongs to when it is compared with this original: the one to give
// resolve_reference_addresses(). A project with no explicit units leaves native_unit empty, and the unit is then the
// module that owns the original. Empty when no module owns it.
StableId reference_unit(const ProjectReadView& model, const SymbolInput& original);
// Names of compiler literals, temporaries and destructors. An observed alias of one pairs and resolves nothing.
bool restricted_alias(std::string_view name);
CompareOptions configured_options(const DiffConfiguration& configuration);
// A given root replaces the configured one; a unit's own path still applies below it.
std::optional<std::filesystem::path> configured_object_path(const ProjectReadView& model, std::string_view unit,
                                                            std::optional<std::filesystem::path> rebuilt_root = {});
std::optional<std::filesystem::path> configured_type_pdb_path(const ProjectReadView&, std::string_view unit,
                                                              std::optional<std::filesystem::path> rebuilt_root = {});
SymbolPair select_base_pair(const Object& object, const ProjectReadView& model, const SymbolInput& target,
    std::optional<std::string_view> explicit_name = {}, const NativeTaskControl* control = nullptr);
std::size_t select_base_symbol(const Object& object, const ProjectReadView& model, const SymbolInput& target,
    std::optional<std::string_view> explicit_name = {}, const NativeTaskControl* control = nullptr);

enum class MaskDecisionState { CoversDifference, NoLongerNeeded, MatchesHere, Unknown, NotApplied };
inline std::string_view mask_decision_state_name(MaskDecisionState state)noexcept {
    switch(state) {
    case MaskDecisionState::CoversDifference:return "covers-difference";
    case MaskDecisionState::NoLongerNeeded:return "no-longer-needed";
    case MaskDecisionState::MatchesHere:return "matches-here";
    case MaskDecisionState::Unknown:return "unknown";
    case MaskDecisionState::NotApplied:return "not-applied";
    }
    return "unknown";
}
struct MaskDecisionFinding {
    MaskDecisionState state=MaskDecisionState::NotApplied;
    std::optional<MaskAssessment> target,base;
    bool target_covers_decision=false,base_covers_decision=false;
    bool operator==(const MaskDecisionFinding&)const=default;
};
using MaskDecisionFindings=std::map<StableId,MaskDecisionFinding>;
struct ProjectMaskBinding {
    bool enabled=false,configured_enabled=false;
    bool target_file_offsets=false,base_file_offsets=false;
    std::string configuration_digest;
    std::string base_input_sha256,base_member_identity;
    std::optional<std::uint64_t> base_file_offset;
    std::vector<DiffMask> decisions;
    std::vector<std::string> warnings;
    MaskResolution target,base;
    // Filled after comparison, never by coordinate resolution alone.
    MaskDecisionFindings usefulness;
};
// Full selected symbols only; report subranges must rebase their own bindings.
// Seals geometry and retains the model/object before progress callbacks. Never
// borrows original layout for base coordinates or interprets COFF offsets as RVA.
// Replaces previous option bindings only after successful resolution.
MaskDecisionFindings assess_project_masks(const ProjectMaskBinding&,const Result&,
    const NativeTaskControl* =nullptr);
// A null side stays unavailable, never a fabricated comparable empty input.
// The explicit unit scopes secondary rebuilt anchors to the actual emission.
ProjectMaskBinding bind_project_mask_scopes(CompareOptions&,const ProjectReadView&,const PeImage*,
    const SymbolInput* target,const Object* object,std::optional<std::size_t> base_symbol,const SymbolInput* base,
    std::string_view unit,std::optional<bool> enabled={},const NativeTaskControl* =nullptr,
    const Archive* container=nullptr,std::optional<std::size_t> member={},const ImageDecisionIndex* decisions=nullptr);
ProjectMaskBinding bind_project_masks(CompareOptions&,const ProjectReadView&,const PeImage*,
    const Object&,std::size_t base_symbol,const SymbolInput& target,const SymbolInput& base,
    std::optional<bool> enabled={},const NativeTaskControl* =nullptr,
    const Archive* container=nullptr,std::optional<std::size_t> member={},const ImageDecisionIndex* decisions=nullptr);

// Comparing a named symbol that no module owns. Nothing here writes to the
// mapping: the pair is by exact linkage name, or by a pair saved under the
// object's key, and the mapping changes only when a module is created.
//
// Part (a) reads the mapping and the original alone, so it is kept once per
// mapping revision in the shared named index.
struct NoModuleOriginal {
    // The original's bytes and fields. While window_pending, they run to the
    // window's end: the next name or the section's end.
    SymbolInput input;
    SymbolKind kind = SymbolKind::Data;
    bool window_pending = false;
    // The window stops at the capture limit, before the next name.
    bool window_capped = false;
    // "discovered" or "mapped" when the end is known; empty while pending.
    std::string extent;
    // The fs:[0] fields of code, used when the toolchain or your object says so.
    std::vector<Reference> seh;
    bool seh_by_toolchain = false;
};
std::shared_ptr<const NoModuleOriginal> ownerless_symbol_input(const ProjectReadView& model, const PeImage& image,
    const Listing& listing, std::string_view symbol_id, const detail::NamedSymbolIndex& index,
    ProjectCaptureLimits limits = {}, const NativeTaskControl* control = nullptr);
// Ranking uses a stable original ID even when a module owns another symbol of
// the same name. This capture cannot establish an automatic name pair.
std::shared_ptr<const NoModuleOriginal> ownerless_ranking_input(const ProjectReadView& model, const PeImage& image,
    const Listing& listing, std::string_view symbol_id, const detail::NamedSymbolIndex& index,
    ProjectCaptureLimits limits = {}, const NativeTaskControl* control = nullptr);
// Part (b): what only your object can say. A pending window ends at your
// object's size when that is not larger. The window is only a bound, so its
// size is FromObject either way and never confirms. Data fields come from your
// relocations by offset. Yours must
// already have its reference addresses resolved.
struct NoModulePair {
    SymbolInput original;
    // "discovered", "mapped", "next-name" or "from-object".
    std::string extent;
    // For data that is not BSS: the check of your address fields that the original's fields come from.
    std::optional<std::vector<detail::DataFieldEvidence>> data_fields;
};
NoModulePair complete_with_object(const NoModuleOriginal& original, const SymbolInput& yours, const PeImage& image,
                                  const Listing& listing, const detail::NamedSymbolIndex& index,
                                  const NativeTaskControl* control = nullptr);
// The key that saved pairs and masks of an object with no module use:
// "object:<path>", with "|<member>" for an archive member. Paths use '/'.
std::string object_key(std::string_view path, std::optional<std::string_view> member = {});
// How every comparison names an object for its decisions: its path below the
// configured objects folder, else its whole path, so two objects of one file
// name in two folders never share decisions. Paths use '/'.
std::string object_identity(const ProjectReadView& model, const std::filesystem::path& file);
// A rebuilt symbol in a COMDAT section: the linker keeps one copy of its name (Model B, B48).
bool comdat_symbol(const Object& object, const Symbol& symbol);
// Whether a section is a COMDAT of an external that several objects can have, or goes with one. The linker keeps one copy,
// with its statics.
bool shared_comdat(const Object& object, std::size_t section);
// Rebuilt symbols that stand for a definition: no section symbols, markers,
// metadata, or static labels inside code (jump tables and local labels).
bool rebuilt_definition(const Object& object, const Symbol& symbol);
// An external COMDAT that can be a discarded copy of a name the mapping gives another module. A compiler-numbered
// name ($SG, $T, _$E and the like) never is: its number means nothing outside its own object.
bool discardable_comdat(const Object& object, const Symbol& symbol);
// What one object's copy of a COMDAT holds: its section's bytes and relocations, with each target by name. A local
// target with a compiler number counts by its kind only, since the numbers differ from object to object.
std::string comdat_copy_digest(const Object& object, const Symbol& symbol);
// The key an object with no unit keeps its decisions under, or none when a
// unit or module of the mapping has that ID: an older project may name one so,
// and its decisions stay its own. Unit IDs and object keys never meet.
std::optional<std::string> object_decision_key(const ProjectReadView& model, std::string_view identity,
                                               std::optional<std::string_view> member = {});
// Saved pairs and masks kept under an object's key that no longer apply
// because the object now has a unit. They are reported, not moved.
struct StrandedDecision {
    std::string kind; // "pair" or "mask"
    StableId id;
    std::string name; // Your symbol's name for a pair; the mask's symbol for a mask.
};
std::vector<StrandedDecision> stranded_object_decisions(const ProjectReadView& model, std::string_view identity,
                                                        std::optional<std::string_view> member = {});
// The same two answers for many objects: the unit and module IDs and the
// decisions kept under each object's key are read once, so each object's
// question is one lookup.
class ObjectDecisions {
public:
    explicit ObjectDecisions(const ProjectReadView& model, const NativeTaskControl* control = nullptr);
    std::optional<std::string> key(std::string_view identity, std::optional<std::string_view> member = {}) const;
    std::vector<StrandedDecision> stranded(std::string_view identity, std::optional<std::string_view> member = {}) const;

private:
    std::set<std::string, std::less<>> taken_;
    std::map<std::string, std::vector<StrandedDecision>, std::less<>> kept_;
};
// For tests: how many unit, module, pair and mask records finding object keys
// and the decisions kept under them has read on this thread.
// Full-model rows prepared by standalone definition-storage queries, in this thread.
std::uint64_t definition_projection_rows() noexcept;
std::uint64_t object_decision_work() noexcept;
void add_object_decision_work(std::size_t records) noexcept;
// The symbol a selector names when no module owns its name: a stable ID, or an
// exact linkage name. Empty when a module owns a symbol of that name, or it
// names nothing. Several ownerless symbols with the name are ambiguous. With
// `names`, the revision's name ownership is that one, not built again.
std::optional<StableId> ownerless_selection(const ProjectReadView& model, std::string_view selector,
                                            const NativeTaskControl* control = nullptr,
                                            const detail::NameOwnership* names = nullptr);
// Your definition for an ownerless original: a pair saved under the object's
// key or an explicit name, else the exact linkage name. Never a demangled name.
// With `names`, the key is an object's own, whose pairs name only your symbols
// whose names no module owns, as image mode applies them.
SymbolPair select_base_pair_by_name(const Object& object, const ProjectReadView& model, const SymbolInput& original,
    std::string_view object_key, std::optional<std::string_view> explicit_name = {},
    const NativeTaskControl* control = nullptr, const detail::NameOwnership* names = nullptr);
// Every step from the selected pair to the two inputs the comparison reads, so
// the single-symbol comparison and an image-mode row compare the same inputs.
struct NoModuleInputs {
    SymbolInput original, yours;
    std::string extent;
    // The data field check, limited to the original's bytes after fill is left out.
    std::optional<std::vector<detail::DataFieldEvidence>> data_fields;
};
// What the other rebuilt objects of the comparison say about a static of this one, for the mapping's symbol of its name.
struct StaticPlace {
    enum class State {
        Here,      // Nothing says that the symbol is another object's.
        Elsewhere, // Without a module: `objects` have a static of that name too. With one: the module is another object's.
        Unknown    // Not every object was read, none is known to be that module's, or the linker can fold the two.
    } state = State::Unknown;
    std::string objects;
};
// Takes the name and the module of the symbol, empty when no module owns it.
using OtherStatic = std::function<StaticPlace(std::string_view, std::string_view)>;
NoModuleInputs no_module_inputs(const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                const detail::NamedSymbolIndex& index, std::string_view symbol_id, const Object& object,
                                std::size_t base_index, ProjectCaptureLimits limits = {},
                                const NativeTaskControl* control = nullptr,
                                const OtherStatic& other_static = {});

// Decorate only unambiguous exact names. No nearest-symbol inference, numeric
// coincidence, demangled pairing or automatic identity merge.
bool function_symbol(const ProjectReadView& model, std::string_view id);
// Only the comparison and its display use these copies. Mapping and pairing read the raw inputs.
struct CodeLabelInputs {
    SymbolInput original, rebuilt;
    std::optional<Result> raw_code;
};
// Whether the object defines the external name, and not at the place where it also defines the external `other`.
bool defines_apart_from(const Object&, std::string_view name, std::string_view other);
std::optional<CodeLabelInputs> code_label_inputs(const ProjectReadView&, const Object&, std::size_t,
    const SymbolInput&, const SymbolInput&, const NativeTaskControl* = nullptr, const CompareOptions& = {});
// A plain undefined external that no mapping definition names resolves through a library alias of the mapping
// (ProjectNameIndex::link_aliases) to the alias's default. rebuilt_defines, when given, gets the alias and its default,
// and says whether a rebuilt object of the comparison defines the alias as something else (defines_apart_from); the
// alias then does not apply.
// comparison_unit decides which module a static of your object belongs to: give reference_unit() of the original, not its
// native_unit, which is empty in a project with no explicit units. Without a unit a static resolves by its name alone.
// Without other_static, nothing says whether another object has a static of that name. See Reference::mapped_address.
void resolve_reference_addresses(SymbolInput& input, const ProjectReadView& model,
    const NativeTaskControl* control = nullptr, std::string_view comparison_unit = {},
    const std::function<bool(std::string_view, std::string_view)>& rebuilt_defines = {},
    const OtherStatic& other_static = {});

} // namespace diffzilla::diff
