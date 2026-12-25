#pragma once

#include "diffzilla/model.hpp"
#include "diffzilla/diff_masks.hpp"
#include "diffzilla/diff_padding.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/toolchain_profile.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>

namespace diffzilla::detail { struct TableLeads; }
namespace diffzilla::diff {

class MissingRebuiltDefinition : public ValidationError { public: using ValidationError::ValidationError; };
class CoffInputError : public ValidationError {
    static constexpr std::string_view prefix = "COFF diff input: ";
public:
    enum class Kind { Invalid, UnsupportedMachine };
    CoffInputError(const char* detail, Kind kind)
        : ValidationError(std::string(prefix) + detail), kind(kind) {}
    std::string_view detail() const { return std::string_view(what()).substr(prefix.size()); }
    const Kind kind;
};
class MissingMappedSymbol : public ValidationError { public: using ValidationError::ValidationError; };

enum class Storage { Code, ReadOnlyData, Data, Bss, Metadata };
enum class Location { Defined, Undefined, Absolute, Common, Debug };
// FromObject: the original's end was taken from the size of your object's symbol, or is only a bound on what was
// read (the next name, the capture limit). Either way it says nothing about where the original ends.
enum class ExtentSource { Unknown, FunctionAuxiliary, Inferred, Mapping, DebugType, CommonDeclaration, PackageMetadata, CoffControlFlow, ValueName, CoffDataAllocation, ProfileRecord, FromObject };
inline constexpr bool valid_extent_source(ExtentSource source) noexcept
{
    return static_cast<unsigned>(source) <= static_cast<unsigned>(ExtentSource::FromObject);
}
// What an extent says about where a symbol ends. Stated: a size something recorded. Derived: the original's end
// found from the original alone (the next name or the end of its allocation). Guessed: your object's end from
// its next symbol or the end of its section, or an end nobody knows the source of. Borrowed: the original's end
// taken from your object, which can never confirm your object's size.
enum class ExtentClass { Stated, Derived, Guessed, Borrowed };
enum class ExtentSide { Original, Object };
inline constexpr ExtentClass extent_class(ExtentSource source, ExtentSide side) noexcept
{
    switch (source) {
    case ExtentSource::Inferred: return side == ExtentSide::Original ? ExtentClass::Derived : ExtentClass::Guessed;
    case ExtentSource::FunctionAuxiliary:
    case ExtentSource::Mapping:
    case ExtentSource::DebugType:
    case ExtentSource::CommonDeclaration:
    case ExtentSource::PackageMetadata:
    case ExtentSource::CoffControlFlow:
    case ExtentSource::ValueName:
    case ExtentSource::CoffDataAllocation:
    case ExtentSource::ProfileRecord: return ExtentClass::Stated;
    case ExtentSource::FromObject: return ExtentClass::Borrowed;
    case ExtentSource::Unknown: break;
    }
    return ExtentClass::Guessed;
}
// A recorded size, on either side.
inline constexpr bool stated_extent(ExtentSource source) noexcept
{
    return extent_class(source, ExtentSide::Object) == ExtentClass::Stated;
}
// Whether equal sizes, and evidence that they hold, may confirm a size neither side confirms alone: one side
// records its size and the other's end is its own. The original's recorded size against your object's guess, or
// the original's own end against your object's recorded size. Never two guesses, and never an end taken from your
// object. The comparison decides by this, and so does the image layout pass for a symbol no module owns, so such a
// row and its Symbol view agree. For a symbol a module owns the layout pass keeps its own rule.
inline constexpr bool size_rule_applies(ExtentSource original, ExtentSource object) noexcept
{
    const auto left = extent_class(original, ExtentSide::Original), right = extent_class(object, ExtentSide::Object);
    return (left == ExtentClass::Stated && right == ExtentClass::Guessed) ||
           (left == ExtentClass::Derived && right == ExtentClass::Stated);
}

// What a run's rebuilt inputs may retain together. How much a project needs grows with the project, so this
// isn't a fixed share of memory: running out of memory is the real limit. It only keeps the sums from overflowing.
inline constexpr std::size_t retained_inputs_limit = std::size_t{1} << 48;
struct Limits {
    std::size_t input_bytes = 64 * 1024 * 1024;
    std::size_t retained_bytes = 512 * 1024 * 1024;
    std::size_t sections = 32767;
    std::size_t symbols = 1000000;
    std::size_t relocations = 1000000;
    std::size_t name_bytes = 1024 * 1024;
    // Where the compiler of the project puts jump tables. The object does not say it: a Microsoft project can have
    // the same assembler's objects as a Watcom one.
    JumpTables jump_tables = JumpTables::InFunction;
};
inline Limits object_limits(std::string_view compiler)
{
    Limits limits;
    limits.jump_tables = toolchain_profile(compiler).jump_tables;
    return limits;
}

// A COFF line record (/Zd) projected to its function: the code offset from
// the symbol's start and the absolute source line that begins there.
struct SourceLine {
    std::uint32_t offset = 0, line = 0;
    bool operator==(const SourceLine&) const = default;
};

struct WeakExternal {
    std::size_t fallback = 0;
    std::uint32_t search = 0;
};

struct Symbol {
    std::string name;
    std::uint32_t raw_index = 0;
    Location location = Location::Undefined;
    std::optional<std::size_t> section;
    std::uint32_t value = 0;
    std::uint16_t type = 0;
    std::uint8_t storage_class = 0;
    std::optional<std::uint64_t> size;
    ExtentSource extent_source = ExtentSource::Unknown;
    // The size the object records for a static function when it runs past the section or the next function.
    // It is not used, and `size` is empty.
    std::optional<std::uint32_t> refused_size;
    std::optional<WeakExternal> weak;
    bool section_symbol = false;
    // Function line records, sorted by offset; empty without /Zd records or
    // when they are malformed (debug records never refuse the object).
    std::vector<SourceLine> source_lines;
    bool function() const noexcept { return (type & 0x30) == 0x20; }
    // Code labels (class 6) and .bf/.lf/.ef function-debug markers (class 101)
    // locate code or line data; they are neither definitions nor extent ends.
    bool marker() const noexcept { return storage_class == 6 || storage_class == 101; }
};

struct Relocation {
    std::uint32_t offset = 0;
    std::size_t target = 0;
    std::uint16_t raw_type = 0;
    // Zero means unknown. Metadata relocations have a known width, but are not
    // executable comparison expressions. The reader never invents one.
    std::uint8_t width = 0;
    std::int64_t addend = 0;
    bool executable() const noexcept { return raw_type == 6 || raw_type == 20; }
};

struct Section {
    std::string name;
    Storage storage = Storage::Metadata;
    std::uint32_t characteristics = 0;
    std::uint32_t size = 0;
    std::uint32_t raw_offset = 0;
    std::optional<std::uint32_t> alignment;
    std::uint8_t selection = 0;
    std::optional<std::size_t> associated_section;
    std::vector<Relocation> relocations;
};

// Conservative incoming-address evidence, coalesced by destination offset.
// code_rel32 records whether any code section has a REL32 field to this byte.
struct IncomingAddress {
    std::uint32_t offset = 0;
    bool code_rel32 = false;
};
// Debug type evidence an object carries (plan 4.12, P6). /Z7 objects hold
// CodeView 5 types themselves; /Zi objects name a PDB type server, so only
// primitive types are known until matching PDB evidence is attached. Facts: tests/fixtures/diff-toolchain/*-codeview.json.
enum class DebugTypeSource { None, ObjectLocal, TypeServer, Unsupported, ResolvedTypeServer };
// Derived from CodeView records, never inferred from a displayed type name.
enum class DebugValueKind {
    Unknown,
    SignedInteger,
    UnsignedInteger,
    Boolean,
    Character8,
    Character16,
    Float32,
    Float64,
    Float80, // x87 extended precision (long double, 10 bytes)
    Pointer32
};
// An enum type's enumerator names by value, in declaration order.
using DebugEnumerators = std::vector<std::pair<std::int64_t, std::string>>;
struct DebugField {
    std::string name, type_name;
    std::uint64_t offset = 0;
    std::optional<std::uint64_t> size;
    std::optional<std::uint8_t> bit_offset, bit_size;
    std::uint32_t type_index = 0;
    DebugValueKind value_kind = DebugValueKind::Unknown;
    DebugEnumerators enumerators;
};
struct DebugDataType {
    std::uint32_t type_index = 0;
    std::optional<std::uint64_t> size;
    std::string type_name;
    // Top-level CodeView members; never target ownership/padding proof.
    std::vector<DebugField> fields;
    bool layout_complete = false;
    bool aggregate = false, union_layout = false;
    std::string layout_diagnostic;
    // Flattened by-value descendants, with display paths and root-relative offsets.
    // Pointer targets and array elements are not expanded; never ownership proof.
    std::vector<DebugField> nested_fields;
    bool nested_layout_complete = false;
    std::string nested_layout_diagnostic;
    DebugValueKind value_kind = DebugValueKind::Unknown;
    DebugEnumerators enumerators;
};
struct DebugTypes {
    DebugTypeSource source = DebugTypeSource::None;
    std::string type_server; // PDB path for display; never implicitly opened.
    std::optional<std::uint32_t> type_server_signature, type_server_age;
    std::string type_server_sha256; // Explicitly selected PDB, when resolved.
    std::string diagnostic;  // Why the debug records were not used.
    std::map<std::size_t, DebugDataType> data; // By primary symbol index.
    std::size_t retained_bytes = 0; // Conservative parse/capture charge.
};
std::string_view debug_type_source_name(DebugTypeSource) noexcept;
struct ObjectData;
struct ObjectDebugEvidence;
class PdbTypeServer;
class Object {
public:
    Object(const Object&) = default;
    Object& operator=(const Object&) = default;
    std::span<const Section> sections() const noexcept;
    std::span<const Symbol> symbols() const noexcept;
    std::span<const IncomingAddress> incoming_addresses(std::size_t section) const;
    // One section's symbols other than section symbols, and its functions,
    // each by value and then symbol index.
    std::span<const std::uint32_t> section_symbols(std::size_t section, bool include_markers = true) const;
    std::span<const std::uint32_t> section_functions(std::size_t section) const;
    // One section's relocations that have a type, as indexes into Section::relocations, by offset.
    std::span<const std::uint32_t> relocations_by_offset(std::size_t section) const;
    // The jump tables in front of one section's functions. Empty unless it was read with JumpTables::BeforeFunction.
    const detail::TableLeads& table_leads(std::size_t section) const;
    // Read once at capture; malformed debug records never refuse the object.
    const DebugTypes& debug_types() const noexcept;
    std::span<const std::byte> bytes(const Section& section) const;
    // Exact immutable captured input, valid while an owning Object is retained.
    std::span<const std::byte> raw_bytes() const noexcept;
    // False when a format has no one place for a section in its file (OMF), so
    // that Section::raw_offset is not a file offset and bytes() rebuilt them.
    bool sections_in_file() const noexcept;
    // Raw symbol-table geometry: an ordinary object has 18-byte records after
    // a 20-byte header; a /bigobj object has 20-byte records after 56 bytes.
    // An OMF object has no such table, and its record size is 0.
    bool bigobj() const noexcept;
    std::size_t symbol_table_offset() const noexcept;
    std::size_t symbol_record_bytes() const noexcept;
    const std::string& sha256() const noexcept;
    // Raw SHA for ordinary objects; another digest when jump tables in front of functions were read;
    // versioned object/PDB/decoder-budget identity when types were explicitly attached. Comparison caches must use this identity.
    const std::string& comparison_identity() const noexcept;
    std::size_t retained_bytes() const noexcept;

private:
    explicit Object(std::shared_ptr<const ObjectData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ObjectData> data_;
    std::shared_ptr<const ObjectDebugEvidence> debug_evidence_;
    friend struct ImageInputSnapshotData;
    friend Object without_type_server(const Object&);
    friend Object with_type_server(const Object&, const PdbTypeServer&, const NativeTaskControl*, std::size_t);
    friend Object parse_coff(std::span<const std::byte>, Limits, const NativeTaskControl*);
    friend Object object_for(const Object&, std::string_view, const NativeTaskControl*);
};

// Parses bounded, ordinary i386 COFF or flat 32-bit OMF as data, never code. The
// returned object owns the exact bytes it hashes and all decoded records. Limits
// are admission ceilings; unsupported COFF relocation types remain raw records
// with width zero, and OMF features the model cannot hold are refused by name.
Object parse_coff(std::span<const std::byte> bytes, Limits limits = {}, const NativeTaskControl* control = nullptr);
// The object as a project with this compiler reads it: `object` itself unless it was read for another one.
Object object_for(const Object& object, std::string_view compiler, const NativeTaskControl* control = nullptr);
Object load_coff(const std::filesystem::path& path, Limits limits = {}, const NativeTaskControl* control = nullptr);
// True when bytes start with an i386 ANON_OBJECT_HEADER_BIGOBJ: signature
// 0/0xffff, version 2 or later and the bigobj class ID. Short import objects
// (version 0) and other anonymous objects, such as /GL output, are not.
bool bigobj_header(std::span<const std::byte> bytes) noexcept;

enum class PairingRule { Explicit, Saved, PackageIdentity, Exact, MsvcAnonymous, ObservedAlias, Link };
struct SymbolPair { std::size_t index = 0; PairingRule rule = PairingRule::Exact; };
std::string_view pairing_rule_label(PairingRule) noexcept;
// Bounded raw spelling only; no demangling or literal-value guesses.
std::optional<std::string> anonymous_namespace_key(std::string_view, const NativeTaskControl* = nullptr);
std::optional<std::size_t> find_anonymous_definition(const Object&, std::string_view, const NativeTaskControl* = nullptr);

inline constexpr std::uint32_t absolute_reference_rule_version = 1;
inline constexpr std::uint32_t weak_reference_rule_version = 3;
// Library aliases of the mapping: a plain external that nothing defines resolves to the alias's default.
inline constexpr std::uint32_t link_alias_rule_version = 1;
enum class ReferenceState { Accepted, Unresolved, Rejected, Observed };
// Captured declaration metadata, never a resolved link destination. Raw COFF
// section offsets are deliberately absent from this contract.
struct WeakReferenceContract {
    std::string fallback_name;
    std::uint32_t search = 2;
    std::uint16_t fallback_type = 0;
    std::uint8_t fallback_storage_class = 2;
    Location fallback_location = Location::Undefined;
    std::optional<Storage> fallback_storage;
    std::optional<std::uint32_t> fallback_value; // ABS value / common size, not an image address.
    bool fallback_weak = false;
    bool operator==(const WeakReferenceContract&) const = default;
};
struct Reference {
    std::uint32_t offset = 0;
    std::uint16_t type = 0;
    std::uint8_t width = 4;
    std::string target_name;
    std::int64_t addend = 0;
    std::optional<Storage> target_storage;
    std::optional<std::uint64_t> target_address; // Original-image VA; never a COFF ABS value or section offset.
    std::optional<std::string> target_value_hash;
    std::optional<std::uint32_t> local_target_offset;
    ReferenceState state = ReferenceState::Accepted;
    StableId native_id, native_target;
    // A fixed COFF ABS value is not an original-image virtual address.
    std::optional<std::uint32_t> target_absolute_value;
    std::optional<Location> coff_target_location;
    bool coff_target_own_static = false;
    bool mapped_in_another_module = false;
    // The original's target is a static of this module: a rebuilt reference to an external defined elsewhere differs.
    bool mapped_own_static = false;
    // An adopted policy sends this reference to the home copy of replicated data, which is the program's only definition
    // of the name. That the mapping has the home copy as a static of its module says nothing about your reference then.
    bool policy_definition = false;
    bool coff_undefined_external = false; // Ordinary external record, excluding weak fallbacks and static labels.
    std::optional<WeakReferenceContract> weak_target;
    StableId native_ordinary_override{}; // Provenance only; canonical target/addend stay unchanged.
    // The first bytes stored at a numbered name. Each build renumbers the name, so these identify it.
    // A rebuilt field relocated there holds no value yet: its bytes are listed and not compared.
    std::optional<std::string> target_data;
    std::vector<std::pair<std::uint8_t, std::uint8_t>> target_data_relocated;
    // A reviewed data view is part of its owner, so the owner plus this offset names the same bytes.
    std::optional<std::string> target_view_owner;
    std::int64_t target_view_offset = 0;
    // The original holds an address here that no name covers. That is known, so it is not missing evidence, and
    // it is no name: it never equals a name, a symbol literally called "(no name)", or another field with no name.
    // target_name stays empty. The address it holds is kept to show beside "(no name)".
    bool no_name = false;
    std::optional<std::uint64_t> observed_address;
    // The symbol of the mapping that starts at the address in this field, when the stored target is another one and a
    // distance. Only in a project with a Watcom compiler.
    std::string named_start;
    // Of the original, only in a project with a Watcom compiler: the last symbol of the mapping at or before the address in
    // this field, and where it starts. The stored target can be a symbol further in front.
    std::string nearest_name;
    std::optional<std::uint64_t> nearest_start;
    // The most bytes that this symbol can have, if the mapping says it. A package doesn't.
    std::optional<std::uint64_t> nearest_size;
    // Of the original, without a stored relocation: the executable has a base relocation at this field, or it is the operand
    // of a call or jump. Only in a project with a Watcom compiler. Other fields are read as addresses because of their value.
    bool address_in_image = false;
    // Of your object, in a project with a Watcom compiler: the address of the one mapping symbol with this name. Not set for
    // an alias or an observed name, or when a static is on one side only or in another module. Unlike target_address, it is
    // also set for a static of your object when no module owns the symbol, as after a names list was applied.
    std::optional<std::uint64_t> mapped_address;
    bool coff_section_target = false;
    // A plain external whose name a library member of the mapping declares as a weak alias: the default's name, and
    // the module that declares it. Set by resolve_reference_addresses only; the target is then the default's.
    std::string link_alias_default, link_alias_module;
    // Read from a call or jump in your object that has no relocation: the symbol it lands on in the same section.
    bool assembled_branch = false;
    // The library alias that the mapping records for this relocation, such as _stricmp for the target __stricmp. For
    // display only: names, pairing and scores use the target.
    std::string recorded_alias;
    // The symbols of the mapping with this name that this reference can't mean. Of an external that your object doesn't
    // define: the statics that a module owns. Of a static of your object: the symbols of another object's module.
    // Shared, as hundreds of modules can have a static of one name. Null when there are none.
    std::shared_ptr<const std::vector<StableId>> other_statics;
    bool other_static(std::string_view symbol) const { return other_statics && std::ranges::find(*other_statics, symbol) != other_statics->end(); }
    // Of a static of your object: why nothing shows which symbol of the mapping it is, or empty.
    std::string unproved_static;
};
enum class StorageRangeKind { Data, Padding };
struct StorageRange {
    std::uint32_t offset = 0, size = 0;
    StorageRangeKind kind = StorageRangeKind::Data;
};
struct FillerRange {
    std::uint32_t offset = 0, size = 0;
    bool operator==(const FillerRange&) const = default;
};
// Where a call or jump without a reference lands outside its function: the names that start last at or before that
// place, and the distance from them. An empty name is the function itself. No relocation describes such a field.
struct BranchPlace {
    std::uint32_t offset = 0; // Of the field.
    std::vector<std::string> names;
    std::int64_t addend = 0;
    // The original: another module has that place, so no code of this one leads there without a relocation.
    bool other_module = false;
    // The original: those of `names` that are statics of this module, which no reference to another object's symbol leads to.
    std::vector<std::string> static_names;
    // The original: the symbols of `names` that a module owns; see Reference::other_statics.
    std::vector<StableId> owned;
};
// A field of the rebuilt side that leads to a constant with no name, and an address in the original with the same
// contents (match_unnamed_data).
struct UnnamedMatch {
    std::uint32_t base_field = 0;
    std::uint32_t section = 0, offset = 0; // The constant, in the object.
    std::uint32_t size = 0;                // How many bytes are the same.
    std::uint64_t address = 0;
    bool text_only = false; // A text is the same up to its zero, but not the bytes after it. That is no match.
    auto operator<=>(const UnnamedMatch&) const = default;
};
// Two RTTI class hierarchy descriptors whose `attributes` differ only in the value for a repeated base class
// (match_repeated_bases).
struct RepeatedBaseFlag {
    bool both_sides = false; // Both classes have a base class more than once, so the difference doesn't count.
    std::string reason;      // Otherwise, why it counts.
};
struct SymbolInput {
    std::string name;
    StableId native_symbol, native_owner;
    StableId native_member, native_emission, native_unit;
    Storage storage = Storage::Code;
    std::uint64_t address = 0, size = 0;
    ExtentSource extent_source = ExtentSource::Unknown;
    std::vector<std::byte> bytes;
    std::vector<Reference> references;
    std::vector<BranchPlace> branch_places; // By offset.
    std::vector<UnnamedMatch> unnamed_matches; // Sorted. Of the original side only.
    std::optional<RepeatedBaseFlag> repeated_base_flag; // Of the original side only.
    std::vector<std::string> diagnostics;
    // Declared non-executable ranges within code storage. They neither trim
    // the extent nor mask bytes, and do not establish their own proof.
    std::vector<StorageRange> storage_ranges;
    // Informational evidence/uncertainty labels, separate from missing-input
    // diagnostics that make the comparison incomplete.
    std::vector<std::string> annotations;
    // Independent COFF analysis found these bounded gaps unreachable and
    // unreferenced. Informational evidence: never trims extents or masks bytes.
    std::vector<FillerRange> unreachable_filler;
    bool pending_masks = false; // source declared masks; an unaware consumer must stay incomplete
    // Zeros were left out so that this size is the other side's (trim_data_fill, trim_target_data_fill). The two
    // sizes then agree by construction, so they confirm nothing.
    bool cut_to_other_size = false;
    // COFF section of the definition: the raw object name, or for an original
    // input its emitted name (reviewed grouped name, else logical section).
    // Empty when unknown.
    std::string section_name;
    // The mapping declares grouped section names, so a differing '$' group is
    // a placement finding instead of an advisory annotation.
    bool grouped_sections_reviewed = false;
    std::string stale_replica_reason; // why the recorded policy is not applied
    // Rebuilt debug evidence projected as a hypothesis; no score/ownership authority.
    std::optional<DebugDataType> debug_type;
    // Source lines by offset within this input, sorted; display only, never scored.
    std::vector<SourceLine> source_lines;
    // The alignment an inferred end falls on, up to its section's. Padding can only fill up to it.
    std::uint32_t end_alignment = 0;
    std::optional<PairingRule> pairing_rule;
    std::uint32_t lead = 0;
    // Of your object: in a COMDAT that other objects can have too. The linker keeps one copy, which uses the statics of the
    // object that it came from.
    bool shared_copy = false;
    // What read_symbol() charged against its memory limit for this input, so that later additions share that limit.
    std::size_t charged_bytes = 0;
    std::uint64_t linkage_address() const noexcept { return address + lead; }
};
std::optional<std::size_t> find_definition(const Object&, std::string_view linkage_name, const NativeTaskControl* = nullptr);
struct SymbolExtent { std::uint64_t size; ExtentSource source; };
SymbolInput read_symbol(const Object& object, std::size_t symbol_index, const NativeTaskControl* control = nullptr,
    std::optional<SymbolExtent> known_extent = {}, std::uint32_t lead = 0);
// Rebuilt interpretation derived only from the captured COFF, never target ranges.
SymbolInput read_rebuilt_symbol(const Object&, std::size_t symbol_index, const NativeTaskControl* = nullptr);
bool verified_symbol_prefix(const Object&, std::size_t symbol_index, std::uint32_t lead);
SymbolInput read_paired_rebuilt_symbol(const Object&, std::size_t symbol_index, const SymbolInput& target,
                                      const NativeTaskControl* = nullptr);

enum class Change { Equal, Arguments, Opcode, Replace, TargetOnly, BaseOnly, Unknown };
enum class TokenKind { Text, Mnemonic, Register, Number, Symbol, Address, String, Padding };
struct Token {
    std::string text;
    TokenKind kind = TokenKind::Text;
    bool differs = false;
    bool masked = false; // display suppression only; differs preserves the raw finding
    // Code operand: byte offset within the instruction, or no_field for an operand without one.
    static constexpr std::uint8_t no_field = 0xff;
    std::optional<std::uint8_t> operand_field;
    std::optional<std::uint32_t> field; // the relocated field this token shows, by offset on its own side
    // The target is read from the original's bytes: the mapping has no reference here. Display only.
    bool observed = false;
};
// Text output marks a target read from the original's bytes with this, after its name and addend.
inline constexpr std::string_view observed_mark = " (from bytes)";
// The tooltip and help text for such a target.
inline constexpr std::string_view observed_explanation = "Read from the original's bytes. The mapping has no reference here.";
// The row cause when such a target is where your relocation points.
inline constexpr std::string_view observed_cause =
    "The mapping has no reference here. The original's bytes point where your relocation points.";

struct Line {
    std::uint32_t offset = 0;
    std::uint8_t length = 0;
    std::vector<Token> tokens;
    std::optional<std::uint32_t> branch_row;
    // The source line this line's code belongs to, when its input has line records.
    std::optional<std::uint32_t> source_line;
    enum class Kind { Code, Data, Padding } kind = Kind::Code;
};
// A line's tokens as plain text for text output, with observed_mark after each target read from the bytes.
std::string line_tokens_text(const Line& line);
struct Row {
    std::optional<Line> target, base;
    Change change = Change::Equal;
    std::vector<std::string> causes;
    // Both sides read as the same instruction in other bytes, "33 C0 against 31 C0". Not a mapping cause.
    std::string encoding;
    std::optional<Change> masked_change;
    std::vector<std::string> masked_causes;
    std::uint16_t target_masked_bytes = 0, base_masked_bytes = 0;
    // Something else to know about the row, whether or not it differs. Not a mapping cause.
    std::string note;
};
struct Criteria {
    bool name = true, mapped_address = false, data_value = false;
    bool addend = true, storage = true, type = true, relax_externals = true;
};
struct CompareOptions {
    Criteria criteria;
    PaddingPolicy padding = PaddingPolicy::Ignore;
    std::size_t instruction_limit = 100000;
    std::size_t alignment_cells = 1000000;
    std::size_t row_limit = 8192;
    // Already resolved ranges, relative to each captured input. Never fabricate backing.
    std::vector<MaskSpan> target_masks, base_masks;
    bool mask_settings_resolved = false; // source adapter explicitly bound or disabled declared masks
    // Explicit source context; packages never inherit a currently open project's profile.
    std::string toolchain;
    // Allocation/context views can retain all data bytes without classifying
    // padding. Code comparisons retain their ordinary padding contract.
    bool analyze_data_padding = true;
};
CompareOptions slice_comparison_options(const CompareOptions&,MaskSpan target,MaskSpan base,
                                       const NativeTaskControl* = nullptr);
// One primary state plus disjoint byte/field counters. An inferred extent can
// have 100% observed bytes without being an exact, fully matched symbol.
enum class DataState { Exact, ValueDiff, RelocationDiff, SizeDiff, ExtentUnconfirmed, PlacementOnly, Incomplete, BytesMatch };
struct DataStatistics {
    DataState state = DataState::Incomplete;
    std::uint64_t target_bytes = 0, base_bytes = 0;
    std::uint64_t value_bytes = 0, equal_value_bytes = 0;
    std::uint64_t relocation_bytes = 0, equal_relocation_bytes = 0;
    std::uint64_t target_only_bytes = 0, base_only_bytes = 0;
    std::uint64_t reserved_bytes = 0, equal_reserved_bytes = 0;
    std::size_t target_fields = 0, base_fields = 0, fields = 0;
    // These five categories partition fields. Missing fields may separately
    // have an established mapping cause in Result::established_causes.
    std::size_t equal_fields = 0, mapping_only_fields = 0;
    std::size_t missing_target_fields = 0, missing_base_fields = 0, different_fields = 0;
    bool bss_geometry = false;
    bool fully_matched() const noexcept { return state == DataState::Exact; }
    bool operator==(const DataStatistics&) const = default;
};
std::string_view data_state_name(DataState);
std::string format_data_statistics(const DataStatistics&);
struct CodeStatistics {
    std::uint64_t target_bytes=0,base_bytes=0;
    std::size_t target_instructions=0,base_instructions=0;
    std::uint64_t penalty=0,maximum_penalty=0;
    double strict_percent=0,code_only_percent=0;
    bool operator==(const CodeStatistics&) const = default;
};
// Full positional-data field decisions, independent of retained display rows.
struct DataFieldOutcome {
    std::uint32_t offset=0;
    bool target_present=false,base_present=false,equal=false,code_equal=false;
    bool operator==(const DataFieldOutcome&) const=default;
};
enum class MaskUseState { Different, NoDifference, Unknown };
inline std::string_view mask_use_state_name(MaskUseState state) noexcept {
    switch(state) {
    case MaskUseState::Different:return "covers-difference";
    case MaskUseState::NoDifference:return "matches-here";
    case MaskUseState::Unknown:return "unknown";
    }
    return "unknown";
}
// One record per supplied span, before overlap normalization. Difference counts
// follow strict comparison semantics, including normalized symbolic fields.
struct MaskAssessment {
    MaskSpan span;
    std::uint64_t analyzed_bytes=0,different_bytes=0,unknown_bytes=0;
    MaskUseState state=MaskUseState::Unknown;
    bool operator==(const MaskAssessment&)const=default;
};
// Effective measures are separate from raw Result fields. A missing percentage
// means every comparison unit was excluded, not a verified 100% match.
struct MaskedMeasures {
    std::uint64_t target_masked_bytes=0,base_masked_bytes=0;
    std::uint64_t equal_bytes=0,compared_bytes=0,penalty=0,maximum_penalty=0;
    std::size_t established_causes=0,excluded_fields=0;
    std::optional<double> strict_percent,code_only_percent;
    std::optional<CodeStatistics> code_statistics;
    // Normalized own-side decisions, retained for presentation independently of rows.
    std::vector<MaskSpan> target_masks,base_masks;
    std::vector<MaskAssessment> target_assessments,base_assessments;
    // Includes counterpart exclusions projected through the actual alignment.
    // Sorted disjoint ranges, relative to each captured input.
    std::vector<MaskSpan> target_excluded,base_excluded;
    bool operator==(const MaskedMeasures&) const = default;
};
// What the original holds in an operand the rebuilt object relocates to a generated name, on a row that is otherwise the same instruction.
struct OperandLink {
    std::uint32_t base_offset = 0;
    std::uint64_t original_address = 0;
};
struct NameOperand {
    std::uint32_t original_offset = 0, base_offset = 0;
    std::uint64_t original_address = 0;
    std::size_t row = 0;
};
struct ComparisonAnnotation {
    enum class Side { Neither, Original, Object };
    std::string message;
    Side side = Side::Neither;
    bool operator==(const ComparisonAnnotation&) const = default;
};
std::string annotation_text(const ComparisonAnnotation&);
struct Result {
    std::vector<NameOperand> name_operands;
    // The root retains physical comparison under the selected criteria. A
    // policy result is one owned level with original coordinates and no child.
    std::shared_ptr<const Result> policy;
    PaddingPolicy padding_policy = PaddingPolicy::Ignore;
    bool padding_applied = false;
    std::vector<MaskSpan> padding_target_excluded, padding_base_excluded;
    struct DataScore {
        std::uint64_t equal_bytes=0, code_equal_bytes=0, compared_bytes=0;
        bool operator==(const DataScore&) const=default;
    };
    std::optional<DataScore> scored_data;
    // Prefix retained for presentation. row_count covers the analyzed alignment;
    // complete separately records missing input, evidence or analysis work.
    std::vector<Row> rows;
    std::size_t row_count = 0;
    // Full comparison counts, independent of retained display rows.
    std::size_t name_differences = 0, instruction_differences = 0;
    bool rows_complete() const noexcept { return rows.size() == row_count; }
    std::uint64_t penalty = 0, maximum_penalty = 0;
    std::uint64_t equal_bytes = 0, compared_bytes = 0;
    std::size_t established_causes = 0;
    double strict_percent = 0, code_only_percent = 0;
    std::optional<DataStatistics> data_statistics;
    std::optional<PaddingAnalysis> padding; // evidence only; scores/extents remain unchanged
    std::vector<DataFieldOutcome> data_fields;
    std::vector<OperandLink> operand_links;
    // The constants with no name that made a field equal. Another function can still show that one is in the wrong place.
    std::vector<UnnamedMatch> unnamed_links;
    // The difference in the value for a repeated base class doesn't count (RepeatedBaseFlag::both_sides).
    bool repeated_base_flag_ignored = false;
    std::string repeated_base_flag_note; // Also when it counts.
    std::optional<CodeStatistics> code_statistics;
    std::optional<MaskedMeasures> masked;
    bool complete = true, extent_confirmed = false, placement_matches = true;
    // Not complete only because nothing shows which symbol a static of your object is (Reference::unproved_static).
    // Everything was compared, and nothing differs.
    bool unproved_static = false;
    bool compared_to_end() const noexcept { return complete || unproved_static; }
    // Why a size neither side recorded counts as confirmed: "sizes-and-bytes" when the sizes agree, every byte
    // matches and one side records its size. Empty otherwise.
    std::string extent_settled_by;
    // Every byte of the object symbol was compared and matches; the original has no confirmed end.
    bool bytes_match_size_unknown = false;
    std::vector<std::string> diagnostics;
    std::vector<ComparisonAnnotation> annotations;
};
// Exactly one policy level; no recursive walk over caller-supplied structures.
const Result& scored_result(const Result&) noexcept;
std::optional<double> strict_score(const Result&, bool with_masks=true) noexcept;
std::optional<double> code_only_score(const Result&, bool with_masks=true) noexcept;
// Two-decimal display without rounding an imperfect result to 100%.
std::string format_percent(double value);
// Numbered compiler names ($T12, $L34, $SG56, _$E1, _$S3$S78, static guards such as
// ?$S12@?1??f@@YAXXZ@4EA, and VC5 static locals ending in $S<n>) are renumbered by every build,
// so a name comparison says nothing about them.
bool numbered_compiler_name(std::string_view name) noexcept;
// Numbered, or otherwise no name a source file chose: a pooled string or an exported anchor.
bool generated_data_name(std::string_view name) noexcept;
// A function whose end no one recorded stops at its last instruction or at the other side's end, whichever
// is later. Only CC, 90 and 00 are dropped, never what a reference touches, and recorded sizes stay as they
// are. Returns whether the target changed. The caller knows the symbols are functions.
// Fill after the end of what a symbol holds is left out of what compares. A function's from its own
// instructions: with a guessed end 90/CC/00 after the last instruction, with a stated end only CC that nothing
// runs into (the last instruction is a ret, jmp, hlt or ud2, and no branch lands on it). Data's
// zeros past the shorter side, when the end's alignment explains them. Says whether the target's guessed end
// moved (a provisional extent); a stated end that loses int3 fill changes the target too but isn't provisional.
bool trim_fill(SymbolInput& target, SymbolInput& base, bool function, std::string_view toolchain = {}, const NativeTaskControl* control = nullptr);
// The data half, for a target that won't change: the bytes it left out of the base.
std::uint64_t trim_data_fill(const SymbolInput& target, SymbolInput& base);
Result compare(const SymbolInput& target, const SymbolInput& base, CompareOptions options = {},
    const NativeTaskControl* control = nullptr);
// Zeros the original holds past the rebuilt size, inside its stated size, when the original's end alignment
// explains them: the bytes it left out of the target.
std::uint64_t trim_target_data_fill(SymbolInput& target, const SymbolInput& base);

} // namespace diffzilla::diff
