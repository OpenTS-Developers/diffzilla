#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace diffzilla {

using StableId = std::string;

struct Rva {
    std::uint32_t value = 0;
    bool operator==(const Rva&) const = default;
};

// Fixed values and image-relative addresses belong to different arithmetic domains.
struct TargetValue {
    TargetValue() = default;
    TargetValue(std::uint32_t v, bool fixed) : value(v), absolute(fixed) {}
    TargetValue(Rva rva) : value(rva.value) {}
    std::uint32_t value = 0;
    bool absolute = false;
    bool operator==(const TargetValue&) const = default;
};

enum class SectionKind { Code, ReadOnlyData, Data, Bss };
enum class SymbolBinding { Local, External };
enum class SymbolKind { Data, Function };
enum class RelocationKind { Dir32, Rel32 };

struct InitializedData {
    std::vector<std::byte> bytes;
};

struct UninitializedData {
    std::uint64_t size = 0;
};

struct Section {
    StableId id;
    std::string name;
    Rva original_rva;
    std::uint32_t alignment = 1;
    SectionKind kind = SectionKind::Data;
    std::variant<InitializedData, UninitializedData> storage;
    bool comdat = false;
    // Derived comparison storage keeps real image coordinates, but owns no image bytes.
    struct Origin {
        StableId contribution_id, group_id, member_id, emission_id;
        Rva start;
        std::uint64_t size = 0;
        std::string verification_digest;
    };
    std::optional<Origin> origin;
    // COMMON storage: the linker allocates it. The plan has the BSS range for comparison, and the COFF writer emits
    // only its symbols, each with section 0 and its size as the value.
    bool common = false;
};

struct FoldSourceEmission {
    StableId member_id, emission_id, symbol_id;
    std::string name;
    SymbolBinding binding = SymbolBinding::External;
};
struct FoldSource {
    StableId group_id, contribution_id;
    Rva allocation_start, start;
    std::uint64_t allocation_size = 0;
    std::vector<std::byte> original_bytes;
    std::string verification_digest;
    std::vector<FoldSourceEmission> emissions;
};

struct DefinedSymbol {
    StableId section_id;
    std::uint64_t offset = 0;
    // Bytes the symbol owns before offset, such as a vftable's locator slot.
    std::uint32_t lead = 0;
    // The symbol's size, for a symbol in a COMMON section and zero for every other one.
    std::uint64_t common_size = 0;
};

struct UndefinedSymbol {
    std::optional<Rva> original_rva;
    std::optional<std::uint32_t> original_absolute_value;
    // This object defines the absolute value itself: an external with COFF section -1 and the value,
    // as the library object that defines the symbol does. Needs original_absolute_value.
    bool defines_absolute = false;
};

struct CommonSymbol {
    std::uint64_t size = 0;
};
// One emitted object's conditional resolver declaration. It owns no image
// storage and has no intrinsic address; fallback identity is exact, not a name
// lookup. Nested weak fallbacks remain unsupported by this writer.
struct WeakUndefinedSymbol {
    StableId fallback_symbol_id;
    std::uint32_t search = 2;
};

struct Symbol {
    StableId id;
    std::string name;
    SymbolBinding binding = SymbolBinding::External;
    SymbolKind kind = SymbolKind::Data;
    std::variant<DefinedSymbol, UndefinedSymbol, CommonSymbol, WeakUndefinedSymbol> location;
    std::optional<std::uint64_t> size;
};

struct Relocation {
    StableId id;
    StableId source_section_id;
    std::uint64_t offset = 0;
    RelocationKind kind = RelocationKind::Dir32;
    StableId target_symbol_id;
    std::int64_t addend = 0;
    // Empty for ordinary symbol targets. A section target avoids inventing branch functions.
    StableId target_section_id;
};

class ValidationError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// An edit that has to read the original, and got none.
class OriginalRequired : public ValidationError { public: using ValidationError::ValidationError; };

class ExportLimitError : public ValidationError { public: using ValidationError::ValidationError; };

class ExportPlan {
public:
    ExportPlan(std::vector<Section> sections, std::vector<Symbol> symbols,
               std::vector<Relocation> relocations, std::vector<FoldSource> fold_sources = {});

    std::span<const Section> sections() const noexcept;
    std::span<const Symbol> symbols() const noexcept;
    std::span<const Relocation> relocations() const noexcept;
    std::span<const FoldSource> fold_sources() const noexcept;

private:
    std::vector<Section> sections_;
    std::vector<Symbol> symbols_;
    std::vector<Relocation> relocations_;
    std::vector<FoldSource> fold_sources_;
};

std::uint64_t section_size(const Section& section);
void validate_plan(const ExportPlan& plan);
Rva symbol_rva(const ExportPlan& plan, std::string_view symbol_id);
Rva intended_target(const ExportPlan& plan, std::string_view relocation_id);
TargetValue symbol_target(const ExportPlan& plan, std::string_view symbol_id);
TargetValue intended_value(const ExportPlan& plan, std::string_view relocation_id);
ExportPlan rebind_reference(const ExportPlan& plan, std::string_view relocation_id,
                            std::string_view target_symbol_id);

} // namespace diffzilla
