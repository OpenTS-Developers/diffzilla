#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <array>
#include <memory>
namespace diffzilla
{
enum class PeImportState { NotPresent, Complete, Malformed, MissingBacking, Limited, Unsupported };
enum class PeImportKind { Normal, Delay };
enum class PeImportedSymbolKind { Unknown, Name, Ordinal };
enum class PeImportIdentityBasis { LookupTable, UnboundIat, OpaqueIat, AddressStorageAlias };
std::string_view pe_import_state_name(PeImportState) noexcept;
std::string_view pe_import_kind_name(PeImportKind) noexcept;
std::string_view pe_import_identity_basis_name(PeImportIdentityBasis) noexcept;
struct PeImportLimits {
    std::size_t input_bytes = 128 * 1024 * 1024, retained_bytes = 32 * 1024 * 1024;
    std::size_t sections = 4096, descriptors = 4096, entries = 262144, name_bytes = 4096, work = 4000000;
};
void validate_pe_import_limits(const PeImportLimits&);
struct PeImportedSymbol {
    PeImportedSymbolKind kind = PeImportedSymbolKind::Unknown;
    PeImportIdentityBasis identity_basis = PeImportIdentityBasis::OpaqueIat;
    // Exact non-NUL name bytes; never decoded through the system code page.
    std::string name;
    std::optional<std::uint16_t> ordinal, hint;
    std::optional<std::uint32_t> hint_name_rva;
    // Effective lookup slot: IAT for fallback/opaque descriptors.
    std::uint32_t lookup_entry_rva = 0, lookup_value = 0, iat_rva = 0;
    // Reserved storage has geometry, but no observed file DWORD.
    std::optional<std::uint32_t> iat_value;
    std::optional<std::uint32_t> bound_value, unload_value;
};
struct PeImportDescriptor {
    std::size_t index = 0;
    std::uint32_t rva = 0;
    // All observed DWORDs, including fields whose interpretation is unknown.
    std::array<std::uint32_t, 8> raw{};
    std::size_t raw_fields = 0;
    bool addresses_are_rvas = true;
    std::string library;
    std::uint32_t name_rva = 0, lookup_rva = 0, iat_rva = 0;
    std::uint32_t module_rva = 0, bound_iat_rva = 0, unload_iat_rva = 0;
    std::uint32_t timestamp = 0, forwarder_chain = 0, attributes = 0;
    std::optional<std::uint32_t> module_value;
    PeImportIdentityBasis identity_basis = PeImportIdentityBasis::LookupTable;
    std::vector<PeImportedSymbol> symbols;
    std::uint32_t lookup_terminator_rva = 0, iat_terminator_rva = 0;
    // IAT terminator position follows the observed lookup count; its value may
    // be unavailable. A backed nonzero value refuses the descriptor.
    std::optional<std::uint32_t> iat_terminator_value;
    bool iat_values_complete = true;
};
struct PeImportTable {
    PeImportKind kind = PeImportKind::Normal;
    PeImportState state = PeImportState::NotPresent;
    DataDirectory directory;
    std::vector<PeImportDescriptor> descriptors;
    // Absent on failed/limited inspection; zero is an established empty table.
    std::optional<std::uint64_t> descriptor_count = 0, import_count = 0;
    std::optional<std::uint32_t> terminator_rva;
    bool identities_complete = true, iat_slots_unique = true, iat_values_complete = true;
    std::string problem;
    std::optional<std::uint32_t> problem_rva;
};
struct PeIatSlot {
    std::uint32_t rva = 0;
    std::optional<std::uint32_t> value;
};
struct PeIatDirectory {
    PeImportState state = PeImportState::NotPresent;
    DataDirectory directory;
    std::optional<std::uint64_t> slot_count = 0;
    // Includes declared zero terminators and gaps; never inferred import names.
    std::vector<PeIatSlot> words;
    bool values_complete = true;
    std::string problem;
    std::optional<std::uint32_t> problem_rva;
};
struct PeBoundForwarder {
    std::size_t index = 0;
    std::uint32_t rva = 0, timestamp = 0, name_rva = 0;
    std::uint16_t name_offset = 0, reserved = 0;
    std::string library;
};
struct PeBoundImportDescriptor {
    std::size_t index = 0;
    std::uint32_t rva = 0, timestamp = 0, name_rva = 0;
    std::uint16_t name_offset = 0, forwarder_count = 0;
    std::string library;
    std::vector<PeBoundForwarder> forwarders;
};
struct PeBoundImportTable {
    PeImportState state = PeImportState::NotPresent;
    DataDirectory directory;
    std::vector<PeBoundImportDescriptor> descriptors;
    std::optional<std::uint64_t> descriptor_count = 0, forwarder_count = 0;
    std::optional<std::uint32_t> terminator_rva;
    // Nonzero reserved values are retained, never assigned a meaning.
    std::optional<bool> reserved_fields_zero = true;
    std::optional<bool> name_storage_overlaps_records = false;
    std::string problem;
    std::optional<std::uint32_t> problem_rva;
};
struct PeImportLayoutData;
class PeImportLayout
{
  public:
    PeImportLayout(const PeImportLayout&) = default;
    PeImportLayout& operator=(const PeImportLayout&) = default;
    const std::string& sha256() const noexcept;
    std::uint32_t image_size() const noexcept;
    const PeImportTable& normal() const noexcept;
    const PeImportTable& delay() const noexcept;
    const PeIatDirectory& declared_iat() const noexcept;
    DataDirectory bound_directory() const noexcept;
    const PeBoundImportTable& bound() const noexcept;
    const PeImportLimits& limits() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit PeImportLayout(std::shared_ptr<const PeImportLayoutData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PeImportLayoutData> data_;
    friend PeImportLayout inspect_pe_imports(const PeImage&, const PeImportLimits&, const NativeTaskControl*);
};
// Owns image/limits before callbacks. The result retains records, not image
// bytes. Malformed/unsupported/budget-limited components are explicit and atomic;
// allocation, cancellation and caller callback exceptions propagate.
PeImportLayout inspect_pe_imports(const PeImage&, const PeImportLimits& = {}, const NativeTaskControl* = nullptr);
// Mapping projection: exact agreeing physical aliases appear once, in first
// descriptor order. Opaque, conflicting or overlapping identities refuse the
// whole projection. The captured layout retains every logical observation.
std::vector<ImportEntry> read_imports(const PeImportLayout&, const NativeTaskControl* = nullptr);
// Geometry is independent of name availability. A declared directory is
// returned only when its address/size is within the captured SizeOfImage.
std::optional<ImageRange> import_address_table(const PeImportLayout&, const NativeTaskControl* = nullptr);
} // namespace diffzilla
