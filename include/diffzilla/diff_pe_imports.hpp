#pragma once
#include "diffzilla/pe_imports.hpp"
namespace diffzilla::diff
{
// Source-compatible names for the shared image-format observations.
using ::diffzilla::inspect_pe_imports;
using ::diffzilla::pe_import_identity_basis_name;
using ::diffzilla::pe_import_kind_name;
using ::diffzilla::pe_import_state_name;
using ::diffzilla::PeBoundForwarder;
using ::diffzilla::PeBoundImportDescriptor;
using ::diffzilla::PeBoundImportTable;
using ::diffzilla::PeIatDirectory;
using ::diffzilla::PeIatSlot;
using ::diffzilla::PeImportDescriptor;
using ::diffzilla::PeImportedSymbol;
using ::diffzilla::PeImportedSymbolKind;
using ::diffzilla::PeImportIdentityBasis;
using ::diffzilla::PeImportKind;
using ::diffzilla::PeImportLayout;
using ::diffzilla::PeImportLayoutData;
using ::diffzilla::PeImportLimits;
using ::diffzilla::PeImportState;
using ::diffzilla::PeImportTable;
using ::diffzilla::validate_pe_import_limits;
struct PeImportKindOrder {
    std::optional<bool> dll_order_equal, lookup_import_order_equal, lookup_hint_sequence_equal;
    std::optional<bool> physical_iat_import_order_equal, iat_slot_rvas_equal, iat_raw_values_equal;
    std::optional<bool> descriptor_fields_equal;
};
struct PeBoundImportOrder {
    std::optional<bool> dll_order_equal, forwarder_order_equal;
    std::optional<bool> timestamp_sequence_equal, record_fields_equal;
};
struct PeImportOrderComparison {
    std::string target_sha256, base_sha256;
    PeImportKindOrder normal, delay;
    PeBoundImportOrder bound;
    std::optional<bool> declared_iat_geometry_equal, declared_iat_values_equal;
    std::optional<bool> combined_physical_import_order_equal;
};
struct PeImportCompareLimits {
    std::size_t retained_bytes = 64 * 1024 * 1024, work = 16000000;
};
void validate_pe_import_compare_limits(const PeImportCompareLimits&);
// Exact raw names/case and ordinals. Opaque identities produce unknown, never
// guessed names or address-based identity. Duplicate descriptor groups remain.
PeImportOrderComparison compare_pe_imports(const PeImportLayout&, const PeImportLayout&,
                                           const PeImportCompareLimits& = {}, const NativeTaskControl* = nullptr);
// Retained observations are independent from raw/symbolic verdicts. A side
// can be unavailable while the other side remains inspectable.
struct PeImportInspection {
    std::optional<PeImportLayout> layout;
    std::string problem;
    bool limited = false;
};
struct PeImportEvidence {
    PeImportInspection target, base;
    std::optional<PeImportOrderComparison> order;
    std::string order_problem;
    bool order_limited = false;
};
// Lossless ASCII spelling for names whose raw bytes have no assigned code page.
std::string escaped_import_bytes(std::string_view);
} // namespace diffzilla::diff
