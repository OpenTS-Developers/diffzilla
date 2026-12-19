#pragma once

#include "diffzilla/model.hpp"

namespace diffzilla {

// Default native profile; weak-aware package provenance uses profile 9.
inline constexpr unsigned coff_writer_version = 8;
inline constexpr unsigned weak_coff_writer_version = 9;

struct CoffSectionRecord {
    StableId id;
    std::uint32_t index = 0; // One-based COFF section number.
    std::uint32_t raw_offset = 0;
    bool operator==(const CoffSectionRecord&) const = default;
};

struct CoffSymbolRecord {
    StableId id;
    std::uint32_t index = 0; // Raw zero-based symbol-table slot, including auxiliary slots.
    std::uint32_t section_index = 0;
    std::uint32_t offset = 0; // Of a COMMON symbol, which has no section index: its size.
    bool operator==(const CoffSymbolRecord&) const = default;
};

struct CoffDataView {
    StableId evidence_id, owner_id, view_id;
    Rva owner_rva, view_rva;
    std::uint64_t owner_size = 0, byte_offset = 0;
    std::optional<std::uint64_t> extent;
    std::string dependency_digest;
};

struct CoffArtifact {
    std::vector<std::byte> bytes;
    std::vector<CoffSectionRecord> sections;
    std::vector<CoffSymbolRecord> symbols;
    unsigned writer_version = coff_writer_version; // Exact profile used by this artifact.
};

// Symbol records describe explicit plan symbols; generated section symbols have no symbol IDs. A COMMON section of the
// plan is not in the object and has no section record.
CoffArtifact emit_coff(const ExportPlan& plan, std::uint64_t max_bytes = UINT32_MAX,
    std::span<const CoffDataView> data_views = {});
// Returns a complete object without modifying the plan or accessing the filesystem.
std::vector<std::byte> write_coff(const ExportPlan& plan);

} // namespace diffzilla
