#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff
{
// A resolver contract has no unconditional image address or value. Relocation
// type/addend and identity relaxations belong to references, not declarations.
inline constexpr unsigned weak_declaration_rule_version = 1;
struct WeakContractPolicy {
    bool storage = true;
    bool relax_externals = true;
};
enum class WeakContractDifference : std::uint32_t {
    FallbackName = 1,
    Search = 2,
    Binding = 4,
    NestedFallback = 8,
    Domain = 16,
    Value = 32,
    Storage = 64
};
std::uint32_t weak_contract_differences(const WeakReferenceContract&, const WeakReferenceContract&,
                                        WeakContractPolicy = {}) noexcept;
WeakReferenceContract read_weak_contract(const Object&, std::size_t symbol_index);

struct WeakDeclaration {
    StableId id;
    std::string name;
    WeakReferenceContract contract;
    // Raw COFF primary slots, not indexes into Object::symbols or image RVAs.
    std::optional<std::uint32_t> raw_symbol_index, raw_fallback_index;
    std::vector<std::string> diagnostics;
};
struct WeakDeclarationLimits {
    // name_bytes bounds raw primary/fallback names; producer IDs are limited to 4096 bytes.
    std::size_t declarations = 4096, name_bytes = 1024 * 1024;
    std::size_t retained_bytes = 64 * 1024 * 1024;
};
enum class WeakDeclarationState { Equal, Different, TargetOnly, BaseOnly, Ambiguous, Incomplete };
struct WeakDeclarationRow {
    WeakDeclarationState state = WeakDeclarationState::Incomplete;
    // Indexes into the result's owned target/base arrays. Duplicate names stay
    // visible together; no arbitrary first record wins.
    std::vector<std::size_t> target, base;
    std::uint32_t differences = 0;
};
struct WeakDeclarationDiff {
    std::vector<WeakDeclaration> target, base;
    std::vector<WeakDeclarationRow> rows;
    std::size_t matched = 0, different = 0, target_only = 0, base_only = 0, ambiguous = 0, incomplete = 0;
    bool analysis_complete = true, all_contracts_match = true;
};
// Captures all actual weak records, including unreferenced records and objects
// with no sections. This captures resolver metadata, not fallback payload proof
// or the outcome of a link. Unknown auxiliary bytes remain diagnostics.
std::vector<WeakDeclaration> object_weak_declarations(const Object&, WeakDeclarationLimits = {},
                                                      const NativeTaskControl* = nullptr);
// Each input must describe one selected unit. Pairing uses exact raw names.
// Counts concern resolver declarations only: no bytes, symbols, percentages,
// inferred addresses, demangled strings or fuzzy fallback pairing are created.
// Inputs are owned before progress callbacks; unsupported dependencies remain
// incomplete even when their captured metadata agrees.
WeakDeclarationDiff compare_weak_declarations(std::span<const WeakDeclaration>, std::span<const WeakDeclaration>,
                                              WeakContractPolicy = {}, WeakDeclarationLimits = {},
                                              const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
