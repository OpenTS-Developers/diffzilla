#pragma once

#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"

namespace diffzilla {

// What stops an allocation from taking the bytes after its end.
struct GrowthBlocker {
    std::string reason;     // A sentence, such as "The next 4 bytes belong to _name."
    std::string name;       // The symbol, allocation, module or section the reason gives, if any.
    StableId id;            // Its identity, when it is a record.
    std::optional<Rva> rva; // Where it is.
};

// An unidentified claim that the growth takes whole and removes.
struct AbsorbedClaim {
    StableId id;
    Rva start;
    std::uint64_t end = 0;
};

// How a symbol's allocation grows so that a size fits.
struct SymbolGrowth {
    bool allocated = false;           // The symbol has an address and an allocation to grow.
    StableId allocation;
    std::uint64_t image_base = 0;
    std::uint64_t allocation_end = 0; // The allocation's end before any growth.
    std::uint64_t end = 0;            // The end the size needs, or the furthest safe end for a limit.
    std::uint64_t grown = 0;          // Bytes the allocation grows by.
    std::optional<GrowthBlocker> blocker;
    // Claims the growth removes, by address. For a limit, the claims before its end.
    std::vector<AbsorbedClaim> claims;
    // In order: for each removed claim, its removal (as op = "claim", remove = true) and a claim
    // origin row that gives the symbol, the claim and its range; then the merges and resizes.
    // Empty when nothing grows or a blocker stops it.
    std::vector<Operation> operations;
};

// Plans the growth that lets `size` bytes from the symbol's address fit in its allocation.
// The allocation takes only safe bytes. A safe byte is either part of an allocation of the
// same module, logical section and kind that owns no symbol, or a byte inside the same
// logical section that no allocation owns. In both cases no symbol extent and no reference
// field may cover it, no reference may be bound to an allocation it takes, and no unbound
// reference may point at it. A reference bound to a symbol elsewhere that lands here through
// its addend does not stop growth: its binding stays the same.
// An unidentified claim stops growth, except one that lies entirely inside the grown bytes, has
// no owner, has no candidate owner or the allocation's module as its candidate, and is in no
// replica group. The growth removes such a claim and its grades.
// A whole following allocation is merged; part of one gives up its first bytes.
// The plan never crosses the logical section's end. A size that fits needs no operations.
// A symbol without an address or an allocation is not planned (allocated is false).
SymbolGrowth plan_symbol_growth(const ProjectReadView&, std::string_view symbol_id, std::uint64_t size);
SymbolGrowth plan_symbol_growth(const Project&, std::string_view symbol_id, std::uint64_t size);

// The furthest end the symbol's allocation could safely grow to, and the blocker that stops it
// there, which is the section's end when nothing else does. It has no operations.
SymbolGrowth symbol_growth_limit(const ProjectReadView&, std::string_view symbol_id);
SymbolGrowth symbol_growth_limit(const Project&, std::string_view symbol_id);

// Runs a plan's operations: claim removals and origin rows as the claim and metadata edits run
// them, then merges and resizes with the same functions the merge and resize edits use.
void apply_symbol_growth(Project&, const SymbolGrowth&);

// "The allocation grew by 4 bytes to fit the symbol.", followed by the claims text when the
// growth removes claims. Empty when nothing grows.
std::string symbol_growth_text(const SymbolGrowth&);

// "Claim c1 at VA [0x402014, 0x402018) is removed: the symbol takes all its bytes."
// Empty when no claim is removed.
std::string symbol_growth_claims_text(const SymbolGrowth&);

} // namespace diffzilla
