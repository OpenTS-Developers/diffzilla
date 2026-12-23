#pragma once
#include "diff_project.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/project_read.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace diffzilla::detail {
class NameOwnership;
}

namespace diffzilla::diff {
// Compilers number these names per build, so the number says nothing about which definition this is.
// A saved pair or something already paired that refers to one says where it is.

// `$T12`, `$SG34`, `_$S3$S56`: nothing but a number. `_x$S56` still names the variable x. A static guard,
// `?$S12@?1??f@@YAXXZ@4EA`, is a number in the function it follows: the number does not say which of f's guards it is.
bool bare_numbered_name(std::string_view name) noexcept;
// Whether two numbered names can be one definition: a static guard is only ever a guard of the same function.
bool same_numbered_scope(std::string_view original, std::string_view rebuilt) noexcept;
// The bytes a pooled string's name states it holds: `??_C@_0BB@...` holds 0x11, terminator included.
std::optional<std::uint32_t> pooled_string_bytes(std::string_view name) noexcept;

struct LinkSource {
    // The definition holding the reference, and where in it the field is.
    std::string name;
    std::uint32_t offset = 0;
    // Which link node holds it. Paired definitions and initializer slots aren't nodes.
    std::optional<std::size_t> node;
    auto operator<=>(const LinkSource&) const = default;
};
struct LinkEdge {
    std::size_t node = 0;
    std::uint32_t rva = 0;
    LinkSource source;
};
struct SolvedLinks {
    std::map<std::uint32_t, std::vector<LinkSource>> addresses;
    bool conflict = false;
};
// Follows links until nothing new turns up. Only a node with one address passes links on. A node that
// gets a second address stops being a source, and everything is worked out again without what came
// through it, in rounds, so that the answer doesn't depend on the order of nodes or seeds.
std::vector<SolvedLinks> solve_links(std::size_t nodes, std::span<const LinkEdge> seeds,
                                     const std::function<std::vector<LinkEdge>(std::size_t node, std::uint32_t rva)>& derive,
                                     const NativeTaskControl* = nullptr);

// One relocated field of something paired, and the address the original holds in it.
struct ReferenceLink {
    std::size_t input = 0;
    std::string target;
    std::int64_t addend = 0;
    std::uint64_t address = 0;
    std::string source;
    std::uint32_t offset = 0;
    // The source's row, as `base_symbol_index`, to tell a row what it stands beside.
    std::size_t source_symbol = 0;
    // Set when the field leads to a constant with no name: its section. `target` is empty and `addend` is its offset.
    std::optional<std::uint32_t> unnamed_section;
};
// A weak row gives none: code needs the same instruction form, and data the same bytes up to the field.
void collect_reference_links(const SymbolInput& target, const SymbolInput& base, const Result&, std::size_t input,
                             std::size_t source_symbol, std::vector<ReferenceLink>& out);

struct LinkInput {
    const Object* object = nullptr;
    std::string_view path, unit_id, unit_module;
    OtherStatic other_static = {}; // See resolve_reference_addresses().
};
// A definition with a row that isn't paired by name.
struct LinkRow {
    std::size_t input = 0, symbol = 0, row = 0;
    // Paired by name, so it has its own comparison. A link is only checked against that.
    bool paired = false;
    std::optional<std::uint32_t> paired_rva;
};
struct NumberedAddress {
    std::uint32_t rva = 0;
    std::vector<LinkSource> sources;
};
struct NumberedOutcome {
    std::size_t input = 0, symbol = 0;
    std::optional<std::size_t> row;
    std::string name;
    bool paired = false;
    std::string state; // matched, differing, consistent, extent-unconfirmed, conflict, address-only, incomplete
    std::uint32_t rva = 0, size = 0, references = 0;
    std::vector<NumberedAddress> addresses;
    std::optional<std::uint32_t> first_difference;
    // Fields whose pointer has no source but the field itself.
    std::uint32_t own_link_fields = 0;
    std::string symbol_id, symbol_name;
    std::optional<std::uint32_t> same_name_rva;
    bool past_contribution = false, unmapped = false;
    // Every name at its address is one no module owns, so the original's size is the one they all record.
    bool no_module = false;
    std::vector<std::string> shared_with;
    std::optional<SymbolInput> target, base;
    std::optional<Result> result;
    CompareOptions options;
};
// What every call needs to know about the mapping, so a report looks it up once and not per unit.
// The .CRT$XCU slots the mapping records, by module in address order: the list an object's slots compare against
// (Model D, D17). Only modules whose every slot piece has a field at each place and no symbol naming it are
// listed: a piece a symbol names compares through that symbol's row, and one without its fields isn't known.
struct OriginalSlot {
    StableId reference, contribution, target;
    std::uint32_t rva = 0;
};
std::map<StableId, std::vector<OriginalSlot>, std::less<>> original_initializer_slots(const ProjectReadView&,
                                                                                      const NativeTaskControl* = nullptr);
// The same lists, and what they leave out: the modules whose slots aren't known, and every initializer any recorded
// slot names, known or not. A report says why a slot target paired by name with these.
struct InitializerSlotIndex {
    std::map<StableId, std::vector<OriginalSlot>, std::less<>> lists;
    std::set<StableId, std::less<>> unknown_modules;
    std::set<StableId, std::less<>> targets;
};
InitializerSlotIndex initializer_slot_index(const ProjectReadView&, const NativeTaskControl* = nullptr);
struct NumberedLinkContext {
    struct Slot {
        std::string_view module;
        std::uint32_t rva = 0, size = 0;
    };
    std::vector<Slot> initializer_sections, initializer_symbols;
    // The recorded slot list, and the slots an adopted policy omits: the rebuilt slots stand at what remains.
    std::map<StableId, std::vector<OriginalSlot>, std::less<>> slot_lists;
    std::set<StableId, std::less<>> omitted_slots;
    // A selected-row traversal admits only its incoming dependency chain.
    std::optional<std::set<std::uint32_t>> selected_addresses;
    std::map<std::string_view, const Contribution*> contribution_of;
    std::vector<const Contribution*> contributions; // By address.
    std::unordered_multimap<std::uint32_t, const ProjectSymbol*> symbols_at;
    std::unordered_multimap<std::string_view, const ProjectSymbol*> symbols_named;
    // Where every named symbol starts, ascending and unique: where a name a module owns ends.
    std::vector<std::uint32_t> named_starts;
    // Which names no module owns.
    std::shared_ptr<const detail::NameOwnership> ownership;
};
// Builds the name ownership when none is given.
NumberedLinkContext numbered_link_context(const ProjectReadView&, const NativeTaskControl* = nullptr,
                                          std::shared_ptr<const detail::NameOwnership> ownership = {});
// About what a context retains, not counting its name ownership.
std::size_t numbered_link_context_bytes(const NumberedLinkContext&) noexcept;
// Given, omitted_slots stand for the context's own, so one context can serve runs whose policies are their own.
// The name ownership is always given: a stored context has none of its own.
std::vector<NumberedOutcome> link_numbered_definitions(const ProjectReadView&, const PeImage&, const NumberedLinkContext&,
                                                       std::span<const LinkInput>, std::span<const LinkRow>,
                                                       std::span<const ReferenceLink>, const CompareOptions&,
                                                       const detail::NameOwnership& ownership,
                                                       const NativeTaskControl* = nullptr,
                                                       const std::set<StableId, std::less<>>* omitted_slots = nullptr);
// Incoming-reference evidence without an object report or compiler-output read.
// A caller choosing a pair must request the certificate and use the full report
// when complete is false. Evidence-only probes may omit the certificate.
std::vector<NumberedOutcome> selected_numbered_links(const ProjectReadView&, const PeImage&, const Object&,
    const SymbolInput&, const CompareOptions&, const NativeTaskControl* = nullptr, std::optional<bool> masks = {},
    bool* complete = nullptr);
std::uint64_t numbered_link_passes() noexcept;
std::vector<NumberedOutcome> combine_numbered_outcomes(std::vector<NumberedOutcome>, std::vector<NumberedOutcome>,
                                                      std::span<const std::size_t> no_module_rows);

// The numbered names a report pairs by links rather than by spelling. Scratch work and tables aren't
// functions, and a cleanup's name is a number whichever kind the mapping gives it. `_$E1` keeps its name.
bool paired_by_links(std::string_view name, SymbolKind) noexcept;
// The original's references spelled the way the rebuilt object spells them, so that a reference
// to a linked definition is the same reference on both sides.
void apply_numbered_names(SymbolInput& target, const std::map<std::string, std::string, std::less<>>& rebuilt_names);
// A rebuilt definition links paired has no extent of its own, as a label or table runs to the next
// symbol. Links prove which one it is, so where it comes to what the mapping says, the size is settled.
void settle_linked_extent(const SymbolInput& target, SymbolInput& base);

// An object's slots in link order: its .CRT$XCU sections in section order, each one's fields by offset.
struct RebuiltSlot {
    std::size_t symbol = 0, section = 0;
    std::uint32_t offset = 0;
    std::int64_t addend = 0;
};
std::vector<RebuiltSlot> rebuilt_initializer_slots(const Object&);
// One slot list against the other, place by place: the order is real (Model B, B50). `same` says whether an
// original slot's target and a rebuilt slot's target are one initializer.
struct SlotPairing {
    const OriginalSlot* original = nullptr;
    const RebuiltSlot* rebuilt = nullptr;
    bool matched = false;
};
std::vector<SlotPairing> pair_initializer_slots(std::span<const OriginalSlot>, std::span<const RebuiltSlot>,
                                                const std::function<bool(const OriginalSlot&, const RebuiltSlot&)>& same);
} // namespace diffzilla::diff
