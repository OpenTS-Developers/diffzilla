#pragma once
#include "diff_locate.hpp"
#include "diff_name_proposals.hpp"

// Names, bindings, sizes and second names that your objects give for places in the original.
namespace diffzilla::diff
{
// How many bytes without a relocation have to be the same before the name of a function is ticked. Many functions start and
// end the same: push, sub esp, pop and ret take up to 12 bytes, which don't show which function it is.
inline constexpr std::size_t located_name_bytes = 16;

// A name is ticked only if something else confirms it. With the functions next to it, this many bytes have to be the same
// if everything that the code refers to agrees, and the second number if a part of that is not known. Both are measured on
// objects of another version of a program, where many functions have the code of a different one.
inline constexpr std::size_t confirmed_name_bytes = 64, distinct_name_bytes = 128;

struct NameObject {
    const Object* object = nullptr;
    NameProposal::ObjectStamp stamp;
};
struct UnpairedFunction {
    std::size_t object = 0, symbol = 0; // In the NameObject span, and in its symbols.
    std::vector<PairCandidate> similar; // As the report lists them.
};
struct LocatedNames {
    // The place is the only one with the code, nothing speaks against it, and something confirms it.
    std::vector<std::vector<NameProposal>> proven;
    std::vector<NameProposal> unproven; // Not ticked, with the reason.
    std::vector<std::pair<std::size_t, std::string>> keys; // The function in the UnpairedFunction span, and "RVA:name" of its row.
};
// Looks for the code of each function in all of the original's code: the same bytes, apart from the relocated fields.
LocatedNames locate_names(const ProjectReadView&, const PeImage&, std::span<const NameObject>, std::span<const UnpairedFunction>,
                          const NativeTaskControl* = nullptr);

// What your definition of a symbol that the mapping has adds to it: a size, if the mapping has none and the object states
// one, and the other names that the object gives this place.
std::vector<NameProposal> names_from_definition(const ProjectSymbol& mapped, const PeImage&, const Object&, std::size_t symbol,
                                                const ToolchainProfile&, const NativeTaskControl* = nullptr);

// The size that Create module gives a symbol. When only the object says where a function ends, that is without the fill
// behind it: the original can have less of it, and its next function can start there without a name yet.
std::uint64_t created_size(const SymbolInput& original, const SymbolInput& yours, const ToolchainProfile&);

// Compares each merged proposal with every definition of its name. It adds the size, finds the second names, and unticks a
// name at several addresses and a static that is not the only definition of its name.
void settle_definitions(const ProjectReadView&, std::vector<NameProposal>&, std::span<const NameObject>, const PeImage&,
                        const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
