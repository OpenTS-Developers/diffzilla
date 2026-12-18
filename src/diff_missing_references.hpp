#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace diffzilla
{
class PeImage;
struct NativeTaskControl;
} // namespace diffzilla

namespace diffzilla::diff
{
// The mapped symbols an original field can be read as pointing at, by address. It points into the rows of the
// revision it was built from, so that revision must outlive it.
class ObservedTargets
{
  public:
    explicit ObservedTargets(const ProjectReadView& model);
    struct SymbolAt {
        std::uint32_t rva;
        const ProjectSymbol* symbol;
        std::string_view contribution;
    };
    std::vector<SymbolAt> symbols;
    std::unordered_map<std::string_view, std::pair<std::uint32_t, std::uint64_t>> extents;
    std::unordered_map<std::string_view, SectionKind> kinds;
    std::unordered_map<std::string_view, std::string_view> modules; // By contribution.
};
// One reference observe_references added, as image mode reports it.
struct ObservedField {
    std::uint32_t offset = 0;
    std::uint16_t type = 0;
    StableId target_symbol_id;
    std::string target;
    std::int64_t addend = 0;
};
// Where your object relocates a field that the mapping has no reference for, the original's value is decoded and
// read as the nearest mapped symbol at or before its destination in the same contribution. The result is an
// observed reference: it explains the difference and points at the reference to add, but never compares equal.
// It runs only where the layouts agree: equal sizes and equal bytes outside every relocated field.
std::size_t observe_references(SymbolInput& original, const SymbolInput& rebuilt, const PeImage& image,
                               const ObservedTargets& targets, std::vector<ObservedField>* added = nullptr);

// A reference the mapping lacks, which the original's bytes and your relocation agree on.
struct MissingReference {
    std::uint32_t offset = 0;
    RelocationKind kind = RelocationKind::Dir32;
    Rva source, destination;
    StableId id, target_id;
    std::string target; // the target's name, with its addend
};
// An observed reference that is not added, and why.
struct LeftOutReference {
    std::uint32_t offset = 0;
    std::string original, rebuilt; // what each side points at
    std::string reason;
};
struct MissingReferencePlan {
    StableId symbol;
    std::string symbol_name;
    std::size_t observed = 0; // references read from the original's bytes
    std::vector<MissingReference> added;
    std::vector<LeftOutReference> left_out;
    std::string refusal; // nothing can be added for this symbol, and why
    // One reference add for each of added, as one group.
    std::vector<Operation> operations;
};
// The observed references of one comparison that the mapping can take as they are: the original's bytes point
// exactly at the symbol (or allocation) your relocation at the same offset points at through the mapping, with
// the same addend. Every other observed reference is left out with its reason. The original side must be the
// mapping's capture of the symbol, with its observed references, and the rebuilt side its paired definition.
MissingReferencePlan plan_missing_references(const ProjectReadView& model, const PeImage& image,
                                             const SymbolInput& original, const SymbolInput& rebuilt,
                                             const NativeTaskControl* control = nullptr);
// The change description of a plan's group.
std::string missing_references_label(const MissingReferencePlan& plan);

// One symbol compared as image mode compares it, with its observed references, and its plan.
struct MissingReferenceReview {
    std::filesystem::path object;
    MissingReferencePlan plan;
};
// The rebuilt object is the one given, or the unit's object path under the root given or configured.
MissingReferenceReview review_missing_references(const ProjectReadView& model, const PeImage& image,
                                                 std::string_view symbol,
                                                 const std::optional<std::filesystem::path>& rebuilt_object,
                                                 const std::optional<std::filesystem::path>& rebuilt_root,
                                                 const NativeTaskControl* control = nullptr);
std::string missing_references_report(const MissingReferencePlan& plan);
} // namespace diffzilla::diff
