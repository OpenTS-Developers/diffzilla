#pragma once
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"

#include <string_view>
#include <unordered_map>
#include <vector>

namespace diffzilla::detail {
// Only the native typed executor can select this scope. Public callbacks always
// use the complete comparison. Proof invalidation remains global; validation is
// record-scoped only where validate_scoped_update proves equivalence.
struct EditorChangeScope {
    std::vector<StableId> modules;
    std::vector<StableId> symbols;
    // Replacement-only reference records; only table-backed revisions prove these.
    std::vector<StableId> references;
};
// Complete validate_structure equivalent for a scoped candidate whose base is
// the validated editor draft. Returns false, before checking anything, when a
// changed field needs rules over other tables; callers then validate globally.
bool validate_scoped_update(const Project& before, const Project& after,
                            const EditorChangeScope&, const NativeTaskControl* control);
// Name-only symbol edits (name and display name) leave every other family and
// the header as they are. Their mapping may use weak externals, replicated
// definitions, generated roles, library modules, grouped section names and
// absolute references: no rule of those features reads a symbol's name except
// the weak contract, which runs in full when a name changes. They are not
// general proof-free edits: proof rows, folds, leads and annotations still take
// the complete path.
namespace editor_history { struct ChangeGroup; }
// Eligibility helpers publish no progress callbacks and do not mutate the input.
bool name_only_batch(const ProjectReadView&, std::span<const Operation>, const NativeTaskControl*);
bool name_only_group(const ProjectReadView&, const editor_history::ChangeGroup&, const NativeTaskControl*);
bool name_edit_context(const ProjectReadView&, const NativeTaskControl*);
bool same_symbol_except_names(const ProjectSymbol&, const ProjectSymbol&) noexcept;
bool validate_name_update(const ProjectReadView&, const ProjectReadView&,
    const EditorChangeScope&, const NativeTaskControl*);
// No fold records, required features or reserved proof evidence rows: fold and
// switch-storage validation are then pure functions of unchanged tables/headers.
bool proof_free(const ProjectReadView& model, const NativeTaskControl* control = nullptr);
// The same proof for table-backed revisions; requires proof_free(before).
bool validate_scoped_update(const ProjectReadView& before, const ProjectReadView& after,
                            const EditorChangeScope&, const NativeTaskControl* control);
// Whether a header, record or auxiliary row already uses an identity (the
// identities fresh_id and validate_structure treat as taken).
bool identity_in_use(const ProjectReadView& model, std::string_view id);
// Reference counts by target identity for one references family; keys borrow
// that family's rows, which the owner must retain.
using ReferenceTargetCounts = std::unordered_map<std::string_view, std::size_t>;
// Rows naming each allocation in one retained revision: reference table
// positions by owner and by anchor target, ascending, and symbol counts by
// owner. A revision's owner keeps it current across replacements.
struct AllocationRowIndex {
    std::unordered_map<std::string, std::vector<std::size_t>> owned_references, anchored_references;
    std::unordered_map<std::string, std::size_t> owned_symbols;
    const std::vector<std::size_t>& owned(std::string_view id) const { return positions(owned_references, id); }
    const std::vector<std::size_t>& anchored(std::string_view id) const { return positions(anchored_references, id); }
    std::size_t symbols(std::string_view id) const
    {
        const auto found = owned_symbols.find(std::string(id));
        return found == owned_symbols.end() ? 0 : found->second;
    }
private:
    static const std::vector<std::size_t>& positions(const std::unordered_map<std::string, std::vector<std::size_t>>& map,
                                                     std::string_view id)
    {
        static const std::vector<std::size_t> none;
        const auto found = map.find(std::string(id));
        return found == map.end() ? none : found->second;
    }
};
AllocationRowIndex allocation_row_index(const ProjectReadView& model, const NativeTaskControl* control = nullptr);
// Identities a native edit or replay inserted, replaced or erased.
struct RowChangeScope {
    std::vector<StableId> contributions;
    std::vector<StableId> symbols;
    std::vector<StableId> references;
};
// validate_structure equivalent for the scoped allocation, symbol and reference
// rows over a validated proof-free base whose other families are unchanged:
// each written record's own rules in table order, new identities' uniqueness,
// and that nothing still names an erased record. Returns false, before checking
// anything, for provenance changes, inserted references or inconsistent scopes.
// `targets` (optional) counts `after`'s references by target, so erased
// symbols named by no reference skip the reference scan. `rows` (optional)
// indexes `before`; with the scoped changes it shows whether anything in
// `after` still names an erased allocation, so the scans run only if so.
bool validate_row_changes(const ProjectReadView& before, const ProjectReadView& after,
                          const RowChangeScope& scope, const NativeTaskControl* control,
                          const ReferenceTargetCounts* targets = nullptr, const AllocationRowIndex* rows = nullptr);
struct EditorOperationAccess {
    static bool apply(ProjectEditor&, std::string, std::span<const Operation>,
                      const std::function<void(Project&, std::span<const Operation>)>&, const NativeTaskControl*,
                      bool scoped = true);
};
} // namespace diffzilla::detail
