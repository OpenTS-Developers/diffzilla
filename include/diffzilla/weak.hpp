#pragma once
#include "diffzilla/fold.hpp"
#include "diffzilla/task.hpp"
#include <string_view>
#include <vector>
namespace diffzilla
{
struct Project;
class ProjectReadView;
enum class WeakUnitKind { Module, Unit };
enum class WeakFallbackKind { Symbol, Member };
struct WeakExternalDeclaration {
    StableId id, unit_id, module_id;
    WeakUnitKind unit_kind = WeakUnitKind::Unit;
    std::string name;
    WeakFallbackKind fallback_kind = WeakFallbackKind::Symbol;
    StableId fallback_id;
    std::uint32_t search = 2;
    std::string provenance;
    // Resolved original facts from this capture, never a current link result.
    std::string fallback_name;
    Rva fallback_rva;
    SymbolKind kind = SymbolKind::Function;
    // Module-scoped in a module that owns no contributions: a library member's alias, which the link sees for every
    // object. Comparison resolves a plain external of this name that nothing defines to the fallback.
    bool link_visible = false;
};
struct WeakReferenceProjection {
    StableId id, reference_id, declaration_id, source_id;
    FoldSourceContext context = FoldSourceContext::Canonical;
    std::int64_t addend = 0;
    std::string provenance;
};
// Explicit ordinary intent is distinct from an absent projection. It has no
// declaration, replacement target or addend: those stay canonical.
struct WeakOrdinaryOverride {
    StableId id, reference_id, unit_id, module_id, source_id;
    WeakUnitKind unit_kind = WeakUnitKind::Unit;
    FoldSourceContext context = FoldSourceContext::Canonical;
    std::string provenance;
};
// Original is metadata agreement with saved observations, not an image proof.
// Pending facts can be saved/indexed as metadata but cannot authorize byte use.
// Checked facts are bound to the identities returned by the image-backed capture.
enum class WeakByteBasis { Original, CompilerPending, CompilerChecked };
struct WeakExternalModel {
    std::vector<WeakExternalDeclaration> declarations;
    std::vector<WeakReferenceProjection> projections;
    std::vector<WeakOrdinaryOverride> ordinary_overrides;
    std::size_t retained_bytes = 0, visited_records = 0;
    WeakByteBasis byte_basis = WeakByteBasis::Original;
    std::string original_image_sha256, compiler_patch_set_sha256;
};
struct WeakModelLimits {
    std::size_t declarations = 4096, projections = 65536;
    std::size_t visited_records = 4000000, retained_bytes = 128 * 1024 * 1024;
};
bool is_weak_evidence_kind(std::string_view) noexcept;
// Interpret the versioned native evidence records, checking their exact scopes,
// dependencies and canonical arithmetic. Post-link metadata is explicitly
// CompilerPending; raw observation/byte agreement requires an image-backed reader.
// Does not replace general native ID /
// provenance admission, read images/objects, emit weak records or resolve a link.
// Result owns its strings/facts before the one final progress callback.
// The name in a weak-external-v1 record, such as _stricmp, or nothing when no such record has the ID.
std::string weak_external_name(const Project&, std::string_view id);
std::string weak_external_name(const ProjectReadView&, std::string_view id);
WeakExternalModel weak_externals(const Project&, WeakModelLimits = {}, const NativeTaskControl* = nullptr);
WeakExternalModel weak_externals(const ProjectReadView&, WeakModelLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla
