#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <map>

namespace diffzilla {
struct Project;
class ProjectReadView;
struct Diagnostic;
enum class DeclarationStatus { Provisional, Reviewed, Verified };
enum class NameEvidence { Documented, Inferred, CompilerGenerated, Unknown };
enum class FoldSourceContext { Canonical, Member, Emission };

struct FoldGroup {
    StableId id, body_symbol_id, contribution_id;
    Rva start;
    std::uint64_t size = 0;
    StableId evidence_id;
    std::string provenance, verification_digest;
    bool operator==(const FoldGroup&) const = default;
};
struct FoldMember {
    StableId id, group_id;
    std::string declaration_key, name, scope;
    SymbolBinding binding = SymbolBinding::External;
    std::uint64_t size = 0;
    NameEvidence name_evidence = NameEvidence::Unknown;
    DeclarationStatus declaration = DeclarationStatus::Provisional;
    StableId evidence_id;
    std::string provenance;
    bool operator==(const FoldMember&) const = default;
};
struct ComparisonUnit {
    StableId id, module_id;
    std::string name, object_path, translation_unit, source_view, provenance;
    bool operator==(const ComparisonUnit&) const = default;
};
struct FoldEmission {
    StableId id, member_id, unit_id;
    std::string source_view;
    bool enabled = true, required = true;
    std::string provenance;
    bool operator==(const FoldEmission&) const = default;
};
struct FoldReferenceChoice {
    StableId id, reference_id, unit_id;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId source_id, target_member_id, evidence_id;
    std::string provenance;
    bool operator==(const FoldReferenceChoice&) const = default;
};

enum class ExportMode { Physical, Unfolded };
struct ExportOptions {
    ExportMode mode = ExportMode::Unfolded;
    std::vector<StableId> comparison_units, emissions;
    // Ceilings a caller may set lower. The defaults bound arithmetic, not project size: export memory grows
    // with the project, and the large-project target (100 MB image, 5,000 modules) stays far below them.
    static constexpr std::uint64_t object_ceiling = std::uint64_t{1} << 32;
    static constexpr std::uint64_t staging_ceiling = std::uint64_t{1} << 40;
    static constexpr std::uint64_t package_file_ceiling = std::uint64_t{1} << 24;
    std::uint64_t object_bytes = object_ceiling;
    std::uint64_t staging_bytes = staging_ceiling;
    std::uint64_t package_files = package_file_ceiling;
};
struct FoldVerification {
    StableId group_id;
    std::string dependency_digest;
    std::vector<Diagnostic> diagnostics;
    bool valid = false;
    // Empty for raw-image proofs; otherwise identifies the source-bound view.
    std::string compiler_patch_set_sha256;
};
std::string fold_dependency_digest(const Project&, std::string_view group);
std::string fold_dependency_digest(const ProjectReadView&, std::string_view group,
    const NativeTaskControl* = nullptr);
FoldVerification preview_fold_verification(const Project&, const PeImage&, std::string_view group,
                                            const NativeTaskControl* = nullptr);
FoldVerification preview_fold_verification(const ProjectReadView&, const PeImage&, std::string_view group,
                                            const NativeTaskControl* = nullptr);
void verify_fold(Project&, const PeImage&, std::string_view group, std::string_view expected_digest,
                 const NativeTaskControl* = nullptr);
void invalidate_fold_verification(Project&);
StableId fold_record_id(const Project&, std::string_view family, std::string_view key);

namespace detail {
const std::map<std::string, std::vector<std::string>>& fold_headers();
std::map<std::string, std::vector<std::vector<std::string>>> fold_rows(const Project&);
void read_fold_row(Project&, std::string_view family, const std::vector<std::string>&);
void validate_folds(const Project&, const NativeTaskControl* = nullptr);
}
} // namespace diffzilla
