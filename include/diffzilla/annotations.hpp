#pragma once

#include "diffzilla/metadata.hpp"
#include <set>
#include <span>

namespace diffzilla {

class ProjectReadView;

enum class ClaimContent { NonzeroInitialized, ZeroBss };
enum class GradeSubject { Symbol, Claim };
enum class GradeAxis { Identity, Extent };
enum class EvidenceGrade { Attested, Inferred };
enum class WitnessHint { None, UpgradeAvailable, WitnessLost };

struct Claim {
    StableId id, section;
    Rva start;
    std::uint64_t end = 0;
    std::string owner, candidate_owner;
    ClaimContent content = ClaimContent::NonzeroInitialized;
    std::string reason;
    StableId replica_group, replica_slot;
};
struct ClaimGroup {
    StableId id;
    std::string label;
    std::uint64_t expected_copies = 0;
    StableId former_group;
};
struct Grade {
    StableId id;
    GradeSubject subject_kind = GradeSubject::Symbol;
    StableId subject;
    GradeAxis axis = GradeAxis::Identity;
    EvidenceGrade value = EvidenceGrade::Inferred;
    std::string basis, asserted_owner, asserted_name;
    std::optional<std::uint64_t> start, end;
    std::string witness_kind, witness_key;
};
struct ClaimOrigin {
    StableId id, symbol, former_claim;
    Rva start;
    std::uint64_t end = 0;
    std::string reason;
    StableId replica_group, replica_slot;
};

std::vector<Claim> project_claims(const Project&);
std::vector<Claim> project_claims(const ProjectReadView&);
std::vector<ClaimGroup> project_claim_groups(const Project&);
std::vector<Grade> project_grades(const Project&);
std::set<StableId, std::less<>> graded_subjects(std::span<const Grade>, GradeSubject, EvidenceGrade,
                                               std::optional<GradeAxis> = {});
std::vector<ClaimOrigin> project_claim_origins(const Project&);

std::string_view claim_content_name(ClaimContent);
std::string_view grade_subject_name(GradeSubject);
std::string_view grade_axis_name(GradeAxis);
std::string_view evidence_grade_name(EvidenceGrade);
std::string_view witness_hint_name(WitnessHint);
ClaimContent parse_claim_content(std::string_view);
GradeSubject parse_grade_subject(std::string_view);
GradeAxis parse_grade_axis(std::string_view);
EvidenceGrade parse_evidence_grade(std::string_view);

std::vector<std::string> grade_row(const Grade&);
std::string symbol_annotation_owner(const Project&, const ProjectSymbol&);
bool current_identity(const Grade&, const Claim&);
bool current_identity(const Grade&, const ProjectSymbol&, std::string_view owner);

namespace detail {
std::map<std::string, unsigned> comparison_features(const ProjectReadView&);
unsigned comparison_schema(const ProjectReadView&, const std::map<std::string, unsigned>&);
std::string annotation_free_files_digest(const ProjectOriginFiles::Map&, const NativeTaskControl* = nullptr);
void validate_annotations(const Project&, const NativeTaskControl*);
void validate_claim_image(const Project&, const PeImage&, const NativeTaskControl* = nullptr);
void validate_claim_edit(const Project&, const Project&, const PeImage*, const NativeTaskControl*);
void remove_deleted_subject_annotations(const Project& before, Project& after);
struct PeWitnessRecord {
    std::uint64_t start, end;
    std::string_view kind;
};
std::vector<PeWitnessRecord> pe_witness_records(const PeImage&);
WitnessHint grade_witness_hint(const Project&, const Grade&, const PeImage*,
                              const std::vector<PeWitnessRecord>* = nullptr);
}

} // namespace diffzilla
