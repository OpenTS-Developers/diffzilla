#include "diffzilla/annotations.hpp"
#include "diffzilla/project_read.hpp"
#include "native_coverage.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <tuple>

namespace diffzilla {
namespace {
[[noreturn]] void fail(std::string_view id, std::string_view message)
{
    throw ValidationError("'" + std::string(id) + "': " + std::string(message));
}

template<class E, std::size_t N>
E parse(std::string_view value, const std::string_view (&names)[N], std::string_view field)
{
    const auto found = std::ranges::find(names, value);
    if (found == std::end(names)) fail(value, "invalid " + std::string(field));
    return static_cast<E>(found - std::begin(names));
}

constexpr std::string_view contents[]{"nonzero-initialized", "zero-bss"};
constexpr std::string_view subjects[]{"symbol", "claim"};
constexpr std::string_view axes[]{"identity", "extent"};
constexpr std::string_view grades[]{"attested", "inferred"};
constexpr std::string_view hints[]{"", "upgrade available", "witness lost"};

std::uint64_t number(std::string_view value)
{
    int base = 10;
    if (value.starts_with("0x") || value.starts_with("0X")) {
        value.remove_prefix(2);
        base = 16;
    }
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, base);
    if (value.empty() || parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size())
        fail(value, "invalid annotation number");
    return result;
}

std::optional<std::uint64_t> optional_number(std::string_view value)
{
    if (value.empty()) return {};
    return number(value);
}

Rva start_rva(std::string_view cell)
{
    const auto value = number(cell);
    if (value > std::numeric_limits<std::uint32_t>::max()) fail(cell, "RVA exceeds 32 bits");
    return Rva{static_cast<std::uint32_t>(value)};
}

template<class Row, class Tables, class Read>
std::vector<Row> read_rows(const Tables& tables, MetadataKind kind, Read read)
{
    std::vector<Row> result;
    const auto& schema = metadata_schema(kind);
    for (const auto& table : tables) {
        if (metadata_kind(table.path) != kind) continue;
        if (table.header != schema.header) fail(table.path, "unexpected CSV header");
        for (const auto& row : table.rows) {
            if (row.size() != schema.header.size()) fail(table.path, "wrong CSV column count");
            result.push_back(read(row));
        }
    }
    return result;
}

template<class T> auto index(const std::vector<T>& rows)
{
    std::map<std::string_view, const T*, std::less<>> result;
    for (const auto& row : rows) result.emplace(row.id, &row);
    return result;
}

bool owner_cell(std::string_view owner)
{
    return owner.empty() || (owner.starts_with("module:") && owner.size() > 7) ||
        (owner.starts_with("unit:") && owner.size() > 5);
}

bool replica_pair(std::string_view group, std::string_view slot)
{
    return group.empty() == slot.empty();
}

bool has_range(std::uint64_t start, std::uint64_t end, std::uint64_t image_end)
{
    return start < end && end <= image_end;
}

std::string interval(std::uint64_t start, std::uint64_t end)
{
    const auto hex = [](std::uint64_t value) {
        char buffer[16];
        return "0x" + std::string(buffer, std::to_chars(std::begin(buffer), std::end(buffer), value, 16).ptr);
    };
    return "[" + hex(start) + ", " + hex(end) + ")";
}
} // namespace

std::string_view claim_content_name(ClaimContent value) { return contents[static_cast<unsigned>(value)]; }
std::string_view grade_subject_name(GradeSubject value) { return subjects[static_cast<unsigned>(value)]; }
std::string_view grade_axis_name(GradeAxis value) { return axes[static_cast<unsigned>(value)]; }
std::string_view evidence_grade_name(EvidenceGrade value) { return grades[static_cast<unsigned>(value)]; }
std::string_view witness_hint_name(WitnessHint value) { return hints[static_cast<unsigned>(value)]; }
ClaimContent parse_claim_content(std::string_view value) { return parse<ClaimContent>(value, contents, "claim content class"); }
GradeSubject parse_grade_subject(std::string_view value) { return parse<GradeSubject>(value, subjects, "grade subject kind"); }
GradeAxis parse_grade_axis(std::string_view value) { return parse<GradeAxis>(value, axes, "grade axis"); }
EvidenceGrade parse_evidence_grade(std::string_view value) { return parse<EvidenceGrade>(value, grades, "grade"); }

namespace {
Claim claim_row(const std::vector<std::string>& row)
{
    return {row[0], row[1], start_rva(row[2]), number(row[3]), row[4], row[5], parse_claim_content(row[6]), row[7], row[8], row[9]};
}
}

std::vector<Claim> project_claims(const Project& project)
{
    return read_rows<Claim>(project.extra_tables, MetadataKind::Claim, claim_row);
}

std::vector<Claim> project_claims(const ProjectReadView& model)
{
    return read_rows<Claim>(model.extra_tables(), MetadataKind::Claim, claim_row);
}

std::vector<ClaimGroup> project_claim_groups(const Project& project)
{
    return read_rows<ClaimGroup>(project.extra_tables, MetadataKind::ClaimGroup, [](const auto& row) -> ClaimGroup {
        return {row[0], row[1], number(row[2]), row[3]};
    });
}

std::vector<Grade> project_grades(const Project& project)
{
    return read_rows<Grade>(project.extra_tables, MetadataKind::Grade, [](const auto& row) -> Grade {
        return {row[0], parse_grade_subject(row[1]), row[2], parse_grade_axis(row[3]), parse_evidence_grade(row[4]),
                row[5], row[6], row[7], optional_number(row[8]), optional_number(row[9]), row[10], row[11]};
    });
}

std::set<StableId, std::less<>> graded_subjects(std::span<const Grade> grades, GradeSubject kind,
                                               EvidenceGrade value, std::optional<GradeAxis> axis)
{
    std::set<StableId, std::less<>> result;
    for (const auto& grade : grades)
        if (grade.subject_kind == kind && grade.value == value && (!axis || grade.axis == axis))
            result.insert(grade.subject);
    return result;
}

std::vector<ClaimOrigin> project_claim_origins(const Project& project)
{
    return read_rows<ClaimOrigin>(project.extra_tables, MetadataKind::ClaimOrigin, [](const auto& row) -> ClaimOrigin {
        return {row[0], row[1], row[2], start_rva(row[3]), number(row[4]), row[5], row[6], row[7]};
    });
}

std::vector<std::string> grade_row(const Grade& grade)
{
    return {grade.id, std::string(grade_subject_name(grade.subject_kind)), grade.subject,
        std::string(grade_axis_name(grade.axis)), std::string(evidence_grade_name(grade.value)), grade.basis,
        grade.asserted_owner, grade.asserted_name, grade.start ? std::to_string(*grade.start) : "",
        grade.end ? std::to_string(*grade.end) : "", grade.witness_kind, grade.witness_key};
}

std::string symbol_annotation_owner(const Project& project, const ProjectSymbol& symbol)
{
    const auto contribution = std::ranges::find(project.contributions, symbol.contribution_id, &Contribution::id);
    return contribution == project.contributions.end() ? std::string{} : "module:" + contribution->module_id;
}

bool current_identity(const Grade& grade, const Claim& claim)
{
    return grade.asserted_owner == (claim.owner.empty() ? claim.candidate_owner : claim.owner) &&
        grade.asserted_name.empty() && grade.value == EvidenceGrade::Inferred;
}

bool current_identity(const Grade& grade, const ProjectSymbol& symbol, std::string_view owner)
{
    return grade.asserted_owner == owner && grade.asserted_name == symbol.name;
}

std::map<std::string, unsigned> detail::comparison_features(const ProjectReadView& project)
{
    auto features = project.required_features();
    features.erase(annotation_feature);
    return features;
}

unsigned detail::comparison_schema(const ProjectReadView& project, const std::map<std::string, unsigned>& features)
{
    if (!project.required_features().contains(annotation_feature)) return project.schema_version();
    if (!features.empty()) return 3;
    return project.fold_groups().empty() && project.fold_members().empty() && project.comparison_units().empty() &&
        project.fold_emissions().empty() && project.fold_choices().empty() ? 1 : 2;
}

void detail::validate_annotations(const Project& project, const NativeTaskControl* control)
{
    const bool present = std::ranges::any_of(project.extra_tables, [](const auto& table) {
        return annotation_table(table.path) && !table.rows.empty();
    });
    const auto feature = project.required_features.find(annotation_feature);
    if (present != (feature != project.required_features.end()) ||
        (present && (project.schema_version != 3 || feature->second != 1)))
        fail(project.id, "Claims and grades require schema 3 and claims-and-grades = 1");
    if (!present) return;

    for (const auto& table : project.extra_tables) {
        const auto kind = metadata_kind(table.path);
        if (!kind || std::ranges::find(annotation_kinds, *kind) == std::end(annotation_kinds)) continue;
        for (const auto& row : table.rows) {
            task_checkpoint(control);
            for (const auto& cell : row) validate_metadata_text(cell);
        }
    }
    const auto groups = project_claim_groups(project);
    const auto group_by_id = index(groups);
    auto claims = project_claims(project);
    std::ranges::sort(claims, {}, [](const Claim& claim) { return claim.start.value; });
    const auto claim_by_id = index(claims);
    const auto section_by_id = index(project.sections);
    const auto modules = index(project.modules);
    const auto units = index(project.comparison_units);
    const auto symbols = index(project.symbols);

    const auto live_owner = [&](std::string_view owner) {
        return owner.empty() || (owner.starts_with("module:") && modules.contains(owner.substr(7))) ||
            (owner.starts_with("unit:") && units.contains(owner.substr(5)));
    };
    for (const auto& group : groups)
        if (!group.expected_copies || group.label.empty()) fail(group.id, "Claim group needs a label and positive copy count");
    using Slots = std::map<std::string_view, std::string_view>;
    std::map<std::string_view, Slots> slots, proven_units;
    const Claim* previous = nullptr;
    for (const auto& claim : claims) {
        task_checkpoint(control);
        const auto section = section_by_id.find(claim.section);
        if (!has_range(claim.start.value, claim.end, project.image.image_size) ||
            section == section_by_id.end() || claim.start.value < section->second->start.value || claim.end > section->second->end)
            fail(claim.id, "Claim range must fit in its logical section and project image");
        if ((!claim.owner.empty() && !claim.candidate_owner.empty()) ||
            !live_owner(claim.owner) || !live_owner(claim.candidate_owner))
            fail(claim.id, "Claim needs a valid owner or candidate owner");
        if (claim.reason.empty()) fail(claim.id, "Claim needs a reason");
        if (previous && claim.start.value < previous->end)
            fail(claim.id, "Claim overlaps " + previous->id + " at " +
                interval(claim.start.value, std::min(claim.end, previous->end)));
        previous = &claim;
        if (!replica_pair(claim.replica_group, claim.replica_slot))
            fail(claim.id, "Claim replica group and slot must be set together");
        if (claim.replica_group.empty()) continue;
        const auto group = group_by_id.find(claim.replica_group);
        if (group == group_by_id.end()) fail(claim.id, "Unknown claim group " + claim.replica_group);
        auto& used_slots = slots[claim.replica_group];
        auto& proven = used_slots[claim.replica_slot];
        if (used_slots.size() > group->second->expected_copies)
            fail(claim.id, "Claim group has more slots than expected copies");
        if (!claim.owner.starts_with("unit:")) continue;
        if (!proven.empty() && proven != claim.owner) fail(claim.id, "Proven units disagree within a claim slot");
        proven = claim.owner;
        const auto [it, inserted] = proven_units[claim.replica_group].try_emplace(proven, claim.replica_slot);
        if (!inserted && it->second != claim.replica_slot) fail(claim.id, "Proven unit occurs in more than one claim slot");
    }
    if (!claims.empty()) for (const auto& symbol : project.symbols) {
        task_checkpoint(control);
        if (!symbol.rva) continue;
        const std::uint64_t start = symbol.extent_start().value, end = std::uint64_t{symbol.rva->value} + std::max<std::uint64_t>(1, symbol.size.value_or(0));
        const auto found = std::ranges::upper_bound(claims, start, {}, &Claim::end);
        if (found != claims.end() && found->start.value < end) {
            const auto at = std::max<std::uint64_t>(start, found->start.value), until = std::min(end, found->end);
            fail(found->id, "Claim overlaps symbol " + symbol.id + " at " + interval(at, until) +
                 claim_split_hint(found->id, symbol.id, at, until, symbol.size.value_or(0) != 0));
        }
    }

    std::set<std::tuple<GradeSubject, StableId, GradeAxis>> seen_grades;
    for (const auto& grade : project_grades(project)) {
        task_checkpoint(control);
        if (!seen_grades.emplace(grade.subject_kind, grade.subject, grade.axis).second)
            fail(grade.id, "Duplicate subject and grade axis");
        if (grade.subject_kind == GradeSubject::Claim ? !claim_by_id.contains(grade.subject) : !symbols.contains(grade.subject))
            fail(grade.id, "Missing grade subject " + grade.subject);
        if (grade.basis.empty() || grade.basis.size() > 1024) fail(grade.id, "Grade basis must be 1 to 1024 UTF-8 bytes");
        if (!owner_cell(grade.asserted_owner)) fail(grade.id, "Invalid asserted owner cell");
        if (grade.witness_kind.empty() != grade.witness_key.empty())
            fail(grade.id, "Grade witness kind and key must be set together");
        if (grade.axis == GradeAxis::Identity) {
            if (grade.start || grade.end) fail(grade.id, "Identity grades cannot assert extent bounds");
            if (grade.subject_kind == GradeSubject::Claim &&
                (!grade.asserted_name.empty() || grade.value == EvidenceGrade::Attested))
                fail(grade.id, "An unnamed claim can have only an inferred identity");
            if (grade.value == EvidenceGrade::Attested && (grade.asserted_owner.empty() || grade.asserted_name.empty()))
                fail(grade.id, "Attested identity requires an owner and name");
        } else if (!grade.start || !grade.end || !has_range(*grade.start, *grade.end, project.image.image_size)) {
            fail(grade.id, "Extent grade needs exact bounds in the project image");
        }
    }
    for (const auto& origin : project_claim_origins(project)) {
        task_checkpoint(control);
        if (!symbols.contains(origin.symbol) || origin.former_claim.empty() || origin.reason.empty() ||
            !has_range(origin.start.value, origin.end, project.image.image_size) || !replica_pair(origin.replica_group, origin.replica_slot))
            fail(origin.id, "Invalid claim origin");
    }
}

void detail::remove_deleted_subject_annotations(const Project& before, Project& after)
{
    std::erase_if(after.extra_tables, [](const auto& table) {
        return annotation_table(table.path) && table.rows.empty();
    });
    if (!before.required_features.contains(annotation_feature)) return;
    const auto old_claims = project_claims(before), new_claims = project_claims(after);
    const auto old_claim_ids = index(old_claims), new_claim_ids = index(new_claims);
    const auto old_symbols = index(before.symbols), symbols = index(after.symbols);
    for (auto& table : after.extra_tables) {
        if (metadata_kind(table.path) == MetadataKind::Grade) {
            std::erase_if(table.rows, [&](const auto& row) {
                if (row.size() < 3) return false;
                if (row[1] == "claim") return old_claim_ids.contains(row[2]) && !new_claim_ids.contains(row[2]);
                return row[1] == "symbol" && old_symbols.contains(row[2]) && !symbols.contains(row[2]);
            });
        }
        if (metadata_kind(table.path) == MetadataKind::ClaimOrigin) {
            std::erase_if(table.rows, [&](const auto& row) {
                return row.size() > 1 && old_symbols.contains(row[1]) && !symbols.contains(row[1]);
            });
        }
    }
    std::erase_if(after.extra_tables, [](const auto& table) {
        return annotation_table(table.path) && table.rows.empty();
    });
}
} // namespace diffzilla
