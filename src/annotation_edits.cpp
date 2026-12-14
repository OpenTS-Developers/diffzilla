#include "annotation_edits.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <limits>
#include <set>

namespace diffzilla::detail {
namespace {
std::string interval(std::uint64_t start, std::uint64_t end)
{
    return "[" + hex(start) + ", " + hex(end) + ")";
}
void append(Project& project, MetadataKind kind, std::vector<std::string> row)
{
    const auto found = std::ranges::find_if(project.extra_tables, [&](const auto& table) {
        return metadata_kind(table.path) == kind;
    });
    if (found != project.extra_tables.end()) {
        found->rows.push_back(std::move(row));
    } else {
        const auto& schema = metadata_schema(kind);
        project.extra_tables.push_back({std::string(schema.default_path), schema.header, {std::move(row)}});
    }
}

template<class Match> void erase_rows(Project& project, MetadataKind kind, Match match)
{
    for (auto& table : project.extra_tables)
        if (metadata_kind(table.path) == kind) std::erase_if(table.rows, match);
    std::erase_if(project.extra_tables, [](const auto& table) {
        return annotation_table(table.path) && table.rows.empty();
    });
}

StableId generated_id(std::string_view category, std::initializer_list<std::string_view> fields)
{
    std::string framed;
    for (const auto field : fields) framed += std::to_string(field.size()) + ":" + std::string(field);
    return std::string(category) + ":" + sha256(framed).substr(0, 24);
}

void put(std::map<std::string, std::string>& fields, std::string key, const std::optional<std::string>& value)
{
    if (value) fields.emplace(std::move(key), *value);
}

std::string subject_owner(const Claim& claim)
{
    return claim.owner.empty() ? claim.candidate_owner : claim.owner;
}
} // namespace

MetadataOperation annotation_metadata(const ClaimOperation& op)
{
    MetadataOperation result{MetadataKind::Claim, op.id, op.mode, {}};
    auto& fields = result.fields;
    put(fields, "section", op.patch.section);
    put(fields, "owner", op.patch.owner);
    put(fields, "candidate_owner", op.patch.candidate_owner);
    put(fields, "reason", op.patch.reason);
    put(fields, "replica_group", op.patch.replica_group);
    put(fields, "replica_slot", op.patch.replica_slot);
    if (op.patch.start) fields.emplace("start", std::to_string(op.patch.start->value));
    if (op.patch.end) fields.emplace("end", std::to_string(*op.patch.end));
    if (op.patch.content) fields.emplace("content", claim_content_name(*op.patch.content));
    return result;
}

MetadataOperation annotation_metadata(const ClaimGroupOperation& op)
{
    MetadataOperation result{MetadataKind::ClaimGroup, op.id, op.mode, {}};
    put(result.fields, "label", op.patch.label);
    put(result.fields, "former_group", op.patch.former_group);
    if (op.patch.expected_copies) result.fields.emplace("expected_copies", std::to_string(*op.patch.expected_copies));
    return result;
}

void erase_subject_annotations(Project& project, GradeSubject kind, std::string_view id)
{
    erase_rows(project, MetadataKind::Grade, [&](const auto& row) { return row[1] == grade_subject_name(kind) && row[2] == id; });
    if (kind == GradeSubject::Symbol)
        erase_rows(project, MetadataKind::ClaimOrigin, [&](const auto& row) { return row[1] == id; });
}

OperationEffect apply_grade(Project& project, const GradeOperation& op)
{
    const auto kind = grade_subject_name(op.subject_kind), axis = grade_axis_name(op.axis);
    const auto matches = [&](const auto& row) { return row[1] == kind && row[2] == op.subject && row[3] == axis; };
    if (!op.grade) {
        erase_rows(project, MetadataKind::Grade, matches);
        return {};
    }
    Grade value{generated_id("grade", {kind, op.subject, axis}), op.subject_kind, op.subject, op.axis,
        *op.grade, op.basis, op.asserted_owner.value_or(""), op.asserted_name.value_or(""), op.start, op.end,
        op.witness_kind, op.witness_key};
    if (op.subject_kind == GradeSubject::Claim) {
        const auto claims = project_claims(project);
        const auto found = std::ranges::find(claims, op.subject, &Claim::id);
        if (found == claims.end()) throw ValidationError("Unknown grade claim " + op.subject);
        if (!op.asserted_owner && op.axis == GradeAxis::Identity) value.asserted_owner = subject_owner(*found);
        if (op.axis == GradeAxis::Extent && !op.start && !op.end) {
            value.start = found->start.value;
            value.end = found->end;
        }
    } else {
        const auto found = std::ranges::find(project.symbols, op.subject, &ProjectSymbol::id);
        if (found == project.symbols.end()) throw ValidationError("Unknown grade symbol " + op.subject);
        if (op.axis == GradeAxis::Identity) {
            if (!op.asserted_owner) value.asserted_owner = symbol_annotation_owner(project, *found);
            if (!op.asserted_name) value.asserted_name = found->name;
            if (value.value == EvidenceGrade::Attested && (value.asserted_name != found->name || value.asserted_owner.empty()))
                throw ValidationError("Attested identity must state the owner and name already recorded for the symbol");
            if (value.value == EvidenceGrade::Attested && value.asserted_owner != symbol_annotation_owner(project, *found)) {
                const auto owner = symbol_annotation_owner(project, *found);
                const auto unit = std::ranges::find_if(project.comparison_units, [&](const auto& u) {
                    return value.asserted_owner == "unit:" + u.id && owner == "module:" + u.module_id;
                });
                if (unit == project.comparison_units.end() || !comparison_unit_owns_layout(project, *unit))
                    throw ValidationError("Attested identity must state the owner and name already recorded for the symbol");
            }
        }
        if (op.axis == GradeAxis::Extent && !op.start && !op.end && found->rva && found->size) {
            value.start = found->extent_start().value;
            value.end = found->extent_end();
        }
    }
    for (auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Grade) continue;
        if (const auto row = std::ranges::find_if(table.rows, matches); row != table.rows.end()) {
            value.id = (*row)[0];
            const auto stored = project_grades(project);
            const auto previous = std::ranges::find(stored, value.id, &Grade::id);
            if (previous != stored.end() && grade_row(*previous) == grade_row(value)) return {};
            *row = grade_row(value);
            return {};
        }
    }
    const auto id = value.id;
    append(project, MetadataKind::Grade, grade_row(value));
    return {{id}, 0};
}

OperationEffect split_claim(Project& project, const SplitClaimOperation& op, const PeImage* image, SplitClaimRange* original)
{
    if (!image || image->sha256() != project.image.sha256 || image->image_base() != project.image.image_base ||
        image->image_size() != project.image.image_size)
        throw ValidationError("Splitting a claim requires the verified original image");
    const auto claims = project_claims(project);
    const auto found = std::ranges::find(claims, op.id, &Claim::id);
    if (found == claims.end()) throw ValidationError("Unknown claim " + op.id);
    const auto& claim = *found;
    if (original) *original = {claim.start.value, claim.end};
    if (op.ranges.empty()) throw ValidationError("A split needs at least one subrange");
    auto ranges = op.ranges;
    std::ranges::sort(ranges, {}, [](const ClaimSelection& range) { return range.start.value; });
    const auto grades = project_grades(project);
    const auto identity = std::ranges::find_if(grades, [&](const Grade& grade) {
        return grade.subject_kind == GradeSubject::Claim && grade.subject == op.id &&
            grade.axis == GradeAxis::Identity && current_identity(grade, claim);
    });
    erase_rows(project, MetadataKind::Claim, [&](const auto& row) { return row[0] == op.id; });
    erase_rows(project, MetadataKind::Grade, [&](const auto& row) { return row[1] == "claim" && row[2] == op.id; });

    OperationEffect effect;
    std::size_t used_ids = 0;
    const auto fragment = [&](std::uint64_t start, std::uint64_t end) {
        if (start == end) return;
        const auto first = std::to_string(start), last = std::to_string(end);
        if (!op.residual_ids.empty() && used_ids >= op.residual_ids.size())
            throw ValidationError("Provide an ID for every residual claim");
        const auto id = op.residual_ids.empty() ? generated_id("claim-fragment", {op.id, first, last})
                                               : op.residual_ids[used_ids++];
        if (id.empty() || id == op.id) throw ValidationError("Residual claims need fresh IDs");
        const auto section = std::ranges::find_if(image->sections(), [&](const auto& s) {
            return start >= s.rva && end <= std::uint64_t{s.rva} + s.virtual_size;
        });
        if (section == image->sections().end()) throw ValidationError("Residual claim is outside the PE section");
        const auto last_backed = std::min(end, std::uint64_t{section->rva} + section->raw_size);
        const bool nonzero = start < last_backed &&
            std::ranges::any_of(image->bytes().subspan(section->raw_offset + start - section->rva, last_backed - start),
                [](auto byte) { return byte != std::byte{}; });
        append(project, MetadataKind::Claim, {id, claim.section, first, last, claim.owner, claim.candidate_owner,
            nonzero ? "nonzero-initialized" : "zero-bss", claim.reason, claim.replica_group, claim.replica_slot});
        effect.created_ids.push_back(id);
        if (identity != grades.end()) {
            auto copy = *identity;
            copy.id = generated_id("grade", {"claim", id, "identity"});
            copy.subject = id;
            append(project, MetadataKind::Grade, grade_row(copy));
            effect.created_ids.push_back(copy.id);
        }
    };

    std::uint64_t cursor = claim.start.value;
    for (const auto& selected : ranges) {
        if (selected.start.value < cursor || selected.end <= selected.start.value || selected.end > claim.end)
            throw ValidationError("Split subranges must be disjoint and inside claim " + op.id + " at RVA "
                + interval(claim.start.value, claim.end));
        fragment(cursor, selected.start.value);
        const auto first = std::to_string(selected.start.value), last = std::to_string(selected.end);
        const auto id = generated_id("claim-origin", {op.id, selected.symbol, first, last});
        append(project, MetadataKind::ClaimOrigin, {id, selected.symbol, op.id, first, last,
            claim.reason, claim.replica_group, claim.replica_slot});
        effect.created_ids.push_back(id);
        cursor = selected.end;
    }
    fragment(cursor, claim.end);
    if (!op.residual_ids.empty() && used_ids != op.residual_ids.size())
        throw ValidationError("Residual ID count does not match the split");
    return effect;
}

void validate_split_symbols(const Project& project, const SplitClaimOperation& op, SplitClaimRange original)
{
    const auto claim = interval(original.start, original.end);
    for (const auto& range : op.ranges) {
        const auto symbol = std::ranges::find(project.symbols, range.symbol, &ProjectSymbol::id);
        if (symbol == project.symbols.end() || !symbol->rva || !symbol->size)
            throw ValidationError("Split symbol " + range.symbol + " needs an address and a size");
        const std::uint64_t start = std::max<std::uint64_t>(symbol->extent_start().value, original.start);
        const std::uint64_t end = std::min<std::uint64_t>(symbol->extent_end(), original.end);
        const auto extent = interval(symbol->extent_start().value, symbol->extent_end());
        if (start >= end)
            throw ValidationError("Split symbol " + range.symbol + " at RVA " + extent + " does not overlap claim " + op.id
                + " at RVA " + claim);
        if (range.start.value != start || range.end != end)
            throw ValidationError("Split symbol " + range.symbol + " at RVA " + extent + " overlaps claim " + op.id + " at RVA "
                + claim + " in " + interval(start, end) + ". Pass that range for the symbol");
    }
}
} // namespace diffzilla::detail
