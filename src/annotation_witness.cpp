#include "diffzilla/annotations.hpp"
#include "diffzilla/pe_imports.hpp"
#include "diffzilla/pe_resources.hpp"

#include <algorithm>
#include "json.hpp"

namespace diffzilla::detail {
namespace {
using Json = nlohmann::json;

bool valid_tuple(const Json& key, std::initializer_list<Json::value_t> types)
{
    if (!key.is_array() || key.size() != types.size()) return false;
    return std::ranges::equal(key, types, [](const Json& value, Json::value_t type) { return value.type() == type; });
}

bool allocation_matches(const Project& project, const Grade& grade, const Json& key)
{
    const auto& id = key[0].get_ref<const std::string&>();
    const auto& source = key[1].get_ref<const std::string&>();
    const auto& hash = key[2].get_ref<const std::string&>();
    const auto record = key[3].get<std::uint64_t>();
    const auto found = std::ranges::find(project.contributions, id, &Contribution::id);
    if (found == project.contributions.end() || !record ||
        found->provenance != source + ":" + std::to_string(record) ||
        grade.start != found->rva.value || grade.end != found->rva.value + found->size)
        return false;
    if (!grade.asserted_owner.empty() && grade.asserted_owner != "module:" + found->module_id) {
        const auto unit = std::ranges::find_if(project.comparison_units, [&](const auto& u) {
            return grade.asserted_owner == "unit:" + u.id && found->module_id == u.module_id;
        });
        if (unit == project.comparison_units.end() || !comparison_unit_owns_layout(project, *unit)) return false;
    }
    for (const auto& table : project.extra_tables)
        if (metadata_kind(table.path) == MetadataKind::Source)
            for (const auto& row : table.rows)
                if (row.size() == 4 && row[0] == source && row[2] == hash) return true;
    return false;
}

bool pe_records_available(const PeImage& image, const Json& kind)
{
    if (kind == "resource") {
        const auto state = inspect_pe_resources(image).state();
        return state == PeResourceState::Complete || state == PeResourceState::NotPresent;
    }
    const auto imports = inspect_pe_imports(image);
    const auto available = [](PeImportState state) {
        return state == PeImportState::Complete || state == PeImportState::NotPresent;
    };
    return available(imports.normal().state) && available(imports.delay().state) && available(imports.bound().state);
}

bool reference_matches(const Project& project, const Json& key)
{
    const auto& id = key[0].get_ref<const std::string&>();
    const auto found = std::ranges::find(project.references, id, &ProjectReference::id);
    if (found == project.references.end() || found->state != ReferenceState::Accepted) return false;
    return key[1] == found->source.value && found->observed_target && key[2] == found->observed_target->value &&
        key[3] == found->target_id && key[4] == found->addend;
}
} // namespace

WitnessHint grade_witness_hint(const Project& project, const Grade& grade, const PeImage* image,
                               const std::vector<PeWitnessRecord>* prepared)
{
    if (grade.witness_kind.empty()) return WitnessHint::None;
    const auto key = Json::parse(grade.witness_key, nullptr, false);
    using Type = Json::value_t;
    bool matches = false, upgrade = true;
    if (grade.witness_kind == "retained-allocation" && grade.axis == GradeAxis::Extent &&
        valid_tuple(key, {Type::string, Type::string, Type::string, Type::number_unsigned})) {
        matches = allocation_matches(project, grade, key);
    } else if (grade.witness_kind == "pe-record" && grade.axis == GradeAxis::Extent && grade.asserted_owner.empty() &&
               valid_tuple(key, {Type::string, Type::number_unsigned, Type::number_unsigned})) {
        if (!image || image->sha256() != project.image.sha256 || image->image_base() != project.image.image_base ||
            image->image_size() != project.image.image_size) return WitnessHint::None;
        if (key[0] != "import" && key[0] != "resource") return WitnessHint::None;
        const auto records = prepared ? std::vector<PeWitnessRecord>{} : pe_witness_records(*image);
        matches = std::ranges::any_of(prepared ? *prepared : records, [&](const auto& record) {
            return key[0].get_ref<const std::string&>() == record.kind && key[1] == record.start && key[2] == record.end &&
                grade.start == record.start && grade.end == record.end;
        });
        if (!matches && grade.value == EvidenceGrade::Attested && !pe_records_available(*image, key[0]))
            return WitnessHint::None;
    } else if (grade.witness_kind == "original-reference" && key.is_array() && key.size() == 5 &&
               key[0].is_string() && key[1].is_number_unsigned() && key[2].is_number_unsigned() &&
               key[3].is_string() && key[4].is_number_integer()) {
        matches = reference_matches(project, key);
        upgrade = false;
    } else {
        return WitnessHint::None;
    }
    if (grade.value == EvidenceGrade::Attested && !matches) return WitnessHint::WitnessLost;
    if (grade.value == EvidenceGrade::Inferred && upgrade && matches) return WitnessHint::UpgradeAvailable;
    return WitnessHint::None;
}
} // namespace diffzilla::detail
