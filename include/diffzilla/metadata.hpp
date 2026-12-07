#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla {

enum class MetadataKind { Source, Alias, Evidence, Range, Claim, ClaimGroup, Grade, ClaimOrigin };
inline constexpr MetadataKind annotation_kinds[]{MetadataKind::Claim, MetadataKind::ClaimGroup,
    MetadataKind::Grade, MetadataKind::ClaimOrigin};
inline constexpr auto annotation_feature = "claims-and-grades";
inline constexpr auto annotation_marker = "claims_and_grades_version";
bool annotation_table(std::string_view path);

struct MetadataSchema {
    std::string_view family;
    std::vector<std::string> header;
    std::string_view default_path;
};

const MetadataSchema& metadata_schema(MetadataKind kind);
std::optional<MetadataKind> metadata_kind(std::string_view path);
void validate_metadata_text(std::string_view text);
void validate_metadata_row(MetadataKind kind, const std::vector<std::string>& row);

} // namespace diffzilla
