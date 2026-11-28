#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla {

enum class MetadataKind { Source, Alias, Evidence, Range };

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
