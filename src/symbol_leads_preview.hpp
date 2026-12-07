#pragma once

#include "diffzilla/project.hpp"
#include "json.hpp"

namespace diffzilla::detail {

nlohmann::json preview_symbol_leads(const Project&, const PeImage&, const std::filesystem::path& object_root = {});
nlohmann::json verify_symbol_leads_plan(const Project&, const PeImage&, const nlohmann::json& plan);

} // namespace diffzilla::detail
