#pragma once
#include "diff_name_proposals.hpp"
#include "json.hpp"
namespace diffzilla::diff {
nlohmann::json name_proposals_json(const NameProposalPlan&);
}
