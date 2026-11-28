#pragma once

#include "diffzilla/diff_settings.hpp"

namespace diffzilla::detail {

DiffConfiguration scoped_scoring_settings(const DiffConfiguration&, DiffConfiguration::Files decisions,
    std::span<const StableId> unit_keys, const NativeTaskControl* control);

}
