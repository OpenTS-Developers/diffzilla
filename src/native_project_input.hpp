#pragma once
#include "diffzilla/project.hpp"
#include <utility>

namespace diffzilla::detail {
struct ProjectLoaderAccess;
struct ProjectReadAccess;
// Only the file loader can create this carrier, after full validation. The
// parsed Project has never escaped, so consuming its mutable buffers is safe.
class ParsedProjectInput {
    Project project_;
    explicit ParsedProjectInput(Project project) : project_(std::move(project)) {}
    friend struct ProjectLoaderAccess;
    friend struct ProjectReadAccess;
public:
    ParsedProjectInput(ParsedProjectInput&&) = default;
    ParsedProjectInput(const ParsedProjectInput&) = delete;
};
}
