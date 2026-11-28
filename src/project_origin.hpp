#pragma once
#include "diffzilla/project_origin.hpp"

namespace diffzilla::detail {
// Only for freshly read/serialized private maps with no escaped mutable aliases.
// Public inputs must use ProjectOriginFiles' sealing copy instead.
struct ProjectOriginFilesAccess {
    static ProjectOriginFiles adopt(ProjectOriginFiles::Map values)
    {
        if (values.empty()) return {};
        return ProjectOriginFiles(std::make_shared<const ProjectOriginFiles::Map>(std::move(values)));
    }
};
}
