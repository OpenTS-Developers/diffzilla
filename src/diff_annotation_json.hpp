#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff {
template<class Json>
Json annotations_json(std::span<const ComparisonAnnotation> annotations)
{
    auto out = Json::array();
    for (const auto& annotation : annotations)
        out.push_back(annotation_text(annotation));
    return out;
}
} // namespace diffzilla::diff
