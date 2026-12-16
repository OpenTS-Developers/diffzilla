#pragma once
#include "project_read_access.hpp"
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>

namespace diffzilla::diff
{
struct ImageOrderModelData;
struct ImageFiguresModelData;
struct NumberedLinkContext;

// Finish-report parts that read only the mapping and the original image, so a rebuilt object does not change them.
// One entry: a run reads it when its key and its mapping rows are the same, and replaces it when they are not.
// The parts point into the mapping's rows. The weak source proves those rows are the same, and still alive.
struct ProjectFinishCache {
    struct Entry {
        // Model, mapping, configuration, toolchain and image.
        std::string key;
        detail::ProjectReadAccess::WeakSource source;
        // The members that policies leave out, which order and figures skip.
        std::string exclusions;
        std::shared_ptr<const ImageOrderModelData> order;
        std::shared_ptr<const ImageFiguresModelData> figures;
        // Figures for the whole project also read the image's import slots.
        bool figures_import_slots = false;
        std::shared_ptr<const NumberedLinkContext> numbered;
        std::size_t bytes = 0;
    };
    std::mutex mutex;
    Entry entry;
};
}
