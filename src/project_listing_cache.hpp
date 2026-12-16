#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "project_read_access.hpp"
#include <memory>
#include <mutex>
#include <string>

namespace diffzilla::diff
{
struct ProjectListingCache {
    struct Owned {
        std::shared_ptr<const PeImage> image;
        std::unique_ptr<const Listing> listing;
    };
    std::mutex mutex;
    std::string key;
    detail::ProjectReadAccess::WeakSource source;
    std::shared_ptr<const Listing> listing;
};

// Returns a listing whose image remains alive as long as any copy of the listing exists.
std::shared_ptr<const Listing> project_listing(ProjectListingCache& cache, const ProjectReadView& model,
                                               const PeImage& image,
                                               std::shared_ptr<const PeImage> source_image = {});
}
