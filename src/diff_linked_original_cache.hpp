#pragma once
#include "diff_project.hpp"
#include "diff_report_project.hpp"
#include "project_read_access.hpp"
#include "switch_storage_v2.hpp"
#include <map>
#include <memory>
#include <mutex>
#include <optional>
namespace diffzilla::diff
{
// The contents of a LinkedOriginalCache. Each entry is a complete, successful read; a read that
// fails is made again by every report.
struct LinkedOriginalCacheData {
    struct Capture {
        SymbolInput input;
        ProjectSymbolBounds observed;
    };
    std::mutex in_use;
    std::optional<ProjectReadView> model;
    std::shared_ptr<const PeImage> image; // the storage reads refer to this copy
    std::size_t byte_limit = 0, reference_limit = 0;
    std::optional<detail::FunctionStorageReads> storage;
    std::map<std::string, Capture, std::less<>> captures; // unit ID, NUL, selector
    std::map<StableId, std::optional<StableId>, std::less<>> view_owners;
    std::size_t retained = 0;
    static constexpr std::size_t retained_limit = 512u * 1024 * 1024;
    void clear()
    {
        model.reset();
        storage.reset();
        image.reset();
        captures.clear();
        view_owners.clear();
        retained = 0;
    }
    // Empties the cache unless it was filled from this revision, image and capture limits.
    void admit(const ProjectReadView& revision, const PeImage& original, std::size_t bytes, std::size_t references,
               const NativeTaskControl* control)
    {
        if (model && detail::ProjectReadAccess::same_source(*model, revision) && image &&
            image->sha256() == original.sha256() && image->image_base() == original.image_base() &&
            image->image_size() == original.image_size() && byte_limit == bytes && reference_limit == references)
            return;
        clear();
        image = std::make_shared<const PeImage>(original);
        storage.emplace(revision, *image, control);
        model = revision;
        byte_limit = bytes;
        reference_limit = references;
    }
};
struct LinkedOriginalCacheAccess {
    static LinkedOriginalCacheData& data(LinkedOriginalCache& cache) { return *cache.data_; }
};
} // namespace diffzilla::diff
