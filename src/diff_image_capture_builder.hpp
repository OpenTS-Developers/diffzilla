#pragma once
#include "diff_image_capture.hpp"
namespace diffzilla::diff
{
// Private producer. All charges precede allocation/moves; sealing drops the
// mutable handle. A budget omission changes presentation availability only.
class ImageCaptureBuilder
{
  public:
    ImageCaptureBuilder(std::size_t byte_limit, const CompareOptions&);
    ImageCaptureBuilder(const ImageCaptureBuilder&) = delete;
    ImageCaptureBuilder& operator=(const ImageCaptureBuilder&) = delete;
    // A non-null options argument is sealed for this row. Masks use allocation
    // coordinates and are sliced independently when a record view is rendered.
    void add(std::size_t native_row, SymbolInput&& target, SymbolInput&& base, const std::optional<DataRecordPair>&,
             const CompareOptions* resolved_options = nullptr);
    // Drops a row's capture when the row no longer stands for that comparison.
    void remove(std::size_t native_row) noexcept;
    // Canonical output order after priority-ordered analysis. Moves map nodes.
    void reorder(std::span<const std::size_t> new_to_old);
    // Release optional captures without changing the report.
    void discard() noexcept { data_.reset(); }
    // Copy immutable handles for a definition prefix or completed input; no payload recapture and
    // no mutation of the producer. Coordinates become local to [begin,end).
    ImageDetailCollection snapshot(std::size_t begin, std::size_t end, std::string_view manifest,
                                   const NativeTaskControl* = nullptr) const;
    static ImageDetailCollection rebind(const ImageDetailCollection&, std::string_view manifest, std::size_t byte_limit,
                                        const NativeTaskControl* = nullptr);
    ImageDetailCollection finish(std::string_view report_json);

  private:
    std::shared_ptr<ImageDetailCollectionData> data_;
    std::size_t limit_ = 0;
};
} // namespace diffzilla::diff
