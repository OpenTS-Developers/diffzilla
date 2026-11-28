#pragma once
#include "diffzilla/diff_records.hpp"
#include <memory>
#include <optional>
#include <string_view>
namespace diffzilla::diff
{
struct ImageSymbolCaptureData;
struct ImageDetailCollectionData;
class ImageCaptureBuilder;
struct ImageSymbolComparison {
    SymbolInput target, base;
    Result result;
    std::optional<DataRecordComparison> records;
    bool record_selected = false;
};
// Owned post-normalization inputs. No path lookup, compiler-output IO or mapping
// edits occur when rendering. The complete allocation remains independently available.
class ImageSymbolCapture
{
  public:
    ImageSymbolCapture() noexcept = default;
    bool valid() const noexcept { return bool(data_); }
    const SymbolInput& target() const;
    const SymbolInput& base() const;
    const CompareOptions& options() const;
    ImageSymbolComparison render(bool full_allocation = false, std::size_t row_limit = 8192,
                                 const NativeTaskControl* = nullptr) const;

  private:
    std::shared_ptr<const ImageSymbolCaptureData> data_;
    explicit ImageSymbolCapture(std::shared_ptr<const ImageSymbolCaptureData> data) : data_(std::move(data)) {}
    friend class ImageCaptureBuilder;
};
// Sparse native symbol-row index. Missing entries never claim to be a different
// row or a freshly loaded comparison. The manifest hash binds its complete
// report or its explicitly partial completed-input progress record.
class ImageDetailCollection
{
  public:
    ImageDetailCollection() noexcept = default;
    bool enabled() const noexcept { return bool(data_); }
    std::size_t size() const noexcept;
    std::size_t retained_bytes() const noexcept;
    std::string_view report_sha256() const noexcept;
    std::optional<ImageSymbolCapture> find(std::size_t native_row) const;

  private:
    std::shared_ptr<const ImageDetailCollectionData> data_;
    explicit ImageDetailCollection(std::shared_ptr<const ImageDetailCollectionData> data) : data_(std::move(data)) {}
    friend class ImageCaptureBuilder;
};
} // namespace diffzilla::diff
