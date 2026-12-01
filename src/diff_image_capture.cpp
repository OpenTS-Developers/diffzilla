#include "diff_shared_input_limit.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_input_charge.hpp"
#include "diffzilla/image.hpp"
#include <algorithm>
#include <map>
#include <utility>
namespace diffzilla::diff
{
struct ImageSymbolCaptureData {
    std::optional<SymbolInput> target, base;
    std::optional<DataRecordPair> records;
    std::shared_ptr<const CompareOptions> options;
    std::size_t retained = 0;
    const SymbolInput& left() const { return records ? records->target().allocation() : *target; }
    const SymbolInput& right() const { return records ? records->base().allocation() : *base; }
};
struct ImageDetailCollectionData {
    std::map<std::size_t, ImageSymbolCapture> symbols;
    std::shared_ptr<const CompareOptions> options;
    std::string report_hash;
    std::size_t retained = 0;
};
using Charge = ImageInputCharge;
const SymbolInput& ImageSymbolCapture::target() const
{
    if (!data_)
        throw ValidationError("The comparison has no record for this symbol");
    return data_->left();
}
const SymbolInput& ImageSymbolCapture::base() const
{
    if (!data_)
        throw ValidationError("The comparison has no record for this symbol");
    return data_->right();
}
const CompareOptions& ImageSymbolCapture::options() const
{
    if (!data_)
        throw ValidationError("The comparison has no record for this symbol");
    return *data_->options;
}
ImageSymbolComparison ImageSymbolCapture::render(bool full_allocation, std::size_t row_limit,
                                                 const NativeTaskControl* control) const
{
    const auto captured = data_; // Retain before any caller callback can clear its handle.
    if (!captured)
        throw ValidationError("The comparison has no record for this symbol");
    if (row_limit > 100000)
        throw ValidationError("Image comparison row limit exceeds 100000");
    detail::task_progress(control, "image-symbol-captured", 1, 1);
    auto options = *captured->options;
    options.row_limit = row_limit;
    ImageSymbolComparison view;
    if (captured->records) {
        view.records.emplace(compare_data_record_pair(*captured->records, options, control));
        view.record_selected = !full_allocation && captured->records->record_view_available();
        if (view.record_selected) {
            view.target = captured->records->target().record_input(control);
            view.base = captured->records->base().record_input(control);
            view.result = view.records->record;
        } else {
            view.target = captured->left();
            view.base = captured->right();
            view.result = view.records->allocation;
        }
    } else {
        view.target = captured->left();
        view.base = captured->right();
        view.result = compare(view.target, view.base, options, control);
    }
    detail::task_checkpoint(control);
    return view;
}
std::size_t ImageDetailCollection::size() const noexcept { return data_ ? data_->symbols.size() : 0; }
std::size_t ImageDetailCollection::retained_bytes() const noexcept { return data_ ? data_->retained : 0; }
std::string_view ImageDetailCollection::report_sha256() const noexcept
{
    return data_ ? std::string_view(data_->report_hash) : std::string_view{};
}
std::optional<ImageSymbolCapture> ImageDetailCollection::find(std::size_t row) const
{
    if (!data_)
        return {};
    const auto at = data_->symbols.find(row);
    return at == data_->symbols.end() ? std::optional<ImageSymbolCapture>{} : at->second;
}
ImageCaptureBuilder::ImageCaptureBuilder(std::size_t limit, const CompareOptions& options) : limit_(limit)
{
    if (!limit)
        return;
    if (limit < 4096 || limit > 512 * 1024 * 1024)
        throw ValidationError("Image detail budget must be 0 or 4096..536870912 bytes");
    Charge charge{limit};
    if (!charge.add(sizeof(ImageDetailCollectionData)) || !charge.options(options))
        throw ValidationError("Image detail settings exceed the input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    data_ = std::make_shared<ImageDetailCollectionData>();
    data_->options = std::make_shared<const CompareOptions>(options);
    data_->retained = charge.used;
}
void ImageCaptureBuilder::add(std::size_t row, SymbolInput&& target, SymbolInput&& base,
                              const std::optional<DataRecordPair>& records, const CompareOptions* resolved_options)
{
    if (!data_)
        return;
    Charge charge{limit_ - data_->retained};
    // Map/control blocks, allocator overhead and scope metadata get a fixed
    // conservative charge in addition to every retained dynamic payload.
    if (!charge.add(sizeof(ImageSymbolCaptureData) + sizeof(ImageSymbolCapture) + sizeof(std::size_t) + 1024))
        return;
    const auto& left = records ? records->target().allocation() : target;
    const auto& right = records ? records->base().allocation() : base;
    if (!charge.input(left) || !charge.input(right))
        return;
    if (records)
        for (const auto* scope : {&records->target(), &records->base()})
            if (!charge.add(1024 + 2 * (scope->profile().size() + scope->explanation().size())))
                return;
    if (resolved_options && !charge.options(*resolved_options))
        return;
    auto captured = std::make_shared<ImageSymbolCaptureData>();
    captured->options = resolved_options ? std::make_shared<const CompareOptions>(*resolved_options) : data_->options;
    if (records)
        captured->records = records;
    else {
        captured->target = std::move(target);
        captured->base = std::move(base);
    }
    captured->retained = charge.used;
    const auto [at, inserted] = data_->symbols.emplace(row, ImageSymbolCapture{std::move(captured)});
    (void)at;
    if (!inserted)
        throw ValidationError("Duplicate recorded image row index");
    data_->retained += charge.used;
}
void ImageCaptureBuilder::remove(std::size_t row) noexcept
{
    if (!data_)
        return;
    const auto at = data_->symbols.find(row);
    if (at == data_->symbols.end())
        return;
    data_->retained -= std::min(data_->retained, at->second.data_ ? at->second.data_->retained : 0);
    data_->symbols.erase(at);
}
void ImageCaptureBuilder::reorder(std::span<const std::size_t> new_to_old)
{
    if (!data_)
        return;
    if (new_to_old.size() > 200000)
        throw ValidationError("Too many entries in the image row order");
    std::vector<bool> seen(new_to_old.size());
    for (const auto old : new_to_old) {
        if (old >= seen.size() || seen[old])
            throw ValidationError("Invalid image row order");
        seen[old] = true;
    }
    if (!data_->symbols.empty() && data_->symbols.rbegin()->first >= seen.size())
        throw ValidationError("The image row is outside the listed order");
    // Construct the only potentially allocating map state before extraction.
    // Numeric comparison and node transfer do not allocate or call clients.
    std::map<std::size_t, ImageSymbolCapture> reordered;
    for (std::size_t row = 0; row < new_to_old.size(); ++row) {
        auto node = data_->symbols.extract(new_to_old[row]);
        if (node.empty())
            continue;
        node.key() = row;
        reordered.insert(std::move(node));
    }
    data_->symbols.swap(reordered);
}
ImageDetailCollection ImageCaptureBuilder::snapshot(std::size_t begin, std::size_t end, std::string_view manifest,
                                                    const NativeTaskControl* control) const
{
    detail::task_checkpoint(control);
    if (begin > end || end > 200000)
        throw ValidationError("Invalid image input range");
    if (!data_)
        return {};
    Charge charge{limit_ + 64 * 1024 * 1024};
    if (!charge.add(sizeof(ImageDetailCollectionData) + 512) || !charge.options(*data_->options))
        throw ExportLimitError("Image input snapshot settings exceed their budget");
    for (auto at = data_->symbols.lower_bound(begin); at != data_->symbols.end() && at->first < end; ++at) {
        detail::task_checkpoint(control);
        if (!charge.add(at->second.data_->retained + 256))
            throw ExportLimitError("Image input snapshot exceeds its retention budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    }
    // Charge both retained immutable payloads and the new sparse map before
    // allocating any snapshot state. Sharing does not understate ownership.
    auto result = std::make_shared<ImageDetailCollectionData>();
    result->options = data_->options;
    result->retained = charge.used;
    for (auto at = data_->symbols.lower_bound(begin); at != data_->symbols.end() && at->first < end; ++at) {
        detail::task_checkpoint(control);
        result->symbols.emplace(at->first - begin, at->second);
    }
    result->report_hash = sha256(manifest);
    return ImageDetailCollection{std::move(result)};
}
ImageDetailCollection ImageCaptureBuilder::rebind(const ImageDetailCollection& source, std::string_view manifest,
                                                  std::size_t limit, const NativeTaskControl* control)
{
    const auto data = source.data_;
    detail::task_checkpoint(control);
    if (!data)
        return {};
    if (limit < 4096 || limit > 576 * 1024 * 1024 || data->retained > limit)
        throw ExportLimitError("Updating the image details exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    auto result = std::make_shared<ImageDetailCollectionData>();
    result->options = data->options;
    result->retained = data->retained;
    result->report_hash = sha256(manifest);
    for (const auto& [row, value] : data->symbols) {
        detail::task_checkpoint(control);
        result->symbols.emplace(row, value);
    }
    return ImageDetailCollection{std::move(result)};
}
ImageDetailCollection ImageCaptureBuilder::finish(std::string_view json)
{
    if (!data_)
        return {};
    data_->report_hash = sha256(json);
    return ImageDetailCollection{std::exchange(data_, {})};
}
} // namespace diffzilla::diff
