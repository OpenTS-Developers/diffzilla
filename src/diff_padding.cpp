#include "diffzilla/diff_padding.hpp"
#include "diff_padding_detail.hpp"
#include "diff_storage_ranges.hpp"
#include <algorithm>

namespace diffzilla::diff
{
std::string_view padding_policy_name(PaddingPolicy policy)
{
    switch (policy) {
    case PaddingPolicy::Ignore:
        return "ignore";
    case PaddingPolicy::Report:
        return "report";
    case PaddingPolicy::Objdiff:
        return "objdiff";
    }
    throw ValidationError("Invalid padding policy");
}
PaddingPolicy parse_padding_policy(std::string_view name)
{
    if (name == "ignore")
        return PaddingPolicy::Ignore;
    if (name == "report")
        return PaddingPolicy::Report;
    if (name == "objdiff")
        return PaddingPolicy::Objdiff;
    throw ValidationError("Padding policy must be ignore, report or objdiff");
}
namespace
{
void need(bool yes, const char* why)
{
    if (!yes)
        throw ValidationError(std::string("Padding analysis: ") + why);
}
struct Side {
    std::vector<StorageRange> ranges;
    bool data = false;
};
Side admit(const SymbolInput& input, const NativeTaskControl* control)
{
    need(static_cast<unsigned>(input.storage) <= static_cast<unsigned>(Storage::Metadata), "invalid storage kind");
    need(valid_extent_source(input.extent_source), "invalid extent source");
    need(input.bytes.size() <= 64 * 1024 * 1024 && input.references.size() <= 100000 &&
             input.storage_ranges.size() <= 65536,
         "input budget exceeded");
    need(input.storage_ranges.empty() || input.storage == Storage::Code,
         "declared inline storage requires a code owner");
    Side side;
    side.ranges = storage_detail::validated_storage_ranges(input, control);
    side.data = input.storage == Storage::Data || input.storage == Storage::ReadOnlyData;
    if (input.storage == Storage::Code && !side.ranges.empty()) {
        std::uint64_t end = 0;
        side.data = true;
        for (const auto& range : side.ranges) {
            if (range.kind != StorageRangeKind::Data || range.offset != end) {
                side.data = false;
                break;
            }
            end += range.size;
        }
        side.data = side.data && end == input.size;
    }
    return side;
}
std::uint64_t nonzero(const SymbolInput& input, MaskSpan span, const NativeTaskControl* control)
{
    std::uint64_t count = 0;
    for (std::uint64_t at = span.offset; at < span.offset + span.size; ++at) {
        if ((at & 4095) == 0)
            detail::task_checkpoint(control);
        count += input.bytes[static_cast<std::size_t>(at)] != std::byte{0};
    }
    return count;
}
PaddingEvidence established(const SymbolInput& input, const Side& side, const NativeTaskControl* control)
{
    PaddingEvidence result;
    for (const auto& range : side.ranges) {
        detail::task_checkpoint(control);
        if (range.kind != StorageRangeKind::Padding)
            continue;
        result.established.push_back({range.offset, range.size});
        result.established_bytes += range.size;
        const auto end = std::min<std::uint64_t>(std::uint64_t(range.offset) + range.size, input.bytes.size());
        if (end > range.offset) {
            const MaskSpan backed{range.offset, end - range.offset};
            result.established_initialized_bytes += backed.size;
            result.established_nonzero_bytes += nonzero(input, backed, control);
        }
    }
    return result;
}
void tail(PaddingEvidence& result, const SymbolInput& input, const SymbolInput& other, const NativeTaskControl* control)
{
    // An inferred size on the other side already reaches its next symbol, so what's past it is past that symbol too.
    // A size nobody knows the source of says nothing.
    if (stated_extent(input.extent_source) || other.extent_source == ExtentSource::Unknown || !other.size || input.size <= other.size)
        return;
    const MaskSpan range{other.size, input.size - other.size};
    result.unconfirmed_tail = range;
    result.unconfirmed_tail_backed = input.bytes.size() == input.size;
    for (const auto& field : input.references) {
        detail::task_checkpoint(control);
        // Rejected fields are deliberate numeric mapping knowledge. They also
        // prevent a zero run from being called probable padding.
        const auto begin = std::uint64_t(field.offset);
        const auto width = std::uint64_t(std::max<unsigned>(field.width, 1));
        if (!field.width || begin > input.size || width > input.size - std::min(begin, input.size))
            result.unconfirmed_tail_fields_uncertain = true;
        if (begin < range.offset + range.size && begin + width > range.offset)
            result.unconfirmed_tail_has_fields = true;
    }
    if (result.unconfirmed_tail_backed)
        result.unconfirmed_tail_nonzero_bytes = nonzero(input, range, control);
    if (result.unconfirmed_tail_backed && other.bytes.size() == other.size && !result.unconfirmed_tail_nonzero_bytes &&
        !result.unconfirmed_tail_has_fields && !result.unconfirmed_tail_fields_uncertain && input.diagnostics.empty() &&
        other.diagnostics.empty())
        result.probable_zero_tail = range;
}
} // namespace
PaddingAnalysis analyze_padding(const SymbolInput& target, const SymbolInput& base, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto left = admit(target, control), right = admit(base, control);
    PaddingAnalysis result;
    result.target = established(target, left, control);
    result.base = established(base, right, control);
    result.paired_data_scope = left.data && right.data;
    if (result.paired_data_scope) {
        tail(result.target, target, base, control);
        // The mirrored observation is retained for inspection. The planned
        // default target-tail policy must not silently exclude rebuilt tails.
        tail(result.base, base, target, control);
    }
    // All borrowed geometry/bytes have been consumed. A callback can replace
    // either caller input without changing the owned observation.
    detail::task_progress(control, "diff-padding", 1, 1);
    return result;
}
namespace {
std::string format_padding_evidence(const PaddingAnalysis& analysis, std::string_view original_label)
{
    std::string text;
    const auto side = [&](const PaddingEvidence& evidence, std::string_view name) {
        if (evidence.established.empty() && !evidence.unconfirmed_tail)
            return;
        if (!text.empty())
            text += "; ";
        text += name;
        if (evidence.established_bytes) {
            if (!name.empty()) text += ": ";
            text += std::to_string(evidence.established_bytes) + " B declared padding (" +
                    std::to_string(evidence.established_initialized_bytes) + " initialized)";
        }
        if (evidence.unconfirmed_tail) {
            if (evidence.established_bytes) text += "; ";
            else if (!name.empty()) text += ": ";
            text += std::to_string(evidence.unconfirmed_tail->size) +
                    (evidence.probable_zero_tail ? " B probable zero tail" : " B unconfirmed tail");
            text += " at offset " + std::to_string(evidence.unconfirmed_tail->offset);
            text += "; extent is still unconfirmed";
            if (!evidence.unconfirmed_tail_backed)
                text += "; backing unavailable";
            if (evidence.unconfirmed_tail_has_fields)
                text += "; mapping fields touch tail";
            if (evidence.unconfirmed_tail_fields_uncertain)
                text += "; field geometry unavailable";
        }
    };
    side(analysis.target, original_label);
    side(analysis.base, "Rebuilt");
    return text;
}
} // namespace
std::string format_padding_analysis(const PaddingAnalysis& analysis)
{
    return format_padding_evidence(analysis, "Target");
}
ComparisonAnnotation padding_annotation(const PaddingAnalysis& analysis)
{
    if (analysis.target.established_bytes || analysis.target.unconfirmed_tail)
        return {format_padding_evidence(analysis, {}), ComparisonAnnotation::Side::Original};
    return {format_padding_analysis(analysis)};
}
} // namespace diffzilla::diff
