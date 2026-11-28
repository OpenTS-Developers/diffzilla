#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_link_layout.hpp"
#include <algorithm>
namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* problem)
{
    if (!value)
        throw ValidationError(std::string("Linked layout: ") + problem);
}
bool confirmed(ExtentSource source)
{
    need(valid_extent_source(source), "invalid extent source");
    // A common record declares a size, and the linker decides the one it gets.
    return source != ExtentSource::CommonDeclaration && stated_extent(source);
}
void validate(const LinkedLayoutLocation& location)
{
    confirmed(location.extent_source);
    constexpr auto end = std::uint64_t{1} << 32;
    need(!location.size || *location.size <= end, "declared size exceeds the PE32 address space");
    need(!location.size || !confirmed(location.extent_source) || *location.size <= end - location.rva.value_or(0),
         "The confirmed size runs past the PE32 address space");
}
} // namespace
LinkedLayoutReport compare_linked_layout(std::span<const LinkedLayoutSample> samples, LinkedLayoutLimits limits,
                                         const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    need(limits.samples && limits.retained_bytes && limits.work, "invalid limits");
    if (samples.size() > limits.samples || limits.retained_bytes < 2048 ||
        samples.size() > (limits.retained_bytes - 2048) / (sizeof(LinkedLayoutRow) + 4 * sizeof(std::size_t) + 64))
        throw ExportLimitError("Linked layout input or working retention limit reached" DIFFZILLA_SHARED_INPUT_LIMIT);
    LinkedLayoutReport report;
    report.rows.reserve(samples.size());
    for (const auto& sample : samples) {
        detail::task_checkpoint(control);
        validate(sample.target);
        validate(sample.base);
        LinkedLayoutRow row;
        row.observed = sample;
        if (sample.paired) {
            if (sample.target.rva && sample.base.rva)
                row.rva_delta = std::int64_t{*sample.base.rva} - *sample.target.rva;
            if (sample.target.size && sample.base.size) {
                row.declared_size_delta =
                    static_cast<std::int64_t>(*sample.base.size) - static_cast<std::int64_t>(*sample.target.size);
                if (confirmed(sample.target.extent_source) && confirmed(sample.base.extent_source))
                    row.size_equal = *sample.target.size == *sample.base.size;
            }
        }
        report.rows.push_back(std::move(row));
    }
    detail::task_progress(control, "linked-layout-owned", report.rows.size(), report.rows.size());
    std::size_t work = 0;
    const auto charge = [&] {
        if (work == limits.work)
            throw ExportLimitError("Linked layout work limit reached");
        if (!(work++ & 1023))
            detail::task_checkpoint(control);
    };
    std::vector<std::size_t> order;
    order.reserve(report.rows.size());
    for (std::size_t n = 0; n < report.rows.size(); ++n) {
        charge();
        if (report.rows[n].rva_delta) {
            order.push_back(n);
            report.rows[n].order_inverted = report.rows[n].start_ties_changed = false;
        }
    }
    report.compared_order_rows = order.size();
    const auto address = [&](std::size_t n, bool base) {
        const auto& sample = report.rows[n].observed;
        return *(base ? sample.base.rva : sample.target.rva);
    };
    // Work on complete equal-start groups, so a physical alias cannot create a
    // strict inversion. A different tie partition remains a separate finding.
    for (const bool base : {false, true}) {
        std::sort(order.begin(), order.end(), [&](auto a, auto b) {
            charge();
            return address(a, base) < address(b, base);
        });
        std::optional<std::uint32_t> previous_max;
        std::size_t rank = 0;
        for (std::size_t at = 0; at < order.size(); ++rank) {
            auto end = at + 1;
            while (end < order.size() && address(order[at], base) == address(order[end], base)) {
                charge();
                ++end;
            }
            auto low = address(order[at], !base), high = low;
            for (auto n = at; n < end; ++n) {
                charge();
                auto& row = report.rows[order[n]];
                (base ? row.base_start_group : row.target_start_group) = rank;
                const auto other = address(order[n], !base);
                low = std::min(low, other);
                high = std::max(high, other);
                if (!base && previous_max && *previous_max > other)
                    row.order_inverted = true;
            }
            if (low != high)
                for (auto n = at; n < end; ++n) {
                    charge();
                    report.rows[order[n]].start_ties_changed = true;
                }
            if (!base)
                previous_max = previous_max ? std::max(*previous_max, high) : high;
            at = end;
        }
        if (!base) {
            std::optional<std::uint32_t> following_min;
            for (auto end = order.size(); end;) {
                auto at = end - 1;
                while (at && address(order[at - 1], false) == address(order[end - 1], false)) {
                    charge();
                    --at;
                }
                auto low = address(order[at], true);
                for (auto n = at; n < end; ++n) {
                    charge();
                    const auto other = address(order[n], true);
                    if (following_min && *following_min < other)
                        report.rows[order[n]].order_inverted = true;
                    low = std::min(low, other);
                }
                following_min = following_min ? std::min(*following_min, low) : low;
                end = at;
            }
        }
    }
    for (const auto& row : report.rows) {
        charge();
        report.inverted_rows += row.order_inverted.value_or(false);
        report.ties_changed_rows += row.start_ties_changed.value_or(false);
    }
    detail::task_progress(control, "linked-layout-ready", report.rows.size(), report.rows.size());
    return report;
}
} // namespace diffzilla::diff
