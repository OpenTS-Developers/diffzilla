#pragma once
#include "diffzilla/diff.hpp"
#include <algorithm>
#include <bit>

namespace diffzilla::diff::mask_detail
{
// Endpoint prefix queries avoid per-byte tables and per-mask rescans. Each side
// visits its captured bytes monotonically, independently of retained UI rows.
class UsageTracker
{
    struct Counts {
        std::uint64_t analyzed = 0, different = 0, unknown = 0;
    };
    struct Event {
        std::uint64_t at;
        std::size_t query;
        bool end;
    };
    std::vector<MaskAssessment> results_;
    std::vector<Counts> starts_;
    std::vector<Event> events_;
    Counts total_;
    std::size_t event_ = 0;
    std::uint64_t position_ = 0;
    static std::uint16_t bits(unsigned size) { return static_cast<std::uint16_t>((std::uint32_t{1} << size) - 1); }
    void answer(const Event& event, const Counts& counts)
    {
        if (!event.end) {
            starts_[event.query] = counts;
            return;
        }
        const auto& start = starts_[event.query];
        auto& result = results_[event.query];
        result.analyzed_bytes = counts.analyzed - start.analyzed;
        result.different_bytes = counts.different - start.different;
        result.unknown_bytes = counts.unknown - start.unknown;
    }

  public:
    UsageTracker(const std::vector<MaskSpan>& spans, const SymbolInput& input, const NativeTaskControl* control)
    {
        results_.reserve(spans.size());
        starts_.resize(spans.size());
        events_.reserve(spans.size() * 2);
        for (std::size_t n = 0; n < spans.size(); ++n) {
            if ((n & 255) == 0)
                detail::task_checkpoint(control);
            const auto span = spans[n];
            if (!span.size || span.offset > input.size || span.size > input.size - span.offset)
                throw ValidationError("Mask assessment range exceeds input geometry");
            results_.push_back({span});
            events_.push_back({span.offset, n, false});
            events_.push_back({span.offset + span.size, n, true});
        }
        std::ranges::sort(events_, {}, &Event::at);
    }
    void observe(std::uint64_t at, unsigned size, std::uint16_t different, std::uint16_t unknown = 0)
    {
        if (events_.empty())
            return;
        if (size > 16 || at < position_)
            throw ValidationError("Mask records must be ordered and within the input ranges");
        while (event_ < events_.size() && events_[event_].at <= at)
            answer(events_[event_++], total_);
        const auto end = at + size;
        while (event_ < events_.size() && events_[event_].at <= end) {
            const auto count = static_cast<unsigned>(events_[event_].at - at);
            const Counts prefix{total_.analyzed + count,
                                total_.different + std::popcount(static_cast<unsigned>(different & bits(count))),
                                total_.unknown + std::popcount(static_cast<unsigned>(unknown & bits(count)))};
            answer(events_[event_++], prefix);
        }
        total_.analyzed += size;
        total_.different += std::popcount(static_cast<unsigned>(different & bits(size)));
        total_.unknown += std::popcount(static_cast<unsigned>(unknown & bits(size)));
        position_ = end;
    }
    std::vector<MaskAssessment> finish(bool complete, const NativeTaskControl* control)
    {
        while (event_ < events_.size())
            answer(events_[event_++], total_);
        for (std::size_t n = 0; n < results_.size(); ++n) {
            if ((n & 255) == 0)
                detail::task_checkpoint(control);
            auto& result = results_[n];
            if (complete && result.analyzed_bytes == result.span.size && !result.unknown_bytes)
                result.state = result.different_bytes ? MaskUseState::Different : MaskUseState::NoDifference;
        }
        return std::move(results_);
    }
};
} // namespace diffzilla::diff::mask_detail
