#pragma once
#include "diff_mask_json.hpp"
#include "diff_report_capture.hpp"
#include <set>
#include <tuple>
#include <limits>
#include <iterator>

namespace diffzilla::diff::report_detail
{
class MaskRegistry
{
    struct Status {
        bool different = false, unknown = false, here = false, whole = false;
        std::set<MaskResolutionState> coordinates;
    };
    struct Own {
        std::string space;
        ReportRange range;
        unsigned side, kind;
    };
    DiffConfiguration configuration_;
    std::string image_;
    bool enabled_;
    std::map<StableId, Status> status_;
    std::map<std::string_view, std::vector<const DiffMask*>, std::less<>> masks_by_unit_;
    using OwnKey = std::tuple<unsigned, unsigned, std::string>;
    std::map<OwnKey, std::map<std::uint64_t, std::uint64_t>> own_;
    void add_own(Own own)
    {
        if (!own.range.size) return;
        if (own.range.size > UINT64_MAX - own.range.start)
            throw ValidationError("Report mask coverage range overflows");
        auto begin = own.range.start, end = begin + own.range.size;
        auto& ranges = own_[{own.side, own.kind, own.space}];
        const auto cost = own.space.size() + sizeof(Own);
        auto at = ranges.upper_bound(begin);
        if (at != ranges.begin()) {
            auto previous = std::prev(at);
            if (previous->second >= end) return;
            if (previous->second >= begin) at = previous;
        }
        while (at != ranges.end() && at->first <= end) {
            begin = std::min(begin, at->first);
            end = std::max(end, at->second);
            at = ranges.erase(at);
            retained_ -= cost;
        }
        ranges.emplace(begin, end);
        retained_ += cost;
    }
    std::size_t visits_ = 0, retained_ = 0;

  public:
    MaskRegistry(DiffConfiguration cfg, std::string image, std::optional<bool> enabled)
        : configuration_(std::move(cfg)), image_(std::move(image)),
          enabled_(enabled.value_or(configuration_.mask_policy().enabled))
    {
        for (const auto& mask : configuration_.masks()) {
            status_.emplace(mask.id, Status{});
            masks_by_unit_[mask.unit].push_back(&mask);
        }
    }
    bool configured() const noexcept { return !configuration_.masks().empty(); }
    // One unit's effects, recorded against a fresh registry of the same
    // configuration, and their replay in unit order: visits add, findings
    // combine and own coverage is merged into disjoint ranges.
    Json contribution() const
    {
        Json status = Json::object(), own = Json::array();
        for (const auto& [id, s] : status_) {
            if (!s.different && !s.unknown && !s.here && !s.whole && s.coordinates.empty())
                continue;
            Json coordinates = Json::array();
            for (const auto state : s.coordinates)
                coordinates.push_back(static_cast<int>(state));
            status[id] = {{"different", s.different},
                          {"unknown", s.unknown},
                          {"here", s.here},
                          {"whole", s.whole},
                          {"coordinates", std::move(coordinates)}};
        }
        for (const auto& [key, ranges] : own_)
            for (const auto& [begin, end] : ranges)
                own.push_back({std::get<2>(key), begin, end - begin, std::get<0>(key), std::get<1>(key)});
        return {{"visits", visits_}, {"retained", retained_}, {"status", std::move(status)}, {"own", std::move(own)}};
    }
    void merge(const Json& value)
    {
        const auto visits = value.at("visits").get<std::size_t>();
        if (visits > std::numeric_limits<std::size_t>::max() - visits_)
            throw ValidationError("Report mask work count overflows");
        const auto& own = value.at("own");
        for (const auto& [id, s] : value.at("status").items()) {
            auto& status = status_.at(id);
            status.different |= s.at("different").get<bool>();
            status.unknown |= s.at("unknown").get<bool>();
            status.here |= s.at("here").get<bool>();
            status.whole |= s.at("whole").get<bool>();
            for (const auto& state : s.at("coordinates"))
                status.coordinates.insert(static_cast<MaskResolutionState>(state.get<int>()));
        }
        for (const auto& o : own)
            add_own({o.at(0).get<std::string>(),
                     {o.at(1).get<std::uint64_t>(), o.at(2).get<std::uint64_t>()},
                     o.at(3).get<unsigned>(), o.at(4).get<unsigned>()});
        visits_ += visits;
    }
    bool active() const noexcept { return !own_.empty(); }
    bool enabled() const noexcept { return enabled_; }
    void admit(const NativeTaskControl* control)
    {
        detail::task_checkpoint(control);
        constexpr std::size_t count = 1;
        if (count > std::numeric_limits<std::size_t>::max() - visits_)
            throw ValidationError("Report mask work count overflows");
        visits_ += count;
        add_object_decision_work(count);
    }
    void unavailable(std::string_view unit)
    {
        if (!enabled_)
            return;
        for (const auto key : {std::string_view{}, unit}) {
            if (const auto found = masks_by_unit_.find(key); found != masks_by_unit_.end())
                for (const auto* mask : found->second) {
                    add_object_decision_work(1);
                    if (mask->image_sha256 == image_) status_.at(mask->id).unknown = true;
                }
            if (unit.empty()) break;
        }
    }
    void observe(const ProjectMaskBinding& binding, const ReportSample& sample, const SymbolInput* target,
                 const SymbolInput* base, std::string_view base_space)
    {
        observe(binding, sample.disposition == ReportDisposition::Included, target, base, base_space);
    }
    void assess(const ProjectMaskBinding& binding, bool complete)
    {
        for (const auto& [id, finding] : binding.usefulness) {
            if (finding.state == MaskDecisionState::NotApplied)
                continue;
            auto& status = status_.at(id);
            if (!complete) {
                status.unknown = true;
                continue;
            }
            status.different |= finding.state == MaskDecisionState::CoversDifference;
            status.unknown |= finding.state == MaskDecisionState::Unknown;
            status.here |= finding.state == MaskDecisionState::MatchesHere;
            status.whole |= finding.state == MaskDecisionState::NoLongerNeeded;
        }
    }
    void observe(const ProjectMaskBinding& binding, bool included, const SymbolInput* target, const SymbolInput* base,
                 std::string_view base_space)
    {
        for (const auto* resolution : {&binding.target, &binding.base})
            for (const auto& finding : resolution->findings) {
                auto& status = status_.at(finding.id);
                status.coordinates.insert(finding.state);
                if (finding.state == MaskResolutionState::MissingInput ||
                    finding.state == MaskResolutionState::MissingAnchor ||
                    finding.state == MaskResolutionState::AmbiguousAnchor ||
                    finding.state == MaskResolutionState::OutsideAnchor ||
                    finding.state == MaskResolutionState::MissingBacking ||
                    finding.state == MaskResolutionState::MissingPatch)
                    status.unknown = true;
            }
        if (!included)
            return;
        const auto ranges = [&](const MaskResolution& resolution, const SymbolInput* input, std::string space,
                                unsigned side) {
            if (!input)
                return;
            for (const auto& a : resolution.applied) {
                add_own({space,
                                {input->address + a.span.offset, a.span.size},
                                side,
                                static_cast<unsigned>(a.decision.kind)});
            }
        };
        ranges(binding.target, target, "image:" + image_, 0);
        ranges(binding.base, base, std::string(base_space), 1);
    }
    Json finish(const std::vector<Entry>& entries, const NativeTaskControl* control)
    {
        for (const auto& entry : entries) {
            detail::task_checkpoint(control);
            const auto found = entry.value.find("mask_binding");
            if (found == entry.value.end())
                continue;
            for (const auto& use : found->at("usefulness")) {
                auto& status = status_.at(use.at("id").get<std::string>());
                const auto state = use.at("state").get<std::string>();
                if (!entry.sample.analysis_complete || entry.sample.state == ReportState::TargetOnly ||
                    entry.sample.state == ReportState::BaseOnly) {
                    status.unknown = true;
                    continue;
                }
                status.different |= state == "covers-difference";
                status.unknown |= state == "unknown";
                status.here |= state == "matches-here";
                status.whole |= state == "no-longer-needed";
            }
        }
        using Key = std::tuple<unsigned, unsigned, std::string>;
        std::map<Key, std::vector<ReportRange>> groups;
        for (const auto& [key, ranges] : own_)
            for (const auto& [begin, end] : ranges) {
                const ReportRange range{begin, end - begin};
                groups[key].push_back(range);
                groups[{std::get<0>(key), 6, std::get<2>(key)}].push_back(range);
            }
        std::array<std::array<std::uint64_t, 7>, 2> bytes{};
        for (auto& [key, ranges] : groups) {
            detail::task_checkpoint(control);
            std::ranges::sort(ranges, {}, &ReportRange::start);
            std::uint64_t begin = 0, end = 0, total = 0;
            bool first = true;
            for (const auto& r : ranges) {
                if (first) {
                    begin = r.start;
                    end = r.start + r.size;
                    first = false;
                } else if (r.start > end) {
                    total += end - begin;
                    begin = r.start;
                    end = r.start + r.size;
                } else
                    end = std::max(end, r.start + r.size);
            }
            if (!first)
                total += end - begin;
            bytes[std::get<0>(key)][std::get<1>(key)] += total;
        }
        ProjectMaskBinding definitions;
        definitions.decisions.assign(configuration_.masks().begin(), configuration_.masks().end());
        auto records = mask_binding_json(definitions).at("definitions");
        for (auto& record : records) {
            const auto& status = status_.at(record.at("id").get<std::string>());
            record["usefulness"] = status.unknown     ? "unknown"
                                   : status.different ? "covers-difference"
                                   : status.whole     ? "no-longer-needed"
                                   : status.here      ? "matches-here"
                                                      : "not-applied";
            record["observed_coordinates"] = Json::array();
            for (const auto state : status.coordinates)
                record["observed_coordinates"].push_back(mask_resolution_state_name(state));
        }
        Json kinds = Json::object();
        for (unsigned kind = 0; kind < 6; ++kind)
            kinds[diff_mask_kind_name(static_cast<DiffMaskKind>(kind))] = {{"target_bytes", bytes[0][kind]},
                                                                           {"base_bytes", bytes[1][kind]}};
        return {{"enabled", enabled_},
                {"configured_enabled", configuration_.mask_policy().enabled},
                {"active", active()},
                {"resolved_own_target_bytes", bytes[0][6]},
                {"resolved_own_base_bytes", bytes[1][6]},
                {"bytes_by_kind", kinds},
                {"kind_counts_can_overlap", true},
                {"rule_masks", false},
                {"definitions", records}};
    }
};
inline Json mask_coverage_json(const MaskedReportTotals& totals)
{
    return {{"target_excluded_bytes", totals.target_excluded_bytes},
            {"base_only_excluded_bytes", totals.base_only_excluded_bytes},
            {"scoped_target_excluded_bytes", totals.scoped_target_excluded_bytes},
            {"scoped_base_only_excluded_bytes", totals.scoped_base_only_excluded_bytes},
            {"base_only_uncovered_bytes", totals.base_only_uncovered_bytes}};
}
inline void unknown_mask_usefulness(ProjectMaskBinding& binding)
{
    Result unknown;
    unknown.complete = false;
    if (!binding.target.applied.empty() || !binding.base.applied.empty()) {
        auto& masked = unknown.masked.emplace();
        for (const auto& a : binding.target.applied)
            masked.target_assessments.push_back({a.span});
        for (const auto& a : binding.base.applied)
            masked.base_assessments.push_back({a.span});
    }
    binding.usefulness = assess_project_masks(binding, unknown);
}
inline void unavailable_mask_sample(Entry& entry, const CompareOptions& options, const SymbolInput* target,
                                    const SymbolInput* base)
{
    if (options.target_masks.empty() && options.base_masks.empty())
        return;
    ReportMaskSample mask;
    mask.id = entry.sample.id;
    mask.unit = entry.sample.unit;
    if (target)
        mask.target_exclusions = mask_coverage(options.target_masks, target->address, entry.sample.target_ranges);
    if (base)
        mask.base_only_exclusions = mask_coverage(options.base_masks, base->address, entry.sample.base_only_ranges);
    if (entry.sample.analysis_complete && !entry.sample.target_ranges.empty())
        mask.target_strict_percent = mask.target_code_only_percent = 0;
    entry.mask = std::move(mask);
}
// A unit's rows from begin on, summed raw and with masks, written to its row. The samples and masks are
// appended for a caller that also sums groups of units.
inline auto unit_totals(Json& row, const Capture& capture, std::size_t begin, std::vector<ReportSample>& samples,
                        std::vector<ReportMaskSample>& masks, const NativeTaskControl* control)
{
    for (std::size_t n = begin; n < capture.entries.size(); ++n)
        samples.push_back(capture.entries[n].sample);
    for (std::size_t n = begin; n < capture.entries.size(); ++n)
        if (capture.entries[n].mask)
            masks.push_back(*capture.entries[n].mask);
    auto masked_totals = aggregate_masked_report(samples, masks, {}, control);
    row["summary"] = totals_json(masked_totals.raw);
    row["effective_summary"] = totals_json(masked_totals.effective);
    row["mask_coverage"] = mask_coverage_json(masked_totals);
    return masked_totals;
}
} // namespace diffzilla::diff::report_detail
