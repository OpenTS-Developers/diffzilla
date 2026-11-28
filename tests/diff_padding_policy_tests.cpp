#include "diffzilla/diff.hpp"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
void close(double a, double b) { need(std::abs(a - b) < 1e-9, "Policy score disagreed with independent oracle"); }
d::SymbolInput data(std::size_t n, d::ExtentSource extent = d::ExtentSource::Mapping)
{
    d::SymbolInput input;
    input.storage = d::Storage::ReadOnlyData;
    input.size = n;
    input.extent_source = extent;
    input.bytes.resize(n, std::byte{0});
    return input;
}
d::SymbolInput code(std::initializer_list<unsigned> bytes, std::initializer_list<d::StorageRange> ranges = {})
{
    auto input = data(0);
    input.storage = d::Storage::Code;
    for (const auto byte : bytes)
        input.bytes.push_back(std::byte(byte));
    input.size = input.bytes.size();
    input.storage_ranges = ranges;
    return input;
}
void tests()
{
    auto target = data(16, d::ExtentSource::Inferred), base = data(13, d::ExtentSource::CoffDataAllocation);
    const auto physical = d::compare(target, base);
    need(physical.strict_percent == 81.25 && physical.policy && !physical.policy->policy &&
             d::strict_score(physical) == 100 && d::code_only_score(physical) == 100,
         "Default policy lost raw or logical measures");
    const auto& logical = d::scored_result(physical);
    need(logical.padding_applied && logical.padding_target_excluded == std::vector<d::MaskSpan>{{13, 3}} &&
             logical.padding_base_excluded.empty() && logical.scored_data &&
             logical.scored_data->compared_bytes == 13 && logical.scored_data->equal_bytes == 13 &&
             logical.compared_bytes == 16 && !logical.extent_confirmed &&
             logical.data_statistics->state == d::DataState::ExtentUnconfirmed,
         "Zero tail established an extent or lost physical counters");
    need(physical.rows[0].target->length == 16 && logical.rows[0].target->length == 13 &&
             logical.rows[0].change == d::Change::Equal,
         "Logical rows hid the wrong data bytes");
    for (const auto policy : {d::PaddingPolicy::Ignore, d::PaddingPolicy::Report, d::PaddingPolicy::Objdiff}) {
        d::CompareOptions opts;
        opts.padding = policy;
        const auto result = d::compare(target, base, opts);
        need(result.padding_policy == policy && d::parse_padding_policy(d::padding_policy_name(policy)) == policy,
             "Policy identity was lost");
        if (policy == d::PaddingPolicy::Objdiff)
            need(!result.policy && d::strict_score(result) == 81.25, "Include-captured policy ignored bytes");
        else
            need(result.policy && d::strict_score(result) == 100 && result.strict_percent == 81.25,
                 "Ignore/Report lost independent raw comparison");
    }
    auto changed = target;
    changed.extent_source = d::ExtentSource::Mapping;
    need(!d::compare(changed, base).policy, "Known target size was shortened");
    changed = target;
    changed.bytes.back() = std::byte{0xcc};
    need(!d::compare(changed, base).policy, "Nonzero tail was silently dropped");
    changed = target;
    changed.bytes.resize(15);
    const auto missing = d::compare(changed, base);
    need(!missing.policy && !missing.complete, "Missing backing became padding");
    for (const auto state : {d::ReferenceState::Accepted, d::ReferenceState::Rejected}) {
        changed = target;
        d::Reference field;
        field.offset = 12;
        field.type = 6;
        field.state = state;
        changed.references.push_back(field);
        need(!d::compare(changed, base).policy, "Crossing or rejected field became padding");
    }
    const auto extra = d::compare(base, target);
    need(!extra.policy && d::strict_score(extra) == 81.25, "Rebuilt-only inferred tail was ignored");
    changed = target;
    changed.pending_masks = true;
    const auto unaware = d::compare(changed, base);
    need(!unaware.complete && !d::scored_result(unaware).complete, "Padding excused unresolved source requirements");
    d::CompareOptions limited;
    limited.row_limit = 0;
    const auto no_rows = d::compare(target, base, limited);
    need(no_rows.rows.empty() && no_rows.policy->rows.empty() && no_rows.policy->row_count == 1 &&
             d::strict_score(no_rows) == 100,
         "Row retention changed policy score");
    auto long_tail = data(49, d::ExtentSource::Inferred);
    const auto long_result = d::compare(long_tail, base);
    need(long_result.row_count == 4 && long_result.policy->row_count == 1 && long_result.policy->rows.size() == 1,
         "Omitted tail retained empty display rows");
    auto mismatch = base;
    mismatch.bytes[0] = std::byte{1};
    d::CompareOptions masks;
    masks.target_masks = {{0, 1}};
    const auto masked = d::compare(target, mismatch, masks);
    need(d::strict_score(masked) == 100 && d::scored_result(masked).masked &&
             d::scored_result(masked).masked->compared_bytes == 12 &&
             d::scored_result(masked).masked->target_masked_bytes == 1 &&
             d::scored_result(masked).masked->target_excluded == std::vector<d::MaskSpan>{{0, 1}},
         "Masks did not compose with logical scoring");
    close(*d::strict_score(masked, false), 100.0 * 12 / 13);
    masks.target_masks = {{13, 3}};
    const auto overlap = d::compare(target, mismatch, masks);
    close(*d::strict_score(overlap), 100.0 * 12 / 13);
    need(d::scored_result(overlap).masked->compared_bytes == 13 &&
             d::scored_result(overlap).masked->target_masked_bytes == 3,
         "Overlap between a mask and padding subtracted bytes twice");
    masks.target_masks = {{0, 13}};
    const auto excluded = d::compare(target, mismatch, masks);
    need(!d::strict_score(excluded) && !d::code_only_score(excluded), "All-excluded logical content became 100%");
    close(*d::strict_score(excluded, false), 100.0 * 12 / 13);
    auto padded=code({0xc3,0xcc,0xcc},{{1,2,d::StorageRangeKind::Padding}}),plain=code({0xc3});
    for(bool reverse:{false,true}) {
        const auto one=reverse?d::compare(plain,padded):d::compare(padded,plain);
        need(one.complete && one.policy && one.policy->complete && d::strict_score(one)==100,
             "One-sided declared padding required nonexistent data evidence");
    }
    auto instructions=code({0xc3,0x90,0x90});instructions.unreachable_filler={{1,2}};
    need(d::strict_score(d::compare(padded,instructions))<100 && d::strict_score(d::compare(instructions,padded))<100,
         "One-sided padding declaration excused the other side's real instructions");
    auto declared_data=padded;declared_data.storage_ranges[0].kind=d::StorageRangeKind::Data;
    need(!d::compare(declared_data,plain).complete && !d::compare(plain,declared_data).complete,
         "Padding policy weakened independent inline-data evidence");
    auto left = code({0xb8, 1, 0, 0, 0, 0xcc, 0xcc, 0x90, 0xc3}, {{5, 2, d::StorageRangeKind::Padding}});
    auto right = code({0xb8, 1, 0, 0, 0, 0x90, 0x90, 0x8b, 0xc0, 0xc3}, {{6, 3, d::StorageRangeKind::Padding}});
    const auto shifted = d::compare(left, right);
    need(shifted.policy && d::strict_score(shifted) == 100 && shifted.policy->rows.size() == 3 &&
             shifted.policy->padding_target_excluded == std::vector<d::MaskSpan>{{5, 2}} &&
             shifted.policy->padding_base_excluded == std::vector<d::MaskSpan>{{6, 3}} && shifted.policy->complete,
         "Shifted declared padding polluted instruction alignment");
    d::CompareOptions pad_mask;
    pad_mask.target_masks = {{5, 2}};
    const auto omitted_mask = d::compare(left, right, pad_mask);
    need(d::strict_score(omitted_mask) == 100 && omitted_mask.policy->masked &&
             omitted_mask.policy->masked->target_assessments[0].state == d::MaskUseState::NoDifference &&
             omitted_mask.policy->masked->target_assessments[0].analyzed_bytes == 2,
         "Omitted code padding lost full mask-usefulness evidence");
    right.bytes[5] = std::byte{0x40};
    const auto changed_opcode = d::strict_score(d::compare(left, right));
    need(changed_opcode && *changed_opcode < 100, "Policy excused a real opcode change");
    left = code({0xeb, 2, 0xcc, 0xcc, 0xb8, 1, 0, 0, 0, 0xc3}, {{2, 2, d::StorageRangeKind::Padding}});
    right = code({0xeb, 3, 0x90, 0x8b, 0xc0, 0xb8, 1, 0, 0, 0, 0xc3}, {{2, 3, d::StorageRangeKind::Padding}});
    const auto branch = d::compare(left, right);
    need(branch.policy && d::strict_score(branch) == 100 && branch.policy->rows[0].target->branch_row == 1u &&
             branch.policy->rows[0].base->branch_row == 1u,
         "Padding removal broke original-coordinate branch alignment");
    d::CompareOptions work;
    work.instruction_limit = 1;
    const auto incomplete = d::compare(left, right, work);
    need(!incomplete.complete && incomplete.policy && !incomplete.policy->complete,
         "Policy repaired an analysis work limit");
    auto all_a = code({0xcc, 0xcc}, {{0, 2, d::StorageRangeKind::Padding}});
    auto all_b = code({0x90, 0x8b, 0xc0}, {{0, 3, d::StorageRangeKind::Padding}});
    need(!d::strict_score(d::compare(all_a, all_b)), "Padding-only comparison manufactured a score");
    all_b = code({0x90, 0x8b, 0xc0, 0xc3}, {{0, 3, d::StorageRangeKind::Padding}});
    need(d::strict_score(d::compare(all_a, all_b)) == 0, "Real extra code was reported as an empty score");
    left = code({0x8b, 0xc0, 0xc3});
    right = code({0x90, 0x90, 0xc3});
    left.unreachable_filler = {{0, 2}};
    const auto noop = d::compare(left, right);
    need(!noop.policy && d::strict_score(noop) && *d::strict_score(noop) < 100,
         "No-effect instructions were promoted to declared padding");
    std::mt19937 random(0x504f4c49);
    for (unsigned n = 0; n < 400; ++n) {
        const auto logical_size = 1 + random() % 32, tail = 1 + random() % 24;
        auto a = data(logical_size + tail, d::ExtentSource::Inferred), b = data(logical_size);
        std::vector<bool> target_mask(a.bytes.size()), base_mask(b.bytes.size());
        d::CompareOptions opts;
        std::size_t raw_equal = 0, logical_equal = 0, remaining = 0;
        for (std::size_t i = 0; i < b.bytes.size(); ++i) {
            b.bytes[i] = random() % 4 == 0 ? std::byte{1} : std::byte{0};
            raw_equal += b.bytes[i] == std::byte{0};
        }
        for (unsigned j = 0; j < 6; ++j) {
            const auto at = random() % a.bytes.size();
            opts.target_masks.push_back({at, 1});
            target_mask[at] = true;
            const auto bt = random() % b.bytes.size();
            opts.base_masks.push_back({bt, 1});
            base_mask[bt] = true;
        }
        for (std::size_t i = 0; i < b.bytes.size(); ++i)
            if (!target_mask[i] && !base_mask[i]) {
                ++remaining;
                logical_equal += b.bytes[i] == std::byte{0};
            }
        const auto observed = d::compare(a, b, opts);
        close(observed.strict_percent, 100.0 * raw_equal / a.size);
        close(*d::strict_score(observed, false), 100.0 * raw_equal / b.size);
        if (remaining)
            close(*d::strict_score(observed), 100.0 * logical_equal / remaining);
        else
            need(!d::strict_score(observed), "Oracle empty denominator became a score");
        need(!d::scored_result(observed).extent_confirmed && !observed.policy->policy,
             "Policy fabricated an extent or nested policy results");
    }
    bool refused = false;
    try {
        d::CompareOptions invalid;
        invalid.padding = static_cast<d::PaddingPolicy>(99);
        (void)d::compare(target, base, invalid);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid padding policy accepted");
    std::stop_source stop;
    stop.request_stop();
    d::CompareOptions opts;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::compare(target, base, opts, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && target.bytes.size() == 16 && base.bytes.size() == 13, "Cancellation changed captured input");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
