#include "diffzilla/diff.hpp"
#include "diffzilla/diff_masks.hpp"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using ::diffzilla::test::need;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Invalid mask accepted by comparator");
}
SymbolInput input(std::initializer_list<unsigned> bytes, Storage storage = Storage::Code)
{
    SymbolInput out;
    out.name = "fixture";
    out.storage = storage;
    out.extent_source = ExtentSource::Mapping;
    for (auto byte : bytes)
        out.bytes.push_back(std::byte(byte));
    out.size = out.bytes.size();
    return out;
}
Reference field(unsigned offset, const char* name)
{
    Reference out;
    out.offset = offset;
    out.type = 6;
    out.target_name = name;
    return out;
}
const MaskedMeasures& masked(const Result& result)
{
    need(result.masked.has_value(), "Missing effective measures");
    return *result.masked;
}
void score(const Result& result, double expected)
{
    const auto& m = masked(result);
    need(m.strict_percent && std::abs(*m.strict_percent - expected) < 1e-9, "Wrong effective score");
}
void raw_parity(const Result& a, const Result& b)
{
    need(a.complete == b.complete && a.extent_confirmed == b.extent_confirmed &&
             a.placement_matches == b.placement_matches && a.strict_percent == b.strict_percent &&
             a.code_only_percent == b.code_only_percent && a.penalty == b.penalty &&
             a.maximum_penalty == b.maximum_penalty && a.equal_bytes == b.equal_bytes &&
             a.compared_bytes == b.compared_bytes && a.established_causes == b.established_causes &&
             a.data_statistics == b.data_statistics && a.code_statistics == b.code_statistics &&
             a.data_fields == b.data_fields && a.row_count == b.row_count && a.diagnostics == b.diagnostics &&
             a.annotations == b.annotations,
         "Masks changed raw measures or validity");
    need(a.rows.size() == b.rows.size(), "Masks changed retained raw alignment");
    for (std::size_t i = 0; i < a.rows.size(); ++i) {
        const auto& x = a.rows[i];
        const auto& y = b.rows[i];
        need(x.change == y.change && x.causes == y.causes, "Masks overwrote raw row findings");
        for (unsigned side = 0; side < 2; ++side) {
            const auto& p = side ? x.base : x.target;
            const auto& q = side ? y.base : y.target;
            need(bool(p) == bool(q), "Masks changed row presence");
            if (!p)
                continue;
            need(p->offset == q->offset && p->length == q->length && p->branch_row == q->branch_row &&
                     p->tokens.size() == q->tokens.size(),
                 "Masks changed raw geometry/navigation");
            for (std::size_t j = 0; j < p->tokens.size(); ++j)
                need(p->tokens[j].text == q->tokens[j].text && p->tokens[j].differs == q->tokens[j].differs,
                     "Masks rewrote raw tokens");
        }
    }
}
void retention(const SymbolInput& a, const SymbolInput& b, CompareOptions options)
{
    options.row_limit = 100000;
    const auto full = compare(a, b, options);
    need(full.masked.has_value(), "Retention fixture has no masks");
    for (const unsigned limit : {0u, 1u, 4u, 8192u, 100000u}) {
        options.row_limit = limit;
        const auto clipped = compare(a, b, options);
        need(clipped.masked == full.masked && clipped.complete == full.complete && clipped.row_count == full.row_count,
             "Row retention changed effective measures");
    }
}
void data()
{
    auto a = input({0, 1, 2, 3, 4, 5, 6, 7}, Storage::Data), b = a;
    b.bytes[1] = std::byte{9};
    b.bytes[6] = std::byte{9};
    CompareOptions options;
    options.target_masks = {{1, 1}, {1, 1}};
    auto r = compare(a, b, options);
    raw_parity(compare(a, b), r);
    score(r, 100.0 * 6 / 7);
    need(masked(r).compared_bytes == 7 && masked(r).equal_bytes == 6 && masked(r).target_masked_bytes == 1,
         "Data mask union counted twice");
    need(r.rows[0].masked_change == Change::Arguments && r.rows[0].target->tokens[1].masked &&
             !r.rows[0].target->tokens[6].masked,
         "Partial data row hid another difference");
    options.base_masks = {{6, 1}};
    r = compare(a, b, options);
    score(r, 100);
    need(masked(r).target_excluded == std::vector<MaskSpan>{{1, 1}, {6, 1}} &&
             masked(r).base_excluded == masked(r).target_excluded,
         "Counterpart exclusions lost");
    a.references = {field(0, "A")};
    b = a;
    b.references[0].target_name = "B";
    options = {};
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    score(r, 100.0 * 4 / 7);
    need(masked(r).excluded_fields == 0, "Partial relocation mask excused symbol identity");
    options.target_masks = {{0, 4}};
    r = compare(a, b, options);
    score(r, 100);
    need(masked(r).excluded_fields == 1 && r.data_statistics->state == DataState::RelocationDiff,
         "Masked field became a raw exact match");
    a.references[0].native_target = b.references[0].native_target = "same";
    a.references[0].target_address = b.references[0].target_address = 0x401000;
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    need(masked(r).established_causes == 1 && masked(r).code_only_percent == 100, "Partial field lost mapping cause");
    options.target_masks = {{0, 4}};
    r = compare(a, b, options);
    need(masked(r).established_causes == 0, "Excluded field retained effective mapping cause");
    a = input({1, 2}, Storage::Data);
    b = input({1, 2, 3, 4}, Storage::Data);
    options = {};
    options.base_masks = {{2, 2}};
    r = compare(a, b, options);
    score(r, 100);
    need(r.data_statistics->state == DataState::SizeDiff && masked(r).compared_bytes == 2,
         "Masked base tail changed raw geometry");
    options.target_masks = {{0, 2}};
    r = compare(a, b, options);
    need(!masked(r).strict_percent && !masked(r).code_only_percent, "Entirely excluded data claimed 100 percent");
    a = input({}, Storage::Data);
    a.bytes.resize(10003, std::byte{0});
    a.size = a.bytes.size();
    b = a;
    b.bytes[10002] = std::byte{1};
    options = {};
    options.target_masks = {{0, 1}};
    retention(a, b, options);
    options.target_masks = {{10002, 1}};
    retention(a, b, options);
    score(compare(a, b, options), 100);
}
void code()
{
    auto a = input({0xb8, 1, 0, 0, 0, 0xc3}), b = input({0xb9, 2, 0, 0, 0, 0xc3});
    CompareOptions options;
    options.target_masks = {{1, 1}};
    auto r = compare(a, b, options);
    raw_parity(compare(a, b), r);
    score(r, 97.5);
    bool number = false, reg = false;
    for (const auto& t : r.rows[0].target->tokens) {
        if (t.kind == TokenKind::Number && t.differs)
            number = t.masked;
        if (t.kind == TokenKind::Register && t.differs)
            reg = !t.masked;
    }
    need(number && reg && r.rows[0].masked_change == Change::Arguments,
         "Masked immediate hid register difference or stayed colored");
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    score(r, 99.5);
    options.target_masks = {{0, 2}};
    r = compare(a, b, options);
    score(r, 100);
    need(r.rows[0].masked_change == Change::Equal && masked(r).code_statistics->target_bytes == 4,
         "Effective code coverage is wrong");
    options.target_masks = {{0, 6}};
    r = compare(a, b, options);
    need(!masked(r).strict_percent && masked(r).code_statistics->target_instructions == 0,
         "Entirely masked code claimed verified content");
    a = input({0x8b, 0x43, 0x10, 0xc3});
    b = input({0x8b, 0x41, 0x20, 0xc3});
    options = {};
    options.target_masks = {{2, 1}};
    r = compare(a, b, options);
    raw_parity(compare(a, b), r);
    need(r.rows[0].masked_change == Change::Arguments, "Displacement mask hid base register");
    number = false;
    reg = false;
    for (const auto& t : r.rows[0].target->tokens) {
        if (t.kind == TokenKind::Number && t.differs)
            number = t.masked;
        if (t.kind == TokenKind::Register && t.text == "ebx")
            reg = t.differs && !t.masked;
    }
    need(number && reg, "Memory component masks colored the wrong tokens");
    a = input({0xa1, 0, 0, 0, 0, 0xc3});
    a.references = {field(1, "A")};
    b = a;
    b.references[0].target_name = "B";
    options = {};
    options.target_masks = {{1, 1}};
    r = compare(a, b, options);
    need(r.rows[0].masked_change == Change::Arguments && masked(r).penalty == 5,
         "One stored byte excused a different symbol name");
    options.target_masks = {{1, 4}};
    r = compare(a, b, options);
    score(r, 100);
    need(r.rows[0].masked_change == Change::Equal, "Whole symbolic field mask did not apply");
    a = input({0xf3, 0xa4, 0xc3});
    b = input({0xf2, 0xa4, 0xc3});
    options = {};
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    score(r, 100);
    options.target_masks = {{1, 1}};
    r = compare(a, b, options);
    need(r.rows[0].masked_change == Change::Opcode, "Unmasked REP prefix disappeared");
    a = input({0x2e, 0xa1, 0, 0x20, 0x40, 0, 0xc3});
    a.references = {field(2, "Same")};
    b = input({0x3e, 0xa1, 0, 0, 0, 0, 0xc3});
    b.references = {field(2, "Same")};
    options = {};
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    score(r, 100);
    need(r.rows[0].masked_change == Change::Equal, "Equal relocation expressions prevented masking the segment prefix");
    a = input({0x40, 0xc3});
    b = input({0x48, 0xc3});
    options = {};
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    score(r, 100);
    need(masked(r).maximum_penalty == 100 && r.maximum_penalty == 200,
         "Whole instruction was not excluded from effective denominator");
    options.target_masks = {{1, 1}};
    r = compare(a, b, options);
    score(r, 40);
    need(r.rows[0].masked_change == Change::Replace, "Mask outside opcode hid replacement");
    a = input({0x6a, 1, 0xc3});
    b = input({0x68, 1, 0, 0, 0, 0xc3});
    options = {};
    options.target_masks = {{0, 2}};
    r = compare(a, b, options);
    need(r.rows[0].masked_change != Change::Equal, "Short target mask hid unmasked rebuilt encoding tail");
    options.base_masks = {{2, 3}};
    r = compare(a, b, options);
    score(r, 100);
    a = input({0xeb, 0, 0x90, 0xc3});
    b = input({0xeb, 0, 0xcc, 0x90, 0xc3});
    options = {};
    options.target_masks = {{1, 1}};
    r = compare(a, b, options);
    need(r.rows[0].change == Change::Arguments && r.rows[0].masked_change == Change::Equal &&
             r.rows[0].target->branch_row != r.rows[0].base->branch_row,
         "Equal branch bytes excused a changed aligned destination without masking");
    a = input({});
    a.bytes.assign(9000, std::byte{0x90});
    a.bytes.push_back(std::byte{0xc3});
    a.size = a.bytes.size();
    b = a;
    b.bytes[8999] = std::byte{0xcc};
    options = {};
    options.target_masks = {{0, 1}};
    retention(a, b, options);
    options.target_masks = {{8999, 1}};
    retention(a, b, options);
    score(compare(a, b, options), 100);
}
void independent_mapping_causes()
{
    auto a = input({0x8b, 0x83, 0, 0, 0, 0, 0xc3}), b = input({0x8b, 0x81, 0, 0, 0, 0, 0xc3});
    a.references = {field(2, "A")};
    b.references = {field(2, "B")};
    a.references[0].native_target = b.references[0].native_target = "reviewed";
    a.references[0].target_address = b.references[0].target_address = 0x402000;
    CompareOptions options;
    options.target_masks = {{1, 1}};
    auto r = compare(a, b, options);
    raw_parity(compare(a, b), r);
    need(r.established_causes == 0 && masked(r).established_causes == 1 && masked(r).code_only_percent == 100 &&
             !r.rows[0].masked_causes.empty() && r.rows[0].causes.empty(),
         "Mask hid or invented an independent mapping cause");
    options.criteria.name = false;
    options.criteria.mapped_address = false;
    options.criteria.data_value = true;
    r = compare(a, b, options);
    need(!r.complete && masked(r).established_causes == 0, "Masks excused absent selected value evidence");
    options.criteria = {};
    a.references[0].state = ReferenceState::Rejected;
    a.bytes[3] = std::byte{0x20};
    a.bytes[4] = std::byte{0x40}; // Arithmetic-compatible, deliberately rejected.
    r = compare(a, b, options);
    need(masked(r).established_causes == 0, "Masks reopened a rejected numeric field");
}
void mixed_and_literals()
{
    auto a = input({0xc3, 0, 0, 0, 0}), b = a;
    a.storage_ranges = b.storage_ranges = {{1, 4, StorageRangeKind::Data}};
    a.references = {field(1, "A")};
    b.references = {field(1, "B")};
    CompareOptions options;
    options.target_masks = {{1, 4}};
    auto r = compare(a, b, options);
    raw_parity(compare(a, b), r);
    score(r, 100);
    need(r.code_statistics->strict_percent == 100 && masked(r).code_statistics->strict_percent == 100 &&
             masked(r).code_statistics->target_bytes == 1 && masked(r).code_statistics->target_instructions == 1,
         "Inline data masks altered executable measures");
    retention(a, b, options);
    a = input({0, 0, 0, 0}, Storage::ReadOnlyData);
    a.name = "__real@3f800000";
    b = a;
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    need(!r.complete && !r.diagnostics.empty(), "Mask excused a wrong value-derived literal name");
    a = input({1, 2, 3, 4, 5, 6, 7, 8}, Storage::Data);
    b = a;
    options.target_masks = {{6, 1}, {1, 1}, {0, 3}};
    const auto spans = options.target_masks;
    r = compare(a, b, options);
    need(options.target_masks == spans && masked(r).target_masked_bytes == 4 &&
             masked(r).target_excluded == std::vector<MaskSpan>{{0, 3}, {6, 1}},
         "Range normalization mutated public options or lost overlap");
}
void uncertainty()
{
    auto a = input({1, 2}, Storage::Data), b = a;
    b.bytes[1] = std::byte{3};
    CompareOptions options;
    options.target_masks = {{1, 1}};
    b.extent_source = ExtentSource::Inferred;
    auto r = compare(a, b, options);
    score(r, 100);
    need(!r.extent_confirmed && !r.data_statistics->fully_matched(), "Masks established an extent");
    b = a;
    b.bytes.pop_back();
    r = compare(a, b, options);
    need(!r.complete, "Masks excused missing input");
    a = input({0x0f});
    b = a;
    options.target_masks = {{0, 1}};
    r = compare(a, b, options);
    need(!r.complete && !masked(r).strict_percent, "Mask turned decoder failure into verified code");
    a = input({1, 2}, Storage::Data);
    b = a;
    options.target_masks = {{2, 1}};
    refuses([&] { compare(a, b, options); });
    options.target_masks = {{0, 0}};
    refuses([&] { compare(a, b, options); });
    options.target_masks = {{0, 1}};
    a.storage = b.storage = Storage::Bss;
    a.bytes.clear();
    b.bytes.clear();
    refuses([&] { compare(a, b, options); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        compare(a, b, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Mask comparator ignored cancellation");
}
void oracle()
{
    std::mt19937 rng(0x6d61736b);
    for (unsigned trial = 0; trial < 200; ++trial) {
        auto a = input({}, Storage::Data), b = a;
        a.bytes.resize(rng() % 128);
        b.bytes.resize(rng() % 128);
        a.size = a.bytes.size();
        b.size = b.bytes.size();
        for (auto& x : a.bytes)
            x = std::byte(rng() % 4);
        for (auto& x : b.bytes)
            x = std::byte(rng() % 4);
        CompareOptions options;
        std::vector<bool> ignored(std::max(a.size, b.size));
        std::uint64_t own_a = 0, own_b = 0;
        for (std::size_t i = 0; i < a.size; ++i)
            if (rng() % 5 == 0) {
                options.target_masks.push_back({i, 1});
                ignored[i] = true;
                ++own_a;
            }
        for (std::size_t i = 0; i < b.size; ++i)
            if (rng() % 5 == 0) {
                options.base_masks.push_back({i, 1});
                ignored[i] = true;
                ++own_b;
            }
        if (!own_a && !own_b)
            continue;
        std::uint64_t count = 0, equal = 0;
        for (std::size_t i = 0; i < ignored.size(); ++i)
            if (!ignored[i]) {
                ++count;
                if (i < a.size && i < b.size && a.bytes[i] == b.bytes[i])
                    ++equal;
            }
        const auto r = compare(a, b, options);
        raw_parity(compare(a, b), r);
        const auto& m = masked(r);
        need(m.compared_bytes == count && m.equal_bytes == equal && m.target_masked_bytes == own_a &&
                 m.base_masked_bytes == own_b,
             "Masked positional oracle disagrees");
        if (count)
            score(r, 100.0 * equal / count);
        else
            need(!m.strict_percent, "Empty masked denominator claimed a score");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"data", data},
        {"code", code},
        {"independent_mapping_causes", independent_mapping_causes},
        {"mixed_and_literals", mixed_and_literals},
        {"uncertainty", uncertainty},
        {"oracle", oracle},
    });
}


TEST_CASE(mask_range_count_does_not_limit_comparison_or_slicing)
{
    const auto a = input({1, 2}, Storage::Data), b = input({3, 2}, Storage::Data);
    CompareOptions options;
    options.target_masks.assign(65537, {0, 1});
    const auto result = compare(a, b, options);
    need(result.complete && strict_score(result, false) == 50 && strict_score(result, true) == 100 &&
             result.masked->target_assessments.size() == 65537,
         "Many masks must preserve the raw score and assess every reporting decision");
    const auto sliced = slice_comparison_options(options, {0, 2}, {0, 2});
    need(sliced.target_masks.size() == 65537, "Slicing must preserve all applicable decisions");
}
