#include "diffzilla/diff.hpp"
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using ::diffzilla::test::need;
SymbolInput input(std::initializer_list<unsigned> bytes, Storage storage = Storage::Code)
{
    SymbolInput result;
    result.name = "fixture";
    result.storage = storage;
    result.address = 0x401000;
    result.extent_source = ExtentSource::Mapping;
    for (auto byte : bytes)
        result.bytes.push_back(std::byte(byte));
    result.size = result.bytes.size();
    return result;
}
const MaskedMeasures& measures(const Result& result)
{
    need(result.masked.has_value(), "Missing mask measures");
    return *result.masked;
}
void check(const MaskAssessment& result, MaskUseState state, std::uint64_t different)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    need(result.state == state && result.different_bytes == different, "Wrong mask usefulness finding");
    if (state != MaskUseState::Unknown)
        need(result.analyzed_bytes == result.span.size && !result.unknown_bytes,
             "Incomplete assessment claimed a finding");
}
void code()
{
    auto a = input({0xb8, 1, 0, 0, 0, 0xc3}), b = input({0xb8, 2, 0, 0, 0, 0xc3});
    CompareOptions options;
    options.row_limit = 0;
    options.target_masks = {{0, 1}, {1, 1}, {2, 1}, {0, 5}, {5, 1}, {0, 1}};
    auto result = compare(a, b, options);
    need(result.rows.empty() && result.strict_percent < 100, "Fixture lost raw difference");
    const auto& values = measures(result).target_assessments;
    need(values.size() == 6 && measures(result).target_masks.size() == 1, "Original overlapping decisions were merged");
    check(values[0], MaskUseState::NoDifference, 0);
    check(values[1], MaskUseState::Different, 1);
    check(values[2], MaskUseState::NoDifference, 0);
    check(values[3], MaskUseState::Different, 1);
    check(values[4], MaskUseState::NoDifference, 0);
    check(values[5], MaskUseState::NoDifference, 0);
    for (auto limit : {1u, 8192u, 100000u}) {
        options.row_limit = limit;
        need(measures(compare(a, b, options)).target_assessments == values, "Usefulness depends on display rows");
    }
    a = input({0xa1, 0, 0, 0, 0, 0xc3});
    b = a;
    Reference ref;
    ref.offset = 1;
    ref.target_name = "same";
    ref.state = ReferenceState::Accepted;
    a.references = {ref};
    b.references = {ref};
    b.bytes[1] = std::byte{99};
    options.target_masks = {{0, 1}, {2, 1}, {1, 4}};
    result = compare(a, b, options);
    need(result.strict_percent == 100, "Equal relocation was not normalized");
    for (const auto& finding : measures(result).target_assessments)
        check(finding, MaskUseState::NoDifference, 0);
    b.bytes[1] = std::byte{0};
    b.references[0].target_name = "different";
    result = compare(a, b, options);
    check(measures(result).target_assessments[0], MaskUseState::NoDifference, 0);
    check(measures(result).target_assessments[1], MaskUseState::Different, 1);
    check(measures(result).target_assessments[2], MaskUseState::Different, 4);
    a = input({0xeb, 0, 0x90, 0xc3});
    b = input({0xeb, 0, 0xc3});
    options.target_masks = {{1, 1}};
    result = compare(a, b, options);
    need(result.strict_percent < 100, "Branch fixture lost aligned destination difference");
    check(measures(result).target_assessments[0], MaskUseState::Different, 1);
    a = input({0xf3, 0xa4, 0xc3});
    b = input({0xf2, 0xa4, 0xc3});
    options.target_masks = {{1, 1}, {0, 1}};
    result = compare(a, b, options);
    check(measures(result).target_assessments[0], MaskUseState::NoDifference, 0);
    check(measures(result).target_assessments[1], MaskUseState::Different, 1);
    a = input({0x90, 0xc3});
    b = input({0x66, 0x90, 0xc3});
    options.target_masks = {{0, 1}};
    result = compare(a, b, options);
    need(measures(result).target_assessments[0].state == MaskUseState::Unknown,
         "Length-changing encoding guessed byte correspondence");
}
void data()
{
    auto a = input({1, 2, 3, 4, 5}, Storage::Data), b = input({1, 9, 3, 8, 5}, Storage::Data);
    CompareOptions options;
    options.row_limit = 0;
    options.target_masks = {{2, 1}, {1, 3}, {1, 1}, {2, 1}};
    options.base_masks = {{0, 5}};
    auto result = compare(a, b, options);
    const auto& m = measures(result);
    need(m.target_assessments.size() == 4, "Duplicate request lost its assessment");
    check(m.target_assessments[0], MaskUseState::NoDifference, 0);
    check(m.target_assessments[1], MaskUseState::Different, 2);
    check(m.target_assessments[2], MaskUseState::Different, 1);
    check(m.target_assessments[3], MaskUseState::NoDifference, 0);
    check(m.base_assessments[0], MaskUseState::Different, 2);
    need(!m.strict_percent, "All-excluded data claimed a verified score");
    a = input({0, 0, 0, 0}, Storage::Data);
    b = a;
    Reference ref;
    ref.offset = 0;
    ref.target_name = "left";
    ref.state = ReferenceState::Accepted;
    a.references = {ref};
    b.references = {ref};
    b.references[0].target_name = "right";
    options.target_masks = {{2, 1}};
    options.base_masks.clear();
    result = compare(a, b, options);
    check(measures(result).target_assessments[0], MaskUseState::Different, 1);
    b.references[0].target_name = "left";
    b.bytes[2] = std::byte{77};
    result = compare(a, b, options);
    check(measures(result).target_assessments[0], MaskUseState::NoDifference, 0);
    a = input({1, 2}, Storage::Data);
    b = input({1, 2, 3}, Storage::Data);
    options.target_masks.clear();
    options.base_masks = {{2, 1}};
    result = compare(a, b, options);
    check(measures(result).base_assessments[0], MaskUseState::Different, 1);
}
void uncertainty()
{
    auto a = input({0x90, 0xc3}), b = a;
    CompareOptions options;
    options.target_masks = {{0, 1}};
    a.diagnostics = {"Missing independent source evidence"};
    auto result = compare(a, b, options);
    need(!result.complete && measures(result).target_assessments[0].state == MaskUseState::Unknown,
         "Invalid input produced no-longer-needed finding");
    a = input({0x0f});
    b = a;
    result = compare(a, b, options);
    need(!result.complete && measures(result).target_assessments[0].state == MaskUseState::Unknown,
         "Invalid decode claimed an exact mask assessment");
    a = input({});
    a.bytes.assign(20, std::byte{0x90});
    a.size = a.bytes.size();
    b = a;
    options.instruction_limit = 1;
    options.target_masks = {{0, 1}, {19, 1}};
    result = compare(a, b, options);
    need(!result.complete, "Work-limit fixture completed unexpectedly");
    for (const auto& finding : measures(result).target_assessments)
        need(finding.state == MaskUseState::Unknown, "Partial analysis claimed a mask unnecessary");
    need(measures(result).target_assessments.back().analyzed_bytes == 0, "Unanalyzed suffix fabricated coverage");
    a = input({}, Storage::Bss);
    a.size = 1;
    b = input({1}, Storage::Data);
    options = {};
    options.base_masks = {{0, 1}};
    result = compare(a, b, options);
    need(measures(result).base_assessments[0].state == MaskUseState::Unknown,
         "BSS/initialized comparison fabricated usage evidence");
}
void oracle()
{
    std::mt19937 random(0x755a9);
    for (unsigned test = 0; test < 300; ++test) {
        auto a = input({}, Storage::Data), b = a;
        a.bytes.resize(random() % 41);
        b.bytes.resize(random() % 41);
        for (auto* item : {&a, &b}) {
            for (auto& byte : item->bytes)
                byte = std::byte(random() % 4);
            item->size = item->bytes.size();
        }
        CompareOptions options;
        options.row_limit = 0;
        for (auto pair : {std::pair{&a, &options.target_masks}, std::pair{&b, &options.base_masks}})
            if (pair.first->size)
                for (unsigned n = 0; n < 8; ++n) {
                    const auto at = random() % pair.first->size;
                    pair.second->push_back({at, 1 + random() % (pair.first->size - at)});
                }
        const auto result = compare(a, b, options);
        if (options.target_masks.empty() && options.base_masks.empty()) {
            need(!result.masked, "Empty requests created assessments");
            continue;
        }
        for (unsigned side = 0; side < 2; ++side) {
            const auto& own = side ? b : a;
            const auto& other = side ? a : b;
            const auto& requests = side ? options.base_masks : options.target_masks;
            const auto& findings = side ? measures(result).base_assessments : measures(result).target_assessments;
            need(findings.size() == requests.size(), "Oracle request count changed");
            for (std::size_t n = 0; n < requests.size(); ++n) {
                need(findings[n].span == requests[n], "Request order or geometry changed");
                std::uint64_t differences = 0;
                for (auto at = requests[n].offset; at < requests[n].offset + requests[n].size; ++at)
                    differences += at >= other.size || own.bytes[at] != other.bytes[at];
                check(findings[n], differences ? MaskUseState::Different : MaskUseState::NoDifference, differences);
            }
        }
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"code", code},
        {"data", data},
        {"uncertainty", uncertainty},
        {"oracle", oracle},
    });
}
