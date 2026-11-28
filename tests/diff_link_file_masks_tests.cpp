#include "diffzilla/diff_linked.hpp"
#include "synthetic_pe.hpp"
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected whole-file symbol-mask refusal");
}
DiffMask decision(const PeImage& image)
{
    DiffMask m;
    m.id = "symbol";
    m.image_sha256 = image.sha256();
    m.unit = "unit";
    m.symbol = "mapped-id";
    m.location = DiffMaskLocation::Symbol;
    m.size = 1;
    m.side = DiffMaskSide::Both;
    m.kind = DiffMaskKind::Unsolved;
    m.note = "Reviewed synthetic symbol bytes";
    return m;
}
void run()
{
    auto bytes = testing::SyntheticPe{}.build();
    const auto original = parse_pe(bytes);
    bytes[testing::SyntheticPe::at(0x2110)] ^= std::byte{1};
    bytes[testing::SyntheticPe::at(0x2114)] ^= std::byte{1};
    const auto base = parse_pe(bytes);
    auto m = decision(original);
    std::vector<DiffMask> decisions{m};
    std::vector<d::LinkedSymbolMaskLocation> points{
        {m.id, DiffMaskSide::Target, d::MaskResolutionState::Applied, 0x2110, 8},
        {m.id, DiffMaskSide::Base, d::MaskResolutionState::Applied, 0x2114, 8}};
    const auto identity = sha256("synthetic native mask source");
    auto public_points = points;
    auto public_decisions = decisions;
    auto public_original = original;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        public_points.clear();
        public_decisions.clear();
        public_original = base;
    };
    const auto captured = d::capture_linked_symbol_masks(public_original, base, public_decisions, public_points,
                                                         identity, {}, 64 * 1024 * 1024, &control);
    need(captured.target_sha256() == original.sha256() && captured.decisions().size() == 1,
         "Capture borrowed mutable public inputs");
    auto copy = captured;
    auto moved = std::move(copy);
    need(copy.source_identity() == moved.source_identity(), "Move invalidated immutable location handle");
    d::LinkedOptions opts;
    opts.masks = decisions;
    opts.symbol_masks = captured;
    auto report = d::compare_linked_images(original, base, opts);
    need(report.raw_file.identical == false && report.raw_image.identical == false &&
             report.masked_file.identical == true && report.masked_file.excluded_bytes == 2 &&
             report.target_masks.masked_bytes == 1 && report.base_masks.masked_bytes == 1 &&
             report.target_masks.file_spans[0].offset == testing::SyntheticPe::at(0x2110) &&
             report.base_masks.file_spans[0].offset == testing::SyntheticPe::at(0x2114) &&
             report.symbol_mask_source_identity == identity && report.target_masks.findings[0].anchor_extent_known,
         "Whole-file masks lost independent PE locations or changed raw measures");
    auto duplicate = m;
    duplicate.id = "second-kind";
    duplicate.kind = DiffMaskKind::CompilerJunk;
    auto duplicate_points = points;
    for (auto point : points) {
        point.id = duplicate.id;
        duplicate_points.push_back(point);
    }
    opts.masks = {m, duplicate};
    opts.symbol_masks = d::capture_linked_symbol_masks(original, base, opts.masks, duplicate_points, identity);
    report = d::compare_linked_images(original, base, opts);
    need(report.target_masks.masked_bytes == 1 && report.target_masks.bytes_by_kind[4] == 1 &&
             report.target_masks.bytes_by_kind[3] == 1 && report.masked_file.excluded_bytes == 2,
         "Overlapping mask kinds double counted physical exclusion or lost category counts");
    const auto bind = [&](const auto& mask, const auto& locations) {
        return d::capture_linked_symbol_masks(original, base, std::span(&mask, 1), locations, identity);
    };
    m.offset = 8;
    opts.masks = {m};
    opts.symbol_masks = bind(m, points);
    report = d::compare_linked_images(original, base, opts);
    need(report.target_masks.findings[0].state == d::MaskResolutionState::OutsideAnchor &&
             !report.target_masks.masked_bytes,
         "Known extent permitted stale symbol offset");
    m.offset = 0;
    points[0].extent.reset();
    points[1].extent.reset();
    opts.masks = {m};
    opts.symbol_masks = bind(m, points);
    report = d::compare_linked_images(original, base, opts);
    need(report.masked_file.identical == true && !report.target_masks.findings[0].anchor_extent_known,
         "Unknown anchor extent was invented or lost its explicit byte range");
    points[1] = {m.id, DiffMaskSide::Base, d::MaskResolutionState::AmbiguousAnchor, {}, {}};
    opts.symbol_masks = bind(m, points);
    report = d::compare_linked_images(original, base, opts);
    need(report.base_masks.findings[0].state == d::MaskResolutionState::AmbiguousAnchor &&
             !report.base_masks.masked_bytes && report.masked_file.identical == false,
         "Ambiguous location excluded bytes");
    opts.masks_enabled = false;
    report = d::compare_linked_images(original, base, opts);
    need(!report.target_masks.masked_bytes && report.target_masks.findings[0].state == d::MaskResolutionState::Disabled,
         "Disabled symbol masks changed file comparison");
    opts.masks_enabled.reset();
    m.kind = DiffMaskKind::PostLinkPatch;
    m.patch = "pending-patch";
    opts.masks = {m};
    opts.symbol_masks = bind(m, points);
    report = d::compare_linked_images(original, base, opts);
    need(report.target_masks.findings[0].state == d::MaskResolutionState::MissingPatch &&
             !report.target_masks.masked_bytes,
         "Patch reference became a validated exclusion");
    m = decision(original);
    opts.masks = {m};
    opts.symbol_masks = bind(m, points);
    auto changed = opts;
    changed.masks[0].note = "Changed after capture";
    refuses([&] { (void)d::compare_linked_images(original, base, changed); });
    refuses([&] { (void)d::compare_linked_images(base, original, opts); });
    refuses([&] { (void)d::capture_linked_symbol_masks(original, base, std::span(&m, 1), points, identity, {}, 1); });
    auto invalid = points;
    invalid[0].rva.reset();
    refuses([&] { (void)bind(m, invalid); });
    invalid = points;
    invalid.push_back(points[0]);
    refuses([&] { (void)bind(m, invalid); });
    invalid = points;
    invalid[0].rva = original.image_size();
    refuses([&] { (void)bind(m, invalid); });
    // A named range may straddle initialized bytes and reserved PE geometry.
    auto partial_bytes = testing::SyntheticPe{}.build();
    testing::put32(partial_bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x240);
    const auto partial = parse_pe(partial_bytes);
    m = decision(partial);
    m.size = 8;
    points = {{m.id, DiffMaskSide::Target, d::MaskResolutionState::Applied, 0x31fc, 8},
              {m.id, DiffMaskSide::Base, d::MaskResolutionState::Applied, 0x31fc, 8}};
    opts.masks = {m};
    opts.symbol_masks = d::capture_linked_symbol_masks(partial, partial, opts.masks, points, identity);
    report = d::compare_linked_images(partial, partial, opts);
    need(report.target_masks.masked_bytes == 4 && report.target_masks.findings[0].clipped,
         "Reserved tail synthesized initialized file bytes");
    points[0].rva = 0x3200;
    points[1].rva = 0x3200;
    opts.symbol_masks = d::capture_linked_symbol_masks(partial, partial, opts.masks, points, identity);
    report = d::compare_linked_images(partial, partial, opts);
    need(!report.target_masks.masked_bytes &&
             report.target_masks.findings[0].state == d::MaskResolutionState::MissingBacking,
         "BSS symbol location became file backing");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::capture_linked_symbol_masks(partial, partial, opts.masks, points, identity, {}, 64 * 1024 * 1024,
                                             &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Location capture ignored cancellation");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", run},
    });
}
