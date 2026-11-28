#include "diffzilla/post_link.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
#include <random>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool caught = false;
    try {
        action();
    } catch (const ValidationError&) {
        caught = true;
    }
    need(caught, "Invalid patch/read was accepted");
}
std::vector<std::byte> values(std::initializer_list<unsigned> numbers)
{
    std::vector<std::byte> result;
    for (const auto n : numbers)
        result.push_back(static_cast<std::byte>(n));
    return result;
}
PeImage split_image()
{
    auto bytes = testing::SyntheticPe{false}.build();
    bytes.resize(0x1e00, std::byte{0x45});
    testing::put_section(bytes, 0, ".text", 0x1000, 0x1000, 0x800, 0x1000, 0x60000020);
    testing::put_section(bytes, 1, ".rdata", 0x2000, 0x400, 0x200, 0x400, 0x40000040);
    testing::put_section(bytes, 2, ".data", 0x3000, 0x400, 0x1a00, 0x200, 0xc0000040);
    bytes[0x17fe] = std::byte{1};
    bytes[0x17ff] = std::byte{2};
    bytes[0x200] = std::byte{3};
    bytes[0x201] = std::byte{4};
    return parse_pe(std::move(bytes));
}
void basic()
{
    auto image = split_image();
    const auto original = image.sha256();
    const auto restored = values({9, 8, 7, 6});
    std::vector<PostLinkPatch> patches{
        {"split", PostLinkLocation::Rva, 0x1ffe, 4, restored, "Reviewed patch across sections"},
        {"header", PostLinkLocation::File, testing::SyntheticPe::optional + 64, 4, values({4, 3, 2, 1}), "Checksum"},
        {"overlay", PostLinkLocation::File, 0x1c00, 2, values({0, 0}), "Overlay stamp"},
        {"unknown", PostLinkLocation::File, 0x900, 4, {}, "Missing original preimage"}};
    auto captured = capture_post_link_patches(image, original, patches);
    need(captured.records().size() == 4 && captured.records()[0].backing.size() == 2, "Lost split backing");
    need(captured.records()[0].backing[0].file_offset == 0x17fe &&
             captured.records()[0].backing[1].file_offset == 0x200,
         "Assumed contiguous file backing");
    need(captured.records()[0].observed_sha256 == sha256(values({1, 2, 3, 4})) &&
             captured.records()[0].preimage_sha256 == sha256(restored),
         "Wrong logical hashes");
    need(!captured.preimage(3) && captured.preimage(0)->size() == 4, "Unknown preimage became bytes");
    const auto read = read_pre_link(image, captured, PostLinkLocation::Rva, 0x1ffd, 6);
    auto expected = values({0x45, 9, 8, 7, 6, 0}); // Last original byte is a generated instruction byte.
    expected.back() = image.bytes()[0x202];
    need(read.bytes == expected && read.uses.size() == 1 && read.uses[0].id == "split" && read.uses[0].bytes == 4,
         "Split restoration or provenance is wrong");
    need(read.image_sha256 == original && read.patch_set_sha256 == captured.sha256(), "Missing read identities");
    need(read_pre_link(image, captured, PostLinkLocation::File, 0x17ff, 1).bytes == values({8}),
         "Partial patch offset lost");
    need(read_pre_link(image, captured, PostLinkLocation::File, 0x200, 2).bytes == values({7, 6}),
         "RVA patch not applied to file read");
    need(read_pre_link(image, captured, PostLinkLocation::File, 0x1c00, 2).bytes == values({0, 0}),
         "Overlay not restored");
    need(read_pre_link(image, captured, PostLinkLocation::Rva, testing::SyntheticPe::optional + 64, 4).bytes ==
             values({4, 3, 2, 1}),
         "File patch not applied to RVA read");
    need(read_pre_link(image, captured, PostLinkLocation::File, 0x904, 2).uses.empty(),
         "Adjacent unknown patch interfered");
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::File, 0x8ff, 2); });
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::Rva, 0x10ff, 2); });
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::Rva, 0x31ff, 2); });
    need(sha256(image.bytes()) == original, "Original image changed");
    const auto copy = captured;
    const auto rvalue = std::move(captured);
    need(copy.sha256() == rvalue.sha256() && captured.records().size() == 4, "Rvalue invalidated immutable handle");
    patches[0].preimage->front() = std::byte{55};
    need(read_pre_link(image, copy, PostLinkLocation::Rva, 0x1ffe, 4).bytes == restored,
         "Caller mutation changed capture");
    need(capture_post_link_patches(image, original, patches).sha256() != copy.sha256(),
         "Preimage change did not change identity");
    patches[0].preimage = restored;
    patches[0].note += " reviewed";
    need(capture_post_link_patches(image, original, patches).sha256() != copy.sha256(),
         "Note change did not change identity");
    const auto empty = capture_post_link_patches(image, original, {});
    need(empty.records().empty() &&
             read_pre_link(image, empty, PostLinkLocation::File, image.bytes().size(), 0).bytes.empty(),
         "Empty patch set/read refused");
    auto other = parse_pe(testing::SyntheticPe{false}.build());
    refuses([&] { (void)read_pre_link(other, copy, PostLinkLocation::File, 0, 1); });
}
void invalid()
{
    const auto image = split_image();
    const PostLinkPatch good{"patch", PostLinkLocation::Rva, 0x1ffe, 4, values({0, 1, 2, 3}), "Reviewed"};
    const auto check = [&](const std::vector<PostLinkPatch>& patches) {
        refuses([&] { (void)capture_post_link_patches(image, image.sha256(), patches); });
    };
    check({good, good});
    auto bad = good;
    bad.id = "alias";
    bad.location = PostLinkLocation::File;
    bad.offset = 0x200;
    bad.size = 2;
    bad.preimage = values({0, 0});
    check({good, bad});
    bad = good;
    bad.size = 0;
    bad.preimage = std::vector<std::byte>{};
    check({bad});
    bad = good;
    bad.preimage = values({1});
    check({bad});
    bad = good;
    bad.id = "anchor:reserved";
    check({bad});
    bad = good;
    bad.id = std::string("a\0b", 3);
    check({bad});
    bad = good;
    bad.note = "\xc0\x80";
    check({bad});
    bad = good;
    bad.note = "";
    check({bad});
    bad = good;
    bad.offset = std::numeric_limits<std::uint64_t>::max();
    check({bad});
    bad = good;
    bad.size = std::numeric_limits<std::uint64_t>::max();
    bad.preimage.reset();
    check({bad});
    bad = good;
    bad.offset = 0x31ff;
    check({bad}); // Initialized tail into BSS.
    bad = good;
    bad.offset = 0x23ff;
    check({bad}); // Gap before next section.
    bad = good;
    bad.location = static_cast<PostLinkLocation>(99);
    check({bad});
    refuses([&] { (void)capture_post_link_patches(image, "", {&good, 1}); });
    auto limits = PostLinkLimits{};
    const auto limited = [&] {
        refuses([&] { (void)capture_post_link_patches(image, image.sha256(), {&good, 1}, limits); });
    };
    limits.preimage_bytes = 3;
    limited();
    limits = {};
    limits.parts = 1;
    limited();
    limits = {};
    limits.patches = 0;
    limited();
    limits = {};
    limits.sections = 1;
    limited();
    limits = {};
    limits.image_bytes = 64;
    limited();
    limits = {};
    limits.working_bytes = 4096;
    limited();
    limits = {};
    limits.work = 1;
    limited();
    limits = {};
    limits.working_bytes = 0;
    limited();
    const auto captured = capture_post_link_patches(image, image.sha256(), {&good, 1});
    limits = {};
    limits.read_bytes = 3;
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::Rva, 0x1ffe, 4, limits); });
    limits = {};
    limits.working_bytes = 4096;
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::File, 0, 1, limits); });
    refuses([&] { (void)read_pre_link(image, captured, PostLinkLocation::File, image.bytes().size(), 1); });
}
void positional_oracle()
{
    auto bytes = testing::SyntheticPe{false}.build();
    bytes.resize(0x10000, std::byte{0x56});
    std::mt19937 random(0x51a7);
    for (std::size_t i = 0xa00; i < bytes.size(); ++i)
        bytes[i] = static_cast<std::byte>(random() & 255);
    auto expected = bytes;
    std::vector<PostLinkPatch> patches;
    for (std::size_t i = 0; i < 200; ++i) {
        const auto start = 0xa00 + i * 64 + random() % 16;
        const auto size = 1 + random() % 32;
        std::vector<std::byte> preimage(size);
        for (auto& byte : preimage)
            byte = static_cast<std::byte>(random() & 255);
        std::copy(preimage.begin(), preimage.end(), expected.begin() + start);
        patches.push_back({"patch-" + std::to_string(i), PostLinkLocation::File, start, size, std::move(preimage),
                           "Deterministic independent positional oracle"});
    }
    std::shuffle(patches.begin(), patches.end(), random);
    const auto image = parse_pe(std::move(bytes));
    const auto capture = capture_post_link_patches(image, image.sha256(), patches);
    for (unsigned trial = 0; trial < 500; ++trial) {
        const auto start = random() % (expected.size() - 1024);
        const auto size = random() % 1024;
        const auto result = read_pre_link(image, capture, PostLinkLocation::File, start, size);
        need(result.bytes == std::vector<std::byte>(expected.begin() + start, expected.begin() + start + size),
             "Pre-link read differs from independent positional oracle");
        std::uint64_t used = 0;
        for (const auto& use : result.uses)
            used += use.bytes;
        std::uint64_t overlap = 0;
        for (const auto& patch : patches) {
            const auto left = std::max<std::uint64_t>(start, patch.offset);
            const auto right = std::min<std::uint64_t>(start + size, patch.offset + patch.size);
            if (left < right)
                overlap += right - left;
        }
        need(used == overlap, "Read patch-use byte count is not the physical intersection");
    }
}
void indexed_ranges()
{
    auto bytes = testing::SyntheticPe{false}.build();
    bytes.resize(0x10000, std::byte{0x55});
    auto image = parse_pe(std::move(bytes));
    std::vector<PostLinkPatch> input;
    for (unsigned i = 0; i < 4096; ++i)
        input.push_back({"p-" + std::to_string(i), PostLinkLocation::File, 0x1000 + i * 2, 1,
                         std::vector<std::byte>{static_cast<std::byte>(i & 255)}, "Indexed field"});
    auto captured = capture_post_link_patches(image, image.sha256(), input);
    PostLinkLimits limits;
    limits.work = 128;
    const auto selected = inspect_post_link_range(image, captured, PostLinkLocation::File, 0x1200, 4, limits);
    need(selected.intersections.size() == 2 && selected.intersections[0].offset == 0 &&
             selected.intersections[1].offset == 2,
         "Indexed range positions changed");
    need(read_pre_link(image, captured, PostLinkLocation::File, 0x1200, 4, limits).bytes == values({0, 0x55, 1, 0x55}),
         "Small reads scan the full patch catalog or restore wrong bytes");
    auto split = split_image();
    const std::vector<PostLinkPatch> patches{{"split", PostLinkLocation::Rva, 0x1ffe, 4, values({9, 8, 7, 6}), "Split"},
                                             {"unknown", PostLinkLocation::File, 0x900, 4, {}, "Unknown"}};
    auto mixed = capture_post_link_patches(split, split.sha256(), patches);
    const auto range = inspect_post_link_range(split, mixed, PostLinkLocation::Rva, 0x1ffd, 6);
    need(range.backing.size() == 2 &&
             range.intersections == std::vector<PostLinkIntersection>{{0, 1, 0, 2, true}, {0, 3, 2, 2, true}},
         "Split range lost logical/preimage positions");
    const auto unknown = inspect_post_link_range(split, mixed, PostLinkLocation::File, 0x8ff, 4);
    need(unknown.intersections == std::vector<PostLinkIntersection>{{1, 1, 0, 3, false}},
         "Inspection invented unknown bytes");
    const auto hash = split.sha256(), identity = mixed.sha256();
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        need(progress.phase == "post-link-range-owned", "Premature range observer");
        split = image;
        mixed = captured;
        limits.work = 1;
        control = {};
    };
    const auto owned = inspect_post_link_range(split, mixed, PostLinkLocation::Rva, 0x1ffd, 6, {}, &control);
    need(owned.image_sha256 == hash && owned.patch_set_sha256 == identity && owned.intersections == range.intersections,
         "Range inspection borrowed replaced source state");
}
void observers()
{
    auto image = split_image();
    const auto saved = image;
    auto pin = image.sha256();
    std::vector<PostLinkPatch> patches{{"patch", PostLinkLocation::Rva, 0x1ffe, 4, values({9, 8, 7, 6}), "Reviewed"}};
    PostLinkLimits limits;
    NativeTaskControl control;
    bool seen = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        need(progress.phase == "post-link-patches-owned", "Premature capture observer");
        seen = true;
        image = parse_pe(testing::SyntheticPe{false}.build());
        pin.clear();
        patches.clear();
        limits = {};
        limits.work = 1;
        control = {};
    };
    auto captured = capture_post_link_patches(image, pin, patches, limits, &control);
    need(seen && captured.image_sha256() == saved.sha256(), "Capture was not sealed before observer");
    image = saved;
    limits = {};
    const auto empty = capture_post_link_patches(image, image.sha256(), {});
    control.progress = [&](const NativeTaskProgress& progress) {
        need(progress.phase == "post-link-read-owned", "Premature read observer");
        image = parse_pe(testing::SyntheticPe{false}.build());
        captured = empty;
        limits = {};
        limits.work = 1;
        control = {};
    };
    const auto read = read_pre_link(image, captured, PostLinkLocation::Rva, 0x1ffe, 4, limits, &control);
    need(read.bytes == values({9, 8, 7, 6}) && read.image_sha256 == saved.sha256(),
         "Read input replaced during observer");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)capture_post_link_patches(saved, saved.sha256(), {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancel ignored");
    stop = {};
    control = {stop.get_token()};
    control.progress = [&](const NativeTaskProgress&) {
        stop.request_stop();
        control = {};
    };
    cancelled = false;
    try {
        (void)read_pre_link(saved, empty, PostLinkLocation::File, 0, 1, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Observer cleared captured cancellation");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"basic", basic},
        {"invalid", invalid},
        {"positional_oracle", positional_oracle},
        {"indexed_ranges", indexed_ranges},
        {"observers", observers},
    });
}
