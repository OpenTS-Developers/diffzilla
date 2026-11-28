#include "diffzilla/diff_masks.hpp"
#include "diffzilla/diff_settings.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
#include <random>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using ::diffzilla::test::require;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Invalid mask accepted");
}
DiffMask mask()
{
    DiffMask m;
    m.id = "mask";
    m.image_sha256 = std::string(64, 'a');
    m.unit = "unit";
    m.symbol = "parent";
    m.offset = 4;
    m.size = 8;
    m.note = "Reviewed difference";
    return m;
}
MaskScope scope()
{
    MaskScope s;
    s.original_image_sha256 = std::string(64, 'a');
    s.unit = "unit";
    s.space = "image";
    s.begin = 1000;
    s.size = 64;
    s.initialized_size = 64;
    s.file_offset = 200;
    s.rva = 0x1000;
    s.anchors = {{"parent", "image", 1000, 64}};
    return s;
}
MaskResolution one(const DiffMask& m, const MaskScope& s) { return resolve_masks(std::span(&m, 1), s); }
void state(const DiffMask& m, const MaskScope& s, MaskResolutionState expected)
{
    const auto r = one(m, s);
    require(r.findings.size() == 1 && r.findings[0].state == expected, "Wrong resolution state");
    if (expected != MaskResolutionState::Applied)
        require(r.masked_bytes == 0 && r.applied.empty(), "Unresolved mask applied");
}
void coordinates()
{
    auto m = mask();
    auto s = scope();
    auto r = one(m, s);
    require(r.masked_bytes == 8 && r.spans == std::vector<MaskSpan>{{4, 8}} && r.applied[0].decision == m,
            "Symbol geometry/provenance lost");
    m.location = DiffMaskLocation::File;
    m.symbol.clear();
    m.offset = 204;
    require(one(m, s).spans == r.spans, "Wrong file coordinates");
    m.location = DiffMaskLocation::Rva;
    m.offset = 0x1004;
    require(one(m, s).spans == r.spans, "Wrong RVA coordinates");
    s.rva.reset();
    state(m, s, MaskResolutionState::CoordinateUnavailable);
    s = scope();
    m = mask();
    s.begin += 8;
    s.size = 8;
    s.initialized_size = 8;
    r = one(m, s);
    require(r.spans == std::vector<MaskSpan>{{0, 4}} && r.findings[0].clipped, "Parent mask did not clip to child");
    m.offset = 60;
    state(m, s, MaskResolutionState::OutsideAnchor);
    m = mask();
    s = scope();
    s.anchors.clear();
    state(m, s, MaskResolutionState::MissingAnchor);
    s.anchors = {{"parent", "coff-section", 1000, 64}};
    state(m, s, MaskResolutionState::OtherStorage);
    s = scope();
    s.anchors.push_back(s.anchors[0]);
    state(m, s, MaskResolutionState::Applied);
    s.anchors.push_back({"parent", "image", 1001, 64});
    state(m, s, MaskResolutionState::AmbiguousAnchor);
    s = scope();
    s.initialized_size = 8;
    state(m, s, MaskResolutionState::MissingBacking);
    s.initialized_size = 0;
    state(m, s, MaskResolutionState::MissingBacking);
    s = scope();
    s.begin = 2000;
    state(m, s, MaskResolutionState::OutsideScope);
    s = scope();
    s.anchors[0].size.reset();
    s.anchors[0].start = std::numeric_limits<std::uint64_t>::max() - 2;
    state(m, s, MaskResolutionState::AddressOverflow);
    s = scope();
    s.original_image_sha256 = std::string(64, 'b');
    state(m, s, MaskResolutionState::OtherImage);
    s = scope();
    s.unit = "other";
    state(m, s, MaskResolutionState::OtherUnit);
    s = scope();
    s.side = DiffMaskSide::Base;
    state(m, s, MaskResolutionState::OtherSide);
    m.side = DiffMaskSide::Both;
    state(m, s, MaskResolutionState::Applied);
    s.policy.enabled = false;
    state(m, s, MaskResolutionState::Disabled);
}
void validation()
{
    for (const auto* note : {"", "   ", "bad\nnote"}) {
        auto m = mask();
        m.note = note;
        refuses([&] { validate_diff_mask(m); });
    }
    auto m = mask();
    m.image_sha256 = std::string(64, 'A');
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.size = 4097;
    refuses([&] { validate_diff_mask(m); });
    m.confirmed_large = true;
    validate_diff_mask(m);
    m = mask();
    m.size = 0;
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.offset = std::numeric_limits<std::uint64_t>::max();
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.location = DiffMaskLocation::File;
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.patch = "unrelated";
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.kind = DiffMaskKind::PostLinkPatch;
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.location = static_cast<DiffMaskLocation>(99);
    refuses([&] { validate_diff_mask(m); });
    m = mask();
    m.location = DiffMaskLocation::Rva;
    m.symbol.clear();
    m.offset = 0xfffffffc;
    refuses([&] { validate_diff_mask(m); });
    refuses([] { validate_diff_mask_policy({true, 0}); });
    refuses([] { validate_diff_mask_policy({true, 64 * 1024 * 1024 + 1}); });
    auto s = scope();
    s.side = DiffMaskSide::Both;
    refuses([&] { one(mask(), s); });
    s = scope();
    s.initialized_size = s.size + 1;
    refuses([&] { one(mask(), s); });
    auto duplicate = std::vector{mask(), mask()};
    refuses([&] { resolve_masks(duplicate, scope()); });
}
void admission()
{
    std::vector<DiffMask> masks(4096, mask());
    for (std::size_t i = 0; i < masks.size(); ++i) {
        masks[i].id = std::to_string(i);
        masks[i].note.assign(4000, 'x');
    }
    // Memory for masks grows with the masks: 4096 of them with long notes are resolved, not refused.
    bool refused = false;
    try {
        (void)resolve_masks(masks, scope());
    } catch (const ValidationError&) {
        refused = true;
    }
    require(!refused, "Resolver refused masks by the memory they need");
}
void intervals()
{
    std::mt19937 random(0x4d41534b);
    for (unsigned trial = 0; trial < 200; ++trial) {
        auto s = scope();
        s.size = 256;
        s.initialized_size = 256;
        s.anchors[0].size = 256;
        std::vector<bool> oracle(256);
        std::array<std::vector<bool>, 6> kinds;
        for (auto& kind : kinds)
            kind.resize(256);
        std::vector<DiffMask> masks;
        for (unsigned i = 0; i < 40; ++i) {
            auto m = mask();
            m.id = std::to_string(i);
            m.offset = random() % 256;
            m.size = std::min<std::uint64_t>(1 + random() % 32, 256 - m.offset);
            m.kind = static_cast<DiffMaskKind>(random() % 5);
            for (auto at = m.offset; at < m.offset + m.size; ++at) {
                oracle[at] = true;
                kinds[static_cast<unsigned>(m.kind)][at] = true;
            }
            masks.push_back(m);
        }
        const auto r = resolve_masks(masks, s);
        require(r.masked_bytes == static_cast<std::uint64_t>(std::ranges::count(oracle, true)),
                "Overlap counted twice");
        for (std::size_t i = 0; i < kinds.size(); ++i)
            require(r.bytes_by_kind[i] == static_cast<std::uint64_t>(std::ranges::count(kinds[i], true)),
                    "Wrong per-kind union");
        std::vector<bool> observed(256);
        std::uint64_t end = 0;
        for (const auto& span : r.spans) {
            require(span.offset >= end && span.size > 0, "Unordered/overlapping union");
            end = span.offset + span.size;
            for (auto at = span.offset; at < end; ++at)
                observed[at] = true;
        }
        require(observed == oracle, "Union changed locations");
    }
}
void settings()
{
    auto m = mask();
    m.id.clear();
    m.note = "Reviewed, \"quoted\" note";
    const auto c = with_diff_mask({}, m);
    require(c.masks().size() == 1 && c.masks()[0].id == "mask-1" && c.masks()[0].note == m.note,
            "CSV escaping/identity lost");
    require(with_diff_mask(c, m) == c && parse_diff_configuration(c.files()) == c, "Deduplication/roundtrip failed");
    auto aliased_files = c.files();
    NativeTaskControl mutation;
    mutation.progress = [&](const NativeTaskProgress&) { aliased_files.clear(); };
    require(parse_diff_configuration(aliased_files, &mutation) == c, "Settings callback mutated captured masks");
    const auto policy = with_diff_mask_policy(c, {false, 8192});
    require(!policy.mask_policy().enabled && policy.masks()[0] == c.masks()[0], "Policy dropped mask");
    auto preferences = policy.preferences();
    preferences.name = false;
    require(with_diff_preferences(policy, preferences).masks()[0] == c.masks()[0], "Preferences dropped mask");
    auto edited = c.masks()[0];
    edited.note = "Changed note";
    const auto changed = with_diff_mask(c, edited);
    require(changed.masks().size() == 1 && changed.masks()[0] == edited, "Update changed decision identity");
    require(without_diff_mask(c, "absent") == c && without_diff_mask(c, "mask-1").empty(), "Removal/no-op failed");
    const auto conflict =
        parse_diff_configuration({{"diff/ignored.csv", "id,unit,target,note\nmask-1,unit,target,Ignored\n"}});
    require(with_diff_mask(conflict, m).masks()[0].id == "mask-2", "Decision ID collision");
    auto files = c.files();
    files["diff/pairs.csv"] = "id,unit,target,base_symbol\nmask-1,unit,target,Name\n";
    refuses([&] { parse_diff_configuration(files); });
    for (const auto* body : {"enabled=1", "enabled='yes'", "confirmation_bytes=0", "confirmation_bytes=1.0",
                             "confirmation_bytes=-1", "unknown=true"}) {
        files = c.files();
        files["diff.toml"] = std::string("schema_version=1\n[masks]\n") + body + "\n";
        const auto loaded = parse_diff_configuration(files);
        const auto key = "masks." + std::string(body).substr(0, std::string(body).find('='));
        require(std::ranges::any_of(loaded.problems(), [&](const auto &problem) {
                    return problem.file == "diff.toml" && problem.message.starts_with(key + ":") &&
                           problem.message.size() > key.size() + 2;
                }) && loaded.mask_policy() == DiffMaskPolicy{} && std::ranges::equal(loaded.masks(), c.masks()),
                "Invalid mask setting was not reported and dropped while the file loaded");
    }
    refuses([&] { with_diff_mask_policy(c, {true, 4}); });
    for (const auto* suffix : {"0", "01", "-1", "4294967296"})
        require(!is_diff_configuration_path(std::string("diff/masks-") + suffix + ".csv"), "Bad partition admitted");
    require(is_diff_configuration_path("diff/masks.csv") && is_diff_configuration_path("diff/masks-1.csv"),
            "Mask family rejected");
    const auto header = "id,image_sha256,unit,location,symbol,offset,size,side,"
                        "kind,note,patch,confirmed_large\n";
    const auto row = [&](std::string offset, std::string size, std::string boolean) {
        return std::string("x,") + std::string(64, 'a') + ",unit,symbol,parent," + offset + "," + size +
               ",target,unsolved,Note,," + boolean + "\n";
    };
    require(parse_diff_configuration({{"diff/masks.csv", std::string(header) + row("0x4", "0x8", "false")}})
                    .masks()[0]
                    .offset == 4,
            "Hex range rejected");
    for (const auto* offset : {"+1", "-1", "1.0", "0x", "18446744073709551616", "1junk"})
        refuses(
            [&] { parse_diff_configuration({{"diff/masks.csv", std::string(header) + row(offset, "8", "false")}}); });
    refuses([&] { parse_diff_configuration({{"diff/masks.csv", std::string(header) + row("4", "8", "1")}}); });
}
void ownership()
{
    auto s = scope();
    std::vector masks{mask()};
    NativeTaskControl mutation;
    mutation.progress = [&](const NativeTaskProgress&) {
        masks.clear();
        s.anchors.clear();
        s.size = 0;
    };
    const auto r = resolve_masks(masks, s, &mutation);
    require(r.masked_bytes == 8 && r.applied[0].decision == mask(), "Callback mutated captured input");
    std::stop_source stop;
    NativeTaskControl control{stop.get_token()};
    stop.request_stop();
    bool cancelled = false;
    try {
        resolve_masks(std::vector{mask()}, scope(), &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Pre-cancellation ignored");
    std::stop_source midway;
    NativeTaskControl progress{midway.get_token()};
    progress.progress = [&](const NativeTaskProgress&) { midway.request_stop(); };
    cancelled = false;
    try {
        resolve_masks(std::vector{mask()}, scope(), &progress);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Progress cancellation ignored");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"coordinates", coordinates},
        {"validation", validation},
        {"admission", admission},
        {"intervals", intervals},
        {"settings", settings},
        {"ownership", ownership},
    });
}


TEST_CASE(mask_decision_count_does_not_limit_resolution)
{
    auto s = scope();
    std::vector<DiffMask> masks(65537, mask());
    for (std::size_t n = 0; n < masks.size(); ++n) masks[n].id = "m" + std::to_string(n);
    const auto result = resolve_masks(masks, s);
    require(result.findings.size() == masks.size() && result.applied.size() == masks.size() && result.masked_bytes == 8,
            "Every applicable decision must resolve beyond the old count limit");
}
