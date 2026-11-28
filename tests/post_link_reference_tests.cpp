#include "diffzilla/post_link_mapping.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diff_fixture.hpp"
#include <chrono>
#include <iostream>
#include <limits>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool failed = false;
    try {
        f();
    } catch (const ValidationError&) {
        failed = true;
    }
    need(failed, "Invalid audit backing accepted");
}
std::vector<std::byte> word(std::uint32_t value)
{
    std::vector<std::byte> bytes(4);
    testing::put32(bytes, 0, value);
    return bytes;
}
PeImage image_word(std::uint32_t value, RelocationKind kind = RelocationKind::Dir32, bool fs = false)
{
    auto bytes = testing::SyntheticPe{false}.build();
    bytes[0x200] = fs ? std::byte{0x64} : kind == RelocationKind::Dir32 ? std::byte{0xa1} : std::byte{0xe8};
    if (fs)
        bytes[0x201] = std::byte{0xa1};
    testing::put32(bytes, fs ? 0x202 : 0x201, value);
    bytes[fs ? 0x206 : 0x205] = std::byte{0xc3};
    return parse_pe(std::move(bytes));
}
void fields()
{
    auto image = image_word(0x402000);
    PostLinkPatch patch{"patch", PostLinkLocation::Rva, 0x1001, 4, word(0x402010), "Reviewed field"};
    auto set = capture_post_link_patches(image, image.sha256(), {&patch, 1});
    ProjectReference r{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "target", 0, Rva{0x2000}};
    auto unbound = r; unbound.target_id.clear();
    const auto without_target = audit_post_link_reference(image, set, unbound, std::nullopt);
    need(!without_target.invalid_intent && !without_target.expected_value && !without_target.observations_match,
        "A relocation without a target acquired symbolic intent");
    auto result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2010}});
    need(result.original_value == 0x402000 && result.compiler_value == 0x402010u &&
             result.expected_value == 0x402010u && result.observations_match == true && result.intent_matches == true &&
             !result.invalid_intent && result.patches == std::vector<StableId>{"patch"},
         "Raw observations were confused with compiler intent");
    result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2014}});
    need(result.observations_match == true && result.intent_matches == false,
         "Wrong mapped target became matching intent");
    r.addend = -4;
    result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2014}});
    need(result.intent_matches == true, "Signed mapping addend was lost");
    r.addend = 0;
    r.observed_target = Rva{0x2004};
    result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2010}});
    need(result.observations_match == false && result.intent_matches == true,
         "Preimage excused a stale raw observation");
    r.observed_target = Rva{0x2000};
    for (const auto addend : {std::numeric_limits<std::int64_t>::min(), std::numeric_limits<std::int64_t>::max()}) {
        r.addend = addend;
        result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2010}});
        need(result.invalid_intent && !result.expected_value && !result.intent_matches,
             "Invalid intent overflow wrapped");
    }
    r.addend = 0;
    result = audit_post_link_reference(image, set, r, TargetValue{Rva{UINT32_MAX}});
    need(result.invalid_intent && !result.expected_value, "DIR32 VA overflow wrapped");
    result = audit_post_link_reference(image, set, r, {});
    need(!result.invalid_intent && !result.expected_value && !result.intent_matches &&
             result.compiler_value == 0x402010u,
         "Unknown target gained invented evidence");
    patch.preimage.reset();
    auto unknown = capture_post_link_patches(image, image.sha256(), {&patch, 1});
    result = audit_post_link_reference(image, unknown, r, TargetValue{Rva{0x2010}});
    need(!result.compiler_value && !result.intent_matches && result.expected_value == 0x402010u &&
             result.original_value == 0x402000,
         "Unknown compiler field became zero/equal");
    for (const auto decision : {ReferenceState::Rejected, ReferenceState::Unresolved}) {
        r.state = decision;
        result = audit_post_link_reference(image, unknown, r, TargetValue{Rva{0x2010}});
        need(result.decision == decision && !result.compiler_value && !result.expected_value &&
                 !result.observations_match && !result.intent_matches && !result.invalid_intent,
             "Numeric/unresolved decision gained symbolic authority");
    }
    r.state = ReferenceState::Accepted;
    const auto empty = capture_post_link_patches(image, image.sha256(), {});
    result = audit_post_link_reference(image, empty, r, TargetValue{Rva{0x2000}});
    need(result.patches.empty() && result.compiler_value == result.original_value && result.intent_matches == true,
         "Unpatched field changed");
    r.kind = static_cast<RelocationKind>(99);
    result = audit_post_link_reference(image, set, r, TargetValue{Rva{0x2010}});
    need(result.invalid_intent && !result.expected_value, "Unknown relocation kind acquired intent");
    r.kind = RelocationKind::Dir32;
    auto relative = image_word(0x2000 - 0x1005, RelocationKind::Rel32);
    patch.preimage = word(0x2010 - 0x1005);
    const auto relset = capture_post_link_patches(relative, relative.sha256(), {&patch, 1});
    r.kind = RelocationKind::Rel32;
    result = audit_post_link_reference(relative, relset, r, TargetValue{Rva{0x2010}});
    need(result.observations_match == true && result.intent_matches == true &&
             result.expected_value == 0x2010u - 0x1005u,
         "REL32 displacement/base arithmetic changed");
    for (const auto destination : {0x1000u, 0x1005u}) {
        patch.preimage = word(destination - 0x1005u);
        const auto backwards = capture_post_link_patches(relative, relative.sha256(), {&patch, 1});
        const auto field = audit_post_link_reference(relative, backwards, r, TargetValue{Rva{destination}});
        need(field.observations_match == true && field.intent_matches == true &&
                 field.expected_value == destination - 0x1005u,
             "Negative/zero REL32 displacement lost modulo-32 encoding");
    }
    r.kind = RelocationKind::Dir32;
    PostLinkPatch partial{"partial", PostLinkLocation::Rva, 0x1002, 1, std::vector<std::byte>{std::byte{0x21}},
                          "One byte"};
    auto partset = capture_post_link_patches(image, image.sha256(), {&partial, 1});
    result = audit_post_link_reference(image, partset, r, TargetValue{Rva{0x2100}});
    need(result.compiler_value == 0x402100u && result.intent_matches == true,
         "Partial field did not retain untouched raw bytes");
    partial.preimage.reset();
    partset = capture_post_link_patches(image, image.sha256(), {&partial, 1});
    result = audit_post_link_reference(image, partset, r, TargetValue{Rva{0x2100}});
    need(!result.compiler_value && !result.intent_matches, "Partial unknown preimage became a complete word");
    auto fs = image_word(4, RelocationKind::Dir32, true);
    patch.offset = 0x1002;
    patch.preimage = word(0);
    const auto fsset = capture_post_link_patches(fs, fs.sha256(), {&patch, 1});
    r.source = Rva{0x1002};
    r.kind = RelocationKind::Dir32;
    r.observed_target.reset();
    r.observed_absolute_value = 4;
    result = audit_post_link_reference(fs, fsset, r, TargetValue{0, true});
    need(result.original_value == 4 && result.compiler_value == 0u && result.expected_value == 0u &&
             result.observations_match == true && result.intent_matches == true && !result.invalid_intent,
         "Absolute zero/SEH field became an image address");
    r.addend = std::int64_t(std::numeric_limits<std::int32_t>::max()) + 1;
    result = audit_post_link_reference(fs, fsset, r, TargetValue{0, true});
    need(result.invalid_intent && !result.expected_value, "Out-of-subset COFF addend gained intent evidence");
    r.addend = std::numeric_limits<std::int32_t>::max();
    result = audit_post_link_reference(fs, fsset, r, TargetValue{0, true});
    need(!result.invalid_intent && result.expected_value == 0x7fffffffu, "Signed positive addend boundary was lost");
    r.addend = std::numeric_limits<std::int32_t>::min();
    result = audit_post_link_reference(fs, fsset, r, TargetValue{UINT32_MAX, true});
    need(!result.invalid_intent && result.expected_value == 0x7fffffffu, "Signed negative addend boundary was lost");
    r.addend = 0;
    r.kind = RelocationKind::Rel32;
    result = audit_post_link_reference(fs, fsset, r, TargetValue{0, true});
    need(result.invalid_intent && !result.expected_value, "Fixed target gained REL32 authority");
    refuses([&] { (void)audit_post_link_reference(image, fsset, r, TargetValue{0, true}); });
    r.kind = RelocationKind::Dir32;
    r.source = Rva{0x11ff};
    refuses([&] { (void)audit_post_link_reference(fs, fsset, r, TargetValue{0, true}); });
    r.source = Rva{0x1002};
    PostLinkLimits limits;
    limits.read_bytes = 3;
    refuses([&] { (void)audit_post_link_reference(fs, fsset, r, TargetValue{0, true}, limits); });
    auto observed_image = fs;
    auto observed_set = fsset;
    auto input = r;
    NativeTaskControl control;
    limits = {};
    control.progress = [&](const NativeTaskProgress& progress) {
        need(progress.phase == "post-link-reference-owned", "Premature audit observer");
        observed_image = image;
        observed_set = set;
        input = {};
        limits.work = 1;
        control = {};
    };
    result = audit_post_link_reference(observed_image, observed_set, input, TargetValue{0, true}, limits, &control);
    need(result.image_sha256 == fs.sha256() && result.patch_set_sha256 == fsset.sha256() && result.source == r.source &&
             result.intent_matches == true,
         "Audit retained mutable caller inputs");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)audit_post_link_reference(fs, fsset, r, TargetValue{0, true}, {}, &control);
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
        (void)audit_post_link_reference(fs, fsset, r, TargetValue{0, true}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Audit observer cleared captured cancellation");
}
void split_field()
{
    auto bytes = testing::SyntheticPe{false}.build();
    bytes.resize(0x1c00, std::byte{0x45});
    testing::put_section(bytes, 0, ".text", 0x1000, 0x1000, 0x800, 0x1000, 0x60000020);
    testing::put_section(bytes, 1, ".rdata", 0x2000, 0x400, 0x200, 0x400, 0x40000040);
    testing::put_section(bytes, 2, ".data", 0x3000, 0x200, 0x1a00, 0x200, 0xc0000040);
    bytes[0x17fe] = std::byte{4};
    bytes[0x17ff] = std::byte{0};
    bytes[0x200] = std::byte{0};
    bytes[0x201] = std::byte{0};
    const auto image = parse_pe(std::move(bytes));
    const PostLinkPatch patch{"split", PostLinkLocation::Rva, 0x1ffe, 4, word(0), "Split fixed field"};
    const auto patches = capture_post_link_patches(image, image.sha256(), {&patch, 1});
    ProjectReference reference;
    reference.source = Rva{0x1ffe};
    reference.observed_absolute_value = 4;
    const auto result = audit_post_link_reference(image, patches, reference, TargetValue{0, true});
    need(result.original_value == 4 && result.compiler_value == 0u && result.intent_matches == true &&
             result.patches == std::vector<StableId>{"split"},
         "Split field backing/patch identity was counted twice or misassembled");
}
void project_checks(const std::filesystem::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto project = fixture.project;
    testing::add_post_link_fixture(project);
    auto& declaration = testing::patch_row(project, "stamp")[5];
    const auto hash = sha256(testing::patch_preimage());
    const auto at = declaration.find(hash);
    need(at != declaration.npos, "Fixture hash missing");
    declaration.replace(at, hash.size(), sha256(word(0x402010)));
    testing::patch_row(project, "preimage-low")[5] = R"({"version":1,"offset":0,"bytes":"1020"})";
    testing::patch_row(project, "preimage-high")[5] = R"({"version":1,"offset":2,"bytes":"4000"})";
    project.symbols[1].rva = Rva{0x2010};
    auto diagnostics = check_project(project, {}, &image);
    need(diagnostics.empty(), "Matching compiler intent or immutable raw observation was rejected");
    {
        auto many = project;
        many.symbols[1].rva = Rva{0x2014};
        for (unsigned i = 0; i < 300; ++i) {
            auto copy = many.references[0];
            copy.id = "field-" + std::to_string(i);
            many.references.push_back(std::move(copy));
        }
        const auto limited = check_project(many, {}, &image);
        need(std::count_if(limited.begin(), limited.end(),
                           [](const auto& d) { return d.code == "post-link-reference-intent"; }) == 256 &&
                 std::count_if(limited.begin(), limited.end(),
                               [](const auto& d) { return d.code == "post-link-reference-diagnostics-truncated"; }) ==
                     1,
             "Reference diagnostics exceeded their bound or lost their incomplete marker");
    }
    project.symbols[1].rva = Rva{0x2014};
    diagnostics = check_project(project, {}, &image);
    need(std::any_of(diagnostics.begin(), diagnostics.end(),
                     [](const auto& d) { return d.code == "post-link-reference-intent"; }),
         "Mismatched compiler target was not diagnosed");
    project.symbols[1].rva = Rva{0x2010};
    project.references[0].observed_target = Rva{0x2010};
    diagnostics = check_project(project, {}, &image);
    need(std::any_of(diagnostics.begin(), diagnostics.end(),
                     [](const auto& d) { return d.code == "observation-mismatch"; }),
         "Known preimage overrode stale raw metadata");
    project.references[0].observed_target = Rva{0x2000};
    auto& rows = testing::patch_evidence(project).rows;
    rows.erase(
        std::remove_if(rows.begin(), rows.end(), [](const auto& row) { return row[1] == "post-link-preimage-v1"; }),
        rows.end());
    auto& unknown = testing::patch_row(project, "stamp")[5];
    const auto encoded = '"' + sha256(word(0x402010)) + '"';
    const auto position = unknown.find(encoded);
    need(position != unknown.npos, "Known fixture hash missing");
    unknown.replace(position, encoded.size(), "null");
    diagnostics = check_project(project, {}, &image);
    need(std::any_of(diagnostics.begin(), diagnostics.end(),
                     [](const auto& d) { return d.code == "post-link-preimage-unknown"; }),
         "Unknown accepted preimage was silently validated");
    project.references[0].state = ReferenceState::Rejected;
    diagnostics = check_project(project, {}, &image);
    need(std::none_of(diagnostics.begin(), diagnostics.end(),
                      [](const auto& d) {
                          return d.code.starts_with("post-link-reference-") || d.code == "post-link-preimage-unknown";
                      }),
         "Rejected numeric field was reopened");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"fields", fields},
        {"split_field", split_field},
        {"project_checks", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); project_checks(root); }},
    });
}
