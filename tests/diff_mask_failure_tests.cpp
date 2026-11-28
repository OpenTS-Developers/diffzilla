#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "allocation_counter.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_masks.hpp"
#include "diffzilla/diff_settings.hpp"
#include <chrono>
#include <iostream>

#ifdef _DEBUG
#error Run allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
void need(bool value, const char* text)
{
    if (!value)
        throw std::runtime_error(text);
}
template <class F, class Check> void failures(const char* name, F operation, Check unchanged)
{
    begin_allocations();
    operation();
    const auto count = end_allocations().calls;
    need(count > 0, "No allocation positions captured");
    for (std::uint64_t n = 0; n < count; ++n) {
        fail_allocation_after(n);
        bool failed = false;
        try {
            operation();
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (const ValidationError&) {
            failed = true;
        }
        const bool triggered = end_allocation_failure();
        need(triggered && failed, "Allocation refusal returned success or missed its position");
        unchanged();
    }
    operation();
    unchanged();
    std::cout << name << ": " << count << " refusal positions\n";
}
void tests()
{
    DiffMask mask;
    mask.id = "mask";
    mask.image_sha256 = std::string(64, 'a');
    mask.symbol = "symbol";
    mask.offset = 2;
    mask.size = 4;
    mask.note = "Reviewed fixture";
    const auto empty = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
    const auto files = empty.files();
    const auto expected = with_diff_mask(empty, mask);
    failures(
        "add mask", [&] { need(with_diff_mask(empty, mask) == expected, "Mask writer changed bytes"); },
        [&] { need(empty.files() == files, "Writer mutated its input"); });
    failures(
        "parse masks", [&] { need(parse_diff_configuration(expected.files()) == expected, "Parser changed bytes"); },
        [&] { need(expected.masks()[0] == mask, "Parser mutated captured settings"); });
    auto edited = mask;
    edited.note = "Edited fixture";
    const auto changed = with_diff_mask(expected, edited);
    failures(
        "update mask", [&] { need(with_diff_mask(expected, edited) == changed, "Mask update changed bytes"); },
        [&] { need(expected.masks()[0] == mask, "Update mutated old revision"); });
    failures(
        "remove mask", [&] { need(without_diff_mask(expected, "mask") == empty, "Mask removal lost unrelated files"); },
        [&] { need(expected.masks()[0] == mask, "Removal mutated old revision"); });
    const DiffMaskPolicy policy{false, 8192};
    const auto disabled = with_diff_mask_policy(expected, policy);
    failures(
        "mask policy",
        [&] { need(with_diff_mask_policy(expected, policy) == disabled, "Policy writer changed bytes"); },
        [&] { need(expected.mask_policy().enabled, "Policy mutated old revision"); });
    diff::MaskScope scope;
    scope.original_image_sha256 = mask.image_sha256;
    scope.space = "image";
    scope.begin = 1000;
    scope.size = 16;
    scope.initialized_size = 16;
    scope.anchors = {{"symbol", "image", 1000, 16}};
    auto second = mask;
    second.id = "second";
    second.offset = 4;
    second.kind = DiffMaskKind::CompilerJunk;
    const std::vector masks{mask, second};
    failures(
        "resolve masks",
        [&] {
            const auto result = diff::resolve_masks(masks, scope);
            need(result.masked_bytes == 6 && result.applied.size() == 2 && result.findings.size() == 2,
                 "Resolution changed after refusal");
        },
        [&] {
            need(masks[0] == mask && masks[1] == second && scope.anchors.size() == 1,
                 "Resolution mutated caller state");
        });
    for (const auto storage : {diff::Storage::Code, diff::Storage::Data}) {
        diff::SymbolInput a;
        a.storage = storage;
        a.extent_source = diff::ExtentSource::Mapping;
        a.bytes = {std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
        a.size = a.bytes.size();
        auto b = a;
        b.bytes[1] = std::byte{2};
        diff::CompareOptions options;
        options.target_masks = {{1, 1}};
        const auto expected_result = diff::compare(a, b, options);
        failures(
            storage == diff::Storage::Code ? "masked code" : "masked data",
            [&] {
                const auto r = diff::compare(a, b, options);
                need(r.masked == expected_result.masked && r.complete, "Masked comparison changed after refusal");
            },
            [&] {
                need(a.bytes[1] == std::byte{1} && b.bytes[1] == std::byte{2} &&
                         options.target_masks == std::vector<diff::MaskSpan>{{1, 1}},
                     "Masked comparison changed public captures");
            });
        if (storage == diff::Storage::Data)
            for (const auto mode : {diff::DataViewMode::Hex, diff::DataViewMode::Words, diff::DataViewMode::Strings}) {
                diff::DataViewOptions presentation;
                presentation.mode = mode;
                const auto expected_view = diff::render_data_view(a, b, expected_result, presentation);
                failures(
                    "masked data presentation",
                    [&] {
                        const auto view = diff::render_data_view(a, b, expected_result, presentation);
                        need(view.row_count == expected_view.row_count &&
                                 view.rows.size() == expected_view.rows.size() &&
                                 view.rows[0].target_masked_bytes == 1 &&
                                 view.rows[0].masked_change == diff::Change::Equal,
                             "Masked view changed after refusal");
                    },
                    [&] {
                        need(a.bytes[1] == std::byte{1} && b.bytes[1] == std::byte{2} &&
                                 expected_result.masked->target_masks.size() == 1,
                             "View refusal changed captured masks");
                    });
            }
    }
    const auto root =
        std::filesystem::temp_directory_path() /
        ("diffzilla-mask-binding-failure-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    need(std::filesystem::create_directory(root), "Cannot create binding fault root");
    struct Cleanup {
        std::filesystem::path path;
        ~Cleanup()
        {
            std::error_code ignored;
            std::filesystem::remove_all(path, ignored);
        }
    } cleanup{root};
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    const auto object = diff::load_coff(fixture.object_path);
    const auto index = *diff::find_definition(object, "Entry");
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    auto configured = mask;
    configured.symbol = "entry";
    configured.image_sha256 = image.sha256();
    configured.offset = 1;
    configured.size = 1;
    editor.update_diff_configuration("Mask binding fault fixture", with_diff_mask({}, configured));
    const auto model = editor.draft();
    Listing listing(model, &image);
    const auto target = diff::project_symbol_input(model, image, listing, "entry");
    const auto base = diff::read_rebuilt_symbol(object, index);
    diff::CompareOptions initial;
    initial.target_masks = {{99, 1}};
    auto usage_options = initial;
    const auto usage_binding = diff::bind_project_masks(usage_options, model, &image, object, index, target, base);
    const auto usage_result = diff::compare(target, base, usage_options);
    const auto expected_usage = diff::assess_project_masks(usage_binding, usage_result);
    failures(
        "assess project masks",
        [&] {
            need(diff::assess_project_masks(usage_binding, usage_result) == expected_usage,
                 "Usage assessment changed after refusal");
        },
        [&] {
            need(usage_binding.usefulness.empty() &&
                     usage_result.masked->target_assessments[0].state == diff::MaskUseState::NoDifference,
                 "Usage refusal changed caller captures");
        });
    failures(
        "bind project masks",
        [&] {
            auto request = initial;
            try {
                const auto bound = diff::bind_project_masks(request, model, &image, object, index, target, base);
                need(bound.target.masked_bytes == 1 && request.mask_settings_resolved &&
                         request.target_masks.size() == 1 && request.target_masks.front() == diff::MaskSpan{1, 1},
                     "Binding changed after refusal");
            } catch (...) {
                need(request.target_masks == initial.target_masks && !request.mask_settings_resolved,
                     "Failed binding adopted partial options");
                throw;
            }
        },
        [&] {
            need(initial.target_masks == std::vector<diff::MaskSpan>{{99, 1}} &&
                     model.diff_configuration().masks()[0] == configured && target.pending_masks &&
                     model.work_stats().legacy_materializations == 0,
                 "Binding refusal changed captured request/model");
        });
    const auto archive = diff::parse_archive(testing::diff_archive_fixture(read_binary(fixture.object_path)));
    failures(
        "bind archive masks",
        [&] {
            auto request = initial;
            try {
                const auto bound = diff::bind_project_masks(request, model, &image, object, index, target, base, {},
                                                            nullptr, &archive, 3);
                need(bound.base_member_identity == archive.members()[3].identity &&
                         bound.base_input_sha256 == archive.sha256() &&
                         bound.base_file_offset == archive.members()[3].data_offset +
                                                       object.sections()[*object.symbols()[index].section].raw_offset,
                     "Archive refusal changed admitted coordinates");
            } catch (...) {
                need(request.target_masks == initial.target_masks && !request.mask_settings_resolved,
                     "Failed archive binding adopted partial options");
                throw;
            }
        },
        [&] {
            need(archive.members()[3].sha256 == object.sha256() && model.diff_configuration().masks()[0] == configured,
                 "Archive binding failure changed retained inputs");
        });
}
} // namespace
int main()
{
    try {
        tests();
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
