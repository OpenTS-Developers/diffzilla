#include "resource_inputs_fixture.hpp"
#include "diffzilla/diff_resource_inputs.hpp"
#include <algorithm>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool failed = false;
    try {
        work();
    } catch (const ValidationError&) {
        failed = true;
    }
    need(failed, "Expected resource input argument refusal");
}
void cases()
{
    const auto res_bytes = testing::resource_file_fixture();
    const auto file = parse_resource_file(res_bytes);
    auto pe_bytes = testing::resource_inputs_image_fixture();
    const auto image = inspect_pe_resources(parse_pe(pe_bytes));
    const std::vector<d::ResourceInput> inputs{{"actual-res", file}};
    const auto same = d::compare_resource_inputs(inputs, image);
    need(same.inventory_complete && !same.limited && same.declared_key_multiset_equal == true &&
             same.payload_content_equal == true && same.record_order_compatible == true && same.equal_payloads == 3 &&
             same.matched_keys == 3 && same.order_comparisons == 2 && same.equal_start_pairs == 0,
         "Matching RES and PE failed independent keys/content/order checks");
    need(same.inputs.size() == 1 && same.inputs[0].sha256 == file.sha256() && same.image_sha256 == image.sha256(),
         "Resource input provenance missing");
    for (const auto& row : same.rows) {
        need(row.input && row.image && !row.ambiguous && row.input->input == 0 &&
                 row.input->record < file.records().size() && *row.image < image.data_entries().size(),
             "Resource coordinate join is invalid");
        need(row.key == file.records()[row.input->record].key &&
                 file.records()[row.input->record].payload_sha256 == image.data_entries()[*row.image].payload_sha256,
             "Resource join used index/order instead of exact key");
        need(row.declared_image_rva == image.data_entries()[*row.image].data_rva &&
                 row.declared_image_size == image.data_entries()[*row.image].size && row.image_payload_state,
             "Resource match lost image geometry/backing context");
    }
    // Physical RES order need not be the sorted PE lookup-tree order.
    auto reordered = testing::resource_file_marker();
    reordered.insert(reordered.end(), res_bytes.begin() + 68, res_bytes.begin() + 104);
    reordered.insert(reordered.end(), res_bytes.begin() + 32, res_bytes.begin() + 68);
    reordered.insert(reordered.end(), res_bytes.begin() + 104, res_bytes.end());
    const std::vector<d::ResourceInput> reverse{{"reordered", parse_resource_file(reordered)}};
    const auto order = d::compare_resource_inputs(reverse, image);
    need(order.payload_content_equal == true && order.declared_key_multiset_equal == true &&
             order.record_order_compatible == false,
         "Packing-order mismatch became a payload/key mismatch");
    auto changed = res_bytes;
    changed[64] ^= std::byte{1};
    const std::vector<d::ResourceInput> wrong{{"changed", parse_resource_file(changed)}};
    const auto different = d::compare_resource_inputs(wrong, image);
    need(different.payload_content_equal == false && different.different_payloads == 1 &&
             different.equal_payloads == 2 && different.record_order_compatible == true,
         "Content mismatch was hidden or changed placement evidence");
    auto first = testing::resource_file_marker();
    first.insert(first.end(), res_bytes.begin() + 32, res_bytes.begin() + 104);
    auto last = testing::resource_file_marker();
    last.insert(last.end(), res_bytes.begin() + 104, res_bytes.end());
    std::vector<d::ResourceInput> split{{"first", parse_resource_file(first)}, {"last", parse_resource_file(last)}};
    need(d::compare_resource_inputs(split, image).record_order_compatible == true,
         "Multiple RES file order was not preserved");
    std::reverse(split.begin(), split.end());
    need(d::compare_resource_inputs(split, image).record_order_compatible == false,
         "Supplied file order was inferred/sorted");
    auto duplicates = inputs;
    duplicates.push_back({"same-file-again", file});
    const auto ambiguous = d::compare_resource_inputs(duplicates, image);
    need(ambiguous.declared_key_multiset_equal == false && !ambiguous.payload_content_equal &&
             ambiguous.ambiguous_keys == 3 && ambiguous.unknown_payloads == 3 && !ambiguous.record_order_compatible,
         "Duplicate input files acquired a guessed winner");
    for (const auto& row : ambiguous.rows)
        need(row.ambiguous && !row.input && row.input_occurrences == 2, "Duplicate source coordinate became unique");
    auto repeated_tree = pe_bytes;
    const auto root = testing::synthetic_at(0x2200);
    testing::put16(repeated_tree, root + 14, 2);
    testing::put32(repeated_tree, root + 24, 10);
    testing::put32(repeated_tree, root + 28, 0x80000020);
    const auto ancestor = d::compare_resource_inputs(inputs, inspect_pe_resources(parse_pe(repeated_tree)));
    need(ancestor.inventory_complete && ancestor.ambiguous_keys == 3 && ancestor.unknown_payloads == 3 &&
             !ancestor.payload_content_equal && !ancestor.record_order_compatible,
         "Duplicate PE ancestors acquired unique input pairings");
    for (const auto& row : ancestor.rows)
        need(row.ambiguous && !row.image, "Ambiguous PE resource got a guessed data index");
    auto missing = d::compare_resource_inputs(std::span(split).first(1), image);
    need(missing.image_only_keys == 2 && missing.payload_content_equal == false,
         "Unprovided PE keys disappeared from input scope");
    auto reserved = pe_bytes;
    testing::put32(reserved, testing::synthetic_at(0x22d0), 0x3200);
    const auto unknown = d::compare_resource_inputs(inputs, inspect_pe_resources(parse_pe(reserved)));
    need(!unknown.payload_content_equal && unknown.unknown_payloads == 1 && unknown.equal_payloads == 2,
         "Unbacked linked payload matched input bytes");
    auto bad = pe_bytes;
    testing::put32(bad, testing::synthetic_at(0x2214), 0x80000000);
    const auto malformed = d::compare_resource_inputs(inputs, inspect_pe_resources(parse_pe(bad)));
    need(!malformed.inventory_complete && malformed.rows.empty() && !malformed.matched_keys &&
             !malformed.payload_content_equal,
         "Malformed PE graph published a partial input match inventory");
    const auto absent = inspect_pe_resources(parse_pe(testing::SyntheticPe{.imports = false}.build()));
    const auto empty = d::compare_resource_inputs({}, absent);
    need(empty.inventory_complete && empty.declared_key_multiset_equal == true && empty.payload_content_equal == true &&
             !empty.record_order_compatible && empty.order_comparisons == 0,
         "Empty inventories invented packing-order evidence");
    d::ResourceInputCompareLimits limits;
    limits.work = 1;
    const auto limited = d::compare_resource_inputs(inputs, image, limits);
    need(limited.limited && !limited.inventory_complete && limited.rows.empty() && !limited.matched_keys,
         "Work refusal published partial comparisons");
    limits = {};
    limits.image.paths = 1;
    need(d::compare_resource_inputs(inputs, image, limits).limited, "PE graph path expansion ignored component limits");
    limits = {};
    limits.retained_bytes = 4096;
    need(d::compare_resource_inputs(inputs, image, limits).limited, "Resource input index memory bound was ignored");
    limits = {};
    limits.records = 0;
    need(d::compare_resource_inputs(inputs, image, limits).limited, "Resource input record bound was ignored");
    auto duplicate_ids = duplicates;
    duplicate_ids[1].id = duplicate_ids[0].id;
    refuses([&] { (void)d::compare_resource_inputs(duplicate_ids, image); });
    auto invalid = inputs;
    invalid[0].id = std::string("bad\0id", 6);
    refuses([&] { (void)d::compare_resource_inputs(invalid, image); });
    auto replaceable = inputs;
    auto replace_image = image;
    limits = {};
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "resource-inputs-owned") {
            replaceable.clear();
            replace_image = absent;
            limits.work = 1;
            control = {};
        }
    };
    const auto sealed = d::compare_resource_inputs(replaceable, replace_image, limits, &control);
    need(sealed.payload_content_equal == true && sealed.image_sha256 == image.sha256() && sealed.inputs.size() == 1 &&
             sealed.inputs[0].id == "actual-res",
         "Callback replacement invalidated needed resource inputs/options/observer");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto&) {
        control = {};
        stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::compare_resource_inputs(inputs, image, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Replacing public resource input observer lost cancellation");
    control = {};
    control.progress = [](const auto&) { throw ValidationError("resource-input-observer-sentinel"); };
    bool propagated = false;
    try {
        (void)d::compare_resource_inputs(inputs, image, {}, &control);
    } catch (const ValidationError& e) {
        propagated = std::string_view(e.what()) == "resource-input-observer-sentinel";
    }
    need(propagated, "Resource input observer became a component refusal");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
    });
}
