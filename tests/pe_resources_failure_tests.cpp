#include "pe_resources_fixture.hpp"
#include "resource_file_fixture.hpp"
#include "resource_inputs_fixture.hpp"
#include "diffzilla/diff_resource_inputs.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <iostream>
#include <type_traits>
#ifdef _DEBUG
#error Run resource allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace
{
void need(bool value, const char* problem)
{
    if (!value)
        throw std::runtime_error(problem);
}
void add(std::string& out, std::string_view value)
{
    out += std::to_string(value.size()) + ":";
    out += value;
}
template <class T>
    requires std::is_arithmetic_v<T>
void add(std::string& out, T value)
{
    add(out, std::to_string(value));
}
template <class T> void opt(std::string& out, const std::optional<T>& value)
{
    if (value) {
        out += '+';
        add(out, *value);
    } else
        out += '?';
}
std::string fingerprint(const PeResourceLayout& value)
{
    std::string out;
    add(out, value.sha256());
    add(out, static_cast<int>(value.state()));
    add(out, value.problem());
    opt(out, value.problem_rva());
    add(out, value.retained_bytes());
    add(out, value.directory().rva);
    add(out, value.directory().size);
    for (const auto& node : value.directories()) {
        for (auto n : {std::uint64_t(node.offset), std::uint64_t(node.characteristics), std::uint64_t(node.timestamp),
                       std::uint64_t(node.major), std::uint64_t(node.minor), std::uint64_t(node.named_count),
                       std::uint64_t(node.id_count), std::uint64_t(node.duplicate_keys), std::uint64_t(node.aligned),
                       std::uint64_t(node.entries_sorted)})
            add(out, n);
        for (const auto& e : node.entries) {
            add(out, e.offset);
            add(out, e.raw_name);
            add(out, e.raw_target);
            add(out, e.target);
            add(out, e.duplicate_key);
            add(out, e.subdirectory);
            add(out, e.name.named);
            add(out, e.name.id);
            add(out, e.name.text.size());
            for (auto c : e.name.text)
                add(out, static_cast<unsigned>(c));
        }
    }
    for (const auto& e : value.data_entries()) {
        for (auto n : {std::uint64_t(e.offset), std::uint64_t(e.data_rva), std::uint64_t(e.size),
                       std::uint64_t(e.codepage), std::uint64_t(e.reserved), std::uint64_t(e.aligned)})
            add(out, n);
        add(out, static_cast<int>(e.payload_state));
        opt(out, e.payload_sha256);
        opt(out, e.initialized_bytes);
        opt(out, e.reserved_bytes);
        opt(out, e.unmapped_bytes);
        add(out, e.problem);
    }
    if (value.statistics()) {
        const auto& s = *value.statistics();
        out += '+';
        for (auto n : {s.directories,
                       s.entries,
                       s.data_entries,
                       s.directory_alias_references,
                       s.data_alias_references,
                       s.duplicate_entry_keys,
                       s.data_entry_payload_bytes,
                       s.distinct_payload_rva_bytes,
                       s.initialized_payload_bytes,
                       s.reserved_payload_bytes,
                       s.unmapped_payload_bytes,
                       s.exact_payload_aliases,
                       s.overlapping_payloads,
                       s.payload_metadata_overlaps,
                       s.complete_payloads,
                       s.unknown_payloads,
                       s.invalid_payloads,
                       s.hashed_bytes,
                       s.payload_work_bytes,
                       std::uint64_t(s.metadata_storage_overlaps),
                       std::uint64_t(s.alignment_valid),
                       std::uint64_t(s.entry_order_valid)})
            add(out, n);
    } else
        out += '?';
    return out;
}
std::string fingerprint(const d::PeResourceComparison& v)
{
    std::string out;
    add(out, v.target_sha256);
    add(out, v.base_sha256);
    add(out, v.problem);
    add(out, v.retained_bytes);
    add(out, v.inventory_complete);
    add(out, v.limited);
    for (const auto& x : {v.raw_records_equal, v.tree_order_equal, v.resource_set_equal, v.directory_fields_equal,
                          v.timestamps_equal, v.payload_content_equal, v.declared_payload_layout_equal,
                          v.declared_payload_start_order_equal, v.codepages_equal, v.reserved_fields_equal})
        opt(out, x);
    for (const auto& x : {v.matched_resources, v.target_only_resources, v.base_only_resources, v.ambiguous_resources,
                          v.equal_payloads, v.different_payloads, v.unknown_payloads})
        opt(out, x);
    for (const auto& row : v.rows) {
        add(out, row.key);
        opt(out, row.target);
        opt(out, row.base);
        add(out, row.target_occurrences);
        add(out, row.base_occurrences);
        add(out, row.ambiguous);
        opt(out, row.content_equal);
        opt(out, row.declared_layout_equal);
        opt(out, row.codepage_equal);
        opt(out, row.reserved_equal);
    }
    return out;
}
std::string fingerprint(const ResourceFile& file)
{
    std::string out;
    add(out, file.sha256());
    add(out, file.raw_bytes().size());
    add(out, file.retained_bytes());
    const auto& s = file.statistics();
    for (auto n : {s.records, s.payload_bytes, s.header_bytes, s.alignment_padding_bytes, s.nonzero_padding_bytes,
                   s.header_extension_bytes, s.duplicate_keys, s.duplicate_records})
        add(out, n);
    for (const auto& r : file.records()) {
        for (auto n :
             {std::uint64_t(r.offset), std::uint64_t(r.header_size), std::uint64_t(r.payload_offset),
              std::uint64_t(r.size), std::uint64_t(r.data_version), std::uint64_t(r.version),
              std::uint64_t(r.characteristics), std::uint64_t(r.memory_flags), std::uint64_t(r.language),
              std::uint64_t(r.header_extension_offset), std::uint64_t(r.header_extension_size),
              std::uint64_t(r.name_padding_zero), std::uint64_t(r.data_padding_zero), std::uint64_t(r.duplicate_key)})
            add(out, n);
        for (const auto* name : {&r.type, &r.name}) {
            add(out, name->named);
            add(out, name->id);
            add(out, name->text.size());
            for (const auto unit : name->text)
                add(out, static_cast<std::uint16_t>(unit));
        }
        add(out, r.key);
        add(out, r.payload_sha256);
    }
    return out;
}
std::string fingerprint(const d::ResourceInputComparison& c)
{
    std::string out;
    add(out, c.image_sha256);
    add(out, c.retained_bytes);
    add(out, c.inventory_complete);
    add(out, c.limited);
    add(out, c.problem);
    opt(out, c.declared_key_multiset_equal);
    opt(out, c.payload_content_equal);
    opt(out, c.record_order_compatible);
    for (const auto& value : {c.matched_keys, c.input_only_keys, c.image_only_keys, c.ambiguous_keys, c.equal_payloads,
                              c.different_payloads, c.unknown_payloads})
        opt(out, value);
    add(out, c.order_comparisons);
    add(out, c.equal_start_pairs);
    for (const auto& input : c.inputs) {
        add(out, input.id);
        add(out, input.sha256);
    }
    for (const auto& row : c.rows) {
        add(out, row.key);
        add(out, row.input_occurrences);
        add(out, row.image_occurrences);
        add(out, row.ambiguous);
        opt(out, row.content_equal);
        opt(out, row.image);
        opt(out, row.declared_image_rva);
        opt(out, row.declared_image_size);
        if (row.image_payload_state)
            add(out, static_cast<int>(*row.image_payload_state));
        else
            add(out, -1);
        add(out, row.input.has_value());
        if (row.input) {
            add(out, row.input->input);
            add(out, row.input->record);
        }
    }
    return out;
}
template <class Work, class Unchanged> void sweep(const char* label, Work work, Unchanged unchanged)
{
    begin_allocations();
    const auto baseline = work();
    const auto count = end_allocations().calls;
    const auto expected = fingerprint(baseline);
    std::size_t refused = 0;
    need(count > 0, "No resource allocation positions");
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<decltype(work())> result;
        fail_allocation_after(n);
        try {
            result = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Resource allocation fault did not fire");
        if (result)
            need(fingerprint(*result) == expected, "Allocation fault returned partial or altered resource evidence");
        else
            ++refused;
        unchanged();
    }
    need(fingerprint(work()) == expected, "Resource retry changed evidence");
    std::cout << label << ": " << count << " positions; " << refused << " refusals\n";
}
void run()
{
    const auto res_bytes = testing::resource_file_fixture();
    const auto res_pristine = res_bytes;
    const auto res_unchanged = [&] { need(res_bytes == res_pristine, "RES allocation fault changed caller input"); };
    sweep("Win32 RES records and names", [&] { return parse_resource_file(res_bytes); }, res_unchanged);
    const auto marker = testing::resource_file_marker();
    sweep("Win32 RES marker-only file", [&] { return parse_resource_file(marker); }, res_unchanged);
    auto duplicate_res = res_bytes;
    duplicate_res.insert(duplicate_res.end(), res_bytes.begin() + 32, res_bytes.begin() + 68);
    sweep("Win32 RES duplicate records", [&] { return parse_resource_file(duplicate_res); }, res_unchanged);
    auto long_res = testing::resource_file_marker();
    testing::resource_file_record(long_res, {true, 0, std::u16string(512, u'A')}, {true, 0, std::u16string(512, u'B')},
                                  1033, {});
    sweep("Win32 RES long exact names", [&] { return parse_resource_file(long_res); }, res_unchanged);

    const auto input_image = inspect_pe_resources(parse_pe(testing::resource_inputs_image_fixture()));
    const std::vector<d::ResourceInput> input_files{{"actual", parse_resource_file(res_bytes)}};
    sweep("RES-to-PE inputs", [&] { return d::compare_resource_inputs(input_files, input_image); }, res_unchanged);
    auto repeated_inputs = input_files;
    repeated_inputs.push_back({"repeated", input_files[0].file});
    sweep(
        "RES-to-PE duplicate ambiguity", [&] { return d::compare_resource_inputs(repeated_inputs, input_image); },
        res_unchanged);
    d::ResourceInputCompareLimits work_limits;
    work_limits.work = 1;
    sweep(
        "RES-to-PE atomic work refusal",
        [&] { return d::compare_resource_inputs(input_files, input_image, work_limits); }, res_unchanged);
    auto large_res = testing::resource_file_marker();
    const std::vector<std::byte> large_payload(2 * 1024 * 1024);
    testing::resource_file_record(large_res, {false, 10, {}}, {false, 302, {}}, 1033, large_payload);
    const std::vector<d::ResourceInput> large_input{{"large", parse_resource_file(large_res)}};
    begin_allocations();
    const auto held_comparison = d::compare_resource_inputs(large_input, input_image);
    const auto input_traffic = end_allocations();
    need(held_comparison.inventory_complete && input_traffic.requested_bytes < 65536,
         "RES-to-PE comparison copied input payload storage");
    std::cout << "RES-to-PE 2 MiB held payload: " << input_traffic.requested_bytes << " allocation bytes\n";
    const auto absent_bytes = testing::SyntheticPe{.imports = false}.build();
    const auto absent = parse_pe(absent_bytes);
    auto large_bytes = absent_bytes;
    large_bytes.resize(16 * 1024 * 1024);
    const auto large = parse_pe(large_bytes);
    begin_allocations();
    const auto small = inspect_pe_resources(absent);
    const auto small_traffic = end_allocations();
    begin_allocations();
    const auto big = inspect_pe_resources(large);
    const auto large_traffic = end_allocations();
    need(small.state() == PeResourceState::NotPresent && big.state() == PeResourceState::NotPresent &&
             large_traffic.requested_bytes <= small_traffic.requested_bytes + 4096 &&
             large_traffic.requested_bytes < 65536,
         "Absent resource capture copied the executable");
    std::cout << "absent resource capture: " << small_traffic.requested_bytes << " bytes; 16 MiB overlay "
              << large_traffic.requested_bytes << " bytes\n";
    sweep(
        "resource absent capture", [&] { return inspect_pe_resources(absent); },
        [&] { need(std::ranges::equal(absent.bytes(), absent_bytes), "Absent capture changed image bytes"); });
    const auto bytes = testing::pe_resources_fixture();
    const auto image = parse_pe(bytes);
    const auto unchanged = [&] {
        need(std::ranges::equal(image.bytes(), bytes), "Fault changed original resource bytes");
    };
    sweep("resource graph and payload capture", [&] { return inspect_pe_resources(image); }, unchanged);
    auto cyclic = bytes;
    testing::put32(cyclic, testing::synthetic_at(0x2200) + 20, 0x80000000);
    const auto malformed = parse_pe(cyclic);
    sweep(
        "resource atomic graph refusal", [&] { return inspect_pe_resources(malformed); },
        [&] {
            need(std::ranges::equal(malformed.bytes(), cyclic), "Refusal changed source bytes");
            unchanged();
        });
    auto alias_bytes = bytes;
    testing::put32(alias_bytes, testing::synthetic_at(0x2200) + 0xd0, 0x2380);
    const auto alias = parse_pe(alias_bytes);
    sweep("resource exact payload aliases", [&] { return inspect_pe_resources(alias); }, unchanged);
    PeResourceLimits limits;
    limits.payload_bytes = 0;
    sweep("resource bounded payload evidence", [&] { return inspect_pe_resources(image, limits); }, unchanged);
    const auto capture = inspect_pe_resources(image), aliased = inspect_pe_resources(alias);
    sweep(
        "resource independent keyed comparison", [&] { return d::compare_pe_resources(capture, aliased); }, unchanged);
    auto duplicate_bytes = bytes;
    testing::put32(duplicate_bytes, testing::synthetic_at(0x2200) + 24, 10);
    const auto duplicate = inspect_pe_resources(parse_pe(duplicate_bytes));
    sweep(
        "resource duplicate ancestor ambiguity", [&] { return d::compare_pe_resources(duplicate, duplicate); },
        unchanged);
    d::PeResourceCompareLimits paths;
    paths.paths = 5;
    sweep(
        "resource bounded path expansion", [&] { return d::compare_pe_resources(capture, capture, paths); }, unchanged);
}
} // namespace
int main()
{
    try {
        run();
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        end_allocations();
        std::cerr << e.what() << '\n';
        return 1;
    }
}
