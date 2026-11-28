#include "diffzilla/post_link.hpp"
#include "synthetic_pe.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#ifdef _DEBUG
#error Run post-link allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
template <class F, class Fingerprint> std::uint64_t sweep(F action, Fingerprint fingerprint)
{
    begin_allocations();
    const auto baseline = action();
    const auto counts = end_allocations();
    const auto expected = fingerprint(baseline);
    need(counts.calls < 1000, "Unexpected post-link allocation scale");
    for (std::uint64_t at = 0; at <= counts.calls; ++at) {
        using Value = decltype(baseline);
        std::optional<Value> result;
        bool failed = false;
        fail_allocation_after(at);
        try {
            result.emplace(action());
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const auto injected = end_allocation_failure();
        need(injected == failed, "Allocation error became partial success");
        if (!failed)
            need(result && fingerprint(*result) == expected, "Partial post-link result");
        need(fingerprint(action()) == expected, "Failed operation changed source evidence");
    }
    return counts.calls;
}
std::string capture_fingerprint(const PostLinkPatchSet& capture)
{
    std::string value = capture.sha256() + capture.image_sha256() + std::to_string(capture.retained_bytes());
    for (std::size_t i = 0; i < capture.records().size(); ++i) {
        const auto& r = capture.records()[i];
        value += r.id + r.note + r.observed_sha256;
        if (r.preimage_sha256)
            value += *r.preimage_sha256;
        if (auto bytes = capture.preimage(i))
            value += sha256(*bytes);
        for (const auto& part : r.backing)
            value += std::to_string(part.file_offset) + ":" + std::to_string(part.patch_offset) + ":" +
                     std::to_string(part.size);
    }
    return value;
}
std::string read_fingerprint(const PreLinkRead& read)
{
    auto value = sha256(read.bytes) + read.image_sha256 + read.patch_set_sha256;
    for (const auto& use : read.uses)
        value += use.id + ":" + std::to_string(use.bytes);
    return value;
}
std::string range_fingerprint(const PostLinkRange& range)
{
    auto text = range.image_sha256 + range.patch_set_sha256 + ":" + std::to_string(range.offset) + ":" +
                std::to_string(range.size);
    for (const auto& part : range.backing)
        text += ":" + std::to_string(part.file_offset) + ":" + std::to_string(part.patch_offset) + ":" +
                std::to_string(part.size);
    for (const auto& hit : range.intersections)
        text += ":" + std::to_string(hit.record) + ":" + std::to_string(hit.offset) + ":" +
                std::to_string(hit.patch_offset) + ":" + std::to_string(hit.size) + ":" +
                std::to_string(hit.preimage_known);
    return text;
}
} // namespace
int main()
{
    try {
        auto bytes = testing::SyntheticPe{false}.build();
        bytes.resize(16 * 1024 * 1024, std::byte{0x55});
        const auto image = parse_pe(std::move(bytes));
        const std::vector<PostLinkPatch> patches{
            {"entry", PostLinkLocation::Rva, 0x1000, 4, std::vector<std::byte>(4, std::byte{1}), "Entry preimage"},
            {"overlay", PostLinkLocation::File, 0x1000, 4, {}, "Unknown preimage"}};
        const auto action = [&] { return capture_post_link_patches(image, image.sha256(), patches); };
        const auto captured = action();
        const auto faults =
            sweep(action, capture_fingerprint) +
            sweep([&] { return read_pre_link(image, captured, PostLinkLocation::File, 0x1ff, 6); }, read_fingerprint);
        const auto range_faults =
            sweep([&] { return inspect_post_link_range(image, captured, PostLinkLocation::File, 0x1ff, 6); },
                  range_fingerprint);
        begin_allocations();
        const auto small = action();
        const auto traffic = end_allocations();
        need(small.records().size() == 2 && traffic.requested_bytes < 128 * 1024,
             "Small patch capture copied the 16 MiB PE");
        const std::vector<PostLinkPatch> large{{"large", PostLinkLocation::File, 0x2000, 2 * 1024 * 1024,
                                                std::vector<std::byte>(2 * 1024 * 1024, std::byte{3}),
                                                "Large preimage"}};
        PostLinkLimits limits;
        limits.preimage_bytes = 1024;
        bool refused = false;
        begin_allocations();
        try {
            (void)capture_post_link_patches(image, image.sha256(), large, limits);
        } catch (const ExportLimitError&) {
            refused = true;
        }
        const auto admission = end_allocations();
        need(refused && admission.requested_bytes < 128 * 1024, "Preimage copied before quota refusal");
        begin_allocations();
        const auto large_capture = capture_post_link_patches(image, image.sha256(), large);
        const auto payload = end_allocations();
        need(large_capture.preimage(0)->size() == 2 * 1024 * 1024 &&
                 payload.requested_bytes < 2 * 1024 * 1024 + 128 * 1024,
             "Preimage was copied more than once");
        bool missing = false;
        begin_allocations();
        try {
            (void)read_pre_link(image, captured, PostLinkLocation::File, 0, image.bytes().size());
        } catch (const ValidationError&) {
            missing = true;
        }
        const auto unknown_read = end_allocations();
        need(missing && unknown_read.requested_bytes < 128 * 1024,
             "Read allocated a full executable before unknown-preimage refusal");
        auto overlap = large;
        overlap.push_back({"overlap", PostLinkLocation::File, 0x2001, 2, {}, "Physical conflict"});
        bool conflicting = false;
        begin_allocations();
        try {
            (void)capture_post_link_patches(image, image.sha256(), overlap);
        } catch (const ValidationError&) {
            conflicting = true;
        }
        const auto conflict = end_allocations();
        need(conflicting && conflict.requested_bytes < 128 * 1024,
             "Capture copied a large preimage before overlap refusal");
        std::cout << "Indexed range allocation faults=" << range_faults << '\n';
        std::cout << "Post-link allocation faults=" << faults
                  << "; 16 MiB PE small-capture traffic=" << traffic.requested_bytes
                  << "; 2 MiB preimage traffic=" << payload.requested_bytes
                  << "; early refusal=" << admission.requested_bytes << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
