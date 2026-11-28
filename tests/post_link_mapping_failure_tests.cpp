#include "post_link_mapping_fixture.hpp"
#include "synthetic_pe.hpp"
#include "diffzilla/seed.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#ifdef _DEBUG
#error Run post-link mapping allocation injection only in Release.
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
std::string fingerprint(const PostLinkMapping& model)
{
    auto text = model.image_sha256() + ":" + std::to_string(model.retained_bytes()) + ":" +
                std::to_string(model.visited_records());
    for (const auto& patch : model.patches()) {
        text += patch.id + ":" + std::to_string(static_cast<unsigned>(patch.location)) + ":" +
                std::to_string(patch.offset) + ":" + std::to_string(patch.size) + ":" + patch.note;
        text += patch.preimage ? sha256(*patch.preimage) : "unknown";
    }
    return text;
}
std::uint64_t sweep(const Project& project)
{
    begin_allocations();
    const auto baseline = post_link_mapping(project);
    const auto counts = end_allocations();
    const auto expected = fingerprint(baseline);
    need(counts.calls < 4096, "Unexpected mapping allocation scale");
    std::uint64_t refused = 0, recovered = 0;
    for (std::uint64_t position = 0; position <= counts.calls; ++position) {
        std::optional<PostLinkMapping> actual;
        bool failed = false;
        fail_allocation_after(position);
        try {
            actual = post_link_mapping(project);
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const auto injected = end_allocation_failure();
        if (failed) {
            need(injected, "Unexpected non-injected allocation failure");
            ++refused;
        } else {
            // Allocation recovery is valid only with an identical complete model.
            need(actual && fingerprint(*actual) == expected, "Partial canonical preimage result");
            if (injected)
                ++recovered;
        }
        need(fingerprint(post_link_mapping(project)) == expected, "Failed mapping capture changed its source");
    }
    need(refused + recovered == counts.calls, "Missed a mapping allocation injection position");
    std::cout << "Allocation outcomes: refused=" << refused << "; complete recovery=" << recovered << '\n';
    return counts.calls;
}
std::string audit_fingerprint(const PostLinkReferenceAudit& audit)
{
    auto text = audit.image_sha256 + audit.patch_set_sha256 + ":" + std::to_string(audit.source.value) + ":" +
                std::to_string(static_cast<unsigned>(audit.kind)) + ":" +
                std::to_string(static_cast<unsigned>(audit.decision)) + ":" + std::to_string(audit.original_value) +
                ":" + std::to_string(audit.addend) + ":" + std::to_string(audit.invalid_intent);
    const auto optional = [&](const auto& value) { text += value ? ":" + std::to_string(*value) : ":unknown"; };
    optional(audit.compiler_value);
    optional(audit.expected_value);
    optional(audit.observations_match);
    optional(audit.intent_matches);
    if (audit.target)
        text += ":" + std::to_string(audit.target->value) + ":" + std::to_string(audit.target->absolute);
    else
        text += ":unknown-target";
    for (const auto& id : audit.patches)
        text += ":" + id;
    return text;
}
std::uint64_t audit_sweep(const PeImage& image, const PostLinkPatchSet& patches, const ProjectReference& reference)
{
    const auto action = [&] { return audit_post_link_reference(image, patches, reference, TargetValue{2, true}); };
    begin_allocations();
    const auto baseline = action();
    const auto counts = end_allocations();
    const auto expected = audit_fingerprint(baseline);
    need(counts.calls < 1000, "Unexpected audit allocation scale");
    std::uint64_t injected_count = 0;
    for (std::uint64_t at = 0; at <= counts.calls; ++at) {
        std::optional<PostLinkReferenceAudit> actual;
        bool failed = false;
        fail_allocation_after(at);
        try {
            actual = action();
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const bool injected = end_allocation_failure();
        if (injected)
            ++injected_count;
        if (failed)
            need(injected, "Unexpected audit memory failure");
        else
            need(actual && audit_fingerprint(*actual) == expected, "Partial reference audit");
        need(audit_fingerprint(action()) == expected, "Failed audit changed source observations");
    }
    need(injected_count == counts.calls, "Missed an audit allocation position");
    return counts.calls;
}
void replace(std::string& text, std::string_view a, std::string_view b)
{
    const auto at = text.find(a);
    need(at != text.npos, "Invalid allocation fixture edit");
    text.replace(at, a.size(), b);
}
} // namespace
int main()
{
    try {
        auto bytes = testing::SyntheticPe{false}.build();
        bytes.resize(16 * 1024 * 1024, std::byte{0x55});
        const auto image = parse_pe(std::move(bytes));
        auto project = create_project(image, "Patch mapping", "original.exe");
        testing::add_post_link_fixture(project);
        const auto faults = sweep(project);
        const auto mapping = post_link_mapping(project);
        const auto patches = capture_post_link_patches(image, mapping.image_sha256(), mapping.patches());
        ProjectReference reference;
        reference.source = Rva{0x1001};
        reference.observed_absolute_value = 0;
        const auto audit_faults = audit_sweep(image, patches, reference);
        reference.id.assign(16 * 1024 * 1024, 'x');
        reference.target_id = reference.id;
        begin_allocations();
        const auto audit = audit_post_link_reference(image, patches, reference, TargetValue{2, true});
        const auto audit_traffic = end_allocations();
        need(audit.compiler_value == 2u && audit.intent_matches == true && audit_traffic.requested_bytes < 16 * 1024,
             "Reference audit copied oversized metadata IDs");
        std::cout << "Reference audit allocation faults=" << audit_faults
                  << "; traffic=" << audit_traffic.requested_bytes << '\n';

        begin_allocations();
        const auto small = post_link_mapping(project);
        const auto traffic = end_allocations();
        need(small.patches().size() == 2 && traffic.requested_bytes < 128 * 1024,
             "Mapping capture copied the executable");
        auto large = project;
        auto& declaration = testing::patch_row(large, "stamp")[5];
        replace(declaration, "\"location\":\"rva\"", "\"location\":\"file\"");
        replace(declaration, "\"size\":4", "\"size\":2097152");
        const auto admission = [&](PostLinkMappingLimits limits) {
            bool refused = false;
            begin_allocations();
            try {
                (void)post_link_mapping(large, limits);
            } catch (const ValidationError&) {
                refused = true;
            }
            const auto count = end_allocations();
            need(refused && count.requested_bytes < 128 * 1024, "Invalid declaration allocated its 2 MiB preimage");
            return count.requested_bytes;
        };
        const auto incomplete = admission({});
        PostLinkMappingLimits limits;
        limits.preimage_bytes = 1024;
        const auto quota = admission(limits);
        auto unknown = project;
        auto& detail = testing::patch_row(unknown, "stamp")[5];
        detail = R"({"version":1)";
        for (unsigned i = 0; i < 300; ++i)
            detail += ",\"extra" + std::to_string(i) + "\":0";
        detail += '}';
        need(detail.size() < 4096, "Unknown-field fixture exceeds detail admission");
        bool closed = false;
        begin_allocations();
        try {
            (void)post_link_mapping(unknown);
        } catch (const ValidationError& error) {
            closed = std::string_view(error.what()).find("unknown detail field") != std::string_view::npos;
        }
        const auto excess = end_allocations();
        need(closed && excess.requested_bytes < 16 * 1024, "Unknown JSON keys allocated an unbounded field catalog");
        const auto bounded_error = [](const Project& input, PostLinkMappingLimits options, std::string_view marker) {
            bool refused = false;
            begin_allocations();
            try {
                (void)post_link_mapping(input, options);
            } catch (const ValidationError& error) {
                refused = std::string_view(error.what()).find(marker) != std::string_view::npos;
            }
            const auto allocation = end_allocations();
            need(refused && allocation.requested_bytes < 16 * 1024,
                 "Oversized ID was copied while reporting its refusal");
        };
        {
            auto oversized = project;
            testing::patch_row(oversized, "stamp")[0].assign(16 * 1024 * 1024, 'x');
            bounded_error(oversized, {}, "<oversized ID>");
        }
        {
            auto oversized = project;
            oversized.id.assign(16 * 1024 * 1024, 'x');
            PostLinkMappingLimits options;
            options.work = 0;
            bounded_error(oversized, options, "<oversized ID>");
        }
        {
            auto oversized = project;
            oversized.image.id.assign(16 * 1024 * 1024, 'x');
            bounded_error(oversized, {}, "oversized image ID");
        }
        std::cout << "Unknown-field refusal traffic=" << excess.requested_bytes << '\n';
        std::cout << "Post-link mapping allocation faults=" << faults
                  << "; small capture traffic=" << traffic.requested_bytes
                  << "; incomplete block refusal=" << incomplete << "; quota refusal=" << quota << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
