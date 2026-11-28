#include "diff_emission_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run compiler-fold allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace
{
void need(bool v, const char* message)
{
    if (!v)
        throw std::runtime_error(message);
}
std::string fingerprint(const FoldVerification& v)
{
    std::string out = v.group_id + v.dependency_digest + v.compiler_patch_set_sha256 + (v.valid ? "valid" : "invalid");
    for (const auto& d : v.diagnostics)
        out += d.code + ":" + d.entity_id + ":" + d.message;
    return out;
}
void unchanged(const Project& p, const Project& before)
{
    need(p.fold_groups == before.fold_groups && p.fold_members == before.fold_members,
         "Failed proof partially changed the draft");
}
void sweep(const Project& source, const PeImage& image, bool adopt)
{
    auto baseline = source;
    const auto expected = preview_fold_verification(source, image, "group");
    need(expected.valid, "Invalid failure fixture");
    begin_allocations();
    if (adopt)
        verify_fold(baseline, image, "group", expected.dependency_digest);
    else
        (void)preview_fold_verification(baseline, image, "group");
    const auto allocations = end_allocations();
    need(allocations.calls < 4000, "Unexpected proof allocation scale");
    std::uint64_t injected_count = 0, refused = 0;
    for (std::uint64_t at = 0; at <= allocations.calls; ++at) {
        auto candidate = source;
        std::optional<FoldVerification> result;
        bool failed = false;
        fail_allocation_after(at);
        try {
            if (adopt)
                verify_fold(candidate, image, "group", expected.dependency_digest);
            else
                result = preview_fold_verification(candidate, image, "group");
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (const ValidationError&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const bool injected = end_allocation_failure();
        if (injected)
            ++injected_count;
        if (failed) {
            need(injected, "Unexpected non-injected proof failure");
            unchanged(candidate, source);
            ++refused;
        } else if (adopt) {
            unchanged(candidate, baseline);
        } else {
            need(result && fingerprint(*result) == fingerprint(expected),
                 "Allocation recovery returned a partial proof");
            unchanged(candidate, source);
        }
    }
    need(injected_count == allocations.calls, "Missed a proof allocation failure position");
    std::cout << (adopt ? "Adoption" : "Preview") << " allocation faults=" << injected_count << "; refusals=" << refused
              << '\n';
}
} // namespace
int main()
{
    try {
        const auto root =
            std::filesystem::temp_directory_path() /
            ("diffzilla-fold-failure-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create fixture root");
        struct Cleanup {
            std::filesystem::path root;
            ~Cleanup()
            {
                std::error_code e;
                std::filesystem::remove_all(root, e);
            }
        } cleanup{root};
        testing::DiffEmissionFixture fixture(root);
        const auto image = load_pe(fixture.physical.image_path);
        auto project = load_project(fixture.root);
        testing::add_post_link_fixture(project);
        project.extra_tables.back().path = "evidence/compiler.csv";
        project.fold_groups[0].verification_digest.clear();
        for (auto& member : project.fold_members)
            member.declaration = DeclarationStatus::Reviewed;
        sweep(project, image, false);
        sweep(project, image, true);
        std::cout << "Compiler-fold failure atomicity passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
