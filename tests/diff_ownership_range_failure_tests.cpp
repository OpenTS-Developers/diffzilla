#include "../src/diff_ownership_range.hpp"
#include "../src/revision_editor.hpp"
#include "diff_ownership_range_fixture.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Ownership range allocation injection is Release-only.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
void need(bool b, const char* why)
{
    if (!b)
        throw std::runtime_error(why);
}
std::uint64_t position = 0;
void run(const fs::path& root)
{
    testing::OwnershipRangeFixture f(root, true);
    const auto saved = load_project_snapshot(f.root);
    detail::RevisionEditor original(saved);
    const auto prepare = [&] {
        return d::prepare_ownership_range(original.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    };
    (void)prepare(); // Warm process-wide decoder and immutable-origin caches before counting.
    begin_allocations();
    auto baseline = prepare();
    const auto prepares = end_allocations().calls;
    begin_allocations();
    auto repeated = prepare();
    const auto repeated_prepares = end_allocations().calls;
    need(prepares == repeated_prepares, "Preparation allocation count is unstable after warmup");
    need(prepares > 0, "No preparation allocations");
    std::size_t prepare_refused = 0;
    for (std::uint64_t n = 0; n < prepares; ++n) {
        position = n;
        std::optional<d::OwnershipRangeReview> result;
        fail_allocation_after(n);
        try {
            result = prepare();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Preparation allocation position did not execute");
        if (result)
            need(result->summary().expressions.size() == 4 && result->summary().moved_fields.size() == 1 &&
                     result->summary().preserved_one_past.size() == 1,
                 "Returned preparation is incomplete");
        else
            ++prepare_refused;
        need(!original.is_dirty() && !original.can_undo() && original.draft().contributions().size() == 2,
             "Preparation failure changed editor");
    }
    need(prepare_refused > 0 && prepare().summary().expressions.size() == 4,
         "Preparation failure/retry control failed");
    detail::RevisionEditor warm(saved);
    const auto warm_review =
        d::prepare_ownership_range(warm.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    need(d::apply_ownership_range(warm, warm_review, f.image, true), "Application warmup failed");
    detail::RevisionEditor sample(saved);
    const auto sample_review =
        d::prepare_ownership_range(sample.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    begin_allocations();
    const bool applied = d::apply_ownership_range(sample, sample_review, f.image, true);
    const auto applies = end_allocations().calls;
    need(applied && applies > 0, "No application allocations");
    std::size_t apply_refused = 0;
    for (std::uint64_t n = 0; n < applies; ++n) {
        position = n;
        detail::RevisionEditor editor(saved);
        const auto review =
            d::prepare_ownership_range(editor.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
        bool complete = false;
        fail_allocation_after(n);
        try {
            complete = d::apply_ownership_range(editor, review, f.image, true);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Application allocation position did not execute");
        if (complete) {
            need(editor.is_dirty() && editor.draft().contributions().size() == 4 && editor.undo() && !editor.is_dirty(),
                 "Application return is incomplete");
        } else {
            ++apply_refused;
            need(!editor.is_dirty() && !editor.can_undo() && editor.draft().contributions().size() == 2,
                 "Failed application adopted partial history");
            need(d::apply_ownership_range(editor, review, f.image, true) && editor.undo() && !editor.is_dirty(),
                 "Application retry failed");
        }
    }
    need(apply_refused > 0, "No application refusals");
    need(load_project_snapshot(f.root).project().digest == saved.project().digest,
         "Allocation fault wrote mapping files");
    std::cout << "Preparation: " << prepares << " positions, " << prepare_refused
              << " refusals; application: " << applies << " positions, " << apply_refused
              << " refusals. Atomicity and retries passed.\n";
}
} // namespace
int main()
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-ownership-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path p;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(p, ec);
        }
    } cleanup{root};
    try {
        run(root);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
