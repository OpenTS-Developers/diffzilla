#include "storage_proof_bytes.hpp"
#include <algorithm>
#include <limits>

namespace diffzilla::detail
{
std::vector<std::byte> read_storage_proof_bytes(const PeImage& image, const PostLinkPatchSet* compiler, Rva start,
                                                std::uint64_t size, SwitchProofBudget& budget)
{
    task_checkpoint(budget.control);
    if (size > std::numeric_limits<std::size_t>::max())
        throw SwitchProofLimit("switch storage byte read size exceeds address space");
    const auto count = static_cast<std::size_t>(size);
    budget.memory(count);
    if (!compiler)
        return image.read(start, size);

    // The output reservation escapes this scope. Only the indexed range/patch
    // bookkeeping and temporary provenance reply are released here.
    ScopedSwitchProofStaging transient(budget);
    const auto remaining = budget.staging_admission() - budget.staging;
    const auto allowance = std::min(remaining, std::size_t{32u * 1024 * 1024});
    constexpr auto maximum = std::size_t{512u * 1024 * 1024};
    if (allowance < 4096 || compiler->retained_bytes() > maximum - count ||
        allowance > maximum - count - compiler->retained_bytes())
        throw SwitchProofLimit("switch storage compiler-byte read admission exhausted");
    budget.memory(allowance);
    PostLinkLimits limits;
    limits.working_bytes = compiler->retained_bytes() + count + allowance;
    limits.read_bytes = count;
    NativeTaskControl quiet;
    if (budget.control)
        quiet.stop_token = budget.control->stop_token;
    return read_pre_link(image, *compiler, PostLinkLocation::Rva, start.value, size, limits, &quiet).bytes;
}
} // namespace diffzilla::detail
