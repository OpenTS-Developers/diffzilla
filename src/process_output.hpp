#pragma once
#include "process_runner.hpp"
#include <algorithm>
#include <limits>
namespace diffzilla::detail
{
// One execution's bounded byte capture. Caller validates the limit and policy.
// take() finalizes the capture; it is not an incremental consume operation.
class CapturedOutput
{
  public:
    CapturedOutput(std::size_t limit, ProcessOutputPolicy policy) : limit_(limit), policy_(policy) {}
    bool append(const char* data, std::size_t size)
    {
        if (policy_ == ProcessOutputPolicy::HardLimit) {
            const auto kept = std::min(size, limit_ - bytes_.size());
            bytes_.append(data, kept);
            discard(size - kept);
            return kept == size;
        }
        if (!limit_) {
            discard(size);
            return true;
        }
        if (size >= limit_) {
            discard(bytes_.size() + size - limit_);
            bytes_.assign(data + size - limit_, limit_);
            head_ = 0;
            return true;
        }
        const auto growth = std::min(size, limit_ - bytes_.size());
        bytes_.append(data, growth);
        data += growth;
        size -= growth;
        if (!size)
            return true;
        discard(size);
        const auto first = std::min(size, limit_ - head_);
        std::copy_n(data, first, bytes_.begin() + static_cast<std::ptrdiff_t>(head_));
        std::copy_n(data + first, size - first, bytes_.begin());
        head_ = (head_ + size) % limit_;
        return true;
    }
    std::string take() noexcept
    {
        if (head_)
            std::rotate(bytes_.begin(), bytes_.begin() + static_cast<std::ptrdiff_t>(head_), bytes_.end());
        return std::move(bytes_);
    }
    std::uint64_t discarded() const noexcept { return discarded_; }

  private:
    void discard(std::size_t value) noexcept
    {
        discarded_ += std::min<std::uint64_t>(value, std::numeric_limits<std::uint64_t>::max() - discarded_);
    }
    std::string bytes_;
    std::size_t limit_, head_ = 0;
    ProcessOutputPolicy policy_;
    std::uint64_t discarded_ = 0;
};
} // namespace diffzilla::detail
