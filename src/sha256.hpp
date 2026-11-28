#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace diffzilla::detail {
// Incremental form of the pinned compression implementation. finish observes a
// copy, so callers can inspect a prefix digest and continue feeding bytes.
class Sha256 {
public:
    Sha256();
    void update(std::span<const std::byte> bytes);
    void update(std::string_view text) { update(std::as_bytes(std::span{text.data(), text.size()})); }
    std::string finish() const;
private:
    std::array<unsigned long, 8> state_{};
    std::array<unsigned char, 64> buffered_{};
    std::size_t buffered_size_ = 0;
    std::uint64_t bytes_ = 0;
};
} // namespace diffzilla::detail
