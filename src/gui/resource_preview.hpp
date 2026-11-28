#pragma once
#include "diffzilla/diff.hpp"
#include <memory>
#include <algorithm>
namespace diffzilla::gui
{
struct ResourcePrefixView {
    std::uint64_t declared_size;
    std::span<const std::optional<std::byte>> bytes;
};
inline std::shared_ptr<const diff::Result> resource_preview_result(std::optional<ResourcePrefixView> target,
                                                                   std::optional<ResourcePrefixView> base,
                                                                   bool target_missing, bool base_missing)
{
    for (const auto& p : {target, base})
        if (p && (p->bytes.size() > 4096 || p->bytes.size() > p->declared_size))
            throw ValidationError("Resource preview prefix exceeds its display/extent bound");
    auto result = std::make_shared<diff::Result>();
    result->complete = false;
    const auto count = std::max(target ? target->bytes.size() : 0, base ? base->bytes.size() : 0);
    constexpr char digits[] = "0123456789abcdef";
    for (std::size_t at = 0; at < count; at += 16) {
        diff::Row row;
        bool unknown = false, changed = false;
        for (int side = 0; side < 2; ++side) {
            const auto& p = side == 0 ? target : base;
            const auto& q = side == 0 ? base : target;
            if (!p || at >= p->bytes.size())
                continue;
            diff::Line line;
            line.offset = static_cast<std::uint32_t>(at);
            line.kind = diff::Line::Kind::Data;
            line.length = static_cast<std::uint8_t>(std::min<std::size_t>(16, p->bytes.size() - at));
            for (std::size_t n = at; n < at + line.length; ++n) {
                const auto& x = p->bytes[n];
                const auto y = q && n < q->bytes.size() ? q->bytes[n] : std::optional<std::byte>{};
                const bool tail = q ? n >= q->declared_size : (side == 0 ? base_missing : target_missing);
                const bool differs = x && ((y && x != y) || tail);
                unknown |= !x || (!y && !tail);
                changed |= differs;
                std::string token = "??";
                if (x) {
                    const auto v = std::to_integer<unsigned>(*x);
                    token = {digits[v >> 4], digits[v & 15]};
                }
                line.tokens.push_back({token, diff::TokenKind::Number, differs});
                line.tokens.push_back({" ", diff::TokenKind::Text});
            }
            (side == 0 ? row.target : row.base) = std::move(line);
        }
        row.change = unknown ? diff::Change::Unknown : changed ? diff::Change::Arguments : diff::Change::Equal;
        if (!unknown && changed && !row.target)
            row.change = diff::Change::BaseOnly;
        if (!unknown && changed && !row.base)
            row.change = diff::Change::TargetOnly;
        result->rows.push_back(std::move(row));
    }
    return result;
}
} // namespace diffzilla::gui
