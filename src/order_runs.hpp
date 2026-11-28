#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <span>
#include <vector>
namespace diffzilla::diff
{
// Fixed-width keys make both traversal and longest-run work linear.
inline std::vector<bool> longest_increasing_run(std::span<const std::uint64_t> keys, std::uint64_t *work = nullptr,
                                                const std::function<void()> &checkpoint = {})
{
    const auto none = std::numeric_limits<std::size_t>::max();
    std::vector<bool> flags(keys.size());
    bool sorted = true;
    for (std::size_t n = 1; n < keys.size(); ++n)
    {
        if (work)
            ++*work;
        if (keys[n] <= keys[n - 1])
        {
            sorted = false;
            break;
        }
    }
    if (sorted)
    {
        std::fill(flags.begin(), flags.end(), true);
        return flags;
    }
    struct Node
    {
        std::array<std::size_t, 2> child;
        std::size_t best;
    };
    std::vector<Node> nodes(1, Node{{none, none}, none});
    std::vector<std::size_t> previous(keys.size(), none), length(keys.size());
    const auto better = [&](std::size_t a, std::size_t b) {
        if (a == none)
            return b;
        if (b == none)
            return a;
        return length[a] > length[b] || (length[a] == length[b] && (keys[a] < keys[b] || (keys[a] == keys[b] && a > b)))
                   ? a
                   : b;
    };
    for (std::size_t n = 0; n < keys.size(); ++n)
    {
        if ((n & 255) == 0 && checkpoint)
            checkpoint();
        std::size_t at = 0, best = none;
        for (int bit = 63; bit >= 0 && at != none; --bit)
        {
            if (work)
                ++*work;
            const auto side = unsigned((keys[n] >> bit) & 1);
            if (side && nodes[at].child[0] != none)
                best = better(best, nodes[nodes[at].child[0]].best);
            at = nodes[at].child[side];
        }
        previous[n] = best;
        length[n] = best == none ? 1 : length[best] + 1;
        at = 0;
        nodes[at].best = better(nodes[at].best, n);
        for (int bit = 63; bit >= 0; --bit)
        {
            if (work)
                ++*work;
            const auto side = unsigned((keys[n] >> bit) & 1);
            if (nodes[at].child[side] == none)
            {
                const auto next = nodes.size();
                nodes.push_back(Node{{none, none}, none});
                nodes[at].child[side] = next;
            }
            at = nodes[at].child[side];
            nodes[at].best = better(nodes[at].best, n);
        }
    }
    for (auto n = nodes[0].best; n != none; n = previous[n])
        flags[n] = true;
    return flags;
}
struct OrderRun
{
    std::size_t begin, end, before;
};
template <class InOrder, class SameGroup>
std::vector<OrderRun> displaced_runs(std::size_t count, InOrder in_order, SameGroup same_group,
                                     std::uint64_t *work = nullptr)
{
    std::vector<std::size_t> next(count + 1, count);
    for (auto n = count; n-- > 0;)
    {
        if (work)
            ++*work;
        next[n] = in_order(n) ? n : next[n + 1];
    }
    std::vector<OrderRun> runs;
    for (std::size_t n = 0; n < count;)
    {
        if (work)
            ++*work;
        if (in_order(n))
        {
            ++n;
            continue;
        }
        auto end = n + 1;
        while (end < count && !in_order(end) && same_group(n, end))
        {
            if (work)
                ++*work;
            ++end;
        }
        runs.push_back({n, end, next[end]});
        n = end;
    }
    return runs;
}
} // namespace diffzilla::diff
