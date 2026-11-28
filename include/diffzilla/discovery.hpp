#pragma once

#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"

namespace diffzilla {
struct Project;

// Read-only, transient discovery. Storage ownership is separate from reachable
// instructions; inline tables remain in a contiguous Code allocation.
struct DiscoveryLimits {
    std::size_t bytes = 64 * 1024;
    std::size_t instructions = 16384, blocks = 16384, edges = 32768, queue = 8192;
    std::size_t table_entries = 4096, tables = 64, results = 65536;
    std::size_t proof_steps = 262144;
    bool operator==(const DiscoveryLimits&) const = default;
};
enum class DiscoveryEdgeKind { Fallthrough, Branch, Call, Table };
enum class DiscoveryExitKind { Return, Trap, Indirect, Far, Invalid, Backing, Boundary,
                               KnownFunction, SharedCode, Detached, Conflict, Limit };
struct DiscoverySpan {
    Rva start;
    std::uint64_t end = 0;
    bool operator==(const DiscoverySpan&) const = default;
};
struct DiscoveryEdge {
    Rva source, target;
    DiscoveryEdgeKind kind = DiscoveryEdgeKind::Fallthrough;
    bool operator==(const DiscoveryEdge&) const = default;
};
struct DiscoveryExit {
    Rva source;
    std::optional<Rva> target;
    DiscoveryExitKind kind = DiscoveryExitKind::Boundary;
    bool operator==(const DiscoveryExit&) const = default;
};
struct DiscoveryTable {
    DiscoverySpan span;
    Rva dispatch;
    std::vector<Rva> destinations;
    bool confirmed = false;
    bool operator==(const DiscoveryTable&) const = default;
};
struct FunctionProposal {
    Rva entry;
    DiscoverySpan primary;
    StableId existing_owner;
    DiscoveryLimits limits;
    std::vector<DiscoverySpan> executable, alignment;
    std::vector<DiscoveryTable> tables;
    std::vector<DiscoveryEdge> edges;
    std::vector<DiscoveryExit> exits;
    std::vector<Rva> detached, reused, frontier;
    std::vector<std::string> diagnostics;
    std::size_t analyzed_bytes = 0, blocks = 0;
    bool complete = false, safe_layout = false, membership_ambiguous = false, limited = false;
    bool operator==(const FunctionProposal&) const = default;
};
FunctionProposal discover_function(const Project&, const PeImage&, Rva, DiscoveryLimits = {},
                                   const NativeTaskControl* = nullptr);
std::string discovery_report(const FunctionProposal&);

} // namespace diffzilla
