#pragma once
#include "diffzilla/project_read.hpp"
#include <cstdint>
namespace diffzilla::detail
{
// Private bridge: model-read enumerates actual owners and native trees; the
// project layer supplies dynamic-payload charges without a reverse dependency.
class ProjectReadBackingSink
{
  public:
    virtual ~ProjectReadBackingSink() = default;
    // False means the live allocation is already covered. Its children/payload
    // must then be skipped. Callers retain every source during the traversal.
    virtual bool block(const void*, std::uint64_t bytes) = 0;
    virtual void model(const Project&) = 0;
    virtual void header(const ProjectReadView&) = 0;
    virtual void record(const LogicalSection&) = 0;
    virtual void record(const Module&) = 0;
    virtual void record(const Contribution&) = 0;
    virtual void record(const ProjectSymbol&) = 0;
    virtual void record(const ProjectReference&) = 0;
    virtual void record(const OpaqueType&) = 0;
    virtual void record(const Diagnostic&) = 0;
    virtual void record(const CsvDocument&) = 0;
    virtual void record(const FoldGroup&) = 0;
    virtual void record(const FoldMember&) = 0;
    virtual void record(const ComparisonUnit&) = 0;
    virtual void record(const FoldEmission&) = 0;
    virtual void record(const FoldReferenceChoice&) = 0;
};
struct ProjectBackingLimits {
    std::uint64_t bytes = 512ull * 1024 * 1024;
    std::size_t blocks = 2000000;
};
struct ProjectBackingCharge {
    std::uint64_t bytes = 0;
    std::size_t blocks = 0;
};
// Conservative reachable storage, with native nodes/owners deduplicated.
// Header settings/origin payloads may be charged more than once across owners.
// No flattening, filesystem IO or incomplete estimate is returned.
ProjectBackingCharge project_backing_charge(std::span<const ProjectReadView>, ProjectBackingLimits = {},
                                            const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
