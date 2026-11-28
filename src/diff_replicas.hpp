#pragma once
#include "diff_project.hpp"
#include <memory>
namespace diffzilla::diff
{
inline constexpr std::uint32_t replica_discovery_version = 1;
enum class ReplicaSearchStatus { Complete, EvidenceIncomplete, WorkLimit, AllocationLimit, InvalidContext };
std::string_view replica_search_status_name(ReplicaSearchStatus) noexcept;
struct ReplicaLimits {
    std::size_t work = 2000000, indexed_symbols = 65536, cached_names = 4096;
    std::size_t members_per_name = 4096, member_bytes = 65536, total_bytes = 4 * 1024 * 1024;
    std::size_t retained_bytes = 16 * 1024 * 1024, triggers = 4096;
};
struct ReplicaMember {
    StableId symbol, module, owner, type;
    std::uint32_t rva = 0;
    std::uint64_t size = 0;
    ExtentSource extent_source = ExtentSource::Unknown;
    std::size_t symbolic_fields = 0, numeric_rejections = 0;
};
struct ReplicaTrigger {
    StableId member, reference;
    std::uint32_t offset = 0;
    std::uint8_t width = 0;
    bool selected_definition = false;
};
struct ReplicaCandidate {
    std::string id, name, content_sha256;
    std::vector<ReplicaMember> members;
    std::vector<ReplicaTrigger> triggers;
    std::optional<std::size_t> external_symbol;
};
struct ReplicaDiscovery {
    ReplicaSearchStatus status = ReplicaSearchStatus::Complete;
    std::size_t skipped_members = 0;
    std::vector<ReplicaCandidate> candidates;
    ReplicaLimits limits;
    bool complete() const noexcept { return status == ReplicaSearchStatus::Complete; }
};
// Per-request retained-view index. No project flattening, demangling, pairing
// change, score relaxation or mapping/export authority. Results own their data.
// The borrowed image must outlive this index and stay unchanged.
// An optional listing must belong to this exact revision and stay unchanged.
class ReplicaIndex
{
  public:
    ReplicaIndex(const ProjectReadView&, const PeImage&, const Listing* = nullptr, ReplicaLimits = {});
    ~ReplicaIndex();
    ReplicaIndex(const ReplicaIndex&) = delete;
    ReplicaIndex& operator=(const ReplicaIndex&) = delete;
    ReplicaDiscovery inspect(const SymbolInput&, const Object* = nullptr, const NativeTaskControl* = nullptr);

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
// Decorate sealed native evidence with exact, ordinary external declarations.
// Does not pair symbols or change native membership. Returns an owned copy.
ReplicaDiscovery bind_replica_declarations(const ReplicaDiscovery&, const Object&, const NativeTaskControl* = nullptr);
std::vector<std::string> replica_descriptions(const ReplicaDiscovery&, std::optional<MaskSpan> source_range = {});
} // namespace diffzilla::diff
