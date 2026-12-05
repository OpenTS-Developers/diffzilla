#pragma once
#include "diffzilla/fold.hpp"
#include "diffzilla/task.hpp"
#include <optional>
#include <string_view>
#include <vector>
namespace diffzilla
{
struct Project;
class ProjectReadView;
enum class ReplicatedPolicy { PerUnit, Single };
enum class ReplicatedUnitKind { Module, Unit };
enum class ReplicatedRoleKind {
    Initializer,
    InitializerHelper,
    Destructor,
    DestructorHelper,
    InitializerStorage,
    DestructorStorage,
    InitializerSlot
};
enum class ReplicatedEntityKind { Symbol, Emission, Reference };
struct ReplicatedDefinition {
    StableId id, home_copy, home_symbol;
    std::string linkage_name, verification_digest, provenance;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    bool operator==(const ReplicatedDefinition&) const = default;
};
struct ReplicatedCopy {
    StableId id, group, symbol, unit, module, owner;
    ReplicatedUnitKind unit_kind = ReplicatedUnitKind::Module;
    std::string raw_name, provenance;
    Rva start;
    std::optional<std::uint64_t> size;
    SectionKind storage = SectionKind::Data;
    SymbolBinding binding = SymbolBinding::Local;
    bool operator==(const ReplicatedCopy&) const = default;
};
struct ReplicatedRole {
    StableId id, copy, entity, parent, unit, module, owner;
    ReplicatedUnitKind unit_kind = ReplicatedUnitKind::Module;
    ReplicatedRoleKind role = ReplicatedRoleKind::Initializer;
    ReplicatedEntityKind entity_kind = ReplicatedEntityKind::Symbol;
    std::string raw_name, provenance;
    Rva start;
    std::optional<std::uint64_t> size;
    bool enabled = true;
    bool operator==(const ReplicatedRole&) const = default;
};
struct ReplicatedPolicyAcknowledgements {
    bool address_identity = false, initialization = false, destruction = false, runtime_scope = false;
    bool operator==(const ReplicatedPolicyAcknowledgements&) const = default;
};
struct ReplicatedPolicyRecord {
    StableId id, group, home_copy;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    std::string linkage_name, image_sha256, data_digest, lifecycle_digest, comparison_digest, provenance;
    ReplicatedPolicyAcknowledgements acknowledgements;
    std::size_t nonhome_initializers = 0, nonhome_destructors = 0, nonhome_slots = 0;
    bool suppress_all_initializers = false;
    bool operator==(const ReplicatedPolicyRecord&) const = default;
};
struct ReplicatedCorrespondence {
    StableId id, review, home, member, copy;
    std::string provenance;
    bool operator==(const ReplicatedCorrespondence&) const = default;
};

struct ReplicatedAliasPlacement {
    StableId id, review, alias, copy;
    std::string linkage, provenance;
    bool operator==(const ReplicatedAliasPlacement&) const = default;
};
struct ReplicatedDefinitions {
    std::vector<ReplicatedDefinition> groups;
    std::vector<ReplicatedCopy> copies;
    std::vector<ReplicatedRole> roles;
    std::vector<ReplicatedPolicyRecord> reviews;
    std::vector<ReplicatedCorrespondence> correspondences;
    std::vector<ReplicatedAliasPlacement> aliases;
    std::size_t visited_records = 0, retained_bytes = 0;
    bool operator==(const ReplicatedDefinitions&) const = default;
};
struct ReplicatedLimits {
    std::size_t groups = 4096, copies = 65536, roles = 65536;
    std::size_t visited_records = 4000000, retained_bytes = 128 * 1024 * 1024;
};
bool is_replicated_evidence_kind(std::string_view) noexcept;
bool is_replicated_review_evidence_kind(std::string_view) noexcept;
// Closed structural mapping records. Names, provenance and original geometry
// remain distinct from payload/lifecycle proof, export policy and link results.
// No image bytes are read and no caller callback runs before inputs are owned.
ReplicatedDefinitions replicated_definitions(const Project&, ReplicatedLimits = {}, const NativeTaskControl* = nullptr);
ReplicatedDefinitions replicated_definitions(const ProjectReadView&, ReplicatedLimits = {},
                                             const NativeTaskControl* = nullptr);
// While one is alive, this thread reads the records of one mapping revision once: a later read of the same revision
// gets a copy, when its limits allow what the first read counted. A read the limits refuse runs in full and throws
// as before. For work that reviews every group of one revision, where each review reads the records again.
class ReplicatedDefinitionsReuse {
  public:
    ReplicatedDefinitionsReuse() noexcept;
    ~ReplicatedDefinitionsReuse();
    ReplicatedDefinitionsReuse(const ReplicatedDefinitionsReuse&) = delete;
    ReplicatedDefinitionsReuse& operator=(const ReplicatedDefinitionsReuse&) = delete;
};
} // namespace diffzilla
