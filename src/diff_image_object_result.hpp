#pragma once
#include "create_module.hpp"
#include "diff_image_coverage.hpp"
#include "diff_numbered_links.hpp"
#include "diff_replica_routes.hpp"
#include <unordered_map>

namespace diffzilla::diff
{
std::string replica_scoring_digest(const ProjectReplicaRoutes&);
class ImageReplicaScoring {
  public:
    ImageReplicaScoring(const ProjectReplicaRoutes& routes, const ProjectReadView& model) : routes_(routes), model_(model) {}
    std::string digest(std::span<const ReplicaRouteRead>);
  private:
    std::string_view target(std::string_view);
    std::string_view weak(std::string_view);
    const ProjectReplicaRoutes& routes_;
    const ProjectReadView& model_;
    std::map<std::string, std::string, std::less<>> targets_, weak_;
};
// Only the object loop writes these fragments. Layout, numbered links, replica
// omissions and the rest of report finishing run on the combined current rows.
struct ImageObjectResult {
    struct Names {
        struct Protected { std::string name, object, symbol; };
        std::vector<std::vector<NameProposal>> groups;
        std::vector<NameComparisonRange> ranges;
        std::vector<std::string> withheld;
        std::unordered_map<std::uint32_t, Protected> protected_names;
        std::unordered_map<std::string, std::vector<std::string>> row_keys;
    };
    std::string key, mask_configuration, replica_digest;
    std::vector<ReplicaRouteRead> replica_reads;
    bool full_replica_proof = false;
    std::vector<std::uint8_t> rows, masks;
    std::vector<std::uint8_t> coverage_counts;
    std::vector<ImageCoverageSample> coverage;
    std::vector<ReferenceLink> links;
    std::map<std::string, std::size_t> counts;
    std::shared_ptr<const std::vector<CreateModuleSymbol>> module_symbols;
    std::string module_problem;
    Names names;
    std::size_t bytes() const;
};

struct ImageObjectResults {
    using Id = std::pair<std::string, std::string>;
    struct Entry {
        ImageInputDependencies proof;
        std::shared_ptr<const ImageObjectResult> result;
        std::size_t bytes;
    };
    ProjectReadView source;
    std::map<Id, Entry> entries;
    std::size_t bytes = 0;
};
std::vector<std::uint8_t> pack_image_object_result(const ImageObjectResult&);
std::shared_ptr<const ImageObjectResult> unpack_image_object_result(std::span<const std::uint8_t>);
} // namespace diffzilla::diff
