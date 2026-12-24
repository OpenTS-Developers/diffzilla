#include "diffzilla/alignment.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/scan.hpp"

#include <memory>

namespace diffzilla {

std::vector<ScannedCode> scan_all_code(Project& draft, const PeImage& image, const NativeTaskControl* control)
{
    std::vector<ScanScope> scopes;
    for (const auto& section : image.sections()) {
        if (!(section.characteristics & 0x20000000u) || !section.raw_size) continue;
        ScanScope scope;
        scope.begin = Rva{section.rva};
        scope.end = std::uint64_t{section.rva} + std::min(section.raw_size, section.virtual_size ? section.virtual_size : section.raw_size);
        scope.leave_out = true;
        // A scan needs an allocation, and this section can be without one.
        if (std::ranges::any_of(draft.contributions, [&](const Contribution& c) {
                return c.size && std::uint64_t{c.rva.value} + c.size > scope.begin->value && c.rva.value < scope.end; }))
            scopes.push_back(scope);
    }
    const auto scan = [&](Project& project) {
        std::vector<ScannedCode> out;
        for (const auto& scope : scopes) out.push_back({*scope.begin, scope.end, scan_references(project, image, scope, control)});
        return out;
    };
    const bool proofs = std::ranges::any_of(draft.required_features, [](const auto& feature) {
        return feature.first == "ordinary-data-view" || feature.first == "reference-source-classification"
            || feature.first == "function-owned-switch-storage" || feature.first == "function-owned-comparison-storage"; });
    if (!proofs || scopes.empty()) return scan(draft);

    // A stored proof depends on some of the relocations, and on how many the scans have recorded. The project can't be saved
    // if a proof is out of date, so the allocations that cause it are left out: first those that a proof reads, then all that
    // get a new relocation.
    std::set<StableId> skip;
    for (unsigned attempt = 0;; ++attempt) {
        for (auto& scope : scopes) scope.skip = skip;
        auto trial = std::make_unique<Project>(draft);
        auto out = scan(*trial);
        try {
            validate_switch_storage_adoption(draft, *trial, nullptr, control);
        } catch (const ValidationError&) {
            const auto before = skip.size();
            if (attempt == 0) {
                const auto bound = proof_allocations(draft, image, control);
                for (const auto& part : out) for (const auto& id : part.summary.changed) if (bound.contains(id)) skip.insert(id);
            }
            if (skip.size() == before) for (const auto& part : out) skip.insert(part.summary.added_in.begin(), part.summary.added_in.end());
            if (skip.size() == before) throw;
            continue;
        }
        draft = std::move(*trial);
        return out;
    }
}

} // namespace diffzilla
