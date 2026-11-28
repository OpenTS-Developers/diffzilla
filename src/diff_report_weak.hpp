#pragma once
#include "diffzilla/diff_weak_declarations.hpp"
#include "json.hpp"

namespace diffzilla::diff::report_detail
{
// Resolver declarations are not byte samples. This registry admits all units
// against one aggregate budget and retains only counters after serialization.
class WeakRegistry
{
  public:
    explicit WeakRegistry(WeakContractPolicy policy) : policy_(policy) {}
    nlohmann::json observe(std::optional<std::vector<WeakDeclaration>> target,
                           std::optional<std::vector<WeakDeclaration>> base, std::optional<std::size_t> recorded_target,
                           std::vector<std::string> diagnostics, const NativeTaskControl* = nullptr);
    nlohmann::json summary() const;
    nlohmann::json settings() const;
    std::string text() const;
    bool gate_ready() const noexcept { return gate_ready_; }
    bool all_match() const noexcept { return all_match_; }
    // One unit's observations, recorded against a fresh registry, and their
    // replay. Merging in unit order equals observing in that order: counters
    // add, flags combine, and the aggregate limits are checked again.
    nlohmann::json contribution() const;
    void merge(const nlohmann::json&);

  private:
    WeakContractPolicy policy_;
    std::size_t admitted_ = 0, retained_ = 0, units_ = 0, unavailable_ = 0;
    std::size_t target_ = 0, base_ = 0, matched_ = 0, different_ = 0, target_only_ = 0, base_only_ = 0;
    std::size_t ambiguous_ = 0, incomplete_ = 0;
    bool gate_ready_ = true, all_match_ = true, analysis_complete_ = true;
    void charge(std::size_t);
    void admit(const std::vector<WeakDeclaration>&, const NativeTaskControl*);
};
} // namespace diffzilla::diff::report_detail
