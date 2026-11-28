#pragma once
#include "diffzilla/weak.hpp"
#include <memory>
namespace diffzilla::detail
{
// Borrowed from this index's immutable model. Keep an index copy while using it.
struct WeakReferenceDecision {
    const WeakReferenceProjection* weak = nullptr;
    const WeakOrdinaryOverride* ordinary = nullptr;
    bool present() const noexcept { return weak || ordinary; }
};
struct WeakDecisionIndexData;
// Consumes an already semantically parsed model. Construction rechecks unique
// keys/declaration joins; it does not replace project admission or image proofs.
// This owning index can be copied without invalidating borrowed decisions.
class WeakDecisionIndex
{
  public:
    explicit WeakDecisionIndex(WeakExternalModel, const NativeTaskControl* = nullptr);
    WeakDecisionIndex(const WeakDecisionIndex&) = default;
    WeakDecisionIndex& operator=(const WeakDecisionIndex&) = default;
    const WeakExternalModel& model() const noexcept;
    std::size_t retained_bytes() const noexcept;
    WeakReferenceDecision exact(WeakUnitKind, std::string_view unit, std::string_view reference, FoldSourceContext,
                                std::string_view source) const;
    WeakReferenceDecision select(WeakUnitKind, std::string_view unit, std::string_view reference,
                                 const FoldEmission* = nullptr) const;

  private:
    std::shared_ptr<const WeakDecisionIndexData> data_;
};
} // namespace diffzilla::detail
