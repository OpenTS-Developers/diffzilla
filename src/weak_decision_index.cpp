#include "weak_decision_index.hpp"
#include "diffzilla/project.hpp"
#include <map>
#include <tuple>
namespace diffzilla::detail
{
namespace
{
using Key = std::tuple<WeakUnitKind, std::string_view, std::string_view, FoldSourceContext, std::string_view>;
void need(bool value, std::string_view reason)
{
    if (!value)
        throw ValidationError("Weak decision index: " + std::string(reason));
}
} // namespace
struct WeakDecisionIndexData {
    WeakExternalModel model;
    std::map<Key, WeakReferenceDecision> decisions;
    std::size_t bytes = 0;
};
WeakDecisionIndex::WeakDecisionIndex(WeakExternalModel model, const NativeTaskControl* control)
{
    task_checkpoint(control);
    need(model.byte_basis != WeakByteBasis::CompilerPending,
         "compiler-pending weak metadata requires an image-backed audit before decision use");
    // The model was read within its own limits, which grow with the mapping; the index keeps 512 bytes a record
    // beside it, so its bound follows the model instead of refusing a model that was admitted.
    const std::size_t records =
        model.declarations.size() + model.projections.size() + model.ordinary_overrides.size();
    auto data = std::make_shared<WeakDecisionIndexData>();
    data->model = std::move(model);
    data->bytes = data->model.retained_bytes + sizeof(WeakDecisionIndexData);
    const std::size_t limit = data->bytes + 512 * records;
    std::map<std::string_view, const WeakExternalDeclaration*> declarations;
    const auto charge = [&] {
        task_checkpoint(control);
        need(data->bytes <= limit - 512, "The index exceeded its memory limit");
        data->bytes += 512;
    };
    for (const auto& d : data->model.declarations) {
        charge();
        need(declarations.emplace(d.id, &d).second, "duplicate declaration ID");
    }
    for (const auto& p : data->model.projections) {
        charge();
        const auto at = declarations.find(p.declaration_id);
        need(at != declarations.end(), "projection declaration is missing");
        const auto& d = *at->second;
        need(data->decisions
                 .emplace(Key{d.unit_kind, d.unit_id, p.reference_id, p.context, p.source_id},
                          WeakReferenceDecision{&p, nullptr})
                 .second,
             "duplicate scoped decision");
    }
    for (const auto& p : data->model.ordinary_overrides) {
        charge();
        need(data->decisions
                 .emplace(Key{p.unit_kind, p.unit_id, p.reference_id, p.context, p.source_id},
                          WeakReferenceDecision{nullptr, &p})
                 .second,
             "duplicate scoped decision");
    }
    task_checkpoint(control);
    data_ = std::move(data);
}
const WeakExternalModel& WeakDecisionIndex::model() const noexcept { return data_->model; }
std::size_t WeakDecisionIndex::retained_bytes() const noexcept { return data_->bytes; }
WeakReferenceDecision WeakDecisionIndex::exact(WeakUnitKind kind, std::string_view unit, std::string_view reference,
                                               FoldSourceContext context, std::string_view source) const
{
    const auto at = data_->decisions.find({kind, unit, reference, context, source});
    return at == data_->decisions.end() ? WeakReferenceDecision{} : at->second;
}
WeakReferenceDecision WeakDecisionIndex::select(WeakUnitKind kind, std::string_view unit, std::string_view reference,
                                                const FoldEmission* emission) const
{
    if (!emission)
        return exact(kind, unit, reference, FoldSourceContext::Canonical, {});
    need(kind == WeakUnitKind::Unit && emission->unit_id == unit, "source emission is outside the selected unit");
    const auto occurrence = exact(kind, unit, reference, FoldSourceContext::Emission, emission->id);
    if (occurrence.present())
        return occurrence; // An explicit ordinary result also stops inheritance.
    return exact(kind, unit, reference, FoldSourceContext::Member, emission->member_id);
}
} // namespace diffzilla::detail
