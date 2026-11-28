#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_linked.hpp"
#include <algorithm>
namespace diffzilla::diff
{
struct LinkedSymbolMasksData {
    std::string target, base, source;
    std::vector<DiffMask> decisions;
    std::vector<LinkedSymbolMaskLocation> locations;
    std::size_t retained = 0;
};
namespace
{
void need(bool ok, const char* message)
{
    if (!ok)
        throw ValidationError(std::string("Linked symbol masks: ") + message);
}
bool sha(std::string_view value)
{
    return value.size() == 64 &&
           std::ranges::all_of(value, [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
auto key(const LinkedSymbolMaskLocation& value) { return std::pair(std::string_view(value.id), value.side); }
} // namespace
const std::string& LinkedSymbolMasks::target_sha256() const noexcept { return data_->target; }
const std::string& LinkedSymbolMasks::base_sha256() const noexcept { return data_->base; }
const std::string& LinkedSymbolMasks::source_identity() const noexcept { return data_->source; }
std::size_t LinkedSymbolMasks::retained_bytes() const noexcept { return data_->retained; }
std::span<const DiffMask> LinkedSymbolMasks::decisions() const noexcept { return data_->decisions; }
const DiffMask* LinkedSymbolMasks::decision(std::string_view id) const noexcept
{
    const auto at = std::ranges::lower_bound(data_->decisions, id, {}, &DiffMask::id);
    return at != data_->decisions.end() && at->id == id ? &*at : nullptr;
}
const LinkedSymbolMaskLocation* LinkedSymbolMasks::location(std::string_view id, DiffMaskSide side) const noexcept
{
    const auto wanted = std::pair(id, side);
    const auto at = std::ranges::lower_bound(data_->locations, wanted, {}, key);
    return at != data_->locations.end() && key(*at) == wanted ? &*at : nullptr;
}
LinkedSymbolMasks capture_linked_symbol_masks(const PeImage& target, const PeImage& base,
                                              std::span<const DiffMask> public_decisions,
                                              std::span<const LinkedSymbolMaskLocation> public_locations,
                                              std::string_view public_source, const DiffMaskPolicy& public_policy,
                                              std::size_t budget, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(budget && budget <= 64 * 1024 * 1024,
         "The record count or memory limit was exceeded");
    need(sha(target.sha256()) && sha(base.sha256()) && sha(public_source), "invalid source/image identity");
    const auto target_size = target.image_size(), base_size = base.image_size();
    std::uint64_t retained = 4096 + public_decisions.size() * 512ull + public_locations.size() * 256ull;
    const auto charge = [&](std::uint64_t n) {
        if (retained > budget || n > budget - retained)
            throw ExportLimitError("Linked symbol mask retention exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        retained += n;
    };
    charge(0);
    for (const auto& value : public_decisions) {
        detail::task_checkpoint(control);
        need(value.id.size() <= 4096 && value.unit.size() <= 4096 && value.symbol.size() <= 4096 &&
                 value.note.size() <= 4096 && value.patch.size() <= 4096 && value.image_sha256.size() <= 64,
             "decision text limit exceeded");
        charge(4ull * (value.id.size() + value.unit.size() + value.symbol.size() + value.note.size() +
                       value.patch.size() + value.image_sha256.size()));
    }
    for (const auto& value : public_locations) {
        detail::task_checkpoint(control);
        need(value.id.size() <= 4096, "location identity too long");
        charge(4ull * value.id.size());
    }
    auto out = std::make_shared<LinkedSymbolMasksData>();
    out->target = target.sha256();
    out->base = base.sha256();
    out->source = public_source;
    out->decisions.assign(public_decisions.begin(), public_decisions.end());
    out->locations.assign(public_locations.begin(), public_locations.end());
    out->retained = static_cast<std::size_t>(retained);
    const auto policy = public_policy;
    // Caller-owned text, spans and image geometry have all been consumed.
    detail::task_progress(control, "linked-symbol-masks-sealed", 0, out->locations.size());
    validate_diff_mask_policy(policy);
    std::ranges::sort(out->decisions, {}, &DiffMask::id);
    std::ranges::sort(out->locations, {}, key);
    for (std::size_t i = 0; i < out->decisions.size(); ++i) {
        detail::task_checkpoint(control);
        const auto& value = out->decisions[i];
        validate_diff_mask(value, policy);
        need(value.location == DiffMaskLocation::Symbol, "only symbol decisions have anchor locations");
        need(!i || out->decisions[i - 1].id != value.id, "duplicate decision ID");
    }
    for (std::size_t i = 0; i < out->locations.size(); ++i) {
        detail::task_checkpoint(control);
        const auto& value = out->locations[i];
        const auto at = std::ranges::lower_bound(out->decisions, value.id, {}, &DiffMask::id);
        need(at != out->decisions.end() && at->id == value.id, "location has no decision");
        need(value.side == DiffMaskSide::Target || value.side == DiffMaskSide::Base, "location needs one side");
        need(!i || key(out->locations[i - 1]) != key(value), "duplicate location for one side");
        const bool known = value.state == MaskResolutionState::Applied;
        need(known == value.rva.has_value() && (known || !value.extent), "inconsistent anchor state");
        if (known) {
            const auto size = value.side == DiffMaskSide::Target ? target_size : base_size;
            need(*value.rva < size && (!value.extent || *value.extent <= size - *value.rva),
                 "anchor is outside its image");
        } else {
            need(value.state == MaskResolutionState::CoordinateUnavailable ||
                     value.state == MaskResolutionState::MissingAnchor ||
                     value.state == MaskResolutionState::AmbiguousAnchor ||
                     value.state == MaskResolutionState::OtherUnit ||
                     value.state == MaskResolutionState::OutsideScope ||
                     value.state == MaskResolutionState::MissingInput ||
                     value.state == MaskResolutionState::MissingBacking,
                 "invalid unresolved anchor state");
        }
    }
    return LinkedSymbolMasks(std::move(out));
}
} // namespace diffzilla::diff
