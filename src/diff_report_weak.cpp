#include "diff_shared_input_limit.hpp"
#include "diff_report_weak.hpp"
#include <sstream>

namespace diffzilla::diff::report_detail
{
namespace
{
using Json = nlohmann::json;
constexpr std::size_t maximum_records = 32768, maximum_retained = 32 * 1024 * 1024;
std::string hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (unsigned char byte : bytes) {
        out += digits[byte >> 4];
        out += digits[byte & 15];
    }
    return out;
}
const char* state(WeakDeclarationState value)
{
    switch (value) {
    case WeakDeclarationState::Equal:
        return "equal";
    case WeakDeclarationState::Different:
        return "different";
    case WeakDeclarationState::TargetOnly:
        return "target-only";
    case WeakDeclarationState::BaseOnly:
        return "base-only";
    case WeakDeclarationState::Ambiguous:
        return "ambiguous";
    case WeakDeclarationState::Incomplete:
        return "incomplete";
    }
    throw ValidationError("Unknown weak declaration state");
}
const char* location(Location value)
{
    switch (value) {
    case Location::Defined:
        return "defined";
    case Location::Undefined:
        return "undefined";
    case Location::Absolute:
        return "absolute";
    case Location::Common:
        return "common";
    case Location::Debug:
        return "debug";
    }
    throw ValidationError("Unknown weak fallback location");
}
Json records(const std::vector<WeakDeclaration>& values, const NativeTaskControl* control)
{
    Json out = Json::array();
    for (const auto& r : values) {
        detail::task_checkpoint(control);
        const auto& c = r.contract;
        out.push_back({{"id", r.id},
                       {"name", r.name},
                       {"name_bytes_hex", hex(r.name)},
                       {"raw_symbol_index", r.raw_symbol_index ? Json(*r.raw_symbol_index) : Json(nullptr)},
                       {"raw_fallback_index", r.raw_fallback_index ? Json(*r.raw_fallback_index) : Json(nullptr)},
                       {"fallback",
                        {{"name", c.fallback_name},
                         {"name_bytes_hex", hex(c.fallback_name)},
                         {"search", c.search},
                         {"type_hint", c.fallback_type},
                         {"storage_class", c.fallback_storage_class},
                         {"location", location(c.fallback_location)},
                         {"storage", c.fallback_storage ? Json(static_cast<int>(*c.fallback_storage)) : Json(nullptr)},
                         {"domain_value", c.fallback_value ? Json(*c.fallback_value) : Json(nullptr)},
                         {"weak", c.fallback_weak}}},
                       {"diagnostics", r.diagnostics}});
    }
    return out;
}
} // namespace

Json WeakRegistry::contribution() const
{
    return {{"admitted", admitted_},       {"retained", retained_},     {"units", units_},
            {"unavailable", unavailable_}, {"target", target_},         {"base", base_},
            {"matched", matched_},         {"different", different_},   {"target_only", target_only_},
            {"base_only", base_only_},     {"ambiguous", ambiguous_},   {"incomplete", incomplete_},
            {"gate_ready", gate_ready_},   {"all_match", all_match_},   {"analysis_complete", analysis_complete_}};
}
void WeakRegistry::merge(const Json& value)
{
    const auto n = [&](const char* name) { return value.at(name).get<std::size_t>(); };
    if (n("admitted") > maximum_records - admitted_)
        throw ValidationError("Report aggregate weak declaration count exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    if (n("target") > maximum_records - std::min(target_, maximum_records))
        throw ValidationError("Report aggregate expected weak declaration count exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    if (n("retained") > maximum_retained - retained_)
        throw ValidationError("Report aggregate weak declaration memory exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    admitted_ += n("admitted");
    retained_ += n("retained");
    units_ += n("units");
    unavailable_ += n("unavailable");
    target_ += n("target");
    base_ += n("base");
    matched_ += n("matched");
    different_ += n("different");
    target_only_ += n("target_only");
    base_only_ += n("base_only");
    ambiguous_ += n("ambiguous");
    incomplete_ += n("incomplete");
    gate_ready_ = gate_ready_ && value.at("gate_ready").get<bool>();
    all_match_ = all_match_ && value.at("all_match").get<bool>();
    analysis_complete_ = analysis_complete_ && value.at("analysis_complete").get<bool>();
}
void WeakRegistry::charge(std::size_t bytes)
{
    // Allow for JSON nodes, escaped UTF-8, exact-byte hex and transient
    // comparison copies. The final whole-report output cap also applies.
    if (bytes > (maximum_retained - retained_) / 12)
        throw ValidationError("Report aggregate weak declaration memory exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    retained_ += bytes * 12;
}
void WeakRegistry::admit(const std::vector<WeakDeclaration>& values, const NativeTaskControl* control)
{
    if (values.size() > maximum_records - admitted_)
        throw ValidationError("Report aggregate weak declaration count exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    admitted_ += values.size();
    for (const auto& record : values) {
        detail::task_checkpoint(control);
        charge(256);
        charge(record.id.size());
        charge(record.name.size());
        charge(record.contract.fallback_name.size());
        for (const auto& diagnostic : record.diagnostics)
            charge(diagnostic.size() + 32);
    }
}
Json WeakRegistry::observe(std::optional<std::vector<WeakDeclaration>> target,
                           std::optional<std::vector<WeakDeclaration>> base, std::optional<std::size_t> recorded_target,
                           std::vector<std::string> diagnostics, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    ++units_;
    charge(128);
    for (const auto& diagnostic : diagnostics) {
        detail::task_checkpoint(control);
        charge(diagnostic.size());
        charge(32);
    }
    const auto expected = target ? target->size() : recorded_target.value_or(0);
    if (expected > maximum_records - target_)
        throw ValidationError("Report aggregate expected weak declaration count exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    if (target)
        admit(*target, control);
    if (base)
        admit(*base, control);
    if (target && recorded_target && target->size() != *recorded_target)
        throw ValidationError("The number of weak declarations read for the report changed");
    target_ += target ? target->size() : recorded_target.value_or(0);
    base_ += base ? base->size() : 0;
    Json row{{"target_available", target.has_value()},
             {"base_available", base.has_value()},
             {"target_count", target            ? Json(target->size())
                              : recorded_target ? Json(*recorded_target)
                                                : Json(nullptr)},
             {"base_count", base ? Json(base->size()) : Json(nullptr)},
             {"target", Json::array()},
             {"base", Json::array()},
             {"rows", Json::array()},
             {"diagnostics", std::move(diagnostics)}};
    bool complete = false, equal = false, ready = false;
    if (target && base) {
        const auto compared = compare_weak_declarations(*target, *base, policy_, {}, control);
        matched_ += compared.matched;
        different_ += compared.different;
        target_only_ += compared.target_only;
        base_only_ += compared.base_only;
        ambiguous_ += compared.ambiguous;
        incomplete_ += compared.incomplete;
        complete = compared.analysis_complete;
        equal = compared.all_contracts_match;
        ready = complete && equal;
        row["target"] = records(compared.target, control);
        row["base"] = records(compared.base, control);
        for (const auto& r : compared.rows)
            row["rows"].push_back(
                {{"state", state(r.state)}, {"target", r.target}, {"base", r.base}, {"differences", r.differences}});
    } else {
        ++unavailable_;
        if (target)
            row["target"] = records(*target, control);
        if (base)
            row["base"] = records(*base, control);
        // A missing rebuilt object for an excluded-only unit with no native
        // declarations does not add a new required dependency. It still cannot
        // establish that unit's complete metadata or whole-unit equality.
        ready = target && target->empty() && !base;
    }
    row["analysis_complete"] = complete;
    row["all_contracts_match"] = equal;
    row["threshold_ready"] = ready;
    analysis_complete_ &= complete;
    all_match_ &= equal;
    gate_ready_ &= ready;
    return row;
}
Json WeakRegistry::summary() const
{
    return {{"units", units_},
            {"unavailable_units", unavailable_},
            {"target_count", target_},
            {"base_count", base_},
            {"counts_are_partial", unavailable_ != 0},
            {"matched", matched_},
            {"different", different_},
            {"target_only", target_only_},
            {"base_only", base_only_},
            {"ambiguous", ambiguous_},
            {"incomplete", incomplete_},
            {"analysis_complete", analysis_complete_},
            {"all_contracts_match", all_match_},
            {"threshold_ready", gate_ready_}};
}
Json WeakRegistry::settings() const
{
    return {{"version", weak_declaration_rule_version},
            {"pairing", "exact-raw-name"},
            {"fallback_name", true},
            {"search", true},
            {"binding", true},
            {"domain", true},
            {"storage", policy_.storage},
            {"relax_externals", policy_.relax_externals},
            {"type_hint_compared", false},
            {"link_resolution", false},
            {"masks_apply", false},
            {"aggregate_record_limit", maximum_records},
            {"aggregate_memory_limit", maximum_retained}};
}
std::string WeakRegistry::text() const
{
    std::ostringstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << "Weak resolver declarations: " << matched_ << " matched; " << different_ << " different; " << target_only_
        << " target-only; " << base_only_ << " base-only; " << ambiguous_ << " ambiguous; " << incomplete_
        << " incomplete; " << unavailable_ << " unavailable units\n";
    if (!gate_ready_)
        out << "Resolver contracts block the score gate; byte percentages are unchanged\n";
    return out.str();
}
} // namespace diffzilla::diff::report_detail
