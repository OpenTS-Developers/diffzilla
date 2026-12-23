#include "diffzilla/diff_weak_declarations.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
namespace
{
void need(bool value, std::string_view problem)
{
    if (!value)
        throw ValidationError(std::string(problem));
}
bool ordinary(Location v) { return v == Location::Defined || v == Location::Undefined; }
bool supported(const WeakReferenceContract& c)
{
    return ordinary(c.fallback_location) && c.fallback_storage_class == 2 && !c.fallback_weak &&
           c.fallback_storage != Storage::Metadata;
}
void limits(const WeakDeclarationLimits& l)
{
    need(l.declarations && l.declarations <= 65536 && l.name_bytes && l.name_bytes <= 1024 * 1024 && l.retained_bytes &&
             l.retained_bytes <= 256 * 1024 * 1024,
         "Invalid weak declaration limits");
}
struct Budget {
    const WeakDeclarationLimits& limits;
    const NativeTaskControl* control;
    std::size_t retained = 0;
    void record(std::string_view id, std::string_view name, std::string_view fallback,
                std::span<const std::string> diagnostics = {})
    {
        detail::task_checkpoint(control);
        need(name.size() && fallback.size() && id.size() <= 4096 && name.size() <= limits.name_bytes &&
                 fallback.size() <= limits.name_bytes,
             "Weak declaration name limit exceeded");
        need(id.find('\0') == id.npos && name.find('\0') == name.npos && fallback.find('\0') == fallback.npos,
             "Weak declaration text contains NUL");
        need(diagnostics.size() <= 256, "Weak declaration diagnostic count exceeded");
        std::size_t bytes = 1024 + 4 * (id.size() + name.size() + fallback.size());
        for (const auto& text : diagnostics) {
            need(text.size() <= 4096, "Weak declaration diagnostic length exceeded");
            bytes += 4 * text.size() + 64;
        }
        need(bytes <= limits.retained_bytes - retained, "The weak declaration exceeded its memory limit");
        retained += bytes;
    }
};
void shape(const WeakReferenceContract& c)
{
    need(c.search >= 1 && c.search <= 3 && !c.fallback_name.empty() &&
             c.fallback_weak == (c.fallback_storage_class == 105) &&
             c.fallback_storage.has_value() == (c.fallback_location == Location::Defined) &&
             c.fallback_value.has_value() ==
                 (c.fallback_location == Location::Absolute || c.fallback_location == Location::Common),
         "Conflicting weak declaration facts");
    switch (c.fallback_location) {
    case Location::Defined:
    case Location::Undefined:
    case Location::Absolute:
    case Location::Common:
    case Location::Debug:
        break;
    default:
        throw ValidationError("Unknown weak fallback location");
    }
    if (c.fallback_storage)
        switch (*c.fallback_storage) {
        case Storage::Code:
        case Storage::ReadOnlyData:
        case Storage::Data:
        case Storage::Bss:
        case Storage::Metadata:
            break;
        default:
            throw ValidationError("Unknown weak fallback storage");
        }
}
std::uint32_t u32(std::span<const std::byte> bytes, std::size_t offset)
{
    need(offset <= bytes.size() && 4 <= bytes.size() - offset, "Weak COFF header is truncated");
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n)
        value |= std::to_integer<std::uint32_t>(bytes[offset + n]) << (8 * n);
    return value;
}
void admit(std::span<const WeakDeclaration> records, Budget& budget)
{
    need(records.size() <= budget.limits.declarations, "Weak declaration count exceeded");
    std::set<std::string_view> identities;
    std::set<std::uint32_t> slots;
    for (const auto& r : records) {
        budget.record(r.id, r.name, r.contract.fallback_name, r.diagnostics);
        shape(r.contract);
        need(r.id.empty() || identities.insert(r.id).second, "Repeated weak declaration identity");
        need(!r.raw_symbol_index || slots.insert(*r.raw_symbol_index).second, "Repeated raw weak primary slot");
    }
}
} // namespace

std::uint32_t weak_contract_differences(const WeakReferenceContract& x, const WeakReferenceContract& y,
                                        WeakContractPolicy policy) noexcept
{
    std::uint32_t result = 0;
    const auto mark = [&](bool changed, WeakContractDifference kind) {
        if (changed)
            result |= static_cast<std::uint32_t>(kind);
    };
    mark(x.fallback_name != y.fallback_name, WeakContractDifference::FallbackName);
    mark(x.search != y.search, WeakContractDifference::Search);
    mark(x.fallback_storage_class != y.fallback_storage_class, WeakContractDifference::Binding);
    mark(x.fallback_weak != y.fallback_weak, WeakContractDifference::NestedFallback);
    mark(x.fallback_value != y.fallback_value, WeakContractDifference::Value);
    mark((!ordinary(x.fallback_location) || !ordinary(y.fallback_location)) &&
             x.fallback_location != y.fallback_location,
         WeakContractDifference::Domain);
    mark(policy.storage && x.fallback_storage != y.fallback_storage &&
             !(policy.relax_externals && (!x.fallback_storage || !y.fallback_storage)),
         WeakContractDifference::Storage);
    // COFF fallback function/type hints do not select the weak resolver.
    return result;
}
WeakReferenceContract read_weak_contract(const Object& public_object, std::size_t index)
{
    const auto object = public_object;
    need(index < object.symbols().size(), "Weak symbol index is out of range");
    const auto& primary = object.symbols()[index];
    need(primary.weak.has_value(), "Selected COFF symbol is not weak");
    need(primary.weak->fallback < object.symbols().size(), "Weak fallback index is out of range");
    const auto& fallback = object.symbols()[primary.weak->fallback];
    WeakReferenceContract c;
    c.fallback_name = fallback.name;
    c.search = primary.weak->search;
    c.fallback_type = fallback.type;
    c.fallback_storage_class = fallback.storage_class;
    c.fallback_location = fallback.location;
    c.fallback_weak = fallback.weak.has_value();
    if (fallback.section)
        c.fallback_storage = object.sections()[*fallback.section].storage;
    if (fallback.location == Location::Absolute || fallback.location == Location::Common)
        c.fallback_value = fallback.value;
    return c;
}
std::vector<WeakDeclaration> object_weak_declarations(const Object& public_object, WeakDeclarationLimits settings,
                                                      const NativeTaskControl* control)
{
    limits(settings);
    const auto object = public_object;
    const auto symbols = object.symbols();
    const auto raw = object.raw_bytes();
    Budget budget{settings, control};
    std::vector<WeakDeclaration> result;
    detail::task_progress(control, "capture-weak-declarations", 0, symbols.size());
    for (std::size_t n = 0; n < symbols.size(); ++n) {
        detail::task_checkpoint(control);
        const auto& s = symbols[n];
        if (!s.weak)
            continue;
        need(result.size() < settings.declarations, "Weak declaration count exceeded");
        const auto& f = symbols[s.weak->fallback];
        const auto id = "coff:" + object.sha256() + ":" + std::to_string(s.raw_index);
        budget.record(id, s.name, f.name);
        WeakDeclaration record;
        record.id = id;
        record.name = s.name;
        record.contract = read_weak_contract(object, n);
        record.raw_symbol_index = s.raw_index;
        record.raw_fallback_index = f.raw_index;
        // OMF declares a default in a comment record, which has no reserved bytes.
        if (const auto slot = object.symbol_record_bytes()) {
            const auto primary = std::uint64_t(object.symbol_table_offset()) + std::uint64_t(s.raw_index) * slot;
            need(primary <= raw.size() && 2 * slot <= raw.size() - primary, "The weak declaration has no auxiliary bytes available to review");
            // Bytes after TagIndex and Characteristics, up to the auxiliary record's end.
            for (std::size_t at = slot + 8; at < 2 * slot; ++at)
                if (raw[static_cast<std::size_t>(primary) + at] != std::byte{0}) {
                    record.diagnostics.emplace_back("Weak auxiliary contains unmodelled reserved bytes");
                    break;
                }
        }
        // Reserve diagnostics within the conservative per-record budget.
        result.push_back(std::move(record));
    }
    detail::task_progress(control, "capture-weak-declarations", symbols.size(), symbols.size());
    return result;
}
WeakDeclarationDiff compare_weak_declarations(std::span<const WeakDeclaration> target,
                                              std::span<const WeakDeclaration> base, WeakContractPolicy policy,
                                              WeakDeclarationLimits settings, const NativeTaskControl* control)
{
    limits(settings);
    Budget budget{settings, control};
    admit(target, budget);
    admit(base, budget);
    WeakDeclarationDiff result;
    result.target.assign(target.begin(), target.end());
    result.base.assign(base.begin(), base.end());
    // No borrowed caller input is used after this point.
    detail::task_progress(control, "compare-weak-declarations", 0, target.size() + base.size());
    struct Group {
        std::vector<std::size_t> target, base;
    };
    std::map<std::string_view, Group, std::less<>> groups;
    for (std::size_t n = 0; n < result.target.size(); ++n) {
        detail::task_checkpoint(control);
        groups[result.target[n].name].target.push_back(n);
    }
    for (std::size_t n = 0; n < result.base.size(); ++n) {
        detail::task_checkpoint(control);
        groups[result.base[n].name].base.push_back(n);
    }
    result.rows.reserve(groups.size());
    const auto complete = [](const WeakDeclaration& r) { return r.diagnostics.empty() && supported(r.contract); };
    for (auto& [name, group] : groups) {
        detail::task_checkpoint(control);
        (void)name;
        WeakDeclarationRow row;
        row.target = std::move(group.target);
        row.base = std::move(group.base);
        if (row.target.size() > 1 || row.base.size() > 1) {
            row.state = WeakDeclarationState::Ambiguous;
            ++result.ambiguous;
            result.analysis_complete = false;
        } else {
            const auto* a = row.target.empty() ? nullptr : &result.target[row.target.front()];
            const auto* b = row.base.empty() ? nullptr : &result.base[row.base.front()];
            if (a && b)
                row.differences = weak_contract_differences(a->contract, b->contract, policy);
            if ((a && !complete(*a)) || (b && !complete(*b))) {
                row.state = WeakDeclarationState::Incomplete;
                ++result.incomplete;
                result.analysis_complete = false;
            } else if (!a) {
                row.state = WeakDeclarationState::BaseOnly;
                ++result.base_only;
            } else if (!b) {
                row.state = WeakDeclarationState::TargetOnly;
                ++result.target_only;
            } else if (row.differences) {
                row.state = WeakDeclarationState::Different;
                ++result.different;
            } else {
                row.state = WeakDeclarationState::Equal;
                ++result.matched;
            }
        }
        result.all_contracts_match &= row.state == WeakDeclarationState::Equal;
        result.rows.push_back(std::move(row));
    }
    detail::task_progress(control, "compare-weak-declarations", result.target.size() + result.base.size(),
                          result.target.size() + result.base.size());
    return result;
}
} // namespace diffzilla::diff
