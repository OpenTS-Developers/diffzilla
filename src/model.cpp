#include "diffzilla/model.hpp"

#include <algorithm>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <map>
#include <tuple>

namespace diffzilla {
namespace {

constexpr std::uint64_t address_space_size = std::uint64_t{1} << 32;

[[noreturn]] void invalid(std::string_view id, std::string_view message)
{
    throw ValidationError("'" + std::string(id) + "': " + std::string(message));
}

void check_name(std::string_view name, std::string_view id)
{
    if (name.empty() || name.find('\0') != std::string_view::npos) {
        invalid(id, "names must be nonempty and contain no NUL bytes");
    }
}

void check_id(std::string_view id, std::unordered_set<std::string_view>& seen)
{
    check_name(id, id);
    if (!seen.insert(id).second) {
        invalid(id, "duplicate stable ID");
    }
}

const Symbol& find_symbol(const ExportPlan& plan, std::string_view id)
{
    for (const auto& symbol : plan.symbols()) {
        if (symbol.id == id) {
            return symbol;
        }
    }
    invalid(id, "missing target symbol ID");
}

const Relocation& find_relocation(const ExportPlan& plan, std::string_view id)
{
    for (const auto& relocation : plan.relocations()) {
        if (relocation.id == id) {
            return relocation;
        }
    }
    invalid(id, "missing relocation ID");
}

void check_addend(std::int64_t addend, std::string_view id)
{
    if (addend < std::numeric_limits<std::int32_t>::min()
        || addend > std::numeric_limits<std::int32_t>::max()) {
        invalid(id, "addend is outside the supported signed 32-bit range");
    }
}

// LINK may discard a COMDAT ANY copy in favour of another object's copy of the
// same symbol, so outside code may reach the section only through its one
// external symbol at offset 0, as compiler COMDATs are reached. A symbol with a
// lead starts the section with its owned range: a vftable sits after its locator.
void validate_comdat_sections(const ExportPlan& plan,
                              const std::unordered_map<std::string_view, const Section*>& sections)
{
    if (std::ranges::none_of(plan.sections(), &Section::comdat))
        return;
    std::unordered_set<std::string_view> keyed;
    std::unordered_map<std::string_view, std::string_view> internal;
    for (const auto& symbol : plan.symbols()) {
        const auto* location = std::get_if<DefinedSymbol>(&symbol.location);
        if (!location || !sections.at(location->section_id)->comdat)
            continue;
        if (symbol.binding == SymbolBinding::Local)
            internal.emplace(symbol.id, location->section_id);
        else if (location->offset != location->lead || !keyed.insert(location->section_id).second)
            invalid(symbol.id, "A COMDAT section must contain exactly one external symbol at offset 0");
    }
    for (const auto& section : plan.sections())
        if (section.comdat && !keyed.contains(section.id))
            invalid(section.id, "COMDAT section has no external symbol at offset 0");
    for (const auto& relocation : plan.relocations()) {
        const auto owner = !relocation.target_section_id.empty()
            ? (sections.at(relocation.target_section_id)->comdat ? std::string_view(relocation.target_section_id)
                                                                 : std::string_view{})
            : [&] {
                  const auto found = internal.find(relocation.target_symbol_id);
                  return found == internal.end() ? std::string_view{} : found->second;
              }();
        if (!owner.empty() && owner != relocation.source_section_id)
            invalid(relocation.id, "outside reference reaches into a COMDAT section other than by its symbol");
    }
}

// An object states only the size of each COMMON symbol, so everything that the plan says about a COMMON section must
// follow from its symbols: external data with a size, side by side, and nothing that reaches the section another way.
void validate_common_sections(const ExportPlan& plan,
                              const std::unordered_map<std::string_view, const Section*>& sections)
{
    std::unordered_map<std::string_view, std::vector<std::pair<std::uint64_t, const Symbol*>>> members;
    std::unordered_set<std::string_view> symbols;
    for (const auto& section : plan.sections()) if (section.common) {
        if (section.kind != SectionKind::Bss || section.comdat || (section.origin && !section.origin->group_id.empty()))
            invalid(section.id, "COMMON storage must be an ordinary BSS section");
        members.try_emplace(section.id);
    }
    for (const auto& symbol : plan.symbols()) {
        const auto* location = std::get_if<DefinedSymbol>(&symbol.location);
        if (!location) continue;
        const auto& section = *sections.at(location->section_id);
        if (!section.common) {
            if (location->common_size) invalid(symbol.id, "A COMMON size needs a COMMON section");
            continue;
        }
        if (symbol.kind != SymbolKind::Data || symbol.binding != SymbolBinding::External || location->lead)
            invalid(symbol.id, "A COMMON symbol must be external data without a lead");
        if (!location->common_size || location->common_size > section_size(section) - location->offset)
            invalid(symbol.id, "A COMMON symbol needs a size that fits its storage");
        members.at(location->section_id).emplace_back(location->offset, &symbol);
        symbols.insert(symbol.id);
    }
    if (members.empty()) return;
    for (auto& [id, defined] : members) {
        if (defined.empty()) invalid(id, "COMMON storage has no symbol");
        std::ranges::sort(defined, {}, [](const auto& item) { return item.first; });
        for (std::size_t i = 1; i < defined.size(); ++i)
            if (defined[i - 1].first + std::get<DefinedSymbol>(defined[i - 1].second->location).common_size > defined[i].first)
                invalid(defined[i].second->id, "COMMON symbols overlap");
    }
    for (const auto& symbol : plan.symbols())
        if (const auto* weak = std::get_if<WeakUndefinedSymbol>(&symbol.location); weak && symbols.contains(weak->fallback_symbol_id))
            invalid(symbol.id, "The default of a weak external cannot be a COMMON symbol of the same object");
    for (const auto& relocation : plan.relocations())
        if (!relocation.target_section_id.empty() && sections.at(relocation.target_section_id)->common)
            invalid(relocation.id, "A relocation must use a symbol of COMMON storage, because its object has no section");
}

} // namespace

ExportPlan::ExportPlan(std::vector<Section> sections, std::vector<Symbol> symbols,
                       std::vector<Relocation> relocations, std::vector<FoldSource> fold_sources)
    : sections_(std::move(sections)), symbols_(std::move(symbols)),
      relocations_(std::move(relocations)), fold_sources_(std::move(fold_sources))
{
}

std::span<const Section> ExportPlan::sections() const noexcept { return sections_; }
std::span<const Symbol> ExportPlan::symbols() const noexcept { return symbols_; }
std::span<const Relocation> ExportPlan::relocations() const noexcept { return relocations_; }
std::span<const FoldSource> ExportPlan::fold_sources() const noexcept { return fold_sources_; }

std::uint64_t section_size(const Section& section)
{
    if (const auto* data = std::get_if<InitializedData>(&section.storage)) {
        return data->bytes.size();
    }
    return std::get<UninitializedData>(section.storage).size;
}

void validate_plan(const ExportPlan& plan)
{
    std::unordered_set<std::string_view> section_ids;
    std::unordered_set<std::string_view> symbol_ids;
    std::unordered_set<std::string_view> relocation_ids;
    std::unordered_map<std::string_view, const Section*> sections;
    std::unordered_map<std::string_view, std::uint32_t> absolute_targets;
    for (const auto& section : plan.sections()) {
        check_id(section.id, section_ids);
        check_name(section.name, section.id);
        sections.emplace(section.id, &section);
        if (section.alignment == 0 || section.alignment > 8192
            || (section.alignment & (section.alignment - 1)) != 0) {
            invalid(section.id, "alignment must be a power of two from 1 through 8192");
        }
        switch (section.kind) {
        case SectionKind::Code:
        case SectionKind::ReadOnlyData:
        case SectionKind::Data:
        case SectionKind::Bss:
            break;
        default:
            invalid(section.id, "unsupported section kind");
        }
        const bool is_bss = section.kind == SectionKind::Bss;
        if (is_bss != std::holds_alternative<UninitializedData>(section.storage)) {
            invalid(section.id, "section kind and storage disagree");
        }
        if (section.comdat && (is_bss || (section.origin && !section.origin->group_id.empty()))) {
            invalid(section.id, "COMDAT output requires an initialized physical section");
        }
        const auto size = section_size(section);
        if (size > std::numeric_limits<std::uint32_t>::max()
            || size + section.original_rva.value > address_space_size) {
            invalid(section.id, "section exceeds the 32-bit image address space");
        }
    }
    std::map<std::string_view, const FoldSource*> sources;
    std::map<std::string_view, std::pair<Rva, std::uint64_t>> allocations;
    std::map<std::string_view, const FoldSourceEmission*> requested;
    for (const auto& source : plan.fold_sources()) {
        if (source.group_id.empty() || source.contribution_id.empty() || !sources.emplace(source.group_id, &source).second
            || source.original_bytes.empty() || source.emissions.empty() || source.verification_digest.size() != 64
            || !std::ranges::all_of(source.verification_digest, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
            invalid(source.group_id, "invalid declared fold source");
        if (source.allocation_size > UINT32_MAX || std::uint64_t(source.allocation_start.value) + source.allocation_size > address_space_size
            || source.start.value < source.allocation_start.value
            || std::uint64_t(source.start.value) + source.original_bytes.size() > std::uint64_t(source.allocation_start.value) + source.allocation_size)
            invalid(source.group_id, "fold source exceeds its mapping allocation");
        auto value = std::pair{source.allocation_start, source.allocation_size};
        auto [i, inserted] = allocations.emplace(source.contribution_id, value);
        if (!inserted && i->second != value) invalid(source.group_id, "inconsistent mapping source allocation");
        for (const auto& e : source.emissions) {
            check_name(e.member_id, source.group_id); check_name(e.emission_id, source.group_id);
            check_name(e.symbol_id, source.group_id); check_name(e.name, source.group_id);
            if ((e.binding != SymbolBinding::Local && e.binding != SymbolBinding::External)
                || !requested.emplace(e.emission_id, &e).second) invalid(e.emission_id, "duplicate or invalid requested emission");
        }
    }
    std::vector<std::pair<Rva, std::uint64_t>> body_ranges;
    for (const auto& source : plan.fold_sources()) body_ranges.emplace_back(source.start, source.original_bytes.size());
    std::ranges::sort(body_ranges, {}, [](const auto& span) { return span.first.value; });
    for (std::size_t i = 1; i < body_ranges.size(); ++i)
        if (std::uint64_t(body_ranges[i-1].first.value) + body_ranges[i-1].second > body_ranges[i].first.value)
            invalid("fold sources", "overlapping declared fold source spans");
    std::vector<std::pair<Rva, std::uint64_t>> source_ranges;
    for (const auto& [id, span] : allocations) { (void)id; source_ranges.push_back(span); }
    std::ranges::sort(source_ranges, {}, [](const auto& span) { return span.first.value; });
    for (std::size_t i = 1; i < source_ranges.size(); ++i)
        if (std::uint64_t(source_ranges[i-1].first.value) + source_ranges[i-1].second > source_ranges[i].first.value)
            invalid("fold sources", "overlapping mapping source allocations");
    std::unordered_set<std::string> emissions;
    std::map<std::string, std::tuple<std::string, std::uint32_t, std::uint64_t, std::string>> origins;
    for (const auto& section : plan.sections()) if (section.origin) {
        const auto& o = *section.origin;
        if (o.contribution_id.empty() || o.start != section.original_rva || o.size != section_size(section))
            invalid(section.id, "section origin disagrees with emitted extent");
        if (!o.group_id.empty()) {
            if (section.kind != SectionKind::Code || o.member_id.empty() || o.emission_id.empty()
                || o.verification_digest.size() != 64 || !emissions.insert(o.emission_id).second)
                invalid(section.id, "invalid or redundant derived emission");
            auto found = sources.find(o.group_id);
            if (found == sources.end()) invalid(section.id, "derived emission has no declared fold source");
            const auto& source = *found->second;
            auto wanted = requested.find(o.emission_id);
            if (source.contribution_id != o.contribution_id || source.start != o.start
                || source.verification_digest != o.verification_digest || wanted == requested.end()
                || wanted->second->member_id != o.member_id
                || !std::ranges::equal(source.original_bytes, std::get<InitializedData>(section.storage).bytes))
                invalid(section.id, "derived bytes or identity disagree with declared source");
            auto value = std::tuple{o.contribution_id, o.start.value, o.size, o.verification_digest};
            auto [i, inserted] = origins.emplace(o.group_id, value);
            if (!inserted && i->second != value) invalid(section.id, "inconsistent fold origins");
        } else if (!o.member_id.empty() || !o.emission_id.empty() || !o.verification_digest.empty())
            invalid(section.id, "physical slice has derived origin fields");
    }
    std::vector<const Section*> owned_ranges;
    for (const auto& section : plan.sections()) {
        if (section_size(section) != 0 && (!section.origin || section.origin->group_id.empty())) {
            owned_ranges.push_back(&section);
        }
    }
    std::sort(owned_ranges.begin(), owned_ranges.end(), [](const Section* left, const Section* right) {
        return left->original_rva.value < right->original_rva.value;
    });
    for (std::size_t i = 1; i < owned_ranges.size(); ++i) {
        const auto previous_end = std::uint64_t{owned_ranges[i - 1]->original_rva.value}
            + section_size(*owned_ranges[i - 1]);
        if (previous_end > owned_ranges[i]->original_rva.value) {
            invalid(owned_ranges[i]->id, "overlapping owned image ranges");
        }
    }
    if (emissions.size() != requested.size()) invalid("fold sources", "requested emission is missing from object layout");
    for (const auto& section : plan.sections()) if (!section.origin || section.origin->group_id.empty()) {
        const auto owner = section.origin ? section.origin->contribution_id : section.id;
        const auto begin = std::uint64_t(section.original_rva.value), end = begin + section_size(section);
        for (const auto& [id, span] : allocations) {
            if (begin >= std::uint64_t(span.first.value) + span.second || end <= span.first.value) continue;
            if (owner != id || begin < span.first.value || end > std::uint64_t(span.first.value) + span.second)
                invalid(section.id, "physical layout overlaps another mapping source allocation");
        }
        for (const auto& source : plan.fold_sources())
            if (begin < std::uint64_t(source.start.value) + source.original_bytes.size() && end > source.start.value)
                invalid(section.id, "unexplained duplicate physical/derived coverage");
    }
    std::map<std::string_view, std::size_t> derived_definitions;
    for (const auto& symbol : plan.symbols()) {
        check_id(symbol.id, symbol_ids);
        check_name(symbol.name, symbol.id);
        if (symbol.binding != SymbolBinding::Local && symbol.binding != SymbolBinding::External) {
            invalid(symbol.id, "unsupported symbol binding");
        }
        if (symbol.kind != SymbolKind::Data && symbol.kind != SymbolKind::Function) {
            invalid(symbol.id, "unsupported symbol kind");
        }
        if (const auto* location = std::get_if<DefinedSymbol>(&symbol.location)) {
            const auto found = sections.find(location->section_id);
            if (found == sections.end()) {
                invalid(symbol.id, "missing symbol section ID");
            }
            if (found->second->origin && !found->second->origin->group_id.empty()) {
                const auto& origin = *found->second->origin;
                const auto& wanted = *requested.at(origin.emission_id);
                if (symbol.kind == SymbolKind::Function) {
                    if (symbol.id != wanted.symbol_id || symbol.name != wanted.name || symbol.binding != wanted.binding
                        || location->offset != 0 || symbol.size != origin.size || ++derived_definitions[origin.emission_id] != 1)
                        invalid(symbol.id, "function definition disagrees with requested emission");
                } else invalid(symbol.id, "unimplemented symbol dependency inside derived body");
            }
            if (location->offset > section_size(*found->second)) {
                invalid(symbol.id, "symbol offset exceeds its section size");
            }
            if (symbol.size && (symbol.kind != SymbolKind::Function || *symbol.size == 0 || *symbol.size > section_size(*found->second) - location->offset))
                invalid(symbol.id, "Invalid confirmed function size");
            if (location->offset + found->second->original_rva.value >= address_space_size) {
                invalid(symbol.id, "symbol RVA exceeds the 32-bit image address space");
            }
        } else if (std::holds_alternative<UndefinedSymbol>(symbol.location)) {
            const auto& external = std::get<UndefinedSymbol>(symbol.location);
            if (external.original_rva && external.original_absolute_value)
                invalid(symbol.id, "external target has conflicting address domains");
            if (external.original_absolute_value && (symbol.kind != SymbolKind::Data || symbol.size))
                invalid(symbol.id, "absolute external cannot own storage or be a function");
            if (external.defines_absolute && !external.original_absolute_value)
                invalid(symbol.id, "an absolute definition needs its value");
            if (external.original_absolute_value) absolute_targets.emplace(symbol.id, *external.original_absolute_value);
            if (symbol.binding != SymbolBinding::External) {
                invalid(symbol.id, "undefined symbols must have external binding");
            }
        } else if (const auto* weak = std::get_if<WeakUndefinedSymbol>(&symbol.location)) {
            if (symbol.binding != SymbolBinding::External || symbol.size)
                invalid(symbol.id, "weak primaries require external binding without an extent");
            if (weak->fallback_symbol_id.empty() || weak->search < 1 || weak->search > 3)
                invalid(symbol.id, "invalid weak fallback identity or search characteristic");
        } else {
            invalid(symbol.id, "common symbols are not supported");
        }
    }
    if (std::ranges::any_of(plan.symbols(), [](const auto& symbol) {
            return std::holds_alternative<WeakUndefinedSymbol>(symbol.location);
        })) {
        std::unordered_map<std::string_view, const Symbol*> indexed;
        std::unordered_set<std::string_view> weak_names;
        for (const auto& symbol : plan.symbols()) {
            indexed.emplace(symbol.id, &symbol);
            if (std::holds_alternative<WeakUndefinedSymbol>(symbol.location) && !weak_names.insert(symbol.name).second)
                invalid(symbol.id, "duplicate weak name in one emitted object");
        }
        for (const auto& symbol : plan.symbols()) {
            const auto* weak = std::get_if<WeakUndefinedSymbol>(&symbol.location);
            if (!weak) {
                if (weak_names.contains(symbol.name)) invalid(symbol.id, "The name belongs to both a symbol that is not weak and a weak primary");
                continue;
            }
            const auto found = indexed.find(weak->fallback_symbol_id);
            if (found == indexed.end()) invalid(symbol.id, "missing weak fallback dependency");
            const auto& fallback = *found->second;
            if (fallback.binding != SymbolBinding::External)
                invalid(symbol.id, "weak fallback requires external binding");
            if (std::holds_alternative<WeakUndefinedSymbol>(fallback.location))
                invalid(symbol.id, "nested or cyclic weak fallbacks are unsupported");
            if (!std::holds_alternative<DefinedSymbol>(fallback.location) && !std::holds_alternative<UndefinedSymbol>(fallback.location))
                invalid(symbol.id, "weak fallback requires a definition that is not weak, or an external");
            if (const auto* external = std::get_if<UndefinedSymbol>(&fallback.location); external && external->original_absolute_value)
                invalid(symbol.id, "absolute weak fallback is not implemented");
        }
    }
    if (derived_definitions.size() != requested.size()) invalid("fold sources", "derived body lacks its function definition");
    std::unordered_map<std::string_view, std::vector<std::uint64_t>> fields;
    for (const auto& relocation : plan.relocations()) {
        check_id(relocation.id, relocation_ids);
        const auto found = sections.find(relocation.source_section_id);
        if (found == sections.end()) {
            invalid(relocation.id, "missing relocation source section ID");
        }
        if (found->second->kind == SectionKind::Bss) {
            invalid(relocation.id, "relocation sources cannot be in BSS");
        }
        const auto size = section_size(*found->second);
        if (relocation.offset > size || size - relocation.offset < 4) {
            invalid(relocation.id, "four-byte relocation field exceeds its section");
        }
        if (relocation.kind != RelocationKind::Dir32 && relocation.kind != RelocationKind::Rel32) {
            invalid(relocation.id, "unsupported relocation kind");
        }
        if (!relocation.target_section_id.empty()) {
            if (!relocation.target_symbol_id.empty() || !section_ids.contains(relocation.target_section_id))
                invalid(relocation.id, "invalid section-relative target");
        } else if (!symbol_ids.contains(relocation.target_symbol_id)) {
            invalid(relocation.id, "missing relocation target symbol ID");
        }
        check_addend(relocation.addend, relocation.id);
        if (relocation.target_section_id.empty() && !absolute_targets.empty()) {
            if (const auto target = absolute_targets.find(relocation.target_symbol_id); target != absolute_targets.end()) {
                if (relocation.kind != RelocationKind::Dir32) invalid(relocation.id, "absolute targets require DIR32");
                const auto value = std::int64_t(target->second) + relocation.addend;
                if (value < 0 || value > UINT32_MAX) invalid(relocation.id, "absolute destination exceeds 32 bits");
            }
        }
        fields[relocation.source_section_id].push_back(relocation.offset);
    }
    validate_comdat_sections(plan, sections);
    validate_common_sections(plan, sections);
    for (auto& [id, offsets] : fields) {
        std::sort(offsets.begin(), offsets.end());
        for (std::size_t i = 1; i < offsets.size(); ++i) {
            if (offsets[i] - offsets[i - 1] < 4) {
                invalid(id, "overlapping relocation fields");
            }
        }
    }
}

Rva symbol_rva(const ExportPlan& plan, std::string_view symbol_id)
{
    const auto& symbol = find_symbol(plan, symbol_id);
    if (const auto* location = std::get_if<DefinedSymbol>(&symbol.location)) {
        for (const auto& section : plan.sections()) {
            if (section.id == location->section_id) {
                if (location->offset > section_size(section)
                    || location->offset >= address_space_size
                    || location->offset + section.original_rva.value >= address_space_size) {
                    invalid(symbol.id, "symbol location is outside its section or image");
                }
                return Rva{static_cast<std::uint32_t>(location->offset + section.original_rva.value)};
            }
        }
        invalid(symbol.id, "missing symbol section ID");
    }
    if (const auto* location = std::get_if<UndefinedSymbol>(&symbol.location)) {
        if (location->original_absolute_value) invalid(symbol.id, "absolute external has no RVA");
        if (location->original_rva) {
            return *location->original_rva;
        }
        invalid(symbol.id, "original RVA is unavailable for the external symbol");
    }
    if (std::holds_alternative<WeakUndefinedSymbol>(symbol.location))
        invalid(symbol.id, "weak declaration has no intrinsic image address");
    invalid(symbol.id, "common symbols are not supported");
}

TargetValue symbol_target(const ExportPlan& plan, std::string_view symbol_id)
{
    const auto& symbol = find_symbol(plan, symbol_id);
    if (const auto* location = std::get_if<UndefinedSymbol>(&symbol.location); location && location->original_absolute_value)
        return {*location->original_absolute_value, true};
    return {symbol_rva(plan, symbol_id).value, false};
}

TargetValue intended_value(const ExportPlan& plan, std::string_view relocation_id)
{
    validate_plan(plan);
    const auto& relocation = find_relocation(plan, relocation_id);
    auto anchor = [&]() -> TargetValue {
        if (!relocation.target_section_id.empty())
            return {std::ranges::find(plan.sections(), relocation.target_section_id, &Section::id)->original_rva.value, false};
        const auto& symbol = find_symbol(plan, relocation.target_symbol_id);
        if (const auto* weak = std::get_if<WeakUndefinedSymbol>(&symbol.location))
            // The reviewed original fallback expression only. This does not
            // resolve the emitted weak primary in an unobserved current link.
            return symbol_target(plan, weak->fallback_symbol_id);
        return symbol_target(plan, relocation.target_symbol_id);
    }();
    const auto value = std::int64_t{anchor.value} + relocation.addend;
    if (value < 0 || value >= static_cast<std::int64_t>(address_space_size)) {
        invalid(relocation.id, "intended target is outside the 32-bit image address space");
    }
    return {static_cast<std::uint32_t>(value), anchor.absolute};
}

Rva intended_target(const ExportPlan& plan, std::string_view relocation_id)
{
    const auto target = intended_value(plan, relocation_id);
    if (target.absolute) invalid(relocation_id, "absolute destination has no RVA");
    return Rva{target.value};
}

ExportPlan rebind_reference(const ExportPlan& plan, std::string_view relocation_id,
                            std::string_view target_symbol_id)
{
    const auto target = intended_value(plan, relocation_id);
    const auto anchor = symbol_target(plan, target_symbol_id);
    if (target.absolute != anchor.absolute) invalid(relocation_id, "cannot rebind across address domains");
    const auto addend = std::int64_t{target.value} - anchor.value;
    check_addend(addend, relocation_id);
    std::vector<Relocation> relocations(plan.relocations().begin(), plan.relocations().end());
    for (auto& relocation : relocations) {
        if (relocation.id == relocation_id) {
            relocation.target_symbol_id = target_symbol_id;
            relocation.target_section_id.clear();
            relocation.addend = addend;
        }
    }
    ExportPlan result({plan.sections().begin(), plan.sections().end()},
                      {plan.symbols().begin(), plan.symbols().end()}, std::move(relocations),
                      {plan.fold_sources().begin(), plan.fold_sources().end()});
    validate_plan(result);
    return result;
}

} // namespace diffzilla
