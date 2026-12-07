#include "native_coverage.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/pe_imports.hpp"
#include "diffzilla/pe_resources.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <set>
#include <tuple>

namespace diffzilla
{
NativeFill classify_native_fill(const PeImage& image, const ImageSection& section,
                                std::uint64_t start, std::uint64_t end)
{
    const auto stored = std::min(section.raw_size, section.virtual_size);
    if (start >= end || start < section.rva || end > std::uint64_t{section.rva} + stored ||
        end - start >= (std::uint64_t{1} << std::countr_zero(end)))
        return NativeFill::None;

    auto bytes = image.bytes().subspan(section.raw_offset + start - section.rva, end - start);
    if (bytes.front() == std::byte{0} && (section.characteristics & 0x80) == 0)
        return std::ranges::all_of(bytes, [](auto b) { return b == std::byte{0}; }) ? NativeFill::Zero : NativeFill::None;
    // Code and trap fill come from code alignment. Data sections only pad with zeros.
    if ((section.characteristics & 0x20000020u) == 0)
        return NativeFill::None;
    if (bytes.front() == std::byte{0xcc})
        return std::ranges::all_of(bytes, [](auto b) { return b == std::byte{0xcc}; }) ? NativeFill::Trap : NativeFill::None;

    using namespace std::literals;
    static constexpr std::array forms{"\x90"sv, "\x8b\xff"sv, "\x8b\xc0"sv, "\x8d\x49\x00"sv,
                                     "\x8d\x64\x24\x00"sv, "\x8d\x9b\x00\x00\x00\x00"sv,
                                     "\x8d\xa4\x24\x00\x00\x00\x00"sv};
    while (!bytes.empty()) {
        const auto form = std::ranges::find_if(forms, [&](std::string_view candidate) {
            const auto pattern = std::as_bytes(std::span(candidate));
            return bytes.size() >= pattern.size() && std::ranges::equal(bytes.first(pattern.size()), pattern);
        });
        if (form == forms.end())
            return NativeFill::None;
        bytes = bytes.subspan(form->size());
    }
    return NativeFill::CodeAlignment;
}

namespace
{
using Class = NativeCoverageClass;
struct Claim {
    std::uint64_t start, end;
    Class kind;
};

void add_claim(std::vector<Claim>& claims, std::uint64_t start, std::uint64_t size, Class kind)
{
    if (!size)
        return;
    if (!claims.empty() && claims.back().kind == kind && claims.back().end == start)
        claims.back().end += size;
    else
        claims.push_back({start, start + size, kind});
}

void add_import_claims(std::vector<Claim>& claims, const PeImage& image)
{
    const auto imports = inspect_pe_imports(image);
    const auto add = [&](std::uint64_t rva, std::uint64_t size) { add_claim(claims, rva, size, Class::Import); };
    for (const auto* table : {&imports.normal(), &imports.delay()}) {
        if (table->state != PeImportState::Complete)
            continue;
        const auto descriptor_size = table->kind == PeImportKind::Normal ? 20u : 32u;
        if (table->terminator_rva)
            add(*table->terminator_rva, descriptor_size);
        for (const auto& descriptor : table->descriptors) {
            add(descriptor.rva, descriptor_size);
            add(descriptor.name_rva, descriptor.library.size() + 1);
            add(descriptor.lookup_terminator_rva, 4);
            add(descriptor.iat_terminator_rva, 4);
            if (descriptor.module_rva)
                add(descriptor.module_rva, 4);
            for (const auto rva : {descriptor.bound_iat_rva, descriptor.unload_iat_rva})
                if (rva)
                    add(rva, 4 * (descriptor.symbols.size() + 1));
            for (const auto& symbol : descriptor.symbols) {
                add(symbol.lookup_entry_rva, 4);
                add(symbol.iat_rva, 4);
                if (symbol.hint_name_rva)
                    add(*symbol.hint_name_rva, symbol.name.size() + 3);
            }
        }
    }
    const auto& iat = imports.declared_iat();
    if (iat.state == PeImportState::Complete)
        add(iat.directory.rva, iat.directory.size);
    const auto& bound = imports.bound();
    if (bound.state == PeImportState::Complete) {
        if (bound.terminator_rva)
            add(*bound.terminator_rva, 8);
        for (const auto& descriptor : bound.descriptors) {
            add(descriptor.rva, 8);
            add(descriptor.name_rva, descriptor.library.size() + 1);
            for (const auto& forwarder : descriptor.forwarders) {
                add(forwarder.rva, 8);
                add(forwarder.name_rva, forwarder.library.size() + 1);
            }
        }
    }
}

void add_resource_claims(std::vector<Claim>& claims, const PeImage& image)
{
    const auto resources = inspect_pe_resources(image);
    if (resources.state() != PeResourceState::Complete)
        return;
    const std::uint64_t root = resources.directory().rva;
    for (const auto& directory : resources.directories()) {
        add_claim(claims, root + directory.offset, 16 + 8 * directory.entries.size(), Class::Resource);
        for (const auto& entry : directory.entries)
            if (entry.name.named)
                add_claim(claims, root + (entry.raw_name & 0x7fffffffu), 2 + 2 * entry.name.text.size(), Class::Resource);
    }
    for (const auto& record : resources.data_entries()) {
        add_claim(claims, root + record.offset, 16, Class::Resource);
        if (record.payload_state == PeResourceState::Complete)
            add_claim(claims, record.data_rva, record.size, Class::Resource);
    }
}

struct SymbolSpan {
    std::uint64_t start, end;
    const ProjectSymbol* symbol;
};

void add_mapping_claims(std::vector<Claim>& claims, std::vector<SymbolSpan>& symbols,
                        const Project& project, const PeImage& image)
{
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::string_view, ModuleOrigin> origins;
    for (const auto& owner : project.contributions)
        owners.emplace(owner.id, &owner);
    for (const auto& module : project.modules)
        origins.emplace(module.id, module.origin);

    std::optional<Listing> listing;
    for (const auto& symbol : project.symbols) {
        if (!symbol.rva)
            continue;
        const auto start = symbol.rva->value;
        auto end = std::uint64_t{start} + symbol.size.value_or(0);
        const auto owner = owners.find(symbol.contribution_id);
        auto kind = Class::Symbol;
        if (owner != owners.end()) {
            const auto module = origins.find(owner->second->module_id);
            if (module != origins.end()) {
                if (module->second == ModuleOrigin::ImportLibrary)
                    kind = Class::Import;
                if (module->second == ModuleOrigin::Resources)
                    kind = Class::Resource;
            }
        }
        if (end > start && owner != owners.end()) {
            add_claim(claims, start, end - start, kind);
        } else if (owner != owners.end() && owner->second->kind == SectionKind::Code &&
                   symbol.kind == SymbolKind::Function) {
            // Reachable instructions give unsized functions a native extent without
            // claiming the remainder of their contribution or unreviewed tables.
            if (!listing)
                listing.emplace(project, &image);
            const auto discovered = listing->discover_function(*symbol.rva);
            if (discovered.existing_owner == owner->second->id)
                for (const auto& span : discovered.executable) {
                    add_claim(claims, span.start.value, span.end - span.start.value, kind);
                    end = std::max(end, span.end);
                }
        }
        symbols.push_back({start, end, &symbol});
    }

    for (const auto& storage : function_switch_storage(project, &image))
        for (const auto& range : storage.ranges)
            add_claim(claims, range.start.value, range.size, range.kind == FunctionStorageRangeKind::Executable
                                                            ? Class::Symbol : Class::SwitchStorage);
}

struct Event {
    std::uint64_t at;
    bool begin;
    Class kind;
    const Contribution* owner;
    bool bss;
};

NativeSectionCoverage partition(const ImageSection& section, const Project& project, const PeImage& image,
                                const std::vector<Claim>& claims, const std::vector<SymbolSpan>& symbols)
{
    NativeSectionCoverage result{section.name, section.rva, section.virtual_size};
    const auto start = std::uint64_t{section.rva}, end = start + section.virtual_size;
    std::vector<Event> events;
    const auto add = [&](std::uint64_t first, std::uint64_t last, Class kind,
                         const Contribution* owner = nullptr, bool bss = false) {
        first = std::max(start, first);
        last = std::min(end, last);
        if (first < last) {
            events.push_back({first, true, kind, owner, bss});
            events.push_back({last, false, kind, owner, bss});
        }
    };
    for (const auto& claim : claims)
        add(claim.start, claim.end, claim.kind);
    for (const auto& owner : project.contributions)
        add(owner.rva.value, owner.rva.value + owner.size, Class::Unmapped, &owner, owner.kind == SectionKind::Bss);
    for (const auto& logical : project.sections)
        if (logical.name == ".bss" || logical.name == ".comm")
            add(logical.start.value, logical.end, Class::Unmapped, nullptr, true);

    add(start, end, Class::Unmapped);
    std::ranges::sort(events, {}, &Event::at);
    std::array<std::size_t, static_cast<std::size_t>(Class::Count)> active{};
    constexpr std::array precedence{Class::SwitchStorage, Class::Resource, Class::Import, Class::Symbol, Class::Unmapped};
    const auto owner_order = [](const Contribution* a, const Contribution* b) {
        return std::tie(a->size, a->id) < std::tie(b->size, b->id);
    };
    std::set<const Contribution*, decltype(owner_order)> owners(owner_order);
    const Contribution* left_owner = nullptr;
    bool explained = false, gap_bss = false;
    std::size_t bss = 0, gap_index = 0;

    const auto finish_gap = [&](std::uint64_t at, const Contribution* right_owner, bool has_right) {
        if (gap_index == result.gaps.size())
            return;
        const auto first = result.gaps[gap_index].start;
        const auto fill = explained || has_right ? classify_native_fill(image, section, first, at) : NativeFill::None;
        if (fill == NativeFill::None || (fill == NativeFill::Zero && gap_bss)) {
            result.bytes[static_cast<std::size_t>(Class::Unmapped)] += at - first;
        } else {
            const auto placement = left_owner && right_owner
                ? (left_owner->module_id == right_owner->module_id ? NativeFillPlacement::InsideContribution
                                                                  : NativeFillPlacement::BetweenModules)
                : NativeFillPlacement::Other;
            result.fill[static_cast<std::size_t>(fill) - 1][static_cast<std::size_t>(placement)] += at - first;
            result.gaps.resize(gap_index);
        }
        gap_index = result.gaps.size();
        gap_bss = false;
    };

    for (std::size_t i = 0; i < events.size();) {
        const auto at = events[i].at;
        while (i < events.size() && events[i].at == at) {
            const auto& event = events[i++];
            if (event.begin) {
                ++active[static_cast<std::size_t>(event.kind)];
                bss += event.bss;
                if (event.owner)
                    owners.insert(event.owner);
            } else {
                --active[static_cast<std::size_t>(event.kind)];
                bss -= event.bss;
                if (event.owner)
                    owners.erase(event.owner);
            }
        }
        const auto* owner = owners.empty() ? nullptr : *owners.begin();
        if (i == events.size()) {
            finish_gap(at, nullptr, false);
            break;
        }
        const auto next = events[i].at;
        const auto kind = *std::ranges::find_if(precedence, [&](Class c) { return active[static_cast<std::size_t>(c)]; });
        if (kind == Class::Unmapped) {
            gap_bss |= bss != 0;
            if (result.gaps.size() > gap_index && result.gaps.back().contribution == owner)
                result.gaps.back().end = next;
            else
                result.gaps.push_back({at, next, owner, nullptr, nullptr});
        } else {
            finish_gap(at, owner, true);
            result.bytes[static_cast<std::size_t>(kind)] += next - at;
            left_owner = owner;
            explained = true;
        }
    }

    std::vector<const SymbolSpan*> before, after;
    for (const auto& symbol : symbols)
        if (symbol.start >= start && symbol.start < end) {
            before.push_back(&symbol);
            after.push_back(&symbol);
        }
    std::ranges::sort(before, [](const auto* a, const auto* b) {
        return std::tie(a->end, a->start, a->symbol->id) < std::tie(b->end, b->start, b->symbol->id);
    });
    std::ranges::sort(after, [](const auto* a, const auto* b) {
        return std::tie(a->start, a->symbol->id) < std::tie(b->start, b->symbol->id);
    });
    for (auto& gap : result.gaps) {
        const auto prev = std::ranges::upper_bound(before, gap.start, {}, [](const auto* s) { return s->end; });
        const auto next = std::ranges::lower_bound(after, gap.end, {}, [](const auto* s) { return s->start; });
        if (prev != before.begin())
            gap.before = (*std::prev(prev))->symbol;
        if (next != after.end())
            gap.after = (*next)->symbol;
    }
    return result;
}
} // namespace

std::vector<NativeSectionCoverage> native_coverage(const Project& project, const PeImage& image, std::string_view section)
{
    if (image.sha256() != project.image.sha256 || image.image_base() != project.image.image_base ||
        image.image_size() != project.image.image_size)
        throw ValidationError("Coverage requires the project's original image");
    if (!section.empty() && std::ranges::none_of(image.sections(), [&](const auto& s) {
            return s.virtual_size && s.name == section;
        }))
        throw ValidationError("No loaded section called " + std::string(section));

    std::vector<Claim> claims;
    std::vector<SymbolSpan> symbols;
    add_mapping_claims(claims, symbols, project, image);
    add_import_claims(claims, image);
    add_resource_claims(claims, image);
    std::vector<NativeSectionCoverage> result;
    for (const auto& current : image.sections())
        if (current.virtual_size && (section.empty() || current.name == section))
            result.push_back(partition(current, project, image, claims, symbols));
    return result;
}
} // namespace diffzilla
