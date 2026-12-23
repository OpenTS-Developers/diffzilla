#include "image_table_leads.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/toolchain_profile.hpp"

#include <algorithm>
#include <cstdio>
#include <unordered_map>

namespace diffzilla::detail
{
namespace
{
constexpr std::uint32_t code_section = 0x20000020; // IMAGE_SCN_CNT_CODE or IMAGE_SCN_MEM_EXECUTE.

std::uint32_t word(std::span<const std::byte> bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::to_integer<std::uint32_t>(bytes[at + i]) << (8 * i);
    return value;
}
bool tables_before_functions(std::string_view toolchain)
{
    return toolchain_profile(toolchain).jump_tables == JumpTables::BeforeFunction;
}
std::string address(std::uint64_t value)
{
    char text[20];
    std::snprintf(text, sizeof text, "0x%08llX", static_cast<unsigned long long>(value));
    return text;
}
template<class Symbols> std::vector<ImageStart> starts_of(const Symbols& symbols)
{
    std::vector<ImageStart> starts;
    for (const auto& symbol : symbols)
        if (symbol.rva) starts.push_back({symbol.rva->value, symbol.kind == SymbolKind::Function});
    return starts;
}
} // namespace

bool has_base_relocations(const PeImage& image)
{
    const auto bytes = image.bytes();
    const auto pe = word(bytes, 0x3c);
    const auto stripped = (word(bytes, pe + 22, 2) & 0x0001) != 0;
    return !stripped && image.directory(ImageDirectory::BaseRelocation).size != 0;
}

std::vector<std::uint32_t> highlow_fields(const PeImage& image)
{
    const auto directory = image.directory(ImageDirectory::BaseRelocation);
    const auto bytes = image.read(Rva{directory.rva}, directory.size);
    std::vector<std::uint32_t> out;
    for (std::size_t at = 0; at < bytes.size();) {
        if (bytes.size() - at < 8) throw ValidationError("Truncated PE base relocation block");
        const auto page = word(bytes, at);
        const auto size = word(bytes, at + 4);
        if (page % 4096 || size < 8 || size % 4 || size > bytes.size() - at)
            throw ValidationError("Invalid PE base relocation block");
        for (std::size_t offset = at + 8; offset < at + size; offset += 2) {
            const auto entry = word(bytes, offset, 2);
            if (entry >> 12 == 4) {
                offset += 2;
                if (offset >= at + size) throw ValidationError("Truncated PE HIGHADJ relocation");
            } else if (entry >> 12 == 3) {
                const auto field = std::uint64_t{page} + (entry & 4095);
                if (field + 4 > image.image_size()) throw ValidationError("Invalid or repeated PE HIGHLOW relocation");
                out.push_back(static_cast<std::uint32_t>(field));
            }
        }
        at += size;
    }
    std::ranges::sort(out);
    if (std::ranges::adjacent_find(out) != out.end()) throw ValidationError("Invalid or repeated PE HIGHLOW relocation");
    return out;
}

TableLeads image_table_leads(const PeImage& image, std::span<const ImageStart> starts, const NativeTaskControl* control)
{
    TableLeads result;
    const bool relocated = has_base_relocations(image);
    auto fields = relocated ? highlow_fields(image) : std::vector<std::uint32_t>{};
    for (const auto& section : image.sections()) {
        const auto size = std::min(loaded_section_size(section), section.raw_size);
        if (!(section.characteristics & code_section) || size < 8) continue;
        task_checkpoint(control);
        const auto bytes = image.read(Rva{section.rva}, size);
        const auto target = [&](std::size_t at) -> std::optional<std::uint32_t> {
            const auto offset = std::uint64_t{word(bytes, at)} - image.image_base() - section.rva;
            return offset < size ? std::optional(static_cast<std::uint32_t>(offset)) : std::nullopt;
        };
        if (!relocated) {
            const auto byte = [&](std::size_t at) { return std::to_integer<unsigned>(bytes[at]); };
            for (std::size_t at = 0; at + 8 <= size; ++at) {
                if (byte(at) != 0x2e || byte(at + 1) != 0xff) continue;
                const auto form = byte(at + 2);
                const bool scaled = form == 0x24 && (byte(at + 3) & 7) == 5;
                if (!scaled && ((form & 0xf8) != 0xa0 || form == 0xa4)) continue;
                if (const auto table = target(at + (scaled ? 4 : 3)))
                    result.unproven.push_back({section.rva + static_cast<std::uint32_t>(at), section.rva + *table,
                        "the original has no relocations, and jump tables in such an original are not supported"});
            }
            continue;
        }
        std::vector<CodeAddress> addresses;
        for (auto at = std::ranges::lower_bound(fields, section.rva); at != fields.end() && *at + std::uint64_t{4} <= std::uint64_t{section.rva} + size; ++at)
            addresses.push_back({*at - section.rva, false, target(*at - section.rva)});
        std::vector<std::uint32_t> names, functions;
        for (const auto& start : starts) {
            if (start.rva < section.rva || start.rva - section.rva >= size) continue;
            names.push_back(start.rva - section.rva);
            if (start.function) functions.push_back(names.back());
        }
        std::ranges::sort(names);
        names.erase(std::unique(names.begin(), names.end()), names.end());
        std::ranges::sort(functions);
        auto found = prove_table_leads({bytes, addresses, names, functions}, control);
        for (auto& lead : found.leads) {
            lead.entry += section.rva;
            for (auto& table : lead.tables) table += section.rva;
            result.leads.push_back(std::move(lead));
        }
        for (auto& table : found.unproven) {
            table.jump += section.rva;
            table.table += section.rva;
            result.unproven.push_back(std::move(table));
        }
    }
    std::ranges::sort(result.leads, {}, &TableLead::entry);
    result.index_unproven();
    result.fields = std::move(fields);
    return result;
}

TableLeads image_table_leads(const ProjectReadView& model, const PeImage& image, const NativeTaskControl* control)
{
    return tables_before_functions(model.toolchain()) ? image_table_leads(image, starts_of(model.symbols()), control) : TableLeads{};
}

std::string table_lead_problem(const TableLeads& tables, std::uint32_t image_base, std::uint32_t entry, std::uint32_t lead,
                               std::uint64_t end)
{
    if (tables.empty()) return lead ? "The lead of this function is not proven to be its jump tables" : "";
    const auto begin = entry - lead;
    if (const auto* table = tables.unproven_in(begin, end))
        return "The jump table at " + address(std::uint64_t{image_base} + table->table) + " in the original is not proven to belong to one function: "
            + table->reason;
    const auto* own = tables.at(entry);
    const auto proven = own ? own->size : 0;
    if (!lead && proven)
        return "The original has " + std::to_string(proven) + " bytes of jump tables in front of this function, and the mapping does not have them. "
               "Record them with symbol-leads";
    if (lead != proven)
        return proven ? "The lead of this function is " + std::to_string(lead) + " bytes, but its jump tables take " + std::to_string(proven)
                      : "The lead of this function is not proven to be its jump tables";
    const auto next = std::ranges::upper_bound(tables.leads, entry, {}, &TableLead::entry);
    if (next != tables.leads.end() && next->start() < end)
        return "The range of this function includes the jump tables of the function at " + address(std::uint64_t{image_base} + next->entry)
            + ". Record them with symbol-leads";
    return {};
}

Occupancy::Occupancy(const Project& project, std::span<const ProjectSymbol> changed)
{
    std::unordered_map<std::string_view, bool> replaced;
    const auto add = [&](const ProjectSymbol& symbol) {
        if (symbol.rva)
            ranges_.push_back({symbol.extent_start().value,
                std::uint64_t{symbol.rva->value} + std::max<std::uint64_t>(1, std::min(symbol.size.value_or(0), std::uint64_t{1} << 32)),
                symbol.id});
    };
    for (const auto& symbol : changed) {
        replaced.emplace(symbol.id, true);
        add(symbol);
    }
    for (const auto& symbol : project.symbols)
        if (!replaced.contains(symbol.id)) add(symbol);
    for (const auto& claim : project_claims(project)) ranges_.push_back({claim.start.value, claim.end, claim.id});
    std::ranges::sort(ranges_, {}, &Range::start);
    for (const auto& range : ranges_) ends_.push_back(std::max(range.end, ends_.empty() ? 0 : ends_.back()));
}
const Occupancy::Range* Occupancy::conflict(std::uint64_t start, std::uint64_t end, std::string_view symbol) const
{
    const auto first = std::ranges::upper_bound(ends_, start) - ends_.begin();
    for (auto i = ranges_.begin() + first; i != ranges_.end() && i->start < end; ++i)
        if (i->id != symbol && start < i->end) return &*i;
    return nullptr;
}

TableLeadProposals propose_table_leads(const Project& project, const PeImage& image, std::span<const ProjectSymbol> changed,
                                       const NativeTaskControl* control)
{
    TableLeadProposals result;
    if (!tables_before_functions(project.toolchain)) return result;
    std::unordered_map<std::string_view, const ProjectSymbol*> replaced;
    for (const auto& symbol : changed) replaced.emplace(symbol.id, &symbol);
    std::vector<ImageStart> starts = starts_of(changed);
    std::unordered_map<std::uint32_t, const ProjectSymbol*> functions;
    const auto add = [&](const ProjectSymbol& symbol) {
        if (symbol.rva && symbol.kind == SymbolKind::Function) functions.emplace(symbol.rva->value, &symbol);
    };
    for (const auto& symbol : changed) add(symbol);
    for (const auto& symbol : project.symbols) {
        if (replaced.contains(symbol.id) || !symbol.rva) continue;
        starts.push_back({symbol.rva->value, symbol.kind == SymbolKind::Function});
        add(symbol);
    }
    auto tables = image_table_leads(image, starts, control);
    result.unproven = std::move(tables.unproven);
    if (tables.leads.empty()) return result;

    const Occupancy occupied(project, changed);
    std::unordered_map<std::string_view, const Contribution*> owners;
    std::unordered_map<std::string_view, const LogicalSection*> sections;
    for (const auto& owner : project.contributions) owners.emplace(owner.id, &owner);
    for (const auto& section : project.sections) sections.emplace(section.id, &section);
    for (auto& lead : tables.leads) {
        const auto& symbol = *functions.at(lead.entry);
        if (symbol.lead == lead.size) {
            ++result.recorded;
            continue;
        }
        TableLeadProposal row{symbol.id, symbol.name, lead.entry, lead.size, lead.entry + symbol.size.value_or(0), std::move(lead.tables)};
        const auto start = lead.start();
        const auto within = [&](std::uint64_t first, std::uint64_t last) { return start >= first && row.end <= last; };
        const auto owner = owners.find(symbol.contribution_id);
        const auto section = owner == owners.end() ? sections.end() : sections.find(owner->second->section_id);
        if (symbol.lead) row.blocked = "different-lead";
        else if (owner != owners.end() && !within(owner->second->rva.value, std::uint64_t{owner->second->rva.value} + owner->second->size))
            row.blocked = "owner-boundary";
        else if (owner != owners.end() && (section == sections.end() || !within(section->second->start.value, section->second->end)))
            row.blocked = "section-boundary";
        else if (const auto* conflict = occupied.conflict(start, lead.entry, symbol.id)) {
            row.blocked = "overlap";
            row.conflict = conflict->id;
            row.conflict_start = std::max<std::uint64_t>(start, conflict->start);
            row.conflict_end = std::min<std::uint64_t>(lead.entry, conflict->end);
        }
        result.rows.push_back(std::move(row));
    }
    if (result.rows.empty() || project.references.empty()) return result;
    const Listing listing(project, &image);
    for (const auto& reference : project.references) {
        task_checkpoint(control);
        if (reference.state != ReferenceState::Accepted) continue;
        const auto info = listing.reference(reference.id);
        if (!info) continue;
        const auto destination = info->intended_target ? info->intended_target
            : !info->absolute_anchor && !reference.observed_absolute_value ? reference.observed_target : std::nullopt;
        if (!destination) continue;
        const auto row = std::ranges::upper_bound(result.rows, destination->value, {}, &TableLeadProposal::entry);
        if (row != result.rows.end() && row->blocked.empty() && destination->value >= row->entry - row->lead && reference.target_id != row->symbol)
            row->rebinds.push_back(reference.id);
    }
    return result;
}
} // namespace diffzilla::detail
