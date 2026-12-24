#include "diff_numbered_links.hpp"
#include "diff_operand_links.hpp"
#include "diffzilla/diff_records.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "named_index.hpp"
#include <algorithm>
#include <iterator>
#include <set>
#include <unordered_map>

namespace diffzilla::diff {
namespace {
thread_local std::uint64_t link_passes = 0;
constexpr std::uint32_t section_executable = 0x20000000;
std::uint32_t read_u32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
const ImageSection* section_of(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (rva >= section.rva && rva - section.rva < std::max(section.virtual_size, section.raw_size)) return &section;
    return nullptr;
}
// What the field holds in the original, as an address. A REL32 holds a distance from the field's end.
std::optional<std::uint64_t> field_address(const SymbolInput& input, const Reference& field)
{
    if (field.width != 4 || (field.type != 6 && field.type != 20) || std::uint64_t(field.offset) + 4 > input.bytes.size()) return {};
    const auto value = read_u32(input.bytes, field.offset);
    if (field.type == 6) return value;
    return std::uint64_t(std::int64_t(input.address) + field.offset + 4 + std::int32_t(value));
}
bool link_target(std::string_view name) noexcept { return numbered_compiler_name(name) || name.starts_with("??_C@"); }
// The address a link to `address` names, once the field's own addend is off, if it's inside the image.
std::optional<std::uint32_t> linked_rva(const PeImage& image, std::uint64_t address, std::int64_t addend)
{
    const auto va = std::int64_t(address) - addend - std::int64_t(image.image_base());
    if (va < 0 || va >= std::int64_t(image.image_size())) return {};
    return static_cast<std::uint32_t>(va);
}
bool storage_fits(const PeImage& image, std::uint32_t rva, Storage storage)
{
    const auto* section = section_of(image, rva);
    if (!section) return false;
    return ((section->characteristics & section_executable) != 0) == (storage == Storage::Code);
}
// A `$SG` runs on to the next symbol, past its terminator and into any padding.
std::uint64_t string_end(const SymbolInput& base, std::uint32_t alignment)
{
    auto end = base.bytes.size();
    while (end && base.bytes[end - 1] == std::byte{}) --end;
    const auto kept = end + 1;
    return kept < base.bytes.size() && base.bytes.size() - kept < std::max<std::uint32_t>(alignment, 1) ? kept : base.bytes.size();
}
void shrink(SymbolInput& input, std::uint64_t size)
{
    if (size >= input.size) return;
    input.size = size;
    if (input.bytes.size() > size) input.bytes.resize(static_cast<std::size_t>(size));
    std::erase_if(input.references, [&](const Reference& field) { return field.offset >= size; });
    std::erase_if(input.storage_ranges, [&](const StorageRange& range) { return range.offset >= size; });
    std::erase_if(input.unreachable_filler, [&](const FillerRange& range) { return range.offset >= size; });
    std::erase_if(input.source_lines, [&](const SourceLine& line) { return line.offset >= size; });
}
// The original's bytes from an address, reading as zero past a section's file data as they do when loaded. Its
// size is your object's unless the caller knows the original's own: a size taken from your object confirms nothing.
SymbolInput original_at(const PeImage& image, std::uint32_t rva, const SymbolInput& base,
                        std::optional<std::uint64_t> size = {}, ExtentSource source = ExtentSource::FromObject)
{
    SymbolInput target;
    target.name = base.name;
    target.storage = base.storage;
    target.address = std::uint64_t(image.image_base()) + rva;
    target.extent_source = source;
    target.section_name = {};
    const auto* section = section_of(image, rva);
    const auto room = section ? std::uint64_t(section->rva) + std::max(section->virtual_size, section->raw_size) - rva : 0;
    target.size = std::min<std::uint64_t>(size.value_or(base.size), room);
    if (section && base.storage != Storage::Bss) {
        target.bytes.resize(static_cast<std::size_t>(target.size));
        const auto first = std::uint64_t(rva - section->rva);
        const auto image_bytes = image.bytes();
        for (std::size_t n = 0; n < target.bytes.size(); ++n) {
            const auto offset = first + n;
            if (offset < section->raw_size && section->raw_offset + offset < image_bytes.size())
                target.bytes[n] = image_bytes[static_cast<std::size_t>(section->raw_offset + offset)];
        }
    }
    return target;
}
} // namespace

bool bare_numbered_name(std::string_view name) noexcept
{
    return name.starts_with('$') || name.starts_with("_$") || static_guard_scope(name);
}

bool same_numbered_scope(std::string_view original, std::string_view rebuilt) noexcept
{
    return static_guard_scope(original) == static_guard_scope(rebuilt);
}

std::optional<std::uint32_t> pooled_string_bytes(std::string_view name) noexcept
{
    if (!name.starts_with("??_C@_") || name.size() < 9 || (name[6] != '0' && name[6] != '1')) return {};
    auto text = name.substr(7);
    if (text[0] >= '0' && text[0] <= '9') return static_cast<std::uint32_t>(text[0] - '0') + 1;
    std::uint32_t value = 0;
    for (std::size_t n = 0; n < text.size(); ++n) {
        if (text[n] == '@') return n ? std::optional(value) : std::nullopt;
        if (text[n] < 'A' || text[n] > 'P' || value > 0x0fffffff) return {};
        value = value * 16 + static_cast<std::uint32_t>(text[n] - 'A');
    }
    return {};
}

std::vector<SolvedLinks> solve_links(std::size_t nodes, std::span<const LinkEdge> seeds,
                                     const std::function<std::vector<LinkEdge>(std::size_t, std::uint32_t)>& derive,
                                     const NativeTaskControl* control)
{
    std::map<std::pair<std::size_t, std::uint32_t>, std::vector<LinkEdge>> derived;
    std::vector<SolvedLinks> out(nodes);
    std::set<std::size_t> conflicted;
    while (true) {
        std::vector<std::map<std::uint32_t, std::set<LinkSource>>> links(nodes);
        const auto add = [&](const LinkEdge& edge) {
            if (edge.node < nodes) links[edge.node][edge.rva].insert(edge.source);
        };
        for (const auto& seed : seeds) add(seed);
        std::vector<bool> visited(nodes);
        for (bool again = true; again;) {
            detail::task_checkpoint(control);
            again = false;
            // One round from every source at once, so that no node goes first.
            std::vector<std::size_t> round;
            for (std::size_t node = 0; node < nodes; ++node)
                if (!visited[node] && !conflicted.contains(node) && links[node].size() == 1) round.push_back(node);
            for (const auto node : round) {
                visited[node] = true;
                const auto key = std::pair{node, links[node].begin()->first};
                auto found = derived.find(key);
                if (found == derived.end()) found = derived.emplace(key, derive(key.first, key.second)).first;
                for (const auto& edge : found->second) add(edge);
                again = true;
            }
        }
        std::vector<std::size_t> fresh;
        for (std::size_t node = 0; node < nodes; ++node)
            if (links[node].size() > 1 && !conflicted.contains(node)) fresh.push_back(node);
        for (std::size_t node = 0; node < nodes; ++node) {
            // What a conflict was between stays listed, though a link in it may go when something else conflicts.
            const bool keep = conflicted.contains(node) && !out[node].addresses.empty();
            if (keep) continue;
            out[node] = {};
            for (const auto& [rva, sources] : links[node]) out[node].addresses.emplace(rva, std::vector(sources.begin(), sources.end()));
            out[node].conflict = links[node].size() > 1;
        }
        if (fresh.empty()) return out;
        conflicted.insert(fresh.begin(), fresh.end());
    }
}

void collect_reference_links(const SymbolInput& target, const SymbolInput& base, const Result& result, std::size_t input,
                             std::size_t source_symbol, std::vector<ReferenceLink>& out)
{
    const auto add = [&](const Reference& field, std::uint64_t address) {
        out.push_back({input, field.target_name, field.addend, address, base.name, field.offset, source_symbol});
    };
    if (base.storage == Storage::Code) {
        for (const auto& operand : result.operand_links)
            for (const auto& field : base.references)
                if (field.offset == operand.base_offset) add(field, operand.original_address);
        return;
    }
    // Fields have to stay at the same offset, so the first difference outside one ends the links from here.
    std::uint64_t at = 0;
    auto fields = base.references;
    std::ranges::sort(fields, {}, &Reference::offset);
    for (const auto& field : fields) {
        if (field.offset < at || field.offset + 4ull > target.bytes.size() || field.offset + 4ull > base.bytes.size()) return;
        for (; at < field.offset; ++at)
            if (target.bytes[static_cast<std::size_t>(at)] != base.bytes[static_cast<std::size_t>(at)]) return;
        at = field.offset + 4ull;
        if (!link_target(field.target_name) || field.local_target_offset) continue;
        if (const auto address = field_address(target, field)) add(field, *address);
    }
}

NumberedLinkContext numbered_link_context(const ProjectReadView& model, const NativeTaskControl* control,
                                          std::shared_ptr<const detail::NameOwnership> ownership)
{
    NumberedLinkContext context;
    context.ownership = ownership ? std::move(ownership) : std::make_shared<const detail::NameOwnership>(model, control);
    for (const auto& contribution : model.contributions()) {
        detail::task_checkpoint(control);
        context.contribution_of.emplace(contribution.id, &contribution);
        if (contribution.size) context.contributions.push_back(&contribution);
    }
    std::ranges::sort(context.contributions, {}, [](const Contribution* c) { return c->rva.value; });
    context.named_starts.reserve(model.symbols().size());
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        if (!symbol.rva) continue;
        context.symbols_at.emplace(symbol.rva->value, &symbol);
        context.symbols_named.emplace(symbol.name, &symbol);
        if (!symbol.name.empty()) context.named_starts.push_back(symbol.extent_start().value);
        if (!symbol.name.starts_with("_$S")) continue;
        const auto at = context.contribution_of.find(symbol.contribution_id);
        if (at != context.contribution_of.end() && at->second->kind != SectionKind::Code)
            context.initializer_symbols.push_back({at->second->module_id, symbol.rva->value, static_cast<std::uint32_t>(symbol.size.value_or(0))});
    }
    // A mapping can place a module's slots in a logical section of that name, or name the allocation's grouped section.
    std::set<std::string_view, std::less<>> slot_sections;
    for (const auto& section : model.sections())
        if (section.name == ".CRT$XCU") slot_sections.insert(section.id);
    if (!slot_sections.empty())
        for (const auto* contribution : context.contributions)
            if (contribution->kind != SectionKind::Code && slot_sections.contains(contribution->section_id))
                context.initializer_sections.push_back({contribution->module_id, contribution->rva.value, static_cast<std::uint32_t>(contribution->size)});
    if (model.required_features().contains("grouped-section-names"))
        for (const auto& [id, name] : grouped_section_names(model, {}, control).names)
            if (name.name == ".CRT$XCU")
                if (const auto at = context.contribution_of.find(id); at != context.contribution_of.end())
                    context.initializer_sections.push_back({at->second->module_id, at->second->rva.value, static_cast<std::uint32_t>(at->second->size)});
    std::ranges::sort(context.named_starts);
    context.named_starts.erase(std::ranges::unique(context.named_starts).begin(), context.named_starts.end());
    context.slot_lists = original_initializer_slots(model, control);
    return context;
}

std::size_t numbered_link_context_bytes(const NumberedLinkContext& context) noexcept
{
    constexpr std::size_t node = 4 * sizeof(void*);
    std::size_t bytes = sizeof(context);
    bytes += (context.initializer_sections.capacity() + context.initializer_symbols.capacity()) * sizeof(NumberedLinkContext::Slot);
    for (const auto& [module, slots] : context.slot_lists) {
        bytes += node + sizeof(std::pair<const StableId, std::vector<OriginalSlot>>) + module.capacity();
        for (const auto& slot : slots)
            bytes += sizeof(OriginalSlot) + slot.reference.capacity() + slot.contribution.capacity() + slot.target.capacity();
    }
    for (const auto& id : context.omitted_slots) bytes += node + sizeof(StableId) + id.capacity();
    if (context.selected_addresses) bytes += context.selected_addresses->size() * (node + sizeof(std::uint32_t));
    bytes += context.contribution_of.size() * (node + sizeof(std::pair<const std::string_view, const Contribution*>));
    bytes += context.contributions.capacity() * sizeof(const Contribution*);
    bytes += context.symbols_at.size() * (node + sizeof(std::pair<const std::uint32_t, const ProjectSymbol*>)) +
             context.symbols_at.bucket_count() * sizeof(void*);
    bytes += context.symbols_named.size() * (node + sizeof(std::pair<const std::string_view, const ProjectSymbol*>)) +
             context.symbols_named.bucket_count() * sizeof(void*);
    bytes += context.named_starts.capacity() * sizeof(std::uint32_t);
    return bytes;
}

std::map<StableId, std::vector<OriginalSlot>, std::less<>> original_initializer_slots(const ProjectReadView& model,
                                                                                      const NativeTaskControl* control)
{
    return initializer_slot_index(model, control).lists;
}

InitializerSlotIndex initializer_slot_index(const ProjectReadView& model, const NativeTaskControl* control)
{
    InitializerSlotIndex index;
    std::set<std::string_view> slot_sections, pieces;
    for (const auto& section : model.sections())
        if (section.name == ".CRT$XCU") slot_sections.insert(section.id);
    std::map<std::string_view, const Contribution*> module_of;
    for (const auto& contribution : model.contributions()) {
        detail::task_checkpoint(control);
        if (contribution.kind == SectionKind::Code || !contribution.size) continue;
        module_of.emplace(contribution.id, &contribution);
        if (slot_sections.contains(contribution.section_id)) pieces.insert(contribution.id);
    }
    if (model.required_features().contains("grouped-section-names"))
        for (const auto& [id, name] : grouped_section_names(model, {}, control).names)
            if (name.name == ".CRT$XCU" && module_of.contains(id)) pieces.insert(module_of.find(id)->first);
    auto& out = index.lists;
    if (pieces.empty()) return index;
    std::set<std::string_view> unknown; // Modules with a piece a symbol names, or one missing a field.
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        if (pieces.contains(symbol.contribution_id)) unknown.insert(module_of.find(symbol.contribution_id)->second->module_id);
    }
    std::map<std::string_view, std::size_t> fields;
    for (const auto& field : model.references()) {
        detail::task_checkpoint(control);
        if (field.kind != RelocationKind::Dir32 || !pieces.contains(field.contribution_id)) continue;
        const auto* piece = module_of.find(field.contribution_id)->second;
        ++fields[piece->id];
        out[piece->module_id].push_back({field.id, piece->id, field.target_id, field.source.value});
        index.targets.insert(field.target_id);
    }
    for (const auto id : pieces) {
        const auto* piece = module_of.find(id)->second;
        if (piece->size % 4 || fields[id] != piece->size / 4) unknown.insert(piece->module_id);
    }
    for (const auto module : unknown) index.unknown_modules.emplace(module);
    for (auto at = out.begin(); at != out.end();) {
        if (unknown.contains(at->first)) {
            at = out.erase(at);
            continue;
        }
        std::ranges::sort(at->second, {}, &OriginalSlot::rva);
        ++at;
    }
    return index;
}

std::vector<RebuiltSlot> rebuilt_initializer_slots(const Object& object)
{
    std::vector<RebuiltSlot> out;
    for (std::size_t n = 0; n < object.sections().size(); ++n) {
        const auto& section = object.sections()[n];
        if (section.name != ".CRT$XCU") continue;
        const auto first = out.size();
        for (const auto& field : section.relocations)
            if (field.raw_type && field.width == 4 && field.target < object.symbols().size())
                out.push_back({field.target, n, field.offset, field.addend});
        std::sort(out.begin() + static_cast<std::ptrdiff_t>(first), out.end(),
                  [](const auto& a, const auto& b) { return a.offset < b.offset; });
    }
    return out;
}

std::vector<SlotPairing> pair_initializer_slots(std::span<const OriginalSlot> original, std::span<const RebuiltSlot> rebuilt,
                                                const std::function<bool(const OriginalSlot&, const RebuiltSlot&)>& same)
{
    std::vector<SlotPairing> out;
    for (std::size_t n = 0; n < std::max(original.size(), rebuilt.size()); ++n) {
        SlotPairing p{n < original.size() ? &original[n] : nullptr, n < rebuilt.size() ? &rebuilt[n] : nullptr};
        p.matched = p.original && p.rebuilt && same(*p.original, *p.rebuilt);
        out.push_back(p);
    }
    return out;
}

bool paired_by_links(std::string_view name, SymbolKind kind) noexcept
{
    return bare_numbered_name(name) && (kind != SymbolKind::Function || name.starts_with("$L"));
}

void apply_numbered_names(SymbolInput& target, const std::map<std::string, std::string, std::less<>>& rebuilt_names)
{
    for (auto& reference : target.references)
        if (const auto found = rebuilt_names.find(reference.target_name); found != rebuilt_names.end())
            reference.target_name = found->second;
}

void settle_linked_extent(const SymbolInput& target, SymbolInput& base)
{
    // Only a size the original records settles your object's guess. An original end found by reading to the next
    // name is a guess too, and two guesses that agree confirm nothing.
    if (base.extent_source == ExtentSource::Inferred && base.size == target.size && stated_extent(target.extent_source))
        base.extent_source = ExtentSource::Mapping;
}

std::vector<NumberedOutcome> selected_numbered_links(const ProjectReadView& model, const PeImage& image,
    const Object& object, const SymbolInput& selected, const CompareOptions& options, const NativeTaskControl* control, std::optional<bool> masks,
    bool* complete)
{
    // The fast path proves the single-caller, leaf-data case. More involved
    // graphs still produce evidence, but their caller must use the full report.
    // In particular, a mask, a second caller or a numbered code/table chain can
    // change the full report's pairing or its ordering at a shared address.
    std::string_view certified_source;
    if (complete) {
        std::size_t named = 0;
        bool leaf = true;
        for (const auto& symbol : object.symbols()) {
            if (!symbol.section || symbol.section_symbol || symbol.location != Location::Defined || symbol.marker()) continue;
            if (!bare_numbered_name(symbol.name)) {++named;certified_source=symbol.name;}
            else if (object.sections()[*symbol.section].storage == Storage::Code) leaf = false;
        }
        for (const auto& section : object.sections())
            if (section.storage != Storage::Code && !section.relocations.empty()) leaf = false;
        const auto selected_unit = symbol_unit(model, selected);
        if(selected_unit.empty()){*complete=false;return {};}
        const auto resolved = resolve_comparison_unit(model, selected_unit);
        std::size_t units = 0;
        for (const auto& unit : project_comparison_units(model, control)) if (unit.module_id == resolved.module_id) ++units;
        *complete = named == 1 && leaf && units == 1
            && (masks == false || model.diff_configuration().masks().empty())
            && std::ranges::none_of(model.references(),[](const auto& reference){return reference.state==diffzilla::ReferenceState::Rejected;})
            && model.fold_groups().empty() && !model.required_features().contains("replicated-definitions")
            && !model.required_features().contains("post-link-patches")
            && std::ranges::none_of(model.diff_configuration().pairs(),[&](const auto& pair){
                return pair.unit==selected_unit && (pair.target==pair_id(selected)||bare_numbered_name(pair.base_symbol));
            });
        if(!*complete)return {};
    }
    const auto unit=symbol_unit(model,selected);
    const auto module=unit.empty()?StableId{}:resolve_comparison_unit(model,unit).module_id;
    auto context=numbered_link_context(model,control);
    std::unordered_map<std::string_view,const ProjectSymbol*> symbols;
    std::unordered_map<std::string_view,std::vector<const ProjectSymbol*>> owners;
    for(const auto& symbol:model.symbols()) {
        symbols.emplace(symbol.id,&symbol);
        if(symbol.rva)owners[symbol.contribution_id].push_back(&symbol);
    }
    // A source in a symbol's lead belongs to that symbol.
    for(auto& [id,list]:owners)std::ranges::sort(list,{},[](auto* value){return value->extent_start().value;});
    const auto allowed=[&](const ProjectSymbol& symbol) {
        const auto owner=context.contribution_of.find(symbol.contribution_id);
        return unit.empty()||(owner!=context.contribution_of.end()&&owner->second->module_id==module);
    };
    const auto owner_at=[&](std::string_view contribution,std::uint32_t address)->const ProjectSymbol* {
        const auto found=owners.find(contribution);if(found==owners.end())return nullptr;
        const auto end=std::ranges::upper_bound(found->second,address,{},[](auto* value){return value->extent_start().value;});
        return end==found->second.begin()?nullptr:*std::prev(end);
    };
    // The rebuilt incoming index also admits callers whose original operand has
    // no stored relocation. It keeps conflicting callers of one definition.
    std::map<std::string_view,std::set<std::string_view>> referrers,neighbors;
    std::set<std::int64_t> addends{0};bool relative=false;
    std::vector<std::vector<std::size_t>> definitions(object.sections().size());
    for(std::size_t n=0;n<object.symbols().size();++n) {
        const auto& symbol=object.symbols()[n];
        if(symbol.section&&symbol.location==Location::Defined&&!symbol.section_symbol&&(!symbol.marker()||bare_numbered_name(symbol.name)))definitions[*symbol.section].push_back(n);
    }
    for(std::size_t section=0;section<definitions.size();++section) {
        auto& defined=definitions[section];std::ranges::sort(defined,{},[&](auto n){return object.symbols()[n].value;});
        for(const auto& field:object.sections()[section].relocations) {
            detail::task_checkpoint(control);
            const auto& target=object.symbols()[field.target];if(!link_target(target.name)||!field.executable())continue;
            addends.insert(field.addend);relative|=field.raw_type==20;
            const auto end=std::ranges::upper_bound(defined,field.offset,{},[&](auto n){return object.symbols()[n].value;});
            if(end==defined.begin())continue;
            const auto& source=object.symbols()[*std::prev(end)];referrers[target.name].insert(source.name);
            if(bare_numbered_name(source.name)){neighbors[target.name].insert(source.name);neighbors[source.name].insert(target.name);}
        }
    }
    std::unordered_multimap<std::string_view,const ProjectReference*> incoming;
    std::unordered_multimap<std::uint32_t,const ProjectReference*> observed;
    if(!(complete && *complete))for(const auto& field:model.references()) {
        incoming.emplace(field.target_id,&field);if(field.target_id.empty()&&field.observed_target)observed.emplace(field.observed_target->value,&field);
    }
    std::set<StableId> wanted{StableId(selection_id(selected))},visited,sources;
    const auto take_source=[&](const ProjectSymbol* source) {
        if(!source||!allowed(*source))return false;
        if(bare_numbered_name(source->name))wanted.insert(source->id);else sources.insert(source->id);return true;
    };
    const auto named_sources=[&](std::string_view name) {
        const auto [first,last]=context.symbols_named.equal_range(name);
        for(auto at=first;at!=last;++at)if(allowed(*at->second))sources.insert(at->second->id);
        for(const auto& pair:model.diff_configuration().pairs())if((unit.empty()||pair.unit==unit)&&pair.base_symbol==name)
            if(const auto target=symbols.find(pair.target);target!=symbols.end()&&allowed(*target->second))sources.insert(target->second->id);
        if(first==last)if(const auto key=anonymous_namespace_key(name,control))for(const auto& symbol:model.symbols())
            if(allowed(symbol)&&anonymous_namespace_key(symbol.name,control)==key)sources.insert(symbol.id);
    };
    // The certified graph has one possible paired source and no numbered
    // code or table edges. Align that source directly; an image scan cannot
    // add a second source from this object. Failure to pair it revokes the
    // certificate below and sends the caller to the full report.
    if(complete && *complete) {
        visited.insert(StableId(selection_id(selected)));named_sources(certified_source);
    } else
    while(!wanted.empty()) {
        const auto id=*wanted.begin();wanted.erase(wanted.begin());if(!visited.insert(id).second)continue;
        const auto [first,last]=incoming.equal_range(id);
        for(auto at=first;at!=last;++at)take_source(owner_at(at->second->contribution_id,at->second->source.value));
        const auto symbol=symbols.find(id);if(symbol==symbols.end()||!symbol->second->rva)continue;
        const auto rva=symbol->second->rva->value;const auto [from,to]=observed.equal_range(rva);
        for(auto at=from;at!=to;++at)take_source(owner_at(at->second->contribution_id,at->second->source.value));
        // An unstored incoming operand is found in image memory, without
        // decoding or scoring unrelated rows. Only its owner is then aligned.
        std::set<std::uint64_t> addresses;
        for(const auto addend:addends) {
            const auto address=std::int64_t(image.image_base())+rva+addend;if(address>=0&&address<=UINT32_MAX)addresses.insert(address);
        }
        for(const auto& contribution:model.contributions()) {
            if((!unit.empty()&&contribution.module_id!=module)||contribution.kind==SectionKind::Bss)continue;
            try {
                const auto bytes=image.read(contribution.rva,contribution.size);
                for(std::size_t n=0;n+4<=bytes.size();++n) {
                    if(!(n%4096))detail::task_checkpoint(control);
                    const auto value=read_u32(bytes,n);
                    const auto destination=std::int64_t(image.image_base())+contribution.rva.value+n+4+std::int32_t(value);
                    if(addresses.contains(value)||(relative&&destination>=0&&addresses.contains(destination)))take_source(owner_at(contribution.id,contribution.rva.value+static_cast<std::uint32_t>(n)));
                }
            } catch(const ValidationError&) {}
        }
    }
    context.selected_addresses.emplace();
    for(const auto& id:visited)if(const auto at=symbols.find(id);at!=symbols.end()&&at->second->rva)context.selected_addresses->insert(at->second->rva->value);
    std::set<std::string> candidates,expanded;std::set<StableId> processed;
    std::vector<ReferenceLink> links;std::set<std::size_t> paired;Listing listing(model,&image);
    while(!sources.empty()||candidates.size()!=expanded.size()) {
        while(!sources.empty()) {
            const auto id=*sources.begin();sources.erase(sources.begin());if(!processed.insert(id).second)continue;
            try {
                auto target=project_symbol_input(model,image,listing,id,{},control,true,unit,ProjectCaptureLimits::batch());
                const auto pair=select_base_pair(object,model,target,{},control);auto base=read_paired_rebuilt_symbol(object,pair.index,target,control);
                annotate_generated_symbol(base,model.toolchain(),control);resolve_reference_addresses(base,model,control,unit);
                trim_fill(target,base,function_symbol(model,target.native_symbol),model.toolchain(),control);
                Result evidence;if(base.storage==Storage::Code)evidence.operand_links=aligned_operand_links(target,base,options,control);
                const auto start=links.size();collect_reference_links(target,base,evidence,0,pair.index,links);paired.insert(pair.index);
                for(std::size_t n=start;n<links.size();++n)if(const auto address=linked_rva(image,links[n].address,links[n].addend);address&&context.selected_addresses->contains(*address))candidates.insert(links[n].target);
            } catch(const ValidationError&) {}
        }
        const auto pending=candidates;
        for(const auto& name:pending)if(expanded.insert(name).second) {
            if(const auto found=referrers.find(name);found!=referrers.end())for(const auto source:found->second)if(!bare_numbered_name(source))named_sources(source);
            if(const auto found=neighbors.find(name);found!=neighbors.end())candidates.insert(found->second.begin(),found->second.end());
        }
    }
    std::vector<LinkRow> rows;
    if (complete && (processed.size()!=paired.size() || paired.size()!=1)) *complete=false;
    for(std::size_t n=0;n<object.symbols().size();++n) {
        const auto& symbol=object.symbols()[n];
        if(bare_numbered_name(symbol.name)&&symbol.section&&!symbol.section_symbol&&!symbol.marker()&&symbol.location==Location::Defined
            &&object.sections()[*symbol.section].storage!=Storage::Metadata&&object.sections()[*symbol.section].storage!=Storage::Code)rows.push_back({0,n,n,paired.contains(n),{}});
    }
    const LinkInput input{&object,{},unit,module};
    auto outcomes=link_numbered_definitions(model,image,context,{&input,1},rows,links,options,*context.ownership,control);
    const auto address=selected.address-image.image_base();
    if(complete && context.symbols_at.count(static_cast<std::uint32_t>(address))!=1)*complete=false;
    std::erase_if(outcomes,[&](const auto& outcome){return !candidates.contains(outcome.name)&&std::ranges::none_of(outcome.addresses,[&](const auto& at){return at.rva==address;});});
    if (complete && (outcomes.empty() || std::ranges::any_of(outcomes, [](const auto& outcome) {
        return outcome.state == "conflict" || !outcome.shared_with.empty();
    }))) *complete = false;
    return outcomes;
}

std::vector<NumberedOutcome> link_numbered_definitions(const ProjectReadView& model, const PeImage& image, const NumberedLinkContext& context,
                                                       std::span<const LinkInput> inputs, std::span<const LinkRow> rows,
                                                       std::span<const ReferenceLink> links, const CompareOptions& comparison,
                                                       const detail::NameOwnership& name_ownership,
                                                       const NativeTaskControl* control,
                                                       const std::set<StableId, std::less<>>* omitted_slots)
{
    ++link_passes;
    const auto& omitted = omitted_slots ? *omitted_slots : context.omitted_slots;
    struct Node {
        std::size_t input = 0, symbol = 0;
        std::optional<std::size_t> row;
        bool paired = false;
        std::optional<std::uint32_t> paired_rva;
        std::string_view name;
        Storage storage = Storage::Data;
    };
    std::vector<Node> nodes;
    // A name defined twice in one object doesn't say which it is, so it has no node.
    std::map<std::pair<std::size_t, std::string_view>, std::optional<std::size_t>> node_at;
    const auto add_node = [&](Node node) {
        const auto key = std::pair{node.input, node.name};
        if (const auto [found, fresh] = node_at.try_emplace(key); !fresh) {
            found->second.reset();
            return;
        }
        nodes.push_back(node);
        node_at[key] = nodes.size() - 1;
    };
    for (const auto& row : rows) {
        const auto& object = *inputs[row.input].object;
        const auto& symbol = object.symbols()[row.symbol];
        if (symbol.section) add_node({row.input, row.symbol, row.row, row.paired, row.paired_rva, symbol.name, object.sections()[*symbol.section].storage});
    }
    for (std::size_t input = 0; input < inputs.size(); ++input) {
        const auto& object = *inputs[input].object;
        const auto symbols = object.symbols();
        for (std::size_t n = 0; n < symbols.size(); ++n) {
            detail::task_checkpoint(control);
            const auto& symbol = symbols[n];
            if (!symbol.name.starts_with("$L") || symbol.section_symbol || symbol.location != Location::Defined || !symbol.section) continue;
            if (object.sections()[*symbol.section].storage == Storage::Code) add_node({input, n, {}, false, {}, symbol.name, Storage::Code});
        }
    }
    const auto node_of = [&](std::size_t input, std::string_view name) -> std::optional<std::size_t> {
        const auto found = node_at.find({input, name});
        return found == node_at.end() ? std::nullopt : found->second;
    };
    const auto edge_for = [&](std::size_t input, std::string_view target, std::int64_t addend, std::uint64_t address, LinkSource source,
                              std::vector<LinkEdge>& out) {
        const auto node = node_of(input, target);
        if (!node) return;
        const auto rva = linked_rva(image, address, addend);
        // Keep other incoming addresses: they can disprove the selected pair.
        if (!rva || !storage_fits(image, *rva, nodes[*node].storage)) return;
        out.push_back({*node, *rva, std::move(source)});
    };
    std::vector<LinkEdge> seeds;
    for (const auto& link : links) {
        detail::task_checkpoint(control);
        if (!link.unnamed_section) edge_for(link.input, link.target, link.addend, link.address, {link.source, link.offset, {}}, seeds);
    }
    // An initializer slot is a link source by position: the linker lays one object's slots out in order.
    {
        for (std::size_t input = 0; input < inputs.size(); ++input) {
            detail::task_checkpoint(control);
            const auto& object = *inputs[input].object;
            std::vector<std::size_t> rebuilt;
            for (std::size_t n = 0; n < object.sections().size(); ++n) {
                const auto& section = object.sections()[n];
                if (section.name == ".CRT$XCU" && section.size) rebuilt.push_back(n);
            }
            if (rebuilt.empty() || inputs[input].unit_module.empty()) continue;
            // Where a policy omits some of the module's slots, the object's slots stand one by one at the rest.
            if (const auto listed = context.slot_lists.find(inputs[input].unit_module); listed != context.slot_lists.end() &&
                std::ranges::any_of(listed->second, [&](const auto& s) { return omitted.contains(s.reference); })) {
                std::vector<std::uint32_t> remaining;
                for (const auto& s : listed->second)
                    if (!omitted.contains(s.reference)) remaining.push_back(s.rva);
                const auto fields = rebuilt_initializer_slots(object);
                if (fields.size() == remaining.size())
                    for (std::size_t n = 0; n < fields.size(); ++n) {
                        const auto at = remaining[n];
                        if (!image.file_offset(Rva{at}, 4)) continue;
                        edge_for(input, object.symbols()[fields[n].symbol].name, fields[n].addend,
                                 read_u32(image.read(Rva{at}, 4), 0), {".CRT$XCU", at, {}}, seeds);
                    }
                continue;
            }
            struct Slot {
                std::uint32_t rva = 0, size = 0;
            };
            std::vector<Slot> mapped;
            for (const auto& slot : context.initializer_sections)
                if (slot.module == inputs[input].unit_module) mapped.push_back({slot.rva, slot.size});
            if (mapped.empty())
                for (const auto& slot : context.initializer_symbols)
                    if (slot.module == inputs[input].unit_module) mapped.push_back({slot.rva, slot.size});
            std::ranges::sort(mapped, {}, &Slot::rva);
            std::uint64_t total = 0;
            for (const auto section : rebuilt) total += object.sections()[section].size;
            std::vector<std::pair<std::size_t, std::uint32_t>> places; // A rebuilt section, and the original's address for it.
            // Slots may be mapped one by one where the object has one section for them, or the other way around.
            std::uint64_t mapped_total = 0;
            bool adjacent = !mapped.empty();
            for (std::size_t n = 0; n < mapped.size(); ++n) {
                mapped_total += mapped[n].size;
                adjacent = adjacent && mapped[n].size && (!n || mapped[n].rva == mapped[n - 1].rva + mapped[n - 1].size);
            }
            if (adjacent && mapped_total == total) {
                auto at = mapped[0].rva;
                for (const auto section : rebuilt) {
                    places.emplace_back(section, at);
                    at += object.sections()[section].size;
                }
            } else if (mapped.size() == rebuilt.size()) {
                for (std::size_t n = 0; n < rebuilt.size(); ++n)
                    if (!mapped[n].size || mapped[n].size == object.sections()[rebuilt[n]].size) places.emplace_back(rebuilt[n], mapped[n].rva);
                if (places.size() != rebuilt.size()) places.clear();
            }
            for (const auto& [index, rva] : places) {
                // A slot's own name stands for it, and its fields are links from that symbol. A slot with no name gives them here.
                std::vector<std::uint32_t> named;
                for (const auto& symbol : object.symbols())
                    if (symbol.section == index && !symbol.section_symbol && symbol.location == Location::Defined && !symbol.name.empty()) {
                        named.push_back(symbol.value);
                        edge_for(input, symbol.name, 0, std::uint64_t(image.image_base()) + rva + symbol.value, {".CRT$XCU", rva + symbol.value, {}}, seeds);
                    }
                std::ranges::sort(named);
                const auto& section = object.sections()[index];
                for (const auto& field : section.relocations) {
                    if (!field.raw_type || field.width != 4 || field.target >= object.symbols().size()) continue;
                    const auto owner = std::ranges::upper_bound(named, field.offset);
                    if (owner != named.begin() || !image.file_offset(Rva{rva + field.offset}, 4)) continue;
                    const auto value = read_u32(image.read(Rva{rva + field.offset}, 4), 0);
                    edge_for(input, object.symbols()[field.target].name, field.addend, value, {".CRT$XCU", rva + field.offset, {}}, seeds);
                }
            }
        }
    }
    auto compare_options = comparison;
    compare_options.mask_settings_resolved = true;
    compare_options.target_masks.clear();
    compare_options.base_masks.clear();
    std::map<std::size_t, SymbolInput> bases;
    const auto base_of = [&](std::size_t at) -> const SymbolInput* {
        if (const auto found = bases.find(at); found != bases.end()) return &found->second;
        const auto& node = nodes[at];
        const auto& input = inputs[node.input];
        try {
            auto base = read_rebuilt_symbol(*input.object, node.symbol, control);
            annotate_generated_symbol(base, model.toolchain(), control);
            resolve_reference_addresses(base, model, control, input.unit_id, {}, input.other_static);
            // The whole extent, and no more of it than the definition states.
            if (base.debug_type && base.debug_type->size && *base.debug_type->size) shrink(base, *base.debug_type->size);
            else if (const auto stated = pooled_string_bytes(base.name)) shrink(base, *stated);
            else if (base.name.starts_with("$SG")) {
                const auto& symbol = input.object->symbols()[node.symbol];
                shrink(base, string_end(base, symbol.section ? input.object->sections()[*symbol.section].alignment.value_or(1) : 1));
            }
            return &bases.emplace(at, std::move(base)).first->second;
        } catch (const ValidationError&) {
            return nullptr;
        }
    };
    const auto solved = solve_links(nodes.size(), seeds, [&](std::size_t at, std::uint32_t rva) {
        std::vector<LinkEdge> out;
        const auto& node = nodes[at];
        // Something paired by name has its own row to read links from.
        if (node.paired) return out;
        const auto* base = base_of(at);
        if (!base || base->storage == Storage::Bss) return out;
        auto target = original_at(image, rva, *base);
        std::vector<ReferenceLink> found;
        try {
            Result evidence;
            if(context.selected_addresses) {
                if(base->storage==Storage::Code)evidence.operand_links=aligned_operand_links(target,*base,compare_options,control);
            } else evidence=compare(target,*base,compare_options,control);
            collect_reference_links(target, *base, evidence, node.input, node.symbol, found);
        } catch (const ValidationError&) {
            return out;
        }
        for (const auto& link : found) edge_for(link.input, link.target, link.addend, link.address, {std::string(node.name), link.offset, at}, out);
        return out;
    }, control);

    const auto& contributions = context.contributions;
    std::vector<NumberedOutcome> out;
    for (std::size_t at = 0; at < nodes.size(); ++at) {
        detail::task_checkpoint(control);
        const auto& node = nodes[at];
        const auto& answer = solved[at];
        if (answer.addresses.empty()) continue;
        NumberedOutcome outcome;
        outcome.input = node.input;
        outcome.symbol = node.symbol;
        outcome.row = node.row;
        outcome.name = node.name;
        outcome.paired = node.paired;
        for (const auto& [rva, sources] : answer.addresses) {
            outcome.addresses.push_back({rva, sources});
            outcome.references += static_cast<std::uint32_t>(sources.size());
        }
        outcome.rva = outcome.addresses.front().rva;
        // A static guard is a guard of its own function. Where the mapping has numbered names there and each one says
        // another function or another kind, the link and the names disagree, so the link pairs nothing.
        const auto fits = [&](std::string_view mapped) { return !bare_numbered_name(mapped) || same_numbered_scope(mapped, node.name); };
        if (!answer.conflict) {
            bool fit = false, misfit = false;
            const auto [first, last] = context.symbols_at.equal_range(outcome.rva);
            for (auto found = first; found != last; ++found)
                if (bare_numbered_name(found->second->name)) (fits(found->second->name) ? fit : misfit) = true;
            if (misfit && !fit) continue;
        }
        if (answer.conflict) {
            outcome.state = "conflict";
            outcome.size = 0;
            out.push_back(std::move(outcome));
            continue;
        }
        if (node.paired) {
            out.push_back(std::move(outcome));
            continue;
        }
        if(context.selected_addresses) {
            // A selected row needs only its proven pair; the caller compares that row itself.
            out.push_back(std::move(outcome));
            continue;
        }
        const auto* stored = base_of(at);
        if (!stored) continue;
        auto base = *stored;
        // A link doesn't depend on who else is mapped there, so it says what's there and where its name went.
        const auto range = context.symbols_at.equal_range(outcome.rva);
        const ProjectSymbol* there = nullptr;
        outcome.no_module = range.first != range.second;
        for (auto found = range.first; found != range.second; ++found) {
            const auto* symbol = found->second;
            outcome.no_module = outcome.no_module && name_ownership.eligible(symbol->name);
            if (!fits(symbol->name)) continue;
            if (outcome.symbol_id.empty() || symbol->name == node.name) {
                outcome.symbol_id = symbol->id;
                outcome.symbol_name = symbol->name;
                there = symbol;
            }
        }
        std::optional<std::uint64_t> recorded;
        auto source = ExtentSource::FromObject;
        if (outcome.no_module) {
            // Every name there is one no module owns. The original's own end is a size the mapping records there,
            // when every symbol there that records one agrees: a shorter alias's size is not the definition's. A
            // next name or the end of an allocation only bounds it, as a name can sit inside and an allocation can
            // end in padding. Otherwise the size is your object's, which confirms nothing.
            bool disagree = false;
            for (auto found = range.first; found != range.second; ++found)
                if (const auto& size = found->second->size; size && *size) {
                    disagree |= recorded && *recorded != *size;
                    recorded = *size;
                }
            if (disagree) recorded.reset();
            if (recorded) source = ExtentSource::Mapping;
        } else if (there && there->size && *there->size) {
            // Otherwise as before: the size the mapping records there, else the next name or the end of the
            // allocation exactly where your object's ends. Otherwise the size is your object's, which confirms nothing.
            recorded = *there->size;
            source = ExtentSource::Mapping;
        } else if (base.size) {
            const auto end = std::uint64_t(outcome.rva) + base.size;
            const auto next = std::ranges::upper_bound(context.named_starts, outcome.rva);
            const auto covering = std::ranges::upper_bound(contributions, outcome.rva, {}, [](const Contribution* c) { return c->rva.value; });
            const bool next_name = next != context.named_starts.end() && *next == end;
            const bool allocation_end = covering != contributions.begin()
                && std::uint64_t((*std::prev(covering))->rva.value) + (*std::prev(covering))->size == end;
            if (next_name || allocation_end) source = ExtentSource::Inferred;
        }
        auto target = original_at(image, outcome.rva, base, recorded, source);
        outcome.size = static_cast<std::uint32_t>(base.size);

        // What each pointer has going for it besides itself.
        const auto own_module = inputs[node.input].unit_module;
        std::optional<std::uint64_t> wrong;
        for (const auto& field : base.references) {
            // Past a shorter recorded size there is nothing of the original's to hold it.
            if (std::uint64_t(field.offset) + field.width > target.size) continue;
            const auto value = field_address(target, field);
            bool equal = true;
            bool proved = false;
            if (value) {
                const auto named = node_of(node.input, field.target_name);
                if (field.local_target_offset) {
                    equal = *value == target.address + *field.local_target_offset;
                    proved = equal;
                } else if (named && nodes[*named].paired && nodes[*named].paired_rva) {
                    equal = *value == std::uint64_t(image.image_base()) + *nodes[*named].paired_rva + field.addend;
                    proved = equal;
                } else if (named && !solved[*named].conflict && !solved[*named].addresses.empty()) {
                    const auto& [rva, sources] = *solved[*named].addresses.begin();
                    equal = *value == std::uint64_t(image.image_base()) + rva + field.addend;
                    proved = equal && std::ranges::any_of(sources, [&](const LinkSource& source) {
                        return source.node != at || source.offset != field.offset;
                    });
                } else if (!named && !bare_numbered_name(field.target_name) && field.target_address) {
                    equal = *value == *field.target_address + field.addend;
                    proved = equal;
                } else if (!named && !bare_numbered_name(field.target_name)) {
                    // Nothing places the rebuilt name, so say what can be: a value name must hold its value where the
                    // original points, and a name the original maps elsewhere is another definition.
                    if (const auto rva = linked_rva(image, *value, field.addend)) {
                        const auto literal = parse_real_literal_name(field.target_name);
                        if (literal.status == RealNameStatus::Value) {
                            try {
                                const auto held = image.read(Rva{*rva}, literal.width);
                                equal = std::ranges::equal(held, literal.bytes());
                            } catch (const std::exception&) {
                                equal = false;
                            }
                        } else {
                            const auto elsewhere = context.symbols_named.equal_range(field.target_name);
                            bool here = false, mapped = elsewhere.first != elsewhere.second;
                            for (auto found = elsewhere.first; found != elsewhere.second; ++found)
                                here |= found->second->rva && found->second->rva->value == *rva;
                            if (mapped && !here) equal = false;
                        }
                    }
                }
            }
            if (!equal) {
                wrong = std::min(wrong.value_or(field.offset), std::uint64_t(field.offset));
                continue;
            }
            outcome.own_link_fields += !proved;
            auto copy = field;
            if (value) copy.target_address = static_cast<std::uint64_t>(std::int64_t(*value) - field.addend);
            // The copy says what your reference says. The symbol at that address says whether it can be the one that yours means.
            if (value && field.native_target.empty() && !field.coff_section_target && (field.coff_target_own_static || field.other_statics)
                && (comparison.criteria.name || comparison.criteria.mapped_address))
                if (const auto rva = linked_rva(image, *value, field.addend)) {
                    const ProjectSymbol* foreign = nullptr;
                    bool can_be = false;
                    const auto same_name = context.symbols_named.equal_range(field.target_name);
                    for (auto found = same_name.first; found != same_name.second; ++found) {
                        const auto* symbol = found->second;
                        if (!symbol->rva || symbol->rva->value != *rva) continue;
                        const auto owner = context.contribution_of.find(symbol->contribution_id);
                        const auto& elsewhere = inputs[node.input].other_static;
                        const bool other = field.coff_target_own_static
                            ? !base.shared_copy && elsewhere && owner != context.contribution_of.end() && !owner->second->module_id.empty()
                                && elsewhere(field.target_name, owner->second->module_id).state == StaticPlace::State::Elsewhere
                            : field.other_static(symbol->id);
                        if (other) foreign = symbol;
                        else can_be = true;
                    }
                    if (foreign && !can_be) {
                        if (field.coff_target_own_static) copy.mapped_in_another_module = true;
                        else copy.native_target = foreign->id;
                        wrong = std::min(wrong.value_or(field.offset), std::uint64_t(field.offset));
                    }
                }
            target.references.push_back(std::move(copy));
        }
        const bool string = base.name.starts_with("$SG") || base.name.starts_with("??_C@");
        const bool empty = base.storage == Storage::Bss || base.bytes.empty() ||
                           (string && std::ranges::all_of(base.bytes, [](std::byte value) { return value == std::byte{}; }));
        if (outcome.symbol_name != node.name) {
            const auto named = context.symbols_named.equal_range(node.name);
            for (auto found = named.first; found != named.second; ++found) {
                const auto owner = context.contribution_of.find(found->second->contribution_id);
                if (owner != context.contribution_of.end() && owner->second->module_id == own_module) {
                    outcome.same_name_rva = found->second->rva->value;
                    break;
                }
            }
        }
        const auto covering = std::ranges::upper_bound(contributions, outcome.rva, {}, [](const Contribution* c) { return c->rva.value; });
        if (covering == contributions.begin() || outcome.rva - (*std::prev(covering))->rva.value >= (*std::prev(covering))->size)
            outcome.unmapped = true;
        else if (std::uint64_t(outcome.rva) + base.size - (*std::prev(covering))->rva.value > (*std::prev(covering))->size)
            outcome.past_contribution = true;
        // A numbered address on a lead-bearing definition has no verified prefix to compare.
        if (there && there->lead) {
            outcome.state = "incomplete";
            out.push_back(std::move(outcome));
            continue;
        }
        if (empty) {
            outcome.state = "address-only";
            out.push_back(std::move(outcome));
            continue;
        }
        std::ranges::sort(target.references, {}, &Reference::offset);
        try {
            auto result = compare(target, base, compare_options, control);
            const auto score = strict_score(result, false);
            if (!scored_result(result).complete || !score) outcome.state = "incomplete";
            else if (*score < 100) outcome.state = "differing";
            else if (outcome.own_link_fields) outcome.state = "consistent";
            else outcome.state = scored_result(result).extent_confirmed ? "matched"
                               : scored_result(result).bytes_match_size_unknown ? "bytes-match" : "extent-unconfirmed";
            if (outcome.state == "differing") {
                if (base.storage == Storage::Code) {
                    for (const auto& row : result.rows)
                        if (row.change != Change::Equal) {
                            outcome.first_difference = row.target ? row.target->offset : row.base ? row.base->offset : 0;
                            break;
                        }
                } else {
                    std::optional<std::uint64_t> first = wrong;
                    std::vector<bool> field(base.bytes.size());
                    for (const auto& reference : base.references)
                        for (std::uint32_t n = reference.offset; n < reference.offset + 4ull && n < field.size(); ++n) field[n] = true;
                    for (std::size_t n = 0; n < base.bytes.size(); ++n)
                        if (!field[n] && (n >= target.bytes.size() || target.bytes[n] != base.bytes[n])) {
                            first = std::min<std::uint64_t>(first.value_or(n), n);
                            break;
                        }
                    if (first) outcome.first_difference = static_cast<std::uint32_t>(*first);
                }
            }
            outcome.result = std::move(result);
        } catch (const ValidationError& error) {
            outcome.state = "incomplete";
            (void)error;
        }
        outcome.options = compare_options;
        outcome.target = std::move(target);
        outcome.base = std::move(base);
        out.push_back(std::move(outcome));
    }
    // Merged strings and folded data have one address, and both definitions compare there.
    std::map<std::uint32_t, std::vector<std::size_t>> at_address;
    for (std::size_t n = 0; n < out.size(); ++n)
        if (out[n].state != "conflict" && out[n].row) at_address[out[n].rva].push_back(n);
    for (const auto& [rva, sharing] : at_address)
        if (sharing.size() > 1)
            for (const auto one : sharing)
                for (const auto other : sharing)
                    if (one != other) out[one].shared_with.push_back(out[other].name);
    return out;
}
std::uint64_t numbered_link_passes() noexcept { return link_passes; }
std::vector<NumberedOutcome> combine_numbered_outcomes(std::vector<NumberedOutcome> outcomes,
    std::vector<NumberedOutcome> prior, std::span<const std::size_t> no_module_rows)
{
    std::map<std::pair<std::size_t, std::size_t>, std::size_t> positions;
    std::vector<NumberedOutcome> owned;
    for (auto& outcome : prior)
        if (!outcome.no_module && positions.emplace(std::pair{outcome.input, outcome.symbol}, owned.size()).second)
            owned.push_back(std::move(outcome));
    const std::set<std::size_t> unowned(no_module_rows.begin(), no_module_rows.end());
    std::vector<NumberedOutcome> settled;
    std::size_t next = 0;
    for (auto& outcome : outcomes) {
        if (const auto old = positions.find({outcome.input, outcome.symbol}); old != positions.end()) {
            // Restore missing earlier entries before the next owned result, in the first pass's order.
            while (next <= old->second) settled.push_back(std::move(owned[next++]));
        } else if (outcome.no_module || (outcome.row && unowned.contains(*outcome.row))) {
            settled.push_back(std::move(outcome));
        }
    }
    while (next < owned.size()) settled.push_back(std::move(owned[next++]));
    return settled;
}
} // namespace diffzilla::diff
