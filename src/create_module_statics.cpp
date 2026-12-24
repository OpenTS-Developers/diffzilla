#include "create_module_statics.hpp"
#include "diff_object_names.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff
{
namespace
{
struct Entry {
    const SharedStatic* shared = nullptr;
    std::size_t input = 0, definition = 0;
    std::uint64_t address = 0;
    std::string_view name;
    bool compared = false, found = false;
    CreateModuleSymbol captured;
    std::vector<std::size_t> users;
};
// A field of your symbol, and where its target starts in the original.
struct Link {
    std::string target;
    std::uint64_t address = 0;
    std::size_t input = 0, source = 0;
};
// The links of a symbol whose bytes are the original's at `start`, apart from its relocations. Nothing if they are not.
std::optional<std::vector<Link>> links_of(const SymbolInput& yours, const PeImage& image, std::uint64_t start, std::uint64_t size,
                                          std::size_t input, std::size_t source)
{
    size = std::min<std::uint64_t>(size, yours.bytes.size());
    if (!size || start < image.image_base() || start - image.image_base() > UINT32_MAX) return {};
    const Rva at{static_cast<std::uint32_t>(start - image.image_base())};
    if (!image.file_offset(at, size)) return {};
    const auto original = image.read(at, static_cast<std::size_t>(size));
    auto fields = yours.references;
    std::ranges::sort(fields, {}, &Reference::offset);
    std::vector<Link> out;
    std::uint64_t next = 0;
    const auto equal_until = [&](std::uint64_t end) {
        for (; next < end; ++next)
            if (original[static_cast<std::size_t>(next)] != yours.bytes[static_cast<std::size_t>(next)]) return false;
        return true;
    };
    for (const auto& field : fields) {
        if (field.offset >= size) break;
        if (field.width != 4 || (field.type != 6 && field.type != 20) || field.offset < next || field.offset + 4ull > size || !equal_until(field.offset)) return {};
        next = field.offset + 4ull;
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(original[field.offset + n]) << (8 * n);
        const auto address = field.type == 6 ? value : static_cast<std::uint32_t>(start + next + value);
        out.push_back({field.target_name, std::uint64_t{static_cast<std::uint32_t>(address - field.addend)}, input, source});
    }
    if (!equal_until(size)) return {};
    return out;
}
// Whether every relocation can be stored, as in a symbol that Create module offers without this.
bool storable(const SymbolInput& yours)
{
    return std::ranges::all_of(yours.references, [](const Reference& field) { return field.type == 6 || field.type == 20; });
}
// Where a field of the original leads.
std::optional<std::uint64_t> leads_to(const Reference& field)
{
    if (field.observed_address) return *field.observed_address;
    if (field.target_address) return *field.target_address + static_cast<std::uint64_t>(field.addend);
    return {};
}
} // namespace

void capture_create_module_statics(CreateModuleCapture& capture, std::span<const SharedStatic> statics,
                                   const SharedStaticSources& sources, const NativeTaskControl* control)
{
    if (statics.empty()) return;
    const auto image_base = sources.image.image_base();
    std::unordered_map<std::string_view, const ProjectSymbol*> mapped;
    for (const auto& shared : statics) mapped.emplace(shared.symbol, nullptr);
    for (const auto& symbol : sources.model.symbols())
        if (const auto at = mapped.find(symbol.id); at != mapped.end()) at->second = &symbol;

    std::vector<Entry> entries;
    std::vector<std::shared_ptr<std::vector<CreateModuleSymbol>>> updated(capture.objects.size());
    for (const auto& shared : statics)
        for (const auto& [input, definition] : shared.definitions) {
            detail::task_checkpoint(control);
            auto& own = updated.at(input);
            if (!own) own = std::make_shared<std::vector<CreateModuleSymbol>>(capture.objects[input].symbols().begin(), capture.objects[input].symbols().end());
            const auto row = std::ranges::find(*own, definition, &CreateModuleSymbol::definition);
            if (row == own->end()) continue;
            row->shared_static = true;
            const auto* symbol = mapped.at(shared.symbol);
            if (!symbol || !symbol->rva || (symbol->kind == SymbolKind::Function) != row->code || !sources.objects[input]) continue;
            // A name that your object has twice says nothing about which one a function uses.
            const auto& name = sources.objects[input]->symbols()[definition].name;
            if (std::ranges::count(sources.objects[input]->symbols(), name, &Symbol::name) != 1) continue;
            entries.push_back({&shared, input, definition, std::uint64_t{image_base} + symbol->rva->value, name, false, false, *row, {}});
        }
    const auto finish = [&] {
        for (std::size_t n = 0; n < updated.size(); ++n)
            if (updated[n]) capture.objects[n].captured_symbols = std::move(updated[n]);
    };
    // An object that this run did not compare or could not read can use the static too.
    if (entries.empty() || !capture.unreadable.empty() || std::ranges::find(sources.objects, nullptr) != sources.objects.end()) return finish();

    // Your functions and data that are identical, apart from statics whose place nothing shows yet.
    std::vector<std::unordered_set<std::size_t>> identical(capture.objects.size());

    std::map<std::pair<std::size_t, std::string_view>, std::size_t> entry_of;
    for (std::size_t n = 0; n < entries.size(); ++n) entry_of.emplace(std::pair{entries[n].input, entries[n].name}, n);
    std::vector<std::vector<Link>> to_entry(entries.size());
    std::vector<std::pair<std::uint64_t, std::size_t>> reached; // An address, and an object that leads there.
    std::vector<std::size_t> waiting;
    const auto add = [&](const std::vector<Link>& links) {
        for (const auto& link : links) {
            reached.emplace_back(link.address, link.input);
            if (link.target.empty()) continue;
            if (const auto at = entry_of.find({link.input, link.target}); at != entry_of.end()) {
                to_entry[at->second].push_back(link);
                waiting.push_back(at->second);
            }
        }
    };
    const auto agrees = [&](const Entry& entry, const std::vector<Link>& links) {
        bool used = false;
        for (const auto& link : links) {
            if (link.source == entry.definition || !identical[entry.input].contains(link.source)) continue;
            if (link.address != entry.address) return false;
            used = true;
        }
        return used;
    };
    for (std::size_t n = 0; n < capture.objects.size(); ++n)
        for (const auto& symbol : capture.objects[n].symbols()) {
            detail::task_checkpoint(control);
            if (!symbol.captured) continue;
            if (symbol.complete && symbol.score.percentages[0] == 100 && symbol.storage != Storage::Bss) try {
                const auto yours = read_rebuilt_symbol(*sources.objects[n], symbol.definition, control);
                const auto links = yours.lead == symbol.lead
                    ? links_of(yours, sources.image, std::uint64_t{image_base} + symbol.start.value, symbol.size, n, symbol.definition) : std::nullopt;
                if (links) {
                    if (symbol.ordinary && !symbol.comdat) identical[n].insert(symbol.definition);
                    add(*links);
                    continue;
                }
            } catch (const ValidationError&) {
                // The original's own fields count then.
            }
            for (const auto& field : symbol.fields)
                if (const auto address = leads_to(field)) reached.emplace_back(*address, n);
        }
    // A static function that belongs to an object shows the place of the statics it uses.
    while (!waiting.empty()) {
        const auto at = waiting.back();
        waiting.pop_back();
        auto& entry = entries[at];
        if (entry.compared || !agrees(entry, to_entry[at])) continue;
        entry.compared = true;
        const auto& object = *sources.objects[entry.input];
        try {
            auto pair = no_module_inputs(sources.model, sources.image, sources.listing, sources.index, entry.shared->symbol, object,
                                         entry.definition, {}, control, sources.other_static(entry.input));
            const auto result = compare(pair.original, pair.yours, sources.options, control);
            const auto& measured = scored_result(result);
            if (!measured.compared_to_end() || strict_score(result, false) != 100 || !storable(pair.yours)) continue;
            const auto links = links_of(pair.yours, sources.image, pair.original.address, pair.original.size, entry.input, entry.definition);
            auto& symbol = entry.captured;
            symbol.start = Rva{static_cast<std::uint32_t>(pair.original.address - image_base)};
            symbol.size = created_size(pair.original, pair.yours, toolchain_profile(sources.model.toolchain()));
            symbol.lead = pair.original.lead;
            symbol.extent = pair.original.extent_source;
            symbol.storage = pair.original.storage;
            symbol.fields = pair.original.references;
            if (!symbol.code && symbol.storage != Storage::Bss && pair.data_fields) symbol.data_fields = std::move(*pair.data_fields);
            symbol.captured = symbol.complete = true;
            entry.found = true;
            identical[entry.input].insert(entry.definition);
            if (links) add(*links);
            for (auto other = entry_of.lower_bound({entry.input, {}}); other != entry_of.end() && other->first.first == entry.input; ++other)
                waiting.push_back(other->second);
        } catch (const ValidationError&) {
            // It stays as it was: nothing offers it.
        }
    }

    std::ranges::sort(reached);
    reached.erase(std::ranges::unique(reached).begin(), reached.end());
    for (std::size_t n = 0; n < entries.size(); ++n) {
        auto& entry = entries[n];
        if (!entry.found) continue;
        const auto start = std::uint64_t{image_base} + entry.captured.start.value;
        for (auto at = std::ranges::lower_bound(reached, std::pair{start, std::size_t{}});
             at != reached.end() && at->first < start + entry.captured.size; ++at)
            if (at->second != entry.input) entry.found = false;
        entry.found = entry.found && agrees(entry, to_entry[n]);
    }
    std::map<std::pair<std::size_t, std::size_t>, std::size_t> by_definition;
    for (std::size_t n = 0; n < entries.size(); ++n) by_definition.emplace(std::pair{entries[n].input, entries[n].definition}, n);
    // One that was refused shows nothing about the statics it uses.
    for (bool again = true; again;) {
        again = false;
        for (std::size_t n = 0; n < entries.size(); ++n) {
            auto& entry = entries[n];
            if (!entry.found) continue;
            entry.users.clear();
            for (const auto& link : to_entry[n]) {
                if (link.source == entry.definition || !identical[entry.input].contains(link.source)) continue;
                const auto user = by_definition.find({entry.input, link.source});
                if (user == by_definition.end() || entries[user->second].found) entry.users.push_back(link.source);
            }
            if (!entry.users.empty()) continue;
            entry.found = false;
            again = true;
        }
    }
    for (auto& entry : entries) {
        if (!entry.found) continue;
        std::ranges::sort(entry.users);
        entry.users.erase(std::ranges::unique(entry.users).begin(), entry.users.end());
        entry.captured.symbol = entry.shared->symbol;
        entry.captured.used_by = std::move(entry.users);
        *std::ranges::find(*updated[entry.input], entry.definition, &CreateModuleSymbol::definition) = std::move(entry.captured);
    }
    finish();
}
} // namespace diffzilla::diff
