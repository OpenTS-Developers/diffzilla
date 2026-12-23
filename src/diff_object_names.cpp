#include "diff_object_names.hpp"
#include "base_relocations.hpp"
#include "compiler_fill.hpp"
#include "x86_decoder.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff
{
namespace
{
constexpr std::uint16_t absolute_field = 6, relative_field = 20;
constexpr std::size_t maximum_places = 8;       // With more of them, the code says nothing about where it is.
constexpr std::size_t second_name_bytes = 4;    // As link-aliases: fewer bytes, such as a single ret, are in every program.
constexpr std::size_t maximum_content = 4096;

std::uint32_t word(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
std::string hex(std::uint64_t value)
{
    std::string text;
    do text.insert(text.begin(), "0123456789abcdef"[value & 15]); while (value >>= 4);
    return "0x" + text;
}
const ImageSection* section_at(const PeImage& image, std::uint64_t rva)
{
    for (const auto& s : image.sections())
        if (rva >= s.rva && rva < std::uint64_t(s.rva) + loaded_section_size(s)) return &s;
    return nullptr;
}
bool executable(const ImageSection& section) { return (section.characteristics & 0x20000000u) != 0; }
bool external_definition(const Symbol& s)
{
    return s.storage_class == 2 && !s.weak && !s.name.empty()
        && ((s.location == Location::Defined && s.section) || s.location == Location::Common);
}
bool static_definition(const Symbol& s)
{
    return s.storage_class == 3 && !s.section_symbol && !s.name.empty() && s.location == Location::Defined && s.section;
}
// Which bytes of a symbol the link fills in.
std::vector<bool> linked_bytes(const Object& object, std::size_t section, std::uint64_t begin, std::size_t size)
{
    std::vector<bool> linked(size);
    const auto& fields = object.sections()[section].relocations;
    for (const auto n : object.relocations_by_offset(section)) {
        const auto& field = fields[n];
        if (field.offset >= begin + size) break;
        for (std::uint64_t at = field.offset; at < std::uint64_t(field.offset) + std::max<unsigned>(field.width, 4); ++at)
            if (at >= begin && at < begin + size) linked[static_cast<std::size_t>(at - begin)] = true;
    }
    return linked;
}
// Where the fill after a function starts: at the end of its last instruction, never inside one. `runs_on` says whether
// that instruction leads into the fill and to the function behind it.
std::size_t code_end(std::span<const std::byte> bytes, std::size_t lead, const std::vector<bool>& linked, const ToolchainProfile& profile,
                     bool* runs_on = nullptr)
{
    std::vector<bool> fill(bytes.size() + 1);
    fill[bytes.size()] = true;
    for (auto n = bytes.size(); n-- > lead && !linked[n];) {
        fill[n] = detail::fill_byte(bytes[n]) && fill[n + 1];
        for (const auto* forms : {&profile.function_fill, &profile.library_fill})
            for (const auto form : forms->forms)
                fill[n] = fill[n] || (!form.empty() && form.size() <= bytes.size() - n && fill[n + form.size()]
                    && std::ranges::equal(bytes.subspan(n, form.size()), form, {}, {}, [](char c) { return static_cast<std::byte>(c); }));
    }
    const auto decoder = detail::code_decoder();
    auto at = std::min(lead, bytes.size());
    while (at < bytes.size() && !fill[at]) {
        ZydisDecodedInstruction instruction;
        const bool read = ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, bytes.data() + at, bytes.size() - at, &instruction));
        if (runs_on) *runs_on = !read || (instruction.meta.category != ZYDIS_CATEGORY_RET && instruction.meta.category != ZYDIS_CATEGORY_UNCOND_BR);
        at += read ? instruction.length : 1;
    }
    return std::min(at, bytes.size());
}

// All of the original's code, to look for bytes in and to see what leads to an address.
class OriginalCode
{
public:
    explicit OriginalCode(const PeImage& image, const NativeTaskControl* control) : image_(image), recorded_(detail::recorded_addresses(image))
    {
        const auto note = [&](std::uint64_t address, std::vector<std::uint32_t>& out) {
            if (address < image.image_base()) return;
            const auto rva = address - image.image_base();
            if (const auto* section = section_at(image, rva); section && executable(*section)) out.push_back(static_cast<std::uint32_t>(rva));
        };
        for (const auto& section : image.sections()) {
            detail::task_checkpoint(control);
            const auto size = std::min(section.raw_size, loaded_section_size(section));
            if (!size) continue;
            const auto bytes = image.read(Rva{section.rva}, size);
            if (!executable(section)) {
                if (recorded_.empty())
                    for (std::size_t at = 0; at + 4 <= bytes.size(); at += 4) note(word(bytes, at), used_);
                continue;
            }
            for (std::size_t at = 0; at + 5 <= bytes.size(); ++at) {
                const auto target = std::uint64_t(image.image_base()) + static_cast<std::uint32_t>(section.rva + at + 5 + word(bytes, at + 1));
                if (bytes[at] == std::byte{0xe8}) note(target, used_);
                // jmp rel32, and a conditional jump after its 0f.
                if (bytes[at] == std::byte{0xe9} || (at && bytes[at - 1] == std::byte{0x0f} && (bytes[at] & std::byte{0xf0}) == std::byte{0x80})) note(target, jumps_);
            }
            areas_.push_back({section.rva, bytes});
            for (std::size_t at = 0; at + 4 <= bytes.size(); ++at) grams_.push_back({word(bytes, at), static_cast<std::uint32_t>(section.rva + at)});
        }
        // In code such a field can be a jump table, which leads into functions.
        for (const auto field : recorded_)
            if (const auto* section = section_at(image, field); section && image.file_offset(Rva{field}, 4))
                note(word(image.read(Rva{field}, 4), 0), executable(*section) ? jumps_ : used_);
        std::ranges::sort(grams_);
        for (auto* addresses : {&used_, &jumps_}) {
            std::ranges::sort(*addresses);
            addresses->erase(std::ranges::unique(*addresses).begin(), addresses->end());
        }
    }
    // Where `bytes` are, apart from the linked ones. More than `limit` places are not all listed.
    std::vector<std::uint32_t> find(std::span<const std::byte> bytes, const std::vector<bool>& linked, std::size_t limit, const NativeTaskControl* control) const
    {
        std::vector<std::uint32_t> out;
        std::span<const std::pair<std::uint32_t, std::uint32_t>> rarest;
        std::optional<std::size_t> chosen;
        for (std::size_t at = 0; at + 4 <= bytes.size(); ++at) {
            if (linked[at] || linked[at + 1] || linked[at + 2] || linked[at + 3]) continue;
            const auto range = std::ranges::equal_range(grams_, word(bytes, at), {}, &std::pair<std::uint32_t, std::uint32_t>::first);
            if (range.empty()) return out;
            if (!chosen || range.size() < rarest.size()) { chosen = at; rarest = {range.data(), range.size()}; }
        }
        if (!chosen) return out;
        std::size_t work = 0;
        for (const auto& [gram, where] : rarest) {
            if ((++work & 1023) == 0) detail::task_checkpoint(control);
            const auto* area = area_at(where);
            if (where - area->rva < *chosen) continue;
            const auto start = where - area->rva - *chosen;
            if (bytes.size() > area->bytes.size() - start) continue;
            bool same = true;
            for (std::size_t n = 0; n < bytes.size() && same; ++n) same = linked[n] || area->bytes[start + n] == bytes[n];
            if (!same) continue;
            out.push_back(static_cast<std::uint32_t>(area->rva + start));
            if (out.size() > limit) break;
        }
        return out;
    }
    std::span<const std::byte> bytes(std::uint32_t rva, std::size_t size) const
    {
        const auto* area = area_at(rva);
        return std::span(area->bytes).subspan(rva - area->rva, size);
    }
    // Something calls this address, or stores it outside the code.
    bool used(std::uint32_t rva) const { return std::ranges::binary_search(used_, rva); }
    // Bytes that read as a jump to this address. After a return or fill it can then be a part of the function before it.
    // Bytes that only look like a jump make this true as well.
    bool jumped_to(std::uint32_t rva) const
    {
        if (std::ranges::binary_search(jumps_, rva)) return true;
        const auto* area = area_at(rva);
        const std::int64_t entry = rva - area->rva;
        for (auto at = std::max<std::int64_t>(0, entry - 129); at + 2 <= std::min<std::int64_t>(area->bytes.size(), entry + 128); ++at) {
            const auto code = std::to_integer<unsigned>(area->bytes[at]);
            const bool jump = code == 0xeb || (code & 0xf0) == 0x70 || (code >= 0xe0 && code <= 0xe3);
            if (jump && at + 2 + static_cast<std::int8_t>(std::to_integer<unsigned>(area->bytes[at + 1])) == entry) return true;
        }
        return false;
    }
    // In front of this address is a return without parameters or fill, or its section starts there.
    bool after_end(std::uint32_t rva, const ToolchainProfile& profile) const
    {
        const auto* area = area_at(rva);
        const auto at = rva - area->rva;
        if (!at || area->bytes[at - 1] == std::byte{0xc3} || detail::fill_byte(area->bytes[at - 1])) return true;
        for (const auto* forms : {&profile.function_fill, &profile.library_fill})
            for (const auto form : forms->forms)
                if (!form.empty() && form.size() <= at
                    && std::ranges::equal(std::span(area->bytes).subspan(at - form.size(), form.size()), form, {}, {}, [](char c) { return static_cast<std::byte>(c); })) return true;
        return false;
    }
    bool records_addresses() const { return !recorded_.empty(); }
    std::span<const std::uint32_t> recorded(std::uint32_t rva, std::size_t size) const
    {
        const auto first = std::ranges::lower_bound(recorded_, rva), last = std::ranges::lower_bound(recorded_, rva + static_cast<std::uint32_t>(size));
        return {first, last};
    }

private:
    struct Area {
        std::uint32_t rva = 0;
        std::vector<std::byte> bytes;
    };
    const Area* area_at(std::uint32_t rva) const
    {
        for (const auto& area : areas_) if (rva >= area.rva && rva - area.rva < area.bytes.size()) return &area;
        throw ValidationError("An address is outside the code of the original");
    }
    const PeImage& image_;
    std::vector<Area> areas_;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> grams_; // Four bytes, and where they are.
    std::vector<std::uint32_t> recorded_, used_, jumps_;
};

struct MappedNames {
    explicit MappedNames(const ProjectReadView& model)
    {
        for (const auto& s : model.symbols()) {
            if (!s.rva) continue;
            at.emplace(s.rva->value, &s);
            if (s.binding == SymbolBinding::External) {
                const auto [it, added] = externals.emplace(s.name, s.rva->value);
                if (!added && it->second != s.rva->value) it->second.reset();
            }
            if (s.size) extents.push_back({s.extent_start().value, s.extent_end(), &s});
        }
        std::ranges::sort(extents, {}, &Extent::start);
        for (std::size_t i = 1; i < extents.size(); ++i)
            if (extents[i - 1].end > extents[i].end) { extents[i].end = extents[i - 1].end; extents[i].symbol = extents[i - 1].symbol; }
    }
    // The symbol with a size that has this address inside it, but not at its start.
    const ProjectSymbol* around(std::uint32_t rva) const
    {
        const auto after = std::ranges::upper_bound(extents, rva, {}, &Extent::start);
        if (after == extents.begin()) return nullptr;
        const auto& before = *std::prev(after);
        return before.end > rva && before.symbol->rva->value != rva ? before.symbol : nullptr;
    }
    bool ends_at(std::uint32_t rva) const
    {
        const auto after = std::ranges::lower_bound(extents, rva, {}, &Extent::start);
        return after != extents.begin() && std::prev(after)->end == rva;
    }
    struct Extent { std::uint32_t start = 0; std::uint64_t end = 0; const ProjectSymbol* symbol = nullptr; };
    std::multimap<std::uint32_t, const ProjectSymbol*> at;
    std::unordered_map<std::string_view, std::optional<std::uint32_t>> externals; // Without a value: at several addresses.
    std::vector<Extent> extents;
};

// Something that a field leads to: an external name, or a place in one object.
using Destination = std::tuple<std::size_t, std::uint64_t, std::uint64_t, std::string_view>;
struct Place {
    std::uint32_t start = 0, entry = 0;
    std::string start_shown;
    std::string problem; // Something that a field leads to is not what the object has there.
    std::vector<std::pair<Destination, std::int64_t>> leads_to;
};
struct Function {
    std::size_t object = 0, symbol = 0;
    const UnpairedFunction* source = nullptr;
    std::string name;
    bool is_static = false;
    std::size_t size = 0, compared = 0;
    std::vector<Place> places;
    std::string problem;
};

// The contents of an item in your object against the original's at `address`. No value: nothing to compare.
std::optional<bool> same_contents(const PeImage& image, const Object& object, std::size_t index, std::int64_t offset, std::int64_t address)
{
    const auto& section = object.sections()[index];
    if ((section.storage != Storage::Data && section.storage != Storage::ReadOnlyData) || offset < 0 || offset >= section.size) return {};
    const auto bytes = object.bytes(section);
    if (bytes.size() != section.size) return {};
    // To the next thing that a reference or a name shows, or to a field that the link fills in.
    std::uint64_t end = std::min<std::uint64_t>(section.size, offset + maximum_content);
    const auto start = static_cast<std::uint32_t>(offset);
    const auto incoming = object.incoming_addresses(index);
    if (const auto next = std::ranges::upper_bound(incoming, start, {}, &IncomingAddress::offset); next != incoming.end()) end = std::min<std::uint64_t>(end, next->offset);
    const auto symbols = object.section_symbols(index);
    if (const auto next = std::ranges::upper_bound(symbols, start, {}, [&](std::uint32_t i) { return object.symbols()[i].value; }); next != symbols.end())
        end = std::min<std::uint64_t>(end, object.symbols()[*next].value);
    for (const auto n : object.relocations_by_offset(index)) {
        const auto& field = section.relocations[n];
        if (field.offset >= end) break;
        if (std::uint64_t(field.offset) + std::max<unsigned>(field.width, 4) > start) { end = std::max(field.offset, start); break; }
    }
    if (end <= start) return {};
    const auto mine = bytes.subspan(start, static_cast<std::size_t>(end - start));
    const auto rva = address - std::int64_t(image.image_base());
    if (rva < 0 || rva >= image.image_size()) return false;
    const Rva at{static_cast<std::uint32_t>(rva)};
    if (image.file_offset(at, mine.size())) return std::ranges::equal(image.read(at, mine.size()), mine);
    return section_fill(image, at.value, at.value + mine.size()) == SectionFill::ZeroFilled
        && std::ranges::all_of(mine, [](std::byte b) { return b == std::byte{}; });
}

// Follows every field of the function at `place`. False: this is other code that only has the same bytes between the fields.
bool check_place(Place& place, const Function& function, const Object& object, const SymbolInput& yours, const OriginalCode& code,
                 const PeImage& image, const MappedNames& mapped)
{
    const auto section_index = *object.symbols()[function.symbol].section;
    const auto& section = object.sections()[section_index];
    const auto begin = yours.address;
    const auto original = code.bytes(place.start, function.size);
    const std::int64_t base = image.image_base();
    auto recorded = code.recorded(place.start, function.size);
    for (const auto n : object.relocations_by_offset(section_index)) {
        const auto& field = section.relocations[n];
        if (field.offset < begin) continue;
        if (field.offset >= begin + function.size) break;
        const auto offset = static_cast<std::uint32_t>(field.offset - begin);
        const auto value = word(original, offset);
        const auto rva = place.start + offset;
        std::int64_t destination = value;
        if (field.raw_type == relative_field) {
            destination = base + static_cast<std::uint32_t>(rva + 4 + value);
        } else {
            const bool in_image = value >= image.image_base() && value - image.image_base() < image.image_size();
            if (code.records_addresses()) {
                const bool is_recorded = !recorded.empty() && recorded.front() == rva;
                if (is_recorded) recorded = recorded.subspan(1);
                if (is_recorded != in_image) return false;
            }
            // A fixed value of the compiler, such as __except_list.
            if (!in_image) {
                if (object.symbols()[field.target].section) return false;
                continue;
            }
        }
        const auto& target = object.symbols()[field.target];
        const auto address = destination - field.addend;
        if (target.section == section_index && target.location == Location::Defined) {
            const auto local = std::int64_t(target.value) + field.addend;
            if (local >= std::int64_t(begin) && local < std::int64_t(begin + yours.size)) {
                if (destination != base + place.start + (local - std::int64_t(begin))) return false;
                continue;
            }
        }
        if (target.weak) continue;
        if (target.storage_class == 2 && !target.name.empty()) {
            if (const auto known = mapped.externals.find(target.name); known != mapped.externals.end() && known->second && address != base + *known->second)
                return false;
            place.leads_to.push_back({Destination{0, 0, 0, target.name}, address});
        } else if (target.section) {
            // A constant of Watcom has no symbol of its own, so the offset is part of what it is.
            const auto offset_in_section = target.section_symbol ? std::int64_t(target.value) + field.addend : std::int64_t(target.value);
            place.leads_to.push_back({Destination{function.object + 1, *target.section, static_cast<std::uint64_t>(offset_in_section), {}},
                                      target.section_symbol ? destination : address});
        }
        if (target.section && target.location == Location::Defined && field.raw_type == absolute_field)
            if (const auto same = same_contents(image, object, *target.section, std::int64_t(target.value) + field.addend, destination); same && !*same && place.problem.empty())
                place.problem = "it uses " + (target.section_symbol || target.name.empty() ? std::string("a constant") : target.name)
                    + ", and the original has something else at " + hex(static_cast<std::uint64_t>(destination));
    }
    // An address in the original where your object has a plain number.
    return recorded.empty();
}
} // namespace

LocatedNames locate_names(const ProjectReadView& model, const PeImage& image, std::span<const NameObject> objects,
                          std::span<const UnpairedFunction> unpaired, const NativeTaskControl* control)
{
    LocatedNames out;
    if (unpaired.empty()) return out;
    const auto profile = toolchain_profile(model.toolchain());
    const OriginalCode code(image, control);
    const MappedNames mapped(model);
    std::vector<Function> functions;
    for (const auto& item : unpaired) {
        detail::task_checkpoint(control);
        const auto& object = *objects[item.object].object;
        const auto& symbol = object.symbols()[item.symbol];
        // Each build numbers these names again.
        if (!symbol.section || numbered_compiler_name(symbol.name)) continue;
        Function function{item.object, item.symbol, &item, symbol.name, symbol.storage_class == 3, 0, 0, {}, {}};
        const auto yours = read_rebuilt_symbol(object, item.symbol, control);
        auto linked = linked_bytes(object, *symbol.section, yours.address, yours.bytes.size());
        function.size = code_end(yours.bytes, yours.lead, linked, profile);
        linked.resize(function.size);
        function.compared = static_cast<std::size_t>(std::ranges::count(linked, false));
        const auto bytes = std::span(yours.bytes).first(function.size);
        // Fewer bytes are in many places, so they are not looked for.
        if (function.compared >= second_name_bytes) {
            for (const auto start : code.find(bytes, linked, 4096, control)) {
                Place place;
                place.start = start;
                place.entry = start + yours.lead;
                if (!check_place(place, function, object, yours, code, image, mapped)) continue;
                place.start_shown = code.used(place.entry) ? "called or stored in the original"
                    : code.after_end(place.start, profile) && !code.jumped_to(place.entry) ? "after the end of another function, and nothing jumps to it"
                    : mapped.ends_at(place.start) ? "directly after another symbol" : "";
                function.places.push_back(std::move(place));
                if (function.places.size() > maximum_places) break;
            }
        }
        functions.push_back(std::move(function));
    }
    // One place for the name. A place where a field leads to other contents is left out only if there is another.
    for (auto& function : functions) {
        auto& places = function.places;
        if (places.size() > 1 && places.size() <= maximum_places && std::ranges::any_of(places, [](const Place& p) { return p.problem.empty(); }))
            std::erase_if(places, [](const Place& p) { return !p.problem.empty(); });
        if (places.empty()) continue;
        if (places.size() > maximum_places) function.problem = "More than " + std::to_string(maximum_places) + " places in the original have the code of " + function.name + ". Nothing shows which one it is.";
        else if (places.size() > 1) function.problem = std::to_string(places.size()) + " places in the original have the code of " + function.name + ". Nothing shows which one it is.";
        else if (function.compared < located_name_bytes)
            function.problem = function.name + " has only " + std::to_string(function.compared) + " bytes to compare without its relocations. " + std::to_string(located_name_bytes) + " are needed to show which function it is.";
        else if (!places.front().problem.empty()) function.problem = "The code of " + function.name + " is the same, but " + places.front().problem + ".";
        else if (const auto* around = mapped.around(places.front().entry))
            function.problem = "The address is inside " + around->name + ". Correct its size in the mapper if " + function.name + " starts here.";
        else if (places.front().start_shown.empty()) function.problem = "The code of " + function.name + " is the same, but nothing shows that a function starts here.";
    }
    const auto valid = [](const Function& f) { return f.places.size() == 1 && f.problem.empty(); };
    // One name for the place, and one place for every definition of a name.
    std::map<std::uint32_t, std::vector<Function*>> at;
    std::map<std::string_view, std::vector<Function*>> named;
    for (auto& function : functions) {
        if (valid(function)) at[function.places.front().entry].push_back(&function);
        named[function.name].push_back(&function);
    }
    for (auto& [name, group] : named) {
        if (group.size() < 2) continue;
        // Two definitions of a static are two functions. Of an external the link takes one, so equal places agree.
        const bool any_static = std::ranges::any_of(group, &Function::is_static);
        std::set<std::uint32_t> entries;
        for (const auto* f : group) if (valid(*f)) entries.insert(f->places.front().entry);
        if (!any_static && entries.size() < 2) continue;
        for (auto* f : group)
            if (valid(*f)) f->problem = std::to_string(group.size()) + " objects define " + f->name + (any_static ? ", and it is a static in at least one of them. The mapping can have only one symbol with this name from a names list."
                : ", and their code is at different addresses.");
    }
    for (auto& [entry, group] : at) {
        const auto same = [&](const Function* f) {
            const auto& a = objects[group.front()->object].object->symbols()[group.front()->symbol];
            const auto& b = objects[f->object].object->symbols()[f->symbol];
            return f->name == group.front()->name || (f->object == group.front()->object && a.section == b.section && a.value == b.value && !f->is_static && !group.front()->is_static);
        };
        if (std::ranges::all_of(group, same)) continue;
        for (auto* f : group)
            for (const auto* other : group)
                if (other->name != f->name && f->problem.empty()) f->problem = other->name + " has the same code as " + f->name + ". Nothing shows which one is here.";
    }
    // Code that starts inside other code that was found is a part of it. The longer one has more bytes that agree.
    {
        std::vector<Function*> order;
        for (auto& function : functions) if (valid(function)) order.push_back(&function);
        std::ranges::sort(order, {}, [](const Function* f) { return std::tuple(f->places.front().start, f->size); });
        std::vector<std::pair<Function*, std::string>> inside;
        for (std::size_t i = 0; i < order.size(); ++i)
            for (std::size_t k = i + 1; k < order.size() && order[k]->places.front().start < order[i]->places.front().start + order[i]->size; ++k) {
                if (order[k]->places.front().entry == order[i]->places.front().entry) continue;
                const auto tell = [&](Function* f, const Function* other) { inside.emplace_back(f, "The code of " + f->name + " overlaps the code of " + other->name + ", which was found at " + hex(image.image_base() + std::uint64_t(other->places.front().entry)) + "."); };
                if (order[k]->compared <= order[i]->compared) tell(order[k], order[i]);
                if (order[i]->compared <= order[k]->compared) tell(order[i], order[k]);
            }
        for (auto& [function, reason] : inside) function->problem = std::move(reason);
    }
    // Everything that the functions lead to must have one address, whichever of them leads to it.
    for (bool again = true; again;) {
        again = false;
        std::map<Destination, std::map<std::int64_t, std::set<Function*>>> votes;
        for (auto& function : functions) {
            if (!valid(function)) continue;
            if (!function.is_static)
                votes[Destination{0, 0, 0, function.name}][std::int64_t(image.image_base()) + function.places.front().entry].insert(&function);
            for (const auto& [target, address] : function.places.front().leads_to) votes[target][address].insert(&function);
        }
        for (const auto& [target, addresses] : votes) {
            if (addresses.size() < 2) continue;
            std::size_t most = 0, winners = 0;
            for (const auto& [address, voters] : addresses) most = std::max(most, voters.size());
            for (const auto& [address, voters] : addresses) winners += voters.size() == most;
            for (const auto& [address, voters] : addresses) {
                if (winners == 1 && voters.size() == most) continue;
                for (auto* f : voters) {
                    if (!f->problem.empty()) continue;
                    const auto what = std::get<3>(target).empty() ? std::string("a static or a constant of its object") : std::string(std::get<3>(target));
                    f->problem = "The code of " + f->name + " puts " + what + " at " + hex(static_cast<std::uint64_t>(address)) + ", and other functions put it at another address.";
                    again = true;
                }
            }
        }
    }
    for (const auto& function : functions) {
        detail::task_checkpoint(control);
        NameProposal row;
        row.source = NameProposal::Source::Code;
        row.proposed = function.name;
        row.kind = SymbolKind::Function;
        row.binding = function.is_static ? SymbolBinding::Local : SymbolBinding::External;
        row.objects.push_back(objects[function.object].stamp);
        const auto listed = [&] { out.keys.emplace_back(static_cast<std::size_t>(function.source - unpaired.data()), std::to_string(row.rva) + ":" + row.proposed); };
        if (valid(function)) {
            row.rva = function.places.front().entry;
            row.evidence.push_back({function.name, std::to_string(function.compared) + " bytes are the same without the relocations; " + function.places.front().start_shown,
                                    image.image_base() + std::uint64_t(row.rva), 0});
            listed();
            out.proven.push_back({std::move(row)});
            continue;
        }
        row.ticked = false;
        row.action = NameProposal::Action::Conflict;
        if (!function.places.empty()) {
            row.conflict = function.problem;
            for (std::size_t n = 0; n < std::min<std::size_t>(function.places.size(), 3); ++n) {
                row.rva = function.places[n].entry;
                listed();
                out.unproven.push_back(row);
            }
        } else if (!function.source->similar.empty()) {
            const auto& best = function.source->similar.front();
            row.rva = best.rva;
            listed();
            auto similarity = std::to_string(static_cast<int>(best.similarity));
            row.conflict = "Nothing in the original has the same code as " + function.name + ". The code here is the most similar (" + similarity + "%)"
                + (best.tied ? ", and other places are as similar." : ".");
            out.unproven.push_back(row);
        }
    }
    return out;
}

std::vector<NameProposal> names_from_definition(const ProjectSymbol& mapped, const PeImage& image, const Object& object, std::size_t index,
                                                const ToolchainProfile& profile, const NativeTaskControl* control)
{
    std::vector<NameProposal> out;
    const auto symbols = object.symbols();
    const auto& symbol = symbols[index];
    if (!mapped.rva || symbol.name != mapped.name || symbol.weak) return out;
    const bool wants_size = mapped.kind == SymbolKind::Data && !mapped.size;
    std::vector<std::size_t> others;
    if (symbol.section && symbol.location == Location::Defined && symbol.storage_class == 2 && mapped.binding == SymbolBinding::External) {
        const auto in_section = object.section_symbols(*symbol.section, false);
        for (auto [first, last] = std::ranges::equal_range(in_section, symbol.value, {}, [&](std::uint32_t i) { return symbols[i].value; }); first != last; ++first)
            if (*first != index && external_definition(symbols[*first]) && symbols[*first].name != symbol.name && !numbered_compiler_name(symbols[*first].name)
                && symbols[*first].function() == symbol.function())
                others.push_back(*first);
    }
    if (!wants_size && others.empty()) return out;
    const auto yours = read_rebuilt_symbol(object, index, control);
    const bool stated = extent_class(yours.extent_source, ExtentSide::Object) == ExtentClass::Stated && yours.size;
    // Whether the original has these bytes. No value: the object has none to compare.
    std::optional<bool> same;
    std::size_t compared = 0;
    bool zeros = true;
    if (!yours.bytes.empty() && symbol.section) {
        const auto linked = linked_bytes(object, *symbol.section, yours.address, yours.bytes.size());
        const auto end = yours.storage == Storage::Code ? code_end(yours.bytes, yours.lead, linked, profile) : yours.bytes.size();
        const auto start = Rva{mapped.rva->value - yours.lead};
        if (mapped.rva->value < yours.lead || !image.file_offset(start, end)) same = false;
        else {
            const auto original = image.read(start, end);
            same = true;
            for (std::size_t n = 0; n < end; ++n) {
                if (linked[n]) continue;
                if (original[n] != yours.bytes[n]) { same = false; break; }
                ++compared;
                zeros = zeros && yours.bytes[n] == std::byte{};
            }
        }
    }
    NameProposal row;
    row.source = NameProposal::Source::Definition;
    row.rva = mapped.rva->value;
    row.kind = mapped.kind;
    row.binding = mapped.binding;
    if (wants_size && stated) {
        auto size = row;
        size.action = NameProposal::Action::Size;
        size.proposed = mapped.name;
        size.size = yours.size;
        if (same && !*same) {
            size.ticked = false;
            size.conflict = "The contents of " + mapped.name + " are not the same in the original, so its size can differ too.";
        }
        out.push_back(std::move(size));
    }
    for (const auto other : others) {
        auto second = row;
        second.action = NameProposal::Action::SecondName;
        second.proposed = symbols[other].name;
        second.second_name_of = mapped.name;
        std::string reason;
        if (!same) reason = "the object has no bytes for them that could be compared, so nothing shows that the original has the same";
        else if (!*same) reason = "the original has other bytes there";
        else if (compared < second_name_bytes) reason = "they have fewer than 4 bytes to compare";
        else if (zeros) reason = "they have only zeros to compare";
        if (!reason.empty()) {
            second.ticked = false;
            second.conflict = "The object has " + second.proposed + " and " + mapped.name + " at one place, but " + reason + ".";
        }
        out.push_back(std::move(second));
    }
    return out;
}

std::uint64_t created_size(const SymbolInput& original, const SymbolInput& yours, const ToolchainProfile& profile)
{
    if (profile.names != NameScheme::Watcom || original.storage != Storage::Code || original.extent_source != ExtentSource::FromObject
        || yours.bytes.size() != yours.size || original.size - original.lead < yours.size - yours.lead) return original.size;
    std::vector<bool> linked(yours.bytes.size());
    for (const auto& field : yours.references)
        for (std::uint64_t at = field.offset; at < std::min<std::uint64_t>(linked.size(), std::uint64_t(field.offset) + field.width); ++at)
            linked[static_cast<std::size_t>(at)] = true;
    // Yours can be without that fill already.
    bool runs_on = true;
    const auto end = code_end(yours.bytes, static_cast<std::size_t>(yours.lead), linked, profile, &runs_on);
    return end > yours.lead && !runs_on ? original.lead + (end - yours.lead) : original.size;
}

void settle_definitions(const ProjectReadView& model, std::vector<NameProposal>& rows, std::span<const NameObject> objects, const PeImage& image,
                        const NativeTaskControl* control)
{
    if (rows.empty()) return;
    std::unordered_set<std::string_view> wanted;
    for (const auto& row : rows) wanted.insert(row.proposed);
    std::unordered_map<std::uint32_t, const ProjectSymbol*> mapped;
    {
        std::unordered_set<std::uint32_t> places;
        for (const auto& row : rows) places.insert(row.rva);
        for (const auto& s : model.symbols()) if (s.rva && places.contains(s.rva->value)) { mapped.emplace(s.rva->value, &s); wanted.insert(s.name); }
    }
    using Spot = std::tuple<std::size_t, std::size_t, std::uint32_t>;
    struct Definitions {
        std::size_t externals = 0, statics = 0;
        std::vector<std::pair<std::size_t, std::size_t>> external, local;
        std::vector<Spot> spots; // Of the externals.
        bool used_as_external = false;
    };
    std::unordered_map<std::string_view, Definitions> known;
    for (std::size_t n = 0; n < objects.size(); ++n) {
        detail::task_checkpoint(control);
        if (!objects[n].object) continue;
        const auto symbols = objects[n].object->symbols();
        for (std::size_t i = 0; i < symbols.size(); ++i) {
            const auto& s = symbols[i];
            if (!wanted.contains(s.name)) continue;
            auto& entry = known[s.name];
            if (external_definition(s)) {
                entry.external.emplace_back(n, i);
                if (s.section) entry.spots.push_back({n, *s.section, s.value});
            } else if (static_definition(s)) entry.local.emplace_back(n, i);
            else if (s.storage_class == 2) entry.used_as_external = true;
        }
    }
    const auto one_place = [&](std::string_view a, std::string_view b) {
        const auto x = known.find(a), y = known.find(b);
        return x != known.end() && y != known.end()
            && std::ranges::any_of(x->second.spots, [&](const Spot& spot) { return std::ranges::find(y->second.spots, spot) != y->second.spots.end(); });
    };
    const auto conflict = [](NameProposal& row, std::string reason) {
        row.ticked = false;
        row.action = NameProposal::Action::Conflict;
        row.conflict = std::move(reason);
    };
    // Names that an object gives one place belong together at one address.
    std::map<std::uint32_t, std::vector<NameProposal*>> at;
    for (auto& row : rows) if (row.source != NameProposal::Source::Definition) at[row.rva].push_back(&row);
    for (auto& [rva, group] : at) {
        const auto symbol = mapped.find(rva);
        std::string first;
        if (symbol != mapped.end()) first = symbol->second->binding == SymbolBinding::External ? symbol->second->name : std::string{};
        else {
            const auto best = std::ranges::min_element(group, {}, [](const NameProposal* row) { return std::tuple(-static_cast<std::int64_t>(row->occurrences), std::string_view(row->proposed)); });
            first = (*best)->proposed;
        }
        if (first.empty() || (symbol == mapped.end() && group.size() < 2)) continue;
        // One name without that link, and nothing shows which of them is right.
        if (!std::ranges::all_of(group, [&](const NameProposal* row) { return row->proposed == first || (row->binding == SymbolBinding::External && one_place(row->proposed, first)); })) continue;
        for (auto* row : group) {
            row->conflict.clear();
            row->ticked = true;
            row->action = NameProposal::Action::Name;
            if (row->proposed == first) continue;
            row->action = NameProposal::Action::SecondName;
            row->second_name_of = first;
        }
    }
    std::unordered_map<std::string_view, std::set<std::uint32_t>> addresses;
    for (const auto& row : rows) if (row.ticked) addresses[row.proposed].insert(row.rva);
    for (auto& row : rows) {
        const auto found = known.find(row.proposed);
        if (found == known.end()) continue;
        const auto& definitions = found->second;
        if (row.ticked && addresses[row.proposed].size() > 1)
            conflict(row, "Your objects give " + row.proposed + " " + std::to_string(addresses[row.proposed].size()) + " addresses in the original. Tick one of them.");
        if (row.source != NameProposal::Source::Definition && row.binding == SymbolBinding::Local && row.ticked) {
            if (definitions.local.size() > 1)
                conflict(row, std::to_string(definitions.local.size()) + " of your objects have a static " + row.proposed + ". Only one symbol with this name can come from a names list, so tick it only for the one that you need.");
            else if (!definitions.external.empty() || definitions.used_as_external)
                conflict(row, row.proposed + " is a static in one of your objects and external in another, so the mapping needs the name for the external one.");
        }
        if (row.source == NameProposal::Source::Definition || row.kind != SymbolKind::Data || row.size || !row.second_name_of.empty()) continue;
        std::optional<std::uint64_t> size;
        bool agree = true;
        for (const auto& [n, i] : row.binding == SymbolBinding::Local ? definitions.local : definitions.external) {
            const auto input = read_rebuilt_symbol(*objects[n].object, i, control);
            if (extent_class(input.extent_source, ExtentSide::Object) != ExtentClass::Stated || !input.size) { agree = false; break; }
            if (size && *size != input.size) { agree = false; break; }
            size = input.size;
            // Other contents can also have another size.
            if (!input.bytes.empty() && objects[n].object->symbols()[i].section) {
                const auto linked = linked_bytes(*objects[n].object, *objects[n].object->symbols()[i].section, input.address, input.bytes.size());
                if (!image.file_offset(Rva{row.rva}, input.bytes.size())) { agree = false; break; }
                const auto original = image.read(Rva{row.rva}, input.bytes.size());
                for (std::size_t k = 0; k < original.size() && agree; ++k) agree = linked[k] || original[k] == input.bytes[k];
            }
        }
        if (agree) row.size = size;
    }
}
} // namespace diffzilla::diff
