#include "diff_object_names.hpp"
#include "base_relocations.hpp"
#include "compiler_fill.hpp"
#include "same_object_path.hpp"
#include "startup_name.hpp"
#include "diffzilla/diff_generated.hpp"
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
std::size_t code_end(std::span<const std::byte> bytes, std::size_t lead, const std::vector<bool>& linked, const ToolchainProfile& profile,
                     bool* runs_on)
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
            for (std::size_t at = 0; at + 4 <= bytes.size(); ++at) {
                const auto value = word(bytes, at);
                grams_.push_back({value, static_cast<std::uint32_t>(section.rva + at)});
                // Without a relocation table, each address in code can be a part of a jump table.
                if (recorded_.empty()) note(value, jumps_);
            }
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
            if (s.binding == SymbolBinding::Local) statics.emplace(s.name, &s);
            if (s.binding == SymbolBinding::External) {
                const auto [it, added] = externals.emplace(s.name, s.rva->value);
                if (!added && it->second != s.rva->value) it->second.reset();
            }
            if (s.size) extents.push_back({s.extent_start().value, s.extent_end(), &s});
            if (s.kind == SymbolKind::Function) functions.emplace(s.rva->value, &s);
        }
        for (const auto& module : model.modules()) object_paths.emplace(module.id, module.object_path);
        for (const auto& c : model.contributions()) modules.emplace(c.id, c.module_id);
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
    // The static with this name that the mapping has for the object at `path`. Without a module it can be of any object
    // that has one, so it counts only if `one_object` does.
    const ProjectSymbol* own_static(std::string_view name, std::string_view path, bool one_object) const
    {
        const ProjectSymbol* unowned = nullptr;
        for (auto [first, last] = statics.equal_range(name); first != last; ++first) {
            const auto module = modules.find(first->second->contribution_id);
            if (module == modules.end()) { if (one_object) unowned = first->second; continue; }
            if (const auto object = object_paths.find(module->second); object != object_paths.end() && detail::same_object_path(object->second, path)) return first->second;
        }
        return unowned;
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
    std::multimap<std::uint32_t, const ProjectSymbol*> functions;
    std::multimap<std::string_view, const ProjectSymbol*> statics;
    std::unordered_map<std::string_view, std::string_view> modules, object_paths; // Of an allocation, and of a module.
};

// Something that a field leads to: an external name, or a place in one object.
using Destination = std::tuple<std::size_t, std::uint64_t, std::uint64_t, std::string_view>;
// What the original has where a field of your code leads.
struct Finding {
    enum class State { Open, Confirmed, Against } state = State::Open;
    std::string text;
    std::size_t bytes = 0; // How many of them say so.
    bool other_code = false; // The function there is not yours, or it is changed.
};
struct Followed {
    Destination target;
    std::int64_t address = 0;
    std::string name;
    Finding finding;
};
struct Place {
    std::uint32_t start = 0, entry = 0;
    std::string start_shown;
    std::vector<Followed> leads_to;
    std::string elsewhere; // What the mapping has at another address than the code here says.
    const Followed* against() const
    {
        const auto found = std::ranges::find(leads_to, Finding::State::Against, [](const Followed& f) { return f.finding.state; });
        return found == leads_to.end() ? nullptr : &*found;
    }
};
struct Function {
    std::size_t object = 0, symbol = 0;
    const UnpairedFunction* source = nullptr;
    std::string name;
    bool is_static = false;
    std::size_t size = 0, compared = 0;
    std::vector<Place> places;
    std::string problem;
    std::string confirmed; // What shows that it is this function, if it is known.
    std::optional<std::pair<std::uint32_t, std::string>> elsewhere; // A place with its code that the mapping rules out, and why.
};

// Follows the fields of your code and data to what the original has there.
class Follower
{
public:
    struct Definition { std::size_t object = 0, symbol = 0; };
    struct Code {
        std::vector<std::byte> bytes;
        std::vector<bool> linked;
        std::uint64_t address = 0;
        std::uint32_t lead = 0;
        std::size_t compared = 0;
    };
    const Code& code_of(const Definition& definition) const
    {
        const auto [it, added] = codes_.try_emplace({definition.object, definition.symbol});
        auto& out = it->second;
        if (!added) return out;
        detail::task_checkpoint(control_);
        const auto& object = *objects_[definition.object].object;
        const auto yours = read_rebuilt_symbol(object, definition.symbol, control_);
        out.linked = linked_bytes(object, *object.symbols()[definition.symbol].section, yours.address, yours.bytes.size());
        const auto size = code_end(yours.bytes, yours.lead, out.linked, profile_);
        out.linked.resize(size);
        out.bytes.assign(yours.bytes.begin(), yours.bytes.begin() + static_cast<std::ptrdiff_t>(size));
        out.address = yours.address;
        out.lead = static_cast<std::uint32_t>(yours.lead);
        out.compared = static_cast<std::size_t>(std::ranges::count(out.linked, false));
        return out;
    }
    Follower(const PeImage& image, std::span<const NameObject> objects, const OriginalCode& code, const MappedNames& mapped,
             const ToolchainProfile& profile, const NativeTaskControl* control)
        : image_(image), objects_(objects), code_(code), mapped_(mapped), profile_(profile), control_(control)
    {
        for (std::size_t n = 0; n < objects.size(); ++n) {
            detail::task_checkpoint(control);
            if (!objects[n].object) continue;
            const auto symbols = objects[n].object->symbols();
            for (std::size_t i = 0; i < symbols.size(); ++i) {
                if (external_definition(symbols[i]) && symbols[i].section) definitions_[symbols[i].name].push_back({n, i});
                if (symbols[i].storage_class == 3 && !symbols[i].section_symbol) ++statics_[symbols[i].name];
            }
        }
    }
    // The name of another function of your objects that fits at the place as well: the same code, and nothing speaks
    // against what it refers to. The mapping can have that function elsewhere, and then it is not here.
    std::string other_fits(const Function& function, const Place& place)
    {
        if (same_code_.empty())
            for (std::size_t n = 0; n < objects_.size(); ++n) {
                if (!objects_[n].object) continue;
                const auto symbols = objects_[n].object->symbols();
                for (std::size_t i = 0; i < symbols.size(); ++i) {
                    const auto& s = symbols[i];
                    if (!s.section || !s.function() || objects_[n].object->sections()[*s.section].storage != Storage::Code) continue;
                    if (!static_definition(s)) {
                        if (!external_definition(s)) continue;
                        const auto& first = definitions_.at(s.name).front();
                        if (first.object != n || first.symbol != i) continue;
                        if (const auto known = mapped_.externals.find(s.name); known != mapped_.externals.end()) continue;
                    }
                    const auto& code = code_of({n, i});
                    if (code.compared >= second_name_bytes) same_code_.emplace(hash(code), Definition{n, i});
                }
            }
        const auto& mine = code_of({function.object, function.symbol});
        for (auto [first, last] = same_code_.equal_range(hash(mine)); first != last; ++first) {
            const auto [n, i] = std::pair{first->second.object, first->second.symbol};
            const auto& symbol = objects_[n].object->symbols()[i];
            if (symbol.name == function.name) continue;
            const auto& theirs = code_of(first->second);
            if (theirs.linked != mine.linked || theirs.lead != mine.lead) continue;
            const auto& own = objects_[function.object].object->symbols()[function.symbol];
            if (n == function.object && symbol.section == own.section && symbol.value == own.value) continue;
            Function other{n, i, nullptr, symbol.name, static_definition(symbol), mine.bytes.size(), mine.compared, {}, {}};
            Place there;
            there.start = place.start;
            there.entry = place.entry;
            if (follow(there, other, read_rebuilt_symbol(*objects_[n].object, i, control_)) && !there.against()) return symbol.name;
        }
        return {};
    }
    // False: this is other code that only has the same bytes between the fields.
    bool follow(Place& place, const Function& function, const SymbolInput& yours) const
    {
        const auto& object = *objects_[function.object].object;
        const auto section_index = *object.symbols()[function.symbol].section;
        const auto& section = object.sections()[section_index];
        const auto begin = yours.address;
        const auto original = code_.bytes(place.start, function.size);
        const std::int64_t base = image_.image_base();
        auto recorded = code_.recorded(place.start, function.size);
        for (const auto n : object.relocations_by_offset(section_index)) {
            const auto& field = section.relocations[n];
            if (field.offset < begin) continue;
            if (field.offset >= begin + function.size) break;
            const auto offset = static_cast<std::uint32_t>(field.offset - begin);
            const auto value = word(original, offset);
            const auto rva = place.start + offset;
            std::int64_t destination = value;
            const auto& target = object.symbols()[field.target];
            if (field.raw_type == relative_field) {
                destination = base + static_cast<std::uint32_t>(rva + 4 + value);
            } else {
                const bool in_image = value >= image_.image_base() && value - image_.image_base() < image_.image_size();
                if (code_.records_addresses()) {
                    const bool is_recorded = !recorded.empty() && recorded.front() == rva;
                    if (is_recorded) recorded = recorded.subspan(1);
                    if (is_recorded != in_image) return false;
                }
                // A fixed value of the compiler, such as __except_list.
                if (!in_image) {
                    if (target.section) return false;
                    continue;
                }
            }
            if (target.section == section_index && target.location == Location::Defined) {
                const auto local = std::int64_t(target.value) + field.addend;
                if (local >= std::int64_t(begin) && local < std::int64_t(begin + yours.size)) {
                    if (destination != base + place.start + (local - std::int64_t(begin))) return false;
                    continue;
                }
            }
            if (target.weak) continue;
            const bool external = target.storage_class == 2 && !target.name.empty();
            if (!external && !target.section) continue;
            // A constant of Watcom has no symbol of its own, so the offset is part of what it is.
            const auto address = target.section_symbol ? destination : destination - field.addend;
            if (external)
                if (const auto known = mapped_.externals.find(target.name); known != mapped_.externals.end() && known->second && address != base + *known->second) {
                    place.elsewhere = "it refers to " + target.name + " at " + hex(static_cast<std::uint64_t>(address)) + ", and the mapping has that at "
                        + hex(static_cast<std::uint64_t>(base + *known->second));
                    return false;
                }
            Followed followed;
            followed.target = external ? Destination{0, 0, 0, target.name}
                : Destination{function.object + 1, *target.section,
                              static_cast<std::uint64_t>(std::int64_t(target.value) + (target.section_symbol ? field.addend : 0)), {}};
            followed.address = address;
            followed.name = target.section_symbol || target.name.empty() || numbered_compiler_name(target.name) ? std::string("a constant") : target.name;
            if (std::ranges::any_of(place.leads_to, [&](const Followed& f) { return f.target == followed.target && f.address == address; })) continue;
            followed.finding = judge(function.object, field, address, 0);
            place.leads_to.push_back(std::move(followed));
        }
        // An address in the original where your object has a plain number.
        return recorded.empty();
    }

private:
    static std::uint64_t hash(const Code& code)
    {
        std::uint64_t value = 14695981039346656037u;
        for (std::size_t n = 0; n < code.bytes.size(); ++n)
            value = (value ^ (code.linked[n] ? 256u : std::to_integer<unsigned>(code.bytes[n]))) * 1099511628211u;
        return value;
    }
    static Finding against(std::string text) { return {Finding::State::Against, std::move(text), 0}; }

    // `address` is where the original has the target itself, without the addend.
    Finding judge(std::size_t from, const Relocation& field, std::int64_t address, unsigned depth) const
    {
        const auto& object = *objects_[from].object;
        const auto& target = object.symbols()[field.target];
        const auto rva = address - std::int64_t(image_.image_base());
        const auto* section = rva < 0 ? nullptr : section_at(image_, static_cast<std::uint64_t>(rva));
        if (!section) return against("the original has nothing there");
        const auto at = static_cast<std::uint32_t>(rva);
        if ((field.raw_type == relative_field || target.function()) && !executable(*section)) return against("the original has data there");
        const bool named = !target.section_symbol && !target.name.empty() && !numbered_compiler_name(target.name);
        const bool external = target.storage_class == 2;
        const auto [first, last] = mapped_.at.equal_range(at);
        if (named) {
            for (auto it = first; it != last; ++it) {
                if (it->second->name != target.name) continue;
                // The linker doesn't connect an external to a static.
                const bool is_static = it->second->binding == SymbolBinding::Local;
                if (external && !target.section && is_static && !it->second->contribution_id.empty())
                    return against("the mapping has a static of a module there");
                // Without a module it can be the static of another object.
                if (!external && is_static && mapped_.own_static(target.name, objects_[from].stamp.path, statics_.at(target.name) < 2) != it->second) continue;
                return {Finding::State::Confirmed, "the mapping has it", 0};
            }
            for (auto it = first; it != last; ++it) {
                if (!external && it->second->name == target.name) continue;
                if (external && one_place(target.name, it->second->name)) return {Finding::State::Confirmed, "the mapping has " + it->second->name, 0};
                return against("the mapping has " + it->second->name + " there");
            }
            if (const auto* around = mapped_.around(at)) return against("that is inside " + around->name);
            if (external)
                if (const auto known = mapped_.externals.find(target.name); known != mapped_.externals.end() && known->second)
                    return against("the mapping has it at " + hex(image_.image_base() + std::uint64_t(*known->second)));
            if (!external)
                if (const auto* own = mapped_.own_static(target.name, objects_[from].stamp.path, statics_.at(target.name) < 2)) return against("the mapping has it at " + hex(image_.image_base() + std::uint64_t(own->rva->value)));
        }
        Definition definition{from, field.target};
        if (!target.section) {
            const auto found = definitions_.find(target.name);
            if (found == definitions_.end()) return {Finding::State::Open, "none of your objects defines it", 0};
            definition = found->second.front();
        }
        const auto offset = std::int64_t(target.section_symbol ? target.value + field.addend : objects_[definition.object].object->symbols()[definition.symbol].value);
        auto finding = contents(definition, offset, at, depth);
        if (!named && finding.state != Finding::State::Confirmed) {
            for (auto it = first; it != last; ++it) if (it->second->kind == SymbolKind::Function) return against("the mapping has " + it->second->name + " there");
            if (const auto* around = mapped_.around(at)) return against("that is inside " + around->name);
        }
        return finding;
    }

    Finding contents(const Definition& definition, std::int64_t offset, std::uint32_t at, unsigned depth) const
    {
        const auto& object = *objects_[definition.object].object;
        const auto section_index = *object.symbols()[definition.symbol].section;
        const auto& section = object.sections()[section_index];
        if (section.storage == Storage::Code)
            return object.symbols()[definition.symbol].section_symbol ? Finding{Finding::State::Open, "nothing says which code it is", 0} : same_code(definition, at, depth);
        if ((section.storage != Storage::Data && section.storage != Storage::ReadOnlyData) || offset < 0 || offset >= section.size)
            return {Finding::State::Open, "it has no contents to compare", 0};
        const auto bytes = object.bytes(section);
        if (bytes.size() != section.size) return {Finding::State::Open, "it has no contents to compare", 0};
        // To the next thing that a reference or a name shows.
        const auto start = static_cast<std::uint32_t>(offset);
        std::uint64_t end = std::min<std::uint64_t>(section.size, start + maximum_content);
        const auto incoming = object.incoming_addresses(section_index);
        if (const auto next = std::ranges::upper_bound(incoming, start, {}, &IncomingAddress::offset); next != incoming.end()) end = std::min<std::uint64_t>(end, next->offset);
        const auto symbols = object.section_symbols(section_index);
        if (const auto next = std::ranges::upper_bound(symbols, start, {}, [&](std::uint32_t i) { return object.symbols()[i].value; }); next != symbols.end())
            end = std::min<std::uint64_t>(end, object.symbols()[*next].value);
        const auto size = static_cast<std::size_t>(end - start);
        std::vector<std::byte> original(size);
        if (image_.file_offset(Rva{at}, size)) { const auto there = image_.read(Rva{at}, size); original.assign(there.begin(), there.end()); }
        else if (section_fill(image_, at, at + size) != SectionFill::ZeroFilled) return against("the original has something else there");
        const auto linked = linked_bytes(object, section_index, start, size);
        std::size_t telling = 0;
        for (std::size_t n = 0; n < size; ++n) {
            if (linked[n]) continue;
            if (original[n] != bytes[start + n]) return against("the original has something else there");
            telling += original[n] != std::byte{};
        }
        // The addresses in it, such as the functions of a vtable.
        std::size_t open = 0;
        std::string first_open;
        for (const auto n : object.relocations_by_offset(section_index)) {
            const auto& field = section.relocations[n];
            if (field.offset < start) continue;
            if (std::uint64_t(field.offset) + 4 > end) break;
            if (field.raw_type != absolute_field) continue;
            const auto& target = object.symbols()[field.target];
            const auto value = word(original, field.offset - start);
            const auto address = std::int64_t(value) - (target.section_symbol ? 0 : field.addend);
            if (depth >= 2) { ++open; continue; }
            if (target.weak || (!target.section && target.storage_class != 2)) continue;
            const auto finding = judge(definition.object, field, address, depth + 1);
            const auto name = target.section_symbol || target.name.empty() ? std::string("a constant") : target.name;
            if (finding.state == Finding::State::Against) return against("it refers to " + name + ", but " + finding.text);
            if (finding.state == Finding::State::Open) { ++open; if (first_open.empty()) first_open = "it refers to " + name + ", and " + finding.text; }
            else telling += 4 + finding.bytes;
        }
        if (open) return {Finding::State::Open, first_open, telling};
        if (!telling) return {Finding::State::Open, "it has only zeros to compare", 0};
        return {Finding::State::Confirmed, "its contents are the same", telling};
    }

    Finding same_code(const Definition& definition, std::uint32_t at, unsigned depth) const
    {
        const auto& mine = code_of(definition);
        if (at < mine.lead) return {Finding::State::Open, "the code there is not the same", 0, true};
        const auto start = at - mine.lead;
        const auto* section = section_at(image_, start);
        if (!section || !executable(*section) || !image_.file_offset(Rva{start}, mine.bytes.size())) return {Finding::State::Open, "the code there is not the same", 0, true};
        const auto original = image_.read(Rva{start}, mine.bytes.size());
        for (std::size_t n = 0; n < mine.bytes.size(); ++n)
            if (!mine.linked[n] && original[n] != mine.bytes[n]) return {Finding::State::Open, "the code there is not the same", 0, true};
        if (depth >= 2) return {Finding::State::Open, "its code is the same", mine.compared};
        const auto& object = *objects_[definition.object].object;
        const auto section_index = *object.symbols()[definition.symbol].section;
        std::size_t open = 0;
        for (const auto n : object.relocations_by_offset(section_index)) {
            const auto& field = object.sections()[section_index].relocations[n];
            if (field.offset < mine.address) continue;
            if (field.offset >= mine.address + mine.bytes.size()) break;
            const auto& target = object.symbols()[field.target];
            if (target.weak || (!target.section && target.storage_class != 2)) continue;
            const auto offset = static_cast<std::uint32_t>(field.offset - mine.address);
            const auto value = word(original, offset);
            const auto destination = field.raw_type == relative_field ? std::int64_t(image_.image_base()) + static_cast<std::uint32_t>(start + offset + 4 + value) : std::int64_t(value);
            if (target.section == section_index) {
                const auto local = std::int64_t(target.value) + field.addend;
                if (local >= std::int64_t(mine.address) && local < std::int64_t(mine.address + mine.bytes.size())) continue;
            }
            if (field.raw_type != relative_field && (value < image_.image_base() || value - image_.image_base() >= image_.image_size())) {
                if (target.section) return against("its code is the same, but not what it refers to");
                continue;
            }
            const auto finding = judge(definition.object, field, target.section_symbol ? destination : destination - field.addend, depth + 1);
            if (finding.state == Finding::State::Against) return against("its code refers to " + (target.name.empty() ? std::string("a constant") : target.name) + ", but " + finding.text);
            open += finding.state == Finding::State::Open;
        }
        if (mine.compared < located_name_bytes) return {Finding::State::Open, "its code is the same, but it is short", mine.compared};
        return {open ? Finding::State::Open : Finding::State::Confirmed, open ? "its code is the same, but not all that it refers to is known" : "its code is the same", mine.compared};
    }

    // Two names that an object gives one place.
    bool one_place(std::string_view a, std::string_view b) const
    {
        const auto x = definitions_.find(a), y = definitions_.find(b);
        if (x == definitions_.end() || y == definitions_.end()) return false;
        for (const auto& p : x->second)
            for (const auto& q : y->second) {
                if (p.object != q.object) continue;
                const auto symbols = objects_[p.object].object->symbols();
                if (symbols[p.symbol].section == symbols[q.symbol].section && symbols[p.symbol].value == symbols[q.symbol].value) return true;
            }
        return false;
    }

    const PeImage& image_;
    std::span<const NameObject> objects_;
    const OriginalCode& code_;
    const MappedNames& mapped_;
    const ToolchainProfile& profile_;
    const NativeTaskControl* control_;
    std::unordered_map<std::string_view, std::vector<Definition>> definitions_;
    mutable std::map<std::pair<std::size_t, std::size_t>, Code> codes_;
    std::unordered_multimap<std::uint64_t, Definition> same_code_;
    std::unordered_map<std::string_view, std::size_t> statics_; // How many of your objects have a static with the name.
};

// The deleting destructors, closures and array helpers of Microsoft's compiler (??_E, ??_G, ??_H and so on), and the
// functions that Watcom makes for default arguments. They have the same code in every object that needs them, so they say
// nothing about the functions next to them.
bool compiler_helper(std::string_view name)
{
    return name.starts_with("W?$W") || (name.starts_with("??_") && name.size() > 3 && name[3] >= 'A' && name[3] <= 'Z');
}
// Instances of a template for other types often have the same code. So do the deleting destructors of two classes, which
// Watcom puts into the destructor itself.
bool template_instance(std::string_view name)
{
    if (compiler_helper(name) || name.starts_with("W?$dt")) return true;
    // List<Unit>::Add is ?Add@?$List@VUnit@@@@... for Microsoft, and W?Add$:List$::1n$Unit$$n(...) for Watcom.
    return name.starts_with("W?") ? name.find("$::") != std::string_view::npos : name.starts_with("?") && name.find("?$") != std::string_view::npos;
}

// The functions next to a function in its object. The linker leaves them in that order, so they are next to it in the original.
class Neighbours
{
public:
    struct Around {
        std::size_t functions = 0, compared = 0; // The located ones, with the function itself.
        std::string mapped; // One that the mapping has.
        bool plain = false; // One of them is not an instance of a template.
    };
    Neighbours(std::span<const NameObject> objects, const MappedNames& mapped, const Follower& follower, std::span<const Function> functions,
               const NativeTaskControl* control) : input_(objects), mapped_(mapped)
    {
        std::map<std::pair<std::size_t, std::size_t>, const Function*> wanted;
        std::set<std::size_t> used;
        for (const auto& f : functions) { wanted.emplace(std::pair{f.object, f.symbol}, &f); used.insert(f.object); }
        for (const auto n : used) {
            detail::task_checkpoint(control);
            const auto& object = *objects[n].object;
            const auto symbols = object.symbols();
            std::map<std::tuple<std::uint32_t, std::uint32_t, std::uint32_t>, Item> items;
            for (std::size_t i = 0; i < symbols.size(); ++i) {
                const auto& s = symbols[i];
                if (!s.section || !s.function() || s.section_symbol || s.name.empty() || s.location != Location::Defined || object.sections()[*s.section].storage != Storage::Code) continue;
                Item item;
                if (const auto found = wanted.find({n, i}); found != wanted.end()) item.function = found->second;
                else if (external_definition(s)) {
                    const auto known = mapped.externals.find(s.name);
                    if (known == mapped.externals.end() || !known->second) continue;
                    item.mapped = known->second;
                    item.name = s.name;
                } else continue;
                const auto& code = follower.code_of({n, i});
                item.section = static_cast<std::uint32_t>(*s.section);
                item.begin = code.address;
                item.lead = code.lead;
                item.size = code.bytes.size();
                item.compared = code.compared;
                items.emplace(std::tuple{item.section, s.value, static_cast<std::uint32_t>(i)}, std::move(item));
            }
            auto& list = objects_.emplace_back();
            for (auto& [key, item] : items) list.push_back(std::move(item));
        }
    }
    void link(const auto& valid)
    {
        around_.clear();
        for (const auto& list : objects_) {
            std::vector<const Item*> chain;
            const auto start = [&](const Item& item) -> std::optional<std::uint32_t> {
                if (item.function) return valid(*item.function) ? std::optional(item.function->places.front().start) : std::nullopt;
                return *item.mapped >= item.lead ? std::optional(*item.mapped - item.lead) : std::nullopt;
            };
            const auto close = [&] {
                Around around;
                for (const auto* item : chain) {
                    // An object can have two names at one place.
                    if (item != chain.front() && item->section == item[-1].section && item->begin == item[-1].begin) continue;
                    if (compiler_helper(item->function ? std::string_view(item->function->name) : std::string_view(item->name))) continue;
                    ++around.functions;
                    if (!item->function) { around.mapped = item->name; continue; }
                    around.plain = around.plain || !template_instance(item->function->name);
                    around.compared += item->compared;
                }
                for (const auto* item : chain) if (item->function) around_[item->function] = around;
                chain.clear();
            };
            for (const auto& item : list) {
                const auto here = start(item);
                if (!here) { close(); continue; }
                if (!chain.empty()) {
                    const auto& last = *chain.back();
                    const auto before = std::uint64_t(*start(last));
                    const auto end = before + last.size;
                    const bool next = last.section == item.section ? *here - before == item.begin - last.begin : *here >= end && *here - end < 16;
                    if (!next) close();
                }
                chain.push_back(&item);
            }
            close();
        }
    }
    const Around& of(const Function& f) const { return around_.at(&f); }

    // The functions of an object, by their place in it.
    using Spot = std::pair<std::uint32_t, std::uint32_t>;
    using Order = std::map<Spot, std::vector<std::uint32_t>>;
    const Order& order(std::size_t object)
    {
        const auto [out, added] = orders_.try_emplace(object);
        if (!added) return out->second;
        const auto& input = *input_[object].object;
        const auto symbols = input.symbols();
        for (std::size_t i = 0; i < symbols.size(); ++i)
            if (const auto& s = symbols[i]; s.section && s.function() && !s.section_symbol && !s.name.empty() && s.location == Location::Defined
                && input.sections()[*s.section].storage == Storage::Code) out->second[spot(object, i)].push_back(static_cast<std::uint32_t>(i));
        return out->second;
    }
    Spot spot(std::size_t object, std::size_t symbol) const
    {
        const auto& s = input_[object].object->symbols()[symbol];
        return {static_cast<std::uint32_t>(*s.section), s.value};
    }
    // The two functions of the object that the mapping has around the place, if no other function of the mapping is between
    // them and the object has this function between them too.
    struct Between { const ProjectSymbol* before = nullptr; const ProjectSymbol* after = nullptr; };
    Between between(const Function& f)
    {
        const auto entry = f.places.front().entry;
        const auto next = mapped_.functions.lower_bound(entry);
        if (next == mapped_.functions.begin() || next == mapped_.functions.end() || next->first == entry) return {};
        const auto& all = order(f.object);
        const auto here = all.find(spot(f.object, f.symbol));
        if (here == all.end()) return {};
        const auto find = [&](auto it, const auto& end, std::uint32_t at) -> const ProjectSymbol* {
            for (; it != end; ++it)
                for (const auto i : it->second)
                    if (const auto* s = mapped_here(f.object, i); s && s->rva->value == at) return s;
            return nullptr;
        };
        Between out;
        out.before = find(std::make_reverse_iterator(here), all.rend(), std::prev(next)->first);
        out.after = find(std::next(here), all.end(), next->first);
        if (!out.before || !out.after) return {};
        return out;
    }
    // The nearest functions of the same object before and after an address in the original, for a person to judge the place.
    // `found` are the ones that this comparison places. The number is higher if they say more.
    std::pair<std::string, unsigned> around(const Function& f, std::uint32_t rva, const std::map<std::uint32_t, Spot>& found, std::uint32_t base)
    {
        const auto [known, added] = known_.try_emplace(f.object);
        if (added)
            for (const auto& [where, indices] : order(f.object))
                for (const auto i : indices) if (const auto* s = mapped_here(f.object, i)) known->second.emplace(s->rva->value, where);
        std::optional<std::pair<std::uint32_t, Spot>> before, after;
        for (const std::map<std::uint32_t, Spot>* at : {&std::as_const(known->second), &found}) {
            auto next = at->lower_bound(rva);
            if (next != at->begin()) if (const auto& p = *std::prev(next); !before || p.first > before->first) before = p;
            if (next != at->end() && next->first == rva) ++next;
            if (next != at->end() && (!after || next->first < after->first)) after = *next;
        }
        const auto symbols = input_[f.object].object->symbols();
        const auto name = [&](const std::pair<std::uint32_t, Spot>& p) { return symbols[order(f.object).at(p.second).front()].name + " at " + hex(base + std::uint64_t(p.first)); };
        if (!before && !after) return {};
        if (!before || !after) return {" The nearest function of its object is " + name(before ? *before : *after) + (before ? ", before it." : ", after it."), 1};
        const auto own = spot(f.object, f.symbol);
        const bool same_order = before->second < own && own < after->second;
        return {" The nearest functions of its object are " + name(*before) + ", before it, and " + name(*after) + ", after it."
                    + (same_order ? " The object has it between them too." : ""), same_order ? 3 : 2};
    }

private:
    struct Item {
        const Function* function = nullptr;
        std::optional<std::uint32_t> mapped;
        std::string name;
        std::uint32_t section = 0, lead = 0;
        std::uint64_t begin = 0;
        std::size_t size = 0, compared = 0;
    };
    std::vector<std::vector<Item>> objects_;
    std::span<const NameObject> input_;
    const MappedNames& mapped_;
    const ProjectSymbol* mapped_here(std::size_t object, std::uint32_t symbol) const
    {
        const auto& s = input_[object].object->symbols()[symbol];
        if (static_definition(s)) return mapped_.own_static(s.name, input_[object].stamp.path, false);
        if (!external_definition(s)) return nullptr;
        const auto found = mapped_.externals.find(s.name);
        if (found == mapped_.externals.end() || !found->second) return nullptr;
        for (auto [first, last] = mapped_.functions.equal_range(*found->second); first != last; ++first) if (first->second->name == s.name) return first->second;
        return nullptr;
    }
    std::map<std::size_t, Order> orders_;
    std::map<std::size_t, std::map<std::uint32_t, Spot>> known_; // The functions of an object that the mapping has.
    std::unordered_map<const Function*, Around> around_;
};
} // namespace

LocatedNames locate_names(const ProjectReadView& model, const PeImage& image, std::span<const NameObject> objects,
                          std::span<const UnpairedFunction> unpaired, std::span<const StartupPlace> initializers, const NativeTaskControl* control)
{
    LocatedNames out;
    if (unpaired.empty()) return out;
    const auto profile = toolchain_profile(model.toolchain());
    const OriginalCode code(image, control);
    const MappedNames mapped(model);
    Follower follower(image, objects, code, mapped, profile, control);
    std::vector<Function> functions;
    for (const auto& item : unpaired) {
        detail::task_checkpoint(control);
        const auto& object = *objects[item.object].object;
        const auto& symbol = object.symbols()[item.symbol];
        // Each build numbers these names again.
        if (!symbol.section || numbered_compiler_name(symbol.name)) continue;
        if (const auto place = std::ranges::find_if(initializers, [&](const auto& p) { return p.object == item.object && p.symbol == item.symbol; }); place != initializers.end()) {
            NameProposal row;
            row.source = NameProposal::Source::Code;
            row.rva = place->rva;
            row.proposed = symbol.name;
            row.kind = SymbolKind::Function;
            row.binding = SymbolBinding::Local;
            row.objects.push_back(objects[item.object].stamp);
            out.keys.emplace_back(static_cast<std::size_t>(&item - unpaired.data()), std::to_string(row.rva) + ":" + row.proposed);
            if (place->proven) {
                row.evidence.push_back({symbol.name, place->shown, image.image_base() + std::uint64_t(row.rva), 0});
                out.proven.push_back({std::move(row)});
            } else {
                row.ticked = false;
                row.action = NameProposal::Action::Conflict;
                row.conflict = place->shown + " Tick it if it is the initializer of this object.";
                out.unproven.push_back(std::move(row));
            }
            continue;
        }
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
                if (!follower.follow(place, function, yours)) {
                    if (!place.elsewhere.empty() && !function.elsewhere) function.elsewhere = {place.entry, std::move(place.elsewhere)};
                    continue;
                }
                place.start_shown = code.used(place.entry) ? "called or stored in the original"
                    : code.after_end(place.start, profile) && !code.jumped_to(place.entry) ? "after the end of another function, and nothing jumps to it"
                    : mapped.ends_at(place.start) ? "directly after another symbol" : "";
                function.places.push_back(std::move(place));
                if (function.places.size() > maximum_places) break;
            }
        }
        functions.push_back(std::move(function));
    }
    // One place for the name. A place that something speaks against is left out only if there is another.
    for (auto& function : functions) {
        auto& places = function.places;
        if (places.size() > 1 && places.size() <= maximum_places && std::ranges::any_of(places, [](const Place& p) { return !p.against(); }))
            std::erase_if(places, [](const Place& p) { return p.against() != nullptr; });
        if (places.empty()) continue;
        if (places.size() > maximum_places) function.problem = "More than " + std::to_string(maximum_places) + " places in the original have the code of " + function.name + ". Nothing shows which one it is.";
        else if (places.size() > 1) function.problem = std::to_string(places.size()) + " places in the original have the code of " + function.name + ". Nothing shows which one it is.";
        else if (function.compared < located_name_bytes)
            function.problem = function.name + " has only " + std::to_string(function.compared) + " bytes to compare without its relocations. " + std::to_string(located_name_bytes) + " are needed to show which function it is.";
        else if (const auto* wrong = places.front().against())
            function.problem = "The code of " + function.name + " is the same, but it refers to " + wrong->name + " at " + hex(static_cast<std::uint64_t>(wrong->address)) + ", and " + wrong->finding.text + ".";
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
            if (valid(*f)) f->problem = std::to_string(group.size()) + " objects define " + f->name + (any_static && detail::static_initializer_name(f->name) ? ", each its own. Nothing shows yet which one is here. The function behind it in its object can show it, once the mapping has its name."
                    : any_static ? ", and it is a static in at least one of them. The mapping can have only one symbol with this name from a names list."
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
    for (auto& function : functions)
        if (valid(function))
            if (const auto other = follower.other_fits(function, function.places.front()); !other.empty())
                function.problem = other + " has the same code as " + function.name + ". Nothing shows which one is here.";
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
    // What shows that it is this function and not another one with the same code.
    Neighbours neighbours(objects, mapped, follower, functions, control);
    std::unordered_set<const Function*> confirmed;
    const auto own_place = [&](const Function& f) {
        const auto& symbol = objects[f.object].object->symbols()[f.symbol];
        return f.is_static ? Destination{f.object + 1, *symbol.section, symbol.value, {}} : Destination{0, 0, 0, f.name};
    };
    const auto address = [&](const Function& f) { return std::int64_t(image.image_base()) + f.places.front().entry; };
    std::set<std::pair<Destination, std::int64_t>> located;
    const auto agrees = [&](const Followed& f) { return f.finding.state == Finding::State::Confirmed || located.contains({f.target, f.address}); };
    for (bool again = true; again;) {
        again = false;
        neighbours.link(valid);
        confirmed.clear();
        located.clear();
        for (bool more = true; more;) {
            more = false;
            for (auto& function : functions) {
                if (!valid(function) || confirmed.contains(&function)) continue;
                detail::task_checkpoint(control);
                const auto& refers = function.places.front().leads_to;
                const auto& around = neighbours.of(function);
                std::string shown;
                if (std::ranges::none_of(refers, [&](const Followed& f) { return f.finding.other_code && !agrees(f); })) {
                    if (!around.mapped.empty()) shown = "it is next to " + around.mapped + ", which the mapping has";
                    else if (template_instance(function.name) && !around.plain) {}
                    else if (!refers.empty() && around.compared >= confirmed_name_bytes && std::ranges::all_of(refers, agrees)) shown = "everything that it refers to agrees";
                    else if (around.compared >= distinct_name_bytes)
                        shown = around.functions > 1 ? "with the functions next to it, " + std::to_string(around.compared) + " bytes are the same" : "that is too much for another function to have by chance";
                }
                // The order of three functions says this too, even if a function that it calls has changed. Without a
                // relocation the code is often a list of values, and another version can have a new function with the same ones.
                if (shown.empty() && !refers.empty())
                    if (const auto [before, after] = neighbours.between(function); before && after)
                        shown = "the mapping has " + before->name + " before it and " + after->name + " after it, and its object has the three in this order";
                if (shown.empty()) continue;
                function.confirmed = std::move(shown);
                confirmed.insert(&function);
                located.insert({own_place(function), address(function)});
                more = true;
            }
        }
        // Everything that the functions lead to must have one address. If not, nothing shows which of them is right.
        std::map<Destination, std::map<std::int64_t, std::set<Function*>>> votes;
        for (auto& function : functions) {
            if (!confirmed.contains(&function)) continue;
            votes[own_place(function)][address(function)].insert(&function);
            for (const auto& f : function.places.front().leads_to) votes[f.target][f.address].insert(&function);
        }
        for (const auto& [target, addresses] : votes) {
            if (addresses.size() < 2) continue;
            for (const auto& [where, voters] : addresses)
                for (auto* f : voters) {
                    if (!f->problem.empty()) continue;
                    const auto what = std::get<3>(target).empty() ? std::string("a static or a constant of its object") : std::string(std::get<3>(target));
                    f->problem = "The code of " + f->name + " puts " + what + " at " + hex(static_cast<std::uint64_t>(where)) + ", and other functions put it at another address.";
                    again = true;
                }
        }
    }
    for (auto& function : functions) {
        if (!valid(function) || confirmed.contains(&function)) continue;
        const auto& refers = function.places.front().leads_to;
        const auto& around = neighbours.of(function);
        function.problem = "The code is the same, but nothing confirms that it is " + function.name + ": ";
        auto open = std::ranges::find_if(refers, [&](const Followed& f) { return f.finding.other_code && !agrees(f); });
        if (open == refers.end() && template_instance(function.name) && !around.plain) function.problem += "another instance of the template can have the same code.";
        else {
            if (open == refers.end()) open = std::ranges::find_if_not(refers, agrees);
            if (open != refers.end())
                function.problem += "it refers to " + open->name + " at " + hex(static_cast<std::uint64_t>(open->address)) + ", and " + open->finding.text + ".";
            else function.problem += "only " + std::to_string(around.compared) + " bytes are the same, and another function can have them too.";
        }
    }
    std::map<std::size_t, std::map<std::uint32_t, Neighbours::Spot>> found_in; // Of an object, with their addresses.
    for (const auto* function : confirmed) found_in[function->object].emplace(function->places.front().entry, neighbours.spot(function->object, function->symbol));
    // One row for a name at one address, with every object that has it there.
    std::map<std::tuple<std::uint32_t, std::string_view, bool>, std::pair<std::size_t, unsigned>> listed_at;
    const auto unproven = [&](const Function& function, NameProposal row, std::uint32_t rva, std::string reason) {
        const auto [near, order] = neighbours.around(function, rva, found_in[function.object], image.image_base());
        row.rva = rva;
        row.conflict = std::move(reason) + near;
        out.keys.emplace_back(static_cast<std::size_t>(function.source - unpaired.data()), std::to_string(rva) + ":" + row.proposed);
        const auto [at, added] = listed_at.try_emplace({rva, function.name, function.is_static}, out.unproven.size(), order);
        if (added) { out.unproven.push_back(std::move(row)); return; }
        auto& first = out.unproven[at->second.first];
        first.objects.push_back(std::move(row.objects.front()));
        if (order > at->second.second) { first.conflict = std::move(row.conflict); at->second.second = order; }
    };
    for (const auto& function : functions) {
        detail::task_checkpoint(control);
        NameProposal row;
        row.source = NameProposal::Source::Code;
        row.proposed = function.name;
        row.kind = SymbolKind::Function;
        row.binding = function.is_static ? SymbolBinding::Local : SymbolBinding::External;
        row.objects.push_back(objects[function.object].stamp);
        if (valid(function)) {
            row.rva = function.places.front().entry;
            row.evidence.push_back({function.name, std::to_string(function.compared) + " bytes are the same without the relocations; " + function.places.front().start_shown + "; " + function.confirmed,
                                    image.image_base() + std::uint64_t(row.rva), 0});
            out.keys.emplace_back(static_cast<std::size_t>(function.source - unpaired.data()), std::to_string(row.rva) + ":" + row.proposed);
            out.proven.push_back({std::move(row)});
            continue;
        }
        row.ticked = false;
        row.action = NameProposal::Action::Conflict;
        if (!function.places.empty()) {
            for (std::size_t n = 0; n < std::min<std::size_t>(function.places.size(), 3); ++n)
                unproven(function, row, function.places[n].entry, function.problem);
        } else if (function.elsewhere) {
            unproven(function, row, function.elsewhere->first, "The code of " + function.name + " is the same, but " + function.elsewhere->second + ".");
        } else if (!function.source->similar.empty()) {
            const auto& best = function.source->similar.front();
            auto similarity = std::to_string(static_cast<int>(best.similarity));
            unproven(function, row, best.rva, "Nothing in the original has the same code as " + function.name + ". The code here is the most similar (" + similarity + "%)"
                + (best.tied ? ", and other places are as similar." : "."));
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
    // A table that the code reads can end with zeros, which are not fill.
    for (const auto& field : yours.references)
        if (field.local_target_offset && std::max(std::int64_t(*field.local_target_offset), std::int64_t(*field.local_target_offset) + field.addend) >= std::int64_t(end)) return original.size;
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
    // The original has what your object gives this data at first, and that is enough to tell it from other data.
    const auto same_contents = [&](std::span<const std::pair<std::size_t, std::size_t>> places, std::uint32_t rva) {
        return std::ranges::any_of(places, [&](const auto& place) {
            const auto [n, i] = place;
            const auto& symbol = objects[n].object->symbols()[i];
            const auto input = read_rebuilt_symbol(*objects[n].object, i, control);
            if (input.bytes.empty() || !symbol.section || !image.file_offset(Rva{rva}, input.bytes.size())) return false;
            const auto linked = linked_bytes(*objects[n].object, *symbol.section, input.address, input.bytes.size());
            const auto original = image.read(Rva{rva}, input.bytes.size());
            std::size_t same = 0, set = 0; // And the ones that aren't zero.
            for (std::size_t k = 0; k < original.size(); ++k) {
                if (linked[k]) continue;
                if (original[k] != input.bytes[k]) return false;
                ++same;
                set += original[k] != std::byte{};
            }
            return same >= located_name_bytes && set >= 4;
        });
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
        // startup_places() has found out which object each of them belongs to.
        const bool initializer = row.source == NameProposal::Source::Code && row.binding == SymbolBinding::Local && detail::static_initializer_name(row.proposed);
        if (row.ticked && !initializer && addresses[row.proposed].size() > 1)
            conflict(row, "Your objects give " + row.proposed + " " + std::to_string(addresses[row.proposed].size()) + " addresses in the original. Tick one of them.");
        if (row.source != NameProposal::Source::Definition && row.binding == SymbolBinding::Local && row.ticked && !initializer) {
            if (definitions.local.size() > 1)
                conflict(row, std::to_string(definitions.local.size()) + " of your objects have a static " + row.proposed + ". Only one symbol with this name can come from a names list, so tick it only for the one that you need.");
            else if (!definitions.external.empty() || definitions.used_as_external)
                conflict(row, row.proposed + " is a static in one of your objects and external in another, so the mapping needs the name for the external one.");
        }
        // The name of a string or a numeric constant is made from its contents.
        if (const auto made = row.ticked && row.source != NameProposal::Source::Definition ? inspect_generated_symbol(row.proposed) : std::nullopt;
            made && (made->kind == GeneratedKind::StringLiteral || made->kind == GeneratedKind::ValueNamedConstant) && !definitions.external.empty()) {
            const auto [n, i] = definitions.external.front();
            const auto input = read_rebuilt_symbol(*objects[n].object, i, control);
            const bool same = input.bytes.empty() || (image.file_offset(Rva{row.rva}, input.bytes.size()) && std::ranges::equal(image.read(Rva{row.rva}, input.bytes.size()), input.bytes));
            if (!same) conflict(row, "The original has another constant there, and the name " + row.proposed + " is made from the contents of yours.");
        }
        // In another version a member can be at another offset, and then all relocations to it give the same wrong start.
        // Something in the mapping that starts there confirms it.
        if (row.ticked && !mapped.contains(row.rva) && row.source == NameProposal::Source::Relocation && row.kind == SymbolKind::Data && !row.at_start
            && !same_contents(row.binding == SymbolBinding::Local ? definitions.local : definitions.external, row.rva)) {
            conflict(row, "The matching functions use only parts of " + row.proposed + ", never its start. If a part is at another offset in the original, this address is wrong.");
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
