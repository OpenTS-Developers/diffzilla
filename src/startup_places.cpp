#include "startup_places.hpp"
#include "base_relocations.hpp"
#include "diff_object_names.hpp"
#include "reached_code.hpp"
#include "startup_name.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>

namespace diffzilla::diff
{
namespace
{
constexpr std::uint16_t absolute_field = 6, relative_field = 20;
// Section flags. Of a COMDAT, the linker keeps one of several copies.
constexpr std::uint32_t comdat = 0x1000, code = 0x20, executable = 0x20000000;
constexpr std::uint32_t record_size = 6, record_address = 2; // A type, a priority and the function.

std::string hex(std::uint64_t value)
{
    std::string text;
    do text.insert(text.begin(), "0123456789abcdef"[value & 15]); while (value >>= 4);
    return "0x" + text;
}
bool startup_list(const Section& section) { return section.name == "XI" || section.name == "YI"; }

// How the initializer of an object agrees with a function of the original.
struct Fit {
    bool own_target = false; // It uses a variable that only this object defines, where the mapping has that.
};
} // namespace

std::shared_ptr<const StartupCode> startup_code(const Object& object, const ToolchainProfile& profile, const NativeTaskControl* control)
{
    if (profile.names != NameScheme::Watcom) return {};
    const auto symbols = object.symbols();
    std::optional<std::size_t> found;
    for (std::size_t n = 0; n < symbols.size(); ++n) {
        const auto& s = symbols[n];
        if (s.storage_class != 3 || !s.section || s.section_symbol || s.location != Location::Defined || !s.function()
            || !detail::static_initializer_name(s.name)) continue;
        if (found) return {};
        found = n;
    }
    if (!found) return {};
    const bool listed = std::ranges::any_of(object.sections(), [&](const Section& section) {
        return startup_list(section) && std::ranges::any_of(section.relocations, [&](const Relocation& field) {
            return field.raw_type == absolute_field && field.offset % record_size == record_address && !field.addend
                && field.target < symbols.size() && (field.target == *found || symbols[field.target].name == symbols[*found].name);
        });
    });
    if (!listed) return {};
    const auto& symbol = symbols[*found];
    const auto yours = read_rebuilt_symbol(object, *found, control);
    auto out = std::make_shared<StartupCode>();
    out->symbol = *found;
    out->linked = linked_bytes(object, *symbol.section, yours.address, yours.bytes.size());
    const auto size = code_end(yours.bytes, yours.lead, out->linked, profile);
    if (yours.lead || !size) return {};
    out->linked.resize(size);
    out->bytes.assign(yours.bytes.begin(), yours.bytes.begin() + static_cast<std::ptrdiff_t>(size));
    for (const auto n : object.relocations_by_offset(*symbol.section)) {
        const auto& field = object.sections()[*symbol.section].relocations[n];
        if (field.offset < symbol.value) continue;
        if (field.offset - symbol.value + 4ull > size) break;
        if (field.raw_type != absolute_field && field.raw_type != relative_field) return {};
        const auto& target = symbols[field.target];
        StartupCode::Field value{field.offset - symbol.value, field.addend, field.raw_type == relative_field, target.section.has_value(), false, false, {}, {}, {}};
        if (!target.section_symbol && !target.weak && (target.storage_class == 2 || target.storage_class == 3)) {
            value.name = target.name;
            value.external = target.storage_class == 2;
            // Every object with a static of a class calls that class's constructor, so a function shows nothing.
            value.own = value.external && target.section && target.location == Location::Defined && !target.function()
                && !(object.sections()[*target.section].characteristics & (comdat | code | executable));
            if (target.section && target.location == Location::Defined) value.section_at = std::pair(*target.section, target.value);
            if (target.section)
                for (const auto& other : symbols)
                    if (other.section == target.section && other.value == target.value && !other.section_symbol && !other.name.empty() && other.name != target.name)
                        value.others.push_back(other.name);
        }
        if (const auto at = std::int64_t(target.value) + field.addend - symbol.value; target.section == symbol.section && at >= 0 && at < std::int64_t(size)) value.inside = at;
        out->fields.push_back(std::move(value));
    }
    for (const auto& s : symbols)
        if (s.section == symbol.section && s.function() && s.storage_class == 2 && !s.section_symbol && !s.name.empty() && s.location == Location::Defined && s.value >= symbol.value + size)
            out->behind.emplace_back(s.name, s.value - symbol.value);
    std::ranges::sort(out->behind, {}, [](const auto& function) { return std::tie(function.second, function.first); });
    return out;
}

std::vector<StartupPlace> startup_places(const ProjectReadView& model, const PeImage& image, std::span<const StartupObject> objects,
                                         const NativeTaskControl* control)
{
    std::vector<StartupPlace> out;
    if (std::ranges::none_of(objects, [](const StartupObject& object) { return object.code != nullptr; })) return out;
    const auto starts = detail::startup_functions(image, detail::recorded_addresses(image));
    if (starts.empty()) return out;

    std::unordered_map<std::string_view, std::optional<std::uint32_t>> mapped; // The externals. Without a value: at several addresses.
    std::unordered_multimap<std::uint32_t, std::string_view> names; // What the mapping has at an address, second names too.
    std::unordered_map<std::string_view, std::uint32_t> addresses;  // By ID.
    struct Extent {
        std::uint32_t begin = 0;
        std::uint64_t end = 0, furthest = 0; // `furthest`: of this one and those in front of it.
        std::string_view name;
    };
    std::vector<Extent> extents; // The symbols whose size the mapping has.
    std::set<std::uint32_t> functions; // Every function of the mapping that is no static initializer.
    for (const auto& symbol : model.symbols()) {
        if (!symbol.rva) continue;
        names.emplace(symbol.rva->value, symbol.name);
        if (symbol.size && *symbol.size) extents.push_back({symbol.rva->value, symbol.extent_end(), 0, symbol.name});
        addresses.emplace(symbol.id, symbol.rva->value);
        if (symbol.binding == SymbolBinding::External)
            if (const auto [at, added] = mapped.emplace(symbol.name, symbol.rva->value); !added && at->second != symbol.rva->value) at->second.reset();
        if (symbol.kind == SymbolKind::Function && !std::ranges::binary_search(starts, symbol.rva->value)) functions.insert(symbol.rva->value);
    }
    for (const auto& table : model.extra_tables())
        if (table.path.starts_with("aliases/"))
            for (const auto& row : table.rows)
                if (row.size() == 5)
                    if (const auto at = addresses.find(row[1]); at != addresses.end()) names.emplace(at->second, row[2]);
    std::ranges::sort(extents, {}, [](const Extent& extent) { return std::tie(extent.begin, extent.end, extent.name); });
    for (std::uint64_t furthest = 0; auto& extent : extents) extent.furthest = furthest = std::max(furthest, extent.end);
    // Whether an address is inside a symbol of the mapping, and the object has nothing of that name as far in front.
    const auto inside_another = [&](const StartupObject& object, const StartupCode::Field& field, std::uint32_t place) {
        for (auto at = std::ranges::lower_bound(extents, place, {}, &Extent::begin); at != extents.begin();) {
            if ((--at)->furthest <= place) break;
            if (at->end <= place) continue;
            const auto distance = place - at->begin;
            const auto same = [&](const Symbol& symbol) {
                return symbol.name == at->name && symbol.location == Location::Defined && !symbol.section_symbol && symbol.section == field.section_at->first
                    && std::uint64_t{symbol.value} + distance == field.section_at->second;
            };
            if (!object.object || !field.section_at || std::ranges::none_of(object.object->symbols(), same)) return true;
        }
        return false;
    };
    // Two objects can define one name, and then the original has it from one of them.
    std::unordered_map<std::string_view, std::size_t> definitions;
    for (const auto& object : objects) {
        if (!object.code) continue;
        for (const auto& [name, distance] : object.code->behind) definitions.emplace(name, 0);
        for (const auto& field : object.code->fields) if (field.own) definitions.emplace(field.name, 0);
    }
    for (const auto& object : objects) {
        detail::task_checkpoint(control);
        if (object.object)
            for (const auto& symbol : object.object->symbols())
                if (symbol.storage_class == 2 && symbol.location == Location::Defined && symbol.section)
                    if (const auto at = definitions.find(symbol.name); at != definitions.end()) ++at->second;
    }

    const std::int64_t base = image.image_base();
    const auto fit = [&](const StartupObject& object, std::uint32_t rva) -> std::optional<Fit> {
        const auto& code = *object.code;
        if (!image.file_offset(Rva{rva}, code.bytes.size())) return {};
        const auto original = image.read(Rva{rva}, code.bytes.size());
        for (std::size_t n = 0; n < code.bytes.size(); ++n)
            if (!code.linked[n] && original[n] != code.bytes[n]) return {};
        Fit result;
        for (const auto& field : code.fields) {
            std::uint32_t value = 0;
            for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(original[field.offset + n]) << (8 * n);
            const auto address = field.relative ? base + static_cast<std::uint32_t>(rva + field.offset + 4 + value) : std::int64_t{value};
            if (field.inside) {
                if (address != base + rva + *field.inside) return {};
                continue;
            }
            if (field.defined && (address < base || address - base >= image.image_size())) return {};
            if (field.name.empty()) continue;
            const auto place = address - field.addend - base;
            const auto known = field.external ? mapped.find(field.name) : mapped.end();
            if (known != mapped.end() && known->second) {
                if (place != *known->second) return {};
                result.own_target |= field.own && definitions.at(field.name) == 1;
                continue;
            }
            // The mapping doesn't say where the target is. Another symbol there shows that it isn't the target.
            if (place < 0 || place >= image.image_size()) return {};
            const auto [first, last] = names.equal_range(static_cast<std::uint32_t>(place));
            if (first != last && std::none_of(first, last, [&](const auto& at) { return at.second == field.name || std::ranges::find(field.others, at.second) != field.others.end(); })) return {};
            if (first == last && inside_another(object, field, static_cast<std::uint32_t>(place))) return {};
        }
        return result;
    };
    // The first function behind the initializer whose address the mapping has.
    struct Behind {
        std::string_view name;
        std::uint32_t rva = 0, distance = 0;
    };
    std::vector<std::optional<Behind>> behind(objects.size());
    std::map<std::uint32_t, std::vector<StartupPlace>> claims;
    std::vector<bool> placed(objects.size());
    for (std::size_t n = 0; n < objects.size(); ++n) {
        detail::task_checkpoint(control);
        const auto* code = objects[n].code.get();
        if (!code) continue;
        for (const auto& [name, distance] : code->behind) {
            const auto known = mapped.find(name);
            if (known == mapped.end() || !known->second || definitions.at(name) != 1) continue;
            behind[n] = Behind{name, *known->second, distance};
            break;
        }
        // The linker leaves an object's code in one piece.
        if (!behind[n] || behind[n]->rva < behind[n]->distance) continue;
        const auto rva = behind[n]->rva - behind[n]->distance;
        if (!std::ranges::binary_search(starts, rva) || !fit(objects[n], rva)) continue;
        placed[n] = true;
        claims[rva].push_back({n, code->symbol, rva, true, "the startup code of the original runs this function, the code is the same, and "
            + std::string(behind[n]->name) + ", which none of the other objects that were read defines, is as far behind it as in the object"});
    }
    // The last function that the startup code runs in front of that one, if the mapping has no function between them.
    const auto in_front = [&](std::size_t n) -> std::optional<std::uint32_t> {
        if (!behind[n]) return {};
        const auto next = std::ranges::lower_bound(starts, behind[n]->rva);
        if (next == starts.begin()) return {};
        const auto rva = *std::prev(next);
        const auto between = functions.upper_bound(rva);
        return between != functions.end() && *between == behind[n]->rva ? std::optional(rva) : std::nullopt;
    };
    std::vector<std::vector<std::pair<std::uint32_t, Fit>>> fits(objects.size());
    std::map<std::uint32_t, std::size_t> fitting; // How many of the objects fit at an address.
    for (std::size_t n = 0; n < objects.size(); ++n) {
        detail::task_checkpoint(control);
        if (!objects[n].code) continue;
        for (const auto rva : starts)
            if (const auto result = fit(objects[n], rva)) { fits[n].emplace_back(rva, *result); ++fitting[rva]; }
    }
    for (std::size_t n = 0; n < objects.size(); ++n) {
        const auto* code = objects[n].code.get();
        if (!code || placed[n]) continue;
        const auto front = in_front(n);
        if (fits[n].size() == 1 && fitting.at(fits[n].front().first) == 1 && (!behind[n] || front == fits[n].front().first)) {
            const auto& [rva, how] = fits[n].front();
            claims[rva].push_back({n, code->symbol, rva, how.own_target, how.own_target
                ? "of the functions that the startup code of the original runs, only this one has the code, and it uses a variable that none of the other objects that were read defines"
                : "Of the functions that the startup code of the original runs, only this one has the code of the object's static initializer, and none of the other objects that were read has the same. "
                  "This doesn't show whether the original has it from an object that is missing here or is out of date."});
        } else if (front) {
            const bool same = std::ranges::any_of(fits[n], [&](const auto& entry) { return entry.first == *front; });
            claims[*front].push_back({n, code->symbol, *front, false, "The startup code of the original runs this function, and neither the mapping nor the startup code has another one between it and "
                + std::string(behind[n]->name) + " at " + hex(static_cast<std::uint64_t>(base) + behind[n]->rva) + ", which follows the initializer in the object. "
                + (same ? "The code is the same, but the distance is not." : "The code is not the same.")});
        }
    }
    for (auto& [rva, group] : claims) {
        const auto proven = std::ranges::count_if(group, &StartupPlace::proven);
        if (proven == 1) std::erase_if(group, [](const StartupPlace& place) { return !place.proven; });
        if (group.size() != 1) continue; // Nothing shows which of the objects it is.
        out.push_back(std::move(group.front()));
        out.back().size = static_cast<std::uint32_t>(objects[out.back().object].code->bytes.size());
    }
    return out;
}
} // namespace diffzilla::diff
