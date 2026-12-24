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
    bool own_target = false; // It uses a variable or function that this object defines, where the mapping has that.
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
    out->compared = static_cast<std::size_t>(std::ranges::count(out->linked, false));
    for (const auto n : object.relocations_by_offset(*symbol.section)) {
        const auto& field = object.sections()[*symbol.section].relocations[n];
        if (field.offset < symbol.value) continue;
        if (field.offset - symbol.value + 4ull > size) break;
        if (field.raw_type != absolute_field && field.raw_type != relative_field) return {};
        const auto& target = symbols[field.target];
        StartupCode::Field value{field.offset - symbol.value, field.addend, field.raw_type == relative_field, target.section.has_value(), {}, {}};
        if (target.storage_class == 2 && !target.weak) value.name = target.name;
        if (const auto at = std::int64_t(target.value) + field.addend - symbol.value; target.section == symbol.section && at >= 0 && at < std::int64_t(size)) value.inside = at;
        out->fields.push_back(std::move(value));
    }
    for (const auto& s : symbols)
        if (s.section == symbol.section && s.function() && s.storage_class == 2 && !s.section_symbol && !s.name.empty() && s.location == Location::Defined && s.value >= symbol.value + size)
            out->behind.emplace_back(s.name, s.value - symbol.value);
    std::ranges::sort(out->behind, {}, [](const auto& function) { return std::tie(function.second, function.first); });
    return out;
}

std::vector<StartupPlace> startup_places(const ProjectReadView& model, const PeImage& image, std::span<const StartupObject> objects, bool complete,
                                         const NativeTaskControl* control)
{
    std::vector<StartupPlace> out;
    if (std::ranges::none_of(objects, [](const StartupObject& object) { return object.code != nullptr; })) return out;
    const auto starts = detail::startup_functions(image, detail::recorded_addresses(image));
    if (starts.empty()) return out;

    std::unordered_map<std::string_view, std::optional<std::uint32_t>> mapped; // The externals. Without a value: at several addresses.
    std::set<std::uint32_t> functions; // Every function of the mapping that is no static initializer.
    for (const auto& symbol : model.symbols()) {
        if (!symbol.rva) continue;
        if (symbol.binding == SymbolBinding::External)
            if (const auto [at, added] = mapped.emplace(symbol.name, symbol.rva->value); !added && at->second != symbol.rva->value) at->second.reset();
        if (symbol.kind == SymbolKind::Function && !std::ranges::binary_search(starts, symbol.rva->value)) functions.insert(symbol.rva->value);
    }
    // Two objects can define one name, and then the original has it from one of them.
    std::unordered_map<std::string_view, std::size_t> definitions;
    for (const auto& object : objects) if (object.code) for (const auto& [name, distance] : object.code->behind) definitions.emplace(name, 0);
    for (const auto& object : objects) {
        detail::task_checkpoint(control);
        if (object.object)
            for (const auto& symbol : object.object->symbols())
                if (symbol.storage_class == 2 && symbol.location == Location::Defined && symbol.section)
                    if (const auto at = definitions.find(symbol.name); at != definitions.end()) ++at->second;
    }

    const std::int64_t base = image.image_base();
    const auto fit = [&](const StartupCode& code, std::uint32_t rva) -> std::optional<Fit> {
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
            const auto known = field.name.empty() ? mapped.end() : mapped.find(field.name);
            if (known == mapped.end() || !known->second) continue;
            if (address - field.addend != base + *known->second) return {};
            result.own_target |= field.defined;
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
        if (!std::ranges::binary_search(starts, rva) || !fit(*code, rva)) continue;
        placed[n] = true;
        claims[rva].push_back({n, code->symbol, rva, true, "the startup code of the original runs this function, the code is the same, and "
            + std::string(behind[n]->name) + ", which only this object has, is as far behind it as in the object"});
    }
    // No function of the mapping is between them, so this is the only initializer that can be the object's.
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
            if (const auto result = fit(*objects[n].code, rva)) { fits[n].emplace_back(rva, *result); ++fitting[rva]; }
    }
    for (std::size_t n = 0; n < objects.size(); ++n) {
        const auto* code = objects[n].code.get();
        if (!code || placed[n]) continue;
        const auto front = in_front(n);
        if (fits[n].size() == 1 && fitting.at(fits[n].front().first) == 1 && (!behind[n] || front == fits[n].front().first)
            && (fits[n].front().second.own_target || (complete && code->compared >= distinct_name_bytes))) {
            const auto rva = fits[n].front().first;
            claims[rva].push_back({n, code->symbol, rva, true, "of the functions that the startup code of the original runs, only this one has the code, and none of your other objects has the same"});
        } else if (front) {
            const bool same = std::ranges::any_of(fits[n], [&](const auto& entry) { return entry.first == *front; });
            claims[*front].push_back({n, code->symbol, *front, false, "The startup code of the original runs this function, and it is directly in front of "
                + std::string(behind[n]->name) + " at " + hex(static_cast<std::uint64_t>(base) + behind[n]->rva) + ", as in the object. "
                + (same ? "The code is the same, but the distance is not." : "The code is not the same.")});
        }
    }
    for (auto& [rva, group] : claims) {
        const auto proven = std::ranges::count_if(group, &StartupPlace::proven);
        if (proven == 1) std::erase_if(group, [](const StartupPlace& place) { return !place.proven; });
        if (group.size() != 1) continue; // Nothing shows which of the objects it is.
        out.push_back(std::move(group.front()));
    }
    return out;
}
} // namespace diffzilla::diff
