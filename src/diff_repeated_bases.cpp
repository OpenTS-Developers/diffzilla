#include "diff_repeated_bases.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <algorithm>
#include <map>
#include <optional>
#include <utility>

namespace diffzilla::diff
{
namespace
{
constexpr std::uint32_t record_size = 16, attributes_at = repeated_base_flag_offset, count_at = 8, bases_at = 12, flag = 4;
constexpr std::uint32_t maximum_bases = 4096;
constexpr std::uint32_t descriptor_size = 24, descriptor_attributes_at = 20;
constexpr std::uint32_t ambiguous = 2; // In a base class descriptor: the class has this base as more than one part.
// Product numbers in @comp.id and the Rich header.
constexpr std::uint32_t vc6_cpp = 0x0b;
// Microsoft's other C and C++ compilers, from VC5 to VC14, without VC6's own C compiler (0x0a). The numbers between them are
// linkers, assemblers, resource and import tools and Visual Basic.
constexpr std::pair<std::uint32_t, std::uint32_t> other_compilers[]{
    {0x08, 0x08}, {0x15, 0x18}, {0x1c, 0x1d}, {0x23, 0x24}, {0x2b, 0x2c}, {0x30, 0x35}, {0x39, 0x3a}, {0x41, 0x44}, {0x4c, 0x55},
    {0x5f, 0x68}, {0x6d, 0x76}, {0x80, 0x8f}, {0xaa, 0xb4}, {0xbc, 0xc6}, {0xce, 0xd8}, {0xe0, 0xea}, {0xf2, 0xfc}, {0x104, 0x10e}};
bool other_compiler(std::uint32_t product) noexcept
{
    return std::ranges::any_of(other_compilers, [&](const auto& range) { return range.first <= product && product <= range.second; });
}

std::uint32_t value_at(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
bool hierarchy_record(std::string_view name) noexcept
{
    const auto hint = inspect_generated_symbol(name);
    return hint && hint->kind == GeneratedKind::RttiHierarchy;
}
bool numeric_attributes(const SymbolInput& input) noexcept
{
    return input.storage != Storage::Bss && input.size >= record_size && input.bytes.size() >= record_size
        && std::ranges::none_of(input.references, [](const Reference& field) {
               return field.offset < attributes_at + 4 && field.offset + std::max<std::uint64_t>(field.width, 4) > attributes_at;
           });
}
bool compiled_by_vc6(const Object& object)
{
    return std::ranges::any_of(object.symbols(), [](const Symbol& symbol) {
        return symbol.name == "@comp.id" && symbol.location == Location::Absolute && symbol.value >> 16 == vc6_cpp;
    });
}
// The Rich header counts the objects that the linker read, for each product that made them. VC6's own runtime library has
// C++ objects in it, so a few of them only show the library. VC6's C++ compiler has to have more objects than any other
// C or C++ compiler, apart from VC6's own C compiler. Assemblers and tools say nothing about it: the runtime library has more
// assembler objects than a small program has C++ objects.
bool compiled_by_vc6(const PeImage& image)
{
    const auto bytes = image.bytes();
    if (bytes.size() < 0x40) return false;
    const auto end = std::min<std::size_t>(value_at(bytes, 0x3c), bytes.size());
    for (std::size_t rich = 0x40; rich + 8 <= end; rich += 4) {
        if (value_at(bytes, rich) != 0x68636952) continue; // Rich
        const auto key = value_at(bytes, rich + 4);
        std::map<std::uint32_t, std::uint64_t> objects;
        for (auto at = rich; at >= 0x40 + 8; at -= 8) {
            const auto id = value_at(bytes, at - 8) ^ key;
            if (id == 0x536e6144) { // DanS
                const auto own = objects[vc6_cpp];
                return own && std::ranges::none_of(objects, [&](const auto& entry) {
                    const auto [product, count] = entry;
                    return count >= own && other_compiler(product);
                });
            }
            objects[id >> 16] += value_at(bytes, at - 4) ^ key;
        }
    }
    return false;
}

// Whether a class has the same base class more than once, or why that can't be read. A virtual base that several bases
// share is in the list once for each of them, but the class has it only once. The entries of a base that really is there
// more than once have the value `ambiguous`.
struct Bases {
    bool repeated = false;
    std::string problem;
};
// One entry of the list.
template <class Type> struct Base {
    Type type{};
    std::uint32_t attributes = 0;
    const char* problem = nullptr;
};
template <class Read> Bases read_bases(std::uint32_t count, const NativeTaskControl* control, Read type_of)
{
    if (!count || count > maximum_bases) return {false, "its number of base classes is not valid"};
    std::map<decltype(type_of(0u).type), unsigned> parts;
    Bases out;
    // All entries are read: a list that can't be read to its end shows nothing.
    for (std::uint32_t n = 0; n < count; ++n) {
        detail::task_checkpoint(control);
        const auto base = type_of(n);
        if (base.problem) return {false, base.problem};
        if (base.attributes & ambiguous) out.repeated |= ++parts[base.type] > 1;
    }
    return out;
}
Bases image_bases(const PeImage& image, std::uint64_t address, const NativeTaskControl* control)
{
    const auto read = [&](std::uint64_t at, std::uint32_t size) -> std::optional<std::vector<std::byte>> {
        if (at < image.image_base() || at - image.image_base() > UINT32_MAX) return {};
        const Rva rva{static_cast<std::uint32_t>(at - image.image_base())};
        if (!image.file_offset(rva, size)) return {};
        return image.read(rva, size);
    };
    const auto record = read(address, record_size);
    if (!record) return {false, "the record is not in the file"};
    const auto list = value_at(*record, bases_at);
    return read_bases(value_at(*record, count_at), control, [&](std::uint32_t n) -> Base<std::uint32_t> {
        const auto entry = read(std::uint64_t{list} + 4ull * n, 4);
        if (!entry) return {0, 0, "its base class array (??_R2) can't be read"};
        const auto base = read(value_at(*entry, 0), descriptor_size);
        if (!base) return {0, 0, "a base class descriptor (??_R1) can't be read"};
        const auto type = value_at(*base, 0);
        // The name of the class, `.?AVName@@`, is behind two pointers.
        const auto name = read(std::uint64_t{type} + 8, 3);
        if (!name || (*name)[0] != std::byte{'.'} || (*name)[1] != std::byte{'?'} || (*name)[2] != std::byte{'A'})
            return {0, 0, "a type descriptor (??_R0) can't be read"};
        return {type, value_at(*base, descriptor_attributes_at)};
    });
}

struct Place {
    std::size_t section = 0;
    std::uint64_t offset = 0;
};
// The symbol that the address at a place in an object leads to. Null if no relocation gives it, or it isn't the start
// of a symbol of this kind.
const Symbol* pointed_to(const Object& object, Place place, GeneratedKind kind)
{
    const auto& fields = object.sections()[place.section].relocations;
    const auto order = object.relocations_by_offset(place.section);
    const auto first = std::ranges::lower_bound(order, place.offset, {}, [&](std::uint32_t n) { return fields[n].offset; });
    if (first == order.end() || fields[*first].offset != place.offset) return nullptr;
    if (const auto next = first + 1; next != order.end() && fields[*next].offset < place.offset + 4) return nullptr;
    const auto& field = fields[*first];
    if (field.raw_type != 6 || field.width != 4 || field.addend || field.target >= object.symbols().size()) return nullptr;
    const auto& symbol = object.symbols()[field.target];
    const auto hint = inspect_generated_symbol(symbol.name);
    return hint && hint->kind == kind && !symbol.weak ? &symbol : nullptr;
}
Bases object_bases(const Object& object, std::size_t index, const NativeTaskControl* control)
{
    if (index >= object.symbols().size() || !object.symbols()[index].section) return {false, "the record is not in the object"};
    const auto& record = object.symbols()[index];
    const auto& section = object.sections()[*record.section];
    const auto bytes = object.bytes(section);
    if (std::uint64_t{record.value} + record_size > bytes.size()) return {false, "the record is not complete"};
    const auto* list = pointed_to(object, {*record.section, std::uint64_t{record.value} + bases_at}, GeneratedKind::RttiArray);
    if (!list || !list->section) return {false, "its base class array (??_R2) is not in the object"};
    return read_bases(value_at(bytes, record.value + count_at), control, [&](std::uint32_t n) -> Base<std::string_view> {
        const auto* base = pointed_to(object, {*list->section, list->value + 4ull * n}, GeneratedKind::RttiBase);
        if (!base) return {{}, 0, "its base class array (??_R2) can't be read"};
        if (!base->section) return {{}, 0, "a base class descriptor (??_R1) is not in the object"};
        const auto descriptor = object.bytes(object.sections()[*base->section]);
        if (std::uint64_t{base->value} + descriptor_size > descriptor.size())
            return {{}, 0, "a base class descriptor (??_R1) is not complete"};
        // The type descriptor's name says which class it is, so it can be in another object.
        const auto* type = pointed_to(object, {*base->section, base->value}, GeneratedKind::RttiType);
        if (!type) return {{}, 0, "a base class descriptor (??_R1) can't be read"};
        return {type->name, value_at(descriptor, base->value + descriptor_attributes_at)};
    });
}
} // namespace

bool only_repeated_base_flag_differs(const SymbolInput& target, const SymbolInput& base) noexcept
{
    return numeric_attributes(target) && numeric_attributes(base)
        && (value_at(target.bytes, attributes_at) ^ value_at(base.bytes, attributes_at)) == flag
        && hierarchy_record(target.name) && hierarchy_record(base.name);
}

void match_repeated_bases(SymbolInput& target, const SymbolInput& base, const Object& object, std::size_t index,
                          const PeImage* image, std::string_view toolchain, const NativeTaskControl* control, const PeImage* linked)
{
    target.repeated_base_flag.reset();
    if (!only_repeated_base_flag_differs(target, base)) return;
    // Many projects don't say which compiler built the original. Then the files have to show it.
    if (!toolchain.empty() && !toolchain_profile(toolchain).unreliable_repeated_base_flag) return;
    const bool original = !toolchain.empty() || (image && compiled_by_vc6(*image)), yours = compiled_by_vc6(object);
    if (!original && !yours) return;
    auto& out = target.repeated_base_flag.emplace();
    if (!image) out.reason = "the base classes can't be compared without the original executable";
    else if (!original) out.reason = "the original doesn't show that VC6 compiled it, and the project doesn't say so";
    else if (!yours) out.reason = "nothing in your object shows that VC6 compiled it";
    if (!out.reason.empty()) return;
    const auto shows = [&](const Bases& bases, std::string_view side) {
        if (!bases.problem.empty()) out.reason = "the base classes of " + std::string(side) + " can't be read: " + bases.problem;
        else if (!bases.repeated) out.reason = "the class has no base class more than once in " + std::string(side);
        return out.reason.empty();
    };
    out.both_sides = shows(image_bases(*image, target.address, control), "the original")
        && shows(linked ? image_bases(*linked, base.address, control) : object_bases(object, index, control),
                 linked ? "your executable" : "your object");
}

std::string repeated_base_flag_note(const SymbolInput& target, const SymbolInput& base)
{
    const auto& found = *target.repeated_base_flag;
    auto text = "attributes is " + std::to_string(value_at(target.bytes, attributes_at)) + " in the original and "
        + std::to_string(value_at(base.bytes, attributes_at)) + " on your side. Only value 4 differs. It marks a class that has the same "
          "base class more than once, and VC6 sets it or leaves it out regardless of the class. ";
    return text + (found.both_sides ? "Both sides have such a base class, so this difference doesn't count."
                                    : "This difference counts, because " + found.reason + ".");
}
std::string repeated_base_flags_text(std::size_t records)
{
    if (!records) return {};
    return std::to_string(records) + (records == 1 ? " RTTI record matches" : " RTTI records match")
        + " apart from a flag that VC6 sets or leaves out regardless of the class\n";
}
} // namespace diffzilla::diff
