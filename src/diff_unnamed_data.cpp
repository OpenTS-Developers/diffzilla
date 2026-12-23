#include "diff_unnamed_data.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <map>
#include <optional>

namespace diffzilla::diff
{
namespace
{
constexpr std::size_t maximum_item = 64 * 1024;
struct Item {
    std::uint32_t section = 0, offset = 0;
    std::span<const std::byte> bytes; // From the item to the end of its section, or to the first relocation in it.
    std::size_t size = 0;             // How much of it has to be the same.
};
std::uint32_t value_at(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
// A printable text with its zero. 0: something else.
std::size_t text_size(std::span<const std::byte> bytes)
{
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        const auto c = std::to_integer<unsigned>(bytes[n]);
        if (!c) return n ? n + 1 : 0;
        if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f) return 0;
    }
    return 0;
}
std::optional<Item> item_at(const Object& object, std::size_t index, std::uint32_t offset)
{
    const auto& section = object.sections()[index];
    if (section.storage == Storage::Code || section.storage == Storage::Bss || offset >= section.size) return {};
    const auto bytes = object.bytes(section);
    if (bytes.size() != section.size) return {};
    // The item ends where the next thing starts that a reference or a name shows. A text can go on after a zero, as a wide
    // one does, and a number can look like a short text.
    std::uint32_t next = section.size, relocation = section.size;
    const auto incoming = object.incoming_addresses(index);
    if (const auto found = std::ranges::upper_bound(incoming, offset, {}, &IncomingAddress::offset); found != incoming.end())
        next = std::min(next, found->offset);
    for (const auto symbol : object.section_symbols(index))
        if (const auto value = object.symbols()[symbol].value; value > offset) next = std::min(next, value);
    for (const auto& field : section.relocations)
        if (field.offset + 4ull > offset) relocation = std::min(relocation, std::max(field.offset, offset));
    Item item{static_cast<std::uint32_t>(index), offset, bytes.subspan(offset, relocation - offset), 0};
    item.size = std::max<std::size_t>(text_size(item.bytes), next - offset);
    // Where a relocated field leads is not compared, so nothing proves such an item.
    if (item.size > item.bytes.size() || item.size > maximum_item) return {};
    return item;
}
} // namespace

void match_unnamed_data(SymbolInput& target, const SymbolInput& base, const Object& object, const PeImage& image,
                        std::string_view toolchain, const NativeTaskControl* control)
{
    target.unnamed_matches.clear();
    if (toolchain_profile(toolchain).names != NameScheme::Watcom) return;
    std::set<std::uint32_t> addresses;
    for (const auto& field : target.references)
        if (field.type == 6 && field.width == 4 && field.offset + 4ull <= target.bytes.size())
            addresses.insert(value_at(target.bytes, field.offset));
    if (addresses.empty()) return;
    std::map<std::string_view, std::optional<std::size_t>> sections; // No value: two sections have the name.
    std::map<std::pair<std::size_t, std::uint32_t>, std::vector<UnnamedMatch>> found;
    for (const auto& field : base.references) {
        detail::task_checkpoint(control);
        if (!field.coff_section_target || field.type != 6 || field.width != 4 || field.addend < 0) continue;
        if (sections.empty())
            for (const auto& symbol : object.symbols())
                if (symbol.section_symbol && symbol.section)
                    if (const auto [at, added] = sections.try_emplace(symbol.name, *symbol.section); !added && at->second != *symbol.section)
                        at->second.reset();
        const auto section = sections.find(field.target_name);
        if (section == sections.end() || !section->second || field.addend > 0xffffffff) continue;
        const auto key = std::pair{*section->second, static_cast<std::uint32_t>(field.addend)};
        auto known = found.find(key);
        if (known == found.end()) {
            known = found.emplace(key, std::vector<UnnamedMatch>{}).first;
            if (const auto item = item_at(object, key.first, key.second))
                for (const auto address : addresses) {
                    if (address < image.image_base() || !image.file_offset(Rva{static_cast<std::uint32_t>(address - image.image_base())}, item->size)) continue;
                    // An operand can read further than the item, as 4 bytes at a short text.
                    auto length = std::min<std::size_t>(item->bytes.size(), std::max<std::size_t>(item->size, 16));
                    const auto rva = Rva{static_cast<std::uint32_t>(address - image.image_base())};
                    while (length > item->size && !image.file_offset(rva, length)) --length;
                    const auto original = image.read(rva, length);
                    const auto same = static_cast<std::size_t>(std::ranges::mismatch(original, item->bytes.first(length)).in1 - original.begin());
                    const auto text = text_size(item->bytes);
                    if (same >= item->size || (text && same >= text))
                        known->second.push_back({0, item->section, item->offset, static_cast<std::uint32_t>(same), address, same < item->size});
                }
        }
        for (auto match : known->second) {
            match.base_field = field.offset;
            target.unnamed_matches.push_back(match);
        }
    }
    std::ranges::sort(target.unnamed_matches);
}

std::set<std::pair<std::uint32_t, std::uint32_t>> disordered_items(std::vector<UnnamedMatch> matches)
{
    std::set<std::pair<std::uint32_t, std::uint32_t>> out;
    const auto place = [](const UnnamedMatch& m) { return std::tuple(m.section, m.offset, m.address); };
    std::ranges::sort(matches, {}, place);
    matches.erase(std::ranges::unique(matches, {}, place).begin(), matches.end());
    // Against everything before it in its section, and then everything after it.
    const auto check = [&](auto first, auto last, auto before) {
        std::optional<UnnamedMatch> bound, pending;
        for (auto at = first; at != last; ++at) {
            if (pending && pending->section != at->section) { bound.reset(); pending.reset(); }
            if (pending && pending->offset != at->offset) {
                if (!bound || before(bound->address, pending->address)) bound = pending;
                pending.reset();
            }
            if (pending) {
                out.emplace(at->section, at->offset); // At two addresses.
                if (before(pending->address, at->address)) pending = *at;
            } else pending = *at;
            if (bound && !before(bound->address, at->address)) out.emplace(at->section, at->offset);
        }
    };
    check(matches.begin(), matches.end(), [](auto a, auto b) { return a < b; });
    check(matches.rbegin(), matches.rend(), [](auto a, auto b) { return a > b; });
    return out;
}
} // namespace diffzilla::diff
