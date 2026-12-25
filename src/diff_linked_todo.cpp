#include "order_runs.hpp"
#include "diff_linked_todo.hpp"
#include "compiler_fill.hpp"
#include "diff_numbered_links.hpp"
#include "diff_report_json.hpp"
#include "diff_report_project.hpp"
#include <algorithm>
#include <cstdio>
#include <map>
#include "json.hpp"
#include <set>
#include <sstream>
#include <tuple>
namespace diffzilla::diff
{
namespace
{
constexpr std::size_t group_index(LinkedTodoGroup group) { return static_cast<std::size_t>(group); }
std::string hex(std::uint64_t value)
{
    char text[32];
    std::snprintf(text, sizeof text, "0x%llx", static_cast<unsigned long long>(value));
    return text;
}
std::string signed_hex(std::int64_t value)
{
    return (value < 0 ? "-" : "+") + hex(value < 0 ? static_cast<std::uint64_t>(-value) : static_cast<std::uint64_t>(value));
}
std::string percent_text(double value)
{
    char text[32];
    std::snprintf(text, sizeof text, "%.2f%%", value);
    return text;
}
using detail::fill_byte;
std::uint32_t read_word(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n != 4; ++n)
        value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
const ImageSection* section_at(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (rva >= section.rva && rva - section.rva < std::max(section.virtual_size, section.raw_size))
            return &section;
    return nullptr;
}
std::optional<std::uint32_t> file_of(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (section.raw_size && rva >= section.rva && rva - section.rva < section.raw_size)
            return section.raw_offset + (rva - section.rva);
    return std::nullopt;
}
struct Anchor {
    std::size_t row = 0;
    std::uint32_t target = 0, base = 0, length = 0;
    std::int64_t size_change = 0;
    bool in_order = false;
};
struct Field {
    std::uint32_t rva = 0;
    std::uint16_t raw_type = 0;
    std::uint8_t width = 0;
    LinkFieldState state = LinkFieldState::Unplaced;
    std::optional<std::uint32_t> actual;
    std::string_view target_name;
};
struct Charge {
    std::uint64_t cause = 0, not_proved = 0;
    std::set<std::uint32_t> not_proved_fields;
    std::set<std::string_view> not_proved_names;
    // An import thunk that jumps through the slot of another import says which two.
    std::string import_detail;
};
using ImportKey = std::tuple<std::string, std::string, std::optional<std::uint16_t>>;
// DLL in lower case, then the name, or the ordinal when there's no name.
ImportKey import_key(const PeImportDescriptor& descriptor, const PeImportedSymbol& symbol)
{
    auto library = descriptor.library;
    for (auto& c : library)
        c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    return {std::move(library), symbol.name, symbol.name.empty() ? symbol.ordinal : std::nullopt};
}
// A name or an ordinal read from the tables, not a bound address nothing identifies.
bool known_import(const PeImportedSymbol& symbol)
{
    return symbol.kind != PeImportedSymbolKind::Unknown && (!symbol.name.empty() || symbol.ordinal);
}
// What one IAT slot imports: normal or delay, and the import.
struct SlotImport {
    std::pair<bool, ImportKey> key;
    std::string text;
};
std::string import_text(const PeImportDescriptor& descriptor, const PeImportedSymbol& symbol)
{
    auto text = escaped_import_bytes(descriptor.library) + "!";
    if (!symbol.name.empty())
        return text + escaped_import_bytes(symbol.name);
    return text + (symbol.ordinal ? "#" + std::to_string(*symbol.ordinal) : std::string("?"));
}
std::map<ImportKey, std::string> import_set(const PeImportTable& table)
{
    std::map<ImportKey, std::string> out;
    for (const auto& descriptor : table.descriptors)
        for (const auto& symbol : descriptor.symbols)
            out.emplace(import_key(descriptor, symbol), import_text(descriptor, symbol));
    return out;
}
// The order checks over only the imports both tables have, so a missing or extra import doesn't hide a
// change of order among the rest.
PeImportKindOrder shared_order(const PeImportTable& left, const PeImportTable& right, const std::map<ImportKey, std::string>& left_set,
                               const std::map<ImportKey, std::string>& right_set)
{
    struct Reading {
        // One entry for each descriptor, repeats included.
        std::vector<std::string> dlls;
        std::map<std::string, std::vector<ImportKey>> within;
        // Each import's hints, one for each time it's imported.
        std::map<ImportKey, std::vector<std::optional<std::uint16_t>>> hints;
        std::vector<std::pair<std::uint32_t, ImportKey>> slots;
    };
    const auto read = [](const PeImportTable& table, const std::map<ImportKey, std::string>& other) {
        Reading out;
        for (const auto& descriptor : table.descriptors) {
            bool shared = false;
            for (const auto& symbol : descriptor.symbols) {
                auto key = import_key(descriptor, symbol);
                if (!other.contains(key))
                    continue;
                shared = true;
                out.within[std::get<0>(key)].push_back(key);
                out.hints[key].push_back(symbol.hint);
                out.slots.emplace_back(symbol.iat_rva, std::move(key));
            }
            if (shared) {
                auto dll = descriptor.library;
                for (auto& c : dll)
                    c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
                out.dlls.push_back(std::move(dll));
            }
        }
        std::ranges::sort(out.slots);
        return out;
    };
    const auto a = read(left, right_set), b = read(right, left_set);
    PeImportKindOrder out;
    out.dll_order_equal = a.dlls == b.dlls;
    out.lookup_import_order_equal = a.within == b.within;
    bool hints = true;
    for (const auto& [key, values] : a.hints) {
        const auto at = b.hints.find(key);
        if (at == b.hints.end())
            continue;
        for (std::size_t n = 0; n < values.size() && n < at->second.size(); ++n)
            hints &= !values[n] || !at->second[n] || *values[n] == *at->second[n];
    }
    out.lookup_hint_sequence_equal = hints;
    out.physical_iat_import_order_equal = std::ranges::equal(a.slots, b.slots, {}, &std::pair<std::uint32_t, ImportKey>::second,
                                                             &std::pair<std::uint32_t, ImportKey>::second);
    return out;
}
enum class Region { None, Imports, Resources, Relocations, Debug };
struct RegionRange {
    std::uint32_t begin = 0, end = 0;
    Region region = Region::None;
};
std::vector<std::uint32_t> fixups_of(const PeImage& image, const NativeTaskControl* control)
{
    std::vector<std::uint32_t> out;
    const auto directory = image.directory(ImageDirectory::BaseRelocation);
    if (!directory.size)
        return out;
    const auto file = image.file_offset(Rva{directory.rva}, directory.size);
    if (!file)
        return out;
    const auto bytes = image.bytes().subspan(*file, directory.size);
    for (std::size_t at = 0; at + 8 <= bytes.size();) {
        detail::task_checkpoint(control);
        const auto page = read_word(bytes, at), size = read_word(bytes, at + 4);
        if (size < 8 || size % 2 || size > bytes.size() - at)
            break;
        for (std::size_t entry = 8; entry < size; entry += 2) {
            const auto value = std::to_integer<std::uint32_t>(bytes[at + entry]) |
                               (std::to_integer<std::uint32_t>(bytes[at + entry + 1]) << 8);
            if (value >> 12)
                out.push_back(page + (value & 0xfff));
        }
        at += size;
    }
    std::ranges::sort(out);
    return out;
}
// Rich, DOS stub and each debug entry read as one setting, however many fields differ.
std::string setting_of(std::string_view field)
{
    const auto starts = [&](std::string_view prefix) { return field.starts_with(prefix); };
    if (starts("Rich"))
        return "Rich header";
    if (starts("DOS.Stub"))
        return "DOS stub";
    if (starts("Debug"))
        return field.find("CodeView") != field.npos ? "CodeView identity" : "debug directory";
    if (starts("COFF.TimeDateStamp"))
        return "timestamp";
    if (field.find("LinkerVersion") != field.npos)
        return "linker version";
    if (field.find("OperatingSystemVersion") != field.npos)
        return "OS version";
    if (field.find("SubsystemVersion") != field.npos)
        return "subsystem version";
    if (field.find("ImageVersion") != field.npos)
        return "image version";
    if (field.find("CheckSum") != field.npos)
        return "checksum";
    return std::string(field);
}
bool layout_field(std::string_view field)
{
    if (field.starts_with("Directory."))
        return true;
    if (field.starts_with("Debug[") && (field.ends_with(".AddressOfRawData") || field.ends_with(".PointerToRawData")))
        return true;
    if (field.starts_with("Section[")) {
        for (const std::string_view name : {".VirtualSize", ".RVA", ".SizeOfRawData", ".PointerToRawData"})
            if (field.ends_with(name))
                return true;
        return false;
    }
    for (const std::string_view name : {"SizeOfCode", "SizeOfInitializedData", "SizeOfUninitializedData", "BaseOfCode",
                                        "BaseOfData", "SizeOfImage"})
        if (field.ends_with(name))
            return true;
    return false;
}
// Shorter stretches aren't searched for, so they don't count as possibly moved either.
constexpr std::uint32_t realign_minimum = 32;
class Walk
{
  public:
    Walk(LinkedTodoInput input, const NativeTaskControl* control)
        : in_(std::move(input)), control_(control), target_(*in_.target), base_(*in_.base), raw_(*in_.raw),
          target_bytes_(target_.bytes()), base_bytes_(base_.bytes())
    {
    }
    LinkedTodoReport run()
    {
        out_.identical = raw_.raw_file.identical;
        out_.raw_percent = raw_.raw_file.percent;
        out_.image_percent = raw_.raw_image.percent;
        out_.masked_percent = raw_.masked_file.percent;
        out_.raw_difference_bytes = raw_.raw_file.different_bytes + raw_.raw_file.target_only_bytes + raw_.raw_file.base_only_bytes;
        out_.provisional = in_.provisional;
        out_.have_symbols = !in_.rows.empty();
        out_.code_percent = in_.code_percent;
        out_.exact_percent = in_.exact_percent;
        out_.functions = in_.functions;
        out_.functions_at_100 = in_.functions_at_100;
        rows_ = std::move(in_.rows);
        charges_.resize(rows_.size());
        add_map_addresses();
        index_rows();
        index_fields();
        index_imports();
        tallied_.assign(std::max(target_bytes_.size(), base_bytes_.size()), false);
        build_regions();
        read_masks();
        plan_sections();
        check_imports();
        check_resources();
        check_relocations();
        check_headers();
        classify_sections();
        classify_rest();
        finish_rows();
        finish();
        out_.rows = std::move(rows_);
        return std::move(out_);
    }

  private:
    void checkpoint() { detail::task_checkpoint(control_); }
    // Code with no object input still has a MAP line on the rebuilt side.
    void add_map_addresses()
    {
        // Jump tables inside a function carry their place as a file offset.
        for (auto& row : rows_)
            if (!row.base_rva && row.base_file_offset)
                for (const auto& section : base_.sections())
                    if (*row.base_file_offset >= section.raw_offset && *row.base_file_offset - section.raw_offset < section.raw_size)
                        row.base_rva = section.rva + static_cast<std::uint32_t>(*row.base_file_offset - section.raw_offset);
        if (!in_.map)
            return;
        const auto symbols = in_.map->map.symbols();
        std::map<std::string_view, std::optional<std::uint32_t>> publics;
        for (std::size_t n = 0; n < symbols.size() && n < in_.map->symbols.size(); ++n) {
            if (symbols[n].local || !in_.map->symbols[n].rva)
                continue;
            const auto [at, fresh] = publics.emplace(symbols[n].name, in_.map->symbols[n].rva);
            if (!fresh && at->second != in_.map->symbols[n].rva)
                at->second.reset();
        }
        std::set<std::uint32_t> taken;
        for (const auto& row : rows_)
            if (row.base_rva)
                taken.insert(*row.base_rva);
        for (auto& row : rows_) {
            if (row.base_rva || !row.target_rva || row.kind == "padding" || bare_numbered_name(row.name))
                continue;
            const auto at = publics.find(row.name);
            if (at == publics.end() || !at->second || taken.contains(*at->second))
                continue;
            row.base_rva = at->second;
            row.base_bytes = row.target_bytes;
            taken.insert(*at->second);
        }
    }
    void index_rows()
    {
        for (std::size_t n = 0; n < rows_.size(); ++n)
            if (rows_[n].target_rva && rows_[n].target_bytes && rows_[n].kind != "padding")
                owners_.push_back(n);
        std::ranges::sort(owners_, {}, [&](std::size_t n) { return std::tuple(*rows_[n].target_rva, rows_[n].target_bytes); });
    }
    void index_fields()
    {
        if (!in_.objects)
            return;
        for (const auto& input : in_.objects->objects) {
            const auto& object = input.input.object;
            for (const auto& field : input.fields) {
                if (!field.source_rva)
                    continue;
                const auto& relocation = object.sections()[field.section].relocations[field.relocation];
                if (!relocation.raw_type || !relocation.width)
                    continue;
                fields_.push_back({*field.source_rva, static_cast<std::uint16_t>(relocation.raw_type),
                                   static_cast<std::uint8_t>(relocation.width), field.state, field.actual,
                                   object.symbols()[relocation.target].name});
            }
        }
        std::ranges::sort(fields_, {}, &Field::rva);
    }
    // An IAT slot pairs by what it imports, wherever each side's order put it.
    void index_imports()
    {
        if (!in_.imports || !in_.imports->target.layout || !in_.imports->base.layout)
            return;
        // Normal and delay slots each match within their own kind. A slot whose import can't be identified, such
        // as a bound IAT with no lookup table, isn't paired: it reads as any other address.
        const auto each = [](const PeImportLayout& layout, const auto& visit) {
            for (const bool delay : {false, true})
                for (const auto& descriptor : (delay ? layout.delay() : layout.normal()).descriptors)
                    for (const auto& symbol : descriptor.symbols)
                        if (known_import(symbol))
                            visit(delay, descriptor, symbol);
        };
        std::map<std::pair<bool, ImportKey>, std::uint32_t> base;
        // Delay slots count only for import thunks. Other addresses of them pair as any other address.
        const auto text = [](bool delay, const PeImportDescriptor& descriptor, const PeImportedSymbol& symbol) {
            return import_text(descriptor, symbol) + (delay ? " (delay-loaded)" : "");
        };
        each(*in_.imports->base.layout, [&](bool delay, const PeImportDescriptor& descriptor, const PeImportedSymbol& symbol) {
            auto key = std::pair(delay, import_key(descriptor, symbol));
            if (!delay)
                base.emplace(key, symbol.iat_rva);
            base_slot_imports_.emplace(symbol.iat_rva, SlotImport{std::move(key), text(delay, descriptor, symbol)});
        });
        each(*in_.imports->target.layout, [&](bool delay, const PeImportDescriptor& descriptor, const PeImportedSymbol& symbol) {
            auto key = std::pair(delay, import_key(descriptor, symbol));
            if (!delay) {
                const auto at = base.find(key);
                iat_slots_[symbol.iat_rva] = at == base.end() ? std::nullopt : std::optional(at->second);
            }
            target_slot_imports_.emplace(symbol.iat_rva, SlotImport{std::move(key), text(delay, descriptor, symbol)});
        });
    }
    // An import thunk, `jmp [slot]` (FF 25 and the slot's address), on both sides of a row. Its slot address
    // is right when both slots import the same thing, wherever each side's IAT put them. Relocation-stripped
    // files have no fixup to say the word is an address, so this reads the instruction instead. When both
    // slots are identified imports, that settles it before any relocation or content rule. With
    // `identity_only` nothing else does; otherwise the word reads as any other address.
    struct ThunkSlot {
        LinkedByteClass kind = LinkedByteClass::NotProved;
        std::uint32_t start = 0;
        std::string detail;
    };
    std::optional<ThunkSlot> thunk_slot(std::size_t owner, std::uint32_t x, std::uint32_t y, bool identity_only) const
    {
        const auto& row = rows_[owner];
        if (row.kind != "code" || !row.target_rva || !row.base_rva || row.target_bytes < 6 || row.base_bytes < 6)
            return std::nullopt;
        const auto offset = x - *row.target_rva;
        if (offset < 2 || offset > 5 || y - *row.base_rva != offset)
            return std::nullopt;
        const auto left = file_of(target_, *row.target_rva), right = file_of(base_, *row.base_rva);
        if (!left || !right || *left + 6 > target_bytes_.size() || *right + 6 > base_bytes_.size())
            return std::nullopt;
        if (target_bytes_[*left] != std::byte{0xff} || target_bytes_[*left + 1] != std::byte{0x25} ||
            base_bytes_[*right] != std::byte{0xff} || base_bytes_[*right + 1] != std::byte{0x25})
            return std::nullopt;
        ThunkSlot out;
        out.start = *row.base_rva + 2;
        const std::uint64_t slot = read_word(target_bytes_, *left + 2), other = read_word(base_bytes_, *right + 2);
        if (slot >= target_.image_base() && other >= base_.image_base()) {
            const auto from = static_cast<std::uint32_t>(slot - target_.image_base());
            const auto to = static_cast<std::uint32_t>(other - base_.image_base());
            // Each slot's own import, so a function imported through two slots pairs through either.
            const auto original = target_slot_imports_.find(from), rebuilt = base_slot_imports_.find(to);
            if (original != target_slot_imports_.end() && rebuilt != base_slot_imports_.end()) {
                if (original->second.key == rebuilt->second.key) {
                    out.kind = LinkedByteClass::MovedAddress;
                    return out;
                }
                out.kind = LinkedByteClass::Cause;
                out.detail = "original jumps through " + original->second.text + ", rebuilt through " + rebuilt->second.text;
                return out;
            }
        }
        if (identity_only)
            return std::nullopt;
        out.kind = addresses_pair(slot, other);
        return out;
    }
    bool same_content(std::uint32_t from, std::uint32_t to) const
    {
        const auto left = file_of(target_, from), right = file_of(base_, to);
        if (!left || !right)
            return false;
        // An import thunk: jmp through the slot that imports the same thing.
        if (*left + 6 <= target_bytes_.size() && *right + 6 <= base_bytes_.size() && target_bytes_[*left] == std::byte{0xff} &&
            target_bytes_[*left + 1] == std::byte{0x25} && base_bytes_[*right] == std::byte{0xff} && base_bytes_[*right + 1] == std::byte{0x25}) {
            const auto slot = read_word(target_bytes_, *left + 2), other = read_word(base_bytes_, *right + 2);
            if (slot >= target_.image_base() && other >= base_.image_base()) {
                const auto mapped = map_address(slot - target_.image_base());
                return mapped && *mapped == other - base_.image_base();
            }
        }
        std::size_t size = 32;
        if (const auto owner = owner_at(from))
            size = std::min<std::uint64_t>(size, *rows_[*owner].target_rva + rows_[*owner].target_bytes - from);
        size = std::min({size, target_bytes_.size() - *left, base_bytes_.size() - *right});
        std::size_t equal = 0;
        bool content = false;
        for (std::size_t n = 0; n < size; ++n) {
            equal += target_bytes_[*left + n] == base_bytes_[*right + n];
            content = content || target_bytes_[*left + n] != std::byte{0};
        }
        // Whole, or with room for the addresses inside a body of code.
        return content && size >= 4 && (equal == size || (size >= 24 && equal * 4 >= size * 3));
    }
    // A longer rebuilt function runs over the padding after its original.
    std::optional<std::size_t> overrun_of(std::uint32_t rva, std::uint32_t base) const
    {
        auto at = std::ranges::upper_bound(owners_, rva, {}, [&](std::size_t n) { return *rows_[n].target_rva; });
        if (at == owners_.begin())
            return std::nullopt;
        const auto& row = rows_[*(at - 1)];
        if (row.base_rva && base >= *row.base_rva && base - *row.base_rva < row.base_bytes)
            return *(at - 1);
        return std::nullopt;
    }
    bool held_by_pair(std::uint32_t rva) const
    {
        if (iat_slots_.contains(rva & ~3u))
            return true;
        for (const auto& section : out_.sections) {
            if (!section.paired || rva < section.target_rva || rva - section.target_rva >= section.target_size)
                continue;
            auto at = std::ranges::upper_bound(section.pieces, rva, {}, &LinkedTodoPiece::target_rva);
            while (at != section.pieces.begin()) {
                --at;
                if (rva - at->target_rva < at->target_size)
                    return at->row.has_value();
                if (at->target_size)
                    break;
            }
        }
        return false;
    }
    std::optional<std::uint32_t> map_address(std::uint32_t rva) const
    {
        const auto slot = iat_slots_.lower_bound(rva & ~3u);
        if (slot != iat_slots_.end() && slot->first == (rva & ~3u))
            return slot->second ? std::optional(*slot->second + (rva & 3u)) : std::nullopt;
        return map_rva(rva);
    }
    const Field* field_at(std::uint32_t rva) const
    {
        auto at = std::ranges::upper_bound(fields_, rva, {}, &Field::rva);
        if (at == fields_.begin())
            return nullptr;
        --at;
        return rva - at->rva < at->width ? &*at : nullptr;
    }
    void build_regions()
    {
        const auto add = [&](DataDirectory directory, Region region) {
            if (directory.size)
                regions_.push_back({directory.rva, directory.rva + directory.size, region});
        };
        add(target_.directory(ImageDirectory::BaseRelocation), Region::Relocations);
        add(target_.directory(static_cast<ImageDirectory>(2)), Region::Resources);
        add(target_.directory(static_cast<ImageDirectory>(6)), Region::Debug);
        add(target_.directory(ImageDirectory::Import), Region::Imports);
        add(target_.directory(ImageDirectory::ImportAddressTable), Region::Imports);
        for (const auto& section : target_.sections())
            if (section.name == ".idata")
                regions_.push_back({section.rva, section.rva + std::max(section.raw_size, section.virtual_size), Region::Imports});
            else if (section.name == ".rsrc")
                regions_.push_back({section.rva, section.rva + std::max(section.raw_size, section.virtual_size), Region::Resources});
            else if (section.name == ".reloc")
                regions_.push_back({section.rva, section.rva + std::max(section.raw_size, section.virtual_size), Region::Relocations});
    }
    Region region_at(std::uint32_t rva) const
    {
        for (const auto& region : regions_)
            if (rva >= region.begin && rva < region.end)
                return region.region;
        return Region::None;
    }
    void read_masks()
    {
        if (!raw_.masks_enabled)
            return;
        masks_ = raw_.target_masks.file_spans;
        for (const auto& span : raw_.base_masks.file_spans)
            masks_.push_back(span);
        std::ranges::sort(masks_, {}, &MaskSpan::offset);
    }
    bool masked(std::uint64_t offset) const
    {
        auto at = std::ranges::upper_bound(masks_, offset, {}, &MaskSpan::offset);
        for (std::size_t back = 0; at != masks_.begin() && back != 4; ++back) {
            --at;
            if (offset - at->offset < at->size)
                return true;
        }
        return false;
    }
    std::size_t add_item(LinkedTodoGroup group, LinkedTodoKind kind, std::string name)
    {
        LinkedTodoItem item;
        item.group = group;
        item.kind = kind;
        item.name = std::move(name);
        out_.items.push_back(std::move(item));
        return out_.items.size() - 1;
    }
    std::size_t add_row_item(LinkedTodoGroup group, LinkedTodoKind kind, std::size_t row)
    {
        const auto at = add_item(group, kind, rows_[row].name);
        auto& item = out_.items[at];
        item.where = rows_[row].unit;
        item.row_id = rows_[row].id;
        item.input = rows_[row].input;
        item.target_rva = rows_[row].target_rva;
        item.base_rva = rows_[row].base_rva;
        item.strict = rows_[row].strict;
        item.own = rows_[row].own;
        item.code = rows_[row].kind == "code";
        if (item.target_rva)
            if (const auto* section = section_at(target_, *item.target_rva))
                item.section = section->name;
        return at;
    }
    // Sections pair by name and then by occurrence.
    void plan_sections()
    {
        std::map<std::string, std::vector<const ImageSection*>> by_name;
        for (const auto& section : base_.sections())
            by_name[section.name].push_back(&section);
        std::map<std::string, std::size_t> seen;
        std::set<const ImageSection*> used;
        for (const auto& section : target_.sections()) {
            const auto& candidates = by_name[section.name];
            const auto occurrence = seen[section.name]++;
            const ImageSection* other = occurrence < candidates.size() ? candidates[occurrence] : nullptr;
            if (other)
                used.insert(other);
            plan_section(section, other);
        }
        for (const auto& section : base_.sections())
            if (!used.contains(&section)) {
                LinkedTodoSection plan;
                plan.name = section.name;
                plan.paired = false;
                plan.base_rva = section.rva;
                plan.base_size = std::max(section.virtual_size, section.raw_size);
                out_.sections.push_back(std::move(plan));
                const auto at = add_item(LinkedTodoGroup::Moves, LinkedTodoKind::ExtraOrNotMapped, section.name);
                out_.items[at].section = section.name;
                out_.items[at].base_rva = section.rva;
                out_.items[at].change = signed_hex(std::int64_t{std::max(section.virtual_size, section.raw_size)});
                out_.items[at].detail = "section only in the rebuilt file";
            }
    }
    void plan_section(const ImageSection& target, const ImageSection* base)
    {
        checkpoint();
        LinkedTodoSection plan;
        plan.name = target.name;
        plan.target_rva = target.rva;
        plan.target_size = std::max(target.virtual_size, target.raw_size);
        plan.paired = base != nullptr;
        if (!base) {
            LinkedTodoPiece piece;
            piece.target_rva = target.rva;
            piece.target_size = plan.target_size;
            piece.kind = LinkedTodoPieceKind::Tail;
            plan.pieces.push_back(piece);
            out_.sections.push_back(std::move(plan));
            const auto at = add_item(LinkedTodoGroup::Moves, LinkedTodoKind::Missing, target.name);
            out_.items[at].section = target.name;
            out_.items[at].target_rva = target.rva;
            out_.items[at].change = signed_hex(-std::int64_t{plan.target_size});
            out_.items[at].detail = "section only in the original";
            section_tail_items_[plan.target_rva] = at;
            return;
        }
        plan.base_rva = base->rva;
        plan.base_size = std::max(base->virtual_size, base->raw_size);
        const auto target_end = plan.target_rva + plan.target_size, base_end = plan.base_rva + plan.base_size;
        // Rows with an address on both sides, unless the name is a compiler's number that only
        // paired by coincidence: those ride along. What links paired stands where it stands.
        std::vector<Anchor> anchors, wrong_section;
        std::map<std::uint32_t, std::size_t> by_start;
        for (std::size_t n = 0; n < rows_.size(); ++n) {
            const auto& row = rows_[n];
            if (!row.target_rva || !row.base_rva || row.kind == "padding" || (bare_numbered_name(row.name) && !row.linked) ||
                *row.target_rva < plan.target_rva || *row.target_rva >= target_end)
                continue;
            const auto [at, fresh] = by_start.emplace(*row.target_rva, n);
            if (!fresh) {
                if (rows_[at->second].target_bytes < row.target_bytes)
                    at->second = n;
            }
        }
        for (const auto& [start, n] : by_start) {
            const auto& row = rows_[n];
            Anchor anchor;
            anchor.row = n;
            anchor.target = *row.target_rva;
            anchor.base = *row.base_rva;
            anchor.length = static_cast<std::uint32_t>(std::min(row.target_bytes, row.base_bytes));
            anchor.size_change = static_cast<std::int64_t>(row.base_bytes + row.padding) - static_cast<std::int64_t>(row.target_bytes);
            if (*row.base_rva >= plan.base_rva && *row.base_rva < base_end)
                anchors.push_back(anchor);
            else
                wrong_section.push_back(anchor);
        }
        std::vector<std::uint64_t> order_keys;order_keys.reserve(anchors.size());
        for(const auto& anchor:anchors)order_keys.push_back(anchor.base);
        const auto ordered=longest_increasing_run(order_keys,nullptr,[&]{checkpoint();});
        for(std::size_t n=0;n<anchors.size();++n)anchors[n].in_order=ordered[n];
        // Base-only rows in this section, and everything's starts on each side.
        std::vector<std::size_t> base_only, target_only;
        for (std::size_t n = 0; n < rows_.size(); ++n) {
            const auto& row = rows_[n];
            if (row.kind == "padding" || bare_numbered_name(row.name))
                continue;
            if (row.target_rva && !row.base_rva && row.target_bytes && *row.target_rva >= plan.target_rva && *row.target_rva < target_end)
                target_only.push_back(n);
            if (row.base_rva && !row.target_rva && row.base_bytes && *row.base_rva >= plan.base_rva && *row.base_rva < base_end)
                base_only.push_back(n);
        }
        // Folded code: another name for a place an anchor already holds isn't missing.
        std::erase_if(target_only, [&](std::size_t n) {
            const auto start = *rows_[n].target_rva;
            auto at = std::ranges::upper_bound(anchors, start, {}, &Anchor::target);
            return at != anchors.begin() && start - (at - 1)->target < std::max<std::uint32_t>(1, (at - 1)->length);
        });
        std::ranges::sort(target_only, {}, [&](std::size_t n) { return *rows_[n].target_rva; });
        std::ranges::sort(base_only, {}, [&](std::size_t n) { return *rows_[n].base_rva; });
        // Cap each anchor to what it can hold before the next one starts, on both sides.
        std::vector<std::uint32_t> base_starts;
        for (const auto& anchor : anchors)
            base_starts.push_back(anchor.base);
        std::ranges::sort(base_starts);
        for (std::size_t n = 0; n < anchors.size(); ++n) {
            auto& anchor = anchors[n];
            auto length = std::uint64_t{anchor.length};
            if (n + 1 < anchors.size())
                length = std::min<std::uint64_t>(length, anchors[n + 1].target - anchor.target);
            const auto next = std::ranges::upper_bound(base_starts, anchor.base);
            if (next != base_starts.end())
                length = std::min<std::uint64_t>(length, *next - anchor.base);
            length = std::min<std::uint64_t>(length, std::min<std::uint64_t>(target_end - anchor.target, base_end - anchor.base));
            anchor.length = static_cast<std::uint32_t>(length);
        }
        out_of_order_items(anchors, plan.name);
        for (const auto& anchor : wrong_section) {
            LinkedTodoPiece piece;
            piece.target_rva = anchor.target;
            piece.base_rva = anchor.base;
            piece.target_size = anchor.length;
            piece.base_size = anchor.length;
            piece.kind = LinkedTodoPieceKind::Symbol;
            piece.row = anchor.row;
            plan.pieces.push_back(piece);
            const auto at = add_row_item(LinkedTodoGroup::DataDiffers, LinkedTodoKind::WrongSection, anchor.row);
            const auto* other = section_at(base_, anchor.base);
            out_.items[at].section = target.name;
            out_.items[at].detail = "in " + (other ? other->name : std::string("no section")) + ", should be " + target.name;
        }
        // Walk the in-order anchors. What's between two of them must add up.
        std::uint32_t cursor_target = plan.target_rva, cursor_base = plan.base_rva;
        std::optional<std::size_t> current;
        const auto gap = [&](std::uint32_t next_target, std::uint32_t next_base, bool last) {
            std::vector<std::pair<std::uint32_t, std::uint32_t>> target_cuts, base_cuts;
            for (const auto& anchor : wrong_section)
                if (anchor.target >= cursor_target && anchor.target < next_target)
                    target_cuts.emplace_back(anchor.target, std::min(anchor.length, next_target - anchor.target));
            for (const auto& anchor : anchors)
                if (!anchor.in_order) {
                    if (anchor.target >= cursor_target && anchor.target < next_target)
                        target_cuts.emplace_back(anchor.target, std::min(anchor.length, next_target - anchor.target));
                    if (anchor.base >= cursor_base && anchor.base < next_base)
                        base_cuts.emplace_back(anchor.base, std::min(anchor.length, next_base - anchor.base));
                }
            const auto total = [](std::uint32_t begin, std::uint32_t end, const auto& cuts) {
                std::int64_t value = std::int64_t{end} - begin;
                for (const auto& [at, size] : cuts)
                    value -= size;
                return value;
            };
            auto net = total(cursor_base, next_base, base_cuts) - total(cursor_target, next_target, target_cuts);
            // Padding goes with what moved out of here.
            bool explained = !target_cuts.empty() || !base_cuts.empty();
            if (!last && net) {
                if (current) {
                    const auto change = anchors[*current].size_change;
                    if (change && (change < 0) == (net < 0)) {
                        const auto amount = std::abs(change) <= std::abs(net) ? change : net;
                        const auto at = add_row_item(LinkedTodoGroup::Moves, LinkedTodoKind::SizeDiffers, anchors[*current].row);
                        out_.items[at].delta = amount;
                        out_.items[at].change = signed_hex(amount);
                        // The score has no opinion here, and zeros don't say if that's padding or a longer array.
                        out_.items[at].detail = rows_[anchors[*current].row].padding ? "padding or size differs" : "size differs";
                        if (rows_[anchors[*current].row].strict)
                            out_.items[at].detail += ", " + percent_text(*rows_[anchors[*current].row].strict) + " match";
                        size_items_[anchors[*current].row] = at;
                        net -= amount;
                        explained = true;
                    }
                }
                if (net < 0)
                    for (const auto n : target_only) {
                        const auto start = *rows_[n].target_rva;
                        if (start < cursor_target || start >= next_target || rows_[n].target_bytes > static_cast<std::uint64_t>(-net))
                            continue;
                        const auto at = add_row_item(LinkedTodoGroup::Moves, LinkedTodoKind::Missing, n);
                        const auto size = static_cast<std::int64_t>(rows_[n].target_bytes);
                        out_.items[at].delta = -size;
                        out_.items[at].change = signed_hex(-size);
                        out_.items[at].detail = "missing";
                        out_.items[at].bytes = rows_[n].target_bytes;
                        target_cuts.emplace_back(start, static_cast<std::uint32_t>(size));
                        LinkedTodoPiece piece;
                        piece.target_rva = start;
                        piece.target_size = static_cast<std::uint32_t>(size);
                        piece.base_rva = cursor_base;
                        piece.kind = LinkedTodoPieceKind::Missing;
                        piece.row = n;
                        plan.pieces.push_back(piece);
                        missing_items_[start] = at;
                        net += size;
                        explained = true;
                        if (!net)
                            break;
                    }
                if (net > 0)
                    for (const auto n : base_only) {
                        const auto start = *rows_[n].base_rva;
                        if (start < cursor_base || start >= next_base || rows_[n].base_bytes > static_cast<std::uint64_t>(net))
                            continue;
                        const auto at = add_row_item(LinkedTodoGroup::Moves, LinkedTodoKind::ExtraOrNotMapped, n);
                        const auto size = static_cast<std::int64_t>(rows_[n].base_bytes);
                        out_.items[at].delta = size;
                        out_.items[at].change = signed_hex(size);
                        out_.items[at].detail = "extra, or not mapped";
                        out_.items[at].bytes = rows_[n].base_bytes;
                        out_.items[at].section = plan.name;
                        base_cuts.emplace_back(start, static_cast<std::uint32_t>(size));
                        LinkedTodoPiece piece;
                        piece.target_rva = cursor_target;
                        piece.base_rva = start;
                        piece.base_size = static_cast<std::uint32_t>(size);
                        piece.kind = LinkedTodoPieceKind::Extra;
                        piece.row = n;
                        plan.pieces.push_back(piece);
                        net -= size;
                        explained = true;
                        if (!net)
                            break;
                    }
            }
            std::optional<std::size_t> gap_item;
            // A size change's leftover smaller than alignment rounds into the same cause. A stretch no symbol
            // owns may only have moved, as a runtime does, and realign_by_content looks for where it went.
            const auto stretch = next_target - cursor_target;
            const bool unowned = stretch >= realign_minimum && !any_owner(cursor_target, stretch);
            if (!last && net && !(explained && std::abs(net) < 16) && !unowned) {
                const auto at = add_item(LinkedTodoGroup::Moves, LinkedTodoKind::GapChanged,
                                         current ? "after " + rows_[anchors[*current].row].name : "start of " + plan.name);
                out_.items[at].where = current ? rows_[anchors[*current].row].unit : std::string{};
                out_.items[at].section = plan.name;
                out_.items[at].target_rva = cursor_target;
                out_.items[at].base_rva = cursor_base;
                out_.items[at].delta = net;
                out_.items[at].change = signed_hex(net);
                out_.items[at].detail = "gap changed: no symbol explains it";
                out_.items[at].own = current ? rows_[anchors[*current].row].own : true;
                gap_item = at;
            }
            // What's left pairs up in order, around the cuts.
            const auto spans = [](std::uint32_t begin, std::uint32_t end, auto cuts) {
                std::ranges::sort(cuts);
                std::vector<std::pair<std::uint32_t, std::uint32_t>> out;
                auto at = begin;
                for (const auto& [start, size] : cuts) {
                    if (start > at)
                        out.emplace_back(at, start);
                    at = std::max(at, start + size);
                }
                if (at < end)
                    out.emplace_back(at, end);
                return out;
            };
            const auto left = spans(cursor_target, next_target, target_cuts);
            const auto right = spans(cursor_base, next_base, base_cuts);
            std::size_t l = 0, r = 0;
            auto la = left.empty() ? 0 : left[0].first, ra = right.empty() ? 0 : right[0].first;
            while (l < left.size() && r < right.size()) {
                const auto size = std::min(left[l].second - la, right[r].second - ra);
                LinkedTodoPiece piece;
                piece.target_rva = la;
                piece.base_rva = ra;
                piece.target_size = piece.base_size = size;
                plan.pieces.push_back(piece);
                la += size;
                ra += size;
                if (la == left[l].second && ++l < left.size())
                    la = left[l].first;
                if (ra == right[r].second && ++r < right.size())
                    ra = right[r].first;
            }
            for (; l < left.size(); ++l) {
                LinkedTodoPiece piece;
                piece.target_rva = la;
                piece.target_size = left[l].second - la;
                piece.base_rva = next_base;
                piece.kind = LinkedTodoPieceKind::Tail;
                plan.pieces.push_back(piece);
                if (gap_item)
                    tail_items_[la] = *gap_item;
                if (l + 1 < left.size())
                    la = left[l + 1].first;
            }
            for (; r < right.size(); ++r) {
                LinkedTodoPiece piece;
                piece.target_rva = next_target;
                piece.base_rva = ra;
                piece.base_size = right[r].second - ra;
                piece.kind = LinkedTodoPieceKind::Tail;
                plan.pieces.push_back(piece);
                if (r + 1 < right.size())
                    ra = right[r + 1].first;
            }
        };
        for (std::size_t n = 0; n < anchors.size(); ++n) {
            const auto& anchor = anchors[n];
            if (!anchor.in_order) {
                LinkedTodoPiece piece;
                piece.target_rva = anchor.target;
                piece.base_rva = anchor.base;
                piece.target_size = piece.base_size = anchor.length;
                piece.kind = LinkedTodoPieceKind::Symbol;
                piece.row = anchor.row;
                plan.pieces.push_back(piece);
                continue;
            }
            gap(anchor.target, anchor.base, false);
            LinkedTodoPiece piece;
            piece.target_rva = anchor.target;
            piece.base_rva = anchor.base;
            piece.target_size = piece.base_size = anchor.length;
            piece.kind = LinkedTodoPieceKind::Symbol;
            piece.row = anchor.row;
            plan.pieces.push_back(piece);
            cursor_target = anchor.target + anchor.length;
            cursor_base = anchor.base + anchor.length;
            current = n;
            if (rows_[anchor.row].kind == "code" && anchor.base != anchor.target)
                ++out_.shifted_functions;
            else if (anchor.base != anchor.target)
                ++out_.shifted_data;
        }
        gap(target_end, base_end, true);
        std::ranges::stable_sort(plan.pieces, {}, &LinkedTodoPiece::target_rva);
        realign_by_content(plan, target, *base);
        plan.positional = anchors.empty();
        out_.sections.push_back(std::move(plan));
    }
    // Stretches with no symbols on the original's side, such as an unmapped runtime, have nothing to
    // pair through. Find where their bytes went, so what's equal reads as equal and addresses into them pair.
    void realign_by_content(LinkedTodoSection& plan, const ImageSection& target, const ImageSection& base)
    {
        if (!target.raw_size || !base.raw_size || region_at(target.rva) != Region::None || target.raw_offset >= target_bytes_.size() ||
            base.raw_offset >= base_bytes_.size())
            return;
        const auto left = target_bytes_.subspan(target.raw_offset, std::min<std::size_t>(target.raw_size, target_bytes_.size() - target.raw_offset));
        const auto right = base_bytes_.subspan(base.raw_offset, std::min<std::size_t>(base.raw_size, base_bytes_.size() - base.raw_offset));
        constexpr std::size_t window = 16;
        std::size_t searches = 0;
        const auto match = [&](std::size_t at, std::size_t end, std::int64_t offset) {
            // Relocated fields differ inside an otherwise equal run, so short differences don't end it.
            std::size_t n = at;
            while (n < end) {
                const auto other = static_cast<std::int64_t>(n) + offset;
                if (other < 0 || static_cast<std::size_t>(other) >= right.size())
                    break;
                if (left[n] == right[static_cast<std::size_t>(other)]) {
                    ++n;
                    continue;
                }
                std::size_t skip = 1;
                bool resumes = false;
                for (; skip <= 8 && !resumes; ++skip) {
                    std::size_t same = 0;
                    while (same < 8 && n + skip + same < end &&
                           static_cast<std::size_t>(other) + skip + same < right.size() &&
                           left[n + skip + same] == right[static_cast<std::size_t>(other) + skip + same])
                        ++same;
                    resumes = same == 8;
                    if (resumes)
                        break;
                }
                if (!resumes)
                    break;
                n += skip;
            }
            return n - at;
        };
        const auto find = [&](std::size_t at, std::size_t end) -> std::optional<std::int64_t> {
            if (end - at < window || searches++ > 4096)
                return std::nullopt;
            const auto needle = left.subspan(at, window);
            std::set<std::byte> distinct;
            for (const auto value : needle)
                if (!fill_byte(value))
                    distinct.insert(value);
            if (distinct.size() < 4)
                return std::nullopt;
            checkpoint();
            const auto first = std::search(right.begin(), right.end(), needle.begin(), needle.end());
            if (first == right.end() || std::search(first + 1, right.end(), needle.begin(), needle.end()) != right.end())
                return std::nullopt;
            return static_cast<std::int64_t>(first - right.begin()) - static_cast<std::int64_t>(at);
        };
        std::vector<LinkedTodoPiece> result;
        for (const auto& piece : plan.pieces) {
            const auto start = piece.target_rva - target.rva;
            const bool eligible = !piece.row && (piece.kind == LinkedTodoPieceKind::Gap || piece.kind == LinkedTodoPieceKind::Tail) &&
                                  piece.target_size >= realign_minimum && start < left.size() && !tail_items_.contains(piece.target_rva) &&
                                  !any_owner(piece.target_rva, piece.target_size);
            if (!eligible) {
                result.push_back(piece);
                continue;
            }
            const auto end = std::min<std::size_t>(left.size(), std::size_t{start} + piece.target_size);
            std::optional<std::int64_t> offset;
            if (piece.base_size && piece.base_rva >= base.rva)
                offset = std::int64_t{piece.base_rva} - base.rva - start;
            const auto emit = [&](std::size_t at, std::size_t size, std::optional<std::int64_t> delta) {
                LinkedTodoPiece part;
                part.target_rva = target.rva + static_cast<std::uint32_t>(at);
                part.target_size = static_cast<std::uint32_t>(size);
                if (delta) {
                    part.base_rva = static_cast<std::uint32_t>(base.rva + static_cast<std::int64_t>(at) + *delta);
                    part.base_size = part.target_size;
                }
                if (!result.empty() && !result.back().row && result.back().kind == LinkedTodoPieceKind::Gap &&
                    result.back().target_rva + result.back().target_size == part.target_rva && delta &&
                    result.back().base_size == result.back().target_size && result.back().base_rva + result.back().base_size == part.base_rva) {
                    result.back().target_size += part.target_size;
                    result.back().base_size += part.base_size;
                    return;
                }
                result.push_back(part);
            };
            auto at = static_cast<std::size_t>(start);
            // Bytes that matched nothing so far, such as a prologue reading a global, go with what comes next.
            std::optional<std::size_t> unsure;
            const auto settle = [&](std::optional<std::int64_t> delta) {
                if (!unsure)
                    return;
                const auto fits = delta && static_cast<std::int64_t>(*unsure) + *delta >= 0 && static_cast<std::int64_t>(at) + *delta <= static_cast<std::int64_t>(right.size());
                emit(*unsure, at - *unsure, fits ? delta : std::nullopt);
                unsure.reset();
            };
            while (at < end) {
                const auto run = offset ? match(at, end, *offset) : 0;
                if (run >= window || (run && at + run == end)) {
                    settle(offset);
                    emit(at, run, offset);
                    at += run;
                    continue;
                }
                if (const auto found = find(at, end); found && found != offset) {
                    offset = found;
                    settle(offset);
                    continue;
                }
                if (!unsure)
                    unsure = at;
                at += std::min<std::size_t>(8, end - at);
            }
            settle(offset);
            // Past the file-backed part: reserved storage keeps its place.
            if (std::size_t{start} + piece.target_size > end) {
                auto rest = piece;
                rest.target_rva = target.rva + static_cast<std::uint32_t>(end);
                rest.target_size = static_cast<std::uint32_t>(std::size_t{start} + piece.target_size - end);
                if (rest.base_size)
                    rest.base_rva = piece.base_rva + static_cast<std::uint32_t>(end - start);
                rest.base_size = piece.base_size > end - start ? piece.base_size - static_cast<std::uint32_t>(end - start) : 0;
                result.push_back(rest);
            }
        }
        plan.pieces = std::move(result);
    }
    bool any_owner(std::uint32_t rva, std::uint32_t size) const
    {
        const auto at = std::ranges::lower_bound(owners_, rva, {}, [&](std::size_t n) { return *rows_[n].target_rva; });
        return at != owners_.end() && *rows_[*at].target_rva - rva < size;
    }
    void out_of_order_items(const std::vector<Anchor>& anchors, const std::string& section)
    {
        const auto runs=displaced_runs(anchors.size(),[&](auto n){return anchors[n].in_order;},
            [&](auto a,auto b){return rows_[anchors[a].row].unit==rows_[anchors[b].row].unit;});
        for (const auto& run:runs) {
            const auto n=run.begin,end=run.end;
            const auto at = add_row_item(LinkedTodoGroup::Moves, LinkedTodoKind::OutOfOrder, anchors[n].row);
            auto& item = out_.items[at];
            item.section = section;
            item.delta = std::int64_t{anchors[n].base} - anchors[n].target;
            item.change = signed_hex(item.delta);
            std::string before;
            if(run.before<anchors.size()) {
                const auto& row=rows_[anchors[run.before].row];before=row.unit.empty()?row.name:row.unit;
            }
            if (end - n > 1) {
                item.name = rows_[anchors[n].row].unit.empty() ? rows_[anchors[n].row].name : rows_[anchors[n].row].unit;
                item.where = section;
                item.detail = "out of order, " + std::to_string(end - n) + " symbols";
            } else
                item.detail = "out of order";
            if (!before.empty())
                item.detail += ": should come before " + before;
        }
    }
    std::optional<std::uint32_t> map_rva(std::uint32_t rva) const
    {
        for (const auto& section : out_.sections) {
            if (!section.paired || rva < section.target_rva || rva - section.target_rva >= section.target_size)
                continue;
            auto at = std::ranges::upper_bound(section.pieces, rva, {}, &LinkedTodoPiece::target_rva);
            while (at != section.pieces.begin()) {
                --at;
                if (rva - at->target_rva < at->target_size) {
                    const auto offset = rva - at->target_rva;
                    return offset < at->base_size ? std::optional(at->base_rva + offset) : std::nullopt;
                }
                if (at->target_size)
                    break;
            }
            return std::nullopt;
        }
        return std::nullopt;
    }
    void check_imports()
    {
        if (!in_.imports)
            return;
        const auto item = [&](std::string name, std::string detail) {
            const auto at = add_item(LinkedTodoGroup::Imports, LinkedTodoKind::Imports, std::move(name));
            out_.items[at].detail = std::move(detail);
            if (!imports_item_)
                imports_item_ = at;
        };
        // Imports on one side only, listed as DLL!name. Order only means something when both import the same set.
        const auto sets_differ = [&](bool delay) -> std::optional<PeImportKindOrder> {
            const auto& target = in_.imports->target.layout, &base = in_.imports->base.layout;
            if (!target || !base)
                return std::nullopt;
            const auto& left_table = delay ? target->delay() : target->normal();
            const auto& right_table = delay ? base->delay() : base->normal();
            // A table read only in part, or with imports it can't identify, can't say what's missing.
            const auto readable = [](const PeImportTable& table) {
                return (table.state == PeImportState::Complete || table.state == PeImportState::NotPresent) && table.identities_complete;
            };
            if (!readable(left_table) || !readable(right_table))
                return std::nullopt;
            const auto left = import_set(left_table), right = import_set(right_table);
            const auto list = [&](const std::map<ImportKey, std::string>& from, const std::map<ImportKey, std::string>& other,
                                  std::string name, std::string_view side) {
                std::vector<std::string_view> only;
                for (const auto& [key, text] : from)
                    if (!other.contains(key))
                        only.push_back(text);
                if (only.empty())
                    return false;
                constexpr std::size_t shown = 8;
                std::string detail = std::to_string(only.size()) + " only in the " + std::string(side) + ": ";
                for (std::size_t n = 0; n < only.size() && n < shown; ++n)
                    detail += (n ? ", " : "") + std::string(only[n]);
                if (only.size() > shown)
                    detail += ", and " + std::to_string(only.size() - shown) + " more";
                item(std::move(name), std::move(detail));
                return true;
            };
            const bool missing = list(left, right, delay ? "missing delay imports" : "missing imports", "original");
            const bool extra = list(right, left, delay ? "extra delay imports" : "extra imports", "rebuilt file");
            // With different sets, the whole-table order always differs. Order is then compared over the
            // imports both files have.
            return missing || extra ? std::optional(shared_order(left_table, right_table, left, right)) : std::nullopt;
        };
        const auto normal_shared = sets_differ(false), delay_shared = sets_differ(true);
        const auto kind = [&](const PeImportKindOrder& value, const std::string& prefix, bool shared) {
            const std::string among = shared ? ", among the imports both files have" : "";
            if (value.dll_order_equal == false)
                item(prefix + "descriptor order", "DLLs listed in a different order" + among);
            if (value.lookup_import_order_equal == false)
                item(prefix + "import order", "names within a DLL in a different order" + among);
            if (value.lookup_hint_sequence_equal == false && value.lookup_import_order_equal != false)
                item(prefix + "hints", "hint values differ" + among);
            if (value.physical_iat_import_order_equal == false && value.lookup_import_order_equal != false)
                item(prefix + "IAT order", "slots in a different order" + among);
        };
        const auto order = in_.imports->order;
        if (normal_shared || order)
            kind(normal_shared ? *normal_shared : order->normal, "", normal_shared.has_value());
        if (delay_shared || order)
            kind(delay_shared ? *delay_shared : order->delay, "delay ", delay_shared.has_value());
        if (!order)
            return;
        if (order->bound.dll_order_equal == false || order->bound.forwarder_order_equal == false)
            item("bound imports", "bound table differs");
    }
    void check_resources()
    {
        if (!in_.resources || !in_.resources->comparison)
            return;
        const auto& comparison = *in_.resources->comparison;
        const auto item = [&](std::string name, std::string detail, bool setting = false) {
            const auto at = add_item(setting ? LinkedTodoGroup::LinkSettings : LinkedTodoGroup::DataDiffers,
                                     setting ? LinkedTodoKind::LinkSetting : LinkedTodoKind::Resources, std::move(name));
            out_.items[at].detail = std::move(detail);
            out_.items[at].section = ".rsrc";
            if (!resources_item_ || !setting)
                resources_item_ = at;
        };
        if (comparison.timestamps_equal == false)
            item("resource timestamps", "directory timestamps differ", true);
        if (comparison.resource_set_equal == false)
            item("resources", "different resources");
        if (comparison.different_payloads.value_or(0))
            item("resource contents", std::to_string(*comparison.different_payloads) + " resources differ");
        if (comparison.tree_order_equal == false)
            item("resource order", "directory order differs");
        if (comparison.codepages_equal == false)
            item("resource code pages", "code pages differ");
    }
    // Fixups are compared as the addresses they patch, through the symbol pairs. A count per page would
    // differ on every page after a shift.
    void check_relocations()
    {
        const auto left = fixups_of(target_, control_), right = fixups_of(base_, control_);
        target_fixups_.assign(left.begin(), left.end());
        base_fixups_.assign(right.begin(), right.end());
        if (left.empty() && right.empty())
            return;
        std::vector<std::uint32_t> mapped;
        std::size_t unmapped = 0;
        mapped.reserve(left.size());
        for (const auto rva : left) {
            checkpoint();
            if (const auto base = map_rva(rva))
                mapped.push_back(*base);
            else
                ++unmapped;
        }
        std::ranges::sort(mapped);
        std::vector<std::uint32_t> missing, extra;
        std::ranges::set_difference(mapped, right, std::back_inserter(missing));
        std::ranges::set_difference(right, mapped, std::back_inserter(extra));
        if (missing.empty() && extra.empty() && !unmapped)
            return;
        const auto at = add_item(LinkedTodoGroup::DataDiffers, LinkedTodoKind::RelocationTable, "relocation table");
        std::ostringstream text;
        text << (missing.size() + unmapped) << " fixups missing, " << extra.size() << " extra";
        if (!extra.empty())
            text << ", first extra at " << hex(std::uint64_t{base_.image_base()} + extra.front());
        else if (!missing.empty())
            text << ", first missing at " << hex(std::uint64_t{base_.image_base()} + missing.front());
        out_.items[at].detail = text.str();
        out_.items[at].section = ".reloc";
        relocations_item_ = at;
    }
    void check_headers()
    {
        std::map<std::string, std::size_t> settings;
        const auto field = [&](const LinkedHeaderDifference& row) {
            checkpoint();
            if (row.field.starts_with("Relocation") || row.field.starts_with("Overlay"))
                return;
            const auto value = [&](const std::optional<std::uint64_t>& side) { return side ? hex(*side) : std::string("none"); };
            bool is_masked = false;
            if (row.target_offset)
                for (std::size_t n = 0; n < row.width; ++n)
                    is_masked = is_masked || masked(*row.target_offset + n);
            std::optional<std::size_t> item;
            auto kind = LinkedByteClass::FollowsLayout;
            if (is_masked) {
                out_.masked_names.push_back(setting_of(row.field));
                kind = LinkedByteClass::Masked;
            } else if (row.field.ends_with("AddressOfEntryPoint")) {
                const auto mapped = row.target ? map_rva(static_cast<std::uint32_t>(*row.target)) : std::nullopt;
                // An entry point that follows the pairing isn't a to-do; a wrong /ENTRY is.
                if (out_.have_symbols && mapped && row.base && *mapped == *row.base)
                    out_.entry_accounted = true;
                else {
                    item = add_item(LinkedTodoGroup::LinkSettings, LinkedTodoKind::EntryPoint, "entry point");
                    out_.items[*item].change = value(row.target) + " vs " + value(row.base);
                    out_.items[*item].detail = out_.have_symbols ? "doesn't lead to the paired symbol" : "can't be checked without symbols";
                    kind = LinkedByteClass::Cause;
                }
            } else if (layout_field(row.field)) {
                if (row.field.starts_with("Section["))
                    ++out_.section_fields_accounted;
                else
                    ++out_.header_fields_accounted;
            } else if (row.field.ends_with("CheckSum") && row.target.value_or(0) && row.base.value_or(0)) {
                ++out_.header_fields_accounted;
            } else {
                const auto name = setting_of(row.field);
                const auto [at, fresh] = settings.emplace(name, out_.items.size());
                if (fresh) {
                    add_item(LinkedTodoGroup::LinkSettings, LinkedTodoKind::LinkSetting, name);
                    out_.items[at->second].change = value(row.target) + " vs " + value(row.base);
                    if (row.field.ends_with("CheckSum"))
                        out_.items[at->second].detail = "0 vs set: /RELEASE";
                }
                item = at->second;
                ++out_.items[*item].fields;
                kind = LinkedByteClass::Cause;
            }
            out_.header_fields.push_back({row.field, kind});
            if (row.target_offset)
                header_spans_.push_back({*row.target_offset, row.width, kind, item});
        };
        for (const auto& row : raw_.headers)
            field(row);
        for (const auto& row : raw_.records)
            field(row);
        std::ranges::sort(header_spans_, {}, &HeaderSpan::offset);
        std::ranges::sort(out_.masked_names);
        const auto [begin, end] = std::ranges::unique(out_.masked_names);
        out_.masked_names.erase(begin, end);
        // A section's place has to follow from the one before it.
        const auto check = [&](const PeImage& image) {
            std::uint32_t expected = 0;
            for (const auto& section : image.sections()) {
                if (expected && section.rva < expected)
                    return false;
                expected = section.rva + section.virtual_size;
            }
            return true;
        };
        if (!check(base_)) {
            const auto at = add_item(LinkedTodoGroup::Moves, LinkedTodoKind::SectionLayout, "section layout");
            out_.items[at].detail = "rebuilt sections overlap";
        }
    }
    // Counted once per byte that differs at its file offset.
    void tally(std::uint64_t offset, LinkedByteClass kind)
    {
        if (tallied_[offset])
            return;
        tallied_[offset] = true;
        ++out_.bytes[static_cast<std::size_t>(kind)];
        if (!out_.file_ranges.empty() && out_.file_ranges.back().kind == kind &&
            out_.file_ranges.back().offset + out_.file_ranges.back().size == offset)
            ++out_.file_ranges.back().size;
        else
            out_.file_ranges.push_back({offset, 1, kind});
    }
    std::optional<std::size_t> owner_at(std::uint32_t rva) const
    {
        auto at = std::ranges::upper_bound(owners_, rva, {}, [&](std::size_t n) { return *rows_[n].target_rva; });
        for (std::size_t back = 0; at != owners_.begin() && back != 8; ++back) {
            --at;
            if (rva - *rows_[*at].target_rva < rows_[*at].target_bytes)
                return *at;
        }
        return std::nullopt;
    }
    void difference(std::uint32_t rva, std::optional<std::uint32_t> base, LinkedByteClass kind, std::optional<std::size_t> item)
    {
        auto& list = out_.differences;
        if (!list.empty() && list.back().kind == kind && list.back().item == item &&
            list.back().target_rva + list.back().size == rva && list.back().base_rva.has_value() == base.has_value() &&
            (!base || *list.back().base_rva + list.back().size == *base)) {
            ++list.back().size;
            return;
        }
        list.push_back({rva, 1, base, kind, item});
    }
    // A relocated field: right if the address it holds maps to the rebuilt one.
    LinkedByteClass classify_field(std::uint32_t x, std::uint32_t y, const Field& field)
    {
        const auto back = y - field.rva;
        const auto word_target = x - back, word_base = y - back;
        const auto target_file = file_of(target_, word_target), base_file = file_of(base_, word_base);
        if (field.state != LinkFieldState::Matched && field.state != LinkFieldState::ThunkEquivalent &&
            field.state != LinkFieldState::Mismatch)
            return LinkedByteClass::NotProved;
        if (field.state == LinkFieldState::Mismatch)
            return LinkedByteClass::Cause;
        if (!target_file || !base_file || *target_file + 4 > target_bytes_.size() || *base_file + 4 > base_bytes_.size())
            return LinkedByteClass::NotProved;
        auto left = std::uint64_t{read_word(target_bytes_, *target_file)};
        auto right = std::uint64_t{read_word(base_bytes_, *base_file)};
        if (field.raw_type == 20) {
            left = (left + target_.image_base() + word_target + 4) & 0xffffffffu;
            right = (right + base_.image_base() + word_base + 4) & 0xffffffffu;
        }
        return addresses_pair(left, right);
    }
    LinkedByteClass addresses_pair(std::uint64_t left, std::uint64_t right) const
    {
        if (left < target_.image_base() || right < base_.image_base())
            return left == right ? LinkedByteClass::MovedAddress : LinkedByteClass::Cause;
        const auto from = static_cast<std::uint32_t>(left - target_.image_base());
        const auto to = static_cast<std::uint32_t>(right - base_.image_base());
        const auto mapped = map_address(from);
        if (mapped && *mapped == to)
            return LinkedByteClass::MovedAddress;
        // Into a symbol that changed: it names the paired symbol, and the change is that symbol's to-do.
        if (const auto owner = owner_at(from)) {
            const auto& row = rows_[*owner];
            if (row.base_bytes != row.target_bytes && row.base_rva && to >= *row.base_rva &&
                to - *row.base_rva < std::max(row.base_bytes, row.target_bytes))
                return LinkedByteClass::MovedAddress;
        }
        // Numbered data and unmapped places have no pair to ask, but the same bytes at both addresses
        // say it's the same thing. Reserved storage has none to compare.
        if (same_content(from, to))
            return LinkedByteClass::MovedAddress;
        // Only a paired symbol or import can say the address is wrong. Between symbols the place is a guess.
        return held_by_pair(from) ? LinkedByteClass::Cause : LinkedByteClass::NotProved;
    }
    void classify_sections()
    {
        std::size_t worked = 0;
        std::set<std::uint32_t> moved;
        for (auto& plan : out_.sections) {
            const ImageSection* section = nullptr;
            for (const auto& candidate : target_.sections())
                if (candidate.rva == plan.target_rva && plan.target_size)
                    section = &candidate;
            if (!section)
                continue;
            for (auto& piece : plan.pieces) {
                piece.first_difference = out_.differences.size();
                for (std::uint32_t n = 0; n < piece.target_size; ++n) {
                    if (!(++worked & 65535))
                        checkpoint();
                    const auto x = piece.target_rva + n;
                    if (x - section->rva >= section->raw_size)
                        break;
                    const std::uint64_t f = section->raw_offset + (x - section->rva);
                    if (f >= target_bytes_.size())
                        break;
                    const auto y = n < piece.base_size ? std::optional(piece.base_rva + n) : std::nullopt;
                    const auto g = y ? file_of(base_, *y) : std::nullopt;
                    const bool same = f >= base_bytes_.size() || target_bytes_[f] != base_bytes_[f];
                    const bool equal = g && *g < base_bytes_.size() && target_bytes_[f] == base_bytes_[*g];
                    if (!same && equal)
                        continue;
                    classify_byte(piece, x, f, y, g, same, equal, moved);
                }
                piece.difference_count = out_.differences.size() - piece.first_difference;
            }
        }
        out_.moved_addresses += moved.size();
    }
    void classify_byte(const LinkedTodoPiece& piece, std::uint32_t x, std::uint64_t f, std::optional<std::uint32_t> y,
                       std::optional<std::uint32_t> g, bool same, bool equal, std::set<std::uint32_t>& moved)
    {
        const auto record = [&](LinkedByteClass kind, std::optional<std::size_t> item) {
            if (same)
                tally(f, kind);
            if (!equal)
                difference(x, y, kind, item);
        };
        if (masked(f))
            return record(LinkedByteClass::Masked, std::nullopt);
        switch (region_at(x)) {
        case Region::Imports:
            return charge_table(imports_item_, record, equal);
        case Region::Resources:
            return charge_table(resources_item_, record, equal);
        case Region::Relocations:
            return charge_table(relocations_item_, record, equal);
        case Region::Debug:
            return record(LinkedByteClass::FollowsLayout, std::nullopt);
        case Region::None:
            break;
        }
        if (equal)
            return record(LinkedByteClass::Shifted, std::nullopt);
        if (piece.kind == LinkedTodoPieceKind::Missing) {
            const auto at = missing_items_.find(piece.target_rva);
            return record(LinkedByteClass::Cause, at == missing_items_.end() ? std::nullopt : std::optional(at->second));
        }
        const auto owner = owner_at(x);
        if (!y) {
            // Beyond the other side: the end of a gap, or of a section's fill.
            const auto at = tail_items_.find(piece.target_rva);
            if (at != tail_items_.end()) {
                out_.items[at->second].bytes += !equal;
                return record(LinkedByteClass::Cause, at->second);
            }
            if (fill_byte(target_bytes_[f]) && !owner)
                return record(LinkedByteClass::Fill, std::nullopt);
            if (owner) {
                charge_row(*owner, false, std::nullopt, {});
                return record(LinkedByteClass::Cause, std::nullopt);
            }
            return unexplained(record);
        }
        // Past a size change the two sides no longer line up, so fields can't be read in pairs.
        // The symbol's own to-do covers them.
        if (owner && rows_[*owner].base_rva && rows_[*owner].base_bytes != rows_[*owner].target_bytes && rows_[*owner].base_bytes) {
            charge_row(*owner, false, std::nullopt, {});
            return record(LinkedByteClass::Cause, std::nullopt);
        }
        // Each side's own relocated field, or a slot in both relocation tables.
        const Field* field = field_at(*y);
        // An import thunk through two identified slots: what they import decides over a fixup or content. An
        // object relocation that names another target than the linked exe stays a cause.
        if (owner) {
            if (auto thunk = thunk_slot(*owner, x, *y, true)) {
                if (!field || field->state != LinkFieldState::Mismatch)
                    return record_thunk(*owner, *thunk, record, moved);
                if (thunk->kind == LinkedByteClass::Cause && charges_[*owner].import_detail.empty())
                    charges_[*owner].import_detail = std::move(thunk->detail);
            }
        }
        bool fixup = false;
        std::uint32_t start = *y;
        if (field)
            start = field->rva;
        else
            for (std::uint32_t back = 0; back != 4 && back <= x; ++back)
                if (std::ranges::binary_search(target_fixups_, x - back) && back <= *y &&
                    std::ranges::binary_search(base_fixups_, *y - back)) {
                    fixup = true;
                    start = *y - back;
                    break;
                }
        if (field || fixup) {
            const auto at_field = field ? classify_field(x, *y, *field) : classify_fixup(x, *y, start);
            if (at_field == LinkedByteClass::MovedAddress) {
                moved.insert(start);
                return record(at_field, std::nullopt);
            }
            if (at_field == LinkedByteClass::NotProved) {
                if (owner)
                    charge_row(*owner, true, start, field ? field->target_name : std::string_view{});
                else
                    loose_not_proved(start, field);
                return record(at_field, std::nullopt);
            }
            if (owner) {
                charge_row(*owner, false, std::nullopt, {});
                return record(LinkedByteClass::Cause, std::nullopt);
            }
            return unexplained(record);
        }
        if (owner) {
            if (auto thunk = thunk_slot(*owner, x, *y, false))
                return record_thunk(*owner, *thunk, record, moved);
            // No object input means no way to see relocations in it.
            if (rows_[*owner].input.empty()) {
                charge_row(*owner, true, x & ~3u, {});
                return record(LinkedByteClass::NotProved, std::nullopt);
            }
            charge_row(*owner, false, std::nullopt, {});
            return record(LinkedByteClass::Cause, std::nullopt);
        }
        if (fill_byte(target_bytes_[f]) && (!g || (*g < base_bytes_.size() && fill_byte(base_bytes_[*g]))))
            return record(LinkedByteClass::Fill, std::nullopt);
        if (const auto overrun = overrun_of(x, *y)) {
            charge_row(*overrun, false, std::nullopt, {});
            return record(LinkedByteClass::Cause, std::nullopt);
        }
        // Padding on one side and something on the other, right after a symbol, goes with that symbol.
        if (fill_byte(target_bytes_[f])) {
            auto at = std::ranges::upper_bound(owners_, x, {}, [&](std::size_t n) { return *rows_[n].target_rva; });
            if (at != owners_.begin()) {
                const auto& row = rows_[*(at - 1)];
                if (x - *row.target_rva - row.target_bytes < 16) {
                    charge_row(*(at - 1), false, std::nullopt, {});
                    return record(LinkedByteClass::Cause, std::nullopt);
                }
            }
        }
        return unexplained(record);
    }
    template <class Record> void unexplained(const Record& record) { record(LinkedByteClass::Unexplained, std::nullopt); }
    template <class Record>
    void record_thunk(std::size_t owner, ThunkSlot& thunk, const Record& record, std::set<std::uint32_t>& moved)
    {
        if (thunk.kind == LinkedByteClass::MovedAddress) {
            moved.insert(thunk.start);
            return record(thunk.kind, std::nullopt);
        }
        if (thunk.kind == LinkedByteClass::NotProved) {
            charge_row(owner, true, thunk.start, {});
            return record(thunk.kind, std::nullopt);
        }
        charge_row(owner, false, std::nullopt, {});
        if (charges_[owner].import_detail.empty())
            charges_[owner].import_detail = std::move(thunk.detail);
        record(LinkedByteClass::Cause, std::nullopt);
    }
    template <class Record> void charge_table(std::optional<std::size_t> item, const Record& record, bool equal)
    {
        if (!item)
            return record(LinkedByteClass::FollowsLayout, std::nullopt);
        out_.items[*item].bytes += !equal;
        record(LinkedByteClass::Cause, item);
    }
    LinkedByteClass classify_fixup(std::uint32_t x, std::uint32_t y, std::uint32_t start)
    {
        const auto back = y - start;
        const auto target_file = file_of(target_, x - back), base_file = file_of(base_, start);
        if (!target_file || !base_file || *target_file + 4 > target_bytes_.size() || *base_file + 4 > base_bytes_.size())
            return LinkedByteClass::NotProved;
        return addresses_pair(read_word(target_bytes_, *target_file), read_word(base_bytes_, *base_file));
    }
    void charge_row(std::size_t row, bool not_proved, std::optional<std::uint32_t> field, std::string_view name)
    {
        auto& charge = charges_[row];
        if (!not_proved) {
            ++charge.cause;
            return;
        }
        ++charge.not_proved;
        if (field)
            charge.not_proved_fields.insert(*field);
        if (!name.empty())
            charge.not_proved_names.insert(name);
    }
    void loose_not_proved(std::uint32_t field_rva, const Field* field)
    {
        if (!loose_fields_.insert(field_rva).second)
            return;
        const auto at = add_item(LinkedTodoGroup::NotProved, LinkedTodoKind::NotProved,
                                 field ? std::string(field->target_name) : hex(std::uint64_t{base_.image_base()} + field_rva));
        out_.items[at].base_rva = field_rva;
        out_.items[at].fields = 1;
        out_.items[at].detail = "field outside any mapped symbol";
        ++out_.not_proved_fields;
    }
    // Headers, the stretches between section bodies, and what lies past the last one.
    void classify_rest()
    {
        std::uint64_t sections_end = target_.header_size();
        std::vector<std::pair<std::uint64_t, std::uint64_t>> covered;
        for (const auto& section : target_.sections())
            if (section.raw_size) {
                covered.emplace_back(section.raw_offset, std::uint64_t{section.raw_offset} + section.raw_size);
                sections_end = std::max(sections_end, covered.back().second);
            }
        std::ranges::sort(covered);
        std::uint64_t base_end = base_.header_size();
        for (const auto& section : base_.sections())
            if (section.raw_size)
                base_end = std::max(base_end, std::uint64_t{section.raw_offset} + section.raw_size);
        const auto left_overlay = target_bytes_.subspan(std::min<std::size_t>(sections_end, target_bytes_.size()));
        const auto right_overlay = base_bytes_.subspan(std::min<std::size_t>(base_end, base_bytes_.size()));
        const bool overlay_equal = std::ranges::equal(left_overlay, right_overlay);
        if (!overlay_equal) {
            overlay_item_ = add_item(LinkedTodoGroup::DataDiffers, LinkedTodoKind::Overlay, "overlay");
            out_.items[*overlay_item_].detail = std::to_string(left_overlay.size()) + " vs " + std::to_string(right_overlay.size()) + " bytes";
        }
        const auto total = std::max(target_bytes_.size(), base_bytes_.size());
        std::size_t cover = 0, span = 0;
        for (std::uint64_t f = 0; f < total; ++f) {
            if (!(f & 65535))
                checkpoint();
            while (cover < covered.size() && covered[cover].second <= f)
                ++cover;
            if (cover < covered.size() && covered[cover].first <= f && f < target_bytes_.size())
                continue;
            const bool differ = f >= target_bytes_.size() || f >= base_bytes_.size() || target_bytes_[f] != base_bytes_[f];
            if (!differ)
                continue;
            if (masked(f)) {
                tally(f, LinkedByteClass::Masked);
                continue;
            }
            if (f >= sections_end || f >= target_bytes_.size()) {
                if (overlay_item_)
                    ++out_.items[*overlay_item_].bytes;
                tally(f, overlay_item_ ? LinkedByteClass::Cause : LinkedByteClass::FollowsLayout);
                continue;
            }
            while (span < header_spans_.size() && header_spans_[span].offset + header_spans_[span].width <= f)
                ++span;
            if (span < header_spans_.size() && header_spans_[span].offset <= f) {
                tally(f, header_spans_[span].kind);
                if (header_spans_[span].item)
                    ++out_.items[*header_spans_[span].item].bytes;
                continue;
            }
            const bool fill = fill_byte(target_bytes_[f]) && (f >= base_bytes_.size() || fill_byte(base_bytes_[f]));
            tally(f, fill ? LinkedByteClass::Fill : LinkedByteClass::Unexplained);
        }
        std::ranges::sort(out_.file_ranges, {}, &LinkedTodoFileRange::offset);
    }
    void finish_rows()
    {
        for (std::size_t n = 0; n < rows_.size(); ++n) {
            const auto& charge = charges_[n];
            if (charge.cause) {
                const auto found = size_items_.find(n);
                if (found != size_items_.end()) {
                    out_.items[found->second].bytes += charge.cause;
                } else {
                    const bool code = rows_[n].kind == "code";
                    const auto at = add_row_item(code ? LinkedTodoGroup::CodeDiffers : LinkedTodoGroup::DataDiffers,
                                                 code ? LinkedTodoKind::CodeDiffers : LinkedTodoKind::DataDiffers, n);
                    auto& item = out_.items[at];
                    item.bytes = charge.cause;
                    item.change = std::to_string(charge.cause) + " B";
                    if (rows_[n].strict && (rows_[n].linked || !bare_numbered_name(rows_[n].name)))
                        item.detail = percent_text(*rows_[n].strict) + " match";
                    if (rows_[n].flag_ignored)
                        item.detail += (item.detail.empty() ? "" : ", ") + std::string("apart from a flag that VC6 sets or leaves out regardless of the class");
                    if (!charge.import_detail.empty())
                        item.detail += (item.detail.empty() ? "" : ", ") + charge.import_detail;
                }
            }
            if (charge.not_proved) {
                const auto at = add_row_item(LinkedTodoGroup::NotProved, LinkedTodoKind::NotProved, n);
                auto& item = out_.items[at];
                item.bytes = charge.not_proved;
                item.fields = charge.not_proved_fields.size();
                out_.not_proved_fields += item.fields;
                item.change = std::to_string(item.fields) + (item.fields == 1 ? " field" : " fields");
                if (rows_[n].input.empty())
                    item.detail = "no object input to read relocations from";
                else {
                    std::string names;
                    std::size_t shown = 0;
                    for (const auto name : charge.not_proved_names) {
                        if (shown++ == 3) {
                            names += ", ...";
                            break;
                        }
                        if (!names.empty())
                            names += ", ";
                        names += name;
                    }
                    item.detail = "names " + names;
                }
            }
        }
    }
    void finish()
    {
        // A change in the first group moves everything after it, so address order is the order to fix.
        std::ranges::stable_sort(out_.items, [](const LinkedTodoItem& a, const LinkedTodoItem& b) {
            if (a.group != b.group)
                return a.group < b.group;
            if (a.own != b.own)
                return a.own;
            return a.target_rva.value_or(a.base_rva.value_or(UINT32_MAX)) < b.target_rva.value_or(b.base_rva.value_or(UINT32_MAX));
        });
        for (const auto& item : out_.items)
            ++out_.group_counts[group_index(item.group)];
        // Differences keep pointing at items by position, so settle those after sorting.
        for (auto& difference : out_.differences)
            difference.item.reset();
    }
    struct HeaderSpan {
        std::uint64_t offset = 0;
        std::size_t width = 0;
        LinkedByteClass kind = LinkedByteClass::FollowsLayout;
        std::optional<std::size_t> item;
    };
    LinkedTodoInput in_;
    const NativeTaskControl* control_;
    const PeImage& target_;
    const PeImage& base_;
    const LinkedImageReport& raw_;
    std::span<const std::byte> target_bytes_, base_bytes_;
    LinkedTodoReport out_;
    std::vector<LinkedTodoRow> rows_;
    std::vector<Charge> charges_;
    std::vector<std::size_t> owners_;
    std::vector<Field> fields_;
    std::vector<RegionRange> regions_;
    std::vector<MaskSpan> masks_;
    std::vector<HeaderSpan> header_spans_;
    std::vector<std::uint32_t> target_fixups_, base_fixups_;
    std::map<std::size_t, std::size_t> size_items_;
    std::map<std::uint32_t, std::size_t> missing_items_, tail_items_, section_tail_items_;
    std::set<std::uint32_t> loose_fields_;
    std::map<std::uint32_t, std::optional<std::uint32_t>> iat_slots_;
    // What each side's IAT slot imports, as DLL!name.
    std::map<std::uint32_t, SlotImport> target_slot_imports_, base_slot_imports_;
    std::vector<bool> tallied_;
    std::optional<std::size_t> imports_item_, resources_item_, relocations_item_, overlay_item_;
};
} // namespace
std::string_view linked_todo_group_name(LinkedTodoGroup group) noexcept
{
    switch (group) {
    case LinkedTodoGroup::Moves:
        return "Moves things, in address order";
    case LinkedTodoGroup::CodeDiffers:
        return "Code differs, same size";
    case LinkedTodoGroup::DataDiffers:
        return "Data differs";
    case LinkedTodoGroup::Imports:
        return "Imports";
    case LinkedTodoGroup::LinkSettings:
        return "Link settings";
    case LinkedTodoGroup::NotProved:
        return "Unconfirmed";
    }
    return "";
}
std::string_view linked_todo_group_hint(LinkedTodoGroup group) noexcept
{
    switch (group) {
    case LinkedTodoGroup::Moves:
        return "fix the first ones first: they move what's after them";
    case LinkedTodoGroup::NotProved:
        return "can't say either way until placed";
    default:
        return "";
    }
}
std::string_view linked_byte_class_name(LinkedByteClass kind) noexcept
{
    switch (kind) {
    case LinkedByteClass::Shifted:
        return "shifted";
    case LinkedByteClass::MovedAddress:
        return "moved address";
    case LinkedByteClass::Fill:
        return "fill";
    case LinkedByteClass::FollowsLayout:
        return "follows layout";
    case LinkedByteClass::Masked:
        return "masked";
    case LinkedByteClass::Cause:
        return "cause";
    case LinkedByteClass::NotProved:
        return "not proved";
    case LinkedByteClass::Unexplained:
        return "unexplained";
    }
    return "";
}
std::size_t LinkedTodoReport::to_fix() const noexcept
{
    std::size_t total = 0;
    for (std::size_t n = 0; n < group_counts.size(); ++n)
        if (n != group_index(LinkedTodoGroup::NotProved))
            total += group_counts[n];
    return total;
}
std::uint64_t LinkedTodoReport::classified() const noexcept
{
    std::uint64_t total = 0;
    for (const auto value : bytes)
        total += value;
    return total;
}
std::size_t LinkedTodoReport::retained_bytes() const noexcept
{
    auto total = sizeof(LinkedTodoReport) + differences.size() * sizeof(LinkedTodoDifference) +
                 file_ranges.size() * sizeof(LinkedTodoFileRange);
    for (const auto& item : items)
        total += sizeof(item) + item.name.size() + item.where.size() + item.section.size() + item.change.size() +
                 item.detail.size() + item.row_id.size() + item.input.size();
    for (const auto& section : sections)
        total += sizeof(section) + section.name.size() + section.pieces.size() * sizeof(LinkedTodoPiece);
    for (const auto& row : rows)
        total += sizeof(row) + row.id.size() + row.name.size() + row.unit.size() + row.kind.size() + row.state.size() + row.input.size();
    return total;
}
namespace
{
// Reads a report's tree as linked_todo_symbols reads the text that tree writes.
LinkedTodoSymbols todo_symbols(const nlohmann::json& report, const NativeTaskControl* control)
{
    using report_json::written_null, report_json::written_number, report_json::written_string,
        report_json::written_unsigned;
    detail::task_checkpoint(control);
    LinkedTodoSymbols out;
    std::map<std::string, std::string> unit_names, unit_inputs;
    std::set<std::string> library_units;
    if (const auto units = report.find("units"); units != report.end())
        for (const auto& unit : *units) {
            auto name = written_string(unit.value("name", ""));
            const auto id = written_string(unit.value("id", ""));
            unit_names[id] = std::move(name);
            if (unit.contains("linked_input_id") && unit["linked_input_id"].is_string())
                unit_inputs[id] = written_string(unit["linked_input_id"].get<std::string>());
            if ((unit.contains("library") && !written_null(unit["library"])) || unit.contains("origin"))
                library_units.insert(id);
        }
    std::set<std::string> archived;
    if (const auto inputs = report.find("linked_inputs"); inputs != report.end() && inputs->is_object())
        if (const auto list = inputs->find("inputs"); list != inputs->end())
            for (const auto& input : *list)
                if (input.contains("archive_sha256") && !written_null(input["archive_sha256"]))
                    archived.insert(written_string(input.value("id", "")));
    const auto rva = [](const nlohmann::json& row, const char* name) -> std::optional<std::uint32_t> {
        const auto at = row.find(name);
        return at == row.end() || !written_unsigned(*at) ? std::nullopt : std::optional(at->get<std::uint32_t>());
    };
    const auto size = [](const nlohmann::json& row, const char* name) -> std::uint64_t {
        const auto at = row.find(name);
        return at == row.end() || !written_unsigned(*at) ? 0 : at->get<std::uint64_t>();
    };
    const auto text = [](const nlohmann::json& row, const char* name) {
        const auto at = row.find(name);
        return at == row.end() || !at->is_string() ? std::string{} : written_string(at->get_ref<const std::string&>());
    };
    if (const auto symbols = report.find("symbols"); symbols != report.end())
        for (const auto& row : *symbols) {
            detail::task_checkpoint(control);
            if (!text(row, "function_storage_owner_id").empty()) continue;
            // owned_ranges projects the target function's typed data for scoring.
            // Its physical extent is already in the parent row used by To do.
            if (text(row, "id").starts_with("range:") && row.value("derived", false) &&
                !text(row, "definition_id").empty() && text(row, "kind") == "data" &&
                !row.value("padding_layout", false))
                continue;
            LinkedTodoRow value;
            value.id = text(row, "id");
            value.name = text(row, "name");
            const auto unit = text(row, "unit_id");
            const auto name = unit_names.find(unit);
            value.unit = name == unit_names.end() ? std::string{} : name->second;
            value.kind = text(row, "kind");
            value.state = text(row, "state");
            value.linked = text(row, "pairing_rule") == "link";
            value.flag_ignored = row.contains("repeated_base_flag_ignored");
            value.input = text(row, "linked_input_id");
            if (const auto input = unit_inputs.find(unit); value.input.empty() && input != unit_inputs.end())
                value.input = input->second;
            value.target_rva = rva(row, "target_rva");
            value.base_rva = rva(row, "base_rva");
            if (const auto offset = row.find("base_file_offset"); offset != row.end() && written_unsigned(*offset))
                value.base_file_offset = offset->get<std::uint64_t>();
            value.target_bytes = size(row, "target_bytes");
            value.padding = size(row, "padding_left_out");
            value.base_bytes = size(row, "base_bytes");
            if (const auto strict = row.find("strict_percent"); strict != row.end() && written_number(*strict))
                value.strict = strict->get<double>();
            value.own = !value.input.empty() && !archived.contains(value.input) && !library_units.contains(unit) &&
                        text(row, "disposition") != "library";
            out.rows.push_back(std::move(value));
        }
    if (const auto measured = report.find("measured"); measured != report.end() && measured->is_object()) {
        if (measured->contains("match_percent") && written_number((*measured)["match_percent"]))
            out.code_percent = (*measured)["match_percent"].get<double>();
        if (measured->contains("exact_code_percent") && written_number((*measured)["exact_code_percent"]))
            out.exact_percent = (*measured)["exact_code_percent"].get<double>();
        if (measured->contains("functions") && written_number((*measured)["functions"]))
            out.functions = (*measured)["functions"].get<std::uint64_t>();
        if (measured->contains("functions_at_100") && written_number((*measured)["functions_at_100"]))
            out.functions_at_100 = (*measured)["functions_at_100"].get<std::uint64_t>();
    }
    return out;
}
} // namespace
LinkedTodoSymbols linked_todo_symbols(std::string_view project_report_json, const NativeTaskControl* control)
{
    return todo_symbols(nlohmann::json::parse(project_report_json), control);
}
LinkedTodoSymbols linked_todo_symbols(const ProjectReport& report, const NativeTaskControl* control)
{
    return report.document ? todo_symbols(*report.document, control) : linked_todo_symbols(report.json, control);
}
LinkedTodoReport linked_todo(LinkedTodoInput input, const NativeTaskControl* control)
{
    if (!input.target || !input.base || !input.raw)
        throw ValidationError("Linked to-do list needs both images and their comparison");
    return Walk(std::move(input), control).run();
}
std::string linked_todo_verdict(const LinkedTodoReport& report)
{
    std::ostringstream out;
    if (report.identical.value_or(false)) {
        out << "byte-identical";
        return out.str();
    }
    out << "not byte-identical";
    if (report.provisional)
        out << " (still comparing)";
    out << ": " << report.to_fix() << " to fix, " << report.not_proved_fields << " field"
        << (report.not_proved_fields == 1 ? "" : "s") << " not proved, " << report.unexplained() << " bytes unexplained";
    return out.str();
}
std::string linked_todo_accounted(const LinkedTodoReport& report)
{
    std::vector<std::string> parts;
    const auto add = [&](std::size_t count, const char* one, const char* many) {
        if (count)
            parts.push_back(std::to_string(count) + " " + (count == 1 ? one : many));
    };
    add(report.moved_addresses, "moved address", "moved addresses");
    add(report.shifted_functions, "shifted function", "shifted functions");
    add(report.shifted_data, "shifted data symbol", "shifted data symbols");
    if (report.entry_accounted)
        parts.push_back("entry point");
    add(report.section_fields_accounted, "section field", "section fields");
    add(report.header_fields_accounted, "header field", "header fields");
    for (const auto& name : report.masked_names)
        parts.push_back(name + " (masked by you)");
    std::string out;
    for (const auto& part : parts) {
        if (!out.empty())
            out += ", ";
        out += part;
    }
    return out.empty() ? "nothing" : out;
}
std::string linked_todo_text(const LinkedTodoReport& report)
{
    std::ostringstream out;
    out << linked_todo_verdict(report) << "\n";
    if (!report.have_symbols)
        out << "No mapped comparison: add a MAP and an input list to name what differs.\n";
    const auto place = [](const LinkedTodoItem& item) {
        const auto rva = item.target_rva ? item.target_rva : item.base_rva;
        return rva ? hex(*rva) : std::string("-");
    };
    for (std::size_t group = 0; group != linked_todo_group_count; ++group) {
        if (!report.group_counts[group])
            continue;
        std::string name(linked_todo_group_name(static_cast<LinkedTodoGroup>(group)));
        for (auto& c : name)
            c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
        out << name << " (" << report.group_counts[group] << ")\n";
        bool library = false;
        for (const auto& item : report.items) {
            if (static_cast<std::size_t>(item.group) != group)
                continue;
            if (!item.own && !library && item.target_rva) {
                out << " runtime and library:\n";
                library = true;
            }
            out << " " << place(item) << " " << item.change << " " << item.name;
            if (!item.where.empty())
                out << " " << item.where;
            if (!item.detail.empty())
                out << " " << item.detail;
            out << "\n";
        }
    }
    out << "accounted for: " << linked_todo_accounted(report) << "\n";
    out << "bytes: ";
    for (std::size_t n = 0; n != linked_byte_class_count; ++n)
        out << (n ? ", " : "") << linked_byte_class_name(static_cast<LinkedByteClass>(n)) << " " << report.bytes[n];
    out << "; " << report.classified() << " of " << report.raw_difference_bytes << " differing bytes classified\n";
    const auto percent = [](const std::optional<double>& value) { return value ? percent_text(*value) : std::string("n/a"); };
    std::size_t listed = 0;
    for (const auto& difference : report.differences)
        if (difference.kind == LinkedByteClass::Unexplained && listed++ < 24)
            out << " unexplained at " << hex(difference.target_rva) << ", rebuilt "
                << (difference.base_rva ? hex(*difference.base_rva) : std::string("-")) << ", " << difference.size << " B\n";
    out << "final check: raw file " << percent(report.raw_percent) << ", same-address " << percent(report.image_percent)
        << ", masked " << percent(report.masked_percent) << "\n";
    return out.str();
}
} // namespace diffzilla::diff
