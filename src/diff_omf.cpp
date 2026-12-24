#include "diff_shared_input_limit.hpp"
#include "diff_object_data.hpp"
#include "omf_records.hpp"

#include <algorithm>
#include <cctype>
#include <iterator>
#include <map>
#include <string_view>
#include <unordered_map>

// Projects an OMF module onto the model every comparison reads. What the model
// cannot honestly hold is refused by name, never dropped: a missing fixup would
// compare as a byte difference and a missing symbol as an unbuilt function.
// The plan for the rest of the format: docs/development/omf-objects.md.
namespace diffzilla::diff {
namespace {
void need(bool condition, const std::string& message)
{
    if (!condition) throw ValidationError("OMF diff input: " + message);
}
[[noreturn]] void refuse(const std::string& feature)
{
    throw ValidationError("OMF diff input: " + feature + " not supported yet");
}

// COFF's meaning for a fixup and symbol, so that later readers need no second path.
constexpr std::uint16_t dir32 = 6, rel32 = 20;
constexpr std::uint8_t external_class = 2, static_class = 3, weak_class = 105;
constexpr std::uint32_t search_nothing = 1, search_libraries = 2;
constexpr std::uint16_t function_type = 0x20;
constexpr std::uint32_t code_flags = 0x60000020, data_flags = 0xc0000040, read_only_flags = 0x40000040,
                        bss_flags = 0xc0000080, debug_flags = 0x42000040, comdat_flag = 0x1000;

void refuse_unsupported(const omf::Module& module)
{
    using namespace omf::record;
    for (const auto& [type, count] : module.records) switch (type) {
        case theadr: case lheadr: case coment: case modend: case modend32: case extdef: case pubdef: case pubdef32:
        case lnames: case llnames: case segdef: case segdef32: case grpdef: case fixupp: case fixupp32: case ledata:
        case ledata32: case lidata: case lidata32: case linnum: case linnum32: case lpubdef: case lpubdef32:
        case lextdef: case lextdef32: case cextdef: case comdef: case lcomdef: case comdat: case comdat32:
        case linsym: case linsym32: break;
        case bakpat: case bakpat32: case nbkpat: case nbkpat32: refuse("backpatch records are");
        case alias: refuse("alias records are");
        case vernum: case vendext: refuse("vendor extension records are");
        default: {
            constexpr char digits[] = "0123456789abcdef";
            refuse(std::string("record type 0x") + digits[type >> 4] + digits[type & 15] + " is");
        }
        }
    for (const auto kind : module.extensions)
        if (kind != omf::comment::export_definition) refuse("OMF extension comments are");
}
std::string upper(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return text;
}
// Debug segments have their own fixups and sizes, and no comparison reads them.
bool debug_segment(const omf::Segment& segment)
{
    const auto kind = upper(segment.class_name);
    return kind == "DEBTYP" || kind == "DEBSYM" || kind == "DEBNAM" || kind == "DWARF";
}
void refuse_16_bit(const omf::Module& module)
{
    bool narrow = false;
    for (const auto& segment : module.segments) {
        if (debug_segment(segment)) continue;
        if (segment.use32) return;
        narrow = true;
    }
    need(!narrow, "this is a 16-bit module. Only 32-bit modules are supported");
}
void describe(Section& section, const omf::Segment& segment, std::uint8_t alignment)
{
    const auto kind = upper(segment.class_name);
    std::uint32_t flags = 0;
    if (kind == "CODE") section.storage = Storage::Code, flags = code_flags;
    // Watcom's startup and runtime modules put the bytes at the start of DGROUP in BEGDATA.
    else if (kind == "DATA" || kind == "BEGDATA") section.storage = Storage::Data, flags = data_flags;
    else if (kind == "CONST") section.storage = Storage::ReadOnlyData, flags = read_only_flags;
    // The linker makes the stack from a STACK segment, which has a length and no bytes.
    else if (kind == "BSS" || kind == "STACK") section.storage = Storage::Bss, flags = bss_flags;
    else if (debug_segment(segment)) section.storage = Storage::Metadata, flags = debug_flags;
    else refuse("segment class " + segment.class_name + " is");
    if (!segment.use32 && section.storage != Storage::Metadata) refuse("16-bit segments are");
    switch (alignment) {
    case omf::alignment::byte: section.alignment = 1; break;
    case omf::alignment::word: section.alignment = 2; break;
    case omf::alignment::dword: section.alignment = 4; break;
    case omf::alignment::paragraph: section.alignment = 16; break;
    case omf::alignment::page: section.alignment = 256; break;
    default: refuse("this segment alignment is");
    }
    // COFF stores log2(alignment)+1 in bits 20-23.
    std::uint32_t encoded = 1;
    while ((1u << (encoded - 1)) < *section.alignment) ++encoded;
    section.characteristics = flags | encoded << 20;
    section.name = segment.name;
    need(segment.length <= UINT32_MAX, "segment length exceeds the comparison model");
    section.size = static_cast<std::uint32_t>(segment.length);
}
std::uint8_t coff_selection(std::uint8_t selection)
{
    switch (selection) {
    case 0: return 1; // No other definition is allowed.
    case 1: return 2; // Any.
    case 2: return 3; // Any of the same size.
    case 3: return 4; // Any with the same contents.
    default: refuse("this COMDAT selection is");
    }
}
// The fixup's frame says which base an offset is relative to. A Win32 image is
// one flat space, so its segments and data group all have the base of FLAT, and
// an offset from any of them is what a COFF address field means.
void require_flat_frame(const omf::Module& module, const omf::Fixup& fixup)
{
    if (fixup.frame_kind == omf::Reference::Target) return;
    if (fixup.frame_kind == omf::Reference::Group) {
        need(fixup.frame < module.groups.size(), "fixup frame refers to an unknown group");
        const auto name = upper(module.groups[fixup.frame].name);
        if (name == "FLAT" || name == "DGROUP") return;
        refuse("fixups framed by group " + module.groups[fixup.frame].name + " are");
    }
    refuse("fixups without a FLAT frame are");
}
std::int32_t field_at(std::span<const std::byte> bytes, std::uint32_t offset)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[offset + n]) << (n * 8);
    return static_cast<std::int32_t>(value);
}
void set_field(std::span<std::byte> bytes, std::uint32_t offset, std::int64_t addend)
{
    const auto value = static_cast<std::uint32_t>(addend);
    for (unsigned n = 0; n < 4; ++n) bytes[offset + n] = std::byte((value >> (n * 8)) & 255);
}
} // namespace

std::shared_ptr<ObjectData> read_omf_object(std::span<const std::byte> bytes, const Limits& limits,
                                            const NativeTaskControl* control, std::size_t& charged)
{
    need(bytes.size() <= limits.retained_bytes, "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    omf::Limits module_limits;
    module_limits.image_bytes = limits.input_bytes;
    module_limits.retained_bytes = limits.retained_bytes - bytes.size();
    module_limits.segments = limits.sections;
    module_limits.symbols = limits.symbols;
    module_limits.fixups = limits.relocations;
    auto module = omf::read_module(bytes, module_limits, control);
    refuse_16_bit(module);
    refuse_unsupported(module);
    charged = bytes.size() + module.retained;
    const auto charge = [&](std::size_t size) {
        need(size <= limits.retained_bytes - std::min(charged, limits.retained_bytes), "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += size;
    };

    auto data = std::make_shared<ObjectData>();
    data->bytes.assign(bytes.begin(), bytes.end());
    data->sections_in_file = false;
    data->symbol_record = 0;
    // The sections are the segments and then the COMDATs, which take their class from a segment.
    const auto segment_count = module.segments.size(), section_count = segment_count + module.comdats.size();
    const auto symbol_count = section_count + module.publics.size() + module.comdats.size() + module.externals.size();
    charge(section_count * (sizeof(Section) + 64));
    charge(symbol_count * (sizeof(Symbol) + 64));
    data->sections.resize(section_count);
    data->symbols.reserve(symbol_count);
    const auto contents = [&](std::size_t i) -> const std::vector<std::byte>& {
        return i < segment_count ? module.segments[i].contents : module.comdats[i - segment_count].contents;
    };
    std::size_t image_size = 0;
    for (std::size_t i = 0; i < section_count; ++i) {
        const auto* comdat = i < segment_count ? nullptr : &module.comdats[i - segment_count];
        const auto& segment = module.segments[comdat ? comdat->segment : i];
        auto& section = data->sections[i];
        describe(section, segment, comdat ? comdat->alignment.value_or(segment.alignment) : segment.alignment);
        if (comdat) {
            section.size = static_cast<std::uint32_t>(comdat->contents.size());
            section.selection = coff_selection(comdat->selection);
            section.characteristics |= comdat_flag;
        }
        if (section.storage == Storage::Bss) {
            need(contents(i).empty(), upper(segment.class_name) + " segment " + segment.name + " contains bytes");
            continue;
        }
        section.raw_offset = static_cast<std::uint32_t>(image_size);
        image_size += section.size;
    }
    need(image_size <= limits.input_bytes, "segment data exceeds the image-byte limit");
    charge(image_size);
    data->section_image.resize(image_size);
    for (std::size_t i = 0; i < section_count; ++i)
        if (!contents(i).empty())
            std::ranges::copy(contents(i), data->section_image.begin() + data->sections[i].raw_offset);

    const auto add = [&](Symbol symbol) {
        symbol.raw_index = static_cast<std::uint32_t>(data->symbols.size());
        data->symbols.push_back(std::move(symbol));
        return data->symbols.size() - 1;
    };
    // Each section gets an anchor symbol, as in COFF.
    for (std::size_t i = 0; i < section_count; ++i) {
        Symbol anchor;
        anchor.name = data->sections[i].name;
        anchor.location = Location::Defined;
        anchor.section = i;
        anchor.storage_class = static_class;
        anchor.section_symbol = true;
        add(std::move(anchor));
    }
    // One name is one symbol, as in a COFF object. A module refers to its own definitions through externals too.
    charge((module.publics.size() + module.comdats.size() + module.externals.size()) * 64);
    struct Named {
        std::size_t symbol = 0;
        bool twice = false;
    };
    std::unordered_map<std::string_view, Named> global_names, local_names;
    const auto define = [&](bool local, const std::string& name, std::size_t symbol) {
        const auto [found, first] = (local ? local_names : global_names).try_emplace(name, Named{symbol});
        found->second.twice |= !first;
    };
    // Publics by segment and offset. At one address a global name wins over a local one, then the first declared.
    std::vector<std::map<std::uint32_t, std::size_t>> names_by_offset(segment_count);
    for (const auto& record : module.publics) {
        if (!record.segment) {
            // Without a segment the offset is a number, such as the 0 of Watcom's _fltused_. Frame 0 starts at address
            // 0, so the number is also the address. Another frame has no meaning in a flat image.
            if (record.frame) refuse("public symbols in fixed frame " + std::to_string(record.frame) + " are");
            Symbol symbol;
            symbol.name = record.name;
            symbol.location = Location::Absolute;
            symbol.value = record.offset;
            symbol.storage_class = record.local ? static_class : external_class;
            define(record.local, record.name, add(std::move(symbol)));
            continue;
        }
        const auto& section = data->sections[*record.segment];
        need(record.offset <= section.size, "public symbol " + record.name + " lies outside its segment");
        Symbol symbol;
        symbol.name = record.name;
        symbol.location = Location::Defined;
        symbol.section = *record.segment;
        symbol.value = record.offset;
        symbol.storage_class = record.local ? static_class : external_class;
        // OMF records no symbol type. Inside a code segment only a routine
        // takes a public name in the objects this has met; see the plan.
        if (section.storage == Storage::Code) symbol.type = function_type;
        const auto index = add(std::move(symbol));
        const auto [named, first] = names_by_offset[*record.segment].try_emplace(record.offset, index);
        if (!first && !record.local && data->symbols[named->second].storage_class == static_class) named->second = index;
        define(record.local, record.name, index);
    }
    const auto first_comdat = data->symbols.size();
    for (std::size_t i = 0; i < module.comdats.size(); ++i) {
        const auto& record = module.comdats[i];
        const auto& section = data->sections[segment_count + i];
        Symbol symbol;
        symbol.name = record.name;
        symbol.location = Location::Defined;
        symbol.section = segment_count + i;
        symbol.storage_class = record.local ? static_class : external_class;
        if (section.storage == Storage::Code && !record.data_in_code && !record.name.starts_with(comdat_tables_prefix)) {
            symbol.type = function_type;
            // The record is the whole function, with the padding that follows it.
            if (section.size) symbol.size = section.size, symbol.extent_source = ExtentSource::FunctionAuxiliary;
        }
        const auto index = add(std::move(symbol));
        define(record.local, record.name, index);
    }
    std::vector<std::size_t> external_symbols;
    external_symbols.reserve(module.externals.size());
    for (const auto& record : module.externals) {
        auto& names = record.local ? local_names : global_names;
        auto found = names.find(record.name);
        if (found == names.end() && record.comdat) {
            if (const auto own = local_names.find(record.name); own != local_names.end()) {
                need(!own->second.twice, record.name + " is defined twice in this module");
                external_symbols.push_back(own->second.symbol);
                continue;
            }
        }
        if (found == names.end()) {
            need(!record.local || record.communal, "local external " + record.name + " is not defined in this module");
            Symbol symbol;
            symbol.name = record.name;
            symbol.storage_class = record.local ? static_class : external_class;
            found = names.emplace(record.name, Named{add(std::move(symbol))}).first;
        }
        need(!found->second.twice, record.name + " is defined twice in this module");
        // A definition takes the place of communal data, and the largest communal size counts.
        if (auto& symbol = data->symbols[found->second.symbol]; record.communal && symbol.location != Location::Defined
                && symbol.location != Location::Absolute) {
            symbol.location = Location::Common;
            symbol.value = std::max(symbol.value, *record.communal);
        }
        external_symbols.push_back(found->second.symbol);
    }
    for (const auto& record : module.weak_defaults) {
        need(record.external < external_symbols.size() && record.fallback < external_symbols.size(),
             "weak external refers to an unknown external");
        auto& symbol = data->symbols[external_symbols[record.external]];
        if (symbol.location != Location::Undefined) continue; // This module defines it, so the default is never used.
        const WeakExternal weak{external_symbols[record.fallback], record.lazy ? search_libraries : search_nothing};
        need(!symbol.weak || (symbol.weak->fallback == weak.fallback && symbol.weak->search == weak.search),
             "weak external " + symbol.name + " has two defaults");
        symbol.weak = weak;
        symbol.storage_class = weak_class;
    }
    need(!cyclic_weak_externals(data->symbols, control), "cyclic weak externals");

    for (const auto& line : module.lines) {
        detail::task_checkpoint(control);
        const auto& section = data->sections[line.container + (line.in_comdat ? segment_count : 0)];
        // An assembler writes line 0 for code that no source line made.
        if (!line.line || line.offset >= section.size) continue;
        auto owner = first_comdat + line.container;
        if (!line.in_comdat) {
            const auto& names = names_by_offset[line.container];
            const auto after = names.upper_bound(line.offset);
            if (after == names.begin()) continue;
            owner = std::prev(after)->second;
        }
        auto& symbol = data->symbols[owner];
        if (!symbol.function()) continue;
        charge(sizeof(SourceLine));
        symbol.source_lines.push_back({line.offset - symbol.value, line.line});
    }
    for (auto& symbol : data->symbols) std::ranges::stable_sort(symbol.source_lines, {}, &SourceLine::offset);

    charge(module.fixups.size() * sizeof(Relocation));
    for (const auto& fixup : module.fixups) {
        detail::task_checkpoint(control);
        auto& section = data->sections[fixup.container + (fixup.in_comdat ? segment_count : 0)];
        if (section.storage == Storage::Metadata) continue;
        if (fixup.repeated) refuse("fixups on repeated data are");
        if (fixup.location != omf::location::offset32 && fixup.location != omf::location::loader_offset32)
            refuse("fixups other than 32-bit offsets are");
        require_flat_frame(module, fixup);
        const auto image = std::span(data->section_image).subspan(section.raw_offset, section.size);
        need(fixup.offset <= section.size && section.size - fixup.offset >= 4, "fixup field lies outside its segment");
        Relocation relocation;
        relocation.offset = fixup.offset;
        // Both formats count a relative field from its own end.
        relocation.raw_type = fixup.self_relative ? rel32 : dir32;
        relocation.width = 4;
        const auto displaced = std::int64_t(field_at(image, fixup.offset)) + static_cast<std::int32_t>(fixup.displacement);
        relocation.addend = displaced;
        if (fixup.target_kind == omf::Reference::External) {
            need(fixup.target < module.externals.size(), "fixup target refers to an unknown external");
            relocation.target = external_symbols[fixup.target];
        } else if (fixup.target_kind == omf::Reference::Segment) {
            need(fixup.target < module.segments.size(), "fixup target refers to an unknown segment");
            relocation.target = fixup.target; // The anchors come first.
            // A segment and offset mean whichever public name this module gives
            // that place. Comparisons match names, and the image side has them.
            const auto& names = names_by_offset[fixup.target];
            if (displaced >= 0 && displaced < data->sections[fixup.target].size) {
                auto owner = names.upper_bound(static_cast<std::uint32_t>(displaced));
                if (owner != names.begin()) {
                    --owner;
                    relocation.target = owner->second;
                    relocation.addend = displaced - owner->first;
                }
            }
        } else refuse("fixups that target a group are");
        // The field then holds what a COFF assembler would have written for
        // this symbol and addend, so the two formats read the same from here.
        set_field(std::span(data->section_image).subspan(section.raw_offset, section.size), fixup.offset, relocation.addend);
        section.relocations.push_back(relocation);
    }
    for (auto& section : data->sections) {
        std::ranges::stable_sort(section.relocations, {}, &Relocation::offset);
        for (std::size_t n = 1; n < section.relocations.size(); ++n)
            need(section.relocations[n].offset - section.relocations[n - 1].offset >= 4, "fixup fields overlap");
    }
    return data;
}
} // namespace diffzilla::diff
