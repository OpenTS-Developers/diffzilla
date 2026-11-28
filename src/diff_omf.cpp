#include "diff_shared_input_limit.hpp"
#include "diff_object_data.hpp"
#include "omf_records.hpp"

#include <algorithm>
#include <cctype>
#include <map>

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
constexpr std::uint16_t dir32 = 6;
constexpr std::uint8_t external_class = 2, static_class = 3;
constexpr std::uint16_t function_type = 0x20;
constexpr std::uint32_t code_flags = 0x60000020, data_flags = 0xc0000040, read_only_flags = 0x40000040,
                        bss_flags = 0xc0000080;

void refuse_unsupported(const omf::Module& module)
{
    using namespace omf::record;
    for (const auto& [type, count] : module.records) switch (type) {
        // Line numbers cannot change a comparison, and debug records never refuse an object.
        case theadr: case lheadr: case coment: case modend: case modend32: case extdef: case pubdef: case pubdef32:
        case lnames: case llnames: case segdef: case segdef32: case grpdef: case fixupp: case fixupp32: case ledata:
        case ledata32: case lidata: case lidata32: case linnum: case linnum32: break;
        case lpubdef: case lpubdef32: refuse("local public symbols are");
        case lextdef: case lextdef32: refuse("local external symbols are");
        case comdef: case lcomdef: refuse("communal data records are");
        case cextdef: refuse("COMDAT external records are");
        case comdat: case comdat32: case linsym: case linsym32: refuse("COMDAT records are");
        case bakpat: case bakpat32: case nbkpat: case nbkpat32: refuse("backpatch records are");
        case alias: refuse("alias records are");
        case vernum: case vendext: refuse("vendor extension records are");
        default: {
            constexpr char digits[] = "0123456789abcdef";
            refuse(std::string("record type 0x") + digits[type >> 4] + digits[type & 15] + " is");
        }
        }
    if (module.comment_classes.contains(omf::comment::weak_external)
        || module.comment_classes.contains(omf::comment::lazy_external))
        refuse("weak externals are");
    if (module.comment_classes.contains(omf::comment::extension)) refuse("OMF extension comments are");
    if (module.fixups_on_repeated_data) refuse("fixups on repeated data are");
}
std::string upper(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return text;
}
void describe(Section& section, const omf::Segment& segment)
{
    const auto kind = upper(segment.class_name);
    std::uint32_t flags = 0;
    if (kind == "CODE") section.storage = Storage::Code, flags = code_flags;
    else if (kind == "DATA") section.storage = Storage::Data, flags = data_flags;
    else if (kind == "CONST") section.storage = Storage::ReadOnlyData, flags = read_only_flags;
    else if (kind == "BSS") section.storage = Storage::Bss, flags = bss_flags;
    else refuse("segment class " + segment.class_name + " is");
    if (!segment.use32) refuse("16-bit segments are");
    switch (segment.alignment) {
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
// The fixup's frame says which base an offset is relative to. Only FLAT makes
// that the image base, which is what a COFF address field means.
void require_flat_frame(const omf::Module& module, const omf::Fixup& fixup)
{
    if (fixup.frame_kind == omf::Reference::Group) {
        need(fixup.frame < module.groups.size(), "fixup frame refers to an unknown group");
        if (upper(module.groups[fixup.frame].name) == "FLAT") return;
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
    refuse_unsupported(module);
    charged = bytes.size() + module.retained;
    const auto charge = [&](std::size_t size) {
        need(size <= limits.retained_bytes - std::min(charged, limits.retained_bytes), "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += size;
    };

    auto data = std::make_shared<ObjectData>();
    data->bytes.assign(bytes.begin(), bytes.end());
    data->sections_in_file = false;
    charge(module.segments.size() * (sizeof(Section) + 64));
    charge((module.segments.size() + module.publics.size() + module.externals.size()) * (sizeof(Symbol) + 64));
    data->sections.resize(module.segments.size());
    data->symbols.reserve(module.segments.size() + module.publics.size() + module.externals.size());
    std::size_t image_size = 0;
    for (std::size_t i = 0; i < module.segments.size(); ++i) {
        const auto& segment = module.segments[i];
        auto& section = data->sections[i];
        describe(section, segment);
        if (section.storage == Storage::Bss) {
            need(segment.contents.empty(), "BSS segment " + segment.name + " contains bytes");
            continue;
        }
        section.raw_offset = static_cast<std::uint32_t>(image_size);
        image_size += section.size;
    }
    need(image_size <= limits.input_bytes, "segment data exceeds the image-byte limit");
    charge(image_size);
    data->section_image.resize(image_size);
    for (std::size_t i = 0; i < module.segments.size(); ++i)
        if (!module.segments[i].contents.empty())
            std::ranges::copy(module.segments[i].contents, data->section_image.begin() + data->sections[i].raw_offset);

    const auto add = [&](Symbol symbol) {
        symbol.raw_index = static_cast<std::uint32_t>(data->symbols.size());
        data->symbols.push_back(std::move(symbol));
        return data->symbols.size() - 1;
    };
    // Each segment gets an anchor symbol, as a COFF section does.
    for (std::size_t i = 0; i < module.segments.size(); ++i) {
        Symbol anchor;
        anchor.name = module.segments[i].name;
        anchor.location = Location::Defined;
        anchor.section = i;
        anchor.storage_class = static_class;
        anchor.section_symbol = true;
        add(std::move(anchor));
    }
    // Publics by segment and offset: the first declared wins for one address.
    std::vector<std::map<std::uint32_t, std::size_t>> names_by_offset(module.segments.size());
    for (const auto& record : module.publics) {
        if (!record.segment) refuse("public symbols with a fixed frame are");
        const auto& section = data->sections[*record.segment];
        need(record.offset <= section.size, "public symbol " + record.name + " lies outside its segment");
        Symbol symbol;
        symbol.name = record.name;
        symbol.location = Location::Defined;
        symbol.section = *record.segment;
        symbol.value = record.offset;
        symbol.storage_class = external_class;
        // OMF records no symbol type. Inside a code segment only a routine
        // takes a public name in the assemblers this has met; see the plan.
        if (section.storage == Storage::Code) symbol.type = function_type;
        names_by_offset[*record.segment].try_emplace(record.offset, add(std::move(symbol)));
    }
    const auto first_external = data->symbols.size();
    for (const auto& record : module.externals) {
        Symbol symbol;
        symbol.name = record.name;
        symbol.storage_class = external_class;
        add(std::move(symbol));
    }

    charge(module.fixups.size() * sizeof(Relocation));
    for (const auto& fixup : module.fixups) {
        detail::task_checkpoint(control);
        if (fixup.self_relative) refuse("self-relative fixups are");
        if (fixup.location != omf::location::offset32 && fixup.location != omf::location::loader_offset32)
            refuse("fixups other than 32-bit offsets are");
        require_flat_frame(module, fixup);
        auto& section = data->sections[fixup.segment];
        const auto image = std::span(data->section_image).subspan(section.raw_offset, section.size);
        need(fixup.offset <= section.size && section.size - fixup.offset >= 4, "fixup field lies outside its segment");
        Relocation relocation;
        relocation.offset = fixup.offset;
        relocation.raw_type = dir32;
        relocation.width = 4;
        const auto displaced = std::int64_t(field_at(image, fixup.offset)) + static_cast<std::int32_t>(fixup.displacement);
        relocation.addend = displaced;
        if (fixup.target_kind == omf::Reference::External) {
            need(fixup.target < module.externals.size(), "fixup target refers to an unknown external");
            relocation.target = first_external + fixup.target;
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
