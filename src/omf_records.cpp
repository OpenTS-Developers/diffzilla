#include "diff_shared_input_limit.hpp"
#include "omf_records.hpp"

#include "diffzilla/model.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <unordered_map>

namespace diffzilla::omf {
namespace {
void need(bool condition, const char* message)
{
    if (!condition) throw ValidationError(std::string("OMF input: ") + message);
}

// A repeated-data block can nest; a real assembler stops after a few levels.
constexpr unsigned maximum_nesting = 32;

struct Cursor {
    std::span<const std::byte> body;
    std::size_t at = 0;

    bool done() const noexcept { return at == body.size(); }
    std::uint32_t integer(unsigned width)
    {
        need(width <= body.size() - at, "truncated record");
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n) value |= std::to_integer<std::uint32_t>(body[at + n]) << (n * 8);
        at += width;
        return value;
    }
    std::uint32_t wide_or_narrow(bool wide) { return integer(wide ? 4 : 2); }
    // One byte below 0x80, otherwise two with the high byte first.
    std::uint32_t index()
    {
        const auto first = integer(1);
        return first & 0x80 ? (first & 0x7f) << 8 | integer(1) : first;
    }
    std::span<const std::byte> take(std::size_t size)
    {
        need(size <= body.size() - at, "truncated record");
        const auto taken = body.subspan(at, size);
        at += size;
        return taken;
    }
    std::string name()
    {
        const auto text = take(integer(1));
        return {reinterpret_cast<const char*>(text.data()), text.size()};
    }
};

// A thread remembers a method and index for later fixups, across FIXUPP records.
struct Thread {
    bool set = false;
    Reference kind = Reference::Segment;
    std::uint32_t index = 0;
};

struct Reader {
    const Limits& limits;
    const NativeTaskControl* control;
    Module module;
    std::vector<std::string> names{std::string{}}; // Index zero means no name.
    std::array<Thread, 4> frame_threads, target_threads;
    std::unordered_map<std::string, std::uint32_t> comdats_by_name;
    std::size_t image = 0, expanded = 0;
    bool names_processor = false;
    struct LastData {
        bool in_comdat = false;
        std::uint32_t container = 0, offset = 0, size = 0;
        bool repeated = false;
    };
    std::optional<LastData> last_data;
    // Where the fields fixed up so far start, by segment.
    std::set<std::pair<std::uint32_t, std::uint32_t>> fixed_fields;

    void charge(std::size_t bytes)
    {
        need(bytes <= limits.retained_bytes - std::min(module.retained, limits.retained_bytes),
             "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        module.retained += bytes;
    }
    const std::string& lname(std::uint32_t index) const
    {
        need(index && index < names.size(), "name index is out of range");
        return names[index];
    }
    std::uint32_t segment_index(std::uint32_t index) const
    {
        need(index && index <= module.segments.size(), "segment index is out of range");
        return index - 1;
    }
    void grow(std::vector<std::byte>& contents, std::uint64_t size)
    {
        if (size <= contents.size()) return;
        const auto more = size - contents.size();
        need(more <= limits.image_bytes - std::min(image, limits.image_bytes), "segment data exceeds the image-byte limit");
        charge(static_cast<std::size_t>(more));
        image += static_cast<std::size_t>(more);
        contents.resize(static_cast<std::size_t>(size));
    }
    Segment& filled(std::uint32_t index)
    {
        auto& segment = module.segments[index];
        grow(segment.contents, segment.length);
        return segment;
    }
    // Whether a linker keeps the earlier fixup is not defined, so the field has no one meaning.
    void keep_fields(std::uint32_t segment, std::uint32_t offset, std::uint64_t size) const
    {
        const auto next = fixed_fields.lower_bound({segment, offset < 3 ? 0 : offset - 3});
        if (next != fixed_fields.end() && next->first == segment && next->second < offset + size)
            throw ValidationError("OMF input: segment " + module.segments[segment].name
                                  + " has data written again over a field with a fixup, which is unsupported");
    }
    void admit_section() const
    {
        need(module.segments.size() + module.comdats.size() < limits.segments, "segment limit exceeded");
    }

    void read_names(Cursor& c)
    {
        while (!c.done()) {
            names.push_back(c.name());
            charge(names.back().size() + sizeof(std::string));
        }
    }
    void read_segment(Cursor& c, bool wide)
    {
        // Phar Lap's Easy OMF-386 puts 32-bit fields in the 16-bit record types. Its processor
        // comment is in ordinary 32-bit modules too, but those use the 32-bit record types.
        need(wide || !names_processor, "Easy OMF-386 modules are unsupported");
        admit_section();
        const auto attributes = c.integer(1);
        Segment s;
        s.alignment = static_cast<std::uint8_t>(attributes >> 5);
        s.combination = static_cast<std::uint8_t>((attributes >> 2) & 7);
        s.use32 = attributes & 1;
        if (s.alignment == alignment::absolute) c.take(3); // Frame number and offset.
        s.length = c.wide_or_narrow(wide);
        if (attributes & 2) {
            // The big bit stands for the one length the field cannot hold.
            need(s.length == 0, "big segment has a nonzero length");
            s.length = wide ? std::uint64_t{1} << 32 : std::uint64_t{1} << 16;
        }
        s.name = lname(c.index());
        s.class_name = lname(c.index());
        c.index(); // Overlay name, ignored by every linker this format reached.
        need(c.done(), "unexpected data after a segment definition");
        charge(sizeof(Segment) + s.name.size() + s.class_name.size());
        module.segments.push_back(std::move(s));
    }
    void read_group(Cursor& c)
    {
        Group g;
        g.name = lname(c.index());
        while (!c.done()) {
            // The other component kinds belong to overlay linkers.
            need(c.integer(1) == 0xff, "unsupported group component");
            g.segments.push_back(segment_index(c.index()));
        }
        charge(sizeof(Group) + g.name.size() + g.segments.size() * sizeof(std::uint32_t));
        module.groups.push_back(std::move(g));
    }
    void read_publics(Cursor& c, bool wide, bool local)
    {
        c.index(); // The base group says nothing the segment does not.
        const auto segment = c.index();
        if (!segment) c.take(2); // Fixed frame number.
        while (!c.done()) {
            need(module.publics.size() < limits.symbols, "symbol limit exceeded");
            Public p;
            p.name = c.name();
            if (segment) p.segment = segment_index(segment);
            p.offset = c.wide_or_narrow(wide);
            p.local = local;
            c.index(); // Type index, meaningful only with debug records.
            charge(sizeof(Public) + p.name.size());
            module.publics.push_back(std::move(p));
        }
    }
    void add_external(External e)
    {
        need(module.externals.size() < limits.symbols, "symbol limit exceeded");
        charge(sizeof(External) + e.name.size());
        module.externals.push_back(std::move(e));
    }
    void read_externals(Cursor& c, bool local)
    {
        while (!c.done()) {
            External e;
            e.name = c.name();
            e.local = local;
            c.index(); // Type index.
            add_external(std::move(e));
        }
    }
    void read_comdat_externals(Cursor& c)
    {
        while (!c.done()) {
            External e;
            e.name = lname(c.index());
            e.comdat = true;
            c.index(); // Type index.
            add_external(std::move(e));
        }
    }
    static std::uint32_t communal_length(Cursor& c)
    {
        const auto first = c.integer(1);
        if (first <= 0x80) return first;
        need(first == 0x81 || first == 0x84 || first == 0x88, "invalid communal length");
        return c.integer(first == 0x81 ? 2 : first == 0x84 ? 3 : 4);
    }
    void read_communal(Cursor& c, bool local)
    {
        while (!c.done()) {
            External e;
            e.name = c.name();
            e.local = local;
            c.index(); // Type index.
            const auto kind = c.integer(1);
            need(kind == 0x61 || kind == 0x62, "unsupported communal data type");
            std::uint64_t size = communal_length(c);
            if (kind == 0x61) size *= communal_length(c); // Far data: a count and an element size.
            need(size && size <= UINT32_MAX, "communal data has an invalid size");
            e.communal = static_cast<std::uint32_t>(size);
            add_external(std::move(e));
        }
    }
    void read_comment(Cursor& c)
    {
        c.integer(1); // Purge and list attributes.
        const auto kind = static_cast<std::uint8_t>(c.integer(1));
        module.comment_classes.insert(kind);
        if (kind == comment::weak_external || kind == comment::lazy_external)
            while (!c.done()) {
                WeakDefault w;
                w.external = reference_index(c);
                w.fallback = reference_index(c);
                w.lazy = kind == comment::lazy_external;
                charge(sizeof(WeakDefault));
                module.weak_defaults.push_back(w);
            }
        else if (kind == comment::extension) module.extensions.insert(static_cast<std::uint8_t>(c.integer(1)));
        else if (kind == comment::processor) names_processor = true;
    }
    void read_comdat(Cursor& c, bool wide)
    {
        const auto flags = c.integer(1), attributes = c.integer(1), aligned = c.integer(1);
        const auto offset = c.wide_or_narrow(wide);
        c.index(); // Type index.
        need(!(flags & 2), "repeated data in a COMDAT is unsupported");
        need((attributes & 15) == 0, "a COMDAT without a segment is unsupported");
        c.index(); // The base group says nothing the segment does not.
        const auto segment = c.index();
        need(segment != 0, "a COMDAT with a fixed frame is unsupported");
        const auto& name = lname(c.index());
        const auto found = comdats_by_name.find(name);
        std::uint32_t index = 0;
        if (flags & 1) {
            need(found != comdats_by_name.end(), "COMDAT continuation has no first record");
            index = found->second;
            need(module.comdats[index].segment == segment_index(segment), "COMDAT continuation changes its segment");
        } else {
            need(found == comdats_by_name.end(), "COMDAT is defined twice");
            admit_section();
            Comdat comdat;
            comdat.name = name;
            comdat.segment = segment_index(segment);
            if (aligned) comdat.alignment = static_cast<std::uint8_t>(aligned);
            comdat.selection = static_cast<std::uint8_t>(attributes >> 4);
            comdat.local = flags & 4;
            comdat.data_in_code = flags & 8;
            // The name is stored here and in the lookup.
            charge(sizeof(Comdat) + 2 * name.size() + 64);
            index = static_cast<std::uint32_t>(module.comdats.size());
            comdats_by_name.emplace(name, index);
            module.comdats.push_back(std::move(comdat));
        }
        const auto data = c.take(c.body.size() - c.at);
        auto& contents = module.comdats[index].contents;
        need(offset == contents.size(), "COMDAT data does not follow the data before it");
        grow(contents, std::uint64_t(offset) + data.size());
        if (!data.empty()) std::memcpy(contents.data() + offset, data.data(), data.size());
        last_data = LastData{true, index, offset, static_cast<std::uint32_t>(data.size()), false};
    }
    // Line numbers cannot change a comparison, so lines of an unknown place are ignored.
    void read_lines(Cursor& c, bool wide, bool in_comdat)
    {
        Line place;
        place.in_comdat = in_comdat;
        if (in_comdat) c.integer(1); // Whether the record continues another.
        else c.index(); // Base group.
        const auto owner = c.index();
        if (in_comdat) {
            if (!owner || owner >= names.size()) return;
            const auto found = comdats_by_name.find(names[owner]);
            if (found == comdats_by_name.end()) return;
            place.container = found->second;
        } else {
            if (!owner || owner > module.segments.size()) return;
            place.container = owner - 1;
        }
        // Some writers leave a byte after the last entry.
        const std::size_t entry = wide ? 6 : 4;
        while (c.body.size() - c.at >= entry) {
            place.line = c.integer(2);
            place.offset = c.wide_or_narrow(wide);
            charge(sizeof(Line));
            module.lines.push_back(place);
        }
    }
    void read_enumerated(Cursor& c, bool wide)
    {
        const auto index = segment_index(c.index());
        const auto offset = c.wide_or_narrow(wide);
        const auto data = c.take(c.body.size() - c.at);
        auto& segment = filled(index);
        need(offset <= segment.contents.size() && data.size() <= segment.contents.size() - offset,
             "data record exceeds its segment");
        // A later record over the same bytes replaces them, as in a linker.
        keep_fields(index, offset, data.size());
        if (!data.empty()) std::memcpy(segment.contents.data() + offset, data.data(), data.size());
        last_data = LastData{false, index, offset, static_cast<std::uint32_t>(data.size()), false};
    }
    // Sizes a repeated block without expanding it, so that a small record
    // cannot ask for more memory than its segment holds.
    std::uint64_t repeated_size(Cursor& c, bool wide, std::uint64_t room, unsigned depth)
    {
        need(depth < maximum_nesting, "repeated data is nested too deeply");
        const std::uint64_t repeat = c.wide_or_narrow(wide);
        const auto blocks = c.integer(2);
        need(repeat, "repeated data has a zero repeat count");
        std::uint64_t size = 0;
        if (!blocks) size = c.take(c.integer(1)).size();
        else
            for (std::uint32_t n = 0; n < blocks; ++n) {
                detail::task_checkpoint(control);
                size += repeated_size(c, wide, room, depth + 1);
                need(size <= room, "repeated data exceeds its segment");
            }
        need(size == 0 || repeat <= room / size, "repeated data exceeds its segment");
        return size * repeat;
    }
    std::byte* expand(Cursor& c, bool wide, std::byte* out)
    {
        const std::uint64_t repeat = c.wide_or_narrow(wide);
        const auto blocks = c.integer(2);
        auto* const first = out;
        if (!blocks) {
            const auto content = c.take(c.integer(1));
            if (!content.empty()) std::memcpy(out, content.data(), content.size());
            out += content.size();
        } else
            for (std::uint32_t n = 0; n < blocks; ++n) out = expand(c, wide, out);
        const auto size = static_cast<std::size_t>(out - first);
        if (size)
            for (std::uint64_t n = 1; n < repeat; ++n) {
                if ((n & 4095) == 0) detail::task_checkpoint(control);
                std::memcpy(out, first, size);
                out += size;
            }
        return out;
    }
    void read_repeated(Cursor& c, bool wide)
    {
        const auto index = segment_index(c.index());
        const auto offset = c.wide_or_narrow(wide);
        auto& segment = filled(index);
        need(offset <= segment.contents.size(), "data record exceeds its segment");
        const std::uint64_t room = segment.contents.size() - offset;
        std::uint64_t size = 0;
        auto sizing = c;
        while (!sizing.done()) {
            size += repeated_size(sizing, wide, room - size, 0);
            need(size <= room, "repeated data exceeds its segment");
        }
        // Many records can fill one segment again and again, so the work has a limit and not only the result.
        need(size <= limits.image_bytes - std::min(expanded, limits.image_bytes), "repeated data exceeds the image-byte limit");
        expanded += static_cast<std::size_t>(size);
        keep_fields(index, offset, size);
        auto* out = segment.contents.data() + offset;
        while (!c.done()) out = expand(c, wide, out);
        last_data = LastData{false, index, offset, static_cast<std::uint32_t>(size), true};
    }
    static Reference frame_method(std::uint32_t method)
    {
        switch (method) {
        case 0: return Reference::Segment;
        case 1: return Reference::Group;
        case 2: return Reference::External;
        case 4: return Reference::Location;
        case 5: return Reference::Target;
        case 3: throw ValidationError("OMF input: specifying a frame number is unsupported");
        default: throw ValidationError("OMF input: invalid fixup frame method");
        }
    }
    static Reference target_method(std::uint32_t method)
    {
        switch (method & 3) {
        case 0: return Reference::Segment;
        case 1: return Reference::Group;
        case 2: return Reference::External;
        default: throw ValidationError("OMF input: specifying a frame number is unsupported");
        }
    }
    static bool indexed(Reference kind) { return kind != Reference::Location && kind != Reference::Target; }
    // Zero-based, with zero refused: every indexed reference names something.
    static std::uint32_t reference_index(Cursor& c)
    {
        const auto index = c.index();
        need(index != 0, "fixup reference has no index");
        return index - 1;
    }
    void read_thread(Cursor& c, std::uint32_t first)
    {
        const auto method = (first >> 2) & 7;
        Thread thread;
        thread.set = true;
        const bool frame = first & 0x40;
        thread.kind = frame ? frame_method(method) : target_method(method);
        if (indexed(thread.kind)) thread.index = reference_index(c);
        (frame ? frame_threads : target_threads)[first & 3] = thread;
    }
    void read_fixup(Cursor& c, std::uint32_t first, bool wide)
    {
        need(module.fixups.size() < limits.fixups, "relocation limit exceeded");
        need(last_data.has_value(), "fixup has no preceding data record");
        Fixup f;
        f.self_relative = !(first & 0x40);
        f.location = static_cast<std::uint8_t>((first >> 2) & 15);
        const auto within = (first & 3) << 8 | c.integer(1);
        const auto data = c.integer(1);
        if (data & 0x80) {
            const auto& thread = frame_threads[(data >> 4) & 3];
            need(thread.set, "fixup uses an undefined frame thread");
            f.frame_kind = thread.kind;
            f.frame = thread.index;
        } else {
            f.frame_kind = frame_method((data >> 4) & 7);
            if (indexed(f.frame_kind)) f.frame = reference_index(c);
        }
        if (data & 0x08) {
            const auto& thread = target_threads[data & 3];
            need(thread.set, "fixup uses an undefined target thread");
            f.target_kind = thread.kind;
            f.target = thread.index;
        } else {
            f.target_kind = target_method(data & 3);
            f.target = reference_index(c);
        }
        if (!(data & 0x04)) f.displacement = c.wide_or_narrow(wide);
        const unsigned width = f.location == location::offset32 || f.location == location::loader_offset32
                                       || f.location == location::pointer48
                                   ? (f.location == location::pointer48 ? 6 : 4)
                               : f.location == location::low8 || f.location == location::high8 ? 1
                               : f.location == location::pointer32                             ? 4
                                                                                               : 2;
        // A field on repeated data is defined for one iteration of its block.
        f.repeated = last_data->repeated;
        if (!f.repeated)
            need(within <= last_data->size && width <= last_data->size - within, "fixup field exceeds its data record");
        f.in_comdat = last_data->in_comdat;
        f.container = last_data->container;
        f.offset = last_data->offset + within;
        // The field's start is stored here and in the lookup.
        charge(sizeof(Fixup) + 64);
        if (!f.in_comdat) fixed_fields.emplace(f.container, f.offset);
        module.fixups.push_back(f);
    }
    void read_fixups(Cursor& c, bool wide)
    {
        while (!c.done()) {
            detail::task_checkpoint(control);
            const auto first = c.integer(1);
            if (first & 0x80) read_fixup(c, first, wide);
            else read_thread(c, first);
        }
    }
    void dispatch(std::uint8_t type, Cursor& c)
    {
        using namespace record;
        const bool wide = type & 1;
        switch (type) {
        case theadr:
        case lheadr:
            need(module.records.empty(), "object contains more than one module");
            module.name = c.name();
            break;
        case lnames:
        case llnames: read_names(c); break;
        case segdef:
        case segdef32: read_segment(c, wide); break;
        case grpdef: read_group(c); break;
        case pubdef:
        case pubdef32: read_publics(c, wide, false); break;
        case lpubdef:
        case lpubdef32: read_publics(c, wide, true); break;
        case extdef: read_externals(c, false); break;
        case lextdef:
        case lextdef32: read_externals(c, true); break;
        case cextdef: read_comdat_externals(c); break;
        case comdef: read_communal(c, false); break;
        case lcomdef: read_communal(c, true); break;
        case comdat:
        case comdat32: read_comdat(c, wide); break;
        case linnum:
        case linnum32: read_lines(c, wide, false); break;
        case linsym:
        case linsym32: read_lines(c, wide, true); break;
        case coment: read_comment(c); break;
        case ledata:
        case ledata32: read_enumerated(c, wide); break;
        case lidata:
        case lidata32: read_repeated(c, wide); break;
        case fixupp:
        case fixupp32: read_fixups(c, wide); break;
        default: break; // Counted below, for the caller to accept or refuse.
        }
    }
};
} // namespace

bool is_module(std::span<const std::byte> bytes) noexcept
{
    return !bytes.empty() && (bytes[0] == std::byte{record::theadr} || bytes[0] == std::byte{record::lheadr});
}

Module read_module(std::span<const std::byte> bytes, const Limits& limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(is_module(bytes), "object does not start with a module header");
    Reader reader{limits, control};
    bool ended = false;
    for (std::size_t at = 0; at < bytes.size();) {
        detail::task_checkpoint(control);
        need(bytes.size() - at >= 4, "truncated record header");
        const auto type = std::to_integer<std::uint8_t>(bytes[at]);
        const std::size_t length =
            std::to_integer<std::size_t>(bytes[at + 1]) | std::to_integer<std::size_t>(bytes[at + 2]) << 8;
        need(length >= 1 && length <= bytes.size() - at - 3, "record extends past the end of the object");
        const auto whole = bytes.subspan(at, 3 + length);
        // A zero checksum byte means the writer did not compute one.
        if (whole.back() != std::byte{0}) {
            unsigned sum = 0;
            for (const auto byte : whole) sum += std::to_integer<unsigned>(byte);
            need((sum & 255) == 0, "record checksum is wrong");
        }
        Cursor cursor{whole.subspan(3, length - 1)};
        reader.dispatch(type, cursor);
        ++reader.module.records[type];
        at += 3 + length;
        if (type == record::modend || type == record::modend32) {
            need(at == bytes.size(), "object has data after its module end");
            ended = true;
        }
    }
    need(ended, "object has no module end");
    return std::move(reader.module);
}

} // namespace diffzilla::omf
