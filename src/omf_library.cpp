#include "omf_library.hpp"
#include "omf_cursor.hpp"

#include <algorithm>
#include <bit>
#include <vector>

namespace diffzilla::omf {
namespace {
constexpr std::uint8_t library_header = 0xf0, library_end = 0xf1;
constexpr std::uint8_t import_definition = 1; // Of an extension comment.

[[noreturn]] void fail(const std::string& message)
{
    throw ValidationError("OMF library input: " + message);
}
void check(bool condition, const char* message)
{
    if (!condition) fail(message);
}

bool usable_name(std::string_view name) { return !name.empty() && name.find('\0') == name.npos; }
std::string hex(std::size_t value)
{
    std::string digits;
    do digits.insert(digits.begin(), "0123456789abcdef"[value & 15]);
    while (value >>= 4);
    return "0x" + digits;
}

ImportDefinition read_import(Cursor c)
{
    c.take(3); // Attributes, class and subtype.
    const bool by_ordinal = c.integer(1) != 0;
    ImportDefinition out;
    out.symbol = c.name();
    out.dll = c.name();
    need(usable_name(out.symbol) && usable_name(out.dll), "import definition without a name");
    if (by_ordinal) out.ordinal = static_cast<std::uint16_t>(c.integer(2));
    else {
        const auto name = c.name();
        need(name.find('\0') == name.npos, "import definition has an invalid name");
        // An empty name means that the DLL exports the symbol under its own name.
        out.import_name = name.empty() ? out.symbol : std::string(name);
    }
    // Watcom 11 leaves stray bytes after the entry, so what follows is not checked.
    return out;
}

// Whether a record gives the module something of its own, besides what an import needs.
bool has_content(std::uint8_t type)
{
    using namespace record;
    switch (type) {
    case segdef: case segdef32: case pubdef: case pubdef32: case lpubdef: case lpubdef32: case comdef: case lcomdef:
    case comdat: case comdat32: case alias: return true;
    default: return false;
    }
}

// Reads the module at a page boundary, up to its end record.
LibraryModule read_entry(std::span<const std::byte> bytes, std::size_t start, const NativeTaskControl* control)
{
    LibraryModule out;
    out.offset = start;
    std::size_t imports = 0;
    bool content = false, damaged = false;
    const auto where = [&] {
        return "module " + (out.name.empty() ? std::string("without a name") : out.name) + " at " + hex(start);
    };
    for (std::size_t at = start, count = 0;; ++count) {
        if ((count & 255) == 0) detail::task_checkpoint(control);
        const auto next = record_at(bytes, at);
        if (!next) fail(where() + " has a damaged record at " + hex(at) + ", so the modules after it can't be found");
        const auto type = next->type;
        if (at == start) {
            try {
                out.name = Cursor(next->body).name();
            } catch (const ValidationError&) {
                // The module is still found, and its own reader refuses it.
            }
            if (!usable_name(out.name)) out.name = "unnamed@" + hex(start);
        } else if (type == record::theadr || type == record::lheadr || type == library_header || type == library_end)
            fail(where() + " has no end record");
        content |= has_content(type);
        const auto body = next->body.body;
        if (type == record::coment && body.size() >= 3 && body[1] == std::byte{comment::extension} &&
            body[2] == std::byte{import_definition}) {
            ++imports;
            try {
                need_checksum(*next);
                out.import = read_import(next->body);
            } catch (const ValidationError&) {
                damaged = true;
            }
        }
        at += next->whole.size();
        if (type == record::modend || type == record::modend32) {
            out.size = at - start;
            break;
        }
    }
    if (imports) {
        // An import record stands for one imported symbol and nothing else.
        out.kind = imports == 1 && !content && !damaged ? LibraryModule::Kind::Import : LibraryModule::Kind::Unsupported;
        if (out.kind == LibraryModule::Kind::Unsupported) out.import.reset();
    }
    return out;
}
} // namespace

bool is_library(std::span<const std::byte> bytes) noexcept
{
    return bytes.size() >= 2 && bytes[0] == std::byte{library_header} && bytes[1] != std::byte{1};
}

void read_library(std::span<const std::byte> bytes, const std::function<void(LibraryModule&&)>& found,
                  const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    check(is_library(bytes), "expected a library header");
    check(bytes.size() >= 10, "truncated library header");
    // The header record fills one page, so its length gives the page size.
    Cursor header{bytes.subspan(1, 8)};
    const std::size_t page = header.integer(2) + 3;
    check(page >= 16 && page <= 32768 && std::has_single_bit(page), "invalid page size");
    check(page <= bytes.size(), "truncated library header");
    // The dictionary is not read, but it ends the modules, and a cut-off file loses it first.
    const std::size_t dictionary = header.integer(4), blocks = header.integer(2);
    auto modules = bytes;
    if (blocks) {
        check(dictionary >= page && dictionary <= bytes.size() && blocks <= (bytes.size() - dictionary) / 512,
              "the dictionary is not inside the file");
        modules = bytes.first(dictionary);
    }
    for (std::size_t at = page;;) {
        detail::task_checkpoint(control);
        check(at < modules.size(), "the library has no end record");
        const auto type = std::to_integer<std::uint8_t>(modules[at]);
        if (type == library_end) break;
        if (type != record::theadr && type != record::lheadr) fail("no module starts at " + hex(at));
        auto module = read_entry(modules, at, control);
        at = (at + module.size + page - 1) / page * page;
        found(std::move(module));
    }
}

bool module_defines(std::span<const std::byte> module, std::string_view symbol, const NativeTaskControl* control)
{
    using namespace record;
    std::vector<std::uint32_t> name_indexes; // Of symbol, in the module's list of names.
    std::uint32_t names = 0;
    bool processor_386 = false, easy = false, defined = false;
    for (std::size_t at = 0; at < module.size();) {
        detail::task_checkpoint(control);
        auto next = record_at(module, at);
        need(next.has_value(), "damaged record");
        need_checksum(*next);
        at += next->whole.size();
        auto& c = next->body;
        const auto type = next->type;
        // Easy OMF-386 puts 32-bit fields in the 16-bit record types.
        const bool wide = (type & 1) || easy;
        switch (type) {
        case coment:
            if (c.body.size() == 7 && c.integer(2) >> 8 == comment::processor) {
                const auto text = c.take(5);
                processor_386 = std::string_view(reinterpret_cast<const char*>(text.data()), text.size()) == "80386";
            }
            break;
        case segdef: easy = processor_386; break;
        case lnames:
        case llnames:
            while (!c.done()) {
                ++names;
                if (c.name() == symbol) name_indexes.push_back(names);
            }
            break;
        case pubdef:
        case pubdef32:
            decode_publics(c, wide, [&](std::uint32_t, std::string_view name, std::uint32_t, std::uint16_t) { defined |= name == symbol; });
            break;
        case comdef:
            decode_communal(c, [&](std::string_view name, std::uint64_t) { defined |= name == symbol; });
            break;
        case comdat:
        case comdat32: {
            const auto head = decode_comdat(c, wide);
            defined |= !head.continuation && !head.local && std::ranges::binary_search(name_indexes, head.name);
            break;
        }
        case alias:
            while (!c.done()) {
                defined |= c.name() == symbol;
                c.name(); // What the alias stands for.
            }
            break;
        default: break;
        }
        if (defined) return true;
    }
    return false;
}

} // namespace diffzilla::omf
