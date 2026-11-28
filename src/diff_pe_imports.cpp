#include "diff_shared_input_limit.hpp"
#include "diffzilla/pe_imports.hpp"
#include <algorithm>
#include <limits>
namespace diffzilla
{
struct PeImportLayoutData {
    std::string sha256;
    std::uint32_t image_size = 0;
    PeImportLimits limits;
    PeImportTable normal, delay;
    PeIatDirectory iat;
    DataDirectory bound;
    PeBoundImportTable bound_records;
    std::size_t retained = 0;
};
namespace
{
struct Refusal {
    PeImportState state;
    const char* problem;
    std::optional<std::uint32_t> rva;
};
[[noreturn]] void refuse(PeImportState state, const char* problem, std::optional<std::uint32_t> rva = {})
{
    throw Refusal{state, problem, rva};
}
struct Budget {
    const PeImportLimits& limits;
    const NativeTaskControl* control;
    std::size_t bytes = 16384, work = 0, descriptors = 0, entries = 0;
    void charge(std::size_t count)
    {
        if (count > limits.retained_bytes - bytes)
            refuse(PeImportState::Limited, "Import record retention limit reached" DIFFZILLA_SHARED_INPUT_LIMIT);
        bytes += count;
    }
    void step(std::size_t count = 1)
    {
        if (count > limits.work - work)
            refuse(PeImportState::Limited, "Import inspection work limit reached");
        const auto previous = work;
        work += count;
        if ((previous >> 10) != (work >> 10))
            detail::task_checkpoint(control);
    }
};
struct Backing {
    std::uint64_t begin, end, initialized_end, file;
};
class Reader
{
  public:
    Reader(const PeImage& image, Budget& budget) : image_(image), budget_(budget)
    {
        budget_.charge((image.sections().size() + 1) * sizeof(Backing) * 4);
        spans_.reserve(image.sections().size() + 1);
        spans_.push_back({0, image.header_size(), image.header_size(), 0});
        for (const auto& section : image.sections()) {
            const auto extent = std::max(section.raw_size, section.virtual_size);
            if (extent)
                spans_.push_back({section.rva, std::uint64_t{section.rva} + extent,
                                  std::uint64_t{section.rva} + section.raw_size, section.raw_offset});
        }
        std::ranges::sort(spans_, {}, &Backing::begin);
    }
    std::uint32_t address(std::uint64_t value) const
    {
        if (value > UINT32_MAX)
            refuse(PeImportState::Malformed, "Import RVA arithmetic overflow");
        return static_cast<std::uint32_t>(value);
    }
    std::uint32_t pointer(std::uint32_t value, bool rva_based) const
    {
        if (!value)
            return 0;
        if (!rva_based && value < image_.image_base())
            refuse(PeImportState::Malformed, "Legacy delay-import pointer precedes ImageBase");
        const auto rva = rva_based ? value : value - image_.image_base();
        if (rva >= image_.image_size())
            refuse(PeImportState::Malformed, "Import pointer leaves SizeOfImage", rva);
        return rva;
    }
    std::span<const std::byte> chunk(std::uint32_t rva, std::size_t maximum)
    {
        budget_.step();
        const auto after = std::ranges::upper_bound(spans_, std::uint64_t{rva}, {}, &Backing::begin);
        if (after == spans_.begin())
            refuse(PeImportState::MissingBacking, "Import metadata has no initialized backing", rva);
        const auto& span = *std::prev(after);
        if (rva >= span.initialized_end)
            refuse(PeImportState::MissingBacking, "Import metadata has no initialized backing", rva);
        const auto count = std::min<std::uint64_t>(maximum, span.initialized_end - rva);
        return image_.bytes().subspan(static_cast<std::size_t>(span.file + rva - span.begin),
                                      static_cast<std::size_t>(count));
    }
    std::uint32_t value(std::uint32_t rva, std::size_t width = 4)
    {
        std::uint32_t out = 0;
        for (std::size_t done = 0; done < width;) {
            const auto bytes = chunk(address(std::uint64_t{rva} + done), width - done);
            budget_.step(bytes.size());
            for (const auto byte : bytes)
                out |= std::to_integer<std::uint32_t>(byte) << (8 * done++);
        }
        return out;
    }
    std::optional<std::uint32_t> storage_value(std::uint32_t rva)
    {
        std::uint32_t result = 0;
        bool backed = true;
        for (unsigned n = 0; n < 4; ++n) {
            budget_.step();
            const auto at = address(std::uint64_t{rva} + n);
            const auto after = std::ranges::upper_bound(spans_, std::uint64_t{at}, {}, &Backing::begin);
            if (after == spans_.begin() || at >= std::prev(after)->end)
                refuse(PeImportState::MissingBacking, "IAT slot has no allocated image storage", at);
            const auto& span = *std::prev(after);
            if (at >= span.initialized_end)
                backed = false;
            else
                result |= std::to_integer<std::uint32_t>(image_.bytes()[span.file + at - span.begin]) << (8 * n);
        }
        return backed ? std::optional(result) : std::nullopt;
    }
    std::string name(std::uint32_t rva, std::uint64_t end = UINT64_MAX)
    {
        std::size_t length = 0;
        bool terminated = false;
        while (length <= budget_.limits.name_bytes && !terminated) {
            const auto at = std::uint64_t{rva} + length;
            if (at >= end)
                refuse(PeImportState::Malformed, "Import name has no terminator inside its directory", rva);
            const auto bytes = chunk(address(at), static_cast<std::size_t>(std::min<std::uint64_t>(
                                                      budget_.limits.name_bytes - length + 1, end - at)));
            for (const auto byte : bytes) {
                budget_.step();
                const auto c = std::to_integer<unsigned char>(byte);
                if (!c) {
                    terminated = true;
                    break;
                }
                ++length;
                if (length > budget_.limits.name_bytes)
                    refuse(PeImportState::Limited, "Import name length limit reached", rva);
            }
        }
        if (!terminated)
            refuse(PeImportState::Limited, "Import name length limit reached", rva);
        if (!length)
            refuse(PeImportState::Malformed, "Import name is empty", rva);
        budget_.charge(128 + length * 4);
        std::string out(length, '\0');
        for (std::size_t done = 0; done < length;) {
            const auto bytes = chunk(address(std::uint64_t{rva} + done), length - done);
            budget_.step(bytes.size());
            for (const auto byte : bytes)
                out[done++] = static_cast<char>(std::to_integer<unsigned char>(byte));
        }
        return out;
    }
    void symbol(PeImportedSymbol& out, bool rva_based)
    {
        if (out.lookup_value & 0x80000000u) {
            if (out.lookup_value & 0x7fff0000u)
                refuse(PeImportState::Malformed, "Import ordinal has reserved bits set", out.lookup_entry_rva);
            out.kind = PeImportedSymbolKind::Ordinal;
            out.ordinal = static_cast<std::uint16_t>(out.lookup_value & 0xffffu);
        } else {
            out.kind = PeImportedSymbolKind::Name;
            const auto at = pointer(out.lookup_value, rva_based);
            out.hint_name_rva = at;
            out.hint = static_cast<std::uint16_t>(value(at, 2));
            out.name = name(address(std::uint64_t{at} + 2));
        }
    }

  private:
    const PeImage& image_;
    Budget& budget_;
    std::vector<Backing> spans_;
};
bool absent(DataDirectory directory) { return !directory.rva && !directory.size; }
void directory_range(Reader& reader, DataDirectory directory, const PeImage& image)
{
    if (!directory.rva || !directory.size || std::uint64_t{directory.rva} + directory.size > image.image_size())
        refuse(PeImportState::Malformed, "Import directory address/size is inconsistent", directory.rva);
    (void)reader.address(std::uint64_t{directory.rva} + directory.size - 1);
}
PeImportTable table(const PeImage& image, Reader& reader, Budget& budget, PeImportKind kind, DataDirectory directory,
                    DataDirectory bound)
{
    PeImportTable out;
    out.kind = kind;
    out.directory = directory;
    if (absent(directory))
        return out;
    directory_range(reader, directory, image);
    const std::size_t width = kind == PeImportKind::Normal ? 20 : 32;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> iat_ranges;
    std::size_t imports = 0;
    for (std::uint64_t offset = 0; offset + width <= directory.size; offset += width) {
        const auto record = reader.address(std::uint64_t{directory.rva} + offset);
        std::array<std::uint32_t, 8> fields{};
        for (std::size_t n = 0; n < width / 4; ++n)
            fields[n] = reader.value(reader.address(std::uint64_t{record} + n * 4));
        if (std::ranges::all_of(fields, [](auto value) { return value == 0; })) {
            out.state = PeImportState::Complete;
            out.terminator_rva = record;
            out.descriptor_count = out.descriptors.size();
            out.import_count = imports;
            std::ranges::sort(iat_ranges);
            for (std::size_t n = 1; n < iat_ranges.size(); ++n)
                if (iat_ranges[n].first < iat_ranges[n - 1].second)
                    out.iat_slots_unique = false;
            return out;
        }
        if (budget.descriptors == budget.limits.descriptors)
            refuse(PeImportState::Limited, "Import descriptor limit reached", record);
        ++budget.descriptors;
        budget.charge(768);
        detail::task_progress(budget.control, "pe-import-descriptors", budget.descriptors);
        PeImportDescriptor descriptor;
        descriptor.index = out.descriptors.size();
        descriptor.rva = record;
        descriptor.raw = fields;
        descriptor.raw_fields = width / 4;
        const bool delay = kind == PeImportKind::Delay;
        descriptor.attributes = delay ? fields[0] : 0;
        if (delay && (descriptor.attributes & ~1u))
            refuse(PeImportState::Unsupported, "Delay-import attributes have unsupported reserved bits", record);
        descriptor.addresses_are_rvas = !delay || (descriptor.attributes & 1);
        const auto pointer = [&](std::uint32_t value) { return reader.pointer(value, descriptor.addresses_are_rvas); };
        descriptor.name_rva = pointer(fields[delay ? 1 : 3]);
        descriptor.iat_rva = pointer(fields[delay ? 3 : 4]);
        descriptor.lookup_rva = pointer(fields[delay ? 4 : 0]);
        descriptor.timestamp = fields[delay ? 7 : 1];
        descriptor.forwarder_chain = delay ? 0 : fields[2];
        if (delay) {
            descriptor.module_rva = pointer(fields[2]);
            descriptor.bound_iat_rva = pointer(fields[5]);
            descriptor.unload_iat_rva = pointer(fields[6]);
            if (descriptor.module_rva)
                descriptor.module_value = reader.value(descriptor.module_rva);
        }
        if (!descriptor.name_rva || !descriptor.iat_rva)
            refuse(PeImportState::Malformed, "Import descriptor omits its library name or IAT", record);
        descriptor.library = reader.name(descriptor.name_rva);
        descriptor.identity_basis = descriptor.lookup_rva ? PeImportIdentityBasis::LookupTable
                                    : !delay && !descriptor.timestamp && absent(bound)
                                        ? PeImportIdentityBasis::UnboundIat
                                        : PeImportIdentityBasis::OpaqueIat;
        const bool opaque = descriptor.identity_basis == PeImportIdentityBasis::OpaqueIat;
        const auto lookup = descriptor.lookup_rva ? descriptor.lookup_rva : descriptor.iat_rva;
        for (std::size_t index = 0;; ++index) {
            const auto lookup_rva = reader.address(std::uint64_t{lookup} + index * 4);
            const auto lookup_value = reader.value(lookup_rva);
            const auto iat_rva = reader.address(std::uint64_t{descriptor.iat_rva} + index * 4);
            const auto iat_value = lookup_rva == iat_rva ? std::optional(lookup_value) : reader.storage_value(iat_rva);
            descriptor.iat_values_complete &= iat_value.has_value();
            if (!lookup_value) {
                if (iat_value && *iat_value)
                    refuse(PeImportState::Malformed, "Import lookup/IAT terminators disagree", iat_rva);
                descriptor.lookup_terminator_rva = lookup_rva;
                descriptor.iat_terminator_rva = iat_rva;
                descriptor.iat_terminator_value = iat_value;
                break;
            }
            if (budget.entries == budget.limits.entries)
                refuse(PeImportState::Limited, "Import entry limit reached", lookup_rva);
            ++budget.entries;
            ++imports;
            budget.charge(512);
            if (!(budget.entries & 1023))
                detail::task_progress(budget.control, "pe-import-entries", budget.entries);
            PeImportedSymbol symbol;
            symbol.lookup_entry_rva = lookup_rva;
            symbol.lookup_value = lookup_value;
            symbol.iat_rva = iat_rva;
            symbol.iat_value = iat_value;
            // These optional tables supply the observed N slots. Their complete
            // allocation extents/terminators are not inferred from that count.
            if (descriptor.bound_iat_rva)
                symbol.bound_value = reader.value(reader.address(std::uint64_t{descriptor.bound_iat_rva} + index * 4));
            if (descriptor.unload_iat_rva)
                symbol.unload_value =
                    reader.value(reader.address(std::uint64_t{descriptor.unload_iat_rva} + index * 4));
            descriptor.symbols.push_back(std::move(symbol));
        }
        out.identities_complete &= !opaque || descriptor.symbols.empty();
        out.iat_values_complete &= descriptor.iat_values_complete;
        iat_ranges.emplace_back(descriptor.iat_rva, std::uint64_t{descriptor.iat_terminator_rva} + 4);
        out.descriptors.push_back(std::move(descriptor));
    }
    refuse(PeImportState::Malformed, "Import descriptor table has no terminator inside its declared size",
           directory.rva);
}
PeImportTable guarded_table(const PeImage& image, Reader& reader, Budget& budget, PeImportKind kind,
                            DataDirectory directory, DataDirectory bound)
{
    const auto start = budget.bytes;
    try {
        return table(image, reader, budget, kind, directory, bound);
    } catch (const Refusal& error) {
        // The failed local table has unwound and released its buffers. Work
        // remains consumed; no partial descriptor/name authority is published.
        budget.bytes = start;
        PeImportTable out;
        out.kind = kind;
        out.directory = directory;
        out.state = error.state;
        out.descriptor_count.reset();
        out.import_count.reset();
        out.identities_complete = false;
        out.iat_slots_unique = false;
        out.iat_values_complete = false;
        out.problem = error.problem;
        out.problem_rva = error.rva;
        return out;
    }
}
PeIatDirectory declared_iat(const PeImage& image, Reader& reader, Budget& budget, DataDirectory directory)
{
    PeIatDirectory out;
    out.directory = directory;
    if (absent(directory))
        return out;
    directory_range(reader, directory, image);
    if (directory.size % 4)
        refuse(PeImportState::Malformed, "Declared IAT size is not a whole DWORD array", directory.rva);
    for (std::uint64_t offset = 0; offset < directory.size; offset += 4) {
        const auto at = reader.address(std::uint64_t{directory.rva} + offset);
        if (budget.entries == budget.limits.entries)
            refuse(PeImportState::Limited, "Import entry limit reached", at);
        ++budget.entries;
        budget.charge(64);
        if (!(budget.entries & 1023))
            detail::task_progress(budget.control, "pe-import-iat-slots", budget.entries);
        const auto value = reader.storage_value(at);
        out.values_complete &= value.has_value();
        out.words.push_back({at, value});
    }
    out.slot_count = out.words.size();
    out.state = PeImportState::Complete;
    return out;
}
PeBoundImportTable bound_imports(const PeImage& image, Reader& reader, Budget& budget, DataDirectory directory)
{
    PeBoundImportTable out;
    out.directory = directory;
    if (absent(directory))
        return out;
    directory_range(reader, directory, image);
    const auto end = std::uint64_t{directory.rva} + directory.size;
    std::uint64_t offset = 0, names_begin = directory.size;
    std::size_t forwarders = 0;
    const auto room = [&](std::uint64_t at, std::uint64_t size) {
        if (at > directory.size || size > directory.size - at)
            refuse(PeImportState::Malformed, "Bound import record exceeds its directory", directory.rva);
    };
    for (;;) {
        room(offset, 8);
        const auto at = reader.address(std::uint64_t{directory.rva} + offset);
        const auto timestamp = reader.value(at);
        const auto name = reader.value(reader.address(std::uint64_t{at} + 4), 2);
        const auto count = reader.value(reader.address(std::uint64_t{at} + 6), 2);
        offset += 8;
        if (!timestamp && !name && !count) {
            out.terminator_rva = at;
            break;
        }
        if (name >= directory.size)
            refuse(PeImportState::Malformed, "Bound DLL name offset is outside its directory", at);
        names_begin = std::min<std::uint64_t>(names_begin, name);
        room(0, offset);
        if (budget.descriptors == budget.limits.descriptors)
            refuse(PeImportState::Limited, "Import descriptor limit reached", at);
        ++budget.descriptors;
        if (count > budget.limits.entries - budget.entries)
            refuse(PeImportState::Limited, "Bound forwarder limit reached", at);
        budget.charge(512);
        PeBoundImportDescriptor descriptor;
        descriptor.index = out.descriptors.size();
        descriptor.rva = at;
        descriptor.timestamp = timestamp;
        descriptor.name_offset = static_cast<std::uint16_t>(name);
        descriptor.name_rva = reader.address(std::uint64_t{directory.rva} + name);
        descriptor.forwarder_count = static_cast<std::uint16_t>(count);
        room(offset, std::uint64_t{count} * 8);
        detail::task_progress(budget.control, "pe-import-bound-descriptors", descriptor.index);
        for (std::size_t n = 0; n < count; ++n) {
            room(offset, 8);
            budget.step();
            ++budget.entries;
            budget.charge(256);
            const auto rva = reader.address(std::uint64_t{directory.rva} + offset);
            PeBoundForwarder forwarder;
            forwarder.index = n;
            forwarder.rva = rva;
            forwarder.timestamp = reader.value(rva);
            forwarder.name_offset = static_cast<std::uint16_t>(reader.value(reader.address(std::uint64_t{rva} + 4), 2));
            forwarder.reserved = static_cast<std::uint16_t>(reader.value(reader.address(std::uint64_t{rva} + 6), 2));
            if (forwarder.name_offset >= directory.size)
                refuse(PeImportState::Malformed, "Bound forwarder name offset is outside its directory", rva);
            names_begin = std::min<std::uint64_t>(names_begin, forwarder.name_offset);
            forwarder.name_rva = reader.address(std::uint64_t{directory.rva} + forwarder.name_offset);
            offset += 8;
            room(0, offset);
            out.reserved_fields_zero = out.reserved_fields_zero == true && !forwarder.reserved;
            descriptor.forwarders.push_back(std::move(forwarder));
            ++forwarders;
        }
        out.descriptors.push_back(std::move(descriptor));
    }
    out.name_storage_overlaps_records = names_begin < offset;
    for (auto& descriptor : out.descriptors) {
        detail::task_checkpoint(budget.control);
        descriptor.library = reader.name(descriptor.name_rva, end);
        for (auto& forwarder : descriptor.forwarders) {
            budget.step();
            forwarder.library = reader.name(forwarder.name_rva, end);
        }
    }
    out.descriptor_count = out.descriptors.size();
    out.forwarder_count = forwarders;
    out.state = PeImportState::Complete;
    return out;
}
PeBoundImportTable failed_bound(DataDirectory directory, const Refusal& error)
{
    PeBoundImportTable out;
    out.directory = directory;
    out.state = error.state;
    out.descriptor_count.reset();
    out.forwarder_count.reset();
    out.reserved_fields_zero.reset();
    out.name_storage_overlaps_records.reset();
    out.problem = error.problem;
    out.problem_rva = error.rva;
    return out;
}
struct AddressRoles {
    using Range = std::pair<std::uint64_t, std::uint64_t>;
    std::vector<Range> all, bound;
};
void merge_roles(std::vector<AddressRoles::Range>& ranges, Budget& budget)
{
    std::sort(ranges.begin(), ranges.end(), [&](const auto& a, const auto& b) {
        budget.step();
        return a < b;
    });
    std::size_t write = 0;
    for (const auto& range : ranges) {
        budget.step();
        if (write && range.first <= ranges[write - 1].second)
            ranges[write - 1].second = std::max(ranges[write - 1].second, range.second);
        else
            ranges[write++] = range;
    }
    ranges.resize(write);
}
AddressRoles address_roles(const PeImportTable& normal, const PeImportTable& delay, DataDirectory bound, Budget& budget)
{
    AddressRoles out;
    for (const auto* table : {&normal, &delay})
        for (const auto& descriptor : table->descriptors) {
            budget.step();
            const bool delayed = table->kind == PeImportKind::Delay;
            const bool address_data = delayed || descriptor.timestamp || !absent(bound);
            const auto add = [&](std::uint32_t rva, std::uint64_t size) {
                if (!rva || !size)
                    return;
                out.all.emplace_back(rva, std::uint64_t{rva} + size);
                if (address_data)
                    out.bound.emplace_back(rva, std::uint64_t{rva} + size);
            };
            add(descriptor.iat_rva, std::uint64_t{descriptor.iat_terminator_rva} + 4 - descriptor.iat_rva);
            add(descriptor.module_rva, descriptor.module_rva ? 4 : 0);
            add(descriptor.bound_iat_rva, descriptor.symbols.size() * 4ull);
            add(descriptor.unload_iat_rva, descriptor.symbols.size() * 4ull);
        }
    merge_roles(out.all, budget);
    merge_roles(out.bound, budget);
    return out;
}
bool overlaps(const std::vector<AddressRoles::Range>& ranges, std::uint32_t rva, Budget& budget)
{
    const auto at =
        std::lower_bound(ranges.begin(), ranges.end(), std::uint64_t{rva}, [&](const auto& range, auto value) {
            budget.step();
            return range.second <= value;
        });
    return at != ranges.end() && at->first < std::uint64_t{rva} + 4;
}
PeImportTable failed_table(const PeImportTable& source, const Refusal& error)
{
    PeImportTable out;
    out.kind = source.kind;
    out.directory = source.directory;
    out.state = error.state;
    out.descriptor_count.reset();
    out.import_count.reset();
    out.identities_complete = false;
    out.iat_slots_unique = false;
    out.iat_values_complete = false;
    out.problem = error.problem;
    out.problem_rva = error.rva;
    return out;
}
bool needs_identity(const PeImportTable& table)
{
    return std::ranges::any_of(table.descriptors, [](const auto& descriptor) {
        return descriptor.identity_basis != PeImportIdentityBasis::OpaqueIat && !descriptor.symbols.empty();
    });
}
void identify(PeImportTable& table, std::size_t raw_charge, const AddressRoles& roles, Reader& reader, Budget& budget)
{
    if (table.state != PeImportState::Complete)
        return;
    const auto start = budget.bytes;
    try {
        table.identities_complete = true;
        const auto& dangerous = table.kind == PeImportKind::Delay ? roles.all : roles.bound;
        for (auto& descriptor : table.descriptors) {
            const auto basis = descriptor.identity_basis;
            bool aliased = false;
            detail::task_progress(budget.control, "pe-import-identities", descriptor.index, table.descriptors.size());
            for (auto& symbol : descriptor.symbols) {
                budget.step();
                symbol.identity_basis = basis;
                if (basis != PeImportIdentityBasis::OpaqueIat) {
                    if (overlaps(dangerous, symbol.lookup_entry_rva, budget)) {
                        symbol.identity_basis = PeImportIdentityBasis::AddressStorageAlias;
                        aliased = true;
                    } else {
                        reader.symbol(symbol, table.kind != PeImportKind::Delay || descriptor.addresses_are_rvas);
                    }
                }
                table.identities_complete &= symbol.kind != PeImportedSymbolKind::Unknown;
            }
            if (aliased)
                descriptor.identity_basis = PeImportIdentityBasis::AddressStorageAlias;
        }
    } catch (const Refusal& error) {
        budget.bytes -= raw_charge + (budget.bytes - start);
        table = failed_table(table, error);
    }
}
void identify_tables(PeImportTable& normal, std::size_t normal_charge, PeImportTable& delay, std::size_t delay_charge,
                     DataDirectory bound, Reader& reader, Budget& budget)
{
    AddressRoles roles;
    try {
        roles = address_roles(normal, delay, bound, budget);
    } catch (const Refusal& error) {
        if (needs_identity(normal)) {
            budget.bytes -= normal_charge;
            normal = failed_table(normal, error);
        }
        if (needs_identity(delay)) {
            budget.bytes -= delay_charge;
            delay = failed_table(delay, error);
        }
        return;
    }
    identify(normal, normal_charge, roles, reader, budget);
    identify(delay, delay_charge, roles, reader, budget);
}
} // namespace
void validate_pe_import_limits(const PeImportLimits& limits)
{
    if (!limits.input_bytes || limits.input_bytes > 512ull * 1024 * 1024 || limits.retained_bytes < 16384 ||
        limits.retained_bytes > 128ull * 1024 * 1024 || !limits.sections || limits.sections > 65535 ||
        !limits.descriptors || limits.descriptors > 65536 || !limits.entries || limits.entries > 1048576 ||
        !limits.name_bytes || limits.name_bytes > 65536 || !limits.work || limits.work > 16000000)
        throw ValidationError("Invalid PE import inspection limits");
}
std::string_view pe_import_state_name(PeImportState state) noexcept
{
    switch (state) {
    case PeImportState::NotPresent:
        return "not-present";
    case PeImportState::Complete:
        return "complete";
    case PeImportState::Malformed:
        return "malformed";
    case PeImportState::MissingBacking:
        return "missing-backing";
    case PeImportState::Limited:
        return "limited";
    case PeImportState::Unsupported:
        return "unsupported";
    }
    return "invalid";
}
std::string_view pe_import_kind_name(PeImportKind kind) noexcept
{
    return kind == PeImportKind::Normal ? "normal" : kind == PeImportKind::Delay ? "delay" : "invalid";
}
std::string_view pe_import_identity_basis_name(PeImportIdentityBasis basis) noexcept
{
    switch (basis) {
    case PeImportIdentityBasis::LookupTable:
        return "lookup-table";
    case PeImportIdentityBasis::UnboundIat:
        return "unbound-iat";
    case PeImportIdentityBasis::OpaqueIat:
        return "opaque-iat";
    case PeImportIdentityBasis::AddressStorageAlias:
        return "address-storage-alias";
    }
    return "invalid";
}
const std::string& PeImportLayout::sha256() const noexcept { return data_->sha256; }
std::uint32_t PeImportLayout::image_size() const noexcept { return data_->image_size; }
const PeImportTable& PeImportLayout::normal() const noexcept { return data_->normal; }
const PeImportTable& PeImportLayout::delay() const noexcept { return data_->delay; }
const PeIatDirectory& PeImportLayout::declared_iat() const noexcept { return data_->iat; }
DataDirectory PeImportLayout::bound_directory() const noexcept { return data_->bound; }
const PeBoundImportTable& PeImportLayout::bound() const noexcept { return data_->bound_records; }
const PeImportLimits& PeImportLayout::limits() const noexcept { return data_->limits; }
std::size_t PeImportLayout::retained_bytes() const noexcept { return data_->retained; }
PeImportLayout inspect_pe_imports(const PeImage& public_image, const PeImportLimits& public_limits,
                                  const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto limits = public_limits;
    validate_pe_import_limits(limits);
    if (public_image.bytes().size() > limits.input_bytes || public_image.sections().size() > limits.sections)
        throw ExportLimitError("PE import input or section limit exceeded");
    // Without an observer, this synchronous walk cannot replace caller storage.
    // Keep ownership when progress can reenter and replace the supplied image.
    std::optional<PeImage> owned;
    if (control && control->progress)
        owned.emplace(public_image);
    const auto& image = owned ? *owned : public_image;
    auto data = std::make_shared<PeImportLayoutData>();
    data->sha256 = image.sha256();
    data->image_size = image.image_size();
    data->limits = limits;
    data->normal.directory = image.directory(ImageDirectory::Import);
    data->delay.kind = PeImportKind::Delay;
    data->delay.directory = image.directory(static_cast<ImageDirectory>(13));
    data->iat.directory = image.directory(ImageDirectory::ImportAddressTable);
    data->bound = image.directory(static_cast<ImageDirectory>(11));
    data->bound_records.directory = data->bound;
    detail::task_progress(control, "pe-import-image-owned", 0, 4);
    Budget budget{limits, control};
    try {
        Reader reader(image, budget);
        const auto normal_start = budget.bytes;
        data->normal = guarded_table(image, reader, budget, PeImportKind::Normal, data->normal.directory, data->bound);
        const auto normal_charge = budget.bytes - normal_start;
        const auto delay_start = budget.bytes;
        data->delay = guarded_table(image, reader, budget, PeImportKind::Delay, data->delay.directory, data->bound);
        const auto delay_charge = budget.bytes - delay_start;
        const auto start = budget.bytes;
        try {
            data->iat = declared_iat(image, reader, budget, data->iat.directory);
        } catch (const Refusal& error) {
            budget.bytes = start;
            data->iat.state = error.state;
            data->iat.slot_count.reset();
            data->iat.values_complete = false;
            data->iat.problem = error.problem;
            data->iat.problem_rva = error.rva;
        }
        identify_tables(data->normal, normal_charge, data->delay, delay_charge, data->bound, reader, budget);
        const auto bound_start = budget.bytes;
        try {
            data->bound_records = bound_imports(image, reader, budget, data->bound);
        } catch (const Refusal& error) {
            budget.bytes = bound_start;
            data->bound_records = failed_bound(data->bound, error);
        }
    } catch (const Refusal& error) {
        // Only backing-index admission can fail outside a component guard.
        if (!absent(data->bound))
            data->bound_records = failed_bound(data->bound, error);
        for (auto* out : {&data->normal, &data->delay})
            if (!absent(out->directory)) {
                out->state = error.state;
                out->descriptor_count.reset();
                out->import_count.reset();
                out->identities_complete = false;
                out->iat_slots_unique = false;
                out->iat_values_complete = false;
                out->problem = error.problem;
                out->problem_rva = error.rva;
            }
        if (!absent(data->iat.directory)) {
            data->iat.state = error.state;
            data->iat.slot_count.reset();
            data->iat.values_complete = false;
            data->iat.problem = error.problem;
            data->iat.problem_rva = error.rva;
        }
    }
    data->retained = budget.bytes;
    detail::task_progress(control, "pe-import-layout-ready", 4, 4);
    return PeImportLayout(std::move(data));
}
} // namespace diffzilla
