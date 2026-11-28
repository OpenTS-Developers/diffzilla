#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include <algorithm>
#include <map>
namespace diffzilla::diff
{
namespace
{
bool known(PeImportState state) { return state == PeImportState::NotPresent || state == PeImportState::Complete; }
struct Work;
struct LibraryLess {
    Work* work;
    bool operator()(std::string_view, std::string_view) const;
};
struct Work {
    const PeImportCompareLimits& limits;
    const NativeTaskControl* control;
    std::size_t used = 0;
    std::map<std::string_view, std::size_t, LibraryLess> libraries;
    Work(const PeImportCompareLimits& limits, const NativeTaskControl* control)
        : limits(limits), control(control), libraries(LibraryLess{this})
    {
    }
    void step(std::size_t count = 1)
    {
        if (count > limits.work - used)
            throw ExportLimitError("PE import order work limit exceeded");
        const auto previous = used;
        used += count;
        if ((previous >> 10) != (used >> 10))
            detail::task_checkpoint(control);
    }
    bool equal(std::string_view a, std::string_view b)
    {
        step(a.size() == b.size() ? a.size() + 1 : 1);
        return a == b;
    }
    std::size_t library(std::string_view name)
    {
        const auto [at, inserted] = libraries.try_emplace(name, libraries.size());
        (void)inserted;
        return at->second;
    }
};
bool LibraryLess::operator()(std::string_view a, std::string_view b) const
{
    work->step(std::min(a.size(), b.size()) + 1);
    return a < b;
}
std::optional<bool> identity(const PeImportedSymbol& a, const PeImportedSymbol& b, Work& work)
{
    if (a.kind == PeImportedSymbolKind::Unknown || b.kind == PeImportedSymbolKind::Unknown)
        return {};
    if (a.kind != b.kind)
        return false;
    return a.kind == PeImportedSymbolKind::Name ? work.equal(a.name, b.name) : a.ordinal == b.ordinal;
}
std::optional<bool> hint(const PeImportedSymbol& a, const PeImportedSymbol& b)
{
    if (a.kind == PeImportedSymbolKind::Unknown || b.kind == PeImportedSymbolKind::Unknown)
        return {};
    return a.kind == b.kind && a.hint == b.hint;
}
template <class Predicate>
std::optional<bool> groups(const PeImportTable& a, const PeImportTable& b, Work& work, Predicate predicate)
{
    if (!known(a.state) || !known(b.state))
        return {};
    if (a.descriptors.size() != b.descriptors.size())
        return false;
    bool unknown = false;
    for (std::size_t index = 0; index < a.descriptors.size(); ++index) {
        work.step();
        const auto& x = a.descriptors[index];
        const auto& y = b.descriptors[index];
        if (!work.equal(x.library, y.library) || x.symbols.size() != y.symbols.size())
            return false;
        for (std::size_t slot = 0; slot < x.symbols.size(); ++slot) {
            work.step();
            const auto equal = predicate(x.symbols[slot], y.symbols[slot]);
            if (equal == false)
                return false;
            unknown |= !equal.has_value();
        }
    }
    return unknown ? std::nullopt : std::optional(true);
}
struct Slot {
    PeImportKind kind;
    std::size_t library;
    const PeImportedSymbol* symbol;
    bool ambiguous = false;
};
using Slots = std::vector<Slot>;
void append(Slots& slots, const PeImportTable& table, Work& work)
{
    for (const auto& descriptor : table.descriptors) {
        work.step();
        const auto library = work.library(descriptor.library);
        for (const auto& symbol : descriptor.symbols) {
            work.step();
            slots.push_back({table.kind, library, &symbol, false});
        }
    }
}
void sort(Slots& slots, Work& work)
{
    std::sort(slots.begin(), slots.end(), [&](const auto& a, const auto& b) {
        work.step();
        return a.symbol->iat_rva < b.symbol->iat_rva;
    });
    std::size_t write = 0;
    for (std::size_t begin = 0; begin < slots.size();) {
        work.step();
        auto physical = slots[begin];
        std::size_t end = begin + 1;
        while (end < slots.size() && slots[end].symbol->iat_rva == physical.symbol->iat_rva) {
            work.step();
            if (slots[end].kind != physical.kind || slots[end].library != physical.library ||
                identity(*slots[end].symbol, *physical.symbol, work) != true)
                physical.ambiguous = true;
            ++end;
        }
        slots[write++] = physical;
        begin = end;
    }
    slots.resize(write);
}
std::optional<bool> order(const Slots& a, const Slots& b, Work& work)
{
    // Equal-address claims share a physical slot. Only agreeing known raw
    // identities identify that slot; competing or opaque claims stay unknown.
    if (a.size() != b.size())
        return false;
    bool unknown = false;
    for (std::size_t index = 0; index < a.size(); ++index) {
        work.step();
        if (a[index].ambiguous || b[index].ambiguous) {
            unknown = true;
            continue;
        }
        if (a[index].kind != b[index].kind || a[index].library != b[index].library)
            return false;
        const auto equal = identity(*a[index].symbol, *b[index].symbol, work);
        if (equal == false)
            return false;
        unknown |= !equal.has_value();
    }
    return unknown ? std::nullopt : std::optional(true);
}
template <class Projection>
std::optional<bool> raw_slots(const Slots& a, const Slots& b, Work& work, Projection project)
{
    // Deduplicate only observed physical DWORDs, never their competing named
    // claims. All claims for one RVA read that same captured DWORD.
    std::size_t x = 0, y = 0;
    bool unknown = false;
    while (x < a.size() && y < b.size()) {
        work.step();
        const std::optional<std::uint32_t> av = project(*a[x].symbol), bv = project(*b[y].symbol);
        if (av && bv && *av != *bv)
            return false;
        unknown |= !av || !bv;
        const auto xrva = a[x].symbol->iat_rva, yrva = b[y].symbol->iat_rva;
        do {
            ++x;
            work.step();
        } while (x < a.size() && a[x].symbol->iat_rva == xrva);
        do {
            ++y;
            work.step();
        } while (y < b.size() && b[y].symbol->iat_rva == yrva);
    }
    if (x != a.size() || y != b.size())
        return false;
    return unknown ? std::nullopt : std::optional(true);
}
PeImportKindOrder compare(const PeImportTable& a, const PeImportTable& b, Work& work)
{
    PeImportKindOrder out;
    if (!known(a.state) || !known(b.state))
        return out;
    bool dlls = a.descriptors.size() == b.descriptors.size();
    bool fields = a.directory == b.directory && a.terminator_rva == b.terminator_rva &&
                  a.descriptors.size() == b.descriptors.size();
    for (std::size_t index = 0; index < std::min(a.descriptors.size(), b.descriptors.size()); ++index) {
        work.step();
        const auto& x = a.descriptors[index];
        const auto& y = b.descriptors[index];
        dlls &= work.equal(x.library, y.library);
        fields &= x.rva == y.rva && x.raw_fields == y.raw_fields && x.raw == y.raw;
    }
    out.dll_order_equal = dlls;
    out.descriptor_fields_equal = fields;
    out.lookup_import_order_equal =
        groups(a, b, work, [&](const auto& x, const auto& y) { return identity(x, y, work); });
    out.lookup_hint_sequence_equal = groups(a, b, work, hint);
    Slots x, y;
    append(x, a, work);
    append(y, b, work);
    sort(x, work);
    sort(y, work);
    out.physical_iat_import_order_equal = order(x, y, work);
    out.iat_slot_rvas_equal = raw_slots(x, y, work, [](const auto& slot) { return slot.iat_rva; });
    out.iat_raw_values_equal = raw_slots(x, y, work, [](const auto& slot) { return slot.iat_value; });
    return out;
}
PeBoundImportOrder compare_bound(const PeBoundImportTable& a, const PeBoundImportTable& b, Work& work)
{
    PeBoundImportOrder out;
    if (!known(a.state) || !known(b.state))
        return out;
    bool dlls = a.descriptors.size() == b.descriptors.size(), forwarders = dlls, timestamps = dlls;
    bool fields = dlls && a.directory == b.directory && a.terminator_rva == b.terminator_rva;
    for (std::size_t n = 0; n < std::min(a.descriptors.size(), b.descriptors.size()); ++n) {
        work.step();
        const auto& x = a.descriptors[n];
        const auto& y = b.descriptors[n];
        const auto library = work.equal(x.library, y.library);
        const auto count = x.forwarders.size() == y.forwarders.size();
        dlls &= library;
        forwarders &= library && count;
        timestamps &= x.timestamp == y.timestamp && count;
        fields &= x.rva == y.rva && x.timestamp == y.timestamp && x.name_offset == y.name_offset &&
                  x.forwarder_count == y.forwarder_count;
        for (std::size_t f = 0; f < std::min(x.forwarders.size(), y.forwarders.size()); ++f) {
            work.step();
            const auto& p = x.forwarders[f];
            const auto& q = y.forwarders[f];
            forwarders &= work.equal(p.library, q.library);
            timestamps &= p.timestamp == q.timestamp;
            fields &= p.rva == q.rva && p.timestamp == q.timestamp && p.name_offset == q.name_offset &&
                      p.reserved == q.reserved;
        }
    }
    out.dll_order_equal = dlls;
    out.forwarder_order_equal = forwarders;
    out.timestamp_sequence_equal = timestamps;
    out.record_fields_equal = fields;
    return out;
}
std::size_t entries(const PeImportLayout& layout)
{
    std::size_t out = 0;
    for (const auto* table : {&layout.normal(), &layout.delay()})
        for (const auto& descriptor : table->descriptors)
            out += descriptor.symbols.size();
    for (const auto& descriptor : layout.bound().descriptors)
        out += descriptor.forwarders.size();
    return out;
}
} // namespace
void validate_pe_import_compare_limits(const PeImportCompareLimits& limits)
{
    if (limits.retained_bytes < 4096 || limits.retained_bytes > 128ull * 1024 * 1024 || !limits.work ||
        limits.work > 64000000)
        throw ValidationError("Invalid PE import order limits");
}
std::string escaped_import_bytes(std::string_view input)
{
    if (input.size() > 1024 * 1024)
        throw ExportLimitError("Import spelling exceeds the presentation limit");
    constexpr char hex[] = "0123456789abcdef";
    constexpr char slash = static_cast<char>(92);
    std::string out;
    out.reserve(input.size());
    for (const auto value : input) {
        const auto c = static_cast<unsigned char>(value);
        if (c == 92) {
            out += slash;
            out += slash;
        } else if (c >= 32 && c <= 126)
            out += static_cast<char>(c);
        else {
            out += slash;
            out += 'x';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}
PeImportOrderComparison compare_pe_imports(const PeImportLayout& public_target, const PeImportLayout& public_base,
                                           const PeImportCompareLimits& public_limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto limits = public_limits;
    validate_pe_import_compare_limits(limits);
    const auto target = public_target, base = public_base;
    const auto count = entries(target) + entries(base);
    const auto descriptors = target.normal().descriptors.size() + target.delay().descriptors.size() +
                             base.normal().descriptors.size() + base.delay().descriptors.size() +
                             target.bound().descriptors.size() + base.bound().descriptors.size();
    const auto required = 4096ull + count * 3ull * sizeof(Slot) + descriptors * 256ull;
    if (required > limits.retained_bytes)
        throw ExportLimitError("PE import order retention limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    Work work{limits, control};
    detail::task_progress(control, "pe-import-orders-owned", 0, count);
    PeImportOrderComparison out;
    out.target_sha256 = target.sha256();
    out.base_sha256 = base.sha256();
    out.normal = compare(target.normal(), base.normal(), work);
    out.delay = compare(target.delay(), base.delay(), work);
    out.bound = compare_bound(target.bound(), base.bound(), work);
    const auto& x = target.declared_iat();
    const auto& y = base.declared_iat();
    if (known(x.state) && known(y.state)) {
        out.declared_iat_geometry_equal = x.directory == y.directory;
        bool values = x.words.size() == y.words.size(), unknown = false;
        for (std::size_t index = 0; index < std::min(x.words.size(), y.words.size()); ++index) {
            work.step();
            const auto av = x.words[index].value, bv = y.words[index].value;
            if (av && bv)
                values &= *av == *bv;
            else
                unknown = true;
        }
        out.declared_iat_values_equal = !values ? std::optional(false) : unknown ? std::nullopt : std::optional(true);
    }
    if (known(target.normal().state) && known(target.delay().state) && known(base.normal().state) &&
        known(base.delay().state)) {
        Slots a, b;
        append(a, target.normal(), work);
        append(a, target.delay(), work);
        append(b, base.normal(), work);
        append(b, base.delay(), work);
        sort(a, work);
        sort(b, work);
        out.combined_physical_import_order_equal = order(a, b, work);
    }
    detail::task_progress(control, "pe-import-orders-ready", count, count);
    return out;
}
} // namespace diffzilla::diff
