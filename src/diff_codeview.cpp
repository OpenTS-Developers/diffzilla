#include "diff_shared_input_limit.hpp"
#include "diff_codeview.hpp"
#include "diffzilla/diff_pdb.hpp"
#include <algorithm>
#include <set>

namespace diffzilla::diff
{
std::string_view debug_type_source_name(DebugTypeSource source) noexcept
{
    switch (source) {
    case DebugTypeSource::None:
        return "none";
    case DebugTypeSource::ObjectLocal:
        return "object-local";
    case DebugTypeSource::TypeServer:
        return "type-server";
    case DebugTypeSource::ResolvedTypeServer:
        return "resolved-type-server";
    case DebugTypeSource::Unsupported:
        return "unsupported";
    }
    return "unsupported";
}
namespace
{
// CodeView 5 leaves and symbols as the P0 probe observed them for VC5 and VC6.
constexpr std::uint16_t lf_modifier = 0x1001, lf_pointer = 0x1002, lf_array = 0x1003, lf_class = 0x1004,
                        lf_structure = 0x1005, lf_union = 0x1006, lf_enum = 0x1007, lf_procedure = 0x1008,
                        lf_mfunction = 0x1009, lf_typeserver = 0x0016;
constexpr std::uint16_t s_ldata32 = 0x1007, s_gdata32 = 0x1008;
constexpr std::uint16_t secrel = 0x0B;
constexpr std::size_t max_types = 1000000, max_depth = 64;

struct Bad {
    const char* what;
};
// Budget exhaustion ends the whole capture; other failures stay with one record.
struct Exhausted : Bad {
};
struct Budget {
    // `used` bounds the peak; `scratch` is the part freed when the capture returns
    // (record vectors and indexes over a shared PDB), so it is not retained.
    std::size_t used = 0, limit, work = 4000000;
    const NativeTaskControl* control;
    std::size_t scratch = 0;
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > work)
            throw Exhausted{{"CodeView work limit exceeded"}};
        work -= n;
    }
    void charge(std::size_t n)
    {
        if (n > limit - used)
            throw Exhausted{{"CodeView memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT}};
        used += n;
    }
    void transient(std::size_t n)
    {
        charge(n);
        scratch += n;
    }
};
struct Bytes {
    std::span<const std::byte> data;
    std::uint32_t u(std::size_t at, unsigned width) const
    {
        if (at > data.size() || width > data.size() - at)
            throw Bad{"truncated CodeView record"};
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n)
            value |= std::to_integer<std::uint32_t>(data[at + n]) << (8 * n);
        return value;
    }
    // A numeric leaf: (value, offset after it).
    std::pair<std::uint64_t, std::size_t> numeric(std::size_t at) const
    {
        const auto value = u(at, 2);
        if (value < 0x8000)
            return {value, at + 2};
        switch (value) {
        case 0x8000:
            if (u(at + 2, 1) & 0x80)
                throw Bad{"negative CodeView extent/offset"};
            return {u(at + 2, 1), at + 3};
        case 0x8001:
            if (u(at + 2, 2) & 0x8000)
                throw Bad{"negative CodeView extent/offset"};
            return {u(at + 2, 2), at + 4};
        case 0x8002:
            return {u(at + 2, 2), at + 4};
        case 0x8003:
            if (u(at + 2, 4) & 0x80000000u)
                throw Bad{"negative CodeView extent/offset"};
            return {u(at + 2, 4), at + 6};
        case 0x8004:
            return {u(at + 2, 4), at + 6};
        }
        throw Bad{"unsupported CodeView numeric leaf"};
    }
    // An enumerator value: the signed leaves keep their sign.
    std::pair<std::int64_t, std::size_t> signed_numeric(std::size_t at) const
    {
        const auto value = u(at, 2);
        if (value < 0x8000)
            return {value, at + 2};
        switch (value) {
        case 0x8000:
            return {static_cast<std::int8_t>(u(at + 2, 1)), at + 3};
        case 0x8001:
            return {static_cast<std::int16_t>(u(at + 2, 2)), at + 4};
        case 0x8002:
            return {u(at + 2, 2), at + 4};
        case 0x8003:
            return {static_cast<std::int32_t>(u(at + 2, 4)), at + 6};
        case 0x8004:
            return {u(at + 2, 4), at + 6};
        }
        throw Bad{"unsupported CodeView enumerator value"};
    }
    std::string pascal(std::size_t at) const
    {
        const auto length = u(at, 1);
        if (length > data.size() - at - 1)
            throw Bad{"truncated CodeView name"};
        std::string text(length, '\0');
        for (std::size_t n = 0; n < length; ++n)
            text[n] = static_cast<char>(data[at + 1 + n]);
        return text;
    }
};
struct Record {
    std::uint16_t kind = 0;
    std::size_t at = 0; // Offset of the length field in its section.
    Bytes body;
};
std::vector<Record> records(std::span<const std::byte> raw, std::size_t at, Budget& budget)
{
    std::vector<Record> out;
    const Bytes all{raw};
    while (at + 4 <= raw.size()) {
        budget.step();
        const auto length = all.u(at, 2);
        if (length < 2 || length > raw.size() - at - 2)
            throw Bad{"truncated CodeView record"};
        if (out.size() >= max_types)
            throw Bad{"CodeView record limit exceeded"};
        budget.transient(sizeof(Record) * 2);
        out.push_back({static_cast<std::uint16_t>(all.u(at + 2, 2)), at, Bytes{raw.subspan(at + 4, length - 2)}});
        at += 2 + length;
    }
    return out;
}
std::optional<std::uint64_t> primitive_size(std::uint32_t index)
{
    if (index & ~0x7FFu)
        return std::nullopt; // Reserved primitive modes are not aliases.
    if (index & 0x700)
        return (index & 0x700) == 0x400 ? std::optional<std::uint64_t>{4} : std::nullopt;
    switch (index & 0xFF) {
    case 0x10:
    case 0x20:
    case 0x30:
    case 0x70:
        return 1;
    case 0x11:
    case 0x21:
    case 0x71:
    case 0x72:
    case 0x73:
        return 2;
    case 0x12:
    case 0x22:
    case 0x40:
    case 0x74:
    case 0x75:
        return 4;
    case 0x13:
    case 0x23:
    case 0x41:
    case 0x76:
    case 0x77:
        return 8;
    case 0x42:
        return 10;
    }
    return std::nullopt;
}
std::string hex(std::uint32_t value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string text = "0x";
    for (int shift = 12; shift >= 0; shift -= 4)
        text += digits[(value >> shift) & 15];
    return text;
}
std::string primitive_name(std::uint32_t index)
{
    if (index & ~0x7FFu)
        return "primitive " + hex(index);
    if (index & 0x700)
        return primitive_name(index & 0xFF) + "*";
    switch (index & 0xFF) {
    case 0x03:
        return "void";
    case 0x10:
        return "signed char";
    case 0x11:
        return "short";
    case 0x12:
        return "long";
    case 0x13:
        return "__int64";
    case 0x20:
        return "unsigned char";
    case 0x21:
        return "unsigned short";
    case 0x22:
        return "unsigned long";
    case 0x23:
        return "unsigned __int64";
    case 0x30:
        return "bool";
    case 0x40:
        return "float";
    case 0x41:
        return "double";
    case 0x42:
        return "long double";
    case 0x70:
        return "char";
    case 0x71:
        return "wchar_t";
    case 0x72:
        return "short";
    case 0x73:
        return "unsigned short";
    case 0x74:
        return "int";
    case 0x75:
        return "unsigned int";
    case 0x76:
        return "__int64";
    case 0x77:
        return "unsigned __int64";
    }
    return "primitive " + hex(index);
}
DebugValueKind primitive_value_kind(std::uint32_t index)
{
    if (index & ~0x7FFu)
        return DebugValueKind::Unknown;
    if (index & 0x700)
        return (index & 0x700) == 0x400 ? DebugValueKind::Pointer32 : DebugValueKind::Unknown;
    switch (index) {
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x72:
    case 0x74:
    case 0x76:
        return DebugValueKind::SignedInteger;
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x23:
    case 0x73:
    case 0x75:
    case 0x77:
        return DebugValueKind::UnsignedInteger;
    case 0x30:
        return DebugValueKind::Boolean;
    case 0x70:
        return DebugValueKind::Character8;
    case 0x71:
        return DebugValueKind::Character16;
    case 0x40:
        return DebugValueKind::Float32;
    case 0x41:
        return DebugValueKind::Float64;
    case 0x42:
        return DebugValueKind::Float80;
    default:
        return DebugValueKind::Unknown;
    }
}
class Types
{
  public:
    Types(std::vector<Record> records, Budget& budget, std::uint32_t first = 0x1000)
        : records_(std::move(records)), budget_(budget), first_(first)
    {
        for (const auto& r : records_) {
            budget_.step();
            if ((r.kind == lf_class || r.kind == lf_structure || r.kind == lf_union) && !(r.body.u(2, 2) & 0x80)) {
                auto key = std::pair{r.kind, aggregate_name(r)};
                budget_.transient(256 + 4 * key.second.size());
                auto [at, inserted] = definitions_.emplace(std::move(key), &r);
                if (!inserted)
                    at->second = nullptr; // Ambiguous definitions are not resolved by order.
            }
        }
    }
    std::optional<std::uint64_t> size(std::uint32_t index, std::size_t depth = 0) const
    {
        budget_.step();
        if (depth > max_depth)
            throw Bad{"CodeView type nesting limit exceeded"};
        if (index < 0x1000)
            return primitive_size(index);
        const auto* record = find(index);
        if (!record)
            return std::nullopt;
        const auto& body = record->body;
        switch (record->kind) {
        case lf_modifier:
            return size(body.u(0, 4), depth + 1);
        case lf_pointer:
            return (body.u(4, 4) & 0x1F) == 0x0A && ((body.u(4, 4) >> 5) & 7) <= 1 ? std::optional<std::uint64_t>{4}
                                                                                   : std::nullopt;
        case lf_array:
            return body.numeric(8).first;
        case lf_class:
        case lf_structure:
        case lf_union: {
            const auto* definition = complete(*record);
            return definition ? std::optional{definition->body.numeric(aggregate_size_at(definition->kind)).first}
                              : std::nullopt;
        }
        case lf_enum:
            return size(body.u(4, 4), depth + 1);
        }
        return std::nullopt;
    }
    DebugValueKind value_kind(std::uint32_t index, std::size_t depth = 0) const
    {
        budget_.step();
        if (depth > max_depth)
            throw Bad{"CodeView scalar-type nesting limit exceeded"};
        if (index < 0x1000)
            return primitive_value_kind(index);
        const auto* record = find(index);
        if (!record)
            return DebugValueKind::Unknown;
        switch (record->kind) {
        case lf_modifier:
            return value_kind(record->body.u(0, 4), depth + 1);
        case lf_enum:
        case 0x1205: { // LF_BITFIELD: signedness belongs to its underlying type.
            const auto kind = value_kind(record->body.u(record->kind == lf_enum ? 4 : 0, 4), depth + 1);
            return kind == DebugValueKind::SignedInteger || kind == DebugValueKind::UnsignedInteger ||
                           kind == DebugValueKind::Boolean
                       ? kind
                       : DebugValueKind::Unknown;
        }
        case lf_pointer:
            return size(index) == 4 ? DebugValueKind::Pointer32 : DebugValueKind::Unknown;
        default:
            return DebugValueKind::Unknown;
        }
    }
    // LF_ENUMERATE names of an enum type (through modifiers); empty otherwise.
    DebugEnumerators enumerators(std::uint32_t index) const
    {
        DebugEnumerators out;
        for (std::size_t depth = 0; index >= 0x1000 && depth <= max_depth; ++depth) {
            budget_.step();
            const auto* record = find(index);
            if (!record)
                return out;
            if (record->kind == lf_modifier) {
                index = record->body.u(0, 4);
                continue;
            }
            if (record->kind != lf_enum)
                return out;
            std::set<std::uint32_t> seen;
            for (auto list = record->body.u(8, 4); list;) {
                if (!seen.insert(list).second)
                    throw Bad{"cyclic CodeView field list"};
                const auto* fields = find(list);
                if (!fields || fields->kind != 0x1203)
                    throw Bad{"missing CodeView enumerator list"};
                const auto& b = fields->body;
                list = 0;
                for (std::size_t at = 0; at < b.data.size();) {
                    budget_.step();
                    const auto pad = b.u(at, 1);
                    if (pad >= 0xF0) {
                        const auto n = pad & 15;
                        if (!n || n > b.data.size() - at)
                            throw Bad{"invalid CodeView field padding"};
                        at += n;
                        continue;
                    }
                    const auto leaf = b.u(at, 2);
                    if (leaf == 0x1404) { // LF_INDEX continuation
                        list = b.u(at + 4, 4);
                        break;
                    }
                    if (leaf != 0x0403) // LF_ENUMERATE_ST
                        throw Bad{"unsupported CodeView enumerator kind"};
                    if (out.size() >= 4096)
                        throw Bad{"CodeView enumerator limit exceeded"};
                    const auto [value, next] = b.signed_numeric(at + 4);
                    auto text = b.pascal(next);
                    at = next + 1 + text.size();
                    budget_.charge(64 + 2 * text.size());
                    out.emplace_back(value, std::move(text));
                }
            }
            return out;
        }
        return out;
    }
    std::string name(std::uint32_t index, std::size_t depth = 0) const
    {
        budget_.step();
        if (depth > max_depth)
            throw Bad{"CodeView type nesting limit exceeded"};
        if (index < 0x1000)
            return primitive_name(index);
        const auto* record = find(index);
        if (!record)
            return "type " + hex(index);
        const auto& body = record->body;
        switch (record->kind) {
        case lf_modifier:
            return ((body.u(4, 2) & 1) ? "const " : "") + name(body.u(0, 4), depth + 1);
        case lf_pointer:
            return name(body.u(0, 4), depth + 1) + "*";
        case lf_array: {
            const auto element = body.u(0, 4);
            const auto bytes = body.numeric(8).first;
            const auto each = size(element, depth + 1);
            return name(element, depth + 1) + "[" + (each && *each ? std::to_string(bytes / *each) : std::string{}) +
                   "]";
        }
        case lf_class:
        case lf_structure:
        case lf_union:
            return aggregate_name(*record);
        case lf_enum:
            return body.pascal(12);
        case lf_procedure:
            return "function";
        case lf_mfunction:
            return "member function";
        }
        return "type " + hex(index);
    }

    void layout(std::uint32_t index, DebugDataType& out) const
    {
        for (std::size_t depth = 0; depth <= max_depth; ++depth) {
            budget_.step();
            if (index < 0x1000) {
                out.layout_complete = out.size.has_value();
                return;
            }
            const auto* r = find(index);
            if (!r) {
                out.layout_diagnostic = "Type definition is unavailable";
                return;
            }
            if (r->kind == lf_modifier) {
                index = r->body.u(0, 4);
                continue;
            }
            if (r->kind != lf_class && r->kind != lf_structure && r->kind != lf_union) {
                out.layout_complete = out.size.has_value();
                return;
            }
            out.aggregate = true;
            out.union_layout = r->kind == lf_union;
            r = complete(*r);
            if (!r) {
                out.layout_diagnostic = "Aggregate definition is unavailable or ambiguous";
                return;
            }
            const auto declared_members = r->body.u(0, 2);
            auto list = r->body.u(4, 4);
            if (!list) {
                out.layout_complete = r->body.u(0, 2) == 0;
                if (!out.layout_complete)
                    out.layout_diagnostic = "Aggregate members are unavailable";
                return;
            }
            std::set<std::uint32_t> seen;
            // The declared count covers every field-list entry, with one per
            // overload of an LF_METHOD (as VC6 counts them), not only members.
            std::size_t entries = 0;
            bool vfptr = false;
            const auto add = [&](DebugField field) {
                if (out.fields.size() >= 4096)
                    throw Bad{"CodeView member limit exceeded"};
                if (!out.size || field.offset > *out.size || (field.size && *field.size > *out.size - field.offset))
                    throw Bad{"CodeView member exceeds aggregate"};
                budget_.charge(sizeof(DebugField) * 2 + 4 * (field.name.size() + field.type_name.size()));
                out.fields.push_back(std::move(field));
            };
            while (list) {
                budget_.step();
                budget_.transient(64);
                if (!seen.insert(list).second)
                    throw Bad{"cyclic CodeView field list"};
                const auto* fields = find(list);
                if (!fields || fields->kind != 0x1203)
                    throw Bad{"missing CodeView field list"};
                const auto& b = fields->body;
                std::size_t at = 0;
                list = 0;
                while (at < b.data.size()) {
                    budget_.step();
                    const auto pad = b.u(at, 1);
                    if (pad >= 0xF0) {
                        const auto n = pad & 15;
                        if (!n || n > b.data.size() - at)
                            throw Bad{"invalid CodeView field padding"};
                        for (unsigned i = 0; i < n; ++i)
                            if (b.u(at + i, 1) != 0xF0 + n - i)
                                throw Bad{"invalid CodeView field padding"};
                        at += n;
                        continue;
                    }
                    const auto leaf = b.u(at, 2);
                    if (leaf == 0x1404) { // LF_INDEX: continuation, not another member.
                        if (b.u(at + 2, 2))
                            throw Bad{"invalid CodeView continuation padding"};
                        list = b.u(at + 4, 4);
                        at += 8;
                        if (at != b.data.size())
                            throw Bad{"CodeView continuation is not terminal"};
                        break;
                    }
                    // Static members, nested types and methods occupy no
                    // storage in the object; they only count as entries.
                    if (leaf == 0x1406 || leaf == 0x1408) { // LF_STMEMBER, LF_NESTTYPE
                        at += 9 + b.pascal(at + 8).size();
                        ++entries;
                        continue;
                    }
                    if (leaf == 0x1407) { // LF_METHOD: overload count, method list, name
                        entries += b.u(at + 2, 2);
                        at += 9 + b.pascal(at + 8).size();
                        continue;
                    }
                    if (leaf == 0x140b) { // LF_ONEMETHOD: an introducing virtual adds its vtable offset.
                        const auto property = (b.u(at + 2, 2) >> 2) & 7;
                        const auto named = at + 8 + (property == 4 || property == 6 ? 4 : 0);
                        at = named + 1 + b.pascal(named).size();
                        ++entries;
                        continue;
                    }
                    if (leaf == 0x1409) { // LF_VFUNCTAB: the pointer a class introduces is at offset 0.
                        DebugField field;
                        field.name = "__vfptr";
                        field.type_name = "virtual table pointer";
                        field.type_index = b.u(at + 4, 4);
                        field.size = size(field.type_index);
                        field.value_kind = value_kind(field.type_index);
                        if (field.size != 4 || vfptr)
                            throw Bad{"invalid CodeView virtual table pointer"};
                        at += 8;
                        ++entries;
                        vfptr = true;
                        add(std::move(field));
                        continue;
                    }
                    if (leaf == 0x1400) { // LF_BCLASS: a base subobject, laid out like a by-value member.
                        DebugField field;
                        field.type_index = b.u(at + 4, 4);
                        const auto [offset, next] = b.numeric(at + 8);
                        field.offset = offset;
                        at = next;
                        field.size = size(field.type_index);
                        field.type_name = name(field.type_index);
                        field.name = field.type_name;
                        ++entries;
                        add(std::move(field));
                        continue;
                    }
                    if (leaf == 0x1401 || leaf == 0x1402) { // LF_VBCLASS, LF_IVBCLASS
                        out.layout_diagnostic = "Virtual base classes are not laid out";
                        return;
                    }
                    if (leaf != 0x1405) {
                        out.layout_diagnostic = "Unsupported CodeView member kind " + hex(leaf);
                        return; // Unknown records are not guessed to occupy zero bytes.
                    }
                    ++entries;
                    DebugField field;
                    const auto type = b.u(at + 4, 4);
                    field.type_index = type;
                    field.value_kind = value_kind(type);
                    field.enumerators = enumerators(type);
                    const auto [offset, next] = b.numeric(at + 8);
                    field.offset = offset;
                    field.name = b.pascal(next);
                    at = next + 1 + field.name.size();
                    if (const auto* bit = type >= 0x1000 ? find(type) : nullptr; bit && bit->kind == 0x1205) {
                        const auto underlying = bit->body.u(0, 4);
                        field.size = size(underlying);
                        field.type_name = name(underlying);
                        field.bit_size = static_cast<std::uint8_t>(bit->body.u(4, 1));
                        field.bit_offset = static_cast<std::uint8_t>(bit->body.u(5, 1));
                        if (!field.size || !*field.bit_size || *field.size > 8 ||
                            unsigned(*field.bit_offset) + unsigned(*field.bit_size) > *field.size * 8)
                            throw Bad{"invalid CodeView bitfield geometry"};
                    } else {
                        field.size = size(type);
                        field.type_name = name(type);
                    }
                    add(std::move(field));
                }
            }
            out.layout_complete = entries == declared_members &&
                                  std::ranges::all_of(out.fields, [](const auto& f) { return f.size.has_value(); });
            if (!out.layout_complete)
                out.layout_diagnostic = "Member count or some member type sizes are unavailable";
            // A class whose base already has a virtual table pointer shares it;
            // one at offset 0 beside another field there is not this layout.
            else if (vfptr && !out.union_layout &&
                     std::ranges::any_of(out.fields, [](const auto& f) { return f.name != "__vfptr" && f.offset < 4; })) {
                out.layout_complete = false;
                out.layout_diagnostic = "The virtual table pointer overlaps a member";
            }
            return;
        }
        throw Bad{"CodeView type nesting limit exceeded"};
    }

    void nested_layout(std::uint32_t index, DebugDataType& out) const
    {
        out.nested_layout_complete = out.layout_complete;
        if (!out.layout_complete) {
            out.nested_layout_diagnostic = "Top-level layout is partial";
            return;
        }
        std::vector<std::uint32_t> active{index};
        const auto expand = [&](const auto& self, const DebugField& parent, std::size_t depth) -> void {
            budget_.step();
            if (parent.type_index < 0x1000 || parent.bit_size)
                return;
            if (std::ranges::find(active, parent.type_index) != active.end())
                throw Bad{"cyclic CodeView by-value layout"};
            // A by-value array lists its elements (at most 256; character arrays
            // stay one text field), and each element expands like a member.
            auto resolved = parent.type_index;
            for (const Record* r = find(resolved); r && r->kind == lf_modifier; r = find(resolved))
                resolved = r->body.u(0, 4);
            if (const auto* array = resolved >= 0x1000 ? find(resolved) : nullptr; array && array->kind == lf_array) {
                const auto element = array->body.u(0, 4);
                const auto total = array->body.numeric(8).first;
                const auto each = size(element);
                const auto kind = value_kind(element);
                if (!each || !*each || total % *each || total / *each > 256 || kind == DebugValueKind::Character8 ||
                    kind == DebugValueKind::Character16)
                    return;
                if (depth >= 16)
                    throw Bad{"CodeView nested-layout depth limit exceeded"};
                active.push_back(parent.type_index);
                for (std::uint64_t n = 0; n < total / *each; ++n) {
                    budget_.step();
                    if (out.nested_fields.size() >= 4096)
                        throw Bad{"CodeView nested-member limit exceeded"};
                    DebugField item;
                    item.name = parent.name + "[" + std::to_string(n) + "]";
                    item.offset = parent.offset + n * *each;
                    item.size = each;
                    item.type_index = element;
                    item.value_kind = kind;
                    item.type_name = name(element);
                    item.enumerators = enumerators(element);
                    if (!out.size || item.offset > *out.size || *each > *out.size - item.offset)
                        throw Bad{"CodeView array element exceeds aggregate"};
                    budget_.charge(sizeof(DebugField) * 2 + 4 * (item.name.size() + item.type_name.size()));
                    out.nested_fields.push_back(item);
                    self(self, item, depth + 1);
                }
                active.pop_back();
                return;
            }
            DebugDataType nested;
            nested.size = size(parent.type_index);
            layout(parent.type_index, nested);
            if (!nested.aggregate)
                return; // Pointers and enums remain one labelled field.
            if (depth >= 16)
                throw Bad{"CodeView nested-layout depth limit exceeded"};
            if (!nested.layout_complete) {
                out.nested_layout_complete = false;
                out.nested_layout_diagnostic = "A nested aggregate layout is partial";
            }
            active.push_back(parent.type_index);
            for (auto field : nested.fields) {
                budget_.step();
                if (out.nested_fields.size() >= 4096)
                    throw Bad{"CodeView nested-member limit exceeded"};
                if (!out.size || parent.offset > *out.size || field.offset > *out.size - parent.offset)
                    throw Bad{"CodeView nested member exceeds aggregate"};
                field.offset += parent.offset;
                if (field.size && *field.size > *out.size - field.offset)
                    throw Bad{"CodeView nested member exceeds aggregate"};
                if (parent.name.size() + 1 + field.name.size() > 4096)
                    throw Bad{"CodeView nested-member path limit exceeded"};
                budget_.charge(sizeof(DebugField) * 2 +
                               4 * (parent.name.size() + 1 + field.name.size() + field.type_name.size()));
                field.name = parent.name + "." + field.name;
                // Traverse the owned local copy: vector growth cannot invalidate it.
                out.nested_fields.push_back(field);
                self(self, field, depth + 1);
            }
            active.pop_back();
        };
        for (const auto& field : out.fields)
            expand(expand, field, 0);
        if (!out.aggregate) { // A root array lists its elements as [0], [1], ...
            active.clear();
            DebugField root;
            root.type_index = index;
            expand(expand, root, 0);
        }
    }

  private:
    std::vector<Record> records_;
    Budget& budget_;
    std::uint32_t first_;
    std::map<std::pair<std::uint16_t, std::string>, const Record*> definitions_;
    const Record* find(std::uint32_t index) const
    {
        return index >= first_ && index - first_ < records_.size() ? &records_[index - first_] : nullptr;
    }
    static std::size_t aggregate_size_at(std::uint16_t kind) { return kind == lf_union ? 8 : 16; }
    static std::string aggregate_name(const Record& record)
    {
        return record.body.pascal(record.body.numeric(aggregate_size_at(record.kind)).second);
    }
    // A forward reference resolves to the definition of the same kind and name.
    const Record* complete(const Record& record) const
    {
        if (!(record.body.u(2, 2) & 0x80))
            return &record;
        budget_.step();
        const auto at = definitions_.find({record.kind, aggregate_name(record)});
        return at == definitions_.end() ? nullptr : at->second;
    }
};
} // namespace

namespace
{
DebugTypes read_debug_types(const Object& object, const PdbTypeServer* server, const NativeTaskControl* control,
                            std::size_t retained_limit)
{
    DebugTypes out;
    Budget budget{0, std::min(retained_limit, std::size_t{64 * 1024 * 1024}), 4000000, control};
    try {
        std::optional<Types> types;
        // An object that creates a precompiled header (/Yc /Z7) keeps its
        // object-local types in .debug$P, in the same format, and has no .debug$T.
        const bool precompiled = std::ranges::none_of(object.sections(), [](const auto& s) { return s.name == ".debug$T"; });
        const std::string_view type_section = precompiled ? ".debug$P" : ".debug$T";
        for (const auto& section : object.sections()) {
            if (section.name != type_section)
                continue;
            if (out.source != DebugTypeSource::None)
                throw Bad{"several .debug$T sections"};
            const auto raw = object.bytes(section);
            if (Bytes{raw}.u(0, 4) != 2)
                throw Bad{"unsupported .debug$T signature"};
            auto stream = records(raw, 4, budget);
            if (!stream.empty() && stream.front().kind == lf_typeserver) {
                if (stream.size() != 1)
                    throw Bad{"mixed type-server and local records"};
                out.source = DebugTypeSource::TypeServer;
                out.type_server_signature = stream.front().body.u(0, 4);
                out.type_server_age = stream.front().body.u(4, 4);
                out.type_server = stream.front().body.pascal(8);
                budget.charge(4 * out.type_server.size() + 256);
                if (server) {
                    if (server->signature() != *out.type_server_signature)
                        throw Bad{"PDB type-server signature mismatch"};
                    if (server->age() < *out.type_server_age)
                        throw Bad{"PDB type server is older than the object reference"};
                    types.emplace(records(server->records(), 0, budget), budget, server->first_type());
                    out.source = DebugTypeSource::ResolvedTypeServer;
                    out.type_server_sha256 = server->sha256();
                }
            } else {
                out.source = DebugTypeSource::ObjectLocal;
                types.emplace(std::move(stream), budget);
            }
        }
        if (server && out.source != DebugTypeSource::ResolvedTypeServer)
            throw Bad{"object does not reference a PDB type server"};
        for (const auto& section : object.sections()) {
            if (section.name != ".debug$S")
                continue;
            const auto raw = object.bytes(section);
            if (raw.size() < 4)
                continue;
            const auto start = Bytes{raw}.u(0, 4) == 2 ? 4 : 0;
            std::map<std::uint32_t, const Relocation*> type_fields;
            for (const auto& relocation : section.relocations) {
                budget.step();
                if (relocation.raw_type != secrel)
                    continue;
                budget.transient(128);
                const auto [at, inserted] = type_fields.emplace(relocation.offset, &relocation);
                if (!inserted)
                    at->second = nullptr;
            }
            for (const auto& record : records(raw, start, budget)) {
                if (record.kind != s_ldata32 && record.kind != s_gdata32)
                    continue;
                // The offset field is relocated SECREL to the definition.
                const auto field = record.at + 8;
                budget.step();
                const auto found = type_fields.find(static_cast<std::uint32_t>(field));
                if (found == type_fields.end())
                    continue;
                if (!found->second)
                    throw Bad{"ambiguous CodeView definition relocation"};
                const auto* relocation = found->second;
                if (relocation->addend != 0)
                    continue;
                (void)record.body.u(4, 4);
                (void)record.body.u(8, 2);
                (void)record.body.pascal(10);
                const auto index = record.body.u(0, 4);
                DebugDataType type;
                type.type_index = index;
                if (types) {
                    try {
                        type.size = types->size(index);
                        type.value_kind = types->value_kind(index);
                        type.type_name = types->name(index);
                        type.enumerators = types->enumerators(index);
                    } catch (const Exhausted&) {
                        throw;
                    } catch (const Bad& bad) {
                        // A malformed type leaves only this declaration unknown.
                        type = {};
                        type.type_index = index;
                        type.layout_complete = false;
                        type.layout_diagnostic = bad.what;
                        type.nested_layout_complete = false;
                        type.nested_layout_diagnostic = bad.what;
                        budget.charge(sizeof(DebugDataType) * 2 + 256 + 4 * type.nested_layout_diagnostic.size());
                        if (!out.data.emplace(relocation->target, std::move(type)).second)
                            throw Bad{"ambiguous CodeView data declaration"};
                        continue;
                    }
                    try {
                        types->layout(index, type);
                    } catch (const Bad& bad) {
                        type.fields.clear();
                        type.layout_complete = false;
                        type.layout_diagnostic = bad.what;
                    }
                    try {
                        types->nested_layout(index, type);
                    } catch (const Bad& bad) {
                        type.nested_fields.clear();
                        type.nested_layout_complete = false;
                        type.nested_layout_diagnostic = bad.what;
                    }
                } else if (index < 0x1000) {
                    type.size = primitive_size(index);
                    type.value_kind = primitive_value_kind(index);
                    type.type_name = primitive_name(index);
                    type.layout_complete = type.size.has_value();
                }
                budget.charge(sizeof(DebugDataType) * 2 + 256 +
                              4 * (type.type_name.size() + type.nested_layout_diagnostic.size()));
                if (!out.data.emplace(relocation->target, std::move(type)).second)
                    throw Bad{"ambiguous CodeView data declaration"};
            }
        }
    } catch (const Bad& bad) {
        out = {};
        out.source = DebugTypeSource::Unsupported;
        out.diagnostic = bad.what;
    }
    out.retained_bytes = out.source == DebugTypeSource::Unsupported ? 0 : budget.used - budget.scratch;
    return out;
}
} // namespace
DebugTypes read_object_debug_types(const Object& object, const NativeTaskControl* control, std::size_t limit)
{
    return read_debug_types(object, nullptr, control, limit);
}
DebugTypes read_type_server_debug_types(const Object& object, const PdbTypeServer& server,
                                        const NativeTaskControl* control, std::size_t limit)
{
    return read_debug_types(object, &server, control, limit);
}
} // namespace diffzilla::diff
