#include "diffzilla/coff.hpp"
#include <set>

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <map>
#include <optional>

namespace diffzilla {
namespace {

constexpr std::uint64_t max_u32 = std::numeric_limits<std::uint32_t>::max();

std::uint32_t checked_u32(std::uint64_t value, std::string_view field) {
    if (value > max_u32) {
        throw ValidationError(std::string(field) + " exceeds the COFF 32-bit limit");
    }
    return static_cast<std::uint32_t>(value);
}

std::uint32_t characteristics(const Section& section) {
    if (!std::has_single_bit(section.alignment) || section.alignment > 8192) {
        throw ValidationError("unsupported COFF section alignment");
    }
    const auto alignment = (std::bit_width(section.alignment) << 20) | (section.comdat ? 0x1000u : 0u);
    switch (section.kind) {
    case SectionKind::Code:
        return 0x60000020u | alignment;
    case SectionKind::ReadOnlyData:
        return 0x40000040u | alignment;
    case SectionKind::Data:
        return 0xc0000040u | alignment;
    case SectionKind::Bss:
        return 0xc0000080u | alignment;
    }
    throw ValidationError("unsupported COFF section kind");
}

class StringTable {
public:
    std::uint32_t add(const std::string& name) {
        if (const auto found = offsets_.find(name); found != offsets_.end()) {
            return found->second;
        }
        const auto offset = checked_u32(size_, "string table offset");
        if (size_ >= max_u32 || name.size() > max_u32 - size_ - 1) {
            throw ValidationError("COFF string table is too large");
        }
        offsets_.emplace(name, offset);
        entries_.push_back(&name);
        size_ += name.size() + 1;
        return offset;
    }

    std::uint32_t size() const {
        return checked_u32(size_, "string table size");
    }

    const std::vector<const std::string*>& entries() const {
        return entries_;
    }

private:
    std::uint64_t size_ = 4;
    std::map<std::string, std::uint32_t, std::less<>> offsets_;
    std::vector<const std::string*> entries_;
};

struct SectionLayout {
    const Section* section = nullptr;
    std::array<std::byte, 8> name{};
    std::array<std::byte, 8> auxiliary_name{};
    std::uint32_t size = 0;
    std::uint32_t flags = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t reloc_offset = 0;
    std::vector<const Relocation*> relocations;
};

struct SymbolLayout {
    const Symbol* symbol = nullptr;
    std::optional<std::uint64_t> original_rva;
    std::array<std::byte, 8> name{};
    std::uint32_t index = 0;
    bool function_aux = false, weak_aux = false, common = false;
};

void put_u16(std::span<std::byte> output, std::size_t offset, std::uint16_t value) {
    output[offset] = static_cast<std::byte>(value & 0xffu);
    output[offset + 1] = static_cast<std::byte>((value >> 8) & 0xffu);
}

void put_u32(std::span<std::byte> output, std::size_t offset, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        output[offset + shift / 8] = static_cast<std::byte>((value >> shift) & 0xffu);
    }
}

void copy_name(std::array<std::byte, 8>& output, std::string_view name) {
    std::transform(name.begin(), name.end(), output.begin(),
                   [](char value) { return static_cast<std::byte>(static_cast<unsigned char>(value)); });
}

std::array<std::byte, 8> section_name(const std::string& name, StringTable& strings) {
    std::array<std::byte, 8> result{};
    if (name.size() <= result.size() && !name.starts_with('/')) {
        copy_name(result, name);
    } else {
        const auto reference = "/" + std::to_string(strings.add(name));
        if (reference.size() > result.size()) {
            throw ValidationError("COFF section string offset needs more than seven decimal digits");
        }
        copy_name(result, reference);
    }
    return result;
}

std::array<std::byte, 8> symbol_name(const std::string& name, StringTable& strings) {
    std::array<std::byte, 8> result{};
    if (name.size() <= result.size()) {
        copy_name(result, name);
    } else {
        put_u32(result, 4, strings.add(name));
    }
    return result;
}

std::uint32_t reserve(std::uint64_t& cursor, std::uint64_t size) {
    cursor = (cursor + 3u) & ~std::uint64_t{3};
    const auto offset = checked_u32(cursor, "file offset");
    if (size > max_u32 - cursor) {
        throw ValidationError("COFF file is too large");
    }
    cursor += size;
    return offset;
}

void write_symbol(std::span<std::byte> output, std::size_t offset,
                  const std::array<std::byte, 8>& name, std::uint32_t value,
                  std::uint16_t section, std::uint16_t type,
                  std::uint8_t storage, std::uint8_t auxiliary_count) {
    std::copy(name.begin(), name.end(), output.begin() + offset);
    put_u32(output, offset + 8, value);
    put_u16(output, offset + 12, section);
    put_u16(output, offset + 14, type);
    output[offset + 16] = static_cast<std::byte>(storage);
    output[offset + 17] = static_cast<std::byte>(auxiliary_count);
}

} // namespace

CoffArtifact emit_coff(const ExportPlan& plan, std::uint64_t max_bytes, std::span<const CoffDataView> data_views) {
    validate_plan(plan);
    const auto has_aux = [](const Symbol& s) { return s.kind == SymbolKind::Function && s.binding == SymbolBinding::External
        && std::holds_alternative<DefinedSymbol>(s.location) && s.size.has_value(); };
    const auto weak_count = std::ranges::count_if(plan.symbols(), [](const auto& symbol) {
        return std::holds_alternative<WeakUndefinedSymbol>(symbol.location);
    });
    // The linker allocates COMMON storage, so the object has no section for it, only symbols with their sizes.
    std::map<std::string_view, const Section*> common;
    for (const auto& section : plan.sections()) if (section.common) common.emplace(section.id, &section);
    if (plan.sections().size() - common.size() > 32767) {
        throw ValidationError("COFF supports at most 32767 sections in this writer");
    }
    const auto in_common = [&](const Symbol& symbol) {
        const auto* defined = common.empty() ? nullptr : std::get_if<DefinedSymbol>(&symbol.location);
        return defined && common.contains(defined->section_id);
    };
    const auto symbol_count = checked_u32(static_cast<std::uint64_t>(plan.sections().size() - common.size()) * 2
        + plan.symbols().size() + std::ranges::count_if(plan.symbols(), has_aux) + weak_count, "symbol count");

    std::vector<SectionLayout> sections;
    sections.reserve(plan.sections().size());
    for (const auto& section : plan.sections()) {
        if (!section.common) sections.push_back(SectionLayout{.section = &section});
    }
    std::ranges::sort(sections, [](const auto& left, const auto& right) {
        if (left.section->original_rva != right.section->original_rva) {
            return left.section->original_rva.value < right.section->original_rva.value;
        }
        return left.section->id < right.section->id;
    });
    std::map<StableId, std::uint16_t, std::less<>> section_numbers;
    for (std::size_t index = 0; index < sections.size(); ++index) {
        section_numbers.emplace(sections[index].section->id,
                                static_cast<std::uint16_t>(index + 1));
    }
    for (const auto& relocation : plan.relocations()) {
        auto& section = sections[section_numbers.at(relocation.source_section_id) - 1];
        section.relocations.push_back(&relocation);
        if (section.relocations.size() > 65535) {
            throw ValidationError("COFF section has more than 65535 relocations");
        }
    }

    StringTable strings;
    std::uint64_t cursor = 20 + static_cast<std::uint64_t>(sections.size()) * 40;
    for (auto& layout : sections) {
        const auto& section = *layout.section;
        layout.name = section_name(section.name, strings);
        layout.auxiliary_name = symbol_name(section.name, strings);
        layout.size = checked_u32(section_size(section), "section size");
        layout.flags = characteristics(section);
        std::ranges::sort(layout.relocations, [](const auto* left, const auto* right) {
            if (left->offset != right->offset) {
                return left->offset < right->offset;
            }
            return left->id < right->id;
        });
        if (std::holds_alternative<InitializedData>(section.storage) && layout.size != 0) {
            layout.raw_offset = reserve(cursor, layout.size);
        }
        if (!layout.relocations.empty()) {
            layout.reloc_offset = reserve(cursor, layout.relocations.size() * std::uint64_t{10});
        }
    }

    std::vector<SymbolLayout> symbols;
    symbols.reserve(plan.symbols().size());
    for (const auto& symbol : plan.symbols()) {
        auto& layout = symbols.emplace_back(SymbolLayout{.symbol = &symbol});
        if (const auto* defined = std::get_if<DefinedSymbol>(&symbol.location)) {
            layout.common = in_common(symbol);
            const auto& section = layout.common ? *common.at(defined->section_id)
                                                : *sections[section_numbers.at(defined->section_id) - 1].section;
            layout.original_rva = section.original_rva.value + defined->offset;
        } else if (const auto* external = std::get_if<UndefinedSymbol>(&symbol.location);
                   external && external->original_rva) {
            layout.original_rva = external->original_rva->value;
        }
    }
    // LINK keys a COMDAT on the first symbol defined in its section, so that
    // external symbol sorts before any local label at the same address.
    const auto keyed = [&](const SymbolLayout& layout) {
        const auto* defined = std::get_if<DefinedSymbol>(&layout.symbol->location);
        return defined && !layout.common && layout.symbol->binding == SymbolBinding::External
            && sections[section_numbers.at(defined->section_id) - 1].section->comdat;
    };
    // LINK allocates the COMMON symbols of one object from the last in its table to the first, so they go last, by
    // descending address.
    std::ranges::sort(symbols, [&](const auto& left, const auto& right) {
        if (left.common != right.common) return right.common;
        if (left.common) return *left.original_rva > *right.original_rva;
        if (left.original_rva != right.original_rva) {
            return left.original_rva && (!right.original_rva || *left.original_rva < *right.original_rva);
        }
        if (keyed(left) != keyed(right)) {
            return keyed(left);
        }
        return left.symbol->id < right.symbol->id;
    });
    std::map<StableId, std::uint32_t, std::less<>> symbol_indices;
    std::uint64_t slot = sections.size() * std::uint64_t{2};
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        auto& layout = symbols[index];
        layout.name = symbol_name(layout.symbol->name, strings);
        layout.index = checked_u32(slot, "symbol index");
        layout.function_aux = has_aux(*layout.symbol);
        symbol_indices.emplace(layout.symbol->id, layout.index);
        layout.weak_aux = std::holds_alternative<WeakUndefinedSymbol>(layout.symbol->location);
        slot += 1 + layout.function_aux + layout.weak_aux;
    }

    // Data views travel in the package tables, not in the object; the object only has to define what they relate.
    if (!data_views.empty()) {
        if (data_views.size() > 4096) throw ExportLimitError("data view relation limit");
        std::set<StableId> seen;
        std::vector<const CoffDataView*> ordered;
        for (const auto& view : data_views) ordered.push_back(&view);
        std::ranges::sort(ordered, {}, [](auto* v) { return std::pair(v->owner_id,v->view_id); });
        for (const auto* item : ordered) {
            const auto& v = *item;
            if (!seen.insert(v.view_id).second || v.owner_id == v.view_id || !v.owner_size
                || v.byte_offset >= v.owner_size || std::uint64_t(v.owner_rva.value) + v.byte_offset != v.view_rva.value
                || (v.extent && (!*v.extent || *v.extent > v.owner_size-v.byte_offset)))
                throw ValidationError("invalid data view geometry");
            for (const auto* text : {&v.evidence_id,&v.owner_id,&v.view_id})
                if (text->empty() || text->size()>4096) throw ValidationError("invalid data view identity");
            if(v.dependency_digest.size()!=64 || !std::ranges::all_of(v.dependency_digest,[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}))
                throw ValidationError("invalid data view digest");
            const auto owner = std::ranges::find(plan.symbols(),v.owner_id,&Symbol::id);
            const auto view = std::ranges::find(plan.symbols(),v.view_id,&Symbol::id);
            if(owner==plan.symbols().end() || view==plan.symbols().end() || owner->kind!=SymbolKind::Data || view->kind!=SymbolKind::Data)
                throw ValidationError("data view lacks Data primary dependency");
            if (std::holds_alternative<WeakUndefinedSymbol>(owner->location) || std::holds_alternative<WeakUndefinedSymbol>(view->location))
                throw ValidationError("data view cannot use a conditional weak primary");
            if (in_common(*owner) || in_common(*view)) throw ValidationError("data view cannot use a COMMON symbol");
            if(const auto* o=std::get_if<DefinedSymbol>(&owner->location)) {
                const auto* s=std::get_if<DefinedSymbol>(&view->location);
                if(!s || s->section_id!=o->section_id || s->offset!=o->offset+v.byte_offset
                    || sections[section_numbers.at(o->section_id)-1].section->kind==SectionKind::Code
                    || v.owner_size>section_size(*sections[section_numbers.at(o->section_id)-1].section)-o->offset)
                    throw ValidationError("data view COFF definition geometry");
            } else if(!std::holds_alternative<UndefinedSymbol>(view->location) || owner->binding!=SymbolBinding::External || view->binding!=SymbolBinding::External)
                throw ValidationError("data view foreign dependency binding");
        }
        for(const auto& v:data_views) if(seen.contains(v.owner_id)) throw ValidationError("The data view cannot use another view as its owner");
    }
    const auto symbol_offset = reserve(cursor, static_cast<std::uint64_t>(symbol_count) * 18);
    const auto string_offset = cursor;
    if (strings.size() > max_u32 - cursor) {
        throw ValidationError("COFF file is too large");
    }
    cursor += strings.size();
    CoffArtifact artifact;
    artifact.writer_version = weak_count ? weak_coff_writer_version : coff_writer_version;
    artifact.sections.reserve(sections.size());
    artifact.symbols.reserve(symbols.size());
    auto& output = artifact.bytes;
    if (cursor > output.max_size()) {
        throw ValidationError("COFF file exceeds this host's buffer size limit");
    }
    if (cursor > max_bytes) throw ExportLimitError("COFF object exceeds its byte limit");
    output.resize(static_cast<std::size_t>(cursor), std::byte{0});
    put_u16(output, 0, 0x014c);
    put_u16(output, 2, static_cast<std::uint16_t>(sections.size()));
    put_u32(output, 8, symbol_offset);
    put_u32(output, 12, symbol_count);

    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& layout = sections[index];
        const auto header = 20 + index * 40;
        std::copy(layout.name.begin(), layout.name.end(), output.begin() + header);
        put_u32(output, header + 16, layout.size);
        put_u32(output, header + 20, layout.raw_offset);
        put_u32(output, header + 24, layout.reloc_offset);
        put_u16(output, header + 32, static_cast<std::uint16_t>(layout.relocations.size()));
        put_u32(output, header + 36, layout.flags);

        if (layout.raw_offset != 0) {
            const auto& bytes = std::get<InitializedData>(layout.section->storage).bytes;
            std::copy(bytes.begin(), bytes.end(), output.begin() + layout.raw_offset);
        }
        for (std::size_t reloc_index = 0; reloc_index < layout.relocations.size(); ++reloc_index) {
            const auto& relocation = *layout.relocations[reloc_index];
            const auto offset = checked_u32(relocation.offset, "relocation offset");
            put_u32(output, static_cast<std::size_t>(layout.raw_offset) + offset,
                    static_cast<std::uint32_t>(relocation.addend));
            const auto record = layout.reloc_offset + reloc_index * 10;
            put_u32(output, record, offset);
            put_u32(output, record + 4, relocation.target_section_id.empty()
                ? symbol_indices.at(relocation.target_symbol_id)
                : (section_numbers.at(relocation.target_section_id) - 1u) * 2u);
            std::uint16_t type = 0;
            switch (relocation.kind) {
            case RelocationKind::Dir32:
                type = 0x0006;
                break;
            case RelocationKind::Rel32:
                type = 0x0014;
                break;
            default:
                throw ValidationError("unsupported COFF relocation kind");
            }
            put_u16(output, record + 8, type);
        }

        const auto record = symbol_offset + index * 36;
        write_symbol(output, record, layout.auxiliary_name, 0, static_cast<std::uint16_t>(index + 1), 0, 3, 1);
        put_u32(output, record + 18, layout.size);
        put_u16(output, record + 22, static_cast<std::uint16_t>(layout.relocations.size()));
        if (layout.section->comdat) {
            output[record + 32] = std::byte{2}; // IMAGE_COMDAT_SELECT_ANY
        }
        artifact.sections.push_back({layout.section->id, static_cast<std::uint32_t>(index + 1),
                                     layout.raw_offset});
    }

    for (std::size_t index = 0; index < symbols.size(); ++index) {
        const auto& layout = symbols[index];
        const auto& symbol = *layout.symbol;
        std::uint32_t value = 0;
        std::uint16_t section = 0;
        std::uint16_t raw_section = 0;
        if (const auto* defined = std::get_if<DefinedSymbol>(&symbol.location); defined && layout.common) {
            value = checked_u32(defined->common_size, "COMMON symbol size"); // Section 0 and this value mean COMMON.
        } else if (defined) {
            value = checked_u32(defined->offset, "symbol value");
            section = raw_section = section_numbers.at(defined->section_id);
        } else if (const auto* external = std::get_if<UndefinedSymbol>(&symbol.location); external && external->defines_absolute) {
            value = *external->original_absolute_value;
            raw_section = 0xFFFF; // IMAGE_SYM_ABSOLUTE; the record below has no section.
        }
        const auto record = static_cast<std::uint64_t>(symbol_offset) + layout.index * std::uint64_t{18};
        write_symbol(output, record, layout.name, value, raw_section,
                     symbol.kind == SymbolKind::Function ? 0x20 : 0,
                     layout.weak_aux ? 105 : symbol.binding == SymbolBinding::Local ? 3 : 2,
                     (layout.function_aux || layout.weak_aux) ? 1 : 0);
        if (layout.weak_aux) {
            const auto& weak = std::get<WeakUndefinedSymbol>(symbol.location);
            put_u32(output, record + 18, symbol_indices.at(weak.fallback_symbol_id));
            put_u32(output, record + 22, weak.search);
        }
        if (layout.function_aux) {
            put_u32(output, record + 22, checked_u32(*symbol.size, "function extent"));
            for (std::size_t next = index + 1; next < symbols.size(); ++next) if (symbols[next].symbol->kind == SymbolKind::Function
                && symbols[next].symbol->binding == SymbolBinding::External
                && std::holds_alternative<DefinedSymbol>(symbols[next].symbol->location)) {
                put_u32(output, record + 30, symbols[next].index); break;
            }
        }
        artifact.symbols.push_back({symbol.id, symbol_indices.at(symbol.id), section, value});
    }

    put_u32(output, static_cast<std::size_t>(string_offset), strings.size());
    auto next_string = static_cast<std::size_t>(string_offset) + 4;
    for (const auto* entry : strings.entries()) {
        for (const auto character : *entry) {
            output[next_string++] = static_cast<std::byte>(static_cast<unsigned char>(character));
        }
        ++next_string;
    }
    return artifact;
}

std::vector<std::byte> write_coff(const ExportPlan& plan) {
    return emit_coff(plan).bytes;
}

} // namespace diffzilla
