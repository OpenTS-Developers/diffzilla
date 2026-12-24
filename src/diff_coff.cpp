#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff.hpp"
#include "input_read.hpp"
#include "diff_codeview.hpp"
#include "diff_object_data.hpp"
#include "input_path.hpp"
#include "output_reads.hpp"
#include "omf_records.hpp"
#include "sha256.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <limits>
#include <numeric>
#include <unordered_map>

namespace diffzilla::diff {
namespace {
constexpr auto absent = std::numeric_limits<std::size_t>::max();
void need(bool condition, const char* message, CoffInputError::Kind kind = CoffInputError::Kind::Invalid)
{
    if (!condition) throw CoffInputError(message, kind);
}

struct Reader {
    std::span<const std::byte> data;
    Limits limits;
    const NativeTaskControl* control;
    std::size_t charged = 0, strings_at = 0, strings_size = 0;

    void charge(std::size_t bytes)
    {
        need(bytes <= limits.retained_bytes - std::min(charged, limits.retained_bytes), "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += bytes;
    }
    void range(std::uint64_t offset, std::uint64_t size) const
    {
        need(offset <= data.size() && size <= data.size() - offset, "truncated or out-of-range field");
    }
    std::uint32_t uint(std::size_t offset, unsigned width) const
    {
        range(offset, width);
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n) value |= std::to_integer<std::uint32_t>(data[offset + n]) << (n * 8);
        return value;
    }
    std::string text(std::size_t offset, std::size_t bound)
    {
        range(offset, bound);
        std::size_t n = 0;
        while (n < bound && data[offset + n] != std::byte{0}) {
            if ((n & 4095) == 0) detail::task_checkpoint(control);
            need(n < limits.name_bytes, "name limit exceeded");
            ++n;
        }
        need(n < bound, "unterminated string-table name");
        charge(n + 1);
        return {reinterpret_cast<const char*>(data.data() + offset), n};
    }
    std::string name(std::size_t at, bool section)
    {
        range(at, 8);
        if (uint(at, 4) == 0) {
            const auto offset = uint(at + 4, 4);
            if (!offset) return {};
            need(offset >= 4 && offset < strings_size, "symbol name points outside string table");
            return text(strings_at + offset, strings_size - offset);
        }
        std::size_t n = 0;
        while (n < 8 && data[at + n] != std::byte{0}) ++n;
        if (section && data[at] == std::byte{'/'}) {
            std::uint32_t offset = 0;
            const char* begin = reinterpret_cast<const char*>(data.data() + at + 1);
            auto parsed = std::from_chars(begin, begin + n - 1, offset);
            need(n > 1 && parsed.ec == std::errc{} && parsed.ptr == begin + n - 1,
                "invalid long section name");
            need(offset >= 4 && offset < strings_size, "section name points outside string table");
            return text(strings_at + offset, strings_size - offset);
        }
        need(n <= limits.name_bytes, "name limit exceeded");
        charge(n + 1);
        return {reinterpret_cast<const char*>(data.data() + at), n};
    }
};

Storage storage(std::string_view name, std::uint32_t flags)
{
    if (name.starts_with(".debug") || (flags & (0x200 | 0x800))) return Storage::Metadata;
    if (flags & (0x20 | 0x20000000)) return Storage::Code;
    if (flags & 0x80) return Storage::Bss;
    if (flags & 0x40) return flags & 0x80000000 ? Storage::Data : Storage::ReadOnlyData;
    return Storage::Metadata;
}
std::uint8_t relocation_width(std::uint16_t type)
{
    switch (type) {
    case 1: case 2: case 10: return 2;
    case 6: case 7: case 11: case 20: return 4;
    default: return 0;
    }
}
void index_incoming(ObjectData& data,Reader& r)
{
    r.charge(data.sections.size()*(sizeof(std::vector<IncomingAddress>)+sizeof(std::size_t)));
    data.incoming.resize(data.sections.size());std::vector<std::size_t> counts(data.sections.size());
    const auto destination=[&](const Relocation& field)->std::optional<std::pair<std::size_t,std::uint32_t>> {
        if(!field.raw_type)return {}; // A no-op entry deliberately has no primary target.
        const auto& target=data.symbols[field.target];
        if(target.location!=Location::Defined || !target.section)return {};
        const auto address=std::int64_t(target.value)+field.addend;
        if(address<0 || address>=data.sections[*target.section].size)return {};
        return std::pair{*target.section,static_cast<std::uint32_t>(address)};
    };
    detail::task_progress(r.control,"diff-coff-incoming",0,data.sections.size());
    for(const auto& section:data.sections)for(const auto& field:section.relocations) {
        detail::task_checkpoint(r.control);if(const auto target=destination(field))++counts[target->first];
    }
    for(std::size_t i=0;i<counts.size();++i) {
        r.charge(counts[i]*sizeof(IncomingAddress));data.incoming[i].reserve(counts[i]);
    }
    for(const auto& section:data.sections)for(const auto& field:section.relocations) {
        detail::task_checkpoint(r.control);
        if(const auto target=destination(field))data.incoming[target->first].push_back({target->second,
            section.storage==Storage::Code && field.raw_type==20});
    }
    for(std::size_t i=0;i<data.incoming.size();++i) {
        auto& values=data.incoming[i];std::size_t comparisons=0;
        std::ranges::sort(values,[&](const auto& a,const auto& b) {
            if((++comparisons&4095)==0)detail::task_checkpoint(r.control);return a.offset<b.offset;
        });
        std::size_t used=0;
        for(const auto value:values) {
            detail::task_checkpoint(r.control);
            if(used && values[used-1].offset==value.offset)values[used-1].code_rel32|=value.code_rel32;
            else values[used++]=value;
        }
        values.resize(used);detail::task_progress(r.control,"diff-coff-incoming",i+1,data.incoming.size());
    }
}
// Reading a symbol's extent looks at its own section's symbols in value order,
// so reading every function of an object is not quadratic in its symbols.
void index_section_symbols(ObjectData& data,const NativeTaskControl* control)
{
    data.section_symbols.resize(data.sections.size());data.section_functions.resize(data.sections.size());data.section_boundaries.resize(data.sections.size());
    for(std::size_t i=0;i<data.symbols.size();++i) {
        detail::task_checkpoint(control);const auto& symbol=data.symbols[i];
        if(!symbol.section || *symbol.section>=data.sections.size())continue;
        if(!symbol.section_symbol)data.section_symbols[*symbol.section].push_back(static_cast<std::uint32_t>(i));
        if(!symbol.section_symbol && !symbol.marker())data.section_boundaries[*symbol.section].push_back(static_cast<std::uint32_t>(i));
        if(symbol.function())data.section_functions[*symbol.section].push_back(static_cast<std::uint32_t>(i));
    }
    // Pushed in index order, so a stable sort by value leaves equal values by index.
    const auto by_value=[&](std::uint32_t i){return data.symbols[i].value;};
    for(auto* lists:{&data.section_symbols,&data.section_functions,&data.section_boundaries})for(auto& list:*lists) {
        detail::task_checkpoint(control);std::ranges::stable_sort(list,{},by_value);
    }
}
// A static function ends no later than the next function starts. A recorded size that says otherwise is not used.
void refuse_static_sizes(ObjectData& data,const NativeTaskControl* control)
{
    for(const auto& functions:data.section_functions) {
        auto start=std::numeric_limits<std::uint64_t>::max(),next=start;
        for(auto at=functions.rbegin();at!=functions.rend();++at) {
            detail::task_checkpoint(control);auto& symbol=data.symbols[*at];
            if(symbol.value!=start){next=start;start=symbol.value;} // Functions at one address share the next one.
            if(symbol.storage_class!=3 || !symbol.size || start+*symbol.size<=next)continue;
            symbol.refused_size=static_cast<std::uint32_t>(*symbol.size);
            symbol.size.reset();symbol.extent_source=ExtentSource::Unknown;
        }
    }
}
// A section's relocations by offset, so that reading one symbol looks only at the relocations near it.
void index_relocations(ObjectData& data,Reader& r)
{
    r.charge(data.sections.size()*sizeof(std::vector<std::uint32_t>));
    data.relocations_by_offset.resize(data.sections.size());
    for(std::size_t i=0;i<data.sections.size();++i) {
        const auto& fields=data.sections[i].relocations;auto& order=data.relocations_by_offset[i];
        r.charge(fields.size()*sizeof(std::uint32_t));order.reserve(fields.size());
        for(std::size_t n=0;n<fields.size();++n) {
            detail::task_checkpoint(r.control);
            if(fields[n].raw_type)order.push_back(static_cast<std::uint32_t>(n));
        }
        std::size_t comparisons=0;
        std::ranges::stable_sort(order,[&](std::uint32_t a,std::uint32_t b) {
            if((++comparisons&4095)==0)detail::task_checkpoint(r.control);return fields[a].offset<fields[b].offset;
        });
        add_symbol_extent_work(fields.size()+comparisons);
    }
}
// Finds the jump tables in front of functions. OMF gives a reference to one to the public before it, so this also gives
// it to the function that has the table.
void find_table_leads(ObjectData& data,Reader& r)
{
    bool found=false;
    std::vector<detail::TableLeads> leads(data.sections.size());
    for(std::size_t i=0;i<data.sections.size();++i) {
        const auto& section=data.sections[i];
        if(section.storage!=Storage::Code || data.section_functions[i].empty())continue;
        std::vector<detail::CodeAddress> addresses;addresses.reserve(data.relocations_by_offset[i].size());
        for(const auto n:data.relocations_by_offset[i]) {
            detail::task_checkpoint(r.control);const auto& field=section.relocations[n];
            if(!field.executable())continue;
            const auto& target=data.symbols[field.target];const auto at=std::int64_t(target.value)+field.addend;
            addresses.push_back({field.offset,field.raw_type==20,{}});
            if(target.location==Location::Defined && target.section==i && at>=0 && at<section.size)
                addresses.back().target=static_cast<std::uint32_t>(at);
            else if(target.location==Location::Defined && target.section && *target.section!=i) {
                const auto& other=data.sections[*target.section];const auto& starts=data.section_functions[*target.section];
                addresses.back().other_code=other.storage==Storage::Code && at<other.size && !starts.empty()
                    && at>=data.symbols[starts.front()].value;
            }
        }
        std::vector<std::uint32_t> names,functions;
        for(const auto n:data.section_boundaries[i])if(names.empty() || names.back()!=data.symbols[n].value)names.push_back(data.symbols[n].value);
        for(const auto n:data.section_functions[i])functions.push_back(data.symbols[n].value);
        const auto& store=data.sections_in_file?data.bytes:data.section_image;
        leads[i]=detail::prove_table_leads({std::span(store).subspan(section.raw_offset,section.size),addresses,names,functions,
            section.selection!=0},r.control);
        if(leads[i].empty())continue;
        found=true;
        for(const auto& lead:leads[i].leads)r.charge(sizeof(lead)+lead.tables.size()*sizeof(std::uint32_t));
        for(const auto& table:leads[i].unproven)r.charge(sizeof(table)+table.reason.size()+2*sizeof(leads[i].unproven_places[0]));
    }
    if(!found)return;
    data.table_leads=std::move(leads);
    if(data.sections_in_file)return;
    for(auto& section:data.sections)for(auto& field:section.relocations) {
        detail::task_checkpoint(r.control);
        if(!field.executable())continue;
        const auto& target=data.symbols[field.target];
        if(target.location!=Location::Defined || !target.section)continue;
        const auto at=std::int64_t(target.value)+field.addend;const auto* lead=data.table_leads[*target.section].covering(at);
        if(!lead)continue;
        const auto functions=std::span<const std::uint32_t>(data.section_functions[*target.section]);
        field.target=*std::ranges::lower_bound(functions,lead->entry,{},[&](std::uint32_t n){return data.symbols[n].value;});
        field.addend=at-lead->entry;
        // The field contains the addend, as in COFF.
        for(unsigned n=0;n<4;++n)data.section_image[section.raw_offset+field.offset+n]=
            static_cast<std::byte>(static_cast<std::uint32_t>(field.addend)>>(8*n));
    }
}
std::shared_ptr<ObjectData> read_coff_object(std::span<const std::byte> bytes, const Limits& limits,
    const NativeTaskControl* control, std::size_t& charged)
{
    Reader r{bytes, limits, control};
    r.range(0, 20);
    need(r.uint(0, 2) != 0x5a4d, "PE image supplied instead of an object");
    // A short import object shares the bigobj signature with version 0.
    const bool big = r.uint(0, 2) == 0 && r.uint(2, 2) == 0xffff;
    std::size_t header = 20, record = 18;
    std::uint32_t section_count = 0, symbol_at = 0, raw_symbols = 0;
    if (big) {
        need(r.uint(4, 2) >= 2, "import-object header is not supported here");
        r.range(0, 56);
        need(r.uint(6, 2) == 0x14c, "only i386 bigobj objects are supported", CoffInputError::Kind::UnsupportedMachine);
        need(bigobj_header(bytes), "anonymous object header is not a bigobj");
        section_count = r.uint(44, 4), symbol_at = r.uint(48, 4), raw_symbols = r.uint(52, 4);
        header = 56, record = 20;
    } else {
        need(r.uint(0, 2) == 0x14c, "Use a regular i386 COFF object file", CoffInputError::Kind::UnsupportedMachine);
        need(r.uint(16, 2) == 0, "object has an optional header");
        section_count = r.uint(2, 2), symbol_at = r.uint(8, 4), raw_symbols = r.uint(12, 4);
        need(section_count <= 32767, "section limit exceeded");
    }
    need(section_count <= limits.sections, "section limit exceeded");
    need(raw_symbols <= limits.symbols, "symbol limit exceeded");
    r.range(header, std::uint64_t(section_count) * 40);
    if (raw_symbols || symbol_at) {
        need(symbol_at >= header + std::uint64_t(section_count) * 40, "symbol table overlaps headers");
        r.range(symbol_at, std::uint64_t(raw_symbols) * record + 4);
        r.strings_at = symbol_at + std::size_t(raw_symbols) * record;
        r.strings_size = r.uint(r.strings_at, 4);
        need(r.strings_size >= 4, "invalid string-table size");
        r.range(r.strings_at, r.strings_size);
    }
    r.charge(bytes.size());
    r.charge(std::size_t(section_count) * (sizeof(Section) + 64));
    r.charge(std::size_t(raw_symbols) * (sizeof(Symbol) + sizeof(std::size_t) + 64));
    auto data = std::make_shared<ObjectData>();
    data->bytes.assign(bytes.begin(), bytes.end());
    data->bigobj = big;
    data->symbol_table = symbol_at;
    data->symbol_record = record;
    // All later reads, including hashing, use this owned capture.
    r.data = data->bytes;
    detail::task_progress(control, "diff-coff-parse", 0, raw_symbols + section_count);
    data->sections.reserve(section_count);
    data->symbols.reserve(raw_symbols);
    std::vector<std::size_t> raw_to_primary(raw_symbols, absent);
    std::vector<std::pair<std::size_t, std::uint32_t>> weak;
    // Line records per section, and the .bf base line each function names.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> line_tables(section_count);
    std::unordered_map<std::uint32_t, std::uint32_t> function_tags, base_lines;
    for (std::size_t i = 0; i < section_count; ++i) {
        detail::task_checkpoint(control);
        const auto at = header + i * 40;
        Section s;
        s.name = r.name(at, true);
        s.characteristics = r.uint(at + 36, 4);
        s.storage = storage(s.name, s.characteristics);
        s.size = r.uint(at + 16, 4);
        s.raw_offset = r.uint(at + 20, 4);
        const auto encoded = (s.characteristics >> 20) & 15;
        need(encoded != 15, "invalid section alignment");
        if (encoded) s.alignment = 1u << (encoded - 1);
        if (s.storage != Storage::Bss && s.size) {
            need(s.raw_offset >= header + std::uint64_t(section_count) * 40, "section payload overlaps headers");
            r.range(s.raw_offset, s.size);
        }
        const auto lines = r.uint(at + 34, 2);
        if (lines) r.range(r.uint(at + 28, 4), std::uint64_t(lines) * 6);
        line_tables[i] = {r.uint(at + 28, 4), lines};
        data->sections.push_back(std::move(s));
    }
    for (std::size_t raw = 0; raw < raw_symbols;) {
        detail::task_checkpoint(control);
        if ((raw & 1023) == 0) detail::task_progress(control, "diff-coff-symbols", raw, raw_symbols);
        const auto at = symbol_at + raw * record;
        // Auxiliary records keep their field offsets; bigobj pads each to 20 bytes.
        const auto aux = at + record;
        Symbol s;
        s.raw_index = static_cast<std::uint32_t>(raw);
        s.name = r.name(at, false);
        s.value = r.uint(at + 8, 4);
        const auto section = big ? static_cast<std::int32_t>(r.uint(at + 12, 4))
                                 : static_cast<std::int32_t>(static_cast<std::int16_t>(r.uint(at + 12, 2)));
        const auto fields = at + (big ? 16 : 14);
        s.type = static_cast<std::uint16_t>(r.uint(fields, 2));
        s.storage_class = static_cast<std::uint8_t>(r.uint(fields + 2, 1));
        const auto auxiliaries = r.uint(fields + 3, 1);
        need(auxiliaries <= raw_symbols - raw - 1, "auxiliary slots exceed symbol table");
        if (section > 0) {
            need(static_cast<std::size_t>(section) <= section_count, "invalid symbol section");
            s.location = Location::Defined;
            s.section = section - 1;
            auto& owner = data->sections[*s.section];
            need(s.value <= owner.size, "symbol offset exceeds section");
            s.section_symbol = s.storage_class == 3 && s.type == 0 && auxiliaries && s.value == 0 && s.name == owner.name;
            if (s.section_symbol) {
                if (owner.characteristics & 0x1000) {
                    owner.selection = static_cast<std::uint8_t>(r.uint(aux + 14, 1));
                    need(owner.selection >= 1 && owner.selection <= 7, "invalid COMDAT selection");
                    if (owner.selection == 5) {
                        const auto association = r.uint(aux + 12, 2) | (big ? r.uint(aux + 16, 2) << 16 : 0);
                        need(association && association <= section_count && association != static_cast<std::size_t>(section),
                            "invalid associative COMDAT section");
                        owner.associated_section = association - 1;
                    }
                }
            } else if (s.function() && auxiliaries && s.storage_class == 2) {
                const auto size = r.uint(aux + 4, 4);
                if (size) {
                    need(size <= owner.size - s.value, "function auxiliary extent exceeds section");
                    s.size = size;
                    s.extent_source = ExtentSource::FunctionAuxiliary;
                }
                function_tags[static_cast<std::uint32_t>(raw)] = r.uint(aux, 4);
            } else if (s.function() && auxiliaries && s.storage_class == 3) {
                // Static functions carry the same record; for initializers such as _$E1 its size is zero. A size
                // that cannot be right costs the function its size, not the object: see refuse_static_sizes too.
                const auto size = r.uint(aux + 4, 4);
                if (size > owner.size - s.value) s.refused_size = size;
                else if (size) {
                    s.size = size;
                    s.extent_source = ExtentSource::FunctionAuxiliary;
                }
                function_tags[static_cast<std::uint32_t>(raw)] = r.uint(aux, 4);
            } else if (s.storage_class == 101 && auxiliaries && s.name == ".bf") {
                base_lines[static_cast<std::uint32_t>(raw)] = r.uint(aux + 4, 2);
            }
        } else if (section == 0) s.location = s.value ? Location::Common : Location::Undefined;
        else if (section == -1) s.location = Location::Absolute;
        else {
            need(section == -2, "invalid special symbol section");
            s.location = Location::Debug;
        }
        raw_to_primary[raw] = data->symbols.size();
        if (s.storage_class == 105) {
            need(section == 0 && s.value == 0 && auxiliaries == 1, "invalid weak external");
            const auto search = r.uint(aux + 4, 4);
            need(search >= 1 && search <= 3, "unsupported weak-external search mode");
            s.weak = WeakExternal{0, search};
            weak.emplace_back(data->symbols.size(), r.uint(aux, 4));
        }
        data->symbols.push_back(std::move(s));
        raw += 1 + auxiliaries;
    }
    // COFF line records (/Zd): an entry with line 0 names a function by its
    // symbol index; later entries hold a section offset and a line relative to
    // the function's .bf line. A group that names no function in this section,
    // or one without its .bf line, is skipped. Facts: tests/fixtures/diff-toolchain/vc5-lines.json.
    for (std::size_t i = 0; i < section_count; ++i) {
        const auto [pointer, count] = line_tables[i];
        Symbol* function = nullptr;
        std::uint32_t base = 0;
        for (std::uint32_t n = 0; n < count; ++n) {
            if ((n & 1023) == 0) detail::task_checkpoint(control);
            const auto at = pointer + std::size_t(n) * 6;
            const auto address = r.uint(at, 4), line = r.uint(at + 4, 2);
            if (!line) {
                function = nullptr;
                const auto tag = function_tags.find(address);
                if (tag == function_tags.end() || raw_to_primary[address] == absent) continue;
                const auto found = base_lines.find(tag->second);
                auto& candidate = data->symbols[raw_to_primary[address]];
                if (found == base_lines.end() || candidate.section != i) continue;
                function = &candidate;
                base = found->second;
                r.charge(sizeof(SourceLine));
                function->source_lines.push_back({0, base});
                continue;
            }
            if (!function || address < function->value
                || address - function->value >= function->size.value_or(data->sections[i].size - function->value)) continue;
            r.charge(sizeof(SourceLine));
            function->source_lines.push_back({address - function->value, base + line});
        }
    }
    for (auto& symbol : data->symbols)
        std::ranges::stable_sort(symbol.source_lines, {}, &SourceLine::offset);
    for (const auto& [primary, fallback] : weak) {
        need(fallback < raw_to_primary.size() && raw_to_primary[fallback] != absent, "weak fallback is not a primary symbol");
        data->symbols[primary].weak->fallback = raw_to_primary[fallback];
    }
    r.charge(data->symbols.size());
    need(!cyclic_weak_externals(data->symbols, control), "cyclic weak externals");
    r.charge(section_count);
    std::vector<std::uint8_t> associated_colors(section_count);
    for (std::size_t first = 0; first < section_count; ++first) {
        auto current = first;
        while (!associated_colors[current]) {
            detail::task_checkpoint(control);
            associated_colors[current] = 1;
            if (!data->sections[current].associated_section) break;
            current = *data->sections[current].associated_section;
            need(associated_colors[current] != 1, "cyclic associative COMDAT sections");
        }
        current = first;
        while (associated_colors[current] == 1) {
            associated_colors[current] = 2;
            if (!data->sections[current].associated_section) break;
            current = *data->sections[current].associated_section;
        }
    }
    std::size_t total_relocations = 0;
    for (std::size_t i = 0; i < section_count; ++i) {
        auto& s = data->sections[i];
        const auto row = header + i * 40;
        const auto table = r.uint(row + 24, 4);
        std::uint64_t count = r.uint(row + 32, 2), begin = 0;
        if (s.characteristics & 0x01000000) {
            need(count == 65535, "invalid relocation-overflow count");
            r.range(table, 10);
            count = r.uint(table, 4);
            need(count > 65535 && r.uint(table + 4, 4) == 0 && r.uint(table + 8, 2) == 0,
                "invalid relocation-overflow sentinel");
            begin = 1;
        }
        need(count - begin <= limits.relocations - std::min(total_relocations, limits.relocations), "relocation limit exceeded");
        total_relocations += static_cast<std::size_t>(count - begin);
        r.range(table, count * 10);
        r.charge(static_cast<std::size_t>(count - begin) * sizeof(Relocation));
        s.relocations.reserve(static_cast<std::size_t>(count - begin));
        for (auto slot = begin; slot < count; ++slot) {
            detail::task_checkpoint(control);
            const auto at = static_cast<std::size_t>(table + slot * 10);
            Relocation relocation;
            relocation.offset = r.uint(at, 4);
            const auto raw_target = r.uint(at + 4, 4);
            relocation.raw_type = static_cast<std::uint16_t>(r.uint(at + 8, 2));
            relocation.width = relocation_width(relocation.raw_type);
            if (relocation.raw_type == 0) relocation.target = absent; // COFF no-op entry.
            else {
                need(raw_target < raw_to_primary.size() && raw_to_primary[raw_target] != absent,
                    "relocation target is not a primary symbol");
                relocation.target = raw_to_primary[raw_target];
                need(relocation.offset < s.size, "relocation offset exceeds section");
            }
            if (relocation.width) {
                need(s.storage != Storage::Bss && relocation.offset <= s.size
                    && relocation.width <= s.size - relocation.offset, "relocation field has no initialized backing");
                const auto value = r.uint(std::size_t(s.raw_offset) + relocation.offset, relocation.width);
                if (relocation.raw_type == 6 || relocation.raw_type == 20)
                    relocation.addend = static_cast<std::int32_t>(value);
                else if (relocation.raw_type == 1 || relocation.raw_type == 2)
                    relocation.addend = static_cast<std::int16_t>(value);
                else relocation.addend = value;
            }
            s.relocations.push_back(relocation);
        }
    }
    charged = r.charged;
    return data;
}
} // namespace

bool cyclic_weak_externals(std::span<const Symbol> symbols, const NativeTaskControl* control)
{
    std::vector<std::uint8_t> colors(symbols.size());
    for (std::size_t first = 0; first < symbols.size(); ++first) {
        detail::task_checkpoint(control);
        auto current = first;
        while (!colors[current]) {
            detail::task_checkpoint(control);
            colors[current] = 1;
            if (!symbols[current].weak) break;
            current = symbols[current].weak->fallback;
            if (colors[current] == 1) return true;
        }
        current = first;
        while (colors[current] == 1) {
            colors[current] = 2;
            if (!symbols[current].weak) break;
            current = symbols[current].weak->fallback;
        }
    }
    return false;
}

Object parse_coff(std::span<const std::byte> bytes, Limits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(bytes.size() <= limits.input_bytes, "input-byte limit exceeded");
    std::size_t charged = 0;
    auto data = omf::is_module(bytes) ? read_omf_object(bytes, limits, control, charged)
                                      : read_coff_object(bytes, limits, control, charged);
    Reader r{data->bytes, limits, control, charged};
    index_incoming(*data,r);
    index_section_symbols(*data,control);
    refuse_static_sizes(*data,control);
    index_relocations(*data,r);
    data->jump_tables=limits.jump_tables;
    if(limits.jump_tables==JumpTables::BeforeFunction)find_table_leads(*data,r);
    detail::Sha256 hash;
    for (std::size_t at = 0; at < data->bytes.size(); at += 65536) {
        detail::task_checkpoint(control);
        hash.update(std::span(data->bytes).subspan(at, std::min(std::size_t{65536}, data->bytes.size() - at)));
    }
    data->hash = hash.finish();
    if(!data->table_leads.empty()) {
        detail::Sha256 identity;
        identity.update("diffzilla/jump-tables-before-functions/v1:");
        identity.update(data->hash);
        data->identity = identity.finish();
    }
    data->retained = r.charged;
    auto* fields = data.get();
    Object object(std::move(data));
    fields->debug_types = read_object_debug_types(object, control, limits.retained_bytes-r.charged);
    fields->retained += fields->debug_types.retained_bytes;
    return object;
}

Object object_for(const Object& object, std::string_view compiler, const NativeTaskControl* control)
{
    const auto limits = object_limits(compiler);
    return object.data_->jump_tables == limits.jump_tables ? object : parse_coff(object.raw_bytes(), limits, control);
}

Object load_coff(const std::filesystem::path& path, Limits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto resolved = detail::ordered_input_path(path, control ? control->stop_token : std::stop_token{});
    return detail::parse_compiler_output<std::vector<std::byte>>(
        detail::physical_path(resolved),
        {"cannot open object file", "input-byte limit exceeded", "incomplete object read", "object changed while being read"},
        [](const char* message) { need(false, message); },
        [&](std::uint64_t size) {
            need(size <= limits.input_bytes, "input-byte limit exceeded");
            need(size <= limits.retained_bytes / 2, "reading the input exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        },
        control, detail::CompilerOutputRead{detail::OutputRead::Object, resolved},
        [&](const auto& bytes) {
            // parse_coff copies its public span input; charge the temporary capture too.
            auto budget = limits;
            budget.retained_bytes -= bytes.size();
            return parse_coff(bytes, budget, control);
        });
}
std::span<const Section> Object::sections() const noexcept { return data_->sections; }
std::span<const Symbol> Object::symbols() const noexcept { return data_->symbols; }
const DebugTypes& Object::debug_types() const noexcept
{
    return debug_evidence_ ? debug_evidence_->types : data_->debug_types;
}
std::span<const IncomingAddress> Object::incoming_addresses(std::size_t section) const
{
    need(section<data_->incoming.size(),"incoming-address section index is out of range");return data_->incoming[section];
}
const detail::TableLeads& Object::table_leads(std::size_t section) const
{
    static const detail::TableLeads none;
    return section<data_->table_leads.size() ? data_->table_leads[section] : none;
}
std::span<const std::uint32_t> Object::section_symbols(std::size_t section, bool include_markers) const
{
    need(section<data_->section_symbols.size(),"symbol section index is out of range");return include_markers ? data_->section_symbols[section] : data_->section_boundaries[section];
}
std::span<const std::uint32_t> Object::section_functions(std::size_t section) const
{
    need(section<data_->section_functions.size(),"function section index is out of range");return data_->section_functions[section];
}
std::span<const std::uint32_t> Object::relocations_by_offset(std::size_t section) const
{
    need(section<data_->relocations_by_offset.size(),"relocation section index is out of range");return data_->relocations_by_offset[section];
}
const std::string& Object::sha256() const noexcept { return data_->hash; }
std::span<const std::byte> Object::raw_bytes() const noexcept { return data_->bytes; }
bool Object::bigobj() const noexcept { return data_->bigobj; }
bool Object::sections_in_file() const noexcept { return data_->sections_in_file; }

bool bigobj_header(std::span<const std::byte> bytes) noexcept
{
    constexpr unsigned char id[16] = {0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b,
                                      0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8};
    const auto u16 = [&](std::size_t at) {
        return std::to_integer<unsigned>(bytes[at]) | std::to_integer<unsigned>(bytes[at + 1]) << 8;
    };
    if (bytes.size() < 56 || u16(0) != 0 || u16(2) != 0xffff || u16(4) < 2 || u16(6) != 0x14c) return false;
    for (std::size_t n = 0; n < 16; ++n)
        if (std::to_integer<unsigned char>(bytes[12 + n]) != id[n]) return false;
    return true;
}
std::size_t Object::symbol_table_offset() const noexcept { return data_->symbol_table; }
std::size_t Object::symbol_record_bytes() const noexcept { return data_->symbol_record; }
const std::string& Object::comparison_identity() const noexcept
{
    return debug_evidence_ ? debug_evidence_->identity : data_->identity.empty() ? data_->hash : data_->identity;
}
std::size_t Object::retained_bytes() const noexcept
{
    return data_->retained + (debug_evidence_ ? debug_evidence_->retained : 0);
}
std::span<const std::byte> Object::bytes(const Section& section) const
{
    if (section.storage == Storage::Bss) return {};
    const auto& store = data_->sections_in_file ? data_->bytes : data_->section_image;
    need(section.raw_offset <= store.size() && section.size <= store.size() - section.raw_offset,
        "invalid section payload view");
    return std::span(store).subspan(section.raw_offset, section.size);
}
} // namespace diffzilla::diff
