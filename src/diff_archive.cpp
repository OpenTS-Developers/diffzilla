#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_archive.hpp"
#include "input_read.hpp"
#include "diffzilla/diff.hpp"
#include "input_path.hpp"
#include "omf_library.hpp"
#include "output_reads.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <charconv>
#include <fstream>

namespace diffzilla::diff {
struct ArchiveData {
    std::vector<std::byte> bytes;
    std::vector<ArchiveMember> members;
    std::string hash;
    std::size_t retained = 0;
    bool omf = false;
};
namespace {
constexpr std::string_view archive_input = "COFF archive input: ", library_input = "OMF library input: ";
void need(bool good, const char *message) {
    if (!good)
        throw ValidationError(std::string(archive_input) + message);
}
std::string_view text(std::span<const std::byte> b) {
    return {reinterpret_cast<const char *>(b.data()), b.size()};
}
std::uint32_t integer(std::span<const std::byte> b, std::size_t at, unsigned width) {
    need(at <= b.size() && width <= b.size() - at, "truncated integer");
    std::uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= std::to_integer<std::uint32_t>(b[at + i]) << (8 * i);
    return value;
}
std::string_view trim(std::string_view s) {
    while (!s.empty() && s.back() == ' ')
        s.remove_suffix(1);
    while (!s.empty() && s.front() == ' ')
        s.remove_prefix(1);
    return s;
}
std::size_t decimal(std::string_view s) {
    s = trim(s);
    std::size_t value = 0;
    const auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
    need(!s.empty() && parsed.ec == std::errc{} && parsed.ptr == s.data() + s.size(),
         "invalid decimal member size/name offset");
    return value;
}
std::string hash(std::span<const std::byte> bytes, const NativeTaskControl *control) {
    detail::Sha256 h;
    for (std::size_t at = 0; at < bytes.size(); at += 65536) {
        detail::task_checkpoint(control);
        h.update(bytes.subspan(at, std::min(std::size_t{65536}, bytes.size() - at)));
    }
    return h.finish();
}
struct Reader {
    ArchiveLimits limits;
    const NativeTaskControl *control;
    std::string_view input = archive_input;
    std::size_t charged = 0;
    void charge(std::size_t n) {
        if (n > limits.retained_bytes - std::min(charged, limits.retained_bytes))
            throw ValidationError(std::string(input) + "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += n;
    }
    std::string name(std::string_view s) {
        need(!s.empty() && s.size() <= limits.name_bytes && s.find('\0') == s.npos,
             "invalid or oversized member/import name");
        charge(s.size() + 1);
        return std::string(s);
    }
    std::string cstring(std::span<const std::byte> bytes, std::size_t &at) {
        const auto first = at;
        while (at < bytes.size() && bytes[at] != std::byte{0}) {
            if ((at & 4095) == 0)
                detail::task_checkpoint(control);
            need(at - first < limits.name_bytes, "name limit exceeded");
            ++at;
        }
        need(at < bytes.size(), "unterminated import name");
        auto s = name(text(bytes.subspan(first, at - first)));
        ++at;
        return s;
    }
};
// The modules of an OMF library. Each has the name of its header record, which is
// the only one it has: a library manager stores no file names.
std::shared_ptr<const ArchiveData> parse_omf_library(std::span<const std::byte> public_bytes, ArchiveLimits limits,
                                                     const NativeTaskControl *control) {
    Reader reader{limits, control, library_input};
    reader.charge(sizeof(ArchiveData) + 512);
    reader.charge(public_bytes.size());
    auto data = std::make_shared<ArchiveData>();
    data->omf = true;
    data->bytes.assign(public_bytes.begin(), public_bytes.end());
    detail::task_progress(control, "archive-capture", data->bytes.size(), data->bytes.size());
    const auto bytes = std::span<const std::byte>(data->bytes);
    data->hash = hash(bytes, control);
    omf::read_library(bytes, [&](omf::LibraryModule &&module) {
        if (data->members.size() >= limits.members)
            throw ValidationError(std::string(library_input) + "member-count limit exceeded");
        reader.charge(2 * sizeof(ArchiveMember) + 256 + module.name.size());
        ArchiveMember member;
        member.name = std::move(module.name);
        member.header_offset = member.data_offset = module.offset;
        member.size = module.size;
        member.identity = data->hash + ":" + std::to_string(module.offset);
        member.sha256 = hash(bytes.subspan(module.offset, module.size), control);
        if (module.kind == omf::LibraryModule::Kind::Object)
            member.kind = ArchiveMemberKind::CoffObject;
        if (module.import) {
            auto &from = *module.import;
            reader.charge(sizeof(ShortImport) + from.symbol.size() + from.dll.size() + from.import_name.size());
            ShortImport imported;
            imported.omf = true;
            imported.symbol = std::move(from.symbol);
            imported.dll = std::move(from.dll);
            imported.import_name = std::move(from.import_name);
            imported.ordinal_or_hint = from.ordinal.value_or(0);
            imported.name_type = from.ordinal ? 0 : 1;
            member.import = std::move(imported);
            member.kind = ArchiveMemberKind::ShortImport;
        }
        data->members.push_back(std::move(member));
    }, control);
    data->retained = reader.charged;
    return data;
}
} // namespace
Archive parse_archive(std::span<const std::byte> public_bytes, ArchiveLimits limits, const NativeTaskControl *control) {
    detail::task_checkpoint(control);
    need(public_bytes.size() <= limits.input_bytes, "input-byte limit exceeded");
    if (omf::is_library(public_bytes))
        return Archive(parse_omf_library(public_bytes, limits, control));
    need(public_bytes.size() >= 8 && text(public_bytes.first(8)) == "!<arch>\n",
         "expected regular archive signature (thin archives unsupported)");
    Reader reader{limits, control};
    reader.charge(sizeof(ArchiveData) + 512);
    reader.charge(public_bytes.size());
    auto data = std::make_shared<ArchiveData>();
    data->bytes.assign(public_bytes.begin(), public_bytes.end());
    // Seal public bytes before delivering any callback.
    detail::task_progress(control, "archive-capture", data->bytes.size(), data->bytes.size());
    const auto bytes = std::span<const std::byte>(data->bytes);
    data->hash = hash(bytes, control);
    std::optional<std::size_t> longnames;
    for (std::size_t at = 8; at < bytes.size();) {
        detail::task_checkpoint(control);
        need(data->members.size() < limits.members, "member-count limit exceeded");
        need(bytes.size() - at >= 60, "truncated member header");
        need(text(bytes.subspan(at + 58, 2)) == "`\n", "invalid member header terminator");
        const auto length = decimal(text(bytes.subspan(at + 48, 10)));
        const auto start = at + 60;
        need(length <= bytes.size() - start, "member payload exceeds archive");
        reader.charge(2 * sizeof(ArchiveMember) + 256);
        ArchiveMember member;
        member.name = reader.name(trim(text(bytes.subspan(at, 16))));
        member.header_offset = at;
        member.data_offset = start;
        member.size = length;
        if (member.name == "//") {
            need(!longnames, "duplicate longnames member");
            longnames = data->members.size();
            member.kind = ArchiveMemberKind::LongNames;
        } else if (member.name == "/" || member.name == "/SYM64/")
            member.kind = ArchiveMemberKind::LinkerIndex;
        else if (member.name.starts_with("#1/"))
            throw ValidationError("COFF archive input: BSD inline member names are unsupported");
        member.identity = data->hash + ":" + std::to_string(at);
        member.sha256 = hash(bytes.subspan(start, length), control);
        data->members.push_back(std::move(member));
        at = start + length;
        if (at & 1) {
            need(at < bytes.size() && bytes[at] == std::byte{'\n'}, "missing or invalid archive alignment byte");
            ++at;
        }
    }
    // Validate/index the complete table once. References must start at an entry,
    // not in a suffix of another name. Accept COFF NUL and GNU /newline endings.
    std::vector<std::pair<std::size_t, std::size_t>> names;
    std::span<const std::byte> table;
    if (longnames) {
        const auto &m = data->members[*longnames];
        table = bytes.subspan(static_cast<std::size_t>(m.data_offset), static_cast<std::size_t>(m.size));
        for (std::size_t at = 0; at < table.size();) {
            const auto first = at;
            while (at < table.size() && table[at] != std::byte{0} && table[at] != std::byte{'\n'}) {
                if ((at & 4095) == 0)
                    detail::task_checkpoint(control);
                need(at - first < limits.name_bytes, "long name exceeds limit");
                ++at;
            }
            need(at < table.size(), "unterminated longnames table entry");
            auto length = at - first;
            if (table[at] == std::byte{'\n'}) {
                need(length && table[at - 1] == std::byte{'/'}, "invalid GNU long name terminator");
                --length;
            }
            need(names.size() < limits.members, "longnames entry-count limit exceeded");
            reader.charge(2 * sizeof(names[0]));
            names.emplace_back(first, length);
            ++at;
        }
    }
    for (std::size_t n = 0; n < data->members.size(); ++n) {
        detail::task_progress(control, "archive-member", n, data->members.size());
        auto &m = data->members[n];
        if (m.kind == ArchiveMemberKind::LinkerIndex || m.kind == ArchiveMemberKind::LongNames)
            continue;
        if (m.name.starts_with('/')) {
            const auto offset = decimal(std::string_view(m.name).substr(1));
            const auto entry = std::lower_bound(names.begin(), names.end(), offset,
                                                [](const auto &item, std::size_t value) { return item.first < value; });
            need(entry != names.end() && entry->first == offset, "long member name is not a table entry");
            m.name = reader.name(text(table.subspan(entry->first, entry->second)));
        } else {
            if (m.name.ends_with('/'))
                m.name.pop_back();
            need(!m.name.empty(), "empty member name");
        }
        const auto payload = bytes.subspan(static_cast<std::size_t>(m.data_offset), static_cast<std::size_t>(m.size));
        if (payload.size() >= 20 && integer(payload, 0, 2) == 0x14c && integer(payload, 16, 2) == 0) {
            m.kind = ArchiveMemberKind::CoffObject;
            continue;
        }
        // An i386 /bigobj member. Other versioned anonymous records, such as /GL
        // objects, stay unclassified and are never imports.
        if (bigobj_header(payload)) {
            m.kind = ArchiveMemberKind::CoffObject;
            continue;
        }
        if (payload.size() < 20 || integer(payload, 0, 2) != 0 || integer(payload, 2, 2) != 0xffff ||
            integer(payload, 4, 2) != 0)
            continue;
        const auto flags = integer(payload, 18, 2);
        need((flags & ~31u) == 0 && (flags & 3) < 3 && ((flags >> 2) & 7) < 4, "unsupported short-import flags");
        need(integer(payload, 12, 4) == payload.size() - 20, "short-import string size disagrees with member extent");
        ShortImport imported;
        imported.machine = static_cast<std::uint16_t>(integer(payload, 6, 2));
        imported.ordinal_or_hint = static_cast<std::uint16_t>(integer(payload, 16, 2));
        imported.type = static_cast<std::uint8_t>(flags & 3);
        imported.name_type = static_cast<std::uint8_t>((flags >> 2) & 7);
        std::size_t at = 20;
        imported.symbol = reader.cstring(payload, at);
        imported.dll = reader.cstring(payload, at);
        need(at == payload.size(), "unexpected short-import trailing bytes");
        if (!imported.by_ordinal()) {
            auto name = std::string_view(imported.symbol);
            if (imported.name_type >= 2 && !name.empty() && (name[0] == '?' || name[0] == '@' || name[0] == '_'))
                name.remove_prefix(1);
            if (imported.name_type == 3)
                name = name.substr(0, name.find('@'));
            imported.import_name = reader.name(name);
        }
        reader.charge(sizeof(ShortImport));
        m.import = std::move(imported);
        m.kind = ArchiveMemberKind::ShortImport;
    }
    data->retained = reader.charged;
    return Archive(std::move(data));
}
Archive load_archive(const std::filesystem::path &path, ArchiveLimits limits, const NativeTaskControl *control) {
    detail::task_checkpoint(control);
    const auto resolved = detail::ordered_input_path(path, control ? control->stop_token : std::stop_token{});
    return detail::parse_compiler_output<std::vector<std::byte>>(
        detail::physical_path(resolved),
        {"cannot open archive file", "input-byte limit exceeded", "incomplete archive read", "archive grew while being read"},
        [](const char* message) { need(false, message); },
        [&](std::uint64_t size) {
            need(size <= limits.input_bytes, "input-byte limit exceeded");
            need(size <= limits.retained_bytes / 2, "reading the input exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        },
        control, detail::CompilerOutputRead{detail::OutputRead::Library, resolved},
        [&](const auto& bytes) {
            auto budget = limits;
            budget.retained_bytes -= bytes.size();
            return parse_archive(bytes, budget, control);
        });
}
ArchivePage Archive::catalog(std::string_view public_query,std::size_t offset,std::size_t limit,
    bool include_non_objects,const NativeTaskControl* control)const
{
    detail::task_checkpoint(control);
    need(public_query.size()<=4096&&public_query.find('\0')==public_query.npos,"invalid member catalog query");
    need(limit>0&&limit<=256,"member catalog page limit must be 1..256");
    const auto captured=*this;const std::string query(public_query);
    ArchivePage result{captured.sha256(),{},0,offset};result.members.reserve(limit);
    std::vector<std::size_t> prefix(query.size());
    for(std::size_t i=1,matched=0;i<query.size();++i){
        detail::task_checkpoint(control);
        while(matched&&query[i]!=query[matched])matched=prefix[matched-1];
        if(query[i]==query[matched])++matched;prefix[i]=matched;
    }
    const auto contains=[&](std::string_view name){
        if(query.empty())return true;
        for(std::size_t i=0,matched=0;i<name.size();++i){
            if((i&4095)==0)detail::task_checkpoint(control);
            while(matched&&name[i]!=query[matched])matched=prefix[matched-1];
            if(name[i]==query[matched])++matched;
            if(matched==query.size())return true;
        }
        return false;
    };
    detail::task_progress(control,"archive-catalog",0,captured.members().size());
    for(std::size_t index=0;index<captured.members().size();++index){
        if((index&255)==0)detail::task_progress(control,"archive-catalog",index,captured.members().size());
        const auto& member=captured.members()[index];
        if((!include_non_objects&&member.kind!=ArchiveMemberKind::CoffObject)||!contains(member.name))continue;
        if(result.total>=offset&&result.members.size()<limit)result.members.push_back(index);
        ++result.total;
    }
    detail::task_checkpoint(control);return result;
}
namespace {
// A member name with / and \ alike and ASCII case ignored.
char folded(char c) {
    return c == '\\' ? '/' : c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c;
}
bool same_folded(std::string_view a, std::string_view b) {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (folded(a[i]) != folded(b[i]))
            return false;
    return true;
}
std::string_view leaf(std::string_view name) {
    const auto slash = name.find_last_of("/\\");
    return slash == name.npos ? name : name.substr(slash + 1);
}
// The members the first linker member gives for symbol. It is big-endian: a
// count, that many member offsets, then that many NUL-terminated names. Each
// member is stored once, so the list is never longer than the member list. A
// malformed index, or an entry for symbol that starts no member that can define
// it, makes the index unusable for symbol.
LinkerIndexLookup linker_index_members(std::span<const ArchiveMember> members, std::span<const std::byte> bytes,
                                       std::string_view symbol, const NativeTaskControl *control) {
    LinkerIndexLookup out;
    const auto first = std::ranges::find_if(members, [](const ArchiveMember &m) { return m.kind == ArchiveMemberKind::LinkerIndex; });
    if (first == members.end())
        return out;
    out.indexed = true;
    const std::size_t width = first->name == "/SYM64/" ? 8 : 4;
    const auto payload = bytes.subspan(static_cast<std::size_t>(first->data_offset), static_cast<std::size_t>(first->size));
    const auto big = [&](std::size_t at) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < width; ++i)
            value = (value << 8) | std::to_integer<std::uint64_t>(payload[at + i]);
        return value;
    };
    if (payload.size() < width)
        return out;
    const auto count = big(0);
    if (count > (payload.size() - width) / width)
        return out;
    std::size_t at = width + static_cast<std::size_t>(count) * width;
    std::vector<bool> seen(members.size());
    std::vector<std::size_t> found;
    for (std::uint64_t n = 0; n < count; ++n) {
        if ((n & 1023) == 0)
            detail::task_checkpoint(control);
        const auto rest = text(payload.subspan(at));
        const auto end = rest.find('\0');
        if (end == rest.npos)
            return out;
        if (rest.substr(0, end) == symbol) {
            const auto offset = big(width + static_cast<std::size_t>(n) * width);
            const auto member = std::ranges::lower_bound(members, offset, {}, &ArchiveMember::header_offset);
            if (member == members.end() || member->header_offset != offset ||
                member->kind == ArchiveMemberKind::LinkerIndex || member->kind == ArchiveMemberKind::LongNames)
                return out;
            const auto index = static_cast<std::size_t>(member - members.begin());
            if (!seen[index]) {
                seen[index] = true;
                found.push_back(index);
            }
        }
        at += end + 1;
    }
    std::ranges::sort(found);
    out.usable = true;
    out.members = std::move(found);
    return out;
}
// The same answer for an OMF library, from its modules. The dictionary is not used: library managers leave out
// a name that several modules define.
LinkerIndexLookup defining_modules(std::span<const ArchiveMember> members, std::span<const std::byte> bytes,
                                   std::string_view symbol, const NativeTaskControl *control) {
    LinkerIndexLookup out;
    out.indexed = out.usable = true;
    for (std::size_t n = 0; n < members.size(); ++n) {
        const auto &member = members[n];
        if (member.import) {
            if (symbol == member.import->symbol ||
                (symbol.starts_with("__imp_") && symbol.substr(6) == member.import->symbol))
                out.members.push_back(n);
            continue;
        }
        try {
            const auto module = bytes.subspan(static_cast<std::size_t>(member.data_offset), static_cast<std::size_t>(member.size));
            if (omf::module_defines(module, symbol, control))
                out.members.push_back(n);
        } catch (const ValidationError &) {
            out.unread.push_back(n);
        }
    }
    return out;
}
std::string candidate_label(const ArchiveMember &member) {
    auto label = "id:" + member.identity + " (" + member.name;
    if (member.import)
        label += ", import record for " + member.import->symbol;
    return label + ")";
}
} // namespace
std::size_t Archive::select(std::string_view public_selector, const NativeTaskControl* control,
                            std::string_view public_symbol) const
{
    detail::task_checkpoint(control);
    need(!public_selector.empty() && public_selector.size() <= 1024 * 1024 + 5,
        "empty or oversized member selector");
    need(public_symbol.size() <= 1024 * 1024, "oversized symbol for member selection");
    const auto captured=*this;
    const std::string input(captured.data_->omf?library_input:archive_input);
    const std::string owned(public_selector), symbol(public_symbol);
    std::string_view selector=owned;
    const bool by_id=selector.starts_with("id:");
    if(by_id)selector.remove_prefix(3);
    else if(selector.starts_with("name:"))selector.remove_prefix(5);
    need(!selector.empty(),"empty member selector");
    const auto members=captured.members();
    detail::task_progress(control,"archive-select",0,members.size());
    if(by_id){
        for(std::size_t index=0;index<members.size();++index){
            detail::task_checkpoint(control);
            if(members[index].identity==selector)return index;
        }
        throw ValidationError(input+"member identity is missing from this archive");
    }
    // The best rule that matches any member decides; a looser rule only widens the match.
    std::vector<std::size_t> candidates;
    std::vector<std::string_view> names;
    for(std::size_t index=0;index<members.size();++index){
        detail::task_checkpoint(control);
        const auto& member=members[index];
        if(member.kind==ArchiveMemberKind::LinkerIndex||member.kind==ArchiveMemberKind::LongNames)continue;
        candidates.push_back(index);names.push_back(member.name);
    }
    std::vector<std::size_t> matches;
    for(const auto at:best_member_name_matches(names,selector))matches.push_back(candidates[at]);
    constexpr std::size_t shown=10;
    if(matches.empty()){
        // A name with a directory matches no other directory; members with its file name are listed.
        std::string message=input+"member name is missing from this archive";
        std::vector<std::size_t> same;
        for(const auto index:candidates)
            if(same_folded(leaf(members[index].name),leaf(selector)))same.push_back(index);
        if(!same.empty()){
            message+="; members with the same file name:";
            for(std::size_t n=0;n<same.size()&&n<shown;++n)message+=(n?", ":" ")+candidate_label(members[same[n]]);
            if(same.size()>shown)message+=" and "+std::to_string(same.size()-shown)+" more";
        }
        throw ValidationError(message);
    }
    if(matches.size()==1)return matches.front();
    std::vector<std::size_t> defining;
    if(!symbol.empty()){
        const auto indexed=captured.defining_members(symbol,control).members;
        for(const auto index:matches){
            const auto& member=members[index];
            if(member.import?import_record_for(*member.import,symbol)
                :std::ranges::binary_search(indexed,index))
                defining.push_back(index);
        }
        if(defining.size()==1)return defining.front();
    }
    const auto& listed=defining.size()>1?defining:matches;
    std::string message=input+"ambiguous member name; "+std::to_string(matches.size())+" members match";
    if(!symbol.empty())message+=defining.empty()?" and none of them defines "+symbol:", and "+std::to_string(defining.size())+" of them define "+symbol;
    message+=". Select one by id:";
    for(std::size_t n=0;n<listed.size()&&n<shown;++n)message+=(n?", ":" ")+candidate_label(members[listed[n]]);
    if(listed.size()>shown)message+=" and "+std::to_string(listed.size()-shown)+" more";
    if(symbol.empty())message+=", or give the symbol to compare";
    throw ValidationError(message);
}
LinkerIndexLookup Archive::defining_members(std::string_view public_symbol, const NativeTaskControl* control) const
{
    detail::task_checkpoint(control);
    need(public_symbol.size() <= 1024 * 1024, "oversized symbol for member selection");
    const auto captured=*this;
    const std::string symbol(public_symbol);
    return captured.data_->omf?defining_modules(captured.members(),captured.data_->bytes,symbol,control)
        :linker_index_members(captured.members(),captured.data_->bytes,symbol,control);
}
std::string Archive::record_name(std::size_t index) const
{
    need(index < data_->members.size(), "member index is out of range");
    const auto& name = data_->members[index].name;
    const auto file = leaf(name);
    if (!data_->omf || file.empty() || std::ranges::count_if(data_->members, [&](const auto& member) {
            return member_name_match(member.name, file) >= 0;
        }) != 1) return name;
    return std::string(file);
}
namespace {
bool archive_head(std::span<const std::byte> head) {
    return (head.size() >= 8 && text(head.first(8)) == "!<arch>\n") || omf::is_library(head);
}
} // namespace
std::variant<Object, Archive> load_object_or_archive(const std::filesystem::path& path, Limits limits,
                                                     ArchiveLimits archive_limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto resolved = detail::ordered_input_path(path, control ? control->stop_token : std::stop_token{});
    const auto fail = [](const char* message) { throw CoffInputError(message, CoffInputError::Kind::Invalid); };
    return detail::parse_compiler_output<std::vector<std::byte>>(
        detail::physical_path(resolved),
        {"cannot open object file", "input-byte limit exceeded", "incomplete object read", "object changed while being read"},
        fail,
        // The first bytes choose the limits, with load_archive's or load_coff's errors, before the rest is read.
        [&](std::uint64_t size, std::span<const std::byte> head) {
            if (archive_head(head)) {
                need(size <= archive_limits.input_bytes, "input-byte limit exceeded");
                need(size <= archive_limits.retained_bytes / 2,
                     "reading the input exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
                return;
            }
            if (size > limits.input_bytes) fail("input-byte limit exceeded");
            if (size > limits.retained_bytes / 2) fail("reading the input exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        },
        control, detail::CompilerOutputRead{detail::OutputRead::Object, resolved},
        [&](const auto& bytes) -> std::variant<Object, Archive> {
            // The bytes read decide, so a library never reaches the COFF parser.
            if (archive_head(bytes)) {
                auto budget = archive_limits;
                budget.retained_bytes -= bytes.size();
                return parse_archive(bytes, budget, control);
            }
            auto budget = limits;
            budget.retained_bytes -= bytes.size();
            return parse_coff(bytes, budget, control);
        });
}
int member_name_match(std::string_view stored, std::string_view name) noexcept
{
    if(stored==name)return 0;
    if(same_folded(stored,name))return 1;
    if(name.find_first_of("/\\")==name.npos&&same_folded(leaf(stored),name))return 2;
    return -1;
}
std::vector<std::size_t> best_member_name_matches(std::span<const std::string_view> stored, std::string_view name)
{
    std::vector<std::size_t> best;
    int rule=3;
    for(std::size_t n=0;n<stored.size();++n){
        const auto match=member_name_match(stored[n],name);
        if(match<0||match>rule)continue;
        if(match<rule){rule=match;best.clear();}
        best.push_back(n);
    }
    return best;
}
MemberNameIndex::MemberNameIndex(std::span<const std::string_view> stored)
{
    const auto fold=[](std::string_view name){std::string out(name);for(auto& c:out)c=folded(c);return out;};
    for(std::size_t n=0;n<stored.size();++n){
        exact_[std::string(stored[n])].push_back(n);
        folded_[fold(stored[n])].push_back(n);
        leaf_[fold(leaf(stored[n]))].push_back(n);
    }
}
std::vector<std::size_t> MemberNameIndex::best(std::string_view name) const
{
    if(const auto at=exact_.find(name);at!=exact_.end())return at->second;
    std::string key(name);for(auto& c:key)c=folded(c);
    if(const auto at=folded_.find(key);at!=folded_.end())return at->second;
    if(name.find_first_of("/\\")==name.npos)if(const auto at=leaf_.find(key);at!=leaf_.end())return at->second;
    return {};
}
std::string_view member_name_of(std::string_view selector) noexcept
{
    return selector.starts_with("name:")?selector.substr(5):selector;
}
bool import_record_for(const ShortImport& record, std::string_view symbol) noexcept
{
    if(symbol.empty())return false;
    if(symbol==record.symbol||(!record.import_name.empty()&&symbol==record.import_name))return true;
    return symbol.starts_with("__imp_")&&symbol.substr(6)==record.symbol;
}
std::string import_record_text(const ArchiveMember& member)
{
    if(!member.import)return member.name+" is not an import record.";
    const auto& record=*member.import;
    const auto number=std::to_string(record.ordinal_or_hint);
    // The member's name is the symbol's here, and the record has no hint and doesn't say what is imported.
    if(record.omf)
        return member.name+" is an import record for "+(record.by_ordinal()?"ordinal "+number:record.import_name)+" of "+record.dll+
            ". The linker makes its thunk and IAT slot.";
    const auto imported=record.by_ordinal()?record.symbol+" (by ordinal "+number+")"
                                           :record.import_name+" (by name, hint "+number+")";
    // Code imports get a jump thunk; data and constant imports have only the IAT slot.
    return member.name+" is an import record for "+imported+". LINK makes its "+
        (record.type==0?"thunk and IAT slot.":"IAT slot.");
}
std::span<const ArchiveMember> Archive::members() const noexcept {
    return data_->members;
}
bool Archive::omf() const noexcept {
    return data_->omf;
}
const std::string &Archive::sha256() const noexcept {
    return data_->hash;
}
std::size_t Archive::retained_bytes() const noexcept {
    return data_->retained;
}
std::span<const std::byte> Archive::bytes(std::size_t index) const {
    need(index < data_->members.size(), "member index out of range");
    const auto &m = data_->members[index];
    return std::span<const std::byte>(data_->bytes)
        .subspan(static_cast<std::size_t>(m.data_offset), static_cast<std::size_t>(m.size));
}
Object Archive::object(std::size_t index, Limits limits, const NativeTaskControl *control) const {
    // Retain the archive before invoking callbacks from the object parser.
    const auto captured = *this;
    need(index < captured.members().size(), "member index out of range");
    const auto &member = captured.members()[index];
    if (captured.data_->omf) {
        // One library can have modules that don't read, so the error says which.
        const auto module = "module " + member.name + ": ";
        if (member.kind != ArchiveMemberKind::CoffObject)
            throw ValidationError(std::string(library_input) + module + (member.import ? "an import record is not an object"
                                  : "several import definitions, or one with other contents or damage, are unsupported"));
        try {
            return parse_coff(captured.bytes(index), limits, control);
        } catch (const ExportLimitError &) {
            throw;
        } catch (const ValidationError &error) {
            throw ValidationError(module + error.what());
        }
    }
    need(member.kind == ArchiveMemberKind::CoffObject, "member is not an i386 COFF object");
    return parse_coff(captured.bytes(index), limits, control);
}
} // namespace diffzilla::diff
