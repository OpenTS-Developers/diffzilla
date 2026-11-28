#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_archive.hpp"
#include "input_read.hpp"
#include "diffzilla/diff.hpp"
#include "input_path.hpp"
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
};
namespace {
void need(bool good, const char *message) {
    if (!good)
        throw ValidationError(std::string("COFF archive input: ") + message);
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
    std::size_t charged = 0;
    void charge(std::size_t n) {
        need(n <= limits.retained_bytes - std::min(charged, limits.retained_bytes), "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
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
} // namespace
Archive parse_archive(std::span<const std::byte> public_bytes, ArchiveLimits limits, const NativeTaskControl *control) {
    detail::task_checkpoint(control);
    need(public_bytes.size() <= limits.input_bytes, "input-byte limit exceeded");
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
std::size_t Archive::select(std::string_view public_selector, const NativeTaskControl* control) const
{
    detail::task_checkpoint(control);
    need(!public_selector.empty() && public_selector.size() <= 1024 * 1024 + 5,
        "empty or oversized member selector");
    const auto captured=*this;
    const std::string owned(public_selector);
    std::string_view selector=owned;
    const bool by_id=selector.starts_with("id:");
    if(by_id)selector.remove_prefix(3);
    else if(selector.starts_with("name:"))selector.remove_prefix(5);
    need(!selector.empty(),"empty member selector");
    detail::task_progress(control,"archive-select",0,captured.members().size());
    std::optional<std::size_t> found;
    for(std::size_t index=0;index<captured.members().size();++index){
        detail::task_checkpoint(control);
        const auto& member=captured.members()[index];
        if((by_id?member.identity:member.name)!=selector)continue;
        if(found)throw ValidationError("COFF archive input: ambiguous member name; select id:"+
            captured.members()[*found].identity+" or id:"+member.identity);
        found=index;
    }
    need(found.has_value(),by_id?"member identity is missing from this archive":"member name is missing from this archive");
    detail::task_checkpoint(control);
    return *found;
}
std::span<const ArchiveMember> Archive::members() const noexcept {
    return data_->members;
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
    need(captured.members()[index].kind == ArchiveMemberKind::CoffObject, "member is not an i386 COFF object");
    return parse_coff(captured.bytes(index), limits, control);
}
} // namespace diffzilla::diff
