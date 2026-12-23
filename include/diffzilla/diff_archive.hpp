#pragma once
#include "diffzilla/diff.hpp"
#include <map>
#include <span>
#include <variant>
#include <vector>

namespace diffzilla::diff
{
// CoffObject is an object of either format, COFF or OMF.
enum class ArchiveMemberKind { CoffObject, ShortImport, LinkerIndex, LongNames, Unsupported };
struct ShortImport {
    std::string symbol, dll, import_name;
    std::uint16_t machine = 0, ordinal_or_hint = 0;
    std::uint8_t type = 0, name_type = 0;
    // From an OMF import definition, which has no machine, hint or type: those are 0 here.
    bool omf = false;
    bool by_ordinal() const noexcept { return name_type == 0; }
};
struct ArchiveMember {
    std::string name, identity, sha256;
    std::uint64_t header_offset = 0, data_offset = 0, size = 0;
    ArchiveMemberKind kind = ArchiveMemberKind::Unsupported;
    std::optional<ShortImport> import;
};
struct ArchiveLimits {
    std::size_t input_bytes = 256 * 1024 * 1024, retained_bytes = 512 * 1024 * 1024;
    std::size_t members = 100000, name_bytes = 1024 * 1024;
};
struct ArchivePage {
    std::string archive_sha256;
    std::vector<std::size_t> members;
    std::size_t total = 0, offset = 0;
};
// What the first linker member (/ or /SYM64/) gives for one symbol, or for an OMF
// library what its modules define. indexed is
// false when the archive has none. usable is false when it is malformed, or when
// an entry for the symbol starts no member that can define it. members are in
// archive order, each once, so there are never more than the archive has. unread
// are the modules of an OMF library whose records are too damaged to say.
struct LinkerIndexLookup {
    bool indexed = false, usable = false;
    std::vector<std::size_t> members, unread;
};
struct ArchiveData;
class Archive
{
  public:
    Archive(const Archive&) = default;
    Archive& operator=(const Archive&) = default;
    std::span<const ArchiveMember> members() const noexcept;
    const std::string& sha256() const noexcept;
    bool omf() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // An index selects the captured member, never a filename on disk. Names
    // can repeat and can contain paths. No member is extracted or executed.
    // The returned span borrows this retained archive.
    std::span<const std::byte> bytes(std::size_t index) const;
    Object object(std::size_t index, Limits = {}, const NativeTaskControl* = nullptr) const;
    // id:IDENTITY is exact. NAME or name:NAME takes the members with the best
    // member_name_match, among all members except the linker index and long
    // names. A name that matches nothing is refused, and the error lists the
    // members with the same file name. When several members match and
    // a symbol is given, the one that defines it is chosen: an import record by
    // its own symbol (or __imp_ and the symbol), an object by the first linker
    // member, or in an OMF library by its own records. Otherwise the name is
    // refused as ambiguous and the error lists the candidates' identities. No path IO.
    std::size_t select(std::string_view selector, const NativeTaskControl* = nullptr,
                       std::string_view symbol = {}) const;
    // The members the first linker member lists for symbol, by its exact name. An OMF
    // library is searched module by module. No path IO.
    LinkerIndexLookup defining_members(std::string_view symbol, const NativeTaskControl* = nullptr) const;
    // The name that a library record stores for a member: its own name, or for an OMF
    // library the file name alone when no other member has it. Those members are often
    // called after the full path of their source, which another build folder changes.
    std::string record_name(std::size_t index) const;
    // Raw case-sensitive substring filter. Candidates are not parsed objects.
    // Pages own their indexes; retain this archive to inspect their contents.
    ArchivePage catalog(std::string_view query = {}, std::size_t offset = 0, std::size_t limit = 256,
                        bool include_non_objects = false, const NativeTaskControl* = nullptr) const;

  private:
    explicit Archive(std::shared_ptr<const ArchiveData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ArchiveData> data_;
    friend Archive parse_archive(std::span<const std::byte>, ArchiveLimits, const NativeTaskControl*);
};
// Ordinary COFF/ar archives and OMF libraries. Thin archives never follow external files.
// A module of an OMF library has the name of its header record, often a source file or a
// bare name, and is parsed only by object, so one that doesn't read leaves the others usable.
// Linker indexes are captured as metadata. Only select reads the first one, and
// only to choose among members whose names already match.
Archive parse_archive(std::span<const std::byte>, ArchiveLimits = {}, const NativeTaskControl* = nullptr);
Archive load_archive(const std::filesystem::path&, ArchiveLimits = {}, const NativeTaskControl* = nullptr);
// One read of the file, as load_coff reads it: an archive when the bytes read
// start with the ar signature or an OMF library header, otherwise a COFF or OMF
// object. The first 8 bytes, read before the rest, choose the archive or the object limits.
std::variant<Object, Archive> load_object_or_archive(const std::filesystem::path&, Limits = {}, ArchiveLimits = {},
                                                     const NativeTaskControl* = nullptr);
// How a member name (NAME, or name:NAME without its prefix) matches one stored
// member name: 0 exactly; 1 with / and \ alike and ASCII case ignored; 2 by the
// file name alone, compared the same way, and only when the name has no directory
// part; -1 not at all. A stale "audio\config.obj" never matches "video\config.obj".
int member_name_match(std::string_view stored, std::string_view name) noexcept;
// The positions in stored whose match is the best (lowest) above, or none. Every
// place that matches a selector or a mapping record's member to members uses this
// or MemberNameIndex, which gives the same answer.
std::vector<std::size_t> best_member_name_matches(std::span<const std::string_view> stored, std::string_view name);
// best_member_name_matches for many names against one archive's members: a lookup
// per name instead of a pass over the members.
class MemberNameIndex
{
  public:
    explicit MemberNameIndex(std::span<const std::string_view> stored);
    std::vector<std::size_t> best(std::string_view name) const;

  private:
    std::map<std::string, std::vector<std::size_t>, std::less<>> exact_, folded_, leaf_;
};
// A member selector without its name: prefix.
std::string_view member_name_of(std::string_view selector) noexcept;
// True when the record imports symbol: its own symbol, the same with __imp_ before
// it, or the name it imports by.
bool import_record_for(const ShortImport&, std::string_view symbol) noexcept;
// What LINK makes from a short import record, such as "binkw32.dll is an import record
// for BinkClose (by name, hint 3). LINK makes its thunk and IAT slot."
std::string import_record_text(const ArchiveMember&);
} // namespace diffzilla::diff
