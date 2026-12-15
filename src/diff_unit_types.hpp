#pragma once
#include "diff_input_stamp.hpp"
#include "diffzilla/diff_pdb.hpp"
#include <map>
#include <optional>
namespace diffzilla::diff
{
struct UnitTypeServersData;
// Sealed explicit unit selections; construction performs no filesystem IO.
class UnitTypeServers
{
  public:
    using Files = std::map<std::string, std::filesystem::path, std::less<>>;
    UnitTypeServers() = default;
    const Files& files() const noexcept;
    const std::string& digest() const noexcept;
    std::size_t retained_bytes() const noexcept;
    bool empty() const noexcept { return files().empty(); }

  private:
    std::shared_ptr<const UnitTypeServersData> data_;
    explicit UnitTypeServers(std::shared_ptr<const UnitTypeServersData> data) : data_(std::move(data)) {}
    friend UnitTypeServers capture_unit_type_servers(const Files&, const NativeTaskControl*);
};
UnitTypeServers capture_unit_type_servers(const UnitTypeServers::Files&, const NativeTaskControl* = nullptr);
// Header unit,pdb; relative paths use the selected CSV's directory.
UnitTypeServers parse_unit_type_servers(std::string_view, const std::filesystem::path&,
                                        const NativeTaskControl* = nullptr);
// A candidate PDB the object refused for its signature or age, with the stamp of the file that was read.
// The refusal depends only on the object and the PDB bytes, so it stays the same while the stamp does.
struct RefusedTypeServer {
    std::string candidate;
    ImageObjectStamp stamp;
    bool operator==(const RefusedTypeServer&) const = default;
};
struct TypeServerDiscovery {
    // Paths tried before the accepted PDB, or all paths if none was accepted.
    std::vector<std::string> unaccepted;
    // The unaccepted paths that were refused for their signature or age. Any other unaccepted path must
    // still be missing for the discovery to be current.
    std::vector<RefusedTypeServer> refused;
    std::string accepted;
    std::optional<ImageObjectStamp> pdb;
    std::string pdb_sha256;
    bool current() const;
    std::size_t retained_bytes() const noexcept;
    bool operator==(const TypeServerDiscovery&) const = default;
};
struct UnitTypeServerCapture {
    std::string pdb_sha256;
    TypeServerDiscovery discovery;
    std::string discovery_problem;
};
// Opt-in automatic selection (plan P6): for a unit with no selection whose
// object names a type server, the recorded path when it is absolute and then
// the recorded file name beside the object. The first PDB whose signature and
// age the object accepts is used; nothing is used when none matches.
std::vector<std::filesystem::path> type_server_candidates(const Object&, const std::filesystem::path& object_file);
// Run-local immutable PDB cache, sharing a 512 MiB cap with object captures.
class UnitTypeServerInputs
{
  public:
    explicit UnitTypeServerInputs(UnitTypeServers selections, bool discover = false)
        : selections_(std::move(selections)), discover_(discover)
    {
    }
    std::size_t available(std::size_t previous) const;
    // object_file locates discovered PDBs; it is unused without discovery.
    Object apply(const Object&, std::string_view, std::size_t previous, UnitTypeServerCapture&,
                 const NativeTaskControl* = nullptr, const std::filesystem::path& object_file = {});
    std::size_t retained_bytes() const noexcept { return selections_.retained_bytes() + cached_bytes_; }

  private:
    struct CachedPdb {
        PdbTypeServer types;
        ImageObjectStamp stamp;
    };
    const CachedPdb& load(const std::filesystem::path&, const Object&, std::size_t previous,
                          const NativeTaskControl*);
    UnitTypeServers selections_;
    bool discover_ = false;
    std::map<std::filesystem::path, CachedPdb> cache_;
    std::size_t cached_bytes_ = 0;
};
} // namespace diffzilla::diff
