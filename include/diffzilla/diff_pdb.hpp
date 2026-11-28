#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff
{
struct PdbTypeLimits {
    std::size_t input_bytes = 64 * 1024 * 1024;
    std::size_t retained_bytes = 128 * 1024 * 1024;
    std::size_t streams = 4096;
    std::size_t types = 1000000;
};
struct PdbTypeData;
// Immutable PDB 2.00/MSF-small type evidence. Parsing does not open paths from
// an object, execute tools, or imply that these types describe original data.
class PdbTypeServer
{
  public:
    PdbTypeServer(const PdbTypeServer&) = default;
    PdbTypeServer& operator=(const PdbTypeServer&) = default;
    std::uint32_t signature() const noexcept;
    std::uint32_t age() const noexcept;
    std::uint32_t first_type() const noexcept;
    std::uint32_t end_type() const noexcept;
    std::span<const std::byte> records() const noexcept;
    const std::string& sha256() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit PdbTypeServer(std::shared_ptr<const PdbTypeData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PdbTypeData> data_;
    friend PdbTypeServer parse_pdb_types(std::span<const std::byte>, PdbTypeLimits, const NativeTaskControl*);
};
// Owns input before callbacks. Unsupported formats and malformed containers
// throw ValidationError; cancellation/allocation errors propagate.
PdbTypeServer parse_pdb_types(std::span<const std::byte>, PdbTypeLimits = {}, const NativeTaskControl* = nullptr);
// Capture only the caller-selected file. Windows denies write/delete sharing
// for the duration of capture; POSIX uses an advisory shared lock and
// detects metadata changes. Never follows an object's embedded PDB path.
PdbTypeServer load_pdb_types(const std::filesystem::path&, PdbTypeLimits = {}, const NativeTaskControl* = nullptr);
// Explicitly selected evidence only. Signature must match and server age must
// be >= the object's requested age. Refusal yields Unsupported diagnostics;
// the original Object, its hash, and its existing debug evidence stay intact.
DebugTypes read_type_server_debug_types(const Object&, const PdbTypeServer&, const NativeTaskControl* = nullptr,
                                        std::size_t retained_limit = 64 * 1024 * 1024);
// Returns the original object-local evidence over the same captured bytes.
// Clearing external evidence performs no filesystem IO.
Object without_type_server(const Object&);
// Returns a cheap immutable view over the same raw COFF bytes with resolved
// type evidence. Refusal throws ValidationError and leaves both inputs intact.
// The total object charge is bounded; no PDB path is opened by this operation.
Object with_type_server(const Object&, const PdbTypeServer&, const NativeTaskControl* = nullptr,
                        std::size_t retained_limit = 512 * 1024 * 1024);
} // namespace diffzilla::diff
