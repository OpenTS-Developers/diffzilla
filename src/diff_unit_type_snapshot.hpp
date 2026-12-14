#pragma once
#include "diff_unit_types.hpp"
namespace diffzilla::diff
{
struct UnitTypeSnapshotData;
// Owned explicit PDB inputs. Applying a captured selection performs no IO.
// Refused/unavailable files retain a diagnostic, never synthesized type evidence.
class UnitTypeSnapshot
{
  public:
    UnitTypeSnapshot(const UnitTypeSnapshot&) = default;
    UnitTypeSnapshot& operator=(const UnitTypeSnapshot&) = default;
    const UnitTypeServers& selections() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // What the read found: for each unit its file, and that file's SHA-256 or why it was not read.
    // Two snapshots with equal digests apply the same types to every object.
    std::string content_digest() const;
    Object apply(const Object&, std::string_view, std::size_t previous, UnitTypeServerCapture&,
                 const NativeTaskControl* = nullptr) const;

  private:
    std::shared_ptr<const UnitTypeSnapshotData> data_;
    explicit UnitTypeSnapshot(std::shared_ptr<const UnitTypeSnapshotData> data) : data_(std::move(data)) {}
    friend UnitTypeSnapshot capture_unit_type_snapshot(const UnitTypeServers&, std::size_t, const NativeTaskControl*);
};
UnitTypeSnapshot capture_unit_type_snapshot(const UnitTypeServers&, std::size_t retained_limit = 512 * 1024 * 1024,
                                            const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
