#pragma once
#include "type_compile_plan.hpp"
#include <span>

namespace diffzilla::build
{
enum class TypeInputRole { Compiler, Source, ForcedInclude, Header, CompilerSupport };
struct TypeDependencyFile {
    TypeInputRole role = TypeInputRole::Header;
    std::filesystem::path path; // Explicit native absolute ordinary file.
};
struct TypeInputFile {
    TypeInputRole role;
    std::filesystem::path path;
    std::string sha256, physical_identity;
    std::uint64_t size = 0, last_write = 0;
};
struct TypeInputCaptureLimits {
    std::size_t files = 8192, directories = 32768, retained_bytes = 64 * 1024 * 1024;
    std::uint64_t file_bytes = 128 * 1024 * 1024, input_bytes = 1024ull * 1024 * 1024;
};
struct TypeInputSnapshotData;
class TypeInputLease;
class TypeInputSnapshot
{
  public:
    TypeInputSnapshot(const TypeInputSnapshot&) = default;
    TypeInputSnapshot& operator=(const TypeInputSnapshot&) = default;
    const std::string& plan_fingerprint() const noexcept;
    const std::string& fingerprint() const noexcept;
    std::span<const TypeInputFile> files() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // A caller-supplied header/support list is not dependency discovery.
    bool dependency_coverage_checked() const noexcept { return false; }
    bool compiler_support_coverage_checked() const noexcept { return false; }

  private:
    std::shared_ptr<const TypeInputSnapshotData> data_;
    explicit TypeInputSnapshot(std::shared_ptr<const TypeInputSnapshotData>);
    friend class TypeInputLease;
    friend TypeInputLease capture_listed_type_inputs(const TypeCompilePlan&, std::span<const TypeDependencyFile>,
                                                     TypeInputCaptureLimits, const NativeTaskControl*);
};
struct TypeInputLeaseData;
class TypeInputLease
{
  public:
    ~TypeInputLease();
    TypeInputLease(TypeInputLease&&) noexcept;
    TypeInputLease& operator=(TypeInputLease&&) noexcept;
    TypeInputLease(const TypeInputLease&) = delete;
    TypeInputLease& operator=(const TypeInputLease&) = delete;
    const TypeInputSnapshot& snapshot() const noexcept;

  private:
    std::unique_ptr<TypeInputLeaseData> data_;
    explicit TypeInputLease(std::unique_ptr<TypeInputLeaseData>);
    friend TypeInputLease capture_listed_type_inputs(const TypeCompilePlan&, std::span<const TypeDependencyFile>,
                                                     TypeInputCaptureLimits, const NativeTaskControl*);
};
// Explicit worker read IO. Automatically includes the proposed executable,
// source and forced includes; extra declarations may name headers/support only.
// Windows read/path leases reject reparse paths and ordinary competing writers.
// File contents are streamed into hashes, never executed or retained as payload.
// Owns requests before callbacks; publishes no partial snapshot. No directories,
// output files, approvals or processes are created. Caller owns focus gating.
// A matching listed-input snapshot is NOT proof of a complete/fresh type build.
// Mapped writers, unlisted dependencies and output isolation remain separate.
TypeInputLease capture_listed_type_inputs(const TypeCompilePlan&, std::span<const TypeDependencyFile> = {},
                                          TypeInputCaptureLimits = {}, const NativeTaskControl* = nullptr);
bool same_listed_type_inputs(const TypeInputSnapshot&, const TypeInputSnapshot&) noexcept;
} // namespace diffzilla::build
