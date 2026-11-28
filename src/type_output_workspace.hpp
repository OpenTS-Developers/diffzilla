#pragma once
#include "type_compile_plan.hpp"
#include <span>

namespace diffzilla::build
{
struct TypeOutputFile {
    CompileResourceKind kind;
    std::filesystem::path path;
    std::string physical_identity;
};
struct TypeOutputWorkspaceLimits {
    std::size_t files = 3, directories = 4096, retained_bytes = 64 * 1024 * 1024;
};
struct TypeOutputCleanup {
    std::size_t files_marked_for_deletion = 0, files_retained = 0;
    bool directory_marked_for_deletion = false;
    std::uint32_t first_system_error = 0;
    // Marking may defer physical deletion while a compatible reader is open.
    bool complete() const noexcept { return !files_retained && directory_marked_for_deletion; }
};
struct TypeOutputWorkspaceData;
class TypeInputSnapshot;
struct TypeOutputCaptureLimits;
class FrozenTypeOutputs;
class TypeOutputWorkspace
{
  public:
    ~TypeOutputWorkspace();
    TypeOutputWorkspace(TypeOutputWorkspace&&) noexcept;
    TypeOutputWorkspace& operator=(TypeOutputWorkspace&&) noexcept;
    TypeOutputWorkspace(const TypeOutputWorkspace&) = delete;
    TypeOutputWorkspace& operator=(const TypeOutputWorkspace&) = delete;
    const TypeCompilePlan& plan() const noexcept;
    std::span<const TypeOutputFile> files() const noexcept;
    std::size_t retained_bytes() const noexcept;
    bool active() const noexcept;
    // Ends write admission. Retry is allowed if an outstanding writer/reader
    // prevented cleanup. Only the retained original backing at its created
    // location can authorize deletion; a pathname alone never does.
    TypeOutputCleanup cleanup() noexcept;

  private:
    std::unique_ptr<TypeOutputWorkspaceData> data_;
    explicit TypeOutputWorkspace(std::unique_ptr<TypeOutputWorkspaceData>) noexcept;
    friend FrozenTypeOutputs freeze_type_outputs(TypeOutputWorkspace, TypeInputSnapshot, TypeOutputCaptureLimits,
                                                 const NativeTaskControl*);
    friend TypeOutputWorkspace create_type_output_workspace(const TypeCompilePlan&, TypeOutputWorkspaceLimits,
                                                            const NativeTaskControl*);
};
// Explicit worker output IO. The chosen private parent must already exist.
// Refuses every existing final entry, including empty directories. Atomically
// creates a fresh directory with a creator handle, then creates each supported
// object/browse/listing output without replacement. Read guards share writes
// but deny ordinary deletion/rename; independent original-object references
// remain available for handle-based cleanup. Reparse components are refused.
// Owns the plan before callbacks; cancellation/refusal unwinds owned outputs.
// Retain this lease through child/descendant cleanup. Destruction is best-effort;
// use cleanup() to inspect failures. Foreign entries are never removed.
// No compiler launch, approval, dependency coverage, build exclusion, output
// publication or type freshness is established. This is not a sandbox against
// external writers/hardlink creators. Type outputs must never be diffed/linked.
TypeOutputWorkspace create_type_output_workspace(const TypeCompilePlan&, TypeOutputWorkspaceLimits = {},
                                                 const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
