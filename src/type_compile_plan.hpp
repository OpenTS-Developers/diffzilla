#pragma once
#include "compile_resource_inventory.hpp"

namespace diffzilla::build
{
struct TypeCompilePlanLimits {
    std::size_t retained_bytes = 64 * 1024 * 1024;
};
struct TypeCompilePlanData;
class TypeCompilePlan
{
  public:
    TypeCompilePlan(const TypeCompilePlan&) = default;
    TypeCompilePlan& operator=(const TypeCompilePlan&) = default;
    const ResponseCapture& capture() const noexcept;
    const CommandProposal& command() const noexcept;
    const std::filesystem::path& directory() const noexcept;
    const CompileResourceInventory& inventory() const noexcept;
    const std::string& fingerprint() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // These are execution prerequisites, not completed proofs.
    bool requires_exclusive_execution() const noexcept { return true; }
    bool physical_isolation_checked() const noexcept { return false; }
    bool freshness_checked() const noexcept { return false; }
    bool compiler_identity_checked() const noexcept { return false; }

  private:
    std::shared_ptr<const TypeCompilePlanData> data_;
    explicit TypeCompilePlan(std::shared_ptr<const TypeCompilePlanData>);
    friend TypeCompilePlan plan_legacy_type_compile(const ResponseCapture&, std::filesystem::path,
                                                    TypeCompilePlanLimits, const NativeTaskControl*);
};
// Pure machine-local proposal, not execution admission. No source reads, writes,
// directory creation, compiler launch or approval. Only the observed Windows
// ACP1251 VC5/VC6 adapter is supported. Flattened captured options preserve
// precedence; CL/_CL_ are cleared and TEMP/TMP redirected in the child's frozen environment.
// Every recognized output option is redirected; unknown forms, Gi/Gm,
// preprocessing and multiple sources are refused. A /Yu unit is compiled with
// /Yc and the same header, rebuilding its PCH privately; /YX is dropped. Unlike
// /Yu, /Yc also compiles any source text before the header line. Source/cwd/other options stay
// unchanged. Directory names bind command capture, NOT source/header freshness.
// Before any execution, verify compiler/dependency identities, fresh output
// backing and aliases, reserve exclusion against real builds, and obtain a
// distinct local command approval. Type outputs must never be diffed or linked.
TypeCompilePlan plan_legacy_type_compile(const ResponseCapture&, std::filesystem::path private_root,
                                         TypeCompilePlanLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
