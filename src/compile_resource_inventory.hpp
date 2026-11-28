#pragma once
#include "compile_response_capture.hpp"

namespace diffzilla::build
{
enum class CompileResourceKind { Source, ForcedInclude, Object, Pch, Pdb, Idb, Browse, Listing, Preprocessed };
enum class CompileResourceAccess { Read, Write, ReadWrite };
enum class CompilePchMode { None, Create, Use, Automatic, Unclear };
struct CompileResource {
    CompileResourceKind kind;
    CompileResourceAccess access;
    // Compiler-encoded spelling, relative to the captured compiler cwd when
    // not drive-absolute. No filesystem normalization or alias claim.
    std::string path;
    // Index in options(): effective path/enabling option, or the source word
    // from which a default basename was derived.
    std::size_t option = 0;
    std::optional<std::size_t> source_option;
};
struct CompileResourceDiagnostic {
    std::optional<std::size_t> option;
    std::string message;
};
struct CompileInventoryLimits {
    std::size_t options = 65536, input_bytes = 32 * 1024 * 1024;
    std::size_t resources = 65536, diagnostics = 256, retained_bytes = 128 * 1024 * 1024;
};
struct CompileResourceInventoryData;
class CompileResourceInventory
{
  public:
    CompileResourceInventory(const CompileResourceInventory&) = default;
    CompileResourceInventory& operator=(const CompileResourceInventory&) = default;
    LegacyResponseProfile profile() const noexcept;
    CompilePchMode pch_mode() const noexcept;
    // Coverage of this observed option/output subset only. Not a complete
    // include graph, compiler identity check, output provenance or permission.
    bool options_supported() const noexcept;
    bool diagnostics_truncated() const noexcept;
    std::span<const CompileResource> resources() const noexcept;
    std::span<const CompileResourceDiagnostic> diagnostics() const noexcept;
    std::span<const ExpandedOption> options() const noexcept;
    // Expanded words/provenance and profile only. Cwd, other environment,
    // compiler identity and source contents still need their own identities.
    const std::string& input_fingerprint() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    std::shared_ptr<const CompileResourceInventoryData> data_;
    explicit CompileResourceInventory(std::shared_ptr<const CompileResourceInventoryData>);
    friend CompileResourceInventory inventory_legacy_compile_options(std::span<const ExpandedOption>,
                                                                     LegacyResponseProfile, CompileInventoryLimits,
                                                                     const NativeTaskControl*);
};
// Pure bounded analysis of already expanded CL/argv/_CL_ words. Owns inputs
// before progress callbacks. Unknown forms remain explicit/incomplete. No IO,
// argument rewriting, compiler launch, dependency discovery or approval.
// Current path interpretation covers an ASCII subset of the observed ACP1251
// CL11/12 grammar. Callers must resolve compiler path semantics separately.
CompileResourceInventory inventory_legacy_compile_options(std::span<const ExpandedOption>, LegacyResponseProfile,
                                                          CompileInventoryLimits = {},
                                                          const NativeTaskControl* = nullptr);
CompileResourceInventory inventory_legacy_compile_resources(const ResponseCapture&, CompileInventoryLimits = {},
                                                            const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
