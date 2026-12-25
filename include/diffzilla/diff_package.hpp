#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"

namespace diffzilla::diff {
struct PackageIdentity {
    std::string export_id, project_id, image_id, image_sha256, mapping_digest, mode;
    std::uint32_t image_base = 0;
    std::int64_t revision = 0;
    // The optional parts a package uses, as its tables and manifest keys show them.
    bool weak_externals = false, replicated_definitions = false, grouped_sections = false, post_link_patches = false;
    std::string post_link_patch_set_sha256;
    std::string compiler; // Of a Watcom project; its comparisons follow that compiler's rules. Empty for other projects.
};
struct PackageUnit {
    StableId id, module;
    std::string name, status, object_path, object_sha256;
    std::size_t errors = 0, warnings = 0;
};
struct PackageDiagnostic {
    StableId unit, entity, module;
    std::string severity, code, message;
};
struct PackageSymbol {
    StableId unit, id, canonical_symbol, canonical_contribution, member, emission;
    std::string name;
    std::optional<std::uint32_t> rva;
    std::optional<std::uint32_t> absolute_value;
    std::uint32_t lead = 0;
    std::optional<std::uint64_t> size;
    std::size_t object_index = 0;
    StableId weak_declaration;
};
// Captured declarations, not a reconstruction of unavailable project settings.
struct PackageSymbolInfo {
    StableId section, source_module, owner;
    bool required=true, view_only=false;
};
struct PackageLimits {
    std::size_t files = 4096, units = 4096, rows = 1000000;
    std::size_t input_bytes = 512 * 1024 * 1024, retained_bytes = 512 * 1024 * 1024;
};
struct PackageData;
namespace detail_package {
struct PackageAccess;
}
class Package {
public:
    Package(const Package&) = default;
    Package& operator=(const Package&) = default;
    const PackageIdentity& identity() const noexcept;
    std::span<const PackageUnit> units() const noexcept;
    std::span<const PackageSymbol> symbols() const noexcept;
    std::span<const PackageDiagnostic> diagnostics() const noexcept;
    const Object& object(std::string_view unit) const;
    const PackageSymbol& select(std::string_view unit, std::string_view selector,
        bool exact_id = false, const NativeTaskControl* control = nullptr) const;
    PackageSymbolInfo symbol_info(const PackageSymbol&) const;
    SymbolInput input(const PackageSymbol&, const NativeTaskControl* control = nullptr) const;
    SymbolPair select_base_pair(const PackageSymbol&, const Object&, std::optional<std::string_view> explicit_name = {},
        const NativeTaskControl* control = nullptr) const;
    // Captured metadata applies only to the exact object hash it describes.
    // Other rebuilt objects retain missing-evidence diagnostics for envelopes.
    SymbolInput read_base(const PackageSymbol& target, const Object& rebuilt, std::size_t symbol_index,
        const NativeTaskControl* control = nullptr) const;
    // What a comparison in the project does by its compiler's rules: fill at the ends, and constants without a name, which
    // need the original. For a package that gives no compiler, only the rule for the repeated-base flag of VC6, if the files
    // show that compiler. `base_index` is the symbol of `base` in `rebuilt`.
    void apply_compiler_rules(const PackageSymbol&, SymbolInput& target, SymbolInput& base, const Object& rebuilt, std::size_t base_index,
        const PeImage* image, const NativeTaskControl* control = nullptr) const;
    void resolve_references(SymbolInput&, std::string_view unit, const NativeTaskControl* control = nullptr) const;
private:
    explicit Package(std::shared_ptr<const PackageData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PackageData> data_;
    friend Package load_package(const std::filesystem::path&, PackageLimits, const NativeTaskControl*);
    friend struct detail_package::PackageAccess;
};
// Captures native package data. Hashes and joins establish internal integrity,
// not independent proof of the source mapping. No project or command is loaded.
Package load_package(const std::filesystem::path&, PackageLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
