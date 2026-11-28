#pragma once
#include "diffzilla/project_read.hpp"
#include <map>
#include <span>
#include <vector>
#include <memory>
namespace diffzilla::diff
{
class Object;
struct SymbolInput;
struct ImageMaskContext;
struct MaskScope;
struct GlobalMaskCache;
// One retained mapping revision's decisions and anchor owners, indexed once per run.
class ImageDecisionIndex {
public:
    explicit ImageDecisionIndex(const ProjectReadView&, const NativeTaskControl* = nullptr);
    std::span<const DiffPair* const> pairs(std::string_view key, std::optional<std::string_view> name = {}) const;
    std::span<const DiffMask* const> masks(std::string_view key) const;
    std::vector<const DiffMask*> global_masks(const SymbolInput&, const Object*, std::optional<std::size_t>,
                                             const SymbolInput&, std::string_view unit, const ImageMaskContext*,
                                             const NativeTaskControl*, const MaskScope&, const MaskScope&) const;
    const std::vector<std::string>& warnings() const noexcept { return warnings_; }
    const DiffPair* pair_for_target(std::string_view key, std::string_view target) const;
    bool matches(const ProjectReadView&) const;
    const std::string& configuration_digest() const noexcept { return configuration_digest_; }
    bool local_anchor(const ProjectSymbol&, std::string_view module, bool owns_layout) const;
private:
    friend struct ImageDependencyBuilder;
    ProjectReadView source_;
    std::string configuration_digest_;
    std::map<std::string_view, std::string_view, std::less<>> contribution_modules_;
    std::map<std::pair<std::string_view, std::string_view>, const DiffPair*> targets_;
    std::vector<std::pair<std::uint64_t, std::string_view>> anchor_modules_;
    std::map<std::string_view, std::vector<const DiffPair*>, std::less<>> pairs_;
    std::map<std::pair<std::string_view, std::string_view>, std::vector<const DiffPair*>> definitions_;
    std::map<std::string_view, std::vector<const DiffMask*>, std::less<>> masks_;
    std::shared_ptr<GlobalMaskCache> global_masks_;
    std::vector<std::string> warnings_;
};
} // namespace diffzilla::diff
