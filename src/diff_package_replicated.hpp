#pragma once
#include "diff_project.hpp"
#include "diffzilla/diff_package.hpp"
#include "replicated_package.hpp"
#include <functional>
#include <map>
#include <set>
namespace diffzilla::diff::detail_package
{
using Row = detail::ReplicaPackageRow;
using Tables = detail::ReplicaPackageTables;
// The adopted policy a package carries. Its objects keep every copy in its real module; these are the policy's
// comparison facts, applied as the unit report applies them (Model D, D25).
class ReplicaCapture
{
  public:
    ReplicaCapture(const Tables&, const PackageIdentity&, std::span<const PackageUnit>,
                   const std::function<void(std::uint64_t)>&, const NativeTaskControl*);
    // Every definition the policy leaves out is one this package captured, and every home an exported unit holds.
    void complete(const std::map<std::pair<std::string, std::string>, std::size_t>&,
                  std::span<const PackageSymbol>) const;
    const ReplicaTarget* target(std::string_view symbol) const;
    const std::map<std::string, ReplicaTarget, std::less<>>& targets() const noexcept { return targets_; }
    bool hidden(std::string_view unit, std::string_view symbol) const;
    std::vector<ReplicaOmission> omissions(std::string_view unit) const;

  private:
    using Key = std::pair<std::string, std::string>;
    std::map<std::string, const Row*, std::less<>> groups_, copies_;
    std::map<std::string, ReplicaTarget, std::less<>> targets_;
    std::set<Key, std::less<>> hidden_;
    std::set<std::string, std::less<>> exported_;
    std::map<std::string, std::vector<ReplicaOmission>, std::less<>> omissions_;
};
// What a loaded package's policy says, for its reports.
struct PackageAccess {
    // A definition the policy leaves out of the comparison: an omitted copy or role, or a coalesced alias.
    static bool hidden(const Package&, const PackageSymbol&);
    // The unit's omitted rows, in address order.
    static std::vector<ReplicaOmission> omissions(const Package&, std::string_view unit);
};
} // namespace diffzilla::diff::detail_package
