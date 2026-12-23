#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/project_read.hpp"
#include <functional>
#include <memory>
#include <set>
#include <span>

namespace diffzilla::detail
{
class NamedSymbolIndex;
}

namespace diffzilla::diff
{
// Locate (plan 3.2): a bounded similarity search for a rebuilt function that
// pairs with no mapped symbol. Similarity compares instruction shapes
// (mnemonic, operand kinds and registers), never immediates, displacements or
// relocated values, so it ranks candidates; it is not a match score.
std::uint64_t locate_decode_work() noexcept;
struct LocateCandidate
{
    bool mapped = false;
    StableId symbol; // Named original candidates, owned or ownerless.
    std::string name;
    std::uint32_t rva = 0, size = 0;
    double similarity = 0; // 0..100
};
// A named original function captured through its native comparison input.
struct LocateCode
{
    StableId symbol;
    std::string name;
    std::uint32_t rva = 0;
    std::vector<std::byte> bytes;
};
struct PairCandidate : LocateCandidate
{
    std::string kind;
    std::optional<double> strict_percent;
    bool tied = false;
};
struct LocateLimits
{
    std::size_t results = 3, shortlist = 16, instructions = 4096;
    double minimum_similarity = 50;
    std::optional<CompareOptions> comparison;
};
class LocateIndex
{
  public:
    // Candidates: the supplied named functions,
    // and decode seeds in executable storage that no contribution owns (the
    // start of each gap and each position after a return and fill). Named starts
    // bound each gap. The seed budget is the executable section bytes.
    LocateIndex(const ProjectReadView &, const PeImage &, std::span<const LocateCode> mapped, LocateLimits = {},
                const NativeTaskControl * = nullptr);
    LocateIndex(const std::shared_ptr<const detail::NamedSymbolIndex> &, const PeImage &,
                const NativeTaskControl * = nullptr);
    std::vector<LocateCandidate> locate(std::span<const std::byte>, LocateLimits,
                                        const NativeTaskControl * = nullptr) const;
    std::vector<LocateCandidate> locate(std::span<const std::byte> base_code,
                                        const NativeTaskControl * = nullptr) const;
    std::size_t candidates() const noexcept
    {
        return entries_.size();
    }
    struct Ranking
    {
        std::vector<std::uint32_t> base;
        std::vector<std::size_t> order;
    };
    Ranking rank_for_picker(std::span<const std::byte>, const NativeTaskControl * = nullptr) const;
    std::vector<LocateCandidate> rank_page(const Ranking &, std::size_t offset, std::size_t count,
                                          const NativeTaskControl * = nullptr) const;

  private:
    struct SeedGap;
    struct Entry
    {
        LocateCandidate candidate;
        std::vector<std::uint32_t> shape, bag; // bag: sorted shape
        std::vector<std::uint32_t> ends;
        std::shared_ptr<const std::vector<std::byte>> seed_bytes;
        std::uint32_t seed_offset = 0;
        std::shared_ptr<SeedGap> seed_gap;
    };
    static std::pair<std::vector<std::uint32_t>, std::vector<std::uint32_t>> seed_prefix(
        const Entry &, std::size_t, const NativeTaskControl * = nullptr);
    static std::optional<LocateCandidate> score(const Entry &, std::span<const std::uint32_t>,
                                                const NativeTaskControl *);
    friend std::vector<PairCandidate> locate_one(const LocateIndex &, const SymbolInput &, LocateLimits,
                                                 const NativeTaskControl *, const Object *);
    ProjectReadView model_;
    std::weak_ptr<const detail::NamedSymbolIndex> names_;
    std::shared_ptr<const PeImage> image_;
    std::set<StableId> owned_;
    std::vector<Entry> entries_;
    LocateLimits limits_;
};
std::shared_ptr<const LocateIndex> shared_locate_index(const std::shared_ptr<const detail::NamedSymbolIndex> &,
                                                       const PeImage &, const NativeTaskControl * = nullptr);
// With the object that has the function, constants without a name count as equal when their contents are.
std::vector<PairCandidate> locate_one(const LocateIndex &, const SymbolInput &, LocateLimits = {},
                                      const NativeTaskControl * = nullptr, const Object * = nullptr);
// Instruction shapes of a code range, stopping at the first undecodable byte.
std::vector<std::uint32_t> instruction_shapes(std::span<const std::byte>, std::size_t limit);
} // namespace diffzilla::diff
