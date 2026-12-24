#pragma once

#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/task.hpp"

#include <algorithm>
#include <cstdint>
#include <set>
#include <vector>

namespace diffzilla {

// Exactly one of a module, an allocation, or a half-open address range.
struct ScanScope {
    StableId module_id;
    StableId contribution_id;
    std::optional<Rva> begin;
    std::uint64_t end = 0;
    // An allocation whose code can't be read to the end is left as it is, with a line in `left_out`. Otherwise the scan refuses.
    bool leave_out = false;
    std::set<StableId> skip; // Allocations that would put a stored proof out of date. They are left as they are, too.
};

struct ScanSummary {
    std::size_t contributions = 0;
    std::size_t instructions = 0;
    std::size_t added = 0;
    std::size_t unbound = 0;
    std::size_t updated = 0;
    std::size_t unchanged = 0;
    std::size_t withdrawn = 0;
    std::size_t differing = 0;
    std::size_t unproposed = 0;
    std::size_t skipped = 0;
    std::size_t unmapped = 0;
    std::vector<std::string> notes;
    std::vector<std::string> left_out; // Allocations that were not scanned, with the reason.
    std::set<StableId> changed;        // Allocations in which a relocation was added, updated or withdrawn.
    std::set<StableId> added_in;       // Those with a new one.
};

// Pinned in each candidate's evidence, so a later analyzer is distinguishable.
inline constexpr std::string_view analyzer_version = "5";

/// <summary>
/// Stores relocations from decoded code operands, with or without a target.
/// Data pointers are read-only hints. A scanner relocation without a target can
/// be bound on rescan, or withdrawn when no longer found. Bound and struck-out
/// records are preserved. Intended for one `ProjectEditor::apply` group. Refuses an
/// executable that does not match the project, an unknown or ambiguous scope,
/// and a scope owning no allocation.
/// </summary>
ScanSummary scan_references(Project& draft, const PeImage& image, const ScanScope& scope,
                            const NativeTaskControl* control = nullptr);

// One executable section of the original.
struct ScannedCode {
    Rva begin;
    std::uint64_t end = 0;
    ScanSummary summary;
};
/// <summary>
/// Scans the code of every allocation, one executable section after the other. An allocation that can't be scanned is
/// left as it is: the analysis doesn't end, or a stored proof depends on it and would be out of date after the scan.
/// Empty: no allocation has code.
/// </summary>
std::vector<ScannedCode> scan_all_code(Project& draft, const PeImage& image, const NativeTaskControl* control = nullptr);

namespace detail {
struct DataPointerHintsWork { std::size_t references_examined = 0, words_examined = 0; };
struct DataPointerHint {
    Rva source;
    Rva destination;
    StableId target_id;
    std::int64_t addend = 0;
    StableId contribution_id;
};
std::vector<DataPointerHint> data_pointer_hints(const ProjectReadView&, const PeImage&,
    Rva begin, std::uint64_t end, const NativeTaskControl* = nullptr);
std::vector<DataPointerHint> data_pointer_hints_for_module(const ProjectReadView&, const PeImage&,
    Rva begin, std::uint64_t end, std::string_view module_id, DataPointerHintsWork*, const NativeTaskControl* = nullptr);

// Sources of every relocation, any state, so a word can be tested against all of them.
class RelocationSources {
public:
    void add(Rva source) { sources_.push_back(source.value); }
    // Sorts and removes duplicates; call it after the last add and before overlaps.
    void seal()
    {
        std::ranges::sort(sources_);
        sources_.erase(std::unique(sources_.begin(), sources_.end()), sources_.end());
    }
    // A source in [at-3, at+3].
    bool overlaps(std::uint64_t at) const
    {
        const auto low = at >= 3 ? at - 3 : 0;
        const auto found = std::lower_bound(sources_.begin(), sources_.end(), low,
            [](std::uint32_t source, std::uint64_t value) { return source < value; });
        return found != sources_.end() && *found <= at + 3;
    }
    std::size_t size() const noexcept { return sources_.size(); }
private:
    std::vector<std::uint32_t> sources_;
};

// Calls found(source, destination) for each possible pointer in [begin, end) of one
// initialized data allocation: a 4-byte word aligned from the allocation's start that no
// relocation source is within 3 bytes of, that is file-backed, and whose value is an
// address in the image. Reads the range once when it is file-backed.
template <class Found>
void possible_pointers(const PeImage& image, const RelocationSources& sources, const Contribution& allocation,
                       std::uint64_t begin, std::uint64_t end, Found&& found, std::size_t* words = nullptr,
                       const NativeTaskControl* control = nullptr)
{
    if (allocation.kind == SectionKind::Code || allocation.kind == SectionKind::Bss) return;
    const std::uint64_t start = allocation.rva.value;
    const auto first = std::max<std::uint64_t>(begin, start);
    const auto limit = std::min(end, start + allocation.size);
    auto at = start + (first - start + 3) / 4 * 4;
    if (at + 4 > limit) return;
    const auto length = (limit - at) / 4 * 4;
    const auto base = at;
    std::vector<std::byte> bytes;
    if (length <= UINT32_MAX && image.file_offset(Rva{static_cast<std::uint32_t>(at)}, length))
        bytes = image.read(Rva{static_cast<std::uint32_t>(at)}, length);
    for (; at + 4 <= limit; at += 4) {
        task_checkpoint(control);
        if (words) ++*words;
        const Rva source{static_cast<std::uint32_t>(at)};
        if (sources.overlaps(at)) continue;
        std::uint32_t value = 0;
        if (!bytes.empty()) {
            for (unsigned i = 0; i < 4; ++i)
                value |= std::to_integer<std::uint32_t>(bytes[static_cast<std::size_t>(at - base) + i]) << (8 * i);
        } else {
            if (!image.file_offset(source, 4)) continue;
            const auto word = image.read(source, 4);
            for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(word[i]) << (8 * i);
        }
        if (value < image.image_base() || value - image.image_base() >= image.image_size()) continue;
        found(source, Rva{static_cast<std::uint32_t>(value - image.image_base())});
    }
}
}

// The one-line result the command line prints and the editor reports.
std::string scan_report(const ScanSummary& summary);

} // namespace diffzilla
