#pragma once
#include "code_metadata.hpp"
#include "diffzilla/discovery.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/reference.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace diffzilla::diff {
struct NoModuleOriginal;
class LocateIndex;
}

namespace diffzilla::detail {

// Which names of one mapping revision no module owns. Comparing with no module
// is decided by name: a name is eligible when the original has a symbol of
// that name at an address and no symbol of that name has a module. Every part
// of it (pairing, the original's capture, layout, numbered links, decisions
// kept under an object's key, competing definitions) asks this one question,
// and a name a module owns compares exactly as it did before. One pass over
// the symbols builds it; each question is one lookup.
class NameOwnership {
public:
    explicit NameOwnership(const ProjectReadView& model, const NativeTaskControl* control = nullptr);
    bool eligible(std::string_view name) const;
    // The same for one symbol. Every object can have a static initializer, so the module of another one says nothing.
    bool eligible(const ProjectSymbol& symbol) const;
    // Some symbol of this name has a module.
    bool owned(std::string_view name) const;
    // Some name is eligible: without one, nothing is compared with no module.
    bool any_eligible() const noexcept { return eligible_ != 0; }

private:
    ProjectReadView model_; // Keeps the names alive.
    static constexpr std::uint8_t at_address = 1, with_module = 2;
    std::unordered_map<std::string_view, std::uint8_t> names_;
    std::size_t eligible_ = 0;
};
// How many name ownerships this process has built, for tests.
std::uint64_t name_ownership_builds() noexcept;

// What a comparison needs to know about the names in one mapping revision,
// built once and shared by every row, thread and request that reads it. It
// keeps its own read view, so its records stay valid while it lives.
class NamedSymbolIndex {
public:
    // Builds the index for one revision. Callers use shared_named_index, which
    // builds one per revision and image. A given name ownership must be of the
    // same revision; without one the index builds its own.
    NamedSymbolIndex(ProjectReadView model, std::string image_sha256, const NativeTaskControl* control = nullptr,
                     std::shared_ptr<const NameOwnership> ownership = {});
    NamedSymbolIndex(const NamedSymbolIndex&) = delete;
    NamedSymbolIndex& operator=(const NamedSymbolIndex&) = delete;

    const ProjectReadView& model() const noexcept { return model_; }
    const std::string& image_sha256() const noexcept { return image_sha256_; }
    const ReferenceBinder& binder() const noexcept { return binder_; }
    const std::shared_ptr<const CodeMetadataIndex>& metadata() const noexcept { return metadata_; }
    const NameOwnership& ownership() const noexcept { return *ownership_; }

    // The sections in model order, each with the starts of every named symbol
    // inside it, ascending and unique. A name inside overlapping sections is a
    // start of each of them.
    std::size_t sections() const noexcept { return starts_.size(); }
    std::span<const std::uint32_t> named_starts(std::size_t section) const;
    // The section holding an address. Where sections overlap, the narrowest
    // one holding it, then the first in model order. Adds to work how many
    // sections it looked at.
    std::optional<std::size_t> section_of(Rva address, std::size_t* work = nullptr) const;
    // How many sections building the index looked at, for tests.
    std::size_t section_work() const noexcept { return section_work_; }
    // The first named start above an address, in the address's section.
    std::optional<std::uint32_t> next_named_start(Rva address) const;
    // Changes exactly when a section or a named start changes.
    const std::string& starts_digest() const noexcept { return starts_digest_; }

    // Function discovery at an address with the default limits, as the
    // listing runs it. Each address is analyzed once and kept: callers that
    // ask while it is analyzed wait for that analysis, and can be cancelled.
    // The thread that analyzes an address is refused if it asks for it again.
    std::shared_ptr<const FunctionProposal> discover(const PeImage& image, Rva address,
                                                     const NativeTaskControl* control = nullptr) const;
    std::size_t discovered() const;
    // How many analyses discover has started, for tests.
    std::size_t analyses() const noexcept { return analyses_.load(std::memory_order_relaxed); }
    // How many addresses are being analyzed now, for tests.
    std::size_t analyzing() const;

    // What the mapping alone says about a symbol no module owns, kept by key.
    // The first value kept for a key stays, and is the one returned.
    std::shared_ptr<const diff::NoModuleOriginal> ownerless(const std::string& key) const;
    std::shared_ptr<const diff::NoModuleOriginal> keep_ownerless(const std::string& key,
                                                                 std::shared_ptr<const diff::NoModuleOriginal> value) const;

    std::shared_ptr<const diff::LocateIndex> locate_index(const std::function<std::shared_ptr<const diff::LocateIndex>()>& factory, const NativeTaskControl* = nullptr) const;

private:
    ProjectReadView model_;
    std::string image_sha256_;
    ReferenceBinder binder_;
    std::shared_ptr<const CodeMetadataIndex> metadata_;
    std::shared_ptr<const NameOwnership> ownership_;
    // The addresses cut at every section's start and end. Piece i is
    // [cuts_[i], cuts_[i + 1]): the sections holders_[firsts_[i]] up to
    // holders_[firsts_[i + 1]] hold it, and best_[i] is its section_of.
    static constexpr std::size_t no_section = static_cast<std::size_t>(-1);
    std::vector<std::uint64_t> cuts_;
    std::vector<std::size_t> firsts_;
    std::vector<std::size_t> holders_;
    std::vector<std::size_t> best_;
    std::optional<std::size_t> piece_of(std::uint32_t address) const;
    std::vector<std::vector<std::uint32_t>> starts_, extent_starts_;
    std::string starts_digest_;
    std::size_t section_work_ = 0;
    mutable std::mutex discovery_mutex_;
    mutable std::map<std::uint32_t, std::shared_ptr<const FunctionProposal>> discoveries_;
    // Analyses one caller runs now, which other callers of that address wait
    // for, and the thread that runs each.
    struct Running {
        std::shared_future<std::shared_ptr<const FunctionProposal>> done;
        std::thread::id thread;
    };
    mutable std::map<std::uint32_t, Running> running_;
    mutable std::atomic<std::size_t> analyses_{0};
    mutable std::mutex locate_mutex_;
    mutable std::shared_ptr<const diff::LocateIndex> locate_;
    mutable std::shared_future<std::shared_ptr<const diff::LocateIndex>> locate_running_;
    mutable std::thread::id locate_thread_;
    mutable std::mutex ownerless_mutex_;
    mutable std::map<std::string, std::shared_ptr<const diff::NoModuleOriginal>> ownerless_;
};

// The index for this revision and image. A revision is the same retained
// records, so an edit, an undo and a redo each find the index of the records
// they show. Each revision has one index while any caller holds it, and the
// two latest are held besides. One revision's index is built outside the
// shared lock, so other revisions are served meanwhile. A view borrowed from a
// project that can still change is indexed afresh on every call, so callers
// with a borrowed view build it once, not once per symbol. Safe to call from
// several threads. The thread that builds an index is refused if it asks for
// that index again. A caller that has the revision's name ownership already
// gives it, and an index built for it uses it instead of building another.
std::shared_ptr<const NamedSymbolIndex> shared_named_index(const ProjectReadView& model, const PeImage& image,
                                                           const NativeTaskControl* control = nullptr,
                                                           std::shared_ptr<const NameOwnership> ownership = {});

// How many indexes this process has built, for tests.
std::uint64_t named_index_builds() noexcept;
// For tests: while one lives, its observer is called on the building thread
// before shared_named_index builds an index. When it ends, the hook it
// replaced comes back. Create and end it while no index is being requested.
class ObserveNamedIndexBuilds {
public:
    explicit ObserveNamedIndexBuilds(std::function<void()> observer);
    ~ObserveNamedIndexBuilds();
    ObserveNamedIndexBuilds(const ObserveNamedIndexBuilds&) = delete;
    ObserveNamedIndexBuilds& operator=(const ObserveNamedIndexBuilds&) = delete;

private:
    std::function<void()> previous_;
};

} // namespace diffzilla::detail
