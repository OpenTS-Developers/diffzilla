#include "text_format.hpp"
#include "diffzilla/listing.hpp"
#include "listing_previews.hpp"
#include "code_analysis.hpp"
#include "image_table_leads.hpp"
#include "record_edits.hpp"
#include "reference_rebind.hpp"
#include "x86_decoder.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <mutex>
#include <format>
#include <array>
#include <atomic>
#include <limits>
#include <list>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace diffzilla {
namespace {

constexpr std::size_t page_rows = 256;
constexpr std::size_t decode_budget = 64 * 1024;
constexpr std::size_t cache_limit = 20 * 1024 * 1024 - 512 * 1024;
constexpr std::size_t annotation_limit = 16;
constexpr std::size_t cursor_limit = 32;
constexpr std::size_t navigation_limit = 4096;
std::atomic<std::uint64_t> next_generation{1};

using detail::hex;

std::string folded(std::string_view text)
{
    std::string result(text);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return result;
}

bool initialized_data(SectionKind kind)
{
    return kind == SectionKind::Data || kind == SectionKind::ReadOnlyData;
}

struct BackingRange {
    std::uint64_t start;
    std::uint64_t end;
    ListingBacking kind;
    std::uint32_t raw = 0;
};

enum class Terminal { None, Transfer, Padding };

struct Decoded {
    std::uint32_t start = 0;
    std::uint8_t length = 1;
    bool valid = false;
    bool truncated = false;
    Terminal terminal = Terminal::None;
    std::vector<std::byte> bytes;
    std::string text;
    std::vector<ListingInstructionTarget> targets;
    std::vector<std::string> notes;
};

class DecodeCache {
public:
    const Decoded* find(std::uint32_t address)
    {
        const auto found = entries_.find(address);
        if (found == entries_.end()) return nullptr;
        lru_.splice(lru_.end(), lru_, found->second.lru);
        return &found->second.decoded;
    }
    const Decoded& insert(Decoded decoded)
    {
        const auto address = decoded.start;
        auto cost = std::size_t{512} + decoded.bytes.capacity() + decoded.text.capacity()
            + decoded.targets.capacity() * sizeof(ListingInstructionTarget)
            + decoded.notes.capacity() * sizeof(std::string);
        for (const auto& note : decoded.notes) cost += note.capacity();
        while (bytes_ + cost > cache_limit && !lru_.empty()) erase(lru_.front());
        lru_.push_back(address);
        try {
            auto [position, inserted] = entries_.emplace(address, Entry{std::move(decoded), cost, std::prev(lru_.end()), {}});
            if (!inserted) throw ValidationError("duplicate decode-cache entry");
            bytes_ += cost;
            return position->second.decoded;
        } catch (...) { lru_.pop_back(); throw; }
    }
    void seed(std::uint32_t address, std::uint32_t seed)
    {
        auto& entry = entries_.at(address);
        if (entry.seed == seed) return;
        if (entry.seed) checkpoints_.erase({*entry.seed, address});
        checkpoints_.insert({seed, address});
        entry.seed = seed;
    }
    std::optional<std::uint32_t> checkpoint(std::uint32_t seed, std::uint32_t target) const
    {
        auto found = checkpoints_.upper_bound({seed, target});
        if (found == checkpoints_.begin()) return {};
        --found;
        return found->first == seed ? std::optional{found->second} : std::nullopt;
    }
    void clear_seeds()
    {
        checkpoints_.clear();
        for (auto& [address, entry] : entries_) { (void)address; entry.seed.reset(); }
    }
    std::size_t bytes() const noexcept { return bytes_; }
private:
    struct Entry {
        Decoded decoded;
        std::size_t cost;
        std::list<std::uint32_t>::iterator lru;
        std::optional<std::uint32_t> seed;
    };
    void erase(std::uint32_t address)
    {
        const auto found = entries_.find(address);
        if (found->second.seed) checkpoints_.erase({*found->second.seed, address});
        bytes_ -= found->second.cost;
        lru_.erase(found->second.lru);
        entries_.erase(found);
    }
    std::map<std::uint32_t, Entry> entries_;
    std::list<std::uint32_t> lru_;
    std::set<std::pair<std::uint32_t, std::uint32_t>> checkpoints_;
    std::size_t bytes_ = 0;
};

enum class DataFieldProblem { None, Overlap, Kind, Owner, Boundary, Backing };

struct DataField {
    std::uint32_t start = 0;
    std::uint64_t end = 0;
    std::size_t reference = 0;
    DataFieldProblem problem = DataFieldProblem::None;
};

constexpr auto no_index = std::numeric_limits<std::size_t>::max();

struct ReferenceResolution {
    std::optional<std::uint32_t> absolute_anchor, absolute_intended;
    std::optional<Rva> anchor;
    std::optional<Rva> intended;
    std::size_t source_owner = no_index;
    std::size_t target_owner = no_index;
    std::size_t target_symbol = no_index;
    bool overflow = false;
    bool outside_image = false;
    bool source_outside_owner = false;
    bool source_overlap = false;
};

void adjust_reference(ListingReferenceCounts& counts, ReferenceState state, bool missing_target, bool add)
{
    auto& field = state == ReferenceState::Accepted ? counts.relocations
        : state == ReferenceState::Unresolved ? counts.undecided : counts.struck_out;
    if (add) ++field; else --field;
    if (state == ReferenceState::Accepted && missing_target) { if (add) ++counts.no_target; else --counts.no_target; }
}

void count_reference(ListingReferenceCounts& counts, ReferenceState state, bool missing_target)
{
    switch (state) {
    case ReferenceState::Accepted: ++counts.relocations; if (missing_target) ++counts.no_target; break;
    case ReferenceState::Unresolved: ++counts.undecided; break;
    case ReferenceState::Rejected: ++counts.struck_out; break;
    }
}

struct Job {
    Rva requested;
    std::uint64_t address;
    bool first = true;
};

} // namespace

namespace {
struct ListingProject {
    const ProjectImage& image;
    detail::PositionedRecords<Module> modules;
    detail::PositionedRecords<LogicalSection> sections;
    const detail::PositionedRecords<Contribution>& contributions;
    detail::PositionedRecords<ProjectSymbol> symbols;
    detail::PositionedRecords<ProjectReference> references;
    ListingProject(const ProjectReadView& model,const detail::CodeMetadataIndex& metadata)
        : image(model.image()),modules(model.modules()),sections(model.sections()),contributions(metadata.contributions()),
          symbols(model.symbols()),references(model.references()) {}
};
}
struct Listing::Impl {
    // Declared first so borrowed index keys die before their owning revision.
    ProjectReadView model;
    std::shared_ptr<const detail::CodeMetadataIndex> analysis_metadata;
    const ListingProject project;
    const PeImage* image;
    std::string image_hash;
    std::uint64_t generation = next_generation.fetch_add(1);
    std::uint64_t next_token = 1;
    std::atomic<std::shared_ptr<const detail::CodeMetadataIndex>> function_metadata{};
    const detail::CodeMetadataIndex& intervals;
    std::optional<detail::FirstOwnerIndex> first_owners;
    std::vector<std::uint64_t> boundaries;
    std::vector<std::uint32_t> seeds;
    std::vector<BackingRange> backing_ranges;
    std::vector<ListingPreview> previews;
    std::vector<std::size_t> label_order, reference_order;
    // reference_rank[i] is reference i's position in reference_order; empty until needed.
    std::vector<std::size_t> reference_rank;
    std::vector<DataField> data_fields;
    std::vector<std::uint64_t> data_boundaries;
    std::unordered_map<std::string_view, std::size_t> symbol_index, contribution_index, reference_index;
    // Reference IDs owned by the Listing. reference_index keys view them, so the
    // index survives references moving to new storage (a family sealed into a table).
    std::shared_ptr<const char[]> reference_ids;
    std::unordered_map<std::string_view, std::vector<std::size_t>> incoming;
    std::unordered_map<std::string_view, std::size_t> module_index, section_index;
    std::unordered_map<std::uint32_t, std::vector<std::size_t>> incoming_address;
    std::vector<ReferenceResolution> resolutions;
    std::vector<std::vector<std::size_t>> owned_symbols, incoming_owner, outgoing_owner;
    struct OwnerReferenceCounts { ListingReferenceCounts incoming, outgoing; };
    std::vector<OwnerReferenceCounts> owner_reference_counts;
    std::vector<ListingSymbolReferenceCounts> symbol_reference_counts;
    std::vector<ListingReferenceCounts> reference_prefix;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> ownership_overlaps;
    std::vector<ListingTarget> targets;
    std::vector<std::string> target_search;
    std::mutex target_mutex;
    std::mutex table_leads_mutex;
    std::shared_ptr<const detail::TableLeads> table_leads;
    bool targets_ready = false;
    ZydisDecoder decoder{};
    ZydisFormatter formatter{};
    std::unique_ptr<DecodeCache> cache = std::make_unique<DecodeCache>();
    std::map<std::uint64_t, Job> jobs;
    std::map<std::uint32_t, std::uint64_t> navigation;
    std::list<std::uint32_t> navigation_order;
    ListingStats counters;
    struct AnalysisCache {
        std::unique_ptr<detail::CodeAnalysis> pending;
        FunctionProposal facts;
    };
    std::map<std::size_t, AnalysisCache> analyses;
    bool reused = false;
    std::uint64_t retargeted = 0, updated_references = 0, appended = 0, removed = 0;
    // The previous revision's allocation rows while removed owners un-account.
    // Earlier allocation rows and the earlier position of each temporary slot
    // (indexes past the current rows) while removed owners un-account.
    std::optional<std::pair<ProjectRecords<Contribution>, std::vector<std::size_t>>> retired_rows;

    bool analyze_owner(std::size_t index, std::size_t& budget)
    {
        auto found = analyses.find(index);
        if (found == analyses.end()) {
            while (analyses.size() >= 3) analyses.erase(analyses.begin());
            // A record can hold a whole module, so what the walk may need follows its size: a byte
            // can't hold more than one instruction, and the work is still paid for in small steps.
            const auto size = static_cast<std::size_t>(project.contributions[index].size);
            const auto scaled = [size](std::size_t per_byte, std::size_t least, std::size_t most) {
                return std::clamp(size > most / per_byte ? most : size * per_byte, least, most);
            };
            DiscoveryLimits limits;
            limits.bytes = scaled(1, 64 * 1024, 16 * 1024 * 1024);
            limits.instructions = limits.blocks = scaled(1, 2048, 1048576);
            limits.edges = scaled(2, 8192, 2097152);
            limits.queue = scaled(1, 8192, 1048576);
            limits.results = scaled(4, 8192, 4194304);
            limits.tables = 1024;
            limits.proof_steps = scaled(64, 262144, 16777216);
            std::vector<Rva> roots{project.contributions[index].rva};
            for (const auto symbol : owned_symbols[index]) {
                const auto& s = project.symbols[symbol];
                if (s.kind == SymbolKind::Function && s.rva) roots.push_back(*s.rva);
            }
            auto analysis = std::make_unique<detail::CodeAnalysis>(model, *image, project.contributions[index].rva,
                detail::WalkPolicy::Coverage, limits, std::move(roots),
                analysis_metadata->functions_can_have_leads() ? functions(nullptr) : analysis_metadata);
            found = analyses.emplace(index, AnalysisCache{std::move(analysis), {}}).first;
        }
        if (!found->second.pending) return true;
        if (budget < 19) return false;
        const auto work = std::min<std::size_t>(256, budget / 19);
        const auto before = found->second.pending->input_bytes();
        const auto done = found->second.pending->advance(work);
        const auto used = found->second.pending->input_bytes() - before;
        if (used > budget) throw ValidationError("classification exceeded its input-work budget");
        budget -= std::max<std::size_t>(used, 1);
        if (!done) return false;
        found->second.facts = found->second.pending->result();
        found->second.pending.reset();
        return true;
    }

    // The metadata with its function index, which is built when it is first needed.
    std::shared_ptr<const detail::CodeMetadataIndex> functions(const NativeTaskControl* control)
    {
        if (auto metadata = function_metadata.load(std::memory_order_acquire)) return metadata;
        auto prepared = detail::prepare_function_metadata(analysis_metadata, control);
        detail::task_checkpoint(control);
        std::shared_ptr<const detail::CodeMetadataIndex> expected;
        return function_metadata.compare_exchange_strong(expected, prepared, std::memory_order_release, std::memory_order_acquire)
            ? prepared : expected;
    }
    std::optional<DiscoverySpan> table_field(std::uint32_t address) const
    {
        for (const auto& [index, cached] : analyses) {
            (void)index;
            if (cached.pending) continue;
            for (const auto& table : cached.facts.tables) {
                if (table.confirmed && address >= table.span.start.value && address < table.span.end) {
                    const auto at = table.span.start.value + (address - table.span.start.value) / 4 * 4;
                    return DiscoverySpan{Rva{at}, std::uint64_t{at} + 4};
                }
            }
        }
        return {};
    }

    struct Prefix {};
    Impl(ProjectReadView input,const PeImage* bytes,Prefix)
        : model(std::move(input)),
          analysis_metadata(std::make_shared<detail::CodeMetadataIndex>(model,nullptr,detail::CodeMetadataFunctions::Omit)),
          project(model,*analysis_metadata),image(bytes),intervals(*analysis_metadata)
    {
        if(!model.structurally_validated()) {
            if(!model.contiguous_project()) throw ValidationError("unvalidated listing model has no legacy input");
            validate_structure(*model.contiguous_project());
        }
        if (image && (image->sha256() != project.image.sha256 || image->image_base() != project.image.image_base
                      || image->image_size() != project.image.image_size))
            throw ValidationError("listing image does not match the project identity");
        if (image) image_hash = image->sha256();
        decoder = detail::code_decoder();
        if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL)))
            throw ValidationError("cannot initialize x86 listing decoder");
    }
    Impl(ProjectReadView input,const PeImage* bytes) : Impl(std::move(input),bytes,Prefix{}) { build_fresh(); }
    // Takes the donor's derived state; reusable(donor, ...) must hold.
    Impl(ProjectReadView input,const PeImage* bytes,Impl& donor) : Impl(std::move(input),bytes,Prefix{}) { build_from(donor); }

    void build_fresh()
    {
        boundaries = {0, project.image.image_size};
        const auto boundary = [&](std::uint64_t address) {
            if (address <= project.image.image_size) boundaries.push_back(address);
        };
        reference_order.reserve(project.references.size());
        label_order.reserve(project.symbols.size());
        module_index.reserve(project.modules.size()); section_index.reserve(project.sections.size());
        contribution_index.reserve(project.contributions.size()); symbol_index.reserve(project.symbols.size());
        reference_index.reserve(project.references.size());
        for (std::size_t i = 0; i < project.modules.size(); ++i) {
            const auto& module = project.modules[i];
            module_index.emplace(module.id, i);
        }
        for (std::size_t i = 0; i < project.sections.size(); ++i) {
            const auto& section = project.sections[i];
            boundary(section.start.value); boundary(section.end);
            section_index.emplace(section.id, i);
        }
        for (std::size_t i = 0; i < project.contributions.size(); ++i) {
            const auto& c = project.contributions[i];
            contribution_index.emplace(c.id, i);
            if (c.size) { boundary(c.rva.value); boundary(std::uint64_t{c.rva.value} + c.size); }
        }
        for (std::size_t i = 0; i < project.symbols.size(); ++i) {
            const auto& s = project.symbols[i];
            symbol_index.emplace(s.id, i);
            if (s.rva) label_order.push_back(i);
        }
        std::ranges::sort(label_order, [&](auto a, auto b) {
            const auto& x = project.symbols[a]; const auto& y = project.symbols[b];
            return std::tie(x.rva->value, x.id) < std::tie(y.rva->value, y.id);
        });
        {
            // Compare cached keys instead of repeatedly reading persistent rows
            // during the O(N log N) ordering pass.
            struct Key { std::uint32_t source; std::string_view id; std::size_t index; };
            std::vector<Key> keys;
            keys.reserve(project.references.size());
            std::size_t bytes = 0;
            for (const auto& r : project.references) bytes += r.id.size();
            std::shared_ptr<char[]> ids;
            if (bytes) ids = std::make_shared_for_overwrite<char[]>(bytes);
            std::size_t i = 0, offset = 0;
            for (const auto& r : project.references) {
                std::ranges::copy(r.id, ids.get() + offset);
                const std::string_view id(ids.get() + offset, r.id.size());
                keys.push_back({r.source.value, id, i});
                reference_index.emplace(id, i);
                offset += r.id.size(); ++i;
            }
            std::ranges::sort(keys, [](const Key& a, const Key& b) {
                return std::tie(a.source, a.id) < std::tie(b.source, b.id);
            });
            for (const auto& key : keys) reference_order.push_back(key.index);
            reference_ids = std::move(ids);
        }
        build_reference_indexes();
        if (image) {
            backing_ranges.push_back({0, image->header_size(), ListingBacking::FileBytes, 0});
            for (const auto& section : image->sections()) {
                boundary(std::uint64_t{section.rva} + loaded_section_size(section));
                if (section.raw_size) backing_ranges.push_back({section.rva, std::uint64_t{section.rva} + section.raw_size,
                                                               ListingBacking::FileBytes, section.raw_offset});
                if (section.virtual_size > section.raw_size)
                    backing_ranges.push_back({std::uint64_t{section.rva} + section.raw_size,
                                              std::uint64_t{section.rva} + section.virtual_size, ListingBacking::VirtualZeroFill, 0});
            }
            std::ranges::sort(backing_ranges, {}, &BackingRange::start);
            for (const auto& range : backing_ranges) { boundary(range.start); boundary(range.end); }
            std::vector<LogicalSection> crt_sections;
            for (const auto& section : project.sections)
                if (crt_initializer_section(section.name)) crt_sections.push_back(section);
            previews = image_previews(*image, nullptr, crt_sections);
            for (const auto& preview : previews) { boundary(preview.start); boundary(preview.end); }
        }
        std::ranges::sort(boundaries);
        boundaries.erase(std::unique(boundaries.begin(), boundaries.end()), boundaries.end());
        if (image) build_data_layout();
    }

    void prepare_search_targets()
    {
        const std::lock_guard lock(target_mutex);
        if (targets_ready)
            return;
        std::vector<ListingTarget> built;
        if (project.contributions.size() > built.max_size()
            || project.symbols.size() > built.max_size() - project.contributions.size())
            throw std::length_error("listing target count exceeds container size");
        built.reserve(project.contributions.size() + project.symbols.size());
        for (const auto& contribution : project.contributions) {
            const auto& module = project.modules[module_index.at(contribution.module_id)];
            const auto& section = project.sections[section_index.at(contribution.section_id)];
            built.push_back({anchor_id(contribution.id), module.name + " / " + section.name + " @ " +
                                 hex(contribution.rva.value), contribution.rva,
                             ListingTargetKind::Contribution, contribution.module_id});
        }
        for (const auto& symbol : project.symbols)
            built.push_back({symbol.id, symbol.name, symbol.rva, ListingTargetKind::Symbol, symbol.contribution_id});
        std::ranges::sort(built, [](const auto& a, const auto& b) {
            return std::tie(a.name, a.id) < std::tie(b.name, b.id);
        });
        std::vector<std::string> search;
        search.reserve(built.size());
        for (const auto& target : built)
            search.push_back(folded(target.name + " " + target.id));
        targets = std::move(built);
        target_search = std::move(search);
        targets_ready = true;
    }

    // Derived state reads only these symbol fields; names are read at query time.
    static bool same_symbol_address(const ProjectSymbol& a, const ProjectSymbol& b)
    {
        return a.id == b.id && a.rva == b.rva && a.lead == b.lead;
    }
    // Symbol rows inserted/erased between two revisions; bounded so that a
    // wholesale replacement rebuilds instead.
    static std::optional<detail::RowEdits> symbol_edits(const ProjectRecords<ProjectSymbol>& before,
                                                        const ProjectRecords<ProjectSymbol>& after)
    {
        return detail::row_edits(before, after, same_symbol_address, 4096);
    }

    static bool same_contribution_layout(const Contribution& a, const Contribution& b)
    {
        return a.section_id == b.section_id && a.rva == b.rva && a.size == b.size && a.kind == b.kind;
    }

    // Reference, ownership, boundary and data-layout state depends on the image,
    // sections, contributions, references and symbol identity/geometry only.
    // Identical family owners keep every borrowed key valid.
    static bool reusable(const Impl& old, const ProjectReadView& model, const PeImage* bytes)
    {
        using Access = detail::ProjectReadAccess;
        if (old.image != bytes || old.project.image.sha256 != model.image().sha256
            || old.project.image.image_base != model.image().image_base
            || old.project.image.image_size != model.image().image_size
            || !Access::same_retained_rows(old.model.sections(), model.sections())) return false;
        // Contributions keep their order, identities and modules; a bounded
        // number may be inserted or erased anywhere (a merge and its Undo) or
        // change geometry, section or kind (a split). Aggregates read owner
        // modules, so a module change rebuilds.
        const auto old_contributions = old.model.contributions(), new_contributions = model.contributions();
        if (!Access::same_retained_rows(old_contributions, new_contributions)) {
            if (!Access::retained(old_contributions) || !Access::retained(new_contributions)) return false;
            std::size_t changed = 0;
            const auto edits = detail::row_edits(old_contributions, new_contributions,
                [&](const Contribution& x, const Contribution& y) {
                    if (&x != &y && !same_contribution_layout(x, y)) ++changed;
                    return x.module_id == y.module_id;
                }, 4096);
            if (!edits || changed > 4096) return false;
        }
        // References keep identity, source and kind; owners may change.
        const auto old_references = old.model.references(), new_references = model.references();
        if (!Access::retained(old_references) || !Access::retained(new_references)
            || old_references.size() != new_references.size()) return false;
        if (!Access::same_rows(old_references, new_references)) {
            // Shared table subtrees are skipped; only rows in copied leaves compare.
            bool same = true;
            detail::zip_changed_rows(old_references, new_references,
                [&](std::size_t, const ProjectReference& previous, const ProjectReference& reference) {
                    same = same && previous.id == reference.id && previous.source == reference.source && previous.kind == reference.kind;
                });
            if (!same) return false;
        }
        const auto before = old.model.symbols(), after = model.symbols();
        // Borrowed rows can change in place: compare only retained revisions.
        if (!Access::retained(before) || !Access::retained(after)) return false;
        if (Access::same_rows(before, after)) return true;
        // Symbols may gain or lose rows anywhere; common rows keep their order
        // and geometry. No validated reference targets a removed symbol.
        return symbol_edits(before, after).has_value();
    }

    void build_from(Impl& donor)
    {
        using Access = detail::ProjectReadAccess;
        reused = true;
        boundaries = std::move(donor.boundaries);
        backing_ranges = std::move(donor.backing_ranges);
        previews = std::move(donor.previews);
        label_order = std::move(donor.label_order);
        reference_order = std::move(donor.reference_order);
        data_fields = std::move(donor.data_fields);
        data_boundaries = std::move(donor.data_boundaries);
        reference_index = std::move(donor.reference_index);
        reference_ids = std::move(donor.reference_ids);
        contribution_index = std::move(donor.contribution_index);
        section_index = std::move(donor.section_index);
        incoming = std::move(donor.incoming);
        incoming_address = std::move(donor.incoming_address);
        resolutions = std::move(donor.resolutions);
        owned_symbols = std::move(donor.owned_symbols);
        incoming_owner = std::move(donor.incoming_owner);
        outgoing_owner = std::move(donor.outgoing_owner);
        owner_reference_counts = std::move(donor.owner_reference_counts);
        symbol_reference_counts = std::move(donor.symbol_reference_counts);
        reference_prefix = std::move(donor.reference_prefix);
        ownership_overlaps = std::move(donor.ownership_overlaps);
        std::unordered_map<std::string_view, std::string_view> module_names, section_names;
        std::unordered_map<std::string_view, std::string_view> previous_modules;
        for (const auto& module : donor.model.modules()) previous_modules.emplace(module.id, module.name);
        std::set<std::string_view> renamed_modules;
        for (std::size_t i = 0; i < project.modules.size(); ++i) {
            const auto& module = project.modules[i];
            module_names.emplace(module.id, module.name);
            module_index.emplace(module.id, i);
            const auto found = previous_modules.find(module.id);
            if (found == previous_modules.end() || found->second != module.name) renamed_modules.insert(module.id);
        }
        for (const auto& section : project.sections) section_names.emplace(section.id, section.name);
        // Changed target labels: contributions of renamed modules and renamed symbols.
        std::set<std::string> stale;
        std::vector<ListingTarget> fresh;
        if (!renamed_modules.empty()) for (const auto& c : project.contributions) {
            if (!renamed_modules.contains(c.module_id)) continue;
            stale.insert(anchor_id(c.id));
            fresh.push_back({anchor_id(c.id), std::string(module_names.at(c.module_id)) + " / "
                             + std::string(section_names.at(c.section_id)) + " @ " + hex(c.rva.value), c.rva,
                             ListingTargetKind::Contribution, c.module_id});
        }
        const bool same_symbols = Access::same_rows(donor.model.symbols(), model.symbols());
        std::optional<detail::RowEdits> edits;
        // Common symbols whose owner changed: new position and earlier owner.
        std::vector<std::pair<std::size_t, StableId>> moved_symbols;
        symbol_index = std::move(donor.symbol_index);
        if (!same_symbols) {
            edits = symbol_edits(donor.model.symbols(), model.symbols());
            if (!edits) throw std::logic_error("listing reuse lost its symbol edits");
            // One walk pairs common rows; inserted rows are new targets and
            // erased rows leave the target list. The identity index is patched:
            // keys of rows in copied leaves are re-pointed and shifted rows
            // take their new positions; untouched rows are not hashed.
            const auto relabel = [&](std::size_t i, const ProjectSymbol& before, const ProjectSymbol& s) {
                const bool renamed = before.name != s.name;
                const bool moved = before.contribution_id != s.contribution_id;
                if (moved) moved_symbols.push_back({i, before.contribution_id});
                if (!renamed && !moved) return;
                stale.insert(s.id);
                fresh.push_back({s.id, s.name, s.rva, ListingTargetKind::Symbol, s.contribution_id});
            };
            if (edits->empty()) {
                // Same rows in the same positions: only rows in copied leaves
                // need re-pointed keys or new labels.
                detail::zip_changed_rows(donor.model.symbols(), model.symbols(),
                    [&](std::size_t i, const ProjectSymbol& before, const ProjectSymbol& s) {
                        auto node = symbol_index.extract(std::string_view(s.id));
                        if (!node) throw std::logic_error("listing symbol identity drift");
                        node.key() = std::string_view(s.id);
                        symbol_index.insert(std::move(node));
                        relabel(i, before, s);
                    });
            } else {
            auto previous = donor.model.symbols().begin();
            std::size_t old = 0, erased = 0, inserted = 0;
            const auto skip_erased = [&] {
                while (erased < edits->erased.size() && edits->erased[erased] == old) {
                    stale.insert(previous->id);
                    symbol_index.erase(std::string_view(previous->id));
                    ++previous; ++old; ++erased;
                }
            };
            for (std::size_t i = 0; i < project.symbols.size(); ++i) {
                const auto& s = project.symbols[i];
                if (inserted < edits->inserted.size() && edits->inserted[inserted] == i) {
                    ++inserted;
                    symbol_index.emplace(s.id, i);
                    fresh.push_back({s.id, s.name, s.rva, ListingTargetKind::Symbol, s.contribution_id});
                    continue;
                }
                skip_erased();
                const auto& before = *previous;
                if (&before != &s) {
                    auto node = symbol_index.extract(std::string_view(s.id));
                    if (!node) throw std::logic_error("listing symbol identity drift");
                    node.key() = std::string_view(s.id);
                    node.mapped() = i;
                    symbol_index.insert(std::move(node));
                } else if (old != i) symbol_index.find(std::string_view(s.id))->second = i;
                ++previous; ++old;
                relabel(i, before, s);
            }
            skip_erased();
            }
        }
        // Contributions: rekeyed, inserted, erased and changed rows, with their targets.
        AllocationChanges allocations;
        // Boundary points a layout change retired, released once labels are current.
        std::vector<std::uint64_t> retired_boundaries;
        if (!Access::same_rows(donor.model.contributions(), model.contributions())) {
            allocations = update_contributions(donor, retired_boundaries);
            const auto old_rows = donor.model.contributions();
            for (const auto old : allocations.erased) stale.insert(anchor_id(old_rows[old].id));
            const auto target = [&](const Contribution& c) {
                fresh.push_back({anchor_id(c.id), std::string(module_names.at(c.module_id)) + " / "
                                 + std::string(section_names.at(c.section_id)) + " @ " + hex(c.rva.value), c.rva,
                                 ListingTargetKind::Contribution, c.module_id});
            };
            for (const auto i : allocations.inserted) target(project.contributions[i]);
            for (const auto& [now_index, old_index] : allocations.changed) {
                const auto& before = old_rows[old_index];
                const auto& now = project.contributions[now_index];
                if (before.rva == now.rva && before.section_id == now.section_id) continue;
                stale.insert(anchor_id(now.id));
                target(now);
            }
        }
        if (edits && !edits->empty()) apply_symbol_edits(donor, *edits);
        for (const auto value : retired_boundaries) release_data_boundary(value);
        // References owned by, or resolving into, a changed allocation or a
        // symbol that changed owner resolve again.
        std::vector<std::size_t> reresolve;
        // Symbol targets resolve by symbol, so only their moved symbols matter;
        // anchors resolve through an allocation's address.
        for (const auto& [c, old] : allocations.changed)
            reresolve.insert(reresolve.end(), outgoing_owner[c].begin(), outgoing_owner[c].end());
        for (const auto slot : allocations.slots)
            reresolve.insert(reresolve.end(), outgoing_owner[slot].begin(), outgoing_owner[slot].end());
        {
            const auto old_rows = donor.model.contributions();
            for (const auto& [c, old] : allocations.changed) {
                if (old_rows[old].rva == project.contributions[c].rva) continue;
                if (const auto found = incoming.find(std::string_view(anchor_id(project.contributions[c].id))); found != incoming.end())
                    reresolve.insert(reresolve.end(), found->second.begin(), found->second.end());
            }
        }
        for (const auto& [index, previous_owner] : moved_symbols) {
            move_owned_symbol(index, previous_owner);
            if (const auto found = incoming.find(std::string_view(project.symbols[index].id)); found != incoming.end())
                reresolve.insert(reresolve.end(), found->second.begin(), found->second.end());
        }
        std::ranges::sort(reresolve);
        reresolve.erase(std::unique(reresolve.begin(), reresolve.end()), reresolve.end());
        if (!allocations.slots.empty()) retired_rows.emplace(donor.model.contributions(), allocations.erased);
        if (!Access::same_rows(donor.model.references(), model.references()) || !reresolve.empty())
            update_references(donor, reresolve);
        else reference_rank = std::move(donor.reference_rank);
        retired_rows.reset();
        symbol_reference_counts.resize(project.symbols.size());
        if (!allocations.slots.empty()) {
            // Removed allocations own and receive nothing once references resolved again.
            const auto count = project.contributions.size();
            for (const auto c : allocations.slots)
                if (!outgoing_owner[c].empty() || !incoming_owner[c].empty()) throw std::logic_error("listing removed allocation is still referenced");
            owned_symbols.resize(count); incoming_owner.resize(count); outgoing_owner.resize(count);
            owner_reference_counts.resize(count);
        }
        first_owners.emplace(analysis_metadata);
        retargeted = fresh.size();
        if (!donor.targets_ready)
            return;
        targets_ready = true;
        if (fresh.empty() && stale.empty()) {
            targets = std::move(donor.targets);
            target_search = std::move(donor.target_search);
            return;
        }
        const auto order = [](const ListingTarget& a, const ListingTarget& b) {
            return std::tie(a.name, a.id) < std::tie(b.name, b.id);
        };
        std::ranges::sort(fresh, order);
        if (fresh.size() + stale.size() <= 64) {
            // A few labels: edit the retained order in place.
            targets = std::move(donor.targets);
            target_search = std::move(donor.target_search);
            if (!stale.empty()) {
                const std::unordered_set<std::string_view> gone(stale.begin(), stale.end());
                std::size_t kept = 0;
                for (std::size_t i = 0; i < targets.size(); ++i) {
                    if (gone.contains(targets[i].id)) continue;
                    if (kept != i) { targets[kept] = std::move(targets[i]); target_search[kept] = std::move(target_search[i]); }
                    ++kept;
                }
                targets.resize(kept); target_search.resize(kept);
            }
            for (auto& target : fresh) {
                const auto at = std::upper_bound(targets.begin(), targets.end(), target, order);
                const auto offset = at - targets.begin();
                target_search.insert(target_search.begin() + offset, folded(target.name + " " + target.id));
                targets.insert(at, std::move(target));
            }
            return;
        }
        targets.reserve(donor.targets.size());
        target_search.reserve(donor.targets.size());
        // Merge retained labels with relabelled ones in the fresh-build order.
        std::size_t next = 0;
        const auto take_fresh = [&] {
            target_search.push_back(folded(fresh[next].name + " " + fresh[next].id));
            targets.push_back(std::move(fresh[next++]));
        };
        for (std::size_t i = 0; i < donor.targets.size(); ++i) {
            auto& target = donor.targets[i];
            if (stale.contains(target.id)) continue;
            while (next < fresh.size() && order(fresh[next], target)) take_fresh();
            targets.push_back(std::move(target));
            target_search.push_back(std::move(donor.target_search[i]));
        }
        while (next < fresh.size()) take_fresh();
    }

    void build_reference_indexes()
    {
        owned_symbols.resize(project.contributions.size());
        incoming_owner.resize(project.contributions.size());
        outgoing_owner.resize(project.contributions.size());
        owner_reference_counts.resize(project.contributions.size());
        symbol_reference_counts.resize(project.symbols.size());
        for (std::size_t i = 0; i < project.symbols.size(); ++i) {
            const auto owner = contribution_index.find(project.symbols[i].contribution_id);
            if (owner != contribution_index.end()) owned_symbols[owner->second].push_back(i);
        }
        for (auto& symbols : owned_symbols) std::ranges::sort(symbols, [&](auto a, auto b) {
            const auto& x = project.symbols[a]; const auto& y = project.symbols[b];
            return std::tuple{!x.rva.has_value(), x.rva.value_or(Rva{}).value, std::string_view{x.id}}
                < std::tuple{!y.rva.has_value(), y.rva.value_or(Rva{}).value, std::string_view{y.id}};
        });
        std::vector<std::pair<std::uint64_t, int>> edges;
        edges.reserve(project.contributions.size() * 2);
        for (const auto& c : project.contributions) if (c.size) {
            edges.emplace_back(c.rva.value, 1);
            edges.emplace_back(std::uint64_t{c.rva.value} + c.size, -1);
        }
        std::ranges::sort(edges);
        std::int64_t active = 0;
        std::uint64_t previous = 0;
        for (std::size_t i = 0; i < edges.size();) {
            const auto position = edges[i].first;
            if (active > 1 && previous < position) {
                if (!ownership_overlaps.empty() && ownership_overlaps.back().second == previous)
                    ownership_overlaps.back().second = position;
                else ownership_overlaps.emplace_back(previous, position);
            }
            while (i < edges.size() && edges[i].first == position) active += edges[i++].second;
            previous = position;
        }
        resolutions.resize(project.references.size());
        reference_prefix.reserve(reference_order.size() + 1);
        reference_prefix.push_back({});
        for (const auto index : reference_order) {
            const auto& ref = project.references[index];
            auto& resolved = resolutions[index];
            resolved = resolve_reference(ref);
            if (resolved.source_owner != no_index) outgoing_owner[resolved.source_owner].push_back(index);
            account_reference(index, ref, resolved, true, false);
            auto counts = reference_prefix.back();
            count_reference(counts, ref.state, resolved.target_symbol == no_index && resolved.target_owner == no_index);
            reference_prefix.push_back(counts);
        }
        first_owners.emplace(analysis_metadata);
    }

    // Allocation rows inserted, erased and changed between two revisions.
    // Erased owners move to temporary slots after the current rows (`slots`,
    // in `erased` order) until their references resolve again.
    struct AllocationChanges {
        std::vector<std::pair<std::size_t, std::size_t>> changed; // current and earlier positions
        std::vector<std::size_t> inserted;                        // current positions
        std::vector<std::size_t> erased;                          // earlier positions
        std::vector<std::size_t> slots;                           // temporary owner slots
    };

    // Owner-indexed state follows inserted and erased rows, with erased owners
    // parked in temporary slots; resolved owner positions are remapped.
    // Boundaries are rebuilt after layout changes, overlaps are recomputed,
    // and data fields are recomputed inside every new, changed and earlier range.
    AllocationChanges update_contributions(const Impl& donor, std::vector<std::uint64_t>& retired_boundaries)
    {
        AllocationChanges result;
        const auto count = project.contributions.size();
        const auto old_rows = donor.model.contributions();
        const auto old_count = old_rows.size();
        const auto edits = detail::row_edits(old_rows, model.contributions(),
            [](const Contribution& x, const Contribution& y) { return x.module_id == y.module_id; }, 4096);
        if (!edits) throw std::logic_error("listing reuse lost its allocation edits");
        result.inserted = edits->inserted;
        result.erased = edits->erased;
        constexpr auto gone = detail::RowEdits::no_row;
        auto remap = edits->remap(old_count);
        for (std::size_t k = 0; k < edits->erased.size(); ++k) {
            remap[edits->erased[k]] = count + k;
            result.slots.push_back(count + k);
        }
        bool shifted = false;
        for (std::size_t i = 0; i < old_count && !shifted; ++i) shifted = remap[i] != i;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
        // Identity keys: erased leave, rows in copied leaves are re-pointed,
        // shifted rows take their positions, inserted rows are added.
        for (const auto old : edits->erased) {
            const auto& before = old_rows[old];
            contribution_index.erase(std::string_view(before.id));
            ranges.emplace_back(before.rva.value, std::uint64_t{before.rva.value} + before.size);
        }
        {
            std::size_t old = 0, e = 0;
            auto previous = old_rows.begin();
            for (std::size_t now = 0, k = 0; now < count; ++now) {
                const auto& row = project.contributions[now];
                if (k < edits->inserted.size() && edits->inserted[k] == now) {
                    ++k;
                    contribution_index.emplace(row.id, now);
                    if (row.size) ranges.emplace_back(row.rva.value, std::uint64_t{row.rva.value} + row.size);
                    continue;
                }
                while (e < edits->erased.size() && edits->erased[e] == old) { ++e; ++old; ++previous; }
                const auto& before = *previous;
                if (&before != &row) {
                    auto node = contribution_index.extract(std::string_view(row.id));
                    if (!node) throw std::logic_error("listing contribution identity drift");
                    node.key() = std::string_view(row.id);
                    node.mapped() = now;
                    contribution_index.insert(std::move(node));
                    if (!same_contribution_layout(before, row)) {
                        result.changed.emplace_back(now, old);
                        ranges.emplace_back(before.rva.value, std::uint64_t{before.rva.value} + before.size);
                        ranges.emplace_back(row.rva.value, std::uint64_t{row.rva.value} + row.size);
                    }
                } else if (old != now) contribution_index.find(std::string_view(row.id))->second = now;
                ++previous; ++old;
            }
        }
        // Owner-indexed arrays in current order, then the temporary slots.
        const auto relocate = [&](auto& values) {
            std::remove_reference_t<decltype(values)> moved(count + edits->erased.size());
            for (std::size_t i = 0; i < old_count; ++i) moved[remap[i]] = std::move(values[i]);
            values.swap(moved);
        };
        if (shifted || !edits->inserted.empty() || !edits->erased.empty()) {
            relocate(owned_symbols); relocate(incoming_owner); relocate(outgoing_owner); relocate(owner_reference_counts);
            if (shifted) for (auto& resolved : resolutions) {
                if (resolved.source_owner != no_index) resolved.source_owner = remap[resolved.source_owner];
                if (resolved.target_owner != no_index) resolved.target_owner = remap[resolved.target_owner];
            }
        }
        (void)gone;
        appended += edits->inserted.size();
        removed += edits->erased.size();
        const auto add = [&](std::vector<std::uint64_t>& values, std::uint64_t address) {
            if (address <= project.image.image_size) values.push_back(address);
        };
        auto previous_boundaries = boundaries;
        if (result.changed.empty() && result.erased.empty()) {
            for (const auto i : result.inserted) {
                const auto& c = project.contributions[i];
                if (!c.size) continue;
                add(boundaries, c.rva.value); add(boundaries, std::uint64_t{c.rva.value} + c.size);
            }
        } else {
            // A changed extent can retire a boundary: rebuild them from their sources.
            boundaries = {0, project.image.image_size};
            for (const auto& section : project.sections) { add(boundaries, section.start.value); add(boundaries, section.end); }
            for (const auto& c : project.contributions) if (c.size) {
                add(boundaries, c.rva.value); add(boundaries, std::uint64_t{c.rva.value} + c.size);
            }
            for (const auto& range : backing_ranges) { add(boundaries, range.start); add(boundaries, range.end); }
        }
        std::ranges::sort(boundaries);
        boundaries.erase(std::unique(boundaries.begin(), boundaries.end()), boundaries.end());
        // Overlaps are recomputed; references re-check overlap only when they changed.
        auto previous_overlaps = std::move(ownership_overlaps);
        ownership_overlaps.clear();
        std::vector<std::pair<std::uint64_t, int>> edges;
        edges.reserve(count * 2);
        for (const auto& c : project.contributions) if (c.size) {
            edges.emplace_back(c.rva.value, 1);
            edges.emplace_back(std::uint64_t{c.rva.value} + c.size, -1);
        }
        std::ranges::sort(edges);
        std::int64_t active = 0;
        std::uint64_t previous = 0;
        for (std::size_t e = 0; e < edges.size();) {
            const auto position = edges[e].first;
            if (active > 1 && previous < position) {
                if (!ownership_overlaps.empty() && ownership_overlaps.back().second == previous)
                    ownership_overlaps.back().second = position;
                else ownership_overlaps.emplace_back(previous, position);
            }
            while (e < edges.size() && edges[e].first == position) active += edges[e++].second;
            previous = position;
        }
        if (ownership_overlaps != previous_overlaps) {
            for (std::size_t r = 0; r < project.references.size(); ++r) {
                const auto& ref = project.references[r];
                const auto overlap = std::lower_bound(ownership_overlaps.begin(), ownership_overlaps.end(),
                    std::uint64_t{ref.source.value}, [](const auto& span, auto value) { return span.second <= value; });
                resolutions[r].source_overlap = overlap != ownership_overlaps.end()
                    && overlap->first < std::uint64_t{ref.source.value} + 4;
            }
        }
        if (!image) return result;
        // Data boundaries: insert new boundary points, then drop retired ones
        // that no remaining boundary, label or field edge provides.
        std::vector<std::uint64_t> added;
        std::ranges::set_difference(boundaries, previous_boundaries, std::back_inserter(added));
        for (const auto value : added) {
            const auto at = std::lower_bound(data_boundaries.begin(), data_boundaries.end(), value);
            if (at == data_boundaries.end() || *at != value) data_boundaries.insert(at, value);
        }
        // Released after symbol edits: labels must name current symbol rows.
        for (const auto value : previous_boundaries)
            if (!std::binary_search(boundaries.begin(), boundaries.end(), value)) retired_boundaries.push_back(value);
        for (const auto& [begin_at, end_at] : ranges) {
            // Fields starting up to three bytes earlier can reach into the range.
            const auto begin = begin_at > 3 ? begin_at - 3 : 0;
            auto first = std::lower_bound(data_fields.begin(), data_fields.end(), begin,
                [](const DataField& field, std::uint64_t value) { return field.start < value; });
            for (; first != data_fields.end() && first->start < end_at; ++first)
                *first = compute_data_field(static_cast<std::size_t>(first - data_fields.begin()));
        }
        return result;
    }

    // A data boundary point stays while a section/contribution/backing
    // boundary, a label or a data-field edge still provides it.
    void release_data_boundary(std::uint64_t value)
    {
        if (std::binary_search(boundaries.begin(), boundaries.end(), value)) return;
        const auto labelled = std::lower_bound(label_order.begin(), label_order.end(), value,
            [&](auto index, std::uint64_t v) { return project.symbols[index].rva->value < v; });
        if (labelled != label_order.end() && project.symbols[*labelled].rva->value == value) return;
        // A symbol lead's first byte and end are boundaries while the lead remains.
        if (model.required_features().contains(symbol_lead_feature)) for (const auto index : label_order) {
            const auto& symbol = project.symbols[index];
            if (symbol.lead && (symbol.extent_start().value == value || symbol.extent_end() == value)) return;
        }
        // Fields span four bytes and are sorted by start: an edge at value starts in [value - 4, value].
        for (auto it = std::lower_bound(data_fields.begin(), data_fields.end(), value >= 4 ? value - 4 : 0,
                 [](const auto& field, std::uint64_t v) { return field.start < v; });
             it != data_fields.end() && it->start <= value; ++it) if (it->start == value || it->end == value) return;
        const auto found = std::lower_bound(data_boundaries.begin(), data_boundaries.end(), value);
        if (found != data_boundaries.end() && *found == value) data_boundaries.erase(found);
    }

    // A common symbol whose owner changed leaves its earlier owner's list.
    void move_owned_symbol(std::size_t index, std::string_view previous_owner)
    {
        if (const auto owner = contribution_index.find(previous_owner); owner != contribution_index.end())
            std::erase(owned_symbols[owner->second], index);
        const auto owner = contribution_index.find(project.symbols[index].contribution_id);
        if (owner == contribution_index.end()) return;
        auto& owned = owned_symbols[owner->second];
        const auto order = [&](auto a, auto b) {
            const auto& x = project.symbols[a]; const auto& y = project.symbols[b];
            return std::tuple{!x.rva.has_value(), x.rva.value_or(Rva{}).value, std::string_view{x.id}}
                < std::tuple{!y.rva.has_value(), y.rva.value_or(Rva{}).value, std::string_view{y.id}};
        };
        owned.insert(std::upper_bound(owned.begin(), owned.end(), index, order), index);
    }

    // Inserted/erased symbols: positions in labels, owner lists, resolved
    // targets and counts; new labels and data boundaries; and a removed data
    // boundary only when no section/contribution boundary, remaining label or
    // data-field edge also provides it. A combined edit may retarget references
    // while inserting or erasing a symbol (including Undo of Apply names).
    void apply_symbol_edits(const Impl& donor, const detail::RowEdits& edits)
    {
        const auto count = project.symbols.size();
        const auto old_count = donor.model.symbols().size();
        appended += edits.inserted.size();
        removed += edits.erased.size();
        const auto remap = edits.remap(old_count);
        bool shifted = false;
        for (std::size_t i = 0; i < old_count && !shifted; ++i) shifted = remap[i] != detail::RowEdits::no_row && remap[i] != i;
        std::vector<std::uint64_t> released;
        {
            std::size_t i = 0, e = 0;
            for (const auto& s : donor.model.symbols()) {
                if (e == edits.erased.size()) break;
                if (i++ != edits.erased[e]) continue;
                ++e;
                if (image && s.rva && s.rva->value <= project.image.image_size) released.push_back(s.rva->value);
                if (image && s.rva && s.lead) {
                    released.push_back(s.extent_start().value);
                    released.push_back(s.extent_end());
                }
            }
        }
        const auto moved = [&](std::size_t index) { return remap[index]; };
        for (auto& index : label_order) index = moved(index);
        std::erase(label_order, detail::RowEdits::no_row);
        if (shifted || !edits.erased.empty()) for (auto& owned : owned_symbols) {
            for (auto& index : owned) index = index < old_count ? moved(index) : index;
            std::erase(owned, detail::RowEdits::no_row);
        }
        // Reference updates still subtract their previous target's counts.
        // Keep removed targets in temporary slots until those updates finish.
        std::vector<ListingSymbolReferenceCounts> counts(count + edits.erased.size());
        std::vector<std::size_t> counter_position(old_count);
        std::size_t retired=count;
        for(std::size_t i=0;i<old_count;++i) {
            const auto position=remap[i]==detail::RowEdits::no_row?retired++:remap[i];
            counter_position[i]=position;counts[position]=symbol_reference_counts[i];
        }
        for(auto& resolved:resolutions)if(resolved.target_symbol!=no_index)
            resolved.target_symbol=counter_position[resolved.target_symbol];
        symbol_reference_counts.swap(counts);
        const auto order = [&](auto a, auto b) {
            const auto& x = project.symbols[a]; const auto& y = project.symbols[b];
            return std::tuple{!x.rva.has_value(), x.rva.value_or(Rva{}).value, std::string_view{x.id}}
                < std::tuple{!y.rva.has_value(), y.rva.value_or(Rva{}).value, std::string_view{y.id}};
        };
        std::vector<std::size_t> labels;
        for (const auto i : edits.inserted) {
            const auto& s = project.symbols[i];
            if (s.rva) labels.push_back(i);
            const auto owner = contribution_index.find(s.contribution_id);
            if (owner != contribution_index.end()) {
                auto& owned = owned_symbols[owner->second];
                owned.insert(std::upper_bound(owned.begin(), owned.end(), i, order), i);
            }
            if (image && s.rva && s.rva->value <= project.image.image_size) data_boundaries.push_back(s.rva->value);
            if (image && s.rva && s.lead && s.extent_end() <= project.image.image_size) {
                data_boundaries.push_back(s.extent_start().value);
                data_boundaries.push_back(s.extent_end());
            }
        }
        const auto label = [&](auto a, auto b) {
            const auto& x = project.symbols[a]; const auto& y = project.symbols[b];
            return std::tie(x.rva->value, x.id) < std::tie(y.rva->value, y.id);
        };
        std::ranges::sort(labels, label);
        std::vector<std::size_t> merged;
        merged.reserve(label_order.size() + labels.size());
        std::ranges::merge(label_order, labels, std::back_inserter(merged), label);
        label_order.swap(merged);
        if (image && !edits.inserted.empty()) {
            std::ranges::sort(data_boundaries);
            data_boundaries.erase(std::unique(data_boundaries.begin(), data_boundaries.end()), data_boundaries.end());
        }
        for (const auto value : released) release_data_boundary(value);
    }

    // One reference's ownership, overlap and target resolution; no aggregate state.
    ReferenceResolution resolve_reference(const ProjectReference& ref) const
    {
        ReferenceResolution resolved;
        const auto owner = contribution_index.find(ref.contribution_id);
        if (owner != contribution_index.end()) {
            resolved.source_owner = owner->second;
            const auto& c = project.contributions[owner->second];
            resolved.source_outside_owner = ref.source.value < c.rva.value
                || std::uint64_t{ref.source.value} + 4 > std::uint64_t{c.rva.value} + c.size;
        }
        const auto overlap = std::lower_bound(ownership_overlaps.begin(), ownership_overlaps.end(),
            std::uint64_t{ref.source.value}, [](const auto& span, auto value) { return span.second <= value; });
        resolved.source_overlap = overlap != ownership_overlaps.end()
            && overlap->first < std::uint64_t{ref.source.value} + 4;
        if (ref.target_id.starts_with("anchor:")) {
            const auto target = contribution_index.find(std::string_view(ref.target_id).substr(7));
            if (target != contribution_index.end()) {
                resolved.target_owner = target->second;
                resolved.anchor = project.contributions[target->second].rva;
            }
        } else {
            const auto symbol = symbol_index.find(ref.target_id);
            if (symbol != symbol_index.end()) {
                resolved.target_symbol = symbol->second;
                const auto& s = project.symbols[symbol->second];
                resolved.anchor = s.rva;
                resolved.absolute_anchor = s.absolute_value;
                const auto target = contribution_index.find(s.contribution_id);
                if (target != contribution_index.end()) resolved.target_owner = target->second;
            }
        }
        if (resolved.absolute_anchor) {
            const auto value = std::int64_t(*resolved.absolute_anchor) + ref.addend;
            resolved.overflow = value < 0 || value > UINT32_MAX;
            if (!resolved.overflow) resolved.absolute_intended = static_cast<std::uint32_t>(value);
        }
        if (resolved.anchor) {
            const auto intended = std::int64_t{resolved.anchor->value} + ref.addend;
            resolved.overflow = intended < 0 || intended > std::numeric_limits<std::uint32_t>::max();
            if (!resolved.overflow) {
                resolved.intended = Rva{static_cast<std::uint32_t>(intended)};
                resolved.outside_image = resolved.intended->value >= project.image.image_size;
            }
        }
        return resolved;
    }

    // An owner's module; a removed trailing owner is read from its earlier rows.
    std::string_view owner_module(std::size_t owner) const
    {
        if (owner < project.contributions.size()) return project.contributions[owner].module_id;
        const auto slot = owner - project.contributions.size();
        if (!retired_rows || slot >= retired_rows->second.size()) throw std::logic_error("listing owner index drift");
        return retired_rows->first[retired_rows->second[slot]].module_id;
    }

    // Adds or removes one reference's share of the incoming/count aggregates.
    // Fresh builds append in reference order; updates keep that order by rank.
    void account_reference(std::size_t index, const ProjectReference& ref, const ReferenceResolution& resolved,
                           bool add, bool ordered)
    {
        const auto list = [&](std::vector<std::size_t>& values) {
            if (!ordered) { values.push_back(index); return; }
            const auto at = std::lower_bound(values.begin(), values.end(), index,
                [&](auto a, auto b) { return reference_rank[a] < reference_rank[b]; });
            if (add) values.insert(at, index);
            else {
                if (at == values.end() || *at != index) throw std::logic_error("listing reference aggregate drift");
                values.erase(at);
            }
        };
        const auto keyed = [&](auto& map, const auto& key) {
            if (add) { list(map[key]); return; }
            const auto found = map.find(key);
            if (found == map.end()) throw std::logic_error("listing reference aggregate drift");
            list(found->second);
            if (found->second.empty()) map.erase(found);
        };
        if (resolved.source_owner != no_index)
            adjust_reference(owner_reference_counts[resolved.source_owner].outgoing, ref.state, resolved.target_symbol == no_index && resolved.target_owner == no_index, add);
        if (resolved.anchor && !resolved.overflow) keyed(incoming_address, resolved.intended->value);
        if (!ref.target_id.empty()) keyed(incoming, std::string_view(ref.target_id));
        if (resolved.target_owner != no_index) {
            list(incoming_owner[resolved.target_owner]);
            adjust_reference(owner_reference_counts[resolved.target_owner].incoming, ref.state, resolved.target_symbol == no_index && resolved.target_owner == no_index, add);
        }
        if (resolved.target_symbol != no_index) {
            auto& summary = symbol_reference_counts[resolved.target_symbol];
            if (add) ++summary.bound; else --summary.bound;
            if (ref.state == ReferenceState::Accepted
                && (resolved.target_owner == no_index || resolved.source_owner == no_index
                    || owner_module(resolved.target_owner) != owner_module(resolved.source_owner))) {
                if (add) ++summary.foreign_accepted; else --summary.foreign_accepted;
            }
        }
    }

    // Reference rows keep identity, source and kind; state, target, addend,
    // observed target and owner may change, and `reresolve` names unchanged
    // rows whose owner or target resolution changed. Keys borrowed from copied
    // leaves are re-pointed at live rows before the previous revision is released.
    void update_references(Impl& donor, const std::vector<std::size_t>& reresolve)
    {
        reference_rank = std::move(donor.reference_rank);
        // Prepared on the first incremental update, then carried with the order.
        if (reference_rank.size() != reference_order.size()) {
            reference_rank.assign(reference_order.size(), 0);
            for (std::size_t k = 0; k < reference_order.size(); ++k) reference_rank[reference_order[k]] = k;
        }
        const auto old_rows = donor.model.references();
        std::vector<std::pair<std::size_t, const ProjectReference*>> changed;
        // Targets of rows whose storage moved; their incoming keys may borrow the
        // previous rows. Views stay valid until the previous revision is released.
        std::vector<std::string_view> moved_targets;
        // Rows in copied leaves: collect real changes. reference_index owns its keys.
        detail::zip_changed_rows(old_rows, model.references(),
            [&](std::size_t index, const ProjectReference& before, const ProjectReference& row) {
                if (before.id != row.id) throw std::logic_error("listing reference identity drift");
                moved_targets.push_back(before.target_id);
                if (row.target_id != before.target_id) moved_targets.push_back(row.target_id);
                if (before.state != row.state || before.target_id != row.target_id || before.addend != row.addend
                    || before.observed_target != row.observed_target || before.observed_absolute_value != row.observed_absolute_value || before.contribution_id != row.contribution_id)
                    changed.emplace_back(index, &before);
            });
        // Unchanged rows to resolve again join the changed ones (once each).
        {
            std::size_t c = 0;
            std::vector<std::pair<std::size_t, const ProjectReference*>> merged;
            for (const auto i : reresolve) {
                while (c < changed.size() && changed[c].first < i) merged.push_back(changed[c++]);
                if (c < changed.size() && changed[c].first == i) continue;
                merged.emplace_back(i, &project.references[i]);
            }
            while (c < changed.size()) merged.push_back(changed[c++]);
            changed.swap(merged);
        }
        std::vector<std::tuple<std::size_t, ReferenceState, ReferenceState, bool, bool>> state_changes;
        const auto by_rank = [&](auto a, auto b) { return reference_rank[a] < reference_rank[b]; };
        // Owner-list membership moves are applied in bulk: one owner can own or
        // receive most references, and per-element ordered inserts would be quadratic.
        std::map<std::size_t, std::pair<std::vector<std::size_t>, std::vector<std::size_t>>> outgoing_moves, incoming_moves;
        const auto move = [](auto& moves, std::size_t from, std::size_t to, std::size_t i) {
            if (from != no_index) moves[from].first.push_back(i);
            if (to != no_index) moves[to].second.push_back(i);
        };
        const auto foreign = [&](const ReferenceResolution& value, ReferenceState state) {
            return state == ReferenceState::Accepted && value.target_symbol != no_index
                && (value.target_owner == no_index || value.source_owner == no_index
                    || owner_module(value.target_owner) != owner_module(value.source_owner));
        };
        for (const auto& [i, before] : changed) {
            const auto& now = project.references[i];
            const auto previous = resolutions[i];
            auto next = resolve_reference(now);
            const bool same_target = before->state == now.state && before->target_id == now.target_id
                && before->addend == now.addend && before->observed_target == now.observed_target
                && before->observed_absolute_value == now.observed_absolute_value
                && previous.target_symbol == next.target_symbol && previous.anchor == next.anchor
                && previous.intended == next.intended && previous.overflow == next.overflow
                && previous.absolute_anchor == next.absolute_anchor && previous.absolute_intended == next.absolute_intended;
            if (same_target) {
                // Only owners changed: counts, foreign flags and list membership.
                if (previous.source_owner != next.source_owner) {
                    if (previous.source_owner != no_index) adjust_reference(owner_reference_counts[previous.source_owner].outgoing, now.state, previous.target_symbol == no_index && previous.target_owner == no_index, false);
                    if (next.source_owner != no_index) adjust_reference(owner_reference_counts[next.source_owner].outgoing, now.state, next.target_symbol == no_index && next.target_owner == no_index, true);
                }
                if (previous.target_owner != next.target_owner) {
                    if (previous.target_owner != no_index) adjust_reference(owner_reference_counts[previous.target_owner].incoming, now.state, previous.target_symbol == no_index && previous.target_owner == no_index, false);
                    if (next.target_owner != no_index) adjust_reference(owner_reference_counts[next.target_owner].incoming, now.state, next.target_symbol == no_index && next.target_owner == no_index, true);
                    move(incoming_moves, previous.target_owner, next.target_owner, i);
                }
                if (const bool was = foreign(previous, now.state), is = foreign(next, now.state); was != is) {
                    auto& summary = symbol_reference_counts[next.target_symbol];
                    if (is) ++summary.foreign_accepted; else --summary.foreign_accepted;
                }
                resolutions[i] = next;
            } else {
                account_reference(i, *before, previous, false, true);
                resolutions[i] = next;
                account_reference(i, now, next, true, true);
            }
            if (previous.source_owner != next.source_owner) move(outgoing_moves, previous.source_owner, next.source_owner, i);
            if (before->contribution_id != now.contribution_id && image)
                data_fields[reference_rank[i]] = compute_data_field(reference_rank[i]);
            if (before->state != now.state || (previous.target_symbol == no_index && previous.target_owner == no_index)
                    != (next.target_symbol == no_index && next.target_owner == no_index))
                state_changes.emplace_back(reference_rank[i], before->state, now.state,
                    previous.target_symbol == no_index && previous.target_owner == no_index, next.target_symbol == no_index && next.target_owner == no_index);
        }
        const auto apply_moves = [&](auto& lists, auto& moves) {
            for (auto& [owner, change] : moves) {
                auto& [removed, added] = change;
                auto& list = lists[owner];
                if (!removed.empty()) {
                    std::ranges::sort(removed);
                    const auto before_size = list.size();
                    std::erase_if(list, [&](auto value) { return std::ranges::binary_search(removed, value); });
                    if (before_size - list.size() != removed.size()) throw std::logic_error("listing reference owner drift");
                }
                if (added.empty()) continue;
                std::ranges::sort(added, by_rank);
                std::vector<std::size_t> merged;
                merged.reserve(list.size() + added.size());
                std::ranges::merge(list, added, std::back_inserter(merged), by_rank);
                list.swap(merged);
            }
        };
        apply_moves(outgoing_owner, outgoing_moves);
        apply_moves(incoming_owner, incoming_moves);
        // reference_prefix[k + 1] counts the first k + 1 references in order.
        std::ranges::sort(state_changes);
        std::int64_t accepted = 0, unresolved = 0, rejected = 0, no_target = 0;
        const auto shift = [&](ReferenceState state, bool missing_target, std::int64_t delta) {
            if (state == ReferenceState::Accepted && missing_target) no_target += delta;
            (state == ReferenceState::Accepted ? accepted : state == ReferenceState::Unresolved ? unresolved : rejected) += delta;
        };
        std::size_t next = 0;
        for (std::size_t k = state_changes.empty() ? reference_order.size() : std::get<0>(state_changes.front());
             k < reference_order.size(); ++k) {
            for (; next < state_changes.size() && std::get<0>(state_changes[next]) == k; ++next) {
                shift(std::get<1>(state_changes[next]), std::get<3>(state_changes[next]), -1);
                shift(std::get<2>(state_changes[next]), std::get<4>(state_changes[next]), 1);
            }
            auto& counts = reference_prefix[k + 1];
            counts.no_target = static_cast<std::size_t>(static_cast<std::int64_t>(counts.no_target) + no_target);
            counts.relocations = static_cast<std::size_t>(static_cast<std::int64_t>(counts.relocations) + accepted);
            counts.undecided = static_cast<std::size_t>(static_cast<std::int64_t>(counts.undecided) + unresolved);
            counts.struck_out = static_cast<std::size_t>(static_cast<std::int64_t>(counts.struck_out) + rejected);
        }
        // Re-point each affected target once; when most rows moved (a family
        // converted to a table), every target is re-pointed.
        if (moved_targets.size() >= incoming.size()) {
            moved_targets.clear();
            moved_targets.reserve(incoming.size());
            for (const auto& [target, rows] : incoming) { (void)rows; moved_targets.push_back(target); }
        } else {
            std::ranges::sort(moved_targets);
            moved_targets.erase(std::unique(moved_targets.begin(), moved_targets.end()), moved_targets.end());
        }
        for (const auto target : moved_targets) {
            if (target.empty()) continue;
            const auto found = incoming.find(target);
            if (found == incoming.end()) continue;
            auto node = incoming.extract(found);
            node.key() = std::string_view(project.references[node.mapped().front()].target_id);
            incoming.insert(std::move(node));
        }
        updated_references = changed.size();
    }

    ListingReferenceInfo reference_info(std::size_t index) const
    {
        ListingReferenceInfo result;
        result.reference = project.references[index];
        const auto& resolved = resolutions[index];
        result.anchor = resolved.anchor;
        result.intended_target = resolved.intended;
        result.absolute_anchor = resolved.absolute_anchor; result.absolute_intended = resolved.absolute_intended;
        result.target_overflow = resolved.overflow;
        result.target_outside_image = resolved.outside_image;
        result.source_owner_missing = resolved.source_owner == no_index;
        result.source_field_outside_owner = resolved.source_outside_owner;
        result.source_ownership_overlap = resolved.source_overlap;
        if (resolved.source_owner != no_index)
            result.source_module_id = project.contributions[resolved.source_owner].module_id;
        if (resolved.target_owner != no_index) {
            const auto& c = project.contributions[resolved.target_owner];
            result.target_contribution_id = c.id;
            result.target_module_id = c.module_id;
            if (resolved.target_symbol == no_index) result.target_name = c.id;
        }
        if (resolved.target_symbol != no_index) result.target_name = project.symbols[resolved.target_symbol].name;
        return result;
    }

    std::pair<std::size_t, std::size_t> touching_range(std::uint64_t begin, std::uint64_t end) const
    {
        if (begin == end) return {};
        const auto lower = begin > 3 ? begin - 3 : 0;
        const auto start = std::lower_bound(reference_order.begin(), reference_order.end(), lower,
            [&](auto index, auto value) { return project.references[index].source.value < value; });
        const auto finish = std::lower_bound(start, reference_order.end(), end,
            [&](auto index, auto value) { return project.references[index].source.value < value; });
        return {static_cast<std::size_t>(start - reference_order.begin()),
                static_cast<std::size_t>(finish - reference_order.begin())};
    }

    BackingRange backing(std::uint64_t address) const
    {
        if (!image) return {address, project.image.image_size, ListingBacking::NoImage, 0};
        auto found = std::upper_bound(backing_ranges.begin(), backing_ranges.end(), address,
                                      [](auto value, const auto& range) { return value < range.start; });
        const auto next = found == backing_ranges.end() ? std::uint64_t{project.image.image_size} : found->start;
        if (found != backing_ranges.begin()) {
            --found;
            if (address < found->end) return *found;
        }
        return {address, next, ListingBacking::Unbacked, 0};
    }

    std::uint64_t next_boundary(std::uint64_t address) const
    {
        const auto found = std::upper_bound(boundaries.begin(), boundaries.end(), address);
        return found == boundaries.end() ? std::uint64_t{project.image.image_size} : *found;
    }

    void set_seeds(std::vector<std::uint32_t> input)
    {
        std::ranges::sort(input);
        input.erase(std::unique(input.begin(), input.end()), input.end());
        std::erase_if(input, [&](auto address) {
            return address >= project.image.image_size
                || backing(address).kind != ListingBacking::FileBytes
                || !intervals.query(address, std::uint64_t{address} + 1).empty();
        });
        seeds = std::move(input);
    }

    // A seed decodes until the next boundary or the next seed, whichever comes first.
    std::uint64_t region_end(std::uint32_t seed) const
    {
        auto limit = next_boundary(seed);
        const auto next = std::upper_bound(seeds.begin(), seeds.end(), seed);
        if (next != seeds.end()) limit = std::min<std::uint64_t>(limit, *next);
        return limit;
    }

    std::optional<std::uint32_t> seed_for(std::uint64_t address) const
    {
        auto found = std::upper_bound(seeds.begin(), seeds.end(), address);
        if (found == seeds.begin()) return {};
        --found;
        return address < region_end(*found) ? std::optional<std::uint32_t>{*found} : std::nullopt;
    }

    std::span<const std::byte> bytes_at(std::uint64_t address, std::size_t count) const
    {
        const auto range = backing(address);
        if (range.kind != ListingBacking::FileBytes) return {};
        const auto offset = std::uint64_t{range.raw} + address - range.start;
        const auto length = std::min<std::uint64_t>(count, range.end - address);
        if (offset > image->bytes().size() || length > image->bytes().size() - offset)
            throw ValidationError("listing backing is outside the image snapshot");
        return image->bytes().subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(length));
    }

    void build_data_layout()
    {
        data_boundaries = boundaries;
        const auto boundary = [&](std::uint64_t value) {
            if (value <= project.image.image_size) data_boundaries.push_back(value);
        };
        for (const auto index : label_order) {
            const auto& symbol = project.symbols[index];
            boundary(symbol.rva->value);
            if (symbol.lead) {
                boundary(symbol.extent_start().value);
                boundary(symbol.extent_end());
            }
        }
        data_fields.reserve(reference_order.size());
        for (std::size_t position = 0; position < reference_order.size(); ++position) {
            data_fields.push_back(compute_data_field(position));
            boundary(data_fields.back().start); boundary(data_fields.back().end);
        }
        std::ranges::sort(data_boundaries);
        data_boundaries.erase(std::unique(data_boundaries.begin(), data_boundaries.end()), data_boundaries.end());
    }

    // One reference's data-field classification at its position in reference_order.
    DataField compute_data_field(std::size_t position) const
    {
        const auto index = reference_order[position];
        const auto& reference = project.references[index];
        DataField field{reference.source.value, std::uint64_t{reference.source.value} + 4, index};
        const bool overlap = (position && std::uint64_t{project.references[reference_order[position - 1]].source.value} + 4 > field.start)
            || (position + 1 < reference_order.size() && project.references[reference_order[position + 1]].source.value < field.end);
        const auto owner = contribution_index.find(reference.contribution_id);
        if (overlap) field.problem = DataFieldProblem::Overlap;
        else if (reference.kind != RelocationKind::Dir32 && reference.kind != RelocationKind::Rel32) field.problem = DataFieldProblem::Kind;
        else if (owner == contribution_index.end() || !initialized_data(project.contributions[owner->second].kind))
            field.problem = DataFieldProblem::Owner;
        else {
            const auto& contribution = project.contributions[owner->second];
            const auto range = backing(field.start);
            if (field.start < contribution.rva.value || field.end > std::uint64_t{contribution.rva.value} + contribution.size
                || field.end > project.image.image_size || field.end > next_boundary(field.start))
                field.problem = DataFieldProblem::Boundary;
            else if (range.kind != ListingBacking::FileBytes || field.end > range.end) field.problem = DataFieldProblem::Backing;
            else {
                const auto owners = intervals.query(field.start, field.end);
                if (owners.size() != 1 || owners.front() != owner->second) field.problem = DataFieldProblem::Owner;
            }
        }
        return field;
    }

    const DataField* data_field_at(std::uint32_t address) const
    {
        auto found = std::upper_bound(data_fields.begin(), data_fields.end(), address,
            [](auto value, const auto& field) { return value < field.start; });
        if (found == data_fields.begin()) return nullptr;
        --found;
        return found->problem == DataFieldProblem::None && address < found->end ? &*found : nullptr;
    }

    std::optional<Rva> data_previous(std::uint32_t current) const
    {
        if (!image || current == 0 || current > project.image.image_size) return {};
        const auto address = current - 1;
        const auto owners = intervals.query(address, std::uint64_t{address} + 1);
        if (owners.size() != 1 || !initialized_data(project.contributions[owners.front()].kind)
            || backing(address).kind != ListingBacking::FileBytes) return {};
        if (const auto* field = data_field_at(address)) return Rva{field->start};
        auto boundary = std::upper_bound(data_boundaries.begin(), data_boundaries.end(), address);
        if (boundary == data_boundaries.begin()) return {};
        const auto start = *--boundary;
        return Rva{static_cast<std::uint32_t>(start + (address - start) / 16 * 16)};
    }

    void data_field_notes(ListingRow& row) const
    {
        const auto first_address = row.start.value >= 3 ? row.start.value - 3 : 0;
        const auto first = std::lower_bound(data_fields.begin(), data_fields.end(), first_address,
            [](const auto& field, auto value) { return field.start < value; });
        std::array<bool, 6> noted{};
        for (auto field = first; field != data_fields.end() && field->start < row.end; ++field) {
            const auto problem = field->problem;
            if (field->end <= row.start.value || noted[static_cast<std::size_t>(problem)]) continue;
            noted[static_cast<std::size_t>(problem)] = true;
            switch (problem) {
            case DataFieldProblem::None: break;
            case DataFieldProblem::Overlap: row.notes.push_back("overlapping relocation fields; raw bytes shown"); break;
            case DataFieldProblem::Kind: row.notes.push_back("unsupported relocation field kind; raw bytes shown"); break;
            case DataFieldProblem::Owner: row.notes.push_back("relocation field has no matching unambiguous data owner; raw bytes shown"); break;
            case DataFieldProblem::Boundary: row.notes.push_back("relocation field crosses a contribution or mapping boundary; raw bytes shown"); break;
            case DataFieldProblem::Backing: row.notes.push_back("relocation field is not fully file-backed; raw bytes shown"); break;
            }
        }
    }

    const ListingPreview* preview_at(std::uint64_t address) const
    {
        auto found = std::upper_bound(previews.begin(), previews.end(), address, [](auto value, const auto& preview) { return value < preview.start; });
        if (found == previews.begin()) return nullptr;
        --found;
        return address < found->end ? &*found : nullptr;
    }

    // A record the file's own tables explain reads as that record, one row each.
    std::optional<ListingRow> preview_row(std::uint32_t address, const std::vector<std::size_t>& owners) const
    {
        const auto* preview = preview_at(address);
        if (!preview || owners.size() > 1 || (owners.size() == 1 && project.contributions[owners[0]].kind == SectionKind::Bss)) return {};
        auto row = raw_row(address, owners);
        if (preview->chunked) {
            row.preview = address == preview->start ? preview->text : text_preview(row.bytes);
            if (address == preview->start)
                if (const auto text = text_preview(row.bytes); !text.empty()) row.preview += " · " + text;
            return row;
        }
        row.end = std::min(next_boundary(address), preview->end);
        const auto bytes = bytes_at(address, static_cast<std::size_t>(std::min<std::uint64_t>(16, row.end - address)));
        row.bytes.assign(bytes.begin(), bytes.end());
        row.preview = preview->text;
        if (preview->pointer) row.preview += " · " + pointer_name(*preview->pointer);
        return row;
    }

    // The symbol at the address a slot holds, or the address itself.
    std::string pointer_name(std::uint32_t value) const
    {
        const auto base = project.image.image_base;
        if (value >= base && value - base < project.image.image_size) {
            const auto rva = value - base;
            const auto found = std::lower_bound(label_order.begin(), label_order.end(), rva,
                [&](auto index, auto address) { return project.symbols[index].rva->value < address; });
            if (found != label_order.end() && project.symbols[*found].rva->value == rva) return project.symbols[*found].name;
        }
        return std::format("{:#x}", value);
    }

    ListingRow data_row(std::uint32_t address, const std::vector<std::size_t>& owners, bool first) const
    {
        if (auto row = preview_row(address, owners)) return std::move(*row);
        if (const auto field = table_field(address); field && (first || field->start.value == address)) {
            ListingRow row;
            row.start = field->start; row.end = field->end; row.kind = ListingRowKind::Bytes;
            const auto bytes = bytes_at(row.start.value, 4);
            row.bytes.assign(bytes.begin(), bytes.end());
            std::uint32_t encoded = 0;
            for (unsigned i = 0; i < 4; ++i) encoded |= std::to_integer<std::uint32_t>(row.bytes[i]) << (i * 8);
            row.text = "dd " + hex(encoded); row.inline_table = true;
            row.notes.push_back("confirmed inline DWORD table in its original Code contribution");
            if (row.start.value != address) row.notes.push_back("requested address is inside an inline table entry");
            return row;
        }
        if (const auto* field = data_field_at(address); field && (first || field->start == address)) {
            ListingRow row;
            row.start = Rva{field->start}; row.end = field->end; row.kind = ListingRowKind::Bytes;
            const auto bytes = bytes_at(field->start, 4);
            row.bytes.assign(bytes.begin(), bytes.end());
            std::uint32_t encoded = 0;
            for (unsigned i = 0; i < 4; ++i) encoded |= std::to_integer<std::uint32_t>(row.bytes[i]) << (i * 8);
            row.text = "dd " + hex(encoded); row.relocation_field = true;
            if (field->start != address) row.notes.push_back("requested address is inside a relocation field");
            return row;
        }
        auto row = raw_row(address, owners);
        const auto next = std::upper_bound(data_boundaries.begin(), data_boundaries.end(), address);
        if (next != data_boundaries.end()) row.end = std::min(row.end, *next);
        row.bytes.resize(std::min(row.bytes.size(), static_cast<std::size_t>(row.end - row.start.value)));
        row.preview = text_preview(row.bytes);
        data_field_notes(row);
        if (data_field_at(address)) row.notes.push_back("relocation field begins before this sequential row; raw bytes shown");
        return row;
    }

    std::optional<Rva> as_rva(std::uint64_t va) const
    {
        if (va < project.image.image_base || va - project.image.image_base >= project.image.image_size) return {};
        return Rva{static_cast<std::uint32_t>(va - project.image.image_base)};
    }

    const Decoded* decode(std::uint32_t address, std::size_t& budget)
    {
        if (const auto* existing = cache->find(address)) return existing;
        const auto input = bytes_at(address, ZYDIS_MAX_INSTRUCTION_LENGTH);
        if (input.empty()) return nullptr;
        if (input.size() > budget) return nullptr;
        budget -= input.size(); counters.decoded_bytes += input.size(); ++counters.decode_calls;
        ZydisDecodedInstruction instruction{};
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
        const auto status = ZydisDecoderDecodeFull(&decoder, input.data(), input.size(), &instruction, operands.data());
        Decoded result;
        result.start = address;
        if (!ZYAN_SUCCESS(status)) {
            result.truncated = status == ZYDIS_STATUS_NO_MORE_DATA;
            result.bytes.assign(input.begin(), input.begin() + 1);
            result.text = "db " + hex(std::to_integer<unsigned>(input[0]));
            result.notes.push_back(result.truncated ? "instruction truncated at file-backing boundary" : "invalid x86 encoding");
            return &cache->insert(std::move(result));
        }
        result.valid = true; result.length = instruction.length;
        if (instruction.meta.category == ZYDIS_CATEGORY_RET || instruction.meta.category == ZYDIS_CATEGORY_UNCOND_BR
            || instruction.mnemonic == ZYDIS_MNEMONIC_IRET || instruction.mnemonic == ZYDIS_MNEMONIC_IRETD
            || instruction.mnemonic == ZYDIS_MNEMONIC_HLT) result.terminal = Terminal::Transfer;
        else if (instruction.mnemonic == ZYDIS_MNEMONIC_INT3) result.terminal = Terminal::Padding;
        result.bytes.assign(input.begin(), input.begin() + instruction.length);
        std::array<char, 512> formatted{};
        const auto va = std::uint64_t{project.image.image_base} + address;
        if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&formatter, &instruction, operands.data(),
            instruction.operand_count_visible, formatted.data(), formatted.size(), va, nullptr))) result.text = formatted.data();
        else { result.text = ZydisMnemonicGetString(instruction.mnemonic); result.notes.push_back("instruction formatting failed"); }
        unsigned immediate = 0;
        for (std::uint8_t i = 0; i < instruction.operand_count_visible; ++i) {
            const auto& operand = operands[i];
            const bool relative = operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand.imm.is_relative;
            const bool memory = operand.type == ZYDIS_OPERAND_TYPE_MEMORY
                && operand.mem.base == ZYDIS_REGISTER_NONE && operand.mem.index == ZYDIS_REGISTER_NONE
                && operand.mem.segment != ZYDIS_REGISTER_FS && operand.mem.segment != ZYDIS_REGISTER_GS;
            const auto raw_immediate = immediate;
            if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ++immediate;
            if (!relative && !memory) continue;
            ZyanU64 target = 0;
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operand, va, &target))) continue;
            ListingInstructionTarget value;
            value.va = target; value.rva = as_rva(target); value.operand_index = i; value.relative = relative;
            if (relative && raw_immediate < 2 && instruction.raw.imm[raw_immediate].size) {
                value.field_offset = instruction.raw.imm[raw_immediate].offset;
                value.field_size = instruction.raw.imm[raw_immediate].size / 8;
            } else if (memory && instruction.raw.disp.size) {
                value.field_offset = instruction.raw.disp.offset; value.field_size = instruction.raw.disp.size / 8;
            }
            if (memory) result.notes.push_back("decoded memory address is an operand location, not an indirect branch destination");
            result.targets.push_back(value);
        }
        return &cache->insert(std::move(result));
    }

    void annotate(ListingRow& row) const
    {
        auto owners = intervals.query(row.start.value, row.end);
        row.owner_count = owners.size();
        const auto visible_owners = std::min(owners.size(), annotation_limit);
        std::partial_sort(owners.begin(), owners.begin() + visible_owners, owners.end(), [&](auto a, auto b) {
            return project.contributions[a].id < project.contributions[b].id;
        });
        for (std::size_t i = 0; i < visible_owners; ++i) row.owner_ids.push_back(project.contributions[owners[i]].id);
        auto first_label = std::lower_bound(label_order.begin(), label_order.end(), row.start.value,
            [&](auto i, auto address) { return project.symbols[i].rva->value < address; });
        const auto last_label = std::lower_bound(first_label, label_order.end(), row.end,
            [&](auto i, auto address) { return project.symbols[i].rva->value < address; });
        row.label_count = static_cast<std::size_t>(last_label - first_label);
        for (std::size_t i = 0; first_label != last_label && i < annotation_limit; ++first_label, ++i) {
            const auto& label = project.symbols[*first_label];
            row.labels.push_back({label.id, label.name, *label.rva});
        }
        const auto reference_start = row.start.value >= 3 ? row.start.value - 3 : 0;
        auto first_reference = std::lower_bound(reference_order.begin(), reference_order.end(), reference_start,
            [&](auto i, auto address) { return project.references[i].source.value < address; });
        const auto last_reference = std::lower_bound(first_reference, reference_order.end(), row.end,
            [&](auto i, auto address) { return project.references[i].source.value < address; });
        // A rejected number in a table the file explains is only that table's bytes. It stays in the mapping.
        const bool explained = preview_at(row.start.value) != nullptr;
        row.reference_count = 0;
        for (; first_reference != last_reference; ++first_reference) {
            if (explained && project.references[*first_reference].state == ReferenceState::Rejected) continue;
            if (row.reference_count++ < annotation_limit) row.reference_ids.push_back(project.references[*first_reference].id);
        }
        row.annotations_truncated = row.owner_count > row.owner_ids.size() || row.label_count > row.labels.size()
            || row.reference_count > row.reference_ids.size();
        if (row.annotations_truncated) row.notes.push_back("additional annotations omitted due to the row limit");
        const auto range = backing(row.start.value);
        row.backing = range.kind;
        if (range.kind == ListingBacking::FileBytes)
            row.file_offset = static_cast<std::uint32_t>(std::uint64_t{range.raw} + row.start.value - range.start);
    }

    std::string gap_text(std::uint64_t address, std::uint64_t end) const
    {
        if (image) {
            if (address < image->header_size()) return std::string(listing_pe_headers);
            for (const auto& section : image->sections())
                if (const auto loaded = std::uint64_t{section.rva} + loaded_section_size(section);
                    address >= loaded && address < std::uint64_t{section.rva} + section.raw_size)
                    return std::string(listing_section_padding);
            const auto in_section = std::ranges::any_of(image->sections(), [&](const ImageSection& section) {
                return address >= section.rva && address < std::uint64_t{section.rva} + std::max(loaded_section_size(section), section.raw_size);
            });
            if (!in_section) return std::string(listing_outside_sections);
            if (end < project.image.image_size && !intervals.query(end, end + 1).empty() && image_alignment_fill(*image, address, end, model.toolchain()))
                return std::string(listing_alignment_fill);
        }
        return "unassigned image range";
    }

    ListingRow raw_row(std::uint32_t address, const std::vector<std::size_t>& owners) const
    {
        const auto range = backing(address);
        ListingRow row;
        row.start = Rva{address};
        row.end = std::min(next_boundary(address), range.end);
        if (owners.size() > 1) {
            row.kind = ListingRowKind::Overlap; row.text = "overlapping contribution claims";
        } else if (owners.empty()) {
            row.kind = ListingRowKind::Gap; row.text = gap_text(address, row.end);
        } else if (project.contributions[owners[0]].kind == SectionKind::Bss) {
            row.kind = ListingRowKind::Bss; row.text = "uninitialized allocation";
        } else if (!image) {
            row.kind = ListingRowKind::Metadata; row.text = "mapped allocation; image unavailable";
        } else {
            row.kind = ListingRowKind::Bytes;
            row.text = range.kind == ListingBacking::FileBytes ? "bytes" : "initialized allocation has no file backing";
        }
        if (range.kind == ListingBacking::FileBytes && row.kind != ListingRowKind::Bss)
            row.end = std::min(row.end, std::uint64_t{address} + 16);
        if (range.kind == ListingBacking::FileBytes) {
            const auto bytes = bytes_at(address, static_cast<std::size_t>(std::min<std::uint64_t>(16, row.end - address)));
            row.bytes.assign(bytes.begin(), bytes.end());
            if (row.kind == ListingRowKind::Bss) {
                row.notes.push_back("BSS has original file backing; shown bytes are observations");
                if (std::ranges::any_of(row.bytes, [](auto byte) { return byte != std::byte{0}; }))
                    row.notes.push_back("nonzero bytes in shown BSS backing");
            }
        }
        return row;
    }

    struct InstructionSeek { const Decoded* decoded = nullptr; bool pending = false; };

    InstructionSeek instruction_at(std::uint32_t address, std::uint32_t seed,
                                   std::uint64_t region_end, std::size_t& budget)
    {
        if (address >= region_end) return {};
        auto position = cache->checkpoint(seed, address).value_or(seed);
        while (position <= address) {
            if (const auto field = table_field(position)) {
                if (field->end > address) return {};
                position = static_cast<std::uint32_t>(field->end);
                continue;
            }
            if (backing(position).kind != ListingBacking::FileBytes) return {};
            const auto* decoded = decode(position, budget);
            if (!decoded) return {nullptr, true};
            cache->seed(position, seed);
            const auto end = std::uint64_t{position} + decoded->length;
            if (end > address) return {decoded, false};
            if (end >= region_end || end >= project.image.image_size) return {};
            position = static_cast<std::uint32_t>(end);
        }
        return {};
    }

    void remember(const ListingRow& row)
    {
        if (!navigation.contains(row.start.value)) navigation_order.push_back(row.start.value);
        navigation[row.start.value] = row.end;
        while (navigation.size() > navigation_limit) {
            navigation.erase(navigation_order.front()); navigation_order.pop_front();
        }
    }

    std::optional<Rva> previous(std::uint32_t current)
    {
        if (current == 0 || current > project.image.image_size) return {};
        const auto before = intervals.query(current - 1, current);
        if (image && before.size() == 1 && project.contributions[before[0]].kind == SectionKind::Code
            && backing(current - 1).kind == ListingBacking::FileBytes) {
            std::size_t budget = decode_budget;
            if (!analyze_owner(before[0], budget)) return {};
        }
        if (const auto field = table_field(current - 1)) return field->start;
        auto found = navigation.lower_bound(current);
        if (found != navigation.begin()) {
            --found;
            if (found->second >= current) return Rva{found->first};
        }
        if (const auto data = data_previous(current)) return data;
        const auto owners = intervals.query(current == project.image.image_size ? current - 1 : current,
                                            current == project.image.image_size ? current : std::uint64_t{current} + 1);
        if (owners.empty()) {
            const auto seed = seed_for(current - 1);
            if (!seed) return {};
            const auto start = cache->checkpoint(*seed, current - 1);
            if (!start) return {};
            const auto* decoded = cache->find(*start);
            return decoded && std::uint64_t{*start} + decoded->length >= current
                ? std::optional<Rva>{Rva{*start}} : std::nullopt;
        }
        if (owners.size() != 1) return {};
        const auto& owner = project.contributions[owners[0]];
        if (owner.kind != SectionKind::Code) return {};
        const auto start = cache->checkpoint(owner.rva.value, current - 1);
        if (!start) return {};
        const auto* decoded = cache->find(*start);
        if (decoded && std::uint64_t{*start} + decoded->length >= current) return Rva{*start};
        return {};
    }

    ListingCursor keep(Job job)
    {
        if (next_token == 0) throw ValidationError("listing continuation counter overflow");
        while (jobs.size() >= cursor_limit) jobs.erase(jobs.begin());
        const auto token = next_token++;
        jobs.emplace(token, std::move(job));
        return {generation, token};
    }

    // `tables`: jump tables in front of functions, which can be missing in the mapping.
    ListingSweep run_sweep(std::uint32_t start, bool stop_at_transfer, const detail::TableLeads* tables)
    {
        ListingSweep result;
        result.start = Rva{start};
        result.end = start;
        if (!image) { result.reason = SweepEnd::Backing; return result; }
        std::size_t budget = decode_budget;
        auto limit = next_boundary(start);
        auto reason = SweepEnd::Boundary;
        if (tables) {
            const auto stop = [&](std::uint32_t table) {
                if (table >= start && table < limit) { limit = table; reason = SweepEnd::Table; }
            };
            if (tables->covering(start)) stop(start);
            for (const auto& lead : tables->leads) stop(lead.start());
            for (const auto& unproven : tables->unproven) stop(unproven.table);
        }
        auto position = std::uint64_t{start};
        while (position < limit) {
            if (backing(position).kind != ListingBacking::FileBytes) { result.reason = SweepEnd::Backing; return result; }
            const auto* decoded = decode(static_cast<std::uint32_t>(position), budget);
            if (!decoded) { result.reason = SweepEnd::Budget; return result; }
            if (!decoded->valid) {
                result.reason = decoded->truncated ? SweepEnd::Backing : SweepEnd::Invalid;
                return result;
            }
            if (stop_at_transfer && decoded->terminal == Terminal::Padding) { result.reason = SweepEnd::Padding; return result; }
            if (position + decoded->length > limit) { result.reason = reason; return result; }
            position += decoded->length;
            result.end = position;
            ++result.instructions;
            if (stop_at_transfer && decoded->terminal == Terminal::Transfer) { result.reason = SweepEnd::Transfer; return result; }
        }
        result.reason = reason;
        return result;
    }

    ListingPage run(Job job, std::size_t limit)
    {
        if (limit == 0) throw ValidationError("listing row limit must be positive");
        limit = std::min(limit, page_rows);
        ListingPage result;
        result.requested = job.requested; result.generation = generation;
        std::size_t budget = decode_budget;
        while (result.rows.size() < limit && job.address < project.image.image_size) {
            const auto address = static_cast<std::uint32_t>(job.address);
            const auto owners = intervals.query(address, job.address + 1);
            ListingRow row;
            bool decoded_row = false;
            if (image && owners.size() == 1 && project.contributions[owners[0]].kind == SectionKind::Code
                && backing(address).kind == ListingBacking::FileBytes) {
                if (!analyze_owner(owners[0], budget)) { result.pending = result.rows.empty(); break; }
            }
            if (table_field(address)) {
                row = data_row(address, owners, job.first);
            } else if (image && owners.size() == 1 && analyses.contains(owners[0])
                && !analyses.at(owners[0]).facts.tables.empty()
                && std::ranges::none_of(analyses.at(owners[0]).facts.executable, [&](const auto& span) {
                    return address >= span.start.value && address < span.end;
                })) {
                row = raw_row(address, owners);
                const auto& facts = analyses.at(owners[0]).facts;
                for (const auto& span : facts.executable) if (span.start.value > address) row.end = std::min(row.end, std::uint64_t{span.start.value});
                for (const auto& table : facts.tables) if (table.span.start.value > address) row.end = std::min(row.end, std::uint64_t{table.span.start.value});
                row.bytes.resize(std::min(row.bytes.size(), static_cast<std::size_t>(row.end - row.start.value)));
                row.notes.push_back("unreached bytes, alignment or tentative inline table; raw observations shown");
            } else if (image && owners.size() == 1 && initialized_data(project.contributions[owners[0]].kind)
                && backing(address).kind == ListingBacking::FileBytes) {
                row = data_row(address, owners, job.first);
            } else if (image && backing(address).kind == ListingBacking::FileBytes
                && ((owners.size() == 1 && project.contributions[owners[0]].kind == SectionKind::Code)
                    || (owners.empty() && seed_for(address)))) {
                const bool unowned = owners.empty();
                auto seed = unowned ? *seed_for(address) : project.contributions[owners[0]].rva.value;
                if (!unowned && analyses.contains(owners[0]) && !analyses.at(owners[0]).facts.tables.empty()) {
                    for (const auto& span : analyses.at(owners[0]).facts.executable)
                        if (address >= span.start.value && address < span.end) { seed = span.start.value; break; }
                }
                const auto region = unowned ? region_end(seed) : next_boundary(seed);
                const auto seek = instruction_at(address, seed, region, budget);
                if (seek.pending) { result.pending = result.rows.empty(); break; }
                if (seek.decoded && (job.first || seek.decoded->start == address)) {
                    const auto& instruction = *seek.decoded;
                    row.start = Rva{instruction.start};
                    row.end = std::uint64_t{instruction.start} + instruction.length;
                    row.kind = instruction.valid ? ListingRowKind::Instruction : ListingRowKind::Bytes;
                    row.bytes = instruction.bytes; row.text = instruction.text;
                    row.instruction_targets = instruction.targets; row.notes = instruction.notes;
                    row.tentative = unowned;
                    if (!unowned && analyses.contains(owners[0])) {
                        const auto& facts = analyses.at(owners[0]).facts;
                        if (std::ranges::none_of(facts.executable, [&](const auto& span) { return span.start.value == row.start.value; })) {
                            row.tentative = true;
                            row.analysis_stopped = facts.limited;
                            row.notes.push_back("decoded storage bytes outside verified executable spans; tentative instruction");
                        }
                        if (facts.limited) row.notes.push_back("contribution classification resource ceiling reached; table interpretation is still incomplete");
                    }
                    const auto boundary = std::min(next_boundary(row.start.value), region);
                    if (boundary < row.end) {
                        row.tentative = false;
                        row.analysis_stopped = false;
                        row.kind = ListingRowKind::Bytes;
                        row.end = boundary;
                        row.bytes.resize(static_cast<std::size_t>(row.end - row.start.value));
                        row.instruction_targets.clear();
                        row.text = "db ";
                        for (std::size_t i = 0; i < row.bytes.size(); ++i) {
                            if (i) row.text += ", ";
                            row.text += hex(std::to_integer<unsigned>(row.bytes[i]));
                        }
                        row.notes.push_back("decoded instruction would cross a contribution or backing boundary; raw bytes shown");
                    } else if (row.start.value < address) row.notes.push_back("requested address is inside this instruction");
                    decoded_row = true;
                }
                if (!decoded_row) {
                    row = raw_row(address, owners);
                    if (seek.decoded) {
                        row.end = std::min(row.end, std::uint64_t{seek.decoded->start} + seek.decoded->length);
                        row.bytes.resize(static_cast<std::size_t>(row.end - row.start.value));
                    }
                    row.notes.push_back(seek.decoded ? "mapping seed overlaps an earlier displayed instruction; bytes shown"
                                                    : "code seed is separated by a contribution or backing boundary; bytes shown");
                }
            } else if (auto preview = preview_row(address, owners)) {
                row = std::move(*preview);
            } else row = raw_row(address, owners);
            if (row.end <= job.address || row.end > project.image.image_size)
                throw ValidationError("The listing row did not advance to the next valid address");
            annotate(row);
            remember(row);
            job.address = row.end; job.first = false;
            result.rows.push_back(std::move(row));
        }
        result.decoded_bytes = decode_budget - budget;
        result.at_end = job.address >= project.image.image_size;
        if (!result.rows.empty()) result.previous = previous(result.rows.front().start.value);
        if (!result.at_end) {
            if (!result.pending) job.requested = Rva{static_cast<std::uint32_t>(job.address)};
            result.continuation = keep(job);
        }
        return result;
    }
};

Listing::Listing(const Project& project,const PeImage* image)
    : Listing(detail::ProjectReadAccess::borrow(project),image) {}
Listing::Listing(ProjectRevision revision,const PeImage* image)
    : Listing(ProjectReadView::retain(std::move(revision)),image) {}
Listing::Listing(ProjectReadView model,const PeImage* image)
    : impl_(std::make_unique<Impl>(std::move(model),image)) {}
Listing::~Listing() = default;
std::uint64_t Listing::generation() const noexcept { return impl_ ? impl_->generation : 0; }

void Listing::reset(const Project& project,const PeImage* image)
{
    try { reset_impl(detail::ProjectReadAccess::borrow(project),image); }
    catch(...) { impl_.reset();throw; }
}
void Listing::reset(ProjectRevision revision,const PeImage* image)
{
    try { reset_impl(ProjectReadView::retain(std::move(revision)),image); }
    catch(...) { impl_.reset();throw; }
}
void Listing::reset(ProjectReadView model,const PeImage* image)
{
    try { reset_impl(std::move(model),image); }
    catch(...) { impl_.reset();throw; }
}
void Listing::reset_impl(ProjectReadView model,const PeImage* image)
{
    auto old = std::move(impl_);
    std::unique_ptr<DecodeCache> cache;
    ListingStats counters;
    std::vector<std::uint32_t> seeds;
    const bool had_old = bool(old);
    const bool reuse = old && Impl::reusable(*old, model, image);
    if (old) {
        seeds = std::move(old->seeds);
        if (image && old->image_hash == image->sha256()) {
            cache = std::move(old->cache);
            counters = old->counters;
        }
        // Without reuse, old keys and their owning Project die before replacement allocation.
        if (!reuse) old.reset();
    }
    auto replacement = reuse ? std::make_unique<Impl>(std::move(model), image, *old)
                             : std::make_unique<Impl>(std::move(model), image);
    old.reset();
    if (cache) {
        replacement->cache = std::move(cache);
        replacement->cache->clear_seeds();
        replacement->counters = counters;
    }
    if (had_old) replacement->set_seeds(std::move(seeds));
    impl_ = std::move(replacement);
}

ListingPage Listing::page(Rva start, std::size_t row_limit)
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (start.value > impl_->project.image.image_size) throw ValidationError("listing address is outside the image");
    return impl_->run({start, start.value, true}, row_limit);
}

ListingPage Listing::resume(ListingCursor cursor, std::size_t row_limit)
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (!row_limit) throw ValidationError("listing row limit must be positive");
    if (cursor.generation != impl_->generation) throw ValidationError("stale listing continuation");
    const auto found = impl_->jobs.find(cursor.token);
    if (found == impl_->jobs.end()) throw ValidationError("listing continuation expired or was already consumed");
    const auto job = found->second;
    impl_->jobs.erase(found);
    return impl_->run(job, row_limit);
}

std::optional<Rva> Listing::previous(Rva current) const
{
    return impl_ ? impl_->previous(current.value) : std::nullopt;
}

void Listing::set_decode_seeds(std::vector<Rva> seeds)
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    std::vector<std::uint32_t> values;
    values.reserve(seeds.size());
    for (const auto seed : seeds) values.push_back(seed.value);
    impl_->set_seeds(std::move(values));
}

std::vector<Rva> Listing::decode_seeds() const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    std::vector<Rva> result;
    result.reserve(impl_->seeds.size());
    for (const auto seed : impl_->seeds) result.push_back(Rva{seed});
    return result;
}

std::optional<Rva> Listing::decode_seed(Rva address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto seed = impl_->seed_for(address.value);
    return seed ? std::optional<Rva>{Rva{*seed}} : std::nullopt;
}

ListingSweep Listing::sweep(Rva start, bool stop_at_transfer)
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (start.value >= impl_->project.image.image_size)
        throw ValidationError("listing sweep address is outside the image");
    const auto tables = impl_->image ? table_leads(*impl_->image) : nullptr;
    return impl_->run_sweep(start.value, stop_at_transfer, tables.get());
}

std::shared_ptr<const detail::TableLeads> Listing::table_leads(const PeImage& image, const NativeTaskControl* control) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const std::lock_guard lock(impl_->table_leads_mutex);
    if (!impl_->table_leads)
        impl_->table_leads = std::make_shared<const detail::TableLeads>(detail::image_table_leads(impl_->model, image, control));
    return impl_->table_leads;
}

FunctionProposal Listing::discover_function(Rva start, DiscoveryLimits limits, const NativeTaskControl* control) const
{
    if (!impl_ || !impl_->image) throw ValidationError("attach the executable before discovering a function");
    detail::validate_discovery_request(impl_->model, *impl_->image, start, limits);
    detail::task_checkpoint(control);
    auto metadata = impl_->functions(control);
    detail::task_checkpoint(control);
    return detail::analyze_function_prepared(impl_->model, *impl_->image, start, limits, control, std::move(metadata));
}

std::vector<ListingTarget> Listing::search(std::string_view query, ListingTargetKind kind, std::size_t limit) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (kind != ListingTargetKind::All && kind != ListingTargetKind::Symbol && kind != ListingTargetKind::Contribution)
        throw ValidationError("unknown listing search kind");
    limit = std::min(limit, page_rows);
    if (limit == 0)
        return {};
    impl_->prepare_search_targets();
    const auto text = folded(query);
    std::vector<ListingTarget> result;
    for (std::size_t i = 0; i < impl_->targets.size() && result.size() < limit; ++i) {
        const auto& target = impl_->targets[i];
        if ((kind == ListingTargetKind::All || target.kind == kind) && impl_->target_search[i].find(text) != std::string::npos)
            result.push_back(target);
    }
    return result;
}

std::optional<std::size_t> Listing::reference_row(std::string_view id) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->reference_index.find(id);
    if (found == impl_->reference_index.end()) return {};
    return found->second;
}

std::optional<ListingReferenceInfo> Listing::reference(std::string_view id) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->reference_index.find(id);
    if (found == impl_->reference_index.end()) return {};
    return impl_->reference_info(found->second);
}

std::vector<StableId> Listing::references_to(std::string_view target_id, std::size_t limit) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->incoming.find(target_id);
    std::vector<StableId> result;
    if (found == impl_->incoming.end()) return result;
    limit = std::min(limit, page_rows);
    for (std::size_t i = 0; i < std::min(limit, found->second.size()); ++i)
        result.push_back(impl_->project.references[found->second[i]].id);
    return result;
}

std::vector<StableId> Listing::symbol_ids_at(Rva address) const
{
    return symbol_ids_at(address, std::numeric_limits<std::size_t>::max());
}
std::vector<StableId> Listing::symbol_ids_at(Rva address, std::size_t limit) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    std::vector<StableId> result;
    if (!limit) return result;
    if (limit <= 2) result.reserve(limit);
    auto first = std::lower_bound(impl_->label_order.begin(), impl_->label_order.end(), address.value,
        [&](auto index, auto value) {
            ++impl_->counters.symbol_address_records_examined;
            return impl_->project.symbols[index].rva->value < value;
        });
    for (; first != impl_->label_order.end() && result.size() < limit; ++first) {
        const auto& symbol = impl_->project.symbols[*first];
        ++impl_->counters.symbol_address_records_examined;
        if (symbol.rva != address) break;
        result.push_back(symbol.id);
    }
    return result;
}

std::optional<Rva> Listing::symbol_start_before(Rva address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto after = std::upper_bound(impl_->label_order.begin(), impl_->label_order.end(), address.value,
        [&](auto value, auto index) {
            ++impl_->counters.symbol_address_records_examined;
            return value < impl_->project.symbols[index].rva->value;
        });
    if (after == impl_->label_order.begin()) return {};
    return impl_->project.symbols[*std::prev(after)].rva;
}

std::optional<ProjectReference> Listing::rebound_reference(std::string_view reference_id, std::string_view target_id) const
{
    auto preview = rebind_preview_parts(reference_id, target_id);
    if (!preview) return {};
    return std::move(preview->first);
}

std::optional<ListingRebindPreview> Listing::preview_rebind(std::string_view reference_id,
                                                          std::string_view target_id) const
{
    auto preview = rebind_preview_parts(reference_id, target_id);
    if (!preview) return {};
    const auto& resolved = impl_->resolutions[impl_->reference_index.find(reference_id)->second];
    return ListingRebindPreview{std::move(preview->first), preview->second, resolved.absolute_intended
        ? TargetValue{*resolved.absolute_intended,true} : TargetValue{resolved.intended.value()}};
}

std::optional<std::pair<ProjectReference, TargetValue>> Listing::rebind_preview_parts(std::string_view reference_id,
                                                                            std::string_view target_id) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->reference_index.find(reference_id);
    if (found == impl_->reference_index.end()) return {};
    const auto& current = impl_->project.references[found->second];
    detail::require_rebindable_reference(current);
    auto selected = std::string(target_id);
    if (impl_->contribution_index.contains(target_id)) selected = anchor_id(target_id);
    const auto next = [&]() -> std::optional<TargetValue> {
        if (selected.starts_with("anchor:")) {
            const auto owner = impl_->contribution_index.find(std::string_view(selected).substr(7));
            if (owner != impl_->contribution_index.end()) return impl_->project.contributions[owner->second].rva;
        } else {
            const auto symbol = impl_->symbol_index.find(selected);
            if (symbol != impl_->symbol_index.end()) {
                const auto& value = impl_->project.symbols[symbol->second];
                if (value.absolute_value) return TargetValue{*value.absolute_value,true};
                return std::optional<TargetValue>{value.rva};
            }
        }
        throw ValidationError("'" + selected + "': target not found");
    }();
    const auto& resolved = impl_->resolutions[found->second];
    auto source = current;
    auto previous = resolved.absolute_anchor ? std::optional<TargetValue>{TargetValue{*resolved.absolute_anchor,true}}
                                             : std::optional<TargetValue>{resolved.anchor};
    // A stored unnamed relocation still has the destination decoded in the original.
    if (!previous && current.observed_target && !current.observed_absolute_value) {
        const auto anchor = std::int64_t(current.observed_target->value) - current.addend;
        if (anchor >= 0 && anchor <= UINT32_MAX) {
            previous = TargetValue{Rva{static_cast<std::uint32_t>(anchor)}};
            source.target_id = "previous:" + current.id;
            if (source.target_id == selected) source.target_id += ":old";
        }
    }
    auto rebound = detail::rebind_reference_record(source, selected, previous, next);
    return std::pair{std::move(rebound), next.value()};
}

ListingSymbolReferenceCounts Listing::symbol_reference_counts(std::string_view symbol_id) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->symbol_index.find(symbol_id);
    if (found == impl_->symbol_index.end()) throw ValidationError("unknown symbol reference summary identity");
    return impl_->symbol_reference_counts[found->second];
}

ListingQueryHandle Listing::query_references(
    const ReferenceQuery& query, const std::function<bool(const ProjectReference&)>& predicate) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (query.state && *query.state != ReferenceState::Accepted && *query.state != ReferenceState::Unresolved
        && *query.state != ReferenceState::Rejected) throw ValidationError("unknown reference query state");
    if (!query.source_module_id.empty() && !impl_->module_index.contains(query.source_module_id))
        throw ValidationError("unknown reference query source module");
    const std::vector<std::size_t> empty;
    const std::vector<std::size_t>* candidates = &empty;
    std::size_t first = 0;
    bool address_range = false;
    switch (query.mode) {
    case ReferenceQueryMode::TargetIdentity: {
        const bool anchor = query.id.starts_with("anchor:")
            && impl_->contribution_index.contains(std::string_view(query.id).substr(7));
        if (!anchor && !impl_->symbol_index.contains(query.id))
            throw ValidationError("unknown reference target identity");
        const auto found = impl_->incoming.find(query.id);
        if (found != impl_->incoming.end()) candidates = &found->second;
        break;
    }
    case ReferenceQueryMode::TargetContribution:
    case ReferenceQueryMode::SourceOwner: {
        const auto found = impl_->contribution_index.find(query.id);
        if (found == impl_->contribution_index.end()) throw ValidationError("unknown reference query contribution");
        candidates = query.mode == ReferenceQueryMode::TargetContribution
            ? &impl_->incoming_owner[found->second] : &impl_->outgoing_owner[found->second];
        break;
    }
    case ReferenceQueryMode::TargetAddress: {
        const auto found = impl_->incoming_address.find(query.begin.value);
        if (found != impl_->incoming_address.end()) candidates = &found->second;
        break;
    }
    case ReferenceQueryMode::TargetRange:
    case ReferenceQueryMode::SourceFieldsTouching:
        if (query.end > (std::uint64_t{1} << 32) || query.begin.value > query.end)
            throw ValidationError("invalid half-open reference query range");
        candidates = &impl_->reference_order;
        address_range = query.mode == ReferenceQueryMode::TargetRange;
        break;
    default: throw ValidationError("unknown reference query mode");
    }
    auto last = candidates->size();
    if (query.mode == ReferenceQueryMode::SourceFieldsTouching)
        std::tie(first, last) = impl_->touching_range(query.begin.value, query.end);
    auto matches = std::make_shared<std::vector<std::size_t>>();
    for (auto position = first; position < last; ++position) {
        const auto index = (*candidates)[position];
        const auto& ref = impl_->project.references[index];
        const auto& resolved = impl_->resolutions[index];
        if (address_range && (!resolved.intended || resolved.intended->value < query.begin.value
                              || resolved.intended->value >= query.end)) continue;
        if (query.state && ref.state != *query.state) continue;
        if (!query.source_module_id.empty()
            && (resolved.source_owner == no_index
                || impl_->project.contributions[resolved.source_owner].module_id != query.source_module_id)) continue;
        if (predicate && !predicate(ref)) continue;
        matches->push_back(index);
    }
    ListingQueryHandle result;
    result.generation_ = impl_->generation;
    result.kind_ = ListingQueryHandle::Kind::References;
    result.matches_ = std::move(matches);
    return result;
}

void Listing::check_query(const ListingQueryHandle& handle, ListingQueryHandle::Kind kind) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (!handle.matches_ || handle.generation_ != impl_->generation)
        throw ValidationError("stale listing query");
    if (handle.kind_ != kind) throw ValidationError("incorrect listing query kind");
}

std::size_t Listing::query_page_end(const ListingQueryHandle& handle, std::size_t offset, std::size_t limit) const
{
    if (!limit) throw ValidationError("listing query page limit must be positive");
    if (offset > handle.total()) throw ValidationError("listing query offset exceeds its total");
    return offset + std::min({limit, page_rows, handle.total() - offset});
}

ListingReferencePage Listing::reference_page(const ListingQueryHandle& handle, std::size_t offset, std::size_t limit) const
{
    check_query(handle, ListingQueryHandle::Kind::References);
    const auto end = query_page_end(handle, offset, limit);
    ListingReferencePage result;
    result.generation = handle.generation_;
    result.total = handle.total();
    result.offset = offset;
    result.entries.reserve(end - offset);
    for (auto i = offset; i < end; ++i) result.entries.push_back(impl_->reference_info((*handle.matches_)[i]));
    if (end < result.total) result.next_offset = end;
    return result;
}

std::optional<std::size_t> Listing::reference_position(const ListingQueryHandle& handle, std::string_view id) const
{
    check_query(handle, ListingQueryHandle::Kind::References);
    const auto found = impl_->reference_index.find(id);
    if (found == impl_->reference_index.end()) return {};
    const auto& sought = impl_->project.references[found->second];
    const auto position = std::lower_bound(handle.matches_->begin(), handle.matches_->end(), found->second,
        [&](auto index, auto) {
            const auto& candidate = impl_->project.references[index];
            return std::tie(candidate.source.value, candidate.id) < std::tie(sought.source.value, sought.id);
        });
    if (position == handle.matches_->end() || *position != found->second) return {};
    return static_cast<std::size_t>(position - handle.matches_->begin());
}

ListingQueryHandle Listing::query_owned_symbols(
    std::string_view contribution_id, const std::function<bool(const ProjectSymbol&)>& predicate) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->contribution_index.find(contribution_id);
    if (found == impl_->contribution_index.end()) throw ValidationError("unknown symbol query contribution");
    auto matches = std::make_shared<std::vector<std::size_t>>();
    for (const auto index : impl_->owned_symbols[found->second])
        if (!predicate || predicate(impl_->project.symbols[index])) matches->push_back(index);
    ListingQueryHandle result;
    result.generation_ = impl_->generation;
    result.kind_ = ListingQueryHandle::Kind::Symbols;
    result.matches_ = std::move(matches);
    return result;
}

ListingSymbolPage Listing::symbol_page(const ListingQueryHandle& handle, std::size_t offset, std::size_t limit) const
{
    check_query(handle, ListingQueryHandle::Kind::Symbols);
    const auto end = query_page_end(handle, offset, limit);
    ListingSymbolPage result;
    result.generation = handle.generation_;
    result.total = handle.total();
    result.offset = offset;
    result.entries.reserve(end - offset);
    for (auto i = offset; i < end; ++i) result.entries.push_back(impl_->project.symbols[(*handle.matches_)[i]]);
    if (end < result.total) result.next_offset = end;
    return result;
}

ListingQueryHandle Listing::query_owners(Rva address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    auto matches = std::make_shared<std::vector<std::size_t>>(
        impl_->intervals.query(address.value, std::uint64_t{address.value} + 1));
    std::ranges::sort(*matches, [&](auto a, auto b) {
        const auto& x = impl_->project.contributions[a]; const auto& y = impl_->project.contributions[b];
        return std::tie(x.rva.value, x.id) < std::tie(y.rva.value, y.id);
    });
    ListingQueryHandle result;
    result.generation_ = impl_->generation;
    result.kind_ = ListingQueryHandle::Kind::Contributions;
    result.matches_ = std::move(matches);
    return result;
}

ListingContributionPage Listing::contribution_page(const ListingQueryHandle& handle, std::size_t offset, std::size_t limit) const
{
    check_query(handle, ListingQueryHandle::Kind::Contributions);
    const auto end = query_page_end(handle, offset, limit);
    ListingContributionPage result;
    result.generation = handle.generation_;
    result.total = handle.total();
    result.offset = offset;
    result.entries.reserve(end - offset);
    for (auto i = offset; i < end; ++i) result.entries.push_back(impl_->project.contributions[(*handle.matches_)[i]]);
    if (end < result.total) result.next_offset = end;
    return result;
}

std::optional<ListingContributionInfo> Listing::contribution(std::string_view id) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto found = impl_->contribution_index.find(id);
    if (found == impl_->contribution_index.end()) return {};
    const auto index = found->second;
    const auto& c = impl_->project.contributions[index];
    ListingContributionInfo result;
    result.contribution = c;
    result.module = impl_->project.modules[impl_->module_index.at(c.module_id)];
    result.section = impl_->project.sections[impl_->section_index.at(c.section_id)];
    result.end = std::uint64_t{c.rva.value} + c.size;
    result.symbol_count = impl_->owned_symbols[index].size();
    const auto overlaps = impl_->intervals.query(c.rva.value, result.end);
    result.overlapping_contribution_count = overlaps.size() - (c.size ? 1 : 0);
    result.incoming = impl_->owner_reference_counts[index].incoming;
    result.outgoing = impl_->owner_reference_counts[index].outgoing;
    const auto [first, last] = impl_->touching_range(c.rva.value, result.end);
    const auto& begin_counts = impl_->reference_prefix[first];
    const auto& end_counts = impl_->reference_prefix[last];
    result.touching = {end_counts.relocations - begin_counts.relocations,
                       end_counts.no_target - begin_counts.no_target,
                       end_counts.struck_out - begin_counts.struck_out,
                       end_counts.undecided - begin_counts.undecided};
    result.image_attached = impl_->image != nullptr;
    const auto inside_end = std::min<std::uint64_t>(result.end, impl_->project.image.image_size);
    const auto inside_begin = std::min<std::uint64_t>(c.rva.value, impl_->project.image.image_size);
    result.outside_image_bytes = c.size - (inside_end - inside_begin);
    if (impl_->image) {
        auto address = inside_begin;
        while (address < inside_end) {
            const auto backing = impl_->backing(address);
            const auto end = std::min(inside_end, backing.end);
            const auto size = end - address;
            switch (backing.kind) {
            case ListingBacking::FileBytes:
                result.file_backed_bytes += size;
                if (address == c.rva.value)
                    result.file_offset = static_cast<std::uint32_t>(std::uint64_t{backing.raw} + address - backing.start);
                break;
            case ListingBacking::VirtualZeroFill: result.virtual_zero_fill_bytes += size; break;
            case ListingBacking::Unbacked: result.unbacked_bytes += size; break;
            case ListingBacking::NoImage: break;
            }
            address = end;
        }
    }
    return result;
}

std::optional<Contribution> Listing::contribution_starting_at(std::uint64_t address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (const auto* contribution = impl_->intervals.first_starting_at(address)) return *contribution;
    return {};
}

std::optional<Contribution> Listing::unique_contribution_at(Rva address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    const auto claims = impl_->intervals.claims(address.value);
    if (claims.count == 1) return *claims.owner;
    return {};
}

std::optional<Contribution> Listing::first_contribution_at(Rva address) const
{
    if (!impl_) throw ValidationError("listing needs reset after failed initialization");
    if (const auto* first = impl_->first_owners->first_at(address.value)) return *first;
    return {};
}

ListingStats Listing::stats() const noexcept
{
    if (!impl_) return {};
    auto result = impl_->counters;
    result.reference_summary_bytes = impl_->symbol_reference_counts.capacity() * sizeof(ListingSymbolReferenceCounts)
        + impl_->owner_reference_counts.capacity() * sizeof(Impl::OwnerReferenceCounts);
    result.record_position_bytes=impl_->project.modules.storage_bytes()+impl_->project.sections.storage_bytes()
        +impl_->project.contributions.storage_bytes()+impl_->project.symbols.storage_bytes()+impl_->project.references.storage_bytes();
    result.record_positions_prepared=impl_->project.modules.prepared_rows()+impl_->project.sections.prepared_rows()
        +impl_->project.contributions.prepared_rows()+impl_->project.symbols.prepared_rows()+impl_->project.references.prepared_rows();
    result.cached_bytes = impl_->cache->bytes() + impl_->navigation.size() * 64 + impl_->jobs.size() * 128;
    result.reused_derived_state = impl_->reused;
    result.retargeted_records = impl_->retargeted;
    result.updated_references = impl_->updated_references;
    result.appended_records = impl_->appended;
    result.removed_records = impl_->removed;
    for (const auto& [index, cached] : impl_->analyses) {
        (void)index;
        const auto& facts = cached.pending ? cached.pending->result() : cached.facts;
        result.cached_bytes += facts.executable.size() * (sizeof(DiscoverySpan) + 64)
            + facts.edges.size() * (sizeof(DiscoveryEdge) + 64) + facts.exits.size() * sizeof(DiscoveryExit);
        if (cached.pending) result.cached_bytes += cached.pending->instructions().size() * (sizeof(detail::InstructionFact) + 128);
        for (const auto& table : facts.tables) result.cached_bytes += sizeof(DiscoveryTable) + table.destinations.size() * sizeof(Rva);
    }
    return result;
}

} // namespace diffzilla
