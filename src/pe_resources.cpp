#include "diffzilla/pe_resources.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla
{
struct PeResourceLayoutData {
    std::string hash, problem;
    std::uint32_t image_size = 0;
    DataDirectory directory;
    PeResourceState state = PeResourceState::NotPresent;
    std::optional<std::uint32_t> problem_rva;
    PeResourceLimits limits;
    std::vector<PeResourceDirectory> directories;
    std::vector<PeResourceData> data;
    std::optional<PeResourceStatistics> statistics;
    std::size_t retained = 16384;
};
namespace
{
struct Refusal {
    PeResourceState state;
    const char* problem;
    std::optional<std::uint32_t> rva;
};
[[noreturn]] void refuse(PeResourceState s, const char* p, std::optional<std::uint32_t> at = {})
{
    throw Refusal{s, p, at};
}
struct Budget {
    const PeResourceLimits& limits;
    const NativeTaskControl* control;
    std::size_t bytes = 16384, work = 0, entries = 0, payload = 0;
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - bytes)
            refuse(PeResourceState::Limited, "Resource retention limit reached");
        bytes += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - work)
            refuse(PeResourceState::Limited, "Resource inspection work limit reached");
        const auto before = work;
        work += n;
        if ((before >> 10) != (work >> 10))
            detail::task_checkpoint(control);
    }
};
struct Range {
    std::uint64_t begin, end;
};
struct Region {
    std::uint64_t begin, end, initialized, file;
};
struct Coverage {
    std::uint64_t initialized = 0, reserved = 0, unmapped = 0;
};
class Reader
{
    const PeImage& image_;
    Budget& budget_;
    DataDirectory directory_;
    std::vector<Region> regions_;

  public:
    Reader(const PeImage& image, Budget& budget, DataDirectory directory)
        : image_(image), budget_(budget), directory_(directory)
    {
        budget.charge((image.sections().size() + 1) * 4 * sizeof(Region));
        regions_.reserve(image.sections().size() + 1);
        regions_.push_back({0, image.header_size(), image.header_size(), 0});
        for (const auto& s : image.sections())
            if (const auto n = std::max(s.raw_size, s.virtual_size))
                regions_.push_back({s.rva, std::uint64_t{s.rva} + n, std::uint64_t{s.rva} + s.raw_size, s.raw_offset});
        std::ranges::sort(regions_, {}, &Region::begin);
    }
    std::uint32_t rva(std::uint64_t offset, std::uint64_t size = 0) const
    {
        if (offset > directory_.size || size > directory_.size - offset)
            refuse(PeResourceState::Malformed, "Resource metadata exceeds its declared directory", directory_.rva);
        return static_cast<std::uint32_t>(std::uint64_t{directory_.rva} + offset);
    }
    template <class F> void parts(std::uint64_t at, std::uint64_t size, F use)
    {
        const auto end = at + size;
        while (at < end) {
            budget_.step();
            const auto next = std::ranges::upper_bound(regions_, at, {}, &Region::begin);
            if (next != regions_.begin() && at < std::prev(next)->end) {
                const auto& region = *std::prev(next);
                const bool initialized = at < region.initialized;
                const auto stop = std::min(end, initialized ? region.initialized : region.end);
                const auto n = static_cast<std::size_t>(stop - at);
                const auto bytes =
                    initialized ? image_.bytes().subspan(static_cast<std::size_t>(region.file + at - region.begin), n)
                                : std::span<const std::byte>{};
                use(bytes, n, initialized ? 0 : 1);
                at = stop;
            } else {
                const auto stop = next == regions_.end() ? end : std::min(end, next->begin);
                use(std::span<const std::byte>{}, static_cast<std::size_t>(stop - at), 2);
                at = stop;
            }
        }
    }
    std::uint32_t value(std::uint32_t offset, unsigned width = 4)
    {
        const auto at = rva(offset, width);
        std::uint32_t out = 0;
        unsigned done = 0;
        parts(at, width, [&](auto bytes, std::size_t, unsigned kind) {
            if (kind)
                refuse(PeResourceState::MissingBacking, "Resource metadata has no initialized backing", at);
            for (auto b : bytes)
                out |= std::to_integer<std::uint32_t>(b) << (8 * done++);
        });
        return out;
    }
    std::u16string name(std::uint32_t offset, std::vector<Range>& records)
    {
        const auto count = value(offset, 2);
        if (count > budget_.limits.name_units)
            refuse(PeResourceState::Limited, "Resource name unit limit reached", rva(offset));
        const auto at = rva(offset, 2ull + 2ull * count);
        budget_.charge(128 + 8ull * count);
        records.push_back({at, std::uint64_t{at} + 2 + 2ull * count});
        std::u16string out(count, u'\0');
        for (std::size_t n = 0; n < count; ++n) {
            budget_.step();
            out[n] = static_cast<char16_t>(value(static_cast<std::uint32_t>(offset + 2 + 2 * n), 2));
        }
        return out;
    }
    Coverage coverage(std::uint32_t at, std::uint32_t size)
    {
        Coverage out;
        parts(at, size, [&](auto, std::size_t n, unsigned kind) {
            if (!kind)
                out.initialized += n;
            else if (kind == 1)
                out.reserved += n;
            else
                out.unmapped += n;
        });
        return out;
    }
    std::string hash(std::uint32_t at, std::uint32_t size)
    {
        detail::Sha256 hash;
        parts(at, size, [&](auto bytes, std::size_t, unsigned kind) {
            if (kind)
                refuse(PeResourceState::MissingBacking, "Resource payload lost initialized backing", at);
            for (std::size_t done = 0; done < bytes.size();) {
                detail::task_checkpoint(budget_.control);
                const auto n = std::min<std::size_t>(65536, bytes.size() - done);
                hash.update(bytes.subspan(done, n));
                done += n;
            }
        });
        return hash.finish();
    }
};
int compare_name(const PeResourceName& a, const PeResourceName& b, Budget& budget)
{
    budget.step();
    if (a.named != b.named)
        return a.named ? -1 : 1;
    if (!a.named)
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    budget.step(std::min(a.text.size(), b.text.size()) + 1);
    return a.text.compare(b.text);
}
std::vector<Range> merged(std::vector<Range> ranges, Budget& budget, bool* overlap = nullptr,
                          std::uint64_t* overlapping = nullptr)
{
    std::sort(ranges.begin(), ranges.end(), [&](auto a, auto b) {
        budget.step();
        return std::tie(a.begin, a.end) < std::tie(b.begin, b.end);
    });
    std::size_t write = 0;
    for (auto r : ranges) {
        budget.step();
        if (write && r.begin <= ranges[write - 1].end) {
            if (r.begin < ranges[write - 1].end) {
                if (overlap)
                    *overlap = true;
                if (overlapping)
                    ++*overlapping;
            }
            ranges[write - 1].end = std::max(ranges[write - 1].end, r.end);
        } else
            ranges[write++] = r;
    }
    ranges.resize(write);
    return ranges;
}
struct Tree {
    PeResourceLayoutData& out;
    Reader& reader;
    Budget& budget;
    std::map<std::uint32_t, std::pair<std::size_t, bool>> directories;
    std::map<std::uint32_t, std::size_t> data;
    std::vector<Range> records;
    std::vector<std::size_t> heights;
    std::uint64_t dir_edges = 0, data_edges = 0;
    Tree(PeResourceLayoutData& value, Reader& input, Budget& bounds) : out(value), reader(input), budget(bounds) {}
    std::size_t leaf(std::uint32_t offset)
    {
        budget.step();
        if (auto at = data.find(offset); at != data.end())
            return at->second;
        if (data.size() == budget.limits.data_entries)
            refuse(PeResourceState::Limited, "Resource data-entry limit reached", reader.rva(offset));
        const auto at = reader.rva(offset, 16);
        budget.charge(1024);
        PeResourceData entry;
        entry.offset = offset;
        entry.aligned = !(offset & 3);
        entry.data_rva = reader.value(offset);
        entry.size = reader.value(offset + 4);
        entry.codepage = reader.value(offset + 8);
        entry.reserved = reader.value(offset + 12);
        const auto index = out.data.size();
        out.data.push_back(std::move(entry));
        data.emplace(offset, index);
        records.push_back({at, std::uint64_t{at} + 16});
        return index;
    }
    std::size_t visit(std::uint32_t offset, std::size_t depth)
    {
        budget.step();
        if (depth > budget.limits.depth)
            refuse(PeResourceState::Limited, "Resource directory depth limit reached", reader.rva(offset));
        if (auto at = directories.find(offset); at != directories.end()) {
            if (at->second.second)
                refuse(PeResourceState::Malformed, "Cyclic resource directory graph", reader.rva(offset));
            if (depth - 1 + heights[at->second.first] > budget.limits.depth)
                refuse(PeResourceState::Limited, "Resource logical directory depth limit reached", reader.rva(offset));
            return at->second.first;
        }
        if (directories.size() == budget.limits.directories)
            refuse(PeResourceState::Limited, "Resource directory limit reached", reader.rva(offset));
        const auto at = reader.rva(offset, 16);
        budget.charge(1024);
        PeResourceDirectory node;
        node.offset = offset;
        node.aligned = !(offset & 3);
        node.characteristics = reader.value(offset);
        node.timestamp = reader.value(offset + 4);
        node.major = static_cast<std::uint16_t>(reader.value(offset + 8, 2));
        node.minor = static_cast<std::uint16_t>(reader.value(offset + 10, 2));
        node.named_count = static_cast<std::uint16_t>(reader.value(offset + 12, 2));
        node.id_count = static_cast<std::uint16_t>(reader.value(offset + 14, 2));
        const auto count = std::size_t{node.named_count} + node.id_count;
        reader.rva(offset, 16 + 8ull * count);
        if (count > budget.limits.entries - budget.entries)
            refuse(PeResourceState::Limited, "Resource entry limit reached", at);
        budget.entries += count;
        budget.charge(count * 256);
        node.entries.reserve(count);
        records.push_back({at, std::uint64_t{at} + 16 + 8ull * count});
        for (std::size_t n = 0; n < count; ++n) {
            budget.step();
            PeResourceEntry entry;
            entry.offset = static_cast<std::uint32_t>(offset + 16 + 8 * n);
            entry.raw_name = reader.value(entry.offset);
            entry.raw_target = reader.value(entry.offset + 4);
            entry.name.named = bool(entry.raw_name & 0x80000000u);
            if (entry.name.named != (n < node.named_count))
                refuse(PeResourceState::Malformed, "Resource name/ID partition disagrees", reader.rva(entry.offset));
            if (entry.name.named)
                entry.name.text = reader.name(entry.raw_name & 0x7fffffffu, records);
            else
                entry.name.id = entry.raw_name;
            entry.subdirectory = bool(entry.raw_target & 0x80000000u);
            if (n && compare_name(node.entries.back().name, entry.name, budget) > 0)
                node.entries_sorted = false;
            node.entries.push_back(std::move(entry));
        }
        const auto less = [&](const PeResourceName* a, const PeResourceName* b) {
            return compare_name(*a, *b, budget) < 0;
        };
        std::map<const PeResourceName*, std::size_t, decltype(less)> names(less);
        for (std::size_t n = 0; n < node.entries.size(); ++n) {
            const auto [found, inserted] = names.emplace(&node.entries[n].name, n);
            if (!inserted) {
                ++node.duplicate_keys;
                node.entries[n].duplicate_key = true;
                node.entries[found->second].duplicate_key = true;
            }
        }
        const auto index = out.directories.size();
        out.directories.push_back(std::move(node));
        directories.emplace(offset, std::pair{index, true});
        heights.push_back(1);
        detail::task_progress(budget.control, "pe-resource-directories", index);
        for (std::size_t n = 0; n < count; ++n) {
            const auto raw = out.directories[index].entries[n].raw_target;
            const bool directory = bool(raw & 0x80000000u);
            if (directory)
                ++dir_edges;
            else
                ++data_edges;
            const auto target = directory ? visit(raw & 0x7fffffffu, depth + 1) : leaf(raw);
            out.directories[index].entries[n].target = target;
            if (directory)
                heights[index] = std::max(heights[index], 1 + heights[target]);
        }
        directories.at(offset).second = false;
        return index;
    }
    void payloads()
    {
        PeResourceStatistics stats;
        stats.directories = out.directories.size();
        stats.entries = budget.entries;
        stats.data_entries = out.data.size();
        stats.directory_alias_references = dir_edges + 1 - stats.directories;
        stats.data_alias_references = data_edges - stats.data_entries;
        for (const auto& node : out.directories) {
            budget.step();
            stats.alignment_valid &= node.aligned;
            stats.entry_order_valid &= node.entries_sorted;
            stats.duplicate_entry_keys += node.duplicate_keys;
            for (const auto& entry : node.entries)
                if (entry.name.named)
                    stats.alignment_valid &= !(entry.raw_name & 1);
        }
        auto metadata = merged(std::move(records), budget, &stats.metadata_storage_overlaps);
        std::vector<Range> payload_ranges;
        payload_ranges.reserve(out.data.size());
        using Key = std::pair<std::uint32_t, std::uint32_t>;
        struct Observed {
            PeResourceState state;
            std::optional<std::string> hash;
            std::optional<Coverage> coverage;
            std::string problem;
        };
        std::map<Key, Observed> cache;
        for (auto& entry : out.data) {
            budget.step();
            stats.alignment_valid &= entry.aligned;
            stats.data_entry_payload_bytes += entry.size;
            if (entry.data_rva > out.image_size || entry.size > std::uint64_t{out.image_size} - entry.data_rva) {
                entry.payload_state = PeResourceState::Malformed;
                entry.problem = "Resource payload leaves SizeOfImage";
                ++stats.invalid_payloads;
                ++stats.unknown_payloads;
                continue;
            }
            const Key key{entry.data_rva, entry.size};
            if (entry.size)
                payload_ranges.push_back({entry.data_rva, std::uint64_t{entry.data_rva} + entry.size});
            auto known = cache.find(key);
            if (known != cache.end() && entry.size)
                ++stats.exact_payload_aliases;
            if (known == cache.end()) {
                budget.charge(512);
                Observed observed{PeResourceState::Complete, {}, {}, {}};
                if (entry.size > budget.limits.payload_bytes - budget.payload) {
                    observed.state = PeResourceState::Limited;
                    observed.problem = "Resource payload inspection byte limit reached";
                } else {
                    budget.payload += entry.size;
                    observed.coverage = reader.coverage(entry.data_rva, entry.size);
                    if (observed.coverage->reserved || observed.coverage->unmapped) {
                        observed.state = PeResourceState::MissingBacking;
                        observed.problem = "Resource payload has unavailable file bytes";
                    } else {
                        observed.hash = reader.hash(entry.data_rva, entry.size);
                        stats.hashed_bytes += entry.size;
                    }
                }
                known = cache.emplace(key, std::move(observed)).first;
            }
            const auto& observed = known->second;
            entry.payload_state = observed.state;
            entry.payload_sha256 = observed.hash;
            entry.problem = observed.problem;
            if (observed.coverage) {
                entry.initialized_bytes = observed.coverage->initialized;
                entry.reserved_bytes = observed.coverage->reserved;
                entry.unmapped_bytes = observed.coverage->unmapped;
            }
            if (entry.payload_state == PeResourceState::Complete)
                ++stats.complete_payloads;
            else
                ++stats.unknown_payloads;
            if (entry.size) {
                const auto at = std::lower_bound(metadata.begin(), metadata.end(), std::uint64_t{entry.data_rva},
                                                 [&](auto range, auto value) {
                                                     budget.step();
                                                     return range.end <= value;
                                                 });
                if (at != metadata.end() && at->begin < std::uint64_t{entry.data_rva} + entry.size)
                    ++stats.payload_metadata_overlaps;
            }
        }
        auto storage = merged(std::move(payload_ranges), budget, nullptr, &stats.overlapping_payloads);
        for (const auto& range : storage) {
            budget.step();
            stats.distinct_payload_rva_bytes += range.end - range.begin;
            const auto coverage = reader.coverage(static_cast<std::uint32_t>(range.begin),
                                                  static_cast<std::uint32_t>(range.end - range.begin));
            stats.initialized_payload_bytes += coverage.initialized;
            stats.reserved_payload_bytes += coverage.reserved;
            stats.unmapped_payload_bytes += coverage.unmapped;
        }
        stats.payload_work_bytes = budget.payload;
        out.statistics = stats;
    }
};
} // namespace
void validate_pe_resource_limits(const PeResourceLimits& l)
{
    if (!l.input_bytes || l.input_bytes > 512ull * 1024 * 1024 || l.retained_bytes < 16384 ||
        l.retained_bytes > 128ull * 1024 * 1024 || !l.sections || l.sections > 65535 || !l.directories ||
        l.directories > 65536 || !l.entries || l.entries > 1000000 || !l.data_entries || l.data_entries > 1000000 ||
        l.name_units > 65535 || !l.depth || l.depth > 128 || !l.work || l.work > 64000000 ||
        l.payload_bytes > 1024ull * 1024 * 1024)
        throw ValidationError("Invalid PE resource inspection limits");
}
std::string_view pe_resource_state_name(PeResourceState state) noexcept
{
    switch (state) {
    case PeResourceState::NotPresent:
        return "not-present";
    case PeResourceState::Complete:
        return "complete";
    case PeResourceState::Malformed:
        return "malformed";
    case PeResourceState::MissingBacking:
        return "missing-backing";
    case PeResourceState::Limited:
        return "limited";
    }
    return "invalid";
}
const std::string& PeResourceLayout::sha256() const noexcept { return data_->hash; }
std::uint32_t PeResourceLayout::image_size() const noexcept { return data_->image_size; }
DataDirectory PeResourceLayout::directory() const noexcept { return data_->directory; }
PeResourceState PeResourceLayout::state() const noexcept { return data_->state; }
const std::string& PeResourceLayout::problem() const noexcept { return data_->problem; }
std::optional<std::uint32_t> PeResourceLayout::problem_rva() const noexcept { return data_->problem_rva; }
std::span<const PeResourceDirectory> PeResourceLayout::directories() const noexcept { return data_->directories; }
std::span<const PeResourceData> PeResourceLayout::data_entries() const noexcept { return data_->data; }
const std::optional<PeResourceStatistics>& PeResourceLayout::statistics() const noexcept { return data_->statistics; }
const PeResourceLimits& PeResourceLayout::limits() const noexcept { return data_->limits; }
std::size_t PeResourceLayout::retained_bytes() const noexcept { return data_->retained; }
PeResourceLayout inspect_pe_resources(const PeImage& public_image, const PeResourceLimits& public_limits,
                                      const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_pe_resource_limits(limits);
    if (public_image.bytes().size() > limits.input_bytes || public_image.sections().size() > limits.sections)
        throw ExportLimitError("PE resource input limit exceeded");
    NativeTaskControl owned;
    if (public_control) {
        owned.stop_token = public_control->stop_token;
        owned.progress = public_control->progress;
    }
    const auto* control = &owned;
    auto out = std::make_shared<PeResourceLayoutData>();
    out->hash = public_image.sha256();
    out->image_size = public_image.image_size();
    out->limits = limits;
    out->directory = public_image.directory(static_cast<ImageDirectory>(2));
    const std::optional<PeImage> image =
        out->directory.rva || out->directory.size ? std::optional(public_image) : std::nullopt;
    detail::task_progress(control, "pe-resource-image-owned", 0, 1);
    if (!out->directory.rva && !out->directory.size) {
        out->statistics = PeResourceStatistics{};
        detail::task_progress(control, "pe-resource-captured", 1, 1);
        return PeResourceLayout(std::move(out));
    }
    Budget budget{limits, control};
    try {
        if (!out->directory.rva || !out->directory.size ||
            std::uint64_t{out->directory.rva} + out->directory.size > out->image_size)
            refuse(PeResourceState::Malformed, "Resource directory address/size is inconsistent", out->directory.rva);
        Reader reader(*image, budget, out->directory);
        Tree tree{*out, reader, budget};
        tree.visit(0, 1);
        tree.payloads();
        out->state = PeResourceState::Complete;
        out->retained = budget.bytes;
    } catch (const Refusal& error) {
        // Clear capacities, not just sizes: no partial graph or uncharged buffers.
        std::vector<PeResourceDirectory>{}.swap(out->directories);
        std::vector<PeResourceData>{}.swap(out->data);
        out->statistics.reset();
        out->state = error.state;
        out->problem = error.problem;
        out->problem_rva = error.rva;
    }
    detail::task_progress(control, "pe-resource-captured", 1, 1);
    return PeResourceLayout(std::move(out));
}
} // namespace diffzilla
