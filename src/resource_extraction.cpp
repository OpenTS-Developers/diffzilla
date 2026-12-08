#include "diffzilla/resource_extraction.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <numeric>
#include <set>
#include <map>
namespace diffzilla
{
struct ResourceExtractionData {
    PeResourceLayout layout;
    ResourceHeaderDefaults defaults;
    ResourceExtractionOrder order;
    std::vector<ResourceOutputRecord> records;
    std::vector<ResourceExtractionSource> sources;
    bool unconstrained_starts = false;
    std::size_t retained = 4096;
    ResourceExtractionData(PeResourceLayout source, ResourceHeaderDefaults header, ResourceExtractionOrder basis)
        : layout(std::move(source)), defaults(header), order(basis)
    {
    }
};
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Resource extraction: ") + message);
}
struct Meter {
    const ResourceExtractionLimits& limits;
    const NativeTaskControl* control;
    std::size_t bytes = 4096, used = 0, payload = 0;
    void charge(std::size_t n)
    {
        if (n > limits.working_bytes - bytes)
            throw ExportLimitError("Resource extraction: working-memory limit exceeded");
        bytes += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - used)
            throw ExportLimitError("Resource extraction: work limit exceeded");
        used += n;
        detail::task_checkpoint(control);
    }
    void name(const PeResourceName& name)
    {
        if (!name.named) {
            need(name.id <= 65535 && name.text.empty(), "numeric identifier is not RES-representable");
            step();
            return;
        }
        need(name.id == 0, "named identifier contains a numeric value");
        if (name.text.size() > limits.name_units)
            throw ExportLimitError("Resource extraction: name-unit limit exceeded");
        step(name.text.size() + 1);
        need(name.text.empty() || name.text.front() != 0xffff, "name begins with the RES ordinal marker");
        need(std::find(name.text.begin(), name.text.end(), char16_t{}) == name.text.end(),
             "name contains a NUL that RES cannot encode");
        charge((name.text.size() + 1) * 12); // Copies, framed keys and vector/string growth.
    }
};
void number(std::string& out, std::uint32_t value)
{
    for (unsigned n = 0; n < 4; ++n)
        out += static_cast<char>((value >> (n * 8)) & 255);
}
void key_name(std::string& out, const PeResourceName& name)
{
    out += name.named ? 'N' : 'I';
    number(out, name.named ? static_cast<std::uint32_t>(name.text.size()) : name.id);
    if (name.named)
        for (const auto c : name.text) {
            out += static_cast<char>(c & 255);
            out += static_cast<char>(c >> 8);
        }
}
struct Region {
    std::uint64_t begin, end, file;
};
struct Capture {
    const PeImage& image;
    ResourceExtractionData& data;
    Meter& meter;
    std::vector<Region> regions;
    Capture(const PeImage& source, ResourceExtractionData& destination, Meter& work)
        : image(source), data(destination), meter(work)
    {
        meter.charge((image.sections().size() + 1) * sizeof(Region) * 2);
        regions.reserve(image.sections().size() + 1);
        regions.push_back({0, image.header_size(), 0});
        for (const auto& section : image.sections()) {
            meter.step();
            if (section.raw_size)
                regions.push_back({section.rva, std::uint64_t{section.rva} + section.raw_size, section.raw_offset});
        }
        std::sort(regions.begin(), regions.end(), [&](const auto& a, const auto& b) {
            meter.step();
            return a.begin < b.begin;
        });
    }
    template <class F> void parts(const PeResourceData& source, F use)
    {
        need(source.data_rva <= image.image_size() && source.size <= image.image_size() - source.data_rva,
             "declared payload is outside the source image");
        const auto end = std::uint64_t{source.data_rva} + source.size;
        for (auto at = std::uint64_t{source.data_rva}; at < end;) {
            meter.step();
            const auto next = std::upper_bound(regions.begin(), regions.end(), at, [&](auto value, const auto& r) {
                meter.step();
                return value < r.begin;
            });
            need(next != regions.begin() && at < std::prev(next)->end, "payload has uninitialized or missing backing");
            const auto& region = *std::prev(next);
            const auto stop = std::min(end, region.end), offset = region.file + at - region.begin;
            need(offset <= image.bytes().size() && stop - at <= image.bytes().size() - offset,
                 "The payload extends past the file bytes read");
            use(image.bytes().subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(stop - at)));
            at = stop;
        }
    }
    void add(const std::array<const PeResourceEntry*, 3>& path, bool ambiguous, bool explicit_choice)
    {
        meter.step();
        if (data.records.size() == meter.limits.records)
            throw ExportLimitError("Resource extraction: record limit exceeded");
        need(!ambiguous || explicit_choice, "More than one resource has this path. Select a route");
        need(path[0]->subdirectory && path[1]->subdirectory && !path[2]->subdirectory,
             "resource path is not a type/name/language leaf");
        meter.name(path[0]->name);
        meter.name(path[1]->name);
        need(!path[2]->name.named && path[2]->name.id <= 65535, "resource language is not a 16-bit numeric ID");
        need(path[2]->target < data.layout.data_entries().size(), "source data index is unavailable");
        const auto& source = data.layout.data_entries()[path[2]->target];
        if (source.size > meter.limits.payload_bytes - meter.payload)
            throw ExportLimitError("Resource extraction: payload-byte limit exceeded");
        meter.payload += source.size;
        meter.charge(source.size);
        meter.charge(4 * (sizeof(ResourceOutputRecord) + sizeof(ResourceExtractionSource)) + 512);
        parts(source, [](auto) {}); // Admit complete backing before allocating any payload.
        ResourceOutputRecord record;
        record.type = path[0]->name;
        record.name = path[1]->name;
        record.language = static_cast<std::uint16_t>(path[2]->name.id);
        record.data_version = data.defaults.data_version;
        record.version = data.defaults.version;
        record.characteristics = data.defaults.characteristics;
        record.memory_flags = data.defaults.memory_flags;
        ResourceExtractionSource origin;
        origin.route = {path[0]->offset, path[1]->offset, path[2]->offset};
        origin.data_index = path[2]->target;
        origin.rva = source.data_rva;
        origin.size = source.size;
        origin.codepage = source.codepage;
        origin.reserved = source.reserved;
        origin.ambiguous_path = ambiguous;
        for (const auto* entry : path)
            key_name(origin.key, entry->name);
        data.records.push_back(std::move(record));
        data.sources.push_back(std::move(origin));
    }
    void explicit_paths(std::span<const ResourceRoute> routes)
    {
        std::set<ResourceRoute> seen;
        for (const auto& route : routes) {
            meter.step(64);
            need(seen.insert(route).second, "the same resource route was selected more than once");
            std::array<const PeResourceEntry*, 3> path{};
            std::size_t directory = 0;
            bool ambiguous = false;
            for (std::size_t level = 0; level < 3; ++level) {
                need(directory < data.layout.directories().size(), "route directory is unavailable");
                const auto& node = data.layout.directories()[directory];
                const auto first = std::uint64_t{node.offset} + 16, offset = std::uint64_t{route[level]};
                need(offset >= first && (offset - first) % 8 == 0 && (offset - first) / 8 < node.entries.size(),
                     "route entry offset does not belong to its source directory");
                const auto& entry = node.entries[static_cast<std::size_t>((offset - first) / 8)];
                need(entry.offset == offset && entry.subdirectory == (level != 2),
                     "route is not a type/name/language leaf");
                path[level] = &entry;
                ambiguous |= entry.duplicate_key;
                directory = entry.target;
            }
            add(path, ambiguous, true);
        }
    }
    void all_paths()
    {
        std::array<const PeResourceEntry*, 3> path{};
        const auto visit = [&](auto&& self, std::size_t directory, std::size_t level, bool ambiguous) -> void {
            meter.step();
            need(directory < data.layout.directories().size(), "path directory is unavailable");
            for (const auto& entry : data.layout.directories()[directory].entries) {
                meter.step();
                path[level] = &entry;
                need(entry.subdirectory == (level != 2), "resource graph contains a nonstandard leaf depth");
                if (level != 2)
                    self(self, entry.target, level + 1, ambiguous || entry.duplicate_key);
                else
                    add(path, ambiguous || entry.duplicate_key, false);
            }
        };
        visit(visit, 0, 0, false);
    }
    void payloads()
    {
        for (std::size_t n = 0; n < data.records.size(); ++n) {
            meter.step();
            const auto& source = data.layout.data_entries()[data.sources[n].data_index];
            auto& record = data.records[n];
            record.payload.resize(source.size);
            detail::Sha256 hash;
            std::size_t at = 0;
            parts(source, [&](std::span<const std::byte> bytes) {
                for (std::size_t i = 0; i < bytes.size();) {
                    meter.step();
                    const auto count = std::min(std::size_t{65536}, bytes.size() - i);
                    const auto part = bytes.subspan(i, count);
                    std::copy(part.begin(), part.end(), record.payload.begin() + at);
                    hash.update(part);
                    i += count;
                    at += count;
                }
            });
            need(at == source.size, "The full resource payload could not be read");
            data.sources[n].payload_sha256 = hash.finish();
            need(!source.payload_sha256 || *source.payload_sha256 == data.sources[n].payload_sha256,
                 "The resource bytes differ from the source record");
        }
    }
};
} // namespace
void validate_resource_extraction_limits(const ResourceExtractionLimits& limits)
{
    need(limits.image_bytes >= 64 && limits.image_bytes <= 256ull * 1024 * 1024 &&
             limits.payload_bytes <= 256ull * 1024 * 1024 && limits.working_bytes >= 4096 &&
             limits.working_bytes <= 512ull * 1024 * 1024 && limits.records <= 1000000 && limits.name_units <= 65536 &&
             limits.sections <= 65535 && limits.work && limits.work <= 128000000,
         "invalid limits");
}
ResourceExtraction extract_pe_resources(const PeImage& image, const PeResourceLayout& public_layout,
                                        const ResourceHeaderDefaults& public_defaults,
                                        const ResourceExtractionSelection& public_selection,
                                        const ResourceExtractionLimits& public_limits,
                                        const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_resource_extraction_limits(limits);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    Meter meter{limits, control};
    const auto layout = public_layout;
    need(layout.sha256() == image.sha256() && layout.image_size() == image.image_size() &&
             layout.directory() == image.directory(static_cast<ImageDirectory>(2)),
         "image and resource observation identities disagree");
    need(layout.state() == PeResourceState::Complete || layout.state() == PeResourceState::NotPresent,
         "resource graph is incomplete or unavailable");
    need(public_selection.order == ResourceExtractionOrder::LookupTree ||
             public_selection.order == ResourceExtractionOrder::DeclaredRva ||
             public_selection.order == ResourceExtractionOrder::Explicit,
         "unknown extraction order");
    need(public_selection.order == ResourceExtractionOrder::Explicit || public_selection.paths.empty(),
         "Supply paths only when you choose the order");
    need((public_selection.order != ResourceExtractionOrder::Explicit && public_selection.header_overrides.empty() &&
          public_selection.image_sha256.empty()) ||
             public_selection.image_sha256 == layout.sha256(),
         "selection image identity is missing or disagrees with its source");
    if (image.bytes().size() > limits.image_bytes || image.sections().size() > limits.sections ||
        public_selection.paths.size() > limits.records || public_selection.header_overrides.size() > limits.records)
        throw ExportLimitError("Resource extraction: source/selection admission limit exceeded");
    meter.charge(layout.retained_bytes());
    meter.charge(public_selection.paths.size() * (sizeof(ResourceRoute) + 192));
    meter.charge(public_selection.header_overrides.size() * (sizeof(ResourceHeaderOverride) + 256));
    const auto selection = public_selection;
    auto data = std::make_shared<ResourceExtractionData>(layout, public_defaults, selection.order);
    Capture capture{image, *data, meter};
    if (selection.order == ResourceExtractionOrder::Explicit)
        capture.explicit_paths(selection.paths);
    else if (layout.state() != PeResourceState::NotPresent)
        capture.all_paths();

    std::vector<std::size_t> permutation(data->records.size());
    std::iota(permutation.begin(), permutation.end(), 0);
    std::sort(permutation.begin(), permutation.end(), [&](auto a, auto b) {
        meter.step();
        return data->sources[a].rva != data->sources[b].rva ? data->sources[a].rva < data->sources[b].rva : a < b;
    });
    for (std::size_t n = 0; n < permutation.size(); ++n) {
        const auto& source = data->sources[permutation[n]];
        data->unconstrained_starts |= source.size == 0;
        if (n && source.size) {
            const auto& previous = data->sources[permutation[n - 1]];
            data->unconstrained_starts |= previous.size && previous.rva == source.rva;
        }
    }
    if (selection.order == ResourceExtractionOrder::DeclaredRva) {
        std::vector<ResourceOutputRecord> records;
        std::vector<ResourceExtractionSource> sources;
        records.reserve(permutation.size());
        sources.reserve(permutation.size());
        for (const auto n : permutation) {
            meter.step();
            records.push_back(std::move(data->records[n]));
            sources.push_back(std::move(data->sources[n]));
        }
        data->records.swap(records);
        data->sources.swap(sources);
    }
    if (!selection.header_overrides.empty()) {
        std::map<ResourceRoute, ResourceHeaderDefaults> edits;
        for (const auto& edit : selection.header_overrides) {
            meter.step(64);
            need(edits.emplace(edit.route, edit.headers).second,
                 "the same header override route occurs more than once");
        }
        for (std::size_t n = 0; n < data->sources.size(); ++n) {
            meter.step(64);
            const auto found = edits.find(data->sources[n].route);
            if (found == edits.end())
                continue;
            auto& record = data->records[n];
            record.data_version = found->second.data_version;
            record.version = found->second.version;
            record.characteristics = found->second.characteristics;
            record.memory_flags = found->second.memory_flags;
            data->sources[n].header_override = true;
            edits.erase(found);
        }
        need(edits.empty(), "header override route is not part of the selected records");
    }
    capture.payloads();
    data->retained = meter.bytes;
    // All image reads are complete. An observer may now replace every public input.
    detail::task_progress(control, "resource-extraction-owned", data->records.size(), data->records.size());
    return ResourceExtraction(std::move(data));
}
const PeResourceLayout& ResourceExtraction::source_layout() const noexcept { return data_->layout; }
const ResourceHeaderDefaults& ResourceExtraction::header_defaults() const noexcept { return data_->defaults; }
ResourceExtractionOrder ResourceExtraction::order() const noexcept { return data_->order; }
std::span<const ResourceOutputRecord> ResourceExtraction::records() const noexcept { return data_->records; }
std::span<const ResourceExtractionSource> ResourceExtraction::sources() const noexcept { return data_->sources; }
bool ResourceExtraction::has_empty_or_tied_starts() const noexcept { return data_->unconstrained_starts; }
std::size_t ResourceExtraction::retained_bytes() const noexcept { return data_->retained; }
} // namespace diffzilla
