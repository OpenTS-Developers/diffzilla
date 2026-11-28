#include "diffzilla/post_link.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <set>

namespace diffzilla
{
struct PhysicalPatch {
    std::uint64_t begin, end, patch_offset;
    std::size_t record;
};
struct PostLinkRegion {
    std::uint64_t begin, end, file;
};
struct PostLinkPatchData {
    std::string image_sha256, sha256;
    std::vector<PostLinkPatchInfo> records;
    std::vector<std::optional<std::vector<std::byte>>> preimages;
    std::vector<PhysicalPatch> physical;
    std::vector<PostLinkRegion> mapped;
    std::size_t retained = 4096;
};
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Post-link patches: ") + message);
}
struct Meter {
    PostLinkLimits limits;
    const NativeTaskControl* control;
    std::size_t bytes = 4096, work = 0;
    void charge(std::size_t n)
    {
        if (n > limits.working_bytes - bytes)
            throw ExportLimitError("Post-link patches: working-memory limit exceeded");
        bytes += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - work)
            throw ExportLimitError("Post-link patches: work limit exceeded");
        work += n;
        detail::task_checkpoint(control);
    }
};
// Strict UTF-8, no surrogates/overlong encodings; stable IDs disallow controls.
bool text(std::string_view value, bool note)
{
    if (value.empty())
        return false;
    for (std::size_t i = 0; i < value.size();) {
        const auto first = static_cast<unsigned char>(value[i++]);
        if (first < 128) {
            if ((first < 32 && !(note && (first == 10 || first == 9))) || first == 127)
                return false;
            continue;
        }
        unsigned more = 0;
        std::uint32_t point = 0, minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            more = 1;
            point = first & 31;
            minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            more = 2;
            point = first & 15;
            minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            more = 3;
            point = first & 7;
            minimum = 0x10000;
        } else
            return false;
        if (more > value.size() - i)
            return false;
        while (more--) {
            const auto c = static_cast<unsigned char>(value[i++]);
            if ((c & 0xc0) != 0x80)
                return false;
            point = (point << 6) | (c & 63);
        }
        if (point < minimum || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff))
            return false;
    }
    return true;
}
void hash_number(detail::Sha256& hash, std::uint64_t value)
{
    std::byte bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<std::byte>(value >> (i * 8));
    hash.update(bytes);
}
void hash_text(detail::Sha256& hash, std::string_view value)
{
    hash_number(hash, value.size());
    hash.update(value);
}
void hash_bytes(detail::Sha256& hash, std::span<const std::byte> value, Meter& meter)
{
    while (!value.empty()) {
        meter.step();
        const auto count = std::min<std::size_t>(65536, value.size());
        hash.update(value.first(count));
        value = value.subspan(count);
    }
}
using Region = PostLinkRegion;
std::vector<Region> regions(const PeImage& image, Meter& meter)
{
    meter.charge((image.sections().size() + 1) * sizeof(Region) * 2);
    std::vector<Region> result;
    result.reserve(image.sections().size() + 1);
    result.push_back({0, image.header_size(), 0});
    for (const auto& section : image.sections()) {
        meter.step();
        if (section.raw_size)
            result.push_back({section.rva, std::uint64_t{section.rva} + section.raw_size, section.raw_offset});
    }
    std::sort(result.begin(), result.end(), [&](const auto& a, const auto& b) {
        meter.step();
        return a.begin < b.begin;
    });
    return result;
}
std::vector<PostLinkPart> backing(const PeImage& image, const std::vector<Region>& mapped, PostLinkLocation location,
                                  std::uint64_t offset, std::uint64_t size, Meter& meter, std::size_t& total_parts)
{
    need(location == PostLinkLocation::File || location == PostLinkLocation::Rva, "unknown coordinate domain");
    const auto bound = location == PostLinkLocation::File ? image.bytes().size() : image.image_size();
    need(offset <= bound && size <= bound - offset, "range is outside its coordinate domain");
    std::vector<PostLinkPart> result;
    const auto add = [&](std::uint64_t file, std::uint64_t logical, std::uint64_t count) {
        meter.step();
        if (total_parts == meter.limits.parts)
            throw ExportLimitError("Post-link patches: backing-part limit exceeded");
        ++total_parts;
        meter.charge(sizeof(PostLinkPart) * 4 + sizeof(PhysicalPatch) * 2);
        need(file <= image.bytes().size() && count <= image.bytes().size() - file, "backing exceeds file bytes");
        result.push_back({file, logical, count});
    };
    if (location == PostLinkLocation::File) {
        if (size)
            add(offset, 0, size);
    } else {
        const auto end = offset + size;
        for (auto at = offset; at < end;) {
            meter.step();
            const auto next = std::upper_bound(mapped.begin(), mapped.end(), at, [&](auto value, const auto& region) {
                meter.step();
                return value < region.begin;
            });
            need(next != mapped.begin() && at < std::prev(next)->end, "range has missing or uninitialized backing");
            const auto& region = *std::prev(next);
            const auto count = std::min(end, region.end) - at;
            add(region.file + at - region.begin, at - offset, count);
            at += count;
        }
    }
    return result;
}
NativeTaskControl observer(const NativeTaskControl* source)
{
    detail::task_checkpoint(source);
    NativeTaskControl result;
    if (source) {
        result.stop_token = source->stop_token;
        result.progress = source->progress;
    }
    return result;
}
void admit_image(const PeImage& image, Meter& meter)
{
    if (image.bytes().size() > meter.limits.image_bytes || image.sections().size() > meter.limits.sections)
        throw ExportLimitError("Post-link patches: image/section limit exceeded");
}
} // namespace
void validate_post_link_limits(const PostLinkLimits& limits)
{
    constexpr auto mib = std::size_t{1024 * 1024};
    need(limits.image_bytes >= 64 && limits.image_bytes <= 256 * mib && limits.preimage_bytes <= 256 * mib &&
             limits.read_bytes <= 256 * mib && limits.working_bytes >= 4096 && limits.working_bytes <= 512 * mib &&
             limits.patches <= 1000000 && limits.sections <= 65535 && limits.parts <= 2000000 && limits.work &&
             limits.work <= 128000000,
         "invalid limits");
}
PostLinkPatchSet capture_post_link_patches(const PeImage& image, std::string_view pin,
                                           std::span<const PostLinkPatch> patches, const PostLinkLimits& public_limits,
                                           const NativeTaskControl* public_control)
{
    auto control = observer(public_control);
    const auto limits = public_limits;
    validate_post_link_limits(limits);
    Meter meter{limits, &control};
    admit_image(image, meter);
    need(pin.size() == 64 && pin == image.sha256(), "missing or mismatched source image pin");
    if (patches.size() > limits.patches)
        throw ExportLimitError("Post-link patches: record limit exceeded");
    meter.charge(patches.size() * (sizeof(PostLinkPatchInfo) * 3 + 512));
    std::size_t payload = 0;
    // Admit all supplied metadata/payload lengths before copying any preimages.
    for (const auto& patch : patches) {
        meter.step();
        need(patch.id.size() <= 256 && text(patch.id, false) && !patch.id.starts_with("anchor:"), "invalid stable ID");
        need(patch.note.size() <= 4096 && text(patch.note, true), "missing or invalid UTF-8 note");
        need(patch.size != 0, "empty patch range");
        meter.charge((patch.id.size() + patch.note.size()) * 4);
        if (patch.preimage) {
            need(patch.preimage->size() == patch.size, "preimage length differs from patch range");
            if (patch.preimage->size() > limits.preimage_bytes - payload)
                throw ExportLimitError("Post-link patches: preimage-byte limit exceeded");
            payload += patch.preimage->size();
            meter.charge(patch.preimage->size());
        }
    }
    auto mapped = regions(image, meter);
    auto data = std::make_shared<PostLinkPatchData>();
    data->image_sha256 = image.sha256();
    data->records.reserve(patches.size());
    data->preimages.reserve(patches.size());
    const auto compare_id = [&](std::string_view a, std::string_view b) {
        meter.step();
        return a < b;
    };
    std::set<std::string_view, decltype(compare_id)> ids(compare_id);
    std::size_t total_parts = 0;
    // Admit geometry and physical overlap before copying potentially large payloads.
    for (const auto& patch : patches) {
        meter.step();
        need(ids.insert(patch.id).second, "duplicate stable ID");
        auto parts = backing(image, mapped, patch.location, patch.offset, patch.size, meter, total_parts);
        for (const auto& part : parts)
            data->physical.push_back(
                {part.file_offset, part.file_offset + part.size, part.patch_offset, data->records.size()});
        data->records.push_back(
            {patch.id, patch.location, patch.offset, patch.size, patch.note, {}, {}, std::move(parts)});
    }
    std::sort(data->physical.begin(), data->physical.end(), [&](const auto& a, const auto& b) {
        meter.step();
        return a.begin < b.begin;
    });
    for (std::size_t i = 1; i < data->physical.size(); ++i) {
        meter.step();
        need(data->physical[i - 1].end <= data->physical[i].begin, "physical patch ranges overlap");
    }
    detail::Sha256 identity;
    hash_text(identity, "diffzilla.post-link-patches.v1");
    hash_text(identity, data->image_sha256);
    hash_number(identity, patches.size());
    for (std::size_t i = 0; i < patches.size(); ++i) {
        meter.step();
        auto& info = data->records[i];
        detail::Sha256 observed;
        for (const auto& part : info.backing)
            hash_bytes(
                observed,
                image.bytes().subspan(static_cast<std::size_t>(part.file_offset), static_cast<std::size_t>(part.size)),
                meter);
        info.observed_sha256 = observed.finish();
        data->preimages.emplace_back();
        if (patches[i].preimage) {
            auto& owned = data->preimages.back().emplace(patches[i].preimage->size());
            for (std::size_t at = 0; at < owned.size();) {
                meter.step();
                const auto count = std::min<std::size_t>(65536, owned.size() - at);
                std::copy_n(patches[i].preimage->begin() + at, count, owned.begin() + at);
                at += count;
            }
            detail::Sha256 preimage;
            hash_bytes(preimage, owned, meter);
            info.preimage_sha256 = preimage.finish();
        }
        hash_text(identity, info.id);
        hash_number(identity, static_cast<unsigned>(info.location));
        hash_number(identity, info.offset);
        hash_number(identity, info.size);
        hash_text(identity, info.note);
        hash_text(identity, info.observed_sha256);
        hash_number(identity, info.preimage_sha256.has_value());
        if (info.preimage_sha256)
            hash_text(identity, *info.preimage_sha256);
    }
    data->mapped = std::move(mapped);
    data->sha256 = identity.finish();
    data->retained = meter.bytes;
    detail::task_progress(&control, "post-link-patches-owned", data->records.size(), data->records.size());
    return PostLinkPatchSet(std::move(data));
}
namespace
{
PostLinkRange range(const PeImage& image, const PostLinkPatchData& data, PostLinkLocation location,
                    std::uint64_t offset, std::uint64_t size, Meter& meter)
{
    admit_image(image, meter);
    need(data.image_sha256 == image.sha256(), "patch set belongs to a different image");
    if (size > meter.limits.read_bytes || data.records.size() > meter.limits.patches ||
        data.physical.size() > meter.limits.parts)
        throw ExportLimitError("Post-link patches: read/record/part limit exceeded");
    meter.charge(data.retained);
    PostLinkRange result{data.image_sha256, data.sha256, location, offset, size, {}, {}};
    std::size_t parts = 0;
    result.backing = backing(image, data.mapped, location, offset, size, meter, parts);
    for (const auto& part : result.backing) {
        const auto end = part.file_offset + part.size;
        auto it = std::lower_bound(data.physical.begin(), data.physical.end(), part.file_offset,
                                   [&](const auto& patch, auto start) {
                                       meter.step();
                                       return patch.end <= start;
                                   });
        for (; it != data.physical.end() && it->begin < end; ++it) {
            meter.step();
            meter.charge(sizeof(PostLinkIntersection) * 4);
            const auto begin = std::max(part.file_offset, it->begin), stop = std::min(end, it->end);
            result.intersections.push_back({it->record, part.patch_offset + begin - part.file_offset,
                                            it->patch_offset + begin - it->begin, stop - begin,
                                            data.preimages[it->record].has_value()});
        }
    }
    return result;
}
} // namespace
PostLinkRange inspect_post_link_range(const PeImage& image, const PostLinkPatchSet& source, PostLinkLocation location,
                                      std::uint64_t offset, std::uint64_t size, const PostLinkLimits& public_limits,
                                      const NativeTaskControl* public_control)
{
    auto control = observer(public_control);
    const auto limits = public_limits;
    validate_post_link_limits(limits);
    Meter meter{limits, &control};
    const auto data = source.data_;
    auto result = range(image, *data, location, offset, size, meter);
    detail::task_progress(&control, "post-link-range-owned", result.intersections.size(), result.intersections.size());
    return result;
}
PreLinkRead read_pre_link(const PeImage& image, const PostLinkPatchSet& source, PostLinkLocation location,
                          std::uint64_t offset, std::uint64_t size, const PostLinkLimits& public_limits,
                          const NativeTaskControl* public_control)
{
    auto control = observer(public_control);
    const auto limits = public_limits;
    validate_post_link_limits(limits);
    Meter meter{limits, &control};
    const auto data = source.data_;
    const auto selected = range(image, *data, location, offset, size, meter);
    meter.charge(static_cast<std::size_t>(size));
    PreLinkRead result;
    result.image_sha256 = data->image_sha256;
    result.patch_set_sha256 = data->sha256;
    // Aggregate only intersected records; a four-byte field never scans/allocates
    // a counter for every captured patch.
    meter.charge(selected.intersections.size() * sizeof(std::pair<std::size_t, std::uint64_t>) * 2);
    std::vector<std::pair<std::size_t, std::uint64_t>> used;
    used.reserve(selected.intersections.size());
    for (const auto& intersection : selected.intersections) {
        meter.step();
        if (!intersection.preimage_known)
            throw ValidationError("Post-link patches: read intersects unknown preimage: " +
                                  data->records[intersection.record].id);
        used.emplace_back(intersection.record, intersection.size);
    }
    std::sort(used.begin(), used.end(), [&](const auto& a, const auto& b) {
        meter.step();
        return a.first < b.first;
    });
    for (std::size_t i = 0; i < used.size();) {
        meter.step();
        const auto record = used[i].first;
        std::uint64_t bytes = 0;
        do {
            meter.step();
            bytes += used[i++].second;
        } while (i < used.size() && used[i].first == record);
        meter.charge(sizeof(PostLinkUse) * 4 + data->records[record].id.size() * 2);
        result.uses.push_back({data->records[record].id, bytes});
    }
    result.bytes.resize(static_cast<std::size_t>(size));
    const auto copy = [&](std::span<const std::byte> bytes, std::size_t destination) {
        while (!bytes.empty()) {
            meter.step();
            const auto count = std::min<std::size_t>(65536, bytes.size());
            std::copy_n(bytes.begin(), count, result.bytes.begin() + destination);
            bytes = bytes.subspan(count);
            destination += count;
        }
    };
    for (const auto& part : selected.backing)
        copy(image.bytes().subspan(static_cast<std::size_t>(part.file_offset), static_cast<std::size_t>(part.size)),
             static_cast<std::size_t>(part.patch_offset));
    for (const auto& intersection : selected.intersections)
        copy(std::span<const std::byte>(*data->preimages[intersection.record])
                 .subspan(static_cast<std::size_t>(intersection.patch_offset),
                          static_cast<std::size_t>(intersection.size)),
             static_cast<std::size_t>(intersection.offset));
    detail::task_progress(&control, "post-link-read-owned", result.bytes.size(), result.bytes.size());
    return result;
}
const std::string& PostLinkPatchSet::image_sha256() const noexcept { return data_->image_sha256; }
const std::string& PostLinkPatchSet::sha256() const noexcept { return data_->sha256; }
std::span<const PostLinkPatchInfo> PostLinkPatchSet::records() const noexcept { return data_->records; }
std::optional<std::span<const std::byte>> PostLinkPatchSet::preimage(std::size_t index) const
{
    const auto& value = data_->preimages.at(index);
    if (!value)
        return std::nullopt;
    return std::span<const std::byte>(*value);
}
std::size_t PostLinkPatchSet::retained_bytes() const noexcept { return data_->retained; }
} // namespace diffzilla
