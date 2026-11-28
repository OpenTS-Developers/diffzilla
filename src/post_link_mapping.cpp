#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/metadata.hpp"
#include "project_read_access.hpp"
#include "json.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <set>

namespace diffzilla
{
struct PostLinkMappingData {
    std::string image_sha256;
    std::vector<PostLinkPatch> patches;
    std::size_t retained = 65536, visited = 0;
};
bool is_post_link_evidence_kind(std::string_view kind) noexcept
{
    return kind.starts_with("post-link-patch-v") || kind.starts_with("post-link-preimage-v");
}
namespace
{
using Json = nlohmann::json;
[[noreturn]] void fail(std::string_view id, std::string_view problem)
{
    // Refusing an oversized caller-owned ID must not copy it into an error.
    const auto label = id.size() <= 256 ? id : std::string_view("<oversized ID>");
    throw ValidationError("Post-link mapping " + std::string(label) + ": " + std::string(problem));
}
void need(bool value, std::string_view id, std::string_view problem)
{
    if (!value)
        fail(id, problem);
}
struct Meter {
    PostLinkMappingLimits limits;
    const NativeTaskControl* control;
    std::size_t bytes = 65536, used = 0, visited = 0;
    void charge(std::size_t n)
    {
        if (n > limits.working_bytes - bytes)
            throw ExportLimitError("Post-link mapping working-memory limit exceeded");
        bytes += n;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - used)
            throw ExportLimitError("Post-link mapping work limit exceeded");
        used += n;
        detail::task_checkpoint(control);
    }
    void visit()
    {
        step();
        ++visited;
    }
};
bool hex(std::string_view text)
{
    return std::all_of(text.begin(), text.end(),
                       [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
void printable(std::string_view value, std::size_t limit, std::string_view id)
{
    need(!value.empty() && value.size() <= limit, id, "empty or oversized text");
    validate_metadata_text(value);
    need(std::none_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; }), id,
         "control character in text");
}
Json object(std::string_view detail, std::string_view id, std::initializer_list<std::string_view> fields, Meter& meter)
{
    need(detail.size() <= 4096, id, "oversized detail");
    meter.step(1 + detail.size() / 64);
    std::set<std::string> keys;
    auto value = Json::parse(
        detail,
        [&](int depth, Json::parse_event_t event, Json& parsed) {
            if (event == Json::parse_event_t::object_start)
                need(depth == 0, id, "nested detail is unsupported");
            if (event == Json::parse_event_t::array_start)
                fail(id, "arrays in detail are unsupported");
            if (event == Json::parse_event_t::key) {
                meter.step();
                const auto& key = parsed.get_ref<const std::string&>();
                need(std::find(fields.begin(), fields.end(), std::string_view(key)) != fields.end(), id,
                     "unknown detail field");
                need(keys.insert(key).second, id, "duplicate detail key");
            }
            return true;
        },
        false);
    need(value.is_object() && value.size() == fields.size(), id, "missing or unknown detail field");
    for (const auto key : fields)
        need(value.contains(std::string(key)), id, "missing or unknown detail field");
    need(value["version"].is_number_unsigned() && value["version"] == 1, id, "unsupported detail version");
    return value;
}
std::uint64_t number(const Json& value, const char* key, std::string_view id)
{
    need(value.at(key).is_number_unsigned(), id, "offset/size must be unsigned integers");
    return value.at(key).get<std::uint64_t>();
}
std::uint64_t record_number(std::string_view text, std::string_view id)
{
    need(!text.empty() && text.size() <= 32, id, "invalid provenance record number");
    int base = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) {
        base = 16;
        text.remove_prefix(2);
    }
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
    need(!text.empty() && parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), id,
         "invalid provenance record number");
    return value;
}
const std::string& string(const Json& value, const char* key, std::string_view id)
{
    need(value.at(key).is_string(), id, "detail string has wrong type");
    return value.at(key).get_ref<const std::string&>();
}
struct Block {
    const std::vector<std::string>* row;
    std::uint64_t offset, size;
    std::size_t patch;
};
// Hash text cannot borrow the JSON document; it owns at most 64 bytes per patch.
struct Expected {
    std::optional<std::string> hash;
};
template <class P>
std::shared_ptr<const PostLinkMappingData> parse(const P& p, const PostLinkMappingLimits& requested,
                                                 const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = requested;
    constexpr auto mib = std::size_t{1024 * 1024};
    need(limits.patches <= 1000000 && limits.blocks <= 2000000 && limits.preimage_bytes <= 256 * mib &&
             limits.working_bytes >= 65536 && limits.working_bytes <= 512 * mib && limits.work &&
             limits.work <= 128000000,
         p.id, "invalid limits");
    NativeTaskControl control;
    if (public_control) {
        control.stop_token = public_control->stop_token;
        control.progress = public_control->progress;
    }
    Meter meter{limits, &control};
    const auto feature = p.required_features.find("post-link-patches");
    const bool enabled = p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "requires schema 3 and post-link-patches = 1");
    need(p.image.sha256.size() == 64 && hex(p.image.sha256) && p.image.image_size, p.id,
         "invalid source image identity");
    need(p.image.id.size() <= 4096, p.id, "oversized image ID");
    auto data = std::make_shared<PostLinkMappingData>();
    data->image_sha256 = p.image.sha256;
    const auto compare_id = [&](std::string_view a, std::string_view b) {
        meter.step();
        return a < b;
    };
    std::map<std::string_view, std::size_t, decltype(compare_id)> declarations(compare_id);
    std::set<std::string_view, decltype(compare_id)> ids(compare_id);
    std::map<std::string_view, std::uint64_t, decltype(compare_id)> sources(compare_id);
    if (enabled)
        for (const auto& table : p.extra_tables) {
            meter.visit();
            if (table.path != "sources.csv")
                continue;
            need(table.header == metadata_schema(MetadataKind::Source).header, p.id, "invalid source table header");
            for (const auto& row : table.rows) {
                meter.visit();
                need(row.size() == 4, p.id, "invalid provenance source row");
                printable(row[0], 4096, p.id);
                need(row[2].size() == 64 && hex(row[2]), row[0], "invalid provenance source hash");
                meter.charge(256);
                need(sources.emplace(row[0], record_number(row[3], row[0])).second, row[0],
                     "duplicate provenance source ID");
            }
        }

    std::vector<const std::vector<std::string>*> block_rows;
    std::vector<Expected> expected;
    std::size_t payload = 0;
    for (const auto& table : p.extra_tables) {
        meter.visit();
        if (!table.path.starts_with("evidence/"))
            continue;
        for (const auto& row : table.rows) {
            meter.visit();
            if (row.size() < 2 || !is_post_link_evidence_kind(row[1]))
                continue;
            need(enabled, row[0], "requires schema 3 and post-link-patches = 1");
            need(row.size() == 6 && table.header == metadata_schema(MetadataKind::Evidence).header, row[0],
                 "Invalid verification record");
            printable(row[0], 256, row[0]);
            need(!row[0].starts_with("anchor:") && ids.insert(row[0]).second, row[0],
                 "reserved or duplicate stable ID");
            need(!row[3].empty() && !row[4].empty(), row[0], "record needs provenance");
            printable(row[3], 256, row[0]);
            const auto source = sources.find(row[3]);
            const auto record = record_number(row[4], row[0]);
            need(source != sources.end() && record && record <= source->second, row[0],
                 "provenance record is outside its source");
            if (row[1] == "post-link-preimage-v1") {
                if (block_rows.size() == limits.blocks)
                    throw ExportLimitError("Post-link preimage block limit exceeded");
                meter.charge(512 + row[0].size() * 2);
                block_rows.push_back(&row);
                continue;
            }
            need(row[1] == "post-link-patch-v1", row[0], "The verification record version is unsupported");
            need(row[2] == p.image.id, row[0], "patch entity must be the project image");
            if (data->patches.size() == limits.patches)
                throw ExportLimitError("Post-link patch limit exceeded");
            const auto value =
                object(row[5], row[0], {"version", "location", "offset", "size", "preimage_sha256", "note"}, meter);
            const auto& domain = string(value, "location", row[0]);
            need(domain == "file" || domain == "rva", row[0], "unknown coordinate domain");
            PostLinkPatch patch;
            patch.id = row[0];
            patch.location = domain == "file" ? PostLinkLocation::File : PostLinkLocation::Rva;
            patch.offset = number(value, "offset", row[0]);
            patch.size = number(value, "size", row[0]);
            const auto bound = patch.location == PostLinkLocation::Rva ? p.image.image_size : 256ull * mib;
            need(patch.size && patch.offset <= bound && patch.size <= bound - patch.offset, row[0],
                 "invalid patch range");
            const auto& note = string(value, "note", row[0]);
            printable(note, 512, row[0]);
            meter.charge(2048 + (patch.id.size() + note.size()) * 4);
            patch.note = note;
            Expected digest;
            if (!value["preimage_sha256"].is_null()) {
                const auto& hash = string(value, "preimage_sha256", row[0]);
                need(hash.size() == 64 && hex(hash), row[0], "invalid preimage SHA-256");
                if (patch.size > limits.preimage_bytes - payload)
                    throw ExportLimitError("Post-link mapping preimage-byte limit exceeded");
                payload += static_cast<std::size_t>(patch.size);
                meter.charge(static_cast<std::size_t>(patch.size));
                digest.hash = hash;
            }
            declarations.emplace(row[0], data->patches.size());
            data->patches.push_back(std::move(patch));
            expected.push_back(std::move(digest));
        }
    }
    // Same-domain overlaps can be rejected without opening the PE. File/RVA
    // aliases and complete initialized backing require the captured PE later.
    meter.charge(data->patches.size() * sizeof(std::size_t) * 2);
    std::vector<std::size_t> order;
    order.reserve(data->patches.size());
    for (std::size_t i = 0; i < data->patches.size(); ++i)
        order.push_back(i);
    std::sort(order.begin(), order.end(), [&](auto a, auto b) {
        meter.step();
        const auto& x = data->patches[a];
        const auto& y = data->patches[b];
        return std::pair{x.location, x.offset} < std::pair{y.location, y.offset};
    });
    for (std::size_t i = 1; i < order.size(); ++i) {
        meter.step();
        const auto& a = data->patches[order[i - 1]];
        const auto& b = data->patches[order[i]];
        need(a.location != b.location || a.offset + a.size <= b.offset, b.id, "overlapping patch ranges");
    }
    meter.charge(block_rows.size() * sizeof(Block) * 2);
    std::vector<Block> blocks;
    blocks.reserve(block_rows.size());
    for (const auto* row : block_rows) {
        meter.step();
        const auto owner = declarations.find((*row)[2]);
        need(owner != declarations.end(), (*row)[0], "preimage block has no patch declaration");
        const auto index = owner->second;
        need(expected[index].hash.has_value(), (*row)[0], "unknown preimage cannot have blocks");
        const auto value = object((*row)[5], (*row)[0], {"version", "offset", "bytes"}, meter);
        const auto offset = number(value, "offset", (*row)[0]);
        const auto& bytes = string(value, "bytes", (*row)[0]);
        need(!bytes.empty() && bytes.size() <= 1024 && bytes.size() % 2 == 0 && hex(bytes), (*row)[0],
             "block needs 1-512 bytes of lowercase hex");
        const auto size = bytes.size() / 2;
        need(offset <= data->patches[index].size && size <= data->patches[index].size - offset, (*row)[0],
             "preimage block exceeds patch");
        blocks.push_back({row, offset, size, index});
    }
    std::sort(blocks.begin(), blocks.end(), [&](const auto& a, const auto& b) {
        meter.step();
        return std::pair{a.patch, a.offset} < std::pair{b.patch, b.offset};
    });
    std::size_t next = 0;
    for (std::size_t i = 0; i < data->patches.size(); ++i) {
        meter.step();
        std::uint64_t end = 0;
        while (next < blocks.size() && blocks[next].patch == i) {
            meter.step();
            const auto& block = blocks[next++];
            need(block.offset == end, (*block.row)[0], "gap or overlap in preimage blocks");
            end += block.size;
        }
        need(!expected[i].hash || end == data->patches[i].size, data->patches[i].id, "incomplete preimage blocks");
    }
    // Admit every block and coverage before allocating any preimage buffer.
    for (std::size_t i = 0; i < data->patches.size(); ++i) {
        meter.step();
        if (expected[i].hash)
            data->patches[i].preimage.emplace(static_cast<std::size_t>(data->patches[i].size));
    }
    const auto nibble = [](char c) -> unsigned {
        return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>(c - 'a' + 10);
    };
    for (const auto& block : blocks) {
        meter.step();
        const auto& row = *block.row;
        const auto value = object(row[5], row[0], {"version", "offset", "bytes"}, meter);
        const auto& bytes = string(value, "bytes", row[0]);
        need(bytes.size() == block.size * 2 && hex(bytes), row[0], "preimage block changed while being read");
        auto& output = *data->patches[block.patch].preimage;
        for (std::size_t i = 0; i < block.size; ++i)
            output[static_cast<std::size_t>(block.offset) + i] =
                static_cast<std::byte>((nibble(bytes[i * 2]) << 4) | nibble(bytes[i * 2 + 1]));
    }
    for (std::size_t i = 0; i < data->patches.size(); ++i) {
        meter.step();
        if (!expected[i].hash)
            continue;
        detail::Sha256 hash;
        auto bytes = std::span<const std::byte>(*data->patches[i].preimage);
        while (!bytes.empty()) {
            meter.step();
            const auto count = std::min<std::size_t>(65536, bytes.size());
            hash.update(bytes.first(count));
            bytes = bytes.subspan(count);
        }
        need(hash.finish() == *expected[i].hash, data->patches[i].id, "preimage hash mismatch");
    }
    data->retained = meter.bytes;
    data->visited = meter.visited;
    detail::task_progress(&control, "post-link-mapping-owned", data->patches.size(), data->patches.size());
    return data;
}
} // namespace
PostLinkMapping post_link_mapping(const Project& p, const PostLinkMappingLimits& limits,
                                  const NativeTaskControl* control)
{
    return PostLinkMapping(parse(p, limits, control));
}
PostLinkMapping post_link_mapping(const ProjectReadView& p, const PostLinkMappingLimits& limits,
                                  const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Post-link mapping requires a validated mapping");
    return PostLinkMapping(parse(detail::ProjectReadFields(p), limits, control));
}
const std::string& PostLinkMapping::image_sha256() const noexcept { return data_->image_sha256; }
std::span<const PostLinkPatch> PostLinkMapping::patches() const noexcept { return data_->patches; }
std::size_t PostLinkMapping::retained_bytes() const noexcept { return data_->retained; }
std::size_t PostLinkMapping::visited_records() const noexcept { return data_->visited; }
} // namespace diffzilla
