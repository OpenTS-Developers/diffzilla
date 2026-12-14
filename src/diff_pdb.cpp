#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_pdb.hpp"
#include "diff_codeview.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>
#include <tuple>

namespace diffzilla::diff
{
struct PdbTypeData {
    std::uint32_t signature = 0, age = 0, first = 0, end = 0;
    std::vector<std::byte> records;
    std::string hash;
    std::size_t retained = 0;
};
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("PDB types: ") + message);
}
struct Bytes {
    std::span<const std::byte> data;
    std::uint32_t u(std::size_t at, unsigned width = 4) const
    {
        need(at <= data.size() && width <= data.size() - at, "truncated field");
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n)
            value |= std::to_integer<std::uint32_t>(data[at + n]) << (8 * n);
        return value;
    }
};
} // namespace
PdbTypeServer parse_pdb_types(std::span<const std::byte> input, PdbTypeLimits limits, const NativeTaskControl* control)
{
    constexpr std::string_view magic{"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0", 44};
    need(input.size() <= std::min(limits.input_bytes, std::size_t{64 * 1024 * 1024}), "input-byte limit exceeded");
    const auto cap = std::min(limits.retained_bytes, std::size_t{128 * 1024 * 1024});
    std::size_t charged = 0;
    auto charge = [&](std::size_t n) {
        need(n <= cap - charged, "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charged += n;
    };
    charge(input.size());
    detail::task_checkpoint(control);
    std::vector<std::byte> owned(input.begin(), input.end());
    // No caller-backed byte is accessed after the first progress callback.
    detail::task_progress(control, "pdb-capture", owned.size(), owned.size());
    const Bytes raw{owned};
    need(owned.size() >= 60 && std::memcmp(owned.data(), magic.data(), magic.size()) == 0, "unsupported MSF signature");
    const auto page_size = raw.u(44), fpm = raw.u(48, 2), pages = raw.u(50, 2), directory_size = raw.u(52);
    // MSF-small's fixed dual FPMs differ from MSF7's repeating reservations.
    need(page_size == 1024 || page_size == 2048 || page_size == 4096, "unsupported page size");
    const std::uint32_t fpm_pages = page_size == 1024 ? 8 : page_size == 2048 ? 4 : 1;
    const auto first_data = 1 + 2 * fpm_pages;
    need(fpm == 1 || fpm == 1 + fpm_pages, "invalid free-page-map selector");
    need(pages >= first_data && pages <= (page_size == 4096 ? 0x8000u : 0xffffu), "invalid page count");
    need(owned.size() % page_size == 0 && pages <= owned.size() / page_size, "truncated page arena");
    need(directory_size >= 4 && directory_size <= owned.size(), "invalid directory size");
    const auto page_count = [&](std::size_t n) { return n / page_size + (n % page_size != 0); };
    const auto directory_pages = page_count(directory_size);
    need(directory_pages <= (page_size - 60) / 2, "directory page list exceeds header");
    charge(pages * 2ull + directory_size);
    std::vector<std::uint8_t> claimed(pages, 0);
    for (std::uint32_t n = 0; n < first_data; ++n)
        claimed[n] = 1;
    auto claim = [&](std::uint32_t page) {
        need(page < pages && !claimed[page], "out-of-range or overlapping page");
        claimed[page] = 1;
    };
    std::vector<std::byte> directory;
    directory.reserve(directory_size);
    for (std::size_t n = 0; n < directory_pages; ++n) {
        detail::task_checkpoint(control);
        const auto page = raw.u(60 + 2 * n, 2);
        claim(page);
        const auto count = std::min<std::size_t>(page_size, directory_size - directory.size());
        directory.insert(directory.end(), owned.begin() + page * page_size, owned.begin() + page * page_size + count);
    }
    const Bytes dir{directory};
    const auto streams = dir.u(0, 2);
    need(streams >= 3 && streams <= std::min(limits.streams, std::size_t{4096}),
         "stream-count limit or missing type stream");
    need(streams <= (directory.size() - 4) / 8, "truncated stream descriptors");
    std::size_t cursor = 4 + 8 * streams;
    std::vector<std::byte> info, types;
    for (std::uint32_t stream = 0; stream < streams; ++stream) {
        detail::task_checkpoint(control);
        const auto size = dir.u(4 + 8 * stream);
        // Descriptor pointer fields are historical process addresses, not offsets.
        if (size == 0xffffffffu) {
            need(stream != 1 && stream != 2, "missing info or type stream");
            continue;
        }
        const auto count = page_count(size);
        need(count <= (directory.size() - cursor) / 2, "truncated stream page list");
        std::vector<std::byte>* selected = stream == 1 ? &info : stream == 2 ? &types : nullptr;
        if (selected) {
            charge(size);
            selected->reserve(size);
        }
        for (std::size_t n = 0; n < count; ++n) {
            detail::task_checkpoint(control);
            const auto page = dir.u(cursor, 2);
            cursor += 2;
            need(page < pages, "stream page outside arena");
            // Stream zero describes the previous directory. The MSF loader
            // replaces it; its stale pages can have been reused by live streams.
            if (stream)
                claim(page);
            if (selected) {
                const auto chunk = std::min<std::size_t>(page_size, size - selected->size());
                selected->insert(selected->end(), owned.begin() + page * page_size,
                                 owned.begin() + page * page_size + chunk);
            }
        }
    }
    need(cursor == directory.size(), "unexpected directory tail");
    const Bytes pi{info}, ti{types};
    need(info.size() >= 12 && (pi.u(0) == 19960307 || pi.u(0) == 19970604), "unsupported info-stream version");
    need(types.size() >= 56 && ti.u(0) == 19961031 && ti.u(4) == 56, "unsupported type-stream version or header");
    const auto first = ti.u(8), end = ti.u(12), bytes = ti.u(16);
    need(first >= 0x1000 && end >= first && end - first <= std::min(limits.types, std::size_t{1000000}),
         "invalid type-index range");
    need(bytes == types.size() - 56, "type-record byte count mismatch");
    std::size_t at = 56, count = 0;
    while (at < types.size()) {
        detail::task_checkpoint(control);
        need(types.size() - at >= 4, "truncated type record");
        const auto length = ti.u(at, 2);
        need(length >= 2 && length <= types.size() - at - 2, "truncated type record");
        need(count < end - first, "type-record count exceeds index range");
        ++count;
        at += 2 + length;
    }
    need(count == end - first, "type-record count differs from index range");
    charge(sizeof(PdbTypeData) * 2 + bytes + 256);
    auto data = std::make_shared<PdbTypeData>();
    data->signature = pi.u(4);
    data->age = pi.u(8);
    data->first = first;
    data->end = end;
    data->records.assign(types.begin() + 56, types.end());
    detail::Sha256 hash;
    for (std::size_t at = 0; at < owned.size();) {
        const auto count = std::min<std::size_t>(65536, owned.size() - at);
        hash.update(std::span<const std::byte>{owned}.subspan(at, count));
        at += count;
        detail::task_progress(control, "pdb-hash", at, owned.size());
    }
    data->hash = hash.finish();
    // Includes temporary capture/stream allocations conservatively.
    data->retained = charged;
    detail::task_checkpoint(control);
    return PdbTypeServer(std::move(data));
}
Object without_type_server(const Object& original)
{
    auto object=original;
    object.debug_evidence_.reset();
    return object;
}
static std::atomic<std::uint64_t> type_server_passes{0};
Object with_type_server(const Object& original, const PdbTypeServer& server, const NativeTaskControl* control,
                        std::size_t retained_limit)
{
    detail::task_checkpoint(control);
    // Own handles before any decoder operation. No raw COFF/PDB bytes are copied.
    const auto object = original;
    const auto pdb = server;
    const auto cap = std::min(retained_limit, std::size_t{512 * 1024 * 1024});
    constexpr auto overhead = sizeof(ObjectDebugEvidence) * 2 + 512;
    need(object.retained_bytes() <= cap && overhead <= cap - object.retained_bytes(),
         "enriched-object memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    const auto allowance = cap - object.retained_bytes() - overhead;
    // The types read from the same object bytes, the same PDB bytes and the same allowance are the same, so a
    // refresh that still has them reuses them. Kept only while some object still uses them.
    using Key = std::tuple<std::string, std::string, std::size_t>;
    static std::mutex memo_mutex;
    static std::map<Key, std::weak_ptr<const ObjectDebugEvidence>> memo;
    Key key{object.sha256(), pdb.sha256(), allowance};
    {
        const std::lock_guard lock(memo_mutex);
        if (const auto at = memo.find(key); at != memo.end())
            if (auto evidence = at->second.lock()) {
                auto enriched = object;
                enriched.debug_evidence_ = std::move(evidence);
                return enriched;
            }
    }
    ++type_server_passes;
    auto types = read_type_server_debug_types(object, pdb, control, allowance);
    if (types.source != DebugTypeSource::ResolvedTypeServer)
        throw ValidationError("PDB type attachment refused: " + types.diagnostic);
    need(types.retained_bytes <= allowance, "enriched-object memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    auto evidence = std::make_shared<ObjectDebugEvidence>();
    evidence->retained = overhead + types.retained_bytes;
    evidence->types = std::move(types);
    detail::Sha256 identity;
    // Both hashes are fixed-length lowercase SHA-256. Bump the salt when the
    // meaning of resolved CodeView evidence changes.
    identity.update("diffzilla/object-debug-evidence/v5:");
    identity.update(object.sha256());
    identity.update(pdb.sha256());
    // A smaller budget can leave a partial member layout. Cache entries from
    // that interpretation must not replace a later, more complete capture.
    identity.update(std::to_string(std::min(allowance, std::size_t{64 * 1024 * 1024})));
    evidence->identity = identity.finish();
    detail::task_checkpoint(control);
    {
        const std::lock_guard lock(memo_mutex);
        std::erase_if(memo, [](const auto& entry) { return entry.second.expired(); });
        memo.insert_or_assign(std::move(key), std::weak_ptr<const ObjectDebugEvidence>(evidence));
    }
    auto enriched = object;
    enriched.debug_evidence_ = std::move(evidence);
    return enriched;
}
std::uint64_t type_server_read_passes() noexcept { return type_server_passes.load(); }
std::uint32_t PdbTypeServer::signature() const noexcept { return data_->signature; }
std::uint32_t PdbTypeServer::age() const noexcept { return data_->age; }
std::uint32_t PdbTypeServer::first_type() const noexcept { return data_->first; }
std::uint32_t PdbTypeServer::end_type() const noexcept { return data_->end; }
std::span<const std::byte> PdbTypeServer::records() const noexcept { return data_->records; }
const std::string& PdbTypeServer::sha256() const noexcept { return data_->hash; }
std::size_t PdbTypeServer::retained_bytes() const noexcept { return data_->retained; }
} // namespace diffzilla::diff
