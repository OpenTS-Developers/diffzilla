#include "diff_replica_group_store.hpp"
#include "diff_replicated_facts.hpp"
#include "portable_path.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <ranges>
#include <type_traits>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace diffzilla::diff
{
namespace
{
namespace fs = std::filesystem;
constexpr std::size_t file_limit = 4 * 1024 * 1024;
constexpr std::size_t store_limit = 32 * 1024 * 1024;
constexpr std::size_t record_limit = 8192;
constexpr std::string_view extension = ".routes";

fs::path running_module()
{
#ifdef _WIN32
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (size == 0) return {};
        if (size < path.size()) { path.resize(size); return path; }
        path.resize(path.size() * 2);
    }
#else
    std::error_code error;
    return fs::read_symlink("/proc/self/exe", error);
#endif
}

// Encode only the pre-assembly comparison state. The native review and export objects can be much larger.
#define REPLICA_FIELDS(Type, ...) \
    template<class Archive, class Record> \
    requires std::is_same_v<std::remove_cv_t<Record>, Type> \
    void transfer(Archive& archive, Record& row) { archive(__VA_ARGS__); }

REPLICA_FIELDS(ReplicatedObjectGroup, row.group, row.review, row.policy, row.data_digest, row.lifecycle_digest,
               row.comparison_digest, row.generation)
REPLICA_FIELDS(ReplicatedStaleGroup, row.group, row.linkage_name, row.reason, row.members)
REPLICA_FIELDS(ReplicatedCopy, row.id, row.group, row.symbol, row.unit, row.module, row.owner, row.unit_kind,
               row.raw_name, row.provenance, row.start.value, row.size, row.storage, row.binding)
REPLICA_FIELDS(detail::ReplicatedExportDefinition, row.group, row.home_symbol, row.home_owner, row.home_unit,
               row.name, row.home_start.value, row.size)
REPLICA_FIELDS(detail::ReplicatedExportCut, row.group, row.copy, row.symbol, row.owner, row.unit, row.start.value,
               row.size)
REPLICA_FIELDS(detail::ReplicatedExportRoleCut, row.group, row.role, row.copy, row.entity, row.owner, row.unit,
               row.kind, row.entity_kind, row.start.value, row.size)
REPLICA_FIELDS(detail::ReplicatedExportAlias, row.group, row.placement, row.copy, row.source_symbol, row.symbol,
               row.output_symbol, row.home_symbol, row.home_owner, row.home_unit, row.name, row.original_start.value,
               row.home_start.value, row.size, row.representative)
REPLICA_FIELDS(ReplicatedObjectAlias, row.group, row.placement, row.copy, row.symbol, row.output_symbol,
               row.original_owner, row.home_symbol, row.home_owner, row.home_unit, row.name, row.original_start.value,
               row.home_start.value, row.size, row.representative)
REPLICA_FIELDS(WeakExternalDeclaration, row.id, row.unit_id, row.module_id, row.unit_kind, row.name,
               row.fallback_kind, row.fallback_id, row.search, row.provenance, row.fallback_name,
               row.fallback_rva.value, row.kind)
REPLICA_FIELDS(ReplicatedRouteTarget, row.kind, row.target, row.group, row.home_copy, row.copy, row.role,
               row.name, row.original_anchor.value, row.original_anchor.absolute, row.addend,
               row.alias_offset, row.symbol_kind, row.binding)
REPLICA_FIELDS(ReplicatedWeakDataDeclaration, row.group, row.original, row.projected)
REPLICA_FIELDS(PreparedReplicaGroup, row.summary.groups, row.summary.stale, row.summary.copies, row.summary.visits,
               row.summary.projection_bytes, row.summary.aliases, row.summary.weak.declarations,
               row.summary.weak.visits, row.summary.weak.retained_bytes, row.rules.definitions, row.rules.cuts,
               row.rules.role_cuts,
               row.rules.aliases, row.reads.symbol_names, row.reads.switch_symbols, row.reads.review_facts, row.other_inputs,
               row.unscoped_instructions, row.changed_scan, row.changed_scan_facts)
#undef REPLICA_FIELDS

struct InvalidGroup {};

struct Encoder {
    std::string bytes;

    template<class... T> void operator()(const T&... values) { (write(values), ...); }

    template<class T> void write(const T& value)
    {
        if constexpr (std::is_integral_v<T> || std::is_enum_v<T>) {
            auto word = static_cast<std::uint64_t>(value);
            for (unsigned i = 0; i < 8; ++i, word >>= 8) bytes.push_back(static_cast<char>(word & 0xff));
        } else {
            transfer(*this, value);
        }
    }
    void write(const std::string& value)
    {
        write(value.size());
        bytes += value;
        if (bytes.size() > file_limit) throw InvalidGroup{};
    }
    template<class T> void write(const std::optional<T>& value)
    {
        write(bool(value));
        if (value) write(*value);
    }
    template<class T> void write(const std::vector<T>& values)
    {
        write(values.size());
        for (const auto& value : values) write(value);
    }
    template<class T, class C> void write(const std::set<T, C>& values)
    {
        write(values.size());
        for (const auto& value : values) write(value);
    }
    template<class K, class V, class C> void write(const std::map<K, V, C>& values)
    {
        write(values.size());
        for (const auto& [key, value] : values) (*this)(key, value);
    }
};

struct Decoder {
    std::string_view bytes;

    template<class... T> void operator()(T&... values) { (read(values), ...); }

    std::uint64_t word()
    {
        if (bytes.size() < 8) throw InvalidGroup{};
        std::uint64_t value = 0;
        for (unsigned i = 0; i < 8; ++i)
            value |= std::uint64_t(static_cast<unsigned char>(bytes[i])) << (8 * i);
        bytes.remove_prefix(8);
        return value;
    }
    std::size_t count()
    {
        const auto size = word();
        if (size > bytes.size() / 8) throw InvalidGroup{};
        return static_cast<std::size_t>(size);
    }

    template<class T> void read(T& value)
    {
        if constexpr (std::is_integral_v<T> || std::is_enum_v<T>)
            value = static_cast<T>(word());
        else
            transfer(*this, value);
    }
    void read(std::string& value)
    {
        const auto size = word();
        if (size > bytes.size()) throw InvalidGroup{};
        value.assign(bytes.substr(0, static_cast<std::size_t>(size)));
        bytes.remove_prefix(static_cast<std::size_t>(size));
    }
    template<class T> void read(std::optional<T>& value)
    {
        const auto flag = word();
        if (flag > 1) throw InvalidGroup{};
        if (flag) read(value.emplace());
    }
    template<class T> void read(std::vector<T>& values)
    {
        for (auto n = count(); n; --n) read(values.emplace_back());
    }
    template<class T, class C> void read(std::set<T, C>& values)
    {
        for (auto n = count(); n; --n) {
            T value;
            read(value);
            if (!values.insert(std::move(value)).second) throw InvalidGroup{};
        }
    }
    template<class K, class V, class C> void read(std::map<K, V, C>& values)
    {
        for (auto n = count(); n; --n) {
            K key;
            read(key);
            const auto [at, inserted] = values.try_emplace(std::move(key));
            if (!inserted) throw InvalidGroup{};
            read(at->second);
        }
    }
};

bool digest(std::string_view value)
{
    return value.size() == 64 && std::ranges::all_of(value,
        [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
}

// Saved groups come from the preparation code of one build. Another build prepares them again.
const std::string& replica_group_build_identity()
{
    static const std::string identity = [] {
        std::ifstream input(running_module(), std::ios::binary);
        if (!input) return std::string{};
        const std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
        return input.bad() ? std::string{} : sha256(bytes);
    }();
    return identity;
}

std::optional<PreparedReplicaGroup> ReplicaGroupStore::load(std::string_view key, const ReplicatedDefinitions& records)
{
    if (key.empty()) return {};
    detail::task_checkpoint(control_);
    const auto path = detail::physical_path(directory_ / (std::string(key) + std::string(extension)));
    try {
        std::ifstream input(path, std::ios::binary | std::ios::ate);
        if (!input) return {};
        const auto size = input.tellg();
        if (size < 128 || size > std::streamoff(file_limit)) return {};
        input.seekg(0);
        std::string bytes(static_cast<std::size_t>(size), '\0');
        if (!input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())) ||
            input.peek() != std::char_traits<char>::eof() || input.bad())
            return {};
        std::string_view data = bytes;
        const auto checksum = data.substr(0, 64);
        data.remove_prefix(64);
        if (!data.starts_with(key) || sha256(data) != checksum) return {};
        data.remove_prefix(64);
        PreparedReplicaGroup group;
        Decoder decoder{data};
        std::string saved_scan;
        decoder(saved_scan, group);
        if (!decoder.bytes.empty() || group.summary.groups.size() + group.summary.stale.size() != 1) return {};
        for (const auto& [id, expected] : group.other_inputs)
            if (this->key(records, id) != expected)
                return {};
        for (const auto& [id, facts] : group.reads.review_facts)
            if (facts != replicated_review_facts_digest(load_replicated_review_facts(model_.root(), id)))
                return {};
        if (saved_scan != scan_input_) {
            // Both recorded fingerprint generations include every scanned function. The local proof
            // can be reused, but an old active policy cannot survive a changed scan transcript.
            constexpr auto instruction_limit = ReplicatedLifecycleReviewLimits{}.instructions;
            if (saved_scan.empty() || scan_input_.empty() || !group.changed_scan || group.summary.groups.size() != 1 ||
                scoped_instructions_ > instruction_limit ||
                group.unscoped_instructions > instruction_limit - scoped_instructions_)
                return {};
            for (const auto& [id, facts] : group.changed_scan_facts)
                if (facts != replicated_review_facts_digest(load_replicated_review_facts(model_.root(), id)))
                    return {};
            PreparedReplicaGroup stale;
            stale.summary.visits = group.summary.visits;
            stale.summary.projection_bytes = 256 * (group.changed_scan->members.size() + 1);
            stale.summary.stale.push_back(std::move(*group.changed_scan));
            stale.reads = std::move(group.reads);
            stale.reads.review_facts.merge(group.changed_scan_facts);
            group = std::move(stale);
        }
        std::error_code error;
        fs::last_write_time(path, fs::file_time_type::clock::now(), error);
        return group;
    } catch (const InvalidGroup&) {
        return {};
    }
}

void ReplicaGroupStore::save(std::string_view key, const PreparedReplicaGroup& group)
{
    if (key.empty()) return;
    detail::task_checkpoint(control_);
    Encoder payload;
    payload.bytes.assign(key);
    try {
        payload(scan_input_, group);
    } catch (const InvalidGroup&) {
        return;
    }
    if (payload.bytes.size() > file_limit - 64) return;
    const auto path = detail::physical_path(directory_ / (std::string(key) + std::string(extension)));
    std::error_code error;
    fs::create_directories(path.parent_path(), error);
    if (error) return;
    static std::atomic<std::uint64_t> next;
    auto temporary = path;
    temporary += ".tmp-" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count()) +
                 "-" + std::to_string(next++);
    bool written = false;
    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (output) {
            output << sha256(payload.bytes) << payload.bytes;
            output.close();
            written = bool(output);
        }
    }
    if (written) {
        fs::rename(temporary, path, error);
        if (!error) return;
    }
    fs::remove(temporary, error);
}

void ReplicaGroupStore::prune() const
{
    if (directory_.empty()) return;
    struct File {
        fs::path path;
        std::uintmax_t bytes;
        fs::file_time_type used;
    };
    std::vector<File> files;
    std::uintmax_t bytes = 0;
    std::error_code error;
    for (fs::directory_iterator at(detail::physical_path(directory_), error), end; !error && at != end; at.increment(error)) {
        if (!at->is_regular_file(error)) { error.clear(); continue; }
        const auto name = at->path().filename().string();
        if (!name.ends_with(extension) || !digest(std::string_view(name).substr(0, name.size() - extension.size())))
            continue;
        const auto size = at->file_size(error);
        if (error) { error.clear(); continue; }
        const auto used = at->last_write_time(error);
        if (error) { error.clear(); continue; }
        bytes += size;
        files.push_back({at->path(), size, used});
    }
    if (bytes <= store_limit && files.size() <= record_limit) return;
    std::ranges::sort(files, {}, &File::used);
    auto count = files.size();
    for (const auto& file : files) {
        if (bytes <= store_limit && count <= record_limit) break;
        if (fs::remove(file.path, error)) {
            bytes -= file.bytes;
            --count;
        }
        error.clear();
    }
}
}
