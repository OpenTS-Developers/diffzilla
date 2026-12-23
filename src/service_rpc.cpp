#include "service_rpc.hpp"
#include "rpc_codec.hpp"
#include "symbol_leads_preview.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/toolchain_profile.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <istream>
#include <limits>
#include <map>
#include <mutex>
#include <ostream>
#include <set>
#include <streambuf>
#include <thread>
#include <type_traits>

namespace diffzilla::rpc {
namespace {

constexpr std::size_t line_limit = 1024 * 1024;
constexpr std::size_t response_limit = 4 * 1024 * 1024;
constexpr std::size_t queue_limit = 64;
constexpr std::uint64_t exact_integer_limit = 9007199254740991ULL;

std::string serialize(const Json& value, std::size_t limit);

struct RpcError : std::runtime_error {
    int number;
    std::string category, code;
    RpcError(int number, std::string category, std::string code, std::string message)
        : std::runtime_error(std::move(message)), number(number), category(std::move(category)), code(std::move(code)) {}
};

[[noreturn]] void invalid(std::string message)
{
    throw RpcError(-32602, "protocol", "invalid_params", std::move(message));
}

void fields(const Json& value, std::initializer_list<std::string_view> names)
{
    if (!value.is_object()) invalid("Expected an object");
    for (auto item = value.begin(); item != value.end(); ++item) {
        if (std::find(names.begin(), names.end(), item.key()) == names.end()) invalid("Unknown field: " + item.key());
    }
}

const Json& required(const Json& value, std::string_view key)
{
    const auto found = value.find(std::string(key));
    if (found == value.end()) invalid("Missing field: " + std::string(key));
    return *found;
}

std::string text(const Json& value, std::size_t limit = text_field_limit)
{
    if (!value.is_string()) invalid("Expected a string");
    auto result = value.get<std::string>();
    if (result.size() > limit || result.find('\0') != std::string::npos) invalid("String exceeds its limit or contains NUL");
    return result;
}

std::string name(const Json& value, std::string_view key)
{
    auto result = text(required(value, key));
    if (result.empty()) invalid("Empty identity: " + std::string(key));
    return result;
}

std::string optional_text(const Json& value, std::string_view key)
{
    const auto found = value.find(std::string(key));
    return found == value.end() ? std::string{} : text(*found);
}

std::uint64_t quantity(const Json& value, std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max())
{
    return decode_quantity(value, maximum);
}

std::vector<std::size_t> names_list_replace_lines(const Json& params)
{
    const auto found = params.find("replace_lines");
    if (found == params.end()) return {};
    if (!found->is_array()) invalid("replace_lines must be a list of CSV line numbers");
    std::vector<std::size_t> lines;
    lines.reserve(found->size());
    for (const auto& value : *found)
        lines.push_back(static_cast<std::size_t>(quantity(value, std::numeric_limits<std::size_t>::max())));
    return lines;
}

std::size_t size(const Json& value, std::string_view key, std::size_t fallback, std::size_t maximum)
{
    const auto found = value.find(std::string(key));
    const auto result = found == value.end() ? fallback : static_cast<std::size_t>(quantity(*found, maximum));
    if (result == 0) invalid("Limit must be positive");
    return result;
}

bool boolean(const Json& value, std::string_view key, bool fallback = false)
{
    const auto found = value.find(std::string(key));
    if (found == value.end()) return fallback;
    if (!found->is_boolean()) invalid("Expected a boolean: " + std::string(key));
    return found->get<bool>();
}

std::filesystem::path path(const Json& value, std::string_view key)
{
    const auto input = name(value, key);
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(input.data()), input.size()));
}

std::string path_text(const std::filesystem::path& value)
{
    const auto utf8 = value.u8string();
    return {utf8.begin(), utf8.end()};
}

Json info(const SnapshotInfo& value)
{
    return {{"snapshot", value.handle.value}, {"project_id", value.project_id}, {"digest", value.digest},
            {"image_attached", value.image_attached}};
}

Json journal_problems(const std::vector<JournalProblem>& values)
{
    auto problems = Json::array();
    for (const auto& problem : values) {
        Json row{{"file", problem.file}, {"reason", problem.reason}};
        if (!problem.operation_id.empty()) row["operation_id"] = problem.operation_id;
        problems.push_back(std::move(row));
    }
    return problems;
}

Json info(const ProjectInfo& value)
{
    Json result{{"project", value.handle.value}, {"root", path_text(value.root)}, {"snapshot", info(value.snapshot)},
                {"mutation_frozen", value.mutation_frozen}};
    if (!value.warnings.empty()) result["warnings"] = value.warnings;
    if (!value.journal_problems.empty()) result["journal_problems"] = journal_problems(value.journal_problems);
    return result;
}

Json info(const DraftInfo& value)
{
    return {{"draft", value.handle.value}, {"project_id", value.project_id}, {"base_digest", value.base_digest},
            {"generation", hex_quantity(value.generation)}, {"dirty", value.dirty}, {"undo", value.undo}, {"redo", value.redo}};
}

std::string_view status(OperationStatus value)
{
    switch (value) {
    case OperationStatus::Intent: return "intent";
    case OperationStatus::Prepared: return "prepared";
    case OperationStatus::Committed: return "committed";
    case OperationStatus::NotCommitted: return "not_committed";
    case OperationStatus::Unknown: return "unknown";
    case OperationStatus::Abandoned: return "abandoned";
    }
    return "unknown";
}

Json info(const CommitResult& value)
{
    Json result = {{"operation_id", value.operation_id}, {"status", status(value.status)},
            {"snapshot", value.snapshot ? info(*value.snapshot) : Json(nullptr)}, {"receipt_id", value.receipt_id},
            {"before_digest", value.before_digest}, {"after_digest", value.after_digest},
            {"changed_ids", value.changed_ids}, {"expired", value.expired}, {"message", value.message}};
    if (!value.changed_digest.empty()) { result["changed_count"] = hex_quantity(value.changed_count); result["changed_digest"] = value.changed_digest; }
    return result;
}

Json changes(const ProjectChanges& value, bool compact = false)
{
    Json files = Json::array();
    for (const auto& file : value.files()) {
        if (compact) files.push_back({{"path", file.path},
            {"before_bytes", file.before ? Json(hex_quantity(file.before->size())) : Json(nullptr)},
            {"after_bytes", file.after ? Json(hex_quantity(file.after->size())) : Json(nullptr)},
            {"before_sha256", file.before ? sha256(*file.before) : std::string{}},
            {"after_sha256", file.after ? sha256(*file.after) : std::string{}}});
        else files.push_back({{"path", file.path}, {"before", file.before ? Json(*file.before) : Json(nullptr)},
                             {"after", file.after ? Json(*file.after) : Json(nullptr)}});
    }
    if (compact) {
        std::string ids; for (const auto& id : value.entities()) { ids += id; ids += '\n'; }
        return {{"before_digest", value.before_digest()}, {"after_digest", value.after_digest()},
            {"description", value.description()}, {"files", std::move(files)},
            {"entity_count", hex_quantity(value.entities().size())}, {"entity_digest", sha256(ids)}};
    }
    Json entities = Json::array();
    for (const auto& entity : value.entities()) entities.push_back(entity);
    return {{"before_digest", value.before_digest()}, {"after_digest", value.after_digest()},
            {"description", value.description()}, {"files", std::move(files)}, {"entities", std::move(entities)}};
}

// The relocations that lose a library alias, added to a reply only when there are some.
void put_cleared_aliases(Json& reply, const std::vector<ClearedReferenceAlias>& cleared, bool compact = false)
{
    if (cleared.empty()) return;
    if (compact) { reply["cleared_alias_count"] = hex_quantity(cleared.size()); return; }
    auto& list = reply["cleared_aliases"] = Json::array();
    for (const auto& use : cleared) list.push_back({{"relocation", use.reference_id}, {"alias", use.alias_id}});
}

std::string_view service_code(ServiceErrorCode code)
{
    switch (code) {
    case ServiceErrorCode::InvalidHandle: return "invalid_handle";
    case ServiceErrorCode::StaleGeneration: return "stale_generation";
    case ServiceErrorCode::InvalidPath: return "invalid_path";
    case ServiceErrorCode::LimitExceeded: return "limit_exceeded";
    case ServiceErrorCode::ProjectBusy: return "project_busy";
    case ServiceErrorCode::Conflict: return "conflict";
    case ServiceErrorCode::IdempotencyConflict: return "idempotency_conflict";
    case ServiceErrorCode::MutationFrozen: return "mutation_frozen";
    case ServiceErrorCode::InvalidRequest: return "invalid_request";
    }
    return "invalid_request";
}

std::string_view query_code(QueryErrorCode code)
{
    switch (code) {
    case QueryErrorCode::InvalidQuery: return "invalid_query";
    case QueryErrorCode::NotFound: return "not_found";
    case QueryErrorCode::ImageMismatch: return "image_mismatch";
    case QueryErrorCode::InvalidDefinition: return "invalid_definition";
    case QueryErrorCode::ValidationFailed: return "validation_failed";
    }
    return "invalid_query";
}

Json error(const Json& id, int number, std::string_view category, std::string_view code, std::string message,
           Json details = Json::object())
{
    details["category"] = category;
    details["code"] = code;
    return {{"jsonrpc", "2.0"}, {"id", id},
            {"error", {{"code", number}, {"message", std::move(message)}, {"data", std::move(details)}}}};
}

struct Context {
    std::string handle;
    bool draft = false;
    std::uint64_t generation = 0;
    std::string key() const { return (draft ? "draft:" : "view:") + handle; }
};

Context context(const Json& value)
{
    fields(value, {"view", "draft", "generation"});
    const bool draft = value.contains("draft");
    if (draft == value.contains("view")) invalid("Specify exactly one of view or draft");
    if (!draft && value.contains("generation")) invalid("View context does not take a draft generation");
    return {name(value, draft ? "draft" : "view"), draft,
            draft ? quantity(required(value, "generation")) : 0};
}

ServiceRead lease(MappingService& service, const Context& ctx)
{
    return ctx.draft ? service.read(DraftHandle{ctx.handle}, ctx.generation) : service.read(ViewHandle{ctx.handle});
}

AddressSpace address_space(const Json& params)
{
    const auto found = params.find("address_space");
    return found == params.end() ? AddressSpace::Va : decode_address_space(*found);
}

Rva address(const Json& input, const ProjectImage& image, AddressSpace space = AddressSpace::Va)
{
    return decode_address(input, image, space);
}

Json image_read(ServiceRead& read, Rva start, std::size_t count)
{
    const auto* image = read.image();
    if (!image) return {{"address", encode(start)}, {"size", hex_quantity(count)}, {"backing", "no_image"}, {"segments", Json::array()}};
    if (start.value >= image->image_size() || count > std::uint64_t{image->image_size()} - start.value) {
        throw QueryError(QueryErrorCode::InvalidQuery, "Read range leaves the image");
    }
    const std::uint64_t end = std::uint64_t{start.value} + count;
    std::vector<std::uint64_t> bounds{start.value, end};
    const auto boundary = [&](std::uint64_t point) { if (point > start.value && point < end) bounds.push_back(point); };
    boundary(image->header_size());
    for (const auto& section : image->sections()) {
        boundary(section.rva);
        boundary(std::uint64_t{section.rva} + section.raw_size);
        boundary(std::uint64_t{section.rva} + std::max(section.raw_size, section.virtual_size));
    }
    std::sort(bounds.begin(), bounds.end());
    bounds.erase(std::unique(bounds.begin(), bounds.end()), bounds.end());
    Json segments = Json::array();
    std::set<std::string> kinds;
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t i = 1; i < bounds.size(); ++i) {
        const Rva begin{static_cast<std::uint32_t>(bounds[i - 1])};
        const auto length = bounds[i] - bounds[i - 1];
        const auto offset = image->file_offset(begin, length);
        std::string backing = "unbacked";
        Json bytes = nullptr;
        if (offset) {
            backing = "file_bytes";
            std::string encoded;
            encoded.reserve(static_cast<std::size_t>(length) * 2);
            for (const auto byte : image->bytes().subspan(*offset, static_cast<std::size_t>(length))) {
                const auto value = std::to_integer<unsigned char>(byte);
                encoded += hex[value >> 4]; encoded += hex[value & 15];
            }
            bytes = std::move(encoded);
        } else {
            for (const auto& section : image->sections()) {
                if (begin.value >= std::uint64_t{section.rva} + section.raw_size
                    && bounds[i] <= std::uint64_t{section.rva} + section.virtual_size) {
                    backing = "virtual_zero_fill"; break;
                }
            }
        }
        kinds.insert(backing);
        segments.push_back({{"address", encode(begin)}, {"size", hex_quantity(length)}, {"backing", backing},
                            {"file_offset", offset ? Json(hex_quantity(*offset)) : Json(nullptr)}, {"bytes", std::move(bytes)}});
    }
    return {{"address", encode(start)}, {"size", hex_quantity(count)},
            {"backing", kinds.size() == 1 ? Json(*kinds.begin()) : Json("mixed")}, {"segments", std::move(segments)}};
}

ServiceJobOptions job_options(const ServiceRpcOptions& options)
{
    ServiceJobOptions result;
    result.limits = options.job_limits;
    result.limits.journal_entries_per_project = options.job_limits.retained;
    return result;
}

Json scan_summary(const ScanSummary& value)
{
    return {{"contributions", hex_quantity(value.contributions)}, {"instructions", hex_quantity(value.instructions)},
            {"added", hex_quantity(value.added)}, {"unbound", hex_quantity(value.unbound)},
            {"updated", hex_quantity(value.updated)}, {"unchanged", hex_quantity(value.unchanged)},
            {"withdrawn", hex_quantity(value.withdrawn)}, {"differing", hex_quantity(value.differing)},
            {"unproposed", hex_quantity(value.unproposed)}, {"skipped", hex_quantity(value.skipped)},
            {"unmapped", hex_quantity(value.unmapped)}, {"notes", value.notes}};
}

std::string_view job_kind(JobKind value)
{
    switch (value) {
    case JobKind::Scan: return "scan";
    case JobKind::Check: return "check";
    case JobKind::Export: return "export";
    case JobKind::Diff: return "diff";
    case JobKind::Repack: return "repack";
    case JobKind::ExportResources: return "export-resources";
    }
    return "check";
}

std::string_view job_state(JobState value)
{
    switch (value) {
    case JobState::Queued: return "queued";
    case JobState::Running: return "running";
    case JobState::Publishing: return "publishing";
    case JobState::Succeeded: return "completed";
    case JobState::Failed: return "failed";
    case JobState::Cancelled: return "cancelled";
    case JobState::Interrupted: return "interrupted";
    case JobState::ArtifactUnknown: return "unknown";
    }
    return "unknown";
}

std::string_view job_publication(JobPublication value)
{
    switch (value) {
    case JobPublication::None: return "none";
    case JobPublication::Reserved: return "reserved";
    case JobPublication::Publishing: return "publishing";
    case JobPublication::Published: return "published";
    case JobPublication::Unknown: return "unknown";
    }
    return "unknown";
}

Json info(const JobInfo& value)
{
    Json summary = Json::object();
    if (value.scan) summary["scan"] = scan_summary(*value.scan);
    if (value.export_summary) {
        const auto& exported = *value.export_summary;
        summary["export"] = {{"export_id", exported.export_id}, {"exported", hex_quantity(exported.exported)},
                             {"blocked", hex_quantity(exported.blocked)}, {"empty", hex_quantity(exported.empty)}};
    }
    return {{"job", value.handle.value}, {"kind", job_kind(value.kind)}, {"state", job_state(value.state)},
            {"project_id", value.project_id}, {"input_digest", value.input_digest},
            {"output", value.output ? Json(path_text(*value.output)) : Json(nullptr)},
            {"publication", job_publication(value.publication)}, {"phase", value.progress.phase},
            {"completed", hex_quantity(value.progress.completed)},
            {"total", value.progress.total ? Json(hex_quantity(*value.progress.total)) : Json(nullptr)},
            {"result_rows", hex_quantity(value.result_rows)}, {"result_bytes", hex_quantity(value.result_bytes)},
            {"cancel_requested", value.cancel_requested}, {"can_cancel", value.can_cancel},
            {"scan_applicable", value.scan_applicable}, {"error_code", value.error_code}, {"message", value.error},
            {"summary", std::move(summary)}};
}

Json job_row(const JobResultRow& row)
{
    return std::visit([](const auto& value) -> Json {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, Diagnostic>) return {{"kind", "diagnostic"}, {"value", encode(value)}};
        else if constexpr (std::is_same_v<T, ProjectReference>) return {{"kind", "reference"}, {"value", encode(value)}};
        else if constexpr (std::is_same_v<T, ExportUnit>) {
            const auto state = value.status == ExportStatus::Exported ? "exported" : value.status == ExportStatus::Blocked ? "blocked" : "empty";
            return {{"kind", "export_unit"}, {"value", {{"module_id", value.module_id}, {"unit_id",value.unit_id}, {"translation_unit",value.translation_unit}, {"source_view",value.source_view}, {"name", value.name},
                {"object_path", value.object_path}, {"sha256", value.sha256}, {"rebuilt_path", value.rebuilt_path},
                {"rebuilt_sha256", value.rebuilt_sha256}, {"status", state}, {"errors", hex_quantity(value.errors)},
                {"warnings", hex_quantity(value.warnings)}, {"diagnostic_count", hex_quantity(value.errors + value.warnings)}}}};
        } else if constexpr (std::is_same_v<T, JobDiffRow>) {
            return {{"kind", value.kind}, {"value", Json::parse(value.json)}};
        } else {
            return {{"kind", "artifact"}, {"value", {{"kind", value.kind}, {"path", path_text(value.path)},
                {"sha256", value.sha256}, {"bytes", hex_quantity(value.bytes)}}}};
        }
    }, row);
}

class Dispatcher {
public:
    Dispatcher(MappingService& service, const ServiceRpcOptions& options)
        : service_(service), jobs_(service, job_options(options)), job_limits_(options.job_limits) {}
    Json call(std::string_view method, const Json& p, std::size_t reply_bytes);
private:
    struct Cursor { Context ctx; std::uint64_t generation; ListingCursor native; };
    MappingService& service_;
    ServiceJobs jobs_;
    ServiceJobLimits job_limits_;
    std::mutex cursor_mutex_;
    std::map<std::string, Cursor> cursors_;
    std::deque<std::string> cursor_order_;
    std::uint64_t cursor_sequence_ = 0;
    Json listing_page(const Context& ctx, ServiceRead& read, const ListingPage& page);
    ListingCursor consume(const std::string& token, const Context& ctx, std::uint64_t generation);
    void drop_cursors(const std::string& key, std::optional<std::uint64_t> before_generation = std::nullopt);
};

void Dispatcher::drop_cursors(const std::string& key, std::optional<std::uint64_t> before_generation)
{
    std::lock_guard lock(cursor_mutex_);
    std::erase_if(cursors_, [&](const auto& entry) {
        return entry.second.ctx.key() == key && (!before_generation || entry.second.generation < *before_generation);
    });
    std::erase_if(cursor_order_, [&](const auto& token) { return !cursors_.contains(token); });
}

Json Dispatcher::listing_page(const Context& ctx, ServiceRead& read, const ListingPage& page)
{
    std::optional<std::string> token;
    if (page.continuation) {
        std::lock_guard lock(cursor_mutex_);
        std::size_t scoped = 0;
        for (const auto& entry : cursors_) if (entry.second.ctx.key() == ctx.key()) ++scoped;
        for (auto item = cursor_order_.begin(); item != cursor_order_.end() && (scoped >= 32 || cursors_.size() >= 256);) {
            const auto found = cursors_.find(*item);
            if (scoped >= 32 && found->second.ctx.key() != ctx.key()) { ++item; continue; }
            if (found->second.ctx.key() == ctx.key()) --scoped;
            cursors_.erase(found);
            item = cursor_order_.erase(item);
        }
        if (cursor_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
            throw RpcError(-32004, "cursor", "limit_exceeded", "Cursor identity space exhausted");
        }
        token = "cursor-" + hex_quantity(++cursor_sequence_);
        cursors_.emplace(*token, Cursor{ctx, read.generation(), *page.continuation});
        cursor_order_.push_back(*token);
    }
    return encode(page, token ? std::optional<std::string_view>(*token) : std::nullopt);
}

ListingCursor Dispatcher::consume(const std::string& token, const Context& ctx, std::uint64_t generation)
{
    std::lock_guard lock(cursor_mutex_);
    const auto found = cursors_.find(token);
    if (found == cursors_.end()) throw RpcError(-32004, "cursor", "stale_cursor", "Cursor expired or was consumed");
    if (found->second.ctx.key() != ctx.key()) throw RpcError(-32004, "cursor", "foreign_cursor", "Cursor belongs to another context");
    if (found->second.generation != generation) throw RpcError(-32004, "cursor", "stale_cursor", "Cursor belongs to an old generation");
    const auto result = found->second.native;
    cursors_.erase(found);
    std::erase(cursor_order_, token);
    return result;
}

Json Dispatcher::call(std::string_view method, const Json& p, std::size_t reply_bytes)
{
    if (method == "service.activity") {
        // Takes no project lock: it answers while the requests it lists run or wait.
        fields(p, {});
        auto requests = Json::array();
        for (const auto& row : service_.activity()) {
            Json value{{"method", row.method}, {"seconds", hex_quantity(row.seconds)}, {"phase", row.phase},
                       {"completed", hex_quantity(row.completed)},
                       {"total", row.total ? Json(hex_quantity(*row.total)) : Json(nullptr)}};
            if (!row.project.empty()) value["project"] = row.project;
            if (!row.path.empty()) value["path"] = row.path;
            if (!row.operation_id.empty()) value["operation_id"] = row.operation_id;
            requests.push_back(std::move(value));
        }
        return {{"requests", std::move(requests)}};
    }
    if (method == "service.capabilities") {
        fields(p, {});
        const auto function_limits = service_.function_limits();
        return {{"native_schema_versions", {1,2,3}},
                {"package_format", std::string(package_format_name)}, {"package_revision", package_format_revision},
                {"mapping_identity_version", 2},
                {"diff_configuration_version", 2},
                {"weak_externals", {{"object_emission", true}, {"live_projection", true}}},
                {"switch_storage_reproof_version", 3},
                {"supported_required_features", {{"function-owned-switch-storage", 2}, {"function-owned-comparison-storage", 1}, {"reference-source-classification", 1}, {"ordinary-data-view", 1}, {toolchain_feature, 2}, {"absolute-references", 1}, {"grouped-section-names", 1}, {"generated-symbol-roles", 1}, {"library-modules", 1}, {"create-module", 1}, {"claims-and-grades", 1}, {"symbol-lead", 1}, {"weak-externals", 1}, {"post-link-patches", 1}, {comparison_calls_feature, 1}}},
                {"switch_storage", {{"versions", {1,2}}, {"detail_bytes", hex_quantity(4096)},
                    {"csv_row_bytes", hex_quantity(4096)}, {"preview_prerequisites", hex_quantity(switch_preview_prerequisite_limit)},
                    {"owner_envelope_bytes", hex_quantity(65536)}, {"tables_per_owner", hex_quantity(8)},
                    {"ranges_per_owner", hex_quantity(32)}, {"executable_spans_per_owner", hex_quantity(16)},
                    {"dispatches_per_table", hex_quantity(8)}, {"lookups_per_table", hex_quantity(8)},
                    {"slots_per_table", hex_quantity(256)}, {"selector_range_bytes", hex_quantity(1024)},
                    {"selector_owner_bytes", hex_quantity(8192)}, {"aliases_per_owner", hex_quantity(16)},
                    {"padding_run_bytes", hex_quantity(15)}, {"proof_steps", hex_quantity(16777216)},
                    {"retained_proof_bytes", hex_quantity(64 * 1024 * 1024)}, {"staging_proof_bytes", hex_quantity(128 * 1024 * 1024)},
                    {"indexed_records", hex_quantity(1048576)}, {"decode_limits", encode(DiscoveryLimits{})}}},
                {"comparison_storage", {{"version", 1}, {"contract", "function-owned-comparison-storage-v1"},
                    {"preview_method", "inspect.switch_storage_preview"}, {"runtime_claims", "unproved"}}},
                {"reference_source_classification", {{"version",1},{"windows",4},{"consumer_bytes",512},{"view_bytes",8192},{"runtime_claims","unproved"}}},
                {"ordinary_data_views",{{"version",1},{"preview_method","inspect.data_view_preview"},
                    {"metadata_bytes",1048576},{"relations",4096}}},
                {"synchronous", {{"operations", hex_quantity(function_limits.synchronous_operations)},
                    {"staging_bytes", hex_quantity(function_limits.synchronous_staging_bytes)},
                    {"timeout_seconds", hex_quantity(function_limits.synchronous_timeout.count())}}},
                {"folds", {{"families", {"fold-group","fold-member","comparison-unit","fold-emission","fold-choice"}},
                    {"body_bytes",hex_quantity(64*1024)},{"export_object_bytes",hex_quantity(64*1024*1024)},
                    {"export_staging_bytes",hex_quantity(512*1024*1024)},{"selection_limit",hex_quantity(256)}}},
                {"protocol", "jsonrpc-2.0-ndjson"}, {"line_bytes", hex_quantity(line_limit)},
                {"catalog_page_limit", hex_quantity(catalog_page_limit)}, {"operation_batch_limit", hex_quantity(operation_batch_limit)},
                {"methods", {"service.capabilities", "service.activity", "project.open", "project.create", "project.attach", "project.pin", "project.refresh",
                 "project.close", "snapshot.close", "view.open", "view.close", "draft.begin", "draft.info", "draft.apply", "draft.preview",
                 "draft.check", "draft.undo", "draft.redo", "draft.discard", "draft.rebase", "draft.commit", "operation.status",
                 "operation.reconcile", "operation.abandon_unknown", "history.list", "history.get", "catalog.query", "inspect.reference",
                 "inspect.symbol", "inspect.claim", "inspect.contribution", "inspect.fold", "inspect.symbol_leads_preview", "inspect.switch_storage_preview", "inspect.switch_storage_reproof_preview", "inspect.data_view_preview", "fold.verify_preview", "reference.preview", "image.read", "listing.page", "listing.resume",
                 "listing.previous", "listing.sweep", "listing.decode", "history.reverse", "job.start", "job.status", "job.list",
                 "job.results", "job.cancel", "job.close", "job.apply_scan", "function.discover", "function.list",
                 "function.results", "function.close", "draft.promote_function",
                 "diff.name_proposals", "draft.apply_names", "names.plan", "draft.apply_names_list", "module.plan_from_objects", "draft.create_modules", "draft.move_symbol_owner"}},
                {"jobs", {{"workers", hex_quantity(job_limits_.workers)}, {"queued", hex_quantity(job_limits_.queued)},
                          {"retained", hex_quantity(job_limits_.retained)}, {"result_rows", hex_quantity(job_limits_.result_rows)},
                          {"result_bytes", hex_quantity(job_limits_.result_bytes)}}},
                {"functions", {{"retained", hex_quantity(function_limits.function_proposals)},
                               {"per_project", hex_quantity(function_limits.function_proposals_per_project)},
                               {"evidence_bytes", hex_quantity(function_limits.function_evidence_bytes)},
                               {"evidence_total_bytes", hex_quantity(function_limits.function_evidence_total_bytes)},
                               {"retained_bytes", hex_quantity(function_limits.function_retained_bytes)},
                               {"staging_bytes", hex_quantity(function_limits.function_staging_bytes)},
                               {"operations", hex_quantity(function_limits.function_operations)},
                               {"page_bytes", hex_quantity(function_limits.function_page_bytes)},
                               {"row_bytes", hex_quantity(function_limits.function_row_bytes)},
                               {"timeout_seconds", hex_quantity(static_cast<std::uint64_t>(function_limits.function_timeout.count()))},
                               {"discovery_limits", encode(DiscoveryLimits{})},
                               {"allocation_bytes", hex_quantity(1024 * 1024)}, {"detached_roots", hex_quantity(8)},
                               {"allocation_total_bytes", hex_quantity(4 * 1024 * 1024)}}},
                {"names", {{"facts_bytes", hex_quantity(function_limits.bulk_import_facts_bytes)},
                           {"retained_bytes", hex_quantity(function_limits.bulk_import_retained_bytes)},
                           {"staging_bytes", hex_quantity(function_limits.bulk_import_staging_bytes)},
                           {"timeout_seconds", hex_quantity(static_cast<std::uint64_t>(function_limits.bulk_import_timeout.count()))},
                           {"requires_import_root", true}}}
            };
    }
    if(method=="module.plan_from_objects") {
        fields(p,{"draft","generation","objects_folder","objects","page"});
        std::vector<std::string> objects;
        if(p.contains("objects")) {
            if(!p.at("objects").is_array()) invalid("objects must be a list of object paths");
            std::set<std::string> seen;
            for(const auto& value:p.at("objects")) {auto key=text(value);if(key.empty() || !seen.insert(key).second) invalid("Object paths must be nonempty and unique");objects.push_back(std::move(key));}
        }
        auto result=encode(service_.plan_modules_from_objects(DraftHandle{name(p,"draft")},quantity(required(p,"generation")),
            path(p,"objects_folder"),objects,decode_page_request(p.value("page",Json::object()))));
        (void)serialize(result,reply_bytes);return result;
    }
    if(method=="draft.create_modules") {
        fields(p,{"draft","generation","digest","description","ticked"});const DraftHandle draft{name(p,"draft")};
        std::vector<StableId> selected;
        std::optional<std::span<const StableId>> ticked;
        if (p.contains("ticked")) {
            const auto& rows = p.at("ticked");
            if (!rows.is_array()) invalid("ticked must be a list of symbol and relocation IDs");
            for (const auto& row : rows) selected.push_back(text(row));
            ticked = std::span<const StableId>(selected);
        }
        const auto value=service_.create_modules(draft,quantity(required(p,"generation")),name(p,"digest"),name(p,"description"),nullptr,ticked);
        if(value.operation.changed) drop_cursors("draft:"+draft.value,value.draft.generation);
        return encode(value);
    }
    if (method == "draft.move_symbol_owner")
    {
        fields(p, {"draft", "generation", "digest", "object", "symbol", "description", "preview"});
        const DraftHandle draft{name(p, "draft")};
        const auto value = service_.move_symbol_owner(draft, quantity(required(p, "generation")), name(p, "digest"),
                                                      name(p, "object"), name(p, "symbol"), name(p, "description"),
                                                      nullptr, boolean(p, "preview"));
        if (value.operation.changed)
            drop_cursors("draft:" + draft.value, value.draft.generation);
        auto result = encode(value);
        result["warnings"] = value.warnings;
        return result;
    }
    if (method == "diff.name_proposals") {
        fields(p,{"draft","generation","objects_folder","page","locate"});
        auto result=encode(service_.name_proposals(DraftHandle{name(p,"draft")},quantity(required(p,"generation")),
            path(p,"objects_folder"),decode_page_request(p.value("page",Json::object())),nullptr,boolean(p,"locate")));
        (void)serialize(result,reply_bytes);return result;
    }
    if (method == "draft.apply_names") {
        fields(p,{"draft","generation","digest","ticked","description"});const DraftHandle draft{name(p,"draft")};
        const auto& values=required(p,"ticked");if(!values.is_array())invalid("ticked must be a list of row numbers");
        std::vector<std::size_t> ticked;for(const auto& value:values)ticked.push_back(quantity(value));
        const auto result=service_.apply_names(draft,quantity(required(p,"generation")),name(p,"digest"),ticked,name(p,"description"));
        if(result.operation.changed)drop_cursors("draft:"+draft.value,result.draft.generation);
        return encode(result);
    }
    if (method == "names.plan") {
        fields(p, {"draft", "generation", "path", "rows", "page", "replace_lines"});
        const auto rows = p.contains("rows") ? decode_names_list_rows(p.at("rows")) : NamesListRows::Skipped;
        auto result = encode(service_.preview_names_list(DraftHandle{name(p, "draft")}, quantity(required(p, "generation")),
            path(p, "path"), rows, decode_page_request(p.value("page", Json::object())), nullptr,
            names_list_replace_lines(p), reply_bytes));
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method == "draft.apply_names_list") {
        fields(p, {"draft", "generation", "path", "expected_digest", "description", "confirm_uncalled_functions", "replace_lines"});
        const DraftHandle draft{name(p, "draft")};
        const auto value = service_.apply_names_list(draft, quantity(required(p, "generation")), path(p, "path"),
            name(p, "expected_digest"), name(p, "description"), boolean(p, "confirm_uncalled_functions"), nullptr,
            names_list_replace_lines(p));
        if (value.operation.changed) drop_cursors("draft:" + draft.value, value.draft.generation);
        return {{"draft", info(value.draft)}, {"changed", value.operation.changed}};
    }
    if (method == "function.discover") {
        fields(p, {"ctx", "address", "address_space", "limits"});
        const auto ctx = context(required(p, "ctx"));
        const auto limits = decode_discovery_limits(p.value("limits", Json::object()));
        const auto start = [&] {
            auto read = lease(service_, ctx);
            return address(required(p, "address"), read.project().image, address_space(p));
        }();
        const auto value = ctx.draft ? service_.discover(DraftHandle{ctx.handle}, ctx.generation, start, limits)
                                    : service_.discover(ViewHandle{ctx.handle}, start, limits);
        try {
            auto result = encode(value);
            (void)serialize(result, reply_bytes);
            return result;
        } catch (...) {
            try { service_.close_function(value.handle); } catch (...) {}
            throw;
        }
    }
    if (method == "function.list") {
        fields(p, {"project", "page"});
        auto result = encode(service_.function_list(ProjectHandle{name(p, "project")},
                             decode_page_request(p.value("page", Json::object()))));
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method == "function.results") {
        fields(p, {"proposal", "collection", "page"});
        auto result = encode(service_.function_results(FunctionProposalHandle{name(p, "proposal")},
                             decode_function_collection(required(p, "collection")),
                             decode_page_request(p.value("page", Json::object()))));
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method == "function.close") {
        fields(p, {"proposal"});
        service_.close_function(FunctionProposalHandle{name(p, "proposal")});
        return {{"closed", true}};
    }
    if (method == "draft.promote_function") {
        fields(p, {"draft", "generation", "proposal", "description", "review"});
        const DraftHandle draft{name(p, "draft")};
        const auto generation = quantity(required(p, "generation"));
        const auto review = [&] {
            auto read = service_.read(draft, generation);
            return decode_function_review(required(p, "review"), read.project().image);
        }();
        const auto encode_result = [](const DraftPromotionResult& value) -> Json {
            return {{"draft", info(value.draft)}, {"definition", encode(value.definition)}, {"operation", encode(value.operation)}};
        };
        const auto value = service_.promote_function(draft, generation, FunctionProposalHandle{name(p, "proposal")},
            review, name(p, "description"), nullptr, [&](const DraftPromotionResult& candidate) {
                (void)serialize(encode_result(candidate), reply_bytes);
            });
        if (value.definition.changed) drop_cursors("draft:" + draft.value, value.draft.generation);
        return encode_result(value);
    }
    if (method == "job.start") {
        const auto kind = name(p, "kind");
        if (kind == "scan") fields(p, {"kind", "snapshot", "scope"});
        else if (kind == "check") fields(p, {"kind", "snapshot", "module_id", "full"});
        else if (kind == "export") fields(p, {"kind", "snapshot", "output", "module_id", "rebuilt", "options"});
        else if (kind == "repack" || kind == "export-resources") fields(p, {"kind", "snapshot", "output"});
        else if (kind == "diff") fields(p, {"kind", "snapshot", "unit_id", "symbol_id", "rebuilt", "row_limit",
                                            "data_mode", "string_encoding", "word_size", "fixes"});
        else invalid("Unknown job kind");
        const SnapshotHandle snapshot{name(p, "snapshot")};
        if (kind == "scan") {
            const auto& input = required(p, "scope");
            fields(input, {"module_id", "contribution_id", "start", "end", "address_space"});
            const bool range = input.contains("start") || input.contains("end");
            if (static_cast<int>(input.contains("module_id")) + static_cast<int>(input.contains("contribution_id"))
                + static_cast<int>(range) != 1) invalid("Scan requires exactly one module, contribution or range scope");
            if (!range && input.contains("address_space")) invalid("Address space requires a range scope");
            ScanScope scope;
            if (input.contains("module_id")) scope.module_id = name(input, "module_id");
            else if (input.contains("contribution_id")) scope.contribution_id = name(input, "contribution_id");
            else {
                const auto captured = service_.get_saved_snapshot(snapshot);
                scope.begin = address(required(input, "start"), captured.project().image, address_space(input));
                scope.end = address(required(input, "end"), captured.project().image, address_space(input)).value;
                if (scope.end <= scope.begin->value) invalid("Scan end must follow its start");
            }
            return info(jobs_.start_scan(snapshot, scope));
        }
        if (kind == "check") return info(jobs_.start_check(snapshot, optional_text(p, "module_id"), boolean(p, "full")));
        if (kind == "diff") {
            ServiceJobs::DiffRequest request;
            request.unit_id = optional_text(p, "unit_id");
            request.symbol_id = optional_text(p, "symbol_id");
            if (p.contains("rebuilt")) request.rebuilt = path(p, "rebuilt");
            if (p.contains("row_limit")) request.row_limit = quantity(required(p, "row_limit"));
            request.data_mode = optional_text(p, "data_mode");
            request.fixes = boolean(p, "fixes");
            request.string_encoding = optional_text(p, "string_encoding");
            if (p.contains("word_size")) request.word_size = static_cast<unsigned>(std::min<std::size_t>(quantity(required(p, "word_size")), 1000));
            return info(jobs_.start_diff(snapshot, request));
        }
        const auto output = path(p, "output");
        if (kind == "export") return info(jobs_.start_export(snapshot, output, optional_text(p, "module_id"),
                                                           p.contains("rebuilt") ? std::optional(path(p, "rebuilt")) : std::nullopt,
                                                           decode_export_options(p.value("options",Json::object()))));
        if (kind == "repack") return info(jobs_.start_repack(snapshot, output));
        return info(jobs_.start_export_resources(snapshot, output));
    }
    if (method == "job.status" || method == "job.cancel" || method == "job.close") {
        fields(p, {"job"});
        const JobHandle handle{name(p, "job")};
        if (method == "job.status") return info(jobs_.status(handle));
        if (method == "job.cancel") return info(jobs_.cancel(handle));
        jobs_.close(handle); return {{"closed", true}};
    }
    if (method == "job.results" || method == "job.list") {
        fields(p, method == "job.results" ? std::initializer_list<std::string_view>{"job", "page"}
                                          : std::initializer_list<std::string_view>{"project", "page"});
        const auto page = decode_page_request(p.value("page", Json::object()));
        Json rows = Json::array();
        if (method == "job.results") {
            const auto value = jobs_.results(JobHandle{name(p, "job")}, page);
            for (const auto& row : value.entries) rows.push_back(job_row(row));
            return {{"total", hex_quantity(value.total)}, {"offset", hex_quantity(value.offset)}, {"entries", std::move(rows)},
                    {"next_offset", value.next_offset ? Json(hex_quantity(*value.next_offset)) : Json(nullptr)}};
        }
        const auto value = jobs_.list(ProjectHandle{name(p, "project")}, page);
        for (const auto& row : value.entries) rows.push_back(info(row));
        return {{"total", hex_quantity(value.total)}, {"offset", hex_quantity(value.offset)}, {"entries", std::move(rows)},
                {"next_offset", value.next_offset ? Json(hex_quantity(*value.next_offset)) : Json(nullptr)}};
    }
    if (method == "job.apply_scan") {
        fields(p, {"job", "draft", "generation", "description"});
        const auto value = jobs_.apply_scan(JobHandle{name(p, "job")}, DraftHandle{name(p, "draft")},
                                            quantity(required(p, "generation")), name(p, "description"));
        drop_cursors("draft:" + value.draft.handle.value, value.draft.generation);
        return {{"draft", info(value.draft)}, {"scan", scan_summary(value.scan)}, {"operation", encode(value.operation)}};
    }
    if (method == "history.reverse") {
        fields(p, {"project", "receipt_id", "description"});
        return info(service_.begin_reversal(ProjectHandle{name(p, "project")}, name(p, "receipt_id"), name(p, "description")));
    }
    if (method == "project.open") {
        fields(p, {"path", "image"});
        return info(service_.open_project(path(p, "path"), p.contains("image") ? std::optional(path(p, "image")) : std::nullopt));
    }
    if (method == "project.create") {
        fields(p, {"path", "image", "name", "seed_imports"});
        return info(service_.create_project(path(p, "path"), path(p, "image"), {optional_text(p, "name"), boolean(p, "seed_imports")}));
    }
    if (method == "project.attach") {
        fields(p, {"project", "image"}); return info(service_.attach_image(ProjectHandle{name(p, "project")}, path(p, "image")));
    }
    if (method == "project.pin" || method == "project.refresh") {
        fields(p, {"project"});
        const ProjectHandle handle{name(p, "project")};
        return info(method == "project.pin" ? service_.pin(handle) : service_.refresh(handle));
    }
    if (method == "project.close") {
        fields(p, {"project"}); service_.close_project(ProjectHandle{name(p, "project")}); return {{"closed", true}};
    }
    if (method == "snapshot.close") {
        fields(p, {"snapshot"}); service_.close_snapshot(SnapshotHandle{name(p, "snapshot")}); return {{"closed", true}};
    }
    if (method == "view.open") {
        fields(p, {"snapshot"}); return {{"view", service_.open_view(SnapshotHandle{name(p, "snapshot")}).value}};
    }
    if (method == "view.close") {
        fields(p, {"view"}); const auto handle = name(p, "view"); service_.close_view(ViewHandle{handle});
        drop_cursors("view:" + handle); return {{"closed", true}};
    }
    if (method == "draft.begin") {
        fields(p, {"snapshot"}); return info(service_.begin_draft(SnapshotHandle{name(p, "snapshot")}));
    }
    if (method == "draft.info") { fields(p, {"draft"}); return info(service_.draft_info(DraftHandle{name(p, "draft")})); }
    if (method == "draft.apply") {
        fields(p, {"draft", "generation", "operations", "definition", "seed", "symbol_lead_plan", "description"});
        if (static_cast<int>(p.contains("operations")) + static_cast<int>(p.contains("definition")) + static_cast<int>(p.contains("seed"))
            + static_cast<int>(p.contains("symbol_lead_plan")) != 1) {
            invalid("Supply exactly one of operations, definition, seed or symbol_lead_plan");
        }
        const DraftHandle handle{name(p, "draft")}; const auto generation = quantity(required(p, "generation"));
        std::vector<Operation> operations;
        std::optional<DefineDescriptor> definition;
        if (p.contains("operations") || p.contains("definition") || p.contains("symbol_lead_plan")) {
            auto read = service_.read(handle, generation);
            if (p.contains("symbol_lead_plan")) {
                if (!read.image()) invalid("Symbol lead apply requires an attached matching image");
                const auto reviewed = detail::verify_symbol_leads_plan(read.project(), *read.image(), p["symbol_lead_plan"]);
                operations = decode_operation_batch(reviewed, read.project().image);
            } else if (p.contains("operations")) operations = decode_operation_batch(p["operations"], read.project().image);
            else definition = decode_definition(p["definition"], read.project().image);
        }
        Json result;
        if (p.contains("seed")) {
            if (text(p["seed"]) != "imports") invalid("Unknown seed kind");
            const auto applied = service_.apply_seed_imports(handle, generation, optional_text(p, "description"));
            result = {{"draft", info(applied.draft)}, {"seed", {{"symbols", hex_quantity(applied.seed.symbols)},
                      {"sections_added", hex_quantity(applied.seed.sections_added)}, {"sections_changed", hex_quantity(applied.seed.sections_changed)}}}};
        } else if (definition) {
            const auto applied = service_.apply_definition(handle, generation, *definition, optional_text(p, "description"));
            result = {{"draft", info(applied.draft)}, {"definition", encode(applied.definition)}};
        } else {
            const auto applied = service_.apply(handle, generation, operations, optional_text(p, "description"));
            result = {{"draft", info(applied.draft)}, {"operation", encode(applied.operation)}, {"operations", encode_operations(operations)}};
            put_cleared_aliases(result, applied.cleared_aliases);
        }
        drop_cursors("draft:" + handle.value, quantity(result["draft"]["generation"])); return result;
    }
    if (method == "draft.preview" || method == "draft.check" || method == "draft.undo" || method == "draft.redo"
        || method == "draft.discard" || method == "draft.rebase") {
        if (method == "draft.preview") fields(p, {"draft", "generation", "description", "compact"});
        else if (method == "draft.check") fields(p, {"draft", "generation", "module_id"});
        else fields(p, {"draft", "generation"});
        const DraftHandle handle{name(p, "draft")}; const auto generation = quantity(required(p, "generation"));
        if (method == "draft.preview") {
            const auto value = service_.preview(handle, generation, optional_text(p, "description"));
            const bool compact = boolean(p, "compact");
            Json result{{"draft", info(value.draft)}, {"changes", changes(value.changes, compact)}};
            put_cleared_aliases(result, value.cleared_aliases, compact);
            return result;
        }
        if (method == "draft.check") {
            Json diagnostics = Json::array();
            for (const auto& value : service_.check(handle, generation, optional_text(p, "module_id"))) diagnostics.push_back(encode(value));
            return {{"diagnostics", std::move(diagnostics)}};
        }
        Json result;
        if (method == "draft.undo") result = info(service_.undo(handle, generation));
        else if (method == "draft.redo") result = info(service_.redo(handle, generation));
        else if (method == "draft.rebase") {
            const auto value = service_.rebase(handle, generation); result = {{"draft", info(value.draft)}, {"changed_ids", value.changed_ids}};
        } else { service_.discard(handle, generation); result = {{"discarded", true}}; }
        if (method == "draft.discard") drop_cursors("draft:" + handle.value);
        else drop_cursors("draft:" + handle.value, quantity(method == "draft.rebase" ? result["draft"]["generation"] : result["generation"]));
        return result;
    }
    if (method == "draft.commit") {
        fields(p, {"project", "draft", "generation", "operation_id", "description"});
        const CommitRequest request{DraftHandle{name(p, "draft")}, quantity(required(p, "generation")),
                                    name(p, "operation_id"), optional_text(p, "description")};
        const auto value = service_.commit(ProjectHandle{name(p, "project")}, request);
        if (value.status == OperationStatus::Committed) drop_cursors("draft:" + request.draft.value);
        return info(value);
    }
    if (method == "operation.abandon_unknown" && p.is_object() && p.contains("journal_file")) {
        // A journal file that does not load is moved out of the journal; it is never deleted.
        fields(p, {"project", "journal_file"});
        const auto value = service_.quarantine_journal_file(ProjectHandle{name(p, "project")}, name(p, "journal_file"));
        Json result{{"journal_file", value.file}, {"moved_to", value.moved_to}, {"mutation_frozen", value.mutation_frozen},
                    {"warnings", value.warnings}};
        if (!value.journal_problems.empty()) result["journal_problems"] = journal_problems(value.journal_problems);
        return result;
    }
    if (method == "operation.status" || method == "operation.reconcile" || method == "operation.abandon_unknown") {
        if (method == "operation.status") fields(p, {"project", "operation_id", "page"}); else fields(p, {"project", "operation_id"});
        const ProjectHandle handle{name(p, "project")}; const auto id = name(p, "operation_id");
        auto result = info(method == "operation.status" ? service_.operation_status(handle, id)
            : method == "operation.reconcile" ? service_.reconcile(handle, id) : service_.abandon_unknown(handle, id));
        if (p.contains("page")) {
            const auto ids = service_.operation_ids(handle, id, decode_page_request(p.at("page")));
            result["ids"] = {{"total", hex_quantity(ids.total)}, {"offset", hex_quantity(ids.offset)}, {"entries", ids.entries},
                {"next_offset", ids.next_offset ? Json(hex_quantity(*ids.next_offset)) : Json(nullptr)}};
        }
        return result;
    }
    if (method == "history.list") {
        fields(p, {"project", "page", "compact"});
        const auto value = service_.history(ProjectHandle{name(p, "project")}, decode_page_request(p.value("page", Json::object())), boolean(p, "compact"));
        Json entries = Json::array();
        for (const auto& entry : value.entries) {
            Json row{{"id", entry.id}, {"before_digest", entry.before_digest}, {"after_digest", entry.after_digest}};
            if (boolean(p, "compact")) {
                row["changed_count"] = hex_quantity(entry.changed_count); row["changed_digest"] = entry.changed_digest;
            } else row["changed_ids"] = entry.changed_ids;
            entries.push_back(std::move(row));
        }
        return {{"total", hex_quantity(value.total)}, {"offset", hex_quantity(value.offset)}, {"entries", std::move(entries)},
                {"next_offset", value.next_offset ? Json(hex_quantity(*value.next_offset)) : Json(nullptr)}};
    }
    if (method == "history.get") {
        fields(p, {"project", "receipt_id", "compact"}); return changes(service_.receipt(ProjectHandle{name(p, "project")}, name(p, "receipt_id")), boolean(p, "compact"));
    }
    if (method == "catalog.query") {
        fields(p, {"ctx", "catalog", "query", "page"});
        auto read = lease(service_, context(required(p, "ctx")));
        const auto catalog = name(p, "catalog"); const auto query = p.value("query", Json::object());
        const auto page = decode_page_request(p.value("page", Json::object()));
        const auto& image = read.project().image; const auto& queries = read.queries();
        if (catalog=="fold-group" || catalog=="fold-member" || catalog=="comparison-unit" || catalog=="fold-emission" || catalog=="fold-choice")
            return encode(query_fold_records(read.project(),catalog,decode_fold_query(query),page));
        if (catalog == "module") return encode(queries.modules(decode_module_query(query, image), page));
        if (catalog == "section") return encode(queries.sections(decode_section_query(query, image), page));
        if (catalog == "contribution") return encode(queries.contributions(decode_contribution_query(query, image), page));
        if (catalog == "symbol" || catalog == "claim") {
            auto criteria = query;
            if (!criteria.is_object()) invalid("Catalog query must be an object");
            const auto grade = criteria.contains("grade")
                ? std::optional(parse_evidence_grade(name(criteria, "grade"))) : std::nullopt;
            const auto axis = criteria.contains("axis")
                ? std::optional(parse_grade_axis(name(criteria, "axis"))) : std::nullopt;
            if (axis && !grade) invalid("axis requires grade");
            criteria.erase("grade");
            criteria.erase("axis");
            const auto graded = grade
                ? graded_subjects(project_grades(read.project()), catalog == "symbol" ? GradeSubject::Symbol : GradeSubject::Claim, *grade, axis)
                : std::set<StableId, std::less<>>{};
            if (catalog == "symbol") {
                const auto selected = decode_symbol_query(criteria, image);
                if (!grade) return encode(queries.symbols(selected, page));
                return encode(queries.symbols(selected, page, [&](const auto& symbol) { return graded.contains(symbol.id); }));
            }
            fields(criteria, {"id", "section", "owner", "candidate_owner"});
            const auto id = optional_text(criteria, "id"), section = optional_text(criteria, "section");
            const auto owner = optional_text(criteria, "owner"), candidate = optional_text(criteria, "candidate_owner");
            auto claims = project_claims(read.project());
            std::erase_if(claims, [&](const Claim& claim) {
                return (!id.empty() && claim.id != id) || (!section.empty() && claim.section != section) ||
                    (!owner.empty() && claim.owner != owner) || (!candidate.empty() && claim.candidate_owner != candidate) ||
                    (grade && !graded.contains(claim.id));
            });
            std::ranges::sort(claims, {}, &Claim::id);
            if (page.offset > claims.size()) invalid("Page offset exceeds result size");
            const auto end = page.offset + std::min(page.limit, claims.size() - page.offset);
            auto entries = Json::array();
            for (auto i = page.offset; i < end; ++i) entries.push_back(encode(claims[i]));
            return {{"total", hex_quantity(claims.size())}, {"offset", hex_quantity(page.offset)}, {"entries", std::move(entries)},
                {"next_offset", end < claims.size() ? Json(hex_quantity(end)) : Json(nullptr)}};
        }
        if (catalog == "type") return encode(queries.types(decode_type_query(query), page));
        if (catalog == "ref") return encode(queries.references(decode_reference_query(query, image), page));
        if (catalog == "diagnostic") return encode(queries.diagnostics(decode_diagnostic_query(query), page));
        if (catalog == "metadata") return encode(queries.metadata(decode_metadata_query(query, image), page));
        if (catalog == "gap") {
            fields(query, {"section", "conflict"});
            auto entries = allocation_gaps(read.project());
            const auto section = optional_text(query, "section");
            if (!section.empty() && std::none_of(read.project().sections.begin(), read.project().sections.end(),
                                                [&](const auto& value) { return value.id == section; })) invalid("Unknown section ID");
            const auto conflict = query.contains("conflict") ? std::optional(boolean(query, "conflict")) : std::nullopt;
            std::erase_if(entries, [&](const auto& value) {
                return (!section.empty() && value.section_id != section) || (conflict && value.conflict != *conflict);
            });
            if (page.offset > entries.size()) invalid("Page offset exceeds result size");
            const auto end = page.offset + std::min(page.limit, entries.size() - page.offset);
            Json rows = Json::array();
            for (auto i = page.offset; i < end; ++i) {
                const auto& value = entries[i];
                rows.push_back({{"section_id", value.section_id}, {"start", encode(value.start)}, {"end", hex_quantity(value.end)},
                                {"conflict", value.conflict}, {"first_id", value.first_id}, {"second_id", value.second_id}});
            }
            return {{"total", hex_quantity(entries.size())}, {"offset", hex_quantity(page.offset)}, {"entries", std::move(rows)},
                    {"next_offset", end < entries.size() ? Json(hex_quantity(end)) : Json(nullptr)}};
        }
        invalid("Unknown catalog");
    }
    if(method=="inspect.data_view_preview") {
        fields(p,{"ctx","owner_id","detail"});const auto ctx=context(required(p,"ctx"));
        const auto owner=name(p,"owner_id"),detail=name(p,"detail");
        const auto value=ctx.draft?service_.preview_data_view(DraftHandle{ctx.handle},ctx.generation,owner,detail)
            :service_.preview_data_view(ViewHandle{ctx.handle},owner,detail);
        auto result=encode(value);(void)serialize(result,reply_bytes);return result;
    }
    if (method == "inspect.switch_storage_reproof_preview") {
        fields(p, {"ctx", "roots", "prerequisite_operations"});
        const auto ctx = context(required(p, "ctx"));
        const auto roots = decode_switch_storage_reproof_roots(required(p, "roots"));
        std::vector<Operation> prerequisites;
        if (p.contains("prerequisite_operations")) {
            const auto& input = p.at("prerequisite_operations");
            if (!input.is_array() || input.size() > operation_batch_limit - roots.size())
                invalid("Switch reproof prerequisites plus roots must not exceed 1024 operations");
            if (!input.empty()) {
                auto read = lease(service_, ctx);
                prerequisites = decode_operation_batch(input, read.project().image);
            }
        }
        const auto value = ctx.draft
            ? service_.preview_switch_storage_reproof(DraftHandle{ctx.handle}, ctx.generation, roots, prerequisites)
            : service_.preview_switch_storage_reproof(ViewHandle{ctx.handle}, roots, prerequisites);
        auto result = encode(value);
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method == "inspect.symbol_leads_preview") {
        fields(p, {"ctx"});
        const auto ctx = context(required(p, "ctx"));
        auto read = lease(service_, ctx);
        if (!read.image()) invalid("Symbol lead preview requires an attached matching image");
        auto result = detail::preview_symbol_leads(read.project(), *read.image());
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method == "inspect.switch_storage_preview") {
        fields(p, {"ctx", "owner_id", "detail", "prerequisite_operations"});
        const auto ctx = context(required(p, "ctx"));
        std::vector<Operation> prerequisites;
        if (p.contains("prerequisite_operations")) {
            const auto& input = p.at("prerequisite_operations");
            if (!input.is_array() || input.size() > switch_preview_prerequisite_limit)
                invalid("Switch preview prerequisites must be an array of at most "
                    + std::to_string(switch_preview_prerequisite_limit) + " operations");
            if (!input.empty()) {
                auto read = lease(service_, ctx);
                prerequisites = decode_operation_batch(input, read.project().image);
            }
        }
        const auto owner = name(p, "owner_id");
        const auto detail = name(p, "detail");
        const auto value = ctx.draft
            ? service_.preview_switch_storage(DraftHandle{ctx.handle}, ctx.generation, owner, detail, prerequisites)
            : service_.preview_switch_storage(ViewHandle{ctx.handle}, owner, detail, prerequisites);
        auto result = encode(value);
        (void)serialize(result, reply_bytes);
        return result;
    }
    if (method=="inspect.fold") {
        fields(p,{"ctx","family","id"});
        auto read=lease(service_,context(required(p,"ctx")));
        const auto family=name(p,"family");FoldQuery query;query.id=name(p,"id");
        auto page=query_fold_records(read.project(),family,query,{0,1});
        if(page.entries.empty()) invalid("Fold record not found");
        Json result{{"family",family},{"record",encode(page.entries[0])},{"generation",hex_quantity(read.generation())}};
        StableId group;
        std::visit([&](const auto& row) {
            using T=std::decay_t<decltype(row)>;
            if constexpr(std::is_same_v<T,FoldGroup>) group=row.id;
            else if constexpr(std::is_same_v<T,FoldMember>) group=row.group_id;
            else if constexpr(std::is_same_v<T,FoldEmission> || std::is_same_v<T,FoldReferenceChoice>) {
                const auto member_id=[&]() { if constexpr(std::is_same_v<T,FoldEmission>) return row.member_id; else return row.target_member_id; }();
                const auto member=std::ranges::find(read.project().fold_members,member_id,&FoldMember::id);
                if(member!=read.project().fold_members.end()) group=member->group_id;
            }
        },page.entries[0]);
        if(!group.empty()) {
            const auto& project=read.project();const auto g=std::ranges::find(project.fold_groups,group,&FoldGroup::id);
            result["group"]=encode(*g);
            result["body"]=encode(*std::ranges::find(project.symbols,g->body_symbol_id,&ProjectSymbol::id));
            result["allocation"]=encode(*std::ranges::find(project.contributions,g->contribution_id,&Contribution::id));
            result["current_dependency_digest"]=fold_dependency_digest(project,g->id);
            result["verification_current"]=!g->verification_digest.empty() && g->verification_digest==result["current_dependency_digest"].get<std::string>();
            FoldQuery related;related.group=group;
            result["members"]=hex_quantity(query_fold_records(project,"fold-member",related,{0,1}).total);
            result["emissions"]=hex_quantity(query_fold_records(project,"fold-emission",related,{0,1}).total);
            result["choices"]=hex_quantity(query_fold_records(project,"fold-choice",related,{0,1}).total);
        }
        return result;
    }
    if(method=="fold.verify_preview") {
        fields(p,{"ctx","id","page"});
        auto read=lease(service_,context(required(p,"ctx")));
        if(!read.image()) invalid("Fold verification requires an attached matching image");
        auto preview=preview_fold_verification(read.project(),*read.image(),name(p,"id"));
        const auto page=decode_page_request(p.value("page",Json::object()));
        if(page.offset>preview.diagnostics.size()) invalid("Diagnostic page offset exceeds total");
        const auto end=page.offset+std::min(page.limit,preview.diagnostics.size()-page.offset);
        Json entries=Json::array();for(auto i=page.offset;i<end;++i) entries.push_back(encode(preview.diagnostics[i]));
        return {{"group",preview.group_id},{"dependency_digest",preview.dependency_digest},{"valid",preview.valid},
            {"byte_basis",preview.compiler_patch_set_sha256.empty()?"raw-image":"compiler-preimage-v1"},
            {"post_link_patch_set_sha256",preview.compiler_patch_set_sha256.empty()?Json(nullptr):Json(preview.compiler_patch_set_sha256)},
            {"generation",hex_quantity(read.generation())},{"diagnostics",{{"total",hex_quantity(preview.diagnostics.size())},
                {"offset",hex_quantity(page.offset)},{"entries",std::move(entries)},
                {"next_offset",end<preview.diagnostics.size()?Json(hex_quantity(end)):Json(nullptr)}}}};
    }
    if (method == "inspect.reference" || method == "inspect.symbol" || method == "inspect.claim" || method == "inspect.contribution") {
        fields(p, {"ctx", "id"}); auto read = lease(service_, context(required(p, "ctx"))); const auto id = name(p, "id");
        if (method == "inspect.reference") {
            auto result = encode(inspect_project_reference(read.project(), read.listing(), id, read.image()));
            FoldQuery query; query.reference=id;
            const auto page=query_fold_records(read.project(),"fold-choice",query,{0,128});
            Json choices=Json::array(); for(const auto& row:page.entries) choices.push_back(encode(row));
            result["contextual_choices"]={{"total",hex_quantity(page.total)},{"entries",std::move(choices)},
                {"next_offset",page.next_offset?Json(hex_quantity(*page.next_offset)):Json(nullptr)}};
            return result;
        }
        if (method == "inspect.claim") {
            const auto claims = project_claims(read.project());
            const auto claim = std::ranges::find(claims, id, &Claim::id);
            if (claim == claims.end()) throw QueryError(QueryErrorCode::NotFound, "Claim not found: " + id);
            return {{"claim", encode(*claim)}, {"grades", annotation_grades(read.project(), GradeSubject::Claim, id, read.image())}};
        }
        if (method == "inspect.symbol") {
            auto result = encode(inspect_project_symbol(read.project(), read.listing(), id));
            result["grades"] = annotation_grades(read.project(), GradeSubject::Symbol, id, read.image());
            auto origins = Json::array();
            for (const auto& origin : project_claim_origins(read.project()))
                if (origin.symbol == id) origins.push_back(encode(origin));
            result["claim_origins"] = std::move(origins);
            return result;
        }
        return encode(inspect_project_contribution(read.project(), read.listing(), id));
    }
    if (method == "reference.preview") {
        fields(p, {"ctx", "reference_id", "target_id"}); auto read = lease(service_, context(required(p, "ctx")));
        return encode(preview_reference_rebind(read.listing(), name(p, "reference_id"), name(p, "target_id")).reference);
    }
    if (method == "image.read") {
        fields(p, {"ctx", "address", "address_space", "size"}); auto read = lease(service_, context(required(p, "ctx")));
        return image_read(read, address(required(p, "address"), read.project().image, address_space(p)), size(p, "size", 256, 64 * 1024));
    }
    if (method == "listing.page" || method == "listing.resume" || method == "listing.previous" || method == "listing.sweep" || method == "listing.decode") {
        if (method == "listing.page") fields(p, {"ctx", "address", "address_space", "limit"});
        else if (method == "listing.resume") fields(p, {"ctx", "cursor", "limit"});
        else if (method == "listing.previous") fields(p, {"ctx", "address", "address_space"});
        else if (method == "listing.sweep") fields(p, {"ctx", "address", "address_space", "stop_at_transfer"});
        else fields(p, {"ctx", "addresses", "address_space"});
        const auto ctx = context(required(p, "ctx"));
        if (method == "listing.decode" && ctx.draft) invalid("Decode seeds require a view context");
        auto read = lease(service_, ctx);
        if (method == "listing.resume") {
            const auto limit = size(p, "limit", 256, 256);
            const auto cursor = consume(name(p, "cursor"), ctx, read.generation());
            const auto page = [&] {
                try { return read.listing().resume(cursor, limit); }
                catch (const ValidationError& failure) { throw RpcError(-32004, "cursor", "stale_cursor", failure.what()); }
            }();
            return listing_page(ctx, read, page);
        }
        if (method == "listing.decode") {
            const auto& input = required(p, "addresses");
            if (!input.is_array() || input.size() > 256) invalid("Decode seeds must be an array of at most 256 addresses");
            const auto space = address_space(p);
            std::vector<Rva> seeds;
            for (const auto& seed : input) seeds.push_back(address(seed, read.project().image, space));
            read.listing().set_decode_seeds(std::move(seeds)); drop_cursors(ctx.key());
            Json result = Json::array(); for (const auto seed : read.listing().decode_seeds()) result.push_back(encode(seed));
            return {{"addresses", std::move(result)}};
        }
        const auto start = address(required(p, "address"), read.project().image, address_space(p));
        if (method == "listing.previous") {
            const auto previous = read.listing().previous(start); return {{"address", previous ? encode(*previous) : Json(nullptr)}};
        }
        if (method == "listing.sweep") return encode(read.listing().sweep(start, boolean(p, "stop_at_transfer", true)));
        return listing_page(ctx, read, read.listing().page(start, size(p, "limit", 256, 256)));
    }
    throw RpcError(-32601, "protocol", "method_not_found", "Unknown method. Use names.plan and draft.apply_names_list for a names list");
}

Json parse(const std::string& line)
{
    std::size_t depth = 0;
    bool quoted = false, escaped = false;
    for (const char character : line) {
        if (quoted) {
            if (escaped) escaped = false;
            else if (character == '\\') escaped = true;
            else if (character == '"') quoted = false;
        } else if (character == '"') quoted = true;
        else if (character == '{' || character == '[') {
            if (++depth > 64) throw RpcError(-32700, "protocol", "nesting_limit", "JSON exceeds nesting depth 64");
        } else if ((character == '}' || character == ']') && depth) --depth;
    }
    std::map<int, std::set<std::string>> keys;
    return Json::parse(line, [&](int level, Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::object_start) keys[level + 1].clear();
        if (event == Json::parse_event_t::key && !keys[level].insert(value.get<std::string>()).second) {
            throw RpcError(-32700, "protocol", "duplicate_key", "Duplicate JSON field");
        }
        return true;
    });
}

std::optional<Json> dispatch(Dispatcher& dispatcher, const std::string& line, std::size_t response_bytes)
{
    Json id = nullptr;
    bool notification = false;
    try {
        const auto request = parse(line);
        if (!request.is_object()) throw RpcError(-32600, "protocol", "invalid_request", "Request must be an object; batches are not supported");
        if (request.contains("id")) {
            const auto& candidate = request["id"];
            bool valid = candidate.is_string() && candidate.get_ref<const std::string&>().size() <= 256;
            if (candidate.is_number_unsigned()) valid = candidate.get<std::uint64_t>() <= exact_integer_limit;
            else if (candidate.is_number_integer()) {
                const auto integer = candidate.get<std::int64_t>();
                valid = integer >= -static_cast<std::int64_t>(exact_integer_limit) && integer <= static_cast<std::int64_t>(exact_integer_limit);
            }
            if (!valid || candidate.dump().size() > response_bytes - 512) {
                throw RpcError(-32600, "protocol", "invalid_id", "The ID must fit the encoded size limit and must be a string or an integer");
            }
            id = candidate;
        }
        for (auto item = request.begin(); item != request.end(); ++item) {
            if (item.key() != "jsonrpc" && item.key() != "id" && item.key() != "method" && item.key() != "params") {
                throw RpcError(-32600, "protocol", "invalid_request", "Unknown request field");
            }
        }
        if (request.value("jsonrpc", Json{}) != "2.0" || !request.contains("method") || !request["method"].is_string()) {
            throw RpcError(-32600, "protocol", "invalid_request", "Expected JSON-RPC 2.0 and a method string");
        }
        notification = !request.contains("id");
        const auto result = dispatcher.call(text(request["method"], 128), request.value("params", Json::object()),
                                            response_bytes - id.dump().size() - 64);
        if (notification) return std::nullopt;
        return Json{{"jsonrpc", "2.0"}, {"id", id}, {"result", result}};
    } catch (const RpcError& failure) {
        if (notification) return std::nullopt;
        return error(id, failure.number, failure.category, failure.code, failure.what());
    } catch (const ServiceError& failure) {
        if (notification) return std::nullopt;
        Json details = Json::object();
        if (const auto* conflict = failure.conflict()) details["conflict"] = {{"latest", info(conflict->latest)}, {"draft", info(conflict->draft)}, {"record_ids", conflict->record_ids}};
        return error(id, -32001, "service", service_code(failure.code()), failure.what(), std::move(details));
    } catch (const QueryError& failure) {
        if (notification) return std::nullopt;
        return error(id, -32002, "query", query_code(failure.code()), failure.what());
    } catch (const CodecError& failure) {
        if (notification) return std::nullopt;
        return error(id, -32602, "codec", "invalid_request", failure.what());
    } catch (const Json::parse_error& failure) {
        return error(id, -32700, "protocol", "parse_error", failure.what());
    } catch (const Json::exception& failure) {
        if (notification) return std::nullopt;
        return error(id, -32602, "protocol", "invalid_params", failure.what());
    } catch (const TaskCancelled& failure) {
        if (notification) return std::nullopt;
        return error(id, -32001, "service", "cancelled", failure.what());
    } catch (const ExportLimitError& failure) {
        if (notification) return std::nullopt;
        return error(id, -32001, "service", "limit_exceeded", failure.what());
    } catch (const ValidationError& failure) {
        if (notification) return std::nullopt;
        return error(id, -32003, "native", "validation_failed", failure.what());
    } catch (const std::exception&) {
        if (notification) return std::nullopt;
        return error(id, -32603, "protocol", "internal_error", "Request failed");
    }
}

class ResponseBuffer : public std::streambuf {
public:
    explicit ResponseBuffer(std::size_t limit) : limit_(limit) {}
    std::string bytes;
protected:
    std::streamsize xsputn(const char* source, std::streamsize count) override
    {
        if (count < 0 || static_cast<std::size_t>(count) > limit_ - bytes.size()) {
            throw RpcError(-32005, "protocol", "response_limit", "Response exceeds the configured byte limit");
        }
        bytes.append(source, static_cast<std::size_t>(count)); return count;
    }
    int_type overflow(int_type character) override
    {
        if (traits_type::eq_int_type(character, traits_type::eof())) return traits_type::not_eof(character);
        const char byte = traits_type::to_char_type(character); xsputn(&byte, 1); return character;
    }
private:
    std::size_t limit_;
};

std::string serialize(const Json& value, std::size_t limit)
{
    ResponseBuffer buffer(limit);
    std::ostream stream(&buffer);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream << value;
    return std::move(buffer.bytes);
}

} // namespace

int run_stdio_service(MappingService& service, std::istream& input, std::ostream& output, ServiceRpcOptions options)
{
    if (options.workers < 1 || options.workers > 16 || options.response_bytes < 1024 || options.response_bytes > response_limit) {
        throw std::invalid_argument("Workers must be 1..16; response bytes must be 1024..4194304");
    }
    Dispatcher dispatcher(service, options);
    std::mutex queue_mutex, output_mutex;
    std::condition_variable ready, room;
    std::deque<std::string> queue;
    bool eof = false;
    std::atomic<bool> failed = false;
    const auto write = [&](const Json& response) {
        std::string bytes;
        try { bytes = serialize(response, options.response_bytes); }
        catch (const RpcError& failure) {
            bytes = serialize(error(response.value("id", Json(nullptr)), failure.number, failure.category, failure.code, failure.what()), options.response_bytes);
        } catch (const std::exception&) {
            bytes = serialize(error(response.value("id", Json(nullptr)), -32603, "protocol", "internal_error", "Response encoding failed"), options.response_bytes);
        }
        std::lock_guard lock(output_mutex);
        try { output << bytes << '\n'; output.flush(); if (!output) failed = true; }
        catch (const std::exception&) { failed = true; }
    };
    std::vector<std::jthread> workers;
    try {
        for (std::size_t i = 0; i < options.workers; ++i) {
            workers.emplace_back([&] {
                for (;;) {
                    std::string line;
                    {
                        std::unique_lock lock(queue_mutex);
                        ready.wait(lock, [&] { return eof || !queue.empty(); });
                        if (queue.empty()) return;
                        line = std::move(queue.front()); queue.pop_front(); room.notify_one();
                    }
                    if (auto response = dispatch(dispatcher, line, options.response_bytes)) write(*response);
                }
            });
        }
        for (;;) {
            std::string line;
            bool oversized = false, any = false;
            char byte;
            while (input.get(byte)) {
                any = true;
                if (byte == '\n') break;
                if (line.size() < line_limit) line += byte;
                else oversized = true;
            }
            if (!any) break;
            if (oversized) { write(error(nullptr, -32700, "protocol", "line_limit", "Request line exceeds 1048576 bytes")); continue; }
            {
                std::unique_lock lock(queue_mutex);
                room.wait(lock, [&] { return queue.size() < queue_limit; });
                queue.push_back(std::move(line));
            }
            ready.notify_one();
        }
        if (input.bad() || (!input.eof() && input.fail())) failed = true;
    } catch (...) {
        { std::lock_guard lock(queue_mutex); eof = true; }
        ready.notify_all();
        workers.clear();
        throw;
    }
    { std::lock_guard lock(queue_mutex); eof = true; }
    ready.notify_all();
    workers.clear();
    return failed ? 1 : 0;
}

} // namespace diffzilla::rpc
