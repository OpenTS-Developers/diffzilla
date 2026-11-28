#include "diffzilla/diff_object_settings.hpp"
#include "diff_image_store.hpp"
#include "diff_library_paths.hpp"
#include "portable_path.hpp"
#include "diff_project.hpp"
#include "named_index.hpp"
#include "sha256.hpp"
#include "diff_score_deltas.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <fstream>
#include <set>
#include <tuple>
#include <functional>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace diffzilla::diff {
std::string image_store_encode_bytes(std::string_view bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string text; text.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
    return text;
}
std::string image_store_decode_bytes(std::string_view text) {
    if (text.size() % 2) throw ValidationError("Invalid stored text bytes");
    const auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return unsigned(c - '0');
        if (c >= 'a' && c <= 'f') return unsigned(c - 'a' + 10);
        throw ValidationError("Invalid stored text bytes");
    };
    std::string bytes; bytes.reserve(text.size() / 2);
    for (std::size_t n = 0; n < text.size(); n += 2) bytes.push_back(char((digit(text[n]) << 4) | digit(text[n + 1])));
    return bytes;
}
namespace {
using Json = nlohmann::json;
namespace fs = std::filesystem;
constexpr unsigned store_version = 3;
// Scan the report without building a second report DOM. Only one symbol row is
// assembled at a time; entries retain the rows they actually store.
struct ReportRows final : nlohmann::json_sax<Json> {
    using string_t = Json::string_t;
    std::function<void(Json)> accept, accept_input;
    bool input_value = false;
    std::size_t depth = 0, inputs = 0;
    bool stale = false;
    std::string field;
    std::vector<Json> values;
    std::vector<std::string> keys;
    explicit ReportRows(std::function<void(Json)> emit, std::function<void(Json)> input = {}) : accept(std::move(emit)), accept_input(std::move(input)) {}
    bool value(Json v) {
        if (values.empty()) return true;
        if (values.back().is_array()) values.back().push_back(std::move(v));
        else values.back()[keys.back()] = std::move(v);
        return true;
    }
    bool null() override { return value(nullptr); }
    bool boolean(bool v) override { if (depth == 1 && field == "scores_out_of_date") stale = v; return value(v); }
    bool number_integer(number_integer_t v) override { return value(v); }
    bool number_unsigned(number_unsigned_t v) override { return value(v); }
    bool number_float(number_float_t v, const string_t&) override { return value(v); }
    bool string(string_t& v) override { return value(std::move(v)); }
    bool binary(binary_t&) override { return false; }
    bool start_object(std::size_t) override {
        ++depth;
        if (depth == 3 && field == "inputs") ++inputs;
        if (!values.empty() || (depth == 3 && (field == "symbols" || field == "inputs"))) {
            if(values.empty()) input_value = field == "inputs";
            values.push_back(Json::object()); keys.emplace_back();
        }
        return true;
    }
    bool key(string_t& v) override {
        if (!values.empty()) keys.back() = std::move(v);
        else if (depth == 1) field = std::move(v);
        return true;
    }
    bool end_value() {
        if (!values.empty()) {
            auto v = std::move(values.back()); values.pop_back(); keys.pop_back();
            if (values.empty()) { if(input_value) {if(accept_input)accept_input(std::move(v));} else accept(std::move(v)); } else value(std::move(v));
        }
        --depth; return true;
    }
    bool end_object() override { return end_value(); }
    bool start_array(std::size_t) override {
        ++depth;
        if (!values.empty()) { values.push_back(Json::array()); keys.emplace_back(); }
        return true;
    }
    bool end_array() override { return end_value(); }
    bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override { return false; }
};

std::string hash(std::string_view text) { detail::Sha256 h; h.update(text); return h.finish(); }
std::string utf8(const fs::path& p) { const auto s = p.generic_u8string(); return {reinterpret_cast<const char*>(s.data()), s.size()}; }
fs::path path(std::string_view s) { return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size())); }
Json pack(const ImageObjectStamp& s) { return {s.path, s.member, s.size, s.write_time, s.valid}; }
ImageObjectStamp stamp(const Json& j) { return {j.at(0).get<std::string>(), j.at(1).get<std::string>(), j.at(2).get<std::uintmax_t>(), j.at(3).get<std::int64_t>(), j.at(4).get<bool>()}; }
Json pack(const ImageStoreContext& c) {
    Json value{c.mapping_digest, c.image_sha256, c.criteria_preferences_digest, c.mask_policy_digest,
            c.tool_identity, c.named_starts_digest, c.selection_digest, c.pairing_version, c.report_version};
    if(!c.input_root.empty()||!c.revision_digest.empty()){value.push_back(c.input_root);value.push_back(c.revision_digest);}
    return value;
}
ImageStoreContext context(const Json& j) {
    ImageStoreContext value{j.at(0).get<std::string>(), j.at(1).get<std::string>(), j.at(2).get<std::string>(),
            j.at(3).get<std::string>(), j.at(4).get<std::string>(), j.at(5).get<std::string>(),
            j.at(6).get<std::string>(), j.at(7).get<std::uint32_t>(), j.at(8).get<std::uint32_t>()};
    if(j.size()>9){value.input_root=j.at(9).get<std::string>();value.revision_digest=j.at(10).get<std::string>();}
    return value;
}
Json pack(const ImageStoreKey& k) { return {pack(k.context), pack(k.stamp), k.content_sha256,k.library_paths_digest}; }
ImageStoreKey key(const Json& j) { return {context(j.at(0)), stamp(j.at(1)), j.at(2).get<std::string>(),j.size()>3?j.at(3).get<std::string>():std::string{}}; }
template<class T> Json scalar(const T& value) {
    if constexpr (std::is_enum_v<T>) return static_cast<std::underlying_type_t<T>>(value);
    else if constexpr (std::is_same_v<T, Rva>) return value.value;
    else if constexpr (requires { value.has_value(); }) return value ? scalar(*value) : Json(nullptr);
    else return Json(value);
}
template<class... T> Json fields(const T&... values) { return Json::array({scalar(values)...}); }
// A new mapping field must also be included in this key.
Json record(const LogicalSection& v) { const auto& [a,b,c,d] = v; return fields(a,b,c,d); }
Json record(const Module& v) { const auto& [a,b,c,d,e] = v; return fields(a,b,c,d,e); }
Json record(const Contribution& v) { const auto& [a,b,c,d,e,f,g,h,i] = v; return fields(a,b,c,d,e,f,g,h,i); }
Json record(const ProjectSymbol& v) { const auto& [a,b,c,d,e,f,g,h,i,j,k,l] = v; return fields(a,b,c,d,e,f,g,h,i,j,k,l); }
Json record(const ProjectReference& v) { const auto& [a,b,c,d,e,f,g,h,i,j,k,l] = v; return fields(a,b,c,d,e,f,g,h,i,j,k,l); }
Json record(const OpaqueType& v) { const auto& [a,b,c,d,e] = v; return fields(a,b,c,d,e); }
Json record(const Diagnostic& v) { const auto& [a,b,c,d,e] = v; return fields(a,b,c,d,e); }
Json record(const CsvDocument& v) { const auto& [a,b,c] = v; return fields(a,b,c); }
Json record(const FoldGroup& v) { const auto& [a,b,c,d,e,f,g,h] = v; return fields(a,b,c,d,e,f,g,h); }
Json record(const FoldMember& v) { const auto& [a,b,c,d,e,f,g,h,i,j,k] = v; return fields(a,b,c,d,e,f,g,h,i,j,k); }
Json record(const ComparisonUnit& v) { const auto& [a,b,c,d,e,f,g] = v; return fields(a,b,c,d,e,f,g); }
Json record(const FoldEmission& v) { const auto& [a,b,c,d,e,f,g] = v; return fields(a,b,c,d,e,f,g); }
Json record(const FoldReferenceChoice& v) { const auto& [a,b,c,d,e,f,g,h] = v; return fields(a,b,c,d,e,f,g,h); }
template<class T> void records(detail::Sha256& hash, const T& rows) {
    hash.update(std::to_string(rows.size()) + ":");
    for (const auto& row : rows) { const auto text = record(row).dump(); hash.update(std::to_string(text.size()) + ":"); hash.update(text); }
}
std::string revision_digest(const ProjectReadView& model) {
    detail::Sha256 digest;
    digest.update(fields(model.id(), model.name(), model.schema_version(), model.required_features(), model.toolchain(), utf8(model.root()), model.image().id, model.image().name, model.image().image_base, model.image().image_size).dump());
    records(digest, model.sections()); records(digest, model.modules()); records(digest, model.contributions());
    records(digest, model.symbols()); records(digest, model.references()); records(digest, model.types());
    records(digest, model.diagnostics()); records(digest, model.extra_tables()); records(digest, model.fold_groups());
    records(digest, model.fold_members()); records(digest, model.comparison_units()); records(digest, model.fold_emissions());
    records(digest, model.fold_choices());
    return digest.finish();
}
bool valid(const ImageStoreKey& k) {
    return k.stamp.valid && !k.stamp.path.empty() && k.content_sha256.size() == 64 &&
        std::ranges::all_of(k.content_sha256, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
std::string filename(const ImageStoreKey& k) { return hash(Json{pack(k.context), k.stamp.path, k.stamp.member}.dump()) + ".json"; }
std::optional<std::string> read_raw(const fs::path& file) {
    std::ifstream input(detail::physical_path(file), std::ios::binary);
    if (!input) return {};
    std::string bytes((std::istreambuf_iterator<char>(input)), {});
    if (input.bad()) return {};
    return bytes;
}
std::optional<Json> read(const fs::path& file) {
    try {
        std::error_code error;
        // Cache admission only. Larger results still compare normally.
        const auto size = fs::file_size(detail::physical_path(file), error);
        if (error || size > 512ull * 1024 * 1024) return {};
        std::ifstream input(detail::physical_path(file), std::ios::binary);
        if (!input) return {};
        const auto envelope = Json::parse(input, [](int depth, Json::parse_event_t, Json&) {
            if (depth > 128) throw ValidationError("Stored image results are nested too deeply");
            return true;
        });
        if (envelope.at("schema").get_ref<const std::string&>() != "diffzilla.image-result-store" || envelope.at("version") != store_version) return {};
        const auto& payload = envelope.at("payload");
        if (envelope.at("sha256").get_ref<const std::string&>() != hash(payload.dump())) return {};
        return payload;
    } catch (const std::exception&) { return {}; }
}
void write_raw(const fs::path& file, std::string_view text) {
    static std::atomic<std::uint64_t> serial{0};
#ifdef _WIN32
    const auto pid = GetCurrentProcessId();
#else
    const auto pid = getpid();
#endif
    const auto destination=detail::physical_path(file);
    auto temporary = destination;
    temporary += ".tmp-" + std::to_string(pid) + "-" + std::to_string(serial.fetch_add(1)) + "-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    std::error_code error;
    fs::create_directories(destination.parent_path(), error);
    if (error) throw ValidationError("Cannot create the image results folder");
    try {
        {
            std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(text.data(), static_cast<std::streamsize>(text.size())); out.flush();
        }
#ifdef _WIN32
        if (!MoveFileExW(temporary.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            throw ValidationError("Cannot save image results");
#else
        fs::rename(temporary, destination);
#endif
    } catch (...) { fs::remove(temporary, error); throw; }
}
std::string encode(const Json& payload) {
    return Json{{"schema", "diffzilla.image-result-store"}, {"version", store_version},
                {"sha256", hash(payload.dump())}, {"payload", payload}}.dump();
}
void write(const fs::path& file, const Json& payload) { write_raw(file, encode(payload)); }
Json pack(const ImageStoredObject& e) {
    return {{"key", pack(e.key)}, {"rows", e.rows}, {"defined_names", e.defined_names},
            {"figures", e.figures}, {"dependency_proof", e.dependency_proof}, {"previous_differing", e.previous_differing}};
}
ImageStoredObject entry(const Json& j) {
    ImageStoredObject e{key(j.at("key")), j.at("rows"), j.at("defined_names"), j.at("figures"),
                        j.at("dependency_proof"), j.at("previous_differing")};
    if (!valid(e.key) || pack(e.key) != j.at("key") || !e.rows.is_array() || !e.defined_names.is_array() || !e.figures.is_object() ||
        !e.dependency_proof.is_object()) throw ValidationError("Invalid stored image result");
    return e;
}
std::string stored_object_id(const ImageStoreKey& key) {
    return hash(Json{utf8((path(key.context.input_root) / path(key.stamp.path)).lexically_normal()), key.stamp.member}.dump());
}
Json latest_objects(const fs::path& directory) {
    if (const auto index = read(directory / "objects.json"); index && index->is_object()) return *index;
    Json result = Json::object();
    std::map<std::string, fs::file_time_type> used;
    std::error_code error;
    for (fs::directory_iterator at(detail::physical_path(directory), error), end; !error && at != end; at.increment(error)) {
        if (at->path().extension() != ".json" || at->path().filename() == "summary.json" || at->path().filename() == "objects.json") continue;
        if (const auto value = read(at->path())) try {
            const auto saved = entry(*value); const auto id = stored_object_id(saved.key);
            const auto time = at->last_write_time(error); if (error) { error.clear(); continue; }
            if (!used.contains(id) || used[id] < time) { used[id] = time; result[id] = at->path().filename().string(); }
        } catch (const std::exception&) {}
    }
    return result;
}
void prune_image_cache(const fs::path& directory, const std::set<std::string>* keep, const std::set<std::string>& live_inputs)
{
    {
        std::error_code error;
        struct File { fs::path path; std::uintmax_t size; fs::file_time_type used; };
        std::vector<File> current; std::uintmax_t bytes = 0;
        for (fs::directory_iterator at(detail::physical_path(directory), error), end; !error && at != end; at.increment(error)) {
            if (!at->is_regular_file(error)) continue;
            const auto name = at->path().filename().string(), ext = at->path().extension().string();
            if (name != "summary.json" && name != "objects.json" && (name.size() < 69 || (ext != ".json" && ext != ".report" && ext != ".text") ||
                !std::ranges::all_of(std::string_view(name).substr(0, 64), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); }))) continue;
            if (keep && !keep->contains(name)) { fs::remove(at->path(), error); error.clear(); continue; }
            const auto size = at->file_size(error); if (error) break;
            const auto used = at->last_write_time(error); if (error) break;
            bytes += size; current.push_back({at->path(), size, used});
        }
        std::ranges::sort(current, {}, &File::used);
        for (const auto& file : current) {
            if (bytes <= 512ull * 1024 * 1024) break;
            if (fs::remove(file.path, error)) bytes -= file.size;
            error.clear();
        }
    }
    {
        struct File { fs::path path; std::uintmax_t size; fs::file_time_type time; bool live; };
        std::vector<File> files; std::uintmax_t bytes = 0; std::error_code error;
        for (fs::directory_iterator at(detail::physical_path(directory / "inputs"), error), end; !error && at != end; at.increment(error)) {
            const auto name = at->path().filename().string();
            if (name.size() != 70 || !name.ends_with(".input") ||
                !std::ranges::all_of(std::string_view(name).substr(0, 64), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) continue;
            const auto size = at->file_size(error); if (error) break;
            const auto time = at->last_write_time(error); if (error) break;
            bytes += size; files.push_back({at->path(), size, time, live_inputs.contains(name.substr(0, 64))});
        }
        std::ranges::sort(files, [](const auto& a, const auto& b) { return std::tie(a.live, a.time) < std::tie(b.live, b.time); });
        for (const auto& file : files) {
            if (bytes <= 512ull * 1024 * 1024) break;
            if (fs::remove(file.path, error)) bytes -= file.size;
            error.clear();
        }
    }
}

}
ImageObjectStamp image_object_stamp(const fs::path& file, std::string relative, std::string member) {
    ImageObjectStamp out{std::move(relative), std::move(member)};
    std::error_code error;
    out.size = fs::file_size(detail::physical_path(file), error); if (error) return out;
    const auto time = fs::last_write_time(detail::physical_path(file), error); if (error) return out;
    out.write_time = static_cast<std::int64_t>(time.time_since_epoch().count()); out.valid = true;
    return out;
}
std::string image_mapping_revision_digest(const ProjectReadView& model) {
    return revision_digest(model);
}
ImageStoreContext image_store_context(const ProjectReadView& model, const PeImage& image,
                                      const ImageModeOptions& options, std::string tool) {
    const auto p = options.preferences.value_or(model.diff_configuration().preferences());
    const auto& config = model.diff_configuration();
    Json preferences{p.name, p.mapped_address, p.data_value, p.addend, p.storage, p.type, p.relax_externals, p.padding,
                     options.preferences.has_value(), config.comparison_digest()};
    preferences.push_back("foreign-static-object-path-boundary-v2");
    preferences.push_back("workspace-facts-fix1-locate-v2-projection-v3");
    Json selection{options.rebuilt_root ? utf8(fs::absolute(*options.rebuilt_root).lexically_normal()) : std::string{},
                   options.rebuilt_object ? utf8(fs::absolute(*options.rebuilt_object).lexically_normal()) : std::string{},
                   options.input_unit, options.archive_member, options.locate, options.discover_type_servers, options.capture_name_proposals, options.capture_create_module,
                   options.max_inputs, options.max_rows, options.max_coverage_rows};
    Json pdbs = Json::array();
    if (options.type_servers) {
        for (const auto& [unit, file] : options.type_servers->files())
            pdbs.push_back({unit, utf8(file), pack(image_object_stamp(file, utf8(file)))});
    } else {
        const auto resolved=resolved_object_settings(config,model);
        std::set<StableId> explicit_modules,actual_units;
        if(std::ranges::any_of(resolved->units,[](const auto& entry){return !entry.second.type_pdb_path.empty();})) {
            for(const auto& unit:model.comparison_units()){actual_units.insert(unit.id);explicit_modules.insert(unit.module_id);}
            for(const auto& module:model.modules())if(!explicit_modules.contains(module.id))actual_units.insert(module.id);
        }
        for (const auto& [unit, settings] : resolved->units)
            if (!settings.type_pdb_path.empty() && actual_units.contains(unit))
                if (const auto file = configured_type_pdb_path(model, unit, options.rebuilt_root))
                    pdbs.push_back({unit, utf8(*file), pack(image_object_stamp(*file, utf8(*file)))});
    }
    selection.push_back(pdbs); selection.push_back(options.type_servers.has_value());
    // Saved digests intentionally stay unchanged in a draft. The key also covers its actual records.
    const auto revision=image_mapping_revision_digest(model);
    selection.push_back(revision);
    return {model.mapping_digest(), image.sha256(), hash(preferences.dump()),
            hash(Json{config.comparison_digest(), options.masks, config.mask_policy().enabled}.dump()),
            std::move(tool), detail::shared_named_index(model, image)->starts_digest(), hash(selection.dump()),
            image_pairing_policy_version,image_mode_report_version,
            options.rebuilt_root?utf8(fs::absolute(*options.rebuilt_root).lexically_normal())
                :options.rebuilt_object?utf8(fs::absolute(*options.rebuilt_object).parent_path().lexically_normal()):std::string{},revision,library_paths_digest(model),config.digest()};
}
bool ImageStoreContext::common_equals(const ImageStoreContext& other) const {
    return std::tie(mapping_digest,image_sha256,criteria_preferences_digest,mask_policy_digest,tool_identity,named_starts_digest,selection_digest,pairing_version,report_version,input_root,revision_digest)
        ==std::tie(other.mapping_digest,other.image_sha256,other.criteria_preferences_digest,other.mask_policy_digest,other.tool_identity,other.named_starts_digest,other.selection_digest,other.pairing_version,other.report_version,other.input_root,other.revision_digest);
}
ImageResultStore::ImageResultStore(fs::path root, ImageStoreContext selected) : context_(std::move(selected)) {
    root = fs::absolute(root).lexically_normal();
    const auto suffix = fs::path("diffzilla/diff/cache/image");
    auto local_root = root;
    for (unsigned n = 0; n != 4; ++n) local_root = local_root.parent_path();
    if (local_root.filename() == ".local" && root == local_root / suffix) directory_ = std::move(root);
    else if (root.filename() == ".local") directory_ = root / suffix;
    else directory_ = root / ".local" / suffix;
}
std::optional<ImageStoredObject> ImageResultStore::load(const ImageStoreKey& expected) const {
    ++work_;
    if (!valid(expected) || !expected.context.common_equals(context_)) return {};
    if(!expected.stamp.member.empty() && expected.library_paths_digest!=context_.library_paths_digest)return {};
    const auto document = read(directory_ / filename(expected)); if (!document) return {};
    try { auto e = entry(*document); if (e.key == expected) return e; } catch (const std::exception&) {}
    return {};
}
std::optional<ImageStoredResults> ImageResultStore::load(bool metadata_only) const {
    ++work_;
    const auto document = read(directory_ / "summary.json"); if (!document) return {};
    try {
        if (document->at("context") != pack(context_)) return {};
        if (document->contains("object_index_sha256")) {
            const auto index = read(directory_ / "objects.json");
            if (!index || hash(index->dump()) != document->at("object_index_sha256").get<std::string>()) return {};
        }
        ImageStoredResults results;
        results.settings_changed=document->value("settings_sha256",std::string{})!=context_.report_settings_digest;
        results.library_paths_changed=document->value("library_paths_sha256",std::string{})!=context_.library_paths_digest;
        for (const auto& item : document->at("entries")) {
            const auto expected = key(item.at("key"));
            if (!valid(expected) || !expected.context.common_equals(context_) || pack(expected) != item.at("key")) return {};
            const auto raw = read_raw(directory_ / filename(expected));
            if (!raw || hash(*raw) != item.at("sha256").get<std::string>()) return {};
            if (metadata_only) {
                ++work_;
                ImageStoredObject e; e.key = expected;
                e.retained_input = item.value("retained_input", Json());
                results.entries.push_back(std::move(e));
            } else {
                ++work_;auto payload=read(directory_ / filename(expected));if(!payload)return {};auto e=std::optional<ImageStoredObject>(entry(*payload));if(!(e->key==expected))return {};
                e->retained_input = item.value("retained_input", Json());
                results.entries.push_back(std::move(*e));
            }
        }
        if (document->contains("inventory"))
            for (const auto& item : document->at("inventory")) results.report.inventory.push_back(stamp(item));
        else for (const auto& e : results.entries) results.report.inventory.push_back(e.key.stamp);
        const auto& r = document->at("report");
        const auto json_hash = r.at("json_sha256").get<std::string>();
        const auto text_hash = r.at("text_sha256").get<std::string>();
        if (json_hash.size() != 64 || text_hash.size() != 64 ||
            !std::ranges::all_of(json_hash + text_hash, [](unsigned char c) { return std::isxdigit(c); })) return {};
        auto json = read_raw(directory_ / (json_hash + ".report"));
        auto text = read_raw(directory_ / (text_hash + ".text"));
        if (!json || !text || hash(*json) != json_hash || hash(*text) != text_hash) return {};
        results.report.json = std::move(*json); results.report.text = std::move(*text);
        results.report.findings = r.at("findings").get<std::size_t>(); results.report.unreadable = r.at("unreadable").get<std::size_t>();
        results.report.not_built = r.at("not_built").get<std::size_t>();
        results.report.ownership_disagreements = r.at("ownership_disagreements").get<std::size_t>();
        if (const auto saved = document->find("input_snapshot"); saved != document->end() && saved->is_string())
            results.input_snapshot = saved->get<std::string>();
        return results;
    } catch (const std::exception&) { return {}; }
}
std::shared_ptr<const std::string> ImageResultStore::previous_report() const {
    ++work_;
    const auto manifest=read(directory_ / "summary.json");if(!manifest)return {};
    try {
        const auto previous=context(manifest->at("context"));
        if(previous.image_sha256!=context_.image_sha256 || previous.input_root!=context_.input_root || previous.tool_identity!=context_.tool_identity
            || previous.report_version!=image_mode_report_version)return {};
        const auto digest=manifest->at("report").at("json_sha256").get<std::string>();
        if(digest.size()!=64 || !std::ranges::all_of(digest,[](unsigned char c){return std::isxdigit(c);}))return {};
        auto json=read_raw(directory_ / (digest+".report"));
        if(!json || hash(*json)!=digest)return {};
        return std::make_shared<const std::string>(std::move(*json));
    } catch(const std::exception&) {return {};}
}
std::vector<ImageStoredObject> ImageResultStore::name_review_evidence(const fs::path& root) const {
    std::vector<ImageStoredObject> result;
    std::error_code error;
    for(fs::directory_iterator it(detail::physical_path(directory_),error),end;!error && it!=end;it.increment(error)) {
        if(it->path().extension()!=".json"||it->path().filename()=="summary.json"||it->path().filename()=="objects.json")continue;
        const auto payload=read(it->path());if(!payload)continue;
        try {
            auto value=entry(*payload);const auto& saved=value.key.context;
            if(!value.key.stamp.member.empty() && value.key.library_paths_digest!=context_.library_paths_digest)continue;
            if(saved.mapping_digest!=context_.mapping_digest || saved.image_sha256!=context_.image_sha256
                || saved.criteria_preferences_digest!=context_.criteria_preferences_digest || saved.mask_policy_digest!=context_.mask_policy_digest
                || saved.named_starts_digest!=context_.named_starts_digest
                || saved.pairing_version!=context_.pairing_version || saved.report_version!=context_.report_version)continue;
            if(saved.input_root.empty()) {if(saved.selection_digest!=context_.selection_digest)continue;}
            else if(saved.input_root!=context_.input_root || saved.revision_digest!=context_.revision_digest)continue;
            if(!std::ranges::all_of(value.defined_names,[](const auto& name){return name.is_object()&&name.contains("name_hex")&&name.at("name_hex").is_string();}))continue;
            const auto stamp=image_object_stamp(root/path(value.key.stamp.path),value.key.stamp.path,value.key.stamp.member);
            if(stamp!=value.key.stamp)continue;
            result.push_back(std::move(value));
        } catch(const std::exception&) { /* An unavailable cache is not a refusal to rename. */ }
    }
    return result;
}
std::vector<bool> ImageResultStore::stale(const ImageStoredResults& results, const fs::path& root, std::size_t* work) {
    if (work) *work = 0;
    std::set<std::string> archives;for(const auto& entry:results.entries)if(!entry.key.stamp.member.empty())archives.insert(entry.key.stamp.path);
    std::vector<bool> out; out.reserve(results.report.inventory.size());
    for (const auto& s : results.report.inventory) {
        if (work) ++*work;
        auto current = image_object_stamp(root / path(s.path), s.path); current.member = s.member;
        out.push_back(!current.valid || current != s || (results.library_paths_changed && (archives.contains(s.path) || path(s.path).extension()==".lib" || path(s.path).extension()==".a")));
    }
    return out;
}
void ImageResultStore::put(const ImageInputUpdate& update, bool retain_input) {
    // Final rows come from finish; optional progress JSON and details may be absent.
    if (!update.stamp.valid || update.defined_names.empty()) return;
    ImageStoredObject e{{context_, update.stamp, update.content_sha256,update.stamp.member.empty()?std::string{}:context_.library_paths_digest}, Json::array(),
                         Json::parse(update.defined_names), Json::object(), Json::parse(update.dependencies.serialize()), nullptr};
    if (!valid(e.key)) return;
    if (retain_input) if (const auto saved = update.inputs.saved_input(update.input_index)) {
        const auto bytes = saved->second->raw_bytes();
        if (bytes.size() <= 512ull * 1024 * 1024) {
            const auto file = directory_ / "inputs" / (saved->second->sha256() + ".input");
            const auto physical = detail::physical_path(file);
            std::error_code error;
            if (!update.inputs_reused || !fs::is_regular_file(physical, error))
                write_raw(file, std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
            fs::last_write_time(physical, fs::file_time_type::clock::now(), error);
            e.retained_input = Json::parse(saved->first);
        }
    }
    pending_[{e.key.stamp.path, e.key.stamp.member}] = std::move(e);
}
void ImageResultStore::finish(const ImageModeReport& report, bool retain_inputs) {
    auto pending = std::move(pending_);
    pending_.clear();
    std::set<std::string> keep{"summary.json", "objects.json"}, live_inputs;
    auto objects = latest_objects(directory_);
    for (const auto& [id, entry] : pending) if (entry.retained_input.is_object()) live_inputs.insert(entry.key.content_sha256);
    bool published = false;
    struct Cleanup { std::function<void()> run; ~Cleanup() { try { run(); } catch (const std::exception&) {} } };
    const Cleanup cleanup{[&] { prune_image_cache(directory_, published ? &keep : nullptr, live_inputs); }};
    if (report.json.empty()) return;
    if (report.unreadable || std::ranges::any_of(report.inventory, [](const auto& stamp) { return !stamp.valid; })) return;
    for (auto& [id, e] : pending) e.rows = Json::array();
    ReportRows scan([&](Json row) {
        const auto member = row.at("member_identity").is_string() ? row.at("member_identity").get<std::string>() : std::string{};
        const auto found = pending.find({row.at("input").get<std::string>(), member});
        if (found != pending.end()) found->second.rows.push_back(std::move(row));
    }, [&](Json input) {
        const auto member = input.at("member_identity").is_string() ? input.at("member_identity").get<std::string>() : std::string{};
        const auto found = pending.find({input.at("path").get<std::string>(), member});
        if (found != pending.end()) found->second.figures = input.at("figures");
    });
    if (!Json::sax_parse(report.json, &scan)) throw ValidationError("Cannot scan completed image report");
    if (scan.stale || pending.size() != scan.inputs) return;
    const auto previous_objects = objects;
    Json entries = Json::array();
    std::size_t snapshot_bytes = 0;
    for (auto& [id, e] : pending) {
        if (const auto old = read(directory_ / filename(e.key))) {
            try { auto previous = entry(*old);
                if (previous.key.context.common_equals(context_) && previous.key.library_paths_digest==e.key.library_paths_digest) e.previous_differing = pack(previous);
            } catch (const std::exception&) {}
        }
        if (e.previous_differing.is_null()) {
            const auto previous = previous_objects.find(stored_object_id(e.key));
            if (previous != previous_objects.end() && previous->is_string()) {
                const auto file = previous->get<std::string>();
                if (file.size() == 69 && file.ends_with(".json") && std::ranges::all_of(std::string_view(file).substr(0, 64), [](unsigned char c) { return std::isxdigit(c); }))
                    if (const auto old = read(directory_ / file)) try { const auto previous_entry = entry(*old);
                        if (stored_object_id(previous_entry.key) == stored_object_id(e.key) && previous_entry.key.library_paths_digest==e.key.library_paths_digest) e.previous_differing = pack(previous_entry); } catch (const std::exception&) {}
            }
        }
        if (e.previous_differing.is_object()) {
            if (e.previous_differing.at("rows") == e.rows)
                e.previous_differing = e.previous_differing.at("previous_differing");
            else e.previous_differing["previous_differing"] = nullptr;
        }
        auto payload = pack(e);
        const auto raw = encode(payload);
        // Cache admission only: never publish a manifest for an entry we cannot load.
        if (raw.size() > 512ull * 1024 * 1024) { return; }
        write_raw(directory_ / filename(e.key), raw);
        keep.insert(filename(e.key));
        objects[stored_object_id(e.key)] = filename(e.key);
        const auto bytes = e.retained_input.is_null() ? 0 : e.retained_input.dump().size();
        if (bytes > 64ull * 1024 * 1024 - snapshot_bytes) e.retained_input = Json();
        else snapshot_bytes += bytes;
        entries.push_back({{"key", pack(e.key)}, {"sha256", hash(raw)}, {"retained_input", e.retained_input}});
    }
    // Retain membership verdicts for unused members too. They have no comparison
    // entry, but their content proof is part of the same captured input store.
    Json snapshot_inputs = Json::array();
    if (retain_inputs) for (std::size_t n = 0; n < report.inputs.input_count(); ++n) {
        const auto saved = report.inputs.saved_input(n);
        if (!saved) continue;
        const auto bytes = saved->second->raw_bytes();
        const auto metadata = Json::parse(saved->first);
        const auto size = metadata.dump().size();
        if (size > 64ull * 1024 * 1024 - snapshot_bytes) break;
        snapshot_bytes += size;
        const auto digest = saved->second->sha256();
        const auto file = directory_ / "inputs" / (digest + ".input");
        std::error_code error;
        if (!fs::is_regular_file(detail::physical_path(file), error))
            write_raw(file, std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
        live_inputs.insert(digest);
        snapshot_inputs.push_back(metadata);
    }
    const auto json_hash = hash(report.json), text_hash = hash(report.text);
    keep.insert(json_hash + ".report"); keep.insert(text_hash + ".text");
    write_raw(directory_ / (json_hash + ".report"), report.json);
    write_raw(directory_ / (text_hash + ".text"), report.text);
    for (auto at = objects.begin(); at != objects.end();) {
        const auto file = at->is_string() ? at->get<std::string>() : std::string{};
        std::error_code error;
        if (file.size() != 69 || !file.ends_with(".json") ||
            !std::ranges::all_of(std::string_view(file).substr(0, 64), [](unsigned char c) { return std::isxdigit(c); }) ||
            !fs::is_regular_file(detail::physical_path(directory_ / file), error)) at = objects.erase(at);
        else { keep.insert(file); ++at; }
    }
    write(directory_ / "objects.json", objects);
    // The manifest is published last. A racing writer can cause a miss, never a mixed report.
    Json inventory = Json::array();
    for (const auto& s : report.inventory) inventory.push_back(pack(s));
    write(directory_ / "summary.json", {{"context", pack(context_)},{"library_paths_sha256",context_.library_paths_digest},{"settings_sha256",context_.report_settings_digest}, {"entries", entries}, {"inventory", inventory},
        {"object_index_sha256", hash(objects.dump())},
        {"input_snapshot", retain_inputs ? report.inputs.saved_header() : std::string{}},
        {"snapshot_inputs", std::move(snapshot_inputs)},
        {"report", {{"json_sha256", json_hash}, {"text_sha256", text_hash}, {"findings", report.findings},
                    {"unreadable", report.unreadable}, {"not_built", report.not_built},
                    {"ownership_disagreements", report.ownership_disagreements}}}});
    published = true;
}
ImageInputSnapshot ImageResultStore::load_inputs(const ProjectReadView& source, const NativeTaskControl* control) const
{
    try {
        if (source.image().sha256 != context_.image_sha256) return {};
        const auto manifest = read(directory_ / "summary.json");
        if (!manifest) return {};
        const auto previous = context(manifest->at("context"));
        if (previous.tool_identity != context_.tool_identity || previous.input_root != context_.input_root ||
            previous.image_sha256 != context_.image_sha256) return {};
        const auto header = manifest->value("input_snapshot", std::string{});
        if (header.empty()) return {};
        std::vector<ImageObjectStamp> inventory;
        for (const auto& item : manifest->at("inventory")) inventory.push_back(stamp(item));
        // These are previous captures, not current rows. Partial collection
        // rechecks the inventory and each stamp before it reuses an object.
        std::vector<std::pair<std::string, std::shared_ptr<const Object>>> inputs;
        std::size_t retained = 0;
        Json retained_inputs = manifest->value("snapshot_inputs", Json::array());
        if (!manifest->contains("snapshot_inputs"))
            for (const auto& item : manifest->at("entries"))
                retained_inputs.push_back(item.value("retained_input", Json()));
        for (const auto& metadata : retained_inputs) {
            detail::task_checkpoint(control);
            if (!metadata.is_object()) continue;
            const auto digest = metadata.value("object", std::string{});
            if (digest.size() != 64 || !std::ranges::all_of(digest,
                    [](unsigned char c) { return std::isxdigit(c); })) continue;
            const auto file = directory_ / "inputs" / (digest + ".input");
            const auto physical = detail::physical_path(file);
            std::error_code error; const auto size = fs::file_size(physical, error);
            if (error || size > 512ull * 1024 * 1024 - retained) continue;
            const auto bytes = read_raw(file);
            if (!bytes || bytes->size() != size || hash(*bytes) != digest) continue;
            auto object = std::make_shared<const Object>(parse_coff(std::span(reinterpret_cast<const std::byte*>(bytes->data()), bytes->size()), {}, control));
            if (object->retained_bytes() > 512ull * 1024 * 1024 - retained) continue;
            fs::last_write_time(physical, fs::file_time_type::clock::now(), error);
            retained += object->retained_bytes();
            inputs.emplace_back(metadata.dump(), std::move(object));
        }
        return ImageInputSnapshot::restore_saved(source, header, inputs, std::move(inventory), control);
    } catch (const TaskCancelled&) { throw; }
      catch (const std::exception&) { return {}; }
}

} // namespace diffzilla::diff
