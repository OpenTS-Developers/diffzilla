#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/weak.hpp"
#include "diff_image_store.hpp"
#include "diffzilla/annotations.hpp"
#include "diff_image_object_result.hpp"
#include "diff_image_figures.hpp"
#include "diff_replica_routes.hpp"
#include "diff_replicated_facts.hpp"
#include "diff_library_paths.hpp"
#include "portable_path.hpp"
#include "diff_project.hpp"
#include "named_index.hpp"
#include "project_read_access.hpp"
#include "sha256.hpp"
#include "diff_score_deltas.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstring>
#include <fstream>
#include <mutex>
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
constexpr unsigned store_version = 7;
constexpr std::size_t cache_limit = 512ull * 1024 * 1024;
constexpr std::size_t history_limit = 16ull * 1024 * 1024;
// The history is collected in the full form and written in the compact one, which is about half the size, so the
// collection may grow past the file limit. RA2's full form is 16.6 MiB (December 2026).
constexpr std::size_t history_collect_limit = 2 * history_limit;
constexpr std::size_t io_chunk = 1024 * 1024;
using StoreClock = std::chrono::steady_clock;
struct StoreTimer {
    ImageStoreWork::Duration* elapsed;
    StoreClock::time_point start = elapsed ? StoreClock::now() : StoreClock::time_point{};
    ~StoreTimer() { if (elapsed) *elapsed += StoreClock::now() - start; }
};

// SAX reports the token boundary after the iterator consumes its last byte.
struct ReportByte {
    using iterator_category = std::input_iterator_tag;
    using value_type = char;
    using difference_type = std::ptrdiff_t;
    using pointer = const char*;
    using reference = char;
    const char* at;
    const char** consumed = nullptr;
    char operator*() const { return *at; }
    ReportByte& operator++() { *consumed = ++at; return *this; }
    bool operator==(const ReportByte& other) const { return at == other.at; }
};

// Index slices of the existing report. Parsing and writing one object's rows
// at a time avoids retaining the whole report as a second JSON tree.
struct ReportRows : nlohmann::json_sax<Json> {
    using string_t = Json::string_t;
    using Accept = std::function<void(const std::string&, const std::string&, std::string_view, bool)>;
    ReportRows(Accept accept, const NativeTaskControl* control) : accept(std::move(accept)), control(control) {}
    Accept accept;
    const NativeTaskControl* control;
    const char* consumed = nullptr;
    const char* first = nullptr;
    std::size_t depth = 0, inputs = 0;
    bool stale = false, input_row = false;
    std::string field, column, object, member;

    bool null() override { return true; }
    bool boolean(bool v) override { if (depth == 1 && field == "scores_out_of_date") stale = v; return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t&) override { return true; }
    bool string(string_t& v) override {
        if (depth == 3 && first) {
            if (column == (input_row ? "path" : "input")) object = std::move(v);
            else if (column == "member_identity") member = std::move(v);
        }
        return true;
    }
    bool binary(binary_t&) override { return false; }
    bool start_object(std::size_t) override {
        if (++depth == 3 && (field == "inputs" || field == "symbols")) {
            detail::task_checkpoint(control);
            first = consumed - 1;
            input_row = field == "inputs";
            inputs += input_row;
            column.clear(); object.clear(); member.clear();
        }
        return true;
    }
    bool key(string_t& v) override {
        if (depth == 1) field = std::move(v);
        else if (depth == 3 && first) column = std::move(v);
        return true;
    }
    bool end_object() override {
        if (depth-- == 3 && first) {
            if (!object.empty()) accept(object, member, std::string_view(first, consumed), input_row);
            first = nullptr;
        }
        return true;
    }
    bool start_array(std::size_t) override { ++depth; return true; }
    bool end_array() override { --depth; return true; }
    bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override { return false; }
};

// Gives each event of one parse to the row scan and to a second reader. The second reader sees a string or key
// first, because the scan moves it.
struct ReportTee : nlohmann::json_sax<Json> {
    using string_t = Json::string_t;
    ReportTee(nlohmann::json_sax<Json>& scan, nlohmann::json_sax<Json>& other) : scan(scan), other(other) {}
    nlohmann::json_sax<Json>& scan;
    nlohmann::json_sax<Json>& other;
    bool null() override { return other.null() && scan.null(); }
    bool boolean(bool v) override { return other.boolean(v) && scan.boolean(v); }
    bool number_integer(number_integer_t v) override { return other.number_integer(v) && scan.number_integer(v); }
    bool number_unsigned(number_unsigned_t v) override { return other.number_unsigned(v) && scan.number_unsigned(v); }
    bool number_float(number_float_t v, const string_t& s) override { return other.number_float(v, s) && scan.number_float(v, s); }
    bool string(string_t& v) override { return other.string(v) && scan.string(v); }
    bool binary(binary_t& v) override { return other.binary(v) && scan.binary(v); }
    bool start_object(std::size_t n) override { return other.start_object(n) && scan.start_object(n); }
    bool key(string_t& v) override { return other.key(v) && scan.key(v); }
    bool end_object() override { return other.end_object() && scan.end_object(); }
    bool start_array(std::size_t n) override { return other.start_array(n) && scan.start_array(n); }
    bool end_array() override { return other.end_array() && scan.end_array(); }
    bool parse_error(std::size_t at, const std::string& token, const nlohmann::detail::exception& error) override
    {
        other.parse_error(at, token, error);
        return scan.parse_error(at, token, error);
    }
};

struct LabelReplacement {
    std::size_t offset, size;
    std::string value;
};

void replace_labels(std::string& bytes, const std::vector<LabelReplacement>& replacements)
{
    if (replacements.empty()) return;
    std::size_t size = bytes.size(), consumed = 0;
    for (const auto& change : replacements) {
        if (change.offset < consumed || change.offset > bytes.size() || change.size > bytes.size() - change.offset)
            throw ValidationError("Invalid saved report label");
        consumed = change.offset + change.size;
        size = size - change.size + change.value.size();
        if (size > cache_limit) throw ExportLimitError("Saved report label exceeds the report size limit");
    }
    std::string result;
    result.reserve(size);
    consumed = 0;
    for (const auto& change : replacements) {
        result.append(bytes, consumed, change.offset - consumed);
        result += change.value;
        consumed = change.offset + change.size;
    }
    result.append(bytes, consumed);
    bytes = std::move(result);
}

using ModuleLabels = std::map<std::string_view, std::string_view, std::less<>>;

// Read just the label fields. Splice their native JSON tokens so the rest of
// the report retains its native formatting, numbers and compiler name bytes.
struct ReportLabelRows final : ReportRows {
    ReportLabelRows(std::string_view source, const ModuleLabels& modules, const std::set<std::string_view>& units,
                    const ImageReportLabelSites& sites, std::string_view old_digest, std::string_view new_digest,
                    const NativeTaskControl* control)
        : ReportRows({}, control), source(source), modules(modules), units(units), sites(sites.replicas),
          old_digest(old_digest), new_digest(new_digest) {}

    struct Token { std::size_t end; std::string value; };
    const std::string_view source;
    const ModuleLabels& modules;
    const std::set<std::string_view>& units;
    const std::vector<ImageReportLabelSites::Replica>& sites;
    const std::string old_digest, new_digest;
    std::vector<LabelReplacement> replacements;
    std::string member_field, row_field, label_field, module_id, replica_note;
    std::optional<Token> label;
    std::size_t row_depth = 0, row_index = 0, site_index = 0;
    std::optional<std::size_t> annotation_index;
    bool digest_found = false, found_annotation = false, found_reason = false, omitted = false;

    void patch(const Token& token, std::string_view replacement) {
        if (token.value == replacement) return;
        const auto spelling = Json(token.value).dump(-1, ' ', false, Json::error_handler_t::replace);
        if (token.end < spelling.size() || source.substr(token.end - spelling.size(), spelling.size()) != spelling)
            throw ValidationError("Invalid saved report label token");
        replacements.push_back({token.end - spelling.size(), spelling.size(),
                                Json(replacement).dump(-1, ' ', false, Json::error_handler_t::replace)});
    }
    bool key(string_t& value) override {
        if (depth == 1) field = value;
        if (depth == 2) member_field = value;
        if (depth == row_depth) row_field = value;
        return true;
    }
    bool start_object(std::size_t) override {
        ++depth;
        if (depth == 3 || (depth == 4 && field == "workspace" && member_field == "fixed_modules"))
            detail::task_checkpoint(control);
        if (depth == 3 && field == "symbols") {
            if (site_index < sites.size() && sites[site_index].row == row_index) {
                const auto& site = sites[site_index++];
                const auto at = modules.find(site.unit);
                if (at != modules.end() && (site.omitted || !units.contains(site.unit))) {
                    replica_note = replica_label(site.group, std::string(at->second), site.omitted);
                    omitted = site.omitted;
                    found_annotation = found_reason = false;
                    row_depth = depth;
                }
            }
            ++row_index;
        } else if (depth == 3 && (field == "inputs" || field == "not_built" || field == "not_compared")) {
            row_depth = depth;
            label_field = field == "inputs" ? "module_name" : "module";
        } else if (depth == 4 && field == "workspace" && member_field == "fixed_modules") {
            row_depth = depth;
            label_field = "name";
        }
        return true;
    }
    bool start_array(std::size_t) override {
        if (++depth == row_depth + 1 && !replica_note.empty() && row_field == "annotations")
            annotation_index = 0;
        return true;
    }
    bool end_array() override {
        if (depth-- == row_depth + 1) annotation_index.reset();
        return true;
    }
    bool string(string_t& value) override {
        const auto end = static_cast<std::size_t>(consumed - source.data());
        if (depth == 2 && field == "project" && member_field == "mapping_digest") {
            if (value != old_digest) return false;
            digest_found = true;
            patch({end, value}, new_digest);
        }
        if (depth == row_depth && row_field == "module_id") module_id = value;
        if (depth == row_depth && row_field == label_field) label = Token{end, value};
        if (depth == row_depth && omitted && row_field == "reason") {
            patch({end, value}, replica_note);
            found_reason = true;
        }
        if (annotation_index && (*annotation_index)++ == sites[site_index - 1].annotation) {
            patch({end, value}, replica_note);
            found_annotation = true;
        }
        return true;
    }
    bool end_object() override {
        if (depth-- != row_depth) return true;
        if (label) {
            const auto at = modules.find(module_id);
            if (at != modules.end()) patch(*label, at->second);
        }
        if (!replica_note.empty() && (!found_annotation || (omitted && !found_reason))) return false;
        row_depth = 0;
        label.reset();
        label_field.clear();
        row_field.clear();
        module_id.clear();
        replica_note.clear();
        omitted = false;
        return true;
    }
};

bool replay_report_labels(ImageModeReport& report, const ProjectReadView& current, std::string_view old_digest,
                          const NativeTaskControl* control)
{
    if (!report.label_sites || (current.required_features().contains("replicated-definitions") &&
                               !report.label_sites->replica_policies_label_independent)) return false;
    ModuleLabels modules;
    for (const auto& module : current.modules()) modules.emplace(module.id, module.name);
    std::set<std::string_view> units;
    for (const auto& unit : current.comparison_units())
        if (unit.id != unit.name) units.insert(unit.id);
    ReportLabelRows scan(report.json, modules, units, *report.label_sites, old_digest, current.mapping_digest(), control);
    scan.consumed = report.json.data();
    if (!Json::sax_parse(ReportByte{scan.consumed, &scan.consumed},
                         ReportByte{report.json.data() + report.json.size()}, &scan) ||
        !scan.digest_found || scan.site_index != scan.sites.size()) return false;
    std::ranges::sort(scan.replacements, {}, &LabelReplacement::offset);
    replace_labels(report.json, scan.replacements);

    auto sites = std::make_shared<ImageReportLabelSites>(*report.label_sites);
    std::vector<LabelReplacement> replacements;
    std::size_t removed = 0, inserted = 0;
    for (auto& site : sites->text) {
        detail::task_checkpoint(control);
        const auto at = modules.find(site.module);
        if (at == modules.end() || site.offset > report.text.size() || site.size > report.text.size() - site.offset)
            return false;
        const auto offset = site.offset;
        site.offset = offset - removed + inserted;
        if (std::string_view(report.text).substr(offset, site.size) != at->second) {
            replacements.push_back({offset, site.size, std::string(at->second)});
            removed += site.size;
            inserted += at->second.size();
            site.size = at->second.size();
        }
    }
    replace_labels(report.text, replacements);
    report.label_sites = std::move(sites);
    return true;
}

std::string hash(std::string_view text, const NativeTaskControl* control = nullptr) {
    detail::Sha256 h;
    while (!text.empty()) {
        detail::task_checkpoint(control);
        const auto size = std::min(io_chunk, text.size());
        h.update(text.substr(0, size));
        text.remove_prefix(size);
    }
    return h.finish();
}
std::string utf8(const fs::path& p) { const auto s = p.generic_u8string(); return {reinterpret_cast<const char*>(s.data()), s.size()}; }
fs::path path(std::string_view s) { return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size())); }
Json pack(const ImageObjectStamp& s) { return {s.path, s.member, s.size, s.write_time, s.valid}; }
ImageObjectStamp stamp(const Json& j) { return {j.at(0).get<std::string>(), j.at(1).get<std::string>(), j.at(2).get<std::uintmax_t>(), j.at(3).get<std::int64_t>(), j.at(4).get<bool>()}; }
Json pack(const ImageStoreContext& c) {
    Json value{c.mapping_digest, c.image_sha256, c.criteria_preferences_digest, c.mask_policy_digest,
            c.tool_identity, c.named_starts_digest, c.selection_digest, c.pairing_version, c.report_version};
    if(!c.input_root.empty()||!c.revision_digest.empty()){value.push_back(c.input_root);value.push_back(c.revision_digest);}
    if (!c.comparison_mapping_digest.empty()) value.push_back(c.comparison_mapping_digest);
    return value;
}
ImageStoreContext context(const Json& j) {
    ImageStoreContext value{j.at(0).get<std::string>(), j.at(1).get<std::string>(), j.at(2).get<std::string>(),
            j.at(3).get<std::string>(), j.at(4).get<std::string>(), j.at(5).get<std::string>(),
            j.at(6).get<std::string>(), j.at(7).get<std::uint32_t>(), j.at(8).get<std::uint32_t>()};
    if(j.size()>9){value.input_root=j.at(9).get<std::string>();value.revision_digest=j.at(10).get<std::string>();}
    if (j.size() > 11) value.comparison_mapping_digest = j.at(11).get<std::string>();
    return value;
}
Json pack(const ImageStoreKey& k) {
    const auto& discovery = k.type_discovery;
    Json pdb;
    if (discovery.pdb) pdb = {discovery.accepted, pack(*discovery.pdb), discovery.pdb_sha256};
    Json found{discovery.unaccepted, std::move(pdb)};
    // Only a key with refused PDBs has the third part. A key saved without it reads as before: each unaccepted
    // path must still be missing, so an older entry is never reused while a refused PDB exists.
    if (!discovery.refused.empty()) {
        Json refused = Json::array();
        for (const auto& file : discovery.refused) refused.push_back({file.candidate, pack(file.stamp)});
        found.push_back(std::move(refused));
    }
    return {pack(k.context), pack(k.stamp), k.content_sha256, k.library_paths_digest, std::move(found)};
}
ImageStoreKey key(const Json& j) {
    ImageStoreKey value{context(j.at(0)), stamp(j.at(1)), j.at(2).get<std::string>(), j.at(3).get<std::string>()};
    const auto& discovery = j.at(4);
    value.type_discovery.unaccepted = discovery.at(0).get<std::vector<std::string>>();
    if (const auto& pdb = discovery.at(1); !pdb.is_null()) {
        value.type_discovery.accepted = pdb.at(0).get<std::string>();
        value.type_discovery.pdb = stamp(pdb.at(1));
        value.type_discovery.pdb_sha256 = pdb.at(2).get<std::string>();
    }
    if (discovery.size() > 2) {
        for (const auto& file : discovery.at(2))
            value.type_discovery.refused.push_back({file.at(0).get<std::string>(), stamp(file.at(1))});
        // An empty list is never written, so the key would not pack back to the saved bytes.
        if (value.type_discovery.refused.empty()) throw ValidationError("Saved PDB discovery has an empty refused list");
    }
    return value;
}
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
// COMMON joins the key only when set, so keys without one stay as before.
Json record(const Contribution& v) {
    const auto& [a,b,c,d,e,f,g,h,i,common] = v;
    auto result = fields(a,b,c,d,e,f,g,h,i);
    if (common) result.push_back(common);
    return result;
}
// The defining module of an absolute symbol joins the key only when set, so keys without one stay as before.
Json record(const ProjectSymbol& v) {
    const auto& [a,b,c,d,e,f,g,h,i,j,k,l,m,module] = v;
    auto result = fields(a,b,c,d,e,f,g,h,i,j,k,l,m);
    if (!module.empty()) result.push_back(module);
    return result;
}
Json symbol_without_size(const ProjectSymbol& v) {
    const auto& [id, name, display, owner, rva, binding, kind, size, type, catalog, provenance, absolute, lead, module] = v;
    auto result = fields(id, name, display, owner, rva, binding, kind, type, catalog, provenance, absolute, lead);
    if (!module.empty()) result.push_back(module);
    return result;
}
Json module_without_label(const Module& v) {
    const auto& [id, name, object, file, origin] = v;
    return fields(id, object, file, origin);
}
// The library alias of a relocation joins the key only when set, so keys without one stay as before.
Json record(const ProjectReference& v) {
    const auto& [a,b,c,d,e,f,g,h,i,j,k,l,alias] = v;
    auto result = fields(a,b,c,d,e,f,g,h,i,j,k,l);
    if (!alias.empty()) result.push_back(alias);
    return result;
}
Json record(const OpaqueType& v) { const auto& [a,b,c,d,e] = v; return fields(a,b,c,d,e); }
Json record(const Diagnostic& v) { const auto& [a,b,c,d,e] = v; return fields(a,b,c,d,e); }
Json record(const CsvDocument& v) { const auto& [a,b,c] = v; return fields(a,b,c); }
Json record(const FoldGroup& v) { const auto& [a,b,c,d,e,f,g,h] = v; return fields(a,b,c,d,e,f,g,h); }
Json record(const FoldMember& v) { const auto& [a,b,c,d,e,f,g,h,i,j,k] = v; return fields(a,b,c,d,e,f,g,h,i,j,k); }
Json record(const ComparisonUnit& v) { const auto& [a,b,c,d,e,f,g] = v; return fields(a,b,c,d,e,f,g); }
Json record(const FoldEmission& v) { const auto& [a,b,c,d,e,f,g] = v; return fields(a,b,c,d,e,f,g); }
Json record(const FoldReferenceChoice& v) { const auto& [a,b,c,d,e,f,g,h] = v; return fields(a,b,c,d,e,f,g,h); }
template<class T, class Record> void records(detail::Sha256& hash, const T& rows, Record project) {
    hash.update(std::to_string(rows.size()) + ":");
    for (const auto& row : rows) { const auto text = project(row).dump(); hash.update(std::to_string(text.size()) + ":"); hash.update(text); }
}
template<class T> void records(detail::Sha256& hash, const T& rows) {
    records(hash, rows, [](const auto& row) { return record(row); });
}
bool simple_mapping_facts(const ProjectReadView& model, bool object_proof = false) {
    static constexpr std::string_view local[] = {"library-modules", "grouped-section-names",
                                                "absolute-references", "generated-symbol-roles", symbol_lead_feature};
    return std::ranges::all_of(model.required_features(), [object_proof](const auto& feature) {
        if (feature.first == toolchain_feature) return supported_toolchain_version(feature.second);
        return feature.second == 1 && (feature.first == annotation_feature || std::ranges::find(local, feature.first) != std::end(local) ||
            (object_proof && (feature.first == "replicated-definitions" || feature.first == "weak-externals")));
    });
}
bool scope_symbol_sizes(const ProjectReadView& model) {
    return model.diff_configuration().masks().empty() && model.fold_groups().empty() && simple_mapping_facts(model, true);
}
bool unread_evidence(const std::vector<std::string>& row, bool simple,
                     const std::set<std::string_view>& shared_sources) {
    if (row.size() != 6) return false;
    if (simple)
        return !is_library_module_evidence_kind(row[1]) && !is_grouped_section_evidence_kind(row[1]) &&
            !is_generated_role_evidence_kind(row[1]);
    // Supporting evidence is selected by entity. Replica review also reads
    // whether a review source is shared with another row.
    return row[1] == "note" && row[2].empty() && (row[3].empty() || shared_sources.contains(row[3]));
}
std::string revision_digest(const ProjectReadView& model, bool comparison_only = false, bool scoped_sizes = false,
                            bool annotations = true) {
    detail::Sha256 digest;
    const auto features = comparison_only || !annotations ? detail::comparison_features(model) : model.required_features();
    const auto schema = comparison_only || !annotations ? detail::comparison_schema(model, features) : model.schema_version();
    digest.update(fields(model.id(), model.name(), schema, features, model.toolchain(), utf8(model.root()), model.image().id, model.image().name, model.image().sha256, model.image().image_base, model.image().image_size).dump());
    records(digest, model.sections());
    records(digest, model.contributions());
    if (scoped_sizes) {
        // The report inserts these module labels after combining object results.
        records(digest, model.modules(), module_without_label);
        std::set<StableId, std::less<>> weak_fallbacks;
        if (model.required_features().contains("weak-externals"))
            for (const auto& declaration : weak_externals(model).declarations)
                weak_fallbacks.insert(declaration.fallback_id);
        records(digest, model.symbols(), [&](const ProjectSymbol& symbol) {
            // Weak declaration admission can read a literal fallback's size.
            return weak_fallbacks.contains(symbol.id) ? record(symbol) : symbol_without_size(symbol);
        });
    } else {
        records(digest, model.modules());
        records(digest, model.symbols());
    }
    records(digest, model.references()); records(digest, model.types());
    if (comparison_only) {
        const bool simple = simple_mapping_facts(model);
        std::set<std::string_view> shared_sources;
        if (!simple) {
            records(digest, model.diagnostics());
            for (const auto& table : model.extra_tables())
                if (table.path.starts_with("evidence/"))
                    for (const auto& row : table.rows)
                        if (row.size() == 6 && row[1] != "note" && !is_replicated_review_evidence_kind(row[1]))
                            shared_sources.insert(row[3]);
        }
        for (const auto& table : model.extra_tables()) {
            if (annotation_table(table.path) || (simple && table.path.starts_with("ranges/"))) continue;
            const bool evidence = table.path.starts_with("evidence/");
            auto rows = Json::array();
            for (const auto& row : table.rows)
                if (!evidence || !unread_evidence(row, simple, shared_sources)) rows.push_back(row);
            if (!rows.empty() || !evidence) {
                const auto text = Json{table.path, table.header, std::move(rows)}.dump();
                digest.update(std::to_string(text.size()) + ":");
                digest.update(text);
            }
        }
        digest.update(";");
    } else {
        records(digest, model.diagnostics());
        for (const auto& table : model.extra_tables())
            if (annotations || !annotation_table(table.path)) {
                const auto text = record(table).dump();
                digest.update(std::to_string(text.size()) + ":");
                digest.update(text);
            }
    }
    records(digest, model.fold_groups());
    records(digest, model.fold_members()); records(digest, model.comparison_units()); records(digest, model.fold_emissions());
    records(digest, model.fold_choices());
    return digest.finish();
}
bool valid(const ImageStoreKey& k) {
    return k.stamp.valid && !k.stamp.path.empty() && k.content_sha256.size() == 64 &&
        std::ranges::all_of(k.content_sha256, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool digest_name(std::string_view name, std::string_view extension = {}) {
    return name.size() == 64 + extension.size() && name.ends_with(extension) &&
        std::ranges::all_of(name.substr(0, 64), [](unsigned char c) { return std::isxdigit(c); });
}
std::optional<std::string> read_raw(const fs::path& file, const NativeTaskControl* control = nullptr) {
    std::ifstream input(detail::physical_path(file), std::ios::binary | std::ios::ate);
    if (!input) return {};
    const auto size = input.tellg();
    if (size < 0 || size > std::streamoff(cache_limit)) return {};
    input.seekg(0);
    std::string bytes(static_cast<std::size_t>(size), '\0');
    for (std::size_t offset = 0; offset < bytes.size(); offset += io_chunk) {
        detail::task_checkpoint(control);
        if (!input.read(bytes.data() + offset, static_cast<std::streamsize>(std::min(io_chunk, bytes.size() - offset)))) return {};
    }
    if (input.peek() != std::char_traits<char>::eof() || input.bad()) return {};
    return bytes;
}
bool file_matches(const fs::path& file, std::string_view digest, const NativeTaskControl* control) {
    std::ifstream input(detail::physical_path(file), std::ios::binary);
    if (!input) return false;
    detail::Sha256 h;
    std::array<char, 64 * 1024> bytes;
    std::size_t total = 0;
    while (input) {
        detail::task_checkpoint(control);
        input.read(bytes.data(), bytes.size());
        const auto size = static_cast<std::size_t>(input.gcount());
        total += size;
        if (total > cache_limit) return false;
        h.update(std::string_view(bytes.data(), size));
    }
    return input.eof() && !input.bad() && h.finish() == digest;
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
// Writers already know the content address from the verified manifest. Check
// the exact file bytes before using its history, then parse only the payload.
std::optional<Json> read_object(const fs::path& file, std::string_view address, const NativeTaskControl* control) {
    const auto bytes = read_raw(file, control);
    if (!bytes || hash(*bytes, control) != address) return {};
    static const auto prefix = "{\"schema\":\"diffzilla.image-result-store\",\"version\":" +
        std::to_string(store_version) + ",\"sha256\":\"";
    constexpr std::string_view separator = "\",\"payload\":";
    const auto offset = prefix.size() + 64 + separator.size();
    const std::string_view raw = *bytes;
    if (raw.size() <= offset || !raw.starts_with(prefix) || raw.back() != '}' ||
        raw.substr(prefix.size() + 64, separator.size()) != separator ||
        !digest_name(raw.substr(prefix.size(), 64))) return {};
    const auto body = raw.substr(offset, raw.size() - offset - 1);
    // The usual DOM parser inserts each field once. Keep the same depth limit
    // as read(), without the parse callback's per-node bookkeeping.
    using InputAdapter = decltype(nlohmann::detail::input_adapter(body));
    using StoreDom = nlohmann::detail::json_sax_dom_parser<Json, InputAdapter>;
    struct BoundedParser : StoreDom {
        using Base = StoreDom;
        using Base::Base;
        std::size_t depth = 0;
        bool start_object(std::size_t n) { return ++depth <= 128 && Base::start_object(n); }
        bool start_array(std::size_t n) { return ++depth <= 128 && Base::start_array(n); }
        bool end_object() { --depth; return Base::end_object(); }
        bool end_array() { --depth; return Base::end_array(); }
    };
    Json payload;
    BoundedParser parser(payload, false);
    if (!Json::sax_parse(body, &parser)) return {};
    return payload;
}

bool same_record_bytes(const Json& a, const Json& b) {
    if (a.type() != b.type()) return false;
    if (a.is_number_float()) {
        const auto x = a.get<double>(), y = b.get<double>();
        return x == y && std::signbit(x) == std::signbit(y);
    }
    if (!a.is_structured()) return a == b;
    if (a.size() != b.size()) return false;
    for (auto x = a.begin(), y = b.begin(); x != a.end(); ++x, ++y)
        if ((a.is_object() && x.key() != y.key()) || !same_record_bytes(*x, *y)) return false;
    return true;
}
void write_raw(const fs::path& file, std::string_view text, const NativeTaskControl* control, bool manifest = false,
               ImageStoreWork* work = nullptr) {
    detail::task_checkpoint(control);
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
            const StoreTimer timer{work ? &work->write : nullptr};
            if (work) work->bytes_written += text.size();
            std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            while (!text.empty()) {
                detail::task_checkpoint(control);
                const auto size = std::min(io_chunk, text.size());
                out.write(text.data(), static_cast<std::streamsize>(size));
                text.remove_prefix(size);
            }
            out.close();
        }
        if (manifest) detail::task_publishing(control);
        else detail::task_checkpoint(control);
        const StoreTimer timer{work ? &work->publish_files : nullptr};
#ifdef _WIN32
        if (!MoveFileExW(temporary.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            throw ValidationError("Cannot save image results");
#else
        fs::rename(temporary, destination);
#endif
    } catch (...) { fs::remove(temporary, error); throw; }
}
std::string encode(const Json& payload, const NativeTaskControl* control, ImageStoreWork* work) {
    std::string body, digest;
    {
        const StoreTimer timer{work ? &work->serialize : nullptr};
        body = payload.dump();
    }
    {
        const StoreTimer timer{work ? &work->hash : nullptr};
        digest = hash(body, control);
    }
    const StoreTimer timer{work ? &work->serialize : nullptr};
    std::string raw = "{\"schema\":\"diffzilla.image-result-store\",\"version\":" + std::to_string(store_version) +
        ",\"sha256\":\"" + digest + "\",\"payload\":";
    raw.reserve(raw.size() + body.size() + 1);
    raw += body;
    raw += '}';
    return raw;
}
bool file_has_bytes(const fs::path& file, std::string_view raw, const NativeTaskControl* control) {
    std::ifstream input(detail::physical_path(file), std::ios::binary | std::ios::ate);
    if (!input || input.tellg() != static_cast<std::streamoff>(raw.size())) return false;
    input.seekg(0);
    std::array<char, 64 * 1024> buffer;
    while (!raw.empty()) {
        detail::task_checkpoint(control);
        const auto size = std::min(buffer.size(), raw.size());
        if (!input.read(buffer.data(), static_cast<std::streamsize>(size)) ||
            std::memcmp(buffer.data(), raw.data(), size) != 0) return false;
        raw.remove_prefix(size);
    }
    return input.peek() == std::char_traits<char>::eof() && !input.bad();
}
void write_blob(const fs::path& file, std::string_view raw, const NativeTaskControl* control, ImageStoreWork* work) {
    {
        const StoreTimer timer{work ? &work->check_files : nullptr};
        if (file_has_bytes(file, raw, control)) return;
    }
    write_raw(file, raw, control, false, work);
}
Json pack(ImageStoredObject&& e) {
    return {{"key", pack(e.key)}, {"rows", std::move(e.rows)}, {"defined_names", std::move(e.defined_names)},
            {"figures", std::move(e.figures)}, {"dependency_proof", std::move(e.dependency_proof)},
            {"previous_differing", std::move(e.previous_differing)}};
}
ImageStoredObject entry(Json j) {
    ImageStoredObject e{key(j.at("key")), std::move(j.at("rows")), std::move(j.at("defined_names")), std::move(j.at("figures")),
                        std::move(j.at("dependency_proof")), std::move(j.at("previous_differing"))};
    if (!valid(e.key) || pack(e.key) != j.at("key") || !e.rows.is_array() || !e.defined_names.is_array() || !e.figures.is_object() ||
        !e.dependency_proof.is_object()) throw ValidationError("Invalid stored image result");
    return e;
}
std::string stored_object_id(const ImageStoreKey& key) {
    return hash(Json{utf8((path(key.context.input_root) / path(key.stamp.path)).lexically_normal()), key.stamp.member}.dump());
}
Json latest_objects(const fs::path& directory) {
    if (const auto manifest = read(directory / "summary.json")) {
        const auto objects = manifest->find("objects");
        if (objects != manifest->end() && objects->is_object()) return *objects;
    }
    return Json::object();
}
void prune_image_cache(const fs::path& directory, const std::set<std::string>& keep, const std::set<std::string>& live_inputs,
                       fs::file_time_type started)
{
    {
        std::error_code error;
        struct File { fs::path path; std::uintmax_t size; fs::file_time_type used; bool history; };
        std::vector<File> files, fragments; std::uintmax_t bytes = 0, fragment_bytes = 0;
        for (fs::directory_iterator at(detail::physical_path(directory), error), end; !error && at != end; at.increment(error)) {
            if (!at->is_regular_file(error)) continue;
            const auto name = at->path().filename().string(), ext = at->path().extension().string();
            if (name != "summary.json" && name != "objects.json" && (name.size() < 69 || (ext != ".json" && ext != ".report" && ext != ".text" && ext != ".fragment" && ext != ".history") ||
                !std::ranges::all_of(std::string_view(name).substr(0, 64), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); }))) continue;
            const bool fragment = ext == ".fragment";
            if (!keep.contains(name)) {
                // A comparison running now saves its whole-object results before its own manifest lists them.
                if (fragment) {
                    const auto used = at->last_write_time(error);
                    if (error) { error.clear(); continue; }
                    if (used >= started) continue;
                }
                fs::remove(at->path(), error); error.clear(); continue;
            }
            const auto size = at->file_size(error); if (error) break;
            const auto used = at->last_write_time(error); if (error) break;
            if (fragment) { fragment_bytes += size; fragments.push_back({at->path(), size, used, false}); }
            else { bytes += size; files.push_back({at->path(), size, used, ext == ".history"}); }
        }
        const auto trim = [&](std::vector<File>& current, std::uintmax_t& total, std::uintmax_t limit) {
            std::ranges::sort(current, {}, [](const File& file) { return std::pair{!file.history, file.used}; });
            for (const auto& file : current) {
                if (total <= limit) break;
                if (fs::remove(file.path, error)) total -= file.size;
                error.clear();
            }
        };
        trim(files, bytes, image_store_file_limit);
        trim(fragments, fragment_bytes, image_store_fragment_limit);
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
// The digests of revision_digest(model), revision_digest(model, true) and, when scoped, revision_digest(model, true,
// true), from one pass over the mapping: each record is written as text once for the digests it reads the same in.
static std::atomic<std::uint64_t> revision_digest_passes{0};
static ImageRevisionDigests compute_revision_digests(const ProjectReadView& model, bool scoped) {
    ++revision_digest_passes;
    detail::Sha256 all, comparison, objects;
    const auto every = [&](std::string_view text) { all.update(text); comparison.update(text); if (scoped) objects.update(text); };
    const auto compared = [&](std::string_view text) { comparison.update(text); if (scoped) objects.update(text); };
    const auto identity = [&](const auto& features, unsigned schema) {
        return fields(model.id(), model.name(), schema, features, model.toolchain(), utf8(model.root()), model.image().id,
                      model.image().name, model.image().sha256, model.image().image_base, model.image().image_size).dump();
    };
    const auto features = detail::comparison_features(model);
    all.update(identity(model.required_features(), model.schema_version()));
    compared(identity(features, detail::comparison_schema(model, features)));
    const auto rows = [&](const auto& values) {
        every(std::to_string(values.size()) + ":");
        for (const auto& row : values) { const auto text = record(row).dump(); every(std::to_string(text.size()) + ":"); every(text); }
    };
    // Rows that the object digest projects differently: the other two read the whole record.
    const auto split = [&](const auto& values, const auto& project) {
        every(std::to_string(values.size()) + ":");
        for (const auto& row : values) {
            const auto text = record(row).dump();
            const auto size = std::to_string(text.size()) + ":";
            all.update(size); all.update(text); comparison.update(size); comparison.update(text);
            if (!scoped) continue;
            if (const auto projected = project(row)) {
                const auto other = projected->dump();
                objects.update(std::to_string(other.size()) + ":"); objects.update(other);
            } else { objects.update(size); objects.update(text); }
        }
    };
    rows(model.sections());
    rows(model.contributions());
    std::set<StableId, std::less<>> weak_fallbacks;
    if (scoped && model.required_features().contains("weak-externals"))
        for (const auto& declaration : weak_externals(model).declarations) weak_fallbacks.insert(declaration.fallback_id);
    split(model.modules(), [](const Module& module) { return std::optional<Json>(module_without_label(module)); });
    split(model.symbols(), [&](const ProjectSymbol& symbol) {
        return weak_fallbacks.contains(symbol.id) ? std::nullopt : std::optional<Json>(symbol_without_size(symbol));
    });
    rows(model.references()); rows(model.types());
    const bool simple = simple_mapping_facts(model);
    {
        // The whole digest reads every diagnostic; a comparison reads them unless the mapping uses only simple facts.
        const auto& diagnostics = model.diagnostics();
        const auto count = std::to_string(diagnostics.size()) + ":";
        all.update(count); if (!simple) compared(count);
        for (const auto& row : diagnostics) {
            const auto text = record(row).dump();
            const auto size = std::to_string(text.size()) + ":";
            all.update(size); all.update(text);
            if (!simple) { compared(size); compared(text); }
        }
    }
    std::set<std::string_view> shared_sources;
    if (!simple)
        for (const auto& table : model.extra_tables())
            if (table.path.starts_with("evidence/"))
                for (const auto& row : table.rows)
                    if (row.size() == 6 && row[1] != "note" && !is_replicated_review_evidence_kind(row[1]))
                        shared_sources.insert(row[3]);
    for (const auto& table : model.extra_tables()) {
        const auto text = record(table).dump();
        all.update(std::to_string(text.size()) + ":"); all.update(text);
        if (annotation_table(table.path) || (simple && table.path.starts_with("ranges/"))) continue;
        const bool evidence = table.path.starts_with("evidence/");
        auto kept = Json::array();
        for (const auto& row : table.rows)
            if (!evidence || !unread_evidence(row, simple, shared_sources)) kept.push_back(row);
        if (!kept.empty() || !evidence) {
            const auto read = Json{table.path, table.header, std::move(kept)}.dump();
            compared(std::to_string(read.size()) + ":"); compared(read);
        }
    }
    compared(";");
    rows(model.fold_groups());
    rows(model.fold_members()); rows(model.comparison_units()); rows(model.fold_emissions());
    rows(model.fold_choices());
    ImageRevisionDigests result{all.finish(), comparison.finish(), {}};
    result.objects = scoped ? objects.finish() : result.comparison;
    return result;
}
// The digests read only the revision's header and records, so they are kept for the last immutable revision while
// its records are alive. A different or edited revision has other records and computes them again.
static ImageRevisionDigests revision_digests(const ProjectReadView& model, bool scoped) {
    struct Memo { detail::ProjectReadAccess::WeakSource source; bool scoped = false; ImageRevisionDigests digests; };
    static std::mutex mutex;
    static Memo memo;
    {
        const std::lock_guard lock(mutex);
        if (memo.scoped == scoped && memo.source.matches(model)) return memo.digests;
    }
    auto source = detail::ProjectReadAccess::weak_source(model);
    auto digests = compute_revision_digests(model, scoped);
    if (source.valid) {
        const std::lock_guard lock(mutex);
        memo = {std::move(source), scoped, digests};
    }
    return digests;
}
std::uint64_t image_revision_digest_passes() noexcept { return revision_digest_passes.load(); }
std::string image_mapping_revision_digest(const ProjectReadView& model) {
    return revision_digest(model);
}
ImageRevisionDigests image_revision_digests(const ProjectReadView& model, bool scoped_sizes) {
    return revision_digests(model, scoped_sizes);
}
std::string image_comparison_revision_digest(const ProjectReadView& model, bool scoped_sizes) {
    return revision_digest(model, true, scoped_sizes);
}
std::string image_annotation_free_revision_digest(const ProjectReadView& model) {
    return revision_digest(model, false, false, false);
}
ImageStoreContext image_store_context(const ProjectReadView& model, const PeImage& image,
                                      const ImageModeOptions& options, std::string tool) {
    const auto p = options.preferences.value_or(model.diff_configuration().preferences());
    const auto& config = model.diff_configuration();
    Json preferences{p.name, p.mapped_address, p.data_value, p.addend, p.storage, p.type, p.relax_externals, p.padding,
                     options.preferences.has_value(), config.comparison_digest()};
    preferences.push_back("foreign-static-object-path-boundary-v2");
    preferences.push_back("workspace-facts-fix1-locate-v2-projection-v5");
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
    if (model.required_features().contains("replicated-definitions")) {
        // A stale policy can display the saved facts for any recorded review.
        // Check those files without preparing every comparison route.
        std::map<std::string, std::string, std::less<>> reviews;
        for (const auto& review : replicated_definitions(model).reviews) {
            const auto& digest = review.comparison_digest;
            reviews.try_emplace(digest, replicated_review_facts_digest(load_replicated_review_facts(model.root(), digest)));
        }
        selection.push_back(reviews);
    }
    // Saved digests intentionally stay unchanged in a draft. The key also covers its actual records.
    const auto scoped = scope_symbol_sizes(model);
    const auto [revision, comparison, objects] = revision_digests(model, scoped);
    std::string label_replay;
    if (scoped && options.dependency_proofs && !options.focus_object && config.pairs().empty()) {
        // Object keys omit module labels and prove symbol sizes per object. A
        // complete report also depends on the sizes of unpaired symbols.
        detail::Sha256 digest;
        digest.update(objects);
        for (const auto& symbol : model.symbols()) {
            if (symbol.size) digest.update(std::to_string(*symbol.size));
            digest.update(";");
        }
        label_replay = digest.finish();
    }
    const auto selection_key = hash(selection.dump());
    const auto preferences_key = hash(preferences.dump());
    const auto masks = hash(Json{config.comparison_digest(), options.masks, config.mask_policy().enabled}.dump());
    const auto libraries = library_paths_digest(model);
    const auto object_key = hash(Json{objects, image.sha256(), tool, selection_key, preferences_key, masks, libraries,
                                      config.digest(), image_pairing_policy_version, image_mode_report_version}.dump());
    return {model.mapping_digest(), image.sha256(), preferences_key,
            masks, std::move(tool), detail::shared_named_index(model, image)->starts_digest(), selection_key,
            image_pairing_policy_version,image_mode_report_version,
            options.rebuilt_root?utf8(fs::absolute(*options.rebuilt_root).lexically_normal())
                :options.rebuilt_object?utf8(fs::absolute(*options.rebuilt_object).parent_path().lexically_normal()):std::string{},revision,libraries,config.digest(),
            comparison, object_key, label_replay};
}
bool ImageStoreContext::common_equals(const ImageStoreContext& other) const {
    return std::tie(mapping_digest,image_sha256,criteria_preferences_digest,mask_policy_digest,tool_identity,named_starts_digest,selection_digest,pairing_version,report_version,input_root,revision_digest,comparison_mapping_digest)
        ==std::tie(other.mapping_digest,other.image_sha256,other.criteria_preferences_digest,other.mask_policy_digest,other.tool_identity,other.named_starts_digest,other.selection_digest,other.pairing_version,other.report_version,other.input_root,other.revision_digest,other.comparison_mapping_digest);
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
    try {
        const auto objects = latest_objects(directory_);
        const auto file = objects.value(stored_object_id(expected), std::string{});
        if (!digest_name(file, ".json")) return {};
        const auto document = read(directory_ / file);
        if (!document) return {};
        auto e = entry(*document);
        if (e.key == expected && e.key.type_discovery.current()) return e;
    } catch (const std::exception&) {}
    return {};
}
std::optional<ImageStoredResults> ImageResultStore::load(bool metadata_only, const NativeTaskControl* control,
                                                        bool allow_saved_labels, std::string_view parsed_report,
                                                        const ProjectReadView* label_revision,
                                                        const fs::path* input_root) const {
    ++work_;
    const auto document = read(directory_ / "summary.json"); if (!document) return {};
    try {
        ImageStoredResults results;
        results.settings_changed=document->value("settings_sha256",std::string{})!=context_.report_settings_digest;
        results.library_paths_changed=document->value("library_paths_sha256",std::string{})!=context_.library_paths_digest;
        const auto& stored_context = document->at("context");
        const auto stored = context(stored_context);
        bool patch_labels = false;
        if (stored_context != pack(context_)) {
            if (stored_context != pack(stored) || results.settings_changed || results.library_paths_changed) return {};
            auto saved = stored;
            const bool same_comparison = !context_.comparison_mapping_digest.empty() &&
                saved.comparison_mapping_digest == context_.comparison_mapping_digest &&
                (saved.revision_digest != context_.revision_digest || allow_saved_labels);
            patch_labels = !same_comparison && allow_saved_labels && label_revision &&
                !context_.module_label_replay_digest.empty() &&
                document->value("module_label_replay_digest", std::string{}) == context_.module_label_replay_digest;
            if (!same_comparison && !patch_labels) return {};
            if (same_comparison) results.relabel_base_mapping_digest = saved.mapping_digest;
            saved.mapping_digest = context_.mapping_digest;
            saved.revision_digest = context_.revision_digest;
            if (patch_labels) saved.comparison_mapping_digest = context_.comparison_mapping_digest;
            if (!saved.common_equals(context_)) return {};
        }
        const auto& objects = document->at("objects");
        if (input_root) {
            // A changed object makes the whole saved comparison unusable: check the stamps before reading files.
            ImageStoredResults stamps;
            stamps.library_paths_changed = results.library_paths_changed;
            for (const auto& item : document->at("entries")) {
                ImageStoredObject e;
                e.key = key(item.at("key"));
                stamps.entries.push_back(std::move(e));
            }
            if (document->contains("inventory"))
                for (const auto& item : document->at("inventory")) stamps.report.inventory.push_back(stamp(item));
            else for (const auto& e : stamps.entries) stamps.report.inventory.push_back(e.key.stamp);
            detail::task_checkpoint(control);
            if (std::ranges::any_of(stale(stamps, *input_root), [](bool value) { return value; })) return {};
        }
        for (const auto& item : document->at("entries")) {
            const auto expected = key(item.at("key"));
            if (!valid(expected) || !expected.context.common_equals(stored) || pack(expected) != item.at("key")) return {};
            const auto digest = item.at("sha256").get<std::string>();
            if (!digest_name(digest)) return {};
            const auto file = digest + ".json";
            if (objects.at(stored_object_id(expected)) != file || !file_matches(directory_ / file, digest, control)) return {};
            ++work_;
            if (metadata_only) {
                ImageStoredObject e; e.key = expected;
                results.entries.push_back(std::move(e));
            } else {
                const auto payload = read(directory_ / file);
                if (!payload) return {};
                auto e = entry(*payload);
                if (!(e.key == expected)) return {};
                results.entries.push_back(std::move(e));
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
        const auto report_file = directory_ / (json_hash + ".report");
        if (!patch_labels && parsed_report == json_hash && results.relabel_base_mapping_digest.empty()) {
            if (!file_matches(report_file, json_hash, control)) return {};
        } else {
            auto json = read_raw(report_file, control);
            if (!json || hash(*json, control) != json_hash) return {};
            results.report.json = std::move(*json);
        }
        auto text = read_raw(directory_ / (text_hash + ".text"), control);
        if (!text || hash(*text, control) != text_hash) return {};
        results.report_json_sha256 = json_hash;
        results.report.text = std::move(*text);
        if (const auto sites = r.find("label_sites"); sites != r.end()) {
            auto labels = std::make_shared<ImageReportLabelSites>();
            labels->replica_policies_label_independent = sites->value("replica_policies_label_independent", false);
            for (const auto& row : sites->at("replicas"))
                labels->replicas.push_back({row.at(0), row.at(1), row.at(2), row.at(3), row.at(4)});
            for (const auto& row : sites->at("text"))
                labels->text.push_back({row.at(0), row.at(1), row.at(2)});
            results.report.label_sites = std::move(labels);
        }
        results.report.findings = r.at("findings").get<std::size_t>(); results.report.unreadable = r.at("unreadable").get<std::size_t>();
        results.report.not_built = r.at("not_built").get<std::size_t>();
        results.report.ownership_disagreements = r.at("ownership_disagreements").get<std::size_t>();
        if (patch_labels) {
            if (!replay_report_labels(results.report, *label_revision, stored.mapping_digest, control)) return {};
            results.report_json_sha256 = hash(results.report.json, control);
            results.module_labels_replayed = true;
        }
        return results;
    } catch (const TaskCancelled&) { throw; }
      catch (const std::exception&) { return {}; }
}
std::shared_ptr<const std::string> ImageResultStore::previous_report(const NativeTaskControl* control,
                                                                  bool use_history_projection) const {
    ++work_;
    const auto manifest=read(directory_ / "summary.json");if(!manifest)return {};
    try {
        const auto previous=context(manifest->at("context"));
        if(previous.image_sha256!=context_.image_sha256 || previous.input_root!=context_.input_root || previous.tool_identity!=context_.tool_identity
            || previous.report_version!=image_mode_report_version)return {};
        const auto& report = manifest->at("report");
        if (const auto projected = report.find("history_sha256");
            use_history_projection && projected != report.end() && projected->is_string()) {
            const auto& digest = projected->get_ref<const std::string&>();
            if (digest_name(digest))
                if (auto history = read_raw(directory_ / (digest + ".history"), control);
                    history && history->size() <= history_limit && hash(*history, control) == digest)
                    return std::make_shared<const std::string>(std::move(*history));
        }
        const auto digest=report.at("json_sha256").get<std::string>();
        if(digest.size()!=64 || !std::ranges::all_of(digest,[](unsigned char c){return std::isxdigit(c);}))return {};
        auto json=read_raw(directory_ / (digest+".report"), control);
        if(!json || hash(*json, control)!=digest)return {};
        return std::make_shared<const std::string>(std::move(*json));
    } catch (const TaskCancelled&) { throw; }
      catch (const std::exception&) { return {}; }
}
std::vector<ImageStoredObject> ImageResultStore::name_review_evidence(const fs::path& root) const {
    std::vector<ImageStoredObject> result;
    for (const auto& saved_file : latest_objects(directory_)) {
        if (!saved_file.is_string()) continue;
        const auto file = saved_file.get<std::string>();
        if (!digest_name(file, ".json")) continue;
        const auto payload = read(directory_ / file);
        if (!payload) continue;
        try {
            auto value=entry(*payload);const auto& saved=value.key.context;
            if(!value.key.stamp.member.empty() && value.key.library_paths_digest!=context_.library_paths_digest)continue;
            const bool same_comparison = !saved.comparison_mapping_digest.empty() &&
                saved.comparison_mapping_digest == context_.comparison_mapping_digest;
            if((!same_comparison && saved.mapping_digest!=context_.mapping_digest) || saved.image_sha256!=context_.image_sha256
                || saved.criteria_preferences_digest!=context_.criteria_preferences_digest || saved.mask_policy_digest!=context_.mask_policy_digest
                || saved.named_starts_digest!=context_.named_starts_digest
                || saved.pairing_version!=context_.pairing_version || saved.report_version!=context_.report_version)continue;
            if(saved.input_root.empty()) {if(saved.selection_digest!=context_.selection_digest)continue;}
            else if(saved.input_root!=context_.input_root || (!same_comparison && saved.revision_digest!=context_.revision_digest))continue;
            if(!std::ranges::all_of(value.defined_names,[](const auto& name){return name.is_object()&&name.contains("name_hex")&&name.at("name_hex").is_string();}))continue;
            const auto stamp=image_object_stamp(root/path(value.key.stamp.path),value.key.stamp.path,value.key.stamp.member);
            if(stamp!=value.key.stamp || !value.key.type_discovery.current())continue;
            result.push_back(std::move(value));
        } catch(const std::exception&) { /* An unavailable cache is not a refusal to rename. */ }
    }
    return result;
}
std::vector<bool> ImageResultStore::stale(const ImageStoredResults& results, const fs::path& root, std::size_t* work) {
    if (work) *work = 0;
    std::set<std::string> archives, changed_discovery;
    for (const auto& entry : results.entries) {
        if (!entry.key.stamp.member.empty()) archives.insert(entry.key.stamp.path);
        if (!entry.key.type_discovery.current()) changed_discovery.insert(entry.key.stamp.path);
    }
    std::vector<bool> out; out.reserve(results.report.inventory.size());
    for (const auto& s : results.report.inventory) {
        if (work) ++*work;
        auto current = image_object_stamp(root / path(s.path), s.path); current.member = s.member;
        out.push_back(!current.valid || current != s || changed_discovery.contains(s.path) ||
            (results.library_paths_changed && (archives.contains(s.path) || path(s.path).extension()==".lib" || path(s.path).extension()==".a")));
    }
    return out;
}
void ImageResultStore::put(const ImageInputUpdate& update, const ProjectReadView* source, const NativeTaskControl* control) {
    // Save compact metadata during comparison. The writer reads final rows and
    // retained object bytes from the completed report.
    if (pending_over_limit_ || !update.stamp.valid || update.defined_names.empty() || !update.type_discovery) return;
    ImageStoreKey key{context_, update.stamp, update.content_sha256};
    key.type_discovery = *update.type_discovery;
    if (!valid(key)) return;
    auto proof = update.dependencies.serialize();
    constexpr std::size_t metadata_limit = 64ull * 1024 * 1024;
    const auto bytes = update.defined_names.size() + proof.size() + key.type_discovery.retained_bytes() + 4096;
    if (bytes > metadata_limit - pending_bytes_) {
        pending_over_limit_ = true;
        pending_.clear();
        return;
    }
    if (shared_pending_) {
        pending_ = *shared_pending_;
        shared_pending_.reset();
    }
    pending_bytes_ += bytes;
    auto id = std::pair{key.stamp.path, key.stamp.member};
    pending_.insert_or_assign(std::move(id), PendingObject{std::move(key), update.defined_names, std::move(proof)});
    if (source && update.object_result) save_fragment(update, *source, control);
}
void ImageResultStore::save_fragment(const ImageInputUpdate& update, const ProjectReadView& source,
                                     const NativeTaskControl* control)
{
    // The same admission as a fragment written from the finished report: a known proof, at most 16 MiB in
    // memory, and a size key when the object mapping proves symbol sizes per object.
    const auto& result = *update.object_result;
    const auto& proof = update.object_result_proof;
    if (context_.object_mapping_digest.empty() || !proof.known() || result.bytes() > 16ull * 1024 * 1024) return;
    if (!saved_fragments_) {
        auto saved = std::make_shared<Fragments>();
        try {
            if (const auto manifest = read(directory_ / "summary.json");
                manifest && manifest->value("object_mapping_sha256", std::string{}) == context_.object_mapping_digest)
                for (const auto& row : manifest->at("fragments")) {
                    detail::task_checkpoint(control);
                    auto address = row.at(4).get<std::string>();
                    if (digest_name(address))
                        saved->insert_or_assign({row.at(0).get<std::string>(), row.at(1).get<std::string>()},
                            Fragment{row.at(2).get<std::string>(), row.at(3).get<std::string>(), std::move(address)});
                }
        } catch (const TaskCancelled&) { throw; }
          catch (const std::exception&) { saved->clear(); }
        saved_fragments_ = std::move(saved);
        if (scope_symbol_sizes(source))
            fragment_sizes_ = std::make_shared<const ImageObjectMappingSizes>(source, control);
    }
    const auto size_key = fragment_sizes_ ? fragment_sizes_->digest(proof, control) : std::string{};
    if (fragment_sizes_ && size_key.empty()) return;
    std::pair<std::string, std::string> id{update.stamp.path, update.stamp.member};
    const auto record = [&](Fragment fragment) {
        if (fragment.bytes > image_store_fragment_limit - fragment_bytes_) {
            ++fragment_work_.refused;
            return false;
        }
        fragment_bytes_ += fragment.bytes;
        fragment_work_.bytes += fragment.bytes;
        fragments_.insert_or_assign(std::move(id), std::move(fragment));
        return true;
    };
    std::error_code error;
    if (const auto saved = saved_fragments_->find(id);
        saved != saved_fragments_->end() && saved->second.object == result.key && saved->second.sizes == size_key) {
        // The loader checks the file's digest, its key and its proof again before it uses the file.
        const auto file = detail::physical_path(directory_ / (saved->second.address + ".fragment"));
        const auto size = fs::file_size(file, error);
        if (!error) {
            // A newer date tells a concurrent save of the previous comparison to leave the file.
            fs::last_write_time(file, fs::file_time_type::clock::now(), error);
            auto fragment = saved->second;
            fragment.bytes = size;
            if (record(std::move(fragment))) ++fragment_work_.already_saved;
            return;
        }
    }
    const auto blob = Json::to_cbor(Json::array({proof.serialize(), Json::binary(pack_image_object_result(result))}));
    if (blob.size() > image_store_fragment_limit - fragment_bytes_) {
        ++fragment_work_.refused;
        return;
    }
    const std::string_view raw(reinterpret_cast<const char*>(blob.data()), blob.size());
    auto address = hash(raw, control);
    const auto file = directory_ / (address + ".fragment");
    write_blob(file, raw, control, nullptr);
    fs::last_write_time(detail::physical_path(file), fs::file_time_type::clock::now(), error);
    if (record(Fragment{result.key, size_key, std::move(address), blob.size()})) ++fragment_work_.written;
}
void ImageResultStore::remember_label_inputs(const ImageStoredResults& basis)
{
    for (const auto& entry : basis.entries) label_inputs_.push_back(entry.key);
}
std::shared_ptr<const ImageResultStore> ImageResultStore::share_label_basis()
{
    if (!shared_pending_) shared_pending_ = std::make_shared<const PendingObjects>(std::move(pending_));
    return std::make_shared<const ImageResultStore>(*this);
}
std::vector<ImageStoredObject> ImageResultStore::label_input_evidence() const
{
    std::vector<ImageStoredObject> result;
    result.reserve(pending_objects().size() + label_inputs_.size());
    const auto append = [&](const auto& key) {
        ImageStoredObject entry;
        entry.key = key;
        result.push_back(std::move(entry));
    };
    for (const auto& [id, input] : pending_objects()) append(input.key);
    for (const auto& input : label_inputs_) append(input);
    return result;
}
bool ImageResultStore::prepare_label_inputs(const ImageResultStore& basis, const NativeTaskControl* control)
{
    if (directory_ != basis.directory_ || basis.pending_over_limit_) return false;
    for (const auto& [id, input] : basis.pending_objects()) {
        detail::task_checkpoint(control);
        auto rebound = input.key;
        rebound.context = context_;
        pending_.emplace(id, PendingObject{std::move(rebound), input.defined_names, "{}"});
    }
    for (const auto& key : basis.label_inputs_) {
        detail::task_checkpoint(control);
        auto rebound = key;
        rebound.context = context_;
        // The writer reads compiler names and score history from the same
        // previous record. Its mapping proof belongs to the old revision.
        pending_.emplace(std::pair{key.stamp.path, key.stamp.member},
                         PendingObject{std::move(rebound), {}, "{}"});
    }
    relabelled_ = true;
    return true;
}
void ImageResultStore::finish(const ImageModeReport& report, bool retain_inputs, const NativeTaskControl* control,
                              ImageStoreWork* work, std::string_view sealed_report_sha256) {
    // Whole-object results a newer comparison saves while this one finishes are not this manifest's to remove.
    const auto started = fs::file_time_type::clock::now();
    const auto pending_local = std::exchange(pending_, {});
    const auto pending_shared = std::exchange(shared_pending_, {});
    const auto& pending = pending_shared ? *pending_shared : pending_local;
    pending_bytes_ = 0;
    const auto json = report.json_bytes();
    if (std::exchange(pending_over_limit_, false) || json.empty() || json.size() > cache_limit ||
        report.text.size() > cache_limit || report.writing_pending || (report.unreadable && !accept_unreadable_) ||
        std::ranges::any_of(report.inventory, [](const auto& stamp) { return !stamp.valid; })) return;
    detail::task_checkpoint(control);
    for (const auto& [id, object] : pending) {
        detail::task_checkpoint(control);
        if (!object.key.type_discovery.current()) return;
    }

    struct Rows {
        std::vector<std::string_view> symbols;
        std::string_view input;
        std::size_t symbol_bytes = 0;
    };
    using Id = std::pair<std::string, std::string>;
    std::map<Id, Rows> rows;
    ReportRows scan([&](const std::string& object, const std::string& member, std::string_view bytes, bool input) {
        auto& found = rows[{object, member}];
        if (input) found.input = bytes;
        else {
            found.symbols.push_back(bytes);
            found.symbol_bytes += bytes.size();
        }
    }, control);
    scan.consumed = json.data();
    // Score changes only read a projection of the previous report. It is built in the same parse as the scan, and
    // only until it is certain to be over its size limit.
    ImageReportHistoryProjection projection(history_collect_limit, control);
    {
        const StoreTimer timer{work ? &work->scan : nullptr};
        ReportTee tee(scan, projection.events());
        if (!Json::sax_parse(ReportByte{scan.consumed, &scan.consumed},
                             ReportByte{json.data() + json.size()}, &tee))
            throw ValidationError("Cannot scan completed image report");
    }
    if (work) work->history_over_limit = projection.over_limit();
    if (scan.stale || pending.size() != scan.inputs) return;

    std::set<std::string> keep{"summary.json"}, live_inputs;
    // Save the projection alongside the sealed report so a partial refresh need not scan all rows.
    std::string history_hash;
    if (auto history = projection.take()) {
        const StoreTimer timer{work ? &work->history : nullptr};
        compact_image_report_history(*history, control);
        const auto bytes = history->dump(-1, ' ', false, Json::error_handler_t::replace);
        if (bytes.size() <= history_limit) {
            history_hash = hash(bytes, control);
            const auto file = history_hash + ".history";
            write_blob(directory_ / file, bytes, control, work);
            keep.insert(file);
        }
    }
    Json objects;
    // Each saved record's parts digest, by its object: a record whose parts are the same bytes is kept unread.
    std::map<std::string, std::pair<std::string, std::string>> previous_sources;
    {
        const StoreTimer timer{work ? &work->previous_manifest : nullptr};
        if (auto manifest = read(directory_ / "summary.json")) {
            if (const auto found = manifest->find("objects"); found != manifest->end() && found->is_object())
                objects = std::move(*found);
            if (const auto found = manifest->find("entries"); found != manifest->end() && found->is_array())
                for (const auto& item : *found)
                    if (const auto source = item.find("source"); source != item.end() && source->is_string()) try {
                        previous_sources.insert_or_assign(stored_object_id(key(item.at("key"))),
                            std::pair{item.at("sha256").get<std::string>(), source->get<std::string>()});
                    } catch (const std::exception&) {}
        }
        if (!objects.is_object()) objects = Json::object();
    }
    Json entries = Json::array();
    std::size_t retained_label_names = 0;
    for (const auto& [id, object] : pending) {
        detail::task_checkpoint(control);
        const auto found = rows.find(id);
        // Cache admission bounds the size of the per-object trees, including
        // the prior object used for score history.
        constexpr std::size_t object_limit = 16ull * 1024 * 1024;
        if (found == rows.end() || found->second.input.empty() ||
            found->second.input.size() + found->second.symbol_bytes + object.defined_names.size() +
                object.dependency_proof.size() > object_limit) return;
        const auto stored_id = stored_object_id(object.key);
        const auto previous_file = objects.value(stored_id, std::string{});
        const auto address = std::string_view(previous_file).substr(0, 64);
        // The record is a function of these parts and of the record it replaced. Equal parts give the record
        // the comparison below would keep, so it need not be read or built again.
        std::string source;
        if (!object.defined_names.empty()) {
            const StoreTimer timer{work ? &work->sources : nullptr};
            detail::Sha256 digest;
            const auto part = [&](std::string_view bytes) {
                digest.update(std::to_string(bytes.size()));
                digest.update(":");
                digest.update(bytes);
            };
            part(pack(object.key).dump());
            part(object.defined_names);
            part(object.dependency_proof);
            part(found->second.input);
            for (const auto bytes : found->second.symbols) {
                detail::task_checkpoint(control);
                part(bytes);
            }
            source = digest.finish();
            std::error_code error;
            if (const auto previous = previous_sources.find(stored_id);
                previous != previous_sources.end() && previous->second.second == source &&
                previous->second.first == address && digest_name(previous_file, ".json") &&
                fs::is_regular_file(detail::physical_path(directory_ / previous_file), error)) {
                entries.push_back({{"key", pack(object.key)}, {"sha256", address}, {"source", source}});
                if (work) { ++work->objects_reused; ++work->entries_unchanged; }
                continue;
            }
        }
        std::optional<ImageStoredObject> previous;
        if (digest_name(previous_file, ".json")) {
            const StoreTimer timer{work ? &work->previous_objects : nullptr};
            if (auto old = read_object(directory_ / previous_file, address, control))
                previous = entry(std::move(*old));
        }
        Json names;
        if (object.defined_names.empty()) {
            if (!previous || previous->key.stamp != object.key.stamp ||
                previous->key.content_sha256 != object.key.content_sha256 ||
                previous->key.type_discovery != object.key.type_discovery) return;
            names = previous->defined_names;
            const auto names_size = names.dump().size();
            const auto bytes = names_size + object.key.type_discovery.retained_bytes() + 4096;
            constexpr std::size_t names_limit = 64ull * 1024 * 1024;
            if (bytes > names_limit - retained_label_names ||
                names_size > object_limit - (found->second.input.size() + found->second.symbol_bytes +
                                             object.dependency_proof.size())) return;
            retained_label_names += bytes;
        }
        const auto pack_rows = [&] {
            const StoreTimer timer{work ? &work->serialize : nullptr};
            auto input = Json::parse(found->second.input);
            ImageStoredObject e{object.key, Json::array(),
                names.is_null() ? Json::parse(object.defined_names) : std::move(names),
                std::move(input.at("figures")), Json::parse(object.dependency_proof), nullptr};
            auto& symbols = e.rows.get_ref<Json::array_t&>();
            symbols.reserve(found->second.symbols.size());
            for (const auto bytes : found->second.symbols) {
                detail::task_checkpoint(control);
                symbols.push_back(Json::parse(bytes));
            }
            return e;
        };
        auto e = pack_rows();

        if (previous && stored_object_id(previous->key) == stored_id &&
            previous->key.library_paths_digest == e.key.library_paths_digest) {
            if (previous->rows == e.rows) {
                if (previous->key == e.key && same_record_bytes(previous->rows, e.rows) &&
                    same_record_bytes(previous->defined_names, e.defined_names) &&
                    same_record_bytes(previous->figures, e.figures) &&
                    same_record_bytes(previous->dependency_proof, e.dependency_proof)) {
                    entries.push_back({{"key", pack(e.key)}, {"sha256", address}});
                    if (!source.empty()) entries.back()["source"] = source;
                    if (work) ++work->objects_reused;
                    continue;
                }
                e.previous_differing = std::move(previous->previous_differing);
            } else {
                previous->previous_differing = nullptr;
                e.previous_differing = pack(std::move(*previous));
            }
        }

        const auto raw = encode(pack(std::move(e)), control, work);
        if (work) ++work->objects_serialized;
        if (raw.size() > 2 * object_limit) return;
        std::string digest;
        {
            const StoreTimer timer{work ? &work->hash : nullptr};
            digest = hash(raw, control);
        }
        const auto file = digest + ".json";
        write_blob(directory_ / file, raw, control, work);
        objects[stored_id] = file;
        entries.push_back({{"key", pack(e.key)}, {"sha256", digest}});
        if (!source.empty()) entries.back()["source"] = source;
    }
    // Include unused archive members, which have no comparison entry.
    Json snapshot_inputs = Json::array();
    std::size_t snapshot_bytes = 0;
    if (retain_inputs) for (std::size_t n = 0; n < report.inputs.input_count(); ++n) {
        detail::task_checkpoint(control);
        const auto saved = report.inputs.saved_input(n);
        if (!saved) continue;
        if (saved->first.size() > 64ull * 1024 * 1024 - snapshot_bytes) break;
        snapshot_bytes += saved->first.size();
        const auto bytes = saved->second->raw_bytes();
        const auto digest = saved->second->sha256();
        const auto file = directory_ / "inputs" / (digest + ".input");
        if (live_inputs.insert(digest).second) {
            write_blob(file, std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), control, work);
            std::error_code error;
            fs::last_write_time(detail::physical_path(file), fs::file_time_type::clock::now(), error);
        }
        snapshot_inputs.push_back(Json::parse(saved->first));
    }
    std::string json_hash, text_hash;
    {
        const StoreTimer timer{work ? &work->hash : nullptr};
        json_hash = digest_name(sealed_report_sha256) ? std::string(sealed_report_sha256) : hash(json, control);
        text_hash = hash(report.text, control);
    }
    keep.insert(json_hash + ".report"); keep.insert(text_hash + ".text");
    write_blob(directory_ / (json_hash + ".report"), json, control, work);
    write_blob(directory_ / (text_hash + ".text"), report.text, control, work);
    const auto manifest_start = work ? StoreClock::now() : StoreClock::time_point{};
    for (auto at = objects.begin(); at != objects.end();) {
        const auto file = at->is_string() ? at->get<std::string>() : std::string{};
        std::error_code error;
        if (!digest_name(file, ".json") || !fs::is_regular_file(detail::physical_path(directory_ / file), error))
            at = objects.erase(at);
        else { keep.insert(file); ++at; }
    }
    Json fragments = Json::array();
    if (!fragments_.empty() && !context_.object_mapping_digest.empty()) {
        // Saved while comparing. List those of the completed inputs that are still on disk.
        for (const auto& [id, fragment] : fragments_) {
            detail::task_checkpoint(control);
            if (!pending.contains(id)) continue;
            const auto file = fragment.address + ".fragment";
            std::error_code error;
            if (!fs::is_regular_file(detail::physical_path(directory_ / file), error)) continue;
            keep.insert(file);
            fragments.push_back({id.first, id.second, fragment.object, fragment.sizes, fragment.address});
        }
    } else if (relabelled_ && !context_.object_mapping_digest.empty()) {
        // The label pass publishes current report rows without running the object loop.
        if (auto previous = read(directory_ / "summary.json");
            previous && previous->value("object_mapping_sha256", std::string{}) == context_.object_mapping_digest)
            for (auto& row : previous->at("fragments")) {
                detail::task_checkpoint(control);
                const Id id{row.at(0).get<std::string>(), row.at(1).get<std::string>()};
                const auto address = row.at(4).get<std::string>();
                if (pending.contains(id) && digest_name(address)) {
                    keep.insert(address + ".fragment");
                    fragments.push_back(std::move(row));
                }
            }
    }
    // Only the manifest replaces an existing file. Cancellation before this
    // point leaves all of the previous manifest's content addresses usable.
    Json inventory = Json::array();
    for (const auto& stamp : report.inventory) inventory.push_back(pack(stamp));
    Json report_metadata{{"json_sha256", json_hash}, {"text_sha256", text_hash}, {"findings", report.findings},
        {"unreadable", report.unreadable}, {"not_built", report.not_built},
        {"ownership_disagreements", report.ownership_disagreements}};
    if (!history_hash.empty()) report_metadata["history_sha256"] = std::move(history_hash);
    if (report.label_sites) {
        Json replicas = Json::array(), text = Json::array();
        for (const auto& site : report.label_sites->replicas)
            replicas.push_back({site.row, site.annotation, site.unit, site.group, site.omitted});
        for (const auto& site : report.label_sites->text)
            text.push_back({site.offset, site.size, site.module});
        report_metadata["label_sites"] = {{"replicas", std::move(replicas)}, {"text", std::move(text)},
            {"replica_policies_label_independent", report.label_sites->replica_policies_label_independent}};
    }
    auto manifest_fields = Json{{"context", pack(context_)}, {"library_paths_sha256",context_.library_paths_digest},
        {"settings_sha256",context_.report_settings_digest}, {"entries", std::move(entries)}, {"inventory", std::move(inventory)},
        {"objects", std::move(objects)}, {"input_snapshot", retain_inputs ? report.inputs.saved_header(accept_unreadable_) : std::string{}},
        {"snapshot_inputs", std::move(snapshot_inputs)},
        {"report", std::move(report_metadata)}};
    if (!fragments.empty()) {
        manifest_fields["object_mapping_sha256"] = context_.object_mapping_digest;
        manifest_fields["fragments"] = std::move(fragments);
    }
    if (!relabelled_ && !context_.module_label_replay_digest.empty())
        manifest_fields["module_label_replay_digest"] = context_.module_label_replay_digest;
    if (relabelled_) manifest_fields["relabelled"] = true;
    if (work) work->manifest += StoreClock::now() - manifest_start;
    const auto manifest = encode(manifest_fields, control, work);
    if (manifest.size() > cache_limit) return;
    write_raw(directory_ / "summary.json", manifest, control, true, work);
    const StoreTimer timer{work ? &work->prune : nullptr};
    prune_image_cache(directory_, keep, live_inputs, started);
}
decltype(ImageModeOptions::load_object_result) ImageResultStore::object_loader(
    const ProjectReadView& model, const NativeTaskControl* control) const
{
    if (context_.object_mapping_digest.empty()) return {};
    try {
        const auto manifest = read(directory_ / "summary.json");
        if (!manifest || manifest->value("object_mapping_sha256", std::string{}) != context_.object_mapping_digest)
            return {};
        struct Fragment { std::string object, sizes, address; };
        std::map<ImageObjectResults::Id, Fragment> fragments;
        for (const auto& row : manifest->at("fragments")) {
            detail::task_checkpoint(control);
            Fragment fragment{row.at(2).get<std::string>(), row.at(3).get<std::string>(), row.at(4).get<std::string>()};
            if (digest_name(fragment.address))
                fragments.emplace(ImageObjectResults::Id{row.at(0).get<std::string>(), row.at(1).get<std::string>()},
                                  std::move(fragment));
        }
        const auto sizes = scope_symbol_sizes(model)
            ? std::optional<ImageObjectMappingSizes>{std::in_place, model, control} : std::nullopt;
        return [directory = directory_, model, fragments = std::move(fragments), sizes](
                   std::string_view path, std::string_view member, std::string_view object,
                   ImageInputDependencies& proof, const NativeTaskControl* control)
                   -> std::shared_ptr<const ImageObjectResult> {
            const auto at = fragments.find({std::string(path), std::string(member)});
            if (at == fragments.end() || at->second.object != object) return {};
            try {
                const auto raw = read_raw(directory / (at->second.address + ".fragment"), control);
                if (!raw || hash(*raw, control) != at->second.address) return {};
                const auto* data = reinterpret_cast<const std::uint8_t*>(raw->data());
                const auto blob = Json::from_cbor(data, data + raw->size());
                auto saved_proof = ImageInputDependencies::restore(blob.at(0).get_ref<const std::string&>(), model);
                if (!saved_proof.known() || (sizes && sizes->digest(saved_proof, control) != at->second.sizes)) return {};
                auto result = unpack_image_object_result(blob.at(1).get_binary());
                if (result->key != object) return {};
                proof = std::move(saved_proof);
                return result;
            } catch (const TaskCancelled&) { throw; }
              catch (const std::exception&) { return {}; }
        };
    } catch (const TaskCancelled&) { throw; }
      catch (const std::exception&) { return {}; }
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
        for (const auto& metadata : manifest->at("snapshot_inputs")) {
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
            auto object = std::make_shared<const Object>(parse_coff(std::span(reinterpret_cast<const std::byte*>(bytes->data()), bytes->size()), object_limits(source.toolchain()), control));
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
