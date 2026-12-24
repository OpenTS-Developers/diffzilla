#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/pe_imports.hpp"
#include "diff_image_figures.hpp"
#include "diff_image_history_fields.hpp"
#include "diff_project.hpp"
#include "diff_project_weak.hpp"
#include "diff_score_deltas.hpp"
#include "switch_storage_v2.hpp"
#include "input_path.hpp"
#include <array>
#include <cmath>
#include <sstream>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
namespace diffzilla::diff
{
namespace
{
using Json = nlohmann::json;
thread_local std::uint64_t figure_work = 0, missing_extent_work = 0;

// The DOM callback parser searches the parent array for a discarded object at every
// object end. Skip unwanted fields before they reach the DOM, so history reads scale with its size.
using HistoryDom = nlohmann::detail::json_sax_dom_parser<Json,
    nlohmann::detail::iterator_input_adapter<std::string_view::const_iterator>>;
class HistoryReader : public HistoryDom
{
    using Dom = HistoryDom;

  public:
    HistoryReader(Json& result, const NativeTaskControl* control) : Dom(result, false), control_(control) {}

    // The fewest bytes the collected values take when written: quotes, a colon after a key, one digit for a number.
    std::size_t kept_bytes = 0;

    bool null() { return !kept() || (kept_bytes += 4, Dom::null()); }
    bool boolean(bool value) { return !kept() || (kept_bytes += 4, Dom::boolean(value)); }
    bool number_integer(number_integer_t value) { return !kept() || (++kept_bytes, Dom::number_integer(value)); }
    bool number_unsigned(number_unsigned_t value) { return !kept() || (++kept_bytes, Dom::number_unsigned(value)); }
    bool number_float(number_float_t value, const string_t& token) { return !kept() || (++kept_bytes, Dom::number_float(value, token)); }
    bool string(string_t& value) { return !kept() || (kept_bytes += value.size() + 2, Dom::string(value)); }
    bool binary(binary_t& value) { return !kept() || Dom::binary(value); }
    bool start_object(std::size_t size) { return !begin() || (kept_bytes += 2, Dom::start_object(size)); }
    bool start_array(std::size_t size) { return !begin() || (kept_bytes += 2, Dom::start_array(size)); }
    bool end_object() { return !end() || Dom::end_object(); }
    bool end_array() { return !end() || Dom::end_array(); }

    bool key(string_t& key)
    {
        auto& level = levels_.back();
        level.value = level.container && keep_key(key);
        return !level.value || (kept_bytes += key.size() + 3, Dom::key(key));
    }

  private:
    struct Level { bool container, value; };
    std::vector<Level> levels_;
    const NativeTaskControl* control_;
    std::string field_, input_field_;

    bool kept() const { return levels_.empty() || levels_.back().value; }
    bool begin()
    {
        const bool keep = kept();
        levels_.push_back({keep, keep});
        return keep;
    }
    bool end()
    {
        const bool keep = levels_.back().container;
        levels_.pop_back();
        return keep;
    }
    bool keep_key(std::string_view key)
    {
        const auto depth = levels_.size();
        if (depth == 1) {
            detail::task_checkpoint(control_);
            field_ = key;
            return key == "summary" || key == "symbols" || key == "inputs" || key == "history_format" ||
                std::ranges::find(image_history_header, key) != std::end(image_history_header);
        }
        if (field_ == "summary" && depth == 2) return key == "not_in_any_object";
        if (field_ == "summary" && depth == 3) return key == "complete";
        if (field_ == "image" && depth == 2) return key == "sha256";
        if (field_ == "project" && depth == 2) return key == "id" || key == "mapping_digest";
        if (field_ == "settings" && depth == 2) return key == "configuration_sha256";
        if (field_ == "symbols" && depth == 3) {
            detail::task_checkpoint(control_);
            return key == "history_input" || std::ranges::find(image_history_symbol, key) != std::end(image_history_symbol);
        }
        if (field_ == "inputs") {
            if (depth == 3) {
                input_field_ = key;
                return std::ranges::find(image_history_input, key) != std::end(image_history_input);
            }
            if (depth == 4 && input_field_ == "figures") return key == "changes_since_last_build";
        }
        return true;
    }
};
std::string string_field(const Json &row, const char *field)
{
    const auto it = row.find(field);
    return it != row.end() && it->is_string() ? it->get<std::string>() : std::string{};
}
std::string object_id(const Json &row, bool input = false)
{
    return string_field(row, input ? "path" : "input") + '\0' + string_field(row, "member_identity");
}
std::optional<double> score(const Json &row)
{
    const auto it = row.find("strict_percent");
    return it != row.end() && it->is_number() ? std::optional(it->get<double>()) : std::nullopt;
}
bool exact(const Json &row)
{
    const auto state = string_field(row, "state");
    return (state == "matched" || state == "exact") && score(row) == 100.0;
}
std::string row_id(const Json &row)
{
    auto id = string_field(row, "symbol_id");
    if (id.empty() && string_field(row, "pairing_rule") == "link" && row.contains("captured_target_rva"))
        id = "address:" + row.at("captured_target_rva").dump();
    if (id.empty())
        id = "name:" + string_field(row, row.contains("name_sha256") ? "name_sha256" : "name");
    return id;
}
struct Data
{
    std::uint64_t bytes = 0;
    double equal = 0;
    std::size_t symbols = 0, exact = 0;
    Json json() const
    {
        return {{"bytes", bytes},
                {"equal_bytes", equal},
                {"percent", bytes ? Json(100 * equal / static_cast<double>(bytes)) : Json(nullptr)},
                {"symbols", symbols},
                {"exact", exact}};
    }
};
struct Figures
{
    MeasuredProgress code;
    Data data;
    bool has_compared_code = false;
    std::size_t paired = 0, comdat = 0, out_of_order = 0, no_pair_functions = 0, no_pair_data = 0, marked = 0;
    std::optional<std::uint32_t> first;
    std::vector<Json> closest;
};
void closest(Figures &figures, Json item)
{
    figures.closest.push_back(std::move(item));
    std::ranges::stable_sort(figures.closest, [](const auto &a, const auto &b) {
        return a.at("match").template get<double>() > b.at("match").template get<double>();
    });
    if (figures.closest.size() > 8)
        figures.closest.pop_back();
}
void add(Figures &figures, const Json &row, std::uint64_t bytes, std::optional<std::uint32_t> rva,
         std::optional<bool> original_code = {})
{
    figures.paired += string_field(row, "state") != "target-only";
    figures.comdat += row.value("comdat", false);
    figures.out_of_order += row.value("out_of_order", false);
    if (rva && (!figures.first || *rva < *figures.first))
        figures.first = rva;
    const auto match = score(row);
    const bool done = exact(row);
    if (original_code.value_or(string_field(row, "kind") == "code"))
    {
        auto &code = figures.code;
        ++code.functions;
        code.code_bytes += bytes;
        if (match)
            code.matched_bytes += bytes * *match / 100;
        code.functions_full += match && *match >= 100;
        if (done)
        {
            ++code.confirmed;
            code.exact_bytes += bytes;
        }
        else if (string_field(row, "state") == "bytes-match")
            ++code.bytes_match;
        else if (!match)
            ++code.unscored;
        else if (string_field(row, "state") == "incomplete" || string_field(row, "state") == "extent-unconfirmed")
            ++code.not_settled;
        else
            ++code.differing;
    }
    else
    {
        const auto compared = row.value("data_compared_bytes", bytes);
        figures.data.bytes += compared;
        figures.data.equal += row.value("data_equal_bytes", match ? compared * *match / 100 : 0.0);
        ++figures.data.symbols;
        figures.data.exact += done;
    }
    if (match && !done && string_field(row, "state") != "target-only")
        closest(figures, {{"symbol", row_id(row)},
                          {"name", row.value("name", std::string{})},
                          {"object", row.value("input", std::string{})},
                          {"match", *match},
                          {"difference_summary", row.value("difference_summary", std::string("May change"))}});
}
Json pack(const Figures &f)
{
    auto measured = measured_json(f.code);
    measured["functions_exact"] = f.code.confirmed;
    return {{"measured", std::move(measured)},
            {"may_change",f.code.not_settled+f.code.unscored},
            {"measured_data", f.data.json()},
            {"code_bytes", f.code.code_bytes},
            {"data_bytes", f.data.bytes},
            {"first_original_rva", f.first ? Json(*f.first) : Json(nullptr)},
            {"counts",
             {{"paired", f.paired},
              {"no_pair", f.no_pair_functions + f.no_pair_data},
              {"comdat", f.comdat},
              {"out_of_order", f.out_of_order}}},
            {"no_pair",
             {{"functions", f.no_pair_functions}, {"data", f.no_pair_data}, {"marked_not_in_original", f.marked}}},
            {"closest_to_done", f.closest}};
}
std::unordered_set<std::uint32_t> import_slot_addresses(const PeImage &image, const NativeTaskControl *control)
{
    const auto imports = inspect_pe_imports(image, {}, control);
    std::unordered_set<std::uint32_t> slots;
    for (const auto *table : {&imports.normal(), &imports.delay()})
    {
        if (table->state != PeImportState::Complete)
            continue;
        for (const auto &descriptor : table->descriptors)
        {
            detail::task_checkpoint(control);
            for (const auto &symbol : descriptor.symbols)
                slots.insert(symbol.iat_rva);
        }
    }
    return slots;
}
struct Original
{
    const ProjectSymbol *symbol = nullptr;
    const Contribution *owner = nullptr;
    ModuleOrigin origin = ModuleOrigin::Object;
    bool import_slot = false;
};
// Four fixed passes keep range merging linear in the number of named symbols.
void address_order(std::vector<std::pair<std::uint32_t, std::uint64_t>> &ranges)
{
    if (ranges.size() < 2)
        return;
    std::vector<std::pair<std::uint32_t, std::uint64_t>> other(ranges.size());
    for (unsigned shift = 0; shift < 32; shift += 8)
    {
        std::array<std::size_t, 256> ends{};
        for (const auto &range : ranges)
        {
            ++figure_work;
            ++ends[(range.first >> shift) & 255];
        }
        std::size_t total = 0;
        for (auto &end : ends)
        {
            const auto count = end;
            end = total;
            total += count;
        }
        for (const auto &range : ranges)
        {
            ++figure_work;
            other[ends[(range.first >> shift) & 255]++] = range;
        }
        ranges.swap(other);
    }
}
} // namespace
std::uint64_t image_missing_extent_work() noexcept
{
    return missing_extent_work;
}
std::uint64_t image_figures_work() noexcept
{
    return figure_work;
}
namespace
{
constexpr int compact_history_format = 2;
// A row gives its object by place only when its path and member, present or not, are the object's own.
bool same_object(const Json& row, const Json& input)
{
    const auto row_member = row.find("member_identity"), input_member = input.find("member_identity");
    return row.contains("input") && input.contains("path") && row.at("input") == input.at("path") &&
           (row_member == row.end()) == (input_member == input.end()) &&
           (row_member == row.end() || *row_member == *input_member);
}
}
void compact_image_report_history(Json& history, const NativeTaskControl* control)
{
    if (!history.is_object() || !history.contains("symbols") || !history.contains("inputs") ||
        !history.at("symbols").is_array() || !history.at("inputs").is_array())
        return;
    const auto& inputs = history.at("inputs");
    std::unordered_map<std::string, std::size_t> places;
    for (std::size_t n = 0; n < inputs.size(); ++n)
        places.emplace(object_id(inputs[n], true), n);
    for (auto& row : history.at("symbols")) {
        detail::task_checkpoint(control);
        if (!row.is_object()) continue;
        if (const auto place = places.find(object_id(row)); place != places.end() && same_object(row, inputs[place->second])) {
            row.erase("input");
            row.erase("member_identity");
            row["history_input"] = place->second;
        }
        const auto locate = row.find("locate");
        if (!string_field(row, "symbol_id").empty() && (locate == row.end() || locate->empty())) {
            row.erase("name");
            row.erase("name_sha256");
        }
    }
    history["history_format"] = compact_history_format;
}
std::optional<Json> read_image_report_history(std::string_view source, const NativeTaskControl* control)
{
    Json result;
    HistoryReader reader(result, control);
    if (!Json::sax_parse(source.begin(), source.end(), &reader)) return {};
    const auto format = result.is_object() ? result.find("history_format") : result.end();
    if (!result.is_object() || format == result.end()) return result;
    if (*format != compact_history_format || !result.contains("symbols") || !result.contains("inputs") ||
        !result.at("symbols").is_array() || !result.at("inputs").is_array())
        return {};
    const auto& inputs = result.at("inputs");
    for (auto& row : result.at("symbols")) {
        detail::task_checkpoint(control);
        const auto place = row.is_object() ? row.find("history_input") : row.end();
        if (!row.is_object() || place == row.end()) continue;
        if (!place->is_number_unsigned() || place->get<std::size_t>() >= inputs.size()) return {};
        const auto& input = inputs[place->get<std::size_t>()];
        if (!input.contains("path")) return {};
        row["input"] = input.at("path");
        if (const auto member = input.find("member_identity"); member != input.end()) row["member_identity"] = *member;
        row.erase("history_input");
    }
    result.erase("history_format");
    return result;
}
struct ImageReportHistoryProjection::State final : nlohmann::json_sax<Json> {
    State(std::size_t limit, const NativeTaskControl* control) : limit(limit), reader(result, control) {}
    std::size_t limit;
    Json result;
    HistoryReader reader;
    bool over = false, failed = false, complete = false;
    std::size_t depth = 0;
    // Stops forwarding once the projection cannot fit, so the rest of the parse builds nothing.
    bool forward(bool ok)
    {
        failed = failed || !ok;
        over = over || reader.kept_bytes > limit;
        return true;
    }
    bool active() const { return !over && !failed; }
    bool null() override { return !active() || forward(reader.null()); }
    bool boolean(bool value) override { return !active() || forward(reader.boolean(value)); }
    bool number_integer(number_integer_t value) override { return !active() || forward(reader.number_integer(value)); }
    bool number_unsigned(number_unsigned_t value) override { return !active() || forward(reader.number_unsigned(value)); }
    bool number_float(number_float_t value, const string_t& token) override
    {
        return !active() || forward(reader.number_float(value, token));
    }
    bool string(string_t& value) override { return !active() || forward(reader.string(value)); }
    bool binary(binary_t& value) override { return !active() || forward(reader.binary(value)); }
    bool start_object(std::size_t size) override { ++depth; return !active() || forward(reader.start_object(size)); }
    bool start_array(std::size_t size) override { ++depth; return !active() || forward(reader.start_array(size)); }
    bool end_object() override { complete = --depth == 0; return !active() || forward(reader.end_object()); }
    bool end_array() override { complete = --depth == 0; return !active() || forward(reader.end_array()); }
    bool key(string_t& key) override { return !active() || forward(reader.key(key)); }
    bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override
    {
        failed = true;
        return true;
    }
};
ImageReportHistoryProjection::ImageReportHistoryProjection(std::size_t limit, const NativeTaskControl* control)
    : state_(std::make_unique<State>(limit, control))
{
}
ImageReportHistoryProjection::~ImageReportHistoryProjection() = default;
nlohmann::json_sax<Json>& ImageReportHistoryProjection::events() noexcept { return *state_; }
bool ImageReportHistoryProjection::over_limit() const noexcept { return state_->over; }
std::size_t ImageReportHistoryProjection::kept_bytes() const noexcept { return state_->reader.kept_bytes; }
std::optional<Json> ImageReportHistoryProjection::take()
{
    if (!state_->active() || !state_->complete) return {};
    return std::move(state_->result);
}
struct ImageFiguresModelData
{
    std::unordered_map<std::string, const Module *> modules;
    std::unordered_map<std::string, Original> originals;
    std::unordered_set<std::uint32_t> primary_starts;
};
std::shared_ptr<const ImageFiguresModelData> image_figures_model(
    const ProjectReadView &model, const PeImage &image,
    const std::function<bool(const ProjectSymbol &)> &excluded, bool with_import_slots, const NativeTaskControl *control)
{
    auto data = std::make_shared<ImageFiguresModelData>();
    for (const auto &module : model.modules())
    {
        ++figure_work;
        data->modules.emplace(module.id, &module);
    }
    std::unordered_map<std::string_view, const Contribution *> allocations;
    for (const auto &contribution : model.contributions())
    {
        ++figure_work;
        allocations.emplace(contribution.id, &contribution);
    }
    const auto import_slots = with_import_slots ? import_slot_addresses(image, control) : std::unordered_set<std::uint32_t>{};
    for (const auto &symbol : model.symbols())
    {
        ++figure_work;
        detail::task_checkpoint(control);
        if (!symbol.rva || symbol.name.empty() || excluded(symbol))
            continue;
        Original value;
        value.symbol = &symbol;
        if (const auto it = allocations.find(symbol.contribution_id); it != allocations.end())
        {
            value.owner = it->second;
            if (const auto module = data->modules.find(value.owner->module_id); module != data->modules.end())
                value.origin = module->second->origin;
        }
        else if (symbol.contribution_id.empty() && symbol.kind == SymbolKind::Data)
        {
            if (symbol.rva->value == 0 && symbol.size.value_or(0) == 0)
                value.origin = ModuleOrigin::Linker;
            else if (symbol.size.value_or(4) == 4 && import_slots.contains(symbol.rva->value))
                value.import_slot = true;
        }
        const bool primary = symbol.size || value.owner;
        if (data->originals.emplace(symbol.id, value).second && primary)
            data->primary_starts.insert(symbol.rva->value);
    }
    return data;
}
std::size_t image_figures_model_bytes(const ImageFiguresModelData &data) noexcept
{
    constexpr std::size_t node = 2 * sizeof(void *);
    std::size_t bytes = sizeof(data);
    for (const auto &[id, module] : data.modules)
        bytes += node + sizeof(std::pair<const std::string, const Module *>) + id.capacity();
    for (const auto &[id, original] : data.originals)
        bytes += node + sizeof(std::pair<const std::string, Original>) + id.capacity();
    bytes += data.primary_starts.size() * (node + sizeof(std::uint32_t));
    bytes += (data.modules.bucket_count() + data.originals.bucket_count() + data.primary_starts.bucket_count()) *
             sizeof(void *);
    return bytes;
}
void add_image_figures(const ProjectReadView &model, const PeImage &image,
                       const std::function<const detail::NamedSymbolIndex &()> &names, Json &rows, Json &inputs,
                       Json &summary, const std::function<bool(const ProjectSymbol &)> &excluded,
                       const Json *previous, const NativeTaskControl *control, bool project_wide,
                       bool current_scores_only, const std::function<const ProjectReplicaRoutes *()> &replicas,
                       std::shared_ptr<const ImageFiguresModelData> model_data)
{
    // A model passed in is not counted (see image_figures_work).
    figure_work = 0;
    missing_extent_work = 0;
    if (!model_data)
        model_data = image_figures_model(model, image, excluded, project_wide, control);
    const auto &modules = model_data->modules;
    const auto &originals = model_data->originals;
    const auto &primary_starts = model_data->primary_starts;
    std::optional<Listing> owned_listing;
    std::optional<detail::FunctionStorageReads> owned_storage;
    ProjectWeakReads owned_weak;
    // Replica routes cover the whole project, so they are prepared once and not once per symbol. The caller's
    // routes are used when it has them; preparing them is as costly as the comparison.
    std::shared_ptr<const ProjectReplicaRoutes> owned_routes;
    const ProjectReplicaRoutes *routes = nullptr;
    bool routes_unavailable = false;
    const auto size_of = [&](const Original &original) {
        ++missing_extent_work;
        const auto &s = *original.symbol;
        if (s.size)
            return s.extent_size();
        if (original.owner)
        {
            if (!owned_listing)
            {
                owned_listing.emplace(model, &image);
                owned_storage.emplace(model, image, control);
                try
                {
                    if (replicas)
                        routes = replicas();
                    else
                        routes = (owned_routes = project_replica_routes(model, image, control)).get();
                }
                catch (const ValidationError &)
                {
                    routes_unavailable = true;
                }
            }
            // Without routes no owned symbol can be read, and none has bounds to fall back on.
            if (routes_unavailable)
                return std::uint64_t{0};
            ProjectSymbolBounds bounds;
            try
            {
                return project_symbol_input(model, image, *owned_listing, s.id, {}, control, true, {}, {}, &bounds,
                                            routes, nullptr, nullptr, &*owned_storage, &owned_weak)
                    .size;
            }
            catch (const ValidationError &)
            {
                return bounds.available ? bounds.size : std::uint64_t{0};
            }
        }
        if (s.kind == SymbolKind::Function)
        {
            const auto function = names().discover(image, *s.rva, control);
            if (function && function->complete && function->primary.end > function->primary.start.value)
                return function->primary.end - function->primary.start.value;
        }
        const auto section = names().section_of(*s.rva);
        if (!section)
            return std::uint64_t{0};
        auto end = model.sections()[*section].end;
        if (original.owner)
            end = std::min(end, std::uint64_t(original.owner->rva.value) + original.owner->size);
        if (const auto next = names().next_named_start(*s.rva))
            end = std::min(end, std::uint64_t(*next));
        return end > s.rva->value ? end - s.rva->value : 0;
    };
    const auto block = [](ModuleOrigin origin) {
        return origin == ModuleOrigin::Library ? 1u : origin == ModuleOrigin::Object ? 0u : 2u;
    };
    std::array<Figures, 3> totals;
    std::vector<Figures> local(inputs.size());
    const Json empty_group{{"count",0},{"rows",Json::array()}};
    std::vector<Json> groups(inputs.size(),Json{{"code",empty_group},{"data",empty_group},{"no_pair",empty_group},{"not_in_original",empty_group}});
    Json no_pair_rows=Json::array();
    std::unordered_map<std::string, std::size_t> input_positions;
    std::unordered_set<std::string> stale_inputs;
    std::unordered_map<std::string, Figures> missing_by_module;
    std::unordered_map<std::string, Json> module_missing;
    std::unordered_map<std::string, std::vector<std::pair<std::uint32_t, std::uint64_t>>> module_ranges;
    Json no_module = Json::array();
    std::size_t ambiguous = 0;
    bool collection_complete = project_wide && summary.value("rejected_inputs", std::size_t{0}) == 0 &&
        summary.value("not_compared_inputs", std::size_t{0}) == 0;
    for (std::size_t n = 0; n < inputs.size(); ++n)
    {
        ++figure_work;
        const auto &input = inputs[n];
        collection_complete = collection_complete && !input.contains("definitions_out_of_date");
        input_positions.emplace(object_id(input, true), n);
        if (current_scores_only && input.value("scores_out_of_date", false))
            stale_inputs.insert(object_id(input, true));
        auto module = string_field(input, "module_id");
        if (module.empty())
            no_module.push_back(input.at("path"));
        ambiguous += input.value("unit_context_ambiguous", false);
    }
    std::unordered_map<std::string, std::size_t> representative;
    std::unordered_set<std::string> defined;
    std::unordered_set<std::string> stale_definitions;
    std::vector<std::unordered_set<std::string>> uncertain_local(inputs.size());
    const auto owns = [&](const Json &row, const Original *original) {
        if (!original || !original->owner)
            return false;
        const auto input = input_positions.find(object_id(row));
        return input != input_positions.end() &&
               string_field(inputs[input->second], "module_id") == original->owner->module_id;
    };
    for (std::size_t n = 0; n < rows.size(); ++n)
    {
        ++figure_work;
        const auto &row = rows[n];
        if (row.value("own", false) || row.value("initializer_slot", false))
            continue;
        const bool stale = current_scores_only && stale_inputs.contains(object_id(row));
        for (const auto *field : {"candidates", "definition_candidates"})
            if (const auto candidates = row.find(field); candidates != row.end() && candidates->is_array())
                for (const auto &candidate : *candidates)
                    if (candidate.is_string() && originals.contains(candidate.get_ref<const std::string &>()))
                    {
                        const auto &id = candidate.get_ref<const std::string &>();
                        defined.insert(id);
                        if (stale)
                            stale_definitions.insert(id);
                        if (const auto input = input_positions.find(object_id(row)); input != input_positions.end())
                            uncertain_local[input->second].insert(id);
                    }
        const auto id = string_field(row, "symbol_id");
        const auto original = originals.find(id);
        if (original == originals.end() &&
            !(id.empty() && string_field(row, "pairing_rule") == "link" && row.contains("captured_target_rva")))
            continue;
        if (id.empty() && string_field(row, "kind") == "data" && numbered_compiler_name(string_field(row, "name")))
            continue;
        if (!id.empty())
            defined.insert(id);
        if (stale)
        {
            stale_definitions.insert(id);
            continue;
        }
        const auto key = row_id(row);
        const auto found = representative.find(key);
        if (found == representative.end())
        {
            representative.emplace(key, n);
            continue;
        }
        const auto *fact = original == originals.end() ? nullptr : &original->second;
        const auto rank = [&](const Json &r) { return std::tuple(owns(r, fact), score(r).value_or(-1), exact(r)); };
        if (rank(row) > rank(rows[found->second]))
            found->second = n;
    }
    std::unordered_map<const Original *, ModuleOrigin> origin_overrides;
    const auto original_origin = [&](const Original &original) {
        const auto override = origin_overrides.find(&original);
        if (override != origin_overrides.end())
            return override->second;
        return project_wide && original.import_slot ? ModuleOrigin::ImportLibrary : original.origin;
    };
    std::size_t below_full = 0, no_pair_comdats = 0, no_pair_unreferenced = 0;
    for (std::size_t n = 0; n < rows.size(); ++n)
    {
        ++figure_work;
        detail::task_checkpoint(control);
        auto &row = rows[n];
        const auto position = input_positions.find(object_id(row));
        // An initializer slot has no score of its own, but one with no pair counts with the others that have none.
        if (position == input_positions.end() ||
            (row.value("initializer_slot", false) && string_field(row, "state") != "unpaired") ||
            (current_scores_only && stale_inputs.contains(object_id(row))))
            continue;
        auto &own = local[position->second];
        const auto module = modules.find(string_field(inputs[position->second], "module_id"));
        const auto origin = parse_module_origin(string_field(inputs[position->second], "origin")).value_or(module == modules.end() ? ModuleOrigin::Object : module->second->origin);
        if(const auto original=originals.find(string_field(row,"symbol_id"));original!=originals.end()){
            row["original_name"]=original->second.symbol->name;
            row["original_rva"]=original->second.symbol->rva->value;
            row["display_kind"]=original->second.symbol->kind==SymbolKind::Function?"code":"data";
        } else row["display_kind"]=row.value("kind",std::string{});
        auto& group=groups[position->second][row.value("own",false)?"not_in_original":string_field(row,"state")=="unpaired"?"no_pair":string_field(row,"display_kind")=="code"?"code":"data"];
        group["rows"].push_back(n);group["count"]=group["rows"].size();
        if (row.value("own", false))
        {
            ++own.marked;
            ++totals[block(origin)].marked;
            continue;
        }
        if (string_field(row, "state") == "unpaired")
        {
            if(block(origin)==0)no_pair_rows.push_back(n);
            const auto code = string_field(row, "kind") == "code";
            if (code)
            {
                ++own.no_pair_functions;
                ++totals[block(origin)].no_pair_functions;
            }
            else
            {
                ++own.no_pair_data;
                ++totals[block(origin)].no_pair_data;
            }
            if(block(origin)==0){no_pair_comdats += row.value("comdat", false);
                no_pair_unreferenced += !row.value("referenced_in_objects", false);}
            continue;
        }
        const auto id = string_field(row, "symbol_id");
        const auto original = originals.find(id);
        const auto chosen = representative.find(row_id(row));
        if (chosen == representative.end())
            continue;
        const auto rva = original != originals.end() ? std::optional(original->second.symbol->rva->value)
                         : row.contains("captured_target_rva")
                             ? std::optional(row.at("captured_target_rva").get<std::uint32_t>())
                             : std::nullopt;
        const auto length = row.find("target_bytes");
        const auto bytes = length != row.end() && length->is_number_unsigned() ? length->get<std::uint64_t>()
                           : original != originals.end()                       ? size_of(original->second)
                                                                               : std::uint64_t{0};
        const auto code = original != originals.end() ? original->second.symbol->kind == SymbolKind::Function
                                                      : string_field(row, "kind") == "code";
        add(own, row, bytes, rva, code);
        if (chosen->second != n)
            continue;
        // A module decides its original's origin. An unowned original takes the
        // origin of the representative that proved its definition.
        if (original != originals.end() && !original->second.owner)
            origin_overrides[&original->second] = origin;
        if (const auto match = score(row); match && *match < 100)
            ++below_full;
        auto &total = totals[block(original == originals.end() ? origin : original_origin(original->second))];
        total.has_compared_code |= code;
        add(total, row, bytes, rva, code);
    }
    for (std::size_t n = 0; n < uncertain_local.size(); ++n)
        for (const auto &id : uncertain_local[n])
        {
            const auto &original = originals.at(id);
            if (original.symbol->kind == SymbolKind::Function)
                add(local[n],
                    Json{{"name", original.symbol->name},
                         {"symbol_id", id},
                         {"kind", "code"},
                         {"state", "incomplete"},
                         {"strict_percent", nullptr}},
                    size_of(original), original.symbol->extent_start().value);
        }
    summary["figures_scope"] = project_wide ? "project" : "selected-inputs";
    Json missing = Json{{"functions", 0}, {"data", 0}, {"bytes", 0}, {"ranges", Json::array()}, {"symbols", Json::array()}};
    std::vector<std::pair<std::uint32_t, std::uint64_t>> ranges;

    // A name no object defines at the start of code or data an object does define is a second name for those bytes,
    // such as a vector deleting destructor the linker resolved to the scalar one. It is not more work to do.
    // So is a name with no size and no contribution at the start of a name that has either.
    std::unordered_set<std::uint32_t> defined_starts;
    for (const auto &id : defined)
    {
        ++figure_work;
        if (const auto at = originals.find(id); at != originals.end())
            defined_starts.insert(at->second.symbol->rva->value);
    }
    for (const auto &[key, n] : representative)
    {
        ++figure_work;
        if (const auto &row = rows[n]; string_field(row, "symbol_id").empty() && row.contains("captured_target_rva"))
            defined_starts.insert(row.at("captured_target_rva").get<std::uint32_t>());
    }
    for (const auto &[id, original] : originals)
    {
        ++figure_work;
        detail::task_checkpoint(control);
        if (!defined.contains(id) &&
            (defined_starts.contains(original.symbol->rva->value) ||
             (!original.symbol->size && !original.owner && primary_starts.contains(original.symbol->rva->value))))
            continue;
        if (defined.contains(id))
        {
            if (!representative.contains(id) && !stale_definitions.contains(id) && original.symbol->kind == SymbolKind::Function)
            {
                Json uncertain{{"name", original.symbol->name},
                               {"symbol_id", id},
                               {"kind", "code"},
                               {"state", "incomplete"},
                               {"strict_percent", nullptr}};
                add(totals[block(original_origin(original))], uncertain, size_of(original),
                    original.symbol->extent_start().value);
            }
            continue;
        }
        if (!project_wide)
            continue;
        const auto &symbol = *original.symbol;
        const auto code = symbol.kind == SymbolKind::Function;
        const auto bytes = size_of(original);
        const auto kind = block(original_origin(original));
        Json absent{{"name", symbol.name},
                    {"symbol_id", symbol.id},
                    {"kind", code ? "code" : "data"},
                    {"state", collection_complete ? "target-only" : "incomplete"},
                    {"strict_percent", collection_complete ? Json(0.0) : Json(nullptr)}};
        // Data no object defines counts against the data total, as missing functions count against the code total.
        add(totals[kind], absent, bytes, symbol.extent_start().value);
        if (original.owner && code)
            add(missing_by_module[original.owner->module_id], absent, bytes, symbol.extent_start().value);
        if (kind || !collection_complete)
            continue;
        absent["rva"] = symbol.rva->value;
        if (symbol.lead) absent["start_rva"] = symbol.extent_start().value;
        absent["size"] = bytes;
        missing["symbols"].push_back(std::move(absent));
        const auto field = code ? "functions" : "data";
        missing[field] = missing[field].get<std::size_t>() + 1;
        if (bytes)
            ranges.emplace_back(symbol.extent_start().value, bytes);
        if (original.owner)
        {
            auto &group = module_missing[original.owner->module_id];
            if (group.is_null())
                group = {{"functions", 0}, {"data", 0}, {"bytes", 0}, {"ranges", Json::array()}};
            if (bytes)
                module_ranges[original.owner->module_id].emplace_back(symbol.extent_start().value, bytes);
            group[field] = group[field].get<std::size_t>() + 1;
            group["bytes"] = group["bytes"].get<std::uint64_t>() + bytes;
        }
    }
    const auto finish_ranges = [&](Json &missing, auto &ranges) {
        address_order(ranges);
        std::vector<std::pair<std::uint32_t, std::uint64_t>> merged;
        for (const auto &range : ranges)
        {
            ++figure_work;
            if (!merged.empty() && range.first <= std::uint64_t(merged.back().first) + merged.back().second)
            {
                auto &last = merged.back();
                last.second =
                    std::max(std::uint64_t(last.first) + last.second, std::uint64_t(range.first) + range.second) -
                    last.first;
            }
            else
                merged.push_back(range);
        }
        std::uint64_t missing_bytes = 0;
        for (const auto &range : merged)
        {
            ++figure_work;
            missing_bytes += range.second;
            if (missing["ranges"].size() < 32)
                missing["ranges"].push_back({{"rva", range.first}, {"size", range.second}});
        }
        missing["bytes"] = missing_bytes;
        missing["ranges_complete"] = collection_complete && merged.size() <= 32;
        missing["complete"] = collection_complete;
    };
    finish_ranges(missing, ranges);
    std::ranges::sort(missing["symbols"].get_ref<Json::array_t&>(), [](const auto& a,const auto& b){return std::tuple(a.at("rva").template get<std::uint32_t>(),a.at("symbol_id").template get<std::string>())<std::tuple(b.at("rva").template get<std::uint32_t>(),b.at("symbol_id").template get<std::string>());});
    for (auto &[module, group] : module_missing)
        finish_ranges(group, module_ranges[module]);
    const Json empty;
    const auto& old = previous ? *previous : empty;
    bool usable = false;
    if (previous)
        try
        {
            usable =
                old.value("schema", std::string{}) == "diffzilla.image-report" &&
                (old.value("schema_version", 0) == 7 || old.value("schema_version", 0) == image_mode_report_version) &&
                old.contains("symbols") && old.at("symbols").is_array() && old.contains("inputs") &&
                old.at("inputs").is_array() && old.at("project").at("id") == model.id() &&
                old.at("image").at("sha256") == image.sha256();
        }
        catch (const std::exception &)
        {
        }
    std::vector<const Json*> carried_changes(inputs.size());
    std::unordered_set<std::string> inputs_with_carried_changes;
    std::unordered_map<std::string, const Json*> previous_rows;
    if (usable)
    {
        std::unordered_map<std::string, const Json*> previous_inputs;
        for (const auto &input : old.at("inputs"))
        {
            ++figure_work;
            previous_inputs.emplace(object_id(input, true), &input);
        }
        for (std::size_t n = 0; n < inputs.size(); ++n)
        {
            const auto id = object_id(inputs[n], true);
            const auto prior_input = previous_inputs.find(id);
            if (prior_input == previous_inputs.end() ||
                prior_input->second->value("sha256", std::string{}) != inputs[n].value("sha256", std::string{}) ||
                prior_input->second->value("stamp", Json()) != inputs[n].value("stamp", Json()))
                continue;
            const auto figures = prior_input->second->find("figures");
            if (figures == prior_input->second->end()) continue;
            const auto prior_changes = figures->find("changes_since_last_build");
            if (prior_changes == figures->end() || !prior_changes->is_array()) continue;
            carried_changes[n] = &*prior_changes;
            if (!prior_changes->empty()) inputs_with_carried_changes.insert(id);
        }
        if (std::ranges::any_of(carried_changes, [](const auto* changes) { return !changes; }))
            for (const auto& row : old.at("symbols"))
            {
                ++figure_work;
                const auto id = object_id(row);
                const auto input = input_positions.find(id);
                if (input != input_positions.end() && !carried_changes[input->second])
                    previous_rows.emplace(id + '\0' + row_id(row), &row);
            }
    }
    std::vector<Json> changes(inputs.size(), Json::array());
    std::unordered_set<std::string> current_rows;
    if (!previous_rows.empty() || !inputs_with_carried_changes.empty())
        for (const auto &row : rows)
        {
            ++figure_work;
            if (row.value("own", false))
                continue;
            const auto id = object_id(row);
            const auto input = input_positions.find(id);
            if (input == input_positions.end())
                continue;
            const bool carry = inputs_with_carried_changes.contains(id);
            if (!carry && carried_changes[input->second]) continue;
            const auto key = id + '\0' + row_id(row);
            if (carry) current_rows.insert(key);
            const auto before = previous_rows.find(key);
            if (before == previous_rows.end())
                continue;
            const auto was = score(*before->second), now = score(row);
            if (was == now)
                continue;
            changes[input->second].push_back({{"symbol", row_id(row)},
                                              {"name", row.value("name", std::string{})},
                                              {"was", was ? Json(*was) : Json(nullptr)},
                                              {"now", now ? Json(*now) : Json(nullptr)}});
        }
    for (std::size_t n = 0; n < inputs.size(); ++n)
    {
        ++figure_work;
        const auto module = string_field(inputs[n], "module_id");
        if (const auto absent_module = missing_by_module.find(module); absent_module != missing_by_module.end())
        {
            local[n].code += absent_module->second.code;
            if (absent_module->second.first && (!local[n].first || *absent_module->second.first < *local[n].first))
                local[n].first = absent_module->second.first;
        }
        auto figures = pack(local[n]);
        // add_workspace_lists adds original-only rows before sorting and assigning positions.
        figures["workspace"]=std::move(groups[n]);
        figures["not_in_any_object"] = module_missing.contains(module) ? module_missing.at(module)
                                                                       : Json{{"functions", 0},
                                                                              {"data", 0},
                                                                              {"bytes", 0},
                                                                              {"ranges", Json::array()},
                                                                              {"complete", collection_complete},
                                                                              {"ranges_complete", collection_complete}};
        figures["path"] = inputs[n].at("path");
        figures["member_identity"] = inputs[n].value("member_identity", Json(nullptr));
        figures["module"] = inputs[n].value("module_id", Json(nullptr));
        figures["stamp"] = inputs[n].value("stamp", Json(nullptr));
        figures["changes_since_last_build"] = std::move(changes[n]);
        if (const auto* prior_changes = carried_changes[n])
        {
            auto& output_changes = figures["changes_since_last_build"];
            output_changes = Json::array();
            const auto id = object_id(inputs[n], true);
            for (const auto& change : *prior_changes)
                if (current_rows.contains(id + '\0' + string_field(change, "symbol")))
                    output_changes.push_back(change);
        }
        if (inputs[n].contains("order"))
            figures["order"] = inputs[n].at("order");
        inputs[n]["figures"] = std::move(figures);
        const auto module_record=modules.find(module);
        inputs[n]["module_name"]=module_record==modules.end()?Json(nullptr):Json(module_record->second->name);
        inputs[n]["code_fuzzy"]=inputs[n]["figures"]["measured"]["match_percent"];
        inputs[n]["code_exact"]=inputs[n]["figures"]["measured"]["exact_code_percent"];
        inputs[n]["functions_exact"]=inputs[n]["figures"]["measured"]["functions_exact"];
        inputs[n]["functions"]=inputs[n]["figures"]["measured"]["functions"];
        inputs[n]["may_change"]=inputs[n]["figures"]["may_change"];
        inputs[n]["data"]=inputs[n]["figures"]["measured_data"]["percent"];
        inputs[n]["bytes"]=local[n].code.code_bytes+local[n].data.bytes;
        inputs[n]["state"]=module.empty()?"no-module":local[n].code.functions==0?"no-code":"";
        const auto& f=inputs[n]["figures"];const auto& absent=f["not_in_any_object"];
        inputs[n]["exact"]=local[n].code.functions+local[n].data.symbols>0 && local[n].code.functions==local[n].code.confirmed
            && local[n].data.symbols==local[n].data.exact && f["counts"]["no_pair"]==0
            && absent["functions"]==0 && absent["data"]==0;
        if(!inputs[n].contains("apply_names_count"))inputs[n]["apply_names_count"]=0;
    }
    summary["measured"] = pack(totals[0]).at("measured");
    summary["may_change"]=pack(totals[0]).at("may_change");
    summary["measured_data"] = totals[0].data.json();
    summary["data"] = {{"target_bytes", totals[0].data.bytes}, {"strict_percent", totals[0].data.json().at("percent")}};
    summary["no_pair"] = pack(totals[0]).at("no_pair");
    summary["no_pair"]["rows"]=std::move(no_pair_rows);
    summary["no_pair"]["count"]=summary["no_pair"]["rows"].size();
    summary["no_pair"]["ordinary_count"]=summary["no_pair"]["count"].get<std::size_t>()-no_pair_comdats;
    summary["objects"] = {{"total", inputs.size()},
                          {"no_module", no_module.size()},
                          {"ambiguous", ambiguous},
                          {"no_module_paths", no_module}};
    summary["not_in_any_object"] = std::move(missing);
    summary["not_in_any_object"]["count"]=collection_complete?Json(summary["not_in_any_object"]["symbols"].size()):Json(nullptr);
    summary["libraries"] = pack(totals[1]);
    summary["libraries"]["has_compared_code"] = totals[1].has_compared_code;
    summary["made_by_the_linker"] = pack(totals[2]);
    summary["made_by_the_linker"]["has_compared_code"] = totals[2].has_compared_code;
    summary["closest_to_done"] = totals[0].closest;
    summary["below_full"] = below_full;
    summary["no_pair_comdats"] = no_pair_comdats;
    summary["no_pair_unreferenced"] = no_pair_unreferenced;
}
namespace {
Figures unpack(const Json& packed)
{
    Figures f;
    const auto& measured = packed.at("measured");
    f.code.functions = measured.at("functions");
    f.code.functions_full = measured.at("functions_at_100");
    f.code.confirmed = measured.at("confirmed");
    f.code.not_settled = measured.at("not_settled");
    f.code.bytes_match = measured.at("bytes_match");
    f.code.differing = measured.at("differing");
    f.code.unscored = measured.at("unscored");
    f.code.code_bytes = measured.at("code_bytes");
    f.code.exact_bytes = measured.at("exact_code_bytes");
    if (const auto& percent = measured.at("match_percent"); percent.is_number())
        f.code.matched_bytes = percent.get<double>() * static_cast<double>(f.code.code_bytes) / 100;
    const auto& data = packed.at("measured_data");
    f.data.bytes = data.at("bytes");
    f.data.equal = data.at("equal_bytes");
    f.data.symbols = data.at("symbols");
    f.data.exact = data.at("exact");
    // The project totals have no counts of their own.
    if (const auto counts = packed.find("counts"); counts != packed.end()) {
        f.paired = counts->at("paired");
        f.comdat = counts->at("comdat");
        f.out_of_order = counts->at("out_of_order");
    }
    const auto& no_pair = packed.at("no_pair");
    f.no_pair_functions = no_pair.at("functions");
    f.no_pair_data = no_pair.at("data");
    f.marked = no_pair.at("marked_not_in_original");
    if (const auto first = packed.find("first_original_rva"); first != packed.end() && first->is_number())
        f.first = first->get<std::uint32_t>();
    f.closest = packed.at("closest_to_done").get<std::vector<Json>>();
    return f;
}
template <class Value> void take(Value& from, std::uint64_t amount)
{
    from = from > static_cast<Value>(amount) ? from - static_cast<Value>(amount) : Value{};
}
}
void add_retained_rows(Json& summary, std::span<const RetainedRow> retained)
{
    const auto block = [](ModuleOrigin origin) {
        return origin == ModuleOrigin::Object ? 0u : origin == ModuleOrigin::Library ? 1u : 2u;
    };
    // Whether the comparison read every object, so that a symbol with no object counts as 0% and not as unscored.
    const bool complete = summary.at("not_in_any_object").value("complete", false);
    std::array totals{unpack(summary), unpack(summary.at("libraries")), unpack(summary.at("made_by_the_linker"))};
    for (std::size_t n = 1; n < totals.size(); ++n)
        totals[n].has_compared_code = summary.at(n == 1 ? "libraries" : "made_by_the_linker").value("has_compared_code", false);
    const auto tally = [](Json& counts, std::string state) {
        std::ranges::replace(state, '-', '_');
        counts[state] = counts.value(state, std::size_t{0}) + 1;
    };
    for (const auto& [row, origin, counted, absent] : retained) {
        const auto code = string_field(row, "display_kind").empty() ? string_field(row, "kind") == "code"
                                                                      : string_field(row, "display_kind") == "code";
        const auto state = string_field(row, "state");
        auto& total = totals[block(origin)];
        if (row.value("own", false)) {
            ++total.marked;
            continue;
        }
        if (absent) {
            auto& was = totals[block(absent->origin)];
            if (absent->code) {
                take(was.code.functions, 1);
                take(was.code.code_bytes, absent->bytes);
                take(complete ? was.code.differing : was.code.unscored, 1);
            } else {
                take(was.data.symbols, 1);
                take(was.data.bytes, absent->bytes);
            }
            if (!complete) take(was.paired, 1);
        }
        if (row.value("comdat_representative", true)) {
            tally(summary, state);
            if (const auto effective = string_field(row, "effective_state"); !effective.empty())
                tally(summary["effective_states"], effective);
            constexpr std::array compared{"matched", "differing", "incomplete", "extent-unconfirmed", "bytes-match", "placement-only"};
            if (std::ranges::find(compared, state) != compared.end())
                tally(summary, "paired");
        }
        if (state == "unpaired") {
            ++(code ? total.no_pair_functions : total.no_pair_data);
            if (block(origin) == 0) {
                if (row.value("comdat", false)) tally(summary, "no_pair_comdats");
                if (!row.value("referenced_in_objects", false)) tally(summary, "no_pair_unreferenced");
            }
            continue;
        }
        if (!counted || row.value("initializer_slot", false)) continue;
        const auto length = row.find("target_bytes");
        const auto bytes = length != row.end() && length->is_number_integer() ? length->get<std::uint64_t>()
                           : absent ? absent->bytes : std::uint64_t{0};
        const auto rva = row.find("original_rva");
        if (const auto match = score(row); match && *match < 100) tally(summary, "below_full");
        total.has_compared_code |= code;
        add(total, row, bytes, rva != row.end() && rva->is_number_integer() ? std::optional(rva->get<std::uint32_t>()) : std::nullopt, code);
    }
    const auto project = pack(totals[0]);
    for (const auto* key : {"measured", "may_change", "measured_data", "closest_to_done"})
        summary[key] = project.at(key);
    summary["data"] = {{"target_bytes", totals[0].data.bytes}, {"strict_percent", totals[0].data.json().at("percent")}};
    summary["no_pair"].update(project.at("no_pair"));
    summary["libraries"].update(pack(totals[1]));
    summary["libraries"]["has_compared_code"] = totals[1].has_compared_code;
    summary["made_by_the_linker"].update(pack(totals[2]));
    summary["made_by_the_linker"]["has_compared_code"] = totals[2].has_compared_code;
}
void add_workspace_lists(const ProjectReadView& model,Json& document,const NativeTaskControl* control)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    auto& rows=document["symbols"];auto& inputs=document["inputs"];
    const auto names=model.fixed_name_index();
    const auto symbol=[&](const std::string& id){return find_by_id(names.get(),model.symbols(),id);};
    std::unordered_map<std::string,const Module*> modules;
    for(const auto& module:model.modules())modules.emplace(module.id,&module);
    std::unordered_map<std::string,std::size_t> input_positions,canonical;
    std::unordered_set<std::string> supplied;
    for(std::size_t n=0;n<inputs.size();++n){
        auto& input=inputs[n];input_positions.emplace(object_id(input,true),n);
        const auto path=string_field(input,"display_path").empty()?string_field(input,"path"):string_field(input,"display_path");
        input["object_display"]=path+(string_field(input,"member_name").empty()?std::string{}:" ("+string_field(input,"member_name")+")");
        const auto member=string_field(input,"member_identity");
        input["object_key"]=object_key(path,member.empty()?std::nullopt:std::optional<std::string_view>(member));
        const auto unit=object_settings.find(string_field(input,"unit_id"));
        input["unit_complete"]=unit!=object_settings.end()&&unit->second.complete;
        const auto module=string_field(input,"module_id");if(module.empty())continue;
        supplied.insert(module);const auto found=canonical.find(module);
        if(found==canonical.end()||(modules.contains(module)&&modules.at(module)->object_path==string_field(input,"path")))canonical[module]=n;
    }
    struct Row {Json* source;std::uint64_t rva;bool original_only=false;};
    std::vector<Row> logical;logical.reserve(rows.size());
    std::unordered_map<std::string,std::vector<std::pair<std::string,std::string>>> carriers;
    std::unordered_map<std::uint32_t,std::string_view> names_at;
    if(std::ranges::any_of(rows,[](const auto& row){return row.contains("linked_elsewhere");}))
        for(const auto& original:model.symbols())if(original.rva)names_at.try_emplace(original.rva->value,original.name);
    for(const auto& row:rows)if(row.value("comdat",false)&&!string_field(row,"symbol_id").empty()) {
        const auto input=input_positions.find(object_id(row));
        carriers[string_field(row,"symbol_id")].emplace_back(object_id(row),input==input_positions.end()?string_field(row,"input"):inputs[input->second]["object_display"].get<std::string>());
    }
    Json state_counts=Json::object();
    const auto tally=[&](const std::string& state,std::size_t count=1){state_counts[state]=state_counts.value(state,std::size_t{0})+count;};
    const auto address=[](const Json& row){for(const auto* key:{"original_rva","captured_target_rva"})if(row.contains(key)&&row[key].is_number())return row[key].get<std::uint64_t>();return std::numeric_limits<std::uint64_t>::max();};
    for(auto& row:rows){
        ++figure_work;detail::task_checkpoint(control);
        const auto state=string_field(row,"state");
        row["display_state"]=row.value("own",false)?"not-in-original":state=="unpaired"&&row.value("comdat",false)?"no-pair-comdat":state;
        row["exact"]=exact(row);
        row["may_change"]=string_field(row,"display_kind")=="code"&&(state=="incomplete"||state=="extent-unconfirmed"||state=="ambiguous"||state=="several-objects"||state=="conflict");
        row["row_identity"]="definition:"+object_id(row)+'\0'+string_field(row,"name_sha256")+'\0'+row.value("base_symbol_index",Json(nullptr)).dump();
        if(const auto input=input_positions.find(object_id(row));input!=input_positions.end())row["input_display"]=inputs[input->second]["object_display"];
        if(row.value("comdat",false)){
            const auto found=carriers.find(string_field(row,"symbol_id"));
            if(found!=carriers.end()){
                Json others=Json::array();
                for(std::size_t n=0;n<std::min<std::size_t>(4,found->second.size())&&others.size()<3;++n)if(found->second[n].first!=object_id(row))others.push_back(found->second[n].second);
                const auto more=found->second.size()-1-others.size();
                row["comdat_elsewhere"]=std::move(others);row["comdat_elsewhere_more"]=more;row["comdat_original_copy"]=true;
            }
        }
        if(row.contains("linked_elsewhere"))for(auto& address:row["linked_elsewhere"]){const auto found=names_at.find(address["rva"].get<std::uint32_t>());address["name"]=found==names_at.end()?Json(nullptr):Json(found->second);}
        const auto module=string_field(row,"module_id");if(!module.empty())supplied.insert(module);
        tally(string_field(row,"display_state"));logical.push_back({&row,address(row)});
    }
    Json segments=Json::array({{{"rows","/symbols"}}});
    for(std::size_t n=0;n<document["not_built"].size();++n){
        auto& group=document["not_built"][n];const auto module=string_field(group,"module_id");
        Json values{{"module_id",module},{"state","not-built"},{"display_state","not-built"},{"exact",false},{"may_change",false}};
        std::string prefix="original:"+module+'\0';
        const auto input=canonical.find(module);
        if(input!=canonical.end()){
            auto& record=inputs[input->second];values["input"]=record["path"];values["member_identity"]=record["member_identity"];values["input_display"]=record["object_display"];
            prefix= "original:"+object_id(record,true)+'\0';
        }
        segments.push_back({{"rows","/not_built/"+std::to_string(n)+"/symbols"},{"copy",{{"symbol_id","id"}}},{"drop",Json::array({"id"})},{"set",values},{"identity_prefix",prefix}});
        for(auto& row:group["symbols"]){
            ++figure_work;detail::task_checkpoint(control);const auto* original=symbol(string_field(row,"id"));
            if(original){row["original_name"]=original->name;row["original_rva"]=original->rva?Json(original->rva->value):Json(nullptr);row["kind"]=original->kind==SymbolKind::Function?"code":"data";row["display_kind"]=row["kind"];row["target_bytes"]=original->size?Json(*original->size):Json(nullptr);}
            const auto rva=original&&original->rva?std::uint64_t(original->rva->value):std::numeric_limits<std::uint64_t>::max();
            if(input!=canonical.end()){
                auto& headings=inputs[input->second]["figures"]["workspace"];const auto* kind=original&&original->kind==SymbolKind::Function?"code":"data";
                headings[kind]["rows"].push_back(logical.size());headings[kind]["count"]=headings[kind]["rows"].size();
            }
            logical.push_back({&row,rva,true});
        }
        tally("not-built",group["symbols"].size());
    }
    if(!document["rejected_inputs"].empty()){
        segments.push_back({{"rows","/rejected_inputs"},{"copy",{{"input","path"}}},{"set",{{"name","[unreadable input]"},{"state","rejected"},{"display_state","rejected"},{"exact",false},{"may_change",false}}},{"identity_prefix","rejected:"}});
        for(auto& row:document["rejected_inputs"])logical.push_back({&row,std::numeric_limits<std::uint64_t>::max()});
        tally("rejected",document["rejected_inputs"].size());
    }
    Json positions=Json::array();
    for(auto& input:inputs){
        auto& headings=input["figures"]["workspace"];std::size_t total=0;
        for(const auto* key:{"code","data","no_pair","not_in_original"})total+=headings[key]["rows"].size();
        std::size_t position=0;
        for(const auto* key:{"code","data","no_pair","not_in_original"}){
            auto& group=headings[key];std::vector<std::size_t> indices;for(const auto& value:group["rows"])indices.push_back(value.get<std::size_t>());
            std::vector<std::size_t> other(indices.size());
            if(indices.size()>1)for(unsigned shift=0;shift<64;shift+=8){
                std::array<std::size_t,256> starts{};
                for(const auto index:indices){++figure_work;++starts[(logical[index].rva>>shift)&255];}
                std::size_t at=0;for(auto& start:starts){const auto size=start;start=at;at+=size;}
                for(const auto index:indices){++figure_work;other[starts[(logical[index].rva>>shift)&255]++]=index;}indices.swap(other);
            }
            group["rows"]=indices;group["count"]=indices.size();
            for(const auto index:indices){++position;if(logical[index].original_only)positions.push_back({index,position,total});else{(*logical[index].source)["object_position"]=position;(*logical[index].source)["object_total"]=total;}}
        }
        const bool has_code=input.value("has_code",headings["code"]["count"].get<std::size_t>()>0);
        input["code_state"]=has_code?"compared":"no-code";
        input["state"]=input.value("unit_context_ambiguous",false)?"ambiguous":string_field(input,"module_id").empty()?"no-module":has_code?"":"no-code";
    }
    Json fixed=Json::array();
    if(document["summary"].value("figures_scope",std::string{})=="project")for(const auto& module:model.modules()){
        if(module.origin==ModuleOrigin::Object||supplied.contains(module.id))continue;
        fixed.push_back({{"module_id",module.id},{"name",module.name},{"path",module.object_path},{"origin",module_origin_name(module.origin)},{"state",module.object_path.empty()?"no-object":"not-built"}});
    }
    const auto indices=[](std::size_t size){Json result=Json::array();for(std::size_t n=0;n<size;++n)result.push_back(n);return result;};
    const auto& summary=document["summary"];const auto& absent=summary.at("not_in_any_object");
    const auto count=[&](const char* state){return state_counts.value(state,std::size_t{0});};
    document["workspace"]={
        {"objects",{{"count",inputs.size()},{"rows",indices(inputs.size())}}},
        {"no_pair",{{"count",summary["no_pair"]["count"]},{"rows",summary["no_pair"]["rows"]}}},
        {"not_in_any_object",{{"count",absent.at("count")},{"rows",absent.at("symbols")},{"ranges",absent.at("ranges")},{"complete",absent.at("complete")},{"ranges_complete",absent.at("ranges_complete")}}},
        {"all_symbols",{{"count",logical.size()},{"segments",std::move(segments)}}},
        {"coverage",{{"count",document["settled_overview"].size()},{"rows",document["settled_overview"]}}},
        {"fixed_modules",std::move(fixed)}, {"position_rows",std::move(positions)}, {"state_counts",state_counts},
        {"without_numbered",logical.size()-count("numbered")}, {"unknown_size",count("bytes-match")+count("extent-unconfirmed")},
        {"coverage_definitions",Json::array({count("matched"),count("extent-unconfirmed")+count("bytes-match"),0,0,0,count("incomplete"),count("differing")})}
    };
    // Comparison rows keep the same identity when published as an input update.
    // Presentation facts belong to the native workspace projection.
    Json metadata=Json::array();
    for(std::size_t n=0;n<rows.size();++n){
        auto& row=rows[n];Json values=Json::object();
        for(const auto* key:{"original_name","original_rva","display_kind","display_state","exact","may_change","row_identity","input_display","object_position","object_total","comdat_elsewhere","comdat_elsewhere_more","comdat_original_copy","order_positions"}){
            ++figure_work;if(auto found=row.find(key);found!=row.end()){values[key]=std::move(*found);row.erase(found);}
        }
        if(row.contains("linked_elsewhere")){
            values["linked_elsewhere"]=row["linked_elsewhere"];
            for(auto& address:row["linked_elsewhere"])address.erase("name");
        }
        if(!values.empty())metadata.push_back(Json::array({n,std::move(values)}));
    }
    document["workspace"]["row_metadata"]=std::move(metadata);
}

std::string image_figures_text(const Json &summary)
{
    const auto &code = summary.at("measured");
    const auto &data = summary.at("measured_data");
    const auto percent = [](const Json &v) {
        return v.is_number() ? format_percent(v.get<double>()) + "%" : std::string("n/a");
    };
    return (summary.value("figures_scope",std::string{})=="selected-inputs"?std::string("Selected objects: "):std::string{})+"Code exact " + percent(code.at("exact_code_percent")) + "; Code fuzzy " +
           percent(code.at("match_percent")) + "; Functions exact " +
           std::to_string(code.at("confirmed").get<std::size_t>()) + " of " +
           std::to_string(code.at("functions").get<std::size_t>()) + "; Data " + percent(data.at("percent")) + ", " +
           std::to_string(data.at("exact").get<std::size_t>()) + " of " +
           std::to_string(data.at("symbols").get<std::size_t>()) + " exact"+
           (summary.at("not_in_any_object").at("complete").get<bool>()?std::string{}:std::string("; Not in any object: not counted"));
}
} // namespace diffzilla::diff
