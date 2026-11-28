#include "diff_shared_input_limit.hpp"
#include "diff_resource_input_manifest.hpp"
#include "input_path.hpp"
#include "json.hpp"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>
namespace diffzilla::diff
{
CapturedResourceInputs capture_resource_inputs(const std::filesystem::path& public_path, std::string_view public_image,
                                               const ResourceFileLimits& public_limits,
                                               const NativeTaskControl* public_control, std::size_t budget)
{
    using Json = nlohmann::json;
    namespace fs = std::filesystem;
    const auto need = [](bool value, const char* reason) {
        if (!value)
            throw ValidationError(std::string("Resource inputs: ") + reason);
    };
    const auto limits = public_limits;
    validate_resource_file_limits(limits);
    need(budget >= 4096 && budget <= 512ull * 1024 * 1024, "invalid input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    need(public_image.size() == 64 &&
             std::ranges::all_of(public_image, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
         "invalid image SHA-256");
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    detail::task_checkpoint(control);
    const std::string image(public_image);
    const auto path = detail::ordered_input_path(public_path, observer.stop_token);
    std::error_code error;
    need(fs::is_regular_file(detail::physical_path(path), error) && !error, "manifest must be a regular file");
    std::ifstream stream(detail::physical_path(path), std::ios::binary | std::ios::ate);
    need(bool(stream), "cannot open manifest");
    const auto end = stream.tellg();
    need(end >= std::streampos{} && static_cast<std::uint64_t>(end) <= 1024 * 1024, "manifest exceeds 1 MiB");
    const auto size = static_cast<std::size_t>(end);
    std::size_t held = 262144 + 24 * size;
    if (held > budget)
        throw ExportLimitError("Resource input manifest parse exceeds the input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    const auto charge = [&](std::size_t count) {
        if (count > budget - held)
            throw ExportLimitError("Reading resource inputs exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        held += count;
    };
    const auto available = [&]() { return budget - held; };
    std::string raw(size, '\0');
    stream.seekg(0);
    need(bool(stream.read(raw.data(), static_cast<std::streamsize>(size))) &&
             stream.peek() == std::char_traits<char>::eof(),
         "incomplete/changed manifest");
    Json document;
    std::vector<std::set<std::string>> keys;
    try {
        document = Json::parse(raw, [&](int depth, Json::parse_event_t event, Json& cell) {
            detail::task_checkpoint(control);
            need(depth >= 0 && depth <= 8, "nesting exceeds 8");
            if (event == Json::parse_event_t::object_start)
                keys.emplace_back();
            if (event == Json::parse_event_t::key)
                need(!keys.empty() && keys.back().insert(cell.get<std::string>()).second, "duplicate JSON key");
            if (event == Json::parse_event_t::object_end)
                keys.pop_back();
            return true;
        });
    } catch (const Json::exception&) {
        throw ValidationError("Resource inputs: invalid JSON");
    }
    const auto closed = [&](const Json& value, std::initializer_list<std::string_view> names) {
        need(value.is_object(), "object expected");
        for (const auto& [name, cell] : value.items()) {
            (void)cell;
            need(std::ranges::find(names, name) != names.end(), "unknown manifest key");
        }
    };
    const auto string = [&](const Json& value, std::size_t bound = 4096) {
        need(value.is_string(), "text expected");
        const auto& value_text = value.get_ref<const Json::string_t&>();
        need(!value_text.empty() && value_text.size() <= bound &&
                 std::ranges::none_of(value_text, [](unsigned char c) { return c < 32 || c == 127; }),
             "invalid text field");
        return value_text;
    };
    const auto hash = [&](const Json& value) {
        auto s = string(value, 64);
        need(s.size() == 64 &&
                 std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
             "invalid SHA-256");
        return s;
    };
    closed(document, {"schema", "schema_version", "image_sha256", "inputs"});
    need(document.contains("schema") && document.at("schema").is_string() &&
             document.at("schema").get_ref<const Json::string_t&>() == "diffzilla.resource-inputs" &&
             document.contains("schema_version") && document.at("schema_version").is_number_integer() &&
             document.at("schema_version").get<std::uint64_t>() == 1,
         "unsupported manifest schema");
    const bool pinned = document.contains("image_sha256");
    if (pinned)
        need(hash(document.at("image_sha256")) == image, "manifest image hash mismatch");
    need(document.contains("inputs") && document.at("inputs").is_array() && document.at("inputs").size() <= 4096,
         "inputs must contain 0..4096 records");
    struct Request {
        std::string id, declared, hash;
        fs::path path;
    };
    std::vector<Request> requests;
    std::set<std::string> ids;
    charge(document.at("inputs").size() * 512);
    for (const auto& row : document.at("inputs")) {
        closed(row, {"id", "path", "sha256"});
        need(row.contains("id") && row.contains("path"), "input requires ID and path");
        Request r;
        r.id = string(row.at("id"));
        r.declared = string(row.at("path"));
        need(ids.insert(r.id).second, "duplicate input ID");
        if (row.contains("sha256"))
            r.hash = hash(row.at("sha256"));
        r.path = fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(r.declared.data()), r.declared.size()));
        if (r.path.is_relative())
            r.path = path.parent_path() / r.path;
        requests.push_back(std::move(r));
    }
    CapturedResourceInputs out;
    out.manifest_sha256 = sha256(raw);
    out.image_sha256 = image;
    out.image_pinned = pinned;
    out.inputs.reserve(requests.size());
    out.declared_paths.reserve(requests.size());
    detail::task_progress(control, "resource-input-manifest-owned", 0, requests.size());
    std::map<fs::path, ResourceFile> cache;
    std::size_t records = 0;
    for (const auto& r : requests) {
        detail::task_checkpoint(control);
        const auto resolved = detail::ordered_input_path(r.path, observer.stop_token);
        auto found = cache.find(resolved);
        if (found == cache.end()) {
            charge(4096 + resolved.native().size() * 16);
            if (available() < 4096)
                throw ExportLimitError("Resource input file memory limit exceeded");
            auto bounds = limits;
            bounds.retained_bytes = std::min(bounds.retained_bytes, available());
            const auto file = load_resource_file(resolved, bounds, control);
            charge(file.retained_bytes());
            found = cache.emplace(resolved, file).first;
        }
        if (!r.hash.empty())
            need(r.hash == found->second.sha256(), "resource file hash mismatch");
        if (found->second.records().size() > 131072 - records)
            throw ExportLimitError("Resource input aggregate record limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        records += found->second.records().size();
        out.inputs.push_back({r.id, found->second});
        out.declared_paths.push_back(r.declared);
        detail::task_progress(control, "resource-input-file-captured", out.inputs.size(), requests.size());
    }
    out.retained_bytes = held;
    return out;
}
} // namespace diffzilla::diff
