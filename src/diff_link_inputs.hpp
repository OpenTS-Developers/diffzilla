#pragma once

#include "diff_shared_input_limit.hpp"
#include "diff_rebuilt_input.hpp"
#include "diffzilla/diff_link_objects.hpp"
#include "input_path.hpp"
#include "json.hpp"
#include <fstream>
#include <set>
namespace diffzilla::diff
{
struct CapturedLinkInputs {
    std::string manifest_sha256;
    std::vector<LinkObjectInput> inputs;
    std::size_t retained_bytes = 0;
};
inline CapturedLinkInputs capture_link_inputs(const std::filesystem::path& public_file,
                                              std::string_view public_map_hash, std::string_view public_image_hash,
                                              const NativeTaskControl* control = nullptr,
                                              std::size_t budget = SIZE_MAX)
{
    using Json = nlohmann::json;
    namespace fs = std::filesystem;
    const auto need = [](bool value, const char* reason) {
        if (!value)
            throw ValidationError(std::string("Link inputs: ") + reason);
    };
    // The manifest lists every object of the link, so it and what it captures grow with the project.
    need(budget >= 1024 * 1024, "invalid input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    need(public_map_hash.size() == 64 && public_image_hash.size() == 64, "invalid recorded MAP/image hash length");
    const std::string map_hash(public_map_hash), image_hash(public_image_hash);
    const auto file = detail::ordered_input_path(public_file, control ? control->stop_token : std::stop_token{});
    std::error_code error;
    need(fs::is_regular_file(detail::physical_path(file), error) && !error, "manifest must be a regular file");
    std::ifstream stream(detail::physical_path(file), std::ios::binary | std::ios::ate);
    need(bool(stream), "cannot open manifest");
    const auto end = stream.tellg();
    need(end >= std::streampos{}, "cannot measure manifest");
    const auto length = static_cast<std::size_t>(end);
    need(length <= (budget - 262144) / 24, "manifest parse budget exceeded");
    std::string bytes(length, '\0');
    stream.seekg(0);
    need(bool(stream.read(bytes.data(), static_cast<std::streamsize>(length))) &&
             stream.peek() == std::char_traits<char>::eof(),
         "incomplete or changed manifest");
    Json document;
    std::vector<std::set<std::string>> keys;
    try {
        document = Json::parse(bytes, [&](int depth, Json::parse_event_t event, Json& value) {
            need(depth >= 0 && depth <= 8, "manifest nesting exceeds 8");
            if (event == Json::parse_event_t::object_start)
                keys.emplace_back();
            if (event == Json::parse_event_t::key)
                need(!keys.empty() && keys.back().insert(value.get<std::string>()).second, "duplicate JSON key");
            if (event == Json::parse_event_t::object_end)
                keys.pop_back();
            return true;
        });
    } catch (const Json::exception&) {
        throw ValidationError("Link inputs: invalid JSON");
    }
    const auto closed = [&](const Json& value, std::initializer_list<std::string_view> names) {
        need(value.is_object(), "object expected");
        for (const auto& [name, cell] : value.items()) {
            (void)cell;
            need(std::ranges::find(names, name) != names.end(), "unknown manifest key");
        }
    };
    const auto string = [&](const Json& v, std::size_t cap = 4096) {
        need(v.is_string(), "string expected");
        auto s = v.get<std::string>();
        need(!s.empty() && s.size() <= cap &&
                 std::ranges::none_of(s, [](unsigned char c) { return c < 32 || c == 127; }),
             "invalid text field");
        return s;
    };
    const auto hash = [&](const Json& v) {
        auto s = string(v, 64);
        need(s.size() == 64 &&
                 std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
             "SHA-256 must use 64 lowercase hex digits");
        return s;
    };
    closed(document, {"schema", "schema_version", "map_sha256", "image_sha256", "inputs"});
    // JSON scalar comparisons can allocate inside noexcept; extract checked native values instead.
    need(document.contains("schema") && document.at("schema").is_string() &&
             document.at("schema").get_ref<const Json::string_t&>() == "diffzilla.link-inputs" &&
             document.contains("schema_version") && document.at("schema_version").is_number_integer() &&
             document.at("schema_version").get<std::uint64_t>() == 1,
         "unsupported manifest schema");
    if (document.contains("map_sha256"))
        need(hash(document.at("map_sha256")) == map_hash,
             "manifest MAP hash mismatch: the objects list was made for an earlier build of the MAP. Draft it again, "
             "or remove map_sha256 from it");
    if (document.contains("image_sha256"))
        need(hash(document.at("image_sha256")) == image_hash, "manifest image hash mismatch");
    need(document.contains("inputs") && document.at("inputs").is_array() && !document.at("inputs").empty(),
         "inputs must contain at least one record");
    struct Request {
        std::string id, origin, member, object_hash, container_hash, unit;
        fs::path path;
        std::vector<std::size_t> lines;
    };
    std::vector<Request> requests;
    std::set<std::string> ids;
    for (const auto& item : document.at("inputs")) {
        detail::task_checkpoint(control);
        closed(item, {"id", "map_object", "map_object_hex", "path", "member", "object_sha256", "container_sha256",
                      "map_lines", "unit"});
        need(item.contains("id") && item.contains("path") &&
                 (item.contains("map_object") != item.contains("map_object_hex")),
             "Each input needs an ID, a path and one matching MAP origin");
        Request r;
        r.id = string(item.at("id"));
        if (item.contains("unit"))
            r.unit = string(item.at("unit"), 256);
        need(ids.insert(r.id).second, "duplicate input ID");
        if (item.contains("map_object"))
            r.origin = string(item.at("map_object"));
        else {
            const auto hex = string(item.at("map_object_hex"), 8192);
            need(hex.size() % 2 == 0, "invalid origin hex");
            const auto nibble = [&](char c) {
                if (c >= '0' && c <= '9')
                    return c - '0';
                if (c >= 'a' && c <= 'f')
                    return c - 'a' + 10;
                if (c >= 'A' && c <= 'F')
                    return c - 'A' + 10;
                throw ValidationError("Link inputs: invalid origin hex");
            };
            for (std::size_t n = 0; n < hex.size(); n += 2)
                r.origin += static_cast<char>(nibble(hex[n]) * 16 + nibble(hex[n + 1]));
            need(!r.origin.empty() &&
                     std::ranges::none_of(r.origin, [](unsigned char c) { return c < 32 || c == 127; }),
                 "invalid origin bytes");
        }
        const auto path = string(item.at("path"), 32768);
        r.path = fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size()));
        need(r.path.is_absolute() || (!r.path.has_root_name() && !r.path.has_root_directory()), "ambiguous path root");
        if (r.path.is_relative())
            r.path = file.parent_path() / r.path;
        if (item.contains("member"))
            r.member = string(item.at("member"));
        if (item.contains("object_sha256"))
            r.object_hash = hash(item.at("object_sha256"));
        if (item.contains("container_sha256")) {
            need(!r.member.empty(), "container hash requires an archive member");
            r.container_hash = hash(item.at("container_sha256"));
        }
        if (item.contains("map_lines")) {
            const auto& lines = item.at("map_lines");
            need(lines.is_array() && !lines.empty() && lines.size() <= 4096 && document.contains("map_sha256"),
                 "line filters require a pinned MAP hash and 1..4096 lines");
            for (const auto& line : lines) {
                need(line.is_number_integer(), "invalid MAP physical line");
                const auto number = line.get<std::uint64_t>();
                need(number > 0 && number <= 2000000, "invalid MAP physical line");
                r.lines.push_back(static_cast<std::size_t>(number));
            }
        }
        requests.push_back(std::move(r));
    }
    CapturedLinkInputs out;
    out.manifest_sha256 = sha256(bytes);
    std::size_t retained = length * 24 + 262144;
    const auto available = [&] {
        need(retained < budget, "Reading all the inputs exceeded the limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        return budget - retained;
    };
    const auto charge = [&](std::size_t n) {
        need(n <= available(), "Reading all the inputs exceeded the limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        retained += n;
    };
    std::map<fs::path, Archive> archives;
    std::map<std::pair<fs::path, std::size_t>, Object> objects;
    detail::task_progress(control, "link-input-manifest-sealed", 0, requests.size());
    out.inputs.reserve(requests.size());
    for (const auto& r : requests) {
        detail::task_checkpoint(control);
        const auto path = detail::ordered_input_path(r.path, control ? control->stop_token : std::stop_token{});
        const auto member_index = [&]() -> std::size_t {
            if (r.member.empty())
                return static_cast<std::size_t>(-1);
            auto found = archives.find(path);
            if (found == archives.end()) {
                ArchiveLimits limits;
                limits.retained_bytes = available();
                const auto archive = load_archive(path, limits, control);
                charge(archive.retained_bytes() + 4096);
                found = archives.emplace(path, archive).first;
            }
            if (!r.container_hash.empty())
                need(found->second.sha256() == r.container_hash, "archive hash mismatch");
            return found->second.select(r.member, control);
        }();
        const auto key = std::pair{path, member_index};
        auto found = objects.find(key);
        if (found == objects.end()) {
            Limits limits;
            limits.retained_bytes = available();
            const auto object = r.member.empty() ? load_coff(path, limits, control)
                                                 : archives.at(path).object(member_index, limits, control);
            charge(object.retained_bytes() + 4096);
            found = objects.emplace(key, object).first;
        }
        if (!r.object_hash.empty())
            need(found->second.sha256() == r.object_hash, "object hash mismatch");
        LinkObjectInput input{r.id, r.origin, found->second, r.lines, {}, r.unit, path};
        if (!r.member.empty()) {
            const auto& archive = archives.at(path);
            const auto& member = archive.members()[member_index];
            input.archive = LinkArchiveOrigin{archive.sha256(), member.identity, member.name, member.header_offset,
                                              member.data_offset};
        }
        out.inputs.push_back(std::move(input));
        detail::task_progress(control, "link-input-captured", out.inputs.size(), requests.size());
    }
    out.retained_bytes = retained;
    return out;
}
} // namespace diffzilla::diff
