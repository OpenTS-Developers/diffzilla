#include "diff_shared_input_limit.hpp"
#include "diff_unit_types.hpp"
#include "diffzilla/project.hpp"
#include "input_path.hpp"
#include "sha256.hpp"
#include <algorithm>
namespace diffzilla::diff
{
struct UnitTypeServersData {
    UnitTypeServers::Files files;
    std::string digest;
    std::size_t retained = 0;
};
namespace
{
constexpr std::size_t metadata_limit = 4 * 1024 * 1024, input_limit = 512 * 1024, total_limit = retained_inputs_limit;
void need(bool v, const char* message)
{
    if (!v)
        throw ValidationError(std::string("Unit PDB selection: ") + message);
}
std::string utf8(const std::filesystem::path& p)
{
    const auto s = p.generic_u8string();
    return {reinterpret_cast<const char*>(s.data()), s.size()};
}
std::filesystem::path path(std::string_view s)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}
void frame(detail::Sha256& hash, std::string_view s)
{
    std::string length(8, '\0');
    for (unsigned n = 0; n < 8; ++n)
        length[n] = static_cast<char>((std::uint64_t(s.size()) >> (8 * n)) & 255);
    hash.update(length);
    hash.update(s);
}
} // namespace
const UnitTypeServers::Files& UnitTypeServers::files() const noexcept
{
    static const Files empty;
    return data_ ? data_->files : empty;
}
const std::string& UnitTypeServers::digest() const noexcept
{
    static const std::string empty;
    return data_ ? data_->digest : empty;
}
std::size_t UnitTypeServers::retained_bytes() const noexcept { return data_ ? data_->retained : 0; }
UnitTypeServers capture_unit_type_servers(const UnitTypeServers::Files& files, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(files.size() <= 4096, "too many units");
    if (files.empty())
        return {};
    std::size_t retained = sizeof(UnitTypeServersData) + 256;
    for (const auto& [unit, file] : files) {
        detail::task_checkpoint(control);
        need(!unit.empty() && unit.size() <= 4096, "invalid unit ID length");
        for (unsigned char ch : unit)
            need(ch >= 32 && ch != 127, "control character in unit ID");
        need(!file.empty() && file.native().size() <= 32768 &&
                 file.native().find(std::filesystem::path::value_type{}) == file.native().npos,
             "invalid PDB path");
        need(file.is_absolute() || (!file.has_root_name() && !file.has_root_directory()), "ambiguous PDB path root");
        const auto bytes = 512 + unit.size() * 4 + file.native().size() * 8;
        need(bytes <= metadata_limit - retained, "metadata budget exceeded");
        retained += bytes;
    }
    auto data = std::make_shared<UnitTypeServersData>();
    data->files = files;
    data->retained = retained;
    detail::task_progress(control, "unit-type-selections", 0, data->files.size());
    detail::Sha256 hash;
    hash.update("diffzilla/unit-type-selections/v1:");
    for (const auto& [unit, file] : data->files) {
        detail::task_checkpoint(control);
        frame(hash, unit);
        frame(hash, utf8(file));
    }
    data->digest = hash.finish();
    detail::task_checkpoint(control);
    return UnitTypeServers(std::move(data));
}
UnitTypeServers parse_unit_type_servers(std::string_view public_csv, const std::filesystem::path& public_directory,
                                        const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(public_csv.size() <= input_limit && public_directory.native().size() <= 32768, "CSV/path budget exceeded");
    const std::string csv(public_csv);
    const auto directory = public_directory;
    std::string canonical;
    canonical.reserve(csv.size());
    for (std::size_t n = 0; n < csv.size(); ++n) {
        if (csv[n] == '\r' && n + 1 < csv.size() && csv[n + 1] == '\n')
            continue;
        canonical += csv[n];
    }
    const auto rows = parse_csv(canonical);
    need(!rows.empty() && rows.front() == std::vector<std::string>{"unit", "pdb"} && rows.size() <= 4097,
         "invalid header or row count");
    UnitTypeServers::Files files;
    for (std::size_t n = 1; n < rows.size(); ++n) {
        detail::task_checkpoint(control);
        const auto& row = rows[n];
        need(row.size() == 2 && !row[1].empty() && row[1].size() <= 32768, "invalid PDB row");
        auto file = path(row[1]);
        need(file.is_absolute() || (!file.has_root_name() && !file.has_root_directory()), "ambiguous PDB path root");
        if (file.is_relative())
            file = directory / file;
        need(files.emplace(row[0], std::move(file)).second, "duplicate unit ID");
    }
    return capture_unit_type_servers(files, control);
}
std::size_t UnitTypeServerInputs::available(std::size_t previous) const
{
    need(previous <= total_limit && retained_bytes() <= total_limit - previous, "aggregate retention limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    return total_limit - previous - retained_bytes();
}
std::vector<std::filesystem::path> type_server_candidates(const Object& object, const std::filesystem::path& object_file)
{
    const auto& recorded = object.debug_types().type_server;
    std::vector<std::filesystem::path> out;
    if (recorded.empty() || recorded.size() > 4096 ||
        !std::ranges::all_of(recorded, [](unsigned char c) { return c >= 32 && c < 127; }))
        return out;
    // VC5/VC6 record a Windows path; split it by either separator on any host.
    const auto slash = recorded.find_last_of("/\\");
    const auto name = path(slash == recorded.npos ? std::string_view(recorded) : std::string_view(recorded).substr(slash + 1));
    const auto whole = path(recorded);
    if (whole.is_absolute())
        out.push_back(whole);
    if (!object_file.empty() && !name.empty() && name != "." && name != "..") {
        auto beside = object_file.parent_path() / name;
        if (std::ranges::find(out, beside) == out.end())
            out.push_back(std::move(beside));
    }
    return out;
}
const PdbTypeServer& UnitTypeServerInputs::load(const std::filesystem::path& file, const Object& object,
                                                std::size_t previous, const NativeTaskControl* control)
{
    auto found = cache_.find(file);
    if (found == cache_.end()) {
        const auto overhead = 4096 + file.native().size() * 2 * sizeof(std::filesystem::path::value_type),
                   remaining = available(previous);
        need(overhead <= remaining - object.retained_bytes(), "No memory is available to read the PDB" DIFFZILLA_SHARED_INPUT_LIMIT);
        PdbTypeLimits limits;
        limits.retained_bytes = remaining - object.retained_bytes() - overhead;
        const auto pdb = load_pdb_types(file, limits, control);
        need(pdb.retained_bytes() <= remaining - object.retained_bytes() - overhead, "Reading the PDB exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        found = cache_.emplace(file, pdb).first;
        cached_bytes_ += overhead + pdb.retained_bytes();
    }
    return found->second;
}
Object UnitTypeServerInputs::apply(const Object& original, std::string_view unit, std::size_t previous,
                                   UnitTypeServerCapture& capture, const NativeTaskControl* control,
                                   const std::filesystem::path& object_file)
{
    detail::task_checkpoint(control);
    const auto object = original;
    capture = {};
    need(object.retained_bytes() <= available(previous), "object retention limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    const auto stop = control ? control->stop_token : std::stop_token{};
    const auto selected = selections_.files().find(unit);
    if (selected == selections_.files().end()) {
        if (!discover_ || object.debug_types().type_server.empty())
            return object;
        const auto note = [&](const std::filesystem::path& candidate, std::string_view problem) {
            if (!capture.discovery_problem.empty())
                capture.discovery_problem += "; ";
            capture.discovery_problem += utf8(candidate) + ": " + std::string(problem);
        };
        const auto candidates = type_server_candidates(object, object_file);
        if (candidates.empty())
            capture.discovery_problem = "no usable type-server path";
        for (const auto& candidate : candidates) {
            std::error_code error;
            if (!std::filesystem::is_regular_file(candidate, error)) {
                note(candidate, "not found");
                continue;
            }
            try {
                const auto file = detail::ordered_input_path(candidate, stop);
                const auto& pdb = load(file, object, previous, control);
                auto typed = with_type_server(object, pdb, control, available(previous));
                capture.pdb_sha256 = pdb.sha256();
                capture.discovered = file;
                capture.discovery_problem.clear();
                return typed;
            } catch (const ExportLimitError&) {
                throw;
            } catch (const ValidationError& refused) {
                note(candidate, refused.what());
            }
        }
        return object;
    }
    const auto file = detail::ordered_input_path(selected->second, stop);
    const auto& pdb = load(file, object, previous, control);
    capture.pdb_sha256 = pdb.sha256();
    return with_type_server(object, pdb, control, available(previous));
}
} // namespace diffzilla::diff
