#include "compile_record_match.hpp"
#include "input_path.hpp"
#include <map>
#include <stdexcept>
namespace diffzilla::build
{
namespace
{
namespace fs = std::filesystem;
fs::path record_path(const fs::path& path, std::stop_token stop)
{
    if (!path.is_absolute())
        throw std::invalid_argument("Compile-record paths require an absolute working directory");
    auto result = detail::ordered_input_path(path, stop);
#ifdef _WIN32
    // The shared input contract follows links before '..'. CL 11/12 normalizes
    // DOS dots first. Do not guess a compiler's behavior where those differ.
    if (result != detail::ordered_input_path(path.lexically_normal(), stop))
        throw std::invalid_argument("Compile-record path depends on compiler-specific link/parent semantics");
#endif
    return result;
}
std::size_t path_retained_bytes(const fs::path& path)
{
    // Some standard libraries retain parsed component arrays in each path.
    // Native character counts alone understate those allocations on POSIX.
    std::size_t components = 0;
    for (const auto& part : path) {
        (void)part;
        if (++components > 4096)
            throw std::length_error("Compile-record matching path component budget exceeded");
    }
    return 2 * (path.native().size() + 1) * sizeof(fs::path::value_type) + components * 128;
}
bool same_path(const fs::path& left, const fs::path& right)
{
    if (left == right)
        return true;
    std::error_code error;
    const bool same = fs::equivalent(detail::physical_path(left), detail::physical_path(right), error);
    if (error && error != std::errc::no_such_file_or_directory && error != std::errc::not_a_directory)
        throw std::invalid_argument("Cannot tell whether the compile record refers to the same path: " + error.message());
#ifdef _WIN32
    if (error == std::errc::no_such_file_or_directory &&
        CompareStringOrdinal(left.native().data(), static_cast<int>(left.native().size()), right.native().data(),
                             static_cast<int>(right.native().size()), TRUE) == CSTR_EQUAL)
        throw std::invalid_argument("The unbuilt paths differ only by case. It is unknown whether they refer to the same file");
#endif
    return !error && same;
}
} // namespace
CompileRecordMatches match_compile_records(const CompileDatabase& input, ResolvedBuildUnit unit,
                                           const NativeTaskControl* control, CompileMatchLimits limits)
{
    const auto database = input;
    detail::task_checkpoint(control);
    if (unit.id.empty() || unit.id.size() > 4096 || (unit.source && !unit.source->is_absolute()) ||
        (unit.object && !unit.object->is_absolute()))
        throw std::invalid_argument("Matching requires a selected unit with resolved absolute paths");
    if (limits.retained_bytes > 64 * 1024 * 1024 || limits.resolved_paths > 32768)
        throw std::invalid_argument("Compile-record matching limits can only be lowered");
    std::size_t retained = 0;
    const auto charge = [&](std::size_t bytes) {
        if (bytes > limits.retained_bytes - retained)
            throw std::length_error("Compile record matching reached its memory limit");
        retained += bytes;
    };
    charge(sizeof(CompileRecordMatches) + database.records().size() * sizeof(CompileRecordMatch));
    CompileRecordMatches result;
    result.unit = std::move(unit);
    const auto stop = control ? control->stop_token : std::stop_token{};
    // Public values may still contain links. Resolve their current paths before
    // comparing; this snapshot does not pin paths or authorize a later build.
    if (result.unit.source)
        result.unit.source = detail::ordered_input_path(*result.unit.source, stop);
    if (result.unit.object)
        result.unit.object = detail::ordered_input_path(*result.unit.object, stop);
    charge(result.unit.id.size() + (result.unit.source ? path_retained_bytes(*result.unit.source) : 0) +
           (result.unit.object ? path_retained_bytes(*result.unit.object) : 0));
    std::map<fs::path, fs::path> resolved;
    const auto resolve = [&](const fs::path& path) {
        if (const auto found = resolved.find(path); found != resolved.end())
            return found->second;
        if (resolved.size() >= limits.resolved_paths)
            throw std::length_error("Compile-record matching path-count budget exceeded");
        auto value = record_path(path, stop);
        charge(256 + path_retained_bytes(path) + path_retained_bytes(value));
        resolved.emplace(path, value);
        return value;
    };
    std::size_t exact = 0;
    result.records.reserve(database.records().size());
    detail::task_progress(control, "compile-record-match", 0, database.records().size());
    for (const auto& record : database.records()) {
        detail::task_checkpoint(control);
        CompileRecordMatch row;
        row.index = record.index;
        try {
            const auto cwd = fs::path(
                std::u8string_view(reinterpret_cast<const char8_t*>(record.directory.data()), record.directory.size()));
            if (!cwd.is_absolute())
                throw std::invalid_argument("Compile-record working directory must be absolute");
            const auto relative_root = [](const std::string& value) {
                const auto path =
                    fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
                return !path.is_absolute() && path.has_root_path();
            };
            if (relative_root(record.source) || (record.output && relative_root(*record.output)))
                throw std::invalid_argument(
                    "Drive-relative and root-relative compile record paths need the compiler's working context");
            const auto source = resolve(compile_record_source(record));
            const auto output = compile_record_output(record);
            const bool source_equal = result.unit.source && same_path(source, *result.unit.source);
            const bool output_equal = output && result.unit.object && same_path(resolve(*output), *result.unit.object);
            if (output_equal) {
                row.kind = result.unit.source && !source_equal ? CompileMatchKind::Conflict : CompileMatchKind::Exact;
                if (row.kind == CompileMatchKind::Conflict)
                    row.problem = "Object matches, but the declared source differs from the selected unit";
            } else if (source_equal) {
                row.kind = output && result.unit.object ? CompileMatchKind::Conflict : CompileMatchKind::SourceOnly;
                row.problem =
                    row.kind == CompileMatchKind::Conflict
                        ? "Source matches, but the declared object differs from the selected unit"
                        : "The source matches. Set the output object path to identify the configuration";
            }
            if (!output && !result.unit.source && result.unit.object) {
                row.kind = CompileMatchKind::Unavailable;
                row.problem = "No declared object or configured source can exclude this record";
            }
            if (row.kind == CompileMatchKind::Exact) {
                ++exact;
                result.unique_exact = row.index;
            }
        } catch (const ValidationError& error) {
            row.kind = CompileMatchKind::Unavailable;
            row.problem = std::string(error.what()).substr(0, 512);
        } catch (const std::invalid_argument& error) {
            row.kind = CompileMatchKind::Unavailable;
            row.problem = std::string(error.what()).substr(0, 512);
        }
        if (row.kind == CompileMatchKind::Unavailable || row.kind == CompileMatchKind::SourceOnly)
            result.complete = false;
        charge(2 * (row.problem.size() + 1));
        result.records.push_back(std::move(row));
        detail::task_progress(control, "compile-record-match", result.records.size(), database.records().size());
    }
    if (exact != 1 || !result.complete)
        result.unique_exact.reset();
    return result;
}
} // namespace diffzilla::build
