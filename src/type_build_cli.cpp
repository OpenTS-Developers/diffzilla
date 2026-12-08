#include "type_build_cli.hpp"
#include "build_gate.hpp"
#include "compile_records.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/model.hpp"
#include "import_io.hpp"
#include "output_reads.hpp"
#include "process_environment.hpp"
#include "sha256.hpp"
#include "type_compile_run.hpp"
#include "type_dependencies.hpp"
#include <set>
#include "json.hpp"
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ostream>
#include <sstream>

namespace diffzilla::detail
{
namespace
{
namespace fs = std::filesystem;
std::string utf8(const fs::path& path)
{
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}
fs::path native(std::string_view text)
{
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}
// Control, bidirectional and invisible format characters spelled out, so a prompt shows what will run.
std::string spelled(std::string_view text)
{
    const auto code = [](std::uint32_t c) {
        char buffer[16];
        std::snprintf(buffer, sizeof buffer, "<U+%04X>", unsigned(c));
        return std::string(buffer);
    };
    std::string out;
    for (std::size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i]);
        const std::size_t length = lead < 0x80 ? 1 : (lead >> 5) == 6 ? 2 : (lead >> 4) == 14 ? 3 : (lead >> 3) == 30 ? 4 : 0;
        bool valid = length && i + length <= text.size();
        std::uint32_t c = length == 1 ? lead : length == 2 ? lead & 0x1F : length == 3 ? lead & 0x0F : lead & 0x07;
        for (std::size_t k = 1; valid && k < length; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            valid = (next & 0xC0) == 0x80;
            c = (c << 6) | (next & 0x3F);
        }
        if (!valid) {
            char buffer[8];
            std::snprintf(buffer, sizeof buffer, "<0x%02X>", unsigned(lead));
            out += buffer;
            ++i;
            continue;
        }
        if (c == 0x1B) out += "<ESC>";
        else if (c < 0x20 || (c >= 0x7F && c < 0xA0) || c == 0xAD || c == 0x061C || (c >= 0x200B && c <= 0x200F)
                 || (c >= 0x2028 && c <= 0x202E) || (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF)
            out += code(c);
        else out.append(text.substr(i, length));
        i += length;
    }
    return out;
}
std::string lower(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}
std::string_view role_name(build::TypeInputRole role)
{
    switch (role) {
    case build::TypeInputRole::Compiler:
        return "compiler";
    case build::TypeInputRole::Source:
        return "source";
    case build::TypeInputRole::ForcedInclude:
        return "forced-include";
    case build::TypeInputRole::Header:
        return "header";
    case build::TypeInputRole::CompilerSupport:
        return "compiler-support";
    }
    return "unknown";
}
std::string_view status_name(ProcessStatus status)
{
    switch (status) {
    case ProcessStatus::Completed:
        return "completed";
    case ProcessStatus::Unavailable:
        return "unavailable";
    case ProcessStatus::InvalidInput:
        return "refused";
    case ProcessStatus::Failed:
        return "failed";
    case ProcessStatus::TimedOut:
        return "timed out";
    case ProcessStatus::Cancelled:
        return "cancelled";
    case ProcessStatus::OutputLimit:
        return "output limit exceeded";
    }
    return "failed";
}
std::string digest(std::string_view bytes)
{
    Sha256 hash;
    hash.update(bytes);
    return hash.finish();
}
} // namespace

fs::path type_build_coordination_directory()
{
    const auto directory = build::default_coordination_directory();
    if (directory.empty())
        throw ValidationError("The local build-lock folder is unavailable. Pass --coordination DIR with the build-lock folder.");
    return directory;
}

nlohmann::json type_object_hint(const fs::path& file, std::string_view name, std::string& annotation)
{
    note_output_read(OutputRead::Object, file);
    const auto bytes = read_import_file(file, 64ull * 1024 * 1024);
    auto receipt_path = file;
    receipt_path.replace_extension(".types.json");
    const auto receipt = nlohmann::json::parse(read_import_file(receipt_path, 4 * 1024 * 1024));
    if (receipt.value("schema", std::string{}) != "diffzilla.type-build" || receipt.value("schema_version", 0) != 1 ||
        !receipt.contains("object") || receipt["object"].value("sha256", std::string{}) != digest(bytes) ||
        receipt["object"].value("file", std::string{}) != utf8(file.filename()))
        throw ValidationError("The type object does not match its type-build receipt");
    const auto object = diff::parse_coff(std::as_bytes(std::span(bytes.data(), bytes.size())));
    // Current only while every recorded dependency is unchanged.
    std::vector<std::string> changes{"no dependency evidence"};
    if (receipt.value("dependency_coverage", std::string{}) == "observed" && receipt.contains("dependencies"))
        changes = build::check_type_dependencies(receipt["dependencies"]);
    const bool current = changes.empty();
    nlohmann::json hint{{"type_object", utf8(file)},
                        {"object_sha256", receipt["object"]["sha256"]},
                        {"command_fingerprint", receipt.value("command_fingerprint", std::string{})},
                        {"source", receipt.value("source", std::string{})},
                        {"dependency_coverage", receipt.value("dependency_coverage", std::string{})},
                        {"current", current},
                        {"changes", changes},
                        {"use", "hint"},
                        {"type", nullptr}};
    const auto index = diff::find_definition(object, name);
    const auto found = index ? object.debug_types().data.find(*index) : object.debug_types().data.end();
    if (found == object.debug_types().data.end()) {
        annotation = "The type object declares no CodeView type for " + std::string(name);
        return hint;
    }
    const auto& type = found->second;
    nlohmann::json fields = nlohmann::json::array();
    for (const auto& field : type.fields)
        fields.push_back({{"name", field.name},
                          {"type", field.type_name},
                          {"offset", field.offset},
                          {"size", field.size ? nlohmann::json(*field.size) : nlohmann::json(nullptr)}});
    hint["type"] = {{"name", type.type_name},
                    {"size", type.size ? nlohmann::json(*type.size) : nlohmann::json(nullptr)},
                    {"fields", std::move(fields)},
                    {"layout_complete", type.layout_complete}};
    annotation = "Type hint from an isolated type build: " + type.type_name +
                 (type.size ? " (" + std::to_string(*type.size) + " bytes)" : std::string{}) +
                 (current ? "; its recorded dependencies are unchanged (current); it changes no extent or score"
                  : changes.front() == "no dependency evidence"
                      ? "; its list of inputs does not confirm all dependencies, so it changes no extent or score"
                      : "; stale: " + changes.front() + "; it changes no extent or score");
    return hint;
}

int run_type_build_cli(const std::string& database_argument, const std::map<std::string, std::string>& options,
                       std::ostream& out, std::ostream& err, TypeBuildOutcome* outcome, std::stop_token stop)
{
    const auto option = [&](const char* name) {
        return options.contains(name) ? std::optional<std::string>(options.at(name)) : std::nullopt;
    };
    if (!option("--profile") || !option("--out") || (!option("--file") && !option("--record"))) {
        err << "type-build needs --profile msvc5|msvc6, --out DIR and --file SOURCE or --record INDEX.\n";
        return 2;
    }
    const auto profile_name = *option("--profile");
    if (profile_name != "msvc5" && profile_name != "msvc6") {
        err << "type-build supports --profile msvc5 or msvc6.\n";
        return 2;
    }
    const auto profile = profile_name == "msvc5" ? build::LegacyResponseProfile::Vc5 : build::LegacyResponseProfile::Vc6;
    unsigned timeout = 600;
    if (const auto value = option("--timeout")) {
        const auto parsed = std::from_chars(value->data(), value->data() + value->size(), timeout);
        if (parsed.ec != std::errc{} || parsed.ptr != value->data() + value->size() || !timeout || timeout > 86400) {
            err << "--timeout must be 1..86400 seconds.\n";
            return 2;
        }
    }
    // The selected record's command, shown if it is refused before the prompt prints it.
    std::string refused_command;
    bool prompted = false;
    try {
        const auto database_path = fs::absolute(native(database_argument));
        const auto database = build::parse_compile_database(read_import_file(database_path, 64ull * 1024 * 1024));
        const auto records = database.records();
        const build::CompileRecord* record = nullptr;
        if (const auto index = option("--record")) {
            std::size_t n = 0;
            const auto parsed = std::from_chars(index->data(), index->data() + index->size(), n);
            if (parsed.ec != std::errc{} || parsed.ptr != index->data() + index->size() || n >= records.size())
                throw ValidationError("--record is not an index into the compile database");
            record = &records[n];
        }
        if (const auto file = option("--file")) {
            const auto wanted = lower(utf8(fs::absolute(native(*file)).lexically_normal()));
            std::vector<const build::CompileRecord*> found;
            for (const auto& r : records)
                if (lower(utf8(build::compile_record_source(r).lexically_normal())) == wanted &&
                    (!record || record == &r))
                    found.push_back(&r);
            if (found.empty())
                throw ValidationError("No compile record compiles " + *file);
            if (found.size() > 1)
                throw ValidationError("Several compile records compile " + *file + "; select one with --record");
            record = found.front();
        }
        if (record) {
            for (const auto& argument : record->arguments) refused_command += (refused_command.empty() ? "" : " ") + spelled(argument);
            if (record->command) refused_command = spelled(*record->command);
        }
        const auto project_root =
            option("--project-root") ? fs::absolute(native(*option("--project-root"))) : database_path.parent_path();
        // The database has no environment: freeze this process's, which the
        // review shows in the command fingerprint.
        ProcessEnvironment frozen;
        if (const auto failed = freeze_process_environment(ProcessEnvironment{}, frozen))
            throw ValidationError("Could not read the local environment: " + failed->message);
        const auto proposal = build::compile_record_proposal(
            *record, project_root, std::move(frozen),
            option("--compiler") ? std::optional<fs::path>(fs::absolute(native(*option("--compiler")))) : std::nullopt);
        const auto capture = build::capture_legacy_msvc_responses(proposal, profile);
        const auto root = fs::absolute(native(*option("--out")));
        const auto plan = build::plan_legacy_type_compile(capture, root / "work");
        const auto& command = plan.command();
        const auto& process = command.specification().process;
        out << "Isolated type build of " << utf8(build::compile_record_source(*record)) << " (record "
            << record->index << ")\n  program: " << spelled(utf8(process.executable)) << "\n  directory: "
            << (process.working_directory ? spelled(utf8(*process.working_directory)) : std::string("?")) << "\n  arguments:";
        for (const auto& argument : process.arguments)
            out << ' ' << spelled(utf8(argument));
        prompted = true;
        out << "\n  CL and _CL_ are cleared and TEMP/TMP point at the private output directory.\n"
            << "  Every output goes to " << utf8(plan.directory()) << ", never to the real build.\n"
            << "  command fingerprint: " << command.fingerprint() << '\n'
            << "  The fingerprint covers the program's bytes, its arguments and environment. Headers and other files the\n"
            << "  compile reads (includes) are not covered.\n";
        if (outcome)
            outcome->fingerprint = command.fingerprint();
        const auto approval = option("--approve");
        if (!approval) {
            out << "Nothing ran. Review the command, then rerun with --approve " << command.fingerprint() << ".\n";
            return 4;
        }
        if (*approval != command.fingerprint()) {
            err << "type-build refused: --approve does not match this command's fingerprint; review it again.\n";
            return 1;
        }
        std::vector<build::TypeDependencyFile> headers;
        if (const auto list = option("--headers")) {
            std::istringstream lines(read_import_file(fs::absolute(native(*list)), 4 * 1024 * 1024));
            for (std::string line; std::getline(lines, line);) {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                if (!line.empty())
                    headers.push_back({build::TypeInputRole::Header, fs::absolute(native(line))});
            }
        }
        fs::create_directories(root / "work");
        const auto coordination =
            option("--coordination") ? fs::absolute(native(*option("--coordination"))) : type_build_coordination_directory();
        fs::create_directories(coordination);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout);
        // Dependency pass: the same compile with /E, under the type reservation,
        // names every file the front end opens. Those files join the listed
        // inputs, so the compile below leases and hashes them too.
        std::vector<fs::path> opened;
        std::string dependency_problem;
        std::optional<nlohmann::json> before;
        {
            const auto preprocess = build::type_preprocess_command(plan);
            auto gate = build::try_acquire_build_gate(coordination, build::BuildGateMode::TypeBuild);
            if (!gate) {
                err << "type-build refused: another application build is running.\n";
                return 1;
            }
            build::LocalCommandApprovals pass_approvals;
            const auto pass_grant = pass_approvals.approve(preprocess, "type-build dependency pass");
            build::PreprocessedFiles scan(*process.working_directory);
            const auto pass = pass_approvals.run(preprocess, &pass_grant, stop, deadline,
                                                 [&](const detail::ProcessOutput& output) {
                                                     if (output.stream == detail::ProcessStream::Stdout)
                                                         scan.feed(output.bytes);
                                                 });
            try {
                if (pass.status != ProcessStatus::Completed || pass.exit_code != 0)
                    throw ValidationError("the /E dependency pass " + std::string(status_name(pass.status)) +
                                          (pass.exit_code ? " with exit code " + std::to_string(*pass.exit_code) : ""));
                opened = scan.finish();
                const auto source = lower(utf8(build::compile_record_source(*record).lexically_normal()));
                if (std::ranges::none_of(opened, [&](const auto& f) { return lower(utf8(f)) == source; }))
                    throw ValidationError("the /E dependency pass did not list the source");
                before = build::observe_type_dependencies(plan, opened);
            } catch (const std::exception& error) {
                dependency_problem = error.what();
                opened.clear();
            }
        }
        {
            const auto key = [](const fs::path& p) { return lower(utf8(p.lexically_normal())); };
            std::set<std::string> keys{key(build::compile_record_source(*record))};
            for (const auto& header : headers)
                keys.insert(key(header.path));
            for (const auto& file : opened)
                if (keys.insert(key(file)).second)
                    headers.push_back({build::TypeInputRole::Header, file});
        }
        build::LocalCommandApprovals approvals;
        const auto grant = approvals.approve(command);
        const auto result = build::run_listed_type_compile(plan, approvals, &grant, coordination, headers, stop, deadline);
        out << result.process.stdout_text;
        err << result.process.stderr_text;
        if (result.process.status != ProcessStatus::Completed || result.process.exit_code != 0 || !result.outputs) {
            err << "type-build " << status_name(result.process.status);
            if (result.process.exit_code)
                err << " with exit code " << *result.process.exit_code;
            if (!result.process.message.empty())
                err << ": " << result.process.message;
            if (result.process.program_check == detail::ProgramCheckFailure::Changed ||
                result.process.program_check == detail::ProgramCheckFailure::Unavailable ||
                result.process.program_check == detail::ProgramCheckFailure::ImageMismatch)
                err << " Run type-build without --approve to review it again.";
            err << ". Nothing was published.\n";
            return 1;
        }
        const auto& outputs = *result.outputs;
        const auto object = std::ranges::find(outputs.files(), build::CompileResourceKind::Object,
                                              &build::CapturedTypeOutput::kind);
        if (object == outputs.files().end())
            throw ValidationError("The type compile produced no object");
        // Content-named, so a later type build never replaces an earlier one.
        const auto stem = utf8(build::compile_record_source(*record).stem()) + "-" + object->sha256.substr(0, 12);
        const auto object_path = root / (stem + ".obj"), receipt_path = root / (stem + ".types.json");
        nlohmann::json inputs = nlohmann::json::array();
        std::map<std::string, std::string> compiled;
        for (const auto& input : outputs.listed_inputs().files()) {
            inputs.push_back({{"role", role_name(input.role)},
                              {"path", utf8(input.path)},
                              {"sha256", input.sha256},
                              {"size", input.size}});
            compiled[lower(utf8(input.path.lexically_normal()))] = input.sha256;
        }
        // Observed coverage needs the same evidence before and after the
        // compile, and the compile's own hashes of every opened file.
        std::optional<nlohmann::json> dependencies;
        if (before) {
            try {
                auto after = build::observe_type_dependencies(plan, opened);
                if (after != *before)
                    dependency_problem = "dependencies changed while the type build ran";
                for (const auto& file : after["files"])
                    if (const auto found = compiled.find(lower(file.value("path", std::string{})));
                        found == compiled.end() || found->second != file.value("sha256", std::string{}))
                        dependency_problem = "an opened file differs from the bytes the compile read";
                if (dependency_problem.empty())
                    dependencies = std::move(after);
            } catch (const std::exception& error) {
                dependency_problem = error.what();
            }
        }
        const nlohmann::json receipt{
            {"schema", "diffzilla.type-build"},
            {"schema_version", 1},
            {"profile", profile_name},
            {"compile_database", {{"path", utf8(database_path)}, {"sha256", database.sha256()}}},
            {"record", record->index},
            {"source", utf8(build::compile_record_source(*record))},
            {"plan_fingerprint", plan.fingerprint()},
            {"command_fingerprint", command.fingerprint()},
            {"output_fingerprint", outputs.fingerprint()},
            {"object", {{"file", utf8(object_path.filename())}, {"sha256", object->sha256}}},
            {"listed_inputs", std::move(inputs)},
            // Observed coverage records every opened file, include candidate and
            // compiler file, so a later check can tell whether the types are
            // current. Either way they are a hint: they label views and never
            // drive extents, masks or scores.
            {"dependency_coverage", dependencies ? "observed" : "listed-only"},
            {"dependencies", dependencies ? *dependencies : nlohmann::json(nullptr)},
            {"dependency_problem", dependency_problem.empty() ? nlohmann::json(nullptr) : nlohmann::json(dependency_problem)},
            {"current", dependencies.has_value() && build::check_type_dependencies(*dependencies).empty()},
            {"use", "hint"}};
        const auto unchanged = [&] {
            if (!fs::exists(object_path) || !fs::exists(receipt_path))
                return false;
            note_output_read(OutputRead::Object, object_path);
            return digest(read_import_file(object_path, 64ull * 1024 * 1024)) == object->sha256;
        };
        if (unchanged()) {
            out << "Type object unchanged: " << utf8(object_path) << '\n';
            if (outcome)
                outcome->type_object = object_path;
            return 0;
        }
        write_report_new(object_path, std::string_view(reinterpret_cast<const char*>(object->bytes.data()),
                                                       object->bytes.size()));
        write_report_new(receipt_path, receipt.dump(2) + "\n");
        if (outcome)
            outcome->type_object = object_path;
        out << "Published type object " << utf8(object_path) << " with receipt " << utf8(receipt_path.filename())
            << ".\n";
        if (dependencies)
            out << "Dependencies observed: " << (*dependencies)["files"].size() << " opened files, "
                << (*dependencies)["candidates"].size() << " include candidates and "
                << (*dependencies)["compiler"].size() << " compiler files. Its types are still a hint.\n";
        else
            out << "Its types are advisory because the dependency list is incomplete ("
                << (dependency_problem.empty() ? std::string("no dependency pass") : dependency_problem) << ").\n";
        if (result.cleanup && !result.cleanup->complete())
            err << "The private output directory was not fully removed: " << utf8(plan.directory()) << '\n';
        return 0;
    } catch (const std::exception& error) {
        if (!prompted && !refused_command.empty())
            out << "Refused command (odd characters spelled out): " << refused_command << '\n';
        err << "type-build refused: " << error.what() << '\n';
        return 1;
    }
}
} // namespace diffzilla::detail
