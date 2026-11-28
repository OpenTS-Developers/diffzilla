#include "../src/compile_record_match.hpp"
#include "json.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
using namespace diffzilla::build;
using Json = nlohmann::json;
namespace fs = std::filesystem;
using ::diffzilla::test::require;
std::string utf8(const fs::path& value)
{
    const auto bytes = value.generic_u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
Json record(const fs::path& cwd, std::string source, std::optional<std::string> output, std::string option = "/O2")
{
    Json result{{"directory", utf8(cwd)},
                {"file", std::move(source)},
                {"arguments", Json::array({"cl.exe", option, "/c", "@options.rsp"})}};
    if (output)
        result["output"] = *output;
    return result;
}
void run(const fs::path& root)
{
    fs::create_directories(root / "project");
    fs::create_directories(root / "source/work");
    fs::create_directories(root / "objects");
    std::ofstream(root / "source/unit.cpp") << "synthetic source; never executed";
    const auto config =
        parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../objects'\n"
                                                "[units.u]\nsource_path='unit.cpp'\nobject_path='unit.obj'\n"}});
    auto unit = resolve_build_unit(config, root / "project", {"u", "wrong.obj", "wrong.cpp"});
    require(unit.id == "u" && unit.source == root / "source/unit.cpp" && unit.object == root / "objects/unit.obj",
            "Configured unit overrides or source/rebuilt roots were lost");
    const auto row = record(root / "source/work", "../unit.cpp", "../../objects/unit.obj");
    auto database = parse_compile_database(Json::array({row}).dump());
    auto matches = match_compile_records(database, unit);
    require(matches.unique_exact == 0 && matches.records.size() == 1 &&
                matches.records[0].kind == CompileMatchKind::Exact,
            "Declared source/output paths did not match the selected unit");
    auto second = row;
    second["arguments"][1] = "/Od";
    database = parse_compile_database(Json::array({row, second}).dump());
    matches = match_compile_records(database, unit);
    require(!matches.unique_exact && matches.records[0].kind == CompileMatchKind::Exact &&
                matches.records[1].kind == CompileMatchKind::Exact,
            "Different configurations were deduplicated or selected arbitrarily");
    auto other_source = row;
    other_source["file"] = "../other.cpp";
    auto other_object = row;
    other_object["output"] = "../../objects/debug.obj";
    auto missing_output = row;
    missing_output.erase("output");
    auto unrelated = row;
    unrelated["file"] = "unrelated.cpp";
    unrelated["output"] = "unrelated.obj";
    auto bad_path = row;
    bad_path["directory"] = "relative";
    database = parse_compile_database(
        Json::array({row, other_source, other_object, missing_output, unrelated, bad_path}).dump());
    matches = match_compile_records(database, unit);
    require(!matches.unique_exact && !matches.complete && matches.records[1].kind == CompileMatchKind::Conflict &&
                matches.records[2].kind == CompileMatchKind::Conflict &&
                matches.records[3].kind == CompileMatchKind::SourceOnly &&
                matches.records[4].kind == CompileMatchKind::Unrelated &&
                matches.records[5].kind == CompileMatchKind::Unavailable,
            "Conflicting, incomplete or invalid record paths were promoted to exact matches");
    auto absolute_bad = row;
    absolute_bad["directory"] = "relative";
    absolute_bad["file"] = utf8(root / "source/unit.cpp");
    absolute_bad["output"] = utf8(root / "objects/unit.obj");
    const auto invalid_cwd = match_compile_records(parse_compile_database(Json::array({absolute_bad}).dump()), unit);
    require(!invalid_cwd.unique_exact && invalid_cwd.records[0].kind == CompileMatchKind::Unavailable,
            "Absolute file fields hid an invalid working directory");
    const auto uncertain =
        match_compile_records(parse_compile_database(Json::array({row, missing_output}).dump()), unit);
    require(!uncertain.unique_exact && !uncertain.complete,
            "Missing output evidence concealed a competing configuration");
    require(!matches.records[1].problem.empty() && !matches.records[5].problem.empty(),
            "Match refusal lost its explanation");
    const auto unknown = resolve_build_unit({}, root / "project", {"u", "unit.obj", "../source/unit.cpp"});
    require(!unknown.object && unknown.source == unit.source, "An export filename became an assumed build location");
    require(!match_compile_records(database, unknown).unique_exact, "Source alone selected a configuration");
    const auto explicit_output = resolve_build_unit(
        parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.u]\nobject_path='../objects/unit.obj'\n"}}),
        root / "project", {"u", "ignored.obj", {}});
    require(explicit_output.object == unit.object, "Explicit per-unit output required a redundant rebuilt root");
    require(match_compile_records(parse_compile_database(Json::array({row}).dump()), explicit_output).unique_exact == 0,
            "Known output could not select a unit without source metadata");
    auto shell = row;
    shell.erase("arguments");
    shell["command"] = "cl.exe @options.rsp";
    const auto shells = parse_compile_database(Json::array({row, shell}).dump());
    require(!match_compile_records(shells, unit).unique_exact,
            "Unsupported command-string configuration was ignored in ambiguity");
    NativeTaskControl control;
    control.progress = [&](const auto& progress) {
        if (progress.completed == 0) {
            unit.id.clear();
            unit.source.reset();
        }
    };
    matches = match_compile_records(database, unit, &control);
    require(matches.unit.id == "u" && matches.records[0].kind == CompileMatchKind::Exact && unit.id.empty(),
            "Callback mutation replaced the owned unit selection");
    unit = matches.unit;
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto& progress) {
        if (progress.completed == 1)
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)match_compile_records(database, unit, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Matching ignored cancellation");
    for (const bool paths : {false, true}) {
        CompileMatchLimits limits;
        if (paths)
            limits.resolved_paths = 0;
        else
            limits.retained_bytes = 0;
        bool limited = false;
        try {
            (void)match_compile_records(database, unit, nullptr, limits);
        } catch (const std::length_error&) {
            limited = true;
        }
        require(limited, "Compile-record matching ignored a lowered resource budget");
    }
#ifdef _WIN32
    auto case_output = row;
    case_output["output"] = "../../objects/UNIT.OBJ";
    const auto uncertain_case =
        match_compile_records(parse_compile_database(Json::array({row, case_output}).dump()), unit);
    require(!uncertain_case.unique_exact && !uncertain_case.complete &&
                uncertain_case.records[1].kind == CompileMatchKind::Unavailable,
            "Unbuilt case aliases concealed configuration ambiguity");
#endif
    auto deep_unit = unit;
    auto deep = root;
    for (unsigned i = 0; i < 96; ++i)
        deep /= "n";
    deep_unit.source = deep / "unit.cpp";
    CompileMatchLimits component_limit;
    component_limit.retained_bytes = 8192;
    bool component_limited = false;
    try {
        (void)match_compile_records(parse_compile_database(Json::array({row}).dump()), deep_unit, nullptr,
                                    component_limit);
    } catch (const std::length_error&) {
        component_limited = true;
    }
    require(component_limited, "Path component storage escaped retained-byte accounting");
    std::error_code error;
    fs::create_directories(root / "elsewhere/nested");
    fs::create_directory_symlink(root / "elsewhere/nested", root / "source/link", error);
    if (!error) {
        auto linked = row;
        linked["file"] = "../link/../unit.cpp";
        matches = match_compile_records(parse_compile_database(Json::array({linked}).dump()), unit);
#ifdef _WIN32
        require(matches.records[0].kind == CompileMatchKind::Unavailable &&
                    matches.records[0].problem.find("semantics") != std::string::npos,
                "Ambiguous Windows link/parent semantics were guessed");
#else
        require(matches.records[0].kind == CompileMatchKind::Conflict, "POSIX link traversal was normalized lexically");
#endif
    }
    fs::create_hard_link(root / "source/unit.cpp", root / "source/alias.cpp", error);
    if (!error) {
        auto alias = row;
        alias["file"] = "../alias.cpp";
        matches = match_compile_records(parse_compile_database(Json::array({alias, row}).dump()), unit);
        require(!matches.unique_exact && matches.records[0].kind == CompileMatchKind::Exact,
                "Physical aliases erased configuration ambiguity");
    }
    require(!fs::exists(root / "objects/unit.obj"), "Matching created or compiled an output");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", [] { ::diffzilla::test::TempDir root; run(fs::canonical(root.path())); }},
    });
}
