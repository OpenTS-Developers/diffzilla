#include "../src/compile_records.hpp"
#include "json.hpp"
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include "test_case.hpp"
namespace
{
namespace fs = std::filesystem;
using namespace diffzilla::build;
using Json = nlohmann::json;
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Unsupported compile input was accepted");
}
std::string utf8(const fs::path& path)
{
    auto value = path.generic_u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}
Json entry(const fs::path& root)
{
    return {{"directory", utf8(root)},
            {"file", "src/unit.cc"},
            {"output", "obj/unit.obj"},
            {"arguments", Json::array({"cl.exe", "/c", "/O2", "/Fpbuild/game.pch", "/Fdgame.pdb", "/Foobj/unit.obj",
                                       "/DNAME=two words", "", "src/unit.cc"})}};
}
void importer(const fs::path& self)
{
    const auto root = fs::temp_directory_path();
    auto row = entry(root);
    auto second = row;
    second["arguments"][2] = "/Od";
    second["output"] = "debug/unit.obj";
    auto third = row;
    third["file"] = "wide/embedded.cc";
    third["arguments"][6] = "/DQUOTE=\"literal\"";
    const auto raw = Json::array({row, second, third}).dump();
    auto database = parse_compile_database(raw);
    need(database.records().size() == 3 && database.records()[1].index == 1 && database.sha256().size() == 64,
         "Importer lost repeated-source configurations or identity");
    const auto record = database.records()[0];
    need(record.arguments.size() == 9 && record.arguments[7].empty() && record.arguments[6] == "/DNAME=two words" &&
             record.arguments[3] == "/Fpbuild/game.pch" && record.arguments[4] == "/Fdgame.pdb",
         "Importer rewrote required options");
    need(compile_record_source(record) == (root / "src/unit.cc").lexically_normal() &&
             compile_record_output(record) == (root / "obj/unit.obj").lexically_normal(),
         "Relative record paths use the wrong root");
    refuses([&] { compile_record_proposal(record, root, {}); });
    auto proposal = compile_record_proposal(record, root, {}, self);
    const auto& command = proposal.specification().process;
    need(command.executable == self && command.arguments.size() == 8 && command.arguments[6].empty() &&
             command.arguments[2] == "/Fpbuild/game.pch" &&
             command.output_policy == diffzilla::detail::ProcessOutputPolicy::RetainTail,
         "Compile proposal changed argument order or invocation");
    LocalCommandApprovals approvals;
    need(!approvals.approved(proposal, nullptr), "Imported record granted approval");
    auto absolute = row;
    absolute["arguments"][0] = utf8(self);
    auto absolute_record = parse_compile_database(Json::array({absolute}).dump()).records()[0];
    need(compile_record_proposal(absolute_record, root, {}).specification().process.executable == self,
         "Absolute compiler was not retained");
    refuses([&] { compile_record_proposal(absolute_record, root, {}, root / "different-compiler.exe"); });
    auto response = row;
    response["arguments"] = Json::array({"cl.exe", "@temporary.rsp"});
    auto response_record = parse_compile_database(Json::array({response}).dump()).records()[0];
    need(response_record.response_files && response_record.arguments[1] == "@temporary.rsp",
         "Response evidence was lost");
    response_record.response_files = false;
    refuses([&] { compile_record_proposal(response_record, root, {}, self); });
    auto shell = row;
    shell.erase("arguments");
    shell["command"] = "cl.exe /c \"unit with spaces.cc\"";
    auto shell_record = parse_compile_database(Json::array({shell}).dump()).records()[0];
    need(shell_record.command == "cl.exe /c \"unit with spaces.cc\"" && shell_record.arguments.empty(),
         "Command string was silently parsed");
    // Replay decodes it as a process command line.
    const auto decoded_proposal = compile_record_proposal(shell_record, root, {}, self);
    need(decoded_proposal.specification().process.arguments == std::vector<fs::path>{"/c", "unit with spaces.cc"},
         "A command string replays its decoded arguments");
    using V = std::vector<std::string>;
    need(decode_command_line(R"("C:\Program Files\cl.exe"  /c a\\"b c" x\"y "e\\" f\g\\ "a & b")") ==
             V{R"(C:\Program Files\cl.exe)", "/c", R"(a\b c)", R"(x"y)", "e\\", R"(f\g\\)", "a & b"},
         "Command strings follow the CRT backslash and quote rules");
    need(decode_command_line(R"(C:\a\cl.exe)") == V{R"(C:\a\cl.exe)"} &&
             decode_command_line("cl.exe \"\" x") == V{"cl.exe", "", "x"},
         "A bare program and an empty argument");
    for (const char* bad : {"", " cl.exe", "\"cl.exe", "\"c\"l.exe /c", "cl.exe /c \"a\"\"b\"", "cl.exe /c > log",
                            "cl.exe a&&b", "cl.exe a|b", "cl.exe ^x", "cl.exe \"open", "cl.exe\t/c\n/O2"})
        refuses([&] { decode_command_line(bad); });
    auto shell_response = shell;
    shell_response["command"] = "cl.exe @input.rsp";
    refuses([&] { compile_record_proposal(parse_compile_database(Json::array({shell_response}).dump()).records()[0], root, {}, self); });
    auto relative_program = row;
    relative_program["arguments"][0] = "tools/../compiler.exe";
    const auto relative_record = parse_compile_database(Json::array({relative_program}).dump()).records()[0];
    refuses([&] { compile_record_proposal(relative_record, root, {}); });
    auto source_with_parent = record;
    source_with_parent.source = "link/../unit.cc";
    need(compile_record_source(source_with_parent) == root / "link/../unit.cc",
         "Navigation silently normalized a potentially linked path");
    auto no_output = row;
    no_output.erase("output");
    need(!compile_record_output(parse_compile_database(Json::array({no_output}).dump()).records()[0]),
         "Missing output was inferred from flags");
    auto copy = database;
    need(copy.records().data() == database.records().data(), "Database copy flattened immutable records");
    auto changed = raw;
    diffzilla::NativeTaskControl control;
    control.progress = [&](const diffzilla::NativeTaskProgress&) { changed.clear(); };
    auto captured = parse_compile_database(changed, &control);
    need(changed.empty() && captured.sha256() == database.sha256() && captured.records().size() == 3,
         "Callback mutated captured input");
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const diffzilla::NativeTaskProgress& progress) {
        if (progress.completed == 1)
            stop.request_stop();
    };
    try {
        parse_compile_database(raw, &control);
        throw std::runtime_error("Cancelled import completed");
    } catch (const diffzilla::TaskCancelled&) {
    }
    try {
        parse_compile_database(raw, &control);
        throw std::runtime_error("Pre-cancelled import completed");
    } catch (const diffzilla::TaskCancelled&) {
    }
}
void trace(const char* phase)
{
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996) // getenv: the test only reads its own setting.
#endif
    const bool tracing = std::getenv("DIFFZILLA_COMPILE_RECORD_TRACE") != nullptr;
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    if (tracing)
        std::cerr << phase << std::endl;
}
void invalid_inputs()
{
    const auto root = fs::temp_directory_path();
    refuses([] { parse_compile_database("{}"); });
    refuses([] { parse_compile_database("["); });
    refuses([] {
        parse_compile_database("[{\"directory\":\"x\",\"directory\":\"y\",\"file\":\"z\",\"arguments\":[\"cc\"]}]");
    });
    for (const auto& field : {"directory", "file", "arguments"}) {
        auto row = entry(root);
        row.erase(field);
        refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    }
    auto row = entry(root);
    row["environment"] = {{"CL", "/unsafe"}};
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["command"] = "also set";
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["arguments"] = Json::array();
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["arguments"] = Json::array({"", "unit.cc"});
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["arguments"][1] = 13;
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["arguments"][1] = std::string("a\0b", 3);
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    row = entry(root);
    row["file"] = std::string(65537, 'x');
    refuses([&] { parse_compile_database(Json::array({row}).dump()); });
    refuses([] { parse_compile_database(std::string(8 * 1024 * 1024 + 1, ' ')); });
    refuses([] { parse_compile_database("[[[[[[[[[[[]]]]]]]]]]]"); });
    refuses([] { parse_compile_database(std::string("[\"") + static_cast<char>(255) + "\"]"); });
    row = entry(root);
    row["directory"] = "relative";
    auto record = parse_compile_database(Json::array({row}).dump()).records()[0];
    refuses([&] { compile_record_proposal(record, root, {}, root / "compiler.exe"); });
    row = entry(root);
    row["arguments"][1] = std::string(16384, 'x');
    record = parse_compile_database(Json::array({row}).dump()).records()[0];
    refuses([&] { compile_record_proposal(record, root, {}, root / "compiler.exe"); });
    trace("record-count start");
    const std::string minimal = R"({"directory":"x","file":"x","arguments":["cc"]})";
    std::string many = "[";
    many.reserve(16385 * (minimal.size() + 1) + 2);
    for (int i = 0; i < 16385; ++i) {
        if (i)
            many += ',';
        many += minimal;
    }
    many += ']';
    try {
        parse_compile_database(many);
        throw std::runtime_error("Excess record count was accepted");
    } catch (const std::invalid_argument& error) {
        need(std::string(error.what()).find("record count") != std::string::npos,
             "Record count fixture hit the wrong refusal");
    }
    many.erase(many.size() - minimal.size() - 2);
    many += ']';
    need(parse_compile_database(many).records().size() == 16384, "Exact record-count boundary was refused");
    trace("record-count done; token-budget start");
    std::string dense = R"({"directory":"x","file":"x","arguments":[)";
    for (int i = 0; i < 4097; ++i) {
        if (i)
            dense += ',';
        dense += R"("x")";
    }
    dense += "]}";
    std::string tokens = "[";
    tokens.reserve(65 * (dense.size() + 1) + 2);
    for (int i = 0; i < 65; ++i) {
        if (i)
            tokens += ',';
        tokens += dense;
    }
    tokens += ']';
    try {
        parse_compile_database(tokens);
        throw std::runtime_error("Excess JSON event count was accepted");
    } catch (const std::invalid_argument& error) {
        need(std::string(error.what()).find("token budget") != std::string::npos,
             "Token budget fixture hit the wrong refusal");
    }
    trace("token-budget done");
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    const auto self = fs::absolute(fs::path(argv[0]));
    return ::diffzilla::test::run(argc, argv, {
        {"importer", [&] { trace("importer start"); importer(self); }},
        {"invalid_inputs", [] { trace("invalid-inputs start"); invalid_inputs(); }},
    });
}
