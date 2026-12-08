#include "../src/recorded_build.hpp"
#include "../src/compile_records.hpp"
#include <iostream>
#include <stdexcept>
namespace
{
using Json = nlohmann::json;
using namespace diffzilla::detail;
void need(bool value, const char* reason)
{
    if (!value)
        throw std::logic_error(reason);
}
template <class F> void refuses(F work)
{
    bool caught = false;
    try {
        work();
    } catch (const std::runtime_error&) {
        caught = true;
    }
    need(caught, "Expected a refusal");
}
Json invocation(const char* tool, Json arguments, Json response_files, Json environment, int exit_code = 0)
{
    return {{"schema", "diffzilla.tool-invocation"}, {"version", 1}, {"tool", tool}, {"real", std::string("C:\\VC98\\Bin\\") + tool + ".exe"},
            {"directory", "C:\\game\\src"}, {"command_line", ""}, {"arguments", std::move(arguments)},
            {"response_files", std::move(response_files)}, {"environment", std::move(environment)},
            {"exit_code", exit_code}};
}
} // namespace
int main()
{
    try {
        using V = std::vector<std::string>;
        need(split_msvc_arguments(R"( /c  "my file.c" /DX="a b" a\\"b c" x\"y e\\ )") ==
                 V{"/c", "my file.c", "/DX=a b", "a\\b c", "x\"y", "e\\\\"},
             "MSVC argument rules");
        need(split_msvc_arguments("/O2\r\n/I inc\n") == V{"/O2", "/I", "inc"} && split_msvc_arguments(" \t").empty(),
             "Line breaks separate response-file arguments");

        const Json env{{"CL", "/W3"}, {"_CL_", "/Gy"}, {"LINK", nullptr}, {"_LINK_", "/MAP"}};
        std::string log;
        for (const auto& record :
             {invocation("cl", {"/nologo", "@opts.rsp", "/I", "inc dir", "/Foout\\", "a.c", "b.cpp", "/c"},
                         {{{"argument", "@opts.rsp"}, {"text", "/O2 /DNAME=\"x y\""}}}, env),
              invocation("cl", {"/c", "/Fogame.obj", "/Tpmain.inl"}, Json::array(), env),
              invocation("cl", {"/c", "broken.c"}, Json::array(), env, 2),
              invocation("cl", {"@gone.rsp"}, {{{"argument", "@gone.rsp"}, {"text", nullptr}}}, env),
              invocation("cl", {"/O2", "solo.c", "/link", "/OUT:solo.exe"}, Json::array(), env),
              invocation("lib", {"/OUT:video.lib", "b.obj", "a.obj"}, Json::array(), env),
              invocation("ml", {"/c", "/Foasm\\", "blit.asm"}, Json::array(), Json{{"ML", "/coff"}, {"_ML_", "/Zi"}}),
              invocation("link", {"@link.rsp", "/DEBUG"},
                         {{{"argument", "@link.rsp"}, {"text", "/OUT:game.exe\r\nout\\a.obj\r\nout\\b.obj\r\nLIBC.LIB"}}},
                         env)}) {
            log += record.dump() + "\r\n\n";
        }
        const auto build = recorded_build(log);
        need(build.at("invocations") == 8, "Every invocation is counted");
        const auto& compiles = build.at("compile_commands");
        need(compiles.size() == 5, "One compile record per source");
        need(compiles[4].at("arguments") == Json(V{"C:\\VC98\\Bin\\ml.exe", "/coff", "/c", "/Foasm\\", "/Zi", "blit.asm"}) &&
                 compiles[4].at("output") == "asm\\blit.obj",
             "An ml source becomes a compile record with ML and _ML_");
        const auto& archive = build.at("archives").at(0);
        need(archive.at("inputs") == Json(V{"b.obj", "a.obj"}) && archive.at("output") == "video.lib" &&
                 archive.at("arguments").size() == 3,
             "A lib line keeps member order and ignores the CL and LINK variables");
        need(compiles[0].at("arguments") ==
                 Json(V{"C:\\VC98\\Bin\\cl.exe", "/W3", "/nologo", "/O2", "/DNAME=x y", "/I", "inc dir", "/Foout\\",
                        "/c", "/Gy", "a.c"}),
             "CL first, response files expanded, _CL_ last, other sources dropped");
        need(compiles[0].at("file") == "a.c" && compiles[0].at("output") == "out\\a.obj" &&
                 compiles[1].at("output") == "out\\b.obj",
             "An /Fo directory names each object");
        need(compiles[2].at("file") == "main.inl" && compiles[2].at("output") == "game.obj",
             "/Tp names a source and a single /Fo names its object");
        need(compiles[3].at("file") == "solo.c" && compiles[3].at("output") == "solo.obj" &&
                 compiles[3].at("arguments").back() == "solo.c",
             "Linker options after /link stay out of the compile record");
        const auto& skipped = build.at("skipped");
        need(skipped.size() == 2 && skipped[0].at("invocation") == 2 && skipped[0].at("reason") == "the tool failed" &&
                 skipped[1].at("reason") == "response file gone.rsp was not recorded",
             "Failed and uncaptured invocations are skipped with a reason");
        const auto nested = recorded_build(
            invocation("cl", {"/c", "@outer.rsp", "x.c"}, {{{"argument", "@outer.rsp"}, {"text", "/O2 @inner.rsp"}}}, env)
                .dump());
        need(nested.at("compile_commands").empty() && nested.at("skipped").size() == 1 &&
                 nested.at("skipped")[0].at("reason") == "response file outer.rsp refers to another response file, inner.rsp",
             "A response file that names another one is skipped with a reason");
        const auto& link = build.at("links").at(0);
        need(link.at("inputs") == Json(V{"out\\a.obj", "out\\b.obj", "LIBC.LIB"}) && link.at("output") == "game.exe" &&
                 link.at("arguments").back() == "/MAP",
             "The link line keeps input order and _LINK_");
        need(build.at("notes").size() == 1, "A compile that also links is noted");

        // The records import as an ordinary compile database.
        const auto database = diffzilla::build::parse_compile_database(compiles.dump());
        need(database.records().size() == 5 && database.records()[0].source == "a.c" &&
                 database.records()[0].output == "out\\a.obj" && !database.records()[0].response_files,
             "Recorded entries import as compile records");

        // A replay script keeps each command line, escaped for cmd only where cmd
        // would otherwise act on it, and names captured response files beside it.
        auto special = invocation("cl", {"/DA=1&2", "@opts.rsp", "/DP=\"50% (x|y)\"", "^z"},
                                  {{{"argument", "@opts.rsp"}, {"text", "/O2"}}}, Json{{"CL", "a%b&c"}, {"_CL_", nullptr}});
        special["command_line"] = R"(/DA=1&2 @opts.rsp "/DP=\"50% (x|y)\"" ^z)";
        const auto replay = recorded_build_script(special.dump() + "\n" + invocation("cl", {"/c", "x.c"}, Json::array(), env, 2).dump(), "go");
        need(replay.replayed == 1 && replay.skipped == 1 && replay.response_files.size() == 1 &&
                 replay.response_files[0] == std::pair<std::string, std::string>{"go.1.1.rsp", "/O2"},
             "Replay counts and response files");
        need(replay.script.find("cd /d \"C:\\game\\src\" || exit /b 1\r\n") != std::string::npos &&
                 replay.script.find("set \"CL=a%%b&c\"\r\nset \"_CL_=\"\r\n") != std::string::npos &&
                 replay.script.find("\"C:\\VC98\\Bin\\cl.exe\" /DA=1^&2 @\"%~dp0go.1.1.rsp\" \"/DP=\\\"50%% ^(x^|y^)\\\"\" ^^z\r\n"
                                    "if %errorlevel% neq 0 exit /b %errorlevel%\r\n") != std::string::npos &&
                 replay.script.find("rem 2: cl failed when recorded; not replayed\r\n") != std::string::npos,
             "Replay script text");
        auto quoted = invocation("cl", {"/c"}, Json::array(), env);
        quoted["command_line"] = "/c";
        auto bad = quoted;
        bad["directory"] = "C:\\a\"b";
        refuses([&] { recorded_build_script(bad.dump(), "go"); });
        bad = quoted;
        bad["command_line"] = "/c\n/O2";
        refuses([&] { recorded_build_script(bad.dump(), "go"); });
        bad = quoted;
        bad["command_line"] = "/c /O2";
        refuses([&] { recorded_build_script(bad.dump(), "go"); });
        refuses([&] { recorded_build_script(quoted.dump(), "a b"); });
        refuses([&] { recorded_build_script(invocation("cl", {"@gone.rsp"}, {{{"argument", "@gone.rsp"}, {"text", nullptr}}}, env).dump(), "go"); });

#ifdef _WIN32
        // A makefile quotes each target and escapes what NMAKE would expand.
        auto odd = invocation("link", {"/OUT:a$b#c^d.exe", "LIBC.LIB"}, Json::array(), env);
        odd["command_line"] = "/OUT:a$b#c^d.exe LIBC.LIB";
        const auto make = recorded_build_makefile(odd.dump(), "C:\\build\\go.mak");
        need(make.rules == 1 && make.steps.size() == 1 && make.steps[0].first == "go.1.cmd" &&
                 make.makefile.find("\r\n\"C:\\game\\src\\a$$b^#c^^d.exe\":\r\n\t@cmd /d /c \"C:\\build\\go.1.cmd\"\r\n") !=
                     std::string::npos &&
                 make.makefile.find(".SUFFIXES:\r\n") != std::string::npos,
             "Makefile rule text");
        const auto lists = recorded_build_cmake(odd.dump(), "C:\\build\\go");
        need(lists.steps.size() == 1 && lists.steps[0].first == "replay.1.cmd" &&
                 lists.makefile.find("add_custom_command(OUTPUT \"C:/game/src/a\\$b#c^d.exe\"\r\n  DEPENDS\r\n"
                                     "  COMMAND cmd /d /c \"C:\\\\build\\\\go\\\\replay.1.cmd\"\r\n  VERBATIM)\r\n") != std::string::npos &&
                 lists.makefile.find("add_custom_target(replay ALL DEPENDS\r\n    \"C:/game/src/a\\$b#c^d.exe\")") != std::string::npos,
             "CMake custom command text");
        auto split = odd;
        split["arguments"] = Json(V{"/OUT:a;b.exe"});
        split["command_line"] = "/OUT:a;b.exe";
        refuses([&] { recorded_build_cmake(split.dump(), "C:\\build\\go"); });
        refuses([&] { recorded_build_makefile(odd.dump(), "go.mak"); });
        refuses([&] { recorded_build_makefile(odd.dump() + "\n" + odd.dump(), "C:\\build\\go.mak"); });
        refuses([&] { recorded_build_makefile(invocation("cl", {"/c", "a.c", "b.c", "/Foone.obj"}, Json::array(), env).dump(),
                                              "C:\\build\\go.mak"); });
#endif

        refuses([] { recorded_build("not json\n"); });
        refuses([] { recorded_build(R"({"schema":"other","version":1})"); });
        refuses([&] { recorded_build(invocation("rc", Json::array(), Json::array(), env).dump()); });
        refuses([&] {
            recorded_build(invocation("cl", {"@a.rsp", "x.c"}, Json::array(), env).dump());
        });
        std::cout << "recorded build tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
