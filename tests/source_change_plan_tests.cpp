// Synthetic source trees only: the include scan and the source-change plan.
#include "../src/source_change_plan.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace fs = std::filesystem;
using namespace diffzilla;
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes) throw std::runtime_error(std::string(why));
}
void write(const fs::path& path, std::string_view text)
{
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    out << text;
}
build::SourceWatchUnit unit(std::string id, const fs::path& source, std::vector<std::string> arguments)
{
    return {std::move(id), source, detail::compile_search(arguments, source.parent_path(), std::nullopt)};
}
std::vector<std::string> plan(const build::SourceWatchIndex& index, std::vector<fs::path> changed)
{
    return build::plan_source_changes(index, changed).units;
}
void search_options()
{
    const fs::path base = fs::path("C:/work/src");
    const auto search = detail::compile_search({"/nologo", "/I", "..\\inc", "-Iother", "/FIforce.h", "/Yu\"stdafx.h\"", "/X"},
                                               base, "C:/sdk/include;D:/x");
    need(search.directories.size() == 2 && search.directories[0] == (base / "../inc").lexically_normal() &&
             search.directories[1] == (base / "other").lexically_normal(),
         "/I directories were not kept in order, or /X kept INCLUDE");
    need(search.forced_includes == std::vector<fs::path>{"force.h"}, "/FI was not read");
    need(search.pch == detail::CompileSearch::Pch::Uses && search.pch_header == "stdafx.h", "/Yu was not read");
    const auto standard = detail::compile_search({"/Yc", "/I", "inc"}, base, "C:/sdk/include;;D:/x");
    need(standard.directories.size() == 3 && standard.directories[1] == fs::path("C:/sdk/include") &&
             standard.pch == detail::CompileSearch::Pch::Creates && standard.pch_header.empty(),
         "INCLUDE did not follow /I, or /Yc without a name was misread");
}
void tree(const fs::path& root)
{
    const auto src = root / "src", inc = root / "inc";
    write(src / "stdafx.cpp", "#include \"stdafx.h\"\n");
    write(src / "stdafx.h", "#pragma once\n  #  include \"common.h\"\n");
    write(src / "common.h", "// shared\n");
    write(src / "a.cpp", "#include \"stdafx.h\"\n#include \"a.h\"\n/*\n#include \"commented.h\"\n*/\n");
    write(src / "a.h", "struct A {};\n");
    write(src / "b.cpp", "#include \"stdafx.h\"\n#include <lib.h>\n");
    write(inc / "lib.h", "#include \"deep.h\"\n");
    write(inc / "deep.h", "\n");
    write(src / "c.cpp", "#include \"x.h\"\n#include \"absent.h\"\n");
    write(inc / "x.h", "\n");
    write(src / "m.cpp", "#include HEADER_NAME\n#includes are not includes\n");
    const auto I = "/I" + inc.string();
    const auto index = build::index_source_watch({
        unit("pch", src / "stdafx.cpp", {"/c", "/Ycstdafx.h"}),
        unit("a", src / "a.cpp", {"/c", "/Yu\"stdafx.h\""}),
        unit("b", src / "b.cpp", {"/c", "/Yustdafx.h", I}),
        unit("c", src / "c.cpp", {"/c", I}),
        unit("m", src / "m.cpp", {"/c"}),
    });
    need(index.units.size() == 5 && index.units[4].complete == false && index.units[3].complete, "Macro includes were not marked");
    // Five sources and six headers; stdafx.h and common.h are read once for three units.
    need(index.scanned_files == 11, "Shared headers were read more than once");
    need(plan(index, {src / "a.h"}) == std::vector<std::string>{"a"}, "A unit header did not select only its unit");
    need(plan(index, {src / "A.H"}) == std::vector<std::string>{"a"}, "Path case changed the match");
    need(plan(index, {src / "a.cpp"}) == std::vector<std::string>{"a"}, "A source did not select its unit");
    need(plan(index, {src / "common.h"}) == std::vector<std::string>{"pch", "a", "b"},
         "A PCH input did not rebuild the creator first and then its users");
    need(plan(index, {src / "stdafx.h"}) == std::vector<std::string>{"pch", "a", "b"}, "The PCH header was not a PCH input");
    need(plan(index, {inc / "deep.h"}) == std::vector<std::string>{"b"}, "An /I header did not select its unit");
    // c's "x.h" is tried beside c.cpp first; creating it there changes c.
    need(plan(index, {src / "x.h"}) == std::vector<std::string>{"c"}, "A shadowing path did not select its unit");
    need(plan(index, {inc / "absent.h"}) == std::vector<std::string>{"c"}, "A missing include's search path was not watched");
    // A file named only inside a block comment is still a candidate.
    write(src / "commented.h", "\n");
    const auto again = build::index_source_watch({unit("a", src / "a.cpp", {"/c"})});
    need(plan(again, {src / "commented.h"}) == std::vector<std::string>{"a"}, "A commented-out include was not kept");
    const auto unmatched = build::plan_source_changes(index, {root / "other" / "new.H"});
    need(unmatched.unmatched.size() == 1 && unmatched.units == std::vector<std::string>{"m"} &&
             unmatched.uncertain == std::vector<std::string>{"m"},
         "An unmatched header did not rebuild the incomplete unit as uncertain");
    // A build writing its object beside the source must not rebuild it again.
    const auto output = build::plan_source_changes(index, {src / "m.obj", root / "notes.txt"});
    need(output.unmatched.size() == 2 && output.units.empty() && output.uncertain.empty(),
         "An unmatched non-source file selected an incomplete unit");
    need(build::plan_source_changes(index, {src / "a.h"}).uncertain.empty(), "A matched change was uncertain");
    // Users of a PCH with no known creator wait for a full build.
    const auto users = build::index_source_watch({unit("a", src / "a.cpp", {"/c", "/Yustdafx.h"}),
                                                  unit("c", src / "c.cpp", {"/c", I})});
    const auto waiting = build::plan_source_changes(users, {src / "common.h"});
    need(waiting.units.empty() && waiting.pch_waiting == std::vector<std::string>{"a"},
         "A PCH user was rebuilt without its creator");
    need(plan(users, {src / "a.h"}) == std::vector<std::string>{"a"}, "A non-PCH input of a PCH user was not rebuilt");
    bool watched = false;
    for (const auto& directory : index.directories) watched = watched || directory == inc;
    need(watched && index.directories.size() == 2, "The watched directories are not the input and shadow parents");
    std::stop_source stop;
    stop.request_stop();
    bool refused = false;
    try {
        (void)build::index_source_watch({unit("a", src / "a.cpp", {"/c"})}, stop.get_token());
    } catch (const std::runtime_error&) {
        refused = true;
    }
    need(refused, "A stop request was ignored");
}
} // namespace
int main()
{
    const auto root = fs::temp_directory_path() /
                      ("diffzilla-source-plan-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    int status = 0;
    try {
        search_options();
        tree(root);
        std::cout << "source change plan tests passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        status = 1;
    }
    std::error_code ignored;
    fs::remove_all(root, ignored);
    return status;
}
