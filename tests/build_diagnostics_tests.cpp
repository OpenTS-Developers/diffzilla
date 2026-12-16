#include "../src/build_diagnostics.hpp"
#include "diffzilla/task.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#ifndef _WIN32
#include <sys/stat.h>
#endif
using namespace diffzilla::build;
namespace fs = std::filesystem;
void need(bool ok, const char* message)
{
    if (!ok)
        throw std::runtime_error(message);
}
template <class F> void refuses(F fn)
{
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Expected source path/input refusal");
}
int main()
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-diagnostics-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Clean {
        fs::path path;
        ~Clean()
        {
            std::error_code ec;
            if (path.is_absolute() && path.parent_path() == fs::temp_directory_path() &&
                path.filename().string().starts_with("diffzilla-diagnostics-"))
                fs::remove_all(path, ec);
        }
    } clean{root};
    try {
        const auto d = parse_msvc_diagnostic("C:\\src\\unit (copy).cpp(42,7) : fatal error C1001: <plain> message");
        need(d && d->severity == DiagnosticSeverity::Error && d->origin == "C:\\src\\unit (copy).cpp" &&
                 d->line == 42u && d->column == 7u && d->code == "C1001" && d->message == "<plain> message",
             "Source diagnostic lost fields");
        need(parse_msvc_diagnostic("\"path with spaces.cpp\"(2): warning C4244: conversion")->origin ==
                 "path with spaces.cpp",
             "Quoted path");
        need(parse_msvc_diagnostic("LINK : fatal error LNK1120: unresolved")->line == std::nullopt,
             "Linker diagnostic acquired a line");
        need(parse_msvc_diagnostic("cl : Command line warning D9002: ignored")->code == "D9002",
             "Compiler warning missing");
        need(parse_msvc_diagnostic("x.cpp(1): note: see declaration")->severity == DiagnosticSeverity::Note,
             "Note missing");
        need(parse_msvc_diagnostic("x.cpp(1): note: see declaration")->message == "see declaration",
             "Note delimiter leaked into its message");
        for (const auto text :
             {"build succeeded", "x(0): error C1: bad", "x(1,0): warning C2: bad", "x(4294967295): error C1: bad",
              "x(1,2,3): error C1: bad", "x(1): error XYZ: bad", "x(1): error C12oops: bad",
              "x(1): error C1 missing colon", "x(1): error C1: bad\x1b"}) {
            need(!parse_msvc_diagnostic(text), "Malformed line acquired a diagnostic");
        }
        need(!parse_msvc_diagnostic(std::string(16385, ':')), "Overlong line accepted");
        // The fallback for output with no MSVC error: the word "error", not a count or part of an option.
        for (const auto text : {"make: *** [all] Error 2", "Error: cannot open input", "x.c:3:5: error: expected ';'",
                                "ld: fatal error: no input files", "Error : cannot open x",
                                "C:\\msbuild.targets(5,5): error MSB3073: The command exited with code 2."})
            need(looks_like_error_line(text), "Error line not found");
        for (const auto text : {"cl /c /errorReport:queue x.cpp", "    0 Error(s)", "1 error generated.", "-Werror",
                                "3 errors", "build succeeded", "terrorism.cpp", "Compiling error.cpp", "errors.h",
                                "Compiling D:\\src\\errors\\x.cpp", "Compiling D:\\src\\error\\x.cpp", "src/error x.cpp",
                                "no errors", "There was no error: done", "Build failed with errors",
                                "Compiling error handling.cpp", "later error", "error 2 times"})
            need(!looks_like_error_line(text), "A line that is no error was taken for one");
        // MSBuild -m puts the node number in front of each line.
        for (const auto text : {"1>D:\\p\\unit.cpp(10): error C2065: 'count': undeclared identifier",
                                "12>D:\\p\\unit.cpp(10): error C2065: 'count': undeclared identifier"}) {
            const auto msbuild = parse_msvc_diagnostic(text);
            need(msbuild && msbuild->origin == "D:\\p\\unit.cpp" && msbuild->line == 10u && msbuild->code == "C2065",
                 "MSBuild's node number was taken into the file name");
        }
        need(parse_msvc_diagnostic("1>LINK : fatal error LNK1120: 1 unresolved externals")->origin == "LINK",
             "MSBuild's node number stayed on a linker line");
        need(without_node_number(" 12>unit.cpp(1): error C1: x") == "unit.cpp(1): error C1: x" &&
                 without_node_number("unit.cpp(1): error C1: x") == "unit.cpp(1): error C1: x",
             "Node number not removed, or text without one changed");
        // The linker gives a library member in parentheses; it is not a line number.
        const auto member = parse_msvc_diagnostic(
            "game.lib(audio.obj) : error LNK2019: unresolved external symbol _Play referenced in function _Start");
        need(member && member->origin == "game.lib(audio.obj)" && !member->line && member->code == "LNK2019",
             "A library member was read as a line number");
        check_source_path(fs::temp_directory_path() / "unit.cpp");
        refuses([] { check_source_path(fs::temp_directory_path() / "unit.exe"); });
        refuses([] { check_source_path("unit.cpp"); });
        need(fs::create_directory(root), "Fixture already exists");
        fs::create_directory(root / "src");
        const auto p = diagnostic_source_path(root, "src/../unit.cpp");
#ifdef _WIN32
        need(p == root / "unit.cpp", "Path did not use captured cwd and lexical parents");
#else
        need(p == root / "src" / ".." / "unit.cpp", "POSIX path erased link-sensitive parent traversal");
#endif
        for (const auto text : {"https://example/x.cpp", "unit.exe", "", "unit.cpp\nrun"})
            refuses([&] { diagnostic_source_path(root, text); });
#ifdef _WIN32
        for (const auto text : {"C:unit.cpp", "\\unit.cpp", "\\\\.\\pipe\\unit.cpp", "unit.cpp:extra", "CON.foo.cpp",
                                "COM1.cpp", "dir\\LPT2.cpp", "trailing.\\unit.cpp"}) {
            refuses([&] { diagnostic_source_path(root, text); });
        }
#endif
        {
            std::ofstream out(p, std::ios::binary);
            out << "first\nsecond\n";
        }
        need(read_diagnostic_source(p) == "first\nsecond\n", "Source bytes differ");
        const std::string unicode = "\xD0\xBA\xD0\xBE\xD0\xB4_\xE6\x96\x87.cpp";
        const auto utf_path = diagnostic_source_path(root, unicode);
        {
            std::ofstream out(utf_path, std::ios::binary);
            out << "unicode path";
        }
        need(read_diagnostic_source(utf_path) == "unicode path", "UTF-8 source path lost identity");
#ifndef _WIN32
        fs::create_directories(root / "actual" / "nested");
        fs::create_directory_symlink(root / "actual" / "nested", root / "alias");
        {
            std::ofstream out(root / "actual" / "sibling.cpp");
            out << "real";
        }
        {
            std::ofstream out(root / "sibling.cpp");
            out << "decoy";
        }
        need(read_diagnostic_source(diagnostic_source_path(root, "alias/../sibling.cpp")) == "real",
             "POSIX parent traversal selected a decoy source");
#endif

        refuses([&] { read_diagnostic_source(root / "missing.cpp"); });
        fs::create_directory(root / "directory.cpp");
        refuses([&] { read_diagnostic_source(root / "directory.cpp"); });
        {
            std::ofstream out(root / "large.cpp", std::ios::binary);
            out.seekp(2 * 1024 * 1024);
            out << 'x';
        }
        refuses([&] { read_diagnostic_source(root / "large.cpp"); });
#ifndef _WIN32
        need(::mkfifo((root / "pipe.cpp").c_str(), 0600) == 0, "Cannot create FIFO control");
        refuses([&] { read_diagnostic_source(root / "pipe.cpp"); });
#endif
        std::stop_source stop;
        stop.request_stop();
        try {
            read_diagnostic_source(p, stop.get_token());
            throw std::runtime_error("Pre-cancelled preview read");
        } catch (const diffzilla::TaskCancelled&) {
        }
        std::cout << "Compiler diagnostics and bounded source navigation passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
