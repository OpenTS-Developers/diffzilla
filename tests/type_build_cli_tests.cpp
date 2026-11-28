#include "../src/build_gate.hpp"
#include "../src/output_reads.hpp"
#include "../src/type_build_cli.hpp"
#include "diffzilla/coff.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace diffzilla;
namespace fs = std::filesystem;
namespace
{
void need(bool v, const char* why)
{
    if (!v)
        throw std::runtime_error(why);
}
void put(const fs::path& p, std::string_view bytes)
{
    std::ofstream f(p, std::ios::binary);
    f << bytes;
    f.flush();
    need(bool(f), "Cannot write type-build fixture");
}
std::string read(const fs::path& p)
{
    std::ifstream f(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), {}};
}
// The object reads the read counter sees during one step, by file name.
std::mutex observed_lock;
std::vector<std::string> observed;
void observe(detail::OutputRead kind, const fs::path& path)
{
    const std::lock_guard lock(observed_lock);
    observed.push_back((kind == detail::OutputRead::Object ? "object " : "other ") + path.filename().string());
}
template <class F> std::vector<std::string> reads_of(F step)
{
    {
        const std::lock_guard lock(observed_lock);
        observed.clear();
    }
    detail::set_output_read_observer(&observe);
    try {
        step();
    } catch (...) {
        detail::set_output_read_observer(nullptr);
        throw;
    }
    detail::set_output_read_observer(nullptr);
    const std::lock_guard lock(observed_lock);
    return observed;
}
struct Work {
    fs::path root = fs::temp_directory_path() /
                    ("diffzilla-type-build-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Work() { need(root.is_absolute() && fs::create_directory(root), "Cannot create type-build fixture"); }
    ~Work()
    {
        std::error_code e;
        fs::remove_all(root, e);
    }
};
#ifdef _WIN32
// Stand-in compiler: writes an ordinary COFF object, without debug types, to /Fo.
// With /E it names the files it "opened", as VC5/VC6 #line directives do.
int compiler(int argc, wchar_t** argv)
{
    for (int i = 1; i < argc; ++i)
        if (std::wstring_view(argv[i]) == L"/E") {
            std::cout << "#line 1 \"unit.cpp\"\n#line 1 \"inc\\\\head.h\"\nint data;\n";
            return 0;
        }
    Section text{"text", ".text", Rva{0x1000}, 16, SectionKind::Code, InitializedData{{std::byte{0xc3}}}};
    std::vector<Symbol> symbols{
        {"function", "_unit_function", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 1}};
    const auto bytes = emit_coff(ExportPlan({text}, symbols, {})).bytes;
    for (int i = 1; i < argc; ++i)
        if (const std::wstring a = argv[i]; a.starts_with(L"/Fo"))
            put(fs::path(a.substr(3)), std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    return 0;
}
int cli(const fs::path& database, std::map<std::string, std::string> options, std::string& text)
{
    std::ostringstream out, err;
    const auto code = detail::run_type_build_cli(database.string(), options, out, err);
    text = out.str() + err.str();
    return code;
}
void checks(const fs::path& self)
{
    Work work;
    const auto root = work.root, out = root / "types", coord = root / "coord";
    put(root / "unit.cpp", "#include \"head.h\"\n");
    fs::create_directory(root / "inc");
    put(root / "inc" / "head.h", "int data;\n");
    // The compiler's directory is part of the evidence, so the stand-in gets its own.
    fs::create_directory(root / "bin");
    const auto stand_in = root / "bin" / "cl.exe";
    fs::copy_file(self, stand_in);
    const nlohmann::json database = nlohmann::json::array({{{"directory", root.string()},
                                                            {"file", "unit.cpp"},
                                                            {"arguments", {stand_in.string(), "/c", "/Zi", "/Iinc", "unit.cpp"}}}});
    put(root / "compile_commands.json", database.dump());
    const auto db = root / "compile_commands.json";
    const std::map<std::string, std::string> base{{"--profile", "msvc6"},
                                                  {"--out", out.string()},
                                                  {"--file", (root / "unit.cpp").string()},
                                                  {"--coordination", coord.string()}};
    std::string text;
    // Review only: the command and its fingerprint, and nothing runs.
    need(cli(db, base, text) == 4 && text.find("Nothing ran") != std::string::npos && !fs::exists(out) &&
             !fs::exists(root / "unit.obj"),
         "Review ran the type build");
    const auto at = text.find("--approve ");
    need(at != std::string::npos, "Review printed no fingerprint");
    const auto fingerprint = text.substr(at + 10, 64);
    auto approved = base;
    approved["--approve"] = std::string(64, '0');
    need(cli(db, approved, text) == 1 && !fs::exists(out), "A wrong fingerprint ran the type build");
    approved["--approve"] = fingerprint;
    {
        fs::create_directories(coord);
        auto real = build::try_acquire_build_gate(coord, build::BuildGateMode::RealBuild);
        need(real.has_value(), "Cannot hold a real-build reservation");
        need(cli(db, approved, text) == 1, "A type build ran during a real build");
    }
    {
        std::ofstream writer(stand_in, std::ios::binary | std::ios::app);
        need(bool(writer), "Cannot hold the test compiler open for writing");
        need(cli(db, approved, text) == 1 && text.find("The program is in use by another process. Close it and build again.") != std::string::npos &&
                 text.find("Open Configure") == std::string::npos && text.find("Nothing was published") != std::string::npos,
             text.c_str());
    }
    need(cli(db, approved, text) == 0 && text.find("Published type object") != std::string::npos, text.c_str());
    need(!fs::exists(root / "unit.obj"), "The type build wrote the real object");
    fs::path object, receipt;
    for (const auto& entry : fs::directory_iterator(out)) {
        if (entry.path().extension() == ".obj")
            object = entry.path();
        if (entry.path().string().ends_with(".types.json"))
            receipt = entry.path();
    }
    need(!object.empty() && !receipt.empty(), "No type object or receipt was published");
    const auto facts = nlohmann::json::parse(read(receipt));
    need(facts["use"] == "hint" && facts["current"] == true && facts["dependency_coverage"] == "observed" &&
             facts["command_fingerprint"] == fingerprint && facts["listed_inputs"].size() >= 3,
         "The receipt does not record observed dependencies");
    need(facts["dependencies"]["files"].size() == 2 && !facts["dependencies"]["compiler"].empty(),
         "The receipt lacks the opened files or the compiler files");
    bool absent_candidate = false;
    for (const auto& candidate : facts["dependencies"]["candidates"])
        absent_candidate |= candidate["exists"] == false &&
                            fs::path(candidate["path"].get<std::string>()) == (root / "head.h").lexically_normal();
    need(absent_candidate, "The absent earlier include candidate was not recorded");
    // The read counter sees the capture of the new object and the check that the published one is unchanged.
    int repeated = -1;
    const auto repeat_reads = reads_of([&] { repeated = cli(db, approved, text); });
    need(repeated == 0 && text.find("unchanged") != std::string::npos, "A repeated build republished");
    need(repeat_reads == std::vector<std::string>{"object types.obj", "object " + object.filename().string()},
         "A repeated type build did not count its object reads");
    // The hint reader checks the receipt and never invents a type.
    std::string note;
    need(reads_of([&] { (void)detail::type_object_hint(object, "_unit_function", note); }) ==
             std::vector<std::string>{"object " + object.filename().string()},
         "Reading a type object for a hint was not counted once");
    const auto hint = detail::type_object_hint(object, "_unit_function", note);
    need(hint["type"].is_null() && hint["use"] == "hint" && hint["current"] == true &&
             note.find("no CodeView type") != std::string::npos,
         "A type object without debug types produced a type hint");
    // A file appearing earlier in the include search, or a changed header, makes it stale.
    put(root / "head.h", "int other;\n");
    auto stale = detail::type_object_hint(object, "_unit_function", note);
    need(stale["current"] == false && stale["changes"].dump().find("new include candidate") != std::string::npos,
         "A new earlier include candidate left the types current");
    fs::remove(root / "head.h");
    need(detail::type_object_hint(object, "_unit_function", note)["current"] == true, "Removing it did not restore");
    put(root / "inc" / "head.h", "int changed;\n");
    stale = detail::type_object_hint(object, "_unit_function", note);
    need(stale["current"] == false && stale["changes"].dump().find("changed input") != std::string::npos,
         "A changed header left the types current");
    auto tampered = facts;
    tampered["object"]["sha256"] = std::string(64, '0');
    fs::remove(receipt);
    put(receipt, tampered.dump());
    bool refused = false;
    try {
        detail::type_object_hint(object, "_unit_function", note);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "A type object that does not match its receipt was used");
}
#endif
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
#ifdef _WIN32
        if (argc >= 2 && fs::path(argv[1]) == "/c")
            return compiler(argc, argv);
        // --hint TYPE_OBJECT NAME: print what the hint reader takes from a published type object.
        if (argc == 4 && std::wstring_view(argv[1]) == L"--hint") {
            std::string note;
            const auto name = fs::path(argv[3]).string();
            std::cout << detail::type_object_hint(fs::path(argv[2]), name, note).dump(2) << '\n' << note << '\n';
            return 0;
        }
        if (GetACP() != 1251) {
            std::cout << "Windows ACP1251 type build unavailable\n";
            return 77;
        }
        checks(fs::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
        std::cout << "Windows type build unavailable\n";
        return 77;
#endif
        std::cout << "type-build: review, approval, exclusion, publication and hint reading checked\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
