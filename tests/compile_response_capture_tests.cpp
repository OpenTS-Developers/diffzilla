#include "../src/compile_response_capture.hpp"
#include "../src/process_environment.hpp"
#include "json.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::build;
namespace fs = std::filesystem;
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
template <class F> void refuses(F run)
{
    try {
        run();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid response graph was admitted");
}
struct Work {
    fs::path path;
    Work()
    {
        path = fs::temp_directory_path() /
               ("diffzilla-response-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(path), "Cannot create response test directory");
    }
    ~Work()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};
void put(const fs::path& path, std::string_view bytes)
{
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    need(bool(out), "Cannot write synthetic response file");
}
CommandProposal command(const fs::path& self, const fs::path& work, std::vector<fs::path> args,
                        std::vector<detail::ProcessEnvironmentVariable> variables = {})
{
    CommandSpecification source;
    source.project_root = work;
    source.process.executable = self;
    source.process.working_directory = work;
    source.process.environment.inherit = false;
    source.process.environment.variables = std::move(variables);
    source.process.arguments = std::move(args);
    return propose_command(std::move(source));
}
std::vector<std::string> values(const ResponseCapture& capture)
{
    std::vector<std::string> result;
    for (const auto& option : capture.options())
        result.push_back(option.value);
    return result;
}
fs::path utf8_path(const std::string& text)
{
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}
std::string hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (unsigned char c : bytes) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}
void capture_driver(const fs::path& self, const fs::path& request_path)
{
    std::ifstream stream(request_path, std::ios::binary | std::ios::ate);
    need(bool(stream), "Cannot open response driver request");
    const auto size = stream.tellg();
    need(size >= 0 && size <= 1024 * 1024, "Response driver request exceeds budget");
    std::string raw(static_cast<std::size_t>(size), '\0');
    stream.seekg(0);
    need(bool(stream.read(raw.data(), static_cast<std::streamsize>(raw.size()))), "Incomplete driver request");
    const auto request = nlohmann::json::parse(raw);
    std::vector<fs::path> args;
    for (const auto& value : request.at("argv"))
        args.push_back(utf8_path(value.get<std::string>()));
    std::vector<detail::ProcessEnvironmentVariable> env;
    for (const auto& [key, value] : request.at("environment").items()) {
        if (value.is_null())
            continue;
        env.push_back({utf8_path(key).native(), utf8_path(value.get<std::string>()).native()});
    }
    const auto profile = request.at("profile").get<std::string>();
    need(profile == "msvc5" || profile == "msvc6", "Unsupported response driver profile");
    const auto program = request.contains("program") ? utf8_path(request.at("program").get<std::string>()) : self;
    const auto source =
        command(program, utf8_path(request.at("cwd").get<std::string>()), std::move(args), std::move(env));
    const auto captured = capture_legacy_msvc_responses(source, profile == "msvc5" ? LegacyResponseProfile::Vc5
                                                                                   : LegacyResponseProfile::Vc6);
    auto options = nlohmann::json::array(), files = nlohmann::json::array();
    for (const auto& option : captured.options())
        options.push_back({{"hex", hex(option.value)}, {"origin", static_cast<unsigned>(option.source.origin)}});
    for (const auto& file : captured.files())
        files.push_back({{"hex", hex(file.bytes)}, {"sha256", file.sha256}});
    auto result = nlohmann::json{{"options", options},
                                 {"files", files},
                                 {"fingerprint", captured.fingerprint()},
                                 {"occurrence_count", captured.occurrences().size()}};
    std::cout << result.dump() << '\n';
}
void run(const fs::path& self)
{
    Work work;
    const auto root = work.path;
    const auto profile = LegacyResponseProfile::Vc6;
    put(root / "prefix.rsp", "/DPREFIX=1");
    put(root / "outer.rsp", "/DROOT=11 @child.rsp @child.rsp");
    put(root / "child.rsp", "/DCHILD=2");
    put(root / "post.rsp", "/DPOST=9");
    auto source = command(self, root, {"@outer.rsp", "/DTEXT=\"two words\""},
                          {{fs::path("cl").native(), fs::path("@prefix.rsp").native()},
                           {fs::path("_cl_").native(), fs::path("@post.rsp").native()}});
#ifdef _WIN32
    if (GetACP() != 1251) {
        refuses([&] { (void)capture_legacy_msvc_responses(source, profile); });
        std::cout << "ACP 1251 response adapter unavailable: refusal verified\n";
        return;
    }
    const auto graph = capture_legacy_msvc_responses(source, profile);
    const std::vector<std::string> expected{"/DPREFIX=1",           "/DROOT=11", "/DCHILD=2", "/DCHILD=2",
                                            "/DTEXT=\"two words\"", "/DPOST=9"};
    need(values(graph) == expected && graph.files().size() == 4 && graph.occurrences().size() == 5,
         "Response sources or repeated occurrences changed");
    need(graph.source().fingerprint() == source.fingerprint() && graph.codepage() == 1251 && graph.profile() == profile,
         "Response graph lost its source context");
    need(graph.occurrences()[0].source.origin == OptionOrigin::PrefixEnvironment &&
             graph.occurrences()[1].source.origin == OptionOrigin::CommandLine &&
             graph.occurrences()[2].source.origin == OptionOrigin::ResponseFile &&
             graph.occurrences()[2].source.index == 1 && graph.occurrences()[2].file == graph.occurrences()[3].file &&
             graph.occurrences()[4].source.origin == OptionOrigin::SuffixEnvironment &&
             graph.options()[2].source.index == 2 && graph.options()[3].source.index == 3,
         "Response expansion provenance lost occurrence identity");
    need(capture_legacy_msvc_responses(source, profile).fingerprint() == graph.fingerprint(),
         "Unchanged capture was not deterministic");
    const auto copy = graph;
    std::string altered = "/DCHILD=2";
    altered.push_back(0);
    altered += " ignored-input";
    put(root / "child.rsp", altered);
    const auto changed = capture_legacy_msvc_responses(source, profile);
    need(values(changed) == expected && changed.fingerprint() != graph.fingerprint() &&
             copy.files()[2].bytes == "/DCHILD=2",
         "Ignored bytes were omitted from identity or prior capture changed");
    put(root / "child.rsp", "/DCHILD=2");
    // Snapshot plus override is the chosen complete effective environment.
    CommandSpecification frozen_spec = source.specification();
    detail::ProcessEnvironment frozen;
    need(!detail::freeze_process_environment(frozen_spec.process.environment, frozen),
         "Cannot freeze test environment");
    frozen.variables = {{fs::path("CL").native(), fs::path("/DFROZEN=3").native()}};
    frozen_spec.process.environment = std::move(frozen);
    const auto frozen_graph = capture_legacy_msvc_responses(propose_command(frozen_spec), profile);
    need(values(frozen_graph).front() == "/DFROZEN=3" && values(frozen_graph).back() == "/DPOST=9",
         "Snapshot overrides were ignored");
    auto inherited = source.specification();
    inherited.process.environment.inherit = true;
    refuses([&] { (void)capture_legacy_msvc_responses(propose_command(inherited), profile); });
    auto no_cwd = source.specification();
    no_cwd.process.working_directory.reset();
    refuses([&] { (void)capture_legacy_msvc_responses(propose_command(no_cwd), profile); });
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 65001); });
    refuses([&] { (void)capture_legacy_msvc_responses(source, static_cast<LegacyResponseProfile>(255)); });
    auto limits = ResponseCaptureLimits{};
    limits.files = 3;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.occurrences = 4;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.options = 5;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.depth = 1;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.file_bytes = 3;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.input_bytes = 20;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    limits.retained_bytes = 1;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    limits = {};
    ++limits.depth;
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile, 1251, limits); });
    for (const auto& bad :
         std::vector<fs::path>{"@missing.rsp", "@\"outer.rsp\"", "@NUL", "@outer.rsp:stream", "@C:outer.rsp", "@"})
        refuses([&] { (void)capture_legacy_msvc_responses(command(self, root, {bad}), profile); });
    put(root / "cycle.rsp", "@cycle.rsp");
    refuses([&] { (void)capture_legacy_msvc_responses(command(self, root, {"@cycle.rsp"}), profile); });
    fs::create_hard_link(root / "cycle.rsp", root / "cycle-alias.rsp");
    put(root / "cycle.rsp", "@cycle-alias.rsp");
    refuses([&] { (void)capture_legacy_msvc_responses(command(self, root, {"@cycle.rsp"}), profile); });
    // DOS dot normalization chooses root/child, not actual/child.
    fs::create_directories(root / "actual/deep");
    put(root / "actual/child.rsp", "/DWRONG=112");
    std::error_code link_error;
    fs::create_directory_symlink(root / "actual/deep", root / "input-link", link_error);
    if (!link_error) {
        need(values(capture_legacy_msvc_responses(command(self, root, {"@input-link/../child.rsp"}), profile)) ==
                 std::vector<std::string>{"/DCHILD=2"},
             "Response path followed links before DOS normalization");
    } else
        std::cout << "Directory link control unavailable on this host\n";
    put(root / "sub/outer.rsp", "@child.rsp");
    put(root / "sub/child.rsp", "/DWRONG=82");
    need(values(capture_legacy_msvc_responses(command(self, root, {"@sub/outer.rsp"}), profile)) ==
             std::vector<std::string>{"/DCHILD=2"},
         "Nested response was resolved relative to its containing file");
    auto mutable_source = source;
    const auto replacement = command(self, root, {"/DREPLACEMENT=1"});
    bool write_refused = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        mutable_source = replacement;
        if (progress.phase == "compile-response-capture" && progress.completed == 1) {
            std::ofstream out(root / "prefix.rsp", std::ios::binary | std::ios::trunc);
            write_refused = !out;
        }
    };
    const auto sealed = capture_legacy_msvc_responses(mutable_source, profile, 1251, {}, &control);
    need(write_refused && values(sealed) == expected && sealed.source().fingerprint() == source.fingerprint(),
         "Callback changed retained source or ordinary write lease was missing");
    put(root / "prefix.rsp", "/DPREFIX=1"); // All leases have closed.
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "compile-response-capture" && progress.completed == 1)
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)capture_legacy_msvc_responses(source, profile, 1251, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancellation did not abort graph capture");
    put(root / "prefix.rsp", "/DPREFIX=1");
    fs::remove(root / "child.rsp");
    need(copy.files()[2].bytes == "/DCHILD=2" && values(copy) == expected,
         "Deleted temporary response invalidated captured bytes");
#else
    refuses([&] { (void)capture_legacy_msvc_responses(source, profile); });
    std::cout << "Windows response adapter unavailable: refusal verified\n";
#endif
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
        if (argc == 3 && fs::path(argv[1]) == "--capture") {
            capture_driver(fs::absolute(fs::path(argv[0])), fs::path(argv[2]));
            return 0;
        }
        need(argc == 1, "Unexpected response capture test argument");
        run(fs::absolute(fs::path(argv[0])));
        std::cout << "compile_response_capture_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
