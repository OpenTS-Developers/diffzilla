#include "build_version.hpp"
#include "service_rpc.hpp"

#include <charconv>
#include <cstdio>
#include <iostream>
#include <string_view>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

std::size_t number(std::string_view text, std::size_t minimum, std::size_t maximum)
{
    std::size_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()
        || value < minimum || value > maximum) throw std::invalid_argument("Numeric option is outside its allowed range");
    return value;
}

std::filesystem::path native_path(std::string_view text)
{
    if (text.empty() || text.find('\0') != std::string_view::npos) throw std::invalid_argument("Empty or invalid root path");
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

int service_main(const std::vector<std::string>& args)
{
    try {
        diffzilla::ServiceRoots roots;
        diffzilla::rpc::ServiceRpcOptions options;
        for (std::size_t i = 1; i < args.size(); ++i) {
            const auto& option = args[i];
            if (option == "--help") {
                std::cout << "Usage: diffzilla-service [OPTIONS]\n"
                             "  --project-root PATH   Allowed project root (repeatable)\n"
                             "  --image-root PATH     Allowed image root (repeatable)\n"
                             "  --output-root PATH    Allowed output root (repeatable)\n"
                             "  --import-root PATH    Allowed folder of names lists, or of executables with names (repeatable)\n"
                             "  --object-root PATH    Allowed objects folder (repeatable)\n"
                             "  --workers COUNT       Worker count, 1..16 (default 4)\n"
                             "  --job-workers COUNT   Job worker count (default 2)\n"
                             "  --job-queue COUNT     Queued job limit (default 32)\n"
                             "  --job-retained COUNT  Stored job limit (default 128)\n"
                             "  --job-result-rows N   Result row limit per job (default 65536)\n"
                             "  --job-result-bytes N  Result byte limit per job (default 16777216)\n"
                             "  --response-bytes SIZE Response limit, 1024..4194304 (default 4194304)\n"
                             "  --help                Show usage\n"
                             "  --version             Show version\n";
                return 0;
            }
            if (option == "--version") { std::cout << "diffzilla-service " << diffzilla::build_version() << '\n'; return 0; }
            if (option != "--project-root" && option != "--image-root" && option != "--output-root"
                && option != "--import-root" && option != "--object-root"
                && option != "--job-workers" && option != "--job-queue" && option != "--job-retained"
                && option != "--job-result-rows" && option != "--job-result-bytes"
                && option != "--workers" && option != "--response-bytes") throw std::invalid_argument("Unknown option: " + option);
            if (++i == args.size()) throw std::invalid_argument("Missing value for " + option);
            if (option == "--workers") options.workers = number(args[i], 1, 16);
            else if (option == "--response-bytes") options.response_bytes = number(args[i], 1024, 4 * 1024 * 1024);
            else if (option == "--job-workers") options.job_limits.workers = number(args[i], 1, 16);
            else if (option == "--job-queue") options.job_limits.queued = number(args[i], 1, 1024);
            else if (option == "--job-retained") options.job_limits.retained = number(args[i], 1, 4096);
            else if (option == "--job-result-rows") options.job_limits.result_rows = number(args[i], 1, 65536);
            else if (option == "--job-result-bytes") options.job_limits.result_bytes = number(args[i], 1024, 16 * 1024 * 1024);
            else if (option == "--project-root") roots.projects.push_back(native_path(args[i]));
            else if (option == "--image-root") roots.images.push_back(native_path(args[i]));
            else if (option == "--import-root") roots.imports.push_back(native_path(args[i]));
            else if (option == "--object-root") roots.objects.push_back(native_path(args[i]));
            else roots.outputs.push_back(native_path(args[i]));
        }
#ifdef _WIN32
        if (_setmode(_fileno(stdin), _O_BINARY) == -1 || _setmode(_fileno(stdout), _O_BINARY) == -1) {
            throw std::runtime_error("Cannot set binary stdio mode");
        }
#endif
        std::cin.tie(nullptr);
        diffzilla::MappingService service(std::move(roots));
        return diffzilla::rpc::run_stdio_service(service, std::cin, std::cout, options);
    } catch (const std::exception& failure) {
        std::cerr << "diffzilla-service: " << failure.what() << '\n';
        return 1;
    }
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
{
    try {
        std::vector<std::string> args;
        for (int i = 0; i < argc; ++i) {
            const auto utf8 = std::filesystem::path(argv[i]).u8string();
            args.emplace_back(utf8.begin(), utf8.end());
        }
        return service_main(args);
    } catch (const std::exception& failure) {
        std::cerr << "diffzilla-service: " << failure.what() << '\n';
        return 1;
    }
}
#else
int main(int argc, char** argv)
{
    return service_main(std::vector<std::string>(argv, argv + argc));
}
#endif
