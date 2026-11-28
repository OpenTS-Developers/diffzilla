#include "diffzilla/project.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string_view>
#include <utility>

namespace {

using Clock = std::chrono::steady_clock;

struct Measurement {
    std::string_view name;
    std::uint64_t bytes = 0;
    std::vector<double> milliseconds;
    std::string digest;
};

std::uint64_t number(const std::filesystem::path& value, std::uint64_t maximum)
{
    const auto text = value.string();
    std::uint64_t result = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), result);
    if (error != std::errc{} || end != text.data() + text.size() || result > maximum) {
        throw diffzilla::ValidationError("Invalid benchmark numeric argument");
    }
    return result;
}

template<class Operation>
Measurement measure(std::string_view name, std::uint64_t bytes, unsigned iterations, Operation operation)
{
    Measurement result{name, bytes, {}, {}};
    for (unsigned index = 0; index < iterations; ++index) {
        const auto started = Clock::now();
        const auto digest = operation();
        const auto finished = Clock::now();
        if (!result.digest.empty() && result.digest != digest) {
            throw diffzilla::ValidationError("Benchmark iterations produced different digests");
        }
        result.digest = digest;
        result.milliseconds.push_back(std::chrono::duration<double, std::milli>(finished - started).count());
    }
    return result;
}

std::string framed_files(const diffzilla::Project& project)
{
    std::string result;
    const auto length = [&](std::uint64_t value) {
        for (unsigned index = 0; index < 8; ++index) {
            result += static_cast<char>(value >> (index * 8));
        }
    };
    for (const auto& [name, data] : project.files) {
        length(name.size());
        result += name;
        length(data.size());
        result += data;
    }
    return result;
}

void print(const Measurement& result)
{
    std::cout << "{\"operation\":\"" << result.name << "\",\"bytes\":" << result.bytes
              << ",\"sha256\":\"" << result.digest << "\",\"samples_ms\":[";
    for (std::size_t index = 0; index < result.milliseconds.size(); ++index) {
        if (index) std::cout << ',';
        std::cout << result.milliseconds[index];
    }
    auto ordered = result.milliseconds;
    std::ranges::sort(ordered);
    const auto middle = ordered.size() / 2;
    const auto median = ordered.size() % 2 ? ordered[middle] : (ordered[middle - 1] + ordered[middle]) / 2;
    std::cout << "],\"median_ms\":" << median << "}\n" << std::flush;
}

int run(const std::vector<std::filesystem::path>& arguments)
{
    unsigned iterations = 3;
    std::uint64_t synthetic_size = 4 * 1024 * 1024;
    std::optional<std::filesystem::path> project_path, image_path;
    for (std::size_t index = 0; index < arguments.size(); index += 2) {
        const auto option = arguments[index].string();
        if (option == "--help") {
            std::cout << "Usage: diffzilla_benchmark [--iterations N] [--bytes N] [--project DIR] [--image FILE]\n";
            return 0;
        }
        if (index + 1 == arguments.size()) throw diffzilla::ValidationError("Missing benchmark argument");
        if (option == "--iterations") {
            iterations = static_cast<unsigned>(number(arguments[index + 1], 100));
            if (iterations == 0) throw diffzilla::ValidationError("Benchmark iterations must be positive");
        } else if (option == "--bytes") {
            synthetic_size = number(arguments[index + 1], 256 * 1024 * 1024);
        } else if (option == "--project") {
            project_path = arguments[index + 1];
        } else if (option == "--image") {
            image_path = arguments[index + 1];
        } else throw diffzilla::ValidationError("Unknown benchmark argument");
    }
    std::cout << std::fixed << std::setprecision(3);
    std::vector<std::byte> synthetic(static_cast<std::size_t>(synthetic_size));
    for (std::size_t index = 0; index < synthetic.size(); ++index) {
        synthetic[index] = static_cast<std::byte>(index % 251);
    }
    print(measure("synthetic_sha256", synthetic.size(), iterations, [&] { return diffzilla::sha256(synthetic); }));

    if (project_path) {
        std::optional<diffzilla::Project> loaded;
        auto timing = Measurement{"project_load", 0, {}, {}};
        for (unsigned index = 0; index < iterations; ++index) {
            const auto started = Clock::now();
            auto project = diffzilla::load_project(*project_path);
            const auto finished = Clock::now();
            if (!timing.digest.empty() && timing.digest != project.digest) {
                throw diffzilla::ValidationError("Project changed between benchmark iterations");
            }
            timing.digest = project.digest;
            timing.milliseconds.push_back(std::chrono::duration<double, std::milli>(finished - started).count());
            loaded = std::move(project);
        }
        const auto framed = framed_files(*loaded);
        timing.bytes = framed.size();
        print(timing);
        const auto hashing = measure("project_framed_sha256", framed.size(), iterations,
                                     [&] { return diffzilla::sha256(framed); });
        if (hashing.digest != loaded->digest) throw diffzilla::ValidationError("Benchmark framing differs from project digest");
        print(hashing);
        std::cout << "{\"project_counts\":{\"files\":" << loaded->files.size()
                  << ",\"modules\":" << loaded->modules.size() << ",\"contributions\":" << loaded->contributions.size()
                  << ",\"symbols\":" << loaded->symbols.size() << ",\"relocations\":" << loaded->references.size()
                  << "}}\n" << std::flush;
    }
    if (image_path) {
        const auto bytes = diffzilla::read_binary(*image_path);
        print(measure("image_sha256", bytes.size(), iterations, [&] { return diffzilla::sha256(bytes); }));
        print(measure("image_load", bytes.size(), iterations, [&] { return diffzilla::load_pe(*image_path).sha256(); }));
    }
    return 0;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try {
        return run({argv + 1, argv + argc});
    } catch (const std::exception& error) {
        std::cerr << "Benchmark failed: " << error.what() << '\n';
        return 1;
    }
}
