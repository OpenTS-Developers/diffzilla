// In-memory contribution inspection workload; no executable bytes are run.
#include "diffzilla/query.hpp"
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace diffzilla;
int main(int argc, char** argv)
{
    try {
        const auto population = argc > 1 ? std::stoul(argv[1]) : 100000;
        const auto iterations = argc > 2 ? std::stoul(argv[2]) : 9;
        const std::string mode = argc > 3 ? argv[3] : "present";
        if (!population || population > 1000000 || !iterations || iterations > 1000
            || (mode != "present" && mode != "missing" && mode != "markers"))
            throw std::runtime_error("use population 1..1000000, iterations 1..1000, mode present|missing|markers");
        Project project;
        project.id = "contribution-benchmark"; project.name = "Contribution benchmark";
        project.image = {"image", "metadata-only", std::string(64, 'a'), 0x400000, 0x400000};
        project.sections = {{"section", ".all", Rva{0}, std::uint64_t{1} << 32}};
        project.modules = {{"module", "Module", "module.obj", "modules/module.toml"}};
        project.contributions.reserve(population + 2);
        project.contributions.push_back({"owner", "module", "section", Rva{0x1000}, 1, SectionKind::Data});
        for (std::size_t i = 0; i < population; ++i)
            project.contributions.push_back({"unrelated-" + std::to_string(i), "module", "section",
                Rva{mode == "markers" ? 0x1001u : static_cast<std::uint32_t>(0x3000 + i * 2)},
                mode == "markers" ? 0u : 1u, SectionKind::Data});
        if (mode != "missing") project.contributions.push_back({"neighbor", "module", "section", Rva{0x1001}, 1, SectionKind::Data});
        validate_structure(project);
        Listing listing(project);
        for (std::size_t i = 0; i < iterations; ++i) {
            const auto start = std::chrono::steady_clock::now();
            {
                const auto result = inspect_project_contribution(project, listing, "owner");
                if (result.facts.end != 0x1001 || result.facts.symbol_count || result.facts.overlapping_contribution_count
                    || (mode == "missing" ? result.next.has_value() || result.mergeable
                        : !result.next || result.next->id != "neighbor" || !result.mergeable))
                    throw std::runtime_error("contribution inspection changed");
            }
            const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
            std::cout << "{\"operation\":\"contribution_inspection\",\"population\":" << population
                      << ",\"mode\":\"" << mode << "\",\"iteration\":" << i << ",\"ms\":" << ms << "}\n";
        }
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
