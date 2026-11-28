// Prepared metadata reads and separately accounted Listing construction.
#include "diffzilla/listing.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <tuple>
using namespace diffzilla;
int main(int argc, char** argv)
{
    try {
        const auto population = argc > 1 ? std::stoul(argv[1]) : 100000;
        const auto iterations = argc > 2 ? std::stoul(argv[2]) : 9;
        if (!population || population > 1000000 || !iterations || iterations > 1000)
            throw std::runtime_error("use population 1..1000000 and iterations 1..1000");
        const std::string distribution = argc > 3 ? argv[3] : "mixed";
        if (distribution != "mixed" && distribution != "frontier" && distribution != "equal-end" && distribution != "unique")
            throw std::runtime_error("distribution must be mixed, frontier, equal-end or unique");
        Project project; project.id = "first-owner-benchmark"; project.name = "First owner benchmark";
        project.image = {"image", "metadata-only", std::string(64, 'a'), 0x400000, 0x4000};
        project.sections = {{"section", ".all", Rva{0}, std::uint64_t{1} << 32}};
        project.modules = {{"module", "Module", "module.obj", "modules/module.toml"}};
        for (std::size_t i = 0; i < population; ++i) {
            const auto digits = std::to_string(i + 1);
            const auto id = distribution == "frontier" ? "owner-" + std::string(8 - digits.size(), '0') + digits
                                                        : "owner-" + std::to_string(population - i);
            const auto start = distribution == "unique" ? 1000 + i * 2 : 1000;
            const auto size = distribution == "frontier" ? i + 1 : distribution == "unique" ? 1
                            : distribution == "equal-end" ? 100 : i % 3 ? 100 : 1;
            project.contributions.push_back({id, "module", "section", Rva{static_cast<std::uint32_t>(start)}, size, SectionKind::Data});
        }
        const Contribution* expected = nullptr;
        for (const auto& value : project.contributions)
            if (value.rva.value <= 1050 && std::uint64_t{1050 - value.rva.value} < value.size
                && (!expected || std::tie(value.rva.value, value.id) < std::tie(expected->rva.value, expected->id))) expected = &value;
        if (!expected) throw std::runtime_error("fixture has no selected owner");
        validate_structure(project);
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        benchmark::begin_allocations();
#endif
        const auto prepare = std::chrono::steady_clock::now();
        auto listing = std::make_unique<Listing>(project);
        const auto prepared_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - prepare).count();
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        const auto allocations = benchmark::end_allocations();
        std::cout << "{\"operation\":\"preparation_allocations\",\"population\":" << population
                  << ",\"requested_bytes\":" << allocations.requested_bytes << ",\"calls\":" << allocations.calls << "}\n";
#endif
        std::cout << "{\"operation\":\"listing_preparation\",\"population\":" << population << ",\"ms\":" << prepared_ms << "}\n";
        for (std::size_t i = 0; i < iterations; ++i) {
            const auto start = std::chrono::steady_clock::now();
            {
#ifdef DIFFZILLA_LEGACY_FIRST_OWNER_BENCHMARK
                const auto page = listing->contribution_page(listing->query_owners(Rva{1050}), 0, 1);
                if (page.entries.size() != 1 || page.entries.front().id != expected->id)
#else
                const auto owner = listing->first_contribution_at(Rva{1050});
                if (!owner || owner->id != expected->id)
#endif
                    throw std::runtime_error("ordered first owner changed");
            }
            const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
            std::cout << "{\"operation\":\"first_owner\",\"population\":" << population << ",\"iteration\":" << i << ",\"ms\":" << ms << "}\n";
        }
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
