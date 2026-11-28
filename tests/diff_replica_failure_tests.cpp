#include "../src/diff_replicas_json.hpp"
#include "allocation_counter.hpp"
#include "diff_replica_fixture.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run replica allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using namespace diffzilla::benchmark;
void require(bool good, const char* why)
{
    if (!good)
        throw std::runtime_error(why);
}
template <class Operation> void failures(const char* label, Operation operation, const nlohmann::json& expected)
{
    begin_allocations();
    auto baseline = operation();
    const auto count = end_allocations().calls;
    require(d::replica_discovery_json(baseline) == expected && count, "Missing discovery fault baseline");
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<d::ReplicaDiscovery> result;
        fail_allocation_after(n);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const bool triggered = end_allocation_failure();
        require(triggered, "Discovery fault position was not reached");
        if (!result || result->status == d::ReplicaSearchStatus::AllocationLimit) {
            if (result)
                require(result->candidates.empty() && !result->complete(), "Partial failed discovery was returned");
            ++refused;
        } else {
            require(d::replica_discovery_json(*result) == expected, "Fault changed a completed discovery");
            ++recovered;
        }
    }
    require(refused && d::replica_discovery_json(operation()) == expected, "Discovery retry changed evidence");
    std::cout << label << ": " << count << " positions; " << refused << " refused; " << recovered
              << " identical recoveries\n";
}
} // namespace
int main()
{
    try {
        const auto root =
            fs::temp_directory_path() /
            ("diffzilla-replica-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        struct Cleanup {
            fs::path path;
            ~Cleanup()
            {
                std::error_code e;
                fs::remove_all(path, e);
            }
        } cleanup{root};
        testing::DiffReplicaFixture fixture(root);
        const auto model = load_project_read_view(fixture.root);
        Listing listing(model, &fixture.image);
        const auto input = d::project_symbol_input(model, fixture.image, listing, "entry");
        const auto object = d::load_coff(fixture.object_path);
        d::ReplicaIndex native_index(model, fixture.image, &listing);
        const auto native = native_index.inspect(input);
        const auto expected = d::replica_discovery_json(d::bind_replica_declarations(native, object));
        const auto digest = model.digest(), image_hash = fixture.image.sha256(), object_hash = object.sha256();
        failures(
            "fresh replica discovery",
            [&] {
                d::ReplicaIndex index(model, fixture.image, &listing);
                return index.inspect(input, &object);
            },
            expected);
        failures("cached replica discovery", [&] { return native_index.inspect(input, &object); }, expected);
        failures("rebuilt declaration binding", [&] { return d::bind_replica_declarations(native, object); }, expected);
        require(model.digest() == digest && fixture.image.sha256() == image_hash && object.sha256() == object_hash &&
                    model.work_stats().legacy_materializations == 0,
                "Discovery faults changed inputs or flattened the model");
        std::cout << "diff_replica_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        std::cerr << e.what() << '\n';
        return 1;
    }
}
