#include "allocation_counter.hpp"
#include "discovery_fixture.hpp"
#include "named_index.hpp"
#include "project_read_access.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#ifdef _DEBUG
#error Run allocation injection in Release only.
#endif

using namespace diffzilla;
using namespace diffzilla::benchmark;

namespace {

void require(bool condition, const std::string& text)
{
    if (!condition) throw std::runtime_error(text);
}

// A refused allocation anywhere in a discovery, its publication included,
// leaves no analysis in progress, so the next request analyzes the address.
void a_failed_discovery_leaves_nothing_running()
{
    const auto image = parse_pe(testing::switch_bytes());
    const auto project = testing::discovery_project(image, true);
    const auto view = detail::ProjectReadAccess::borrow(project);
    std::uint64_t count = 0;
    std::shared_ptr<const FunctionProposal> expected;
    {
        const detail::NamedSymbolIndex index(view, image.sha256());
        begin_allocations();
        expected = index.discover(image, Rva{0x1000});
        count = end_allocations().calls;
    }
    require(count > 0 && expected, "No allocations in fault fixture");
    for (std::uint64_t at = 0; at < count; ++at) {
        const detail::NamedSymbolIndex index(view, image.sha256());
        fail_allocation_after(at);
        try {
            (void)index.discover(image, Rva{0x1000});
        } catch (const std::exception&) {
        }
        (void)end_allocation_failure();
        const auto position = " after " + std::to_string(at) + " allocations";
        require(index.analyzing() == 0, "A failed discovery was left running" + position);
        const auto again = index.discover(image, Rva{0x1000});
        require(again && again->primary.start == expected->primary.start && again->primary.end == expected->primary.end
                    && again->executable.size() == expected->executable.size() && index.discovered() == 1,
                "A discovery after a failed one differs" + position);
    }
    std::cout << "named index discovery: " << count << " refusal positions\n";
}

} // namespace

int main()
{
    try {
        a_failed_discovery_leaves_nothing_running();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
