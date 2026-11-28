#include "diffzilla/import_names.hpp"
#include "diffzilla/seed.hpp"
#include "import_library_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "../src/import_library_descriptor.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#include <optional>
#ifdef _DEBUG
#error Run allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
template <class Work, class Verify, class Unchanged>
void sweep(const char* label, Work work, Verify verify, Unchanged unchanged)
{
    begin_allocations();
    auto baseline = work();
    const auto count = end_allocations().calls;
    verify(baseline);
    need(count > 0, "No allocation positions");
    std::size_t refused = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<decltype(baseline)> result;
        fail_allocation_after(n);
        try {
            result = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Allocation failure did not fire");
        if (result)
            verify(*result);
        else
            ++refused;
        unchanged();
    }
    need(refused > 0, "No allocation refusals");
    verify(work());
    std::cout << label << ": " << count << " positions; " << refused << " refusals\n";
}
std::string state(const Project& project)
{
    std::string out = project.id + project.image.sha256;
    const auto add = [&](const auto& s) { out += std::to_string(s.size()) + ":" + s; };
    for (const auto& s : project.symbols) {
        add(s.id);
        add(s.name);
    }
    for (const auto& t : project.extra_tables) {
        add(t.path);
        for (const auto& s : t.header)
            add(s);
        for (const auto& row : t.rows)
            for (const auto& s : row)
                add(s);
    }
    return out;
}
struct Outcome {
    Project project;
    ImportNameSummary summary;
};
void tests()
{
    const auto descriptor = testing::import_descriptor_fixture();
    const auto bytes = testing::SyntheticPe{}.build();
    const auto image = parse_pe(bytes);
    auto project = create_project(image, "Allocation regression", "synthetic.exe");
    seed_imports(project, image);
    const auto original = state(project);
    std::vector<std::byte> archive;
    for (auto c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(static_cast<unsigned char>(c)));
    testing::archive_append(archive, "first.obj/",
                            testing::long_import_fixture("__imp__GetStdHandle@4", "GetStdHandle"));
    testing::archive_append(archive, "second.obj/",
                            testing::long_import_fixture("__imp__ExitProcess@4", "ExitProcess"));
    testing::archive_append(archive, "descriptor.obj/", descriptor);
    const auto library = diff::parse_archive(archive);
    const auto library_sha = library.sha256();
    const auto unchanged = [&] {
        need(state(project) == original && library.sha256() == library_sha && std::ranges::equal(image.bytes(), bytes),
             "Allocation fault changed caller input");
    };
    sweep(
        "import descriptor", [&] { return detail::inspect_import_descriptor(descriptor); },
        [](const auto& r) {
            need(r && r->library == "KERNEL32.dll" && r->symbol == "__IMPORT_DESCRIPTOR_KERNEL32",
                 "Allocation fault returned partial descriptor evidence");
        },
        unchanged);
    auto refused_descriptor = descriptor;
    const auto number = [](const auto& raw, std::size_t at) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n)
            value |= std::to_integer<std::uint32_t>(raw[at + n]) << (8 * n);
        return value;
    };
    testing::put16(refused_descriptor, number(refused_descriptor, 20 + 224 + 24) + 18, 6);
    sweep(
        "refused descriptor scope",
        [&] {
            try {
                (void)detail::inspect_import_descriptor(refused_descriptor);
            } catch (const detail::ImportDescriptorRefusal& error) {
                return error.symbol;
            }
            throw std::runtime_error("Invalid descriptor produced identity");
        },
        [](const auto& value) {
            need(value == "__IMPORT_DESCRIPTOR_KERNEL32", "Refusal lost its competing definition");
        },
        unchanged);
    const auto work = [&] {
        // Same candidate ownership as the editor/CLI transaction.
        auto candidate = project;
        auto summary = rename_imports(candidate, image, library, "reviewed.lib");
        return Outcome{std::move(candidate), std::move(summary)};
    };
    const auto expected = work();
    const auto expected_state = state(expected.project);
    sweep(
        "import naming candidate", work,
        [&](const auto& value) {
            need(value.summary.renamed == 2 && value.summary.unmatched == 1 &&
                     value.summary.library_sha256 == library_sha && state(value.project) == expected_state,
                 "Allocation fault accepted incomplete DLL/name provenance");
        },
        unchanged);
    auto conflicting_bytes = archive;
    testing::archive_append(conflicting_bytes, "refused.obj/", refused_descriptor);
    const auto conflicting = diff::parse_archive(conflicting_bytes);
    const auto conflicting_sha = conflicting.sha256();
    sweep(
        "ambiguous naming candidate",
        [&] {
            auto candidate = project;
            auto summary = rename_imports(candidate, image, conflicting, "ambiguous.lib");
            return Outcome{std::move(candidate), std::move(summary)};
        },
        [&](const auto& value) {
            need(value.summary.renamed == 0 && value.summary.ambiguous == 2 &&
                     value.summary.library_sha256 == conflicting_sha && state(value.project) == original,
                 "Allocation fault silently discarded competing descriptor evidence");
        },
        unchanged);
}
} // namespace
int main()
{
    try {
        tests();
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
