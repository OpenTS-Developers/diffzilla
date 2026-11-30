#include "diffzilla/edit.hpp"
#include "diffzilla/seed.hpp"

#include "synthetic_pe.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string_view>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace synth = diffzilla::testing;
using Pe = synth::SyntheticPe;
namespace fs = std::filesystem;

using ::diffzilla::test::require;

template<typename Function>
void rejects(Function&& function, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("unexpected diagnostic: ") + error.what());
        return;
    }
    throw std::runtime_error("expected ValidationError");
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-seed-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

PeImage fixture(Pe options = {})
{
    return parse_pe(options.build());
}

Project seeded(const PeImage& image, SeedSummary* summary = nullptr)
{
    auto project = create_project(image, "Synthetic", "fixture.exe");
    const auto result = seed_imports(project, image);
    if (summary) *summary = result;
    return project;
}

const LogicalSection& section_named(const Project& project, std::string_view name)
{
    const auto found = std::ranges::find(project.sections, name, &LogicalSection::name);
    require(found != project.sections.end(), "missing logical section");
    return *found;
}

const ProjectSymbol& symbol_named(const Project& project, std::string_view name)
{
    const auto found = std::ranges::find(project.symbols, name, &ProjectSymbol::name);
    require(found != project.symbols.end(), "missing symbol");
    return *found;
}

std::vector<std::vector<std::string>> rows_of(const Project& project, std::string_view prefix)
{
    std::vector<std::vector<std::string>> result;
    for (const auto& table : project.extra_tables) {
        if (table.path.starts_with(prefix)) result.insert(result.end(), table.rows.begin(), table.rows.end());
    }
    return result;
}

void creates_a_project_from_an_image()
{
    const auto image = fixture();
    const auto project = create_project(image, "Synthetic", "fixture.exe");
    require(project.id != project.image.id, "project and image share an identity");
    require(project.image.sha256 == image.sha256() && project.image.image_base == 0x400000
            && project.image.image_size == Pe::image_size, "image identity was not copied");
    require(project.modules.empty() && project.contributions.empty() && project.symbols.empty()
            && project.references.empty(), "a new project already owns records");
    require(project.sections.size() == 3, "wrong logical section count");
    require(project.sections[0].name == ".text" && project.sections[0].start == Rva{0x1000}
            && project.sections[0].end == 0x1200, "wrong first logical section");
    require(project.sections[1].name == ".rdata" && project.sections[1].end == 0x2400, "wrong second section");
    require(check_project(project, {}, &image).empty(), "a new project is not clean");

    const auto repeated = create_project(image, "Different name", "other.exe");
    require(repeated.id == project.id && repeated.sections[1].id == project.sections[1].id,
            "identities are not a function of the image");

    auto unnamed = Pe{}.build();
    for (unsigned index = 0; index < 8; ++index) unnamed.at(Pe::section_table + 40 + index) = std::byte{0};
    const auto anonymous = create_project(parse_pe(unnamed), "Synthetic", "fixture.exe");
    require(section_named(anonymous, "section2").start == Rva{0x2000}, "an unnamed section kept no name");
}

void seeds_named_and_ordinal_imports()
{
    const auto image = fixture();
    SeedSummary summary;
    const auto project = seeded(image, &summary);
    require(summary.symbols == 3 && summary.sections_added == 2 && summary.sections_changed == 1,
            "wrong seed summary");
    require(check_project(project, {}, &image).empty(), "a seeded project is not clean");

    const auto& table = section_named(project, ".idata$5");
    require(table.start == Rva{Pe::table_rva} && table.end == Pe::table_rva + Pe::table_size,
            "the seeded section does not cover the address table");
    const auto rdata = std::ranges::count(project.sections, ".rdata", &LogicalSection::name);
    require(rdata == 2, "the parent section was not split around the table");
    require(project.sections.size() == 5, "wrong section count after seeding");
    require(std::ranges::is_sorted(project.sections, {}, [](const auto& s) { return s.start.value; }),
            "sections are not ordered by address");

    const auto& handle = symbol_named(project, "__imp__GetStdHandle");
    require(handle.rva == Rva{Pe::kernel_slots_rva} && handle.contribution_id.empty()
            && handle.binding == SymbolBinding::External && handle.kind == SymbolKind::Data
            && handle.size == 4, "wrong seeded import symbol");
    require(symbol_named(project, "__imp__ExitProcess").rva == Rva{Pe::kernel_slots_rva + 4},
            "wrong second slot");
    const auto& ordinal = symbol_named(project, "__imp__WSOCK32_23");
    require(ordinal.rva == Rva{Pe::socket_slots_rva}, "wrong ordinal slot");
    require(project.symbols.size() == 3, "table terminators were given symbols");

    const auto sources = rows_of(project, "sources.csv");
    require(sources.size() == 1 && sources[0][1] == "fixture.exe#imports"
            && sources[0][2] == image.sha256() && sources[0][3] == "3", "wrong source record");
    const auto evidence = rows_of(project, "evidence/");
    require(evidence.size() == 3 && evidence[0][1] == "import" && evidence[0][2] == handle.id
            && evidence[0][3] == sources[0][0] && evidence[0][4] == "1", "wrong evidence record");
    require(evidence[0][5] == "KERNEL32.dll GetStdHandle at import address table slot 0x2060",
            "wrong named evidence detail");
    require(evidence[2][5] == "WSOCK32.dll ordinal 23 at import address table slot 0x2070",
            "wrong ordinal evidence detail");
    require(handle.provenance == sources[0][0] + ":1", "wrong symbol provenance");
}

void carves_the_table_out_of_its_section()
{
    const auto interior = seeded(fixture());
    require(section_named(interior, ".rdata").end == Pe::table_rva, "the parent keeps bytes of the table");
    const auto tail = std::ranges::find_if(interior.sections, [](const LogicalSection& section) {
        return section.name == ".rdata" && section.start.value == Pe::table_rva + Pe::table_size;
    });
    require(tail != interior.sections.end() && tail->end == 0x2400, "the tail section is missing");

    // A table at the section start trims the parent instead of splitting it.
    auto leading = Pe{}.build();
    synth::put32(leading, Pe::table_directory, Pe::rdata_rva);
    synth::put32(leading, Pe::table_directory + 4, 0x80);
    const auto front = seeded(parse_pe(leading));
    require(section_named(front, ".idata$5").start == Rva{Pe::rdata_rva}, "wrong leading table");
    require(section_named(front, ".rdata").start == Rva{Pe::rdata_rva + 0x80}, "the parent was not trimmed");
    require(std::ranges::count(front.sections, ".rdata", &LogicalSection::name) == 1, "the parent was split");

    auto trailing = Pe{}.build();
    std::copy_n(trailing.begin() + Pe::kernel_slots, Pe::table_size, trailing.begin() + Pe::at(0x23c0));
    synth::put32(trailing, Pe::kernel_descriptor + 16, 0x23c0);
    synth::put32(trailing, Pe::socket_descriptor + 16, 0x23d0);
    synth::put32(trailing, 0x202, 0x4023c0);
    synth::put32(trailing, 0x208, 0x4023d0);
    synth::put32(trailing, Pe::table_directory, 0x23c0);
    synth::put32(trailing, Pe::table_directory + 4, 0x40);
    const auto back = seeded(parse_pe(trailing));
    require(section_named(back, ".rdata").end == 0x23c0, "the parent was not trimmed at its end");
    require(std::ranges::count(back.sections, ".rdata", &LogicalSection::name) == 1, "the parent was split");

    auto whole = Pe{}.build();
    synth::put32(whole, Pe::table_directory, Pe::rdata_rva);
    synth::put32(whole, Pe::table_directory + 4, 0x400);
    const auto renamed = seeded(parse_pe(whole));
    require(renamed.sections.size() == 3, "a whole-section table added sections");
    require(section_named(renamed, ".idata$5").id == create_project(parse_pe(whole), "x", "y").sections[1].id,
            "a renamed section did not keep its identity");
}

void moves_allocations_into_the_tail()
{
    const auto image = fixture();
    auto project = create_project(image, "Synthetic", "fixture.exe");
    const auto rdata = project.sections[1].id;
    project.modules = {{"module", "unit", "unit.obj", ""}};
    project.contributions = {
        {"before", "module", rdata, Rva{Pe::rdata_rva}, 16, SectionKind::ReadOnlyData, 4, false, ""},
        {"after", "module", rdata, Rva{Pe::table_rva + Pe::table_size}, 16, SectionKind::ReadOnlyData, 4, false, ""}};
    seed_imports(project, image);
    const auto owner = [&](std::string_view id) {
        return std::ranges::find(project.contributions, id, &Contribution::id)->section_id;
    };
    require(owner("before") == rdata, "an allocation below the table changed section");
    require(owner("after") != rdata, "an allocation above the table stayed with the trimmed parent");
    require(section_named(project, ".idata$5").id != owner("after"), "the tail is the table itself");
    require(check_project(project, {}, &image).empty(), "the carved project is not clean");
}

void refuses_what_it_cannot_seed()
{
    const auto image = fixture();
    auto other = create_project(parse_pe(Pe{.imports = false}.build()), "Other", "other.exe");
    rejects([&] { (void)seed_imports(other, image); }, "does not match this project");

    auto bare = create_project(parse_pe(Pe{.imports = false}.build()), "Bare", "bare.exe");
    const auto bare_image = parse_pe(Pe{.imports = false}.build());
    rejects([&] { (void)seed_imports(bare, bare_image); }, "declares no import address table");

    auto twice = seeded(image);
    rejects([&] { (void)seed_imports(twice, image); }, "already describes");

    auto claimed = create_project(image, "Synthetic", "fixture.exe");
    claimed.modules = {{"module", "unit", "unit.obj", ""}};
    claimed.contributions = {{"claim", "module", claimed.sections[1].id, Rva{Pe::table_rva + 4}, 8,
                              SectionKind::ReadOnlyData, 4, false, ""}};
    rejects([&] { (void)seed_imports(claimed, image); }, "already claims part of the import address table");

    auto split = create_project(image, "Synthetic", "fixture.exe");
    split.sections[1].end = Pe::table_rva + 4;
    rejects([&] { (void)seed_imports(split, image); }, "exactly one logical section must contain");
}

void agreeing_aliases_share_physical_symbols()
{
    auto bytes = Pe{}.build();
    std::copy_n(bytes.begin() + Pe::kernel_descriptor, 20, bytes.begin() + Pe::socket_descriptor);
    const auto image = parse_pe(bytes);
    SeedSummary summary;
    const auto project = seeded(image, &summary);
    require(summary.symbols == 2 && project.symbols.size() == 2,
            "Agreeing descriptors created duplicate symbol identities");
    require(check_project(project, {}, &image).empty(), "Aliased import project is not clean");
    require(symbol_named(project, "__imp__GetStdHandle").rva == Rva{Pe::kernel_slots_rva} &&
                symbol_named(project, "__imp__ExitProcess").rva == Rva{Pe::kernel_slots_rva + 4},
            "Physical alias projection changed slot identity");
    const auto sources = rows_of(project, "sources.csv");
    require(sources.size() == 1 && sources.at(0).at(3) == "2" && rows_of(project, "evidence/").size() == 2,
            "Physical seed records have inconsistent provenance");
}

void rejects_unproven_imports_before_editing()
{
    Temporary temporary;
    std::vector<std::pair<std::vector<std::byte>, std::string>> cases;
    auto bytes = Pe{}.build();
    synth::put32(bytes, Pe::kernel_descriptor, Pe::kernel_slots_rva);
    synth::put32(bytes, Pe::kernel_descriptor + 4, 1);
    synth::put32(bytes, Pe::kernel_slots + 4, 0x80000017u);
    cases.emplace_back(bytes, "identities are unavailable");
    synth::put32(bytes, Pe::kernel_descriptor, 0);
    cases.emplace_back(bytes, "identities are unavailable");
    bytes = Pe{}.build();
    std::copy_n(bytes.begin() + Pe::kernel_descriptor, 20, bytes.begin() + Pe::socket_descriptor);
    synth::put32(bytes, Pe::socket_descriptor + 12, Pe::socket_library_rva);
    cases.emplace_back(bytes, "conflicting IAT");
    bytes = Pe{}.build();
    synth::put32(bytes, Pe::table_directory + 4, 4);
    cases.emplace_back(bytes, "outside the declared import address table");
    unsigned index = 0;
    for (const auto& [raw, message] : cases) {
        const auto image = parse_pe(raw);
        const auto root = temporary.path / std::to_string(++index);
        save_project_new(create_project(image, "Import preflight", "fixture.exe"), root);
        const auto original = load_project_snapshot(root);
        auto draft = original.project();
        rejects([&] { (void)seed_imports(draft, image); }, message);
        require(prepare_project_changes(original, draft, "Refused imports").empty(),
                "Import refusal changed the draft");
        require(load_project(root).digest == original.project().digest,
                "Import refusal changed the saved project");
    }
}
void survives_an_edit_group_and_a_save()
{
    Temporary temporary;
    const auto image = fixture();
    const auto directory = temporary.path / "project";
    save_project_new(create_project(image, "Synthetic", "fixture.exe"), directory);
    const auto before = load_project(directory).digest;

    ProjectEditor editor(load_project_snapshot(directory));
    SeedSummary summary;
    const auto applied = editor.apply("Seed imports", [&](Project& draft) { summary = seed_imports(draft, image); });
    require(applied && summary.symbols == 3, "the edit group changed nothing");
    require(editor.is_dirty() && editor.undo_labels() == std::vector<std::string>{"Seed imports"},
            "the group is missing from history");
    const auto changes = prepare_project_changes(editor.base(), editor.draft(), "Seed imports");
    require(!changes.empty() && !changes.entities().empty(), "the group published no files");
    const auto commit = commit_project_changes(editor.base(), changes);
    require(!commit.change_id.empty(), "the commit produced no receipt");

    const auto reopened = load_project(directory);
    require(reopened.symbols.size() == 3 && reopened.sections.size() == 5, "the saved project lost records");
    require(std::ranges::find(reopened.symbols, "__imp__WSOCK32_23", &ProjectSymbol::name) != reopened.symbols.end(),
            "the saved project lost an ordinal import");
    require(check_project(reopened, {}, &image).empty(), "the reopened project is not clean");

    const auto reversed = commit_project_changes(commit.snapshot, reverse_project_changes(changes));
    require(load_project(directory).digest == before, "undo did not restore the original project");
    require(!reversed.change_id.empty(), "the reversal produced no receipt");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"creates_a_project_from_an_image", creates_a_project_from_an_image},
        {"seeds_named_and_ordinal_imports", seeds_named_and_ordinal_imports},
        {"carves_the_table_out_of_its_section", carves_the_table_out_of_its_section},
        {"moves_allocations_into_the_tail", moves_allocations_into_the_tail},
        {"refuses_what_it_cannot_seed", refuses_what_it_cannot_seed},
        {"agreeing_aliases_share_physical_symbols", agreeing_aliases_share_physical_symbols},
        {"rejects_unproven_imports_before_editing", rejects_unproven_imports_before_editing},
        {"survives_an_edit_group_and_a_save", survives_an_edit_group_and_a_save},
    });
}
