#include "named_index.hpp"
#include "discovery_fixture.hpp"
#include "project_read_access.hpp"

#include "diffzilla/edit.hpp"
#include "diffzilla/reference.hpp"

#include <algorithm>
#include <random>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace fs = std::filesystem;
using ::diffzilla::test::require;

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-named-index-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

// Two sections. Code holds an owned function with a local label, and two
// names at one ownerless address; read-only data holds an owned start and a
// sized ownerless array.
Project fixture(const PeImage& image)
{
    auto project = testing::discovery_project(image, true);
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"rdata", ".rdata", Rva{0x2000}, 0x2200}};
    project.contributions.push_back({"table-data", "module", "rdata", Rva{0x2000}, 0x10, SectionKind::ReadOnlyData});
    project.symbols.push_back({"helper", "_helper", {}, {}, Rva{0x1100}, SymbolBinding::External, SymbolKind::Function});
    project.symbols.push_back({"helper-alias", "_helper_alias", {}, {}, Rva{0x1100}, SymbolBinding::Local, SymbolKind::Function});
    project.symbols.push_back({"rdata-start", "_rdata_start", {}, "table-data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    project.symbols.push_back({"array", "_gArr", {}, {}, Rva{0x2040}, SymbolBinding::External, SymbolKind::Data, 0x20});
    validate_structure(project);
    return project;
}

std::vector<std::uint32_t> starts(const detail::NamedSymbolIndex& index, std::size_t section)
{
    const auto values = index.named_starts(section);
    return {values.begin(), values.end()};
}

void indexes_named_starts_per_section()
{
    const auto image = parse_pe(testing::switch_bytes());
    const auto project = fixture(image);
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    require(index.sections() == 2, "wrong section count");
    require(starts(index, 0) == std::vector<std::uint32_t>{0x1000, 0x1020, 0x1100}, "wrong named starts in code");
    require(starts(index, 1) == std::vector<std::uint32_t>{0x2000, 0x2040}, "wrong named starts in data");
    require(index.section_of(Rva{0x11ff}) == 0u && index.section_of(Rva{0x2000}) == 1u, "wrong section of an address");
    require(!index.section_of(Rva{0x1200}) && !index.section_of(Rva{0x0fff}), "an address between sections has a section");
    require(index.next_named_start(Rva{0x1000}) == 0x1020u && index.next_named_start(Rva{0x1021}) == 0x1100u,
            "wrong next named start in code");
    require(!index.next_named_start(Rva{0x1100}), "the next named start crossed into another section");
    require(index.next_named_start(Rva{0x2000}) == 0x2040u && !index.next_named_start(Rva{0x2040}),
            "wrong next named start in data");
    require(!index.next_named_start(Rva{0x3000}), "an address outside every section has a next start");

    auto renamed = project;
    for (auto& symbol : renamed.symbols) if (symbol.id == "array") symbol.name = "_gOther";
    const detail::NamedSymbolIndex same(detail::ProjectReadAccess::borrow(renamed), image.sha256());
    require(same.starts_digest() == index.starts_digest(), "a rename changed the digest of the named starts");
    auto moved = project;
    for (auto& symbol : moved.symbols) if (symbol.id == "array") symbol.rva = Rva{0x2044};
    const detail::NamedSymbolIndex other(detail::ProjectReadAccess::borrow(moved), image.sha256());
    require(other.starts_digest() != index.starts_digest(), "a moved start kept the digest of the named starts");
}

void binds_as_the_scanner_does()
{
    const auto image = parse_pe(testing::switch_bytes());
    const auto project = fixture(image);
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    const ReferenceBinder scanner(project);
    for (std::uint32_t address = 0x0f00; address < 0x2300; ++address) {
        const auto a = index.binder().bind(Rva{address});
        const auto b = scanner.bind(Rva{address});
        require(a.has_value() == b.has_value() && (!a || (a->target_id == b->target_id && a->addend == b->addend)),
                "the shared binder disagrees with the scanner at " + std::to_string(address));
        require(index.binder().owner(Rva{address}) == scanner.owner(Rva{address}), "the shared binder found another owner");
    }
}

void shares_one_index_per_revision()
{
    Temporary temporary;
    const auto directory = temporary.path / "project";
    const auto image = parse_pe(testing::switch_bytes());
    save_project_new(fixture(image), directory);
    const auto snapshot = load_project_snapshot(directory);
    const auto before = detail::named_index_builds();
    const auto first = detail::shared_named_index(ProjectReadView::retain(ProjectRevision(snapshot)), image);
    const auto again = detail::shared_named_index(ProjectReadView::retain(ProjectRevision(snapshot)), image);
    require(first == again && detail::named_index_builds() == before + 1, "one revision was indexed twice");

    // Many readers at once share one index.
    std::vector<std::shared_ptr<const detail::NamedSymbolIndex>> seen(8);
    {
        std::vector<std::jthread> readers;
        for (std::size_t i = 0; i < seen.size(); ++i)
            readers.emplace_back([&, i] { seen[i] = detail::shared_named_index(ProjectReadView::retain(ProjectRevision(snapshot)), image); });
    }
    require(std::ranges::all_of(seen, [&](const auto& value) { return value == first; })
            && detail::named_index_builds() == before + 1, "concurrent readers built their own indexes");

    ProjectEditor editor(snapshot);
    require(editor.apply("Move the array", [](Project& draft) {
        for (auto& symbol : draft.symbols) if (symbol.id == "array") symbol.rva = Rva{0x2080};
    }), "the edit changed nothing");
    const auto edited = detail::shared_named_index(ProjectReadView::retain(editor.retain_revision()), image);
    require(edited != first && edited->next_named_start(Rva{0x2000}) == 0x2080u, "an edit kept the earlier index");
    require(detail::shared_named_index(ProjectReadView::retain(editor.retain_revision()), image) == edited,
            "a second request for the edited revision built another index");
    const auto moved = edited->binder().bind(Rva{0x2080});
    require(moved && moved->target_id == "array" && moved->addend == 0, "the edited index does not bind its own records");

    require(editor.undo(), "the edit could not be undone");
    const auto undone = detail::shared_named_index(ProjectReadView::retain(editor.retain_revision()), image);
    require(undone != edited && undone->next_named_start(Rva{0x2000}) == 0x2040u, "undo kept the edited index");
    require(undone->starts_digest() == first->starts_digest(), "undo did not restore the named starts");
    require(editor.redo(), "the edit could not be redone");
    const auto redone = detail::shared_named_index(ProjectReadView::retain(editor.retain_revision()), image);
    require(redone->next_named_start(Rva{0x2000}) == 0x2080u, "redo found the undone index");

    auto foreign = testing::switch_bytes();
    foreign.at(0x300) = std::byte{0x90};
    const auto other = parse_pe(foreign);
    bool refused = false;
    try { (void)detail::shared_named_index(ProjectReadView::retain(ProjectRevision(snapshot)), other); }
    catch (const ValidationError&) { refused = true; }
    require(refused, "an index was built for another executable");
}

void never_caches_a_view_that_can_change()
{
    const auto image = parse_pe(testing::switch_bytes());
    auto project = fixture(image);
    const auto before = detail::named_index_builds();
    const auto first = detail::shared_named_index(detail::ProjectReadAccess::borrow(project), image);
    for (auto& symbol : project.symbols) if (symbol.id == "array") symbol.rva = Rva{0x2080};
    const auto second = detail::shared_named_index(detail::ProjectReadAccess::borrow(project), image);
    require(detail::named_index_builds() == before + 2 && second->next_named_start(Rva{0x2000}) == 0x2080u,
            "a borrowed view that changed in place was served from the cache");
}

// Three revisions of one project: the saved one and two edits of it.
struct Revisions {
    Temporary temporary;
    std::unique_ptr<ProjectEditor> editor;
    std::vector<ProjectReadView> views;

    explicit Revisions(const PeImage& image)
    {
        save_project_new(fixture(image), temporary.path / "project");
        const auto snapshot = load_project_snapshot(temporary.path / "project");
        editor = std::make_unique<ProjectEditor>(snapshot);
        views.push_back(ProjectReadView::retain(ProjectRevision(snapshot)));
        for (const std::uint32_t at : {0x2080u, 0x20c0u}) {
            require(editor->apply("Move the array", [at](Project& draft) {
                for (auto& symbol : draft.symbols) if (symbol.id == "array") symbol.rva = Rva{at};
            }), "the edit changed nothing");
            views.push_back(ProjectReadView::retain(editor->retain_revision()));
        }
    }
};

void keeps_one_index_per_live_revision()
{
    const auto image = parse_pe(testing::switch_bytes());
    const Revisions revisions(image);
    const auto before = detail::named_index_builds();
    const auto a = detail::shared_named_index(revisions.views[0], image);
    const auto b = detail::shared_named_index(revisions.views[1], image);
    const auto c = detail::shared_named_index(revisions.views[2], image);
    const auto again = detail::shared_named_index(revisions.views[0], image);
    require(again == a && detail::named_index_builds() == before + 3,
            "a revision whose index is still alive was indexed again: "
            + std::to_string(detail::named_index_builds() - before) + " builds");
    require(a != b && b != c && a != c, "two revisions share one index");
}

// While one revision is being indexed, another revision's index is served at once.
void a_cold_build_does_not_block_another_revision()
{
    const auto image = parse_pe(testing::switch_bytes());
    const Revisions revisions(image);
    const auto warm = detail::shared_named_index(revisions.views[1], image);
    std::promise<void> entered, release;
    auto released = release.get_future().share();
    std::atomic<bool> first{true};
    bool served = false;
    std::future<std::shared_ptr<const detail::NamedSymbolIndex>> hit;
    {
        const detail::ObserveNamedIndexBuilds observe([&] {
            if (!first.exchange(false)) return;
            entered.set_value();
            (void)released.wait_for(std::chrono::seconds(30));
        });
        std::jthread cold([&] { (void)detail::shared_named_index(revisions.views[0], image); });
        entered.get_future().wait();
        hit = std::async(std::launch::async, [&] { return detail::shared_named_index(revisions.views[1], image); });
        served = hit.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
        release.set_value();
    }
    require(served, "a cold build of one revision blocked the index of another");
    require(hit.get() == warm, "the other revision was indexed again");
}

void discovers_each_address_once()
{
    Temporary temporary;
    const auto directory = temporary.path / "project";
    const auto image = parse_pe(testing::switch_bytes());
    const auto project = fixture(image);
    save_project_new(project, directory);
    const auto snapshot = load_project_snapshot(directory);
    const auto index = detail::shared_named_index(ProjectReadView::retain(ProjectRevision(snapshot)), image);
    std::vector<std::shared_ptr<const FunctionProposal>> seen(8);
    {
        std::vector<std::jthread> readers;
        for (std::size_t i = 0; i < seen.size(); ++i)
            readers.emplace_back([&, i] { seen[i] = index->discover(image, Rva{0x1000}); });
    }
    require(std::ranges::all_of(seen, [&](const auto& value) { return value && value == seen.front(); }),
            "readers of one address got different discoveries");
    require(index->discovered() == 1 && index->analyses() == 1, "one address was analyzed more than once: "
            + std::to_string(index->analyses()) + " analyses");
    const auto expected = discover_function(project, image, Rva{0x1000});
    const auto& found = *seen.front();
    require(found.primary.start == expected.primary.start && found.primary.end == expected.primary.end
            && found.complete == expected.complete && found.safe_layout == expected.safe_layout
            && found.executable.size() == expected.executable.size() && found.tables.size() == expected.tables.size(),
            "the shared discovery differs from discovery on the project");
    (void)index->discover(image, Rva{0x1100});
    require(index->discovered() == 2, "a second address was not kept");
}

// Readers that ask while a long analysis runs wait for it instead of starting their own.
void concurrent_readers_wait_for_one_analysis()
{
    const auto image = parse_pe(testing::long_code_bytes(0x1000));
    auto project = testing::discovery_project(image);
    project.sections = {{"text", ".text", Rva{0x1000}, 0x2000}};
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    constexpr std::size_t readers = 8;
    std::vector<NativeTaskControl> controls(readers);
    std::atomic<std::size_t> analyzing{0};
    for (auto& control : controls) {
        control.progress = [&, started = false](const NativeTaskProgress&) mutable {
            if (started) return;
            started = true;
            ++analyzing;
            // Long enough for every other reader to ask meanwhile.
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        };
    }
    std::vector<std::shared_ptr<const FunctionProposal>> seen(readers);
    {
        std::vector<std::jthread> threads;
        for (std::size_t i = 0; i < readers; ++i)
            threads.emplace_back([&, i] { seen[i] = index.discover(image, Rva{0x1000}, &controls[i]); });
    }
    require(std::ranges::all_of(seen, [&](const auto& value) { return value && value == seen.front(); }),
            "readers of one address got different discoveries");
    require(index.analyses() == 1 && analyzing.load() == 1, "concurrent readers analyzed one address "
            + std::to_string(index.analyses()) + " times");
    require(seen.front()->executable.size() > 256, "the analysis was too short to overlap");
}

// Cancels a control after a while, so a request that waits for itself ends.
struct Watchdog {
    std::stop_source stop;
    NativeTaskControl control;
    std::jthread timer;

    Watchdog()
    {
        control.stop_token = stop.get_token();
        timer = std::jthread([this](std::stop_token ended) {
            std::mutex mutex;
            std::condition_variable_any wake;
            std::unique_lock lock(mutex);
            (void)wake.wait_for(lock, ended, std::chrono::seconds(5), [] { return false; });
            stop.request_stop();
        });
    }
};

// Asks for something again from inside its own work, and says what came of it.
template<class Request>
std::string ask_again(Request request)
{
    try {
        (void)request();
        return "served";
    } catch (const ValidationError&) {
        return "refused";
    } catch (const TaskCancelled&) {
        return "waited for itself";
    }
}

// An analysis whose progress asks for its own address on the same thread is
// refused at once instead of waiting for itself.
void a_discovery_that_asks_for_itself_is_refused()
{
    const auto image = parse_pe(testing::long_code_bytes(0x1000));
    auto project = testing::discovery_project(image);
    project.sections = {{"text", ".text", Rva{0x1000}, 0x2000}};
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    Watchdog watchdog;
    std::string outcome = "never asked";
    NativeTaskControl outer;
    outer.progress = [&, asked = false](const NativeTaskProgress&) mutable {
        if (std::exchange(asked, true)) return;
        outcome = ask_again([&] { return index.discover(image, Rva{0x1000}, &watchdog.control); });
    };
    const auto found = index.discover(image, Rva{0x1000}, &outer);
    require(outcome == "refused", "a discovery that asked for itself was not refused: " + outcome);
    require(found && index.analyses() == 1, "the refused request disturbed the analysis");
    require(index.discover(image, Rva{0x1000}) == found, "the address was not kept after the refusal");
}

// A build whose own work asks for the index it builds, on the same thread, is
// refused at once instead of waiting for itself.
void an_index_build_that_asks_for_itself_is_refused()
{
    const auto image = parse_pe(testing::switch_bytes());
    const Revisions revisions(image);
    Watchdog watchdog;
    std::string outcome = "never asked";
    std::shared_ptr<const detail::NamedSymbolIndex> built;
    {
        bool asked = false;
        const detail::ObserveNamedIndexBuilds observe([&] {
            if (std::exchange(asked, true)) return;
            outcome = ask_again([&] { return detail::shared_named_index(revisions.views[0], image, &watchdog.control); });
        });
        built = detail::shared_named_index(revisions.views[0], image);
    }
    require(outcome == "refused", "an index build that asked for itself was not refused: " + outcome);
    require(built && detail::shared_named_index(revisions.views[0], image) == built,
            "the index was not kept after the refusal");
}

// Sections A = [0x1000, 0x2000) and B = [0x1800, 0x1900) overlap. Every name
// inside A is a start of A, and an address in both belongs to the narrower B.
void names_in_overlapping_sections_are_kept()
{
    const auto image = parse_pe(testing::switch_bytes());
    auto project = testing::discovery_project(image);
    project.sections = {{"a", ".a", Rva{0x1000}, 0x2000}, {"b", ".b", Rva{0x1800}, 0x1900}};
    project.symbols = {{"low", "_low", {}, {}, Rva{0x1100}, SymbolBinding::External, SymbolKind::Function},
                       {"inner", "_inner", {}, {}, Rva{0x1850}, SymbolBinding::External, SymbolKind::Function},
                       {"high", "_high", {}, {}, Rva{0x1a00}, SymbolBinding::External, SymbolKind::Function}};
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    require(index.section_of(Rva{0x1a00}) == 0u, "an address only A holds has no section");
    require(index.section_of(Rva{0x1850}) == 1u && index.section_of(Rva{0x1100}) == 0u,
            "wrong section for an address in overlapping sections");
    require(starts(index, 0) == std::vector<std::uint32_t>{0x1100, 0x1850, 0x1a00},
            "a name inside A was left out of its starts");
    require(starts(index, 1) == std::vector<std::uint32_t>{0x1850}, "wrong starts of the inner section");
    require(index.next_named_start(Rva{0x1900}) == 0x1a00u && index.next_named_start(Rva{0x1100}) == 0x1850u,
            "wrong next named start in A");
    require(!index.next_named_start(Rva{0x1850}), "the next named start left the inner section");
}

// Many disjoint sections, one small section overlapping only the first, and a
// name in each: building and looking up cost what the overlaps hold, not the
// sections times the names.
void one_overlap_does_not_slow_every_section()
{
    constexpr std::uint32_t count = 3000, stride = 0x10;
    const auto image = parse_pe(testing::long_code_bytes(count * stride));
    auto project = testing::discovery_project(image);
    project.sections.clear();
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto start = 0x1000 + i * stride;
        project.sections.push_back({"s" + std::to_string(i), ".s", Rva{start}, std::uint64_t{start} + stride});
        project.symbols.push_back({"n" + std::to_string(i), "_n" + std::to_string(i), {}, {}, Rva{start + 4},
                                   SymbolBinding::External, SymbolKind::Function});
    }
    project.sections.push_back({"inner", ".inner", Rva{0x1002}, 0x1008});
    const detail::NamedSymbolIndex index(detail::ProjectReadAccess::borrow(project), image.sha256());
    require(index.section_work() <= 4 * (std::size_t{count} + 1 + count),
            "building looked at " + std::to_string(index.section_work()) + " sections");
    std::size_t work = 0;
    for (std::uint32_t i = 0; i < count; ++i)
        require(index.section_of(Rva{0x1004 + i * stride}, &work) == (i == 0 ? count : i),
                "wrong section for the name in section " + std::to_string(i));
    require(work <= 2 * std::size_t{count}, "lookups looked at " + std::to_string(work) + " sections");
    require(starts(index, 0) == std::vector<std::uint32_t>{0x1004} && starts(index, count) == std::vector<std::uint32_t>{0x1004}
            && starts(index, count - 1) == std::vector<std::uint32_t>{0x1004 + (count - 1) * stride},
            "wrong named starts with one overlap");
    require(!index.section_of(Rva{0x1000 + count * stride}) && index.section_of(Rva{0x1008}) == 0u
            && index.section_of(Rva{0x1002}) == count, "wrong section at the edges of the overlap");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"indexes_named_starts_per_section", indexes_named_starts_per_section},
        {"binds_as_the_scanner_does", binds_as_the_scanner_does},
        {"shares_one_index_per_revision", shares_one_index_per_revision},
        {"never_caches_a_view_that_can_change", never_caches_a_view_that_can_change},
        {"discovers_each_address_once", discovers_each_address_once},
        {"keeps_one_index_per_live_revision", keeps_one_index_per_live_revision},
        {"a_cold_build_does_not_block_another_revision", a_cold_build_does_not_block_another_revision},
        {"concurrent_readers_wait_for_one_analysis", concurrent_readers_wait_for_one_analysis},
        {"names_in_overlapping_sections_are_kept", names_in_overlapping_sections_are_kept},
        {"one_overlap_does_not_slow_every_section", one_overlap_does_not_slow_every_section},
        {"a_discovery_that_asks_for_itself_is_refused", a_discovery_that_asks_for_itself_is_refused},
        {"an_index_build_that_asks_for_itself_is_refused", an_index_build_that_asks_for_itself_is_refused},
    });
}
