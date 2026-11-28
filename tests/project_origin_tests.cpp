#include "diffzilla/project.hpp"
#include "diffzilla/edit.hpp"
#include "../tools/allocation_counter.hpp"

#include <functional>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <type_traits>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using Bytes = std::map<std::string, std::string>;
static_assert(std::is_const_v<std::remove_reference_t<decltype(*std::declval<Project&>().files.begin())>>);
static_assert(std::is_nothrow_copy_constructible_v<ProjectOriginFiles>);
static_assert(std::is_nothrow_move_assignable_v<ProjectOriginFiles>);
using ::diffzilla::test::require;
Project model(std::size_t size)
{
    Project result;
    result.files = Bytes{{"entry", std::string(size, 'a')}};
    return result;
}
void value_semantics()
{
    auto original = model(16384);
    auto copy = original;
    require(copy.files == original.files, "Copy changed origin values");
    copy.files = Bytes{{"entry", "replacement"}, {"added", "second"}};
    require(original.files.at("entry") == std::string(16384, 'a') && original.files.size() == 1,
            "Origin replacement changed the earlier Project");
    require(copy.files != original.files && copy.files == Bytes{{"entry", "replacement"}, {"added", "second"}},
            "Origin value comparison lost map semantics");
    auto moved = std::move(copy);
    require(moved.files.at("added") == "second", "Moving Project lost origin bytes");
    copy.files = Bytes{};
    require(copy.files.empty() && moved.files.size() == 2, "Moved-from origin cannot be replaced independently");
}
void shared_owner_lifetime()
{
    auto original = model(131089);
    const auto* bytes = std::addressof(original.files.at("entry"));
    auto retained = original;
    require(std::addressof(retained.files.at("entry")) == bytes, "Project copy duplicates loaded file storage");
    original.files = Bytes{{"entry", "new"}};
    require(retained.files.at("entry").size() == 131089 && std::addressof(retained.files.at("entry")) == bytes,
            "Replacing origin invalidated a retained owner");
    auto moved = std::move(retained);
    require(std::addressof(moved.files.at("entry")) == bytes && *bytes == std::string(131089, 'a'),
            "Moving retained owner invalidated its bytes");
}
void mutable_input_is_sealed()
{
    Bytes input{{"entry", std::string(2048, 'a')}};
    auto& mutable_alias = input.at("entry");
    Project original;
    original.files = std::move(input);
    mutable_alias[0] = 'x';
    require(original.files.at("entry").front() == 'a', "Mutable input alias can change sealed origin bytes");
}
void allocation_bound()
{
    auto small = model(2048), large = model(2 * 1024 * 1024 + 17);
    std::size_t observed = 0;
    benchmark::begin_allocations();
    { const auto copy = small; observed += copy.files.at("entry").size(); }
    const auto first = benchmark::end_allocations();
    benchmark::begin_allocations();
    { const auto copy = large; observed += copy.files.at("entry").size(); }
    const auto second = benchmark::end_allocations();
    benchmark::begin_allocations();
    { const Bytes deep(large.files.begin(), large.files.end()); observed += deep.at("entry").size(); }
    const auto control = benchmark::end_allocations();
    require(observed == 2048 + 2 * (2 * 1024 * 1024 + 17), "Allocation proof did not consume copied values");
    require(control.requested_bytes > 2 * 1024 * 1024, "Allocation control failed to observe deep origin copy");
    std::cout << "Origin copy allocation traffic: " << first.calls << '/' << first.requested_bytes
              << " small, " << second.calls << '/' << second.requested_bytes
              << " large; explicit deep control " << control.calls << '/' << control.requested_bytes << '\n';
    require(second.calls <= first.calls + 1 && second.requested_bytes <= first.requested_bytes + 128
            && second.requested_bytes < 4096, "Project copy allocations grow with loaded file bytes");
}
class OwnerFixture {
public:
    OwnerFixture()
    {
        const auto token = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned i = 0; i < 100; ++i) {
            root = std::filesystem::temp_directory_path() / ("em-draft-owner-" + std::to_string(token) + "-" + std::to_string(i));
            if (std::filesystem::create_directory(root)) return;
        }
        throw std::runtime_error("Cannot create draft ownership fixture");
    }
    ~OwnerFixture() { std::error_code ignored; std::filesystem::remove_all(root, ignored); }
    ProjectSnapshot snapshot(std::size_t count, const char* name)
    {
        Project p;
        p.id = "owned-project"; p.name = "Owned immutable draft";
        p.image = {"image", "not-executed.exe", std::string(64, 'a'), 0x400000, static_cast<std::uint32_t>(0x3000 + 4 * count)};
        p.sections = {{"section", ".data", Rva{0x1000}, 0x1000 + 4 * (count + 1)}};
        p.modules = {{"module", "Main", "main.obj", "modules/main.toml"}};
        p.contributions = {{"data", "module", "section", Rva{0x1000}, 4 * (count + 1), SectionKind::Data, 4}};
        p.symbols = {{"target", "Target", {}, "data", Rva{0x1000}}};
        for (std::size_t i = 0; i < count; ++i)
            p.references.push_back({"ref-" + std::to_string(i), "data", Rva{static_cast<std::uint32_t>(0x1004 + 4 * i)},
                RelocationKind::Dir32, "target", 0, Rva{0x1000}, ReferenceState::Accepted});
        const auto target = root / name;
        save_project_new(p, target);
        return load_project_snapshot(target);
    }
private:
    std::filesystem::path root;
};

void immutable_initial_draft_lifetime()
{
    OwnerFixture fixture;
    std::shared_ptr<const Project> retained;
    {
        auto base = fixture.snapshot(64, "lifetime");
        ProjectEditor editor(base);
        retained = editor.retain_draft();
        require(retained.get() == &base.project(), "Initial editor draft duplicates the immutable saved model");
        require(!editor.apply("No-op", [](Project&) {}), "No-op unexpectedly changed initial revision");
        require(editor.retain_draft() == retained, "No-op replaced immutable initial revision");
        bool rejected = false;
        try { editor.apply("Invalid identity", [](Project& p) { p.id = "other"; }); }
        catch (const ValidationError&) { rejected = true; }
        require(rejected && editor.retain_draft() == retained, "Failed edit replaced immutable initial revision");
        require(editor.apply("Rename", [](Project& p) { p.name = "Changed"; }), "Valid edit did not change model");
        require(editor.retain_draft() != retained && retained->name == "Owned immutable draft"
                && editor.draft().name == "Changed", "Editing changed retained saved revision");
        require(editor.undo() && editor.draft().name == retained->name, "Undo lost original model values");
        require(editor.redo() && editor.draft().name == "Changed", "Redo lost model values");
        editor.reset(base);
        require(editor.retain_draft().get() == &base.project() && !editor.is_dirty(), "Reset copied or dirtied saved revision");
    }
    require(retained && retained->references.size() == 64 && retained->symbols.front().name == "Target",
            "Retained initial draft did not outlive editor and external snapshot");
}

void editor_construction_allocation_bound()
{
    OwnerFixture fixture;
    const auto small = fixture.snapshot(64, "small"), large = fixture.snapshot(4096, "large");
    std::size_t observed = 0;
    const auto measure = [&](const ProjectSnapshot& snapshot) {
        benchmark::begin_allocations();
        { ProjectEditor editor(snapshot); observed += editor.draft().references.size(); }
        return benchmark::end_allocations();
    };
    const auto first = measure(small), second = measure(large);
    benchmark::begin_allocations();
    { const auto deep = large.project(); observed += deep.references.size(); }
    const auto control = benchmark::end_allocations();
    require(observed == 64 + 4096 * 2, "Construction allocation proof did not consume models");
    require(control.requested_bytes > 262144, "Allocation control did not observe editable record copying");
    std::cout << "Editor construction allocation traffic: " << first.calls << '/' << first.requested_bytes
              << " small, " << second.calls << '/' << second.requested_bytes
              << " large; explicit Project copy " << control.calls << '/' << control.requested_bytes << '\n';
    require(second.calls <= first.calls + 1 && second.requested_bytes <= first.requested_bytes + 128
            && second.requested_bytes < 4096, "Editor construction allocations grow with record population");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"value_semantics", value_semantics},
        {"shared_owner_lifetime", shared_owner_lifetime},
        {"mutable_input_is_sealed", mutable_input_is_sealed},
        {"allocation_bound", allocation_bound},
        {"immutable_initial_draft_lifetime", immutable_initial_draft_lifetime},
        {"editor_construction_allocation_bound", editor_construction_allocation_bound},
    });
}
