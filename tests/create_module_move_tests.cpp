#include "create_module.hpp"
#include "diffzilla/replicated.hpp"
#include "create_module_fixture.hpp"
#include "create_module_move_fixture.hpp"
#include "input_read_wait.hpp"
#include "output_reads.hpp"
#include "revision_editor.hpp"
#include "test_case.hpp"
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using diffzilla::test::need;
namespace
{
using owner_move_testing::Fixture;
std::atomic_size_t move_reads{0};

void move_and_undo(bool renamed, bool data)
{
    Fixture f(renamed, data);
    const auto captured = f.collect();
    move_reads = 0;
    detail::set_output_read_observer([](auto, const auto &) { ++move_reads; });
    bool changed = false;
    try
    {
        changed = d::move_symbol_owner(*f.editor, f.image, captured, "object:yours.obj", "chosen");
    }
    catch (...)
    {
        detail::set_output_read_observer(nullptr);
        throw;
    }
    detail::set_output_read_observer(nullptr);
    need(changed && move_reads == 0, "Move must use the captured proof without reading compiler output");
    need(f.owner("chosen") == "new" && f.owner("neighbor") == "old" && f.owner("duplicate") == "other-module",
         "Move stole a neighbor or the other same-named original");
    need(std::ranges::all_of(f.editor->draft().contributions,
                             [](const auto &allocation) { return allocation.alignment == 1; }),
         "Move lost a proven fragment alignment");
    need(f.editor->undo_labels().size() == 1 && f.editor->undo(), "Move was not one undo step");
    need(f.owner("chosen") == "old" && f.editor->draft().contributions.size() == 2,
         "Undo did not restore the allocation split");
    need(f.editor->redo() && f.owner("chosen") == "new", "Redo lost the move");
}
TEST_CASE(function_move_and_undo)
{
    move_and_undo(false, false);
}
TEST_CASE(data_move_and_undo)
{
    move_and_undo(false, true);
}
TEST_CASE(reviewed_rename_moves_only_proven_duplicate)
{
    move_and_undo(true, false);
}
TEST_CASE(unreadable_object_leaves_only_a_matching_function_to_move)
{
    for (const bool data : {false, true}) {
        Fixture f(false, data);
        const auto broken = f.objects / "broken.obj";
        std::ofstream(broken, std::ios::binary) << "L\x01";
        fs::last_write_time(broken, fs::last_write_time(broken) - std::chrono::minutes(1));
        const auto inputs = f.collect();
        const auto refusal = [&] {
            try { (void)d::move_symbol_owner(*f.editor, f.image, inputs, "object:yours.obj", "chosen"); }
            catch (const ValidationError& error) { return std::string(error.what()); }
            return std::string{};
        };
        if (data) need(refusal().find("can belong to broken.obj, which could not be read") != std::string::npos, "A variable that an unreadable object can own was moved");
        fs::remove(broken);
        need(refusal().find("broken.obj could not be read, and changed or moved") != std::string::npos, "A move used a comparison without the changed file");
        need(f.owner("chosen") == "old", "A refused move changed the owner");
        if (data) continue;
        std::ofstream(broken, std::ios::binary) << "L\x01";
        fs::last_write_time(broken, fs::last_write_time(broken) - std::chrono::minutes(1));
        need(d::move_symbol_owner(*f.editor, f.image, f.collect(), "object:yours.obj", "chosen") && f.owner("chosen") == "new", "A matching function was not moved");
    }
}
TEST_CASE(an_object_not_read_yet_leaves_only_a_matching_function_to_move)
{
    detail::OutputReadWait wait;
    wait.recently_written = [](auto) { return false; };
    wait.may_be_unfinished = [](auto) { return true; };
    wait.retry = [](const fs::path& path, bool locked) {
        throw detail::OutputStillWriting(path.filename().string() + " is still being written.", locked);
    };
    const detail::ScopedOutputReadWait unsettled(wait);
    for (const bool missing : {true, false})
        for (const bool data : {false, true}) {
            Fixture f(false, data);
            const auto peer = f.objects / "peer.obj";
            if (!missing) std::ofstream(peer, std::ios::binary) << "L\x01";
            d::ImageModeOptions options;
            options.rebuilt_root = f.objects;
            options.expected_objects = {"peer.obj"};
            const auto inputs = d::collect_create_module(ProjectReadView::retain(f.editor->retain_revision()), f.image, options).inputs;
            const auto refusal = [&] {
                try { (void)d::move_symbol_owner(*f.editor, f.image, inputs, "object:yours.obj", "chosen"); }
                catch (const ValidationError& error) { return std::string(error.what()); }
                return std::string{};
            };
            if (data) need(refusal().find(missing ? "can belong to peer.obj, which is missing." : "can belong to peer.obj, which is still being written.") != std::string::npos,
                           "A variable that another object can own was moved: " + refusal());
            std::ofstream(peer, std::ios::binary) << "L\x01\x01";
            need(refusal().find(missing ? "peer.obj was missing, and is back since the comparison." : "peer.obj was still being written, and changed or moved after the comparison.") != std::string::npos,
                 "A move used a comparison without the changed file: " + refusal());
            need(f.owner("chosen") == "old", "A refused move changed the owner");
            if (data) continue;
            fs::remove(peer);
            if (!missing) std::ofstream(peer, std::ios::binary) << "L\x01";
            const auto again = d::collect_create_module(ProjectReadView::retain(f.editor->retain_revision()), f.image, options).inputs;
            need(d::move_symbol_owner(*f.editor, f.image, again, "object:yours.obj", "chosen") && f.owner("chosen") == "new", "A matching function was not moved");
        }
}
TEST_CASE(changed_capture_is_refused)
{
    Fixture f;
    const auto capture = f.collect();
    std::filesystem::rename(f.objects / "yours.obj", f.objects / "moved.obj");
    bool refused = false;
    try
    {
        d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen");
    }
    catch (const ValidationError &)
    {
        refused = true;
    }
    need(refused && f.owner("chosen") == "old" && f.editor->undo_labels().empty(), "Stale proof changed ownership");
}
TEST_CASE(reviewed_decisions_follow_a_previously_renamed_object)
{
    Fixture f;
    f.editor->apply("Synthetic reviewed decisions", [&](Project& project) {
        const auto key = "object:old.obj";
        project.diff_configuration = with_diff_pair(project.diff_configuration, key, "chosen", "Function");
        DiffMask mask;
        mask.id = "reviewed-byte";
        mask.image_sha256 = f.image.sha256();
        mask.unit = key;
        mask.symbol = "chosen";
        mask.offset = 1;
        mask.size = 1;
        mask.note = "Synthetic reviewed byte";
        project.diff_configuration = with_diff_mask(project.diff_configuration, mask);
    });
    f.editor->apply("Rename synthetic object", [&](Project& project) {
        auto module = std::ranges::find(project.modules, "old", &Module::id);
        module->object_path = "renamed-old.obj";
        project.diff_configuration = rekey_object_decisions(
            project.diff_configuration, "object:old.obj", "object:renamed-old.obj");
    });
    const auto settings = f.editor->draft().diff_configuration;
    need(settings.pairs().front().unit == "object:renamed-old.obj" &&
         settings.masks().front().unit == "object:renamed-old.obj", "Object rename did not rekey decisions");
    const auto capture = f.collect();
    const auto undo_count = f.editor->undo_labels().size();
    const auto refusal = [&](std::string_view key) {
        try {
            d::move_symbol_owner(*f.editor, f.image, capture, key, "chosen");
        } catch (const ValidationError &error) {
            return std::string(error.what());
        }
        return std::string();
    };
    need(refusal("object:other/yours.obj") == "No compared object is \"object:other/yours.obj\". Give the full path that the comparison shows, "
                                              "such as \"yours.obj\".", "A wrong path is not explained: " + refusal("object:other/yours.obj"));
    need(refusal("missing.obj") == "No compared object is \"missing.obj\". Give the full path that the comparison shows.",
         "An unknown object is not explained: " + refusal("missing.obj"));
    need(d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen"), "Owner move was refused");
    const auto& moved = f.editor->draft().diff_configuration;
    need(moved.pairs().size() == 1 && moved.pairs().front().id == settings.pairs().front().id &&
         moved.pairs().front().unit == "new", "The reviewed pair did not follow the symbol");
    need(moved.masks().size() == 1 && moved.masks().front().id == settings.masks().front().id &&
         moved.masks().front().unit == "new", "The mask did not follow the symbol");
    need(f.editor->undo_labels().size() == undo_count + 1 && f.editor->undo() &&
         f.owner("chosen") == "old" && f.editor->draft().diff_configuration == settings,
         "Undo did not restore ownership and both reviewed decisions");
}
namespace {
void configure_group(Fixture& f, const std::function<void(Project&)>& change = {})
{
    f.editor->apply("Synthetic replicated copies in separate comparison units", [&](Project& project) {
        project.schema_version = 3;
        project.required_features["replicated-definitions"] = 1;
        auto first = std::ranges::find(project.symbols, "chosen", &ProjectSymbol::id);
        first->binding = SymbolBinding::Local;
        first->name = "_LocalFirst";
        auto second = std::ranges::find(project.symbols, "duplicate", &ProjectSymbol::id);
        second->binding = SymbolBinding::Local;
        second->name = "_LocalSecond";
        std::erase_if(project.symbols, [](const auto& symbol) { return symbol.id == "neighbor"; });
        std::ranges::find(project.contributions, "whole", &Contribution::id)->size = 4;
        project.comparison_units = {
            {"copy-old", "old", "First", "copy-old.obj"},
            {"copy-other", "other-module", "Second", "copy-other.obj"},
            {"destination-unit", "new", "Destination", "yours.obj"}};
        project.diff_configuration =
            with_diff_pair(project.diff_configuration, "destination-unit", "chosen", "Function");
        project.extra_tables = {
            {"sources.csv",
             {"id", "label", "sha256", "records"},
             {{"synthetic", "Synthetic group", sha256("replicated move"), "1"}}},
            {"evidence/group.csv",
             {"id", "kind", "entity", "source", "record", "detail"},
             {{"group", "replicated-definition-v1", "chosen", "synthetic", "1",
               R"({"version":1,"linkage":"_Replicated","home":"first-copy","policy":"per-unit","verification_digest":""})"},
              {"first-copy", "replicated-copy-v1", "chosen", "synthetic", "1",
               R"({"version":1,"group":"group","unit_kind":"unit","unit":"copy-old"})"},
              {"second-copy", "replicated-copy-v1", "duplicate", "synthetic", "1",
               R"({"version":1,"group":"group","unit_kind":"unit","unit":"copy-other"})"}}}};
        if (change)
            change(project);
    });
}

void verify_group_refusal(Fixture& f, std::string_view expected)
{
    const auto saved = f.editor->draft().diff_configuration;
    const auto steps = f.editor->undo_labels().size();
    const auto snapshot = f.collect();
    std::string reason;
    try {
        d::move_symbol_owner(*f.editor, f.image, snapshot, "object:yours.obj", "chosen");
    } catch (const ValidationError& error) {
        reason = error.what();
    }
    need(reason == expected, "Unexpected replicated group refusal: " + reason);
    need(f.owner("chosen") == "old" && f.owner("duplicate") == "other-module" &&
         f.editor->draft().diff_configuration == saved && f.editor->undo_labels().size() == steps,
         "The refused move changed the group, its decisions or undo history");
}
}

TEST_CASE(replicated_group_moves_without_splitting_its_units)
{
    Fixture f(false, true);
    configure_group(f);
    const auto snapshot = f.collect();
    const auto steps = f.editor->undo_labels().size();
    std::vector<std::string> warnings;
    need(d::move_symbol_owner(*f.editor, f.image, snapshot, "object:yours.obj", "chosen", nullptr, &warnings),
         "The dedicated comparison units did not move together");
    need(!warnings.empty() && warnings.front().find("_Replicated") != std::string::npos &&
         warnings.front().find("All 2 copies move to New.") != std::string::npos,
         "The move did not report the group and its copies");
    need(f.owner("chosen") == "new" && f.owner("duplicate") == "new", "The replicated group was split");
    const auto group = replicated_definitions(f.editor->draft());
    need(group.copies.size() == 2 && group.copies[0].unit != group.copies[1].unit &&
         group.copies[0].module == "new" && group.copies[1].module == "new",
         "Moving the group changed the copy identities or left a stale owner");
    need(f.editor->undo_labels().size() == steps + 1 && f.editor->undo() &&
         f.owner("chosen") == "old" && f.owner("duplicate") == "other-module",
         "Undo did not restore both copy owners");
}
TEST_CASE(replicated_group_refuses_related_records)
{
    Fixture f(false, true);
    configure_group(f, [](Project& project) {
        const auto code = std::ranges::find_if(project.sections, [](const auto& section) {
            return section.start.value == 0x1000;
        });
        project.contributions.push_back({"initializer-code", "old", code->id, Rva{0x1000}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"initializer", "Initialize", {}, "initializer-code", Rva{0x1000},
                                   SymbolBinding::Local, SymbolKind::Function, 6});
        project.extra_tables[1].rows.push_back(
            {"related", "replicated-role-v1", "initializer", "synthetic", "1",
             R"({"version":1,"copy":"first-copy","role":"initializer","entity_kind":"symbol","unit_kind":"unit","unit":"copy-old","parent":""})"});
    });
    verify_group_refusal(f, "This replicated group has related symbols or relocations that need review before it can move.");
}
TEST_CASE(replicated_group_refuses_an_approved_policy)
{
    Fixture f(false, true);
    configure_group(f, [](Project& project) {
        const auto digest = sha256("synthetic policy");
        const auto review = R"({"version":1,"home":"first-copy","policy":"per-unit","linkage":"_Replicated","image_sha256":")" +
            project.image.sha256 + R"(","data_digest":")" + digest + R"(","lifecycle_digest":")" + digest +
            R"(","comparison_digest":")" + digest +
            R"(","address_identity":false,"initialization":false,"destruction":false,"runtime_scope":false,"nonhome_initializers":0,"nonhome_destructors":0,"nonhome_slots":0,"suppress_all_initializers":false})";
        project.extra_tables[1].rows.push_back(
            {"review", "replicated-policy-review-v1", "group", "synthetic", "1", review});
    });
    verify_group_refusal(f, "Review the approved policy before moving this replicated group.");
}
TEST_CASE(replicated_group_refuses_shared_bytes)
{
    Fixture f(false, true);
    configure_group(f, [](Project& project) {
        std::ranges::find(project.contributions, "whole", &Contribution::id)->size = 8;
    });
    verify_group_refusal(f, "A copy in this replicated group shares its bytes or object with other records.");
}
TEST_CASE(replicated_group_refuses_another_objects_definition)
{
    Fixture f(false, true);
    configure_group(f);
    create_module_testing::Bytes body;
    for (auto byte : f.image.read(Rva{0x3040}, 4))
        body.u(std::to_integer<unsigned>(byte), 1);
    testing::PdbDiffFixture::write(f.objects / "copy-other.obj",
        create_module_testing::coff({{".data", body, create_module_testing::data_flags, {}}},
                                     {{"_LocalSecond", 0, 1, 3, 0}}));
    verify_group_refusal(f, "Another module's object defines a copy in this replicated group.");
}
TEST_CASE(replicated_group_refuses_to_strand_a_local_reference)
{
    Fixture f(false, true);
    configure_group(f, [](Project& project) {
        project.contributions.push_back(
            {"leftover", "old", project.contributions.front().section_id, Rva{0x3010}, 4, SectionKind::Data, 1});
        project.references.push_back({"local-pointer", "leftover", Rva{0x3010}, RelocationKind::Dir32,
                                      "chosen", 0, {}});
    });
    verify_group_refusal(f, "Moving this replicated group would break a local relocation.");
}
TEST_CASE(crossing_field_is_refused_atomically)
{
    Fixture f;
    f.editor->apply("Synthetic crossing field", [](Project &project) {
        project.references.push_back({"crossing", "whole", Rva{0x1004}, RelocationKind::Dir32, "neighbor", 0, {}});
    });
    const auto before = f.editor->undo_labels().size();
    const auto capture = f.collect();
    bool refused = false;
    try
    {
        d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen");
    }
    catch (const ValidationError &)
    {
        refused = true;
    }
    need(refused && f.owner("chosen") == "old" && f.editor->draft().contributions.size() == 2 &&
             f.editor->undo_labels().size() == before,
         "A crossing field caused a partial owner move");
}
TEST_CASE(local_reference_is_not_stranded)
{
    Fixture f(true, false);
    f.editor->apply("Synthetic local reference", [](Project &project) {
        project.references.push_back({"incoming", "whole", Rva{0x1011}, RelocationKind::Dir32, "chosen", 0, {}});
    });
    const auto before = f.editor->undo_labels().size();
    const auto capture = f.collect();
    bool refused = false;
    try
    {
        d::move_symbol_owner(*f.editor, f.image, capture, "object:yours.obj", "chosen");
    }
    catch (const ValidationError &)
    {
        refused = true;
    }
    need(refused && f.owner("chosen") == "old" && f.editor->undo_labels().size() == before,
         "Moving a local symbol stranded an accepted reference");
}

} // namespace
int main(int argc, char **argv)
{
    if (argc == 3 && std::string_view(argv[1]) == "--fixture")
    {
        Fixture fixture(true, false, std::filesystem::path(argv[2]));
        return 0;
    }
    return diffzilla::test::run(argc, argv);
}
