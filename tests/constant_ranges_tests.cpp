// Create module's allocations for the constants that Watcom gives no name.
#include "constant_ranges.hpp"
#include "create_module.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/scan.hpp"
#include "json.hpp"
#include "table_leads_fixture.hpp"
#include "test_case.hpp"

#include <fstream>
#include <map>

namespace
{
using namespace diffzilla;
using namespace std::string_view_literals;
using testing::LeadCodeFixture;
using test::require;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
constexpr auto constants = LeadCodeFixture::constants;

struct Function {
    std::string name;
    std::vector<std::uint32_t> uses; // Offsets of constants. It pushes the address of each.
    unsigned number = 0;             // A value it loads, to make it differ.
};
LeadCodeFixture code(std::string_view bytes, const std::vector<Function>& functions)
{
    LeadCodeFixture f;
    for (const char c : bytes) f.constant_bytes.push_back(static_cast<std::byte>(c));
    for (const auto& function : functions) {
        f.name(function.name);
        for (const auto offset : function.uses) {
            f.code({0x68});
            f.address(constants + offset);
        }
        f.code({0xb0, function.number, 0xc3});
        while (f.size() % 4) f.code({0x90});
    }
    return f;
}
// A pointer in the constants. `original` has its value, and your object a relocation.
void point(LeadCodeFixture& f, std::uint32_t at, std::uint32_t rva)
{
    f.constant_fields[at] = rva;
    testing::put32(f.constant_bytes, at, LeadCodeFixture::base + rva);
}
struct World {
    test::TempDir folder{"constant-ranges"};
    std::vector<std::byte> bytes;
    PeImage image;
    std::unique_ptr<ProjectEditor> editor;
    d::ImageModeReport compared;
    d::CreateModulePlan plan;

    World(const LeadCodeFixture& original, const std::map<std::string, LeadCodeFixture>& objects,
          const std::function<void(Project&)>& change = {}, std::string compiler = "watcom10.6")
        : bytes(original.image()), image(parse_pe(bytes))
    {
        std::filesystem::create_directories(folder.path() / "objects");
        for (const auto& [name, object] : objects) write(name, object);
        auto project = original.project(bytes, std::move(compiler));
        if (change) change(project);
        derive_format_state(project);
        save_project_new(project, folder.path() / "project");
        editor = std::make_unique<ProjectEditor>(load_project_snapshot(folder.path() / "project"));
        preview();
    }
    void write(const std::string& name, const LeadCodeFixture& object) const
    {
        const auto contents = object.object();
        std::ofstream(folder.path() / "objects" / name, std::ios::binary)
            .write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));
    }
    ProjectReadView view() const { return ProjectReadView::retain(editor->retain_revision()); }
    void preview()
    {
        d::ImageModeOptions options;
        options.rebuilt_root = folder.path() / "objects";
        compared = d::collect_create_module(view(), image, options);
        plan = d::plan_create_module(view(), image, compared.inputs);
    }
    // Only the rows that `ticked` accepts.
    void select(const std::function<bool(const Json&)>& ticked)
    {
        std::vector<StableId> ids;
        for (const auto& object : plan.preview().at("objects"))
            for (const auto& row : object.at("review_rows"))
                if (row.at("selectable") == true && ticked(row)) ids.push_back(row.at("symbol"));
        plan = d::select_create_module_symbols(view(), image, plan, ids);
    }
    const ProjectReference* reference(std::uint32_t offset) const
    {
        for (const auto& row : editor->draft().references) if (row.source.value == constants + offset) return &row;
        return nullptr;
    }
    Json rows(std::string_view object = {}) const
    {
        Json out = Json::array();
        for (const auto& entry : plan.preview().at("objects"))
            if (object.empty() || entry.at("object").get<std::string>().ends_with(object))
                for (const auto& row : entry.at("review_rows"))
                    if (row.contains("constants")) out.push_back(row);
        return out;
    }
    void apply() { require(d::apply_create_module(*editor, image, plan), "Create module changed nothing"); }
    void scan()
    {
        constexpr std::uint64_t end = LeadCodeFixture::text + 0x200;
        (void)editor->apply("Scan", [&](Project& p) { (void)scan_references(p, image, {{}, {}, Rva{LeadCodeFixture::text}, end}); });
    }
    std::string problems() const
    {
        std::string out;
        for (const auto& row : check_project(editor->draft(), {}, &image)) out += row.code + " " + row.entity_id + ": " + row.message + "\n";
        return out;
    }
    const Contribution* at(std::uint32_t offset) const
    {
        for (const auto& c : editor->draft().contributions)
            if (c.rva.value <= constants + offset && constants + offset < c.rva.value + c.size) return &c;
        return nullptr;
    }
};
// "+0..+c ticked references", with the row's code behind it if there is one. The place is in the original.
std::string shape(const Json& rows)
{
    std::string out;
    for (const auto& row : rows) {
        const auto start = row.at("start").get<std::uint32_t>() - constants;
        out += (out.empty() ? "" : ", ") + std::to_string(start) + ".." + std::to_string(start + row.at("constants").at("size").get<std::uint32_t>())
            + (row.at("ticked") == true ? " ticked " : row.at("selectable") == true ? " offered " : " refused ")
            + row.at("constants").at("basis").get<std::string>();
        if (const auto why = row.at("code").get<std::string>(); !why.empty()) out += " " + why;
        require(row.at("ticked") == true || row.at("reason") != "", "an unticked range gives no reason: " + row.dump());
    }
    return out;
}
void expect(const World& world, std::string_view wanted, std::string_view object = {})
{
    const auto found = shape(world.rows(object));
    require(found == wanted, "found: " + found + "\nwanted: " + std::string(wanted));
}

void a_module_gets_the_constants_of_its_functions()
{
    // "between" has no reference, and the bytes behind "one" only align it.
    const auto original = code("one\0\0\0between\0\0\0two\0\0\0\0\0\0\0\xf8\x3f"sv, {{"first_", {0}}, {"second_", {16, 20}}});
    World world(original, {{"yours.obj", original}});
    expect(world, "0..28 ticked references");
    require(world.plan.preview().at("counts").at("constants") == 1 && world.plan.preview().at("counts").at("allocations") == 3, "the counts leave the range out");
    world.apply();
    require(world.problems().find("relocation-without-target") != std::string::npos, "the relocations had a target before the scan");
    world.scan();
    require(world.problems().empty(), "check still has:\n" + world.problems());
    const auto* owner = world.at(0);
    require(owner && owner->rva.value == constants && owner->size == 28 && owner->kind != SectionKind::Bss && !owner->provenance.empty(), "the allocation is another one");
    for (const auto& reference : world.editor->draft().references)
        require(reference.target_id == "anchor:" + owner->id, "a reference does not lead to the constants");
    const auto& tables = world.editor->draft().extra_tables;
    require(std::ranges::any_of(tables, [&](const auto& table) {
        return table.path.starts_with("evidence/") && std::ranges::any_of(table.rows, [&](const auto& row) {
            return row[1] == "create-module-v1" && Json::parse(row[5]).at("constants") == Json::array({{{"allocation", owner->id}, {"basis", "references"}}});
        });
    }), "the mapping does not say what shows the range");
    // Everything is there now, so the same command has nothing to add, and the comparison is as good as before.
    world.preview();
    expect(world, "");
    const auto report = Json::parse(world.compared.json);
    for (const auto& row : report.at("symbols"))
        if (row.at("name") == "first_" || row.at("name") == "second_") require(row.at("strict_percent") == 100, "a function differs: " + row.dump());
    save_project_new(world.editor->draft(), world.folder.path() / "applied");
    (void)export_project(load_project_snapshot(world.folder.path() / "applied"), world.image, world.folder.path() / "package");
}
void a_module_that_exists_gets_them_later()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0}}, {"second_", {4}}});
    const auto owned = [&](Project& project) {
        const auto module = original.owned(original.image());
        project.modules = module.modules;
        project.modules[0].object_path = "yours.obj";
        project.contributions = module.contributions;
        for (auto& symbol : project.symbols) symbol.contribution_id = "c";
    };
    World world(original, {{"yours.obj", original}}, owned);
    expect(world, "0..8 ticked references");
    world.apply();
    require(world.at(0) && world.at(0)->module_id == "m" && world.editor->draft().modules.size() == 1, "the range is in another module");
    world.scan();
    require(world.problems().empty(), "check has:\n" + world.problems());

    // The module has the first one already. Only the rest is new.
    World part(original, {{"yours.obj", original}}, [&](Project& project) {
        owned(project);
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value <= constants && s.end > constants; });
        project.contributions.push_back({"d", "m", section->id, Rva{constants}, 4, SectionKind::Data, 1});
    });
    expect(part, "4..8 ticked references");
}
void a_changed_text_does_not_move_the_others()
{
    const auto original = code("one\0ten\0much longer\0two\0six\0"sv, {{"first_", {0, 4, 20}}, {"second_", {8}}, {"third_", {24}}});
    const auto yours = code("one\0ten\0short\0two\0six\0"sv, {{"first_", {0, 4, 14}}, {"second_", {8}}, {"third_", {18}}});
    World world(original, {{"yours.obj", yours}});
    expect(world, "0..8 ticked references, 8..20 offered position constants-differ, 20..28 ticked references");
    world.apply();
    world.scan();
    require(!world.at(8) && world.at(20), "the changed text got an allocation");
    require(world.problems().find("relocation-without-target") != std::string::npos, "the reference to the changed text has a target:\n" + world.problems());

    // A text that your object does not have.
    World more(original, {{"yours.obj", code("one\0ten\0two\0six\0"sv, {{"first_", {0, 4, 8}}, {"second_", {}}, {"third_", {12}}})}});
    expect(more, "0..8 ticked references, 8..20 offered position constants-differ, 20..28 ticked references");
    require(more.rows()[1].at("reason").get<std::string>().starts_with("Your object has nothing here."), "the reason is another one: " + more.rows()[1].dump());
    require(more.rows()[1].at("object_name") == "12 bytes at 0x00402088, not in your object", "the row does not say where the constant is: " + more.rows()[1].dump());

    // Another text of the same length.
    World same(code("one\0abc\0two\0"sv, {{"first_", {0, 8}}, {"second_", {4}}}),
               {{"yours.obj", code("one\0xyz\0two\0"sv, {{"first_", {0, 8}}, {"second_", {4}}})}});
    expect(same, "0..4 ticked references, 4..8 offered position constants-differ, 8..12 ticked references");
}
void equal_bytes_at_the_end_do_not_make_an_owner()
{
    // The original's first module ends behind "one". Your object still has "two", which no function uses, and the
    // second module starts with the same text.
    const auto original = code("one\0two\0six\0"sv, {{"first_", {0}}, {"second_", {4, 8}}});
    const auto a = code("one\0two\0"sv, {{"first_", {0}}, {"unused_", {4}}}), b = code("two\0six\0"sv, {{"second_", {0, 4}}});
    World world(original, {{"a.obj", a}, {"b.obj", b}});
    expect(world, "0..4 ticked references, 4..8 refused contents constants-in-several-objects", "a.obj");
    expect(world, "4..12 ticked references", "b.obj");
    // Alone, nothing says that it is another module's.
    World alone(original, {{"a.obj", a}});
    expect(alone, "0..4 ticked references, 4..8 offered contents constants-not-referenced");
    // A module of the mapping leads to it, without its object in the comparison.
    World mapped(original, {{"a.obj", a}}, [&](Project& project) {
        project.modules.push_back({"m", "Other", "other.obj", "modules/m.toml"});
        auto& symbol = *std::ranges::find(project.symbols, "second_", &ProjectSymbol::name);
        symbol.contribution_id = "c";
        const auto section = std::ranges::find(project.sections, Rva{LeadCodeFixture::text}, &LogicalSection::start);
        project.contributions.push_back({"c", "m", section->id, *symbol.rva, 13, SectionKind::Code, 4});
        project.references.push_back({"r", "c", Rva{symbol.rva->value + 1}, RelocationKind::Dir32, {}, 0, Rva{constants + 4}, diffzilla::ReferenceState::Accepted});
    });
    expect(mapped, "0..4 ticked references, 4..8 offered contents constants-used-elsewhere");
}
void two_objects_with_equal_constants()
{
    const auto original = code("tag\0two\0tag\0two\0"sv, {{"first_", {0, 4}}, {"second_", {8, 12}}});
    const auto a = code("tag\0two\0"sv, {{"first_", {0, 4}}}), b = code("tag\0two\0"sv, {{"second_", {0, 4}}});
    World world(original, {{"a.obj", a}, {"b.obj", b}});
    expect(world, "0..8 ticked references", "a.obj");
    expect(world, "8..16 ticked references", "b.obj");
    world.apply();
    world.scan();
    require(world.problems().empty() && world.at(0)->module_id != world.at(8)->module_id, "the constants have the wrong owners:\n" + world.problems());

    // Both lead to the same bytes: at most one of the objects can be in the original.
    World both(code("tag\0two\0"sv, {{"first_", {0, 4}}, {"second_", {0, 4}}}), {{"a.obj", a}, {"b.obj", b}});
    expect(both, "0..8 refused references constants-in-several-objects", "a.obj");
    expect(both, "0..8 refused references constants-in-several-objects", "b.obj");
}
void functions_that_disagree_show_no_place()
{
    const auto original = code("tag\0tag\0"sv, {{"first_", {0}}, {"second_", {4}}});
    World world(original, {{"yours.obj", code("tag\0tag\0"sv, {{"first_", {4}}, {"second_", {0}}})}});
    expect(world, "4..8 refused contents constants-disorder, 0..4 refused contents constants-disorder");
}
void a_name_or_another_module_stops_a_range()
{
    const auto original = code("one\0two\0six\0"sv, {{"first_", {0, 8}}});
    World named(original, {{"yours.obj", original}}, [](Project& project) {
        project.symbols.push_back({"value", "Value", {}, {}, Rva{constants + 5}, SymbolBinding::External, SymbolKind::Data});
    });
    expect(named, "0..4 ticked references, 4..8 refused references constants-with-a-name, 8..12 offered references constants-with-a-name");
    World elsewhere(original, {{"yours.obj", original}}, [](Project& project) {
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value <= constants && s.end > constants; });
        project.modules.push_back({"m", "Other", "other.obj", "modules/m.toml"});
        project.contributions.push_back({"d", "m", section->id, Rva{constants + 8}, 8, SectionKind::Data, 1});
    });
    expect(elsewhere, "0..8 ticked references, 8..12 refused references constants-overlap");
}
void a_named_variable_can_follow_the_constants()
{
    auto original = code("one\0six\0\1\2\3\4"sv, {{"first_", {0}}, {"second_", {8}}});
    auto yours = original;
    yours.constant_names["_table"] = 8;
    World world(original, {{"yours.obj", yours}}, [](Project& project) {
        project.symbols.push_back({"table", "_table", {}, {}, Rva{constants + 8}, SymbolBinding::External, SymbolKind::Data, 4});
    });
    // The variable is the other side, so what is in between belongs to the module, and the variable has its own row.
    expect(world, "0..8 ticked references");
    world.apply();
    require(world.at(8) && world.at(8)->rva.value == constants + 8, "the variable is in the range");
}
void a_table_in_the_data_shows_its_texts()
{
    // "one", "two", and a variable with a pointer to each. No function uses them.
    const auto build = [](std::string_view texts, std::uint32_t first, std::uint32_t second) {
        auto f = code(texts, {{"first_", {}}});
        point(f, 8, constants + first);
        point(f, 12, constants + second);
        return f;
    };
    const auto original = build("one\0two\0\0\0\0\0\0\0\0\0"sv, 0, 4);
    const auto table = [](Project& project) {
        project.symbols.push_back({"table", "_table", {}, {}, Rva{constants + 8}, SymbolBinding::External, SymbolKind::Data, 8});
    };
    auto yours = original;
    yours.constant_names["_table"] = 8;
    World world(original, {{"yours.obj", yours}}, table);
    expect(world, "0..8 ticked references");
    world.apply();
    require(world.at(0) && world.at(0)->rva.value == constants && world.at(0)->size == 8, "the texts have no allocation");

    // The table leads to other texts than yours, so it shows nothing about them.
    World changed(build("abc\0xyz\0\0\0\0\0\0\0\0\0"sv, 0, 4), {{"yours.obj", yours}}, table);
    expect(changed, "4..8 refused contents constants-end-unknown");
}
void a_pointer_has_to_lead_to_the_same_place()
{
    // The constants: "one", a pointer, "two".
    const auto build = [](std::uint32_t target) {
        auto f = code("one\0\0\0\0\0two\0"sv, {{"first_", {0, 8}}, {"second_", {}}});
        point(f, 4, target);
        return f;
    };
    const auto second = LeadCodeFixture::text + build(0).functions.at("second_");
    const auto original = build(second);
    World world(original, {{"yours.obj", original}});
    expect(world, "0..12 ticked references");
    world.apply();
    world.scan();
    require(world.problems().empty(), "check has:\n" + world.problems());
    const auto pointer = std::ranges::find(world.editor->draft().references, Rva{constants + 4}, &ProjectReference::source);
    require(pointer != world.editor->draft().references.end() && pointer->target_id == "second_" && pointer->addend == 0
                && pointer->contribution_id == world.at(0)->id, "the pointer has no relocation");
    // Into the constants themselves.
    const auto inner = build(constants + 8);
    World self(inner, {{"yours.obj", inner}});
    self.apply();
    const auto own = std::ranges::find(self.editor->draft().references, Rva{constants + 4}, &ProjectReference::source);
    require(own != self.editor->draft().references.end() && own->target_id == "anchor:" + self.at(0)->id && own->addend == 8, "the pointer into the constants has no relocation");

    World elsewhere(build(LeadCodeFixture::text), {{"yours.obj", original}});
    expect(elsewhere, "4..8 refused contents constants-end-unknown, 8..12 ticked references");
    World wrong_inside(build(constants), {{"yours.obj", inner}});
    require(shape(wrong_inside.rows()).find("constants-disorder") != std::string::npos || shape(wrong_inside.rows()).find("constants-pointer") != std::string::npos,
            "a pointer to another constant is accepted: " + shape(wrong_inside.rows()));
    World unknown(original, {{"yours.obj", original}}, [](Project& project) {
        std::erase_if(project.symbols, [](const auto& symbol) { return symbol.name == "second_"; });
    });
    expect(unknown, "0..4 ticked references, 4..8 offered references constants-pointer, 8..12 ticked references");
}
// Texts that nothing refers to, such as a file name that __FILE__ left behind.
void a_text_behind_the_last_reference_is_not_certain()
{
    const auto original = code("one\0two\0six\0"sv, {{"first_", {0}}, {"second_", {4, 8}}});
    const auto a = code("one\0two\0"sv, {{"first_", {0}}}), b = code("two\0six\0"sv, {{"second_", {0, 4}}});
    World alone(original, {{"a.obj", a}});
    expect(alone, "0..4 ticked references, 4..8 offered contents constants-not-referenced");
    require(alone.rows()[1].at("reason").get<std::string>().find("nothing in this module leads to them") != std::string::npos, "the reason is another one");
    World unreadable(original, {{"a.obj", a}});
    const auto broken = unreadable.folder.path() / "objects" / "b.obj";
    std::ofstream(broken, std::ios::binary) << "L\x01";
    std::filesystem::last_write_time(broken, std::filesystem::last_write_time(broken) - std::chrono::minutes(1));
    unreadable.preview();
    expect(unreadable, "0..4 offered references owner-not-certain, 4..8 offered contents constants-not-referenced", "a.obj");
    // It takes nothing from the module that has it, and that module takes nothing from the first text.
    World world(original, {{"a.obj", a}, {"b.obj", b}});
    expect(world, "0..4 ticked references, 4..8 refused contents constants-in-several-objects", "a.obj");
    expect(world, "4..12 ticked references", "b.obj");
    // In front of another reference it is certain.
    const auto both = code("one\0two\0six\0"sv, {{"first_", {0, 8}}});
    World proved(both, {{"a.obj", both}});
    expect(proved, "0..12 ticked references");
    // Zeros up to the next aligned address can't be another module's.
    const auto aligned = code("a\0\0\0\0\0\0\0"sv, {{"first_", {0}}});
    World zeros(aligned, {{"a.obj", aligned}});
    expect(zeros, "0..4 ticked references, 4..8 offered contents constants-not-referenced");
    // Behind a number. The bytes of a number are no text, and nothing divides a table.
    const auto number = code("\0\0\0\0\0\0\xf8\x3f" "file.cpp\0"sv, {{"first_", {0}}});
    World behind(number, {{"a.obj", number}});
    expect(behind, "0..8 ticked references, 8..17 offered contents constants-not-referenced");
    const auto numbers = code("\0\0\0\0\0\0\xf8\x3f" "file.cpp\0\0\0\0\0\0\0\0\0\0\0\x40"sv, {{"first_", {0}}});
    World more(numbers, {{"a.obj", numbers}});
    expect(more, "0..8 ticked references, 8..28 offered contents constants-not-referenced");
    const auto table = code("\1\0\0\0\2\0\0\0\3\0\0\0"sv, {{"first_", {0}}});
    World whole(table, {{"a.obj", table}});
    expect(whole, "0..12 ticked references");
}
void a_place_away_from_the_others_is_not_certain()
{
    // The second function of the original uses the "tag" of another module.
    const auto original = code("one\0two\0six\0ten\0tag\0"sv, {{"first_", {0, 4, 8}}, {"second_", {16}}});
    const auto yours = code("one\0two\0six\0tag\0"sv, {{"first_", {0, 4, 8}}, {"second_", {12}}});
    World world(original, {{"yours.obj", yours}});
    expect(world, "0..12 ticked references, 12..16 refused contents constants-end-unknown, 16..20 offered references constants-one-reference");
    require(world.rows()[2].at("reason").get<std::string>().find("several others") != std::string::npos, "the reason is another one");
    // It takes nothing from an object that has the text either.
    const auto other = code("ten\0tag\0"sv, {{"third_", {0, 4}}});
    auto both = code("one\0two\0six\0ten\0tag\0"sv, {{"first_", {0, 4, 8}}, {"second_", {16}}, {"third_", {12, 16}}});
    World two(both, {{"yours.obj", yours}, {"other.obj", other}});
    expect(two, "12..16 ticked references, 16..20 offered references constants-used-elsewhere", "other.obj");
    // Between two groups it is this module's.
    World inside(code("one\0two\0x\0\0\0tag\0y\0\0\0six\0ten\0"sv, {{"first_", {0, 4}}, {"second_", {12}}, {"third_", {20, 24}}}),
                 {{"yours.obj", code("one\0two\0tag\0six\0ten\0"sv, {{"first_", {0, 4}}, {"second_", {8}}, {"third_", {12, 16}}})}});
    expect(inside, "0..8 ticked references, 8..12 offered position constants-differ, 12..16 ticked references, "
                   "16..20 offered position constants-differ, 20..28 ticked references");
}
void functions_that_use_another_copy_change_nothing()
{
    // The original has "tag" and "two" twice, and one function uses the copies of the next module.
    const auto original = code("one\0tag\0two\0six\0ten\0end\0tag\0two\0"sv, {{"first_", {0, 12, 16, 20}}, {"second_", {24, 28}}});
    World world(original, {{"yours.obj", code("one\0tag\0two\0six\0ten\0end\0"sv, {{"first_", {0, 12, 16, 20}}, {"second_", {4, 8}}})}});
    expect(world, "0..24 ticked references");
}
void a_text_that_only_your_object_has()
{
    // Yours has "two" three times, the original twice. Each of them can be the one that is not there.
    const auto original = code("one\0two\0two\0six\0"sv, {{"first_", {0, 4}}, {"second_", {8, 12}}});
    World world(original, {{"yours.obj", code("one\0two\0two\0two\0six\0"sv, {{"first_", {0, 4}}, {"second_", {12, 16}}})}});
    expect(world, "0..8 ticked references, 8..16 ticked references");
}
void a_pointer_shows_more_constants()
{
    // A pointer to "six", which no function uses.
    auto original = code("\0\0\0\0one\0two\0six\0"sv, {{"first_", {0, 4}}});
    point(original, 0, constants + 12);
    World world(original, {{"yours.obj", original}});
    expect(world, "0..16 ticked references");

    // The original's pointer leads to an equal text behind it.
    const auto build = [](std::uint32_t target) {
        auto f = code("one\0\0\0\0\0tag\0six\0tag\0"sv, {{"first_", {0, 4, 12, 16}}});
        point(f, 4, constants + target);
        return f;
    };
    World copy(build(16), {{"yours.obj", build(8)}});
    expect(copy, "0..20 offered references constants-pointer");
    require(copy.rows()[0].at("reason").get<std::string>().find("leads to another place in CONST") != std::string::npos, "the reason is another one");
}
void a_pointer_to_a_variable_without_a_name()
{
    const auto build = [](std::uint32_t target) {
        auto f = code("one\0\0\0\0\0two\0"sv, {{"first_", {0, 8}}});
        point(f, 4, target);
        return f;
    };
    const auto unset = build(LeadCodeFixture::unset + 8);
    // Wherever the original's leads, even into code.
    for (const auto target : {LeadCodeFixture::unset + 8, LeadCodeFixture::unset + 0x10, LeadCodeFixture::text}) {
        World world(build(target), {{"yours.obj", unset}});
        expect(world, "0..4 ticked references, 4..8 offered references constants-pointer, 8..12 ticked references");
        require(world.rows()[1].at("reason").get<std::string>().find("a variable without a name in _BSS") != std::string::npos,
                "the reason is another one: " + world.rows()[1].dump());
    }
    // Behind a name of the same section, the name shows the place.
    const auto named = [](Project& project) {
        project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data, 4});
    };
    const auto data = build(LeadCodeFixture::data + 2);
    World right(data, {{"yours.obj", data}}, named);
    expect(right, "0..12 ticked references");
    World wrong(build(LeadCodeFixture::data + 1), {{"yours.obj", data}}, named);
    expect(wrong, "4..8 refused contents constants-end-unknown, 8..12 ticked references");
    World unknown(data, {{"yours.obj", data}});
    expect(unknown, "0..4 ticked references, 4..8 offered references constants-pointer, 8..12 ticked references");
}
void a_pointer_to_a_static_needs_the_static()
{
    auto original = code("one\0\0\0\0\0two\0"sv, {{"first_", {0, 8}}, {"second_", {}}});
    point(original, 4, LeadCodeFixture::text + original.functions.at("second_"));
    original.statics = {"second_"};
    const auto local = [](Project& project) { testing::symbol_of(project, "second_").binding = SymbolBinding::Local; };
    World world(original, {{"yours.obj", original}}, local);
    world.select([](const Json&) { return true; });
    world.apply();
    require(world.reference(4) && world.reference(4)->target_id == "second_", "the pointer has no relocation");
    World without(original, {{"yours.obj", original}}, local);
    require(without.plan.preview().dump().find("second_") != std::string::npos, "the static is not in the review");
    without.select([](const Json& row) { return row.at("symbol") != "second_"; });
    require(without.rows()[0].at("note").get<std::string>().starts_with("1 pointer in these constants is left as a number"), "nothing says that the pointer is left out");
    without.apply();
    require(without.at(0) && !without.reference(4), "the pointer leads to a static that the module does not have");
}
void a_relocation_that_is_there_joins_the_range()
{
    // Someone rejected it, and that stays.
    auto original = code("one\0\0\0\0\0two\0"sv, {{"first_", {0, 8}}, {"second_", {}}});
    const Rva second{LeadCodeFixture::text + original.functions.at("second_")};
    point(original, 4, second.value);
    World world(original, {{"yours.obj", original}}, [&](Project& project) {
        project.references.push_back({"r", "", Rva{constants + 4}, RelocationKind::Dir32, "second_", 0, second, diffzilla::ReferenceState::Rejected});
    });
    world.apply();
    require(world.reference(4) && world.reference(4)->id == "r" && world.reference(4)->contribution_id == world.at(0)->id, "the relocation has no allocation");
    require(std::ranges::count(world.editor->draft().references, Rva{constants + 4}, &ProjectReference::source) == 1, "the pointer has two relocations");
}
void a_review_of_one_symbol_has_no_constants()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0, 4}}});
    World world(original, {{"yours.obj", original}});
    world.plan = d::plan_create_module(world.view(), world.image, world.compared.inputs, {}, nullptr, "first_");
    require(!world.plan.preview().at("objects").empty(), "the symbol has no review");
    expect(world, "");
}
void an_object_outside_the_review_still_counts()
{
    const auto original = code("tag\0two\0"sv, {{"first_", {0, 4}}, {"second_", {0, 4}}});
    World world(original, {{"a.obj", code("tag\0two\0"sv, {{"first_", {0, 4}}})}, {"b.obj", code("tag\0two\0"sv, {{"second_", {0, 4}}})}});
    std::vector<std::string> only;
    for (const auto& object : world.plan.preview().at("objects"))
        if (object.at("object").get<std::string>().ends_with("a.obj")) only.push_back(object.at("key"));
    world.plan = d::plan_create_module(world.view(), world.image, world.compared.inputs, only);
    expect(world, "0..8 refused references constants-in-several-objects");
}
void a_text_inside_another_objects_text()
{
    // The one is the end of the other, and only one of the objects can have it.
    const auto original = code("a_long_text\0"sv, {{"first_", {0}}, {"second_", {7}}});
    World world(original, {{"a.obj", code("a_long_text\0"sv, {{"first_", {0}}})}, {"b.obj", code("text\0"sv, {{"second_", {0}}})}});
    expect(world, "0..12 refused references constants-in-several-objects", "a.obj");
    expect(world, "7..12 refused references constants-in-several-objects", "b.obj");
}
void other_modules_uses_count_unless_they_are_rejected()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0, 4}}, {"second_", {4}}});
    const auto yours = code("one\0two\0"sv, {{"first_", {0, 4}}});
    const auto used = [&](diffzilla::ReferenceState state) {
        return [&, state](Project& project) {
            project.modules.push_back({"m", "Other", "other.obj", "modules/m.toml"});
            auto& symbol = testing::symbol_of(project, "second_");
            symbol.contribution_id = "c";
            const auto section = std::ranges::find(project.sections, Rva{LeadCodeFixture::text}, &LogicalSection::start);
            project.contributions.push_back({"c", "m", section->id, *symbol.rva, 8, SectionKind::Code, 4});
            project.references.push_back({"r", "c", Rva{symbol.rva->value + 1}, RelocationKind::Dir32, {}, 0, Rva{constants + 4}, state});
        };
    };
    World accepted(original, {{"yours.obj", yours}}, used(diffzilla::ReferenceState::Accepted));
    expect(accepted, "0..4 ticked references, 4..8 offered references constants-used-elsewhere");
    World rejected(original, {{"yours.obj", yours}}, used(diffzilla::ReferenceState::Rejected));
    expect(rejected, "0..8 ticked references");

    // A table of another object leads to them. The module that has the table left the pointer as a number.
    auto tables = code("one\0two\0\0\0\0\0"sv, {{"first_", {0, 4}}, {"second_", {}}});
    point(tables, 8, constants + 4);
    auto table = code("six\0\0\0\0\0"sv, {{"second_", {}}});
    point(table, 4, constants);
    table.constant_names["_table"] = 4;
    World data(tables, {{"a.obj", yours}, {"b.obj", table}}, [](Project& project) {
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value <= constants && s.end > constants; });
        project.modules.push_back({"m", "Table", "b.obj", "modules/m.toml"});
        project.contributions.push_back({"c", "m", section->id, Rva{constants + 8}, 4, SectionKind::Data, 1});
        project.symbols.push_back({"table", "_table", {}, "c", Rva{constants + 8}, SymbolBinding::External, SymbolKind::Data, 4});
    });
    expect(data, "0..4 ticked references, 4..8 offered references constants-used-elsewhere", "a.obj");
}
void a_name_without_a_size_can_be_an_array()
{
    const auto original = code("\1\2\3\4one\0six\0"sv, {{"first_", {4, 8}}});
    const std::map<std::string, LeadCodeFixture> yours{{"yours.obj", code("one\0six\0"sv, {{"first_", {0, 4}}})}};
    const auto named = [](std::optional<std::uint64_t> size, SymbolKind kind = SymbolKind::Data) {
        return [=](Project& project) { project.symbols.push_back({"value", "_table", {}, {}, Rva{constants}, SymbolBinding::External, kind, size}); };
    };
    World open(original, yours, named({}));
    expect(open, "4..12 offered references constants-with-a-name");
    require(open.rows()[0].at("reason").get<std::string>().find("_table in front of these bytes without its size") != std::string::npos, "the reason is another one");
    World sized(original, yours, named(4));
    expect(sized, "4..12 ticked references");
    // The object of the variable is in the comparison and gives its size.
    auto owner = code("\1\2\3\4"sv, {{"second_", {}}});
    owner.constant_names["_table"] = 0;
    auto with_owner = yours;
    with_owner.emplace("b.obj", owner);
    World compared(original, with_owner, named({}));
    expect(compared, "4..12 ticked references", "yours.obj");
    // And shows that it reaches into them.
    auto larger = code("\1\2\3\4one\0"sv, {{"second_", {}}});
    larger.constant_names["_table"] = 0;
    with_owner.at("b.obj") = larger;
    World reaches(original, with_owner, named({}));
    expect(reaches, "4..8 refused references constants-with-a-name, 8..12 ticked references", "yours.obj");
    // Constants of another object are between them.
    World behind(code("\1\2\3\4ten\0two\0one\0six\0"sv, {{"first_", {12, 16}}, {"second_", {4, 8}}}),
                 {{"yours.obj", yours.at("yours.obj")}, {"b.obj", code("ten\0two\0"sv, {{"second_", {0, 4}}})}}, named({}));
    expect(behind, "4..12 offered references constants-with-a-name", "b.obj");
    expect(behind, "12..20 ticked references", "yours.obj");
    // Another name behind it ends it.
    World ended(code("\1\2\3\4\5\6\7\0one\0six\0"sv, {{"first_", {8, 12}}}), yours, [&](Project& project) {
        named({})(project);
        project.symbols.push_back({"other", "_other", {}, {}, Rva{constants + 4}, SymbolBinding::External, SymbolKind::Data, 4});
    });
    expect(ended, "8..16 ticked references");
}
void the_end_of_a_range_is_a_target_for_its_own_module()
{
    // The first function walks over the texts, and the second one uses what is behind them.
    const auto original = code("one\0two\0six\0"sv, {{"first_", {0, 4, 8}}, {"second_", {8}}});
    World world(original, {}, [&](Project& project) {
        const auto code_section = std::ranges::find(project.sections, Rva{LeadCodeFixture::text}, &LogicalSection::start);
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value <= constants && s.end > constants; });
        const auto second = LeadCodeFixture::text + original.functions.at("second_");
        project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
        project.contributions = {{"ca", "a", code_section->id, Rva{LeadCodeFixture::text}, second - LeadCodeFixture::text, SectionKind::Code, 4},
                                 {"cb", "b", code_section->id, Rva{second}, 8, SectionKind::Code, 4},
                                 {"d", "a", section->id, Rva{constants}, 8, SectionKind::Data, 1}};
        testing::symbol_of(project, "first_").contribution_id = "ca";
        testing::symbol_of(project, "second_").contribution_id = "cb";
    });
    world.scan();
    unsigned seen = 0;
    for (const auto& row : world.editor->draft().references) {
        if (row.observed_target != Rva{constants + 8}) continue;
        ++seen;
        require(row.contribution_id == "ca" ? row.target_id == "anchor:d" && row.addend == 8 : row.target_id.empty(),
                "the end of the range is wrong for " + row.contribution_id + ": " + row.target_id);
    }
    require(seen == 2, "the scan did not find both references");
}
void one_reference_of_a_changed_function_is_not_enough()
{
    const auto original = code("\7\0\0\0"sv, {{"first_", {0}, 1}});
    World world(original, {{"yours.obj", code("\7\0\0\0"sv, {{"first_", {0}, 2}})}});
    expect(world, "0..4 offered references constants-one-reference");
    // The user can decide.
    std::vector<StableId> ticked;
    for (const auto& row : world.plan.preview().at("objects")[0].at("review_rows"))
        if (row.at("selectable") == true) ticked.push_back(row.at("symbol"));
    world.plan = d::select_create_module_symbols(world.view(), world.image, world.plan, ticked);
    expect(world, "0..4 ticked references constants-one-reference");
}
// The window compares first, and prepares the review from what that comparison retained.
void a_review_from_retained_results_has_them_too()
{
    const auto original = code("one\0two\0six\0"sv, {{"first_", {0, 4}}});
    World world(original, {{"yours.obj", code("one\0two\0six\0"sv, {{"first_", {0, 4}}, {"unused_", {8}}})}});
    expect(world, "0..8 ticked references, 8..12 offered contents constants-not-referenced");
    d::ImageModeOptions options;
    options.rebuilt_root = world.folder.path() / "objects";
    const auto first = d::image_mode_report(world.view(), world.image, options);
    options.previous_inputs = options.retained = first.inputs;
    options.reuse_inputs = options.rebind_retained = options.capture_create_module = true;
    world.compared = d::image_mode_report(world.view(), world.image, options);
    world.plan = d::plan_create_module(world.view(), world.image, world.compared.inputs);
    expect(world, "0..8 ticked references, 8..12 offered contents constants-not-referenced");
}
void unticked_constants_are_not_added()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0, 4}}});
    World world(original, {{"yours.obj", original}});
    const auto all = world.plan;
    std::vector<StableId> symbols, ranges;
    for (const auto& row : world.plan.preview().at("objects")[0].at("review_rows"))
        if (row.at("selectable") == true) (row.contains("constants") ? ranges : symbols).push_back(row.at("symbol"));
    world.plan = d::select_create_module_symbols(world.view(), world.image, all, symbols);
    world.apply();
    require(!world.at(0) && world.editor->draft().contributions.size() == 1, "an unticked range is in the mapping");
    // Only the constants.
    World only(original, {{"yours.obj", original}});
    ranges.clear();
    for (const auto& row : only.rows()) ranges.push_back(row.at("symbol"));
    only.plan = d::select_create_module_symbols(only.view(), only.image, only.plan, ranges);
    only.apply();
    require(only.at(0) && only.editor->draft().contributions.size() == 1 && only.editor->draft().modules.size() == 1, "the constants alone make no module");
}
void an_object_that_changed_adds_no_constants()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0, 4}}});
    World world(original, {{"yours.obj", original}});
    world.write("yours.obj", code("one\0two\0six\0"sv, {{"first_", {0, 4}}}));
    const auto current = d::current_create_module_plan(world.view(), world.image, world.plan);
    require(!current.preview().at("counts").contains("constants") && current.preview().at("counts").at("allocations") == 0, "the counts still have the range");
    for (const auto& change : current.preview().at("changes")) require(change.at("kind") != "allocation", "an allocation is still a change");
    for (const auto& row : current.preview().at("objects")[0].at("review_rows"))
        require(row.at("ticked") == false && row.at("code") == "object-changed", "a row is still ticked: " + row.dump());
}
void zero_filled_bytes_are_no_constants()
{
    // Two places that agree, behind the bytes that the file has for the section.
    const auto fixture = code("\0\0\0\0\0\0\0\0"sv, {{"first_", {0, 4}}});
    auto bytes = fixture.image();
    const auto image = parse_pe(bytes);
    const auto object = d::parse_coff(fixture.object(), d::object_limits("watcom10.6"));
    std::uint32_t end = 0;
    for (const auto& section : image.sections())
        if (section.rva == LeadCodeFixture::data) end = section.rva + section.raw_size;
    const auto constants_section = static_cast<std::uint32_t>(std::ranges::find(object.sections(), "CONST", &d::Section::name) - object.sections().begin());
    d::ConstantSurroundings around;
    around.place_of = [](std::size_t) { return std::optional<std::uint32_t>{}; };
    around.referenced = [](auto, auto) { return true; };
    around.obstacles = [](auto, auto) { return std::vector<d::ConstantObstacle>{}; };
    const auto ranges = [&](std::uint32_t rva) {
        return d::find_constant_ranges(object, image, {{constants_section, 0, rva, true}, {constants_section, 4, rva + 4, true}}, around);
    };
    require(ranges(constants).size() == 1 && ranges(constants)[0].code.empty(), "the same bytes in the file are not found");
    for (const auto& range : ranges(end)) require(!range.code.empty() && range.basis != d::ConstantBasis::References, "zero-filled bytes are constants");
}
void a_microsoft_project_gets_none()
{
    const auto original = code("one\0two\0"sv, {{"first_", {0, 4}}});
    World world(original, {{"yours.obj", original}}, {}, "msvc6");
    expect(world, "");
    require(world.plan.preview().dump().find("constants") == std::string::npos, "the preview speaks of constants");
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_changed_text_does_not_move_the_others", a_changed_text_does_not_move_the_others},
        {"a_microsoft_project_gets_none", a_microsoft_project_gets_none},
        {"a_module_gets_the_constants_of_its_functions", a_module_gets_the_constants_of_its_functions},
        {"a_module_that_exists_gets_them_later", a_module_that_exists_gets_them_later},
        {"a_name_or_another_module_stops_a_range", a_name_or_another_module_stops_a_range},
        {"a_name_without_a_size_can_be_an_array", a_name_without_a_size_can_be_an_array},
        {"a_named_variable_can_follow_the_constants", a_named_variable_can_follow_the_constants},
        {"a_place_away_from_the_others_is_not_certain", a_place_away_from_the_others_is_not_certain},
        {"a_pointer_has_to_lead_to_the_same_place", a_pointer_has_to_lead_to_the_same_place},
        {"a_pointer_shows_more_constants", a_pointer_shows_more_constants},
        {"a_pointer_to_a_static_needs_the_static", a_pointer_to_a_static_needs_the_static},
        {"a_pointer_to_a_variable_without_a_name", a_pointer_to_a_variable_without_a_name},
        {"a_relocation_that_is_there_joins_the_range", a_relocation_that_is_there_joins_the_range},
        {"a_review_from_retained_results_has_them_too", a_review_from_retained_results_has_them_too},
        {"a_review_of_one_symbol_has_no_constants", a_review_of_one_symbol_has_no_constants},
        {"a_table_in_the_data_shows_its_texts", a_table_in_the_data_shows_its_texts},
        {"a_text_behind_the_last_reference_is_not_certain", a_text_behind_the_last_reference_is_not_certain},
        {"a_text_inside_another_objects_text", a_text_inside_another_objects_text},
        {"a_text_that_only_your_object_has", a_text_that_only_your_object_has},
        {"an_object_outside_the_review_still_counts", an_object_outside_the_review_still_counts},
        {"an_object_that_changed_adds_no_constants", an_object_that_changed_adds_no_constants},
        {"equal_bytes_at_the_end_do_not_make_an_owner", equal_bytes_at_the_end_do_not_make_an_owner},
        {"functions_that_disagree_show_no_place", functions_that_disagree_show_no_place},
        {"functions_that_use_another_copy_change_nothing", functions_that_use_another_copy_change_nothing},
        {"one_reference_of_a_changed_function_is_not_enough", one_reference_of_a_changed_function_is_not_enough},
        {"other_modules_uses_count_unless_they_are_rejected", other_modules_uses_count_unless_they_are_rejected},
        {"the_end_of_a_range_is_a_target_for_its_own_module", the_end_of_a_range_is_a_target_for_its_own_module},
        {"two_objects_with_equal_constants", two_objects_with_equal_constants},
        {"unticked_constants_are_not_added", unticked_constants_are_not_added},
        {"zero_filled_bytes_are_no_constants", zero_filled_bytes_are_no_constants},
    });
}
