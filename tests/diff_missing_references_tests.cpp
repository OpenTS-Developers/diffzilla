// Observed references, how they are shown, and which ones the mapping can take as they are.
#include "diff_missing_references.hpp"
#include "diff_project.hpp"

#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_unified.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include "synthetic_pe.hpp"
#include "test_case.hpp"

#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::require;

constexpr std::uint64_t base = 0x400000;
constexpr std::uint32_t table = 0x2100, first = 0x2200, second = 0x2210;

// A table of six pointers. Your object relocates every slot; the mapping has a reference for none of them, except
// a stale one in the last slot.
std::vector<std::byte> original_bytes()
{
    testing::SyntheticPe pe;
    pe.imports = pe.declare_table = false;
    auto bytes = pe.build();
    const std::uint32_t slots[] = {first, first + 4, second, first, first, first};
    for (std::size_t n = 0; n < 6; ++n)
        testing::put32(bytes, testing::SyntheticPe::at(table + 4 * static_cast<std::uint32_t>(n)), static_cast<std::uint32_t>(base + slots[n]));
    return bytes;
}
struct Fixture {
    test::TempDir temp{"missing-references"};
    std::vector<std::byte> bytes = original_bytes();
    PeImage image = parse_pe(bytes);
    std::unique_ptr<ProjectEditor> editor;
    d::SymbolInput original, rebuilt;

    explicit Fixture(bool owned = true)
    {
        const testing::SyntheticPe pe;
        auto project = create_project(image, "Missing references", "original.exe");
        const auto rdata = std::ranges::find(project.sections, Rva{0x2000}, &LogicalSection::start);
        require(rdata != project.sections.end(), "The fixture has no .rdata section");
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        project.contributions = {{"c", "unit", rdata->id, Rva{table}, 0x200, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"table", "Table", {}, owned ? "c" : "", Rva{table}, SymbolBinding::External, SymbolKind::Data, 24},
                           {"a", "First", {}, "c", Rva{first}, SymbolBinding::External, SymbolKind::Data, 8},
                           {"b", "Second", {}, "c", Rva{second}, SymbolBinding::External, SymbolKind::Data, 4}};
        project.references = {{"stale", "c", Rva{table + 20}, RelocationKind::Dir32, "a", 0, Rva{first}}};
        save_project_new(project, temp.path() / "project");
        editor = std::make_unique<ProjectEditor>(load_project_snapshot(temp.path() / "project"));

        original.name = "Table";
        original.native_symbol = "table";
        original.storage = rebuilt.storage = d::Storage::ReadOnlyData;
        original.address = base + table;
        original.size = rebuilt.size = 24;
        original.bytes.assign(bytes.begin() + static_cast<std::ptrdiff_t>(pe.at(table)),
                              bytes.begin() + static_cast<std::ptrdiff_t>(pe.at(table) + 24));
        rebuilt.name = "Table";
        rebuilt.bytes.assign(24, std::byte{0});
        const auto field = [&](std::uint32_t offset, std::string name, std::int64_t addend, StableId target) {
            d::Reference r;
            r.offset = offset;
            r.type = 6;
            r.target_name = std::move(name);
            r.addend = addend;
            r.native_target = std::move(target);
            rebuilt.bytes[offset] = static_cast<std::byte>(addend);
            rebuilt.references.push_back(std::move(r));
        };
        field(0, "First", 0, "a");      // added
        field(4, "First", 4, "a");      // added, with its addend
        field(8, "First", 0, "a");      // the bytes point at Second
        field(12, "First", 0, "a");     // weak
        field(16, "Missing", 0, {});    // no single symbol
        field(20, "First", 0, "a");     // the mapping has a reference there
        rebuilt.references[3].weak_target = d::WeakReferenceContract{};
    }
    ProjectReadView view() const { return ProjectReadView::retain(editor->retain_revision()); }
    std::size_t observe()
    {
        return d::observe_references(original, rebuilt, image, d::ObservedTargets(view()));
    }
};

void observed_fields_compare_as_mapping_causes_and_are_marked()
{
    Fixture f;
    require(f.observe() == 6, "Every relocated slot is read from the bytes");
    require(std::ranges::all_of(f.original.references, [](const d::Reference& r) { return r.state == d::ReferenceState::Observed; }),
            "Observed references are marked so");
    f.rebuilt.references[3].weak_target.reset(); // a weak field needs its fallback to compare
    const auto result = d::compare(f.original, f.rebuilt, {});
    const auto view = d::render_data_view(f.original, f.rebuilt, result, {.mode = d::DataViewMode::Words});
    std::size_t marked = 0, causes = 0;
    for (const auto& row : view.rows) {
        if (!row.target) continue;
        for (const auto& token : row.target->tokens) marked += token.observed && token.text == "First";
        const auto text = d::line_tokens_text(*row.target);
        if (std::ranges::any_of(row.target->tokens, &d::Token::observed))
            require(text.find(d::observed_mark) != std::string::npos, "Text output marks the target: " + text);
        require(!row.base || !std::ranges::any_of(row.base->tokens, &d::Token::observed), "Your side is never marked");
        causes += std::ranges::count_if(row.causes, [](const std::string& cause) { return cause.ends_with(d::observed_cause); });
    }
    require(marked >= 4, "The original's target names are marked as read from the bytes");
    require(causes >= 4, "Rows say the mapping has no reference there");
    d::Line line;
    const auto token = [](std::string text, d::TokenKind kind, bool observed) {
        d::Token value;
        value.text = std::move(text);
        value.kind = kind;
        if (observed) value.field = 0;
        value.observed = observed;
        return value;
    };
    line.tokens = {token("dd ", d::TokenKind::Mnemonic, false), token("First", d::TokenKind::Symbol, true),
                   token(" + ", d::TokenKind::Text, true), token("4", d::TokenKind::Number, true)};
    require(d::line_tokens_text(line) == "dd First + 4 (from bytes)", "The mark follows the name and addend: " + d::line_tokens_text(line));
}

void only_fields_that_point_where_your_relocation_points_are_added()
{
    Fixture f;
    (void)f.observe();
    const auto plan = d::plan_missing_references(f.view(), f.image, f.original, f.rebuilt);
    require(plan.refusal.empty(), "The plan was refused: " + plan.refusal);
    require(plan.observed == 6 && plan.added.size() == 2 && plan.left_out.size() == 4, "Two of six are added");
    require(plan.added[0].offset == 0 && plan.added[0].destination == Rva{first} && plan.added[0].target_id == "a",
            "The first slot points at First");
    require(plan.added[1].offset == 4 && plan.added[1].destination == Rva{first + 4} && plan.added[1].target == "First + 0x4",
            "The second slot keeps its addend");
    std::map<std::uint32_t, std::string> reasons;
    for (const auto& out : plan.left_out) reasons[out.offset] = out.reason;
    require(reasons[8].find("Second") != std::string::npos, "A different target is left out: " + reasons[8]);
    require(reasons[12].find("weak") != std::string::npos, "A weak relocation is left out: " + reasons[12]);
    require(reasons[16].find("Missing") != std::string::npos, "An unknown name is left out: " + reasons[16]);
    require(reasons[20].find("already") != std::string::npos, "A field with a reference is left out: " + reasons[20]);
    require(plan.operations.size() == 2, "One add for each");

    const auto before = f.editor->draft().references.size();
    (void)apply_operations(*f.editor, plan.operations, d::missing_references_label(plan), std::nullopt, &f.image);
    const auto& references = f.editor->draft().references;
    require(references.size() == before + 2, "Both references were added");
    const auto added = std::ranges::find(references, plan.added[1].id, &ProjectReference::id);
    require(added != references.end() && added->contribution_id == "c" && added->source == Rva{table + 4} &&
                added->target_id == "a" && added->addend == 4 && added->observed_target == Rva{first + 4} &&
                added->state == ReferenceState::Accepted && added->kind == RelocationKind::Dir32,
            "The reference is recorded as your relocation has it");
    require(f.editor->undo_labels().back() == "Add 2 missing references to Table", "One undo step: " + f.editor->undo_labels().back());
    require(f.editor->undo() && f.editor->draft().references.size() == before, "Undo removes both");

    // Compared again with the references, nothing is read from the bytes where the mapping has one.
    (void)apply_operations(*f.editor, plan.operations, d::missing_references_label(plan), std::nullopt, &f.image);
    const auto again = d::plan_missing_references(f.view(), f.image, f.original, f.rebuilt);
    require(again.added.empty(), "Added references are not offered twice");
}

void a_symbol_without_an_allocation_is_refused()
{
    Fixture f(false);
    (void)f.observe();
    const auto plan = d::plan_missing_references(f.view(), f.image, f.original, f.rebuilt);
    require(!plan.refusal.empty() && plan.operations.empty(), "A symbol with no allocation is refused");
    Fixture g;
    (void)g.observe();
    g.original.native_member = "copy";
    require(!d::plan_missing_references(g.view(), g.image, g.original, g.rebuilt).refusal.empty(), "A fold copy is refused");
}

void layouts_that_disagree_observe_nothing()
{
    Fixture f;
    f.rebuilt.bytes.push_back(std::byte{0});
    f.rebuilt.size = 25;
    require(f.observe() == 0, "Sizes differ");
    // Without your relocation at +8, those bytes are compared as they are, and they differ.
    Fixture g;
    g.rebuilt.references.erase(g.rebuilt.references.begin() + 2);
    require(g.observe() == 0, "Bytes outside the relocated fields differ");
}

// A call or jump read as the symbol it lands on has no relocation in your object, so it is no evidence.
void calls_without_relocations_add_nothing()
{
    Fixture f;
    f.rebuilt.references[0].assembled_branch = true;
    std::copy_n(f.original.bytes.begin(), 4, f.rebuilt.bytes.begin()); // its bytes are compared as they are
    require(f.observe() == 5 && std::ranges::none_of(f.original.references, [](const d::Reference& r) { return r.offset == 0; }),
            "A call without a relocation was read from the original's bytes");
    d::Reference observed;
    observed.offset = 0;
    observed.type = 6;
    observed.width = 4;
    observed.target_name = "First";
    observed.state = d::ReferenceState::Observed;
    f.original.references.insert(f.original.references.begin(), observed);
    const auto plan = d::plan_missing_references(f.view(), f.image, f.original, f.rebuilt);
    require(std::ranges::none_of(plan.added, [](const auto& add) { return add.offset == 0; }) &&
                std::ranges::any_of(plan.left_out, [](const auto& out) {
                    return out.offset == 0 && out.reason == "Your object has no relocation here.";
                }),
            "A call without a relocation was offered as a reference");
    // With its bytes different, it is no field, so the layouts disagree.
    Fixture g;
    g.rebuilt.references[0].assembled_branch = true;
    require(g.observe() == 0, "The bytes of a call without a relocation were left out of the layout check");
}

// A table of "unit" points around its static _array, at 0x2200 to 0x220f. The allocations on both sides belong to "other".
struct NeighbourFixture {
    static constexpr std::uint32_t table = 0x2100, array = 0x2200;
    test::TempDir temp{"missing-references"};
    std::vector<std::byte> bytes;
    PeImage image;
    std::optional<ProjectReadView> model;
    d::SymbolInput original, rebuilt;

    // Each field: what the original's bytes point at, and your relocation.
    struct Field { std::uint32_t original; const char* name; std::int64_t addend; };
    // The storage of _array in the mapping, of the allocations beside it, and of the static your relocations point at.
    struct Kinds { SectionKind own = SectionKind::ReadOnlyData, beside = SectionKind::ReadOnlyData; d::Storage yours = d::Storage::ReadOnlyData; };
    explicit NeighbourFixture(const std::vector<Field>& fields, bool mapped = false) : NeighbourFixture(fields, mapped, Kinds{}) {}
    NeighbourFixture(const std::vector<Field>& fields, bool mapped, Kinds kinds)
        : bytes([&] {
              testing::SyntheticPe pe;
              pe.imports = pe.declare_table = false;
              auto data = pe.build();
              for (std::size_t n = 0; n < fields.size(); ++n)
                  testing::put32(data, testing::SyntheticPe::at(table + 4 * static_cast<std::uint32_t>(n)),
                                 static_cast<std::uint32_t>(base + fields[n].original));
              return data;
          }()), image(parse_pe(bytes))
    {
        const auto size = static_cast<std::uint32_t>(4 * fields.size());
        auto project = create_project(image, "Neighbours", "original.exe");
        const auto rdata = std::ranges::find(project.sections, Rva{0x2000}, &LogicalSection::start)->id;
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
        project.contributions = {{"c", "unit", rdata, Rva{table}, size, SectionKind::ReadOnlyData, 4},
                                 {"before", "other", rdata, Rva{array - 0x10}, 0x10, kinds.beside, 4},
                                 {"own", "unit", rdata, Rva{array}, 0x10, kinds.own, 4},
                                 {"after", "other", rdata, Rva{array + 0x10}, 0x10, kinds.beside, 4}};
        project.symbols = {{"table", "Table", {}, "c", Rva{table}, SymbolBinding::External, SymbolKind::Data, size},
                           {"previous", "_previous", {}, "before", Rva{array - 0x10}, SymbolBinding::External, SymbolKind::Data, 0x10},
                           {"array", "_array", {}, "own", Rva{array}, SymbolBinding::Local, SymbolKind::Data, 0x10},
                           {"next", "_next", {}, "after", Rva{array + 0x10}, SymbolBinding::External, SymbolKind::Data, 0x10}};
        if (mapped) project.references = {{"slot", "c", Rva{table}, RelocationKind::Dir32, "next", 0, Rva{array + 0x10}}};
        save_project_new(project, temp.path() / "project");
        model = load_project_read_view(temp.path() / "project");
        Listing listing(*model, &image);
        original = d::project_symbol_input(*model, image, listing, "table", {}, nullptr, true);
        rebuilt.name = "Table";
        rebuilt.storage = original.storage;
        rebuilt.size = size;
        rebuilt.bytes.assign(size, std::byte{0});
        for (std::size_t n = 0; n < fields.size(); ++n) {
            d::Reference r;
            r.offset = static_cast<std::uint32_t>(4 * n);
            r.type = 6;
            r.target_name = fields[n].name;
            r.addend = fields[n].addend;
            r.target_storage = kinds.yours;
            r.coff_target_location = d::Location::Defined;
            r.coff_target_own_static = true;
            testing::put32(rebuilt.bytes, r.offset, static_cast<std::uint32_t>(r.addend));
            rebuilt.references.push_back(std::move(r));
        }
        d::resolve_reference_addresses(rebuilt, *model, nullptr, "unit");
    }
    std::vector<bool> causes()
    {
        (void)d::observe_references(original, rebuilt, image, d::ObservedTargets(*model));
        const auto result = d::compare(original, rebuilt);
        std::vector<bool> out;
        for (const auto& field : result.data_fields) {
            require(!field.equal, "A field with no reference in the mapping compared equal");
            out.push_back(field.code_equal);
        }
        return out;
    }
};

void a_static_and_its_addend_decide_which_symbol_is_meant()
{
    constexpr auto array = NeighbourFixture::array;
    NeighbourFixture f({{array + 0x10, "_array", 0x10},  // one past, where _next starts
                        {array + 0x14, "_array", 0x14},  // inside _next
                        {array - 8, "_array", -8},       // inside _previous
                        {array - 0x10, "_array", -0x10}, // where _previous starts
                        {array + 4, "_array", 4},        // inside _array
                        {array + 0x10, "_array", 8},     // another address
                        {array + 0x10, "_next", 0},      // your static has the name of the other module's symbol
                        {array + 0x10, "_gone", 0},      // a static the mapping does not have
                        {array + 0x14, "_gone", 4}});
    require(!f.rebuilt.references[6].target_address && !f.rebuilt.references[7].target_address, "A static that is not in this module got an address");
    const auto causes = f.causes();
    require(causes == std::vector<bool>{true, true, true, true, true, false, false, false, false},
            "Fields compared as " + [&] { std::string text; for (const bool cause : causes) text += cause ? '1' : '0'; return text; }());
    // The plan gives the reason for each name, however often it occurs.
    const auto plan = d::plan_missing_references(*f.model, f.image, f.original, f.rebuilt);
    require(plan.added.size() == 5 && plan.left_out.size() == 4, "The fields that your static reaches were not all offered");
    for (std::size_t n = 1; n < 4; ++n)
        require(plan.left_out[n].reason == std::string("Your relocation points at a static of your object, and the mapping has no ") +
                                               (n == 1 ? "_next" : "_gone") + " in this module.",
                "The reason changed: " + plan.left_out[n].reason);

    // A reference in the mapping says which symbol is meant, so an equal address does not change that.
    NeighbourFixture mapped({{array + 0x10, "_array", 0x10}}, true);
    require(mapped.original.references.size() == 1 && mapped.original.references[0].mapped_in_another_module, "The mapped reference was not read");
    require(mapped.causes() == std::vector<bool>{false}, "A mapped reference to another module's symbol was a mapping cause");
}

// The symbol an address past _array belongs to can have other storage. The storage of _array is what your static must match.
void the_storage_of_the_static_decides_and_not_its_neighbour()
{
    constexpr auto array = NeighbourFixture::array;
    const std::vector<NeighbourFixture::Field> fields{{array + 0x10, "_array", 0x10}, // one past, where _next starts
                                                      {array - 8, "_array", -8},      // inside _previous
                                                      {array + 4, "_array", 4},       // inside _array
                                                      {array + 0x10, "_array", 8},    // another address
                                                      {array + 0x10, "_next", 0}};    // the other module's symbol
    struct Case { NeighbourFixture::Kinds kinds; std::vector<bool> expected; };
    for (const auto& test : {Case{{SectionKind::Data, SectionKind::Bss, d::Storage::Data}, {true, true, true, false, false}},
                             Case{{SectionKind::Bss, SectionKind::Data, d::Storage::Bss}, {true, true, true, false, false}},
                             // _array itself has other storage than your static.
                             Case{{SectionKind::Data, SectionKind::Bss, d::Storage::Bss}, {false, false, false, false, false}},
                             Case{{SectionKind::Bss, SectionKind::Data, d::Storage::Data}, {false, false, false, false, false}}}) {
        NeighbourFixture f(fields, false, test.kinds);
        const auto causes = f.causes();
        require(causes == test.expected, "Fields compared as " + [&] { std::string text; for (const bool cause : causes) text += cause ? '1' : '0'; return text; }());
    }
    // A reference in the mapping is judged by its own target.
    NeighbourFixture mapped({{array + 0x10, "_array", 0x10}}, true, {SectionKind::Data, SectionKind::Bss, d::Storage::Data});
    require(mapped.causes() == std::vector<bool>{false}, "A mapped reference to another module's symbol was a mapping cause");
}

// An alias of a replicated definition is compared in its home unit, and its bytes can lie in another module's copy. The
// module that stores them then differs from the unit's, so your static's address decides and not that module.
void the_module_that_stores_the_original_does_not_decide()
{
    constexpr auto array = NeighbourFixture::array;
    NeighbourFixture f({{array, "_array", 0}, {array + 0x10, "_array", 0x10}});
    f.original.native_owner = "after";
    f.original.native_unit = "unit";
    require(f.causes() == std::vector<bool>{true, true}, "Your static was refused because another module stores the original");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"observed_fields_compare_as_mapping_causes_and_are_marked", observed_fields_compare_as_mapping_causes_and_are_marked},
        {"only_fields_that_point_where_your_relocation_points_are_added", only_fields_that_point_where_your_relocation_points_are_added},
        {"a_symbol_without_an_allocation_is_refused", a_symbol_without_an_allocation_is_refused},
        {"layouts_that_disagree_observe_nothing", layouts_that_disagree_observe_nothing},
        {"calls_without_relocations_add_nothing", calls_without_relocations_add_nothing},
        {"a_static_and_its_addend_decide_which_symbol_is_meant", a_static_and_its_addend_decide_which_symbol_is_meant},
        {"the_storage_of_the_static_decides_and_not_its_neighbour", the_storage_of_the_static_decides_and_not_its_neighbour},
        {"the_module_that_stores_the_original_does_not_decide", the_module_that_stores_the_original_does_not_decide},
    });
}
