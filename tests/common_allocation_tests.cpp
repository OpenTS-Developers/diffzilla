// A COMMON allocation: a BSS range that the linker allocated from COMMON symbols. An export writes its symbols with
// section 0 and their sizes, and no section. The mapping and the comparison still have the range.
#include "../src/diff_image_comparison_cache.hpp"
#include "../src/diff_image_store.hpp"
#include "../src/diff_ownership_range.hpp"
#include "../src/diff_project.hpp"
#include "../src/name_mapping_guard.hpp"
#include "../src/project_read_access.hpp"
#include "../src/revision_editor.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/operations.hpp"
#include "test_case.hpp"
#include <array>
#include <functional>
#include <iterator>
#include <map>

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;

// The message of the refusal, which has to contain the text.
template <class F> void refuses(F action, std::string_view text = {})
{
    try {
        action();
    } catch (const std::exception& error) {
        need(std::string_view(error.what()).find(text) != std::string_view::npos,
             "The refusal has another message: " + std::string(error.what()));
        return;
    }
    throw std::runtime_error("Expected a refusal: " + std::string(text));
}
std::string file_text(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
void write_text(const fs::path& path, const std::string& text)
{
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
}
std::map<std::string, std::string> folder(const fs::path& root)
{
    std::map<std::string, std::string> files;
    for (const auto& entry : fs::recursive_directory_iterator(root))
        if (entry.is_regular_file()) files.emplace(entry.path().lexically_relative(root).generic_string(), file_text(entry.path()));
    return files;
}
// Only the mapping: a project folder also has local caches.
std::map<std::string, std::string> mapping_files(const fs::path& root)
{
    auto files = folder(root);
    std::erase_if(files, [](const auto& file) { return file.first.starts_with(".local"); });
    return files;
}

// _zeta, _alpha and _mid are in one COMMON allocation, in this address order. Their names sort in another order.
// Four bytes of alignment filler are before _mid and four more are at the end. Module unit reads _zeta + 4 and module
// other reads _mid + 8.
constexpr std::uint32_t storage = 0x3210;
struct Fixture {
    PeImage image = make_image();
    Project project;
    StableId data;
    explicit Fixture(bool common = true)
    {
        project = create_project(image, "COMMON allocations", "original.exe");
        const auto section = [&](std::uint32_t start) {
            const auto found = std::ranges::find_if(project.sections, [&](const auto& s) { return s.start.value == start; });
            need(found != project.sections.end(), "The fixture image has no such section");
            return found->id;
        };
        const auto text = section(0x1000);
        data = section(0x3000);
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
        project.contributions = {{"code", "unit", text, Rva{0x1000}, 6, SectionKind::Code, 1},
                                 {"code2", "other", text, Rva{0x1010}, 6, SectionKind::Code, 1},
                                 {"storage", "unit", data, Rva{storage}, 0x24, SectionKind::Bss, 8, false, {}, common}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"entry2", "Other", {}, "code2", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"zeta", "_zeta", {}, "storage", Rva{0x3210}, SymbolBinding::External, SymbolKind::Data, 8},
                           {"alpha", "_alpha", {}, "storage", Rva{0x3218}, SymbolBinding::External, SymbolKind::Data, 4},
                           {"mid", "_mid", {}, "storage", Rva{0x3220}, SymbolBinding::External, SymbolKind::Data, 16}};
        project.references = {{"use", "code", Rva{0x1001}, RelocationKind::Dir32, "zeta", 4, Rva{0x3214}, ReferenceState::Accepted},
                              {"use2", "code2", Rva{0x1011}, RelocationKind::Dir32, "mid", 8, Rva{0x3228}, ReferenceState::Accepted}};
    }
    static PeImage make_image()
    {
        testing::SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        // .data has 0x200 bytes in the file and 0x400 in memory, so 0x3200 to 0x3400 is BSS.
        testing::put_section(bytes, 2, ".data", 0x3000, 0x400, 0x800, 0x200, 0xc0000040);
        const auto load = [&](std::size_t at, std::uint32_t address) {
            bytes.at(at) = std::byte{0xa1};
            testing::put32(bytes, at + 1, address);
            bytes.at(at + 5) = std::byte{0xc3};
        };
        load(0x200, 0x403214);
        load(0x210, 0x403228);
        return parse_pe(std::move(bytes));
    }
    void add_bss(StableId id, StableId module, std::uint32_t rva, std::uint64_t size, bool common = false)
    {
        project.contributions.push_back({std::move(id), std::move(module), data, Rva{rva}, size, SectionKind::Bss, 4, false, {}, common});
    }
    void add_symbol(StableId id, std::string name, StableId owner, std::uint32_t rva, std::optional<std::uint64_t> size)
    {
        project.symbols.push_back({std::move(id), std::move(name), {}, std::move(owner), Rva{rva}, SymbolBinding::External, SymbolKind::Data, size});
    }
};
template <class T> T& record(std::vector<T>& rows, std::string_view id)
{
    const auto found = std::ranges::find(rows, id, &T::id);
    need(found != rows.end(), "The fixture has no record " + std::string(id));
    return *found;
}
template <class T> const T& record(const std::vector<T>& rows, std::string_view id)
{
    const auto found = std::ranges::find(rows, id, &T::id);
    need(found != rows.end(), "The project has no record " + std::string(id));
    return *found;
}
std::vector<Diagnostic> with_code(const std::vector<Diagnostic>& all, std::string_view code)
{
    std::vector<Diagnostic> result;
    for (const auto& diagnostic : all) if (diagnostic.code == code) result.push_back(diagnostic);
    return result;
}
std::string listed(const std::vector<Diagnostic>& all)
{
    std::string text;
    for (const auto& diagnostic : all)
        text += "\n  " + std::string(diagnostic.severity == Severity::Error ? "error " : "warning ") + diagnostic.code + " "
            + diagnostic.entity_id + ": " + diagnostic.message;
    return text;
}
std::vector<Diagnostic> errors(const std::vector<Diagnostic>& all)
{
    auto result = all;
    std::erase_if(result, [](const auto& diagnostic) { return diagnostic.severity != Severity::Error; });
    return result;
}

TEST_CASE(a_valid_allocation_has_no_diagnostic)
{
    const Fixture f;
    const auto all = check_project(f.project, {}, &f.image);
    need(errors(all).empty() && with_code(all, "common-filler").empty() && with_code(all, "common-name").empty(),
         "A valid COMMON allocation has diagnostics:" + listed(all));
}

// Each change breaks one rule. check reports it for the record, and export refuses the module.
TEST_CASE(every_broken_rule_is_reported_and_refused)
{
    struct Rule {
        std::string_view entity, text;
        std::function<void(Fixture&)> change;
    };
    const std::vector<Rule> rules{
        {"storage", "must have the kind BSS", [](Fixture& f) { record(f.project.contributions, "storage").kind = SectionKind::Data; }},
        {"storage", "both COMMON and COMDAT", [](Fixture& f) { record(f.project.contributions, "storage").comdat = true; }},
        {"empty", "needs at least one symbol", [](Fixture& f) { f.add_bss("empty", "unit", 0x3300, 0x10, true); }},
        {"alpha", "must be external data", [](Fixture& f) { record(f.project.symbols, "alpha").binding = SymbolBinding::Local; }},
        {"alpha", "must be external data", [](Fixture& f) { record(f.project.symbols, "alpha").kind = SymbolKind::Function; }},
        {"alpha", "has no size", [](Fixture& f) { record(f.project.symbols, "alpha").size.reset(); }},
        {"mid", "overlaps another symbol", [](Fixture& f) { record(f.project.symbols, "alpha").size = 12; }},
        {"mid", "ends after its COMMON allocation", [](Fixture& f) { record(f.project.symbols, "mid").size = 0x18; }},
        {"mid", "ends after its COMMON allocation", [](Fixture& f) { record(f.project.symbols, "mid").size = UINT64_MAX; }},
        {"storage", "32 bytes at the end", [](Fixture& f) { record(f.project.contributions, "storage").size = 0x40; }},
        {"far", "32 bytes before symbol _second", [](Fixture& f) {
             f.add_bss("far", "unit", 0x3300, 0x28, true);
             f.add_symbol("first", "_first", "far", 0x3300, 4);
             f.add_symbol("second", "_second", "far", 0x3324, 4);
         }},
        {"use", "targets the start of COMMON allocation storage", [](Fixture& f) {
             record(f.project.references, "use").target_id = anchor_id("storage");
         }},
    };
    for (const auto& rule : rules) {
        Fixture f;
        rule.change(f);
        const auto all = check_project(f.project, {}, &f.image);
        need(std::ranges::any_of(with_code(all, "common"), [&](const auto& diagnostic) {
                 return diagnostic.severity == Severity::Error && diagnostic.entity_id == rule.entity && diagnostic.module_id == "unit"
                     && diagnostic.message.find(rule.text) != std::string::npos;
             }),
             "No COMMON error '" + std::string(rule.text) + "':" + listed(all));
        refuses([&] { (void)build_export_plan(f.project, "unit", f.image); });
    }
}

TEST_CASE(filler_shorter_than_the_largest_alignment_is_accepted)
{
    Fixture f;
    record(f.project.contributions, "storage").size = 0x3f; // 31 bytes after _mid.
    f.add_bss("far", "unit", 0x3300, 0x27, true);
    f.add_symbol("first", "_first", "far", 0x3300, 4);
    f.add_symbol("second", "_second", "far", 0x3323, 4); // 31 bytes after _first.
    const auto all = check_project(f.project, {}, &f.image);
    need(with_code(all, "common").empty(), "31 bytes of filler are reported:" + listed(all));
}

TEST_CASE(a_lead_or_a_relocation_source_is_refused)
{
    // A lead needs initialized bytes, which a BSS range does not have, so the structure refuses it first.
    Fixture lead;
    record(lead.project.symbols, "alpha").lead = 4;
    derive_format_state(lead.project);
    refuses([&] { if (errors(check_project(lead.project, {}, &lead.image)).size()) throw ValidationError("reported"); });
    Fixture source;
    source.project.references.push_back({"inside", "storage", Rva{0x3210}, RelocationKind::Dir32, "alpha", 0, {}, ReferenceState::Accepted});
    const auto all = check_project(source.project, {}, &source.image);
    need(std::ranges::any_of(with_code(all, "relocation-field"), [](const auto& item) { return item.entity_id == "inside"; }),
         "A relocation source in COMMON storage is not reported:" + listed(all));
    refuses([&] { (void)build_export_plan(source.project, "unit", source.image); });
}

// Filler after _mid that the mapping has as an allocation of its own, in another module, and a COMMON allocation after it.
Fixture filler_fixture(const StableId& module, std::uint64_t size = 0xc)
{
    Fixture f;
    f.add_bss("filler", module, 0x3234, size);
    f.add_bss("next", "unit", static_cast<std::uint32_t>(0x3234 + size), 4, true);
    f.add_symbol("later", "_later", "next", static_cast<std::uint32_t>(0x3234 + size), 4);
    return f;
}

TEST_CASE(mapped_filler_is_a_warning_and_the_remedy_removes_it)
{
    test::TempDir root("common-filler");
    const auto f = filler_fixture("other");
    const auto all = check_project(f.project, {}, &f.image);
    const auto found = with_code(all, "common-filler");
    need(errors(all).empty() && found.size() == 1 && found[0].severity == Severity::Warning && found[0].entity_id == "filler"
             && found[0].module_id == "other" && found[0].message.find("set the size of storage to 48") != std::string::npos,
         "Mapped filler has no warning with its remedy:" + listed(all));
    need(with_code(check_project(f.project, "unit", &f.image), "common-filler").empty()
             && with_code(check_project(f.project, "other", &f.image), "common-filler").size() == 1,
         "The warning is not limited to the module of the filler");
    // A warning does not stop the export. merge cannot join two modules, so the remedy is one edit of both records.
    (void)build_export_plan(f.project, "unit", f.image);
    auto merged = f.project;
    refuses([&] { merge_contributions(merged, "storage", "filler"); });
    save_project_new(f.project, root.path() / "project");
    ProjectEditor editor(load_project_snapshot(root.path() / "project"));
    write_text(root.path() / "request.toml", "schema_version = 1\ndescription = \"Remove filler\"\nbase_digest = \"" + editor.base().project().digest
        + "\"\n[[edit]]\nop = \"contribution\"\nid = \"filler\"\nremove = true\n"
          "[[edit]]\nop = \"contribution\"\nid = \"storage\"\nsize = 48\n");
    (void)apply_edit_request(editor, root.path() / "request.toml", &f.image);
    const auto after = check_project(editor.draft(), {}, &f.image);
    need(errors(after).empty() && with_code(after, "common-filler").empty(), "The remedy did not work:" + listed(after));
    // In one module, merge does the same.
    auto same = filler_fixture("unit");
    merge_contributions(same.project, "storage", "filler");
    need(record(same.project.contributions, "storage").size == 0x30 && record(same.project.contributions, "storage").common
             && errors(check_project(same.project, {}, &same.image)).empty(),
         "Merging filler into the COMMON allocation before it failed");
}

TEST_CASE(other_allocations_after_common_are_not_filler)
{
    const auto quiet = [](const Fixture& f, std::string_view what) {
        const auto all = check_project(f.project, {}, &f.image);
        need(with_code(all, "common-filler").empty(), std::string(what) + " is reported as filler:" + listed(all));
    };
    quiet(filler_fixture("unit", 32), "An allocation of 32 bytes");
    auto owned = filler_fixture("unit");
    owned.add_symbol("owned", "_owned", "filler", 0x3234, 4);
    quiet(owned, "An allocation with a symbol");
    auto used = filler_fixture("unit");
    used.project.references[0].target_id = anchor_id("filler");
    used.project.references[0].addend = 0x3214 - 0x3234;
    quiet(used, "An allocation that a relocation targets");
    Fixture apart;
    apart.add_bss("apart", "unit", 0x3238, 8);
    quiet(apart, "An allocation after a gap");
    auto ordinary = filler_fixture("unit");
    record(ordinary.project.contributions, "storage").common = false;
    quiet(ordinary, "An allocation after ordinary BSS");
}

// The warning gives a size only when the COMMON allocation is still valid with it.
TEST_CASE(filler_that_common_cannot_cover_has_no_exact_remedy)
{
    const auto message = [](const Fixture& f, std::string_view id) {
        const auto all = check_project(f.project, {}, &f.image);
        for (const auto& item : with_code(all, "common-filler")) if (item.entity_id == id) return item.message;
        need(false, "No warning about " + std::string(id) + ":" + listed(all));
        return std::string();
    };
    const auto review = [&](const Fixture& f, std::string_view id, std::string_view why) {
        const auto text = message(f, id);
        need(text.find("set the size of") == text.npos && text.find(why) != text.npos && text.find("review the boundaries") != text.npos,
             "The warning about " + std::string(id) + " is wrong: " + text);
    };
    for (bool source : {false, true}) {
        auto f = filler_fixture("other");
        auto& ref = f.project.references.front();
        ref.state = ReferenceState::Rejected;
        if (source) {
            ref.contribution_id = "filler";
            ref.source = Rva{0x3234};
        } else ref.target_id = anchor_id("filler");
        const auto text = message(f, "filler");
        need(text.find("struck-out") != text.npos && text.find("set the size of") == text.npos,
             "The warning ignores a saved relocation: " + text);
    }
    // 20 bytes after _mid in the allocation and 16 in the filler.
    Fixture long_tail;
    record(long_tail.project.contributions, "storage").size = 0x34;
    long_tail.add_bss("filler", "other", 0x3244, 16);
    review(long_tail, "filler", "32 bytes or more");
    // Two fillers in a row that fit together.
    Fixture two;
    two.add_bss("first", "other", 0x3234, 8);
    two.add_bss("second", "unit", 0x323c, 8);
    for (const auto id : {"first", "second"})
        need(message(two, id).find("Remove first and second, and in the same edit set the size of storage to 52") != std::string::npos,
             "Two fillers have no common remedy: " + message(two, id));
    std::erase_if(two.project.contributions, [](const auto& c) { return c.id == "first" || c.id == "second"; });
    record(two.project.contributions, "storage").size = 52;
    const auto after = check_project(two.project, {}, &two.image);
    need(errors(after).empty() && with_code(after, "common-filler").empty(), "The remedy for two fillers did not work:" + listed(after));
    // Only the first of two fits.
    Fixture one;
    one.add_bss("first", "other", 0x3234, 16);
    one.add_bss("second", "other", 0x3244, 16);
    need(message(one, "first").find("Remove it, and in the same edit set the size of storage to 52") != std::string::npos,
         "The filler that fits has no remedy: " + message(one, "first"));
    review(one, "second", "32 bytes or more");
    // The filler is in the next logical section.
    auto boundary = filler_fixture("other");
    auto& section = record(boundary.project.sections, boundary.data);
    auto rest = section;
    section.end = 0x3234;
    rest.id = "rest"; rest.name = "Rest"; rest.start = Rva{0x3234};
    boundary.project.sections.push_back(rest);
    for (auto& c : boundary.project.contributions) if (c.rva.value >= 0x3234) c.section_id = "rest";
    review(boundary, "filler", "logical section boundary");
    // A symbol without a size does not show where the symbols end.
    auto unknown = filler_fixture("other");
    record(unknown.project.symbols, "mid").size.reset();
    review(unknown, "filler", "do not show where it ends");
}

// A weak external whose default is a COMMON symbol of the same object, and the same default in other objects.
TEST_CASE(a_weak_default_in_the_same_object_is_reported)
{
    const auto weak = [](const std::string& kind, const std::string& unit) {
        Fixture f;
        auto& p = f.project;
        p.schema_version = 3;
        p.required_features["weak-externals"] = 1;
        p.extra_tables = {{"sources.csv", metadata_schema(MetadataKind::Source).header, {{"source", "Synthetic", sha256("weak"), "1"}}},
                          {"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header,
                           {{"decl", "weak-external-v1", "zeta", "source", "1",
                             R"({"version":1,"unit_kind":")" + kind + R"(","unit":")" + unit
                                 + R"(","name":"_Weak","fallback_kind":"symbol","search":2})"}}}};
        return f;
    };
    const auto reported = [](const Fixture& f, std::string_view module, std::string_view what, bool expected) {
        const auto all = check_project(f.project, module, &f.image);
        const auto found = with_code(all, "common");
        need(expected ? found.size() == 1 && found[0].severity == Severity::Error && found[0].entity_id == "decl" && found[0].module_id == "unit"
                              && found[0].message.find("_zeta") != std::string::npos
                      : errors(all).empty(),
             std::string(what) + " is checked wrongly:" + listed(all));
    };
    const auto same = weak("module", "unit");
    reported(same, {}, "A default in the same object", true);
    reported(same, "unit", "A default in the same object of the selected module", true);
    reported(same, "other", "A default of another module", false);
    refuses([&] { (void)build_export_plan(same.project, "unit", same.image); });
    const auto foreign = weak("module", "other");
    reported(foreign, {}, "A default in another module", false);
    (void)emit_coff(build_export_plan(foreign.project, "other", foreign.image));
    // Of two objects of one module, only the one with the module's object path defines its symbols.
    const std::vector<ComparisonUnit> units{{"first", "unit", "First", "unit.obj"}, {"second", "unit", "Second", "second.obj"}};
    for (const bool first : {true, false}) {
        auto two = weak("unit", first ? "first" : "second");
        two.project.comparison_units = units;
        reported(two, {}, first ? "A default in the object with the layout" : "A default in another object of the module", first);
    }
}

// An object can refer to COMMON storage only by a symbol, so moving a range never leaves a relocation to its start.
TEST_CASE(moving_a_range_rebinds_relocations_to_symbols)
{
    test::TempDir root("common-range");
    const auto moved = [&](const std::string& name, Fixture& f, const d::OwnershipRangeRequest& request, const StableId& target, std::int64_t addend) {
        const auto image = std::make_shared<const PeImage>(f.image);
        save_project_new(f.project, root.path() / name);
        detail::RevisionEditor editor(load_project_snapshot(root.path() / name));
        const auto review = d::prepare_ownership_range(editor.draft(), image, request);
        need(review.summary().expressions.size() == 1 && d::apply_ownership_range(editor, review, image, true), name + ": the range was not moved");
        const auto after = editor.draft().materialize();
        const auto& use = record(after.references, "use");
        const auto& row = review.summary().expressions[0];
        need(use.target_id == target && use.addend == addend && row.after_target == target && row.after_addend == addend,
             name + ": the relocation targets " + use.target_id + " + " + std::to_string(use.addend));
        const auto all = check_project(after, {}, image.get());
        need(with_code(all, "common").empty(), name + ": the moved range is refused:" + listed(all));
    };
    // _alpha - 4 is inside _zeta, and _alpha moves away.
    Fixture inside;
    record(inside.project.references, "use").target_id = "alpha";
    record(inside.project.references, "use").addend = -4;
    moved("inside", inside, {"alpha", "other", Rva{0x3218}, 0x3220}, "zeta", 4);
    // _alpha + 4 is filler before _mid, the first symbol of what is left.
    Fixture before;
    record(before.project.references, "use") = {"use", "code", Rva{0x1001}, RelocationKind::Dir32, "alpha", 4, {}, ReferenceState::Accepted};
    record(before.project.symbols, "alpha").size = 3;
    moved("before", before, {"alpha", "other", Rva{0x3210}, 0x321b}, "mid", -4);
    // No relocation points into the filler at either end.
    Fixture edges;
    record(edges.project.contributions, "storage").rva = Rva{0x320c};
    record(edges.project.contributions, "storage").size = 0x28;
    save_project_new(edges.project, root.path() / "edges");
    detail::RevisionEditor edges_editor(load_project_snapshot(root.path() / "edges"));
    const auto image = std::make_shared<const PeImage>(edges.image);
    refuses([&] { (void)d::prepare_ownership_range(edges_editor.draft(), image, {"mid", "other", Rva{0x3220}, 0x3230}); },
            "Extend the end to 0x00403234");
    refuses([&] { (void)d::prepare_ownership_range(edges_editor.draft(), image, {"zeta", "other", Rva{0x3210}, 0x3218}); },
            "Extend the start to 0x0040320C");
    // Without _mid, no symbol is left there.
    Fixture none;
    none.project.references = {{"use", "code", Rva{0x1001}, RelocationKind::Dir32, "alpha", 4, {}, ReferenceState::Accepted}};
    record(none.project.symbols, "alpha").size = 3;
    std::erase_if(none.project.symbols, [](const auto& symbol) { return symbol.id == "mid"; });
    save_project_new(none.project, root.path() / "none");
    detail::RevisionEditor editor(load_project_snapshot(root.path() / "none"));
    refuses([&] { (void)d::prepare_ownership_range(editor.draft(), std::make_shared<const PeImage>(none.image), {"alpha", "other", Rva{0x3210}, 0x321b}); },
            "Extend the end to 0x00403234");
}

// A COMMON range has no section in the object, so it does not count for the limit.
TEST_CASE(the_section_limit_counts_the_sections_of_the_object)
{
    const auto plan = [](std::size_t count) {
        std::vector<Section> sections;
        for (std::size_t i = 0; i < count; ++i)
            sections.push_back({"data" + std::to_string(i), ".data", Rva{static_cast<std::uint32_t>(0x4000 + i)}, 1, SectionKind::Data,
                                InitializedData{std::vector<std::byte>(1)}});
        sections.push_back({"common", ".bss", Rva{0x3000}, 8, SectionKind::Bss, UninitializedData{8}});
        sections.back().common = true;
        return ExportPlan(std::move(sections), {{"a", "_a", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"common", 0, 0, 8}, {}}}, {});
    };
    need(emit_coff(plan(32767)).sections.size() == 32767, "32767 sections and a COMMON range are refused");
    refuses([&] { (void)emit_coff(plan(32768)); }, "at most 32767 sections");
}

TEST_CASE(a_name_that_is_also_defined_elsewhere_is_a_warning)
{
    const auto twin = [](bool first, bool second) {
        Fixture f(first);
        f.add_bss("plain", "other", 0x3300, 8, second);
        f.add_symbol("twin", "_alpha", "plain", 0x3300, 8);
        return check_project(f.project, {}, &f.image);
    };
    const auto both_ordinary = twin(false, false);
    need(!with_code(both_ordinary, "duplicate-global-name").empty() && with_code(both_ordinary, "common-name").empty(),
         "Two ordinary definitions of one name are not an error:" + listed(both_ordinary));
    for (const auto& [first, second] : {std::pair{true, false}, std::pair{false, true}, std::pair{true, true}}) {
        const auto all = twin(first, second);
        const auto found = with_code(all, "common-name");
        need(errors(all).empty() && found.size() == (first && second ? 2u : 1u)
                 && std::ranges::all_of(found, [](const auto& item) { return item.severity == Severity::Warning; }),
             "A COMMON symbol beside another definition of its name is not a warning:" + listed(all));
    }
    // LINK fails when an absolute definition follows the COMMON symbol.
    Fixture absolute;
    absolute.project.schema_version = 3;
    absolute.project.required_features["absolute-references"] = 1;
    auto value = record(absolute.project.symbols, "alpha");
    value.id = "value"; value.contribution_id.clear(); value.rva.reset(); value.size.reset();
    value.absolute_value = 0x10; value.absolute_module_id = "other";
    absolute.project.symbols.push_back(value);
    const auto all = check_project(absolute.project, {}, &absolute.image);
    need(!errors(with_code(all, "duplicate-global-name")).empty(), "A COMMON symbol beside an absolute definition is accepted:" + listed(all));
}

TEST_CASE(the_object_has_the_symbols_and_no_section)
{
    const Fixture f;
    const auto plan = build_export_plan(f.project, "unit", f.image);
    need(plan.sections().size() == 2, "The plan lost the COMMON range that comparisons read");
    const auto artifact = emit_coff(plan);
    const auto object = d::parse_coff(artifact.bytes);
    need(object.sections().size() == 1 && object.sections()[0].name == ".text" && artifact.sections.size() == 1
             && artifact.sections[0].index == 1,
         "The object has a section for the COMMON range");
    // LINK allocates from the last COMMON symbol to the first, so the highest address comes first.
    std::vector<std::pair<std::string, std::uint32_t>> commons;
    for (const auto& symbol : object.symbols()) {
        if (symbol.location != d::Location::Common) {
            need(commons.empty(), "A COMMON symbol is before " + symbol.name);
            continue;
        }
        need(!symbol.section && symbol.storage_class == 2 && symbol.type == 0, symbol.name + " is not an external data symbol");
        commons.emplace_back(symbol.name, symbol.value);
    }
    need(commons == std::vector<std::pair<std::string, std::uint32_t>>{{"_mid", 16}, {"_alpha", 4}, {"_zeta", 8}},
         "The COMMON symbols have the wrong sizes or order");
    for (const auto& [id, size] : {std::pair{"zeta", 8u}, std::pair{"alpha", 4u}, std::pair{"mid", 16u}}) {
        const auto found = std::ranges::find(artifact.symbols, std::string_view(id), &CoffSymbolRecord::id);
        need(found != artifact.symbols.end() && found->section_index == 0 && found->offset == size,
             "The record of a COMMON symbol does not match the object");
    }
    const auto own = d::read_symbol(object, *d::find_definition(object, "Entry"));
    need(own.references.size() == 1 && own.references[0].target_name == "_zeta" && own.references[0].addend == 4,
         "The relocation in the defining object lost its symbol or addend");
    const auto other = d::parse_coff(emit_coff(build_export_plan(f.project, "other", f.image)).bytes);
    const auto used = d::read_symbol(other, *d::find_definition(other, "Other"));
    need(used.references.size() == 1 && used.references[0].target_name == "_mid" && used.references[0].addend == 8
             && std::ranges::none_of(other.symbols(), [](const auto& symbol) { return symbol.location == d::Location::Common; }),
         "The other object does not refer to the COMMON symbol as an external");
    // The same mapping without COMMON has its section.
    const Fixture ordinary(false);
    const auto plain = d::parse_coff(emit_coff(build_export_plan(ordinary.project, "unit", ordinary.image)).bytes);
    need(plain.sections().size() == 2
             && std::ranges::none_of(plain.symbols(), [](const auto& symbol) { return symbol.location == d::Location::Common; }),
         "Ordinary BSS changed");
}

ExportPlan plan_of(const std::function<void(std::vector<Section>&, std::vector<Symbol>&, std::vector<Relocation>&)>& change)
{
    std::vector<Section> sections{{"text", ".text", Rva{0x1000}, 4, SectionKind::Code, InitializedData{std::vector<std::byte>(8)}},
                                  {"common", ".bss", Rva{0x3000}, 8, SectionKind::Bss, UninitializedData{0x20}}};
    sections[1].common = true;
    std::vector<Symbol> symbols{{"a", "_a", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"common", 0, 0, 8}, {}},
                                {"b", "_b", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"common", 8, 0, 4}, {}}};
    std::vector<Relocation> relocations{{"r", "text", 0, RelocationKind::Dir32, "b", 2}};
    change(sections, symbols, relocations);
    return ExportPlan(std::move(sections), std::move(symbols), std::move(relocations));
}

TEST_CASE(the_writer_refuses_a_plan_that_common_cannot_express)
{
    const auto location = [](Symbol& symbol) -> DefinedSymbol& { return std::get<DefinedSymbol>(symbol.location); };
    (void)write_coff(plan_of([](auto&, auto&, auto&) {}));
    refuses([&] { (void)write_coff(plan_of([&](auto&, auto& symbols, auto&) { location(symbols[0]).common_size = 0; })); }, "needs a size");
    refuses([&] { (void)write_coff(plan_of([&](auto&, auto& symbols, auto&) { location(symbols[1]).common_size = 0x19; })); }, "needs a size");
    refuses([&] { (void)write_coff(plan_of([&](auto&, auto& symbols, auto&) { location(symbols[0]).common_size = 9; })); }, "overlap");
    refuses([] { (void)write_coff(plan_of([](auto&, auto& symbols, auto&) { symbols[0].binding = SymbolBinding::Local; })); }, "external data");
    refuses([] { (void)write_coff(plan_of([](auto&, auto& symbols, auto&) { symbols[0].kind = SymbolKind::Function; })); }, "external data");
    refuses([] { (void)write_coff(plan_of([](auto&, auto& symbols, auto& relocations) { symbols.clear(); relocations.clear(); })); }, "no symbol");
    refuses([] { (void)write_coff(plan_of([](auto& sections, auto&, auto&) { sections[1].common = false; })); }, "needs a COMMON section");
    refuses([] { (void)write_coff(plan_of([](auto&, auto&, auto& relocations) {
        relocations[0].target_symbol_id.clear(); relocations[0].target_section_id = "common"; })); }, "COMMON storage");
    refuses([] { (void)write_coff(plan_of([](auto&, auto& symbols, auto&) {
        symbols.push_back({"w", "_w", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"a"}, {}}); })); }, "weak external");
    const std::array views{CoffDataView{"view", "a", "b", Rva{0x3000}, Rva{0x3008}, 16, 8, 4, std::string(64, '0')}};
    refuses([&] { (void)emit_coff(plan_of([](auto&, auto&, auto&) {}), UINT32_MAX, views); }, "cannot use a COMMON symbol");
}

struct Exported {
    fs::path project, package;
};
Exported exported(const fs::path& root, const std::string& name, const Fixture& f)
{
    Exported result{root / name, root / (name + "-package")};
    save_project_new(f.project, result.project);
    const auto summary = export_project(load_project_snapshot(result.project), f.image, result.package);
    need(summary.blocked == 0 && summary.exported == 2, "The fixture was not exported");
    return result;
}
// What a comparison reads of an original symbol.
void same_input(const d::SymbolInput& left, const d::SymbolInput& right, std::string_view what)
{
    const auto text = std::string(what);
    need(left.name == right.name && left.storage == right.storage && left.address == right.address && left.size == right.size
             && left.extent_source == right.extent_source && left.bytes == right.bytes && left.section_name == right.section_name
             && left.diagnostics == right.diagnostics && left.references.size() == right.references.size(),
         text + ": the symbol reads differently");
    for (std::size_t i = 0; i < left.references.size(); ++i) {
        const auto &a = left.references[i], &b = right.references[i];
        need(a.offset == b.offset && a.target_name == b.target_name && a.addend == b.addend && a.target_storage == b.target_storage
                 && a.target_address == b.target_address && a.coff_target_location == b.coff_target_location,
             text + ": a reference reads differently");
    }
}

TEST_CASE(comparisons_read_the_same_original)
{
    test::TempDir root("common-comparison");
    const Fixture f, ordinary(false);
    const auto common = exported(root, "common", f), plain = exported(root, "plain", ordinary);
    const auto common_view = load_project_read_view(common.project), plain_view = load_project_read_view(plain.project);
    Listing common_listing(common_view, &f.image), plain_listing(plain_view, &f.image);
    const auto common_package = d::load_package(common.package), plain_package = d::load_package(plain.package);
    for (const auto& [unit, id] : {std::pair{"unit", "entry"}, std::pair{"other", "entry2"}, std::pair{"unit", "zeta"}, std::pair{"unit", "mid"}}) {
        const auto mapped = d::project_symbol_input(common_view, f.image, common_listing, id);
        same_input(mapped, d::project_symbol_input(plain_view, f.image, plain_listing, id), std::string("Mapping of ") + id);
        const auto packaged = common_package.input(common_package.select(unit, id));
        const auto before = plain_package.input(plain_package.select(unit, id));
        same_input(packaged, before, std::string("Package of ") + id);
        // Two sides that read the same score the same against any object.
        const auto result = d::compare(mapped, packaged), reference = d::compare(mapped, before);
        need(result.complete == reference.complete && result.strict_percent == reference.strict_percent,
             std::string("The score of ") + id + " changed");
    }
    const auto entry = d::compare(d::project_symbol_input(common_view, f.image, common_listing, "entry"),
                                  common_package.input(common_package.select("unit", "entry")));
    need(entry.complete && entry.strict_percent == 100, "The mapping and the package disagree about a reference to a COMMON symbol");
    // A compiler object that has the COMMON symbols itself, here the exported one.
    const auto& object = common_package.object("unit");
    auto rebuilt = d::read_symbol(object, *d::find_definition(object, "Entry"));
    common_package.resolve_references(rebuilt, "unit");
    const auto matched = d::compare(common_package.input(common_package.select("unit", "entry")), rebuilt);
    need(matched.complete && matched.strict_percent == 100, "A package does not match its own object");
    const auto& zeta = common_package.select("unit", "zeta");
    const auto pair = common_package.select_base_pair(zeta, object);
    need(object.symbols()[pair.index].name == "_zeta", "The COMMON symbol of a rebuilt object was not paired");
    const auto own = common_package.read_base(zeta, object, pair.index);
    need(own.size == 8 && own.storage == d::Storage::Bss && own.section_name == common_package.input(zeta).section_name,
         "The package's own COMMON symbol does not read as BSS of its size");
}

void update_export_id(std::map<std::string, std::string>& files)
{
    auto& manifest = files.at("export.toml");
    const auto tail = manifest.rfind("export_id = ");
    need(tail != std::string::npos, "The package manifest has no export ID");
    manifest.erase(tail);
    std::string framed;
    const auto length = [&](std::uint64_t n) { for (unsigned i = 0; i < 8; ++i) framed += static_cast<char>(n >> (8 * i)); };
    for (const auto& [name, bytes] : files) { length(name.size()); framed += name; length(bytes.size()); framed += bytes; }
    manifest += "export_id = \"" + sha256(framed) + "\"\n";
}

void reframe(const fs::path& root)
{
    auto files = folder(root);
    update_export_id(files);
    write_text(root / "export.toml", files.at("export.toml"));
}

TEST_CASE(the_package_records_and_checks_each_common_symbol)
{
    test::TempDir root("common-package");
    const auto good = exported(root, "common", Fixture()).package;
    const auto plain = exported(root, "plain", Fixture(false)).package;
    need(!fs::exists(plain / "common-symbols-v1.csv") && file_text(plain / "export.toml").find("common_symbol_version") == std::string::npos,
         "A package without COMMON symbols has their table or key");
    need(file_text(good / "export.toml").find("common_symbol_version = 1\n") != std::string::npos, "The package does not declare its COMMON symbols");
    const auto rows = parse_csv(file_text(good / "common-symbols-v1.csv"));
    need(rows.size() == 4 && rows[0] == std::vector<std::string>{"unit", "symbol", "section", "section_name", "allocation_rva", "allocation_size"},
         "The package has the wrong COMMON symbol rows");
    const auto contributions = parse_csv(file_text(good / "contributions.csv"));
    need(std::ranges::none_of(contributions, [](const auto& row) { return row[1] == "storage"; }), "The package gives the COMMON range a section");
    const auto symbols = parse_csv(file_text(good / "symbols.csv"));
    const auto zeta = std::ranges::find_if(symbols, [](const auto& row) { return row[1] == "zeta"; });
    need(zeta != symbols.end() && (*zeta)[9] == "unit" && (*zeta)[10] == "storage" && (*zeta)[18] == "0",
         "The package lost the mapping facts of a COMMON symbol");

    const auto changed = [&](const std::string& what, const std::function<void(const fs::path&)>& change, bool accepted = false) {
        const auto copy = root.path() / "changed";
        fs::remove_all(copy);
        fs::copy(good, copy, fs::copy_options::recursive);
        change(copy);
        reframe(copy);
        if (accepted) { need(d::load_package(copy).symbols().size() > 0, what); return; }
        bool refused = false;
        try { (void)d::load_package(copy); } catch (const std::exception&) { refused = true; }
        need(refused, "The reader accepted a package with " + what);
    };
    using Rows = std::vector<std::vector<std::string>>;
    const auto table = [](const std::string& file, const std::function<void(Rows&)>& change) {
        return [=](const fs::path& package) {
            auto all = parse_csv(file_text(package / file));
            const auto header = all.front();
            all.erase(all.begin());
            change(all);
            write_text(package / file, write_csv(header, all));
        };
    };
    const auto manifest = [](const std::string& from, const std::string& to) {
        return [=](const fs::path& package) {
            auto text = file_text(package / "export.toml");
            const auto at = text.find(from);
            need(at != std::string::npos, "The manifest has no " + from);
            write_text(package / "export.toml", text.replace(at, from.size(), to));
        };
    };
    const std::string commons = "common-symbols-v1.csv";
    changed("The unchanged copy does not load", [](const fs::path&) {}, true);
    changed("a missing COMMON row", table(commons, [](Rows& all) { all.pop_back(); }));
    changed("a repeated COMMON row", table(commons, [](Rows& all) { all.push_back(all.back()); }));
    changed("a COMMON row for a function", table(commons, [](Rows& all) { all[0][1] = "entry"; }));
    changed("an allocation smaller than its symbol", table(commons, [](Rows& all) { for (auto& row : all) row[5] = "0x4"; }));
    changed("an allocation at another address", table(commons, [](Rows& all) { for (auto& row : all) row[4] = "0x3300"; }));
    for (const auto& [column, value] : {std::pair{2, "another"}, std::pair{3, ".other"}, std::pair{4, "0x320c"}, std::pair{5, "0x30"}})
        changed("rows that disagree about column " + std::to_string(column) + " of one allocation",
                table(commons, [=](Rows& all) { all[0][static_cast<std::size_t>(column)] = value; }));
    changed("COMMON symbols that overlap", table("symbols.csv", [](Rows& all) {
        for (auto& row : all) if (row[1] == "alpha") row[6] = "0x3214";
    }));
    changed("another size than the object", table("symbols.csv", [](Rows& all) {
        for (auto& row : all) if (row[1] == "zeta") row[8] = "0x4";
    }));
    changed("no COMMON key", manifest("common_symbol_version = 1\n", ""));
    changed("a newer COMMON key", manifest("common_symbol_version = 1\n", "common_symbol_version = 2\n"));
    changed("a COMMON key and no table", [&](const fs::path& package) { fs::remove(package / commons); });
}

ContributionOperation set_common(StableId id, bool value)
{
    ContributionPatch patch;
    patch.common = value;
    return {std::move(id), EditMode::Update, patch};
}
// The contribution files, by path. Their header has the common column only where an allocation needs it.
std::map<std::string, std::string> contribution_files(const fs::path& root)
{
    auto files = mapping_files(root);
    std::erase_if(files, [](const auto& file) { return file.second.find("alignment,comdat,provenance") == std::string::npos; });
    return files;
}

TEST_CASE(files_have_the_column_and_key_only_while_an_allocation_is_common)
{
    test::TempDir root("common-format");
    const auto path = root.path() / "project";
    Fixture f(false);
    f.add_bss("plain", "unit", 0x3300, 8);
    save_project_new(f.project, path);
    const auto before = mapping_files(path);
    need(before.at("project.toml").find(common_allocation_marker) == std::string::npos, "A project without COMMON declares it");
    for (const auto& [name, text] : contribution_files(path))
        need(text.find("provenance,common") == std::string::npos, name + " has the column without a COMMON allocation");

    const auto commit = [&](const std::vector<Operation>& operations) {
        const auto base = load_project_snapshot(path);
        ProjectEditor editor(base);
        need(apply_operations(editor, operations, "Change COMMON").changed, "The change was dropped");
        const auto changes = editor.prepare_save("Change COMMON");
        (void)commit_project_changes(base, changes);
        return std::vector<StableId>(changes.entities().begin(), changes.entities().end());
    };
    const auto entities = commit({set_common("storage", true)});
    need(std::ranges::count(entities, "storage") == 1
             && std::ranges::none_of(entities, [](const auto& id) { return id == "plain" || id == "code" || id == "code2"; }),
         "The change lists other allocations than the edited one");
    const auto manifest = file_text(path / "project.toml");
    need(manifest.find(std::string(common_allocation_marker) + " = 1\n") != std::string::npos, "The project does not declare its COMMON allocation");
    std::size_t extended = 0;
    for (const auto& [name, text] : contribution_files(path)) {
        const auto rows = parse_csv(text);
        const bool has = std::ranges::any_of(rows, [](const auto& row) { return row[0] == "storage"; });
        need((rows[0].back() == common_allocation_column) == has, name + " has the wrong header");
        if (!has) { need(text == before.at(name), name + " changed without a COMMON allocation"); continue; }
        ++extended;
        for (std::size_t i = 1; i < rows.size(); ++i)
            need(rows[i].size() == 10 && rows[i].back() == (rows[i][0] == "storage" ? "true" : ""), "A row has the wrong COMMON cell");
        // The order and spelling of the rows are the same: without the last column, the file has its old bytes.
        std::string shorter;
        for (std::size_t at = 0; at < text.size();) {
            const auto end = text.find('\n', at);
            need(end != std::string::npos, "The last row of the file has no line end");
            const auto line = text.substr(at, end - at);
            shorter += line.substr(0, line.rfind(',')) + "\n";
            at = end + 1;
        }
        need(shorter == before.at(name), "The rows of the changed file have another order or spelling");
    }
    need(extended == 1, "No contribution file has the COMMON column");
    const auto loaded = load_project_snapshot(path);
    need(record(loaded.project().contributions, "storage").common && !record(loaded.project().contributions, "plain").common,
         "The COMMON state was not read back");
    save_project_new(loaded.project(), root.path() / "copy");
    need(mapping_files(root.path() / "copy").at("project.toml").find(common_allocation_marker) != std::string::npos
             && record(load_project(root.path() / "copy").contributions, "storage").common,
         "A new copy of the project lost the COMMON state");

    // A key of a newer version, a key without an allocation, and an allocation without a key are refused.
    const auto with_manifest = [&](const std::string& name, const std::string& from, const std::string& to, const fs::path& source) {
        const auto copy = root.path() / name;
        fs::create_directories(copy);
        for (const auto& [file, text] : mapping_files(source)) {
            fs::create_directories((copy / file).parent_path());
            write_text(copy / file, text);
        }
        auto text = file_text(copy / "project.toml");
        const auto at = text.find(from);
        need(at != std::string::npos, "The manifest has no " + from);
        write_text(copy / "project.toml", text.replace(at, from.size(), to));
        return copy;
    };
    const auto key = std::string(common_allocation_marker) + " = ";
    refuses([&] { (void)load_project(with_manifest("newer", key + "1\n", key + "2\n", path)); }, "newer diffzilla");
    refuses([&] { (void)load_project(with_manifest("no-key", key + "1\n", "", path)); }, common_allocation_marker);

    (void)commit({set_common("storage", false)});
    need(mapping_files(path) == before, "Clearing the last COMMON allocation did not restore the files");
    // The key line goes where the writer had it, after the same line as before.
    const auto at = manifest.find(key);
    const auto line = manifest.rfind('\n', at - 2) + 1;
    const auto previous = manifest.substr(line, at - line);
    refuses([&] { (void)load_project(with_manifest("no-allocation", previous, previous + key + "1\n", path)); }, common_allocation_marker);
}

// A file near the size limit has no room for the COMMON column of its rows. It is split, as when a row is added.
TEST_CASE(a_full_allocation_file_splits_for_the_first_common)
{
    test::TempDir root("common-full");
    const auto path = root.path() / "project";
    Fixture f(false);
    // 200 allocations with long IDs, from 0x3300, give a file of a little under 512 KiB.
    constexpr std::size_t count = 200;
    std::size_t length = 2000;
    const auto fill = [&] {
        std::erase_if(f.project.contributions, [](const auto& c) { return c.id.starts_with("bulk-"); });
        for (std::size_t n = 0; n < count; ++n)
            f.add_bss("bulk-" + std::string(length, 'x') + std::to_string(1000 + n), "unit", static_cast<std::uint32_t>(0x3300 + n), 1);
        for (auto& c : f.project.contributions) if (c.id.starts_with("bulk-")) c.alignment = 1;
    };
    const auto size_at = [](const Project& p) {
        std::size_t largest = 0;
        for (const auto& [name, text] : p.files) if (name.starts_with("contribs/")) largest = std::max(largest, text.size());
        return largest;
    };
    fill();
    save_project_new(f.project, root.path() / "measure");
    length += (512 * 1024 - 50 - size_at(load_project(root.path() / "measure"))) / count;
    fill();
    save_project_new(f.project, path);
    const auto base = load_project_snapshot(path);
    need(size_at(base.project()) > 512 * 1024 - 300 && size_at(base.project()) <= 512 * 1024, "The file is not near the limit");
    ProjectEditor editor(base);
    need(apply_operations(editor, std::vector<Operation>{set_common("storage", true)}, "Set").changed, "The edit was dropped");
    (void)commit_project_changes(base, editor.prepare_save("Set"));
    const auto loaded = load_project(path);
    need(record(loaded.contributions, "storage").common && loaded.contributions.size() == f.project.contributions.size(),
         "The split lost an allocation or the COMMON state");
    need(contribution_files(path).size() > contribution_files(root.path() / "measure").size(), "The full file was not split");
}

TEST_CASE(an_edit_of_only_this_field_is_undoable)
{
    test::TempDir root("common-edit");
    const auto path = root.path() / "project";
    save_project_new(Fixture(false).project, path);
    ProjectEditor editor(load_project_snapshot(path));
    const auto common = [&] { return record(editor.draft().contributions, "storage").common; };
    need(apply_operations(editor, std::vector<Operation>{set_common("storage", true)}, "Set").changed && common(), "The edit was dropped");
    need(!apply_operations(editor, std::vector<Operation>{set_common("storage", true)}, "Set again").changed, "The same value counts as a change");
    need(editor.undo() && !common() && !editor.is_dirty(), "Undo did not clear the field");
    need(editor.redo() && common(), "Redo did not set the field");
    write_text(root.path() / "request.toml", "schema_version = 1\ndescription = \"Clear\"\nbase_digest = \"" + editor.base().project().digest
        + "\"\n[[edit]]\nop = \"contribution\"\nid = \"storage\"\ncommon = false\n");
    (void)apply_edit_request(editor, root.path() / "request.toml");
    need(!common() && editor.undo() && common(), "An edit request did not change the field");
}

TEST_CASE(split_and_merge_preserve_the_state)
{
    Fixture f;
    const auto tail = split_contribution(f.project, {"storage", Rva{0x3220}, "tail", {}});
    need(tail == "tail" && record(f.project.contributions, "tail").common && record(f.project.contributions, "storage").common,
         "Splitting a COMMON allocation changed one of the parts");
    const auto all = check_project(f.project, {}, &f.image);
    need(errors(all).empty(), "The parts of a COMMON allocation are refused:" + listed(all));
    merge_contributions(f.project, "storage", "tail");
    need(record(f.project.contributions, "storage").common && record(f.project.contributions, "storage").size == 0x24, "Merging lost the COMMON state");
    for (const bool first : {false, true}) {
        Fixture mixed(first);
        mixed.add_bss("after", "unit", 0x3234, 8, !first);
        mixed.add_symbol("last", "_last", "after", 0x3234, 8);
        refuses([&] { merge_contributions(mixed.project, "storage", "after"); }, "COMMON");
    }
}

// Values that commit 11517098, from before the COMMON field, gave for the same inputs. A project that does not use it
// keeps its files, exports, cache keys and digests.
TEST_CASE(projects_without_common_keep_their_fixed_values)
{
    test::TempDir root("common-fixed");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto project = fixture.project;
    project.id = "project";
    const auto path = root.path() / "plain";
    save_project_new(project, path);
    const auto snapshot = load_project_snapshot(path);
    // The export ID covers the version. Check both before comparing with the 0.4.3 fixture.
    const auto digest = [](const fs::path& package) {
        auto files = folder(package);
        auto& manifest = files.at("export.toml");
        const auto original = manifest;
        update_export_id(files);
        need(manifest == original, "The export ID does not match the package");
        constexpr std::string_view version = "exporter_version = \"" EXPECTED_EXPORTER_VERSION "\"\n";
        const auto at = manifest.find(version);
        need(at != manifest.npos, "The exporter version differs from the project version");
        manifest.replace(at, version.size(), "exporter_version = \"0.4.3\"\n");
        update_export_id(files);
        manifest.erase(at, manifest.find('\n', at) - at);
        std::string list;
        for (const auto& [name, text] : files) {
            list += name + " " + sha256(text) + "\n";
        }
        return sha256(list);
    };
    std::map<std::string, std::string> values{{"project", snapshot.project().digest}};
    ExportOptions physical, unfolded;
    physical.mode = ExportMode::Physical;
    unfolded.mode = ExportMode::Unfolded;
    export_project(snapshot, image, root.path() / "physical", std::nullopt, nullptr, physical);
    values["physical"] = digest(root.path() / "physical");
    export_project(snapshot, image, root.path() / "unfolded", std::nullopt, nullptr, unfolded);
    values["unfolded"] = digest(root.path() / "unfolded");
    export_module(snapshot, image, "unit", root.path() / "module");
    values["module"] = digest(root.path() / "module");
    // The digests include the project's folder, so they get a fixed one.
    auto placed = snapshot.project();
    placed.root = "project";
    const auto fixed_root = detail::ProjectReadAccess::borrow(placed);
    values["mapping"] = d::image_mapping_revision_digest(fixed_root);
    values["comparison"] = d::image_comparison_revision_digest(fixed_root, false);
    values["names"] = detail::names_mapping_guard(fixed_root);
    const auto model = load_project_read_view(path);
    Listing listing(model, &image);
    const auto input = d::project_symbol_input(model, image, listing, "entry");
    values["key"] = sha256(d::image_comparison_key("unit", "evidence", input, input, {}));
    const std::map<std::string, std::string> fixed{
        {"comparison", "c4f9c2b44121b8211fdbbda2ba0679d45a12c54ff15c1742876f68934c4e67d2"},
        {"key", "6885e629c4332e07acbb043e3c7dc51207e77a6d2bc15eb8193ad7c59f386dac"},
        {"mapping", "ce1b3fa2a1922b6646a08dce276c439dfd5583038766dc46f03b40d493d46851"},
        {"module", "325da4ac0f397e2451fb747e9164e77ca2438353593d003417424b87935926fb"},
        {"names", "8313efa611f9297a00952e215d8522220a0626925ccb64f9270f1ffdd1a5d6ee"},
        {"physical", "ae664e32684d7f661966834e8f523672007722f45c05a02c8180f6167aef381e"},
        {"project", "40613374841600701829bb1af77a93599cc5892d2d88650af045fd55d3f62aef"},
        {"unfolded", "43cb719fee4c7e55da7b4d25aa25574e012d0d14e2fd199391fc96ea9fd72211"},
    };
    std::string wrong;
    for (const auto& [name, value] : values)
        if (const auto at = fixed.find(name); at == fixed.end() || at->second != value) wrong += "\n        {\"" + name + "\", \"" + value + "\"},";
    need(wrong.empty() && values.size() == fixed.size(), "Fixed values changed:" + wrong);
}

// Saved results and name lists depend on the state only while it is set.
TEST_CASE(saved_results_depend_on_the_state)
{
    const Fixture common, ordinary(false);
    const auto names = [](const Project& project) { return detail::names_mapping_guard(detail::ProjectReadAccess::borrow(project)); };
    need(names(common.project) != names(ordinary.project), "A saved name list does not depend on the COMMON state");
    const auto mapping = [](const Project& project) { return d::image_mapping_revision_digest(detail::ProjectReadAccess::borrow(project)); };
    need(mapping(common.project) != mapping(ordinary.project), "Saved comparisons do not depend on the COMMON state");
}
} // namespace

int main(int argc, char** argv) { return ::diffzilla::test::run(argc, argv); }
