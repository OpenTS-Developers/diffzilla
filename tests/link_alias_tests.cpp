// Library aliases of the mapping: a module with no contributions declares a weak alias, as OLDNAMES.LIB's open.obj
// declares _open -> __open, and a rebuilt plain external of the alias's name compares as the default.
#include "../src/diff_project.hpp"
#include "../src/diff_name_proposals.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/weak.hpp"
#include "test_case.hpp"
#include <fstream>

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f, std::string_view message)
{
    try {
        f();
    } catch (const ValidationError& error) {
        need(std::string_view(error.what()).find(message) != std::string_view::npos, error.what());
        return;
    }
    need(false, "Expected refusal: " + std::string(message));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                              {{"oldnames", "OLDNAMES.LIB (one record per byte)", std::string(64, 'a'), "64"}}});
    p.extra_tables.push_back({"evidence/oldnames.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void library_module(Project& p, std::string id, std::string name)
{
    p.modules.push_back({id, "oldnames/" + name, "oldnames/" + name + ".obj", "modules/" + id + ".toml", ModuleOrigin::Library});
}
void alias(Project& p, std::string id, std::string module, std::string name, std::string fallback)
{
    p.extra_tables.back().rows.push_back({std::move(id), "weak-external-v1", std::move(fallback), "oldnames", "1",
                                          "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"" + module + "\",\"name\":\"" +
                                              name + "\",\"fallback_kind\":\"symbol\",\"search\":3}"});
}
// The fixture's original reads _External at 0x402000. As __open, with OLDNAMES's _open -> __open.
Project open_project(const testing::DiffFixture& fixture)
{
    auto p = fixture.project;
    p.symbols[1].name = "__open";
    enable(p);
    library_module(p, "oldnames-open", "open");
    alias(p, "alias-open", "oldnames-open", "_open", "external");
    return p;
}
ProjectReadView saved(const Project& p, const fs::path& path)
{
    save_project_new(p, path);
    return load_project_read_view(path);
}
d::SymbolInput original(const ProjectReadView& model, const PeImage& image)
{
    Listing listing(model, &image);
    return d::project_symbol_input(model, image, listing, "entry");
}
// The rebuilt Entry calls the old spelling: its relocation is a plain undefined external _open.
d::SymbolInput rebuilt(const testing::DiffFixture& fixture, std::string_view name = "_open")
{
    const auto object = d::load_coff(fixture.object_path);
    auto input = d::read_symbol(object, *d::find_definition(object, "Entry"));
    need(input.references.size() == 1 && input.references.front().coff_undefined_external, "Fixture lost its external");
    input.references.front().target_name = name;
    return input;
}
const std::string note = "_open is a weak alias of __open in this project (oldnames/open); the link resolves it there";
bool noted(const d::Result& result)
{
    return std::ranges::any_of(result.annotations, [](const d::ComparisonAnnotation& a) {
        return a.message == note && a.side == d::ComparisonAnnotation::Side::Object;
    });
}

TEST_CASE(matches_through_the_alias)
{
    test::TempDir root("link-alias");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const auto model = saved(open_project(fixture), root.path() / "alias");
    const auto target = original(model, image);
    auto base = rebuilt(fixture);
    d::resolve_reference_addresses(base, model);
    const auto& field = base.references.front();
    need(field.link_alias_default == "__open" && field.link_alias_module == "oldnames/open"
             && field.target_address == 0x402000 && field.native_target == "external" && !field.weak_target,
         "The alias did not resolve to its default");
    const auto result = d::compare(target, base);
    need(result.complete && result.strict_percent == 100 && noted(result), "The alias match lost its row or note");
    bool marked = false;
    for (const auto& row : result.rows)
        if (row.base) for (const auto& token : row.base->tokens) marked |= token.text == "__open";
    need(marked, "The row does not say it matched through the alias");
    d::CompareOptions addresses;
    addresses.criteria.name = false;
    addresses.criteria.mapped_address = true;
    const auto mapped = d::compare(target, base, addresses);
    need(mapped.complete && mapped.strict_percent == 100, "Mapped-address criteria differ through the alias");
    need(d::name_proposals(target, base, result, image).empty(), "A rename to the alias spelling was proposed");
    // Resolving again under a mapping without the alias clears it.
    auto plain = fixture.project;
    plain.symbols[1].name = "__open";
    const auto without = saved(plain, root.path() / "plain");
    d::resolve_reference_addresses(base, without);
    need(base.references.front().link_alias_default.empty() && !base.references.front().target_address,
         "A stale alias stayed on the rebuilt field");
    const auto differs = d::compare(original(without, image), base);
    need(differs.strict_percent < 100 && !noted(differs), "Without the alias the names still matched");
    need(!d::name_proposals(original(without, image), base, differs, image).empty(),
         "The fixture no longer proposes the alias spelling without the alias");
}

// A reference that is accepted without a target compares as no name, whatever else the project has.
TEST_CASE(a_reference_without_a_target_is_the_same_with_an_alias)
{
    test::TempDir root("link-alias-no-target");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const auto compared = [&](Project p, const char* name) {
        p.references[0].target_id.clear();
        derive_format_state(p);
        const auto model = saved(p, root.path() / name);
        auto base = rebuilt(fixture);
        d::resolve_reference_addresses(base, model);
        const auto result = d::compare(original(model, image), base);
        need(result.complete && result.diagnostics.empty(), std::string(name) + ": the comparison is incomplete"
                 + (result.diagnostics.empty() ? "" : ": " + result.diagnostics.front()));
        return result.strict_percent;
    };
    auto plain = fixture.project;
    plain.symbols[1].name = "__open";
    auto units = plain;
    units.comparison_units.push_back({"other-view", "unit", "Other", "other.obj"});
    const auto percent = compared(plain, "plain");
    need(percent < 100, "A reference without a target has a name");
    need(compared(open_project(fixture), "alias") == percent, "An alias in the project changes the comparison");
    need(compared(units, "units") == percent, "A comparison unit in the project changes the comparison");
}

// A static that no module owns, or another module does, too.
TEST_CASE(a_static_target_is_the_same_with_an_alias)
{
    test::TempDir root("link-alias-static");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const auto compared = [&](Project p, const char* name) {
        const auto model = saved(p, root.path() / name);
        auto base = rebuilt(fixture, "__open");
        d::resolve_reference_addresses(base, model);
        return d::compare(original(model, image), base);
    };
    auto plain = fixture.project;
    plain.symbols[1].name = "__open";
    plain.symbols[1].binding = SymbolBinding::Local;
    plain.symbols.push_back({"close", "__close", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    auto aliased = plain;
    enable(aliased);
    library_module(aliased, "oldnames-close", "close");
    alias(aliased, "alias-close", "oldnames-close", "_close", "close");
    const auto without = compared(plain, "plain"), with = compared(aliased, "alias");
    need(without.complete && with.complete && without.strict_percent == with.strict_percent, "An alias in the project changes the comparison");
}

TEST_CASE(off_where_something_defines_the_name)
{
    test::TempDir root("link-alias-off");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto defined = open_project(fixture);
    defined.symbols.push_back({"open-spelling", "_open", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    auto base = rebuilt(fixture);
    d::resolve_reference_addresses(base, saved(defined, root.path() / "defined"));
    need(base.references.front().link_alias_default.empty() && base.references.front().target_address == 0x402004,
         "The alias applied although the mapping defines its name");
    const auto model = saved(open_project(fixture), root.path() / "alias");
    base = rebuilt(fixture);
    d::resolve_reference_addresses(base, model, nullptr, {}, [](std::string_view name, std::string_view other) { return name == "_open" && other == "__open"; });
    need(base.references.front().link_alias_default.empty() && !base.references.front().target_address,
         "The alias applied although a rebuilt object defines its name");
    // A module that owns contributions is an object of the program, so its declaration is not seen by the link.
    auto owned = fixture.project;
    owned.symbols[1].name = "__open";
    enable(owned);
    alias(owned, "alias-open", "unit", "_open", "external");
    const auto unit = saved(owned, root.path() / "owned");
    need(std::ranges::none_of(weak_externals(unit).declarations, &WeakExternalDeclaration::link_visible),
         "A declaration in a module with contributions became a library alias");
    base = rebuilt(fixture);
    d::resolve_reference_addresses(base, unit);
    need(base.references.front().link_alias_default.empty() && !base.references.front().target_address,
         "A declaration in a module with contributions resolved a plain external");
}

TEST_CASE(projects_without_aliases_compare_as_before)
{
    test::TempDir root("link-alias-same");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const auto plain = saved(fixture.project, root.path() / "plain");
    // The same mapping with a library alias of a name nothing refers to.
    auto other = fixture.project;
    enable(other);
    library_module(other, "oldnames-close", "close");
    alias(other, "alias-close", "oldnames-close", "_close", "external");
    const auto unrelated = saved(other, root.path() / "unrelated");
    for (const auto* name : {"_External", "_open"}) {
        auto a = rebuilt(fixture, name), b = rebuilt(fixture, name);
        d::resolve_reference_addresses(a, plain);
        d::resolve_reference_addresses(b, unrelated);
        const auto x = d::compare(original(plain, image), a), y = d::compare(original(unrelated, image), b);
        need(x.strict_percent == y.strict_percent && x.complete == y.complete && x.row_count == y.row_count
                 && x.annotations == y.annotations && x.penalty == y.penalty,
             "An unrelated alias changed a comparison");
        need(x.rows.size() == y.rows.size(), "An unrelated alias changed the rows");
        for (std::size_t n = 0; n < x.rows.size(); ++n)
            need(bool(x.rows[n].base) == bool(y.rows[n].base)
                     && (!x.rows[n].base || d::line_tokens_text(*x.rows[n].base) == d::line_tokens_text(*y.rows[n].base)),
                 "An unrelated alias changed a row");
        need(a.references.front().link_alias_default.empty(), "An unrelated alias resolved a field");
    }
}

TEST_CASE(validation_of_library_aliases)
{
    test::TempDir root("link-alias-valid");
    testing::DiffFixture fixture(root, true);
    auto twice = open_project(fixture);
    library_module(twice, "oldnames-open2", "open2");
    alias(twice, "alias-open-again", "oldnames-open2", "_open", "external");
    need(weak_externals(twice).declarations.size() == 2, "The same alias with the same default was refused");
    twice.extra_tables.back().rows.back()[2] = "entry";
    refuses([&] { (void)weak_externals(twice); }, "one name can have one default");
    auto chain = open_project(fixture);
    library_module(chain, "oldnames-chain", "chain");
    alias(chain, "alias-chain", "oldnames-chain", "__open", "entry");
    refuses([&] { (void)weak_externals(chain); }, "chains of aliases are not supported");
    refuses([&] { save_project_new(chain, root.path() / "chain"); }, "chains of aliases are not supported");
    // A symbol with the alias's name at an address: the check warns and the project still loads.
    auto spelled = open_project(fixture);
    spelled.symbols.push_back({"open-spelling", "_open", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    const auto diagnostics = check_project(spelled);
    const auto warning = std::ranges::find(diagnostics, std::string("library-alias-defined"), &Diagnostic::code);
    need(warning != diagnostics.end() && warning->severity == Severity::Warning && warning->entity_id == "open-spelling"
             && warning->message.find("has no effect") != std::string::npos,
         "No warning for a symbol with the alias's name");
    need(std::ranges::none_of(check_project(open_project(fixture)),
                              [](const Diagnostic& d) { return d.code == "library-alias-defined"; }),
         "A warning without a symbol of the alias's name");
    // An absolute symbol of the alias's name warns in the check of the module that defines it, not the alias's.
    auto absolute = open_project(fixture);
    absolute.required_features["absolute-references"] = 1;
    absolute.symbols.push_back({"open-absolute", "_open", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    absolute.symbols.back().absolute_value = 0;
    absolute.symbols.back().absolute_module_id = "unit";
    const auto warned = [&](std::string_view module) {
        return std::ranges::any_of(check_project(absolute, module), [](const Diagnostic& d) {
            return d.code == "library-alias-defined" && d.entity_id == "open-absolute" && d.module_id == "unit";
        });
    };
    need(warned("unit"), "The defining module's check missed the warning for its absolute symbol");
    need(!warned("oldnames-open"), "The alias module's check reported the warning for another module's symbol");
}

// export --all leaves a library alias module out, but not one that defines an absolute symbol: no other object
// defines that symbol.
TEST_CASE(all_writes_a_library_module_that_defines_an_absolute_symbol)
{
    test::TempDir root("link-alias-absolute");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    p.required_features["absolute-references"] = 1;
    p.symbols.push_back({"fixed", "__except_list", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    p.symbols.back().absolute_value = 0;
    const auto exported = [&](const Project& project, const std::string& name) {
        save_project_new(project, root.path() / name);
        export_project(load_project_snapshot(root.path() / name), image, root.path() / (name + "-package"));
        return d::load_package(root.path() / (name + "-package"));
    };
    const auto has_unit = [](const d::Package& package, std::string_view module) {
        return std::ranges::any_of(package.units(), [&](const d::PackageUnit& unit) { return unit.module == module; });
    };
    need(!has_unit(exported(p, "declared"), "oldnames-open"), "--all wrote a library alias module");
    p.symbols.back().absolute_module_id = "oldnames-open";
    const auto package = exported(p, "defining");
    need(has_unit(package, "oldnames-open"), "--all left out the library module that defines an absolute symbol");
    const auto& object = package.object("oldnames-open");
    need(std::ranges::any_of(object.symbols(), [](const d::Symbol& symbol) {
             return symbol.name == "__except_list" && symbol.location == d::Location::Absolute;
         }), "The library module's object does not define the absolute symbol");
}

// The mapping named the library's body by the old spelling. One request renames it and declares the alias, and
// references spelled either way then match.
TEST_CASE(rename_and_declare_in_one_request)
{
    test::TempDir root("link-alias-reverse");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    p.symbols[1].name = "_wcsicmp";
    save_project_new(p, root.path() / "reverse");
    auto snapshot = load_project_snapshot(root.path() / "reverse");
    ProjectEditor editor(snapshot);
    const auto request = root.path() / "request.toml";
    std::ofstream(request, std::ios::binary) << "schema_version = 1\ndescription = \"OLDNAMES alias for _wcsicmp\"\n"
        "base_digest = \"" << snapshot.project().digest << "\"\n"
        "[[edit]]\nop = \"source\"\nid = \"oldnames\"\nadd = true\nlabel = \"OLDNAMES.LIB\"\n"
        "sha256 = \"" << std::string(64, 'b') << "\"\nrecords = 3\n"
        "[[edit]]\nop = \"module\"\nadd = true\nid = \"oldnames-wcsicmp\"\nname = \"oldnames/wcsicmp\"\n"
        "object_path = \"oldnames/wcsicmp.obj\"\norigin = \"library\"\n"
        "[[edit]]\nop = \"symbol\"\nid = \"external\"\nname = \"__wcsicmp\"\n"
        "[[edit]]\nop = \"weak-declaration\"\nid = \"alias-wcsicmp\"\nadd = true\nunit_kind = \"module\"\n"
        "unit = \"oldnames-wcsicmp\"\nname = \"_wcsicmp\"\nfallback = \"external\"\nfallback_kind = \"symbol\"\n"
        "search = 3\nprovenance = \"oldnames:2\"\n";
    (void)apply_edit_request(editor, request, &image);
    const auto model = ProjectReadView::retain(editor.retain_revision());
    const auto target = original(model, image);
    need(target.references.front().target_name == "__wcsicmp", "The rename did not reach the original");
    for (const auto* name : {"_wcsicmp", "__wcsicmp"}) {
        auto base = rebuilt(fixture, name);
        d::resolve_reference_addresses(base, model);
        const auto result = d::compare(target, base);
        need(result.complete && result.strict_percent == 100, "A spelling of the library function did not match");
    }
}
} // namespace
int main(int argc, char** argv) { return ::diffzilla::test::run(argc, argv); }
