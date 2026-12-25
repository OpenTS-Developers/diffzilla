#include "diff_emission_fixture.hpp"
#include "../src/diff_image_mode.hpp"
#include "../src/diff_project.hpp"
#include "../src/diff_report_project.hpp"
#include "diffzilla/edit.hpp"
#include "test_case.hpp"

#include <chrono>
#include <iostream>
#include <map>
#include "json.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
void require(bool condition, const char* message) { diffzilla::test::need(condition, message); }
template<class F> void refuses(F action)
{
    bool refused = false;
    try { action(); } catch (const ValidationError&) { refused = true; }
    require(refused, "Invalid emission selection was accepted");
}
void tests(const std::filesystem::path& directory)
{
    testing::DiffEmissionFixture fixture(directory);
    const auto snapshot = load_project_snapshot(fixture.root);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.physical.image_path);
    Listing listing(model, &image);
    for (const auto* identity : {"copy-a", "copy-a-other", "copy-b"}) {
        const auto target = d::project_symbol_input(model, image, listing, identity, {}, nullptr, true);
        const auto unit = d::symbol_unit(model, target);
        require(target.native_symbol == "entry" && target.native_owner == "code" && d::selection_id(target) == identity,
            "Logical occurrence replaced its physical source identity");
        require(d::pair_id(target) == (std::string_view(identity) == "copy-b" ? "member-b" : "member-a"),
            "Pair identity collapsed a declaration or counted an emission as a new declaration");
        require(unit == (std::string_view(identity) == "copy-a" ? "unit-a" : "unit-b"), "Foreign-unit occurrence used physical ownership as pair scope");
        const auto object_path = d::configured_object_path(model, unit);
        require(object_path.has_value(), "Configured logical-unit path was lost");
        const auto object = d::load_coff(*object_path);
        const auto base = d::read_symbol(object, d::select_base_symbol(object, model, target));
        const auto result = d::compare(target, base);
        require(result.complete && result.extent_confirmed && result.strict_percent == 100,
            "Verified reference-free occurrence differs from its actual unfolded export");
    }
    // Image mode has no symbol to pair by name, so a unit's definition routes through its emission.
    d::ImageModeOptions image_options;
    image_options.rebuilt_root = fixture.package / "objects";
    const auto image_rows = [&](const ProjectReadView& view) {
        std::map<std::string, nlohmann::json> rows;
        const auto report = nlohmann::json::parse(d::image_mode_report(view, image, image_options).json);
        for (const auto& row : report.at("symbols"))
            if (row.at("kind") == "code") rows[row.at("input").get<std::string>() + row.at("name").get<std::string>()] = row;
        return rows;
    };
    const auto routed = image_rows(model);
    const auto routed_row = [&](const char* key, const char* emission, const char* module) {
        const auto found = routed.find(key);
        require(found != routed.end(), "A folded declaration's rebuilt definition has no image row");
        const auto& row = found->second;
        require(row.at("pairing_rule") == "fold-emission" && row.at("emission_id") == emission && row.at("symbol_id") == "entry"
                    && row.at("module_id") == module && !row.contains("ownership") && row.at("state") == "matched" && row.at("strict_percent") == 100.0,
            "A folded declaration's definition didn't compare with the group's body in its own unit");
    };
    routed_row("unit.obj_A", "copy-a", "unit");
    routed_row("other.obj_A", "copy-a-other", "other");
    routed_row("other.obj_B", "copy-b", "other");
    {
        ProjectEditor off(snapshot);
        off.apply("Disable occurrence", [](Project& p) { p.fold_emissions.front().enabled = false; });
        const auto view = ProjectReadView::retain(off.retain_revision());
        const auto rows = image_rows(view);
        require(rows.at("unit.obj_A").at("state") == "unpaired" && rows.at("other.obj_A").at("pairing_rule") == "fold-emission",
            "A disabled emission still paired, or disabled another unit's");
    }
    {
        // A report's root keeps the unit's own path below it, and fill after a folded body's copy isn't scored.
        const auto root = directory / "other-root";
        std::filesystem::create_directories(root / "nested");
        const auto exported = d::load_coff(fixture.package / "objects" / "unit.obj");
        auto body = d::read_symbol(exported, *d::find_definition(exported, "_A")).bytes;
        body.insert(body.end(), 10, std::byte{0xcc});
        const auto padded = emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
            {{"entry", "_A", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, {}}}, {}));
        std::ofstream(root / "nested" / "unit.obj", std::ios::binary).write(reinterpret_cast<const char*>(padded.bytes.data()), std::streamsize(padded.bytes.size()));
        ProjectEditor nested(snapshot);
        nested.apply("Place the unit's object", [](Project& p) {
            p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit-a]\nobject_path='nested/unit.obj'\n"}});
        });
        d::ProjectReportOptions options;
        options.unit = "unit-a";
        options.rebuilt_root = root;
        const auto report = nlohmann::json::parse(d::project_report(ProjectReadView::retain(nested.retain_revision()), image, options).json);
        bool seen = false;
        for (const auto& row : report.at("symbols"))
            if (row.at("emission_id") == "copy-a") {
                seen = true;
                require(row.at("strict_percent") == 100.0 && row.at("base_bytes") == 6, "Fill after a folded body's copy was scored");
            }
        require(seen, "A report's root lost the unit's own object path");
    }
    refuses([&] { (void)d::project_symbol_input(model, image, listing, "copy-b", "unit"); });
    require(d::project_symbol_input(model, image, listing, "copy-b", "other").native_unit == "unit-b",
        "Explicit emission-module filter followed the physical owner");
    const auto physical = d::project_symbol_input(model, image, listing, "entry");
    require(!physical.diagnostics.empty(), "Physical folded source was silently treated as an unfolded occurrence");
    require(model.work_stats().legacy_materializations == 0, "Emission capture flattened a retained mapping");

    ProjectEditor editor(snapshot);
    editor.apply("Change declaration", [](Project& p) { p.fold_members.front().name = "Changed"; });
    const auto changed = ProjectReadView::retain(editor.retain_revision());
    Listing changed_listing(changed, &image);
    refuses([&] { (void)d::project_symbol_input(changed, image, changed_listing, "copy-a"); });
    require(editor.undo(), "Cannot restore verified fixture");
    editor.apply("Disable occurrence", [](Project& p) { p.fold_emissions.front().enabled = false; });
    const auto disabled = ProjectReadView::retain(editor.retain_revision());
    Listing disabled_listing(disabled, &image);
    refuses([&] { (void)d::project_symbol_input(disabled, image, disabled_listing, "copy-a"); });

    const auto with_fields = directory / "with-fields";
    require(std::filesystem::create_directory(with_fields), "Cannot create field-routing fixture");
    testing::DiffEmissionFixture fields(with_fields, true);
    const auto field_model = load_project_read_view(fields.root);
    const auto field_image = load_pe(fields.physical.image_path);
    Listing field_listing(field_model, &field_image);
    for (const auto* identity : {"copy-a", "copy-a-other", "copy-b"}) {
        const auto target = d::project_symbol_input(field_model, field_image, field_listing, identity);
        const auto object = d::load_coff(*d::configured_object_path(field_model, d::symbol_unit(field_model, target)));
        const auto base = d::read_symbol(object, d::select_base_symbol(object, field_model, target));
        auto options = d::CompareOptions{}; options.criteria.relax_externals = false;
        const auto result = d::compare(target, base, options);
        require(target.references.size() == 1 && result.complete && result.strict_percent == 100,
            "Ordinary external dependency differs from unfolded export");
    }
}
void routing_tests(const std::filesystem::path& directory)
{
    testing::DiffRoutingFixture fixture(directory);
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    Listing listing(model, &image);
    auto options = d::CompareOptions{}; options.criteria.relax_externals = false;
    for (const auto& emission : model.fold_emissions()) {
        const auto target = d::project_symbol_input(model, image, listing, emission.id);
        const auto object = d::load_coff(*d::configured_object_path(model, target.native_unit));
        const auto base = d::read_symbol(object, d::select_base_symbol(object, model, target));
        const auto result = d::compare(target, base, options);
        require(result.complete && result.strict_percent == 100 && result.extent_confirmed,
            "Routed occurrence differs from independently emitted unit");
        auto decorated = base;
        d::resolve_reference_addresses(decorated, model, nullptr, target.native_unit);
        auto addresses = options; addresses.criteria.name = false; addresses.criteria.mapped_address = true;
        const auto address_result = d::compare(target, decorated, addresses);
        require(address_result.complete && address_result.strict_percent == 100,
            "Routed logical target cannot be compared by its mapped original address");
        require(target.bytes == image.read(Rva{static_cast<std::uint32_t>(target.address - image.image_base())}, target.size),
            "Routing rewrote original bytes");
        require(target.references.size() == 1 && !target.references.front().native_id.empty(), "Routing lost canonical reference identity");
        const auto& ref = target.references.front();
        if (emission.member_id.starts_with("caller-")) {
            require(ref.target_name == (emission.unit_id == "unit-a" ? "_target-a" : "_target-b") && ref.target_storage == d::Storage::Code,
                "Emission override/default routing lost logical target identity");
        } else if (emission.member_id.starts_with("target-")) {
            require(ref.native_target == emission.member_id && ref.local_target_offset == 0, "Recursion escaped its declaration");
            auto wrong = base; wrong.references.front().target_name = "_OtherDeclaration";
            require(d::compare(target, wrong, options).strict_percent < 100, "Recursive target mismatch was hidden by branch alignment");
        } else if (emission.member_id.starts_with("branch-")) {
            require(ref.local_target_offset == 5 && ref.addend == 5, "Internal section branch lost its destination");
        } else {
            require(ref.target_name == "_Data" && ref.addend == 1 && (ref.target_storage.has_value() == (emission.unit_id == "unit-a")),
                "Foreign occurrence borrowed the physical source unit's storage");
        }
    }
    for (const auto* id : {"incoming", "data-symbol"}) {
        const auto target = d::project_symbol_input(model, image, listing, id);
        require(target.native_member.empty() && target.native_emission.empty() && target.native_unit == "unit-a",
            "Canonical source acquired an occurrence identity or lost its comparison unit");
        const auto object = d::load_coff(*d::configured_object_path(model, target.native_unit));
        auto base = d::read_symbol(object, d::select_base_symbol(object, model, target));
        d::resolve_reference_addresses(base, model, nullptr, target.native_unit);
        const auto result = d::compare(target, base, options);
        require(result.complete && result.strict_percent == 100, "Canonical source choice disagrees with unfolded export");
        const auto& field = target.references.front();
        const bool data = std::string_view(id) == "data-symbol";
        require(field.native_id == (data ? "slot" : "incoming-call") && field.target_name == (data ? "_target-b" : "_target-a")
            && field.addend == (data ? 1 : 0) && (field.target_storage.has_value() != data),
            "Canonical slot/call lost its logical target, addend or storage");
        require(result.extent_confirmed != data, "Ordinary COFF data acquired an invented confirmed extent");
    }
    require(model.work_stats().legacy_materializations == 0, "Contextual routing flattened the project");
    std::size_t case_number = 0;
    const auto capture = [&](const Project& project, std::string_view identity) {
        const auto root = directory / ("case-" + std::to_string(++case_number));
        save_project_new(project, root);
        const auto revision = load_project_read_view(root);
        Listing revised_listing(revision, &image);
        return d::project_symbol_input(revision, image, revised_listing, identity);
    };
    auto defaults = fixture.project;
    std::erase_if(defaults.fold_choices, [](const auto& c) { return c.id == "caller-b-override"; });
    testing::DiffRoutingFixture::reverify(defaults, image);
    const auto external = capture(defaults, "caller-b-copy");
    require(external.references.front().target_name == "_target-a" && !external.references.front().target_storage,
        "Member default failed to retain a foreign undefined declaration");
    const auto exported = d::parse_coff(emit_coff(prepare_unit_export(defaults, "unit-b", image).plan).bytes);
    const auto base = d::read_symbol(exported, d::select_base_symbol(exported, model, external));
    require(d::compare(external, base, options).strict_percent == 100, "Undefined logical target disagrees with export");
    auto missing = defaults;
    std::erase_if(missing.fold_choices, [](const auto& c) { return c.id == "caller-b-default"; });
    missing.fold_choices.push_back({"wrong-context", "call", "unit-b", FoldSourceContext::Canonical, {}, "target-a", "proof", "source:1"});
    testing::DiffRoutingFixture::reverify(missing, image);
    const auto incomplete = capture(missing, "caller-b-copy");
    require(!incomplete.diagnostics.empty() && !d::compare(incomplete, incomplete).complete, "Missing occurrence role was silently inferred");
    refuses([&] { (void)prepare_unit_export(missing, "unit-b", image); });
    auto no_canonical = fixture.project;
    std::erase_if(no_canonical.fold_choices, [](const auto& c) { return c.id == "incoming-route"; });
    testing::DiffRoutingFixture::reverify(no_canonical, image);
    const auto unrouted = capture(no_canonical, "incoming");
    require(!unrouted.diagnostics.empty() && !d::compare(unrouted, unrouted).complete,
        "Physical incoming reference silently bypassed its missing canonical choice");
    auto no_copies = fixture.project;
    no_copies.fold_emissions.clear();
    std::erase_if(no_copies.fold_choices, [](const auto& c) { return c.context == FoldSourceContext::Emission; });
    testing::DiffRoutingFixture::reverify(no_copies, image);
    const auto declaration_only = capture(no_copies, "incoming");
    require(declaration_only.references.front().target_name == "_target-a" && !declaration_only.references.front().target_storage,
        "Canonical external declaration was lost when no copies were emitted");
    const auto no_copy_object = d::parse_coff(emit_coff(prepare_unit_export(no_copies, "unit-a", image).plan).bytes);
    const auto no_copy_base = d::read_symbol(no_copy_object, d::select_base_symbol(no_copy_object, model, declaration_only));
    require(d::compare(declaration_only, no_copy_base, options).strict_percent == 100,
        "Declaration-only canonical route differs from export");
    auto stale = fixture.project;
    std::ranges::find(stale.fold_groups, "targets", &FoldGroup::id)->verification_digest.clear();
    const auto unverified = capture(stale, "caller-b-copy");
    require(!unverified.diagnostics.empty() && !d::compare(unverified, unverified).complete, "Stale target proof was borrowed from a verified source");
    auto local = defaults;
    auto& member = *std::ranges::find(local.fold_members, "target-a", &FoldMember::id);
    member.binding = SymbolBinding::Local; member.scope = "src/a.cpp";
    testing::DiffRoutingFixture::reverify(local, image);
    const auto absent = capture(local, "caller-b-copy");
    require(!absent.diagnostics.empty() && !d::compare(absent, absent).complete, "Local target outside this unit became an external");
    refuses([&] { (void)prepare_unit_export(local, "unit-b", image); });
}
// The original's _Incoming, in module "other", calls a folded body that module "unit" stores, and the mapping has no
// reference for the call. Your _Incoming calls its own static, which is the verified copy of that body in its unit.
void own_static_copy_tests(const std::filesystem::path& directory)
{
    const testing::DiffRoutingFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    enum class Second { None, Symbol, Alias, OtherAlias };
    struct Case { const char* name; bool emitted; Second second; };
    // A folded static often has the same name in every module, so the body's own symbol can have the name too. With
    // "second", another symbol of the unit's own module has it as well, at another address, as its name, as an observed
    // alias or as the name an export gives an allocation: which one is meant is unknown. One of another module is not meant.
    for (const auto& test : {Case{"_Helper", true, Second::None}, Case{"_Helper", false, Second::None},
                             Case{"_PhysicalTarget", true, Second::None}, Case{"_PhysicalTarget", false, Second::None},
                             Case{"_Helper", true, Second::Symbol}, Case{"_Helper", true, Second::Alias},
                             Case{"_Helper", true, Second::OtherAlias}, Case{"__diffzilla_anchor_incoming-code", true, Second::None},
                             Case{"__diffzilla_anchor_target-code", true, Second::None}}) {
        auto project = fixture.project;
        const auto by_id = [](auto& rows, std::string_view id) -> auto& { return *std::ranges::find(rows, id, [](const auto& r) { return r.id; }); };
        by_id(project.contributions, "incoming-code").module_id = "other";
        std::erase_if(project.references, [](const auto& r) { return r.id == "incoming-call"; });
        std::erase_if(project.fold_choices, [](const auto& c) { return c.source_id.starts_with("caller-") || c.id.ends_with("-route"); });
        auto& copy = by_id(project.fold_members, "target-b");
        copy.name = test.name;
        copy.binding = SymbolBinding::Local;
        copy.scope = "src/b.cpp";
        by_id(project.fold_emissions, "target-b-copy").enabled = test.emitted;
        if (test.second == Second::Symbol || test.second == Second::Alias) {
            project.contributions.push_back({"second-code", "other", project.contributions.front().section_id, Rva{0x10a0}, 1, SectionKind::Code, 1});
            project.symbols.push_back({"second", test.second == Second::Symbol ? test.name : "_RenamedHelper", {}, "second-code", Rva{0x10a0},
                                       SymbolBinding::Local, SymbolKind::Function, 1});
        }
        if (test.second == Second::Alias || test.second == Second::OtherAlias)
            project.extra_tables.push_back({"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
                {{"observed", test.second == Second::Alias ? "second" : "branch", test.name, "source", "1"}}});
        testing::DiffRoutingFixture::reverify(project, image);
        const std::string label = std::string(test.name) + (test.emitted ? "-emitted" : "-absent") + "-" + std::to_string(static_cast<int>(test.second));
        const auto root = directory / label;
        save_project_new(project, root);
        const auto model = load_project_read_view(root);

        const std::vector<std::byte> body{std::byte{0xe8}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
        auto text = body;
        text.insert(text.end(), body.begin(), body.end());
        const auto file = directory / (label + ".obj");
        {
            const auto object = emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{text}}},
                {{"incoming", "_Incoming", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                 {"copy", test.name, SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"text", 6}, 6}},
                {{"call", "text", 1, RelocationKind::Rel32, "copy", 0}, {"again", "text", 7, RelocationKind::Rel32, "copy", 0}}));
            std::ofstream output(file, std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(reinterpret_cast<const char*>(object.bytes.data()), static_cast<std::streamsize>(object.bytes.size()));
        }
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        options.input_unit = "unit-b";
        const auto report = nlohmann::json::parse(d::image_mode_report(model, image, options).json);
        const auto row = std::ranges::find_if(report.at("symbols"), [](const auto& r) { return r.value("symbol_id", nlohmann::json()) == "incoming"; });
        require(row != report.at("symbols").end() && row->value("observed_references", 0) == 1, "The call was not read from the original's bytes");
        Listing listing(model, &image);
        const auto target = d::project_symbol_input(model, image, listing, "incoming");
        const auto object = d::load_coff(file);
        auto base = d::read_symbol(object, d::select_base_symbol(object, model, target));
        d::resolve_reference_addresses(base, model, nullptr, d::reference_unit(model, target));
        const auto one = d::compare(target, base);
        const bool own = test.emitted && (test.second == Second::None || test.second == Second::OtherAlias)
            && std::string_view(test.name) != "__diffzilla_anchor_incoming-code";
        for (const auto& [way, score] : {std::pair{"image mode", row->at("code_only_percent").get<double>()}, std::pair{"diff", one.code_only_percent}})
            if ((score == 100) != own)
                throw std::runtime_error(label + ": " + way + " scored " + std::to_string(score) + " code-only");
        require(row->at("strict_percent").get<double>() < 100, "A call with no reference in the mapping matched");
    }
}
// A reference with a reviewed choice leads to a member of the group. The member decides which static it is, not the module
// that stores the body.
void a_fold_member_decides_which_static_the_original_uses(const std::filesystem::path& directory)
{
    const testing::DiffRoutingFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto by_id = [](auto& rows, std::string_view id) -> auto& { return *std::ranges::find(rows, id, [](const auto& r) { return r.id; }); };
    enum class Yours { Static, Undefined };
    struct Case { const char* name; const char* member; SymbolBinding binding; bool verified; Yours yours; bool match; bool own_body = false, emitted = true, both = false; };
    for (const auto& test : {Case{"own-static", "target-b", SymbolBinding::Local, true, Yours::Static, true},
                             Case{"own-static-undefined", "target-b", SymbolBinding::Local, true, Yours::Undefined, false},
                             Case{"own-external", "target-b", SymbolBinding::External, true, Yours::Static, true},
                             // Which of two units that define a member stores the body says nothing.
                             Case{"both-define-it", "target-b", SymbolBinding::External, true, Yours::Static, true, false, true, true},
                             Case{"own-body-both-define-it", "target-b", SymbolBinding::External, true, Yours::Static, true, true, true, true},
                             Case{"external-of-another-unit", "target-a", SymbolBinding::External, true, Yours::Static, false},
                             Case{"external-undefined", "target-a", SymbolBinding::External, true, Yours::Undefined, true},
                             Case{"static-of-another-file", "target-a", SymbolBinding::Local, true, Yours::Static, false},
                             Case{"not-verified", "target-b", SymbolBinding::Local, false, Yours::Static, false},
                             Case{"own-body-external-of-another-unit", "target-a", SymbolBinding::External, true, Yours::Static, false, true},
                             Case{"own-body-external-undefined", "target-a", SymbolBinding::External, true, Yours::Undefined, true, true},
                             Case{"own-body-own-external", "target-b", SymbolBinding::External, true, Yours::Static, true, true},
                             Case{"own-body-no-unit-defines-it", "target-a", SymbolBinding::External, true, Yours::Static, true, true, false}}) {
        for (const bool stored_static : {false, true}) {
            auto project = fixture.project;
            by_id(project.contributions, "incoming-code").module_id = "other";
            if (test.own_body) {
                by_id(project.contributions, "target-code").module_id = "other";
                project.diff_configuration = {}; // By default, the location of a target doesn't decide.
            }
            if (test.both) {
                auto copy = by_id(project.fold_emissions, std::string(test.member) + "-copy");
                copy.id = "second-copy";
                copy.unit_id = "unit-a";
                project.fold_emissions.push_back(std::move(copy));
            }
            if (!test.emitted) by_id(project.fold_emissions, std::string(test.member) + "-copy").enabled = false;
            if (stored_static) by_id(project.symbols, "target").binding = SymbolBinding::Local;
            std::erase_if(project.fold_choices, [](const auto& c) { return c.id.starts_with("caller-") || c.id == "slot-route"; });
            auto& choice = by_id(project.fold_choices, "incoming-route");
            choice.unit_id = "unit-b";
            choice.target_member_id = test.member;
            auto& member = by_id(project.fold_members, test.member);
            member.binding = test.binding;
            if (test.binding == SymbolBinding::Local) member.scope = member.id == "target-a" ? "src/a.cpp" : "src/b.cpp";
            const auto called = member.name;
            testing::DiffRoutingFixture::reverify(project, image);
            if (!test.verified) by_id(project.fold_groups, "targets").verification_digest.clear();
            const std::string label = std::string(test.name) + (stored_static ? "-stored-static" : "");
            const auto root = directory / label;
            save_project_new(project, root);
            const auto model = load_project_read_view(root);

            const std::vector<std::byte> body{std::byte{0xe8}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
            auto text = body;
            text.insert(text.end(), body.begin(), body.end());
            std::vector<Symbol> symbols{{"incoming", "_Incoming", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}};
            if (test.yours == Yours::Static) symbols.push_back({"copy", called, SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"text", 6}, 6});
            else symbols.push_back({"copy", called, SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{}, {}});
            const auto file = directory / (label + ".obj");
            {
                const auto object = emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{text}}},
                    symbols, {{"call", "text", 1, RelocationKind::Rel32, "copy", 0}}));
                std::ofstream output(file, std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
                output.write(reinterpret_cast<const char*>(object.bytes.data()), static_cast<std::streamsize>(object.bytes.size()));
            }
            d::ImageModeOptions options;
            options.rebuilt_object = file;
            options.input_unit = "unit-b";
            const auto report = nlohmann::json::parse(d::image_mode_report(model, image, options).json);
            const auto row = std::ranges::find_if(report.at("symbols"), [](const auto& r) { return r.value("symbol_id", nlohmann::json()) == "incoming"; });
            require(row != report.at("symbols").end(), "The function has no row");
            Listing listing(model, &image);
            const auto target = d::project_symbol_input(model, image, listing, "incoming");
            const auto object = d::load_coff(file);
            auto base = d::read_symbol(object, d::select_base_symbol(object, model, target));
            d::resolve_reference_addresses(base, model, nullptr, d::reference_unit(model, target));
            const auto one = d::compare(target, base);
            const bool told = std::ranges::any_of(one.rows, [&](const auto& r) {
                return std::ranges::any_of(r.causes, [&](const auto& c) { return c.find("Your object needs its own static " + called) != c.npos; }); });
            require(told == (std::string_view(test.name) == "own-static-undefined"), "The cause doesn't say which static your object needs");
            for (const auto& [way, match] : {std::pair{"image mode", row->at("state") == "matched"},
                                             std::pair{"diff", one.complete && one.strict_percent == 100}})
                if (match != test.match) throw std::runtime_error(label + ": " + way + (match ? " matched" : " didn't match") + "\n" + row->dump());
        }
    }
    // A copy of a body in another unit: the unit's own module decides about the statics that it uses.
    for (const bool own : {false, true}) {
        auto project = fixture.project;
        by_id(project.contributions, "data").module_id = own ? "other" : "unit";
        by_id(project.symbols, "data-symbol").binding = SymbolBinding::Local;
        std::erase_if(project.references, [](const auto& r) { return r.id == "slot"; });
        std::erase_if(project.fold_choices, [](const auto& c) { return c.id == "slot-route"; });
        testing::DiffRoutingFixture::reverify(project, image);
        const auto root = directory / (own ? "copy-own" : "copy-other");
        save_project_new(project, root);
        const auto model = load_project_read_view(root);
        Listing listing(model, &image);
        const auto target = d::project_symbol_input(model, image, listing, "load-b-copy");
        const auto& field = target.references.front();
        require(field.mapped_own_static == own && field.mapped_in_another_module != own, "The module of the body decided about a copy's static");
    }
}
// The stored symbol of a folded body can be a static, although a folded external has the same name.
void a_folded_external_is_not_the_static_with_its_name(const std::filesystem::path& directory)
{
    const testing::DiffRoutingFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    for (const bool folded : {false, true}) {
        auto project = fixture.project;
        const auto body = std::ranges::find(project.symbols, std::string("_PhysicalTarget"), &ProjectSymbol::name);
        body->binding = SymbolBinding::Local;
        if (folded) std::ranges::find(project.fold_members, "target-a", &FoldMember::id)->name = "_PhysicalTarget";
        testing::DiffRoutingFixture::reverify(project, image);
        const auto root = directory / (folded ? "folded" : "alone");
        save_project_new(project, root);
        d::SymbolInput rebuilt;
        d::Reference field;
        field.type = 20;
        field.target_name = "_PhysicalTarget";
        field.coff_target_location = d::Location::Undefined;
        field.coff_undefined_external = true;
        rebuilt.references = {field};
        d::resolve_reference_addresses(rebuilt, load_project_read_view(root), nullptr, "unit-b");
        require(!rebuilt.references[0].other_statics == folded, folded ? "a folded external counts as a static" : "the static was not found");
    }
}
// A folded body is a function. A reference to your data, or to a section, gets no address from one of the same name.
void folded_functions_are_no_data(const std::filesystem::path& directory)
{
    const testing::DiffRoutingFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    for (const std::string name : {"_Helper", "_PhysicalTarget"}) { // The second is the name of the body's own symbol too.
        auto project = fixture.project;
        auto& copy = *std::ranges::find(project.fold_members, "target-b", &FoldMember::id);
        copy.name = name;
        copy.binding = SymbolBinding::Local;
        copy.scope = "src/b.cpp";
        testing::DiffRoutingFixture::reverify(project, image);
        const auto root = directory / name;
        save_project_new(project, root);
        const auto model = load_project_read_view(root);
        struct Case { const char* what; std::string name; bool own_static; std::optional<d::Storage> storage; d::Location location; bool section, found; };
        for (const auto& test : {Case{"pointer to your function", name, true, d::Storage::Code, d::Location::Defined, false, true},
                                 Case{"your data", name, true, d::Storage::Data, d::Location::Defined, false, false},
                                 Case{"your read-only data", name, true, d::Storage::ReadOnlyData, d::Location::Defined, false, false},
                                 Case{"your BSS", name, true, d::Storage::Bss, d::Location::Defined, false, false},
                                 Case{"your section", name, true, d::Storage::Code, d::Location::Defined, true, false},
                                 Case{"external function", "_target-a", false, d::Storage::Code, d::Location::Defined, false, true},
                                 Case{"undefined external", "_target-a", false, {}, d::Location::Undefined, false, true},
                                 Case{"external data", "_target-a", false, d::Storage::Data, d::Location::Defined, false, false},
                                 Case{"common data", "_target-a", false, {}, d::Location::Common, false, false}}) {
            d::SymbolInput rebuilt;
            d::Reference field;
            field.type = 6;
            field.target_name = test.name;
            field.target_storage = test.storage;
            field.coff_target_location = test.location;
            field.coff_target_own_static = test.own_static;
            field.coff_section_target = test.section;
            field.coff_undefined_external = test.location == d::Location::Undefined;
            rebuilt.references = {field};
            d::resolve_reference_addresses(rebuilt, model, nullptr, "unit-b");
            const auto& result = rebuilt.references.front();
            require(result.target_address == (test.found ? std::optional<std::uint64_t>(0x401020) : std::nullopt) && result.native_target.empty() != test.found,
                    (name + ": a reference to " + test.what + (test.found ? " lost its address" : " took a function's address")).c_str());
        }
    }
}
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            std::filesystem::create_directories(argv[2]); testing::DiffEmissionFixture fixture(argv[2]); return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-routing-fixture") {
            std::filesystem::create_directories(argv[2]); testing::DiffRoutingFixture fixture(argv[2]); return 0;
        }
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
    using diffzilla::test::TempDir;
    return diffzilla::test::run(argc, argv, {
        {"emission", [] { TempDir directory("diffzilla-diff-emission"); tests(directory.path()); }},
        {"own_static_copy", [] { TempDir directory("diffzilla-diff-emission"); own_static_copy_tests(directory.path()); }},
        {"a_folded_external_is_not_the_static_with_its_name", [] { TempDir directory("diffzilla-diff-emission"); a_folded_external_is_not_the_static_with_its_name(directory.path()); }},
        {"a_fold_member_decides_which_static_the_original_uses", [] { TempDir directory("diffzilla-diff-emission"); a_fold_member_decides_which_static_the_original_uses(directory.path()); }},
        {"folded_functions_are_no_data", [] { TempDir directory("diffzilla-diff-emission"); folded_functions_are_no_data(directory.path()); }},
        {"routing", [] { TempDir directory("diffzilla-diff-emission"); routing_tests(directory.path()); }},
    });
}
