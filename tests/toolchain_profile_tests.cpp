// The compiler of a project ([toolchain] compiler): what each one says, how it is saved, and what a Watcom project refuses.
#include "../src/project_read_access.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_records.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/generated_role_review.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/literal_names.hpp"
#include "diffzilla/project_compiler.hpp"
#include "diffzilla/record_sizes.hpp"
#include "test_case.hpp"
#include <concepts>
#include <fstream>
#include <iterator>

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
const std::string key = "toolchain_version = 2\n";

std::string file_text(const fs::path& path)
{
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}
void write(const fs::path& path, const std::string& text) { std::ofstream(path, std::ios::binary) << text; }
std::string replaced(std::string text, std::string_view from, std::string_view to)
{
    const auto at = text.find(from);
    need(at != text.npos, "The text to replace is missing: " + std::string(from));
    return text.replace(at, from.size(), to);
}
template<class F> void refuses(F action, std::string_view reason)
{
    try {
        action();
    } catch (const ValidationError& error) {
        need(std::string_view(error.what()).find(reason) != std::string_view::npos,
             "Refused for another reason: " + std::string(error.what()));
        return;
    }
    need(false, "Not refused: " + std::string(reason));
}
Project with_compiler(Project project, std::string compiler)
{
    project.toolchain = std::move(compiler);
    derive_format_state(project);
    return project;
}
} // namespace

TEST_CASE(profiles_answer_for_each_compiler)
{
    for (const auto* id : {"", "generic", "msvc7", "vc6"}) {
        const auto profile = toolchain_profile(id);
        need(profile.names == NameScheme::Unconfirmed && !profile.vc5_numbering && !profile.fixed_rtti_records && !profile.unreliable_repeated_base_flag && !profile.except_list
                 && profile.jump_tables == JumpTables::InFunction && profile.function_fill == FunctionFill{}
                 && profile.feature_version == 1 && profile == ToolchainProfile{},
             "A compiler without rules got some: " + std::string(id));
    }
    for (const auto* id : {"msvc5", "msvc6"}) {
        const auto profile = toolchain_profile(id);
        need(profile.names == NameScheme::Microsoft && profile.vc5_numbering == (std::string_view(id) == "msvc5")
                 && profile.fixed_rtti_records && profile.unreliable_repeated_base_flag == (std::string_view(id) == "msvc6")
                 && profile.except_list && profile.jump_tables == JumpTables::InFunction
                 && profile.function_fill == FunctionFill{} && profile.library_fill == FunctionFill{} && profile.module_alignment == 0
                 && profile.feature_version == 1,
             "The Microsoft rules changed");
    }
    for (const auto* id : {"watcom10.5", "watcom10.6"}) {
        const auto profile = toolchain_profile(id);
        need(profile.names == NameScheme::Watcom && !profile.vc5_numbering && !profile.fixed_rtti_records && !profile.unreliable_repeated_base_flag && !profile.except_list
                 && profile.jump_tables == JumpTables::BeforeFunction && profile.feature_version == 2,
             "The Watcom rules changed");
        const auto text = [](const FunctionFill& fill) {
            std::string out = std::to_string(fill.alignment) + ":";
            for (const auto form : fill.forms)
                if (!form.empty()) {
                    out += ' ';
                    for (const unsigned char byte : form) out += std::string{"0123456789abcdef"[byte >> 4], "0123456789abcdef"[byte & 15]};
                }
            return out;
        };
        need(text(profile.function_fill) == "4: 90 8bc0 8d4000", "The function fill changed: " + text(profile.function_fill));
        need(text(profile.library_fill)
                 == "16: 90 8bc0 8d4000 8bd2 8bdb 8bc9 8d5200 8d542200 8d442000 8d8000000000 8d9200000000",
             "The library fill changed: " + text(profile.library_fill));
        need(profile.module_alignment == 16, "The module alignment changed");
    }
    static_assert(std::regular<ToolchainProfile>);
    need(toolchain_profile("watcom10.5") == toolchain_profile("watcom10.6") && toolchain_profile("msvc5") != toolchain_profile("msvc6")
             && toolchain_profile("msvc6") != toolchain_profile("watcom10.6"),
         "Profiles do not compare by their rules");
}

TEST_CASE(a_watcom_project_is_saved_with_its_version)
{
    test::TempDir root("toolchain-profile-save");
    const testing::DiffFixture fixture(root.path());
    for (const auto* id : {"watcom10.5", "watcom10.6"}) {
        const auto folder = root.path() / id;
        save_project_new(with_compiler(fixture.project, id), folder);
        const auto manifest = file_text(folder / "project.toml");
        need(manifest.find(key) < manifest.find("[image]") && manifest.find("compiler = '" + std::string(id) + "'") != manifest.npos,
             "The compiler or its version is missing");
        const auto snapshot = load_project_snapshot(folder);
        need(snapshot.project().toolchain == id && snapshot.project().required_features == std::map<std::string, unsigned>{{"toolchain", 2}}
                 && snapshot.project().schema_version == 3,
             "The compiler did not survive");
        // Another edit saves the manifest again only if a file is added, and the project still has its version.
        ProjectEditor editor(snapshot);
        editor.apply("Rename", [](Project& p) { p.symbols[0].name = "W?renamed$n()v"; });
        (void)commit_project_changes(editor.base(), editor.prepare_save("Rename"));
        need(file_text(folder / "project.toml") == manifest && load_project(folder).symbols[0].name == "W?renamed$n()v",
             "An edit changed the manifest or was lost");
    }
}

TEST_CASE(a_microsoft_project_is_saved_as_before)
{
    test::TempDir root("toolchain-profile-microsoft");
    const testing::DiffFixture fixture(root.path());
    const auto plain = file_text(fixture.root / "project.toml");
    for (const auto* id : {"msvc5", "msvc6", "generic"}) {
        const auto folder = root.path() / id;
        save_project_new(with_compiler(fixture.project, id), folder);
        need(file_text(folder / "project.toml") == plain + "\n[toolchain]\ncompiler = '" + id + "'\n", "The manifest changed");
        need(load_project(folder).required_features.at("toolchain") == 1, "The feature version changed");
    }
}

TEST_CASE(changing_the_compiler_changes_the_version)
{
    test::TempDir root("toolchain-profile-change");
    const testing::DiffFixture fixture(root.path());
    const auto folder = root.path() / "changed";
    save_project_new(with_compiler(fixture.project, "msvc6"), folder);
    const auto microsoft = file_text(folder / "project.toml");
    const auto change = [&](const char* id) {
        ProjectEditor editor(load_project_snapshot(folder));
        editor.apply("Change the compiler", [&](Project& p) { p = with_compiler(std::move(p), id); });
        (void)commit_project_changes(editor.base(), editor.prepare_save("Change the compiler"));
        return file_text(folder / "project.toml");
    };
    need(change("watcom10.6").find(key) != std::string::npos, "The version was not added");
    need(change("msvc6") == microsoft, "The version was not removed");
}

TEST_CASE(a_compiler_that_records_depend_on_is_not_changed)
{
    test::TempDir root("toolchain-profile-set");
    const testing::DiffFixture fixture(root.path());
    auto project = fixture.project;
    set_project_compiler(project, "watcom10.5");
    need(project.toolchain == "watcom10.5" && project.required_features.at("toolchain") == 2, "The compiler was not set");
    for (const auto* id : {"", "generic", "watcom", "watcom11.0", "Watcom10.6"})
        refuses([&] { set_project_compiler(project, id); }, "Use msvc5, msvc6, watcom10.5 or watcom10.6");
    const auto function = std::ranges::find(project.symbols, SymbolKind::Function, &ProjectSymbol::kind);
    need(function != project.symbols.end(), "The fixture has no function");
    function->lead = 8;
    set_project_compiler(project, "watcom10.6");
    refuses([&] { set_project_compiler(project, "msvc6"); }, "functions with jump tables in front of them: 1");
    need(project.toolchain == "watcom10.6", "A refused change was made");
    function->lead = 0;
    set_project_compiler(project, "msvc6");
    need(project.required_features.at("toolchain") == 1, "The version was not lowered");
    project.extra_tables.push_back({"evidence/roles.csv", {"id", "kind", "subject", "source", "record", "detail"},
                                    {{"role", "generated-role-v1", function->id, "source", "1", "{}"}}});
    set_project_compiler(project, "msvc5");
    refuses([&] { set_project_compiler(project, "watcom10.6"); }, "the project has generated roles");
}

TEST_CASE(the_version_and_the_compiler_have_to_agree)
{
    test::TempDir root("toolchain-profile-agree");
    const testing::DiffFixture fixture(root.path());
    const auto folder = root.path() / "project-w";
    save_project_new(with_compiler(fixture.project, "watcom10.6"), folder);
    const auto path = folder / "project.toml";
    const auto manifest = file_text(path);
    const auto load = [&](const std::string& text) {
        write(path, text);
        (void)load_project(folder);
    };
    refuses([&] { load(replaced(manifest, key, "")); }, "watcom10.6 needs the line toolchain_version = 2");
    // A build before this version refuses the key itself, by the rule for every *_version key it does not know.
    refuses([&] { load(replaced(manifest, key, "toolchain_profiles_version = 2\n")); }, "need a newer diffzilla");
    refuses([&] { load(replaced(manifest, key, "toolchain_version = 3\n")); }, "needs a newer diffzilla");
    refuses([&] { load(replaced(manifest, key, "toolchain_version = 1\n")); }, "toolchain_version must be 2");
    refuses([&] { load(replaced(replaced(manifest, key, ""), "[toolchain]\n", "[toolchain]\ntoolchain_version = 2\n")); },
            "belongs at the start of project.toml");
    refuses([&] { load(replaced(manifest, "watcom10.6", "msvc6")); }, "only for the compilers watcom10.5 and watcom10.6");
    refuses([&] { load(replaced(manifest, "[toolchain]\ncompiler = 'watcom10.6'\n", "")); }, "only for the compilers");
    for (const auto* id : {"watcom11.0", "watcom", "Watcom10.6", "watcom10.6a"})
        refuses([&] { load(replaced(replaced(manifest, "watcom10.6", id), key, "")); }, "Unknown Watcom compiler " + std::string(id));
    load(manifest);

    auto old_version = with_compiler(fixture.project, "watcom10.6");
    old_version.required_features["toolchain"] = 1;
    refuses([&] { validate_structure(old_version); }, "toolchain = 2");
    auto new_version = with_compiler(fixture.project, "msvc6");
    new_version.required_features["toolchain"] = 2;
    refuses([&] { validate_structure(new_version); }, "toolchain = 1");
}

TEST_CASE(microsoft_names_are_not_read_in_a_watcom_project)
{
    // Without a compiler the forms that every Microsoft compiler shares are read, as before.
    for (const auto* name : {"$SG278", "??_C@_05CJBACGMB@alpha?$AA@", "__real@3ff0000000000000", "??__Eglobal@@YAXXZ",
                             "__ehhandler$?function@@YAXXZ", "??_R4Base@@6B@", "??_7Base@@6B@"}) {
        need(d::inspect_generated_symbol(name).has_value() && d::inspect_generated_symbol(name, "msvc6").has_value(),
             "A Microsoft name is no longer read");
        for (const auto* id : {"watcom10.5", "watcom10.6"})
            need(!d::inspect_generated_symbol(name, id), "A Watcom project read a Microsoft name");
    }
    d::SymbolInput input;
    input.name = "??_R4Base@@6B@";
    input.storage = d::Storage::Data;
    input.size = 24;
    input.bytes.resize(24);
    need(d::capture_data_record_scope(input, "msvc6").has_value() && !d::capture_data_record_scope(input, "watcom10.6"),
         "A Watcom project got a Microsoft record size");
}

TEST_CASE(reviews_of_microsoft_names_refuse_a_watcom_project)
{
    test::TempDir root("toolchain-profile-reviews");
    const testing::DiffFixture fixture(root.path());
    const auto image = load_pe(fixture.image_path);
    const auto project = with_compiler(fixture.project, "watcom10.6");
    refuses([&] { (void)review_literal_names(project, image); }, "literal-names works on the names that Microsoft compilers generate");
    refuses([&] { (void)review_generated_roles(project); }, "The compiler of this project is watcom10.6.");
    refuses([&] { (void)review_generated_naming(project); }, "generated-roles works on the names");
    refuses([&] { (void)generated_content_pairs(project, image, root.path()); }, "generated-roles works on the names");
    const auto plan = plan_string_literal_name(project, image, "entry", false);
    need(!plan.refusal.empty(), "A string of a Watcom project got a Microsoft name");
    need(string_literal_support("watcom10.6").find("the profile is watcom10.6") != std::string::npos, "The reason does not give the compiler");
    const auto model = detail::ProjectReadAccess::borrow(project);
    const Listing listing(model, &image);
    refuses([&] { (void)review_record_sizes(model, image, listing, {}); }, "require toolchain msvc5 or msvc6");
    // The same reviews still run without a compiler.
    (void)review_literal_names(fixture.project, image);
    (void)review_generated_roles(fixture.project);
}

int main(int argc, char** argv) { return test::run(argc, argv); }
