#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/metadata.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include <chrono>
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
void need(bool value, std::string_view message)
{
    if (!value)
        throw std::runtime_error(std::string(message));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Reviewed synthetic weak package", std::string(64, 'b'), "64"}}});
    else
        source->rows.push_back({"weak-source", "Reviewed synthetic weak package", std::string(64, 'b'), "64"});
    p.extra_tables.push_back({"evidence/weak-package.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string id, std::string fallback, std::string unit = "unit",
                 std::string scope = "module", std::string kind = "symbol", unsigned search = 2,
                 std::string name = "_Weak")
{
    p.extra_tables.back().rows.push_back({id, "weak-external-v1", fallback, "weak-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + scope + "\",\"unit\":\"" + unit +
                                              "\",\"name\":\"" + name + "\",\"fallback_kind\":\"" + kind +
                                              "\",\"search\":" + std::to_string(search) + "}"});
}
void projection(Project& p, std::string id, std::string ref, std::string decl, std::int32_t addend = 0,
                std::string context = "canonical", std::string source = "")
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", ref, "weak-source", "2",
                                          "{\"version\":1,\"declaration\":\"" + decl + "\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":" + std::to_string(addend) +
                                              "}"});
}
void check_input(const d::Package& package, std::string_view unit, std::string_view id, bool weak)
{
    const auto& selected = package.select(unit, id, true);
    const auto input = package.input(selected);
    const auto base = package.read_base(selected, package.object(unit), selected.object_index);
    const auto result = d::compare(input, base);
    need(result.complete && result.strict_percent == 100 && result.code_only_percent == 100,
         "Package self comparison incomplete/different");
    bool found = false;
    for (const auto& ref : input.references)
        if (ref.weak_target) {
            found = true;
            need(!ref.native_id.empty() && ref.native_target.starts_with("weak:") && !ref.target_address &&
                     !ref.target_absolute_value && !ref.target_value_hash && !ref.local_target_offset,
                 "Weak captured expression became an intrinsic address/value");
        }
    need(found == weak, "Wrong projected source occurrence");
}
void check_resolution(const d::Package& package)
{
    auto input = package.input(package.select("unit", "entry", true));
    auto& weak = input.references.front();
    need(weak.weak_target.has_value(), "Missing weak reference control");
    weak.native_id.clear();
    weak.native_target = "old-decoration";
    weak.target_address = 1;
    weak.target_name = "Entry";
    auto ordinary = weak;
    ordinary.weak_target.reset();
    ordinary.native_target.clear();
    ordinary.target_address.reset();
    ordinary.coff_undefined_external = true;
    ordinary.coff_target_location = d::Location::Undefined;
    input.references.push_back(ordinary);
    package.resolve_references(input, "unit");
    need(!input.references[0].target_address && input.references[0].native_target.empty(),
         "Weak record decorated by another same-name request");
    need(input.references[1].target_address == 0x401000, "Ordinary name resolution control failed");
}
void basic_case(const fs::path& root, std::string_view kind)
{
    fs::create_directories(root / "baseline");
    testing::DiffFixture fixture(root / "baseline", true);
    const auto image = load_pe(fixture.image_path);
    fs::copy_file(fixture.image_path, root / "original.exe");
    auto p = fixture.project;
    if (kind == "plain") {
        save_project_new(p, root / "ordinary-project");
        export_module(load_project_snapshot(root / "ordinary-project"), image, "unit", root / "ordinary-package");
    }
    enable(p);
    if (kind == "fixed") {
        p.required_features["absolute-references"] = 1;
        ProjectSymbol symbol;
        symbol.id = "fixed";
        symbol.name = "_Fixed";
        symbol.binding = SymbolBinding::External;
        symbol.kind = SymbolKind::Data;
        symbol.absolute_value = 0x402000;
        p.symbols.push_back(symbol);
        auto& ref = p.references.front();
        ref.target_id = "fixed";
        ref.observed_target.reset();
        ref.observed_absolute_value = 0x402000;
        // Features follow records, so an unused declaration keeps this package on the weak profile.
        declaration(p, "declaration", "external");
    } else {
        if (kind == "negative")
            p.symbols.push_back(
                {"neighbor", "_Neighbor", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
        if (kind == "only")
            p.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        declaration(p, "declaration", kind == "negative" ? "neighbor" : "external", kind == "only" ? "other" : "unit");
        if (kind != "unused" && kind != "only")
            projection(p, "projection", "field", "declaration", kind == "negative" ? -4 : 0);
    }
    save_project_new(p, root / "project");
    const auto summary = export_module(load_project_snapshot(root / "project"), image,
                                       kind == "only" ? "other" : "unit", root / "package");
    need(summary.exported == 1 && !summary.blocked && !summary.empty, "Declaration-only unit was discarded");
    if (kind == "plain") {
        ExportOptions limit;
        limit.package_files = 1;
        bool refused = false;
        try {
            (void)export_module(load_project_snapshot(root / "project"), image, "unit", root / "file-budget",
                                std::nullopt, nullptr, limit);
        } catch (const ExportLimitError& error) {
            refused = std::string_view(error.what()).find("file-count") != std::string_view::npos;
        }
        need(refused && !fs::exists(root / "file-budget"), "Unreadable oversized package was published");
        for (const auto& entry : fs::directory_iterator(root))
            need(!entry.path().filename().string().starts_with("file-budget.tmp-"),
                 "File-budget refusal left private staging");
    }
    const auto package = d::load_package(root / "package");
    need(package.identity().weak_externals && fs::exists(root / "package" / "weak-ordinary-overrides-v2.csv"),
         "Missing package weak tables");
    if (kind == "only") {
        need(package.object("other").sections().empty() && package.symbols().size() == 2,
             "Declaration-only unit invented storage or lost fallback");
    } else {
        check_input(package, "unit", "entry", kind != "unused" && kind != "fixed");
        const auto input = package.input(package.select("unit", "entry", true));
        if (kind == "negative")
            need(input.references.front().addend == -4, "Reviewed addend recomputed");
        if (kind == "fixed")
            need(input.references.front().target_absolute_value == 0x402000u && !input.references.front().weak_target,
                 "Profile9 changed the fixed-value domain");
        if (kind == "plain")
            check_resolution(package);
    }
    for (const auto& symbol : package.symbols())
        if (!symbol.weak_declaration.empty())
            need(!symbol.rva && !symbol.absolute_value && !symbol.size && symbol.canonical_symbol.empty() &&
                     symbol.member.empty() && symbol.canonical_contribution.empty(),
                 "Weak primary acquired canonical geometry");
}
void folded_case(const fs::path& root)
{
    fs::create_directories(root / "baseline");
    testing::DiffRoutingFixture fixture(root / "baseline");
    const auto image = load_pe(fixture.image_path);
    fs::copy_file(fixture.image_path, root / "original.exe");
    auto p = fixture.project;
    enable(p);
    declaration(p, "declaration-a", "target-a", "unit-a", "unit", "member", 2, "_WeakA");
    declaration(p, "declaration-b", "target-b", "unit-b", "unit", "member", 3, "_WeakB");
    declaration(p, "declaration-foreign", "target-b", "unit-a", "unit", "member", 1, "_WeakForeign");
    projection(p, "member-a", "call", "declaration-a", 0, "member", "caller-a");
    projection(p, "member-b", "call", "declaration-b", 0, "member", "caller-b");
    projection(p, "emission-b", "call", "declaration-b", 0, "emission", "caller-b-copy");
    projection(p, "incoming-a", "incoming-call", "declaration-a");
    projection(p, "slot-foreign", "slot", "declaration-foreign", 1);
    testing::DiffRoutingFixture::reverify(p, image);
    save_project_new(p, root / "project");
    const auto summary = export_project(load_project_snapshot(root / "project"), image, root / "package");
    need(summary.exported == 2 && !summary.blocked, "Folded weak package was blocked");
    const auto package = d::load_package(root / "package");
    check_input(package, "unit-a", "emission:caller-a-copy", true);
    check_input(package, "unit-b", "emission:caller-b-copy", true);
    check_input(package, "unit-a", "incoming", true);
}
void compatibility_case(const fs::path& root, bool views)
{
    fs::create_directories(root);
    const auto image = views ? testing::diff_data_view_image() : parse_pe(testing::lifecycle_switch_bytes());
    auto p = views ? testing::diff_data_view_project(image) : testing::lifecycle_proved_switch_project(image);
    enable(p);
    if (!views) {
        // Features follow records, so an unused declaration keeps this package on the weak profile.
        declaration(p, "storage-declaration", "function", "module", "module", "symbol", 2, "_WeakStorage");
        testing::reprove_switch_storage(p, image);
    }
    if (views) {
        declaration(p, "view-declaration", "view", "owner-module", "module", "symbol", 2, "_WeakView");
        bool stale = false;
        try {
            (void)detail::ordinary_data_views(p, &image);
        } catch (const ValidationError& error) {
            stale =
                std::string_view(error.what()).find("stale data view dependency") != std::string_view::npos;
        }
        need(stale, "Relevant weak knowledge did not invalidate the existing data-view proof");
        for (auto& table : p.extra_tables)
            for (auto& row : table.rows)
                if (row[0] == "view-proof") {
                    auto descriptor = row[5];
                    const std::string key = "\"dependency_digest\":\"";
                    const auto at = descriptor.find(key);
                    need(at != std::string::npos, "Missing data-view proof digest");
                    descriptor.erase(at + key.size(), 64);
                    row[5] = detail::prepare_ordinary_data_view_v1(p, image, "owner", descriptor);
                }
    }
    save_project_new(p, root / "project");
    {
        std::ofstream output(root / "original.exe", std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(reinterpret_cast<const char*>(image.bytes().data()),
                     static_cast<std::streamsize>(image.bytes().size()));
    }
    const auto unit = views ? "owner-module" : "module";
    const auto result = export_module(load_project_snapshot(root / "project"), image, unit, root / "package");
    need(result.exported == 1 && !result.blocked, "Writer9 lost an existing storage/data-view contract");
    const auto package = d::load_package(root / "package");
    check_input(package, unit, views ? "owner" : "function", false);
    if (views)
        need(std::ranges::find_if(package.symbols(),
                                  [](const auto& symbol) { return !symbol.weak_declaration.empty(); }) !=
                 package.symbols().end(),
             "Data-view fallback weak declaration lost");
}

void run(const fs::path& root)
{
    for (const auto* name : {"plain", "unused", "negative", "only", "fixed"})
        basic_case(root / name, name);
    folded_case(root / "folded");
    compatibility_case(root / "storage", false);
    compatibility_case(root / "views", true);
    std::cout << "Weak package capture: eight fixture projects, nine units passed\n";
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--check-package") {
            try {
                (void)d::load_package(fs::absolute(argv[2]));
                return 0;
            } catch (const ValidationError& e) {
                std::cerr << e.what() << '\n';
                return 1;
            } catch (const std::exception& e) {
                std::cerr << "Unexpected package exception: " << e.what() << '\n';
                return 2;
            }
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixtures") {
            const auto root = fs::absolute(argv[2]);
            need(fs::create_directory(root), "Fixture output must be new");
            run(root);
            return 0;
        }
        need(argc == 1, "Expected --check-package PACKAGE or --emit-fixtures NEW_DIRECTORY");
        const auto parent = fs::temp_directory_path();
        const auto root = parent / ("diffzilla-weak-package-" +
                                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Temporary output must be new");
        struct Clean {
            fs::path root, parent;
            ~Clean()
            {
                std::error_code error;
                if (root.is_absolute() && root.parent_path() == parent &&
                    root.filename().string().starts_with("diffzilla-weak-package-"))
                    fs::remove_all(root, error);
            }
        } clean{root, parent};
        run(root);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
