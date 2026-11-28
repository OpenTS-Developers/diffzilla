#include "../src/export_context.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/metadata.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include <chrono>
#include <iostream>
#include <stop_token>
using namespace diffzilla;
namespace fs = std::filesystem;
namespace
{
fs::path emitted_directory, value_directory;
void emit_case(std::string_view name, const PreparedModuleExport& prepared)
{
    if (emitted_directory.empty())
        return;
    const auto artifact = emit_coff(prepared.plan);
    std::ofstream output(emitted_directory / (std::string(name) + ".obj"), std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(reinterpret_cast<const char*>(artifact.bytes.data()),
                 static_cast<std::streamsize>(artifact.bytes.size()));
}

void need(bool ok, std::string_view message)
{
    if (!ok)
        throw std::runtime_error(std::string(message));
}
template <class F> void refuses(F f, std::string_view part)
{
    try {
        f();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(part) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(part));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    // Locate by path without introducing a second source table.
    if (sources == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Synthetic weak unit declarations", std::string(64, 'a'), "64"}}});
    else
        sources->rows.push_back({"weak-source", "Synthetic weak unit declarations", std::string(64, 'a'), "64"});
    p.extra_tables.push_back({"evidence/weak-unit.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string id, std::string fallback, std::string unit = "unit",
                 std::string kind = "module", std::string fallback_kind = "symbol", unsigned search = 2,
                 std::string name = "_Weak")
{
    p.extra_tables.back().rows.push_back({id, "weak-external-v1", fallback, "weak-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + kind + "\",\"unit\":\"" + unit +
                                              "\",\"name\":\"" + name + "\",\"fallback_kind\":\"" + fallback_kind +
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
const Symbol& symbol(const ExportPlan& plan, std::string_view id)
{
    auto i = std::ranges::find(plan.symbols(), id, &Symbol::id);
    need(i != plan.symbols().end(), "Missing plan symbol");
    return *i;
}
const Relocation& field(const PreparedModuleExport& prepared, std::string_view id)
{
    auto i = std::ranges::find(prepared.plan.relocations(), id, &Relocation::id);
    need(i != prepared.plan.relocations().end(), "Missing emitted field");
    return *i;
}
void check_weak(const PreparedModuleExport& prepared, std::string_view id, std::string_view fallback, unsigned search)
{
    const auto& s = symbol(prepared.plan, id);
    const auto* weak = std::get_if<WeakUndefinedSymbol>(&s.location);
    need(weak && weak->fallback_symbol_id == fallback && weak->search == search, "Wrong exact weak dependency");
    need(!s.size && s.binding == SymbolBinding::External, "Weak primary acquired storage");
    const auto artifact = emit_coff(prepared.plan);
    need(artifact.writer_version == weak_coff_writer_version, "Missing weak writer profile");
    const auto object = diff::parse_coff(artifact.bytes);
    const auto raw = std::ranges::find(object.symbols(), s.name, &diff::Symbol::name);
    need(raw != object.symbols().end() && raw->weak && raw->weak->search == search, "Raw COFF lost resolver contract");
    need(object.symbols()[raw->weak->fallback].name == symbol(prepared.plan, fallback).name,
         "Raw fallback index wrong");
    auto origin = std::ranges::find(prepared.symbol_origins, id, &ExportSymbolOrigin::symbol_id);
    need(origin != prepared.symbol_origins.end() && !origin->weak_declaration_id.empty() &&
             origin->canonical_symbol_id.empty() && origin->member_id.empty(),
         "Weak primary invented canonical storage origin");
}
void ordinary(testing::DiffFixture& fixture)
{
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p, "decl", "external");
    projection(p, "projection", "field", "decl");
    p.diagnostics.push_back({Severity::Warning, "weak-unit-control", {}, {}, "Shared dependency warning"});
    const auto before = p.references;
    const auto result = prepare_unit_export(p, "unit", image);
    check_weak(result, "weak:decl", "external", 2);
    need(std::ranges::count(result.diagnostics, std::string("weak-unit-control"), &Diagnostic::code) == 1,
         "Dependency validation duplicated a shared diagnostic");
    emit_case("plain", result);
    need(field(result, "field").target_symbol_id == "weak:decl" && field(result, "field").addend == 0,
         "Projection missing");
    need(intended_value(result.plan, "field") == TargetValue{Rva{0x2000}}, "Original arithmetic changed");
    const auto& origin = result.reference_origins.front();
    need(origin.weak_declaration_id == "decl" && origin.weak_projection_id == "projection" &&
             origin.reference_id == "field" && origin.original_addend == 0 &&
             origin.original_destination == Rva{0x2000},
         "Reference origin lost canonical/projected distinction");
    need(p.references.front().target_id == before.front().target_id &&
             p.references.front().addend == before.front().addend &&
             p.references.front().observed_target == before.front().observed_target,
         "Preparation rewrote canonical reference");
    // Context copies retain their captured weak model and all derived string views.
    auto copied = detail::make_export_context(p);
    {
        auto original = copied;
        copied = original;
    }
    need(emit_coff(detail::prepare_unit_export(p, "unit", image, {}, nullptr, copied).plan).bytes ==
             emit_coff(result.plan).bytes,
         "Context copy changed emission");
    auto changed = p;
    changed.extra_tables.back().rows.pop_back();
    auto unused = prepare_unit_export(changed, "unit", image);
    check_weak(unused, "weak:decl", "external", 2);
    emit_case("unused", unused);
    need(field(unused, "field").target_symbol_id == "external", "Unused declaration rewrote a reference");
    changed = p;
    changed.symbols.push_back(
        {"neighbor", "_Neighbor", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    changed.extra_tables.back().rows.clear();
    declaration(changed, "decl", "neighbor");
    projection(changed, "projection", "field", "decl", -4);
    auto negative = prepare_unit_export(changed, "unit", image);
    check_weak(negative, "weak:decl", "neighbor", 2);
    emit_case("negative", negative);
    need(field(negative, "field").addend == -4 && intended_value(negative.plan, "field") == TargetValue{Rva{0x2000}},
         "Reviewed signed addend was recomputed from canonical anchor");
    changed = p;
    changed.references.front().observed_target.reset();
    changed.symbols.back().rva = Rva{0x2001};
    refuses([&] { prepare_unit_export(changed, "unit", image); }, "original-arithmetic");
    changed = p;
    changed.symbols.push_back(
        {"weak:decl", "_Collision", {}, {}, Rva{0x2008}, SymbolBinding::External, SymbolKind::Data});
    refuses([&] { prepare_unit_export(changed, "unit", image); }, "weak-export-id-collision");
    auto limits = ExportOptions{};
    limits.object_bytes = 64;
    refuses([&] { prepare_unit_export(p, "unit", image, limits); }, "export-limit");
    limits = ExportOptions{};
    limits.staging_bytes = 64;
    refuses([&] { prepare_unit_export(p, "unit", image, limits); }, "export-limit");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        prepare_unit_export(p, "unit", image, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled preparation proceeded");
}
void scopes(testing::DiffFixture& fixture)
{
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    p.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    p.comparison_units = {{"a", "unit", "A", "unit.obj", {}, {}}, {"b", "other", "B", "other.obj", {}, {}}};
    p.symbols.push_back({"neighbor", "_Neighbor", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    enable(p);
    declaration(p, "decl-a", "external", "a", "unit", "symbol", 1);
    declaration(p, "decl-b", "neighbor", "b", "unit", "symbol", 3);
    projection(p, "projection-a", "field", "decl-a");
    auto a = prepare_unit_export(p, "a", image), b = prepare_unit_export(p, "b", image);
    check_weak(a, "weak:decl-a", "external", 1);
    emit_case("scope-a", a);
    check_weak(b, "weak:decl-b", "neighbor", 3);
    emit_case("scope-b", b);
    need(std::ranges::find(b.plan.symbols(), std::string("weak:decl-a"), &Symbol::id) == b.plan.symbols().end(),
         "Weak binding leaked across units");
    refuses([&] { prepare_unit_export(p, "unit", image); }, "weak-unit-scope");
    auto physical = ExportOptions{};
    physical.mode = ExportMode::Physical;
    refuses([&] { prepare_unit_export(p, "a", image, physical); }, "weak-unit-scope");
    auto changed = p;
    changed.symbols.back().rva = Rva{p.image.image_size};
    refuses([&] { prepare_unit_export(changed, "b", image); }, "symbol-image-boundary");
    changed = p;
    const auto section = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
    changed.contributions.push_back({"foreign-data", "other", section, Rva{0x2000}, 1, SectionKind::ReadOnlyData, 1});
    changed.symbols.back().contribution_id = "foreign-data";
    refuses([&] { prepare_unit_export(changed, "b", image); }, "symbol-owner");
    // An unused fallback must be checked even in a unit that owns no physical layout.
    changed = p;
    changed.comparison_units.back().module_id = "unit";
    changed.comparison_units.back().object_path = "copy.obj";
    changed.symbols.back().rva = Rva{p.image.image_size};
    refuses([&] { prepare_unit_export(changed, "b", image); }, "symbol-image-boundary");
}
void routed(testing::DiffRoutingFixture& fixture)
{
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p, "decl-a", "target-a", "unit-a", "unit", "member");
    declaration(p, "decl-b", "target-b", "unit-b", "unit", "member", 3);
    projection(p, "member-a", "call", "decl-a", 0, "member", "caller-a");
    projection(p, "member-b", "call", "decl-b", 0, "member", "caller-b");
    projection(p, "emission-b", "call", "decl-b", 0, "emission", "caller-b-copy");
    testing::DiffRoutingFixture::reverify(p, image);
    auto a = prepare_unit_export(p, "unit-a", image), b = prepare_unit_export(p, "unit-b", image);
    check_weak(a, "weak:decl-a", "emission:target-a-copy", 2);
    check_weak(b, "weak:decl-b", "emission:target-b-copy", 3);
    emit_case("route-a", a);
    emit_case("route-b", b);
    need(field(a, "copy:caller-a-copy:call").target_symbol_id == "weak:decl-a", "Member scope ignored");
    auto origin =
        std::ranges::find(b.reference_origins, std::string("copy:caller-b-copy:call"), &ExportReferenceOrigin::id);
    need(origin != b.reference_origins.end() && origin->weak_projection_id == "emission-b" &&
             origin->choice_id == "caller-b-override" && origin->target_member_id == "target-b",
         "Emission override or logical choice origin lost");
    auto foreign = fixture.project;
    enable(foreign);
    declaration(foreign, "foreign-decl", "target-b", "unit-a", "unit", "member");
    testing::DiffRoutingFixture::reverify(foreign, image);
    auto foreign_result = prepare_unit_export(foreign, "unit-a", image);
    check_weak(foreign_result, "weak:foreign-decl", "logical:target-b", 2);
    emit_case("foreign", foreign_result);
    auto changed = p;
    // Without the emission fold override, the reviewed member choice names A, not B.
    std::erase_if(changed.fold_choices, [](const auto& c) { return c.id == "caller-b-override"; });
    testing::DiffRoutingFixture::reverify(changed, image);
    refuses([&] { prepare_unit_export(changed, "unit-b", image); }, "weak-fold-choice");
    changed = p;
    std::erase_if(changed.extra_tables.back().rows, [](const auto& r) { return r[0] == "member-a"; });
    projection(changed, "canonical-only", "call", "decl-a");
    testing::DiffRoutingFixture::reverify(changed, image);
    auto canonical = prepare_unit_export(changed, "unit-a", image);
    need(field(canonical, "copy:caller-a-copy:call").target_symbol_id == "emission:target-a-copy",
         "Canonical weak decision leaked into copied member");
    changed = p;
    declaration(changed, "branch-decl", "branch-a", "unit-a", "unit", "member", 2, "_WeakBranch");
    projection(changed, "branch-projection", "jump", "branch-decl", 5, "member", "branch-a");
    testing::DiffRoutingFixture::reverify(changed, image);
    refuses([&] { prepare_unit_export(changed, "unit-a", image); }, "weak-internal-branch");
    changed = p;
    auto group = std::ranges::find(changed.fold_groups, std::string("targets"), &FoldGroup::id);
    group->verification_digest.clear();
    refuses([&] { prepare_unit_export(changed, "unit-a", image); }, "fold-unverified-group");
    changed = p;
    // Disabling the source occurrence retains the reviewed projection without applying it elsewhere.
    auto emission = std::ranges::find(changed.fold_emissions, std::string("caller-b-copy"), &FoldEmission::id);
    emission->enabled = false;
    testing::DiffRoutingFixture::reverify(changed, image);
    auto disabled = prepare_unit_export(changed, "unit-b", image);
    check_weak(disabled, "weak:decl-b", "emission:target-b-copy", 3);
    need(std::ranges::find(disabled.plan.relocations(), std::string("copy:caller-b-copy:call"), &Relocation::id) ==
             disabled.plan.relocations().end(),
         "Disabled occurrence was emitted");
}
void literal_dependencies(testing::DiffFixture& fixture)
{
    const auto original = load_pe(fixture.image_path);
    const auto at = original.file_offset(Rva{0x2000}, 4);
    need(at.has_value(), "Missing literal backing");
    auto raw = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    testing::put32(raw, *at, 0x3fa00000);
    const auto image = parse_pe(raw);
    auto p = fixture.project;
    p.image.sha256 = image.sha256();
    p.symbols.back().name = "__real@3fa00000";
    p.symbols.back().size = 4;
    enable(p);
    declaration(p, "decl", "external"); // Deliberately unused.
    const auto run = [&](std::string_view name, const Project& model, const PeImage& source,
                         bool accepted, std::string_view problem = "literal") {
        if (accepted) {
            const auto prepared = prepare_unit_export(model, name == "literal-only" ? "other" : "unit", source);
            check_weak(prepared, "weak:decl", "external", 2);
            if (name == "literal-owned") {
                const auto copied = [&] {
                    const auto original_context = detail::make_export_context(model);
                    auto retained = original_context;
                    return retained;
                }();
                need(emit_coff(detail::prepare_unit_export(model, "unit", source, {}, nullptr, copied).plan).bytes ==
                         emit_coff(prepared.plan).bytes,
                     "Copied literal export context lost dependency checks or changed bytes");
            }
            if (name == "literal" || name == "literal-only" || name == "user-literal" || name == "literal-owned")
                emit_case(name, prepared);
        } else refuses([&] { prepare_unit_export(model, "unit", source); }, problem);
        if (value_directory.empty()) return;
        const auto output = value_directory / name;
        need(fs::create_directory(output), "Need new literal case directory");
        save_project_new(model, output / "native");
        try {
            const auto exported = export_module(load_project_snapshot(output / "native"), source,
                name == "literal-only" ? "other" : "unit", output / "package");
            need(accepted ? exported.exported == 1 && !exported.blocked
                          : exported.exported == 0 && exported.blocked == 1,
                 "Full package did not preserve the unused-fallback decision");
        } catch (const ValidationError& error) {
            need(!accepted && (std::string_view(error.what()).find("literal") != std::string_view::npos ||
                              std::string_view(error.what()).find("weak-value-primary") != std::string_view::npos), error.what());
            need(!fs::exists(output / "package"), "Refused literal published a package");
        }
        std::ofstream stream(output / "original.exe", std::ios::binary);
        stream.exceptions(std::ios::badbit | std::ios::failbit);
        stream.write(reinterpret_cast<const char*>(source.bytes().data()), static_cast<std::streamsize>(source.bytes().size()));
        stream.close();
        if (model.required_features.contains("post-link-patches")) {
            const auto mapping = post_link_mapping(model);
            const auto patches = capture_post_link_patches(source, mapping.image_sha256(), mapping.patches());
            std::ofstream capture(output / "capture.json", std::ios::binary);
            capture.exceptions(std::ios::badbit | std::ios::failbit);
            capture << "{\"schema_version\":3,\"post_link_patch_version\":1,\"post_link_patch_set_sha256\":\""
                    << patches.sha256() << "\"}\n";
        }
    };
    run("literal", p, image, true);
    auto changed = p;
    changed.symbols.back().name = "UserFloat";
    run("user-literal", changed, image, true);
    changed = p;
    changed.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    changed.extra_tables.back().rows.clear();
    declaration(changed, "decl", "external", "other");
    run("literal-only", changed, image, true);
    changed = p;
    changed.symbols.back().name = "__real@3fa00001";
    run("wrong-value", changed, image, false, "weak-literal-value");
    changed.symbols.back().name = "__real@unsupported";
    run("unsupported-value", changed, image, false, "weak-literal-name");
    changed = p; changed.symbols.back().size = 3;
    run("short-symbol", changed, image, false, "weak-literal-extent");
    const auto owner = [&](Project model, std::uint64_t size, SectionKind kind) {
        model.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        const auto section = std::ranges::find_if(model.sections, [](const auto& s) { return s.start.value == 0x2000; });
        need(section != model.sections.end(), "Missing literal logical section");
        model.contributions.push_back({"literal-owner", "other", section->id, Rva{0x2000}, size, kind, 1});
        model.symbols.back().contribution_id = "literal-owner";
        return model;
    };
    changed = owner(p, 4, SectionKind::ReadOnlyData);
    changed.contributions.back().module_id = "unit";
    run("literal-owned", changed, image, true);
    changed = owner(p, 3, SectionKind::ReadOnlyData); changed.symbols.back().size.reset();
    run("short-owner", changed, image, false, "weak-literal-extent");
    changed = owner(p, 8, SectionKind::ReadOnlyData);
    changed.references.push_back({"literal-field", "literal-owner", Rva{0x2002}, RelocationKind::Dir32,
                                 "entry", 0, {}, ReferenceState::Accepted});
    run("symbolic-value", changed, image, false, "weak-literal-field");
    changed.references.back().state = ReferenceState::Rejected;
    changed.references.back().target_id.clear();
    run("rejected-value", changed, image, true);
    changed = p; changed.extra_tables.back().rows.clear();
    declaration(changed, "decl", "external", "unit", "module", "symbol", 2, "__real@00000000");
    run("value-primary", changed, image, false, "weak-value-primary");
    changed = p; changed.symbols.front().name = "__real@402000a1";
    changed.extra_tables.back().rows.clear(); declaration(changed, "decl", "entry");
    run("function-value", changed, image, false, "weak-literal-storage");
    testing::put32(raw, *at, 0);
    const auto zero = parse_pe(raw);
    changed = p; changed.image.sha256 = zero.sha256(); changed.symbols.back().name = "__real@00000000";
    changed = owner(changed, 4, SectionKind::Bss);
    run("bss-value", changed, zero, false, "weak-literal-storage");
    changed.symbols.back().name = "UserFloat";
    run("user-bss", changed, zero, true);
    changed = p;
    changed.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    changed.symbols.push_back({"unrelated", "__real@3fa00001", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    declaration(changed, "unrelated-decl", "unrelated", "other");
    run("unrelated-unit", changed, image, true);
    refuses([&] { prepare_unit_export(changed, "other", image); }, "weak-literal-value");
    changed = p; changed.required_features["post-link-patches"] = 1;
    changed.extra_tables.push_back({"evidence/literal-preimage.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"literal-patch", "post-link-patch-v1", changed.image.id, "weak-source", "3",
          "{\"version\":1,\"location\":\"rva\",\"offset\":8192,\"size\":4,\"preimage_sha256\":\"" + sha256(image.read(Rva{0x2000}, 4)) + "\",\"note\":\"Synthetic literal compiler capture\"}"},
         {"literal-bytes", "post-link-preimage-v1", "literal-patch", "weak-source", "4",
          "{\"version\":1,\"offset\":0,\"bytes\":\"0000a03f\"}"}}});
    run("literal-equal", changed, image, true);
}

void closed_storage()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    auto p = testing::lifecycle_proved_switch_project(image);
    // Confirm the control has a valid closed storage proof before adding the decision.
    const auto baseline = prepare_unit_export(p, "module", image);
    need(!baseline.switch_storage.empty(), "Missing control storage proof");
    enable(p);
    declaration(p, "storage-decl", "function", "module");
    projection(p, "storage-projection", "entry0", "storage-decl", 16);
    // Each case prepares the proof again, so its own facts decide the refusal.
    refuses([&] { testing::reprove_switch_storage(p, image); prepare_unit_export(p, "module", image); },
            "weak-storage-projection");
    p = testing::lifecycle_proved_switch_project(image);
    p.symbols.back().binding = SymbolBinding::External;
    // Weak dependencies cannot bypass the proof's local-table restriction.
    enable(p);
    declaration(p, "storage-dependency", "table", "module");
    refuses([&] { testing::reprove_switch_storage(p, image); prepare_unit_export(p, "module", image); },
            "foreign or incomplete storage ID");
    // The fallback can belong to a foreign module and have no reference from this unit.
    p.modules.push_back({"consumer", "Consumer", "consumer.obj", "modules/consumer.toml"});
    p.extra_tables.back().rows.clear();
    declaration(p, "foreign-storage-dependency", "table", "consumer");
    refuses([&] { testing::reprove_switch_storage(p, image); prepare_unit_export(p, "consumer", image); },
            "foreign or incomplete storage ID");
}
} // namespace
int main(int argc, char** argv)
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-weak-unit-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        if (argc != 1) {
            need(argc == 3, "Expected a fixture mode and NEW_DIRECTORY");
            if (std::string_view(argv[1]) == "--emit-fixtures") emitted_directory = fs::absolute(argv[2]);
            else if (std::string_view(argv[1]) == "--emit-fallback-values") value_directory = fs::absolute(argv[2]);
            else need(false, "Unknown fixture mode");
            need(fs::create_directory(fs::absolute(argv[2])), "Fixture output must be new");
        }
        fs::create_directories(root / "ordinary");
        testing::DiffFixture fixture(root / "ordinary", true);
        ordinary(fixture);
        literal_dependencies(fixture);
        scopes(fixture);
        fs::create_directories(root / "routing");
        testing::DiffRoutingFixture routing(root / "routing");
        routed(routing);
        closed_storage();
        fs::remove_all(root);
        std::cout << "Weak unit preparation passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\nFixture: " << root << "\n";
        return 1;
    }
}
