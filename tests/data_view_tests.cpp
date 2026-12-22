#include "data_view.hpp"
#include "project_read_access.hpp"
#include "diffzilla/export.hpp"
#include "synthetic_pe.hpp"
#include "json.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include "test_case.hpp"

using namespace diffzilla;
using namespace diffzilla::detail;
using Json = nlohmann::json;
namespace {
using ::diffzilla::test::require;
template<class F> void rejects(F call, std::string_view part = {}) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { call(); } catch (const ValidationError& e) {
        require(part.empty() || std::string_view(e.what()).find(part) != std::string_view::npos, e.what()); return;
    }
    throw std::runtime_error("expected ordinary Data view refusal: " + std::string(part));
}
struct Fixture { PeImage image; Project project; Json detail; };
Fixture fixture(bool bss = false) {
    testing::SyntheticPe shape; shape.imports = false; auto bytes = shape.build();
    if (bss) testing::put_section(bytes, 2, ".bss", 0x3000, 0x200, 0, 0, 0xc0000080);
    const unsigned start = bss ? 0x3000 : 0x2100;
    testing::put32(bytes, 0x202, 0x400000 + start + 4);
    bytes[0x206] = std::byte{0xe8}; testing::put32(bytes, 0x207, static_cast<std::uint32_t>(std::int64_t(start + 6) - 0x100b));
    bytes[0x20b] = std::byte{0xc3};
    if (!bss) testing::put32(bytes, testing::SyntheticPe::at(start + 8), 0x400000 + start);
    auto image = parse_pe(std::move(bytes)); Project p; p.id = "project"; p.name = "Ordinary view fixture";
    p.image = {"image", "original.exe", image.sha256(), image.image_base(), image.image_size()};
    p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", bss ? ".bss" : ".rdata", Rva{bss ? 0x3000u : 0x2000u}, bss ? 0x3200u : 0x2400u}};
    p.modules = {{"owner-module", "Owner", "owner.obj", "modules/owner.toml"}, {"caller-module", "Caller", "caller.obj", "modules/caller.toml"}};
    p.contributions = {{"owner-allocation", "owner-module", "data", Rva{start}, 32, bss ? SectionKind::Bss : SectionKind::ReadOnlyData, 4},
        {"caller-allocation", "caller-module", "text", Rva{0x1000}, 16, SectionKind::Code, 1}};
    p.symbols = {{"owner", "_owner", {}, "owner-allocation", Rva{start}, SymbolBinding::External, SymbolKind::Data, 16},
        {"view", "_view", {}, "owner-allocation", Rva{start + 4}, SymbolBinding::External, SymbolKind::Data, 4},
        {"unknown", "_unknown", {}, "owner-allocation", Rva{start + 1}, SymbolBinding::Local, SymbolKind::Data, std::nullopt},
        {"same", "_same", {}, "owner-allocation", Rva{start}, SymbolBinding::Local, SymbolKind::Data, std::nullopt}};
    p.references = {{"incoming", "caller-allocation", Rva{0x1002}, RelocationKind::Dir32, "view", 0, Rva{start + 4}},
        {"relative", "caller-allocation", Rva{0x1007}, RelocationKind::Rel32, "view", 2, Rva{start + 6}}};
    if (!bss) p.references.push_back({"inside", "owner-allocation", Rva{start + 8}, RelocationKind::Dir32, "owner", 0, Rva{start}});
    p.symbols[0].provenance = "source:1";
    p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "External reviewed inputs", sha256("external original evidence"), "10"}}},
        {"aliases/data.csv", {"id", "symbol", "name", "source", "record"}, {{"alias", "view", "old_view", "source", "2"}}},
        {"evidence/data.csv", {"id", "kind", "entity", "source", "record", "detail"}, {{"support", "reviewed-data-layout", "owner", "source", "3", "Original bounded data layout"}}}};
    p.extra_tables[0].rows.push_back({"review-source", "External ordinary identity review", sha256("independent review input"), "1"});
    Json detail = {{"contract", "ordinary-data-view-v1"}, {"version", 1}, {"image_sha256", image.sha256()},
        {"provenance", {{"source", "review-source"}, {"record", "1"}}},
        {"owner", {{"symbol", "owner"}, {"contribution", "owner-allocation"}, {"rva", std::to_string(start)}, {"logical_size", "16"}}},
        {"views", Json::array({{{"symbol", "view"}, {"byte_offset", "4"}, {"extent", "4"}},
            {{"symbol", "unknown"}, {"byte_offset", "1"}, {"extent", nullptr}}, {{"symbol", "same"}, {"byte_offset", "0"}, {"extent", nullptr}}})},
        {"dependency_digest", ""}};
    return {std::move(image), std::move(p), std::move(detail)};
}
std::string preview(const Fixture& f) { return prepare_ordinary_data_view_v1(f.project, f.image, "owner", f.detail.dump()); }
Project install(const Fixture& f) {
    auto p = f.project; const auto detail = preview(f); p.schema_version = 3; p.required_features["ordinary-data-view"] = 1;
    p.extra_tables.back().rows.push_back({"proof", "ordinary-data-view-v1", "owner", "review-source", "1", detail}); return p;
}
void retained_readers() {
    for(bool bss:{false,true}) {
        auto f=fixture(bss);auto p=install(f);
        auto immutable=std::make_shared<const Project>(p);validate_structure(*immutable);
        const auto model=ProjectReadView::retain(ProjectReadAccess::revision(std::move(immutable)));
        const auto owned=ordinary_data_views(p,&f.image);
        const auto retained=ordinary_data_views(model,&f.image);
        require(retained.size()==owned.size(),"Retained data-view root count differs");
        for(std::size_t i=0;i<owned.size();++i)
            require(retained[i].owner_id==owned[i].owner_id&&retained[i].view_id==owned[i].view_id&&
                retained[i].dependency_digest==owned[i].dependency_digest&&retained[i].extent==owned[i].extent,
                "Retained data-view proof differs from owned input");
        require(model.work_stats().legacy_materializations==0,"Retained data-view validation flattened the project");
        auto borrowed=ProjectReadView{};rejects([&]{(void)ordinary_data_views(borrowed,&f.image);},"validated mapping");
        auto replaced=model;StableId selector="view";bool observed=false;NativeTaskControl control;
        control.progress=[&](const NativeTaskProgress&){observed=true;replaced={};selector="missing";control.progress={};};
        const auto layout=ordinary_data_view_layout(replaced,selector,&control);
        require(observed&&layout&&layout->owner_id=="owner"&&layout->byte_offset==4&&layout->extent==4,
            "Layout observer replaced the retained model or selector");
    }
}
void positive() {
    for (bool bss : {false, true}) {
        auto f = fixture(bss); auto before = f.project; auto p = install(f);
        auto no_image = ordinary_data_views(p); auto views = ordinary_data_views(p, &f.image);
        require(views.size() == 3 && no_image.size() == views.size(), "known/unknown/same-address views not preserved");
        auto aliased = p;
        for (auto& reference : aliased.references) reference.alias_id = "library-alias";
        require(ordinary_data_views(aliased, &f.image).size() == 3, "A relocation's library alias made a stored view stale");
        require(views[0].view_id == "same" && views[0].byte_offset == 0 && !views[0].extent, "same-address view changed");
        require(views[1].view_id == "unknown" && !views[1].extent && views[1].byte_offset == 1, "unknown view inferred an extent");
        require(views[2].view_id == "view" && views[2].extent == 4 && views[2].owner_size == 16, "known view/owner extent changed");
        require(p.symbols.size() == before.symbols.size() && p.contributions.size() == before.contributions.size(), "view allocated extra storage");
        for (std::size_t i = 0; i < p.references.size(); ++i) {
            const auto& a = p.references[i]; const auto& b = before.references[i];
            require(a.target_id == b.target_id && a.addend == b.addend && a.state == b.state && a.observed_target == b.observed_target,
                "view proof rewrote raw reference identity");
        }
        auto reversed = f; std::reverse(reversed.detail["views"].begin(), reversed.detail["views"].end());
        require(preview(reversed) == preview(f), "view order affects canonical descriptor");
        auto hex = f; hex.detail["owner"]["logical_size"] = "0x10"; hex.detail["views"][0]["byte_offset"] = "0x4";
        require(preview(hex) == preview(f), "coordinate spelling affects canonical descriptor");
        for (auto state : {ReferenceState::Unresolved, ReferenceState::Rejected}) {
            auto preserved = f; preserved.project.references[0].state = state; auto adopted = install(preserved);
            require(ordinary_data_views(adopted, &preserved.image).size() == 3 && adopted.references[0].state == state, "reference state was promoted");
        }
    }
    for (int addend : {-8, 20}) {
        auto f = fixture(); auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
        const auto destination = static_cast<std::uint32_t>(0x2104 + addend); testing::put32(bytes, 0x202, 0x400000 + destination);
        f.image = parse_pe(std::move(bytes)); f.project.image.sha256 = f.image.sha256(); f.detail["image_sha256"] = f.image.sha256();
        f.project.references[0].addend = addend; f.project.references[0].observed_target = Rva{destination};
        auto p = install(f); require(ordinary_data_views(p, &f.image).size() == 3 && p.references[0].addend == addend,
            "out-of-object operand addend changed view geometry or raw identity");
    }
    auto f = fixture(); f.project.references.clear(); f.project.symbols[0].binding = SymbolBinding::Local;
    f.project.symbols[1].binding = SymbolBinding::Local; require(ordinary_data_views(install(f), &f.image).size() == 3, "local-only relation rejected");
    auto empty = fixture().project; require(ordinary_data_views(empty).empty(), "ordinary unannotated project changed");
}
void geometry() {
    for (auto offset : {"16", "17", "18446744073709551615", "-4"}) {
        auto f = fixture(); f.detail["views"][0]["byte_offset"] = offset; rejects([&] { preview(f); });
    }
    for (auto extent : {"0", "13", "18446744073709551615", "-1"}) {
        auto f = fixture(); f.detail["views"][0]["extent"] = extent; rejects([&] { preview(f); });
    }
    { auto f = fixture(); f.detail["views"][0]["extent"] = nullptr; rejects([&] { preview(f); }, "size recorded in the mapping"); }
    { auto f = fixture(); f.detail["views"][1]["extent"] = "1"; rejects([&] { preview(f); }, "size recorded in the mapping"); }
    { auto f = fixture(); f.detail["owner"]["logical_size"] = "32"; rejects([&] { preview(f); }, "geometry"); }
    { auto f = fixture(); f.project.symbols[0].size.reset(); rejects([&] { preview(f); }, "positive"); }
    { auto f = fixture(); f.project.symbols[0].size = 0; rejects([&] { preview(f); }, "positive"); }
    { auto f = fixture(); f.project.contributions[0].size = 15; rejects([&] { preview(f); }, "outside"); }
    { auto f = fixture(); f.project.contributions[0].kind = SectionKind::Code; rejects([&] { preview(f); }); }
    { auto f = fixture(); f.project.symbols[1].kind = SymbolKind::Function; rejects([&] { preview(f); }, "identity"); }
    { auto f = fixture(); f.project.symbols[1].contribution_id = "caller-allocation"; rejects([&] { preview(f); }, "contribution"); }
    { auto f = fixture(); f.project.symbols[1].rva = Rva{0x2108}; rejects([&] { preview(f); }, "offset"); }
    { auto f = fixture(); f.detail["views"][0]["symbol"] = "missing"; rejects([&] { preview(f); }, "missing"); }
    { auto f = fixture(); f.detail["views"][0]["symbol"] = "owner"; rejects([&] { preview(f); }, "self"); }
    { auto f = fixture(); f.detail["views"].push_back(f.detail["views"][0]); rejects([&] { preview(f); }, "duplicate"); }
    { auto f = fixture(); f.detail["views"].erase(1); rejects([&] { preview(f); }, "unclassified"); }
    { auto f = fixture(); auto s = f.project.symbols[1]; s.id = "new-interior"; f.project.symbols.push_back(s); rejects([&] { preview(f); }, "unclassified"); }
    { auto f = fixture(); auto s = f.project.symbols[1]; s.id = "preceding-overlap"; s.rva = Rva{0x20ff}; s.size = 2;
        f.project.symbols.push_back(s); rejects([&] { preview(f); }, "unclassified"); }
    { auto f = fixture(); auto a = f.project.contributions[0]; a.id = "competitor"; f.project.contributions.push_back(a);
        rejects([&] { preview(f); }, "competing"); }
    { auto f = fixture(); f.project.symbols[0].binding = SymbolBinding::Local; rejects([&] { preview(f); }, "foreign local"); }
    { auto f = fixture(); f.project.symbols[1].binding = SymbolBinding::Local; rejects([&] { preview(f); }, "foreign local"); }
    { auto f = fixture(); f.detail["owner"]["rva"] = "4294967296"; rejects([&] { preview(f); }); }
    { auto f = fixture(); f.project.symbols[1].rva.reset(); rejects([&] { preview(f); }); }
    { auto f = fixture(); f.project.sections[1].end = 0x2108; rejects([&] { preview(f); }, "outside"); }
}
void freshness() {
    auto f = fixture(); const auto baseline = install(f);
    const auto stale = [&](auto change) { auto p = baseline; change(p); rejects([&] { ordinary_data_views(p); }); };
    stale([](auto& p) { p.symbols[0].name = "renamed"; });
    stale([](auto& p) { p.symbols[1].display_name = "new display"; });
    stale([](auto& p) { p.symbols[1].binding = SymbolBinding::Local; });
    stale([](auto& p) { p.symbols[1].provenance = "source:2"; });
    stale([](auto& p) { p.contributions[0].alignment = 8; });
    stale([](auto& p) { p.modules[0].object_path = "changed.obj"; });
    stale([](auto& p) { p.modules[0].file = "modules/changed.toml"; });
    stale([](auto& p) { p.sections[1].name = ".renamed"; });
    stale([](auto& p) { p.extra_tables[0].rows[0][2] = sha256("new external evidence"); });
    stale([](auto& p) { p.extra_tables[0].rows[1][2] = sha256("changed own review Source"); });
    stale([](auto& p) { p.extra_tables[0].rows[1][1] = "changed own review label"; });
    stale([](auto& p) { p.extra_tables[0].rows[1][3] = "2"; });
    stale([](auto& p) { p.extra_tables.back().rows.back()[3] = "source"; });
    stale([](auto& p) { p.extra_tables[1].rows[0][2] = "new alias"; });
    stale([](auto& p) { p.extra_tables[2].rows[0][5] = "changed evidence"; });
    stale([](auto& p) { p.references[0].state = ReferenceState::Unresolved; });
    stale([](auto& p) { p.references[0].addend = 1; });
    stale([](auto& p) { p.references[0].provenance = "source:3"; });
    stale([](auto& p) { auto r = p.references[0]; r.id = "new-incoming"; r.state = ReferenceState::Rejected; p.references.push_back(r); });
    stale([](auto& p) { auto r = p.references[0]; r.id = "new-observation"; r.target_id = "missing"; r.state = ReferenceState::Unresolved;
        r.observed_target = Rva{0x2101}; p.references.push_back(r); });
    stale([](auto& p) { auto s = p.symbols[1]; s.id = "new-label"; p.symbols.push_back(s); });
    { auto p = baseline; p.modules.push_back({"unrelated", "Unrelated", "other.obj", "modules/other.toml"});
        p.contributions.push_back({"unrelated-allocation", "unrelated", "data", Rva{0x2200}, 16, SectionKind::ReadOnlyData, 1});
        p.symbols.push_back({"unrelated-symbol", "_unrelated", {}, "unrelated-allocation", Rva{0x2200}, SymbolBinding::External, SymbolKind::Data, 16});
        p.extra_tables[0].rows.push_back({"unrelated-source", "Other proof input", sha256("unrelated"), "1"});
        p.extra_tables[2].rows.push_back({"unrelated-evidence", "data-note", "unrelated-symbol", "unrelated-source", "1", "unrelated"});
        require(ordinary_data_views(p, &f.image).size() == 3, "unrelated metadata invalidates reusable proof"); }
    { auto p = baseline; std::reverse(p.symbols.begin(), p.symbols.end()); std::reverse(p.references.begin(), p.references.end());
        std::reverse(p.contributions.begin(), p.contributions.end()); require(ordinary_data_views(p).size() == 3, "native row ordering invalidates proof"); }
}
void proof_and_image() {
    { auto f = fixture(); std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
        bool cancelled = false; try { prepare_ordinary_data_view_v1(f.project, f.image, "owner", f.detail.dump(), &control); }
        catch (const TaskCancelled&) { cancelled = true; } require(cancelled, "cancelled preview continued");
        cancelled = false; try { ordinary_data_views(f.project, nullptr, &control); } catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled, "cancelled empty validation continued"); }
    { auto f = fixture(); auto value = std::string(4097, ' '); rejects([&] { prepare_ordinary_data_view_v1(f.project, f.image, "owner", value); }, "record bound"); }
    { auto f = fixture(); f.detail["views"] = Json::array(); rejects([&] { preview(f); }, "count bound"); }
    { auto f = fixture(); f.detail["extra"] = true; rejects([&] { preview(f); }, "closed"); }
    { auto f = fixture(); auto value = f.detail.dump(); value.insert(1, "\"version\":1,");
        rejects([&] { prepare_ordinary_data_view_v1(f.project, f.image, "owner", value); }, "duplicate JSON"); }
    { auto f = fixture(); f.detail["dependency_digest"] = "not-empty"; rejects([&] { preview(f); }, "empty"); }
    { auto f = fixture(); f.detail["version"] = 2; rejects([&] { preview(f); }, "unsupported"); }
    { auto f = fixture(); f.project.required_features["ordinary-data-view"] = 2; rejects([&] { ordinary_data_views(f.project); }, "unsupported"); }
    { auto f = fixture(); auto p = install(f); p.required_features.clear(); rejects([&] { ordinary_data_views(p); }, "feature missing"); }
    { auto f = fixture(); auto p = install(f); p.schema_version = 2; rejects([&] { ordinary_data_views(p); }, "schema"); }
    { auto f = fixture(); auto p = install(f); p.extra_tables.back().rows.back()[1] = "ordinary-data-view-v9";
        rejects([&] { ordinary_data_views(p); }, "unknown"); }
    { auto f = fixture(); auto p = install(f); auto duplicate = p.extra_tables.back().rows.back(); duplicate[0] = "duplicate-proof";
        p.extra_tables.back().rows.push_back(duplicate); rejects([&] { ordinary_data_views(p); }, "duplicate owner"); }
    { auto f = fixture(); auto p = install(f); p.extra_tables.back().rows.back()[2] = "view"; rejects([&] { ordinary_data_views(p); }); }
    { auto f = fixture(); f.project.symbols[0].provenance = "missing:1"; rejects([&] { preview(f); }, "Source"); }
    { auto f = fixture(); f.project.extra_tables[1].rows[0][4] = "0"; rejects([&] { preview(f); }, "record"); }
    { auto f = fixture(); auto p = install(f); p.extra_tables.back().rows.back()[4] = "11"; rejects([&] { ordinary_data_views(p); }, "record"); }
    { auto f = fixture(); auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end()); bytes[0x500] ^= std::byte{1};
        auto wrong = parse_pe(std::move(bytes)); rejects([&] { prepare_ordinary_data_view_v1(f.project, wrong, "owner", f.detail.dump()); }, "image identity"); }
    { auto f = fixture(); f.project.references[0].addend = 1; rejects([&] { preview(f); }, "arithmetic"); }
    { auto f = fixture(); f.project.references[1].kind = RelocationKind::Dir32; rejects([&] { preview(f); }, "arithmetic"); }
    { auto f = fixture(); f.project.references[0].observed_target = Rva{0x2107}; rejects([&] { preview(f); }, "arithmetic"); }
    { auto f = fixture(); f.project.references[0].target_id = "missing"; f.project.references[0].observed_target.reset();
        f.project.references[0].state = ReferenceState::Unresolved; rejects([&] { preview(f); }, "incoming destination"); }
    { auto f = fixture(); f.project.contributions[0].kind = SectionKind::Bss; rejects([&] { preview(f); }, "backing"); }
    { auto f = fixture(true); f.project.contributions[0].kind = SectionKind::Data; rejects([&] { preview(f); }, "backing"); }
    { auto f = fixture(true); f.project.references.push_back({"fake-bss-field", "owner-allocation", Rva{0x3008}, RelocationKind::Dir32, "owner", 0, Rva{0x3000}});
        rejects([&] { preview(f); }, "initialized field"); }
    { auto f = fixture(); f.project.extra_tables.back().rows.push_back({"competing", "function-owned-comparison-storage-v1", "other-function", "source", "5",
        Json({{"owner_rva", "0x2100"}, {"storage_end", "0x2110"}}).dump()}); rejects([&] { preview(f); }, "competing function"); }
    { auto f = fixture(); auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
        testing::put32(bytes, testing::SyntheticPe::table_directory, 0x2100); testing::put32(bytes, testing::SyntheticPe::table_directory + 4, 16);
        f.image = parse_pe(std::move(bytes)); f.project.image.sha256 = f.image.sha256(); f.detail["image_sha256"] = f.image.sha256();
        rejects([&] { preview(f); }, "IAT"); }
}
// A relocation to a view can record a library alias of it. The object then refers to the alias and not to the view.
void library_alias_of_a_view() {
    for (bool bss : {false, true}) {
        auto f = fixture(bss);
        f.project.schema_version = 3; f.project.required_features["weak-externals"] = 1;
        f.project.modules.push_back({"library", "oldnames/view", "oldnames/view.obj", "modules/library.toml", ModuleOrigin::Library});
        f.project.extra_tables.back().rows.push_back({"library-alias", "weak-external-v1", "view", "source", "1",
            Json{{"version", 1}, {"unit_kind", "module"}, {"unit", "library"}, {"name", "_view_alias"}, {"fallback_kind", "symbol"}, {"search", 3}}.dump()});
        auto p = install(f);
        const auto plain = prepare_unit_export(p, "caller-module", f.image);
        p.references[0].alias_id = "library-alias";
        validate_structure(p);
        const auto prepared = prepare_unit_export(p, "caller-module", f.image);
        const auto symbols = prepared.plan.symbols();
        const auto alias = std::ranges::find(symbols, "alias:library-alias", &Symbol::id);
        require(alias != symbols.end() && alias->name == "_view_alias" && std::holds_alternative<UndefinedSymbol>(alias->location),
            "The view's alias is not an undefined external");
        const auto target = [&](std::string_view id) {
            const auto fields = prepared.plan.relocations();
            const auto at = std::ranges::find(fields, id, &Relocation::id);
            require(at != fields.end(), "A relocation is missing"); return at->target_symbol_id;
        };
        require(target("incoming") == "alias:library-alias" && target("relative") == "view", "Only the relocation with the alias must refer to it");
        require(plain.plan.symbols().size() + 1 == symbols.size(), "The alias changed other symbols");
    }
}
void export_fixtures(const std::filesystem::path& root) {
    require(!std::filesystem::exists(root), "fixture output must be a new private directory"); std::filesystem::create_directories(root);
    for (bool bss : {false, true}) {
        const auto directory = root / (bss ? "bss" : "initialized"); std::filesystem::create_directory(directory);
        auto f = fixture(bss); auto p = install(f);
        { std::ofstream out(directory / "original.exe", std::ios::binary); const auto bytes = f.image.bytes();
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); require(bool(out), "cannot write synthetic image"); }
        save_project_new(p, directory / "native"); auto snapshot = load_project_snapshot(directory / "native");
        const auto annotated = export_project(snapshot, f.image, directory / "annotated-export");
        require(annotated.exported == 2 && annotated.blocked == 0, "annotated synthetic export blocked");
        p.required_features.erase("ordinary-data-view"); p.schema_version = 1; p.extra_tables.back().rows.pop_back(); p.extra_tables[1].rows.clear();
        p.symbols.erase(p.symbols.begin() + 1, p.symbols.end());
        for (auto& r : p.references) if (r.target_id == "view") { r.target_id = "owner"; r.addend += 4; }
        save_project_new(p, directory / "owner-only-native"); auto owner_only = load_project_snapshot(directory / "owner-only-native");
        const auto plain = export_project(owner_only, f.image, directory / "owner-only-export");
        require(plain.exported == 2 && plain.blocked == 0, "owner-only synthetic export blocked");
    }
}
}
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            require(argc == 3 && std::string_view(argv[1]) == "--export-fixtures",
                    "usage: data_view_tests [--export-fixtures NEW_PRIVATE_DIRECTORY]");
            export_fixtures(argv[2]);
            argc = 1; // then every case, as before
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"retained_readers", retained_readers},
        {"positive", positive},
        {"library_alias_of_a_view", library_alias_of_a_view},
        {"geometry", geometry},
        {"freshness", freshness},
        {"proof_and_image", proof_and_image},
    });
}
