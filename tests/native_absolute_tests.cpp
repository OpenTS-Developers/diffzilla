#include "../src/diff_project.hpp"
#include "../src/export_context.hpp"
#include "diff_absolute_fixture.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <array>
#include <chrono>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <utility>
#include "test_case.hpp"
namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template<class F> void rejects(F action) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { action(); } catch (const ValidationError&) { return; }
    throw std::runtime_error("Expected absolute-reference validation refusal");
}
struct Fixture {
    PeImage image;
    Project project;
    Fixture(std::initializer_list<unsigned> body, std::string profile = "msvc6") : image(make_image(body)) {
        project = create_project(image,"Absolute references","original.exe");
        project.schema_version = 3;
        if (!profile.empty()) { project.toolchain = std::move(profile); project.required_features["toolchain"] = toolchain_profile(project.toolchain).feature_version; }
        const auto section = std::ranges::find_if(project.sections,[](const auto& s) { return s.start.value == 0x1000; });
        need(section != project.sections.end(),"Missing text section");
        project.modules = {{"unit","Unit","unit.obj","modules/unit.toml"}};
        project.contributions = {{"code","unit",section->id,Rva{0x1000},body.size(),SectionKind::Code,1}};
        project.symbols = {{"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,body.size()}};
    }
    static PeImage make_image(std::initializer_list<unsigned> body) {
        testing::SyntheticPe builder; builder.imports = false; builder.declare_table = false;
        auto bytes = builder.build(); std::size_t at = 0x200;
        for (const auto value : body) bytes.at(at++) = std::byte(value);
        return parse_pe(bytes);
    }
    ScanSummary scan() { ScanScope scope; scope.module_id = "unit"; return scan_references(project,image,scope); }
};
void discovery() {
    const auto check = [](std::initializer_list<unsigned> body, bool expected, const std::string& profile = "msvc6") {
        Fixture f(body,profile); const auto result = f.scan();
        need(result.added == (expected ? 1u : 0u),"Wrong absolute discovery verdict");
        if (!expected) { need(f.project.symbols.size() == 1,"Negative scan invented a symbol"); return; }
        const auto reference = f.project.references.front();
        need(reference.state == ReferenceState::Accepted && !reference.observed_target && reference.observed_absolute_value == 0u,
             "Scan did not retain an unresolved fixed-zero observation");
        need(f.project.symbols.back().absolute_value == 0u && !f.project.symbols.back().rva,"Absolute zero became an RVA");
        need(f.scan().unchanged == 1 && f.project.references.front().id == reference.id,"Rescan changed identities");
        ReferenceFilter filter; filter.ids = {reference.id}; decide_references(f.project,filter,ReferenceState::Rejected);
        f.scan(); need(f.project.references.front().state == ReferenceState::Rejected,"Rescan rewrote rejection");
        decide_references(f.project,filter,ReferenceState::Accepted); f.scan();
        need(f.project.references.front().state == ReferenceState::Accepted,"Rescan rewrote acceptance");
    };
    check({0x64,0xa1,0,0,0,0,0xc3},true,"msvc5");
    check({0x64,0xa3,0,0,0,0,0xc3},true);
    check({0x64,0x8b,0x0d,0,0,0,0,0xc3},true);
    check({0x64,0x89,0x25,0,0,0,0,0xc3},true);
    check({0x65,0xa1,0,0,0,0,0xc3},false);
    check({0x64,0xa1,0x18,0,0,0,0xc3},false);
    check({0x64,0x64,0xa1,0,0,0,0,0xc3},false);
    check({0x64,0x8b,0x85,0,0,0,0,0xc3},false);
    check({0x64,0x8b,0x04,0x85,0,0,0,0,0xc3},false);
    check({0x64,0xff,0x35,0,0,0,0,0xc3},false);
    check({0x64,0x8f,0x05,0,0,0,0,0xc3},false);
    check({0x64,0x03,0x05,0,0,0,0,0xc3},false);
    check({0x64,0xc7,0x05,0,0,0,0,0,0,0,0,0xc3},false);
    check({0xa1,0,0,0,0,0xc3},false);
    check({0x64,0xa1,0,0,0,0,0xc3},false,"");
    check({0x64,0xa1,0,0,0,0,0xc3},false,"watcom10.6");
    check({0x64,0xa1,0,0,0,0,0xc3},false,"unknown");
    Fixture collision({0x64,0xa1,0,0,0,0,0xc3});
    collision.project.symbols.push_back({"claim","__except_list",{},{},Rva{0x2000},SymbolBinding::External,SymbolKind::Data});
    need(collision.scan().skipped == 1 && collision.project.references.empty(),"Scanner replaced a conflicting claim");
}
void arithmetic() {
    Fixture f({0x64,0xa1,0,0,0,0,0xc3}); f.scan();
    f.project.references.front().state = ReferenceState::Accepted;
    auto& symbol = f.project.symbols.back();
    const auto id = symbol.id;
    need(!project_symbol_rva(f.project,id) && project_symbol_target(f.project,id) == TargetValue{0,true},"Fixed target leaked into RVA lookup");
    auto alternate = symbol; alternate.id = "alternate"; alternate.name = "other_absolute"; alternate.absolute_value = 4;
    f.project.symbols.push_back(alternate);
    const auto rebound = rebind_project_reference(f.project,f.project.references.front().id,"alternate");
    need(rebound.addend == -4 && rebound.observed_absolute_value == 0u,"Rebinding did not preserve fixed intent/observation");
    rejects([&] { (void)rebind_project_reference(f.project,rebound.id,"entry"); });
    Listing listing(f.project,&f.image);
    const auto preview = listing.preview_rebind(rebound.id,"alternate");
    need(preview && preview->intended == TargetValue{0,true} && preview->anchor == TargetValue{4,true},"Listing lost fixed rebind domain");
    auto bad = f.project; bad.references.front().kind = RelocationKind::Rel32;
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.references.front().observed_target = Rva{0};
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.references.front().target_id = anchor_id("code");
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.symbols.back().rva = Rva{0};
    need(!project_symbol_rva(bad,"alternate"),"RVA accessor exposed a fixed symbol's invalid image claim");
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.symbols.back().absolute_value = UINT32_MAX; bad.references.front().target_id = "alternate"; bad.references.front().addend = 1;
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.references.front().target_id = "alternate"; bad.references.front().addend = INT64_MAX;
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.references.front().addend = INT64_MIN;
    rejects([&] { validate_structure(bad); });
    Fixture nonzero({0x64,0xa1,7,0,0,0,0xc3});
    auto fixed = alternate; fixed.id = "fixed"; fixed.absolute_value = 10; nonzero.project.symbols.push_back(fixed);
    nonzero.project.required_features["absolute-references"] = 1;
    nonzero.project.references.push_back({"field","code",Rva{0x1002},RelocationKind::Dir32,"fixed",-3,{},ReferenceState::Accepted});
    nonzero.project.references.back().observed_absolute_value = 7;
    const auto plan = build_export_plan(nonzero.project,"unit",nonzero.image);
    need(intended_value(plan,"field") == TargetValue{7,true},"Nonzero absolute arithmetic used image base");
    rejects([&] { (void)intended_target(plan,"field"); });
    const auto object = d::parse_coff(emit_coff(plan).bytes);
    const auto input = d::read_symbol(object,*d::find_definition(object,"Entry"));
    need(input.references.size() == 1 && input.references.front().addend == -3,"Signed fixed addend was not emitted");
}
void historical(const fs::path& path, const std::string& profile, const fs::path& root) {
    const auto object = d::load_coff(path);
    const auto selected = d::find_definition(object,"_seh_read");
    need(selected.has_value(),"Historical object has no _seh_read");
    auto base = d::read_rebuilt_symbol(object,*selected);
    need(base.size && base.bytes.size() == base.size && base.size <= 0x200,"Historical function has no bounded fixture extent");
    Fixture f({0xc3},profile);
    auto image_bytes = std::vector<std::byte>(f.image.bytes().begin(),f.image.bytes().end());
    std::copy(base.bytes.begin(),base.bytes.end(),image_bytes.begin()+0x200);
    f.project.contributions.front().size = base.size;
    f.project.symbols.front().name = base.name; f.project.symbols.front().size = base.size;
    std::map<std::string, StableId> targets;
    unsigned ordinal = 0, absolute_fields = 0;
    for (const auto& reference : base.references) {
        if (reference.target_name == "__except_list") { ++absolute_fields; continue; }
        need(!reference.target_name.empty(),"Historical dependency has no linkage name");
        auto [target, added] = targets.emplace(reference.target_name,"dependency-"+std::to_string(ordinal++));
        if (added) f.project.symbols.push_back({target->second,reference.target_name,{},{},Rva{0x2000+4*ordinal},SymbolBinding::External,SymbolKind::Data});
        const auto symbol = std::ranges::find(f.project.symbols,target->second,&ProjectSymbol::id);
        const auto destination = std::int64_t(symbol->rva->value) + reference.addend;
        need(destination >= 0 && destination < f.image.image_size(),"Historical synthetic dependency exceeds image");
        const auto source = 0x1000 + reference.offset;
        const auto value = reference.type == 6 ? std::int64_t(f.image.image_base())+destination : destination-source-4;
        testing::put32(image_bytes,0x200+reference.offset,static_cast<std::uint32_t>(value));
        f.project.references.push_back({"historical-field-"+std::to_string(reference.offset),"code",Rva{source},
            reference.type == 6 ? RelocationKind::Dir32 : RelocationKind::Rel32,target->second,reference.addend,Rva{static_cast<std::uint32_t>(destination)},ReferenceState::Accepted});
    }
    need(absolute_fields != 0,"Historical selected function has no SEH relocations");
    f.image = parse_pe(std::move(image_bytes)); f.project.image.sha256 = f.image.sha256();
    const auto discovery = f.scan();
    need(discovery.added == absolute_fields,"Historical scanner did not reproduce compiler SEH fields");
    for (auto& reference : f.project.references) reference.state = ReferenceState::Accepted;
    fs::create_directories(root);
    { std::ofstream output(root/"original.exe",std::ios::binary); const auto bytes = f.image.bytes();
      output.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size())); }
    save_project_new(f.project,root/"project");
    export_module(load_project_snapshot(root/"project"),f.image,"unit",root/"package",path);
    const auto package = d::load_package(root/"package"); const auto& symbol = package.select("unit","entry");
    const auto target = package.input(symbol); package.resolve_references(base,"unit");
    const auto match = d::compare(target,base);
    if (!match.complete || match.strict_percent != 100 || match.established_causes != 0) {
        std::cerr << "Historical comparison: strict=" << match.strict_percent << " complete=" << match.complete << " causes=" << match.established_causes << '\n';
        for (const auto& message : match.diagnostics) std::cerr << message << '\n';
        for (const auto* side : std::array<const d::SymbolInput*,2>{&target,&base}) {
            std::cerr << "SIDE " << side->name << " bytes=" << side->size << '\n';
            for (const auto& message : side->diagnostics) std::cerr << message << '\n';
            for (const auto& reference : side->references) std::cerr << reference.offset << " " << reference.target_name << " addend=" << reference.addend
                << " fixed=" << (reference.target_absolute_value ? std::to_string(*reference.target_absolute_value) : "-")
                << " address=" << (reference.target_address ? std::to_string(*reference.target_address) : "-") << '\n';
        }
        for (const auto& row : match.rows) if (row.change != d::Change::Equal) {
            for (const auto* line : {row.target ? &*row.target : nullptr,row.base ? &*row.base : nullptr}) if (line) {
                std::cerr << line->offset << ": "; for (const auto& token : line->tokens) std::cerr << token.text; std::cerr << '\n';
            }
            for (const auto& cause : row.causes) std::cerr << cause << '\n';
        }
        throw std::runtime_error("Historical exported function did not match the actual compiler object strictly");
    }
    std::cout << profile << " " << path.filename().string() << ": " << absolute_fields << " native SEH fields, 100% strict\n";
}
void resolution_refresh(const fs::path& root) {
    Fixture f({0x64,0xa1,0,0,0,0,0xc3}, {});
    f.project.required_features["absolute-references"] = 1;
    f.project.symbols.push_back({"fixed", "_fixed_value", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    f.project.symbols.back().absolute_value = 0;
    f.project.references.push_back({"field", "code", Rva{0x1002}, RelocationKind::Dir32, "fixed", 0, {}, ReferenceState::Accepted});
    f.project.references.back().observed_absolute_value = 0;
    const auto capture = [&](const Project& project, const std::string& name) {
        const auto path = root/name;
        save_project_new(project, path);
        return load_project_read_view(path);
    };
    const auto first = capture(f.project, "refresh-first");
    auto changed = f.project;
    changed.symbols.back().absolute_value = 4;
    changed.references.back().addend = -4;
    const auto second = capture(changed, "refresh-second");
    auto renamed = changed; renamed.symbols.back().name = "_different_fixed";
    const auto third = capture(renamed, "refresh-third");
    const auto raw = f.image.read(Rva{0x1000}, 7);
    const std::vector<std::byte> body(raw.begin(), raw.end());
    const auto object = d::parse_coff(testing::absolute_object(body, 2, {}, "_fixed_value"));
    const auto fresh = [&] { return d::read_symbol(object, *d::find_definition(object, "Entry")); };
    auto base = fresh();
    d::resolve_reference_addresses(base, first);
    need(base.references.front().target_absolute_value == 0u, "First mapped fixed value missing");
    d::resolve_reference_addresses(base, second);
    need(base.references.front().target_absolute_value == 4u && base.references.front().native_target == "fixed",
         "Mapped fixed value stayed stale after revision change");
    d::resolve_reference_addresses(base, third);
    need(!base.references.front().target_absolute_value && !base.references.front().target_address
         && base.references.front().native_target.empty(), "Renamed fixed target retained an old derivation");
    const auto proof = d::parse_coff(testing::absolute_object(body, 2, std::uint32_t{0}, "_fixed_value"));
    auto proven = d::read_symbol(proof, *d::find_definition(proof, "Entry"));
    d::resolve_reference_addresses(proven, second);
    need(proven.references.front().target_absolute_value == 0u,
         "Mapping decoration replaced original COFF ABS evidence");
    export_project(load_project_snapshot(root/"refresh-first"), f.image, root/"refresh-package-first");
    export_project(load_project_snapshot(root/"refresh-second"), f.image, root/"refresh-package-second");
    export_project(load_project_snapshot(root/"refresh-third"), f.image, root/"refresh-package-third");
    const auto package_first = d::load_package(root/"refresh-package-first");
    const auto package_second = d::load_package(root/"refresh-package-second");
    const auto package_third = d::load_package(root/"refresh-package-third");
    base = fresh();
    package_first.resolve_references(base, "unit");
    need(base.references.front().target_absolute_value == 0u, "First package fixed value missing");
    package_second.resolve_references(base, "unit");
    need(base.references.front().target_absolute_value == 4u,
         "Mapped fixed value stayed stale after package context change");
    package_third.resolve_references(base, "unit");
    need(!base.references.front().target_absolute_value && !base.references.front().target_address
         && base.references.front().native_target.empty(), "Package rename retained old fixed evidence");
    package_second.resolve_references(proven, "unit");
    need(proven.references.front().target_absolute_value == 0u,
         "Package decoration replaced original COFF ABS evidence");
}
void folded(const fs::path& root) {
    Fixture f({0x64,0xa1,0,0,0,0,0xc3}); f.scan(); f.project.references.front().state = ReferenceState::Accepted;
    for (auto& table : f.project.extra_tables) {
        if (table.path == "sources.csv") table.rows.push_back({"fold-source","Synthetic fold correspondence",sha256("absolute fold"),"1"});
        if (table.path.starts_with("evidence/")) table.rows.push_back({"fold-proof","fold-correspondence","entry","fold-source","1","Synthetic copied declaration and caller identity"});
    }
    f.project.fold_groups = {{"group","entry","code",Rva{0x1000},7,"fold-proof","fold-source:1",{}}};
    f.project.fold_members = {{"member","group","declaration:copy","EntryCopy",{},SymbolBinding::External,7,NameEvidence::Documented,DeclarationStatus::Verified,"fold-proof","fold-source:1"}};
    f.project.comparison_units = {{"fold-unit","unit","Copied body","copy.obj","copy.cpp",{},"fold-source:1"}};
    f.project.fold_emissions = {{"emission","member","fold-unit",{},true,true,"fold-source:1"}};
    verify_fold(f.project,f.image,"group",fold_dependency_digest(f.project,"group"));
    const auto plan = prepare_unit_export(f.project,"fold-unit",f.image).plan;
    need(plan.relocations().size() == 1 && plan.relocations().front().offset == 2,"Copied body lost the absolute relocation");
    need(intended_value(plan,plan.relocations().front().id) == TargetValue{0,true},"Copied body changed the fixed destination");
    save_project_new(f.project,root/"fold-project");
    export_project(load_project_snapshot(root/"fold-project"),f.image,root/"fold-package");
    const auto package = d::load_package(root/"fold-package");
    const auto input = package.input(package.select("fold-unit","emission:emission"));
    need(input.references.size() == 1 && input.references.front().target_absolute_value == 0u,"Copied package lost fixed evidence");
    const auto view = load_project_read_view(root/"fold-project");
    Listing listing(view, &f.image);
    const auto live = d::project_symbol_input(view, f.image, listing, "emission", {}, nullptr, true, "fold-unit");
    need(live.diagnostics.empty() && live.references.size() == 1
         && live.references.front().target_absolute_value == 0u && !live.references.front().target_address,
         "Live copied reference was treated as an image address");
    const auto comparison = d::compare(live, input);
    need(comparison.complete && comparison.strict_percent == 100,
         "Live and package copies disagree on fixed reference semantics");
    // With Relax externals off, a copy in the unit that owns the defining module's layout defines the symbol,
    // and a copy in another module's unit refers to it as an undefined external, in the mapping and the package.
    f.project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
    for (const auto& [module, defines] : {std::pair{"unit",true}, std::pair{"other",false}}) {
        auto owned = f.project;
        const auto fixed = std::ranges::find_if(owned.symbols,[](const ProjectSymbol& s) { return s.absolute_value.has_value(); });
        need(fixed != owned.symbols.end(),"The fold fixture has no absolute symbol");
        fixed->absolute_module_id = module;
        const auto name = std::string("fold-defined-") + module;
        save_project_new(owned,root/name);
        export_project(load_project_snapshot(root/name),f.image,root/(name + "-package"));
        const auto owned_package = d::load_package(root/(name + "-package"));
        const auto copied = owned_package.input(owned_package.select("fold-unit","emission:emission"));
        const auto owned_view = load_project_read_view(root/name);
        Listing owned_listing(owned_view, &f.image);
        const auto mapped = d::project_symbol_input(owned_view, f.image, owned_listing, "emission", {}, nullptr, true, "fold-unit");
        need(mapped.references.size() == 1 && copied.references.size() == 1
             && (mapped.references.front().coff_target_location == d::Location::Absolute) == defines
             && (copied.references.front().coff_target_location == d::Location::Absolute) == defines,
             "A copied reference to an absolute symbol has the wrong definition in the mapping or the package");
        d::CompareOptions strict; strict.criteria.relax_externals = false;
        const auto result = d::compare(mapped, copied, strict);
        need(result.complete && result.strict_percent == 100,
             "With Relax externals off, the mapped and packaged copies disagree about the absolute definition");
    }
}
void workflow(const fs::path& root) {
    fs::create_directories(root);
    Fixture f({0x64,0xa1,0,0,0,0,0xc3});
    const auto image_path = root/"original.exe";
    { std::ofstream out(image_path,std::ios::binary); const auto bytes = f.image.bytes();
      out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size())); }
    save_project_new(f.project,root/"project");
    auto saved = load_project_snapshot(root/"project");
    save_project_new(f.project,root/"legacy-project");
    export_project(load_project_snapshot(root/"legacy-project"),f.image,root/"legacy-package");
    ProjectEditor editor(saved);
    editor.apply("Discover SEH",[&](Project& p) { ScanScope scope; scope.module_id = "unit"; scan_references(p,f.image,scope); });
    need(editor.draft().references.size() == 1 && editor.undo(),"Absolute discovery was not undoable");
    need(editor.draft().references.empty() && editor.draft().symbols.size() == 1 && editor.redo(),"Absolute discovery history was incomplete");
    editor.apply("Accept SEH",[](Project& p) { ReferenceFilter filter; filter.ids = {p.references.front().id}; decide_references(p,filter,ReferenceState::Accepted); });
    auto changes = editor.prepare_save("Save absolute references");
    auto committed = commit_project_changes(saved,changes); editor.mark_saved(committed.snapshot);
    saved = load_project_snapshot(root/"project");
    need(saved.project().symbols.back().absolute_value == 0u || saved.project().symbols.front().absolute_value == 0u,"Saved fixed-zero symbol missing");
    need(saved.project().references.front().observed_absolute_value == 0u && !saved.project().references.front().observed_target,"Saved fixed-zero observation missing");
    // Changing only a CSV must retain the unchanged manifest's required features.
    {
        ProjectEditor reference_preview(saved);
        reference_preview.apply("Reject absolute field for preview",[](Project& p) {
            p.references.front().state = ReferenceState::Rejected;
        });
        const auto changed = reference_preview.prepare_save("Preview existing absolute column");
        need(!changed.empty(),"Absolute reference edit was lost");
        need(std::ranges::none_of(changed.files(),[](const auto& f) { return f.path == "project.toml"; }),
             "Reference-only edit changed the manifest");
        need(saved.project().required_features.at("absolute-references") == 1,"Preview changed base feature gates");
    }
    {
        ProjectEditor symbol_preview(saved);
        symbol_preview.apply("Rename fixed target for preview",[](Project& p) {
            for (auto& symbol : p.symbols) if (symbol.absolute_value) symbol.name += "_preview";
        });
        const auto changed = symbol_preview.prepare_save("Preview existing absolute symbol column");
        need(!changed.empty(),"Absolute symbol edit was lost");
        need(std::ranges::none_of(changed.files(),[](const auto& f) { return f.path == "project.toml"; }),
             "Symbol-only edit changed the manifest");
    }

    Listing listing(saved.project(),&f.image);
    const auto facts = listing.reference(saved.project().references.front().id);
    need(facts && facts->absolute_anchor == 0u && facts->absolute_intended == 0u && !facts->anchor && !facts->intended_target,"Listing invented an image address");
    const auto live = d::project_symbol_input(load_project_read_view(root/"project"),f.image,listing,"entry");
    const auto oracle_bytes = testing::absolute_object(live.bytes,2);
    { std::ofstream output(root/"rebuilt.obj",std::ios::binary); output.write(reinterpret_cast<const char*>(oracle_bytes.data()),static_cast<std::streamsize>(oracle_bytes.size())); }
    const auto oracle = d::parse_coff(oracle_bytes);
    auto base = d::read_symbol(oracle,*d::find_definition(oracle,"Entry"));
    d::resolve_reference_addresses(base,load_project_read_view(root/"project"));
    const auto match = d::compare(live,base);
    need(match.complete && match.strict_percent == 100 && match.established_causes == 0,"Accepted native references did not match strictly");
    export_project(saved,f.image,root/"package");
    export_project(saved,f.image,root/"repeat");
    const auto package = d::load_package(root/"package");
    need(package.identity().revision == 2 && !package.identity().weak_externals,"Wrong package revision or optional parts");
    need(package.identity().export_id == d::load_package(root/"repeat").identity().export_id,"Absolute export was not deterministic");
    const auto& selected = package.select("unit","entry");
    const auto input = package.input(selected);
    auto rebuilt = d::read_symbol(oracle,*d::find_definition(oracle,"Entry")); package.resolve_references(rebuilt,"unit");
    const auto packaged = d::compare(input,rebuilt);
    need(packaged.complete && packaged.strict_percent == 100 && packaged.established_causes == 0,"Package fixed references did not match strictly");
    const auto& object = package.object("unit");
    const auto external = std::ranges::find(object.symbols(),std::string("__except_list"),&d::Symbol::name);
    need(external != object.symbols().end() && external->location == d::Location::Undefined && external->storage_class == 2 && external->value == 0,
         "Native writer emitted an ABS definition instead of a CRT-resolved undefined external");
    std::cout << root.string() << '\n';
}
}
// Three modules that each have one allocation; unit and other refer to __except_list, exsup does not. Without
// fields, no module refers to it.
Fixture defining_fixture(bool fields = true) {
    Fixture f = fields ? Fixture({0x64,0xa1,0,0,0,0,0xc3, 0x64,0xa1,0,0,0,0,0xc3, 0xc3})
                       : Fixture({0x90,0x90,0x90,0x90,0x90,0x90,0xc3, 0x90,0x90,0x90,0x90,0x90,0x90,0xc3, 0xc3});
    const auto section = f.project.contributions.front().section_id;
    f.project.required_features["absolute-references"] = 1;
    f.project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
    f.project.modules.push_back({"exsup","exsup","exsup.obj","modules/exsup.toml"});
    f.project.contributions = {{"code","unit",section,Rva{0x1000},7,SectionKind::Code,1},
                               {"code2","other",section,Rva{0x1007},7,SectionKind::Code,1},
                               {"code3","exsup",section,Rva{0x100e},1,SectionKind::Code,1}};
    f.project.symbols = {{"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,7},
                         {"entry2","Entry2",{},"code2",Rva{0x1007},SymbolBinding::External,SymbolKind::Function,7},
                         {"entry3","Entry3",{},"code3",Rva{0x100e},SymbolBinding::External,SymbolKind::Function,1},
                         {"fixed","__except_list",{},{},{},SymbolBinding::External,SymbolKind::Data}};
    f.project.symbols.back().absolute_value = 0;
    if (!fields) return f;
    f.project.references.push_back({"field","code",Rva{0x1002},RelocationKind::Dir32,"fixed",0,{},ReferenceState::Accepted});
    f.project.references.back().observed_absolute_value = 0;
    f.project.references.push_back({"field2","code2",Rva{0x1009},RelocationKind::Dir32,"fixed",0,{},ReferenceState::Accepted});
    f.project.references.back().observed_absolute_value = 0;
    return f;
}
const d::Symbol* object_symbol(const d::Object& object, std::string_view name) {
    const d::Symbol* found = nullptr;
    for (const auto& symbol : object.symbols()) if (symbol.name == name) {
        need(found == nullptr,"An object has two records for one symbol");
        found = &symbol;
    }
    return found;
}
void defining_module_validation() {
    auto f = defining_fixture();
    validate_structure(f.project);
    f.project.symbols.back().absolute_module_id = "exsup";
    validate_structure(f.project);
    auto bad = f.project; bad.symbols.back().absolute_module_id = "missing";
    rejects([&] { validate_structure(bad); });
    bad = f.project; bad.symbols.front().absolute_module_id = "exsup";
    rejects([&] { validate_structure(bad); });
    // The module gives the symbol no address and no allocation.
    need(!project_symbol_rva(f.project,"fixed") && project_symbol_target(f.project,"fixed") == TargetValue{0,true},
         "A defining module gave the absolute symbol an image address");
}
// A defining module makes the absolute symbol a global definition of that module, for the checks too.
void defining_module_checks() {
    auto f = defining_fixture();
    f.project.symbols.back().absolute_module_id = "exsup";
    const auto duplicates = [](const Project& project, std::string_view module) {
        std::vector<std::string> ids;
        for (const auto& d : check_project(project,module))
            if (d.code == "duplicate-global-name") ids.push_back(d.entity_id + "@" + d.module_id);
        std::ranges::sort(ids);
        return ids;
    };
    need(duplicates(f.project,{}).empty(),"One absolute definition was reported as a duplicate");
    auto twice = f.project;
    twice.symbols.push_back(twice.symbols.back());
    twice.symbols.back().id = "fixed-b"; twice.symbols.back().absolute_value = 0x18; twice.symbols.back().absolute_module_id = "other";
    need(duplicates(twice,{}) == std::vector<std::string>{"fixed-b@other","fixed@exsup"},
         "Two absolute definitions of one name in two modules were not reported");
    need(duplicates(twice,"exsup") == std::vector<std::string>{"fixed@exsup"},"The module check did not report its own duplicate");
    auto allocated = f.project;
    allocated.symbols[1].name = "__except_list";
    need(duplicates(allocated,{}) == std::vector<std::string>{"entry2@other","fixed@exsup"},
         "An absolute definition and an allocated external of one name were not reported");
    // Without a module the absolute symbol is only a declaration.
    auto declared = twice;
    declared.symbols.back().absolute_module_id.clear();
    need(duplicates(declared,{}).empty(),"An absolute declaration without a module was reported as a duplicate");
    // An enabled copy of an external fold member with the same name, in another module's object, clashes too.
    auto folded = f.project;
    const auto table = [&](std::string path, std::vector<std::string> header) -> CsvDocument& {
        const auto evidence = path.starts_with("evidence/");
        for (auto& existing : folded.extra_tables)
            if (existing.path == path || (evidence && existing.path.starts_with("evidence/"))) return existing;
        return folded.extra_tables.emplace_back(CsvDocument{std::move(path),std::move(header),{}});
    };
    table("sources.csv",{"id","label","sha256","records"}).rows.push_back({"fold-source","Synthetic fold correspondence",sha256("absolute fold"),"1"});
    table("evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"}).rows.push_back(
        {"fold-proof","fold-correspondence","entry","fold-source","1","Synthetic copied declaration"});
    folded.fold_groups = {{"group","entry","code",Rva{0x1000},7,"fold-proof","fold-source:1",{}}};
    folded.fold_members = {{"member","group","declaration:copy","__except_list",{},SymbolBinding::External,7,NameEvidence::Documented,DeclarationStatus::Verified,"fold-proof","fold-source:1"}};
    folded.comparison_units = {{"fold-unit","other","Copied body","copy.obj","copy.cpp",{},"fold-source:1"}};
    folded.fold_emissions = {{"emission","member","fold-unit",{},true,true,"fold-source:1"}};
    need(duplicates(folded,{}) == std::vector<std::string>{"emission@other","fixed@exsup"},
         "An absolute definition and a copied external fold member of one name were not reported");
    need(duplicates(folded,"other") == std::vector<std::string>{"emission@other"},"The copy's module check missed the clash");
    need(duplicates(folded,"exsup") == std::vector<std::string>{"fixed@exsup"},"The defining module's check missed the clash");
    folded.fold_emissions.front().enabled = false;
    need(duplicates(folded,{}).empty(),"A disabled copy was reported as a duplicate");
    folded.fold_emissions.front().enabled = true;
    folded.symbols.back().absolute_module_id.clear();
    need(duplicates(folded,{}).empty(),"A copy and an absolute declaration without a module were reported as duplicates");
    // A stored error on the absolute symbol belongs to the check of its defining module.
    auto stored = f.project;
    stored.diagnostics.push_back({Severity::Error,"stored-error","fixed",{},"Stored error on the absolute symbol"});
    const auto has_stored = [](const std::vector<Diagnostic>& diagnostics) {
        return std::ranges::any_of(diagnostics,[](const Diagnostic& d) { return d.code == "stored-error"; });
    };
    need(has_stored(check_project(stored,"exsup")),"The defining module's check missed an error on its absolute symbol");
    stored.symbols.back().absolute_module_id.clear();
    need(!has_stored(check_project(stored,"exsup")),"A module that does not define the symbol reported its error");
}
void defining_module_export() {
    auto f = defining_fixture();
    f.project.symbols.back().absolute_module_id = "exsup";
    const auto absolute = [](const d::Object& object) {
        const auto* symbol = object_symbol(object,"__except_list");
        return symbol && symbol->location == d::Location::Absolute && symbol->storage_class == 2 && symbol->value == 0;
    };
    const auto undefined = [](const d::Object& object) {
        const auto* symbol = object_symbol(object,"__except_list");
        return symbol && symbol->location == d::Location::Undefined && symbol->storage_class == 2 && symbol->value == 0;
    };
    const auto owner = d::parse_coff(emit_coff(build_export_plan(f.project,"exsup",f.image)).bytes);
    need(absolute(owner),"The defining module's object does not define __except_list as an absolute external");
    need(undefined(d::parse_coff(emit_coff(build_export_plan(f.project,"unit",f.image)).bytes)),
         "Another module's object stopped referring to __except_list as an undefined external");
    need(undefined(d::parse_coff(emit_coff(build_export_plan(f.project,"other",f.image)).bytes)),
         "A second module's object stopped referring to __except_list as an undefined external");
    // A defining module that also refers to the symbol has one record: the definition.
    f.project.symbols.back().absolute_module_id = "unit";
    f.project.symbols.back().absolute_value = 0x18;
    f.project.references.front().addend = -0x18; f.project.references.back().addend = -0x18;
    const auto plan = build_export_plan(f.project,"unit",f.image);
    const auto object = d::parse_coff(emit_coff(plan).bytes);
    const auto* defined = object_symbol(object,"__except_list");
    need(defined && defined->location == d::Location::Absolute && defined->value == 0x18 && defined->storage_class == 2,
         "A defining module that refers to the symbol did not define it once with its value");
    const auto input = d::read_symbol(object,*d::find_definition(object,"Entry"));
    need(input.references.size() == 1 && input.references.front().target_name == "__except_list" && input.references.front().addend == -0x18,
         "The defining object's own field lost its reference");
    need(object_symbol(d::parse_coff(emit_coff(build_export_plan(f.project,"exsup",f.image)).bytes),"__except_list") == nullptr,
         "A module that neither defines nor uses the symbol has a record for it");
}
std::string file_text(const fs::path& path) {
    std::ifstream input(path,std::ios::binary);
    return {std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};
}
void write_text(const fs::path& path, const std::string& text) {
    std::ofstream output(path,std::ios::binary|std::ios::trunc);
    output.write(text.data(),static_cast<std::streamsize>(text.size()));
}
// Sets the export ID of a package again after a test changed its files.
void reframe(const fs::path& root) {
    std::map<std::string, std::string> files;
    for (const auto& entry : fs::recursive_directory_iterator(root)) if (entry.is_regular_file())
        files.emplace(entry.path().lexically_relative(root).generic_string(), file_text(entry.path()));
    auto& manifest = files.at("export.toml");
    const auto tail = manifest.rfind("export_id = ");
    need(tail != std::string::npos,"The package manifest has no export ID");
    manifest.erase(tail);
    std::string framed;
    const auto length = [&](std::uint64_t n) { for (unsigned i = 0; i < 8; ++i) framed += static_cast<char>(n >> (8 * i)); };
    for (const auto& [name, bytes] : files) { length(name.size()); framed += name; length(bytes.size()); framed += bytes; }
    write_text(root/"export.toml",manifest + "export_id = \"" + sha256(framed) + "\"\n");
}
// The workflow script also reads the projects and packages this case leaves in root.
void defining_module_package(const fs::path& root) {
    fs::create_directories(root);
    auto f = defining_fixture();
    { const auto bytes = f.image.bytes(); write_text(root/"original.exe",std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size())); }
    f.project.symbols.back().absolute_module_id = "exsup";
    save_project_new(f.project,root/"project");
    export_project(load_project_snapshot(root/"project"),f.image,root/"package");
    const auto package = d::load_package(root/"package");
    const auto* owner = object_symbol(package.object("exsup"),"__except_list");
    need(owner && owner->location == d::Location::Absolute && owner->value == 0,"The package object of the defining module lost the definition");
    const auto* user = object_symbol(package.object("unit"),"__except_list");
    need(user && user->location == d::Location::Undefined,"The package object of a user stopped referring to the symbol");
    // The same with a lead on a data symbol. The symbol file of that data leaves out the empty absolute value column,
    // as an earlier or another writer can, so the project has a compact lead header and the full module header.
    auto leads = f.project;
    const auto data = std::ranges::find_if(leads.sections,[](const auto& s) { return s.start.value == 0x2000; });
    need(data != leads.sections.end(),"Missing data section");
    leads.contributions.push_back({"data","other",data->id,Rva{0x2000},8,SectionKind::Data,4});
    leads.symbols.push_back({"item","_item",{},"data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data,4});
    leads.symbols.back().lead = 4;
    derive_format_state(leads);
    save_project_new(leads,root/"lead-project");
    std::set<std::string> lead_headers;
    for (const auto& entry : fs::recursive_directory_iterator(root/"lead-project"/"symbols")) {
        if (!entry.is_regular_file()) continue;
        auto table = parse_csv(file_text(entry.path()));
        if (std::ranges::any_of(table,[](const auto& row) { return row.front() == "item"; })) {
            need(table.front().size() == 13 && table.front()[11] == "absolute_value","The data symbol's file has no absolute value column");
            for (auto& row : table) row.erase(row.begin() + 11);
            const auto compact = table.front(); table.erase(table.begin());
            write_text(entry.path(),write_csv(compact,table));
            lead_headers.insert(compact.back());
        } else lead_headers.insert(table.front().back());
    }
    need(lead_headers == std::set<std::string>{"lead","module"},"The lead project has no mixed symbol headers");
    export_project(load_project_snapshot(root/"lead-project"),f.image,root/"lead-package");
    need(object_symbol(d::load_package(root/"lead-package").object("other"),"_item") != nullptr,"The lead project's package lost the data symbol");
    // The defining module also refers to the symbol: its function reads the definition as the target.
    auto own = f.project;
    own.symbols.back().absolute_module_id = "unit";
    own.symbols.back().absolute_value = 0x18;
    own.references.front().addend = -0x18; own.references.back().addend = -0x18;
    save_project_new(own,root/"own-project");
    export_project(load_project_snapshot(root/"own-project"),f.image,root/"own-package");
    const auto own_package = d::load_package(root/"own-package");
    const auto input = own_package.input(own_package.select("unit","entry"));
    need(input.references.size() == 1 && input.references.front().target_absolute_value == 0x18u
         && input.references.front().coff_target_location == d::Location::Absolute && !input.references.front().target_address,
         "The package input of the defining module lost the absolute target");
    const auto view = load_project_read_view(root/"own-project");
    Listing listing(view,&f.image);
    const auto live = d::project_symbol_input(view,f.image,listing,"entry");
    const auto from_mapping = d::compare(live,input);
    need(from_mapping.complete && from_mapping.strict_percent == 100,"The mapping and the package of the defining module disagree");
    // With Relax externals off, the mapping says the same as the object: this module defines the symbol, and
    // another module's object refers to it as an undefined external.
    d::CompareOptions strict; strict.criteria.relax_externals = false;
    need(live.references.size() == 1 && live.references.front().coff_target_location == d::Location::Absolute,
         "The mapping input of the defining module does not define the absolute symbol");
    const auto strict_own = d::compare(live,input,strict);
    need(strict_own.complete && strict_own.strict_percent == 100,"With Relax externals off, the defining module's mapping and package disagree");
    const auto other_live = d::project_symbol_input(view,f.image,listing,"entry2");
    need(other_live.references.size() == 1 && !other_live.references.front().coff_target_location,
         "The mapping input of another module defines the absolute symbol");
    const auto other_input = own_package.input(own_package.select("other","entry2"));
    need(other_input.references.size() == 1 && other_input.references.front().coff_target_location == d::Location::Undefined,
         "The package input of another module does not refer to the symbol as an undefined external");
    const auto strict_other = d::compare(other_live,other_input,strict);
    need(strict_other.complete && strict_other.strict_percent == 100,"With Relax externals off, another module's mapping and package disagree");
    const auto& object = own_package.object("unit");
    auto rebuilt = d::read_symbol(object,*d::find_definition(object,"Entry"));
    own_package.resolve_references(rebuilt,"unit");
    const auto from_object = d::compare(input,rebuilt);
    need(from_object.complete && from_object.strict_percent == 100,"The package of the defining module does not match its own object");
    // A package row that gives another module than the unit's for the definition refuses.
    const auto wrong = root/"wrong-module";
    fs::copy(root/"own-package",wrong,fs::copy_options::recursive);
    reframe(wrong);
    (void)d::load_package(wrong);
    auto rows = parse_csv(file_text(wrong/"symbols.csv"));
    const auto header = rows.front(); rows.erase(rows.begin());
    bool changed = false;
    for (auto& row : rows) if (row[0] == "unit" && row[2] == "__except_list") { need(row[9] == "unit","Wrong module in the package row"); row[9] = "other"; changed = true; }
    need(changed,"The package has no row for the definition");
    write_text(wrong/"symbols.csv",write_csv(header,rows));
    reframe(wrong);
    rejects([&] { (void)d::load_package(wrong); });
    fs::remove_all(wrong);
    // A package without weak externals whose definition row loses its value and module refuses too: the object
    // still defines the symbol as absolute.
    need(!own_package.identity().weak_externals,"The package of the defining module has weak externals");
    const auto cleared = root/"cleared-provenance";
    fs::copy(root/"own-package",cleared,fs::copy_options::recursive);
    rows = parse_csv(file_text(cleared/"symbols.csv"));
    rows.erase(rows.begin());
    const auto column = [&](std::string_view name) {
        const auto at = std::ranges::find(header,name);
        need(at != header.end(),"The package symbol table has no column " + std::string(name));
        return static_cast<std::size_t>(at - header.begin());
    };
    changed = false;
    for (auto& row : rows) if (row[0] == "unit" && row[2] == "__except_list") {
        row[column("module")].clear(); row[column("absolute_value")].clear(); changed = true;
    }
    need(changed,"The package has no row for the definition");
    write_text(cleared/"symbols.csv",write_csv(header,rows));
    reframe(cleared);
    rejects([&] { (void)d::load_package(cleared); });
    fs::remove_all(cleared);
}
// A module whose only content is the absolute definition still exports an object that defines the symbol, by itself,
// with the whole project and in a physical export.
void absolute_only_module(const fs::path& root) {
    fs::create_directories(root);
    auto f = defining_fixture();
    std::erase_if(f.project.contributions,[](const auto& c) { return c.module_id == "exsup"; });
    std::erase_if(f.project.symbols,[](const auto& s) { return s.id == "entry3"; });
    f.project.symbols.back().absolute_module_id = "exsup";
    { const auto bytes = f.image.bytes(); write_text(root/"original.exe",std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size())); }
    save_project_new(f.project,root/"project");
    const auto snapshot = load_project_snapshot(root/"project");
    const auto defines = [](const fs::path& package_root) {
        const auto package = d::load_package(package_root);
        const auto& object = package.object("exsup");
        const auto* symbol = object_symbol(object,"__except_list");
        return object.sections().empty() && symbol && symbol->location == d::Location::Absolute
            && symbol->storage_class == 2 && symbol->value == 0;
    };
    const auto exported = [](const ExportSummary& summary) {
        const auto unit = std::ranges::find(summary.units,StableId("exsup"),&ExportUnit::module_id);
        return unit != summary.units.end() && unit->status == ExportStatus::Exported && !unit->object_path.empty();
    };
    const auto one = export_module(snapshot,f.image,"exsup",root/"module");
    need(exported(one) && defines(root/"module"),"Exporting the absolute-only module alone wrote no object that defines the symbol");
    const auto all = export_project(snapshot,f.image,root/"all");
    need(exported(all) && all.blocked == 0 && defines(root/"all"),"Exporting every module wrote no object for the absolute-only module");
    ExportOptions physical; physical.mode = ExportMode::Physical;
    const auto layout = export_project(snapshot,f.image,root/"physical",std::nullopt,nullptr,physical);
    need(exported(layout) && defines(root/"physical"),"A physical export wrote no object for the absolute-only module");
}
// A fold emission with the name of an absolute definition clashes only in an export that writes the emission.
void fold_clash_export(const fs::path& root) {
    fs::create_directories(root);
    // An object with the copy that also refers to the absolute symbol is refused by another check.
    auto f = defining_fixture(false);
    f.project.symbols.back().absolute_module_id = "exsup";
    const auto table = [&](std::string path, std::vector<std::string> header) -> CsvDocument& {
        const auto evidence = path.starts_with("evidence/");
        for (auto& existing : f.project.extra_tables)
            if (existing.path == path || (evidence && existing.path.starts_with("evidence/"))) return existing;
        return f.project.extra_tables.emplace_back(CsvDocument{std::move(path),std::move(header),{}});
    };
    table("sources.csv",{"id","label","sha256","records"}).rows.push_back({"fold-source","Synthetic fold correspondence",sha256("absolute fold"),"1"});
    table("evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"}).rows.push_back(
        {"fold-proof","fold-correspondence","entry","fold-source","1","Synthetic copied declaration"});
    f.project.fold_groups = {{"group","entry","code",Rva{0x1000},7,"fold-proof","fold-source:1",{}}};
    f.project.fold_members = {
        {"member","group","declaration:copy","__except_list",{},SymbolBinding::External,7,NameEvidence::Documented,DeclarationStatus::Verified,"fold-proof","fold-source:1"},
        {"member-b","group","declaration:copy-b","_copy_b",{},SymbolBinding::External,7,NameEvidence::Documented,DeclarationStatus::Verified,"fold-proof","fold-source:1"}};
    f.project.comparison_units = {{"fold-unit","other","Copied body","copy.obj","copy.cpp",{},"fold-source:1"}};
    f.project.fold_emissions = {{"emission","member","fold-unit",{},true,true,"fold-source:1"},
                                {"emission-b","member-b","fold-unit",{},true,true,"fold-source:1"}};
    verify_fold(f.project,f.image,"group",fold_dependency_digest(f.project,"group"));
    save_project_new(f.project,root/"project");
    const auto snapshot = load_project_snapshot(root/"project");
    const auto clashes = [](const ExportSummary& summary) {
        std::vector<std::string> blocked;
        for (const auto& unit : summary.units)
            if (unit.status == ExportStatus::Blocked && std::ranges::any_of(unit.diagnostics,[](const Diagnostic& d) {
                    return d.code == "duplicate-global-name"; })) blocked.push_back(unit.module_id);
        std::ranges::sort(blocked);
        return blocked;
    };
    const auto everything = export_project(snapshot,f.image,root/"unfolded");
    need(clashes(everything) == std::vector<std::string>{"exsup","other"},"An export that writes the clashing copy was not refused");
    ExportOptions physical; physical.mode = ExportMode::Physical;
    const auto layout = export_project(snapshot,f.image,root/"physical",std::nullopt,nullptr,physical);
    need(clashes(layout).empty() && layout.blocked == 0 && layout.exported != 0,"A physical export, which writes no fold copies, was refused for a copy's name");
    ExportOptions selected; selected.emissions = {"emission-b"};
    const auto chosen = export_project(snapshot,f.image,root/"selected",std::nullopt,nullptr,selected);
    need(clashes(chosen).empty() && chosen.blocked == 0 && chosen.exported != 0,"An export that leaves the clashing copy out was refused for its name");
    // One definition in the export is no clash, whichever of the two it is.
    const auto has = [](const fs::path& package_root, std::string_view unit, d::Location location) {
        const auto package = d::load_package(package_root);
        const auto* symbol = object_symbol(package.object(unit),"__except_list");
        return symbol && symbol->location == location;
    };
    const auto owner = export_module(snapshot,f.image,"exsup",root/"owner");
    need(owner.exported == 1 && has(root/"owner","exsup",d::Location::Absolute),
         "Exporting only the defining module was refused for a copy in another object");
    const auto copy = export_module(snapshot,f.image,"other",root/"copy");
    need(copy.exported == 1 && has(root/"copy","fold-unit",d::Location::Defined),
         "Exporting only the object with the copy was refused for the absolute definition");
    const auto units = [&](std::string_view name, std::vector<StableId> ids) {
        ExportOptions options; options.comparison_units = std::move(ids);
        return export_project(snapshot,f.image,root/name,std::nullopt,nullptr,options);
    };
    const auto only_owner = units("unit-owner",{"exsup"});
    need(clashes(only_owner).empty() && only_owner.exported == 1,"Selecting only the defining module's unit was refused");
    const auto only_copy = units("unit-copy",{"fold-unit","unit"});
    // The copy moves the whole body out of unit's object, which is then empty.
    need(clashes(only_copy).empty() && only_copy.blocked == 0 && only_copy.exported == 1,"Selecting only the copy's unit was refused");
    const auto both = units("unit-both",{"exsup","fold-unit"});
    need(clashes(both) == std::vector<std::string>{"exsup","other"} && both.exported == 0,"Selecting both definitions was not refused");
    // An object prepared by itself, as build_export_plan does, has only its own unit.
    (void)build_export_plan(snapshot.project(),"exsup",f.image);
    // A plain check still covers the whole project.
    const auto checked = check_project(snapshot.project(),"exsup",&f.image);
    need(std::ranges::any_of(checked,[](const Diagnostic& d) { return d.code == "duplicate-global-name"; }),
         "A check of the defining module stopped reporting the copy in another object");
    // With two objects for the copy's module, the copy counts only with the object it is in.
    auto split = f.project;
    split.comparison_units.push_back({"layout-unit","other","Layout","other.obj","other.cpp",{},"fold-source:1"});
    save_project_new(split,root/"split-project");
    const auto split_snapshot = load_project_snapshot(root/"split-project");
    ExportOptions layouts; layouts.comparison_units = {"exsup","layout-unit"};
    const auto without_copy = export_project(split_snapshot,f.image,root/"split-layout",std::nullopt,nullptr,layouts);
    need(clashes(without_copy).empty() && without_copy.exported == 2,"A copy in another object of the module was counted");
    // With every object selected, only the two with a definition of the name are blocked, whichever module they are in.
    const auto result = [](const ExportSummary& summary, const fs::path& package_root) {
        std::string text;
        for (const auto& unit : summary.units) {
            const auto clash = std::ranges::any_of(unit.diagnostics,[](const Diagnostic& d) { return d.code == "duplicate-global-name"; });
            text += unit.unit_id + (unit.status == ExportStatus::Exported ? "=" + unit.object_path
                : unit.status == ExportStatus::Blocked ? "=blocked" : "=empty") + (clash ? "!" : "") + " ";
        }
        text += "|";
        std::set<std::string> files;
        if (fs::exists(package_root/"objects"))
            for (const auto& entry : fs::recursive_directory_iterator(package_root/"objects"))
                if (entry.is_regular_file()) files.insert(entry.path().lexically_relative(package_root).generic_string());
        for (const auto& file : files) text += " " + file;
        return text;
    };
    const auto expect = [](const std::string& actual, const std::string& expected) {
        need(actual == expected,"Wrong objects in the export: " + actual + ", expected: " + expected);
    };
    const auto chosen_units = [&](const ProjectSnapshot& project, std::string_view name, std::vector<StableId> ids) {
        ExportOptions options; options.comparison_units = std::move(ids);
        return result(export_project(project,f.image,root/name,std::nullopt,nullptr,options),root/name);
    };
    expect(chosen_units(split_snapshot,"split-three",{"exsup","fold-unit","layout-unit"}),
           "exsup=blocked! fold-unit=blocked! layout-unit=objects/other.obj | objects/other.obj");
    expect(chosen_units(split_snapshot,"split-definitions",{"exsup","fold-unit"}),"exsup=blocked! fold-unit=blocked! |");
    expect(chosen_units(split_snapshot,"split-other",{"fold-unit","layout-unit"}),
           "fold-unit=objects/copy.obj layout-unit=objects/other.obj | objects/copy.obj objects/other.obj");
    const auto split_all = export_project(split_snapshot,f.image,root/"split-all");
    expect(result(split_all,root/"split-all"),
           "exsup=blocked! fold-unit=blocked! layout-unit=objects/other.obj unit=empty | objects/other.obj");
    const auto blocked_unit = [](const ExportSummary& summary, std::string_view id) -> const ExportUnit& {
        return *std::ranges::find(summary.units,id,&ExportUnit::unit_id);
    };
    const auto clash_entity = [&](std::string_view id) {
        std::string entities;
        for (const auto& d : blocked_unit(split_all,id).diagnostics) if (d.code == "duplicate-global-name") entities += d.entity_id + "/" + d.module_id + " ";
        return entities;
    };
    need(clash_entity("exsup") == "fixed/exsup " && clash_entity("fold-unit") == "emission/other ",
         "A blocked object was charged with the other object's definition");
    const auto one_module = [&](const ProjectSnapshot& project, std::string_view module, std::string_view name) {
        return result(export_module(project,f.image,module,root/name),root/name);
    };
    expect(one_module(split_snapshot,"exsup","split-module-owner"),"exsup=objects/exsup.obj | objects/exsup.obj");
    expect(one_module(split_snapshot,"other","split-module-other"),
           "fold-unit=objects/copy.obj layout-unit=objects/other.obj | objects/copy.obj objects/other.obj");
    // Both definitions in one module: the object with its allocations has the absolute one, another object the copy.
    std::ranges::find(split.symbols,"fixed",&ProjectSymbol::id)->absolute_module_id = "other";
    save_project_new(split,root/"split-same");
    const auto same = load_project_snapshot(root/"split-same");
    expect(result(export_project(same,f.image,root/"same-all"),root/"same-all"),
           "exsup=objects/exsup.obj fold-unit=blocked! layout-unit=blocked! unit=empty | objects/exsup.obj");
    expect(chosen_units(same,"same-layout",{"layout-unit"}),"layout-unit=objects/other.obj | objects/other.obj");
    expect(chosen_units(same,"same-copy",{"fold-unit"}),"fold-unit=objects/copy.obj | objects/copy.obj");
    std::string refusal;
    try { (void)export_module(same,f.image,"other",root/"same-module"); }
    catch (const ValidationError& error) { refusal = error.what(); }
    need(refusal.find("duplicate-global-name") != std::string::npos && !fs::exists(root/"same-module"),
         "Exporting the module with both definitions gave: " + refusal);
    // Plain checks stay by module and report both definitions.
    const auto listed = [](const std::vector<Diagnostic>& diagnostics) {
        std::string text;
        for (const auto& d : diagnostics) if (d.code == "duplicate-global-name") text += d.entity_id + "/" + d.module_id + " ";
        return text;
    };
    need(listed(check_project(split_snapshot.project(),"exsup",&f.image)) == "fixed/exsup "
         && listed(check_project(split_snapshot.project(),"other",&f.image)) == "emission/other "
         && listed(check_project(split_snapshot.project(),{},&f.image)) == "emission/other fixed/exsup "
         && listed(check_project(same.project(),"other",&f.image)) == "emission/other fixed/other ",
         "A check of the project or a module reports other definitions");
}
// The clashes of an export are found once for the whole export, and not at all without an absolute definition.
void fold_clash_work(const fs::path& root) {
    const auto work = [&](int modules, bool defined) {
        auto f = defining_fixture(false);
        if (defined) f.project.symbols.back().absolute_module_id = "exsup";
        f.project.comparison_units = {{"layout-unit","other","Layout","other.obj","other.cpp",{},"fold-source:1"},
                                      {"fold-unit","other","Copied body","copy.obj","copy.cpp",{},"fold-source:1"}};
        f.project.extra_tables.push_back({"sources.csv",{"id","label","sha256","records"},
            {{"fold-source","Synthetic fold correspondence",sha256("absolute fold"),"1"}}});
        f.project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},
            {{"fold-proof","fold-correspondence","entry","fold-source","1","Synthetic copied declaration"}}});
        f.project.fold_groups = {{"group","entry","code",Rva{0x1000},7,"fold-proof","fold-source:1",{}}};
        for (int n = 0; n < modules; ++n) {
            const auto id = std::to_string(n);
            f.project.modules.push_back({"m" + id,"M" + id,"m" + id + ".obj","modules/m" + id + ".toml"});
            f.project.comparison_units.push_back({"u" + id,"m" + id,"U" + id,"m" + id + ".obj","m" + id + ".cpp",{},"fold-source:1"});
            f.project.symbols.push_back({"absolute" + id,"_absolute_" + id,{},{},{},SymbolBinding::External,SymbolKind::Data});
            f.project.symbols.back().absolute_value = 0;
            if (defined) f.project.symbols.back().absolute_module_id = "m" + id;
            f.project.fold_members.push_back({"member" + id,"group","declaration:copy" + id,"_copy_" + id,{},SymbolBinding::External,7,
                NameEvidence::Documented,DeclarationStatus::Verified,"fold-proof","fold-source:1"});
            f.project.fold_emissions.push_back({"emission" + id,"member" + id,"fold-unit",{},true,true,"fold-source:1"});
        }
        verify_fold(f.project,f.image,"group",fold_dependency_digest(f.project,"group"));
        const auto name = std::to_string(modules) + (defined ? "-defined" : "-plain");
        save_project_new(f.project,root/(name + "-project"));
        const auto snapshot = load_project_snapshot(root/(name + "-project"));
        const auto before = detail::export_name_clash_work();
        const auto summary = export_project(snapshot,f.image,root/name);
        need(summary.blocked == 0 && std::cmp_greater_equal(summary.units.size(),modules),"The export of many modules failed");
        return detail::export_name_clash_work() - before;
    };
    need(work(20,false) == 0,"An export without absolute definitions looked for clashes");
    const auto small = work(20,true), large = work(40,true);
    need(small != 0 && large <= 2 * small,"The clash check grows faster than the project: " + std::to_string(small) + " and " + std::to_string(large));
}
// The changed IDs that release 0.4.3 gives for each receipt below. Its compact operation journals store a count and
// digest of them, so they are fixed values: a file that gains or loses a column lists every record in it.
void release_receipt_identities(const fs::path& root) {
    auto f = defining_fixture();
    f.project.id = "project";
    const auto data = std::ranges::find_if(f.project.sections,[](const auto& s) { return s.start.value == 0x2000; });
    need(data != f.project.sections.end(),"Missing data section");
    f.project.contributions.push_back({"data","other",data->id,Rva{0x2000},16,SectionKind::Data,4});
    f.project.symbols.pop_back();
    for (int n = 0; n < 3; ++n)
        f.project.symbols.push_back({"plain-" + std::to_string(n),"_plain_" + std::to_string(n),{},{},{},SymbolBinding::External,SymbolKind::Data});
    f.project.symbols.push_back({"item","_item",{},"data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data,4});
    f.project.references.clear();
    f.project.references.push_back({"field","code",Rva{0x1000},RelocationKind::Dir32,"entry3",0,{},ReferenceState::Accepted});
    f.project.references.push_back({"field2","code",Rva{0x1004},RelocationKind::Dir32,"plain-0",0,{},ReferenceState::Accepted});
    save_project_new(f.project,root/"project");
    auto snapshot = load_project_snapshot(root/"project");
    const auto save = [&](const ProjectChanges& changes) {
        const auto saved = commit_project_changes(snapshot,changes);
        snapshot = saved.snapshot;
        // As operation.status does: the receipt on disk gives the IDs again.
        return read_project_changes(snapshot,saved.change_id);
    };
    const auto edit = [&](std::string name, const std::function<void(Project&)>& change) {
        ProjectEditor editor(snapshot);
        editor.apply(name,change);
        return save(editor.prepare_save(name));
    };
    const auto lists = [](const ProjectChanges& receipt, const std::vector<StableId>& expected, std::string_view what) {
        std::string listed;
        for (const auto& id : receipt.entities()) listed += " " + id;
        need(std::ranges::equal(receipt.entities(),expected),std::string(what) + " gave other changed IDs than release 0.4.3:" + listed);
    };
    // The undo of a change that added a column takes the column out again.
    const auto gain_and_lose = [&](std::string name, const std::function<void(Project&)>& change, const std::vector<StableId>& expected) {
        const auto gained = edit(name,change);
        lists(gained,expected,name);
        const auto lost = save(reverse_project_changes(gained));
        lists(lost,expected,name + ", undone");
        lists(save(reverse_project_changes(lost)),expected,name + ", redone");
    };
    const auto symbol = [](Project& p, std::string_view id) -> ProjectSymbol& { return *std::ranges::find(p.symbols,id,&ProjectSymbol::id); };
    gain_and_lose("The absolute_value column",[&](Project& p) { symbol(p,"plain-1").absolute_value = 0; },
                  {"plain-0","plain-1","plain-2"});
    gain_and_lose("The observed_absolute_value column",[&](Project& p) {
        auto& field = *std::ranges::find(p.references,"field",&ProjectReference::id);
        field.target_id = "plain-1"; field.observed_absolute_value = 0;
    },{"field","field2"});
    gain_and_lose("The lead column",[&](Project& p) { symbol(p,"item").lead = 4; },
                  {"entry","entry2","entry3","item","plain-0","plain-1","plain-2","project"});
    const auto split = edit("Split a symbol file",[&](Project& p) {
        for (int n = 0; n < 4000; ++n)
            p.symbols.push_back({"bulk-" + std::to_string(n),"_bulk_" + std::to_string(n) + std::string(160,'x'),{},{},{},SymbolBinding::External,SymbolKind::Data});
    });
    need(std::ranges::any_of(split.files(),[](const ProjectFileChange& file) {
             return file.path.starts_with("symbols/") && (!file.before || !file.after);
         }),"The symbol file did not split");
    std::string joined;
    for (const auto& id : split.entities()) joined += id + "\n";
    need(split.entities().size() == 4003 && sha256(joined) == "f1571a6f54bab7a4699196e6dc432693e20e529d9553ecb13233b91b7cd9c8a8",
         "A split gave other changed IDs than release 0.4.3: " + std::to_string(split.entities().size()) + " " + sha256(joined));
}
std::size_t module_headers(const fs::path& project) {
    std::size_t count = 0;
    for (const auto& entry : fs::recursive_directory_iterator(project/"symbols")) {
        const auto text = file_text(entry.path());
        if (text.substr(0,text.find('\n')).ends_with(",lead,module")) ++count;
    }
    return count;
}
void defining_module_format(const fs::path& root) {
    auto f = defining_fixture();
    // Absolute declarations without a module, in the symbol file of fixed. fixed stays the last symbol.
    for (int n = 0; n < 4; ++n) {
        ProjectSymbol fill{"fill-" + std::to_string(n),"_fill_" + std::to_string(n),{},{},{},SymbolBinding::External,SymbolKind::Data};
        fill.absolute_value = 0;
        f.project.symbols.insert(f.project.symbols.begin(),std::move(fill));
    }
    save_project_new(f.project,root/"plain");
    need(file_text(root/"plain"/"project.toml").find(absolute_module_marker) == std::string::npos && module_headers(root/"plain") == 0,
         "A project without defining modules got the new key or column");
    // The symbol file gains or loses the module column, but only the edited symbol is listed as changed.
    const auto only_fixed = [](const ProjectChanges& changes) {
        const auto entities = changes.entities();
        return std::ranges::find(entities,StableId("fixed")) != entities.end()
            && std::ranges::none_of(entities,[](const StableId& id) { return id.starts_with("entry") || id.starts_with("fill-"); });
    };
    bool shared = false;
    for (const auto& entry : fs::recursive_directory_iterator(root/"plain"/"symbols")) {
        if (!entry.is_regular_file()) continue;
        const auto text = file_text(entry.path());
        shared = shared || (text.find("\nfixed,") != std::string::npos && text.find("\nfill-") != std::string::npos);
    }
    need(shared,"No other fixture symbol is in the file of fixed");
    {
        const auto plain = load_project_snapshot(root/"plain");
        ProjectEditor setter(plain);
        setter.apply("Set the defining module",[](Project& p) {
            for (auto& symbol : p.symbols) if (symbol.id == "fixed") symbol.absolute_module_id = "exsup";
        });
        need(only_fixed(setter.prepare_save("Set the defining module")),"Setting the module listed other symbols as changed");
    }
    f.project.symbols.back().absolute_module_id = "exsup";
    save_project_new(f.project,root/"owned");
    const auto manifest = file_text(root/"owned"/"project.toml");
    need(manifest.find(std::string(absolute_module_marker) + " = 1\n") != std::string::npos,"The new key was not written");
    need(module_headers(root/"owned") == 1,"The defining module was not written in exactly one symbol file");
    const auto loaded = load_project_snapshot(root/"owned");
    need(std::ranges::find(loaded.project().symbols,std::string("fixed"),&ProjectSymbol::id)->absolute_module_id == "exsup",
         "The defining module did not load");
    // Clearing the last module removes the key and the column.
    ProjectEditor editor(loaded);
    editor.apply("Clear the defining module",[](Project& p) {
        for (auto& symbol : p.symbols) symbol.absolute_module_id.clear();
    });
    auto clearing = editor.prepare_save("Clear the defining module");
    need(only_fixed(clearing),"Clearing the module listed other symbols as changed");
    commit_project_changes(loaded,clearing);
    need(file_text(root/"owned"/"project.toml") == file_text(root/"plain"/"project.toml") && module_headers(root/"owned") == 0,
         "Clearing the last defining module left the key or the column");
    // A newer key value, a key without a module and a module without the key refuse.
    save_project_new(f.project,root/"newer");
    auto text = file_text(root/"newer"/"project.toml");
    const auto at = text.find(std::string(absolute_module_marker) + " = 1");
    write_text(root/"newer"/"project.toml",text.substr(0,at) + absolute_module_marker + " = 2" + text.substr(at + std::strlen(absolute_module_marker) + 4));
    try { (void)load_project_snapshot(root/"newer"); throw std::runtime_error("A newer key value loaded"); }
    catch (const ValidationError& error) { need(std::string(error.what()).find("newer diffzilla") != std::string::npos,"Wrong refusal for a newer key"); }
    write_text(root/"newer"/"project.toml",text.substr(0,at) + text.substr(at + std::strlen(absolute_module_marker) + 5));
    rejects([&] { (void)load_project_snapshot(root/"newer"); });
    write_text(root/"plain"/"project.toml",manifest);
    rejects([&] { (void)load_project_snapshot(root/"plain"); });
    // With symbol leads, both keys and both columns load, and clearing the module leaves the lead.
    auto leads = f.project;
    const auto data = std::ranges::find_if(leads.sections,[](const auto& s) { return s.start.value == 0x2000; });
    need(data != leads.sections.end(),"Missing data section");
    leads.contributions.push_back({"data","other",data->id,Rva{0x2000},8,SectionKind::Data,4});
    leads.symbols.push_back({"item","_item",{},"data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data,4});
    leads.symbols.back().lead = 4;
    leads.required_features[symbol_lead_feature] = 1;
    save_project_new(leads,root/"leads");
    const auto both = file_text(root/"leads"/"project.toml");
    need(both.find(symbol_lead_marker) != std::string::npos && both.find(absolute_module_marker) != std::string::npos,
         "A project with leads and a defining module lost a key");
    const auto lead_snapshot = load_project_snapshot(root/"leads");
    const auto& lead_symbols = lead_snapshot.project().symbols;
    need(std::ranges::find(lead_symbols,std::string("item"),&ProjectSymbol::id)->lead == 4
         && std::ranges::find(lead_symbols,std::string("fixed"),&ProjectSymbol::id)->absolute_module_id == "exsup",
         "A project with leads and a defining module did not load both");
    ProjectEditor lead_editor(lead_snapshot);
    lead_editor.apply("Clear the defining module",[](Project& p) {
        for (auto& symbol : p.symbols) symbol.absolute_module_id.clear();
    });
    commit_project_changes(lead_snapshot,lead_editor.prepare_save("Clear the defining module"));
    const auto cleared = load_project_snapshot(root/"leads");
    need(file_text(root/"leads"/"project.toml").find(absolute_module_marker) == std::string::npos && module_headers(root/"leads") == 0
         && std::ranges::find(cleared.project().symbols,std::string("item"),&ProjectSymbol::id)->lead == 4,
         "Clearing the defining module in a project with leads lost the lead or left the module");
}
// A symbol file that grows past its size limit splits, and its rows move to new files. Compact operation journals
// store the changed IDs of earlier receipts, so the calculation stays the same: a new or removed file lists every
// record in it, the ones that only moved too.
void split_partition_changes(const fs::path& root) {
    auto f = defining_fixture();
    for (int n = 0; n < 4; ++n) {
        ProjectSymbol fill{"fill-" + std::to_string(n),"_fill_" + std::to_string(n),{},{},{},SymbolBinding::External,SymbolKind::Data};
        fill.absolute_value = 0;
        f.project.symbols.insert(f.project.symbols.begin(),std::move(fill));
    }
    save_project_new(f.project,root/"split");
    const auto saved = load_project_snapshot(root/"split");
    std::set<StableId> expected{"fixed"};
    ProjectEditor editor(saved);
    editor.apply("Add many absolute symbols",[&](Project& p) {
        for (int n = 0; n < 4000; ++n) {
            ProjectSymbol bulk{"bulk-" + std::to_string(n),"_bulk_" + std::to_string(n) + std::string(160,'x'),{},{},{},
                               SymbolBinding::External,SymbolKind::Data};
            bulk.absolute_value = static_cast<std::uint32_t>(n);
            expected.insert(bulk.id);
            p.symbols.push_back(std::move(bulk));
        }
        for (auto& symbol : p.symbols) if (symbol.id == "fixed") symbol.absolute_module_id = "exsup";
    });
    const auto changes = editor.prepare_save("Add many absolute symbols");
    need(std::ranges::any_of(changes.files(),[](const ProjectFileChange& file) {
             return file.path.starts_with("symbols/") && (!file.before || !file.after);
         }),"The symbol file did not split");
    std::set<StableId> moved;
    for (const auto& file : changes.files()) {
        if (!file.path.starts_with("symbols/") || file.before.has_value() == file.after.has_value()) continue;
        const auto rows = parse_csv(file.after ? *file.after : *file.before);
        for (std::size_t n = 1; n < rows.size(); ++n) moved.insert(rows[n][0]);
    }
    need(std::ranges::any_of(moved,[](const StableId& id) { return id.starts_with("fill-"); }),"No unchanged symbol moved to a new file");
    // project.toml gains the key of defining modules, so the project itself has changed too.
    expected.insert(saved.project().id);
    expected.insert(moved.begin(),moved.end());
    const auto entities = changes.entities();
    need(std::set<StableId>(entities.begin(),entities.end()) == expected,
         "A split did not list exactly the edited symbols and the records of each new or removed file");
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--refresh-only") {
            fs::create_directories(argv[2]); resolution_refresh(argv[2]); return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--check-package") { (void)d::load_package(argv[2]); return 0; }
        if (argc == 5 && std::string_view(argv[1]) == "--historical") { historical(argv[2],argv[3],argv[4]); return 0; }
        // The workflow script passes a root and reads what the cases leave there.
        if (argc == 2 && argv[1][0] != '-') {
            const fs::path root = argv[1];
            discovery(); arithmetic(); workflow(root); folded(root); resolution_refresh(root); defining_module_package(root/"defining");
            absolute_only_module(root/"absolute-only"); fold_clash_export(root/"clash");
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"discovery", discovery},
        {"arithmetic", arithmetic},
        {"workflow", [] { ::diffzilla::test::TempDir root; workflow(root.path()); }},
        {"folded", [] { ::diffzilla::test::TempDir root; folded(root.path()); }},
        {"resolution_refresh", [] { ::diffzilla::test::TempDir root; resolution_refresh(root.path()); }},
        {"defining_module_validation", defining_module_validation},
        {"defining_module_checks", defining_module_checks},
        {"defining_module_export", defining_module_export},
        {"defining_module_package", [] { ::diffzilla::test::TempDir root; defining_module_package(root.path()); }},
        {"defining_module_format", [] { ::diffzilla::test::TempDir root; defining_module_format(root.path()); }},
        {"split_partition_changes", [] { ::diffzilla::test::TempDir root; split_partition_changes(root.path()); }},
        {"absolute_only_module", [] { ::diffzilla::test::TempDir root; absolute_only_module(root.path()); }},
        {"fold_clash_export", [] { ::diffzilla::test::TempDir root; fold_clash_export(root.path()); }},
        {"fold_clash_work", [] { ::diffzilla::test::TempDir root; fold_clash_work(root.path()); }},
        {"release_receipt_identities", [] { ::diffzilla::test::TempDir root; release_receipt_identities(root.path()); }},
    });
}
