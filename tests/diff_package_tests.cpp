#include "diff_emission_fixture.hpp"
#include "../src/diff_project.hpp"
#include "../src/diff_image_mode.hpp"
#include "diffzilla/coff.hpp"
#include "../src/portable_path.hpp"
#include "diffzilla/diff_package.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"
#include "../src/data_view.hpp"
#include "../src/revision_editor.hpp"
#include "../src/project_read_access.hpp"
#include "diff_data_view_fixture.hpp"
#include "../src/switch_storage_v2.hpp"
#include "../src/switch_storage_budget.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::require;
template<class F> void refuses(F action, std::string_view expected = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try { action(); } catch (const ValidationError& error) {
        if (!expected.empty() && std::string_view(error.what()).find(expected) == std::string_view::npos)
            throw std::runtime_error("Unexpected refusal: " + std::string(error.what()));
        refused = true;
    }
    require(refused, "Malformed package/capability was accepted");
}
void live_storage_matches_package(const fs::path& path,const ProjectSnapshot& snapshot,const PeImage& image,
    const d::Package& packet,const d::PackageSymbol& symbol) {
    const auto model=load_project_read_view(path);
    const auto flat=ProjectReadView::retain(ProjectRevision(snapshot));
    detail::RevisionEditor editor(snapshot);
    require(editor.update_diff_configuration("Set envelope comparison options",parse_diff_configuration({
        {"diff.toml","schema_version=1\n[criteria]\nname=false\n"}})) && editor.undo() && editor.redo(),
        "Envelope settings history failed");
    const auto original=load_project(path);
    const auto native=function_switch_storage(original,&image);
    const auto found=std::ranges::find(native,std::string("function"),&FunctionSwitchStorage::function_id);
    require(found!=native.end(),"Missing native envelope oracle");
    const auto expected=packet.input(symbol);
    const auto base=packet.read_base(symbol,packet.object("module"),symbol.object_index);
    auto wrong_bytes=std::vector<std::byte>(image.bytes().begin(),image.bytes().end());wrong_bytes.back()^=std::byte{1};
    const auto wrong_image=parse_pe(std::move(wrong_bytes));
    for(const auto* view:{&model,&flat,&editor.draft()}) {
        const auto layout=detail::function_storage_layout(*view,image,"function");
        require(layout && layout->dependency_digest==found->dependency_digest && layout->storage_end==found->storage_end
            && layout->executable_size==found->executable_size
            && layout->comparison_only==found->comparison_only && layout->unresolved_calls==found->unresolved_calls
            && layout->version==found->version,"Retained envelope differs from native image proof");
        if(layout->version!=1 || layout->comparison_only)require(layout->internal_symbol_ids==found->internal_symbol_ids
            && layout->ranges.size()==found->ranges.size(),"Retained native range identity changed");
        else require(layout->internal_symbol_ids.size()==found->tables.size() && !layout->ranges.empty()
            && layout->ranges.front().kind==FunctionStorageRangeKind::Executable
            && layout->ranges.front().size==found->executable_size,"Legacy checked range roles were not retained");
        Listing listing(*view,&image);
        const auto live=d::project_symbol_input(*view,image,listing,"function","module");
        require(live.bytes==expected.bytes && live.size==expected.size && live.address==expected.address
            && live.references.size()==expected.references.size() && live.storage_ranges.size()==expected.storage_ranges.size()
            && live.diagnostics.empty() && !live.annotations.empty(),"Live envelope differs from exported package");
        for(std::size_t i=0;i<live.storage_ranges.size();++i) {
            const auto& a=live.storage_ranges[i];const auto& b=expected.storage_ranges[i];
            require(a.offset==b.offset && a.size==b.size && a.kind==b.kind,"Live storage range role/geometry differs");
        }
        for(std::size_t i=0;i<live.references.size();++i) {
            const auto& a=live.references[i];const auto& b=expected.references[i];
            require(a.offset==b.offset && a.type==b.type && a.addend==b.addend && a.target_name==b.target_name
                && a.native_id==b.native_id && a.native_target==b.native_target && a.target_address==b.target_address
                && a.target_storage==b.target_storage && a.state==b.state,"Live envelope relocation intent differs from export");
        }
        for(const auto& id:layout->internal_symbol_ids) {
            const auto symbols=view->symbols();
            const auto at=std::ranges::find(symbols,id,&ProjectSymbol::id);
            require(at!=symbols.end() && at->rva && at->size,"Missing declared member identity");
            const auto parent=detail::function_storage_member_layout(*view,image,id);
            require(parent && parent->function_id==layout->function_id,"Member lost its exact verified parent");
            const auto nested=d::project_symbol_input(*view,image,listing,id,"module");
            const auto offset=at->rva->value-layout->start.value;
            require(nested.native_symbol==id && nested.name==at->name && nested.size==*at->size
                && nested.address==expected.address+offset && nested.extent_source==d::ExtentSource::Mapping
                && nested.diagnostics.empty() && !nested.annotations.empty(),"Member selection changed identity or declared bounds");
            d::SymbolInput oracle;oracle.name=at->name;oracle.storage=expected.storage;oracle.address=expected.address+offset;
            oracle.size=*at->size;oracle.extent_source=d::ExtentSource::PackageMetadata;
            oracle.bytes.assign(expected.bytes.begin()+offset,expected.bytes.begin()+offset+oracle.size);
            for(const auto& range:expected.storage_ranges) {
                const auto first=std::max<std::uint64_t>(offset,range.offset);
                const auto last=std::min(offset+oracle.size,std::uint64_t(range.offset)+range.size);
                if(first<last)oracle.storage_ranges.push_back({static_cast<std::uint32_t>(first-offset),
                    static_cast<std::uint32_t>(last-first),range.kind});
            }
            for(auto field:expected.references)if(field.offset>=offset && field.offset+4<=offset+oracle.size) {
                field.offset-=offset;oracle.references.push_back(std::move(field));
            }
            require(nested.bytes==oracle.bytes && nested.references.size()==oracle.references.size(),"Member bytes/fields differ from package scope");
            for(std::size_t i=0;i<nested.references.size();++i) {
                const auto& a=nested.references[i];const auto& b=oracle.references[i];
                require(a.offset==b.offset && a.addend==b.addend && a.target_name==b.target_name && a.native_id==b.native_id
                    && a.native_target==b.native_target && a.target_address==b.target_address && a.target_storage==b.target_storage,
                    "Member reference expression differs from exported parent");
            }
            const auto comparison=d::compare(nested,oracle);
            require(comparison.complete && comparison.extent_confirmed && comparison.strict_percent==100,
                "Member typed scope differs from authenticated package ranges");
            require(comparison.data_statistics && comparison.data_statistics->fully_matched()
                && comparison.data_statistics->target_bytes==nested.size
                && comparison.data_statistics->value_bytes+comparison.data_statistics->relocation_bytes==nested.size,
                "Declared code-storage data member lacks positional data statistics");
        }
        require(!detail::function_storage_member_layout(*view,image,"case-label"),"A coincident code label became a data owner");
        require(!detail::function_storage_member_layout(*view,image,"function")
            && !detail::function_storage_member_layout(*view,image,"removed-id"),"Member lookup inferred ownership without a declared ID");
        const auto result=d::compare(live,base);
        require(result.complete && result.extent_confirmed && result.strict_percent==100,"Live typed envelope does not match its export");
        require(!result.data_statistics,"Mixed function/storage envelope received data-symbol statistics");
        if(layout->comparison_only)require(std::ranges::any_of(result.annotations,[](const auto& note){return note.message.find("unproved")!=std::string::npos;}),
            "Live comparison envelope certified unproved runtime behavior");
        require(view->work_stats().legacy_materializations==0,"Live envelope flattened the retained project");
        refuses([&]{(void)detail::function_storage_layout(*view,wrong_image,"function");},"original image identity differs");
        require(!detail::function_storage_layout(*view,image,"removed-id"),"Envelope lookup fell back from a removed ID");

        // Report-scoped reads agree with the direct reads, with the members read
        // before and after their owner, and replay a refusal.
        const auto same=[](const std::optional<FunctionSwitchStorage>& a,const std::optional<FunctionSwitchStorage>& b) {
            return a.has_value()==b.has_value() && (!a || (a->function_id==b->function_id
                && a->dependency_digest==b->dependency_digest && a->storage_end==b->storage_end
                && a->internal_symbol_ids==b->internal_symbol_ids && a->ranges.size()==b->ranges.size()));
        };
        for(const bool owner_first:{true,false}) {
            detail::FunctionStorageReads reads(*view,image);
            if(owner_first)require(same(reads.owner("function"),layout),"Report storage read changed the owner layout");
            for(const auto& id:layout->internal_symbol_ids)for(int repeat=0;repeat<2;++repeat)
                require(same(reads.member(id),detail::function_storage_member_layout(*view,image,id)),
                    "Report storage read changed a member's parent");
            require(same(reads.owner("function"),layout) && !reads.owner("removed-id") && !reads.owner("case-label")
                && !reads.member("case-label") && !reads.member("function") && !reads.member("removed-id"),
                "Report storage reads inferred an owner or member");
            Listing member_listing(*view,&image);
            for(const auto& id:layout->internal_symbol_ids) {
                const auto direct=d::project_symbol_input(*view,image,member_listing,id,"module");
                const auto read=d::project_symbol_input(*view,image,member_listing,id,"module",nullptr,false,{},{},nullptr,
                    nullptr,nullptr,nullptr,&reads);
                require(read.bytes==direct.bytes && read.size==direct.size && read.storage_ranges.size()==direct.storage_ranges.size()
                    && read.annotations==direct.annotations,"Report storage reads changed a member capture");
            }
        }
        detail::FunctionStorageReads wrong(*view,wrong_image);
        for(int repeat=0;repeat<2;++repeat)
            refuses([&]{(void)wrong.owner("function");},"original image identity differs");
    }
    require(editor.work().materializations==0,"Envelope settings history materialized the project");
    refuses([&]{(void)detail::function_storage_layout(detail::ProjectReadAccess::borrow(original),image,"function");},"Storage features require a validated mapping");
    std::stop_source stop;NativeTaskControl control;control.stop_token=stop.get_token();
    control.progress=[&](const auto& progress){if(progress.phase=="native index ID comparison")stop.request_stop();};
    bool cancelled=false;
    try{(void)detail::function_storage_layout(model,image,"function",&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"Retained envelope ignored cancellation during proof indexing");
}

std::string read(const fs::path& path)
{
    std::ifstream stream(detail::physical_path(path), std::ios::binary);
    require(bool(stream), "Cannot read fixture file"); return {(std::istreambuf_iterator<char>(stream)), {}};
}
void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream stream(detail::physical_path(path), std::ios::binary);
    stream.exceptions(std::ios::badbit | std::ios::failbit); stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}
void reframe(const fs::path& root)
{
    std::map<std::string, std::string> files;
    for (const auto& entry : fs::recursive_directory_iterator(detail::physical_path(root))) if (entry.is_regular_file())
        files.emplace(entry.path().lexically_relative(detail::physical_path(root)).generic_string(), read(entry.path()));
    auto& manifest = files.at("export.toml"); const auto tail = manifest.rfind("export_id = ");
    require(tail != manifest.npos, "Fixture manifest has no export ID"); manifest.erase(tail);
    std::string framed;
    const auto length = [&](std::uint64_t n) { for (unsigned i = 0; i < 8; ++i) framed += static_cast<char>(n >> (8 * i)); };
    for (const auto& [name, bytes] : files) { length(name.size()); framed += name; length(bytes.size()); framed += bytes; }
    write(root / "export.toml", manifest + "export_id = \"" + sha256(framed) + "\"\n");
}
template<class F> void csv(const fs::path& path, F change)
{
    auto rows = parse_csv(read(path)); const auto header = rows.front(); rows.erase(rows.begin());
    change(rows); write(path, write_csv(header, rows));
}
void data_view_cases(const fs::path& root);
void tests(const fs::path& root)
{
    testing::DiffRoutingFixture fixture(root);
    const auto package = d::load_package(fixture.package);
    require(package.identity().revision == 2 && !package.identity().weak_externals && !package.identity().replicated_definitions
        && !package.identity().post_link_patches && package.units().size() == 2, "Package identity/revision lost");
    const auto model = load_project_read_view(fixture.root); const auto image = load_pe(fixture.image_path); Listing listing(model, &image);
    d::CompareOptions options; options.criteria.relax_externals = false;
    std::size_t definitions = 0;
    for (const auto& symbol : package.symbols()) {
        if (!package.object(symbol.unit).symbols()[symbol.object_index].section) continue;
        ++definitions;
        const auto target = package.input(symbol);
        const auto live = d::project_symbol_input(model, image, listing, symbol.emission.empty() ? symbol.canonical_symbol : symbol.emission);
        require(target.bytes == live.bytes && target.size == live.size && target.address == live.address && target.storage == live.storage,
            "Package capture changed original bytes/coordinates/extent");
        require(target.native_symbol == live.native_symbol && target.native_owner == live.native_owner
            && target.native_member == live.native_member && target.native_emission == live.native_emission && target.native_unit == live.native_unit,
            "Package occurrence borrowed a different mapping identity");
        require(target.references.size() == live.references.size(), "Package reference count differs from live mapping");
        for (std::size_t i = 0; i < target.references.size(); ++i) {
            const auto& a = target.references[i]; const auto& b = live.references[i];
            require(a.offset == b.offset && a.type == b.type && a.addend == b.addend && a.target_name == b.target_name
                && a.native_id == b.native_id && a.native_target == b.native_target && a.target_address == b.target_address
                && a.target_storage == b.target_storage, "Package reference expression/provenance differs from live mapping");
        }
        auto base = d::read_symbol(package.object(symbol.unit), symbol.object_index);
        package.resolve_references(base, symbol.unit);
        const auto compared = d::compare(target, base, options);
        require(compared.complete && compared.strict_percent == 100, "Package comparison disagrees with transported object");
        require(package.select(symbol.unit, symbol.id, true).id == symbol.id, "Exact package selection lost identity");
    }
    require(definitions == 10 && model.work_stats().legacy_materializations == 0, "Missing definitions or retained-model flattening");
    auto copied = package; auto rvalue_copy = std::move(copied);
    require(copied.identity().export_id == rvalue_copy.identity().export_id, "Package handle lost immutable shared state");
    const auto& selected = package.select("unit-b", "caller-b-copy");
    refuses([&] { (void)package.input(d::PackageSymbol(selected)); });
    refuses([&] { (void)package.input(package.select("unit-a", "logical:target-b")); });
    refuses([&] { (void)package.select("unit-b", "missing", true); });
    refuses([&] { (void)package.object("missing"); });
    const auto& object = package.object("unit-b");
    refuses([&] { (void)d::read_symbol(object, selected.object_index, nullptr, d::SymbolExtent{UINT64_MAX,d::ExtentSource::PackageMetadata}); });

    std::size_t cases = 0;
    const auto corrupt = [&](auto change) {
        const auto destination = root / ("corrupt-" + std::to_string(++cases));
        fs::copy(fixture.package, destination, fs::copy_options::recursive); change(destination); reframe(destination);
        refuses([&] { (void)d::load_package(destination); });
    };
    corrupt([&](const auto& p) { csv(p / "object-symbols.csv", [](auto& rows) { rows.front()[2] = "1"; }); });
    corrupt([&](const auto& p) {
        // Preserve the row count while hiding one real primary behind a second
        // join to an unrelated undefined declaration. Hashes alone allow this.
        csv(p / "object-symbols.csv", [](auto& rows) {
            const auto from = *std::ranges::find_if(rows,[](const auto& r) { return r[3] == "unit-a" && r[6] == "logical:target-b"; });
            auto& to = *std::ranges::find_if(rows,[](const auto& r) { return r[3] == "unit-a" && r[6] == "incoming"; });
            to = from; to[6] = "incoming";
        });
        csv(p / "symbols.csv", [](auto& rows) {
            const auto from = *std::ranges::find_if(rows,[](const auto& r) { return r[0] == "unit-a" && r[1] == "logical:target-b"; });
            auto& to = *std::ranges::find_if(rows,[](const auto& r) { return r[0] == "unit-a" && r[1] == "incoming"; });
            to = from; to[1] = "incoming";
        });
    });
    corrupt([&](const auto& p) { csv(p / "symbols.csv", [](auto& rows) { rows.front()[18] = "999"; }); });
    corrupt([&](const auto& p) { csv(p / "symbols.csv", [](auto& rows) {
        const auto at = std::ranges::find_if(rows, [](const auto& row) { return row[4] == "function" && row[18] != "0"; }); (*at)[8] = "5";
    }); });
    corrupt([&](const auto& p) { csv(p / "symbols.csv", [](auto& rows) { rows.front()[8] = "0"; }); });
    corrupt([&](const auto& p) { csv(p / "relocations.csv", [](auto& rows) { rows.front()[8] = "123"; }); });
    corrupt([&](const auto& p) { csv(p / "relocations.csv", [](auto& rows) { rows.front()[10] = "0x100"; }); });
    corrupt([&](const auto& p) { csv(p / "contributions.csv", [](auto& rows) { rows.front()[6] = "data"; }); });
    corrupt([&](const auto& p) { csv(p / "selected-emissions.csv", [](auto& rows) { rows.front()[1] = "wrong-member"; }); });
    corrupt([&](const auto& p) { csv(p / "units.csv", [](auto& rows) { rows.front()[3] = "../escape.obj"; }); });
    corrupt([&](const auto& p) { auto text = read(p / "export.toml"); const auto at = text.find("revision = 2\n");
        require(at != text.npos, "Missing revision control"); text.replace(at,12,"revision = 4294967299"); write(p / "export.toml",text); });
    corrupt([&](const auto& p) { auto text = read(p / "export.toml"); text.insert(0,"command = 'never execute'\n"); write(p / "export.toml",text); });
    corrupt([&](const auto& p) { fs::copy_file(p / "objects/unit.obj",p / "objects/unused.obj"); });
    corrupt([&](const auto& p) { const auto rows = parse_csv(read(p / "symbols.csv")); write(p / "symbols-2.csv",write_csv(rows.front(),{})); });
    corrupt([&](const auto& p) {
        auto bytes = read(p / "symbols.csv"); const auto at = bytes.find("decl:");
        require(at != bytes.npos, "Missing raw UTF-8 corruption control"); bytes[at] = static_cast<char>(0xff); write(p / "symbols.csv",bytes);
    });
    corrupt([&](const auto& p) { csv(p / "units.csv", [](auto& rows) { rows.front()[3] = "objects/CON.obj"; }); });
    corrupt([&](const auto& p) { csv(p / "units.csv", [](auto& rows) { rows.front()[5] = "1"; }); });
    // The writer emits no metadata section, so an object with one (here its first section marked for removal by the
    // linker) is refused even when every hash is consistent.
    {
        const auto destination = root / "metadata-section";
        fs::copy(fixture.package, destination, fs::copy_options::recursive);
        auto rows = parse_csv(read(destination / "units.csv")); const auto header = rows.front(); rows.erase(rows.begin());
        auto& unit = rows.front(); const auto object_file = destination / unit[3];
        auto bytes = read(object_file);
        require(bytes.size() >= 60 && bytes[16] == 0 && bytes[17] == 0, "Package object has an unexpected optional header");
        bytes[20 + 37] = static_cast<char>(static_cast<unsigned char>(bytes[20 + 37]) | 0x08); // IMAGE_SCN_LNK_REMOVE
        write(object_file, bytes); unit[4] = sha256(bytes); write(destination / "units.csv", write_csv(header, rows));
        reframe(destination);
        refuses([&] { (void)d::load_package(destination); }, "object contains a metadata section");
    }
    // A file over the limit is named, with its size and the limit it broke.
    {
        const auto destination = root / "oversized-table";
        fs::copy(fixture.package, destination, fs::copy_options::recursive);
        write(destination / "symbols-1.csv", std::string(512 * 1024 + 1, 'x')); reframe(destination);
        refuses([&] { (void)d::load_package(destination); },
            "symbols-1.csv is 524289 bytes; other package files may be at most 512 KiB.");
    }
    // A build folder is not a package. It says so before it looks at any file, even a large one.
    // The message names the folder and states only the fact, so the command line prints no window steps.
    {
        const auto build = root / "build-folder";
        fs::create_directories(build / "sub");
        write(build / "large.obj", std::string(512 * 1024 + 1, 'x'));
        write(build / "sub" / "small.obj", "x");
        const auto shown = fs::absolute(build).lexically_normal().u8string();
        const auto expected = std::string(reinterpret_cast<const char*>(shown.data()), shown.size())
            + " is not an export package: it has no export.toml.";
        bool exact = false;
        try { (void)d::load_package(build); } catch (const ValidationError& error) { exact = error.what() == expected; }
        require(exact, "A build folder is not refused with its name and the fact only");
        // A manifest in another case, or a folder by that name, is not a manifest either.
        write(build / "Export.toml", "x");
        refuses([&] { (void)d::load_package(build); }, "build-folder is not an export package: it has no export.toml.");
        fs::remove(build / "Export.toml");
        fs::create_directory(build / "export.toml");
        refuses([&] { (void)d::load_package(build); }, "build-folder is not an export package: it has no export.toml.");
    }

    // The manifest opens with its format and revision. Packages written before that carry version
    // numbers instead and are refused with advice to export again; nothing converts them.
    const std::string head = "format = \"diffzilla-package\"\nrevision = 2\n";
    require(read(fixture.package / "export.toml").starts_with(head), "Manifest does not open with its format and revision");
    std::size_t manifest_cases = 0;
    const auto manifest_case = [&](auto change, std::string_view expected) {
        const auto destination = root / ("manifest-" + std::to_string(++manifest_cases));
        fs::copy(fixture.package, destination, fs::copy_options::recursive);
        auto text = read(destination / "export.toml"); change(destination, text); write(destination / "export.toml", text);
        reframe(destination);
        refuses([&] { (void)d::load_package(destination); }, expected);
    };
    manifest_case([&](const auto&, auto& text) {
        text.replace(0, head.size(), "schema_version = 3\nmapping_identity_version = 2\ncoff_writer_version = 8\n");
        text.replace(text.find("image_format = "), 15, "format = ");
    }, "Package from an older version: export it again with this one");
    manifest_case([&](const auto&, auto& text) { text.insert(head.size(), "coff_writer_version = 8\n"); },
        "Package from an older version: export it again with this one");
    manifest_case([&](const auto&, auto& text) { text.replace(text.find("revision = 2\n"), 12, "revision = 3"); },
        "package revision 3 needs a newer diffzilla");
    manifest_case([&](const auto&, auto& text) { text.replace(text.find("revision = 2\n"), 12, "revision = 1"); },
        "Package from an older version: export it again with this one");
    manifest_case([&](const auto&, auto& text) { text.replace(text.find("diffzilla-package"), 17, "diffzilla-project"); },
        "not a diffzilla package");
    manifest_case([&](const auto&, auto& text) { text.erase(0, head.size()); text.insert(text.find("export_id = "), head); },
        "format and revision must be the first two manifest lines");
    manifest_case([&](const auto&, auto& text) { text.replace(0, head.size(), "revision = 2\nformat = \"diffzilla-package\"\n"); },
        "format and revision must be the first two manifest lines");
    manifest_case([&](const auto&, auto& text) { text.insert(head.size(), "absolute_reference_version = 1\n"); },
        "unsupported manifest feature/key");
    manifest_case([&](const auto&, auto& text) { text.insert(text.find("export_id = "), "grouped_section_names = false\n"); },
        "grouped_section_names must be true");
    // The manifest and the tables it describes must agree, and optional tables come as complete sets.
    manifest_case([&](const auto&, auto& text) { text.insert(text.find("\nexported = ") + 12, "1"); }, "manifest unit totals disagree");
    manifest_case([&](const auto&, auto& text) { text.insert(text.find("export_id = "), "objdiff_mode = \"diff\"\nobjdiff_options = []\n"); },
        "unsupported manifest feature/key");
    manifest_case([&](const auto& p, auto&) {
        write(p / "weak-reference-projections-v1.csv", "unit,projection,relocation,reference,declaration,context,source,addend,provenance\n");
    }, "weak provenance tables are incomplete");
    manifest_case([&](const auto& p, auto&) {
        write(p / "function-storage-v2.csv",
            "unit,evidence,function,role,symbol,rva,size,executable_size,owner_size,comparison_size,dependency_digest\n");
    }, "annotation table is present but empty");

    for (const auto kind : {0,1,2,3,4}) {
        d::PackageLimits limits;
        if (kind == 0) limits.files = 1;
        if (kind == 1) limits.units = 1;
        if (kind == 2) limits.rows = 1;
        if (kind == 3) limits.input_bytes = 64;
        if (kind == 4) limits.retained_bytes = 128;
        refuses([&] { (void)d::load_package(fixture.package,limits); });
    }
    std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled{stop.get_token()};
    bool refused = false; try { (void)d::load_package(fixture.package,{},&cancelled); } catch (const TaskCancelled&) { refused = true; }
    require(refused, "Package capture ignored cancellation");
    const auto frozen_root = root / "frozen"; fs::copy(fixture.package,frozen_root,fs::copy_options::recursive);
    NativeTaskControl capture;
    capture.progress = [&](const NativeTaskProgress& p) { if (p.phase == "diff-package-parse") write(frozen_root / "objects/unit.obj","changed after capture"); };
    const auto frozen = d::load_package(frozen_root,{},&capture);
    require(frozen.identity().export_id == package.identity().export_id && frozen.input(frozen.select("unit-a","incoming")).bytes
        == package.input(package.select("unit-a","incoming")).bytes, "Package capture reread mutable files after sealing");
    refuses([&] { (void)d::load_package(frozen_root); });
    const auto deep = root / fs::path(u8"\u96ea") / std::string(100,'a') / std::string(100,'b');
    fs::create_directories(detail::physical_path(deep));
    fs::copy(detail::physical_path(fixture.package),detail::physical_path(deep / "packet"),fs::copy_options::recursive);
    require(d::load_package(deep / "packet").identity().export_id == package.identity().export_id, "Deep Unicode path changed package identity");

    const auto partial_dir = root / "partial"; fs::create_directory(partial_dir); testing::DiffFixture simple(partial_dir);
    auto project = simple.project;
    project.modules.push_back({"blocked","Blocked","blocked.obj","modules/blocked.toml"});
    project.modules.push_back({"empty","Empty","empty.obj","modules/empty.toml"});
    const auto section = std::ranges::find_if(project.sections,[](const auto& s) { return s.start.value == 0x2000; })->id;
    project.contributions.push_back({"bad-data","blocked",section,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
    project.references.push_back({"undecided","bad-data",Rva{0x2000},RelocationKind::Dir32,"entry",0,{},ReferenceState::Unresolved});
    save_project_new(project,partial_dir / "partial-project");
    const auto summary = export_project(load_project_snapshot(partial_dir / "partial-project"),load_pe(simple.image_path),partial_dir / "partial-package");
    require(summary.exported == 1 && summary.blocked == 1 && summary.empty == 1, "Invalid partial-package control");
    const auto partial = d::load_package(partial_dir / "partial-package");
    require(partial.units().size() == 3 && partial.input(partial.select("unit","entry")).bytes.size() == 6, "Partial package lost exported unit");
    require(!partial.diagnostics().empty() && std::ranges::any_of(partial.units(),[](const auto& u) { return u.id == "blocked" && u.errors; }),
        "Partial package lost blocked-unit causes");
    refuses([&] { (void)partial.object("blocked"); }); refuses([&] { (void)partial.object("empty"); });
    auto raw_image = read(simple.image_path); std::fill_n(raw_image.begin() + 0x800,16,'\0');
    const auto image_bytes = std::as_bytes(std::span(raw_image.data(),raw_image.size()));
    const auto bss_image = parse_pe(std::vector<std::byte>(image_bytes.begin(),image_bytes.end()));
    write(root / "bss.exe",raw_image);
    auto bss_project = create_project(bss_image,"Synthetic package BSS","bss.exe");
    const auto data_section = std::ranges::find_if(bss_project.sections,[](const auto& s) { return s.start.value == 0x3000; })->id;
    bss_project.modules = {{"unit","Unit","unit.obj","modules/unit.toml"}};
    bss_project.contributions = {{"reserve","unit",data_section,Rva{0x3000},16,SectionKind::Bss,4}};
    bss_project.symbols = {{"reserved","_Reserved",{},"reserve",Rva{0x3000},SymbolBinding::External,SymbolKind::Data,16}};
    save_project_new(bss_project,root / "bss-project");
    (void)export_module(load_project_snapshot(root / "bss-project"),bss_image,"unit",root / "bss-package");
    const auto bss = d::load_package(root / "bss-package"); const auto reserved = bss.input(bss.select("unit","reserved"));
    require(reserved.storage == d::Storage::Bss && reserved.size == 16 && reserved.bytes.empty()
        && reserved.extent_source == d::ExtentSource::PackageMetadata, "Package BSS lost declared geometry or synthesized bytes");
    const auto storage_image = parse_pe(testing::lifecycle_switch_bytes());
    write(root / "storage.exe",std::string_view(reinterpret_cast<const char*>(storage_image.bytes().data()),storage_image.bytes().size()));
    save_project_new(testing::lifecycle_switch_project(storage_image),root / "storage-project");
    const auto storage_before = load_project_snapshot(root / "storage-project"); ProjectEditor storage_editor(storage_before);
    const auto proof = prepare_function_switch_storage_v2(storage_editor.draft(),storage_image,"function",
        testing::lifecycle_switch_detail(storage_image));
    (void)apply_operations(storage_editor,testing::lifecycle_switch_adoption(proof),"Adopt package envelope",std::nullopt,&storage_image);
    const auto adopted = commit_project_changes(storage_before,storage_editor.prepare_save("Save package envelope"));
    (void)export_project(adopted.snapshot,storage_image,root / "storage-package");
    const auto storage_package = d::load_package(root / "storage-package");
    const auto& storage_symbol = storage_package.select("module","function");
    const auto storage = storage_package.input(storage_symbol);
    const auto storage_base = storage_package.read_base(storage_symbol,storage_package.object("module"),storage_symbol.object_index);
    const auto storage_result = d::compare(storage,storage_base);
    // A valid structural revision is insufficient to certify original machine bytes.
    // Rehash metadata for a changed image, then require the same strict grammar
    // refusal as export. Broader no-effect instructions do not widen strict proof.
    auto forged_project=load_project(root / "storage-project");
    auto forged_bytes=std::vector<std::byte>(storage_image.bytes().begin(),storage_image.bytes().end());
    forged_bytes[0x222]=std::byte{0x8b};forged_bytes[0x223]=std::byte{0xc0};
    const auto forged_image=parse_pe(std::move(forged_bytes));forged_project.image.sha256=forged_image.sha256();
    for(auto& doc:forged_project.extra_tables)for(auto& row:doc.rows)if(row.size()==6 && row[1]=="function-owned-switch-storage-v2") {
        auto descriptor=nlohmann::json::parse(row[5]);descriptor["image_sha256"]=forged_image.sha256();descriptor["dependency_digest"]="";
        detail::SwitchProofBudget ledger;
        descriptor["dependency_digest"]=detail::switch_dependency_probe(forged_project,"function",descriptor.dump(),ledger,true).digest;
        row[5]=descriptor.dump();
    }
    save_project_new(forged_project,root / "forged-storage-project");
    const auto forged_model=load_project_read_view(root / "forged-storage-project");Listing forged_listing(forged_model,&forged_image);
    refuses([&]{(void)function_switch_storage(forged_project,&forged_image);},"exact padding within the limit");
    refuses([&]{(void)detail::function_storage_layout(forged_model,forged_image,"function");},"exact padding within the limit");
    refuses([&]{(void)detail::function_storage_member_layout(forged_model,forged_image,"table");},"exact padding within the limit");
    refuses([&]{(void)d::project_symbol_input(forged_model,forged_image,forged_listing,"function","module");},"exact padding within the limit");

    live_storage_matches_package(root / "storage-project",adopted.snapshot,storage_image,storage_package,storage_symbol);
    require(storage.size == 44 && storage.bytes == storage_image.read(Rva{0x1000},44) && storage.references.size() == 3
        && storage.storage_ranges.size() == 2 && storage.diagnostics.empty() && !storage.annotations.empty()
        && storage_result.complete && storage_result.extent_confirmed && storage_result.strict_percent == 100,
        "Package storage envelope lost typed bytes, origins or comparison extent");
    require(std::ranges::count_if(storage_result.rows,[](const auto& row) { return row.target->kind == d::Line::Kind::Data; }) == 2
        && std::ranges::count_if(storage_result.rows,[](const auto& row) { return row.target->kind == d::Line::Kind::Padding; }) == 2,
        "Package storage was decoded as instructions");
    d::CompareOptions address_only; address_only.criteria.name = false; address_only.criteria.mapped_address = true;
    require(d::compare(storage,storage_base,address_only).strict_percent == 100,
        "Exact captured object lost its mapped original section identity");
    auto other_raw = read(root / "storage-package/objects/module.obj"); other_raw[4] = static_cast<char>(other_raw[4] ^ 1);
    const auto other_object = d::parse_coff(std::as_bytes(std::span(other_raw.data(),other_raw.size())));
    const auto unknown_base = storage_package.read_base(storage_symbol,other_object,storage_symbol.object_index);
    require(unknown_base.storage_ranges.size()==2 && unknown_base.extent_source==d::ExtentSource::CoffControlFlow
        && d::compare(storage,unknown_base).complete
        && std::ranges::any_of(unknown_base.annotations,[](const auto& note){return note.find("COFF-derived")!=note.npos;}),
        "Different rebuilt artifact did not derive its own layout evidence");
    refuses([&] { (void)storage_package.read_base(d::PackageSymbol(storage_symbol),storage_package.object("module"),storage_symbol.object_index); });
    refuses([&] { (void)storage_package.read_base(storage_symbol,storage_package.object("module"),SIZE_MAX); });
    std::size_t storage_cases = 0;
    const auto corrupt_storage = [&](auto change, std::string_view expected = {}) {
        const auto destination = root / ("storage-corrupt-" + std::to_string(++storage_cases));
        fs::copy(root / "storage-package",destination,fs::copy_options::recursive);
        change(destination); reframe(destination); refuses([&] { (void)d::load_package(destination); },expected);
    };
    const auto replace_hash = [&](const fs::path& path) {
        const auto hash = sha256(read(path / "objects/module.obj"));
        csv(path / "units.csv",[&](auto& rows) { rows.front()[4] = hash; });
        csv(path / "object-symbols.csv",[&](auto& rows) { for (auto& row : rows) row[1] = hash; });
        csv(path / "relocations.csv",[&](auto& rows) { for (auto& row : rows) row[17] = hash; });
    };
    for (const auto column : {7u,8u,9u}) corrupt_storage([&](const auto& path) {
        csv(path / "function-storage-v2.csv",[&](auto& rows) { for (auto& row : rows) row[column] = "35"; });
    });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) { rows.front()[10] = "invalid"; }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) { rows.front()[10] = std::string(64,'0'); }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) { rows.front()[3] = "mask"; }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) { rows.front()[4] = "different-owner"; }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) {
        std::erase_if(rows,[](const auto& row) { return row[3] == "padding"; });
    }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) {
        for (auto& row : rows) if (row[3] == "pointer") row[5] = "0x1023";
    }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) {
        for (auto& row : rows) if (row[3] == "pointer") row[6] = "7";
    }); });
    corrupt_storage([&](const auto& path) { csv(path / "function-storage-v2.csv",[](auto& rows) {
        for (auto& row : rows) if (row[3] == "padding") row[4] = "named-gap";
    }); });
    corrupt_storage([&](const auto& path) {
        auto raw = read(path / "objects/module.obj");
        const auto& object = storage_package.object("module");
        const auto offset = object.sections().front().raw_offset + 34;
        raw[offset] = static_cast<char>(0x8b); raw[offset + 1] = static_cast<char>(0xc0);
        write(path / "objects/module.obj",raw); replace_hash(path);
    },"padding bytes differ from the storage descriptor");
    corrupt_storage([&](const auto& path) {
        auto raw = read(path / "objects/module.obj");
        const auto u32 = [&](std::size_t at) { std::uint32_t n = 0; for (unsigned i = 0; i < 4; ++i) n |= std::uint32_t(static_cast<unsigned char>(raw[at + i])) << (i * 8); return n; };
        require(storage_package.object("module").sections().size() == 1 && static_cast<unsigned char>(raw[52]) == 3,
            "Missing-slot control expects three relocations in one section");
        raw[52] = 2; raw[53] = 0; raw[u32(8) + 22] = 2; raw[u32(8) + 23] = 0;
        write(path / "objects/module.obj",raw);
        csv(path / "relocations.csv",[](auto& rows) { std::erase_if(rows,[](const auto& row) { return row[2] == "entry1"; }); });
        replace_hash(path);
    },"pointer storage lacks one DIR32 per slot");

    {
        // A rejected word elsewhere that reads as an interior address is only
        // admitted as a recorded assumption; accepting it again breaks the proof.
        auto bytes = testing::lifecycle_switch_bytes();
        testing::put32(bytes,0x300,0x401010);
        const auto lookup_image = parse_pe(bytes);
        auto lookup_project = testing::lifecycle_switch_project(lookup_image);
        lookup_project.schema_version = 3;
        lookup_project.required_features["function-owned-switch-storage"] = 2;
        lookup_project.contributions.push_back({"lookup","module","text",Rva{0x1100},4,SectionKind::Code,1});
        lookup_project.references.push_back({"lookup-word","lookup",Rva{0x1100},RelocationKind::Dir32,"function",16,Rva{0x1010},ReferenceState::Rejected});
        const auto proposal = [&](nlohmann::json assumed) {
            auto detail = nlohmann::json::parse(testing::lifecycle_switch_detail(lookup_image));
            if (!assumed.is_null()) detail["assumed_rejected"] = std::move(assumed);
            return detail.dump();
        };
        refuses([&]{(void)prepare_function_switch_storage_v2(lookup_project,lookup_image,"function",proposal(nullptr));},"alternate incoming entry");
        refuses([&]{(void)prepare_function_switch_storage_v2(lookup_project,lookup_image,"function",proposal({"entry0"}));},"not rejected");
        auto lookup_proof = prepare_function_switch_storage_v2(lookup_project,lookup_image,"function",proposal({"lookup-word"}));
        require(nlohmann::json::parse(lookup_proof).at("assumed_rejected") == nlohmann::json::array({"lookup-word"}),"The assumption is not in the proof");
        lookup_project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},
            {{"switch-proof","function-owned-switch-storage-v2","function","proof-source","1",std::move(lookup_proof)}}});
        require(check_project(lookup_project,{},&lookup_image).empty(),"The project with an assumed rejection does not check");
        {
            // check takes a proof whose dependency digest still matches as proved; a full check proves it on the image again.
            std::size_t image_proofs=0;
            detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase){if(phase.phase=="v2.owner.image.proof")++image_proofs;});
            require(check_project(lookup_project,{},&lookup_image).empty() && image_proofs==0,"check proved an unchanged proof on the image again");
            const FullStorageReproof full;
            require(check_project(lookup_project,{},&lookup_image).empty() && image_proofs==1,"A full check did not prove the proof on the image");
        }
        auto accepted = lookup_project;
        accepted.references.back().state = ReferenceState::Accepted;
        bool broken = false;
        try { broken = !check_project(accepted,{},&lookup_image).empty(); }
        catch (const ValidationError& error) { broken = std::string_view(error.what()).find("not rejected") != std::string_view::npos; }
        require(broken,"Accepting an assumed rejection kept the proof");
    }

    // More owners than the old cap of 256: the count refuses nothing, and each proof is judged on its own.
    auto crowded=testing::lifecycle_switch_project(storage_image);crowded.symbols.clear();crowded.references.clear();
    crowded.schema_version=3;crowded.required_features["function-owned-switch-storage"]=2;
    CsvDocument roster{"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},{}};
    const unsigned roots=257;
    for(unsigned i=0;i<roots;++i) {
        const auto suffix=std::to_string(i),function="function"+suffix;
        crowded.symbols.push_back({function,"_switch"+suffix,{},"allocation",Rva{0x1000+i*8},SymbolBinding::External,SymbolKind::Function,8});
        roster.rows.push_back({"proof"+suffix,"function-owned-switch-storage-v2",function,"proof-source","1",testing::lifecycle_switch_detail(storage_image)});
    }
    crowded.contributions.front().size=static_cast<std::uint32_t>(roots*8);crowded.sections.front().end=static_cast<std::uint32_t>(0x1000+roots*8);
    crowded.extra_tables.push_back(std::move(roster));
    // These proofs all describe the first owner's geometry, so the first one refuses for that.
    refuses([&]{save_project_new(crowded,root / "crowded-project");},"stale project owner geometry");
    require(!fs::exists(root / "crowded-project" / "project.toml"),"A refused crowded project was written");

    auto comparison_bytes = testing::lifecycle_switch_bytes();
    const unsigned char code[] = {0xff,0xd3,0x8b,0x44,0x24,0x04,0x8a,0x80,0x1e,0x10,0x40,0,
        0xff,0x24,0x85,0x16,0x10,0x40,0,0xc3,0x8b,0xc0};
    for (std::size_t i = 0; i < sizeof(code); ++i) comparison_bytes[0x200 + i] = std::byte{code[i]};
    testing::put32(comparison_bytes,0x216,0x401013); testing::put32(comparison_bytes,0x21a,0x401013);
    comparison_bytes[0x21e] = std::byte{0}; comparison_bytes[0x21f] = std::byte{1}; comparison_bytes[0x220] = std::byte{0};
    const auto comparison_image = parse_pe(comparison_bytes);
    write(root / "comparison-storage.exe",std::string_view(reinterpret_cast<const char*>(comparison_bytes.data()),comparison_bytes.size()));
    auto comparison_project = testing::lifecycle_switch_project(comparison_image);
    comparison_project.contributions.front().size = 33; comparison_project.symbols.front().size = 20;
    comparison_project.symbols.back().rva = Rva{0x1016}; comparison_project.symbols.back().size = 11;
    comparison_project.references = {
        {"lookup","allocation",Rva{0x1008},RelocationKind::Dir32,"table",8,Rva{0x101e}},
        {"dispatch","allocation",Rva{0x100f},RelocationKind::Dir32,"table",0,Rva{0x1016}},
        {"entry0","allocation",Rva{0x1016},RelocationKind::Dir32,"function",19,Rva{0x1013}},
        {"entry1","allocation",Rva{0x101a},RelocationKind::Dir32,"function",19,Rva{0x1013}}};
    comparison_project.symbols.push_back({"table-alias","raw-alias",{},"allocation",Rva{0x1016},SymbolBinding::Local,SymbolKind::Data,8});
    comparison_project.symbols.push_back({"selector","selector-data",{},"allocation",Rva{0x101e},SymbolBinding::Local,SymbolKind::Data,3});
    comparison_project.symbols.push_back({"case-label","case-label",{},"allocation",Rva{0x1000},SymbolBinding::Local,SymbolKind::Data,{}});
    save_project_new(comparison_project,root / "comparison-storage-project");
    const auto comparison_before = load_project_snapshot(root / "comparison-storage-project"); ProjectEditor comparison_editor(comparison_before);
    auto comparison_detail = nlohmann::json::parse(testing::lifecycle_switch_detail(comparison_image));
    comparison_detail["contract"] = "function-owned-comparison-storage-v1"; comparison_detail["version"] = 1;
    comparison_detail["owner_size"] = "20"; comparison_detail["executable_size"] = "20"; comparison_detail["storage_end"] = "0x1021";
    comparison_detail["code"][0]["size"] = "20"; comparison_detail["tables"][0]["rva"] = "0x1016";
    comparison_detail["tables"][0]["selectors"] = nlohmann::json::array({{{"symbol","table"},{"rva","0x101e"},{"size","3"},{"lookups",{"lookup"}}}});
    comparison_detail["uncertainties"] = {{"index_domains","unproved"},{"indirect_calls",{"0x1000"}}};
    comparison_detail["tables"][0]["selectors"][0]["symbol"]="selector";comparison_detail["aliases"]={"table-alias"};
    const auto comparison_proof = prepare_function_comparison_storage_v1(comparison_editor.draft(),comparison_image,"function",comparison_detail.dump());
    const std::vector<Operation> comparison_operations{MetadataOperation{MetadataKind::Evidence,"comparison-proof",EditMode::Add,
        {{"kind","function-owned-comparison-storage-v1"},{"entity","function"},{"source","proof-source"},{"record","1"},{"detail",comparison_proof}}}};
    (void)apply_operations(comparison_editor,comparison_operations,"Adopt comparison-only envelope",std::nullopt,&comparison_image);
    const auto comparison_saved = commit_project_changes(comparison_before,comparison_editor.prepare_save("Save comparison-only envelope"));
    (void)export_project(comparison_saved.snapshot,comparison_image,root / "comparison-storage-package");
    const auto comparison = d::load_package(root / "comparison-storage-package"); const auto& comparison_symbol = comparison.select("module","function");
    const auto comparison_input = comparison.input(comparison_symbol);
    live_storage_matches_package(root / "comparison-storage-project",comparison_saved.snapshot,comparison_image,comparison,comparison_symbol);
    const auto comparison_result = d::compare(comparison_input,comparison.read_base(comparison_symbol,comparison.object("module"),comparison_symbol.object_index));
    require(comparison_result.complete && comparison_result.strict_percent == 100 && comparison_input.size == 33
        && comparison_input.storage_ranges.size() == 3
        && std::ranges::any_of(comparison_result.annotations,[](const auto& note) { return note.message.find("unproved") != std::string::npos; }),
        "Comparison storage dropped selectors or silently certified index domains");
    const auto bad_calls = root / "bad-comparison-calls"; fs::copy(root / "comparison-storage-package",bad_calls,fs::copy_options::recursive);
    csv(bad_calls / "function-comparison-storage-v1.csv",[](auto& rows) { for (auto& row : rows) row[12] = "0x101f"; });
    reframe(bad_calls); refuses([&] { (void)d::load_package(bad_calls); },"unproved indirect call site");
    const auto bad_domain = root / "bad-comparison-domain"; fs::copy(root / "comparison-storage-package",bad_domain,fs::copy_options::recursive);
    csv(bad_domain / "function-comparison-storage-v1.csv",[](auto& rows) { for (auto& row : rows) row[11] = "proved"; });
    reframe(bad_domain); refuses([&] { (void)d::load_package(bad_domain); },"uncertainty contract");
    std::cout << "storage corruption controls: " << storage_cases + 2 << '\n';
    std::cout << "package definitions: " << definitions << "; rehashed corruption controls: " << cases << '\n';
    data_view_cases(root);
}
void data_view_cases(const fs::path& root)
{
    for (bool bss : {false,true}) {
        const auto image = testing::diff_data_view_image(bss);
        auto project = testing::diff_data_view_project(image,bss);
        const unsigned start = bss ? 0x3000 : 0x2100;
        const std::string prefix = bss ? "bss-views" : "data-views";
        save_project_new(project,root / (prefix + "-project"));
        write(root / (prefix + ".exe"),std::string_view(reinterpret_cast<const char*>(image.bytes().data()),image.bytes().size()));
        (void)export_project(load_project_snapshot(root / (prefix + "-project")),image,root / (prefix + "-package"));
        const auto packet = d::load_package(root / (prefix + "-package"));
        const auto model = load_project_read_view(root / (prefix + "-project"));
        const auto snapshot = load_project_snapshot(root / (prefix + "-project"));
        const auto flat = ProjectReadView::retain(ProjectRevision(snapshot));
        Listing listing(model,&image), flat_listing(flat,&image);
        detail::RevisionEditor editor(snapshot);
        editor.prepare_base_tables();
        require(editor.update_diff_configuration("Set view comparison options",parse_diff_configuration({{"diff.toml","schema_version=1\n[criteria]\nname=false\n"}}))
            && editor.undo() && editor.redo(),"Data-view settings history failed");
        Listing edited_listing(editor.draft(),&image);
        for (const auto* id : {"owner","view","unknown","same","partial","head"}) {
            const auto& symbol = packet.select("owner-module",id); const auto input = packet.input(symbol);
            const auto base = packet.read_base(symbol,packet.object("owner-module"),symbol.object_index);
            const auto result = d::compare(input,base);
            const auto live = d::project_symbol_input(model,image,listing,id,"owner-module");
            const auto flat_input = d::project_symbol_input(flat,image,flat_listing,id,"owner-module");
            const auto edited = d::project_symbol_input(editor.draft(),image,edited_listing,id,"owner-module");
            const auto layout = detail::ordinary_data_view_layout(model,id);
            require(layout && layout->owner_id == "owner" && layout->evidence_id == "view-proof"
                && layout->owner_rva.value == start && layout->owner_size == 16 && layout->byte_offset == *symbol.rva - start
                && layout->extent == symbol.size && layout->view_count == 5 && layout->is_owner == (std::string_view(id) == "owner"),
                "Retained data-view ownership or declared extent changed");
            for (const auto* candidate : {&live,&flat_input,&edited}) {
                require(candidate->size == input.size && candidate->bytes == input.bytes && candidate->address == input.address
                    && candidate->native_symbol == input.native_symbol && candidate->references.size() == input.references.size()
                    && !candidate->annotations.empty(),"Retained/flat/edited data view differs from package input");
                for (std::size_t i = 0; i < input.references.size(); ++i) {
                    const auto& a = candidate->references[i]; const auto& b = input.references[i];
                    require(a.offset == b.offset && a.type == b.type && a.width == b.width && a.addend == b.addend
                        && a.native_id == b.native_id && a.native_target == b.native_target && a.target_name == b.target_name
                        && a.target_storage == b.target_storage && a.target_address == b.target_address && a.state == b.state,
                        "Retained data-view reference intent/provenance differs from package");
                }
                const auto comparison = d::compare(*candidate,base);
                require(comparison.strict_percent == result.strict_percent && comparison.complete == result.complete
                    && comparison.extent_confirmed == result.extent_confirmed,"Live data-view comparison differs from package comparison");
            }
            require(!input.annotations.empty(),"Ordinary data view lost ownership annotation");
            if (!bss) require(input.bytes == image.read(Rva{*symbol.rva},static_cast<std::size_t>(input.size)),
                "Ordinary view did not restore original bytes, including partial relocation words");
            else require(input.bytes.empty(),"BSS view synthesized initialized bytes");
            const bool unknown = std::string_view(id) == "unknown" || std::string_view(id) == "same";
            require(result.extent_confirmed != unknown,"Unknown view extent was promoted to established knowledge");
            if (!bss && (std::string_view(id) == "partial" || std::string_view(id) == "head")) require(!result.complete && !input.diagnostics.empty(),
                "Partial relocated view falsely established a symbolic comparison");
            else require(result.complete && result.strict_percent == 100,"Ordinary view did not compare its own declared bytes");
            if (unknown) require(input.size == 16 - (*symbol.rva - start),"Unknown view exceeded its logical owner");
        }
        require(!detail::ordinary_data_view_layout(model,"ordinary")
            && d::project_symbol_input(model,image,listing,"ordinary","owner-module").annotations.empty(),
            "An unrelated named data symbol acquired a view role");
        require(model.work_stats().legacy_materializations == 0 && flat.work_stats().legacy_materializations == 0
            && editor.work().materializations == 0,"Data-view capture or settings history materialized the project");
        refuses([&] { (void)detail::ordinary_data_view_layout(ProjectReadView{},"owner"); });
        const auto borrowed = detail::ProjectReadAccess::borrow(project);
        require(borrowed.valid() && !borrowed.structurally_validated(),"Mutable view unexpectedly carries a validation capability");
        refuses([&] { (void)detail::ordinary_data_view_layout(borrowed,"owner"); });
        refuses([&] { (void)detail::ordinary_data_view_layout(model,"removed-id"); });
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        control.progress = [&](const auto& progress) { if (progress.phase == "ordinary-data-view-layout") stop.request_stop(); };
        bool cancelled = false;
        try { (void)detail::ordinary_data_view_layout(model,"unknown",&control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled,"Retained data-view projection ignored cancellation");
        if (!bss) {
            std::size_t cases = 0;
            const auto invalid_view = [&](auto change) {
                const auto bad = root / ("view-corrupt-" + std::to_string(++cases));
                fs::copy(root / (prefix + "-package"),bad,fs::copy_options::recursive);
                change(bad); reframe(bad); refuses([&] { (void)d::load_package(bad); });
            };
            for (unsigned column : {2u,3u,4u,5u,6u,7u,8u,9u}) invalid_view([&](const auto& bad) {
                csv(bad / "ordinary-data-views-v1.csv",[&](auto& rows) { rows.front()[column] = column < 4 ? "missing" : "999999"; });
            });
            invalid_view([&](const auto& bad) { csv(bad / "ordinary-data-views-v1.csv",[](auto& rows) { rows.push_back(rows.front()); }); });
            // Objects carry no copy of the relations, so the package tables are their only record.
            for (const auto& section : packet.object("owner-module").sections())
                require(section.storage != d::Storage::Metadata,"An exported object carries a metadata section");
            std::cout << "ordinary view corruption controls: " << cases << '\n';
        }
    }
    const auto rejected_image = testing::diff_data_view_image();
    const auto rejected_project = testing::diff_data_view_project(rejected_image,false,true);
    const auto rejected_root = root / "rejected-views-project", rejected_packet_root = root / "rejected-views-package";
    save_project_new(rejected_project,rejected_root);
    write(root / "rejected-views.exe",std::string_view(reinterpret_cast<const char*>(rejected_image.bytes().data()),rejected_image.bytes().size()));
    (void)export_project(load_project_snapshot(rejected_root),rejected_image,rejected_packet_root);
    const auto rejected_packet = d::load_package(rejected_packet_root);
    const auto rejected_model = load_project_read_view(rejected_root);
    Listing rejected_listing(rejected_model,&rejected_image);
    for (const auto* id : {"owner","partial","head"}) {
        const auto& symbol = rejected_packet.select("owner-module",id);
        const auto captured = rejected_packet.input(symbol);
        const auto live = d::project_symbol_input(rejected_model,rejected_image,rejected_listing,id,"owner-module");
        const auto base = rejected_packet.read_base(symbol,rejected_packet.object("owner-module"),symbol.object_index);
        require(live.bytes == captured.bytes && live.size == captured.size,"Rejected numeric view changed original bytes");
        const auto comparison = d::compare(live,base);
        require(comparison.complete && comparison.strict_percent == 100 && comparison.code_only_percent == 100
            && comparison.established_causes == 0,"Rejected numeric view was treated as an incomplete pointer field");
        if (std::string_view(id) == "owner") require(std::ranges::any_of(live.references,[](const auto& field) {
            return field.state == d::ReferenceState::Rejected;
        }),"Full rejected field lost its explicit decision");
        auto changed = base; changed.bytes.front() ^= std::byte{1};
        const auto difference = d::compare(live,changed);
        require(difference.strict_percent < 100 && difference.code_only_percent < 100 && difference.established_causes == 0,
            "Rejected numeric view difference was excused as a mapping cause");
    }
}
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
            require(fs::create_directory(argv[2]), "Work directory must be new"); tests(argv[2]); return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
    });
}
