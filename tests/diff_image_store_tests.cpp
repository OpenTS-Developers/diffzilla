#include "diff_image_store.hpp"
#include "diff_image_dependencies.hpp"
#include "diff_image_object_result.hpp"
#include "diff_image_figures.hpp"
#include "path_probe.hpp"
#include "project_read_access.hpp"
#include "diff_fixture.hpp"
#include "output_reads.hpp"
#include "revision_editor.hpp"
#include "test_case.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_library_paths.hpp"
#include <fstream>
#include <thread>

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using diffzilla::test::need;
std::size_t reads = 0;
struct Observe {
    Observe() { reads = 0; detail::set_output_read_observer([](auto, const auto&) { ++reads; }); }
    ~Observe() { detail::set_output_read_observer(nullptr); }
};
struct Fixture {
    diffzilla::test::TempDir temp;
    testing::DiffFixture f{temp.path()};
    ProjectReadView model = load_project_read_view(f.root);
    PeImage image = load_pe(f.image_path);
    d::ImageModeOptions options;
    explicit Fixture(bool with_reference = false) : f(temp.path(), with_reference) {
        options.rebuilt_object = f.object_path; options.input_unit = "unit"; options.dependency_proofs = true;
        options.detail_bytes = 4 * 1024 * 1024;
    }
    d::ImageModeReport compare(d::ImageResultStore& store, d::ImageStoreWork* work = nullptr) {
        options.input_ready = [&](const auto& update) { store.put(update, &model); };
        auto report = d::image_mode_report(model, image, options);
        store.finish(report, false, nullptr, work);
        return report;
    }
};
void single_library_reports_the_missing_list_entry() {
    Fixture f;const auto vendor=f.temp.path()/"vendor";fs::create_directory(vendor);
    std::vector<std::byte> ar;for(char c:std::string_view("!<arch>\n"))ar.push_back(std::byte(c));testing::archive_append(ar,"unit.obj/",read_binary(f.f.object_path));testing::PdbDiffFixture::write(vendor/"named.lib",ar);
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));editor.update_diff_configuration("Library list",parse_diff_configuration({{"diff.toml","schema_version=2\nobjects_folder='../objects'\nlibrary_paths=['../vendor/named.lib']\n"}}));
    f.options.rebuilt_object=vendor/"named.lib";f.options.archive_member="name:unit.obj";
    const auto valid=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    need(valid.at("inputs").size()==1 && valid.at("inputs").front().at("unit_id")=="unit","Single archive did not use the named library");
    {
        struct RestoreDirectory{fs::path before=fs::current_path();~RestoreDirectory(){fs::current_path(before);}} restore;
        fs::current_path(vendor);f.options.rebuilt_object="named.lib";
        const auto relative=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
        need(relative.at("inputs").size()==1 && relative.at("inputs").front().at("unit_id")=="unit" && (!relative.contains("settings_problems") || relative.at("settings_problems").empty()),"A bare archive filename invented a library path problem");
    }
    fs::rename(vendor/"named.lib",vendor/"moved.lib");f.options.rebuilt_object=vendor/"moved.lib";
    const auto explicit_choice=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    need(explicit_choice.at("inputs").size()==1 && explicit_choice.at("inputs")[0].at("unit_id")=="unit",
         "Ruling 1: an explicit choice must still bind exactly unit after a library move");
    f.options.rebuilt_object.reset();f.options.input_unit.reset();f.options.archive_member.reset();f.options.rebuilt_root=vendor;
    const auto missing=d::image_mode_report(editor.draft(),f.image,f.options);
    need(missing.text.find("diff.toml line 3")!=std::string::npos && missing.text.find("was not found")!=std::string::npos,"The project-wide run omitted the missing list entry and its source line");
    const auto missing_document=Json::parse(missing.json);for(const auto& input:missing_document.at("inputs"))need(input.at("unit_id").is_null(),"Automatic binding rebound the moved library silently");
}
void refreshing_one_object_in_a_named_library_stays_compared()
{
    Fixture f;
    const auto objects = f.temp.path() / "objects";
    fs::create_directory(objects);
    std::vector<std::byte> ar;
    for (char c : std::string_view("!<arch>\n"))
        ar.push_back(std::byte(c));
    testing::archive_append(ar, "unit.obj/", read_binary(f.f.object_path));
    testing::PdbDiffFixture::write(objects / "named.lib", ar);
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration(
        "Named library",
        parse_diff_configuration(
            {{"diff.toml", "objects_folder='../objects'\nlibrary_paths=['../objects/named.lib']\n"}}));
    f.options.rebuilt_object.reset();
    f.options.input_unit.reset();
    f.options.rebuilt_root = objects;
    const auto first = d::image_mode_report(editor.draft(), f.image, f.options);
    f.options.reuse_inputs = true;
    f.options.previous_inputs = first.inputs;
    f.options.refresh_input = "named.lib";
    const auto listing = d::configured_library_files(editor.draft(), objects, f.options, nullptr);
    need(listing.named.contains(d::library_file_key(objects / "named.lib")),
         "Member refresh forgot the named library");
    const auto refreshed = d::image_mode_report(editor.draft(), f.image, f.options);
    const auto doc = Json::parse(refreshed.json);
    need(doc.at("inputs").size() == 1 && doc.at("inputs").front().at("unit_id") == "unit",
         "Member refresh lost its mapping binding");
    need(!doc.contains("settings_problems") || doc.at("settings_problems").empty(),
         "Member refresh introduced a settings problem for a named library");
    need(refreshed.text.find("Objects in library named.lib are not compared.") == std::string::npos,
         "Member refresh incorrectly reported a named library as not compared");
}
std::size_t listing_probes=0;
void library_listing_is_cached_and_single_object_does_not_walk() {
    Fixture f;const auto vendor=f.temp.path()/"vendor";fs::create_directories(vendor/"nested");
    std::ofstream(vendor/"nested"/"one.lib",std::ios::binary)<<"!<arch>\n";
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration("Library folder",parse_diff_configuration({{"diff.toml","library_paths=['../vendor']\n"}}));
    detail::path_probe_observer.store(+[](const fs::path&){++listing_probes;});
    struct Reset{~Reset(){detail::path_probe_observer.store(nullptr);}} reset;
    listing_probes=0;
    const auto selected=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(selected.files.empty() && listing_probes==0,"A one-object comparison must make exactly zero library-folder probes");
    f.options.rebuilt_object.reset();f.options.rebuilt_root=f.temp.path();
    const auto cold=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(cold.files.size()==1,"Expected exactly one library from the folder");
    listing_probes=0;
    const auto warm=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(warm.files.size()==1 && listing_probes==0,"Unchanged library folders must use the resolved listing, with zero directory walks");
    const auto kept=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr,false);
    need(kept.ready && kept.files.size()==1 && listing_probes==0,"A kept-result check must use the listing with exactly zero directory walks");
    const auto other=parse_diff_configuration({{"diff.toml","library_paths=['../other-vendor']\n"}});
    detail::RevisionEditor another(load_project_snapshot(f.f.root));another.update_diff_configuration("Other listing",other);
    fs::create_directories(f.temp.path()/"other-vendor");std::ofstream(f.temp.path()/"other-vendor/two.lib")<<"!<arch>\n";
    listing_probes=0;
    const auto uncached=d::configured_library_files(another.draft(),f.temp.path(),f.options,nullptr,false);
    need(!uncached.ready && uncached.files.empty() && listing_probes==0,"An uncached kept-result check must do exactly zero directory walks");
    (void)d::configured_library_files(another.draft(),f.temp.path(),f.options,nullptr);
    listing_probes=0;
    const auto returned=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(returned.files.size()==1 && listing_probes==0,"Returning to a settings digest must reuse its listing with zero directory walks");
}
void unreadable_library_subfolder_drops_the_whole_entry() {
    Fixture f;const auto vendor=f.temp.path()/"vendor";fs::create_directories(vendor/"unreadable");
    std::ofstream(vendor/"good.lib",std::ios::binary)<<"!<arch>\n";
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));editor.update_diff_configuration("Library folder",parse_diff_configuration({{"diff.toml","library_paths=['../vendor']\n"}}));
    f.options.rebuilt_object.reset();f.options.rebuilt_root=f.temp.path();
    detail::path_probe_observer.store(+[](const fs::path& path){if(path.filename()=="unreadable")throw ValidationError("Synthetic unreadable folder");});
    struct Reset{~Reset(){detail::path_probe_observer.store(nullptr);}} reset;
    const auto result=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(result.files.empty() && result.named.empty() && result.problems.size()==1,"An unreadable subfolder must produce one problem and exactly zero bound library files");
    need(result.problems[0].line==1 && result.problems[0].message=="Library folder ../vendor/unreadable could not be read. No files from ../vendor are used.","Unreadable subfolder problem must name the folder, raw list entry and line 1");
}
void library_descendants_pass_the_path_guard() {
    Fixture f;const auto vendor=f.temp.path()/"vendor";fs::create_directories(vendor);
    std::ofstream(vendor/"outside.lib",std::ios::binary)<<"!<arch>\n";
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));editor.update_diff_configuration("Library folder",parse_diff_configuration({{"diff.toml","library_paths=['../vendor']\n"}}));
    f.options.rebuilt_object.reset();f.options.rebuilt_root=f.temp.path();bool refused=false;
    f.options.library_path_check=[](const fs::path& path){if(path.filename()=="outside.lib")throw ValidationError("path lies outside the configured roots");};
    try{(void)d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);}catch(const ValidationError& error){refused=std::string(error.what())=="path lies outside the configured roots";}
    need(refused,"Every discovered descendant must pass the path guard and preserve its refusal");
}
void single_relative_library_folder_names_only_the_selected_file() {
    Fixture f;const auto vendor=f.temp.path()/"vendor";fs::create_directories(vendor);
    std::ofstream(vendor/"named.lib",std::ios::binary)<<"!<arch>\n";
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration("Relative library folders",parse_diff_configuration({{"diff.toml","library_paths=['../vendor','../not-selected']\n"}}));
    f.options.rebuilt_object=vendor/"named.lib";f.options.input_unit.reset();
    // The resolver checks individual components too; count the declared folder's status/walk attempts.
    listing_probes=0;detail::path_probe_observer.store(+[](const fs::path& path){
        if(std::ranges::find(path,fs::path(".."))!=path.end())++listing_probes;
        if(path.filename()=="not-selected")throw ValidationError("An unselected folder was probed");
    });
    struct Reset{~Reset(){detail::path_probe_observer.store(nullptr);}} reset;
    const auto files=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(files.files.size()==1 && files.named.size()==1 && files.problems.empty(),"One selected relative-folder library must yield exactly one named file and zero problems");
    need(listing_probes==1 && files.files[0].second=="vendor/named.lib","A selected library must make exactly one folder-status probe and no directory walk");
}
void relative_library_on_a_network_project_needs_consent() {
#ifdef _WIN32
    Fixture f;Project project;project.root=fs::path("//synthetic/share/project");
    project.diff_configuration=parse_diff_configuration({{"diff.toml","library_paths=['vendor']\n"}});
    listing_probes=0;detail::path_probe_observer.store(+[](const fs::path&){++listing_probes;throw ValidationError("Synthetic network probe stopped");});
    struct Reset{~Reset(){detail::path_probe_observer.store(nullptr);}} reset;
    f.options.rebuilt_object.reset();f.options.rebuilt_root=f.temp.path();
    const auto files=d::configured_library_files(detail::ProjectReadAccess::borrow(project),f.temp.path(),f.options,nullptr);
    need(listing_probes==0 && files.files.empty() && files.problems.size()==1,"A relative library on a network project must make exactly zero probes without consent");
    need(files.problems[0].line==1 && files.problems[0].message=="Library path vendor needs permission on this machine before it can be read.","Network project library must name vendor at line 1");
    need(!d::settings_name_library(detail::ProjectReadAccess::borrow(project),f.f.object_path) && listing_probes==0,"A build-helper library-name lookup must make exactly zero network probes");
#endif
}
void library_list_digest_keeps_parent_components() {
    Fixture f;detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration("First declared library",parse_diff_configuration({},"library_paths=['first/../vendor.lib']\n"));
    const auto first=d::library_paths_digest(editor.draft());
    editor.update_diff_configuration("Second declared library",parse_diff_configuration({},"library_paths=['second/../vendor.lib']\n"));
    need(first!=d::library_paths_digest(editor.draft()),"Library selection collapsed parent components before resolving links");
    editor.update_diff_configuration("Named folder",parse_diff_configuration({},"library_paths=['vendor']\n"));
    need(!d::settings_name_library(editor.draft(),f.f.root/"vendor/../other.lib"),"A selected file escaped a named folder through parent components");
}
std::size_t network_probes=0;
void observe_network(const fs::path& file){if(file.generic_string().starts_with("//")){++network_probes;throw ValidationError("Synthetic network probe stopped");}}
void library_network_gate_before_any_probe() {
    Fixture f;detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    network_probes=0;detail::path_probe_observer.store(observe_network);
    struct Reset{~Reset(){detail::path_probe_observer.store(nullptr);}} reset;
    editor.update_diff_configuration("Network library",parse_diff_configuration({},"library_paths=['//synthetic/share/vendor.lib']\n"));
    f.options.rebuilt_object.reset();f.options.rebuilt_root=f.temp.path();
    const auto blocked=d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(network_probes==0 && blocked.files.empty() && blocked.problems.size()==1 && blocked.problems.front().line==1,"Settings library path was probed without consent or lost its line");
    f.options.library_path_allowed=[](auto){return true;};
    (void)d::configured_library_files(editor.draft(),f.temp.path(),f.options,nullptr);
    need(network_probes==1,"Explicit network consent did not pass through the gate");
}
void named_library_paths_and_moved_library() {
    Fixture f;const auto objects=f.temp.path()/"objects",vendor=f.temp.path()/"vendor";fs::create_directories(objects);fs::create_directories(vendor);
    std::vector<std::byte> ar;for(char c:std::string_view("!<arch>\n"))ar.push_back(std::byte(c));
    testing::archive_append(ar,"unit.obj/",read_binary(f.f.object_path));testing::PdbDiffFixture::write(vendor/"named.lib",ar);
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration("Library list",parse_diff_configuration({{"diff.toml","schema_version=2\nobjects_folder='../objects'\nlibrary_paths=['../vendor/named.lib']\n"}}));
    f.options.rebuilt_object.reset();f.options.input_unit.reset();f.options.rebuilt_root=objects;
    const auto selected=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    need(selected.at("inputs").size()==1 && selected.at("inputs").front().at("unit_id")=="unit","Named external library was not bound");
    fs::rename(vendor/"named.lib",vendor/"moved.lib");testing::PdbDiffFixture::write(objects/"other.lib",ar);
    const auto moved=d::image_mode_report(editor.draft(),f.image,f.options);const auto missing=Json::parse(moved.json);
    need(missing.at("inputs").empty(),"Missing listed library silently bound another library");
    need(moved.text.find("diff.toml line 3")!=std::string::npos && moved.text.find("was not found")!=std::string::npos && moved.text.find("not compared")!=std::string::npos,"Missing library or unbound objects were not reported with source");
    editor.update_diff_configuration("Folder list",parse_diff_configuration(editor.draft().diff_configuration().files(),"library_paths=['../vendor']\n"));
    const auto folder=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    bool bound=false;for(const auto& input:folder.at("inputs"))bound=bound||input.at("unit_id")=="unit";
    need(bound && folder.at("inputs").size()==1,"Library folder selection named an unrelated library");
    const auto absolute=(vendor/"moved.lib").generic_string();
    editor.update_diff_configuration("Absolute file list",parse_diff_configuration(editor.draft().diff_configuration().files(),"library_paths=['"+absolute+"']\n"));
    const auto absolute_report=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    need(absolute_report.at("inputs").size()==1 && absolute_report.at("inputs").front().at("unit_id")=="unit","Absolute library file did not replace Shared as a whole");
    fs::copy_file(f.f.object_path,objects/"unit.obj");
    const auto conflict=Json::parse(d::image_mode_report(editor.draft(),f.image,f.options).json);
    for(const auto& input:conflict.at("inputs"))need(input.at("unit_id").is_null() || input.at("unit_context_ambiguous")==true,"Loose and library claims were silently selected");
}
void library_list_keeps_loose_results_and_invalidates_members() {
    Fixture f;const auto objects=f.temp.path()/"objects";fs::create_directory(objects);fs::copy_file(f.f.object_path,objects/"unit.obj");
    Section other_section{"text",".text",Rva{0x1010},1,SectionKind::Code,InitializedData{f.image.read(Rva{0x1010},6)}};
    const auto other_bytes=emit_coff(ExportPlan({other_section},{{"other","Other",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",0},6}},{})).bytes;
    std::vector<std::byte> ar;for(char c:std::string_view("!<arch>\n"))ar.push_back(std::byte(c));testing::archive_append(ar,"other.obj/",other_bytes);testing::PdbDiffFixture::write(objects/"named.lib",ar);
    f.options.rebuilt_object.reset();f.options.input_unit.reset();f.options.rebuilt_root=objects;
    f.options.input_cache_bytes=64*1024*1024;f.options.comparison_cache=std::make_shared<d::ImageComparisonCache>();
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    SymbolPatch extra;extra.name="Other";extra.rva=Rva{0x1010};extra.binding=SymbolBinding::External;extra.kind=SymbolKind::Function;
    editor.apply(std::vector<Operation>{SymbolOperation{"other",EditMode::Add,extra}},"Original library function");
    editor.update_diff_configuration("Library list",parse_diff_configuration({},"library_paths=['../objects/named.lib']\n"));f.model=editor.draft();
    d::ImageResultStore before(f.f.root,d::image_store_context(f.model,f.image,f.options,"library-list"));const auto first=f.compare(before);const auto kept=before.load();need(kept&&kept->entries.size()==2,"Library cache fixture missing entries");
    const auto digest=f.model.mapping_digest();editor.update_diff_configuration("Library list",parse_diff_configuration({},"library_paths=[]\n"));f.model=editor.draft();
    need(f.model.mapping_digest()==digest,"Local library selection changed mapping identity");
    const auto context=d::image_store_context(f.model,f.image,f.options,"library-list");d::ImageResultStore after(f.f.root,context);
    const auto reopened=after.load();need(reopened.has_value(),"Library edit discarded independent loose results");
    const auto stale=d::ImageResultStore::stale(*reopened,objects);need(stale.size()==2,"Library edit lost inventory");
    for(std::size_t n=0;n<stale.size();++n)need(stale[n]==(reopened->report.inventory[n].path=="named.lib"),"Library edit invalidated the wrong kept result");
    for(const auto& entry:kept->entries){auto changed=entry.key;changed.context=context;need(after.load(changed).has_value()==entry.key.stamp.member.empty(),"Library edit reused a dependent member or dropped a loose score");}
    f.options.input_ready={};f.options.previous_inputs=first.inputs;f.options.reuse_inputs=true;
    d::ImageModeReport changed;
    {Observe observe;changed=d::image_mode_report(f.model,f.image,f.options);need(reads==0,"Library list edit reread unchanged compiler outputs");}
    need(changed.comparisons_reused==1 && changed.comparisons_computed==1,"Library list edit did not reuse exactly the independent loose calculation");
}
void path_settings_context_resolves_ids() {
    Fixture f;detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    const auto base=d::image_store_context(editor.draft(),f.image,f.options,"path-settings");
    editor.update_diff_configuration("Set object types",parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"UNIT.OBJ\"]\ntype_pdb_path='types/file.pdb'\n"}}));
    const auto changed=d::image_store_context(editor.draft(),f.image,f.options,"path-settings");
    need(changed.selection_digest!=base.selection_digest,"Store context ignored a PDB path keyed by object path");
}
void revision_digests_are_computed_once_per_revision() {
    Fixture f;detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    const auto full=[](const ProjectReadView& view){
        // A borrowed copy is never reused, so its digests always come from the records.
        const auto project=view.materialize();
        return d::image_revision_digests(detail::ProjectReadAccess::borrow(project),true);
    };
    const auto same=[](const d::ImageRevisionDigests& a,const d::ImageRevisionDigests& b){
        return a.revision==b.revision && a.comparison==b.comparison && a.objects==b.objects;
    };
    const auto draft=editor.draft();
    const auto first=d::image_revision_digests(draft,true);
    const auto passes=d::image_revision_digest_passes();
    const auto again=d::image_revision_digests(draft,true);
    need(d::image_revision_digest_passes()==passes,"The same revision computed its digests again");
    need(same(again,first) && same(again,full(draft)),"Reused digests differ from a full computation");
    need(editor.apply("Rename a symbol",[](Project& p){p.symbols.front().name+="_renamed";}),"Edit refused");
    const auto changed=d::image_revision_digests(editor.draft(),true);
    need(d::image_revision_digest_passes()>passes,"An edited revision reused the digests of the one before");
    need(changed.revision!=first.revision && same(changed,full(editor.draft())),"Edited revision digests are wrong");
    const auto unscoped=d::image_revision_digests(editor.draft(),false);
    need(same(unscoped,d::image_revision_digests(detail::ProjectReadAccess::borrow(editor.draft().materialize()),false)),
         "Unscoped digests reused the scoped ones");
}
void empty_archive_inventory() {
    Fixture f;
    const auto objects = f.temp.path() / "empty-archive-objects"; fs::create_directory(objects);
    fs::copy_file(f.f.object_path, objects / "unit.obj");
    std::vector<std::byte> archive;
    for (const char c : std::string_view("!<arch>\n")) archive.push_back(std::byte(c));
    std::vector<std::byte> import(20);
    import[2] = import[3] = std::byte{0xff}; import[6] = std::byte{0x4c}; import[7] = std::byte{1}; import[12] = std::byte{9};
    for (const char c : std::string_view("_f\0s.dll\0", 9)) import.push_back(std::byte(c));
    testing::archive_append(archive, "import.obj/", import);
    testing::PdbDiffFixture::write(objects / "only-import.lib", archive);
    f.options.rebuilt_object.reset(); f.options.input_unit.reset(); f.options.rebuilt_root = objects;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "empty-archive"));
    const auto report = f.compare(store);
    const auto loaded = store.load();
    need(loaded && report.unreadable == 0 && loaded->entries.size() == 1 && loaded->report.inventory.size() == 2,
         "An archive without COFF members disappeared from the cache inventory");
    Observe observe;
    const auto stale = d::ImageResultStore::stale(*loaded, objects);
    need(reads == 0 && stale.size() == 2 && std::ranges::none_of(stale, [](bool v) { return v; }), "Empty archive cache validation read compiler output");
}
void open_without_reads() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "test-tool"));
    auto report = f.compare(store);
    {
    Observe observe;
    const auto loaded = store.load();
    need(loaded.has_value(), "Completed results were not stored");
    need(reads == 0 && loaded->report.json == report.json && loaded->report.text == report.text, "Opening results read an output or changed the report");
    need(loaded->entries.size() == 1 && loaded->entries[0].defined_names.size() != 0, "Defined names were not stored");
    need(!loaded->entries[0].dependency_proof.is_null(), "Dependency proof was not stored");
    const auto parsed = store.load(true, nullptr, false, loaded->report_json_sha256);
    need(parsed && parsed->report.json.empty() && parsed->report.text == report.text &&
         parsed->report_json_sha256 == sha256(report.json), "A verified report was read back into a second full string");
    }
    d::ImageResultStore limited(f.temp.path() / "presentation-limited", d::image_store_context(f.model, f.image, f.options, "test-tool"));
    f.options.input_ready = [&](d::ImageInputUpdate update) {
        update.json.clear(); update.problem = "Optional presentation is unavailable";
        limited.put(update);
    };
    f.options.spool_report_json = [](std::size_t, const d::ImageReportJsonWriter& write) {
        struct Buffer { std::string bytes; std::string_view view; };
        auto buffer = std::make_shared<Buffer>();
        write([&](std::string_view bytes) { buffer->bytes.append(bytes); });
        buffer->view = buffer->bytes;
        return std::shared_ptr<const std::string_view>(buffer, &buffer->view);
    };
    const auto complete = d::image_mode_report(f.model, f.image, f.options);
    need(complete.json.empty() && complete.json_bytes() == report.json &&
         complete.details.report_sha256() == report.details.report_sha256(), "Spooling changed the JSON bytes or their detail binding");
    const auto labels = limited.share_label_basis();
    limited.finish(complete);
    need(labels->label_input_evidence().size() == 1 && limited.label_input_evidence().empty(),
         "Finishing the store removed the published frame's label evidence");
    Observe observe;
    const auto reopened = limited.load();
    need(reopened && reads == 0 && reopened->report.json == complete.json_bytes() && reopened->report.text == complete.text,
         "Optional presentation limits prevented complete results from being stored");
    need(read_binary(limited.directory() / "summary.json") == read_binary(store.directory() / "summary.json"),
         "Spooling or sharing label evidence changed the store manifest or its content addresses");
}
void omitted_rows_are_in_the_report_only() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "omitted"));
    f.options.input_ready = [&](const auto& update) { store.put(update); };
    auto report = d::image_mode_report(f.model, f.image, f.options);
    auto document = Json::parse(report.json);
    auto& rows = document.at("symbols");
    const auto input_rows = rows.size();
    // An omitted replica belongs to the project report and has no rebuilt input.
    rows.push_back({{"input", nullptr}, {"member_identity", nullptr}, {"state", "omitted"}});
    report.json = document.dump();
    store.finish(report);
    const auto kept = store.load();
    need(kept && kept->report.json == report.json && kept->entries.size() == 1 &&
         kept->entries.front().rows.size() == input_rows, "An omitted replica prevented reuse of the report");
}
void raw_name_bytes() {
    Fixture f;
    auto bytes = read_binary(f.f.object_path);
    const std::vector<std::byte> pattern{std::byte{'E'}, std::byte{'n'}, std::byte{'t'}, std::byte{'r'}, std::byte{'y'}};
    const auto at = std::search(bytes.begin(), bytes.end(), pattern.begin(), pattern.end());
    need(at != bytes.end(), "Fixture linkage name is absent");
    *at = std::byte{0xff};
    { std::ofstream out(f.f.object_path, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
    const auto plain = d::image_mode_report(f.model, f.image, f.options);
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "raw-names"));
    const auto stored = f.compare(store);
    need(stored.json == plain.json && stored.text == plain.text, "Storing a raw linkage name changed the report");
    const auto loaded = store.load();
    need(loaded && loaded->report.json == plain.json && loaded->report.text == plain.text, "Stored text lost raw name bytes");
    bool kept_raw_name = false;
    for (const auto& name : loaded->entries.front().defined_names)
        kept_raw_name = kept_raw_name || name.at("name_hex").get<std::string>().starts_with("ff");
    need(kept_raw_name, "Stored defined names lost their raw bytes");
}
void every_key_part() {
    Fixture f;
    const auto context = d::image_store_context(f.model, f.image, f.options, "test-tool");
    d::ImageResultStore store(f.f.root, context);
    f.compare(store);
    const auto loaded = store.load();
    need(loaded.has_value(), "Missing store");
    const auto key = loaded->entries.front().key;
    need(store.load(key).has_value(), "Exact key did not load");
    for (auto member : {&d::ImageStoreContext::mapping_digest, &d::ImageStoreContext::image_sha256,
                       &d::ImageStoreContext::criteria_preferences_digest, &d::ImageStoreContext::mask_policy_digest,
                       &d::ImageStoreContext::tool_identity, &d::ImageStoreContext::named_starts_digest,
                       &d::ImageStoreContext::selection_digest}) {
        auto changed = key; changed.context.*member += "changed";
        need(!store.load(changed), "A changed context key was trusted");
        d::ImageResultStore other(f.f.root, changed.context);
        need(!other.load(), "A changed summary context was trusted");
    }
    for (unsigned part = 0; part != 9; ++part) {
        auto changed = key;
        switch (part) {
        case 0: changed.stamp.path += "other"; break;
        case 1: changed.stamp.member += "other"; break;
        case 2: ++changed.stamp.size; break;
        case 3: ++changed.stamp.write_time; break;
        case 4: changed.content_sha256[0] ^= 1; break;
        case 5: ++changed.context.pairing_version; break;
        case 6: ++changed.context.report_version; break;
        case 7: changed.stamp.valid = false; break;
        case 8: changed.content_sha256.clear(); break;
        }
        need(!store.load(changed), "A changed object key was trusted");
    }
}
// Version 19 reads calls and jumps that have no relocation as the symbols they land on, so results saved by version 18 must be compared again.
void results_saved_by_the_previous_report_version_are_compared_again() {
    static_assert(d::image_mode_report_version == 19, "Update this test when the report version changes");
    Fixture f;
    const auto current = d::image_store_context(f.model, f.image, f.options, "test-tool");
    auto older = current; older.report_version = d::image_mode_report_version - 1;
    d::ImageResultStore saved(f.f.root, older);
    f.compare(saved);
    const auto old_results = saved.load();
    need(old_results.has_value(), "The previous version's store was not written");
    d::ImageResultStore store(f.f.root, current);
    need(!store.load() && !store.load(true), "Results saved by the previous version were loaded");
    auto key = old_results->entries.front().key; key.context.report_version = d::image_mode_report_version;
    need(!store.load(key), "An object result saved by the previous version was loaded");
    need(!store.previous_report(nullptr, true) && !store.previous_report(nullptr, false),
         "A report of the previous version was used as history");
    const auto objects = f.f.object_path.parent_path();
    need(!saved.name_review_evidence(objects).empty() && store.name_review_evidence(objects).empty(),
         "Results of the previous version were used as name evidence");
    f.compare(store);
    const auto fresh = store.load();
    need(fresh.has_value() && Json::parse(fresh->report.json).at("schema_version") == d::image_mode_report_version,
         "The comparison was not saved again with the current version");
}
void contexts_from_real_inputs() {
    Fixture f;
    const auto base = d::image_store_context(f.model, f.image, f.options, "tool-one");
    d::ImageResultStore store(f.f.root, base); f.compare(store);
    const auto misses = [&](const ProjectReadView& model, const PeImage& image, const d::ImageModeOptions& options, std::string tool) {
        const auto key = d::image_store_context(model, image, options, std::move(tool));
        need(key != base && !d::ImageResultStore(f.f.root, key).load(), "A real input change did not invalidate the store");
        return key;
    };
    auto options = f.options; options.masks = false;
    need(misses(f.model, f.image, options, "tool-one").mask_policy_digest != base.mask_policy_digest, "Mask key ignored real override");
    options = f.options; options.preferences = DiffPreferences{}; options.preferences->padding = "report";
    need(misses(f.model, f.image, options, "tool-one").criteria_preferences_digest != base.criteria_preferences_digest, "Padding key ignored real preference");
    options = f.options; options.locate = true;
    need(misses(f.model, f.image, options, "tool-one").selection_digest != base.selection_digest, "Locate was not keyed");
    need(misses(f.model, f.image, f.options, "tool-two").tool_identity != base.tool_identity, "Tool identity was not keyed");
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    editor.update_diff_configuration("Machine settings", parse_diff_configuration({}, "schema_version=1\nrebuilt_root='objects'\n"));
    misses(editor.draft(), f.image, f.options, "tool-one");
    SymbolPatch patch; patch.name = "Renamed"; editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Name");
        misses(editor.draft(), f.image, f.options, "tool-one");
    SymbolPatch boundary; boundary.name = "Boundary"; boundary.kind = SymbolKind::Function;
    boundary.binding = SymbolBinding::External; boundary.rva = Rva{0x1004};
    editor.apply(std::vector<Operation>{SymbolOperation{"boundary", EditMode::Add, boundary}}, "Named boundary");
    need(misses(editor.draft(), f.image, f.options, "tool-one").named_starts_digest != base.named_starts_digest, "Named starts ignored address boundary");
    auto image_bytes = read_binary(f.f.image_path); image_bytes.back() ^= std::byte{1};
    const auto changed_image = parse_pe(image_bytes);
    auto project = f.f.project; project.image.sha256 = changed_image.sha256();
    const auto changed_root = f.temp.path() / "changed-image"; save_project_new(project, changed_root);
    need(misses(load_project_read_view(changed_root), changed_image, f.options, "tool-one").image_sha256 != base.image_sha256, "Original image was not keyed");
    const auto pdb = f.temp.path() / "selected.pdb"; testing::PdbDiffFixture::write(pdb, std::array{std::byte{1}});
    options = f.options; options.type_servers = d::capture_unit_type_servers({{"unit", pdb}});
    const auto before = misses(f.model, f.image, options, "tool-one");
    fs::last_write_time(pdb, fs::last_write_time(pdb) + std::chrono::seconds(1));
    need(d::image_store_context(f.model, f.image, options, "tool-one").selection_digest != before.selection_digest, "Selected PDB stamp was not keyed");
}
void corrupt_is_absent() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "test-tool"));
    f.compare(store);
    std::vector<fs::path> files;
    for (const auto& file : fs::directory_iterator(store.directory())) if (file.path().extension() == ".json") files.push_back(file.path());
    for (const auto& file : files) {
        std::ifstream in(file, std::ios::binary);
        const std::string original((std::istreambuf_iterator<char>(in)), {}); in.close();
        auto foreign = Json::parse(original); foreign["version"] = 999;
        auto pre_discovery = Json::parse(original); pre_discovery["version"] = 3;
        auto corrupt = Json::parse(original); corrupt["sha256"] = std::string(64, '0');
        auto wrapped_version = Json::parse(original);
        auto& key_context = file.filename() == "summary.json" ? wrapped_version["payload"]["context"] : wrapped_version["payload"]["key"][0];
        key_context[8] = std::uint64_t(d::image_mode_report_version) + (std::uint64_t{1} << 32);
        wrapped_version["sha256"] = sha256(wrapped_version["payload"].dump());
        const auto deep = std::string(4096, '[') + std::string(4096, ']');
        for (const auto& bad : {original.substr(0, original.size() / 2), std::string("not json"), foreign.dump(),
                                pre_discovery.dump(), corrupt.dump(), wrapped_version.dump(), deep}) {
            { std::ofstream out(file, std::ios::binary); out << bad; }
            need(!store.load(), "A corrupt or foreign store was trusted");
        }
        { std::ofstream out(file, std::ios::binary); out << original; }
    }
}
void stamp_only() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "test-tool"));
    f.compare(store);
    const auto loaded = store.load(); need(loaded.has_value(), "Missing store");
    Observe observe;
    need(!d::ImageResultStore::stale(*loaded, f.f.object_path.parent_path()).front(), "Fresh object is stale");
    const auto time = fs::last_write_time(f.f.object_path);
    { std::fstream file(f.f.object_path, std::ios::in | std::ios::out | std::ios::binary); file.seekp(24); file.put('\1'); }
    fs::last_write_time(f.f.object_path, time);
    need(!d::ImageResultStore::stale(*loaded, f.f.object_path.parent_path()).front(), "stale hashed unchanged stamps");
    fs::last_write_time(f.f.object_path, time + std::chrono::seconds(1));
    need(d::ImageResultStore::stale(*loaded, f.f.object_path.parent_path()).front(), "Changed time was ignored");
    fs::resize_file(f.f.object_path, fs::file_size(f.f.object_path) + 1);
    fs::last_write_time(f.f.object_path, time);
    need(d::ImageResultStore::stale(*loaded, f.f.object_path.parent_path()).front(), "Changed size was ignored");
    fs::remove(f.f.object_path);
    need(d::ImageResultStore::stale(*loaded, f.f.object_path.parent_path()).front(), "Missing object was trusted");
    need(reads == 0, "stale read compiler output");
}
// With the input folder given, a changed object stamp refuses the saved comparison before any saved file is read.
void a_changed_object_refuses_saved_results_before_reading_them() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "test-tool"));
    f.compare(store);
    const auto root = f.f.object_path.parent_path();
    auto before = store.work();
    need(store.load(true, nullptr, false, {}, nullptr, &root).has_value() && store.work() - before == 2,
         "Current saved results were refused or read more than once per object");
    fs::last_write_time(f.f.object_path, fs::last_write_time(f.f.object_path) + std::chrono::seconds(2));
    before = store.work();
    need(!store.load(true, nullptr, false, {}, nullptr, &root) && store.work() - before == 1,
         "A changed object did not refuse the saved results before their files were read");
    need(store.load(true).has_value(), "Without an input folder, loading the saved results no longer reads them");
}
// The history projection built from the save's own scan equals a separate read of the report. With a limit it
// cannot fit, it stops keeping values at the limit and gives nothing.
void history_projection_follows_the_scan_and_stops_at_its_limit() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "test-tool"));
    const auto report = f.compare(store);
    const auto expected = d::read_image_report_history(report.json);
    need(expected.has_value(), "The report has no history projection");
    const auto written = expected->dump(-1, ' ', false, Json::error_handler_t::replace);
    std::size_t kept = 0;
    bool over = false;
    const auto project = [&](std::size_t limit) {
        d::ImageReportHistoryProjection projection(limit);
        need(Json::sax_parse(report.json, &projection.events()), "The projection ended the parse");
        kept = projection.kept_bytes();
        over = projection.over_limit();
        return projection.take();
    };
    const auto whole = project(written.size());
    need(whole && *whole == *expected && !over && kept <= written.size(),
         "A projection that fits did not equal the separate read, or its size bound exceeded the written size");
    need(!project(64) && over && kept <= 64 + 4096, "A projection over its limit kept building or gave a result");
}
void unsaved_mapping_invalidates() {
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    f.model = editor.draft();
    const auto original = d::image_store_context(f.model, f.image, f.options, "draft");
    d::ImageResultStore store(f.f.root, original); f.compare(store);
    SymbolPatch patch; patch.name = "Renamed";
    editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Rename fixture");
    const auto changed = d::image_store_context(editor.draft(), f.image, f.options, "draft");
    need(changed != original, "An unsaved mapping edit left the store key unchanged");
    d::ImageResultStore next(f.f.root, changed);
    need(!next.load(), "An unsaved mapping edit trusted old rows");
}
void annotations_reuse_saved_results()
{
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "annotations"); };
    const auto before_key = key(editor.draft());
    d::ImageResultStore store(f.f.root, before_key);
    const auto before = f.compare(store);
    const auto compare_reused = [&] {
        const auto current = key(editor.draft());
        need(current.comparison_mapping_digest == before_key.comparison_mapping_digest &&
            current.object_mapping_digest == before_key.object_mapping_digest, "An annotation changed a comparison key");
        auto loaded = d::ImageResultStore(f.f.root, current).load();
        need(loaded && loaded->report.json == before.json && loaded->report.text == before.text, "Saved comparison was dropped");
    };
    const auto& schema = metadata_schema(MetadataKind::Grade);
    need(editor.apply("Set grade", [&](Project& p) {
        p.extra_tables.push_back({std::string(schema.default_path), schema.header,
            {{"review-grade", "symbol", "entry", "identity", "inferred", "Reviewed name", "", "", "", "", "", ""}}});
    }), "First annotation did nothing");
    need(key(editor.draft()).revision_digest != before_key.revision_digest, "Full revision missed the grade");
    compare_reused();
    need(editor.apply("Edit grade", [&](Project& p) {
        for (auto& table : p.extra_tables) if (metadata_kind(table.path) == MetadataKind::Grade) table.rows.front()[5] = "Revised basis";
    }), "Grade edit did nothing");
    compare_reused();
    need(editor.apply("Remove grade", [&](Project& p) {
        std::erase_if(p.extra_tables, [](const auto& table) { return metadata_kind(table.path) == MetadataKind::Grade; });
    }), "Grade removal did nothing");
    compare_reused();
    need(editor.apply("Rename entry", [](Project& p) { p.symbols.front().name += "_changed"; }), "Control edit did nothing");
    need(!d::ImageResultStore(f.f.root, key(editor.draft())).load(), "A real mapping edit reused the report");
}
// The store key's three mapping digests come from one pass over the mapping. Each must equal the digest computed
// on its own, for plain mappings and for annotations, evidence, weak declarations and module labels.
void one_pass_revision_digests_match_each_digest() {
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    unsigned checked = 0;
    const auto check = [&](const ProjectReadView& model, const char* state) {
        for (const bool scoped : {false, true}) {
            const auto all = d::image_revision_digests(model, scoped);
            need(all.revision == d::image_mapping_revision_digest(model), state);
            need(all.comparison == d::image_comparison_revision_digest(model, false), state);
            need(all.objects == (scoped ? d::image_comparison_revision_digest(model, true) : all.comparison), state);
            ++checked;
        }
    };
    check(f.model, "Plain mapping digests differ");
    const auto& grade = metadata_schema(MetadataKind::Grade);
    need(editor.apply("Annotate and describe", [&](Project& p) {
        p.extra_tables.push_back({std::string(grade.default_path), grade.header,
            {{"review-grade", "symbol", "entry", "identity", "inferred", "Reviewed name", "", "", "", "", "", ""}}});
        const auto sources = std::ranges::find(p.extra_tables, "sources.csv", &CsvDocument::path);
        sources->rows.push_back({"fixture-source", "Fixture notes", std::string(64, 'a'), "2"});
        p.extra_tables.push_back({"evidence/notes.csv", metadata_schema(MetadataKind::Evidence).header,
                                  {{"note", "note", "entry", "fixture-source", "1", "Read at the next review"}}});
        p.extra_tables.push_back({"aliases/test.csv", metadata_schema(MetadataKind::Alias).header,
                                  {{"alias", "entry", "Alias", "fixture-source", "2"}}});
    }), "The annotations were not added");
    check(editor.draft(), "Annotated mapping digests differ");
    need(editor.apply("Add a weak declaration and a sized symbol", [](Project& p) {
        p.extra_tables.push_back({"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header,
            {{"weak", "weak-external-v1", "entry", "fixture-source", "1",
              R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"}}});
        p.symbols.push_back({"unused", "Unused", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 4});
    }), "The weak declaration was not added");
    check(editor.draft(), "Weak declaration digests differ");
    need(editor.apply("Rename the module", [](Project& p) { p.modules.front().name += " renamed"; }), "The module was not renamed");
    check(editor.draft(), "Module label digests differ");
    need(checked == 8, "Not every mapping state was checked");
}
void descriptive_evidence_reuses_report() {
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Add a provenance source", [](Project& draft) {
        const auto sources = std::ranges::find(draft.extra_tables, "sources.csv", &CsvDocument::path);
        sources->rows.push_back({"fixture-source", "Fixture notes", std::string(64, 'a'), "2"});
    }), "The fixture source was not added");
    f.model = editor.draft();
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "evidence"); };
    d::ImageResultStore store(f.f.root, key(f.model));
    const auto before = f.compare(store);
    need(editor.apply("Add a note", [](Project& draft) {
        draft.extra_tables.push_back({"evidence/notes.csv", metadata_schema(MetadataKind::Evidence).header,
                                      {{"note", "note", "entry", "fixture-source", "1", "Read at the next review"}}});
    }), "The fixture note was not added");
    auto current = key(editor.draft());
    need(current.revision_digest != key(f.model).revision_digest, "The fixture did not change the revision");
    auto loaded = d::ImageResultStore(f.f.root, current).load();
    need(loaded && loaded->entries.size() == 1 && loaded->report.json == before.json && loaded->report.text == before.text,
         "A descriptive evidence row dropped a saved result");
    need(editor.apply("Change an alias", [](Project& draft) {
        draft.extra_tables.push_back({"aliases/test.csv", metadata_schema(MetadataKind::Alias).header,
                                      {{"alias", "entry", "Alias", "fixture-source", "2"}}});
    }), "The fixture alias was not added");
    need(!d::ImageResultStore(f.f.root, key(editor.draft())).load(), "An alias change trusted old rows");

    need(editor.undo() && editor.undo(), "The fixture metadata edits could not be undone");
    need(editor.apply("Add a weak declaration", [](Project& draft) {
        draft.extra_tables.push_back({"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header,
            {{"weak", "weak-external-v1", "entry", "fixture-source", "1",
              R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"}}});
    }), "The fixture weak declaration was not added");
    f.model = editor.draft();
    d::ImageResultStore weak_store(f.f.root, key(f.model));
    const auto weak_before = f.compare(weak_store);
    need(editor.apply("Add a detached note beside weak evidence", [](Project& draft) {
        draft.extra_tables.push_back({"evidence/notes.csv", metadata_schema(MetadataKind::Evidence).header,
            {{"note", "note", "", "fixture-source", "2", "Record of the review meeting"}}});
    }), "The detached note was not added");
    loaded = d::ImageResultStore(f.f.root, key(editor.draft())).load();
    need(loaded && loaded->report.json == weak_before.json && loaded->report.text == weak_before.text,
         "A detached note with shared provenance dropped a saved result");
}
void saved_module_labels_match_a_fresh_report() {
    Fixture f;
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "saved-labels"); };
    d::ImageResultStore store(f.f.root, key(f.model));
    const auto initial = f.compare(store);
    f.options.input_ready = {};
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Rename the module", [](Project& draft) {
        draft.modules.front().name = "Renamed \"unit\"";
    }), "The test did not rename the module");
    const auto renamed = editor.draft();
    const d::ImageResultStore after(f.f.root, key(renamed));
    const auto warm = after.load(true, nullptr, true, {}, &renamed);
    need(warm && warm->module_labels_replayed, "A module rename did not reuse the saved report");
    const auto cold = d::image_mode_report(renamed, f.image, f.options);
    need(warm->report.json == cold.json && warm->report.text == cold.text && cold.json != initial.json,
         "The renamed report does not match a fresh comparison");

    SymbolPatch patch;
    patch.size = std::uint64_t{5};
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize the paired symbol").changed,
         "The test did not resize the paired symbol");
    const auto resized = editor.draft();
    const auto current = d::ImageResultStore(f.f.root, key(resized));
    need(!current.load(true, nullptr, true, {}, &resized), "A resized symbol admitted an old report");
}
void saved_score_history_matches_resized_report() {
    Fixture f;
    f.options.object_result_bytes = 16 * 1024 * 1024;
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "score-history"); };
    d::ImageResultStore store(f.f.root, key(f.model));
    const auto before = f.compare(store);
    f.options.input_ready = {};

    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    SymbolPatch patch;
    patch.size = std::uint64_t{5};
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize the paired symbol").changed,
         "The test did not resize the paired symbol");
    const auto resized = editor.draft();
    const d::ImageResultStore after(f.f.root, key(resized));
    const auto history = after.previous_report(nullptr, true);
    auto expected = d::read_image_report_history(before.json);
    // The file leaves out names that only Locate reads; everything else reads back as the report has it.
    if (expected) d::compact_image_report_history(*expected);
    const auto read = history ? d::read_image_report_history(*history) : std::nullopt;
    need(history && expected && read && history->size() < before.json.size() &&
             Json::parse(*history) == *expected && *read == *d::read_image_report_history(expected->dump()),
         "The resize read the whole report instead of the saved score history");
    f.options.previous_report = history;
    f.options.load_object_result = after.object_loader(resized, nullptr);
    const auto warm = d::image_mode_report(resized, f.image, f.options);
    f.options.previous_report.reset();
    f.options.load_object_result = {};
    const auto cold = d::image_mode_report(resized, f.image, f.options);
    need(warm.objects_computed == 1 && warm.objects_reused == 0 &&
         warm.json == cold.json && warm.text == cold.text, "The resized comparison differs from a fresh comparison");
    const auto before_document = Json::parse(before.json);
    const auto after_document = Json::parse(warm.json);
    need(before_document.at("symbols") != after_document.at("symbols") &&
         before_document.at("summary") != after_document.at("summary"), "The resize did not update the row and totals");
    for (const auto& entry : fs::directory_iterator(after.directory()))
        if (entry.path().extension() == ".history") fs::remove(entry.path());
    const auto fallback = after.previous_report(nullptr, true);
    need(fallback && *fallback == before.json, "The previous report did not supply missing history");
}
void saved_fragment_checks_sizes() {
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Add an unrelated extent", [](Project& draft) {
        draft.symbols.push_back({"unused", "Unused", {}, {}, Rva{0x2000}, SymbolBinding::External,
                                 SymbolKind::Data, 4});
    }), "The unrelated symbol was not added");
    f.model = editor.draft();
    f.options.object_result_bytes = 16 * 1024 * 1024;
    f.options.capture_create_module = f.options.capture_name_proposals = true;
    const auto key = [&](const auto& model, const auto& options) {
        return d::image_store_context(model, f.image, options, "scoped-fragment");
    };
    d::ImageResultStore store(f.f.root, key(f.model, f.options));
    const auto before = f.compare(store);
    need(before.objects_computed == 1 && before.object_results && before.object_results->entries.size() == 1,
         "Fixture did not capture a fragment");
    const auto check = [&](const ProjectReadView& model, d::ImageModeOptions options, std::size_t expected) {
        options.input_ready = {};
        d::ImageResultStore current(f.f.root, key(model, options));
        options.load_object_result = current.object_loader(model, nullptr);
        const auto warm = d::image_mode_report(model, f.image, options);
        options.load_object_result = {};
        const auto cold = d::image_mode_report(model, f.image, options);
        need(warm.objects_reused == expected && warm.objects_computed == 1 - expected,
             "The saved fragment was admitted for the wrong mapping");
        need(warm.json == cold.json && warm.text == cold.text, "Fragment reuse changed the report bytes");
    };
    check(f.model, f.options, 1);
    const auto saved = store.load();
    need(saved.has_value(), "The initial report was not saved");
    store.remember_label_inputs(*saved);
    need(editor.apply("Rename the module", [](Project& draft) {
        draft.modules.front().name = "Renamed unit";
    }), "The fixture module was not renamed");
    auto label_options = f.options;
    label_options.input_ready = {};
    label_options.object_result_bytes = 0;
    d::ImageResultStore relabelled(f.f.root, key(editor.draft(), label_options));
    need(relabelled.prepare_label_inputs(store, nullptr), "The fixture label report could not reuse stored inputs");
    relabelled.finish(d::image_mode_report(editor.draft(), f.image, label_options));
    check(editor.draft(), f.options, 1);
    SymbolPatch patch;
    patch.size = std::uint64_t{3};
    editor.apply(std::vector<Operation>{SymbolOperation{"unused", EditMode::Update, patch}}, "Resize unrelated extent");
    check(editor.draft(), f.options, 1);
    auto masked = f.options;
    masked.masks = false;
    check(editor.draft(), masked, 0);
    auto typed = f.options;
    typed.discover_type_servers = !typed.discover_type_servers;
    check(editor.draft(), typed, 0);
    auto preferences = f.options;
    preferences.preferences = DiffPreferences{};
    preferences.preferences->padding = "report";
    check(editor.draft(), preferences, 0);
    patch.size = std::uint64_t{5};
    editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize paired symbol");
    check(editor.draft(), f.options, 0);
}
void saved_fragment_checks_neighbour_boundary() {
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Infer an extent from the next symbol", [](Project& draft) {
        draft.symbols.front().contribution_id.clear();
        draft.symbols.front().size.reset();
        draft.symbols.push_back({"boundary", "Boundary", {}, {}, Rva{0x1006}, SymbolBinding::External,
                                 SymbolKind::Function, 1});
    }), "The fixture extent was not set up");
    f.model = editor.draft();
    f.options.object_result_bytes = 16 * 1024 * 1024;
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "boundary"); };
    d::ImageResultStore store(f.f.root, key(f.model));
    const auto before = f.compare(store);
    f.options.input_ready = {};
    f.options.load_object_result = store.object_loader(f.model, nullptr);
    need(d::image_mode_report(f.model, f.image, f.options).objects_reused == 1, "Expected a reusable fragment before the move");
    SymbolPatch patch;
    patch.rva = Rva{0x1004};
    editor.apply(std::vector<Operation>{SymbolOperation{"boundary", EditMode::Update, patch}}, "Move neighbouring boundary");
    const auto changed = editor.draft();
    d::ImageResultStore next(f.f.root, key(changed));
    f.options.load_object_result = next.object_loader(changed, nullptr);
    const auto warm = d::image_mode_report(changed, f.image, f.options);
    f.options.load_object_result = {};
    const auto cold = d::image_mode_report(changed, f.image, f.options);
    need(warm.objects_reused == 0 && warm.objects_computed == 1, "A moved boundary reused a stale fragment");
    need(warm.json == cold.json && warm.text == cold.text && warm.json != before.json, "The boundary did not refresh the result");
}
void saved_fragment_checks_shared_mapping() {
    Fixture f(true);
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Add an opaque type", [](Project& draft) {
        draft.types.push_back({"opaque", "Opaque data", 4, 4, {}});
        draft.symbols.back().type_id = "opaque";
    }), "The fixture type was not added");
    f.model = editor.draft();
    f.options.object_result_bytes = 16 * 1024 * 1024;
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "shared-mapping"); };
    d::ImageResultStore store(f.f.root, key(f.model));
    f.compare(store);
    need(bool(store.object_loader(f.model, nullptr)), "The fixture fragment was not saved");
    const auto miss = [&](std::string description, const auto& edit) {
        need(editor.apply(description, edit), description + " did not change the fixture");
        const auto model = editor.draft();
        need(!d::ImageResultStore(f.f.root, key(model)).object_loader(model, nullptr),
             description + " trusted the old fragment");
        need(editor.undo(), description + " could not be undone");
    };
    miss("Move the section boundary", [](Project& draft) { --draft.sections.front().end; });
    miss("Change the module object path", [](Project& draft) { draft.modules.front().object_path = "moved.obj"; });
    miss("Resize the contribution", [](Project& draft) { ++draft.contributions.front().size; });
    miss("Remove the mapped relocation", [](Project& draft) { draft.references.clear(); });
    miss("Resize the opaque type", [](Project& draft) { draft.types.front().size = 8; });
}
// The original holds _Table+4 at a field the mapping has no reference for, and your object points at its own _Table+4.
void saved_fragment_checks_symbols_before_an_observed_address() {
    Fixture f;
    auto bytes = read_binary(f.f.image_path);
    bytes[0x200] = std::byte{0xa1};
    testing::put32(bytes, 0x201, 0x402004);
    testing::PdbDiffFixture::write(f.f.image_path, bytes);
    f.image = load_pe(f.f.image_path);
    auto project = create_project(f.image, "Observed addend", "original.exe");
    const auto section = [&](std::uint32_t rva) { return std::ranges::find(project.sections, Rva{rva}, &LogicalSection::start)->id; };
    project.modules = f.f.project.modules;
    project.contributions = {{"code", "unit", section(0x1000), Rva{0x1000}, 6, SectionKind::Code, 1},
                             {"table-data", "unit", section(0x2000), Rva{0x2000}, 0x10, SectionKind::ReadOnlyData, 4}};
    project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
                       {"table", "_Table", {}, "table-data", Rva{0x2000}, SymbolBinding::Local, SymbolKind::Data, 0x10}};
    f.f.root = f.temp.path() / "observed";
    save_project_new(project, f.f.root);
    testing::PdbDiffFixture::write(f.f.object_path, emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{f.image.read(Rva{0x1000}, 6)}},
         {"rdata", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{f.image.read(Rva{0x2000}, 0x10)}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
         {"table", "_Table", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"rdata", 0}, {}}},
        {{"field", "text", 1, RelocationKind::Dir32, "table", 4}})).bytes);
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    f.model = editor.draft();
    f.options.object_result_bytes = 16 * 1024 * 1024;
    f.options.detail_bytes = 0;
    const auto key = [&](const auto& model) { return d::image_store_context(model, f.image, f.options, "observed"); };
    const auto entry = [](const d::ImageModeReport& report) {
        const auto document = Json::parse(report.json);
        return *std::ranges::find_if(document.at("symbols"), [](const Json& row) { return row.value("symbol_id", Json()) == "entry"; });
    };
    const auto observed = [&](const d::ImageModeReport& report, const std::string& target, int addend) {
        const auto row = entry(report);
        need(row.value("observed_references", 0) == 1 && row.at("observed")[0].at("target") == target &&
                 row.at("observed")[0].at("addend") == addend,
             "The field was not read as " + target + "+" + std::to_string(addend) + ": " + row.dump());
        need(row.at("code_only_percent") == 100.0 && row.at("strict_percent").get<double>() < 100, "The observed field was not a mapping cause");
    };
    d::ImageResultStore store(f.f.root, key(f.model));
    const auto before = f.compare(store);
    observed(before, "_Table", 4);
    const auto saved = store.load();
    need(saved && saved->report.json == before.json && saved->report.text == before.text, "The observed addend changed in the saved report");
    f.options.input_ready = {};
    f.options.load_object_result = store.object_loader(f.model, nullptr);
    const auto same = d::image_mode_report(f.model, f.image, f.options);
    need(same.objects_reused == 1 && same.json == before.json && same.text == before.text, "The saved result did not give the same report");

    SymbolPatch between;
    between.name = "_Between"; between.rva = Rva{0x2002}; between.contribution_id = "table-data"; between.size = std::uint64_t{0xe};
    between.binding = SymbolBinding::Local; between.kind = SymbolKind::Data;
    need(editor.apply(std::vector<Operation>{SymbolOperation{"between", EditMode::Add, between}}, "Add a symbol before the address").changed,
         "The symbol was not added");
    const auto changed = editor.draft();
    d::ImageResultStore next(f.f.root, key(changed));
    need(!next.load(), "A symbol before the observed address kept the saved report");
    f.options.load_object_result = next.object_loader(changed, nullptr);
    const auto warm = d::image_mode_report(changed, f.image, f.options);
    f.options.load_object_result = {};
    const auto cold = d::image_mode_report(changed, f.image, f.options);
    need(warm.objects_reused == 0 && warm.objects_computed == 1, "A symbol before the observed address reused a stale fragment");
    need(warm.json == cold.json && warm.text == cold.text, "The refreshed report differs from a fresh one");
    observed(cold, "_Between", 2);
}
void previous_differing() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "history"));
    f.compare(store); f.compare(store);
    need(store.load()->entries.front().previous_differing.is_null(), "An unchanged result created history");
    const auto old = store.load()->entries.front();
    auto bytes = read_binary(f.f.object_path);
    const auto object = d::parse_coff(bytes);
    bytes[object.sections().front().raw_offset + 1] = std::byte{2};
    { std::ofstream out(f.f.object_path, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
    f.compare(store);
    auto changed = store.load(); need(changed.has_value(), "Changed result did not load");
    const auto previous = changed->entries.front().previous_differing;
    need(previous.is_object() && previous.at("rows") == old.rows && previous.at("previous_differing").is_null(), "Previous differing entry was lost or recursive");
    f.compare(store);
    need(store.load()->entries.front().previous_differing == previous, "Repeating a result replaced its previous differing entry");
}
void unchanged_results_leave_object_files_untouched() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "unchanged"));
    d::ImageStoreWork cold;
    f.compare(store, &cold);
    std::map<fs::path, fs::file_time_type> files;
    for (const auto& file : fs::directory_iterator(store.directory())) {
        if (file.path().filename().string().size() != 69 || file.path().extension() != ".json") continue;
        fs::last_write_time(file.path(), fs::file_time_type::clock::now() - std::chrono::hours(1));
        files.emplace(file.path(), fs::last_write_time(file.path()));
    }
    need(!files.empty(), "The comparison saved no object files");
    d::ImageStoreWork unchanged;
    f.compare(store, &unchanged);
    need(cold.objects_serialized == files.size() &&
         unchanged.objects_serialized == 0 && unchanged.objects_reused == files.size(),
         "An unchanged object was serialized again");
    need(unchanged.entries_unchanged == files.size() && unchanged.previous_objects == d::ImageStoreWork::Duration{},
         "An unchanged object's saved record was read again");
    std::size_t objects = 0;
    for (const auto& file : fs::directory_iterator(store.directory())) {
        if (file.path().filename().string().size() != 69 || file.path().extension() != ".json") continue;
        ++objects;
        need(files.contains(file.path()) && file.last_write_time() == files.at(file.path()),
             "The unchanged comparison rewrote an object file");
    }
    need(objects == files.size() && store.load().has_value(), "The unchanged comparison lost its store");
}
void one_rebuilt_input_only_serializes_the_changed_record() {
    Fixture f;
    const auto objects = f.f.object_path.parent_path();
    const auto second = objects / "second.obj";
    fs::copy_file(f.f.object_path, second);
    f.options.rebuilt_object.reset();
    f.options.input_unit.reset();
    f.options.rebuilt_root = objects;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "rebuilt-input"));
    d::ImageStoreWork first;
    f.compare(store, &first);
    need(first.objects_serialized == 2, "Two inputs must be stored cold");

    fs::last_write_time(second, fs::last_write_time(second) + std::chrono::seconds(2));
    d::ImageStoreWork next;
    const auto report = f.compare(store, &next);
    const auto reopened = store.load();
    need(next.objects_serialized == 1 && next.objects_reused == 1 && next.entries_unchanged == 1,
         "The unchanged input was serialized again");
    need(reopened && reopened->entries.size() == 2 && reopened->report.json == report.json,
         "The reopened report did not match the refresh");
}
void fragments_cover_results_the_memory_limit_dropped() {
    Fixture f;
    const auto objects = f.f.object_path.parent_path();
    const auto second = objects / "second.obj", third = objects / "third.obj";
    fs::copy_file(f.f.object_path, second);
    fs::copy_file(f.f.object_path, third);
    f.options.rebuilt_object.reset();
    f.options.input_unit.reset();
    f.options.rebuilt_root = objects;
    // Too small to keep any result in memory: each is saved when its object finishes instead.
    f.options.object_result_bytes = 1;
    const auto context = d::image_store_context(f.model, f.image, f.options, "dropped-results");
    d::ImageResultStore store(f.f.root, context);
    const auto first = f.compare(store);
    need(first.objects_computed == 3 && first.object_results && first.object_results->entries.empty(),
         "The fixture kept a result in memory");
    need(store.fragment_work().written == 3 && store.fragment_work().refused == 0, "A finished object was not saved");
    std::ifstream summary(store.directory() / "summary.json", std::ios::binary);
    const auto manifest = Json::parse(summary);
    summary.close();
    need(manifest.at("payload").at("fragments").size() == 3, "The manifest did not list every saved result");
    // An unlisted result saved by a comparison that runs now stays; an old unlisted one goes.
    const auto running = store.directory() / (std::string(64, 'a') + ".fragment");
    const auto orphan = store.directory() / (std::string(64, 'b') + ".fragment");
    for (const auto& file : {running, orphan}) std::ofstream(file, std::ios::binary) << "x";
    fs::last_write_time(running, fs::file_time_type::clock::now() + std::chrono::hours(1));
    fs::last_write_time(orphan, fs::file_time_type::clock::now() - std::chrono::hours(1));

    fs::last_write_time(second, fs::last_write_time(second) + std::chrono::seconds(2));
    d::ImageResultStore next(f.f.root, context);
    f.options.load_object_result = next.object_loader(f.model, nullptr);
    const auto refreshed = f.compare(next);
    need(refreshed.objects_computed == 1 && refreshed.objects_loaded == 2 && refreshed.objects_reused == 2,
         "The unchanged objects were compared again");
    need(next.fragment_work().written == 1 && next.fragment_work().already_saved == 2,
         "An unchanged object's saved result was written again");
    need(fs::exists(running) && !fs::exists(orphan), "Saving removed a running comparison's result or kept an orphan");
    auto cold = f.options;
    cold.load_object_result = {};
    cold.input_ready = {};
    cold.object_result_bytes = 0;
    const auto expected = d::image_mode_report(f.model, f.image, cold);
    need(refreshed.json == expected.json && refreshed.text == expected.text, "Saved results changed the report");
    fs::remove(running);
}
void unchanged_objects_reuse_their_size_digests() {
    Fixture f;
    const auto objects = f.f.object_path.parent_path();
    const auto second = objects / "second.obj";
    fs::copy_file(f.f.object_path, second);
    f.options.rebuilt_object.reset();
    f.options.input_unit.reset();
    f.options.rebuilt_root = objects;
    f.options.object_result_bytes = 64 * 1024 * 1024;
    const auto context = d::image_store_context(f.model, f.image, f.options, "size-digests");
    d::ImageResultStore store(f.f.root, context);
    const auto start = d::image_object_mapping_size_passes();
    const auto first = f.compare(store);
    need(d::image_object_mapping_size_passes() > start, "The fixture does not digest symbol sizes per object");
    need(first.object_results && first.object_results->entries.size() == 2, "The fixture did not keep its results");
    const auto before = d::image_object_mapping_size_passes();
    fs::last_write_time(second, fs::last_write_time(second) + std::chrono::seconds(2));
    d::ImageResultStore next(f.f.root, context);
    f.options.previous_object_results = first.object_results;
    const auto refreshed = f.compare(next);
    need(refreshed.objects_reused == 1 && refreshed.objects_computed == 1, "The refresh did not reuse the unchanged object");
    need(d::image_object_mapping_size_passes() - before <= 1, "An unchanged object's size digest was computed again");
    need(next.fragment_work().already_saved == 1, "The unchanged object's saved result was not found");
    auto cold = f.options;
    cold.previous_object_results.reset();
    cold.input_ready = {};
    cold.object_result_bytes = 0;
    const auto expected = d::image_mode_report(f.model, f.image, cold);
    need(refreshed.json == expected.json && refreshed.text == expected.text, "Reused size digests changed the report");
    // A changed revision has other records: its digests are computed again.
    detail::RevisionEditor editor(load_project_snapshot(f.f.root));
    need(editor.apply("Rename a symbol",[](Project& p){p.symbols.front().name+="_renamed";}),"Edit refused");
    f.model = editor.draft();
    const auto passes = d::image_object_mapping_size_passes();
    d::ImageResultStore third(f.f.root, d::image_store_context(f.model, f.image, f.options, "size-digests"));
    f.options.previous_object_results = refreshed.object_results;
    (void)f.compare(third);
    need(d::image_object_mapping_size_passes() > passes, "An edited revision reused the size digests of the one before");
}
void interrupted_manifest_preserves_previous_store() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "interrupted"));
    const auto first = f.compare(store);
    auto bytes = read_binary(f.f.object_path);
    const auto object = d::parse_coff(bytes);
    bytes[object.sections().front().raw_offset + 1] = std::byte{2};
    testing::PdbDiffFixture::write(f.f.object_path, bytes);
    const auto changed = d::image_mode_report(f.model, f.image, f.options);
    need(changed.json != first.json, "The changed object produced the same report");

    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto& progress) {
        if (progress.phase == "publishing") stop.request_stop();
    };
    bool cancelled = false;
    try { store.finish(changed, false, &control); }
    catch (const TaskCancelled&) { cancelled = true; }
    const auto kept = store.load();
    need(cancelled && kept && kept->report.json == first.json && store.load(kept->entries.front().key),
         "Interrupting manifest publication lost the previous report");
    for (const auto& file : fs::directory_iterator(store.directory()))
        need(file.path().filename().string().find(".tmp-") == std::string::npos, "Interrupted writer left a temporary file");
    const auto retried = f.compare(store);
    const auto loaded = store.load();
    need(loaded && loaded->report.json == retried.json, "Retry did not publish the changed result");
}
void concurrent_writers() {
    Fixture f;
    const auto context = d::image_store_context(f.model, f.image, f.options, "writer-a");
    auto other_context = context; other_context.tool_identity = "writer-b";
    d::ImageResultStore a(f.f.root, context), b(f.f.root, other_context);
    d::ImageInputUpdate update;
    f.options.input_ready = [&](const auto& value) { update = value; };
    const auto report = d::image_mode_report(f.model, f.image, f.options);
    const auto writer = [&](d::ImageResultStore& store) {
        for (unsigned n = 0; n != 8; ++n) {
            try { store.put(update); store.finish(report); } catch (const std::exception&) {}
        }
    };
    std::thread first([&] { writer(a); }), second([&] { writer(b); });
    first.join(); second.join();
    for (const auto* store : {&a, &b}) {
        if (const auto loaded = store->load())
            need(loaded->report.json == report.json, "Racing stores mixed reports");
    }
    a.put(update); a.finish(report);
    need(a.load().has_value(), "Results could not recover after concurrent writers");
    for (const auto& file : fs::directory_iterator(a.directory()))
        need(file.path().filename().string().find(".tmp-") == std::string::npos, "A writer left a partial file");
}
void scaling() {
    std::vector<std::size_t> load_work, stale_work, collect_work;
    for (const unsigned count : {32u, 64u}) {
        Fixture f;
        const auto objects = f.temp.path() / "objects"; fs::create_directory(objects);
        for (unsigned n = 0; n < count; ++n) fs::copy_file(f.f.object_path, objects / (std::to_string(n) + ".obj"));
        f.options.rebuilt_object.reset(); f.options.input_unit.reset(); f.options.rebuilt_root = objects;
        d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "scaling"));
        const auto first = f.compare(store);
        const auto start = store.work(); const auto loaded = store.load();
        need(loaded.has_value() && loaded->entries.size() == count, "Scaling store lost objects");
        load_work.push_back(store.work() - start);
        std::size_t work = 0;
        { Observe observe;
          const auto stale = d::ImageResultStore::stale(*loaded, objects, &work);
          need(reads == 0 && std::ranges::none_of(stale, [](bool v) { return v; }), "Scaling stale check opened an output"); }
        stale_work.push_back(work);
        f.options.input_ready = {}; f.options.retained = first.inputs; f.options.changed_only = true;
        const auto before = d::image_collect_work();
        { Observe observe;
          const auto partial = d::image_mode_report(f.model, f.image, f.options);
          need(reads == 0 && partial.json == first.json, "Scaling partial collect reread unchanged inputs"); }
        collect_work.push_back(static_cast<std::size_t>(d::image_collect_work() - before));
    }
    need(load_work[1] <= 2 * load_work[0] && stale_work[1] <= 2 * stale_work[0] && collect_work[1] <= 2 * collect_work[0],
         "Store load, stale or partial collect visits grow faster than linearly");
    std::cout << "32/64 objects: load " << load_work[0] << '/' << load_work[1]
              << ", stale " << stale_work[0] << '/' << stale_work[1]
              << ", collect " << collect_work[0] << '/' << collect_work[1] << '\n';
}
void saved_inputs_recheck_only_changed_objects() {
    Fixture f;
    const auto objects = f.temp.path() / "saved-objects"; fs::create_directory(objects);
    const auto first = objects / "first.obj", second = objects / "second.obj";
    fs::copy_file(f.f.object_path, first); fs::copy_file(f.f.object_path, second);
    f.options.rebuilt_object.reset(); f.options.input_unit.reset(); f.options.rebuilt_root = objects;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "saved-inputs"));
    f.options.input_ready = [&](const auto& update) { store.put(update); };
    const auto before = d::image_mode_report(f.model, f.image, f.options); store.finish(before, true);
    auto bytes = read_binary(second); const auto object = d::parse_coff(bytes);
    bytes[object.sections().front().raw_offset + 1] = std::byte{2};
    { std::ofstream out(second, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
    fs::last_write_time(second, fs::last_write_time(second) + std::chrono::seconds(2));
    const auto retained = store.load_inputs(f.model);
    need(retained.valid(), "A changed stamp discarded unchanged saved objects");
    f.options.input_ready = {}; f.options.previous_inputs = retained; f.options.changed_only = true;
    d::ImageModeReport partial;
    { Observe observe; partial = d::image_mode_report(f.model, f.image, f.options);
      need(reads == 1, "Restoring saved inputs read more than the changed object"); }
    f.options.previous_inputs = {}; f.options.changed_only = false;
    const auto full = d::image_mode_report(f.model, f.image, f.options);
    need(partial.json == full.json && partial.text == full.text, "Saved partial collection changed rows or coverage");
}
void saved_inputs_restore_surviving_objects_and_touch_use() {
    Fixture f;
    const auto objects = f.temp.path() / "partial-saved"; fs::create_directory(objects);
    fs::copy_file(f.f.object_path, objects / "first.obj");
    auto bytes = read_binary(f.f.object_path); const auto parsed = d::parse_coff(bytes);
    bytes[parsed.sections().front().raw_offset + 1] = std::byte{2};
    { std::ofstream out(objects / "second.obj", std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    f.options.rebuilt_object.reset(); f.options.input_unit.reset(); f.options.rebuilt_root = objects;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "partial-saved"));
    f.options.input_ready = [&](const auto& update) { store.put(update); };
    const auto report = d::image_mode_report(f.model, f.image, f.options); store.finish(report, true);
    auto files = std::vector<fs::path>{};
    for (const auto& file : fs::directory_iterator(store.directory() / "inputs")) files.push_back(file.path());
    need(files.size() == 2, "Two different retained objects required");
    const auto old = fs::file_time_type::clock::now() - std::chrono::hours(24);
    fs::last_write_time(files[1], old);
    const auto full = store.load_inputs(f.model);
    need(full.valid() && fs::last_write_time(files[1]) > old, "Using a capsule did not update its LRU time");
    fs::remove(files[0]);
    const auto retained = store.load_inputs(f.model);
    need(retained.valid() && retained.resident_count() == 1, "One missing capsule discarded the surviving object");
    f.options.input_ready = {}; f.options.previous_inputs = retained; f.options.changed_only = true;
    Observe observe;
    const auto partial = d::image_mode_report(f.model, f.image, f.options);
    need(reads == 1 && partial.json == report.json, "Partial saved restore must reread only the evicted object");
}
void cache_evicts_an_orphan_before_live_inputs() {
    Fixture f;
    d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "orphan-first"));
    f.options.input_ready = [&](const auto& update) { store.put(update); };
    const auto report = d::image_mode_report(f.model, f.image, f.options); store.finish(report, true);
    const auto orphan = store.directory() / "inputs" / (std::string(64, 'a') + ".input");
    { std::ofstream file(orphan, std::ios::binary); file.seekp(512ull * 1024 * 1024); file.put('x'); }
    fs::last_write_time(orphan, fs::file_time_type::clock::now() + std::chrono::hours(24));
    f.options.previous_inputs = report.inputs; f.options.reuse_inputs = true;
    const auto reused = d::image_mode_report(f.model, f.image, f.options); store.finish(reused, true);
    need(!fs::exists(orphan) && store.load_inputs(f.model).fully_resident(), "An unreferenced capsule evicted an unchanged live object");
}
void old_context_files_are_pruned() {
    Fixture f;
    std::size_t first = 0, last = 0;
    for (unsigned n = 0; n < 8; ++n) {
        d::ImageResultStore store(f.f.root, d::image_store_context(f.model, f.image, f.options, "tool-" + std::to_string(n)));
        f.options.input_ready = [&](const auto& update) { store.put(update); };
        const auto report = d::image_mode_report(f.model, f.image, f.options); store.finish(report, true);
        need(store.load().has_value(), "Current report was pruned");
        std::size_t files = 0; for (const auto& file : fs::directory_iterator(store.directory())) if (file.is_regular_file()) ++files;
        if (!n) first = files; last = files;
    }
    need(last <= first + 1, "Old contexts left an unbounded entry/report history");
}
void long_cache_path() {
    Fixture f;
    const auto root=f.temp.path()/std::string(100,'a')/std::string(100,'b')/std::string(100,'c');
    d::ImageResultStore store(root,d::image_store_context(f.model,f.image,f.options,"long-cache"));
    f.options.input_ready = [&](const auto& update) { store.put(update); };
    const auto report = d::image_mode_report(f.model, f.image, f.options);
    store.finish(report, true);
    Observe observe;
    const auto loaded = store.load();
    need(loaded && loaded->report.json == report.json && reads == 0,
         "A deep results folder could not be saved and opened without reading objects");
    const auto inputs = store.load_inputs(f.model);
    need(inputs.fully_resident() && inputs.resident_count() == 1 && reads == 0,
         "A deep results folder could not restore its captured object");
}
}
int main(int argc, char** argv) {
    return diffzilla::test::run(
        argc, argv,
        {{"refreshing_one_object_in_a_named_library_stays_compared",
          refreshing_one_object_in_a_named_library_stays_compared},
         {"relative_library_on_a_network_project_needs_consent",
          relative_library_on_a_network_project_needs_consent},
         {"single_relative_library_folder_names_only_the_selected_file",
          single_relative_library_folder_names_only_the_selected_file},
         {"unreadable_library_subfolder_drops_the_whole_entry",
          unreadable_library_subfolder_drops_the_whole_entry},
         {"library_descendants_pass_the_path_guard", library_descendants_pass_the_path_guard},
         {"library_listing_is_cached_and_single_object_does_not_walk",
          library_listing_is_cached_and_single_object_does_not_walk},
         {"single_library_reports_the_missing_list_entry", single_library_reports_the_missing_list_entry},
         {"library_list_digest_keeps_parent_components", library_list_digest_keeps_parent_components},
         {"library_network_gate_before_any_probe", library_network_gate_before_any_probe},
         {"named_library_paths_and_moved_library", named_library_paths_and_moved_library},
         {"library_list_keeps_loose_results_and_invalidates_members",
          library_list_keeps_loose_results_and_invalidates_members},
         {"path_settings_context_resolves_ids", path_settings_context_resolves_ids},
         {"unchanged_objects_reuse_their_size_digests", unchanged_objects_reuse_their_size_digests},
         {"revision_digests_are_computed_once_per_revision", revision_digests_are_computed_once_per_revision},
         {"cache_evicts_an_orphan_before_live_inputs", cache_evicts_an_orphan_before_live_inputs},
         {"old_context_files_are_pruned", old_context_files_are_pruned},
         {"saved_inputs_restore_surviving_objects_and_touch_use",
          saved_inputs_restore_surviving_objects_and_touch_use},
         {"saved_inputs_recheck_only_changed_objects", saved_inputs_recheck_only_changed_objects},
         {"long_cache_path", long_cache_path},
         {"empty_archive_inventory", empty_archive_inventory},
         {"open_without_reads", open_without_reads},
         {"omitted_rows_are_in_the_report_only", omitted_rows_are_in_the_report_only},
         {"raw_name_bytes", raw_name_bytes},
         {"every_key_part", every_key_part},
         {"contexts_from_real_inputs", contexts_from_real_inputs},
         {"results_saved_by_the_previous_report_version_are_compared_again",
          results_saved_by_the_previous_report_version_are_compared_again},
         {"corrupt_is_absent", corrupt_is_absent},
         {"stamp_only", stamp_only},
         {"history_projection_follows_the_scan_and_stops_at_its_limit",
          history_projection_follows_the_scan_and_stops_at_its_limit},
         {"a_changed_object_refuses_saved_results_before_reading_them",
          a_changed_object_refuses_saved_results_before_reading_them},
         {"unsaved_mapping_invalidates", unsaved_mapping_invalidates},
         {"descriptive_evidence_reuses_report", descriptive_evidence_reuses_report},
         {"annotations_reuse_saved_results", annotations_reuse_saved_results},
         {"saved_module_labels_match_a_fresh_report", saved_module_labels_match_a_fresh_report},
         {"one_pass_revision_digests_match_each_digest", one_pass_revision_digests_match_each_digest},
         {"saved_score_history_matches_resized_report", saved_score_history_matches_resized_report},
         {"saved_fragment_checks_sizes", saved_fragment_checks_sizes},
         {"saved_fragment_checks_neighbour_boundary", saved_fragment_checks_neighbour_boundary},
         {"saved_fragment_checks_shared_mapping", saved_fragment_checks_shared_mapping},
         {"saved_fragment_checks_symbols_before_an_observed_address",
          saved_fragment_checks_symbols_before_an_observed_address},
         {"scaling", scaling},
         {"previous_differing", previous_differing},
         {"unchanged_results_leave_object_files_untouched", unchanged_results_leave_object_files_untouched},
         {"one_rebuilt_input_only_serializes_the_changed_record", one_rebuilt_input_only_serializes_the_changed_record},
         {"fragments_cover_results_the_memory_limit_dropped", fragments_cover_results_the_memory_limit_dropped},
         {"interrupted_manifest_preserves_previous_store", interrupted_manifest_preserves_previous_store},
         {"concurrent_writers", concurrent_writers}});
}
