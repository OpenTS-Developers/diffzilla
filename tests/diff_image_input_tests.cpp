#include "diff_image_mode.hpp"
#include "create_module.hpp"
#include "diff_image_store.hpp"
#include "diff_image_normalization_cache.hpp"
#include "diff_image_object_result.hpp"
#include "diff_replicated_adoption.hpp"
#include "diff_replica_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/listing.hpp"
#include "project_finish_cache.hpp"
#include "project_listing_cache.hpp"
#include "revision_editor.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "input_read_wait.hpp"
#include "output_reads.hpp"
#include "project_read_access.hpp"
#include <chrono>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::need;
std::size_t output_reads = 0;
struct ReadScope {
    ReadScope() { output_reads = 0; detail::set_output_read_observer([](auto, const auto&) { ++output_reads; }); }
    ~ReadScope() { detail::set_output_read_observer(nullptr); }
};
void partial_collect(const fs::path& root, bool discover = false)
{
    testing::DiffFixture f(root, true);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    fs::copy_file(f.object_path, objects / "other.obj");
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_root = objects;
    options.discover_type_servers = discover;
    options.input_cache_bytes = 4 * 1024 * 1024;
    auto previous = d::image_mode_report(model, image, options);
    for (unsigned edit = 0; edit != 6; ++edit) {
        if (edit == 0) fs::copy_file(f.object_path, objects / "new.obj");
        if (edit == 1) {
            auto bytes = read_binary(objects / "unit.obj");
            const auto object = d::parse_coff(bytes);
            bytes[object.sections().front().raw_offset + 1] ^= std::byte{1};
            testing::PdbDiffFixture::write(objects / "unit.obj", bytes);
            fs::last_write_time(objects / "unit.obj", fs::last_write_time(objects / "unit.obj") + std::chrono::seconds(1));
        }
        if (edit == 2) fs::remove(objects / "new.obj");
        if (edit == 3) fs::rename(objects / "other.obj", objects / "renamed.obj");
        if (edit == 4) fs::remove(objects / "renamed.obj");
        if (edit == 5) fs::copy_file(f.object_path, objects / "another.obj");
        options.retained = previous.inputs; options.changed_only = true;
        d::ImageModeReport partial;
        { ReadScope observe; partial = d::image_mode_report(model, image, options);
          need(output_reads == (edit == 2 || edit == 4 ? 0 : 1), "Partial collect did not read exactly the changed object"); }
        auto full_options = options; full_options.changed_only = false; full_options.retained = {};
        const auto full = d::image_mode_report(model, image, full_options);
        need(partial.json == full.json && partial.text == full.text, "Partial collect differs from full collect");
        previous = std::move(partial);
    }
}
void context_edit_collects(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto objects = root / "objects"; fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_root = objects;
    auto previous = d::image_mode_report(editor.draft(), image, options);
    for (const bool outside : {true, false}) {
        const auto file = f.object_path.generic_u8string();
        const std::string name(reinterpret_cast<const char*>(file.data()), file.size());
        editor.update_diff_configuration("Object selection", parse_diff_configuration({}, outside
            ? "schema_version=1\n[units.unit]\nobject_path='" + name + "'\n" : "schema_version=1\n"));
        options.previous_inputs = previous.inputs; options.reuse_inputs = true;
        d::ImageModeReport partial;
        { ReadScope observe; partial = d::image_mode_report(editor.draft(), image, options);
          need(output_reads == (outside ? 1 : 0), "Object-path edit read unchanged compiler outputs"); }
        auto cold = options; cold.previous_inputs = {}; cold.reuse_inputs = false;
        const auto full = d::image_mode_report(editor.draft(), image, cold);
        need(partial.json == full.json && partial.text == full.text, "Context edit replay differs from cold collect");
        previous = partial;
    }
}
void partial_collect_rechecks_discovered_pdb(const fs::path& root)
{
    testing::PdbDiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    options.discover_type_servers = true;
    const auto first = d::image_mode_report(model, image, options);
    const auto stamp = fs::last_write_time(f.object_path);
    options.retained = first.inputs;
    options.changed_only = true;
    {
        ReadScope observe;
        const auto unchanged = d::image_mode_report(model, image, options);
        need(output_reads == 0 && unchanged.json == first.json,
             "Refresh reread an unchanged object whose type PDB is still missing");
    }
    testing::PdbDiffFixture::write(root / "embedded.pdb", testing::PdbDiffFixture::pdb(0x6ad81982, 1));
    d::ImageModeReport partial;
    {
        ReadScope observe;
        partial = d::image_mode_report(model, image, options);
        need(output_reads == 2, "Discovery must recapture the named-PDB object and the newly available PDB");
    }
    need(fs::last_write_time(f.object_path) == stamp && partial.json != first.json,
         "New PDB evidence was ignored for an unchanged COFF stamp");
    options.retained = {};
    options.changed_only = false;
    const auto full = d::image_mode_report(model, image, options);
    need(partial.json == full.json && partial.text == full.text,
         "Partial discovery differs from a fresh full collect");
}
// A PDB beside the object with another signature is refused. While its stamp is the same, a refresh and the
// saved results reuse the object; a touched, rewritten, removed or new PDB makes the object compared again.
void refused_discovered_pdb_is_reused_until_it_changes(const fs::path& root)
{
    testing::PdbDiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    const auto pdb = root / "embedded.pdb";
    const auto objects = f.object_path.parent_path();
    const auto write_pdb = [&](std::uint32_t signature, int seconds) {
        testing::PdbDiffFixture::write(pdb, testing::PdbDiffFixture::pdb(signature, 1));
        fs::last_write_time(pdb, fs::last_write_time(pdb) + std::chrono::seconds(seconds));
    };
    write_pdb(7, 0);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    options.discover_type_servers = true;
    d::ImageResultStore store(f.root, d::image_store_context(model, image, options, "refused-pdb"));
    options.input_ready = [&](const auto& update) { store.put(update, &model); };
    const auto first = d::image_mode_report(model, image, options);
    store.finish(first);
    options.input_ready = {};
    need(Json::parse(first.json).at("inputs").at(0).at("type_discovery_problem").get<std::string>().find(
             "signature mismatch") != std::string::npos,
         "The fixture PDB was not refused for its signature");
    const auto saved = store.load(true, nullptr, false, {}, nullptr, &objects);
    need(saved && saved->entries.size() == 1 && saved->entries.front().key.type_discovery.refused.size() == 1 &&
             store.load(saved->entries.front().key),
         "Results with a refused PDB were not saved or not loaded again");
    // An entry saved before refused PDBs had stamps has none, so the refused file there makes it stale.
    auto older = *saved;
    older.entries.front().key.type_discovery.refused.clear();
    need(std::ranges::none_of(d::ImageResultStore::stale(*saved, objects), [](bool value) { return value; }) &&
             std::ranges::any_of(d::ImageResultStore::stale(older, objects), [](bool value) { return value; }) &&
             !store.load(older.entries.front().key),
         "An entry without refused PDB stamps was reused");
    auto previous = first;
    const auto refresh = [&](std::size_t reads, const char* message) {
        options.retained = previous.inputs;
        options.changed_only = true;
        d::ImageModeReport partial;
        {
            ReadScope observe;
            partial = d::image_mode_report(model, image, options);
            need(output_reads == reads, message);
        }
        auto cold = options;
        cold.retained = {};
        cold.changed_only = false;
        const auto full = d::image_mode_report(model, image, cold);
        need(partial.json == full.json && partial.text == full.text, "A refresh differs from a fresh full collect");
        previous = std::move(partial);
    };
    refresh(0, "A refresh reread an object whose refused PDB is unchanged");
    need(previous.json == first.json, "Reusing the refused PDB changed the report");
    const auto key = saved->entries.front().key;
    fs::last_write_time(pdb, fs::last_write_time(pdb) + std::chrono::seconds(2));
    need(!store.load(key) &&
             std::ranges::any_of(d::ImageResultStore::stale(*saved, objects), [](bool value) { return value; }),
         "Saved results were reused after the refused PDB was touched");
    refresh(2, "A touched refused PDB did not make the object and the PDB read again");
    write_pdb(8, 4);
    refresh(2, "A rewritten refused PDB did not make the object and the PDB read again");
    fs::remove(pdb);
    refresh(1, "A removed refused PDB did not make the object read again");
    write_pdb(7, 6);
    refresh(2, "A new refused PDB did not make the object and the PDB read again");
    refresh(0, "The new refused PDB was not reused");
}
void archive_partial_collect(const fs::path& root)
{
    testing::PdbDiffFixture f(root);
    const auto objects = root / "objects"; fs::create_directories(objects / "a");
    fs::create_directories(objects / "b");
    auto bytes = read_binary(f.library_path);
    auto bad = f.object_bytes; bad.resize(24); // COFF header remains, symbol table is truncated.
    testing::archive_append(bytes, "broken.obj/", bad);
    testing::PdbDiffFixture::write(objects / "a/lib1.lib", bytes);
    const auto model = load_project_read_view(f.root); const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_root = objects;
    auto previous = d::image_mode_report(model, image, options);
    need(previous.unreadable == 1, "Archive refusal fixture did not refuse one member");
    for (unsigned edit = 0; edit != 3; ++edit) {
        if (edit == 1) fs::copy_file(objects / "a/lib1.lib", objects / "b/lib1.lib");
        if (edit == 2) fs::remove(objects / "b/lib1.lib");
        options.retained = previous.inputs; options.changed_only = true;
        const auto partial = d::image_mode_report(model, image, options);
        auto cold = options; cold.retained = {}; cold.changed_only = false;
        const auto full = d::image_mode_report(model, image, cold);
        need(partial.json == full.json && partial.text == full.text && partial.unreadable == full.unreadable,
             "Archive partial collect lost contexts or refused members");
        previous = partial;
    }
}
void archive_context_inventory(const fs::path& root)
{
    testing::PdbDiffFixture f(root);
    const auto image = load_pe(f.image_path);
    const auto objects = root / "objects"; fs::create_directories(objects / "a"); fs::create_directory(objects / "b");
    fs::copy_file(f.library_path, objects / "a/vendor.lib");
    auto project = load_project_snapshot(f.root).project();
    project.schema_version = 3; project.required_features["library-modules"] = 1;
    project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic context", image.sha256(), "1"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
        {{"library", "library-module-v1", "unit", "source", "1", R"({"version":1,"archive":"vendor.lib","member":"name:unit.obj"})"}}}};
    const auto project_root = root / "library-project"; save_project_new(project, project_root);
    detail::RevisionEditor editor(load_project_snapshot(project_root));
    d::ImageModeOptions options; options.rebuilt_root = objects;
    auto previous = d::image_mode_report(editor.draft(), image, options);
    for (unsigned edit = 0; edit != 5; ++edit) {
        if (edit == 0) fs::copy_file(objects / "a/vendor.lib", objects / "b/vendor.lib");
        if (edit == 1) fs::remove(objects / "b/vendor.lib");
        if (edit == 2) { ModulePatch patch; patch.name = "Unrelated"; patch.object_path = "unrelated.obj";
            editor.apply(std::vector<Operation>{ModuleOperation{"unrelated", EditMode::Add, patch}}, "Add module"); }
        if (edit == 3) editor.apply(std::vector<Operation>{MetadataOperation{MetadataKind::Evidence, "library", EditMode::Update,
            {{"detail", R"({"version":1,"archive":"vendor.lib","member":"name:absent.obj"})"}}}}, "Change library member");
        if (edit == 4) fs::copy_file(f.library_path, objects / "new.lib");
        options.retained = previous.inputs; options.changed_only = true; options.reuse_inputs = edit == 2 || edit == 3;
        d::ImageModeReport partial;
        { ReadScope observe; partial = d::image_mode_report(editor.draft(), image, options);
          need(output_reads == (edit == 0 || edit == 4 ? 1 : 0), "Archive context edit reread unchanged objects"); }
        auto cold = options; cold.retained = {}; cold.changed_only = cold.reuse_inputs = false;
        const auto full = d::image_mode_report(editor.draft(), image, cold);
        need(partial.json == full.json && partial.text == full.text, "Archive inventory or unrelated module changed partial results");
        previous = partial;
    }
}
void actual_lru_and_evicted_collect(const fs::path& root)
{
    testing::DiffFixture f(root); const auto image = load_pe(f.image_path); const auto model = load_project_read_view(f.root);
    const auto objects = root / "objects"; fs::create_directory(objects);
    for (const auto* name : {"a.obj", "unit.obj", "z.obj"}) fs::copy_file(f.object_path, objects / name);
    d::ImageModeOptions options; options.rebuilt_root = objects;
    auto full = d::image_mode_report(model, image, options);
    options.input_cache_bytes = full.inputs.retained_bytes() * 2 / 3;
    options.retained = full.inputs; options.changed_only = true;
    fs::last_write_time(objects / "a.obj", fs::last_write_time(objects / "a.obj") + std::chrono::seconds(1));
    d::ImageModeReport recent;
    { ReadScope observe; recent = d::image_mode_report(model, image, options); need(output_reads == 1, "Changed object not read exactly once"); }
    need(recent.inputs.contains("a.obj"), "Recently read object was evicted before older objects");
    need(recent.inputs.retained_bytes() <= options.input_cache_bytes && recent.inputs.metadata_bytes() <= 64 * 1024 * 1024,
         "LRU or metadata exceeded its budget");
    options.retained = recent.inputs; options.changed_only = false;
    { ReadScope observe;
      const auto refreshed = d::image_mode_report(model, image, options);
      need(output_reads == 3 && refreshed.inputs.contains("a.obj"), "Full refresh lost LRU recency or changed its output-read count"); }
    options.changed_only = true;
    options.retained = recent.inputs;
    ReadScope observe;
    const auto partial = d::image_mode_report(model, image, options);
    need(output_reads == 3 - recent.inputs.resident_count(), "Partial collect failed to reread exactly evicted objects");
    auto expected=Json::parse(full.json);
    const auto stamp=d::image_object_stamp(objects/"a.obj","a.obj");
    expected["inputs"][0]["stamp"]["write_time"]=stamp.write_time;
    expected["inputs"][0]["figures"]["stamp"]["write_time"]=stamp.write_time;
    need(partial.json == expected.dump(2)+(full.json.ends_with('\n')?"\n":"") && partial.text == full.text, "Evicted partial collect changed more than the observed file stamp");
}
void configured_root_identity(const fs::path& root)
{
    testing::DiffFixture f(root); detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_object = f.object_path;
    editor.update_diff_configuration("Folder identity", parse_diff_configuration({}, "schema_version=1\nrebuilt_root='..'\n"));
    const auto first = d::image_mode_report(editor.draft(), image, options);
    editor.update_diff_configuration("Other identity", parse_diff_configuration({}, "schema_version=1\nrebuilt_root='elsewhere'\n"));
    options.previous_inputs = first.inputs; options.reuse_inputs = true;
    const auto changed = d::image_mode_report(editor.draft(), image, options);
    auto cold = options; cold.previous_inputs = {}; cold.reuse_inputs = false;
    need(changed.json == d::image_mode_report(editor.draft(), image, cold).json && !changed.inputs_reused,
         "Configured objects folder kept an old object identity");
}
void writing_object_uses_its_settings(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    editor.update_diff_configuration("Configure object", parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='unit.obj'\n"}}));
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    detail::OutputReadWait wait;
    wait.before_open = [](const fs::path& path) {
        if (path.filename() == "unit.obj")
            throw detail::OutputStillWriting("unit.obj is still open for writing.", true);
    };
    ReadScope reads;
    const detail::ScopedOutputReadWait unsettled(wait);
    const auto report = d::image_mode_report(editor.draft(), image, options);
    const auto json = Json::parse(report.json);
    const auto& writing = json.at("writing_inputs");
    need(writing.size() == 1 && writing.front().at("path") == "unit.obj" && writing.front().at("locked") == true,
         "A writing object was omitted from the report");
    need(writing.front().size() == 3, "A private configured-object key leaked into the report format");
    need(json.value("settings_problems", Json::array()).empty(), "A writing object was reported as missing from settings");
    need(!report.unreadable && json.at("inputs").empty() && output_reads == 0,
         "An object being written was read, compared, or reported as unreadable");
}
// Whether a Not in the original mark still applies is unknown while its object is missing or cannot be read.
void mark_of_an_unread_object_is_not_called_unused(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    editor.update_diff_configuration("Mark a symbol", parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='unit.obj'\n"},
         {"diff/own.csv", "id,object,symbol,note\nmark,object:unit.obj,no_such_symbol,Test mark\n"}}));
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.expected_objects = {"unit.obj"};
    const auto unused = [&] { return Json::parse(d::image_mode_report(editor.draft(), image, options).json).at("unused_own").size(); };
    need(unused() == 1, "A mark for a symbol that is not in its object was not reported");
    std::ofstream(objects / "unit.obj", std::ios::trunc) << "not an object";
    fs::last_write_time(objects / "unit.obj", fs::file_time_type::clock::now() - std::chrono::hours(1));
    need(unused() == 0, "The mark of an unreadable object was called unused");
    fs::remove(objects / "unit.obj");
    need(unused() == 0, "The mark of a missing object was called unused");
}
// A compiler that closes an object and pauses before finishing it leaves a file that does not parse. Written
// recently, it waits as one still being written; once old, it is refused.
void half_written_object_waits_while_recent(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    std::vector<char> bytes;
    {
        std::ifstream full(fixture.object_path, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(full), {});
    }
    {
        std::ofstream half(objects / "unit.obj", std::ios::binary);
        half.write(bytes.data(), static_cast<std::streamsize>(bytes.size() / 2));
    }
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    editor.update_diff_configuration("Configure object", parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='unit.obj'\n"}}));
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    bool recent = true;
    detail::OutputReadWait wait;
    wait.recently_written = [](auto) { return false; };
    wait.may_be_unfinished = [&](auto) { return recent; };
    wait.retry = [](const fs::path& path, bool locked) {
        throw detail::OutputStillWriting(path.filename().string() + " is still being written.", locked);
    };
    const detail::ScopedOutputReadWait unsettled(wait);
    const auto waiting = d::image_mode_report(editor.draft(), image, options);
    const auto json = Json::parse(waiting.json);
    need(!waiting.unreadable && json.value("writing_inputs", Json::array()).size() == 1 &&
         json.at("writing_inputs").front().at("path") == "unit.obj" && json.value("rejected_inputs", Json::array()).empty(),
         "A recently written object that does not parse was refused instead of waiting");
    recent = false;
    const auto refused = d::image_mode_report(editor.draft(), image, options);
    need(refused.unreadable == 1 && Json::parse(refused.json).value("writing_inputs", Json::array()).empty(),
         "An old object that does not parse was not refused");
    {
        std::ofstream rest(objects / "unit.obj", std::ios::binary);
        rest.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    recent = true;
    const auto finished = d::image_mode_report(editor.draft(), image, options);
    need(!finished.unreadable && Json::parse(finished.json).value("writing_inputs", Json::array()).empty() &&
         Json::parse(finished.json).at("inputs").size() == 1, "The finished object was not compared");
}
void retry_writing_keeps_settings_for_other_locked_objects(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    fs::copy_file(fixture.object_path, objects / "peer.obj");
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    editor.update_diff_configuration("Configure object", parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='unit.obj'\n"}}));
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    bool release_peer = false;
    detail::OutputReadWait wait;
    wait.recently_written = [](auto) { return false; };
    wait.retry = [](const auto&, bool locked) {
        throw detail::OutputStillWriting("The retry did not read a stable object.", locked);
    };
    wait.before_open = [&](const fs::path& path) {
        if (!release_peer || path.filename() == "unit.obj")
            throw detail::OutputStillWriting("The object is still open for writing.", true);
    };
    const detail::ScopedOutputReadWait unsettled(wait);
    const auto before = d::image_mode_report(editor.draft(), image, options);
    need(Json::parse(before.json).at("writing_inputs").size() == 2, "Both writers were not in the initial report");
    release_peer = true;
    options.previous_inputs = before.inputs;
    options.retry_writing.emplace("peer.obj", d::image_object_stamp(objects / "peer.obj", "peer.obj"));
    ReadScope reads;
    const auto retried = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    const auto& writing = retried.at("writing_inputs");
    need(writing.size() == 1 && writing.front().at("path") == "unit.obj" && writing.front().at("locked") == true,
         "The selective retry lost the other writer");
    need(writing.front().size() == 3 && retried.value("settings_problems", Json::array()).empty(),
         "The retained writer lost its object settings or changed the report format");
    need(retried.at("inputs").size() == 1 && retried.at("inputs").front().at("path") == "peer.obj" && output_reads == 1,
         "The retry read the wrong object");
}
void large_optional_captures(const fs::path& root)
{
    testing::DiffFixture f(root); const auto model = load_project_read_view(f.root); const auto image = load_pe(f.image_path);
    std::vector<diffzilla::Symbol> symbols;
    for (unsigned n = 0; n != 1001; ++n) {
        const auto name = "synthetic" + std::to_string(n);
        symbols.push_back({name, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6});
    }
    diffzilla::Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    const auto object = emit_coff(ExportPlan({code}, symbols, {}));
    const auto objects = root / "many"; fs::create_directory(objects);
    for (unsigned n = 0; n != 201; ++n) testing::PdbDiffFixture::write(objects / (n == 200 ? "unit.obj" : std::to_string(n) + ".obj"), object.bytes);
    d::ImageModeOptions options; options.rebuilt_root = objects; options.input_cache_bytes = 1; options.preferred_unit = "unit";
    const auto plain = d::image_mode_report(model, image, options);
    unsigned published = 0, unavailable = 0;
    options.input_ready = [&](const auto& update) { ++published; if (!update.problem.empty()) ++unavailable; };
    options.dependency_proofs = true; options.detail_bytes = 4096;
    const auto captured = d::image_mode_report(model, image, options);
    need(published == 201 && unavailable == 0 && captured.json == plain.json && captured.text == plain.text,
         "Optional proof, eviction or publish limits refused or changed a 201201-row comparison");
}
void metadata_overflow(const fs::path& root) {
    testing::DiffFixture f(root); const auto image = load_pe(f.image_path);
    std::vector<diffzilla::Symbol> symbols;
    const std::string long_name(18000, 'n');
    for (unsigned n = 0; n != 1001; ++n)
        symbols.push_back({"definition-" + std::to_string(n), long_name + std::to_string(n), SymbolBinding::External,
            SymbolKind::Function, DefinedSymbol{"code", 0}, 6});
    diffzilla::Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    const auto object = emit_coff(ExportPlan({code}, symbols, {}));
    const auto file = root / "large-names.obj"; testing::PdbDiffFixture::write(file, object.bytes);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    d::ImageModeOptions options; options.rebuilt_object = file; options.input_unit = "unit"; options.input_cache_bytes = 1;
    const auto captured = d::image_mode_report(editor.draft(), image, options);
    need(captured.inputs.valid() && captured.inputs.input_count() == 1 && captured.inputs.metadata_bytes() <= 64 * 1024 * 1024,
         "Names metadata overflow discarded input stamps or exceeded its budget");
    SymbolPatch rename; rename.name = "Changed";
    editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, rename}}, "Mapping edit after metadata overflow");
    options.previous_inputs = captured.inputs; options.reuse_inputs = true;
    ReadScope observe;
    const auto replay = d::image_mode_report(editor.draft(), image, options);
    need(output_reads == 0 && replay.inputs.valid(), "Mapping edit after metadata overflow read a compiler output");
    const auto rows = Json::parse(replay.json);
    need(rows.value("scores_out_of_date", false) && rows.at("inputs").front().value("scores_out_of_date", false)
            && rows.at("symbols").front().value("scores_out_of_date", false), "Stamp-only input or its rows disappeared without stale scores");
    need(!rows.at("not_built").empty(), "Overflow fixture has no mapped definition to mark stale");
    for (const auto& module : rows.at("not_built"))
        need(module.value("scores_out_of_date", false), "Names-dropped module looks current in not_built");
}
void rejected_metadata_overflow(const fs::path& root) {
    testing::DiffFixture f(root); const auto image = load_pe(f.image_path);
    const auto objects = root / "objects"; fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    auto bad = read_binary(f.object_path); bad.resize(24);
    std::vector<std::byte> archive;
    for (const char c : std::string_view("!<arch>\n")) archive.push_back(std::byte(c));
    for (unsigned n = 0; n != 100000; ++n) testing::archive_append(archive, "broken.obj/", bad);
    testing::PdbDiffFixture::write(objects / "refused.lib", archive);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    d::ImageModeOptions options; options.rebuilt_root = objects;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.unreadable == 100000 && Json::parse(first.json).at("rejected_inputs").dump().size() > 16 * 1024 * 1024,
         "Rejected-row fixture did not cross the former snapshot-discard ceiling");
    need(first.inputs.valid(), "Rejected-row overflow discarded the retained snapshot");
    SymbolPatch rename; rename.name = "Changed";
    editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, rename}}, "Mapping edit after rejection overflow");
    options.previous_inputs = first.inputs; options.reuse_inputs = true;
    ReadScope observe;
    const auto changed = d::image_mode_report(editor.draft(), image, options);
    const auto replay = Json::parse(changed.json);
    need(replay.at("rejected_inputs_omitted").get<std::size_t>() + replay.at("rejected_inputs").size() == first.unreadable,
         "Truncated rejection details did not report their omitted count");
    need(output_reads == 0 && changed.unreadable == first.unreadable && replay.value("scores_out_of_date", false),
         "Rejection overflow lost its count, claimed completeness, or reread compiler outputs");
    ModulePatch module; module.name = "Created"; module.object_path = "not-built.obj";
    editor.apply(std::vector<Operation>{ModuleOperation{"created", EditMode::Add, module}}, "Create module after rejection overflow");
    options.previous_inputs = changed.inputs;
    const auto rebound = d::image_mode_report(editor.draft(), image, options);
    need(output_reads == 0 && rebound.unreadable == first.unreadable, "Context edit reopened rejected compiler inputs or lost omitted counts");
}
void rebind_type_selections(const fs::path& root) {
    testing::PdbDiffFixture f(root); const auto image = load_pe(f.image_path);
    const auto objects = root / "objects"; fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "server.obj"); fs::copy_file(f.object_path, objects / "other.obj");
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    d::ImageModeOptions options; options.rebuilt_root = objects;
    auto previous = d::image_mode_report(editor.draft(), image, options);
    for (unsigned change = 0; change != 4; ++change) {
        if (change == 0) options.type_servers = d::capture_unit_type_servers({{"unit", f.pdb_path}});
        if (change == 1) options.type_servers = d::capture_unit_type_servers({{"unit", f.wrong_path}});
        if (change == 2) options.type_servers = d::capture_unit_type_servers({});
        if (change == 3) { ModulePatch patch; patch.name="Created"; patch.object_path="not-built.obj";
            editor.apply(std::vector<Operation>{ModuleOperation{"created", EditMode::Add, patch}}, "Create module"); }
        options.previous_inputs = previous.inputs; options.reuse_inputs = true;
        d::ImageModeReport rebound;
        { ReadScope observe; rebound = d::image_mode_report(editor.draft(), image, options);
          need(output_reads == (change == 3 ? 0 : change == 2 ? 1 : 2), "PDB/context edit reread an unaffected input"); }
        auto cold = options; cold.previous_inputs = {}; cold.reuse_inputs = false;
        const auto full = d::image_mode_report(editor.draft(), image, cold);
        need(rebound.json == full.json && rebound.text == full.text, "Rebound PDB/module report differs from cold collect");
        previous = rebound;
    }
}
void lru_mapping_edit(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto objects = root / "objects"; fs::create_directory(objects);
    for (const auto* name : {"a.obj", "unit.obj", "z.obj"}) fs::copy_file(f.object_path, objects / name);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_root = objects; options.input_cache_bytes = 1;
    const auto small = d::image_mode_report(editor.draft(), image, options);
    need(small.inputs.valid() && small.inputs.resident_count() == 0, "Tiny budget did not evict inputs");
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto all = d::image_mode_report(editor.draft(), image, options);
    options.input_cache_bytes = all.inputs.retained_bytes() * 2 / 3;
    options.preferred_unit = "unit";
    const auto limited = d::image_mode_report(editor.draft(), image, options);
    need(limited.inputs.resident_count() > 0 && limited.inputs.resident_count() < 3, "Budget is still all or nothing");
    need(limited.inputs.contains("unit.obj"), "Preferred input was not recently used");
    SymbolPatch patch; patch.name = "Renamed";
    editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Rename fixture");
    options.previous_inputs = limited.inputs; options.reuse_inputs = true;
    { ReadScope observe;
      const auto changed = d::image_mode_report(editor.draft(), image, options);
      need(output_reads == 0, "Mapping edit reopened compiler output");
      const auto json = Json::parse(changed.json);
      bool stale = false;
      for (const auto& row : json.at("symbols")) {
          if (row.at("input") == "unit.obj") need(row.at("state") == "unpaired", "Resident input did not replay the mapping edit");
          else if (row.value("scores_out_of_date", false)) {
              stale = true;
              need(row.at("strict_percent").is_null(), "An evicted stale score is current");
          }
      }
      need(stale, "Evicted input was not marked out of date"); }
}
void evicted_unrelated_edit(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto objects = root / "objects"; fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    fs::copy_file(f.object_path, objects / "other.obj");
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options; options.rebuilt_root = objects; options.input_cache_bytes = 1;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.inputs.resident_count() == 0, "Eviction fixture retained inputs");
    SymbolPatch patch; patch.name = "Unrelated"; patch.kind = SymbolKind::Data; patch.binding = SymbolBinding::External;
    editor.apply(std::vector<Operation>{SymbolOperation{"unrelated", EditMode::Add, patch}}, "Add unrelated metadata");
    options.previous_inputs = first.inputs; options.reuse_inputs = true;
    ReadScope observe;
    const auto report = d::image_mode_report(editor.draft(), image, options);
    const auto replayed = Json::parse(report.json);
    need(output_reads == 0, "An unrelated mapping edit read a compiler output");
    need(!replayed.value("scores_out_of_date", false), "An unaffected report is marked out of date");
    for (const auto& row : replayed.at("symbols"))
        need(!row.value("scores_out_of_date", false) && row.at("strict_percent") == 100.0,
             "An unaffected evicted result lost its current score");
    options.previous_inputs = {}; options.reuse_inputs = false;
    const auto cold = d::image_mode_report(editor.draft(), image, options);
    need(report.json == cold.json && report.text == cold.text, "Current evicted replay lost counters or post-processing");
}
void evicted_masked_rows(const fs::path& root)
{
    testing::DiffFixture f(root); const auto image = load_pe(f.image_path);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    DiffMask mask; mask.id = "mask"; mask.image_sha256 = image.sha256(); mask.unit = "unit";
    mask.symbol = "entry"; mask.offset = 1; mask.size = 1; mask.note = "Synthetic mask";
    editor.update_diff_configuration("Mask", with_diff_mask({}, mask));
    d::ImageModeOptions options; options.rebuilt_object = f.object_path; options.input_unit = "unit";
    options.input_cache_bytes = 1;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.inputs.resident_count() == 0, "Masked fixture was not evicted");
    SymbolPatch patch; patch.name = "Unrelated"; patch.kind = SymbolKind::Data; patch.binding = SymbolBinding::External;
    editor.apply(std::vector<Operation>{SymbolOperation{"unrelated", EditMode::Add, patch}}, "Unrelated metadata");
    options.previous_inputs = first.inputs; options.reuse_inputs = true;
    Json replay;
    { ReadScope observe; replay = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
      need(output_reads == 0, "Masked replay reopened compiler output"); }
    options.previous_inputs = {}; options.reuse_inputs = false;
    const auto cold = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(replay.value("scores_out_of_date", false) || replay.at("masking") == cold.at("masking"),
         "An evicted current row silently lost mask counters");
}
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        work();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Expected input-reuse refusal");
}
void absolute_unit_object(const fs::path& root, bool outside)
{
    testing::DiffFixture f(root);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    const auto object = outside ? f.object_path : objects / "chosen.obj";
    if (!outside) fs::copy_file(f.object_path, object);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto config = parse_diff_configuration({}, "schema_version=1\nrebuilt_root='" + objects.generic_string()
        + "'\n[units.unit]\nobject_path='" + object.generic_string() + "'\n");
    editor.update_diff_configuration("Absolute unit input", config);
    const auto owner = d::folder_input_unit(editor.draft(), objects, object);
    need(owner && owner->id == "unit", "Absolute configured object lost its folder unit");
    d::ImageModeOptions options; options.rebuilt_root = objects;
    const auto report = Json::parse(d::image_mode_report(editor.draft(), load_pe(f.image_path), options).json);
    need(report.at("inputs").size() == 1 && report.at("inputs").front().at("unit_id") == "unit", "Folder run omitted or misattributed absolute configured object");
    need(report.at("symbols").front().at("strict_percent") == 100.0, "Absolute configured object did not compare exactly");
}
void relative_unit_paths_keep_folder_inventory(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    editor.update_diff_configuration("Legacy relative outside input", parse_diff_configuration({{"diff.toml",
        "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='../rebuilt.obj'\n"}}));
    d::ImageModeOptions options; options.rebuilt_root = objects;
    const auto report = Json::parse(d::image_mode_report(editor.draft(), load_pe(f.image_path), options).json);
    need(report.at("inputs").empty(), "An absolute-path change added legacy relative inputs outside the folder");
    need(!d::folder_input_unit(editor.draft(), objects, f.object_path), "An outside relative path acquired a folder unit");
    fs::copy_file(f.object_path, objects / "unit.obj");
    editor.update_diff_configuration("Legacy dotted relative input", parse_diff_configuration({{"diff.toml",
        "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='./unit.obj'\n"}}));
    const auto dotted = Json::parse(d::image_mode_report(editor.draft(), load_pe(f.image_path), options).json);
    need(dotted.at("inputs").size() == 1 && dotted.at("inputs").front().at("unit_id").is_null(),
        "An absolute-path change altered legacy relative unit attribution");
}
void code(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto image = load_pe(f.image_path);
    const auto bytes = read_binary(f.object_path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.input_unit = "unit";
    const auto plain = d::image_mode_report(editor.draft(), image, options);
    need(plain.inputs.valid() && !plain.inputs_reused, "Default input LRU was not retained");
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.inputs.valid() && first.inputs.input_count() == 1 &&
             first.inputs.retained_bytes() <= options.input_cache_bytes && first.inputs.context_sha256().size() == 64 &&
             !first.inputs_reused,
         "Input set was not sealed/bounded");
    need(first.json == plain.json && first.text == plain.text, "Retention changed report identity");
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    fs::remove(f.object_path);
    const auto reused = d::image_mode_report(editor.draft(), image, options);
    need(reused.inputs_reused && reused.json == first.json && reused.text == first.text, "Reuse reopened output");
    SymbolPatch patch;
    patch.name = "Renamed";
    const std::vector<Operation> operations{SymbolOperation{"entry", EditMode::Update, patch}};
    need(editor.apply(operations, "Rename reuse fixture").changed, "Rename did not apply");
    const auto renamed = d::image_mode_report(editor.draft(), image, options);
    need(renamed.inputs_reused && Json::parse(renamed.json).at("symbols").front().at("state") == "unpaired",
         "Cached input reused stale mapping pairing");
    editor.update_diff_configuration(
        "Remember pair",
        parse_diff_configuration({{"diff.toml", "schema_version=1\n"},
                                  {"diff/pairs.csv", "id,unit,target,base_symbol\nreviewed,unit,entry,Entry\n"}}));
    const auto paired = d::image_mode_report(editor.draft(), image, options);
    need(paired.inputs_reused && Json::parse(paired.json).at("symbols").front().at("pairing_rule") == "saved",
         "Reuse ignored current pair");
    need(editor.draft().work_stats().legacy_materializations == 0, "Reuse flattened live revision");
    testing::PdbDiffFixture::write(f.object_path, bytes);
    auto fresh_options = options;
    fresh_options.reuse_inputs = false;
    const auto fresh = d::image_mode_report(editor.draft(), image, fresh_options);
    auto expected_fresh=Json::parse(paired.json);
    const auto fresh_stamp=d::image_object_stamp(f.object_path,f.object_path.filename().string());
    expected_fresh["inputs"][0]["stamp"]["write_time"]=fresh_stamp.write_time;
    expected_fresh["inputs"][0]["figures"]["stamp"]["write_time"]=fresh_stamp.write_time;
    need(!fresh.inputs_reused && fresh.json == expected_fresh.dump(2)+(paired.json.ends_with('\n')?"\n":"") && fresh.text == paired.text,
         "Reuse differed from full recomputation");
    auto limited = options;
    limited.input_cache_bytes = 1;
    const auto uncached = d::image_mode_report(editor.draft(), image, limited);
    need(uncached.inputs_reused && uncached.inputs.valid() && uncached.inputs.resident_count() == 0 && uncached.json == paired.json,
         "Partial input cache retained");
    limited.input_cache_bytes = 128 * 1024 * 1024 + 1;
    need(d::image_mode_report(editor.draft(), image, limited).json == paired.json, "A cache budget must not refuse a comparison");
    fs::remove(f.object_path);
    const auto unavailable = d::image_mode_report(editor.draft(), image, fresh_options);
    need(!unavailable.inputs_reused && Json::parse(unavailable.json).at("rejected_inputs").size() == 1,
         "Explicit refresh silently reused old bytes");
    auto public_options = options;
    NativeTaskControl control;
    control.progress = [&](const auto&) { public_options.previous_inputs = {}; };
    need(d::image_mode_report(editor.draft(), image, public_options, &control).json == paired.json,
         "Progress invalidated borrowed snapshot");
    std::stop_source stop;
    stop.request_stop();
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::image_mode_report(editor.draft(), image, options, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && options.previous_inputs.valid(), "Cancellation modified input set");
}
void tree(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    const auto objects = root / "objects", parked = root / "parked";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto first = d::image_mode_report(model, image, options);
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    fs::rename(objects, parked);
    need(d::image_mode_report(model, image, options).json == first.json, "Reuse walked missing tree");
    auto fresh = options;
    fresh.reuse_inputs = false;
    refuses([&] { (void)d::image_mode_report(model, image, fresh); });
    fs::rename(parked, objects);
    fs::copy_file(f.object_path, objects / "added.obj");
    need(d::image_mode_report(model, image, options).inputs.input_count() == 1, "Reuse observed uncaptured inventory");
    need(d::image_mode_report(model, image, fresh).inputs.input_count() == 2, "Refresh omitted new input");
    auto changed = options;
    changed.max_inputs = 1;
    bool refused = false;
    try {
        (void)d::image_mode_report(model, image, changed);
    } catch (const ExportLimitError&) {
        refused = true;
    }
    need(refused, "Admission change borrowed old inventory");
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    editor.update_diff_configuration(
        "Change association",
        parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit]\nobject_path='added.obj'\n"}}));
    need(!d::image_mode_report(editor.draft(), image, options).inputs_reused, "Path change borrowed old association");
    changed = options;
    changed.rebuilt_root = parked;
    refuses([&] { (void)d::image_mode_report(model, image, changed); });
}
void relative_paths(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    const auto original = fs::current_path();
    struct Restore {
        fs::path path;
        ~Restore()
        {
            std::error_code ec;
            fs::current_path(path, ec);
        }
    } restore{original};
    fs::current_path(root);
    d::ImageModeOptions options;
    options.rebuilt_object = "rebuilt.obj";
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto first = d::image_mode_report(model, image, options);
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    fs::create_directory(root / "other");
    fs::copy_file(f.object_path, root / "other" / "rebuilt.obj");
    fs::current_path(root / "other");
    const auto changed = d::image_mode_report(model, image, options);
    need(!changed.inputs_reused && changed.inputs.context_sha256() != first.inputs.context_sha256(),
         "Relative path reused capture from another working directory");
}
void archive_and_types(const fs::path& root)
{
    fs::create_directories(root);
    testing::PdbDiffFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    auto library = read_binary(f.library_path);
    testing::archive_append(library, "other.obj/", f.object_bytes);
    testing::PdbDiffFixture::write(f.library_path, library);
    const auto archive = d::load_archive(f.library_path);
    need(archive.members().size() == 2, "Missing archive fixture occurrences");
    d::ImageModeOptions options;
    options.rebuilt_object = f.library_path;
    options.input_unit = "unit";
    options.archive_member = "id:" + archive.members().front().identity;
    options.type_servers = d::capture_unit_type_servers({{"unit", f.pdb_path}});
    options.input_cache_bytes = 16 * 1024 * 1024;
    const auto first = d::image_mode_report(model, image, options);
    need(first.inputs.valid() && first.inputs.input_count() == 1, "Archive/PDB cache missing");
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    fs::remove(f.library_path);
    fs::remove(f.pdb_path);
    const auto reused = d::image_mode_report(model, image, options);
    need(reused.inputs_reused && reused.json == first.json && reused.text == first.text,
         "Reuse reopened archive/PDB or lost selected types");
    auto changed = options;
    changed.type_servers = d::capture_unit_type_servers({{"unit", f.wrong_path}});
    need(!d::image_mode_report(model, image, changed).inputs_reused, "Changed PDB borrowed enriched input");
    changed = options;
    changed.archive_member = "id:" + archive.members()[1].identity;
    need(!d::image_mode_report(model, image, changed).inputs_reused, "Changed member borrowed another occurrence");
}
void local_criteria_reuse_inputs(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path; options.input_unit = "unit";
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    const auto local = parse_diff_configuration({}, "schema_version=1\n[criteria]\nstorage=false\n");
    editor.update_diff_configuration("Local criterion", local);
    options.previous_inputs = first.inputs; options.reuse_inputs = true;
    // Criteria change reporting only; refreshing them must not reopen compiler outputs.
    fs::remove(fixture.object_path);
    const auto changed = d::image_mode_report(editor.draft(), image, options);
    need(changed.inputs_reused && changed.inputs.context_sha256() == first.inputs.context_sha256(), "Local criteria reread compiler output");
    const auto before = Json::parse(first.json), after = Json::parse(changed.json);
    need(after["settings"]["configuration_sha256"] == local.digest()
        && after["settings_sha256"] != before["settings_sha256"], "Local criterion did not change report settings identity");
    options.preferences = DiffPreferences{};
    const auto overridden = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
    need(overridden["settings"]["criteria"]["storage"] == true
        && overridden["settings"]["preferences_source"] == "override",
        "Explicit image report preferences lost to This machine");

}

d::ImageModeOptions incremental_options(const fs::path& objects)
{
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.detail_bytes = 0;
    options.object_result_bytes = 128 * 1024;
    options.normalization_cache = std::make_shared<d::ImageNormalizationCache>(
        d::ImageNormalizationCacheLimits{4096, 4096, 1, 1, 1});
    options.normalization_epoch = 1;
    options.normalization_revision = 1;
    options.capture_create_module = options.capture_name_proposals = options.locate = true;
    return options;
}

d::ImageModeReport check_result_splice(const ProjectReadView& model, const PeImage& image, d::ImageModeOptions options,
                                       const d::ImageModeReport& previous, std::size_t reused, std::size_t computed,
                                       bool rebuilt = false)
{
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    cold_options.normalization_cache.reset();
    const auto cold = d::image_mode_report(model, image, cold_options);
    options.previous_inputs = previous.inputs;
    options.previous_object_results = previous.object_results;
    options.reuse_inputs = !rebuilt;
    options.changed_only = rebuilt;
    ++*options.normalization_revision;
    auto incremental = d::image_mode_report(model, image, options);
    if (incremental.json != cold.json) {
        const auto changes = Json::diff(Json::parse(cold.json), Json::parse(incremental.json));
        throw std::runtime_error("Incremental report differs from cold: " + changes.dump().substr(0, 1700));
    }
    need(incremental.text == cold.text, "Incremental report text differs from cold");
    need(incremental.objects_reused == reused && incremental.objects_computed == computed,
         "Wrong splice counts: reused " + std::to_string(incremental.objects_reused) +
         ", computed " + std::to_string(incremental.objects_computed));
    need(incremental.retained_object_result_bytes <= options.object_result_bytes, "Results exceeded their separate budget");
    return incremental;
}

void mapping_record_digests(const fs::path& root, bool resize)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    const auto mapping = root / "mapping";
    save_project_new(f.project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    d::ImageModeOptions options;
    options.rebuilt_object = f.object_path;
    options.capture_create_module = options.capture_name_proposals = true;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    const auto initial = first.inputs.create_module_capture();
    need(initial && initial->record_digests_reused == 0, "Initial report did not capture fresh mapping digests");
    if (resize) {
        SymbolPatch patch;
        patch.size = std::uint64_t{5};
        need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize Entry").changed,
             "The symbol extent did not change");
    }

    const auto cold = d::image_mode_report(editor.draft(), image, options);
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    const auto incremental = d::image_mode_report(editor.draft(), image, options);
    const auto capture = incremental.inputs.create_module_capture();
    need(capture && capture->record_digests_reused > 0, "The next report hashed every mapping record again");
    need(capture->records_sha256 == d::create_module_records_digest(editor.draft()),
         "The capture used a stale Create module guard");
    need((capture->records_sha256 != initial->records_sha256) == resize, "A symbol extent did not invalidate its record digest");
    need(incremental.name_proposals.mapping_guard == cold.name_proposals.mapping_guard &&
             (incremental.name_proposals.mapping_guard != first.name_proposals.mapping_guard) == resize,
         "The name proposal guard did not reflect the current mapping");
    need(incremental.json == cold.json && incremental.text == cold.text, "The report differs from a fresh run");
}

std::vector<std::byte> result_object_bytes(std::string name, std::span<const std::byte> bytes,
                                           std::uint32_t rva = 0x1000,
                                           SymbolBinding binding = SymbolBinding::External)
{
    Section section{"code", ".text", Rva{rva}, 1, SectionKind::Code, InitializedData{{bytes.begin(), bytes.end()}}};
    return emit_coff(ExportPlan({std::move(section)}, {{"function", std::move(name), binding,
        SymbolKind::Function, DefinedSymbol{"code", 0}, bytes.size()}}, {})).bytes;
}
void emit_result_object(const fs::path& file, std::string name, std::span<const std::byte> bytes,
                        std::uint32_t rva = 0x1000)
{
    testing::DiffReplicaFixture::write(file, result_object_bytes(std::move(name), bytes, rva));
}
void add_ownerless_rival(Project& project, SymbolBinding binding = SymbolBinding::External)
{
    project.symbols.push_back({"rival", "Rival", {}, {}, Rva{0x1020}, binding, SymbolKind::Function, 6});
}

void object_result_edit(const fs::path& root, std::string_view edit)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back({"other-code", "other", project.contributions[0].section_id,
                                     Rva{0x1010}, 6, SectionKind::Code, 1});
    project.symbols.push_back({"other-entry", "Other", {}, "other-code", Rva{0x1010}, SymbolBinding::External,
                               SymbolKind::Function, 6});
    if (edit == "competition" || edit == "no_module")
        project.symbols.push_back({"rival", "Rival", {}, {}, Rva{0x1020}, SymbolBinding::External,
                                   SymbolKind::Function, 6});
    if (edit == "weak_size") {
        project.schema_version = 3;
        project.required_features["weak-externals"] = 1;
        project.extra_tables = {
            {"sources.csv", metadata_schema(MetadataKind::Source).header,
             {{"weak-source", "Synthetic weak declaration", std::string(64, 'a'), "1"}}},
            {"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header,
             {{"decl", "weak-external-v1", "other-entry", "weak-source", "1",
               R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"}}}
        };
    }
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    emit_result_object(objects / "other.obj", "Other", image.read(Rva{0x1010}, 6), 0x1010);
    auto options = incremental_options(objects);
    const bool competition = edit == "competition";
    if (edit == "weak_size") {
        auto with_proofs = options;
        with_proofs.preferred_symbol = "entry";
        with_proofs.detail_bytes = 16 * 1024;
        with_proofs.normalization_cache.reset();
        auto without_proofs = with_proofs;
        without_proofs.object_result_bytes = 0;

        const auto before = d::image_pairing_selections();
        const auto uncached = d::image_mode_report(editor.draft(), image, without_proofs);
        const auto uncached_work = d::image_pairing_selections() - before;
        const auto before_proof = d::image_pairing_selections();
        const auto retained = d::image_mode_report(editor.draft(), image, with_proofs);
        need(retained.object_results && retained.object_results->entries.size() == 2,
             "Expected proof-backed results for both objects");
        need(d::image_pairing_selections() - before_proof <= uncached_work,
             "The proof pass repeated a definition pairing during scoring");
        need(uncached.json == retained.json && uncached.text == retained.text,
             "Reusing proof pairings changed the prioritized report");
        need(uncached.details.size() && uncached.details.size() == retained.details.size() &&
                 uncached.details.retained_bytes() == retained.details.retained_bytes(),
             "Reusing proof pairings changed detail admission");
    }
    if (competition) {
        emit_result_object(objects / "a.obj", "Rival", image.read(Rva{0x1000}, 6));
        emit_result_object(objects / "b.obj", "Rival", image.read(Rva{0x1000}, 6));
    }
    if (edit == "no_module") emit_result_object(objects / "loose.obj", "Rival", image.read(Rva{0x1020}, 6), 0x1020);
    auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.details.size() == 0, "The fixture retained details despite its tiny budget");
    const auto stamp = fs::last_write_time(objects / "unit.obj");
    if (edit == "budget") {
        need(first.object_results && first.object_results->entries.size() == 2, "Fixture did not cache both objects");
        options.object_result_bytes = first.object_results->entries.at({"unit.obj", ""}).bytes;
        first = d::image_mode_report(editor.draft(), image, options);
        need(first.object_results->entries.size() == 1, "Fixture did not evict an object result");
        check_result_splice(editor.draft(), image, options, first, 1, 1);
    } else if (edit == "mask") {
        DiffMask mask; mask.id = "mask"; mask.image_sha256 = image.sha256(); mask.unit = "unit";
        mask.symbol = "entry"; mask.offset = 1; mask.size = 1; mask.note = "Synthetic mask";
        editor.update_diff_configuration("Mask Entry", with_diff_mask({}, mask));
        check_result_splice(editor.draft(), image, options, first, 1, 1);
    } else if (edit == "rebuilt") {
        auto changed = image.read(Rva{0x1000}, 6);
        changed[1] ^= std::byte{1};
        emit_result_object(objects / "unit.obj", "Entry", changed);
        fs::last_write_time(objects / "unit.obj", stamp + std::chrono::seconds(2));
        const auto rebuilt = check_result_splice(editor.draft(), image, options, first, 1, 1, true);
        need(Json::parse(rebuilt.json).at("symbols") != Json::parse(first.json).at("symbols"),
             "The fixture rebuild did not change any comparison rows");
    } else if (edit == "no_module") {
        // A symbol with no contribution belongs to no module. Pairing it while comparing an object must not list
        // it under a module named "" that a refresh reusing every object leaves out.
        const auto report = Json::parse(first.json);
        need(std::ranges::none_of(report.at("not_compared"), [](const Json& entry) { return entry.at("module_id") == ""; }),
             "A symbol with no module was listed as not compared");
        const auto again = check_result_splice(editor.draft(), image, options, first, 3, 0);
        need(again.text == first.text && again.json == first.json, "A refresh with nothing changed changed the report");
    } else if (competition) {
        need(Json::parse(first.json).at("competitions").size() == 1, "Fixture did not create an object competition");
        fs::remove(objects / "b.obj");
        const auto next = check_result_splice(editor.draft(), image, options, first, 2, 1, true);
        need(!Json::parse(next.json).contains("competitions"), "Removing a rival did not change competition");
    } else {
        SymbolPatch patch; patch.size = std::uint64_t{5};
        editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize Entry");
        const auto next = check_result_splice(editor.draft(), image, options, first, 1, 1);
        if (edit == "weak_size") {
            editor.apply(std::vector<Operation>{SymbolOperation{"other-entry", EditMode::Update, patch}}, "Resize weak fallback");
            check_result_splice(editor.draft(), image, options, next, 0, 2);
        }
        if (edit == "undo") {
            need(editor.undo(), "Fixture edit could not be undone");
            const auto undone = check_result_splice(editor.draft(), image, options, next, 1, 1);
            need(undone.json == first.json && undone.text == first.text, "Undo did not restore the initial report");
        }
    }
}

void need_same_report(const d::ImageModeReport& actual, const d::ImageModeReport& expected, const char* what)
{
    if (actual.json != expected.json)
        throw std::runtime_error(std::string(what) + " differs from a fresh report: " +
                                 Json::diff(Json::parse(expected.json), Json::parse(actual.json)).dump().substr(0, 1600));
    need(actual.text == expected.text, std::string(what) + " text differs from a fresh report");
}

void project_scan_cache_reuses_and_invalidates(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back({"other-code", "other", project.contributions[0].section_id,
                                     Rva{0x1010}, 6, SectionKind::Code, 1});
    project.symbols.push_back({"other-entry", "Other", {}, "other-code", Rva{0x1010}, SymbolBinding::External,
                               SymbolKind::Function, 6});
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    emit_result_object(objects / "other.obj", "Other", image.read(Rva{0x1010}, 6), 0x1010);
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    const auto cold = d::image_mode_report(editor.draft(), image, cold_options);
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need_same_report(first, cold, "Initial project scan");

    auto warm_options = options;
    warm_options.previous_inputs = first.inputs;
    warm_options.previous_object_results = first.object_results;
    warm_options.reuse_inputs = true;
    auto stats = d::image_project_scan_stats();
    const auto warm = d::image_mode_report(editor.draft(), image, warm_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "An unchanged project did not reuse both input scans");
    need_same_report(warm, cold, "Reused project scan");

    auto stripped_options = warm_options;
    stripped_options.previous_inputs = warm.inputs.without_create_module_capture();
    stripped_options.previous_object_results = warm.object_results;
    stats = d::image_project_scan_stats();
    const auto stripped = d::image_mode_report(editor.draft(), image, stripped_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "without_create_module_capture lost the retained project scan");
    need_same_report(stripped, cold, "Stripped project scan");

    fs::last_write_time(objects / "other.obj", fs::last_write_time(objects / "other.obj") + std::chrono::seconds(2));
    auto stamp_options = warm_options;
    stamp_options.previous_inputs = warm.inputs;
    stamp_options.previous_object_results = warm.object_results;
    stamp_options.reuse_inputs = false;
    stamp_options.changed_only = true;
    stats = d::image_project_scan_stats();
    const auto stamped = d::image_mode_report(editor.draft(), image, stamp_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 1 && after.computed_inputs - stats.computed_inputs == 1,
         "A changed object stamp did not invalidate only its input scan");
    need_same_report(stamped, d::image_mode_report(editor.draft(), image, cold_options), "Stamped project scan");

    auto changed = image.read(Rva{0x1010}, 6);
    changed[1] ^= std::byte{1};
    emit_result_object(objects / "other.obj", "Other", changed, 0x1010);
    fs::last_write_time(objects / "other.obj", fs::last_write_time(objects / "other.obj") + std::chrono::seconds(2));
    auto rebuilt_options = stamp_options;
    rebuilt_options.previous_inputs = stamped.inputs;
    rebuilt_options.previous_object_results = stamped.object_results;
    stats = d::image_project_scan_stats();
    const auto rebuilt = d::image_mode_report(editor.draft(), image, rebuilt_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 1 && after.computed_inputs - stats.computed_inputs == 1,
         "Rebuilt object bytes did not invalidate its input scan");
    need_same_report(rebuilt, d::image_mode_report(editor.draft(), image, cold_options), "Rebuilt project scan");

    auto preference_options = options;
    auto preferences = editor.draft().diff_configuration().preferences();
    preferences.name = !preferences.name;
    preference_options.preferences = preferences;
    preference_options.previous_inputs = rebuilt.inputs;
    preference_options.previous_object_results = rebuilt.object_results;
    preference_options.reuse_inputs = true;
    stats = d::image_project_scan_stats();
    const auto preference_report = d::image_mode_report(editor.draft(), image, preference_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs == stats.reused_inputs && after.computed_inputs - stats.computed_inputs == 2,
         "An option change did not invalidate the project scan");
    auto preference_cold = preference_options;
    preference_cold.previous_inputs = {};
    preference_cold.previous_object_results.reset();
    preference_cold.reuse_inputs = false;
    preference_cold.changed_only = false;
    preference_cold.object_result_bytes = 0;
    need_same_report(preference_report, d::image_mode_report(editor.draft(), image, preference_cold),
                     "Project scan after an option change");

    SymbolPatch patch;
    patch.size = std::uint64_t{5};
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize Entry").changed,
         "The mapping symbol extent did not change");
    auto mapping_options = preference_options;
    mapping_options.previous_inputs = preference_report.inputs;
    mapping_options.previous_object_results = preference_report.object_results;
    stats = d::image_project_scan_stats();
    const auto mapping_report = d::image_mode_report(editor.draft(), image, mapping_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs == stats.reused_inputs && after.computed_inputs - stats.computed_inputs == 2,
         "A mapping change did not invalidate the project scan: reused " +
             std::to_string(after.reused_inputs - stats.reused_inputs) + ", computed " +
             std::to_string(after.computed_inputs - stats.computed_inputs));
    auto mapping_cold = mapping_options;
    mapping_cold.previous_inputs = {};
    mapping_cold.previous_object_results.reset();
    mapping_cold.reuse_inputs = false;
    mapping_cold.changed_only = false;
    mapping_cold.object_result_bytes = 0;
    need_same_report(mapping_report, d::image_mode_report(editor.draft(), image, mapping_cold),
                     "Project scan after a mapping change");
}

void project_listing_cache_reuses_and_invalidates(const fs::path& root)
{
    testing::DiffFixture f(root, true);
    const auto image = load_pe(f.image_path);
    auto shared_image = std::make_shared<const PeImage>(image);
    const std::weak_ptr<const PeImage> shared_alive = shared_image;
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto original_model = editor.draft();
    d::ProjectListingCache cache;
    auto first = d::project_listing(cache, original_model, image, shared_image);
    need(first != nullptr, "The project listing cache returned no listing");
    need(shared_image.use_count() == 2, "A listing cache miss copied an image the caller shares");
    need(d::project_listing(cache, original_model, image, shared_image) == first,
         "The same project listing key did not hit the cache");
    const auto original_header = first->contribution("code");
    need(original_header && original_header->image_attached && original_header->file_backed_bytes > 0,
         "The cached listing did not read its image");
    // project_symbol_input reads the listing's references and owners, so a broken listing changes its bytes.
    const auto original_input = d::project_symbol_input(original_model, image, *first, "entry", {}, nullptr, true);
    need(original_input.size == 6 && original_input.bytes == image.read(Rva{0x1000}, 6),
         "The cached listing did not serve project_symbol_input");

    // The same mapping loaded again has the same key and other rows.
    detail::RevisionEditor reloaded_editor(load_project_snapshot(f.root));
    const auto reloaded = reloaded_editor.draft();
    need(reloaded.digest() == original_model.digest() && reloaded.mapping_digest() == original_model.mapping_digest(),
         "The reloaded mapping has another digest");
    const auto other_rows = d::project_listing(cache, reloaded, image, shared_image);
    need(other_rows != first, "A listing for other mapping rows came from the cache");
    need(d::project_symbol_input(reloaded, image, *other_rows, "entry", {}, nullptr, true).bytes == original_input.bytes,
         "The listing for the reloaded mapping read other bytes");

    SymbolPatch patch;
    patch.size = std::uint64_t{5};
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize Entry").changed,
         "The mapping revision did not change");
    const auto changed_model = editor.draft();
    const auto changed = d::project_listing(cache, changed_model, image, shared_image);
    need(changed != first && changed != other_rows, "A mapping change did not invalidate the listing cache");
    need(d::project_listing(cache, changed_model, image, shared_image) == changed,
         "The replacement listing was not kept");

    // A listing whose entry was replaced still owns its image.
    shared_image.reset();
    need(!shared_alive.expired(), "A replaced listing lost its image");
    const auto old_after_replace = first->contribution("code");
    need(old_after_replace && old_after_replace->image_attached && old_after_replace->file_backed_bytes > 0,
         "A replaced listing could not read its image");
    need(d::project_symbol_input(original_model, image, *first, "entry", {}, nullptr, true).bytes == original_input.bytes,
         "A replaced listing read other bytes");
    const auto changed_input = d::project_symbol_input(changed_model, image, *changed, "entry", {}, nullptr, true);
    need(changed_input.size == 5, "The replacement listing did not use the changed mapping");
    first.reset();
    need(!shared_alive.expired(), "The current listing does not share the caller's image");
    // A miss without a shared image copies it, and the copy outlives the caller's image.
    d::ProjectListingCache copy_cache;
    std::shared_ptr<const Listing> copied;
    {
        const auto scoped = load_pe(f.image_path);
        copied = d::project_listing(copy_cache, changed_model, scoped);
    }
    need(d::project_symbol_input(changed_model, image, *copied, "entry", {}, nullptr, true).bytes == changed_input.bytes,
         "A listing with its own image copy read other bytes");
}

// One run's use of the finish store: each part reused once when its flag is set, computed once when it is not.
void need_finish_parts(const d::ImageFinishCacheStats& before, const d::ImageFinishCacheStats& after, bool numbered,
                       bool order, bool figures, const std::string& what)
{
    const auto once = [](std::uint64_t reused, std::uint64_t computed, bool reuse) {
        return reuse ? reused == 1 && computed == 0 : reused == 0 && computed == 1;
    };
    need(once(after.numbered_reused - before.numbered_reused, after.numbered_computed - before.numbered_computed, numbered) &&
             once(after.order_reused - before.order_reused, after.order_computed - before.order_computed, order) &&
             once(after.figures_reused - before.figures_reused, after.figures_computed - before.figures_computed, figures),
         what + ": numbered " + std::to_string(after.numbered_reused - before.numbered_reused) + " reused, order " +
             std::to_string(after.order_reused - before.order_reused) + " reused, figures " +
             std::to_string(after.figures_reused - before.figures_reused) + " reused");
}

void finish_cache_reuses_and_invalidates(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back({"other-code", "other", project.contributions[0].section_id,
                                     Rva{0x1010}, 6, SectionKind::Code, 1});
    project.symbols.push_back({"other-entry", "Other", {}, "other-code", Rva{0x1010}, SymbolBinding::External,
                               SymbolKind::Function, 6});
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    emit_result_object(objects / "other.obj", "Other", image.read(Rva{0x1010}, 6), 0x1010);
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    // A fresh run: no store, no earlier inputs or results.
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    const auto fresh = [&](const ProjectReadView& model, const PeImage& with, const d::ImageModeOptions& from) {
        auto cold = from;
        cold.finish_cache.reset();
        cold.previous_inputs = {};
        cold.previous_object_results.reset();
        cold.reuse_inputs = false;
        cold.changed_only = false;
        cold.object_result_bytes = 0;
        return d::image_mode_report(model, with, cold);
    };
    const auto store = std::make_shared<d::ProjectFinishCache>();
    options.finish_cache = store;
    const auto run = [&](const ProjectReadView& model, const PeImage& with, const d::ImageModeOptions& from,
                         bool numbered, bool order, bool figures, const std::string& what) {
        const auto before = d::image_finish_cache_stats();
        auto report = d::image_mode_report(model, with, from);
        need_finish_parts(before, d::image_finish_cache_stats(), numbered, order, figures, what);
        need_same_report(report, fresh(model, with, from), what.c_str());
        return report;
    };

    const auto first = run(editor.draft(), image, options, false, false, false, "The first finish report");
    need(store->entry.numbered && store->entry.order && store->entry.figures && store->entry.bytes > 0,
         "The first finish report did not store its parts");
    run(editor.draft(), image, options, true, true, true, "The same project again");

    auto warm_options = options;
    warm_options.previous_inputs = first.inputs;
    warm_options.previous_object_results = first.object_results;
    warm_options.reuse_inputs = true;
    const auto warm = run(editor.draft(), image, warm_options, true, true, true, "Reused inputs");

    // A rebuilt object changes no part.
    auto changed = image.read(Rva{0x1010}, 6);
    changed[1] ^= std::byte{1};
    emit_result_object(objects / "other.obj", "Other", changed, 0x1010);
    fs::last_write_time(objects / "other.obj", fs::last_write_time(objects / "other.obj") + std::chrono::seconds(2));
    auto rebuilt_options = warm_options;
    rebuilt_options.previous_inputs = warm.inputs;
    rebuilt_options.previous_object_results = warm.object_results;
    rebuilt_options.reuse_inputs = false;
    rebuilt_options.changed_only = true;
    const auto rebuilt = run(editor.draft(), image, rebuilt_options, true, true, true, "A rebuilt object");
    need(Json::parse(rebuilt.json).at("symbols") != Json::parse(warm.json).at("symbols"),
         "The rebuilt object did not change any row");

    // Figures for one object do not read import slots. Figures for the whole project need parts that do.
    auto focused_options = options;
    focused_options.focus_object = std::pair<std::string, std::string>{"unit.obj", ""};
    run(editor.draft(), image, focused_options, true, true, true, "A focused report after a project report");
    store->entry = {};
    run(editor.draft(), image, focused_options, false, false, false, "A focused report on an empty store");
    need(!store->entry.figures_import_slots, "A focused report stored import slots");
    run(editor.draft(), image, options, true, true, false, "A project report after a focused report");
    need(store->entry.figures_import_slots, "A project report did not store import slots");
    run(editor.draft(), image, focused_options, true, true, true, "A focused report after import slots");

    // The same mapping loaded again: same key, other rows.
    detail::RevisionEditor reloaded_editor(load_project_snapshot(mapping));
    const auto reloaded = reloaded_editor.draft();
    need(reloaded.digest() == editor.draft().digest(), "The reloaded mapping has another digest");
    run(reloaded, image, options, false, false, false, "Other rows of the same mapping");
    run(editor.draft(), image, options, false, false, false, "The editor's rows again");

    // Image mode refuses an image other than the mapping's, so the image's part of the key is not run here.
    // The configuration and the mapping.
    DiffMask mask;
    mask.id = "mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Synthetic mask";
    editor.update_diff_configuration("Mask Entry", with_diff_mask({}, mask));
    run(editor.draft(), image, options, false, false, false, "A configuration change");
    run(editor.draft(), image, options, true, true, true, "The changed configuration again");
    SymbolPatch patch;
    patch.size = std::uint64_t{5};
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, patch}}, "Resize Entry").changed,
         "The mapping revision did not change");
    run(editor.draft(), image, options, false, false, false, "A mapping change");
    run(editor.draft(), image, options, true, true, true, "The changed mapping again");
}

void finish_cache_exclusions_invalidate(const fs::path& root)
{
    testing::DiffReplicaFixture f(root, true);
    auto image = std::make_shared<const PeImage>(f.image);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto data = d::review_replicated_data(editor.draft(), image, "group");
    const auto life = d::review_replicated_lifecycle(editor.draft(), image, data);
    d::ReplicatedPolicyRequest request;
    request.policy = ReplicatedPolicy::Single;
    const auto review = d::review_replicated_policy(editor.draft(), image, data, life, request);
    need(d::apply_replicated_policy_adoption(editor, d::prepare_replicated_policy_adoption(
        editor.draft(), image, review, {true, true, true, true}), image), "Fixture policy did not apply");
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "b.obj");
    const auto constant = image->read(Rva{0x2100}, 4);
    const auto emit_copy = [&](const fs::path& path) {
        const auto bytes = emit_coff(ExportPlan({{"constant", ".rdata", Rva{0x2100}, 4, SectionKind::ReadOnlyData,
            InitializedData{constant}}},
            {{"copy", std::string(testing::DiffReplicaFixture::linkage), SymbolBinding::Local, SymbolKind::Data,
              DefinedSymbol{"constant", 0}, {}}}, {})).bytes;
        testing::DiffReplicaFixture::write(path, bytes);
    };
    emit_copy(objects / "a.obj");
    auto options = incremental_options(objects);
    auto cold = options;
    cold.object_result_bytes = 0;
    options.finish_cache = std::make_shared<d::ProjectFinishCache>();
    auto before = d::image_finish_cache_stats();
    const auto first = d::image_mode_report(editor.draft(), *image, options);
    need_finish_parts(before, d::image_finish_cache_stats(), false, false, false, "The first replica report");
    need(Json::parse(first.json)["summary"]["omitted"] == 1, "Fixture did not omit the replica");
    need_same_report(first, d::image_mode_report(editor.draft(), *image, cold), "The first replica report");

    // With the copy in b.obj the replica stays, so nothing is omitted: order and figures skip other members.
    const auto stamp = fs::last_write_time(objects / "b.obj");
    emit_copy(objects / "b.obj");
    fs::last_write_time(objects / "b.obj", stamp + std::chrono::seconds(2));
    auto next_options = options;
    next_options.previous_inputs = first.inputs;
    next_options.previous_object_results = first.object_results;
    next_options.changed_only = true;
    before = d::image_finish_cache_stats();
    const auto next = d::image_mode_report(editor.draft(), *image, next_options);
    need_finish_parts(before, d::image_finish_cache_stats(), true, false, false, "Kept replica members");
    need(Json::parse(next.json)["summary"]["omitted"] == 0, "A kept replica did not change its unit's route");
    need_same_report(next, d::image_mode_report(editor.draft(), *image, cold), "Kept replica members");
}

void project_scan_cache_competitions(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.symbols.push_back({"rival", "Rival", {}, {}, Rva{0x1020}, SymbolBinding::External,
                               SymbolKind::Function, 6});
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    emit_result_object(objects / "a.obj", "Rival", image.read(Rva{0x1000}, 6));
    emit_result_object(objects / "b.obj", "Rival", image.read(Rva{0x1000}, 6));
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(Json::parse(first.json).at("competitions").size() == 1, "The fixture did not make a competition");
    auto removed_options = options;
    removed_options.previous_inputs = first.inputs;
    removed_options.previous_object_results = first.object_results;
    removed_options.reuse_inputs = false;
    removed_options.changed_only = true;
    fs::remove(objects / "b.obj");
    auto stats = d::image_project_scan_stats();
    const auto removed = d::image_mode_report(editor.draft(), image, removed_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "Removing an object did not reuse the remaining input scans");
    need(!Json::parse(removed.json).contains("competitions"), "A cached competition survived its rival's removal");
    const auto removed_report = Json::parse(removed.json);
    const auto remaining = std::find_if(removed_report.at("symbols").begin(), removed_report.at("symbols").end(),
                                        [](const Json& row) {
        return row.value("input", std::string{}) == "a.obj" && row.value("name", std::string{}) == "Rival";
    });
    need(remaining != removed_report.at("symbols").end() && remaining->at("symbol_id") == "rival" &&
             remaining->at("state") != "several-objects" && !remaining->contains("competition"),
         "The remaining Rival definition did not compare as the current one");
    need_same_report(removed, d::image_mode_report(editor.draft(), image, cold_options), "Competition removal");

    emit_result_object(objects / "c.obj", "Rival", image.read(Rva{0x1000}, 6));
    auto added_options = removed_options;
    added_options.previous_inputs = removed.inputs;
    added_options.previous_object_results = removed.object_results;
    stats = d::image_project_scan_stats();
    const auto added = d::image_mode_report(editor.draft(), image, added_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs - stats.computed_inputs == 1,
         "Adding a rival did not compute just the new input scan");
    need(Json::parse(added.json).at("competitions").size() == 1, "A new rival did not restore the competition");
    need_same_report(added, d::image_mode_report(editor.draft(), image, cold_options), "Competition addition");
}

void options_listing_reuses_and_matches_fresh(const fs::path& root)
{
    testing::DiffFixture f(root, true);
    const auto image = load_pe(f.image_path);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    auto fresh_options = options;
    fresh_options.object_result_bytes = 0;
    const auto fresh = d::image_mode_report(editor.draft(), image, fresh_options);

    std::shared_ptr<const Listing> listing;
    std::size_t builds = 0;
    options.listing = [&](const ProjectReadView& model, const PeImage&) {
        if (!listing) {
            listing = std::make_shared<const Listing>(model, &image);
            ++builds;
        }
        return listing;
    };
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(builds == 1, "The listing callback did not build the shared listing once");
    need_same_report(first, fresh, "Listing-backed report");

    auto warm = options;
    warm.previous_inputs = first.inputs;
    warm.previous_object_results = first.object_results;
    warm.reuse_inputs = true;
    const auto second = d::image_mode_report(editor.draft(), image, warm);
    need(builds == 1, "The reused listing was built again");
    need_same_report(second, fresh, "Reused listing report");
}

void project_scan_cache_static_competition(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    add_ownerless_rival(project, SymbolBinding::Local);
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    const auto bytes = image.read(Rva{0x1000}, 6);
    testing::DiffReplicaFixture::write(objects / "a.obj",
                                       result_object_bytes("Rival", bytes, 0x1000, SymbolBinding::Local));
    testing::DiffReplicaFixture::write(objects / "b.obj",
                                       result_object_bytes("Rival", bytes, 0x1000, SymbolBinding::Local));
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    const auto cold = d::image_mode_report(editor.draft(), image, cold_options);
    const auto first = d::image_mode_report(editor.draft(), image, options);
    const auto report = Json::parse(first.json);
    need(report.at("competitions").size() == 1, "The fixture did not make a static competition");
    need(report.at("competitions")[0].at("id") == sha256("static-competition-v1:rival"),
         "The competition was not recorded as a static competition");
    need(report.at("competitions")[0].at("definitions").size() == 2,
         "The static competition did not list both definitions");
    need_same_report(first, cold, "Static competition");

    auto warm_options = options;
    warm_options.previous_inputs = first.inputs;
    warm_options.previous_object_results = first.object_results;
    warm_options.reuse_inputs = true;
    auto stats = d::image_project_scan_stats();
    const auto warm = d::image_mode_report(editor.draft(), image, warm_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "An unchanged static competition did not reuse both input scans");
    need_same_report(warm, cold, "Reused static competition");

    fs::remove(objects / "b.obj");
    auto removed_options = warm_options;
    removed_options.previous_inputs = warm.inputs;
    removed_options.previous_object_results = warm.object_results;
    removed_options.reuse_inputs = false;
    removed_options.changed_only = true;
    stats = d::image_project_scan_stats();
    const auto removed = d::image_mode_report(editor.draft(), image, removed_options);
    after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 1 && after.computed_inputs == stats.computed_inputs,
         "Removing a static rival did not reuse the remaining scan");
    const auto removed_report = Json::parse(removed.json);
    need(!removed_report.contains("competitions"), "A cached static competition survived its rival's removal");
    const auto remaining = std::find_if(removed_report.at("symbols").begin(), removed_report.at("symbols").end(),
                                        [](const Json& row) {
        return row.value("input", std::string{}) == "a.obj" && row.value("name", std::string{}) == "Rival";
    });
    need(remaining != removed_report.at("symbols").end() && remaining->at("symbol_id") == "rival" &&
             remaining->at("state") != "several-objects",
         "The remaining static rival did not compare as the current definition");
    need_same_report(removed, d::image_mode_report(editor.draft(), image, cold_options),
                     "Static competition removal");
}

void project_scan_cache_evicted_competition(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    add_ownerless_rival(project);
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    emit_result_object(objects / "a.obj", "Rival", image.read(Rva{0x1000}, 6));
    emit_result_object(objects / "b.obj", "Rival", image.read(Rva{0x1000}, 6));
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.input_cache_bytes = 1;
    const auto cold = d::image_mode_report(editor.draft(), image, options);
    need(cold.inputs.resident_count() == 0, "The eviction fixture retained object bytes");
    need(Json::parse(cold.json).at("competitions").size() == 1,
         "The eviction fixture did not make a competition");

    auto replay_options = options;
    replay_options.previous_inputs = cold.inputs;
    replay_options.reuse_inputs = true;
    const auto replayed = d::image_mode_report(editor.draft(), image, replay_options);
    need(replayed.inputs.resident_count() == 0, "Replaying the evicted competition retained object bytes");
    need_same_report(replayed, cold, "Evicted competition replay");

    auto warm_options = replay_options;
    warm_options.previous_inputs = replayed.inputs;
    auto stats = d::image_project_scan_stats();
    const auto warm = d::image_mode_report(editor.draft(), image, warm_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "An unchanged evicted competition did not reuse both input scans");
    need_same_report(warm, cold, "Reused evicted competition");
}

void project_scan_cache_library_competition(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    add_ownerless_rival(project);
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    const auto bytes = image.read(Rva{0x1000}, 6);
    emit_result_object(objects / "a.obj", "Rival", bytes);
    std::vector<std::byte> archive;
    for (const char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(static_cast<unsigned char>(c)));
    testing::archive_append(archive, "member.obj/", result_object_bytes("Rival", bytes));
    testing::PdbDiffFixture::write(objects / "vendor.lib", archive);
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    auto cold_options = options;
    cold_options.object_result_bytes = 0;
    const auto cold = d::image_mode_report(editor.draft(), image, cold_options);
    const auto first = d::image_mode_report(editor.draft(), image, options);
    const auto report = Json::parse(first.json);
    need(report.at("competitions").size() == 1, "The fixture did not make a library competition");
    const auto& definitions = report.at("competitions")[0].at("definitions");
    need(definitions.size() == 2, "The library competition did not list both definitions");
    need(std::any_of(definitions.begin(), definitions.end(), [](const Json& row) {
             return row.contains("member_identity") && !row.at("member_identity").is_null();
         }),
         "The library competition lost its member identity");
    need_same_report(first, cold, "Library competition");

    auto warm_options = options;
    warm_options.previous_inputs = first.inputs;
    warm_options.previous_object_results = first.object_results;
    warm_options.reuse_inputs = true;
    auto stats = d::image_project_scan_stats();
    const auto warm = d::image_mode_report(editor.draft(), image, warm_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "An unchanged library competition did not reuse both input scans");
    need_same_report(warm, cold, "Reused library competition");
}

void project_scan_cache_duplicate_inputs(const fs::path& root)
{
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    add_ownerless_rival(project);
    const auto mapping = root / "mapping";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto objects = root / "objects";
    fs::create_directory(objects);
    emit_result_object(objects / "a.obj", "Rival", image.read(Rva{0x1000}, 6));
    emit_result_object(objects / "b.obj", "Rival", image.read(Rva{0x1000}, 6));
    auto options = incremental_options(objects);
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    options.object_result_bytes = 0;
    d::ImageResultStore store(f.root, d::image_store_context(editor.draft(), image, options, "duplicate-inputs"));
    options.input_ready = [&](const auto& update) { store.put(update); };
    const auto saved = d::image_mode_report(editor.draft(), image, options);
    store.finish(saved, true);
    options.input_ready = {};

    const auto summary = store.directory() / "summary.json";
    Json envelope;
    {
        std::ifstream input(summary, std::ios::binary);
        envelope = Json::parse(input);
    }
    auto& metadata = envelope.at("payload").at("snapshot_inputs");
    need(metadata.size() == 2, "The store did not save both competition inputs");
    metadata[1]["path"] = metadata[0]["path"];
    metadata[1]["member"] = metadata[0]["member"];
    envelope["sha256"] = sha256(envelope.at("payload").dump());
    {
        std::ofstream output(summary, std::ios::binary | std::ios::trunc);
        output << envelope.dump();
    }
    auto duplicated = store.load_inputs(editor.draft());
    need(duplicated.valid() && duplicated.input_count() == 2,
         "The duplicate input fixture did not restore both inputs");
    auto duplicated_options = options;
    duplicated_options.previous_inputs = duplicated;
    duplicated_options.reuse_inputs = true;
    const auto first = d::image_mode_report(editor.draft(), image, duplicated_options);
    const auto report = Json::parse(first.json);
    need(report.at("competitions").size() == 1, "The duplicate input fixture did not make a competition");
    need(report.at("competitions")[0].at("definitions").size() == 2,
         "The duplicate input competition did not list both definitions");
    auto warm_options = duplicated_options;
    warm_options.previous_inputs = first.inputs;
    warm_options.previous_object_results = first.object_results;
    auto stats = d::image_project_scan_stats();
    const auto warm = d::image_mode_report(editor.draft(), image, warm_options);
    auto after = d::image_project_scan_stats();
    need(after.reused_inputs - stats.reused_inputs == 2 && after.computed_inputs == stats.computed_inputs,
         "Two inputs with the same path and member did not both reuse their scans");
    need_same_report(warm, first, "Duplicate path and member reuse");
}

void object_result_replica_route(const fs::path& root)
{
    testing::DiffReplicaFixture f(root, true);
    auto image = std::make_shared<const PeImage>(f.image);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto data = d::review_replicated_data(editor.draft(), image, "group");
    const auto life = d::review_replicated_lifecycle(editor.draft(), image, data);
    d::ReplicatedPolicyRequest request;
    request.policy = ReplicatedPolicy::Single;
    const auto review = d::review_replicated_policy(editor.draft(), image, data, life, request);
    need(d::apply_replicated_policy_adoption(editor, d::prepare_replicated_policy_adoption(
        editor.draft(), image, review, {true, true, true, true}), image), "Fixture policy did not apply");
    const auto preparations = d::replica_preparation_stats().preparations;
    const auto materializations = editor.draft().work_stats().legacy_materializations;
    auto parallel = std::async(std::launch::async, [&] {
        return d::project_replica_routes(editor.draft(), *image);
    });
    const auto routes = d::project_replica_routes(editor.draft(), *image);
    need(parallel.get() == routes && d::replica_preparation_stats().preparations == preparations + 1,
         "Parallel comparisons prepared the same replica routes twice");
    need(editor.draft().work_stats().legacy_materializations == materializations,
         "Comparison built the flat export mapping while preparing replica routes");
    const auto kept = d::replica_routes_without(*routes, {{"group", std::string(testing::DiffReplicaFixture::linkage)}});
    d::ImageReplicaScoring as_adopted(*routes, editor.draft()), as_kept(kept, editor.draft());
    const std::array target_read{d::ReplicaRouteRead{d::ReplicaRouteRead::Kind::Target, "copy-b", {}}};
    const std::array other_read{d::ReplicaRouteRead{d::ReplicaRouteRead::Kind::Definition, "unrelated", "b"}};
    need(as_adopted.digest(target_read) != as_kept.digest(target_read), "Consumed replica route change was missed");
    need(as_adopted.digest(other_read) == as_kept.digest(other_read), "Unrelated replica read depended on global cuts");
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "b.obj");
    const auto constant = image->read(Rva{0x2100}, 4);
    const auto emit_copy = [&](const fs::path& path) {
        const auto bytes = emit_coff(ExportPlan({{"constant", ".rdata", Rva{0x2100}, 4, SectionKind::ReadOnlyData,
            InitializedData{constant}}},
            {{"copy", std::string(testing::DiffReplicaFixture::linkage), SymbolBinding::Local, SymbolKind::Data,
              DefinedSymbol{"constant", 0}, {}}}, {})).bytes;
        testing::DiffReplicaFixture::write(path, bytes);
    };
    emit_copy(objects / "a.obj");
    const auto options = incremental_options(objects);
    const auto first = d::image_mode_report(editor.draft(), *image, options);
    need(Json::parse(first.json)["summary"]["omitted"] == 1, "Fixture did not omit the replica");
    auto tiny = options;
    tiny.input_cache_bytes = 1;
    const auto evicted = d::image_mode_report(editor.draft(), *image, tiny);
    need(evicted.inputs.valid() && evicted.inputs.resident_count() == 0, "The tiny budget kept an input");
    need(first.object_results && first.inputs.published_object_current(editor.draft(), options,
        *first.object_results, "b.obj", ""), "Settled project result did not prove the open object current");
    d::ImageModeOptions one;
    one.rebuilt_object = objects / "b.obj";
    one.input_unit = "b";
    one.detail_bytes = 1024 * 1024;
    const auto complete_detail = d::image_mode_report(editor.draft(), *image, one);
    const auto rows = Json::parse(complete_detail.json).at("symbols");
    const auto code = std::ranges::find_if(rows, [](const auto& row) { return row.at("kind") == "code"; });
    need(code != rows.end(), "Fixture has no code detail");
    one.detail_definition = code->at("base_symbol_index").get<std::size_t>();
    const auto selected = d::image_mode_report(editor.draft(), *image, one);
    const auto cold_capture = complete_detail.details.find(static_cast<std::size_t>(code - rows.begin()));
    const auto selected_capture = selected.details.find(0);
    need(!selected.json.empty() && !Json::parse(selected.json).contains("summary") &&
         selected.details.size() == 1 && cold_capture && selected_capture,
         "Selecting one definition did not return its detail directly");
    const auto rendered = selected_capture->render();
    const auto cold_rendered = cold_capture->render();
    need(rendered.target.bytes == cold_rendered.target.bytes && rendered.base.bytes == cold_rendered.base.bytes &&
         rendered.result.row_count == cold_rendered.result.row_count &&
         d::strict_score(rendered.result) == d::strict_score(cold_rendered.result),
         "Single-definition detail differed from a cold object report");
    const auto stamp = fs::last_write_time(objects / "b.obj");
    emit_copy(objects / "b.obj");
    fs::last_write_time(objects / "b.obj", stamp + std::chrono::seconds(2));
    need(!first.inputs.published_object_current(editor.draft(), options, *first.object_results, "a.obj", ""),
         "Opening an unchanged object overlooked a changed peer");
    const auto next = check_result_splice(editor.draft(), *image, options, first, 1, 1, true);
    need(Json::parse(next.json)["summary"]["omitted"] == 0, "A kept replica did not change its unit's route");
    auto focused = options;
    focused.focus_object = std::pair<std::string, std::string>{"b.obj", ""};
    const auto cold_focus = d::image_mode_report(editor.draft(), *image, focused);
    focused.previous_inputs = first.inputs;
    focused.changed_only = true;
    const auto refreshed_focus = d::image_mode_report(editor.draft(), *image, focused);
    need(refreshed_focus.json == cold_focus.json && refreshed_focus.text == cold_focus.text,
         "Focused refresh used the rebuilt object's old kept-copy decision");
    {
        // The peer's bytes were evicted. A focused refresh reads only the rebuilt object, and the peer's kept copy,
        // names and identity still give the cold result.
        focused.previous_inputs = evicted.inputs;
        ReadScope observe;
        const auto from_evicted = d::image_mode_report(editor.draft(), *image, focused);
        need(output_reads == 1, "A focused refresh read an unchanged peer again");
        need(from_evicted.json == cold_focus.json && from_evicted.text == cold_focus.text,
             "A focused refresh over evicted peers differs from a cold one");
    }
    need(d::replica_preparation_stats().preparations == preparations + 1,
         "Rebuilding a kept copy invalidated the mapping-only routes");

    const auto compare_cold = [&] {
        const auto flat = std::make_shared<const Project>(editor.draft().materialize());
        const auto cold_model = ProjectReadView::seal(detail::ProjectReadAccess::revision(flat));
        const auto actual = d::image_mode_report(editor.draft(), *image, options);
        const auto before_cold = d::replica_preparation_stats().preparations;
        const auto cold = d::image_mode_report(cold_model, *image, options);
        need(d::replica_preparation_stats().preparations == before_cold + 1,
             "The cold report did not prepare its own replica routes");
        need(actual.json == cold.json && actual.text == cold.text, "Replica report disagreed with a cold revision");
    };
    SymbolPatch rename;
    rename.name = "RenamedEntry";
    const auto before_rename = d::replica_preparation_stats().preparations;
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, rename}},
        "Rename Entry").changed, "Fixture did not rename the ordinary function");
    need(d::project_replica_routes(editor.draft(), *image) == routes &&
         d::replica_preparation_stats().preparations == before_rename,
         "Renaming an ordinary function prepared the replica routes again");
    compare_cold();

    rename.name = "_RenamedPrivateA";
    const auto before_copy_rename = d::replica_preparation_stats().preparations;
    need(editor.apply(std::vector<Operation>{SymbolOperation{"copy-a", EditMode::Update, rename}},
        "Rename replica").changed, "Fixture did not rename the replica");
    const auto renamed_copy = d::project_replica_routes(editor.draft(), *image);
    need(renamed_copy != routes && d::replica_preparation_stats().preparations == before_copy_rename + 1 &&
         std::ranges::any_of(renamed_copy->summary.copies, [](const auto& copy) {
             return copy.symbol == "copy-a" && copy.raw_name == "_RenamedPrivateA";
         }), "Renaming a recorded copy did not refresh the captured spelling");
    compare_cold();

    SymbolPatch resize;
    resize.size = std::uint64_t{3};
    const auto before_resize = d::replica_preparation_stats().preparations;
    need(editor.apply(std::vector<Operation>{SymbolOperation{"copy-a", EditMode::Update, resize}},
        "Resize replica").changed, "Fixture did not change the mapped replica size");
    const auto stale = d::project_replica_routes(editor.draft(), *image);
    need(stale != renamed_copy && stale->summary.stale.size() == 1 &&
         d::replica_preparation_stats().preparations == before_resize + 1,
         "Mapping change reused a stale replica review");
    compare_cold();
    need(editor.undo(), "Fixture replica resize could not be undone");
    const auto restored = d::project_replica_routes(editor.draft(), *image);
    need(restored == renamed_copy && restored->summary.stale.empty() && restored->rules == routes->rules,
         "Undo did not restore replica routing");
    compare_cold();
    request.policy = ReplicatedPolicy::PerUnit;
    const auto updated_data = d::review_replicated_data(editor.draft(), image, "group");
    const auto updated_life = d::review_replicated_lifecycle(editor.draft(), image, updated_data);
    const auto updated_review = d::review_replicated_policy(editor.draft(), image, updated_data, updated_life, request);
    need(d::apply_replicated_policy_adoption(editor, d::prepare_replicated_policy_adoption(
        editor.draft(), image, updated_review, {true, true, true, true}), image), "Updated review did not apply");
    const auto per_unit = d::project_replica_routes(editor.draft(), *image);
    need(per_unit != restored && per_unit->summary.groups.size() == 1 &&
         per_unit->summary.groups.front().policy == ReplicatedPolicy::PerUnit, "Review change reused its previous policy");
    compare_cold();

    const auto before_release = d::replica_preparation_stats().retained_bytes;
    std::weak_ptr<const d::ProjectReplicaRoutes> released;
    {
        const auto separate = load_project_read_view(f.root);
        released = d::project_replica_routes(separate, *image);
        need(!released.expired() && d::replica_preparation_stats().retained_bytes > before_release,
             "Replica preparation was not charged");
    }
    need(released.expired() && d::replica_preparation_stats().retained_bytes == before_release,
         "Replica cache kept a revision alive");
}


void replica_group_store(const fs::path& root, bool function_scope = false)
{
    testing::DiffReplicaFixture fixture(root, true);
    auto image = std::make_shared<const PeImage>(fixture.image);
    auto project = fixture.project;
    if (function_scope) {
        auto bytes = testing::DiffReplicaFixture::image_bytes();
        bytes[0x220] = std::byte{0xe8};
        testing::put32(bytes, 0x221, 0x50 - 0x25);
        bytes[0x225] = std::byte{0xc3};
        bytes[0x250] = std::byte{0xc3};
        for (const auto at : {0x230, 0x240}) {
            bytes[at] = std::byte{0xb8};
            testing::put32(bytes, at + 1, 0x402100);
            bytes[at + 5] = std::byte{0xc3};
        }
        image = std::make_shared<const PeImage>(parse_pe(std::move(bytes)));
        project = testing::DiffReplicaFixture::mapping(*image);
        testing::DiffReplicaFixture::group(project);
        project.contributions[0].size = 0x51;
        project.symbols.push_back({"ordinary-callee", "OrdinaryCallee", {}, "code", Rva{0x1050},
                                   SymbolBinding::Local, SymbolKind::Function, 1});
        project.references.push_back({"ordinary-call", "code", Rva{0x1021}, RelocationKind::Rel32,
                                      "ordinary-callee", 0, Rva{0x1050}, ReferenceState::Accepted});
        project.symbols.push_back({"free-function", "FreeFunction", {}, "code", Rva{0x1020}, SymbolBinding::Local,
                                   SymbolKind::Function, 6});
        project.symbols.push_back({"touching-function", "TouchingFunction", {}, "code", Rva{0x1030}, SymbolBinding::Local,
                                   SymbolKind::Function, 6});
    }
    project.contributions[1].size = 8;
    project.symbols.push_back({"neighbour", "Neighbour", {}, "data-a", Rva{0x2104}, SymbolBinding::Local,
                               SymbolKind::Data, 1});
    const auto section = project.contributions[1].section_id;
    for (const auto& [unit, start] : {std::pair{"a", Rva{0x2140}}, std::pair{"b", Rva{0x2160}}}) {
        const auto owner = std::string("peer-owner-") + unit;
        const auto symbol = std::string("peer-symbol-") + unit;
        project.contributions.push_back({owner, unit, section, start, 4, SectionKind::ReadOnlyData, 4});
        project.symbols.push_back({symbol, "Peer", {}, owner, start, SymbolBinding::Local, SymbolKind::Data, 4});
        project.extra_tables[1].rows.push_back({std::string("peer-copy-") + unit, "replicated-copy-v1", symbol,
            "source", "1", Json{{"version", 1}, {"group", "peer"}, {"unit_kind", "module"}, {"unit", unit}}.dump()});
    }
    project.extra_tables[1].rows.push_back({"peer", "replicated-definition-v1", "peer-symbol-a", "source", "1",
        R"({"version":1,"linkage":"Peer","home":"peer-copy-a","policy":"single","verification_digest":""})"});
    const auto mapping = root / "group-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    for (const auto id : {"group", "peer"}) {
        const auto data = d::review_replicated_data(editor.draft(), image, id);
        const auto life = d::review_replicated_lifecycle(editor.draft(), image, data);
        d::ReplicatedPolicyRequest request;
        request.policy = ReplicatedPolicy::Single;
        const auto review = d::review_replicated_policy(editor.draft(), image, data, life, request);
        need(d::apply_replicated_policy_adoption(editor, d::prepare_replicated_policy_adoption(
            editor.draft(), image, review, {true, true, true, true}), image), "Fixture policy did not apply");
    }

    const auto original = editor.draft().materialize();
    const auto check = [&](Project project, std::uint64_t prepared, std::uint64_t reused,
                           const PeImage* revised_image = nullptr) {
        const auto model = ProjectReadView::seal(detail::ProjectReadAccess::revision(
            std::make_shared<const Project>(std::move(project))));
        const auto before = d::replica_preparation_stats();
        const auto routes = d::project_replica_routes(model, revised_image ? *revised_image : *image);
        const auto after = d::replica_preparation_stats();
        need(after.groups_prepared - before.groups_prepared == prepared &&
                 after.groups_reused - before.groups_reused == reused, "Unexpected prepared and reused group counts");
        return routes;
    };
    const auto initial = check(original, 2, 0);
    need(initial->summary.groups.size() == 2, "Both fixture policies must apply");
    const auto reopened = check(original, 0, 2);
    need(reopened->rules == initial->rules && reopened->summary.groups == initial->summary.groups &&
             reopened->summary.copies == initial->summary.copies, "Saved group state changed its routes");

    auto edited = original;
    if (function_scope) {
        const auto cold_match = [&](const Project& edited, std::uint64_t prepared, std::uint64_t reused) {
            const auto routes = check(edited, prepared, reused);
            const auto model = ProjectReadView::seal(detail::ProjectReadAccess::revision(
                std::make_shared<const Project>(edited)));
            detail::ReplicatedExportRules cold_rules;
            const auto cold = d::prepare_replicated_rules(model, image, ExportMode::Unfolded, {}, cold_rules, nullptr);
            need(routes->rules == cold_rules && routes->summary.groups == cold.groups &&
                     routes->summary.copies == cold.copies && routes->summary.stale == cold.stale,
                 "Scoped code proof disagreed with an empty store review");
            need(routes->summary.stale.size() == 2, "Function geometry stopped invalidating the recorded scan");
        };

        std::ranges::find(edited.symbols, "free-function", &ProjectSymbol::id)->size = 5;
        cold_match(edited, 0, 2);

        edited = original;
        std::ranges::find(edited.symbols, "touching-function", &ProjectSymbol::id)->size = 5;
        cold_match(edited, 1, 1);

        edited = original;
        std::ranges::find(edited.symbols, "free-function", &ProjectSymbol::id)->rva = Rva{0x1040};
        cold_match(edited, 1, 1);

        edited = original;
        std::ranges::find(edited.symbols, "touching-function", &ProjectSymbol::id)->rva = Rva{0x1048};
        cold_match(edited, 1, 1);
        return;
    }
    auto neighbour = std::ranges::find(edited.symbols, "neighbour", &ProjectSymbol::id);
    neighbour->size = 2;
    need(check(edited, 0, 2)->rules == initial->rules, "An unrelated size edit changed the routes");
    // Entering the compiler value-name domain can change policy normalization in any group.
    edited.symbols[static_cast<std::size_t>(neighbour - edited.symbols.begin())].name = "__real@3f800000";
    check(edited, 2, 0);
    neighbour->name = "Neighbour";
    neighbour->rva = Rva{0x2103};
    const auto overlap = check(edited, 1, 1);
    need(overlap->summary.stale.size() == 1 && overlap->summary.stale[0].group == "group",
         "Moving a neighbouring symbol into the copy reused stale routes");
    const auto saved_overlap = check(edited, 0, 2);
    need(saved_overlap->summary.stale == overlap->summary.stale && saved_overlap->rules == overlap->rules,
         "Saved stale group lost its explanation");

    edited = original;
    std::ranges::find(edited.symbols, "entry", &ProjectSymbol::id)->size = 6;
    check(edited, 2, 0);
    edited = original;
    edited.references.front().state = ReferenceState::Rejected;
    check(edited, 2, 0);
    edited = original;
    edited.types.front().alignment = 2;
    check(edited, 2, 0);
    edited = original;
    std::ranges::find(edited.contributions, "data-a", &Contribution::id)->size = 9;
    check(edited, 2, 0);
    edited = original;
    edited.modules.front().object_path = "new-a.obj";
    check(edited, 2, 0);

    edited = original;
    const auto sources = std::ranges::find_if(edited.extra_tables, [](const auto& table) {
        return table.path == "sources.csv";
    });
    need(sources != edited.extra_tables.end() && !sources->rows.empty(), "Missing fixture source records");
    sources->rows.front()[1] = "Edited source description";
    check(edited, 2, 0);

    auto image_bytes = testing::DiffReplicaFixture::image_bytes();
    image_bytes.back() ^= std::byte{1};
    const auto revised_image = parse_pe(std::move(image_bytes));
    edited = original;
    edited.image.sha256 = revised_image.sha256();
    check(edited, 2, 0, &revised_image);

    const auto store = mapping / ".local/diffzilla/diff/cache/image/replica-groups";
    std::vector<fs::path> files;
    // A clean warm revision must write just its two groups.
    for (const auto& file : fs::directory_iterator(store)) fs::remove(file.path());
    check(original, 2, 0);
    for (const auto& file : fs::directory_iterator(store)) files.push_back(file.path());
    need(files.size() == 2, "Expected a saved record for each group");
    fs::copy_file(files[0], files[1], fs::copy_options::overwrite_existing);
    need(check(original, 1, 1)->rules == initial->rules, "A mismatched record changed the routes");
    testing::DiffReplicaFixture::write(files[0], std::string(512, 'x'));
    need(check(original, 1, 1)->rules == initial->rules, "A corrupt record changed the routes");
    check(original, 0, 2);
}

} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"object_result_symbol", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "symbol"); }},
        {"object_result_competition", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "competition"); }},
        {"object_result_mask", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "mask"); }},
        {"object_result_rebuilt", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "rebuilt"); }},
        {"object_result_undo", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "undo"); }},
        {"object_result_budget", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "budget"); }},
        {"object_result_weak_size", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "weak_size"); }},
        {"object_result_no_module", [] { ::diffzilla::test::TempDir root; object_result_edit(root.path(), "no_module"); }},
        {"finish_cache_reuses_and_invalidates", [] { ::diffzilla::test::TempDir root; finish_cache_reuses_and_invalidates(root.path()); }},
        {"finish_cache_exclusions_invalidate", [] { ::diffzilla::test::TempDir root; finish_cache_exclusions_invalidate(root.path()); }},
        {"project_listing_cache_reuses_and_invalidates", [] { ::diffzilla::test::TempDir root; project_listing_cache_reuses_and_invalidates(root.path()); }},
        {"project_scan_cache_reuses_and_invalidates", [] { ::diffzilla::test::TempDir root; project_scan_cache_reuses_and_invalidates(root.path()); }},
        {"project_scan_cache_competitions", [] { ::diffzilla::test::TempDir root; project_scan_cache_competitions(root.path()); }},
        {"options_listing_reuses_and_matches_fresh", [] { ::diffzilla::test::TempDir root; options_listing_reuses_and_matches_fresh(root.path()); }},
        {"project_scan_cache_static_competition", [] { ::diffzilla::test::TempDir root; project_scan_cache_static_competition(root.path()); }},
        {"project_scan_cache_evicted_competition", [] { ::diffzilla::test::TempDir root; project_scan_cache_evicted_competition(root.path()); }},
        {"project_scan_cache_library_competition", [] { ::diffzilla::test::TempDir root; project_scan_cache_library_competition(root.path()); }},
        {"project_scan_cache_duplicate_inputs", [] { ::diffzilla::test::TempDir root; project_scan_cache_duplicate_inputs(root.path()); }},
        {"replica_group_store", [] { ::diffzilla::test::TempDir root; replica_group_store(root.path()); }},
        {"replica_group_function_scope", [] {
            ::diffzilla::test::TempDir root;
            replica_group_store(root.path(), true);
        }},
        {"object_result_replica_route", [] { ::diffzilla::test::TempDir root; object_result_replica_route(root.path()); }},
        {"mapping_record_digest_reuse", [] { ::diffzilla::test::TempDir root; mapping_record_digests(root.path(), false); }},
        {"mapping_record_digest_resize", [] { ::diffzilla::test::TempDir root; mapping_record_digests(root.path(), true); }},
        {"metadata_overflow", [] { ::diffzilla::test::TempDir root; metadata_overflow(root.path()); }},
        {"rejected_metadata_overflow", [] { ::diffzilla::test::TempDir root; rejected_metadata_overflow(root.path()); }},
        {"rebind_type_selections", [] { ::diffzilla::test::TempDir root; rebind_type_selections(root.path()); }},
        {"large_optional_captures", [] { ::diffzilla::test::TempDir root; large_optional_captures(root.path()); }},
        {"archive_context_inventory", [] { ::diffzilla::test::TempDir root; archive_context_inventory(root.path()); }},
        {"actual_lru_and_evicted_collect", [] { ::diffzilla::test::TempDir root; actual_lru_and_evicted_collect(root.path()); }},
        {"configured_root_identity", [] { ::diffzilla::test::TempDir root; configured_root_identity(root.path()); }},
        {"mark_of_an_unread_object_is_not_called_unused", [] { ::diffzilla::test::TempDir root; mark_of_an_unread_object_is_not_called_unused(root.path()); }},
        {"writing_object_uses_its_settings", [] { ::diffzilla::test::TempDir root; writing_object_uses_its_settings(root.path()); }},
        {"half_written_object_waits_while_recent", [] { ::diffzilla::test::TempDir root; half_written_object_waits_while_recent(root.path()); }},
        {"retry_writing_keeps_settings_for_other_locked_objects", [] { ::diffzilla::test::TempDir root; retry_writing_keeps_settings_for_other_locked_objects(root.path()); }},
        {"context_edit_collects", [] { ::diffzilla::test::TempDir root; context_edit_collects(root.path()); }},
        {"archive_partial_collect", [] { ::diffzilla::test::TempDir root; archive_partial_collect(root.path()); }},
        {"partial_collect", [] { ::diffzilla::test::TempDir root; partial_collect(root.path()); }},
        {"partial_collect_with_discovery", [] { ::diffzilla::test::TempDir root; partial_collect(root.path(), true); }},
        {"partial_collect_rechecks_discovered_pdb", [] { ::diffzilla::test::TempDir root; partial_collect_rechecks_discovered_pdb(root.path()); }},
        {"refused_discovered_pdb_is_reused_until_it_changes", [] { ::diffzilla::test::TempDir root; refused_discovered_pdb_is_reused_until_it_changes(root.path()); }},
        {"lru_mapping_edit", [] { ::diffzilla::test::TempDir root; lru_mapping_edit(root.path()); }},
        {"evicted_masked_rows", [] { ::diffzilla::test::TempDir root; evicted_masked_rows(root.path()); }},
        {"evicted_unrelated_edit", [] { ::diffzilla::test::TempDir root; evicted_unrelated_edit(root.path()); }},
        {"local_criteria_reuse_inputs", [] { ::diffzilla::test::TempDir root; local_criteria_reuse_inputs(root.path()); }},
        {"absolute_unit_inside", [] { ::diffzilla::test::TempDir root; absolute_unit_object(root.path(), false); }},
        {"absolute_unit_outside", [] { ::diffzilla::test::TempDir root; absolute_unit_object(root.path(), true); }},
        {"relative_unit_paths_keep_folder_inventory", [] { ::diffzilla::test::TempDir root; relative_unit_paths_keep_folder_inventory(root.path()); }},
        {"code", [] { ::diffzilla::test::TempDir root; code(root.path() / "code"); }},
        {"tree", [] { ::diffzilla::test::TempDir root; tree(root.path() / "tree"); }},
        {"archive_and_types", [] { ::diffzilla::test::TempDir root; archive_and_types(root.path() / "types"); }},
        {"relative_paths", [] { ::diffzilla::test::TempDir root; relative_paths(root.path() / "relative"); }},
    });
}
