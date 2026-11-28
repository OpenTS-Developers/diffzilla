#include "diff_data_view_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "../src/compiler_proof_bytes.hpp"
#include "../src/diff_project_bytes.hpp"
#include "../src/diff_project.hpp"
#include "diffzilla/diff_package.hpp"
#include "../src/export_context.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/export.hpp"
#include <chrono>
#include "../src/switch_storage_budget.hpp"
#include "../src/project_read_access.hpp"
#include "json.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#include <fstream>
#include "test_case.hpp"
using namespace diffzilla;
namespace ed = diffzilla::detail;
using Json = nlohmann::json;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F fn, std::string_view part = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        fn();
    } catch (const ValidationError& error) {
        need(part.empty() || std::string_view(error.what()).find(part) != part.npos, error.what());
        return;
    }
    throw std::runtime_error("Invalid compiler-view data proof accepted");
}
std::vector<std::byte> word(std::uint32_t value)
{
    std::vector<std::byte> bytes(4);
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = std::byte(value >> (8 * i));
    return bytes;
}
std::vector<std::string>& proof(Project& p)
{
    for (auto& table : p.extra_tables)
        for (auto& row : table.rows)
            if (row[0] == "view-proof")
                return row;
    throw std::runtime_error("Missing data proof fixture");
}
void patch(Project& p, std::string id, std::uint32_t offset, std::optional<std::vector<std::byte>> bytes,
           bool file = false)
{
    if (!p.required_features.contains("post-link-patches")) {
        testing::add_post_link_fixture(p);
        p.extra_tables.back().path = "evidence/compiler.csv";
        p.extra_tables.back().rows.clear();
    }
    auto table =
        std::ranges::find_if(p.extra_tables, [](const auto& value) { return value.path == "evidence/compiler.csv"; });
    need(table != p.extra_tables.end(), "Missing compiler patch table");
    Json descriptor = {{"version", 1},
                       {"location", file ? "file" : "rva"},
                       {"offset", offset},
                       {"size", 4},
                       {"preimage_sha256", bytes ? Json(sha256(*bytes)) : Json(nullptr)},
                       {"note", "Synthetic compiler data proof"}};
    table->rows.push_back({"patch-" + id, "post-link-patch-v1", p.image.id, "patch-source", "1", descriptor.dump()});
    if (bytes) {
        std::string hex;
        for (auto byte : *bytes) {
            const auto n = std::to_integer<unsigned>(byte);
            hex += "0123456789abcdef"[n >> 4];
            hex += "0123456789abcdef"[n & 15];
        }
        table->rows.push_back({"bytes-" + id, "post-link-preimage-v1", "patch-" + id, "patch-source", "2",
                               Json{{"version", 1}, {"offset", 0}, {"bytes", hex}}.dump()});
    }
}
std::string renew(Project& p, const PeImage& image)
{
    auto proposal = Json::parse(proof(p)[5]);
    proposal["dependency_digest"] = "";
    const auto result = ed::prepare_ordinary_data_view_v1(p, image, "owner", proposal.dump());
    proof(p)[5] = result;
    return result;
}
ProjectReadView retained(Project p)
{
    validate_structure(p);
    return ProjectReadView::retain(ed::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
}
void domains_and_observations()
{
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    const auto raw = Json::parse(proof(p)[5])["dependency_digest"].get<std::string>();
    patch(p, "incoming", 0x1002, word(0x402105));
    p.references[0].addend = 1;
    refuses([&] { (void)ed::ordinary_data_views(p, &image); }, "stale");
    const auto fresh = Json::parse(renew(p, image))["dependency_digest"].get<std::string>();
    need(fresh != raw && ed::ordinary_data_views(p, &image).size() == 5, "Restored/reference domains were merged");
    need(p.references[0].observed_target == Rva{0x2104}, "Compiler proof rewrote original observation");
    const auto model = retained(p);
    const auto source = ed::capture_compiler_proof_bytes(model, image);
    need(ed::ordinary_data_views(model, &image).size() == 5 &&
             ed::ordinary_data_views_with_bytes(model, image, source).size() == 5,
         "Retained compiler proof differs");
    need(model.work_stats().legacy_materializations == 0, "Compiler data proof flattened the model");
    auto bad = p;
    bad.references[0].observed_target = Rva{0x2105};
    refuses([&] { (void)renew(bad, image); }, "original reference observation");
    bad = p;
    bad.references[0].addend = 2;
    refuses([&] { (void)renew(bad, image); }, "compiler reference");
    auto same = testing::diff_data_view_project(image);
    patch(same, "same", 0x1002, word(0x402104));
    refuses([&] { (void)ed::ordinary_data_views(same, &image); }, "stale");
    need(Json::parse(renew(same, image))["dependency_digest"] != raw, "Equal-byte compiler mode retained a raw seal");
    auto away = testing::diff_data_view_project(image);
    patch(away, "away", 0x1002, word(0x402118));
    away.references[0].target_id = "ordinary";
    away.references[0].addend = 0;
    need(ed::ordinary_data_views(retained((renew(away, image), away)), &image).size() == 5,
         "Original observation constrained compiler destination");
}
void unknown_and_missing()
{
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    patch(p, "header", 216, {}, true);
    need(!renew(p, image).empty(), "Unknown unrelated header blocked data proof");
    p = testing::diff_data_view_project(image);
    patch(p, "incoming", 0x1002, {});
    refuses([&] { (void)renew(p, image); }, "unknown initialized");
    p.references[0].state = ReferenceState::Rejected;
    refuses([&] { (void)renew(p, image); }, "unknown initialized");
    need(p.references[0].state == ReferenceState::Rejected, "Unknown compiler proof reopened rejection");
    p = testing::diff_data_view_project(image);
    patch(p, "payload", 0x2100, {});
    renew(p, image);
    const auto bytes = ed::capture_compiler_proof_bytes(p, image);
    need(ed::ordinary_data_views(p, &image).size() == 5, "Geometry required unrelated payload values");
    refuses([&] { (void)read_pre_link(image, *bytes, PostLinkLocation::Rva, 0x2100, 16); }, "unknown");
    auto data = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    testing::put32(data, 0x210, 1);
    const auto other = parse_pe(std::move(data));
    p = testing::diff_data_view_project(other);
    auto caller = std::ranges::find_if(p.contributions, [](const auto& a) { return a.id == "caller-allocation"; });
    caller->size = 24;
    p.references.push_back({"unwitnessed",
                            "caller-allocation",
                            Rva{0x1010},
                            RelocationKind::Dir32,
                            {},
                            0,
                            std::nullopt,
                            ReferenceState::Unresolved});
    patch(p, "extra", 0x1010, word(0x402104));
    refuses([&] { (void)renew(p, other); }, "incoming destination has no matching relocation");
    p = testing::diff_data_view_project(other);
    caller = std::ranges::find_if(p.contributions, [](const auto& a) { return a.id == "caller-allocation"; });
    caller->size = 24;
    p.references.push_back({"unrelated",
                            "caller-allocation",
                            Rva{0x1010},
                            RelocationKind::Dir32,
                            {},
                            0,
                            std::nullopt,
                            ReferenceState::Unresolved});
    patch(p, "extra", 0x1010, {});
    refuses([&] { (void)renew(p, other); }, "unknown initialized");
}
void fixed_values()
{
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    p.required_features["absolute-references"] = 1;
    ProjectSymbol fixed;
    fixed.id = "abs-zero";
    fixed.name = "__except_list";
    fixed.kind = SymbolKind::Data;
    fixed.binding = SymbolBinding::External;
    fixed.absolute_value = 0;
    p.symbols.push_back(fixed);
    auto& field = p.references.back();
    field.target_id = fixed.id;
    field.observed_target.reset();
    field.observed_absolute_value = 0x402100;
    patch(p, "fixed", 0x2108, word(0));
    renew(p, image);
    need(ed::ordinary_data_views(retained(p), &image).size() == 5, "Fixed zero acquired the PE base");
    p = testing::diff_data_view_project(image);
    p.required_features["absolute-references"] = 1;
    fixed.id = "fixed-like-address";
    fixed.name = "_Number";
    fixed.absolute_value = 0x402104;
    p.symbols.push_back(fixed);
    p.references[0].target_id = fixed.id;
    p.references[0].observed_target.reset();
    p.references[0].observed_absolute_value = 0x402104;
    refuses([&] { (void)renew(p, image); }); // Raw-mode interpretation remains compatible.
    patch(p, "fixed-like-address", 0x1002, word(0x402104));
    renew(p, image);
    need(ed::ordinary_data_views(p, &image).size() == 5, "Known fixed value was inferred as an incoming RVA");
}

void live_compiler_inputs()
{
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    patch(p, "incoming", 0x1002, word(0x402105));
    p.references[0].addend = 1;
    renew(p, image);
    auto model = retained(p);
    diffzilla::diff::ProjectByteCache cache;
    const auto source = cache.capture(model, image);
    need(cache.patches() == source && source &&
             read_pre_link(image, *source, PostLinkLocation::Rva, 0x1002, 4).bytes == word(0x402105),
         "Live data comparison did not use compiler bytes");
    const auto checks = cache.work().data_checks;
    need(cache.capture(model, image) == source && cache.work().data_checks == checks && cache.work().data_hits == 1,
         "Unchanged live compiler-data input repeated image verification");
    p = testing::diff_data_view_project(image);
    patch(p, "payload", 0x2100, {});
    renew(p, image);
    model = retained(p);
    const auto unknown = cache.capture(model, image);
    need(cache.patches() == unknown && unknown, "Unknown payload blocked independent data geometry");
    refuses([&] { (void)read_pre_link(image, *unknown, PostLinkLocation::Rva, 0x2100, 16); }, "unknown");
}

void scope_and_memory()
{
    auto small = testing::diff_data_view_image();
    auto image_bytes = std::vector<std::byte>(small.bytes().begin(), small.bytes().end());
    image_bytes.resize(16 * 1024 * 1024);
    const auto image = parse_pe(std::move(image_bytes));
    auto p = testing::diff_data_view_project(image);
    patch(p, "incoming", 0x1002, word(0x402105));
    p.references[0].addend = 1;
    renew(p, image);
    const auto bytes = ed::capture_compiler_proof_bytes(p, image);
    {
        ed::ScopedCompilerProofBytes scope(p, image, bytes);
        need(ed::capture_compiler_proof_bytes(p, image) == bytes, "Bound capture was duplicated");
        bool limited = false;
        try {
            (void)ed::capture_compiler_proof_bytes(p, image, nullptr, 0);
        } catch (const ExportLimitError&) {
            limited = true;
        }
        need(limited, "Shared capture bypassed the caller's admission");
        auto other = p;
        other.id = "other-project";
        const auto extra = ed::capture_compiler_proof_bytes(other, image);
        need(extra != bytes, "Capture scope matched a different model");
        {
            ed::ScopedCompilerProofBytes nested(other, image, extra);
            need(ed::capture_compiler_proof_bytes(p, image) == bytes, "Nested scope lost its parent");
        }
        need(ed::capture_compiler_proof_bytes(p, image) == bytes, "Nested scope was not restored");
    }
    need(ed::ScopedCompilerProofBytes::lookup(p, image) == nullptr, "Capture scope escaped its invocation");
    const auto model = retained(p);
    benchmark::begin_allocations();
    const auto views = ed::ordinary_data_views_with_bytes(model, image, bytes);
    const auto traffic = benchmark::end_allocations();
    std::cout << "Compiler data-proof traffic=" << traffic.requested_bytes
              << "; materializations=" << model.work_stats().legacy_materializations << '\n';
    need(views.size() == 5 && traffic.requested_bytes < 512 * 1024 && model.work_stats().legacy_materializations == 0,
         "Data proof copied an image/model");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)ed::ordinary_data_views_with_bytes(model, image, bytes, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Compiler data proof ignored cancellation");
}

void completed_proofs()
{
    const auto image = testing::diff_data_view_image();
    const auto p = testing::diff_data_view_project(image);
    unsigned checks = 0;
    ed::ScopedSwitchProofTrace trace([&](const auto& phase) {
        if (phase.phase == "ordinary-data-view.image-verified")
            ++checks;
    });
    bool limited = false;
    try {
        (void)ed::capture_ordinary_data_view_proofs(p, image, {}, 1024);
    } catch (const ExportLimitError&) {
        limited = true;
    }
    need(limited, "Data proof ignored lowered admission");
    const auto receipt = ed::capture_ordinary_data_view_proofs(p, image, {}, 1024 * 1024);
    need(checks == 1 && ed::ordinary_data_view_records(receipt, p, image).size() == 5, "Incomplete data receipt");
    const auto other = p;
    refuses([&] { (void)ed::ordinary_data_view_records(receipt, other, image); }, "immutable input");
    const auto other_image = image;
    refuses([&] { ed::ScopedOrdinaryDataViewProofs scope(p, other_image, receipt); }, "immutable input");
    {
        ed::ScopedOrdinaryDataViewProofs scope(p, image, receipt);
        ed::validate_ordinary_data_views(p, &image);
        need(ed::ordinary_data_views(p, &image).size() == 5 && checks == 1, "Complete receipt was not reused");
        need(ed::capture_ordinary_data_view_proofs(p, image, {}, 1024 * 1024) == receipt,
             "Complete receipt was captured twice");
        {
            ed::ScopedDataViewAdmission cap(1);
            ed::validate_ordinary_data_views(p, &image);
        }
        std::set<StableId> dependencies;
        (void)ed::ordinary_data_views(p, &image, nullptr, &dependencies);
        need(!dependencies.empty() && checks == 2, "A receipt replaced dependency capture");
        const auto nested = ed::capture_ordinary_data_view_proofs(other, image, {}, 1024 * 1024);
        {
            ed::ScopedOrdinaryDataViewProofs child(other, image, nested);
            need(ed::ScopedOrdinaryDataViewProofs::lookup(p, image) != nullptr, "Nested proof lost parent");
        }
    }
    need(!ed::ScopedOrdinaryDataViewProofs::lookup(p, image), "Data proof scope leaked");
    const auto prior = ed::ScopedDataViewAdmission::current();
    {
        ed::ScopedDataViewAdmission a(4096);
        {
            ed::ScopedDataViewAdmission b(512 * 1024 * 1024);
            need(ed::ScopedDataViewAdmission::current() == 4096, "Nested admission raised its limit");
        }
    }
    need(ed::ScopedDataViewAdmission::current() == prior, "Data admission leaked");
    ExportOptions options;
    options.staging_bytes = 2 * 1024 * 1024;
    const auto context = ed::make_export_context(p, image, options);
    const auto before = checks;
    (void)ed::prepare_unit_export(p, "owner-module", image, options, nullptr, context);
    (void)ed::prepare_unit_export(p, "caller-module", image, options, nullptr, context);
    need(checks == before, "Unit export repeated complete data verification");
    auto mutable_project = p;
    auto mutable_image = image;
    bool replaced = false;
    NativeTaskControl observer;
    observer.progress = [&](const auto& phase) {
        if (phase.phase == "unit-export-owned") {
            mutable_project = {};
            mutable_image = other_image;
            observer.progress = {};
            replaced = true;
        }
    };
    const auto owned = prepare_unit_export(mutable_project, "owner-module", mutable_image, options, &observer);
    need(replaced && !emit_coff(owned.plan).bytes.empty(), "Unit preparation borrowed inputs after its callback");
}

void package_callback_replacement()
{
    const auto original = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(original);
    patch(p, "payload", 0x2100, word(0x12345678));
    renew(p, original);
    const auto root =
        std::filesystem::temp_directory_path() /
        ("diffzilla-data-export-callback-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    need(std::filesystem::create_directory(root), "Cannot create private callback fixture");
    struct Cleanup {
        std::filesystem::path root;
        ~Cleanup()
        {
            std::error_code e;
            std::filesystem::remove_all(root, e);
        }
    } cleanup{root};
    save_project_new(p, root / "mapping");
    const auto snapshot = load_project_snapshot(root / "mapping");
    ExportOptions options;
    options.staging_bytes = 2 * 1024 * 1024;
    const auto baseline = export_project(snapshot, original, root / "baseline", {}, nullptr, options);
    auto image = std::make_unique<PeImage>(original);
    NativeTaskControl control;
    bool released = false;
    control.progress = [&](const NativeTaskProgress& phase) {
        if (phase.phase == "export-selection" && !released) {
            image.reset();
            released = true;
            control.progress = {};
        }
    };
    const auto captured = export_project(snapshot, *image, root / "captured", {}, &control, options);
    need(released && captured.exported == 2 && !captured.blocked && captured.export_id == baseline.export_id,
         "Package callbacks observed borrowed image state or changed owned output");
    const auto package = diffzilla::diff::load_package(root / "captured");
    const auto packaged = package.input(package.select("owner-module", "owner", true));
    const auto model = ProjectReadView::retain(ProjectRevision(snapshot));
    Listing listing(model, &original);
    diffzilla::diff::ProjectByteCache cache;
    const auto live = diffzilla::diff::project_symbol_input(model, original, listing, "owner", "owner-module", nullptr,
                                                            true, {}, {}, nullptr, nullptr, nullptr, &cache);
    need(live.bytes.size() == 16 && std::equal(live.bytes.begin(), live.bytes.begin() + 4, word(0x12345678).begin()),
         "Live owner used runtime bytes instead of recorded compiler payload");
    const auto comparison = diffzilla::diff::compare(live, packaged);
    need(comparison.complete && comparison.extent_confirmed && comparison.strict_percent == 100,
         "Hash-bound package extent did not match the complete live compiler-data owner");
}

void live_proof_invalidation()
{
    // Use one owned source; generated images are never executed.
    const auto initial = testing::diff_data_view_image();
    auto bytes = std::vector<std::byte>(initial.bytes().begin(), initial.bytes().end());
    testing::put32(bytes, 0x20c, 0x402104);
    const auto image = parse_pe(std::move(bytes));
    auto p = testing::diff_data_view_project(image);
    patch(p, "same", 0x1002, word(0x402104));
    renew(p, image);
    const auto model = retained(p);
    diffzilla::diff::ProjectByteCache cache;
    need(bool(cache.capture(model, image)) && cache.work().data_checks == 1, "Live data proof was not verified");
    benchmark::begin_allocations();
    (void)cache.capture(model, image);
    const auto warm = benchmark::end_allocations();
    need(cache.work().data_checks == 1 && cache.work().data_hits == 1 && warm.requested_bytes == 0,
         "Live data proof was not reused");
    auto changed = p;
    changed.references.push_back({"new-field",
                                  "caller-allocation",
                                  Rva{0x100c},
                                  RelocationKind::Dir32,
                                  {},
                                  0,
                                  std::nullopt,
                                  ReferenceState::Unresolved});
    auto delta = retained(changed);
    ed::ProjectReadAccess::detach_contiguous(delta);
    ed::ProjectReadAccess::family<CsvDocument>(delta) = model.extra_tables();
    refuses([&] { (void)cache.capture(delta, image); }, "incoming destination");
    need(!cache.patches() && cache.work().captures == 1 && cache.work().data_checks == 2,
         "Changed mapping reused a stale proof");
    need(bool(cache.capture(model, image)) && cache.work().data_checks == 3, "Failed live proof poisoned recovery");
    need(model.work_stats().legacy_materializations == 0 && delta.work_stats().legacy_materializations == 0,
         "Live data verification flattened a revision");
}

void bounded_dependencies()
{
    const auto image = testing::diff_data_view_image();
    for (bool module : {false, true}) {
        auto p = testing::diff_data_view_project(image);
        const std::string large(1024 * 1024, 'i');
        if (module) {
            p.modules[0].id = large;
            p.contributions[0].module_id = large;
        } else
            p.references[0].id = large;
        benchmark::begin_allocations();
        bool refused = false;
        try {
            (void)renew(p, image);
        } catch (const ValidationError& error) {
            refused = std::string_view(error.what()).find("identity exceeds field bound") != std::string_view::npos;
        }
        const auto traffic = benchmark::end_allocations();
        need(refused && traffic.requested_bytes < 512 * 1024,
             "Oversized dependency identity was copied before admission");
    }
    auto p = testing::diff_data_view_project(image);
    for (unsigned i = 0; i < 200; ++i)
        p.extra_tables.back().rows.push_back(
            {"support-" + std::to_string(i), "data-note", "owner", "review-source", "1", std::string(4000, 'x')});
    benchmark::begin_allocations();
    const auto descriptor = renew(p, image);
    const auto traffic = benchmark::end_allocations();
    need(traffic.requested_bytes < 256 * 1024, "Dependency hashing copied supporting payload rows");
    p.extra_tables.back().rows.back()[5].back() = 'y';
    need(renew(p, image) != descriptor, "Borrowed supporting metadata was omitted from dependencies");
    std::cout << "Supporting-row proof traffic=" << traffic.requested_bytes << '\n';
}
void reproof()
{
    const auto image = testing::diff_data_view_image();
    auto before = testing::diff_data_view_project(image);
    patch(before, "incoming", 0x1002, word(0x402105));
    before.references[0].addend = 1;
    renew(before, image);
    const auto completed = ed::capture_ordinary_data_view_reproof_before(before, image);
    auto proposal = Json::parse(proof(before)[5]);
    proposal["dependency_digest"] = "";
    const std::vector<ed::SwitchReproofRoot> roots{{"owner", "view-proof", proposal.dump()}};
    auto post = before;
    post.symbols[0].name = "_ReviewedOwner";
    const auto previous = proof(post)[5];
    ed::SwitchProofBudget missing;
    refuses([&] { (void)ed::reprove_ordinary_data_views(before, post, image, *completed, {}, missing); },
            "not selected");
    ed::SwitchProofBudget budget;
    const auto result = ed::reprove_ordinary_data_views(before, post, image, *completed, roots, budget);
    need(result.updates.size() == 1 && result.affected_evidence_ids == std::vector<StableId>{"view-proof"},
         "Compiler root was not rechecked");
    need(proof(post)[5] == previous && before.references[0].observed_target == post.references[0].observed_target,
         "Reproof mutated input facts");
    proof(post)[5] = result.updates[0].detail;
    need(ed::ordinary_data_views(post, &image).size() == 5, "Compiler reproof did not yield a fresh seal");
    auto changed = before;
    changed.references[0].observed_target = Rva{0x2105};
    ed::SwitchProofBudget observations;
    refuses([&] { (void)ed::reprove_ordinary_data_views(before, changed, image, *completed, roots, observations); },
            "source observations");
    changed = before;
    changed.references[0].state = ReferenceState::Rejected;
    ed::SwitchProofBudget decisions;
    refuses([&] { (void)ed::reprove_ordinary_data_views(before, changed, image, *completed, roots, decisions); },
            "reference decision");
    changed = before;
    auto descriptor = Json::parse(changed.extra_tables.back().rows[0][5]);
    descriptor["note"] = "Reviewed changed declaration";
    changed.extra_tables.back().rows[0][5] = descriptor.dump();
    ed::SwitchProofBudget declarations;
    const auto resealed = ed::reprove_ordinary_data_views(before, changed, image, *completed, roots, declarations);
    need(resealed.updates.size() == 1 && resealed.updates[0].detail != previous,
         "Declaration change kept an old compiler seal");
}

void compiler_fixtures(const std::filesystem::path& root)
{
    need(!std::filesystem::exists(root), "Compiler fixtures require a new private directory");
    need(std::filesystem::create_directories(root), "Cannot create compiler fixture directory");
    const auto emit = [&](std::string name, Project p, const PeImage& image, bool reseal) {
        if (reseal)
            renew(p, image);
        const auto directory = root / name;
        need(std::filesystem::create_directory(directory), "Compiler fixture collision");
        save_project_new(p, directory / "project");
        std::ofstream stream(directory / "original.exe", std::ios::binary);
        const auto bytes = image.bytes();
        stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        stream.close();
        need(bool(stream), "Cannot write compiler fixture image");
        const auto source = ed::capture_compiler_proof_bytes(p, image);
        Json capture = {{"schema_version", 3}};
        if (source) {
            capture["post_link_patch_version"] = 1;
            capture["post_link_patch_set_sha256"] = source->sha256();
        }
        std::ofstream info(directory / "capture.json", std::ios::binary);
        info << capture.dump(2) << '\n';
        info.close();
        need(bool(info), "Cannot write compiler fixture capture identity");
    };
    const auto image = testing::diff_data_view_image();
    const auto original = testing::diff_data_view_project(image);
    emit("raw", original, image, false);
    auto p = original;
    patch(p, "equal", 0x1002, word(0x402104));
    emit("equal", p, image, true);
    p = original;
    patch(p, "incoming", 0x1002, word(0x402105));
    p.references[0].addend = 1;
    emit("incoming", p, image, true);
    p = original;
    patch(p, "relative", 0x1007, word(0x2107 - 0x100b));
    p.references[1].addend = 3;
    emit("relative", p, image, true);
    p = original;
    patch(p, "away", 0x1002, word(0x402118));
    p.references[0].target_id = "ordinary";
    emit("away", p, image, true);
    p = original;
    patch(p, "payload", 0x2100, word(0x12345678));
    emit("payload", p, image, true);
    p = original;
    patch(p, "unknown-payload", 0x2100, {});
    emit("unknown-payload", p, image, true);
    p = original;
    patch(p, "unknown-header", 216, {}, true);
    emit("unknown-header", p, image, true);
    p = original;
    patch(p, "unicode", 0x1002, word(0x402104));
    auto& declaration = p.extra_tables.back().rows.front();
    auto metadata = Json::parse(declaration[5]);
    metadata["note"] = Json::parse(R"json({"note":"Caf\u00e9"})json")["note"];
    declaration[5] = metadata.dump();
    emit("unicode", p, image, true);
    const auto bss = testing::diff_data_view_image(true);
    p = testing::diff_data_view_project(bss, true);
    patch(p, "bss", 0x1002, word(0x403004));
    emit("bss", p, bss, true);
    p = original;
    p.required_features["absolute-references"] = 1;
    ProjectSymbol fixed;
    fixed.id = "abs-zero";
    fixed.name = "__except_list";
    fixed.kind = SymbolKind::Data;
    fixed.binding = SymbolBinding::External;
    fixed.absolute_value = 0;
    p.symbols.push_back(fixed);
    p.references.back().target_id = fixed.id;
    p.references.back().observed_target.reset();
    p.references.back().observed_absolute_value = 0x402100;
    patch(p, "fixed", 0x2108, word(0));
    emit("fixed-zero", p, image, true);
    p = original;
    p.required_features["absolute-references"] = 1;
    fixed.id = "fixed-like-address";
    fixed.name = "_Number";
    fixed.absolute_value = 0x402104;
    p.symbols.push_back(fixed);
    p.references[0].target_id = fixed.id;
    p.references[0].observed_target.reset();
    p.references[0].observed_absolute_value = 0x402104;
    patch(p, "fixed-like-address", 0x1002, word(0x402104));
    emit("fixed-address", p, image, true);
}

#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
#error Run compiler data-view allocation injection only in Release.
#endif
std::string fingerprint(const std::vector<ed::OrdinaryDataView>& views)
{
    std::string result;
    for (const auto& v : views)
        result += v.evidence_id + ":" + v.owner_id + ":" + v.view_id + ":" + v.contribution_id + ":" + v.module_id +
                  ":" + std::to_string(v.owner_rva.value) + ":" + std::to_string(v.view_rva.value) + ":" +
                  std::to_string(v.owner_size) + ":" + std::to_string(v.byte_offset) + ":" +
                  (v.extent ? std::to_string(*v.extent) : "unknown") + ":" + v.dependency_digest + ";";
    return result;
}
template <class F> void sweep(const char* label, F operation)
{
    const auto expected = operation();
    benchmark::begin_allocations();
    (void)operation();
    const auto count = benchmark::end_allocations();
    need(count.calls < 5000, "Unexpected compiler data-proof allocation scale");
    std::uint64_t injected_count = 0;
    for (std::uint64_t at = 0; at <= count.calls; ++at) {
        std::optional<std::string> result;
        bool refused = false;
        benchmark::fail_allocation_after(at);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
            refused = true;
        } catch (const ValidationError&) {
            refused = true;
        } catch (...) {
            benchmark::end_allocation_failure();
            throw;
        }
        const bool injected = benchmark::end_allocation_failure();
        injected_count += injected;
        need(refused ? injected : result && *result == expected,
             "Allocation recovery returned a partial compiler data proof");
    }
    need(injected_count == count.calls, "Compiler data proof missed an allocation position");
    std::cout << label << " allocation faults=" << injected_count << '\n';
}
void allocation_failures()
{
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    patch(p, "incoming", 0x1002, word(0x402105));
    p.references[0].addend = 1;
    renew(p, image);
    const auto original = proof(p)[5];
    auto proposal = Json::parse(original);
    proposal["dependency_digest"] = "";
    const auto detail = proposal.dump();
    const auto model = retained(p);
    const auto source = ed::capture_compiler_proof_bytes(model, image);
    sweep("Owned preview", [&] { return ed::prepare_ordinary_data_view_v1(p, image, "owner", detail); });
    sweep("Receipt capture", [&] {
        const auto proof = ed::capture_ordinary_data_view_proofs(p, image, source, 1024 * 1024);
        const auto rows = ed::ordinary_data_view_records(proof, p, image);
        return fingerprint(std::vector<ed::OrdinaryDataView>(rows.begin(), rows.end()));
    });
    sweep("Owned replay", [&] { return fingerprint(ed::ordinary_data_views(p, &image)); });
    sweep("Retained replay", [&] { return fingerprint(ed::ordinary_data_views_with_bytes(model, image, source)); });
    need(proof(p)[5] == original && p.references[0].observed_target == Rva{0x2104},
         "Allocation failure changed source facts");
    need(ed::ScopedCompilerProofBytes::lookup(p, image) == nullptr, "Allocation failure leaked capture scope");
}
#endif
} // namespace
int main(int argc, char** argv)
{
    // --work-dir NEW_DIRECTORY: every case, as before, then the compiler fixtures are written there.
    if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
        try {
            domains_and_observations();
            unknown_and_missing();
            fixed_values();
            reproof();
            bounded_dependencies();
            completed_proofs();
            package_callback_replacement();
            live_proof_invalidation();
            live_compiler_inputs();
            scope_and_memory();
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
            allocation_failures();
#endif
            compiler_fixtures(std::filesystem::path(argv[2]));
            return 0;
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"domains_and_observations", domains_and_observations},
        {"unknown_and_missing", unknown_and_missing},
        {"fixed_values", fixed_values},
        {"reproof", reproof},
        {"bounded_dependencies", bounded_dependencies},
        {"completed_proofs", completed_proofs},
        {"package_callback_replacement", package_callback_replacement},
        {"live_proof_invalidation", live_proof_invalidation},
        {"live_compiler_inputs", live_compiler_inputs},
        {"scope_and_memory", scope_and_memory},
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
        {"allocation_failures", allocation_failures},
#endif
    });
}
