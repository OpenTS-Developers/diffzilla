#include "diff_emission_fixture.hpp"
#include "diff_data_view_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "../src/diff_project.hpp"
#include "../src/diff_project_bytes.hpp"
#include "../src/compiler_proof_bytes.hpp"
#include "diffzilla/diff_package.hpp"
#include "allocation_counter.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw std::runtime_error(text);
}
template <class F> void refuses(F action, std::string_view reason = {})
{
    try {
        action();
    } catch (const ValidationError& error) {
        if (!reason.empty())
            need(std::string_view(error.what()).find(reason) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("Invalid compiler fold was accepted");
}
std::vector<std::byte> word(std::uint32_t value)
{
    std::vector<std::byte> out(4);
    for (unsigned i = 0; i < 4; ++i)
        out[i] = std::byte(value >> (8 * i));
    return out;
}
void patch(Project& p, std::uint32_t rva, std::optional<std::vector<std::byte>> data, std::uint64_t size = 4,
           bool unknown_header = false)
{
    testing::add_post_link_fixture(p);
    auto& table = p.extra_tables.back();
    table.path = "evidence/compiler.csv";
    // Runtime UTF-8 also exercises byte-counted proof framing without relying on
    // the shell's code page when this source is written.
    const auto note = std::string("Compiler bytes ") + "\u2192";
    table.rows = {
        {"stamp", "post-link-patch-v1", p.image.id, "patch-source", "1",
         "{\"version\":1,\"location\":\"rva\",\"offset\":" + std::to_string(rva) + ",\"size\":" + std::to_string(size) +
             ",\"preimage_sha256\":" + (data ? "\"" + sha256(*data) + "\"" : "null") + ",\"note\":\"" + note + "\"}"}};
    if (data) {
        std::string hex;
        for (auto b : *data) {
            auto n = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[n >> 4];
            hex += "0123456789abcdef"[n & 15];
        }
        table.rows.push_back({"preimage", "post-link-preimage-v1", "stamp", "patch-source", "2",
                              "{\"version\":1,\"offset\":0,\"bytes\":\"" + hex + "\"}"});
    }
    if (unknown_header)
        table.rows.push_back(
            {"header", "post-link-patch-v1", p.image.id, "patch-source", "3",
             R"({"version":1,"location":"file","offset":216,"size":4,"preimage_sha256":null,"note":"Unknown header"})"});
}
bool diagnostic(const FoldVerification& v, std::string_view code)
{
    return std::ranges::any_of(v.diagnostics, [&](const auto& item) { return item.code == code; });
}
ProjectReadView saved(const Project& p, const std::filesystem::path& root)
{
    save_project_new(p, root);
    return ProjectReadView::retain(ProjectRevision(load_project_snapshot(root)));
}
void shared_compiler_source(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create shared-source fixture");
    testing::DiffEmissionFixture f(root);
    const auto image = load_pe(f.physical.image_path);
    auto p = load_project(f.root);
    need(detail::compiler_proof_declaration_digest(p).empty() && !detail::capture_compiler_proof_bytes(p, image),
         "Raw project acquired compiler evidence");
    patch(p, 0x1001, word(2));
    const auto digest = detail::compiler_proof_declaration_digest(p);
    const auto model = saved(p, root / "mapped");
    need(digest.size() == 64 && detail::compiler_proof_declaration_digest(model) == digest,
         "Retained/owned declaration identities differ");
    bool observed = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) { observed = true; };
    const auto owned = detail::capture_compiler_proof_bytes(p, image, &control);
    const auto retained = detail::capture_compiler_proof_bytes(model, image, &control);
    need(owned && retained && owned->sha256() == retained->sha256() && !observed,
         "Shared capture changed its source or called a borrowing observer");
    need(read_pre_link(image, *retained, PostLinkLocation::Rva, 0x1001, 4).bytes == word(2),
         "Shared capture lost compiler preimages");
    need(model.work_stats().legacy_materializations == 0, "Shared source flattened its mapping");
    bool limited = false;
    try {
        (void)detail::capture_compiler_proof_bytes(model, image, nullptr, 65536);
    } catch (const ExportLimitError&) {
        limited = true;
    }
    need(limited, "Shared source ignored capture admission");
    auto wrong = p;
    wrong.required_features["post-link-patches"] = 2;
    refuses([&] { (void)detail::compiler_proof_declaration_digest(wrong); }, "feature or schema");
    std::stop_source stop;
    stop.request_stop();
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)detail::capture_compiler_proof_bytes(model, image, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Shared capture ignored cancellation");
}
void compiler_body(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create body fixture");
    testing::DiffEmissionFixture f(root);
    const auto image = load_pe(f.physical.image_path);
    auto p = load_project(f.root);
    const auto raw_digest = p.fold_groups.front().verification_digest;
    need(preview_fold_verification(p, image, "group").compiler_patch_set_sha256.empty(),
         "Raw proof gained a compiler basis");
    patch(p, 0x1001, word(2), 4, true);
    const auto preview = preview_fold_verification(p, image, "group");
    need(preview.valid && !preview.compiler_patch_set_sha256.empty(), "Compiler fold did not replay known code");
    need(preview.dependency_digest != raw_digest, "Old raw proof remains current in compiler-byte domain");
    refuses([&] { verify_fold(p, image, "group", raw_digest); }, "stale");
    refuses([&] { (void)prepare_unit_export(p, "unit-a", image); }, "fold-unverified-group");
    verify_fold(p, image, "group", preview.dependency_digest);
    const auto prepared = prepare_unit_export(p, "unit-a", image);
    need(prepared.plan.fold_sources().size() == 1 && prepared.plan.fold_sources()[0].original_bytes[1] == std::byte{2},
         "Fold export used runtime-patched bytes");
    const auto model = saved(p, root / "compiler-project");
    Listing listing(model, &image);
    d::ProjectByteCache cache;
    const auto raw_input = d::project_symbol_input(model, image, listing, "copy-a", {}, nullptr, true);
    need(raw_input.bytes[1] == std::byte{1} && !raw_input.diagnostics.empty(),
         "Explicit raw emission capture silently used compiler bytes or hid the patch");
    const auto input = d::project_symbol_input(model, image, listing, "copy-a", {}, nullptr, true, {}, {}, nullptr,
                                               nullptr, nullptr, &cache);
    need(input.bytes[1] == std::byte{2} && input.diagnostics.empty(),
         "Live emitted fold did not share the compiler basis");
    (void)d::project_symbol_input(model, image, listing, "copy-a", {}, nullptr, true, {}, {}, nullptr, nullptr, nullptr,
                                  &cache);
    need(cache.work().captures == 1 && model.work_stats().legacy_materializations == 0,
         "Live fold copied its project/preimages");
    need(load_pe(f.physical.image_path).read(Rva{0x1001}, 4) == word(1), "Raw image changed");
    const auto package = root / "compiler-package";
    (void)export_project(load_project_snapshot(root / "compiler-project"), image, package);
    const auto captured = d::load_package(package);
    need(captured.input(captured.select("unit-a", "copy-a", true)).bytes[1] == std::byte{2},
         "Package fold lost restored bytes");
    auto changed = p;
    auto& detail = changed.extra_tables.back().rows.front()[5];
    const auto at = detail.find(sha256(word(2)));
    need(at != detail.npos, "Missing fixture digest");
    detail.replace(at, 64, sha256(word(3)));
    changed.extra_tables.back().rows[1][5] = R"({"version":1,"offset":0,"bytes":"03000000"})";
    need(fold_dependency_digest(changed, "group") != preview.dependency_digest,
         "Changed preimages retained a current fold proof");
    refuses([&] { (void)prepare_unit_export(changed, "unit-a", image); }, "fold-unverified-group");
}
void invalid_and_unknown(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create invalid fixture");
    testing::DiffEmissionFixture f(root);
    const auto image = load_pe(f.physical.image_path);
    const auto base = load_project(f.root);
    auto invalid = base;
    patch(invalid, 0x1005, std::vector<std::byte>{std::byte{0x90}}, 1);
    const auto failed = preview_fold_verification(invalid, image, "group");
    need(!failed.valid && diagnostic(failed, "fold-truncated"), "Compiler fallthrough inherited the raw RET proof");
    invalid.fold_groups[0].verification_digest = failed.dependency_digest; // A forged seal cannot skip replay.
    refuses([&] { (void)prepare_unit_export(invalid, "unit-a", image); });
    auto missing = base;
    patch(missing, 0x1001, {});
    const auto unknown = preview_fold_verification(missing, image, "group");
    need(!unknown.valid && diagnostic(unknown, "fold-compiler-backing"), "Unknown body fabricated code bytes");
    missing.fold_groups[0].verification_digest = unknown.dependency_digest;
    refuses([&] { (void)prepare_unit_export(missing, "unit-a", image); });
}
void reference_arithmetic(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create reference fixture");
    testing::DiffEmissionFixture f(root, true);
    const auto image = load_pe(f.physical.image_path);
    auto p = load_project(f.root);
    p.symbols[1].rva = Rva{0x2010};
    patch(p, 0x1001, word(0x402010));
    need(preview_fold_verification(p, image, "group").valid, "Compiler intent was checked against raw observations");
    auto wrong = p;
    wrong.references[0].observed_target = Rva{0x2010};
    need(diagnostic(preview_fold_verification(wrong, image, "group"), "fold-raw-observation"),
         "Wrong raw observation passed");
    wrong = p;
    wrong.references[0].addend = 4;
    need(diagnostic(preview_fold_verification(wrong, image, "group"), "fold-compiler-arithmetic"),
         "Wrong compiler addend passed");
    wrong = p;
    wrong.references[0].state = ReferenceState::Rejected;
    need(!preview_fold_verification(wrong, image, "group").valid, "Rejected field was silently reopened for a copy");

    auto bytes = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    bytes[0x200] = std::byte{0xe8};
    testing::put32(bytes, 0x201, 0x2000 - 0x1005);
    const auto relative_image = parse_pe(std::move(bytes));
    auto relative = load_project(f.root);
    relative.image.sha256 = relative_image.sha256();
    relative.references[0].kind = RelocationKind::Rel32;
    relative.symbols[1].rva = Rva{0x2010};
    patch(relative, 0x1001, word(0x2010 - 0x1005));
    need(preview_fold_verification(relative, relative_image, "group").valid,
         "REL32 compiler intent lost raw observation independence");

    bytes = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    bytes[0x200] = std::byte{0x64};
    bytes[0x201] = std::byte{0xa1};
    testing::put32(bytes, 0x202, 1);
    bytes[0x206] = std::byte{0xc3};
    const auto segment_image = parse_pe(std::move(bytes));
    auto fixed = load_project(f.root);
    fixed.image.sha256 = segment_image.sha256();
    fixed.required_features["absolute-references"] = 1;
    fixed.contributions[0].size = 7;
    fixed.symbols[0].size = 7;
    fixed.fold_groups[0].size = 7;
    for (auto& m : fixed.fold_members)
        m.size = 7;
    fixed.symbols[1].rva.reset();
    fixed.symbols[1].absolute_value = 0;
    fixed.symbols[1].name = "__except_list";
    for (auto& table : fixed.extra_tables)
        if (table.path.starts_with("evidence/"))
            for (auto& row : table.rows)
                if (row[1] == "fold-correspondence")
                    row[5] = "Reviewed seven-byte fixed-segment source and distinct declarations";
    auto& r = fixed.references[0];
    r.source = Rva{0x1002};
    r.observed_target.reset();
    r.observed_absolute_value = 1;
    patch(fixed, 0x1002, word(0));
    need(preview_fold_verification(fixed, segment_image, "group").valid,
         "Fixed FS:[0] compiler intent lost its raw field observation");
}
void ordinary_data_proofs(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create other-proof fixture");
    const auto image = testing::diff_data_view_image();
    auto p = testing::diff_data_view_project(image);
    patch(p, 0x1010, word(2));
    const auto renew = [&](Project& candidate) {
        for (auto& table : candidate.extra_tables)
            for (auto& row : table.rows)
                if (row[1] == "ordinary-data-view-v1") {
                    auto descriptor = nlohmann::json::parse(row[5]);
                    descriptor["dependency_digest"] = "";
                    row[5] = diffzilla::detail::prepare_ordinary_data_view_v1(candidate, image, row[2], descriptor.dump());
                }
    };
    renew(p);
    const auto model = saved(p, root / "reviewed");
    d::ProjectByteCache cache;
    const auto captured = cache.capture(model, image);
    need(captured && cache.work().data_checks == 1 &&
             read_pre_link(image, *captured, PostLinkLocation::Rva, 0x1010, 4).bytes == word(2),
         "Reviewed ordinary Data did not replay compiler bytes");
    need(cache.capture(model, image) == captured && cache.work().data_hits == 1,
         "Reviewed ordinary Data did not reuse its verified revision");
    (void)prepare_module_export(p, "owner-module", image);
    auto stale = p;
    stale.references.front().addend = 1;
    refuses([&] { (void)prepare_module_export(stale, "owner-module", image); });
    auto same = testing::diff_data_view_project(image);
    patch(same, 0x1010, image.read(Rva{0x1010}, 4));
    renew(same);
    const auto unchanged = saved(same, root / "unchanged");
    need(bool(cache.capture(unchanged, image)), "Unchanged other-proof bytes were refused");
}
void bounded_dependencies_and_diagnostics(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create bounded fixture");
    testing::DiffEmissionFixture f(root);
    const auto image = load_pe(f.physical.image_path);
    auto p = load_project(f.root);
    for (unsigned i = 0; i < 6000; ++i) {
        const auto id = "interior-" + std::to_string(i);
        p.symbols.push_back({id, id, {}, "code", Rva{0x1001}, SymbolBinding::External, SymbolKind::Data, 1});
    }
    const auto invalid = preview_fold_verification(p, image, "group");
    need(!invalid.valid && invalid.diagnostics.size() <= 4096 && diagnostic(invalid, "fold-diagnostic-limit"),
         "Unbounded or silently incomplete fold diagnostics");
    p = load_project(f.root);
    const auto module = std::ranges::find_if(p.modules, [](const auto& item) { return item.id == "unit"; });
    need(module != p.modules.end(), "Missing fold-owner module");
    const auto old_module = module->id;
    const std::string large_module(1024 * 1024, 'm');
    module->id = large_module;
    for (auto& owner : p.contributions)
        if (owner.module_id == old_module)
            owner.module_id = large_module;
    for (auto& unit : p.comparison_units)
        if (unit.module_id == old_module)
            unit.module_id = large_module;
    for (unsigned i = 0; i < 128; ++i) {
        const auto id = "wide-diagnostic-" + std::to_string(i);
        p.symbols.push_back({id, id, {}, "code", Rva{0x1001}, SymbolBinding::External, SymbolKind::Data, 1});
    }
    benchmark::begin_allocations();
    const auto wide = preview_fold_verification(p, image, "group");
    const auto diagnostic_traffic = benchmark::end_allocations();
    need(!wide.valid && wide.diagnostics.size() == 128, "Oversized-ID fixture lost its diagnostics");
    need(diagnostic_traffic.requested_bytes < 32 * 1024 * 1024 &&
             std::ranges::all_of(
                 wide.diagnostics, [](const auto& d) { return d.module_id.empty(); }),
         "Fold diagnostics repeated an oversized module identity");
    std::cout << "Oversized-ID diagnostic traffic=" << diagnostic_traffic.requested_bytes << '\n';
    p = load_project(f.root);
    p.symbols[0].name = std::string(64 * 1024, 'L') + "Entry";
    const auto data =
        std::ranges::find_if(p.sections, [](const auto& section) { return section.start == Rva{0x2000}; });
    need(data != p.sections.end(), "Missing data section");
    p.contributions.push_back({"callers", "unit", data->id, Rva{0x2000}, 512, SectionKind::ReadOnlyData, 4});
    for (unsigned i = 0; i < 128; ++i)
        p.references.push_back({"caller-" + std::to_string(i), "callers", Rva{0x2000 + 4 * i}, RelocationKind::Dir32,
                                "entry", 0, Rva{0x1000}});
    benchmark::begin_allocations();
    const auto digest = fold_dependency_digest(p, "group");
    const auto traffic = benchmark::end_allocations();
    need(digest.size() == 64 && traffic.requested_bytes < 2 * 1024 * 1024,
         "Repeated references copied a large linkage name per use");
    std::cout << "Repeated-name fold traffic=" << traffic.requested_bytes << '\n';
}
void sealed_observers_and_cancellation(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create observer fixture");
    testing::DiffEmissionFixture f(root);
    const auto small = load_pe(f.physical.image_path);
    auto bytes = std::vector<std::byte>(small.bytes().begin(), small.bytes().end());
    bytes.resize(16 * 1024 * 1024);
    auto image = parse_pe(std::move(bytes));
    auto p = load_project(f.root);
    p.image.sha256 = image.sha256();
    patch(p, 0x1001, word(2));
    auto model = saved(p, root / "large");
    const auto probe = model;
    const auto expected = fold_dependency_digest(model, "group");
    bool observed = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) {
        if (observed)
            return;
        observed = true;
        model = {};
        image = load_pe(f.physical.image_path);
        control.progress = {};
    };
    benchmark::begin_allocations();
    const auto result = preview_fold_verification(model, image, "group", &control);
    const auto traffic = benchmark::end_allocations();
    need(observed && result.valid && result.dependency_digest == expected, "Observer replaced proof inputs");
    need(traffic.requested_bytes < 512 * 1024 && probe.work_stats().legacy_materializations == 0,
         "Fold replay cloned an image/project");
    std::cout << "Compiler fold traffic=" << traffic.requested_bytes << '\n';
    auto unstable = load_project(f.root);
    patch(unstable, 0x1001, word(2));
    unstable.fold_groups[0].verification_digest.clear();
    const auto review = preview_fold_verification(unstable, small, "group");
    observed = false;
    control.progress = [&](const NativeTaskProgress&) {
        if (!observed) {
            observed = true;
            unstable.symbols.clear();
        }
    };
    refuses([&] { verify_fold(unstable, small, "group", review.dependency_digest, &control); });
    need(observed && unstable.fold_groups[0].verification_digest.empty(), "Observer caused stale proof adoption");
    auto cancelled = load_project(f.root);
    patch(cancelled, 0x1001, word(2));
    cancelled.fold_groups[0].verification_digest.clear();
    for (auto& m : cancelled.fold_members)
        m.declaration = DeclarationStatus::Reviewed;
    const auto ready = preview_fold_verification(cancelled, small, "group");
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const NativeTaskProgress&) { stop.request_stop(); };
    bool stopped = false;
    try {
        verify_fold(cancelled, small, "group", ready.dependency_digest, &control);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && cancelled.fold_groups[0].verification_digest.empty(), "Cancelled proof was adopted");
    need(std::ranges::all_of(cancelled.fold_members,
                             [](const auto& m) { return m.declaration == DeclarationStatus::Reviewed; }),
         "Cancelled proof upgraded declarations");
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    bool adoption_seen = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "fold-adoption-check") {
            adoption_seen = true;
            stop.request_stop();
        }
    };
    stopped = false;
    try {
        verify_fold(cancelled, small, "group", ready.dependency_digest, &control);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(adoption_seen && stopped && cancelled.fold_groups[0].verification_digest.empty(),
         "Cancellation at the adoption guard sealed a proof");
    need(std::ranges::all_of(cancelled.fold_members,
                             [](const auto& m) { return m.declaration == DeclarationStatus::Reviewed; }),
         "Late cancellation upgraded declarations");
    control.stop_token = {};
    adoption_seen = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "fold-adoption-check") {
            adoption_seen = true;
            cancelled.fold_members[0].name = "_LateEdit";
        }
    };
    refuses([&] { verify_fold(cancelled, small, "group", ready.dependency_digest, &control); }, "stale");
    need(adoption_seen && cancelled.fold_groups[0].verification_digest.empty(),
         "Late observer edit escaped the adoption guard");
}
} // namespace
int main()
{
    try {
        const auto root =
            std::filesystem::temp_directory_path() /
            ("diffzilla-fold-compiler-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create root");
        struct Cleanup {
            std::filesystem::path p;
            ~Cleanup()
            {
                std::error_code e;
                std::filesystem::remove_all(p, e);
            }
        } cleanup{root};
        shared_compiler_source(root / "shared");
        compiler_body(root / "body");
        invalid_and_unknown(root / "invalid");
        reference_arithmetic(root / "references");
        ordinary_data_proofs(root / "other");
        bounded_dependencies_and_diagnostics(root / "bounded");
        sealed_observers_and_cancellation(root / "observer");
        std::cout << "Compiler-byte fold proof tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
