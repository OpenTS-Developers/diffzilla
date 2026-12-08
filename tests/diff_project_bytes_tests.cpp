#include "diff_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/diff_literals.hpp"
#include "../src/diff_project.hpp"
#include "../src/diff_project_bytes.hpp"
#include "../src/revision_editor.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
void need(bool ok, const char* message)
{
    if (!ok)
        throw std::runtime_error(message);
}
template <class F> void refuses(F f, std::string_view text = {})
{
    try {
        f();
    } catch (const ValidationError& e) {
        if (!text.empty())
            need(std::string_view(e.what()).find(text) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Invalid compiler-byte input was accepted");
}
std::vector<std::byte> word(std::uint32_t value)
{
    std::vector<std::byte> b(4);
    for (unsigned i = 0; i < 4; ++i)
        b[i] = std::byte(value >> (8 * i));
    return b;
}
void patch(Project& p, std::uint32_t rva, std::optional<std::vector<std::byte>> bytes, std::uint64_t size = 4)
{
    testing::add_post_link_fixture(p);
    auto& table = p.extra_tables.back();
    table.path = "evidence/post-link.csv";
    table.rows = {{"stamp", "post-link-patch-v1", p.image.id, "patch-source", "1",
                   "{\"version\":1,\"location\":\"rva\",\"offset\":" + std::to_string(rva) +
                       ",\"size\":" + std::to_string(size) + ",\"preimage_sha256\":" +
                       (bytes ? "\"" + sha256(*bytes) + "\"" : "null") + ",\"note\":\"Reviewed compiler bytes\"}"}};
    if (bytes) {
        std::string hex;
        for (auto v : *bytes) {
            const auto n = std::to_integer<unsigned>(v);
            hex += "0123456789abcdef"[n >> 4];
            hex += "0123456789abcdef"[n & 15];
        }
        table.rows.push_back({"data", "post-link-preimage-v1", "stamp", "patch-source", "2",
                              "{\"version\":1,\"offset\":0,\"bytes\":\"" + hex + "\"}"});
    }
}
ProjectSnapshot saved(Project p, const std::filesystem::path& root)
{
    save_project_new(p, root);
    return load_project_snapshot(root);
}
d::SymbolInput input(const ProjectReadView& m, const PeImage& image, Listing& listing, d::ProjectByteCache& cache,
                     std::string_view id = "entry")
{
    return d::project_symbol_input(m, image, listing, id, {}, nullptr, true, {}, {}, nullptr, nullptr, nullptr, &cache);
}
bool diagnostic(const d::SymbolInput& in, std::string_view text)
{
    return std::ranges::any_of(in.diagnostics, [&](const auto& s) { return s.find(text) != s.npos; });
}
void basic(const std::filesystem::path& root)
{
    std::filesystem::create_directory(root);
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto p = f.project;
    testing::add_post_link_fixture(p);
    const auto snapshot = saved(p, root / "patched");
    detail::RevisionEditor editor(snapshot);
    auto model = editor.draft();
    Listing listing(model, &image);
    d::ProjectByteCache cache;
    const auto compiler = input(model, image, listing, cache);
    need(compiler.bytes[1] == std::byte{2} && compiler.diagnostics.empty(),
         "Basic compiler capture did not restore known bytes");
    const auto raw = d::project_symbol_input(model, image, listing, "entry");
    need(raw.bytes[1] == std::byte{1} && diagnostic(raw, "raw executable bytes"),
         "Raw comparison changed its byte basis");
    benchmark::begin_allocations();
    const auto hit = cache.capture(model, image);
    const auto allocation = benchmark::end_allocations();
    need(hit && allocation.calls == 0 && cache.work().captures == 1, "Cache hit copied or reparsed compiler inputs");
    SymbolPatch rename;
    rename.name = "Renamed";
    const std::vector<Operation> operations{SymbolOperation{"entry", EditMode::Update, rename}};
    need(editor.apply(operations, "Rename").changed, "Sparse rename failed");
    model = editor.draft();
    listing.reset(model, &image);
    const auto renamed = input(model, image, listing, cache);
    need(renamed.name == "Renamed" && renamed.bytes == compiler.bytes && cache.work().captures == 1,
         "Mapping edit invalidated byte-only cache");
    need(editor.work().materializations == 0, "Byte capture materialized a retained mapping");
    need(editor.update_diff_configuration(
             "Preferences", parse_diff_configuration({{"diff.toml", "schema_version=1\n[criteria]\nname=false\n"}})),
         "Settings edit failed");
    model = editor.draft();
    listing.reset(model, &image);
    (void)input(model, image, listing, cache);
    need(cache.work().captures == 1, "Settings-only header change reparsed preimages");
    editor.apply("Change reviewed bytes", [](Project& q) {
        auto& value = testing::patch_row(q, "stamp")[5];
        const auto old = sha256(word(2));
        const auto at = value.find(old);
        need(at != value.npos, "Missing old digest");
        value.replace(at, old.size(), sha256(word(3)));
        testing::patch_row(q, "preimage-low")[5] = R"({"version":1,"offset":0,"bytes":"0300"})";
    });
    model = editor.draft();
    listing.reset(model, &image);
    const auto updated = input(model, image, listing, cache);
    need(updated.bytes[1] == std::byte{3} && cache.work().captures == 2,
         "Changed byte evidence reused a stale capture");
    need(editor.undo(), "Byte-evidence undo failed");
    model = editor.draft();
    listing.reset(model, &image);
    need(input(model, image, listing, cache).bytes[1] == std::byte{2}, "Undo left stale compiler bytes");
    d::ProjectByteCache small(1024);
    refuses([&] { (void)small.capture(model, image); }, "admission");
    need(!small.patches(), "Failed cache admission exposed bytes");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        (void)cache.capture(model, image, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !cache.patches(), "Cancelled capture exposed stale identity");
    (void)cache.capture(model, image);
    auto other = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    other[0x201] = std::byte{7};
    const auto different = parse_pe(std::move(other));
    refuses([&] { (void)cache.capture(model, different); }, "verified original");
    need(!cache.patches(), "Wrong image retained an exposed identity");
}
void references(const std::filesystem::path& root)
{
    std::filesystem::create_directory(root);
    testing::DiffFixture f(root, true);
    const auto image = load_pe(f.image_path);
    auto p = f.project;
    p.symbols[1].rva = Rva{0x2010};
    patch(p, 0x1001, word(0x402010));
    detail::RevisionEditor editor(saved(p, root / "patched"));
    auto m = editor.draft();
    Listing listing(m, &image);
    d::ProjectByteCache cache;
    need(input(m, image, listing, cache).diagnostics.empty(), "Compiler intent was compared against raw observations");
    auto r = m.references().front();
    r.observed_target = Rva{0x2010};
    editor.replace_references("Wrong raw observation", {r});
    m = editor.draft();
    listing.reset(m, &image);
    need(diagnostic(input(m, image, listing, cache), "Raw reference observation"),
         "Stale raw observation was laundered");
    r.observed_target = Rva{0x2000};
    r.addend = 4;
    editor.replace_references("Wrong compiler intent", {r});
    m = editor.draft();
    listing.reset(m, &image);
    need(diagnostic(input(m, image, listing, cache), "intent disagrees with compiler"),
         "Wrong compiler intent was accepted");
    r.state = ReferenceState::Rejected;
    r.target_id.clear();
    r.addend = 0;
    editor.replace_references("Numeric field", {r});
    m = editor.draft();
    listing.reset(m, &image);
    const auto numeric = input(m, image, listing, cache);
    need(numeric.diagnostics.empty() && numeric.references.front().state == d::ReferenceState::Rejected,
         "Rejected numeric field was reopened");
    need(cache.work().captures == 1, "Reference-only edits recopied byte evidence");
}
void unknown_and_bss(const std::filesystem::path& root)
{
    std::filesystem::create_directory(root);
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    auto p = f.project;
    patch(p, 0x1001, {});
    auto m = ProjectReadView::retain(ProjectRevision(saved(p, root / "unknown")));
    Listing listing(m, &image);
    d::ProjectByteCache cache;
    d::ProjectSymbolBounds bounds;
    refuses(
        [&] {
            (void)d::project_symbol_input(m, image, listing, "entry", {}, nullptr, true, {}, {}, &bounds, nullptr,
                                          nullptr, &cache);
        },
        "unknown");
    need(bounds.available && bounds.size == 6, "Unknown payload lost incomplete coverage bounds");
    p = f.project;
    const auto section = std::ranges::find_if(p.sections, [](const auto& s) { return s.start == Rva{0x3000}; });
    need(section != p.sections.end(), "Missing data section");
    p.contributions.push_back({"bss", "unit", section->id, Rva{0x3000}, 4, SectionKind::Bss, 1});
    p.symbols.push_back(
        {"reserved", "_Reserved", {}, "bss", Rva{0x3000}, SymbolBinding::External, SymbolKind::Data, 4});
    auto zero = p;
    patch(zero, 0x3000, word(0));
    m = ProjectReadView::retain(ProjectRevision(saved(zero, root / "zero")));
    listing.reset(m, &image);
    const auto reserved = input(m, image, listing, cache, "reserved");
    need(reserved.bytes.empty() && reserved.size == 4, "BSS compiler backing was not checked as reserved geometry");
    patch(p, 0x3000, word(1));
    m = ProjectReadView::retain(ProjectRevision(saved(p, root / "nonzero")));
    listing.reset(m, &image);
    refuses([&] { (void)input(m, image, listing, cache, "reserved"); }, "nonzero");
}
void literal(const std::filesystem::path& root)
{
    std::filesystem::create_directory(root);
    testing::DiffFixture f(root, true);
    const auto original = load_pe(f.image_path);
    auto raw = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    const std::vector<std::byte> before{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
                                        std::byte{0}, std::byte{0}, std::byte{4}, std::byte{0x40}};
    const std::vector<std::byte> after{std::byte{0}, std::byte{0}, std::byte{0},    std::byte{0},
                                       std::byte{0}, std::byte{0}, std::byte{0xf4}, std::byte{0x3f}};
    std::copy(before.begin(), before.end(), raw.begin() + 0x400);
    const auto image = parse_pe(std::move(raw));
    auto p = f.project;
    p.image.sha256 = image.sha256();
    const auto name = d::real_literal_name(after, d::RealNameFormat::Extended);
    need(name.has_value(), "Literal fixture name unavailable");
    p.symbols[1].name = *name;
    patch(p, 0x2000, after, 8);
    auto m = ProjectReadView::retain(ProjectRevision(saved(p, root / "known")));
    Listing listing(m, &image);
    d::ProjectByteCache cache;
    const auto known = input(m, image, listing, cache);
    need(known.references.front().target_value_hash == sha256(after), "Literal value evidence came from raw bytes");
    auto unknown = f.project;
    unknown.image.sha256 = image.sha256();
    unknown.symbols[1].name = *name;
    patch(unknown, 0x2000, {}, 8);
    m = ProjectReadView::retain(ProjectRevision(saved(unknown, root / "unknown")));
    listing.reset(m, &image);
    const auto missing = input(m, image, listing, cache);
    need(!missing.references.front().target_value_hash && diagnostic(missing, "no known value from the compiler"),
         "Unknown literal preimage gained raw value evidence");
}
void proof_basis(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create proof fixture");
    testing::DiffEmissionFixture f(root);
    const auto image = load_pe(f.physical.image_path);
    d::ProjectByteCache cache;
    const auto reviewed = [&](std::optional<std::vector<std::byte>> bytes, std::string_view name) {
        auto p = load_project(f.root);
        patch(p, 0x1001, std::move(bytes));
        const auto preview = preview_fold_verification(p, image, "group");
        need(preview.valid, "Synthetic fold lost its compiler proof");
        verify_fold(p, image, "group", preview.dependency_digest);
        return ProjectReadView::retain(ProjectRevision(saved(p, root / name)));
    };
    const auto same = reviewed(word(1), "same");
    need(bool(cache.capture(same, image)), "Unchanged compiler bytes blocked a valid raw proof");
    const auto changed = reviewed(word(2), "changed");
    need(bool(cache.capture(changed, image)), "Verified compiler fold was refused");
    Listing listing(changed, &image);
    const auto emitted = d::project_symbol_input(changed, image, listing, "copy-a", {}, nullptr, true, {}, {}, nullptr, nullptr, nullptr, &cache);
    need(emitted.bytes[1] == std::byte{2} && emitted.diagnostics.empty(), "Emitted compiler fold used raw bytes");
    auto missing = load_project(f.root);patch(missing, 0x1001, {});
    const auto preview = preview_fold_verification(missing, image, "group");
    need(!preview.valid, "Unknown compiler fold gained a proof");
    missing.fold_groups[0].verification_digest = preview.dependency_digest;
    const auto unknown = ProjectReadView::retain(ProjectRevision(saved(missing, root / "unknown")));
    Listing unavailable(unknown, &image);
    refuses([&] { (void)d::project_symbol_input(unknown, image, unavailable, "copy-a", {}, nullptr, true, {}, {}, nullptr, nullptr, nullptr, &cache); }, "current source verification record");
    need(bool(cache.capture(same, image)), "Failed fold replay prevented a later capture");
}
void no_image_clone(const std::filesystem::path& root)
{
    std::filesystem::create_directory(root);
    testing::DiffFixture f(root);
    const auto original = load_pe(f.image_path);
    auto bytes = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    bytes.resize(16 * 1024 * 1024, std::byte{0});
    const auto image = parse_pe(std::move(bytes));
    auto p = f.project;
    p.image.sha256 = image.sha256();
    testing::add_post_link_fixture(p);
    const auto m = ProjectReadView::retain(ProjectRevision(saved(p, root / "large")));
    d::ProjectByteCache cache;
    benchmark::begin_allocations();
    const auto captured = cache.capture(m, image);
    const auto traffic = benchmark::end_allocations();
    need(captured && traffic.requested_bytes < 128 * 1024, "Small compiler capture copied a whole PE or mapping");
    std::cout << "Small cache capture traffic=" << traffic.requested_bytes << '\n';
}
} // namespace
int main()
{
    try {
        const auto root =
            std::filesystem::temp_directory_path() /
            ("diffzilla-project-bytes-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create test root");
        struct Cleanup {
            std::filesystem::path p;
            ~Cleanup()
            {
                std::error_code e;
                std::filesystem::remove_all(p, e);
            }
        } cleanup{root};
        basic(root / "basic");
        references(root / "refs");
        unknown_and_bss(root / "backing");
        literal(root / "literal");
        proof_basis(root / "proof");
        no_image_clone(root / "traffic");
        std::cout << "Live compiler byte capture and cache tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
