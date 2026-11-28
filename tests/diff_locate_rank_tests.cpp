#include "create_module_fixture.hpp"
#include "diff_image_mode.hpp"
#include "diff_image_store.hpp"
#include "diff_locate.hpp"
#include "json.hpp"
#include "named_index.hpp"
#include "test_case.hpp"
#include <chrono>
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace
{
struct Fixture
{
    diffzilla::test::TempDir temp;
    create_module_testing::Original original{temp.path()};
    std::filesystem::path objects = temp.path() / "objects", root = temp.path() / "project";
    ProjectReadView model;
    PeImage image = parse_pe(original.bytes);
    void open()
    {
        image = parse_pe(original.bytes);
        original.project.image.sha256 = image.sha256();
        save_project_new(original.project, root);
        model = load_project_read_view(root);
    }
    d::ImageModeOptions options()
    {
        d::ImageModeOptions o;
        o.rebuilt_root = objects;
        o.locate = true;
        return o;
    }
    void renamed(bool repeat_old_name = false)
    {
        auto &p = original.project;
        p.symbols.clear();
        p.contributions.clear();
        p.modules = {{"foreign", "Foreign", "foreign.obj", "modules/foreign.toml"}};
        const auto text = p.sections.front().id;
        p.contributions.push_back({"decoy-bytes", "foreign", text, Rva{0x1020}, 6, SectionKind::Code, 1});
        auto pe = parse_pe(original.bytes);
        const auto at = pe.file_offset(Rva{0x1000}, 0x200).value();
        std::fill(original.bytes.begin() + at, original.bytes.begin() + at + 0x200, std::byte{0xcc});
        original.put(0x1000, {0xb8, 1, 0, 0, 0, 0xc3});
        original.put(0x1020, {0xb8, 2, 0, 0, 0, 0xc3});
        p.symbols.push_back(
            {"correct", "OriginalName", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6});
        p.symbols.push_back({"decoy",
                             repeat_old_name ? "OriginalName" : "Renamed",
                             {},
                             "decoy-bytes",
                             Rva{0x1020},
                             SymbolBinding::Local,
                             SymbolKind::Function,
                             6});
        std::filesystem::create_directories(objects);
        testing::PdbDiffFixture::write(
            objects / "renamed.obj",
            create_module_testing::coff({{".text",
                                          create_module_testing::body({0xb8, 1, 0, 0, 0, 0xc3}),
                                          create_module_testing::text_flags,
                                          {}}},
                                        {{"Renamed", 0, 1, 2, 0x20}}));
        open();
    }
};
TEST_CASE(renamed_function_ranks_named_ownerless_above_same_name_decoy)
{
    Fixture f;
    f.renamed();
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &row = report.at("symbols")[0];
    need(row.at("state") == "unpaired" && row.at("symbol_id").is_null(),
         "An external renamed function stole a foreign static");
    const auto &ranked = row.at("locate");
    need(ranked[0].at("candidate_kind") == "named" && ranked[0].at("kind") == "unmapped",
         "A named ownerless candidate changed legacy assignment semantics");
    need(ranked.size() >= 2 && ranked[0].at("symbol_id") == "correct" && ranked[0].at("strict_percent") == 100.0 &&
             ranked[1].at("symbol_id") == "decoy" && ranked[1].at("candidate_kind") == "owned" &&
             ranked[1].at("strict_percent").get<double>() < 100,
         "The code match did not beat the same-name decoy");
}
TEST_CASE(ownerless_candidate_is_ranked_when_owned_static_has_its_old_name)
{
    Fixture f;
    f.renamed(true);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &row = report.at("symbols")[0];
    need(row.at("state") == "unpaired" && row.at("symbol_id").is_null(),
         "Ranking a duplicate original name established a pair");
    const auto &ranked = row.at("locate");
    need(ranked.size() >= 2 && ranked[0].at("symbol_id") == "correct" && ranked[0].at("candidate_kind") == "named" &&
             ranked[0].at("strict_percent") == 100.0 && ranked[1].at("symbol_id") == "decoy" &&
             ranked[1].at("candidate_kind") == "owned" && ranked[1].at("strict_percent").get<double>() < 100,
         "A foreign static with the old name hid the named ownerless code match");
}
TEST_CASE(names_only_120000_seeds)
{
    Fixture f;
    constexpr std::uint32_t count = 120000, text_size = (count * 4 + 511) / 512 * 512;
    auto &bytes = f.original.bytes;
    bytes.resize(0x800 + text_size);
    std::fill(bytes.begin() + 0x200, bytes.end(), std::byte{0xcc});
    testing::put_section(bytes, 0, ".text", 0x1000, text_size, 0x200, text_size, 0x60000020);
    testing::put_section(bytes, 1, ".rdata", (0x1000 + text_size + 4095) / 4096 * 4096, 0x400, 0x200 + text_size, 0x400,
                         0x40000040);
    testing::put_section(bytes, 2, ".data", (0x1000 + text_size + 4095) / 4096 * 4096 + 0x1000, 0x200,
                         0x600 + text_size, 0x200, 0xc0000040);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, (0x1000 + text_size + 0x3000 + 4095) / 4096 * 4096);
    auto &p = f.original.project;
    p = create_project(parse_pe(bytes), "Seeds", "original.exe");
    for (std::uint32_t n = 0; n < count; ++n)
    {
        bytes[0x200 + n * 4] = std::byte{0xc3};
        const auto id = "seed" + std::to_string(n);
        p.symbols.push_back({id, id, {}, {}, Rva{0x1000 + n * 4}, SymbolBinding::External, SymbolKind::Function, 1});
    }
    f.open();
    const auto start = std::chrono::steady_clock::now();
    const d::LocateIndex index(f.model, f.image, {});
    const auto candidates = index.locate(std::array{std::byte{0xc3}});
    const auto ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    std::cout << "seeds=" << count << " candidates=" << index.candidates() << " ms=" << ms << '\n';
    need(index.candidates() >= count && candidates.size() == 3, "Locate lost seeds or results");
    const auto names = detail::shared_named_index(f.model, f.image);
    const auto cached = d::shared_locate_index(names, f.image);
    d::SymbolInput base;
    base.name = "Needle";
    base.storage = d::Storage::Code;
    base.bytes = {std::byte{0xc3}};
    base.size = 1;
    const auto ranked = d::locate_one(*cached, base);
    const auto total_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    std::cout << "named_candidates=" << cached->candidates() << " total_ms=" << total_ms << '\n';
    need(cached->candidates() == count && ranked.size() == 3 && ranked[0].strict_percent == 100.0,
         "Named 120000-seed ranking lost candidates or code scores");
}
TEST_CASE(best_candidate_survives_locate_off_in_store)
{
    Fixture f;
    f.renamed();
    auto options = f.options();
    d::ImageResultStore store(f.root, d::image_store_context(f.model, f.image, options, "ranking"));
    options.input_ready = [&](const auto &input) { store.put(input); };
    const auto first = d::image_mode_report(f.model, f.image, options);
    store.finish(first);
    auto off = f.options();
    off.locate = false;
    d::ImageResultStore next(f.root, d::image_store_context(f.model, f.image, off, "ranking"));
    off.previous_report = next.previous_report();
    need(bool(off.previous_report), "Locate off lost the previous candidate history");
    off.input_ready = [&](const auto &input) { next.put(input); };
    const auto report = d::image_mode_report(f.model, f.image, off);
    next.finish(report);
    const auto previous = Json::parse(first.json), current = Json::parse(report.json);
    need(current.at("symbols")[0].at("locate") == previous.at("symbols")[0].at("locate") &&
             current.at("symbols")[0].at("locate_from_previous") == true,
         "The best previous candidate was not retained");
    const auto loaded = next.load();
    need(loaded && loaded->entries[0].rows[0].at("locate")[0].at("symbol_id") == "correct",
         "The store lost the best named candidate");
}
TEST_CASE(picker_scores_a_page_of_long_functions)
{
    Fixture f;
    f.open();
    std::vector<std::byte> rebuilt(4095, std::byte{0x40});
    rebuilt.back() = std::byte{0xc3};
    std::vector<d::LocateCode> originals;
    for (unsigned n = 0; n < 16; ++n) {
        auto original = rebuilt;
        std::fill_n(original.begin() + n * 100, 512, std::byte{0x41});
        const auto name = "Long" + std::to_string(n);
        originals.push_back({name, name, 0x1000 + n * 16, std::move(original)});
    }
    const d::LocateIndex index(f.model, f.image, originals);
    const auto start = std::chrono::steady_clock::now();
    const auto ranking = index.rank_for_picker(rebuilt);
    const auto page = index.rank_page(ranking, 0, originals.size());
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    std::cout << "16 functions, 4095 instructions each, " << ms.count() << " ms\n";
    need(page.size() == originals.size(), "The picker did not score every long function on the page");
    for (std::size_t n = 0; n < page.size(); ++n)
        need(page[n].symbol == originals[n].symbol && page[n].similarity > 80.0 && page[n].similarity < 100.0,
             "The picker lost address ordering or did not score the changed instructions");
}
TEST_CASE(locate_one_equals_full_run_and_reuses_revision_index)
{
    Fixture f;
    f.renamed();
    const auto names = detail::shared_named_index(f.model, f.image);
    const auto index = d::shared_locate_index(names, f.image);
    need(index == d::shared_locate_index(names, f.image), "One revision built two Locate indexes");
    const auto object = d::load_coff(f.objects / "renamed.obj");
    const auto base = d::read_rebuilt_symbol(object, *d::find_definition(object, "Renamed"));
    d::LocateLimits limits;
    limits.results = 3;
    const auto ranked = d::locate_one(*index, base, limits);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &full = report.at("symbols")[0].at("locate");
    need(ranked.size() == full.size(), "Single-symbol and full-run result counts differ");
    for (std::size_t n = 0; n < ranked.size(); ++n)
    {
        const auto &a = ranked[n];
        const auto &b = full[n];
        need(b.at("symbol_id") == a.symbol && b.at("rva") == a.rva && b.at("size") == a.size &&
                 b.at("similarity") == a.similarity && b.at("candidate_kind") == a.kind && b.at("tied") == a.tied &&
                 b.at("strict_percent") == (a.strict_percent ? Json(*a.strict_percent) : Json(nullptr)),
             "Single-symbol ranking differs from the full run");
    }
    auto ephemeral = std::make_shared<const detail::NamedSymbolIndex>(f.model, f.image.sha256());
    const auto retained = d::shared_locate_index(ephemeral, f.image);
    ephemeral.reset();
    need(d::locate_one(*retained, base, limits)[0].strict_percent == 100.0,
         "An index outliving its named cache lost strict scoring");
    limits.results = 1;
    need(d::locate_one(*index, base, limits).size() == 1, "The caller's result count was ignored");
}

} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
