#include "diffzilla/query.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/export.hpp"
#include "synthetic_pe.hpp"

#include "json.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iostream>
#include <memory>
#include <array>
#include <new>
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
#include "allocation_counter.hpp"
#endif

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#endif

namespace {
using namespace diffzilla;
using Json = nlohmann::json;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

Json memory()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX counters{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)))
        return {{"private_bytes", counters.PrivateUsage}, {"working_set_bytes", counters.WorkingSetSize},
                {"process_peak_working_set_bytes", counters.PeakWorkingSetSize}};
#endif
    return nullptr;
}

template<class F> void measure(std::string_view name, unsigned iterations, F operation)
{
    Json result{{"operation", name}, {"iterations", iterations}, {"memory_before", memory()}};
    std::vector<double> samples;
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
    std::vector<Json> allocations;
#endif
    std::uint64_t observed = 0;
    try {
        for (unsigned i = 0; i < iterations; ++i) {
            const auto started = Clock::now();
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
            benchmark::begin_allocations();
#endif
            observed += operation(i);
            const auto elapsed = std::chrono::duration<double, std::milli>(Clock::now() - started).count();
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
            const auto counts = benchmark::end_allocations();
            allocations.push_back({{"calls", counts.calls}, {"requested_bytes", counts.requested_bytes}});
#endif
            samples.push_back(elapsed);
        }
        result["status"] = "measured";
    } catch (const std::exception& error) {
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        (void)benchmark::end_allocations();
#endif
        result["status"] = "refused_or_failed"; result["error"] = error.what();
    }
    result["samples_ms"] = samples; result["observed"] = observed;
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
    result["allocation_samples"] = allocations;
    result["timing_scope"] = "Instrumented; do not compare wall times with the timing executable";
#endif
    result["memory_after"] = memory();
    if (!samples.empty()) {
        std::ranges::sort(samples);
        const auto quantile = [&](double p) { return samples[static_cast<std::size_t>(std::ceil(p * samples.size())) - 1]; };
        result["median_ms"] = quantile(0.5); result["p95_ms"] = quantile(0.95); result["p99_ms"] = quantile(0.99);
    }
    std::cout << result.dump() << '\n' << std::flush;
}

std::size_t number(const fs::path& input, std::size_t maximum)
{
    const auto text = input.string(); std::size_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0 || value > maximum)
        throw ValidationError("Benchmark argument must be a positive integer within its ceiling");
    return value;
}

struct Options {
    std::size_t references = 10000, symbols = 1000, contributions = 625, modules = 16, bulk = 256;
    unsigned iterations = 9;
    unsigned history_steps = 0;
    std::string focus = "all";
    fs::path work;
};

struct Fixture { PeImage image; Project project; };
std::size_t page_offset(unsigned iteration, std::size_t total)
{
    return total ? (iteration % ((total + 255) / 256)) * 256 : 0;
}

Fixture fixture(const Options& options)
{
    testing::SyntheticPe shape; shape.imports = false;
    auto bytes = shape.build();
    const auto raw_size = static_cast<std::uint32_t>((options.references * 4 + 511) & ~std::size_t{511});
    bytes.resize(0x400 + raw_size);
    testing::put16(bytes, shape.pe + 6, 2);
    testing::put32(bytes, shape.optional + 56, static_cast<std::uint32_t>((0x2000 + raw_size + 4095) & ~std::size_t{4095}));
    // Reuse the generated image's second section, extending its physical backing.
    testing::put32(bytes, shape.section_table + 40 + 8, raw_size);
    testing::put32(bytes, shape.section_table + 40 + 16, raw_size);
    testing::put32(bytes, shape.section_table + 40 + 36, 0xc0000040);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x220, std::byte{0x90});
    bytes[0x21f] = std::byte{0xc3};
    for (std::size_t i = 0; i < options.references; ++i) testing::put32(bytes, 0x400 + i * 4, 0x402000);
    auto image = parse_pe(bytes);
    Project p; p.id = "scaling-project"; p.name = "Generated scaling workload";
    p.image = {"image", "generated.exe", image.sha256(), image.image_base(), image.image_size()};
    p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2000ull + raw_size}};
    for (std::size_t i = 0; i < options.modules; ++i) {
        const auto id = "module-" + std::to_string(i);
        p.modules.push_back({id, id, id + ".obj", "modules/" + id + ".toml"});
    }
    p.contributions.push_back({"code", "module-0", "text", Rva{0x1000}, 32, SectionKind::Code, 1});
    const auto stride = (options.references + options.contributions - 1) / options.contributions;
    for (std::size_t begin = 0, index = 0; begin < options.references; begin += stride, ++index)
        p.contributions.push_back({"data-" + std::to_string(index), "module-" + std::to_string(index % options.modules),
            "data", Rva{static_cast<std::uint32_t>(0x2000 + begin * 4)}, std::min(stride, options.references - begin) * 4,
            SectionKind::Data, 4});
    p.symbols.push_back({"entry", "entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 32});
    for (std::size_t i = 0; i < options.symbols; ++i) {
        const auto at = i % options.references;
        p.symbols.push_back({"symbol-" + std::to_string(i), "GeneratedSymbol_" + std::to_string(i), {},
            "data-" + std::to_string(at / stride), Rva{static_cast<std::uint32_t>(0x2000 + at * 4)}});
        if (options.focus == "addresses" && i) {
            p.symbols.back().contribution_id.clear();
            p.symbols.back().rva = Rva{static_cast<std::uint32_t>(0x10000 + i)};
        }
    }
    for (std::size_t i = 0; i < options.references; ++i)
        p.references.push_back({"reference-" + std::to_string(i), "data-" + std::to_string(i / stride),
            Rva{static_cast<std::uint32_t>(0x2000 + i * 4)}, RelocationKind::Dir32, "symbol-0", 0, Rva{0x2000}});
    validate_structure(p);
    return {std::move(image), std::move(p)};
}

int run(const std::vector<fs::path>& arguments)
{
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
    // Explicit calls prevent new-expression allocation elision. Check all forms
    // before relying on counts; free the probes outside the measured region.
    benchmark::begin_allocations();
    const auto alignment = std::align_val_t{64};
    const std::array<void*, 9> probes{::operator new(0), ::operator new(7), ::operator new[](13),
        ::operator new(64, alignment), ::operator new[](128, alignment),
        ::operator new(11, std::nothrow), ::operator new[](17, std::nothrow),
        ::operator new(256, alignment, std::nothrow), ::operator new[](512, alignment, std::nothrow)};
    const auto verified = benchmark::end_allocations();
    const bool aligned = std::ranges::all_of(std::array{3u, 4u, 7u, 8u}, [&](unsigned i) {
        return reinterpret_cast<std::uintptr_t>(probes[i]) % 64 == 0;
    });
    const bool present = std::ranges::all_of(probes, [](void* pointer) { return pointer != nullptr; });
    ::operator delete(probes[0]); ::operator delete(probes[1], std::size_t{7});
    ::operator delete[](probes[2], std::size_t{13}); ::operator delete(probes[3], alignment);
    ::operator delete[](probes[4], std::size_t{128}, alignment); ::operator delete(probes[5], std::nothrow);
    ::operator delete[](probes[6], std::nothrow); ::operator delete(probes[7], alignment, std::nothrow);
    ::operator delete[](probes[8], alignment, std::nothrow);
    if (!present || !aligned || verified.calls != 9 || verified.requested_bytes != 1008)
        throw ValidationError("Allocation counter self-test failed");
    std::cout << Json{{"allocation_counter_self_test", "passed"}}.dump() << '\n';
#endif
    Options options;
    for (std::size_t i = 0; i < arguments.size(); i += 2) {
        const auto option = arguments[i].string();
        if (option == "--help") {
            std::cout << "Usage: scaling benchmark [--references N] [--symbols N] [--contributions N] [--modules N] [--bulk N] [--iterations N] [--history-steps N] [--work-dir NEW_DIRECTORY] [--focus all|inspection|preview|decisions|addresses]\n";
            return 0;
        }
        if (i + 1 == arguments.size()) throw ValidationError("Missing benchmark option value");
        if (option == "--references") options.references = number(arguments[i + 1], 1000000);
        else if (option == "--symbols") options.symbols = number(arguments[i + 1], 1000000);
        else if (option == "--contributions") options.contributions = number(arguments[i + 1], 1000000);
        else if (option == "--modules") options.modules = number(arguments[i + 1], 10000);
        else if (option == "--bulk") options.bulk = number(arguments[i + 1], 4096);
        else if (option == "--iterations") options.iterations = static_cast<unsigned>(number(arguments[i + 1], 1000));
        else if (option == "--history-steps") options.history_steps = static_cast<unsigned>(number(arguments[i + 1], 1000));
        else if (option == "--work-dir") options.work = arguments[i + 1];
        else if (option == "--focus") options.focus = arguments[i + 1].string();
        else throw ValidationError("Unknown benchmark option");
    }
    if (options.contributions > options.references) throw ValidationError("Contributions must not exceed references");
    if (options.focus != "all" && options.focus != "inspection" && options.focus != "preview"
        && options.focus != "decisions" && options.focus != "addresses")
        throw ValidationError("Unknown benchmark focus");
    if (options.focus != "all" && (!options.work.empty() || options.history_steps))
        throw ValidationError("Focused operations do not accept persistence or retained history");
    if (options.focus == "preview" && (options.references < 2 || options.symbols < 2))
        throw ValidationError("Focused preview requires at least two data symbols and reference fields");
    if (options.history_steps && options.work.empty()) throw ValidationError("History measurement requires --work-dir");
    if (!options.work.empty() && !fs::create_directory(options.work)) throw ValidationError("Benchmark requires a new work directory with an existing parent");
    auto input = fixture(options); auto& p = input.project;
    std::cout << Json{{"workload", "generated-v2"}, {"references", p.references.size()}, {"symbols", p.symbols.size()},
        {"contributions", p.contributions.size()}, {"modules", p.modules.size()}, {"model_bytes", project_model_bytes(p)},
        {"image_bytes", input.image.bytes().size()}, {"iterations", options.iterations},
        {"focus", options.focus},
        {"page_strategy", "Cycle valid pages for unfiltered symbols/references; filtered queries start at zero"},
        {"memory_note", "Process peak is cumulative; memory snapshots are not allocation counts"},
        {"quantile_note", "Nearest rank; small sample counts do not establish tail guarantees"}}.dump() << '\n';
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
    std::cout << Json{{"allocation_scope", "Successful C++ allocation requests on the measured thread in the executable/static libraries; excludes malloc and DLL internals; requested bytes are traffic, not live memory"}}.dump() << '\n';
#endif
    if (options.focus == "decisions") {
        ReferenceFilter filter;
        const auto count = std::min(options.bulk, p.references.size());
        std::vector<std::size_t> positions;
        for (std::size_t i = 0; i < count; ++i) {
            const auto position = count == 1 ? p.references.size() - 1 : i * (p.references.size() - 1) / (count - 1);
            positions.push_back(position); filter.ids.push_back(p.references[position].id);
        }
        std::cout << Json{{"bulk_selected", count}, {"selection", "Evenly spaced unique IDs including the last reference; singleton selects last"}}.dump() << '\n';
        measure("bulk_decide_explicit", options.iterations, [&](unsigned i) {
            const auto state = i % 2 ? ReferenceState::Accepted : ReferenceState::Rejected;
            const auto changed = decide_references(p, filter, state);
            if (changed != count) throw ValidationError("Explicit decision changed an unexpected number of references");
            for (const auto position : positions) if (p.references[position].state != state)
                throw ValidationError("Explicit decision missed a selected reference");
            return changed;
        });
        for (std::size_t i = 0, selected = 0; i < p.references.size(); ++i) {
            const bool match = selected < positions.size() && positions[selected] == i;
            if (match) ++selected;
            else if (p.references[i].state != ReferenceState::Accepted)
                throw ValidationError("Explicit decision changed an unselected reference");
        }
        return 0;
    }
    measure("listing_construct", options.iterations, [&](unsigned) { Listing view(p, &input.image); return view.stats().decode_calls; });
    if (options.focus == "addresses") {
        Listing listing(p, &input.image);
        measure("symbols_exact_address", options.iterations, [&](unsigned) {
            const auto ids = listing.symbol_ids_at(Rva{0x2000});
            if (ids.size() != 1 || ids.front() != "symbol-0") throw ValidationError("Exact-address workload changed its single match");
            return ids.size();
        });
        std::cout << Json{{"symbol_address_records_examined", listing.stats().symbol_address_records_examined},
            {"address_work_scope", "Address comparisons and matching/terminating records; excludes identity string bytes"}}.dump() << '\n';
        return 0;
    }
    const auto summary_storage = [](const Listing& listing) {
        std::cout << Json{{"reference_summary_bytes", listing.stats().reference_summary_bytes},
            {"reference_summary_scope", "Revision-owned numeric array capacities; excludes allocator overhead and other indexes"}}.dump() << '\n';
    };
    const auto preview = [](const Listing& listing) {
        const auto result = preview_reference_rebind(listing, "reference-0", "symbol-1");
        if (result.reference.addend != -4 || result.intended != Rva{0x2000} || result.anchor != Rva{0x2004})
            throw ValidationError("Generated preview did not preserve its intended destination");
        return result.intended.value;
    };
    if (options.focus != "all") {
        Listing listing(p, &input.image); summary_storage(listing);
        if (options.focus == "inspection")
            measure("symbol_inspect_dense_incoming", options.iterations,
                [&](unsigned) { return inspect_project_symbol(p, listing, "symbol-0").bound_references; });
        else measure("reference_rebind_preview_indexed", options.iterations, [&](unsigned) { return preview(listing); });
        return 0;
    }
    measure("queries_construct", options.iterations, [&](unsigned) { ProjectQueries queries(p, &input.image); return std::uint64_t{1}; });
    measure("symbols_first_page_fresh_queries", options.iterations, [&](unsigned) {
        ProjectQueries queries(p, &input.image); return queries.symbols({}, {0, 256}).total;
    });
    ProjectQueries queries(p, &input.image);
    for (const auto& needle : {"", "Generated", "missing"}) {
        SymbolQuery query; query.name = needle;
        measure(std::string("symbols_page_warm_") + (*needle ? needle : "all"), options.iterations,
            [&](unsigned i) {
                const auto page = queries.symbols(query, {*needle ? 0 : page_offset(i, p.symbols.size()), 256});
                if (page.entries.size() > 256 || (std::string_view(needle) != "missing" && page.entries.empty()))
                    throw ValidationError("Symbol paging benchmark requires a nonempty bounded page");
                return page.total;
            });
    }
    Listing listing(p, &input.image);
    summary_storage(listing);
    ReferenceQuery relation; relation.mode = ReferenceQueryMode::TargetIdentity; relation.id = "symbol-0";
    measure("reference_query_prepare", options.iterations, [&](unsigned) { return listing.query_references(relation).total(); });
    const auto handle = listing.query_references(relation);
    measure("reference_page_warm", options.iterations, [&](unsigned i) {
        const auto page = listing.reference_page(handle, page_offset(i, handle.total()), 256);
        if (page.entries.empty() || page.entries.size() > 256) throw ValidationError("Reference paging benchmark requires a nonempty bounded page");
        return page.entries.size();
    });
    measure("symbol_inspect_dense_incoming", options.iterations, [&](unsigned) { return inspect_project_symbol(p, listing, "symbol-0").bound_references; });
    if (options.references >= 2 && options.symbols >= 2)
        measure("reference_rebind_preview_indexed", options.iterations, [&](unsigned) { return preview(listing); });
    measure("listing_code_first_page_fresh_listing", options.iterations, [&](unsigned) {
        Listing view(p, &input.image); return view.page(Rva{0x1000}, 16).rows.size();
    });
    (void)listing.page(Rva{0x1000}, 16);
    measure("listing_code_page_warm", options.iterations, [&](unsigned) { return listing.page(Rva{0x1000}, 16).rows.size(); });
    measure("function_discovery", options.iterations, [&](unsigned) { return listing.discover_function(Rva{0x1000}).analyzed_bytes; });
    ReferenceFilter filter;
    const auto selected = std::min(options.bulk, options.references);
    for (std::size_t i = 0; i < selected; ++i) filter.ids.push_back("reference-" + std::to_string(selected == 1 ? 0 : i * (options.references - 1) / (selected - 1)));
    std::cout << Json{{"bulk_selected", selected}, {"selection", "evenly spaced across the reference vector"}}.dump() << '\n';
    measure("bulk_decide", options.iterations, [&](unsigned i) {
        return decide_references(p, filter, i % 2 ? ReferenceState::Accepted : ReferenceState::Rejected);
    });
    for (auto& reference : p.references) reference.state = ReferenceState::Accepted;
    if (!options.work.empty()) {
        { std::ofstream file(options.work / "generated.exe", std::ios::binary);
          file.write(reinterpret_cast<const char*>(input.image.bytes().data()), static_cast<std::streamsize>(input.image.bytes().size()));
          if (!file) throw ValidationError("Cannot write inert benchmark image"); }
        measure("project_save_new", 1, [&](unsigned) { save_project_new(p, options.work / "project"); return std::uint64_t{1}; });
        if (fs::is_regular_file(options.work / "project" / "project.toml")) {
            measure("project_load", options.iterations, [&](unsigned) { return load_project_snapshot(options.work / "project").project().references.size(); });
            const auto snapshot = load_project_snapshot(options.work / "project"); ProjectEditor editor(snapshot);
            measure("edit_one_symbol", options.iterations, [&](unsigned i) {
                return editor.apply("Rename benchmark symbol", [&](Project& draft) { draft.symbols[1].name = "Renamed_" + std::to_string(i); }) ? 1u : 0u;
            });
            measure("undo", options.iterations, [&](unsigned) { return editor.undo() ? 1u : 0u; });
            measure("redo", options.iterations, [&](unsigned) { return editor.redo() ? 1u : 0u; });
            measure("prepare_save", options.iterations, [&](unsigned) { return editor.prepare_save("Benchmark save preview").files().size(); });
            std::cout << Json{{"history_bytes", editor.history_bytes()}}.dump() << '\n';
            if (options.history_steps) {
                ProjectEditor retained(snapshot);
                unsigned completed = 0;
                for (const auto end : {1u, 16u, options.history_steps}) {
                    const auto target = std::min(end, options.history_steps);
                    if (target <= completed) continue;
                    measure("history_insert_to_" + std::to_string(target), target - completed, [&](unsigned i) {
                        return retained.apply("Insert benchmark symbol", [&](Project& draft) {
                            auto symbol = draft.symbols[1];
                            symbol.id = "history-symbol-" + std::to_string(completed + i);
                            symbol.name = symbol.id;
                            draft.symbols.push_back(std::move(symbol));
                        }) ? 1u : 0u;
                    });
                    completed = target;
                    if (retained.draft().symbols.size() != p.symbols.size() + completed)
                        throw ValidationError("History insertion benchmark did not retain every edit");
                    std::cout << Json{{"retained_insertions", completed}, {"history_bytes", retained.history_bytes()},
                        {"memory", memory()}}.dump() << '\n' << std::flush;
                }
                measure("history_undo_all", completed, [&](unsigned) { return retained.undo() ? 1u : 0u; });
                if (retained.draft().symbols.size() != p.symbols.size()) throw ValidationError("History undo lost the base state");
                measure("history_redo_all", completed, [&](unsigned) { return retained.redo() ? 1u : 0u; });
                if (retained.draft().symbols.size() != p.symbols.size() + completed) throw ValidationError("History redo lost edits");
            }
            measure("check_project", 1, [&](unsigned) { return check_project(snapshot.project(), {}, &input.image).size(); });
            measure("export_project", 1, [&](unsigned) { return export_project(snapshot, input.image, options.work / "export").exported; });
        }
    }
    return 0;
}
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    try { return run({argv + 1, argv + argc}); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
