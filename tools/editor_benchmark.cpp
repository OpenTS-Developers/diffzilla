#include "diffzilla/edit.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/changes.hpp"
#include "revision_editor.hpp"
#include "json.hpp"
#include <array>
#include <chrono>
#include <filesystem>
#include <map>
#include <iostream>
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
#include "allocation_counter.hpp"
#endif
namespace {
using namespace diffzilla;
using Clock = std::chrono::steady_clock;
using Json = nlohmann::json;
constexpr std::array<std::string_view, 5> phases{"editor-copy", "editor-callback", "editor-validation", "editor-proof-invalidation", "editor-difference"};
template<class F> void measure(std::string_view name, unsigned count, F operation) {
    for (unsigned i=0; i<count; ++i) {
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        benchmark::begin_allocations();
#endif
        const auto start=Clock::now();
        const auto observed=operation(i);
        const auto ms=std::chrono::duration<double,std::milli>(Clock::now()-start).count();
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        const auto allocations=benchmark::end_allocations();
#endif
        Json row{{"operation",name},{"iteration",i},{"ms",ms},{"observed",observed}};
#ifdef DIFFZILLA_COUNT_ALLOCATIONS
        row["allocation_calls"]=allocations.calls; row["requested_bytes"]=allocations.requested_bytes;
        row["instrumented"]=true;
#endif
        std::cout << row.dump() << '\n' << std::flush;
    }
}
// Save of a table-backed draft after one typed rename and after its Undo. The
// project is copied to a new work directory first; the input is never written.
int run_revision_save(const std::filesystem::path& path, const std::filesystem::path& work) {
    if (!std::filesystem::create_directory(work)) throw ValidationError("Save benchmark requires a new work directory");
    std::filesystem::copy(path, work / "project", std::filesystem::copy_options::recursive);
    auto snapshot = load_project_snapshot(work / "project");
    const auto& p = snapshot.project();
    if (p.symbols.size() < 2) throw ValidationError("Benchmark requires at least two symbols");
    std::cout << Json{{"focus", "revision_save"}, {"references", p.references.size()}, {"symbols", p.symbols.size()}}.dump() << '\n';
    detail::RevisionEditor editor(std::move(snapshot));
    // A symbol that native switch storage depends on cannot be renamed without
    // refreshing that storage; take the first one the editor accepts.
    std::string symbol;
    for (std::size_t i = 1; i < p.symbols.size() && symbol.empty(); ++i) {
        SymbolPatch patch; patch.name = p.symbols[i].name + " probe";
        const std::array<Operation, 1> probe{SymbolOperation{p.symbols[i].id, EditMode::Update, patch}};
        try { (void)editor.apply(probe, "Probe rename"); } catch (const ValidationError&) { continue; }
        (void)editor.undo();
        symbol = p.symbols[i].id;
    }
    if (symbol.empty()) throw ValidationError("Benchmark found no renamable symbol");
    const auto save = [&](std::string_view label) {
        std::optional<ProjectChanges> changes;
        // The unit cache keys an unsaved draft by this digest (GUI match-score refreshes).
        measure(std::string(label) + "_draft_digest", 1, [&](unsigned) { return detail::draft_content_digest(editor.base(), editor.draft()).size(); });
        measure(std::string(label) + "_prepare_save", 1, [&](unsigned) { changes = editor.prepare_save("Benchmark save"); return changes->files().size(); });
        std::optional<ProjectCommit> commit;
        measure(std::string(label) + "_commit", 1, [&](unsigned) { commit.emplace(commit_project_changes(editor.base(), *changes)); return changes->files().size(); });
        measure(std::string(label) + "_mark_saved", 1, [&](unsigned) { editor.mark_saved(std::move(commit->snapshot)); return std::uint64_t{1}; });
    };
    for (unsigned iteration = 0; iteration < 3; ++iteration) {
        SymbolPatch patch; patch.name = "Save benchmark " + std::to_string(iteration);
        const std::array<Operation, 1> operations{SymbolOperation{symbol, EditMode::Update, patch}};
        measure("rename", 1, [&](unsigned) { return editor.apply(operations, "Rename benchmark symbol").changed; });
        save("rename");
        measure("undo", 1, [&](unsigned) { return editor.undo(); });
        save("undo");
    }
    return 0;
}
// Splits a middle allocation, merges it back and undoes both through the
// table-backed editor, timing each editor phase. The project is only read.
int run_revision_structure(const std::filesystem::path& path) {
    auto snapshot = load_project_snapshot(path);
    const auto& p = snapshot.project();
    detail::RevisionEditor editor(snapshot);
    editor.prepare_base_tables();
    std::cout << Json{{"focus", "revision_structure"}, {"references", p.references.size()}, {"contributions", p.contributions.size()}}.dump() << '\n';
    const Contribution* target = nullptr;
    for (std::size_t i = p.contributions.size() / 2; i < p.contributions.size() && !target; ++i)
        if (p.contributions[i].size >= 8 && p.contributions[i].kind != SectionKind::Bss) target = &p.contributions[i];
    if (!target) throw ValidationError("Benchmark needs a splittable allocation");
    const auto timed = [&](std::string_view name, auto operation) {
        std::map<std::string, double> durations;
        std::map<std::string, Clock::time_point> starts;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (!progress.phase.starts_with("editor-")) return;
            if (progress.completed == 0) starts[std::string(progress.phase)] = Clock::now();
            else if (const auto found = starts.find(std::string(progress.phase)); found != starts.end())
                durations[found->first] += std::chrono::duration<double, std::milli>(Clock::now() - found->second).count();
        };
        const auto start = Clock::now();
        operation(&control);
        Json row{{"operation", name}, {"ms", std::chrono::duration<double, std::milli>(Clock::now() - start).count()}};
        for (const auto& [phase, ms] : durations) row[phase + "_ms"] = ms;
        std::cout << row.dump() << '\n' << std::flush;
    };
    for (unsigned i = 0; i < 5; ++i) {
        const auto tail = "benchmark-tail-" + std::to_string(i);
        timed("split", [&](const NativeTaskControl* control) {
            SplitRequest request; request.contribution_id = target->id; request.at = Rva{target->rva.value + static_cast<std::uint32_t>(target->size / 2)};
            request.tail_id = tail;
            (void)editor.split_contribution("Split", request, control);
        });
        timed("merge", [&](const NativeTaskControl* control) { (void)editor.merge_contributions("Merge", target->id, tail, control); });
        timed("merge_undo", [&](const NativeTaskControl*) { (void)editor.undo(); });
        timed("split_undo", [&](const NativeTaskControl*) { (void)editor.undo(); });
    }
    return 0;
}
int run(const std::filesystem::path& path, std::string_view mode) {
    const bool construct_only = mode == "--construct-only";
    const bool typed_update = mode == "--typed-update-only";
    const bool update_only = typed_update || mode == "--callback-update-only";
    const bool listing_only = mode == "--listing-only" || mode == "--revision-listing-only";
    const auto snapshot=load_project_snapshot(path); const auto& p=snapshot.project();
    if (!construct_only && !listing_only && p.symbols.size()<2) throw ValidationError("Benchmark requires at least two symbols");
    std::cout << Json{{"references",p.references.size()},{"symbols",p.symbols.size()},{"digest",p.digest}}.dump() << '\n';
    if (construct_only) {
        std::cout << Json{{"focus", "construct_only"}}.dump() << '\n';
        measure("construct_editor",3,[&](unsigned){ ProjectEditor editor(snapshot); return editor.draft().references.size(); });
        return 0;
    }
    if (listing_only) {
        ProjectEditor editor(snapshot);
        std::cout << Json{{"focus", mode}}.dump() << '\n';
        measure("prepare_listing",3,[&](unsigned) {
            if (mode == "--revision-listing-only") {
                Listing listing(editor.retain_revision());
                return listing.stats().reference_summary_bytes;
            }
            Listing listing(editor.draft());
            return listing.stats().reference_summary_bytes;
        });
        return 0;
    }
    if (!update_only) {
        measure("copy_files",3,[&](unsigned){ auto copy=p.files; return copy.size(); });
        measure("copy_references",3,[&](unsigned){ auto copy=p.references; return copy.size(); });
        measure("copy_project",3,[&](unsigned){ auto copy=p; return copy.references.size(); });
        measure("construct_editor",3,[&](unsigned){ ProjectEditor editor(snapshot); return editor.draft().references.size(); });
    }
    if (update_only) std::cout << Json{{"focus", mode}}.dump() << '\n';
    ProjectEditor editor(snapshot); const auto retained=editor.retain_draft();
    for (unsigned iteration=0; iteration<3; ++iteration) {
        std::array<Clock::time_point,5> starts{}; std::array<double,5> elapsed{};
        unsigned scoped=0, fallback=0;
        NativeTaskControl control;
        control.progress=[&](const NativeTaskProgress& progress) {
            scoped+=progress.phase=="editor-scoped-validation";
            fallback+=progress.phase=="editor-scoped-validation-fallback";
            for (std::size_t i=0;i<phases.size();++i) if (progress.phase==phases[i]) {
                if (progress.completed==0) starts[i]=Clock::now();
                else elapsed[i]=std::chrono::duration<double,std::milli>(Clock::now()-starts[i]).count();
            }
        };
        measure("apply_one_symbol",1,[&](unsigned){
            const auto name = "Editor benchmark " + std::to_string(iteration);
            if (typed_update) {
                SymbolPatch patch; patch.name = name;
                const std::array<Operation, 1> operations{SymbolOperation{p.symbols[1].id, EditMode::Update, patch}};
                return apply_operations(editor, operations, "Rename benchmark symbol", std::nullopt, nullptr, &control).changed;
            }
            return editor.apply("Rename benchmark symbol",[&](Project& draft){draft.symbols[1].name=name;},&control);
        });
        Json row{{"iteration",iteration},{"scoped_validations",scoped},{"validation_fallbacks",fallback}};
        for (std::size_t i=0;i<phases.size();++i) row[std::string(phases[i])+"_ms"]=elapsed[i];
        std::cout << row.dump() << '\n';
    }
    if (update_only) {
        if (retained->symbols[1].name != p.symbols[1].name) throw ValidationError("Retained draft changed");
        return 0;
    }
    measure("undo",3,[&](unsigned){return editor.undo();});
    measure("redo",3,[&](unsigned){return editor.redo();});
    if (retained->symbols[1].name!=p.symbols[1].name) throw ValidationError("Retained draft changed");
    ProjectEditor history(snapshot);
    for (unsigned i=0;i<16;++i) {
        measure("history_insert",1,[&](unsigned){return history.apply("Insert benchmark symbol",[&](Project& draft){auto value=draft.symbols[1]; value.id="editor-benchmark-"+std::to_string(i);value.name=value.id;draft.symbols.push_back(std::move(value));});});
        if (i==0 || i==7 || i==15) std::cout << Json{{"insertions",i+1},{"history_bytes",history.history_bytes()}}.dump() << '\n' << std::flush;
    }
    measure("history_undo",16,[&](unsigned){return history.undo();});
    if (history.draft().symbols.size()!=p.symbols.size()) throw ValidationError("Undo lost base symbols");
    measure("history_redo",16,[&](unsigned){return history.redo();});
    if (history.draft().symbols.size()!=p.symbols.size()+16) throw ValidationError("Redo lost inserted symbols");
    return 0;
}
}
int main(int argc,char** argv) {
    try {
        if (argc == 4 && std::string_view(argv[2]) == "--revision-save") return run_revision_save(argv[1], argv[3]);
        if (argc == 3 && std::string_view(argv[2]) == "--revision-structure") return run_revision_structure(argv[1]);
        const std::string_view mode = argc == 3 ? argv[2] : "";
        if ((argc != 2 && argc != 3) || (!mode.empty() && mode != "--construct-only"
            && mode != "--typed-update-only" && mode != "--callback-update-only"
            && mode != "--listing-only" && mode != "--revision-listing-only"))
            throw diffzilla::ValidationError("Usage: diffzilla_editor_benchmark PROJECT [--construct-only|--typed-update-only|--callback-update-only|--listing-only|--revision-listing-only|--revision-save NEW_WORK_DIR|--revision-structure]");
        return run(argv[1], mode);
    }
    catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
