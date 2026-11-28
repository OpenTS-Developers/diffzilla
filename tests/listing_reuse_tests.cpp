#include "revision_editor.hpp"
#include "diff_fixture.hpp"
#include "project_read_access.hpp"
#include "reference_selection.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/operations.hpp"
#include "switch_storage_lifecycle_fixture.hpp"

#include <chrono>
#include <iostream>
#include <sstream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-listing-reuse-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create listing reuse test directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    std::filesystem::path path;
};

// The switch fixture plus a data module whose symbols and fields span leaves.
Project fixture(const PeImage& image)
{
    auto project = testing::lifecycle_switch_project(image);
    project.sections.push_back({"data", ".data", Rva{0x3000}, 0x4000});
    project.modules.push_back({"data-module", "Data module", "data.obj", "modules/data.toml"});
    project.contributions.push_back({"data-allocation", "data-module", "data", Rva{0x3000}, 0x800, SectionKind::Data, 4});
    // Two adjacent allocations followed by enough empty markers to span several
    // table leaves: merging them shifts rows whose leaves stay shared.
    project.modules.push_back({"filler-module", "Filler module", "filler.obj", "modules/filler.toml"});
    project.contributions.push_back({"pre-a", "filler-module", "data", Rva{0x3f00}, 0x10, SectionKind::Data, 4});
    project.contributions.push_back({"pre-b", "filler-module", "data", Rva{0x3f10}, 0x10, SectionKind::Data, 4});
    for (unsigned i = 0; i < 300; ++i)
        project.contributions.push_back({"filler-" + std::to_string(i), "filler-module", "data", Rva{0x3c00 + i}, 0, SectionKind::Data, 4});
    for (std::uint32_t i = 0; i < 300; ++i) {
        const auto id = std::to_string(i);
        project.symbols.push_back({"data-symbol-" + id, "_data_" + id, {}, "data-allocation", Rva{0x3000 + i * 4},
                                   SymbolBinding::External, SymbolKind::Data, 4});
        // File bytes end at 0x3200; later fields start there, leaving 0x31E0..0x3200 field-free.
        const auto source = i < 120 ? 0x3000 + i * 4 : 0x3200 + (i - 120) * 4;
        project.references.push_back({"data-reference-" + id, "data-allocation", Rva{source}, RelocationKind::Dir32,
                                      i % 3 ? "data-symbol-" + std::to_string((i * 7) % 300) : std::string("function"), 0,
                                      std::nullopt, i % 5 ? ReferenceState::Accepted : ReferenceState::Unresolved});
    }
    return project;
}

std::string text(const ProjectReference& r)
{
    std::ostringstream out;
    out << r.id << '|' << r.contribution_id << '|' << r.source.value << '|' << static_cast<int>(r.kind) << '|' << r.target_id
        << '|' << r.addend << '|' << (r.observed_target ? std::to_string(r.observed_target->value) : "-") << '|'
        << static_cast<int>(r.state) << '|' << r.provenance << '|' << r.file << '|' << r.line;
    return out.str();
}

std::string text(const ListingRow& row)
{
    std::ostringstream out;
    out << row.start.value << '-' << row.end << ' ' << static_cast<int>(row.kind) << ' ' << static_cast<int>(row.backing) << ' '
        << (row.file_offset ? std::to_string(*row.file_offset) : "-") << ' ' << row.bytes.size() << ' ' << row.text << " L";
    for (const auto& label : row.labels) out << label.id << '=' << label.name << '@' << label.rva.value << ',';
    out << " O";
    for (const auto& id : row.owner_ids) out << id << ',';
    out << " R";
    for (const auto& id : row.reference_ids) out << id << ',';
    out << " T";
    for (const auto& target : row.instruction_targets)
        out << target.va << ':' << (target.rva ? std::to_string(target.rva->value) : "-") << ':' << int(target.operand_index)
            << ':' << (target.field_offset ? std::to_string(*target.field_offset) : "-") << ':' << int(target.field_size)
            << ':' << target.relative << ',';
    out << " N";
    for (const auto& note : row.notes) out << note << ';';
    out << ' ' << row.label_count << ' ' << row.owner_count << ' ' << row.reference_count << ' ' << row.annotations_truncated
        << row.relocation_field << row.inline_table << row.tentative;
    return out.str();
}

// Every observable answer of a Listing over one revision.
std::string observe(Listing& listing, const ProjectReadView& model, const PeImage& image)
{
    std::ostringstream out;
    std::optional<ListingCursor> cursor;
    auto page = listing.page(Rva{0}, 64);
    for (;;) {
        for (const auto& row : page.rows) {
            out << text(row) << '\n';
            const auto previous = listing.previous(row.start);
            out << " prev " << (previous ? std::to_string(previous->value) : "-")
                << " owners " << listing.query_owners(row.start).total() << '\n';
        }
        out << "page " << page.at_end << ' ' << page.pending << '\n';
        if (!page.continuation) break;
        page = listing.resume(*page.continuation, 64);
    }
    for (const auto* query : {"", "_", "data", "renamed", "module", "_switch", "interior", "shared"})
        for (const auto kind : {ListingTargetKind::All, ListingTargetKind::Symbol, ListingTargetKind::Contribution})
            for (const auto& target : listing.search(query, kind, 4096))
                out << "search " << query << ' ' << target.id << '=' << target.name << '@'
                    << (target.rva ? std::to_string(target.rva->value) : "-") << ' ' << int(target.kind) << ' ' << target.owner_id << '\n';
    for (const auto& reference : model.references()) {
        const auto info = listing.reference(reference.id);
        require(info.has_value(), "Listing lost a reference");
        out << "ref " << text(info->reference) << ' ' << info->target_name << ' '
            << (info->intended_target ? std::to_string(info->intended_target->value) : "-") << ' ' << info->target_overflow
            << (info->anchor ? std::to_string(info->anchor->value) : "-") << info->target_outside_image << ' '
            << info->source_module_id << ' ' << info->target_contribution_id << ' ' << info->target_module_id << ' '
            << info->source_owner_missing << info->source_field_outside_owner << info->source_ownership_overlap << '\n';
    }
    for (const auto& symbol : model.symbols()) {
        out << "to " << symbol.id;
        for (const auto& id : listing.references_to(symbol.id)) out << ' ' << id;
        const auto counts = listing.symbol_reference_counts(symbol.id);
        out << " counts " << counts.bound << ' ' << counts.foreign_accepted << '\n';
        if (symbol.rva) {
            out << "at " << symbol.rva->value;
            for (const auto& id : listing.symbol_ids_at(*symbol.rva)) out << ' ' << id;
            out << '\n';
        }
    }
    const auto counts = [&](const ListingReferenceCounts& value) {
        out << value.relocations << '/' << value.no_target << '/' << value.undecided << '/' << value.struck_out << ' ';
    };
    for (const auto& contribution : model.contributions()) {
        out << "anchor " << contribution.id;
        for (const auto& id : listing.references_to(anchor_id(contribution.id))) out << ' ' << id;
        const auto info = listing.contribution(contribution.id);
        require(info.has_value(), "Listing lost a contribution");
        out << " info " << info->module.name << ' ' << info->section.name << ' ' << info->end << ' ' << info->symbol_count << ' '
            << info->overlapping_contribution_count << ' ';
        counts(info->incoming); counts(info->outgoing); counts(info->touching);
        // Owner-ordered reference and symbol lists, as paged queries read them.
        for (const auto mode : {ReferenceQueryMode::SourceOwner, ReferenceQueryMode::TargetContribution}) {
            ReferenceQuery query; query.mode = mode; query.id = contribution.id;
            const auto handle = listing.query_references(query);
            for (std::size_t offset = 0;;) {
                const auto reference_page = listing.reference_page(handle, offset, 128);
                out << " q" << int(mode) << ':' << reference_page.total;
                for (const auto& entry : reference_page.entries) out << ' ' << entry.reference.id;
                if (!reference_page.next_offset) break;
                offset = *reference_page.next_offset;
            }
        }
        {
            const auto handle = listing.query_owned_symbols(contribution.id);
            const auto symbol_page = listing.symbol_page(handle, 0, 512);
            out << " owned:" << symbol_page.total;
            for (const auto& symbol : symbol_page.entries) out << ' ' << symbol.id;
        }
        out << info->image_attached << ' ' << (info->file_offset ? std::to_string(*info->file_offset) : "-") << ' '
            << info->file_backed_bytes << ' ' << info->virtual_zero_fill_bytes << ' ' << info->unbacked_bytes << ' '
            << info->outside_image_bytes << '\n';
    }
    const auto sweep = listing.sweep(Rva{0x1000}, true);
    out << "sweep " << sweep.end << ' ' << sweep.instructions << ' ' << int(sweep.reason) << '\n';
    (void)image;
    return out.str();
}

void reused_listing_matches_a_fresh_build()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    TemporaryDirectory directory;
    save_project_new(fixture(image), directory.path / "base");
    detail::RevisionEditor editor(load_project_snapshot(directory.path / "base"));
    Listing listing(editor.draft(), &image);
    std::size_t reused = 0;
    const auto check = [&](std::string_view step, bool expect_reuse, std::uint64_t expect_retargeted) {
        listing.reset(editor.draft(), &image);
        Listing fresh(editor.draft(), &image);
        require(!fresh.stats().reused_derived_state, "A fresh listing reported reuse");
        const auto stats = listing.stats();
        require(stats.reused_derived_state == expect_reuse,
                std::string("Unexpected listing reuse decision: ") + std::string(step));
        if (expect_reuse) require(stats.retargeted_records == expect_retargeted,
                std::string("Unexpected relabelled target count: ") + std::string(step));
        require(observe(listing, editor.draft(), image) == observe(fresh, editor.draft(), image),
                std::string("Reused listing differs from a fresh build: ") + std::string(step));
        reused += stats.reused_derived_state;
    };
    const auto typed = [&](Operation operation, std::string label) {
        require(editor.apply(std::vector<Operation>{std::move(operation)}, std::move(label)).changed, "Fixture edit did not change");
    };
    ModulePatch module; module.name = "Renamed data module";
    typed(ModuleOperation{"data-module", EditMode::Update, module}, "Rename module");
    check("module rename", true, 1);
    SymbolPatch symbol; symbol.name = "_renamed_data";
    typed(SymbolOperation{"data-symbol-7", EditMode::Update, symbol}, "Rename symbol");
    check("symbol rename", true, 1);
    SymbolPatch display; display.display_name = "Displayed";
    typed(SymbolOperation{"data-symbol-200", EditMode::Update, display}, "Display name");
    check("display name only", true, 0);
    SymbolPatch first; first.name = "_aaa_first";
    SymbolPatch last; last.name = "zzz_last";
    require(editor.apply(std::vector<Operation>{SymbolOperation{"data-symbol-1", EditMode::Update, first},
                                                SymbolOperation{"data-symbol-299", EditMode::Update, last}}, "Reorder labels").changed,
            "Batch rename did not change");
    check("label reorder batch", true, 2);
    SymbolPatch moved; moved.rva = Rva{0x3401};
    typed(SymbolOperation{"data-symbol-250", EditMode::Update, moved}, "Move symbol");
    check("symbol geometry", false, 0);
    require(editor.undo(), "Undo geometry failed");
    check("undo geometry", false, 0);
    require(editor.undo(), "Undo batch failed");
    check("undo batch", true, 2);
    TypePatch type; type.name = "Added";
    typed(TypeOperation{"added-type", EditMode::Add, type}, "Add type");
    check("unrelated family", true, 0);

    // Appended contributions and symbols keep every existing position.
    ContributionPatch allocation; allocation.module_id = "data-module"; allocation.section_id = "data";
    allocation.rva = Rva{0x3800}; allocation.size = std::uint64_t{0x40}; allocation.kind = SectionKind::Data;
    allocation.alignment = std::uint32_t{4}; allocation.comdat = false; allocation.provenance = "";
    typed(ContributionOperation{"appended-allocation", EditMode::Add, allocation}, "Append allocation");
    check("appended contribution", true, 1);
    require(listing.stats().appended_records == 1, "Appended contribution was not integrated incrementally");
    SymbolPatch added; added.name = "_appended"; added.binding = SymbolBinding::External; added.kind = SymbolKind::Data;
    added.contribution_id = "appended-allocation"; added.rva = Rva{0x3810}; added.size = std::uint64_t{4};
    typed(SymbolOperation{"appended-symbol", EditMode::Add, added}, "Append symbol");
    check("appended symbol", true, 1);
    // Native creation and its Undo add and remove trailing symbols in place:
    // a fresh address in field-free file bytes, then a second label there.
    ProjectSymbol interior{"", "_interior", "", "data-allocation", Rva{0x31E6}, SymbolBinding::Local, SymbolKind::Data, 4};
    (void)editor.create_symbol("Create interior", interior);
    check("created symbol", true, 1);
    require(editor.undo(), "Undo creation failed");
    check("undo created symbol", true, 0);
    require(listing.stats().removed_records == 1, "Undo of a creation was not integrated incrementally");
    require(editor.redo(), "Redo creation failed");
    check("redo created symbol", true, 1);
    ProjectSymbol shared{"", "_shared", "", "data-allocation", Rva{0x31E6}, SymbolBinding::Local, SymbolKind::Data};
    (void)editor.create_symbol("Create shared", shared);
    check("created shared label", true, 1);
    require(editor.undo(), "Undo shared label failed");
    check("undo shared label", true, 0);
    require(editor.undo(), "Undo interior failed");
    check("undo created symbols", true, 0);
    // Deleting symbols in the middle shifts later positions; Undo inserts them
    // back. data-symbol-123 labels field-free file bytes; 150 a field start.
    require(editor.remove_symbol("Delete unbound label", "data-symbol-123"), "Middle deletion failed");
    check("deleted middle symbol", true, 0);
    require(listing.stats().removed_records == 1, "Middle deletion was not integrated incrementally");
    require(editor.remove_symbol("Delete field label", "data-symbol-150"), "Second deletion failed");
    check("deleted field label", true, 0);
    require(editor.undo(), "Undo deletion failed");
    check("undo deletion", true, 1);
    require(listing.stats().appended_records == 1, "Undo of a deletion was not integrated incrementally");
    require(editor.undo(), "Undo first deletion failed");
    check("undo first deletion", true, 1);
    require(editor.redo() && editor.redo(), "Redo deletions failed");
    check("redo deletions", true, 0);
    require(editor.undo() && editor.undo(), "Undo deletions again failed");
    check("undo deletions again", true, 2);
    // Splits move later symbols, references and fields to a new tail: the
    // head's extent, boundaries, owners and resolved targets change. The second
    // split lands among file-backed fields; Undo removes the trailing tail.
    const auto moved_after = [&](std::uint32_t at) {
        std::size_t moved = 0;
        for (const auto& symbol : editor.draft().symbols())
            moved += symbol.contribution_id == "data-allocation" && symbol.rva && symbol.rva->value >= at;
        return moved;
    };
    const auto moved_tail = moved_after(0x3400);
    (void)editor.split_contribution("Split data", {"data-allocation", Rva{0x3400}});
    check("split", true, moved_tail + 1);
    require(editor.undo(), "Undo split failed");
    check("undo split", true, moved_tail);
    require(editor.redo(), "Redo split failed");
    check("redo split", true, moved_tail + 1);
    const auto moved_fields = moved_after(0x3100);
    (void)editor.split_contribution("Split fields", {"data-allocation", Rva{0x3100}});
    check("split among fields", true, moved_fields + 1);
    require(editor.undo() && editor.undo(), "Undo splits failed");
    check("undo splits", true, moved_tail + moved_fields);
    // A merge whose erased row is not last shifts later allocation positions;
    // its Undo inserts the row back in the middle. The split tail merges with
    // the appended allocation before it; the row after the tail owns a symbol
    // and a reference whose resolved owners must follow the shift.
    const auto split_tail = editor.split_contribution("Split for merge", {"data-allocation", Rva{0x3600}});
    check("split before merge", true, moved_after(0x3600) + 1);
    require(editor.apply("Allocation after the tail", [](Project& p) {
        (void)create_contribution(p, {"after-tail", "data-module", "data", Rva{0x3a00}, 0x10, SectionKind::Data});
        (void)create_symbol(p, {"after-symbol", "_after", "", "after-tail", Rva{0x3a04}, SymbolBinding::External, SymbolKind::Data});
        p.references.push_back({"after-reference", "after-tail", Rva{0x3a08}, RelocationKind::Dir32, "after-symbol", 0,
                                std::nullopt, ReferenceState::Accepted});
        p.references.push_back({"anchored-after", "data-allocation", Rva{0x3010}, RelocationKind::Dir32, "anchor:after-tail", 0,
                                std::nullopt, ReferenceState::Unresolved});
    }), "Allocation after the tail failed");
    listing.reset(editor.draft(), &image);
    {
        Listing fresh(editor.draft(), &image);
        require(observe(listing, editor.draft(), image) == observe(fresh, editor.draft(), image), "Reference insertion state differs");
    }
    const auto appended_symbols = [&] {
        std::size_t moved = 0;
        for (const auto& symbol : editor.draft().symbols()) moved += symbol.contribution_id == "appended-allocation";
        return moved;
    }();
    require(editor.merge_contributions("Merge mid-table", split_tail, "appended-allocation"), "Mid-table merge failed");
    check("mid-table merge", true, appended_symbols);
    require(listing.stats().removed_records == 1, "Mid-table merge was not integrated incrementally");
    require(editor.undo(), "Undo mid-table merge failed");
    check("undo mid-table merge", true, appended_symbols + 1);
    require(editor.redo(), "Redo mid-table merge failed");
    check("redo mid-table merge", true, appended_symbols);
    require(editor.undo() && editor.undo() && editor.undo(), "Undo merge setup failed");
    listing.reset(editor.draft(), &image);
    {
        Listing fresh(editor.draft(), &image);
        require(observe(listing, editor.draft(), image) == observe(fresh, editor.draft(), image), "Merge setup undo state differs");
    }
    // Merging two early allocations erases a row before 300 others in shared leaves.
    editor.split_contribution("Split for leaves", {"pre-a", Rva{0x3f08}});
    check("split early allocation", true, 1);
    require(editor.undo(), "Undo early split failed");
    check("undo early split", true, 0);
    require(editor.merge_contributions("Merge early", "pre-a", "pre-b"), "Early merge failed");
    check("early merge", true, 0);
    require(editor.undo(), "Undo early merge failed");
    check("undo early merge", true, 1);
    require(editor.redo() && editor.undo(), "Redo/undo early merge failed");
    check("redo and undo early merge", true, 0);
    // One group adds an allocation with its labelled symbol (a definition);
    // its Undo removes both, retiring their boundaries and the label together.
    require(editor.apply("Define", [](Project& p) {
        (void)create_contribution(p, {"defined-allocation", "data-module", "data", Rva{0x3900}, 0x10, SectionKind::Data});
        (void)create_symbol(p, {"defined-symbol", "_defined", "", "defined-allocation", Rva{0x3904}, SymbolBinding::External, SymbolKind::Data});
    }), "Definition failed");
    check("definition", true, 2);
    require(editor.undo(), "Undo definition failed");
    check("undo definition", true, 0);
    // Overlaps live reference fields: overlap flags and data-field owners change.
    ContributionPatch overlapping = allocation; overlapping.rva = Rva{0x3100}; overlapping.size = std::uint64_t{0x20};
    typed(ContributionOperation{"overlapping-allocation", EditMode::Add, overlapping, true}, "Append overlapping allocation");
    check("appended overlap", true, 1);
    require(editor.undo(), "Undo overlap failed");
    check("undo appended overlap", true, 0);
    require(listing.stats().removed_records == 1, "Undo of an appended allocation was not integrated incrementally");
    // Reference edits keep identity, source, kind and owner: derived state is
    // updated in place for the changed records only.
    typed(RebindOperation{"data-reference-1", "data-symbol-2"}, "Rebind");
    check("reference change", true, 0);
    require(listing.stats().updated_references == 1, "Typed rebind updated an unexpected reference count");
    const auto rows = editor.draft().references();
    auto native = *std::ranges::find(rows, std::string("data-reference-4"), &ProjectReference::id);
    native.target_id = "data-symbol-9"; native.addend = 8;
    require(editor.replace_references("Native rebind", {native}), "Native reference replacement did not change");
    check("native reference replacement", true, 0);
    require(listing.stats().updated_references == 1, "Native rebind updated an unexpected reference count");
    auto decided = detail::decided_references(editor.draft(), {"data-reference-2", "data-reference-0", "data-reference-299", "data-reference-2"},
                                              ReferenceState::Rejected);
    require(editor.replace_references("Reject several", std::move(decided)), "Decision did not change");
    check("decisions", true, 0);
    require(listing.stats().updated_references == 3, "Decisions updated an unexpected reference count");
    require(editor.undo(), "Undo decisions failed");
    check("undo decisions", true, 0);
    require(editor.undo() && editor.undo(), "Undo rebinds failed");
    check("undo rebinds", true, 0);
    listing.reset(editor.draft(), nullptr);
    Listing imageless(editor.draft(), nullptr);
    require(!listing.stats().reused_derived_state, "Image change reused derived state");

    // Borrowed mutable inputs keep their addresses when changed in place, so
    // identity proves nothing for them: reset must rebuild from scratch.
    auto borrowed = fixture(image);
    Listing mutable_listing(borrowed, &image);
    std::ranges::find(borrowed.modules, "data-module", &Module::id)->name = "Changed in place";
    std::ranges::find(borrowed.symbols, "data-symbol-9", &ProjectSymbol::id)->rva = Rva{0x3402};
    mutable_listing.reset(borrowed, &image);
    Listing borrowed_fresh(borrowed, &image);
    const auto borrowed_view = detail::ProjectReadAccess::borrow(borrowed);
    require(!mutable_listing.stats().reused_derived_state
            && observe(mutable_listing, borrowed_view, image) == observe(borrowed_fresh, borrowed_view, image),
            "Borrowed in-place mutation reused stale derived state");
    std::cout << reused << " reused listing resets matched fresh builds\n";
}

} // namespace

// A proof-free, imageless project whose edits run natively: allocation rows
// shift inside shared table leaves, so position remapping is exercised.
void native_edits_match_a_fresh_build()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    Project project;
    project.id = "native"; project.name = "Native reuse";
    project.image = {"image", "native.exe", std::string(64, 'b'), 0x400000, 0x10000};
    project.sections = {{"data", ".data", Rva{0x1000}, 0x9000}};
    project.modules = {{"module", "Module", "module.obj", "modules/module.toml"},
                       {"other", "Other", "other.obj", "modules/other.toml"}};
    project.contributions = {{"aa-a", "module", "data", Rva{0x1000}, 0x10, SectionKind::Data, 4},
                             {"aa-b", "module", "data", Rva{0x1010}, 0x10, SectionKind::Data, 4}};
    for (unsigned i = 0; i < 300; ++i) {
        const auto id = std::to_string(i);
        const auto rva = 0x2000 + i * 0x20;
        project.contributions.push_back({"c-" + id, i % 2 ? "module" : "other", "data", Rva{rva}, 0x20, SectionKind::Data, 4});
        project.symbols.push_back({"s-" + id, "_s_" + id, {}, "c-" + id, Rva{rva}, SymbolBinding::External, SymbolKind::Data, 4});
        project.references.push_back({"r-" + id, "c-" + id, Rva{rva + 8}, RelocationKind::Dir32,
                                      i % 3 ? "s-" + std::to_string((i * 7) % 300) : "anchor:c-" + std::to_string((i + 5) % 300), 0,
                                      std::nullopt, i % 4 ? ReferenceState::Accepted : ReferenceState::Unresolved});
    }
    project.symbols.push_back({"s-aa-b", "_pre_b", {}, "aa-b", Rva{0x1014}, SymbolBinding::Local, SymbolKind::Data, 4});
    project.references.push_back({"r-aa-b", "aa-b", Rva{0x1018}, RelocationKind::Dir32, "anchor:aa-b", 4,
                                  std::nullopt, ReferenceState::Accepted});
    project.references.push_back({"r-to-aa-b", "c-7", Rva{0x20ec}, RelocationKind::Dir32, "s-aa-b", 0,
                                  std::nullopt, ReferenceState::Accepted});
    TemporaryDirectory directory;
    save_project_new(project, directory.path / "base");
    detail::RevisionEditor editor(load_project_snapshot(directory.path / "base"));
    Listing listing(editor.draft(), nullptr);
    const auto check = [&](std::string_view step, bool expect_reuse) {
        listing.reset(editor.draft(), nullptr);
        Listing fresh(editor.draft(), nullptr);
        require(listing.stats().reused_derived_state == expect_reuse, std::string("Unexpected native reuse decision: ") + std::string(step));
        require(observe(listing, editor.draft(), image) == observe(fresh, editor.draft(), image),
                std::string("Native reused listing differs from a fresh build: ") + std::string(step));
    };
    // The first split converts the allocation table; later edits share its leaves.
    const auto tail = editor.split_contribution("Split", {"c-150", Rva{0x2000 + 150 * 0x20 + 0x10}});
    check("split", true);
    require(editor.merge_contributions("Merge early", "aa-a", "aa-b"), "Early merge failed");
    check("early merge", true);
    require(editor.work().fallback_applies == 0, "Native fixture edits fell back");
    require(editor.undo(), "Undo early merge failed");
    check("undo early merge", true);
    require(editor.redo(), "Redo early merge failed");
    check("redo early merge", true);
    require(editor.merge_contributions("Merge tail", "c-150", tail), "Tail merge failed");
    check("tail merge", true);
    require(editor.remove_symbol("Delete", "s-3"), "Deletion failed");
    check("deletion", true);
    while (editor.can_undo()) { require(editor.undo(), "Undo failed"); check("undo", true); }
    require(editor.work().fallback_applies == 0 && editor.work().fallback_replays == 0, "Native fixture replays fell back");
}

void new_name_and_retarget_undo_preserve_reference_summaries()
{
    for(const bool at_front:{false,true}) {
        TemporaryDirectory directory;testing::DiffFixture input(directory.path,true);
        auto project=input.project;project.symbols.resize(1);project.references.front().target_id.clear();
        const auto root=directory.path/"unnamed";save_project_new(project,root);
        detail::RevisionEditor editor(load_project_snapshot(root));editor.prepare_base_tables();const auto image=load_pe(input.image_path);
        Listing listing(editor.draft(),&image);
        // Sealed snapshots make both reference and symbol families retained,
        // independently of the editor's asynchronous initial table adoption.
        const auto sealed=[&](unsigned) {
            auto view=editor.draft();const auto records=view.materialize();
            const auto seal=[&]<class T>(const std::vector<T>& rows) {
                detail::ProjectReadAccess::family<T>(view)=detail::ProjectReadAccess::indexed_rows<T>(
                    std::make_shared<const detail::IndexedRecordTable<T>>(detail::IndexedRecordTable<T>::seal(std::span<const T>(rows))));
            };
            seal(records.references);seal(records.symbols);return view;
        };
        Listing retained(sealed(0),&image);unsigned phase=0;
        const auto check=[&] {
            ++phase;listing.reset(editor.draft(),&image);Listing fresh(editor.draft(),&image);
            const auto view=sealed(phase);retained.reset(view,&image);
            require(retained.stats().reused_derived_state,"The combined name/reference edit did not use the incremental listing (phase "+std::to_string(phase)+")");
            require(observe(retained,view,image)==observe(fresh,editor.draft(),image),"Retained Apply names/Undo reference summaries differ from a fresh listing");
            require(observe(listing,editor.draft(),image)==observe(fresh,editor.draft(),image),"Apply names/Undo reference summaries differ from a fresh listing");
        };
        require(editor.apply("Name the reference target",[&](Project& draft) {
            ProjectSymbol added{"added","_NewName",{},{},Rva{0x2000},SymbolBinding::External,SymbolKind::Data};
            draft.symbols.insert(at_front?draft.symbols.begin():draft.symbols.end(),std::move(added));
            draft.references.front().target_id="added";
            // Apply names also records the source document; its Undo replays
            // that compound group against the retained listing.
            auto source=std::ranges::find(draft.extra_tables,std::string("sources.csv"),&CsvDocument::path);
            if(source==draft.extra_tables.end()) {draft.extra_tables.push_back({"sources.csv",{"id","label","sha256","records"},{}});source=std::prev(draft.extra_tables.end());}
            source->rows.push_back({"names-source","Synthetic names",std::string(64,'a'),"1"});
        }),"The name/reference edit was not applied");
        check();require(listing.symbol_reference_counts("added").bound==1,"The new name lost its reference");
        require(editor.undo(),"Undo did not remove the new name and its binding");check();
        require(listing.symbol_reference_counts("entry").bound==0,"Removed-name references leaked into a remaining symbol");
        require(editor.redo(),"Redo did not restore the new name and its binding");check();
        require(listing.symbol_reference_counts("added").bound==1,"Redo lost the restored name's reference");
    }
}

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"reused_listing_matches_a_fresh_build", reused_listing_matches_a_fresh_build},
        {"native_edits_match_a_fresh_build", native_edits_match_a_fresh_build},
        {"new_name_and_retarget_undo_preserve_reference_summaries",new_name_and_retarget_undo_preserve_reference_summaries},
    });
}
