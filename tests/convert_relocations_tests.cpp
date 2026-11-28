#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/model.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/service.hpp"
#include "diffzilla/service_jobs.hpp"
#include "test_case.hpp"

#include <algorithm>
#include <iostream>

namespace {
using namespace diffzilla;
using diffzilla::test::need;

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Synthetic legacy relocations";
    p.image = {"image", "synthetic.exe", std::string(64, '1'), 0x400000, 0x4000};
    p.sections = {{"text", ".text", Rva{0x1000}, 0x2000}, {"data-section", ".data", Rva{0x2000}, 0x3000}};
    p.modules = {{"module", "Synthetic", "synthetic.obj", "modules/synthetic.toml"}};
    p.contributions = {{"code", "module", "text", Rva{0x1000}, 0x100, SectionKind::Code},
                       {"data", "module", "data-section", Rva{0x2000}, 0x100, SectionKind::Data}};
    p.symbols = {{"destination", "_data", {}, "data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 4}};
    p.references = {
        {"legacy-code", "code", Rva{0x1000}, RelocationKind::Dir32, {}, 0, Rva{0x2000}, ReferenceState::Unresolved, "source:1"},
        {"legacy-data", "data", Rva{0x2000}, RelocationKind::Dir32, "destination", 0, Rva{0x2000}, ReferenceState::Unresolved, "source:2"},
        {"legacy-ownerless", {}, Rva{0x2020}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Unresolved, "source:3"},
        {"kept", "code", Rva{0x1004}, RelocationKind::Dir32, "destination", 0, Rva{0x2000}},
        {"struck", "data", Rva{0x2004}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected},
    };
    const auto scanner = derived_id(p.image.sha256, "source", "scan");
    for (auto& reference : p.references) if (reference.state == ReferenceState::Unresolved)
        reference.provenance = scanner + reference.provenance.substr(reference.provenance.find(':'));
    p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
                        {{"source", "Synthetic scan", p.image.sha256, "3"}}},
        {"evidence/a.csv", {"id", "kind", "entity", "source", "record", "detail"}, {
            {"proof-code", "scan", "legacy-code", "source", "1", "Synthetic code"},
            {"proof-data", "scan", "legacy-data", "source", "2", "Synthetic data"},
            {"proof-ownerless", "scan", "legacy-ownerless", "source", "3", "Synthetic ownerless field"}}}};
    for (auto& table : p.extra_tables) for (auto& row : table.rows)
        for (auto& field : row) if (field == "source") field = scanner;
    return p;
}

void counts_undo_and_explicit_save()
{
    test::TempDir temporary("diffzilla-convert-relocations");
    const auto root = temporary.path() / "project";
    save_project_new(fixture(), root);
    const auto base = load_project_snapshot(root);
    const auto before = base.project().files;
    const auto counts = undecided_relocations(base.project());
    need(counts.in_code == 1 && counts.in_data == 1 && counts.without_owner == 1 && counts.total() == 3,
         "Legacy classification lost an allocation kind or an ownerless record");
    need(load_project(root).files == before, "Opening or counting legacy relocations wrote files");
    ProjectEditor editor(base);
    need(editor.apply("Convert undecided relocations", [](Project& draft) { convert_undecided_relocations(draft); }),
         "Conversion changed nothing");
    need(editor.undo_labels().size() == 1 && editor.draft().references.size() == 3
        && undecided_relocations(editor.draft()).total() == 0, "Conversion was not one complete undo step");
    const auto code = std::ranges::find(editor.draft().references, "legacy-code", &ProjectReference::id);
    need(code != editor.draft().references.end() && code->state == ReferenceState::Accepted
        && code->target_id.empty(), "Conversion invented a target");
    need(load_project(root).files == before, "Conversion saved without Save");
    need(editor.undo() && editor.prepare_save("After Undo").empty(), "Undo did not restore every original file");
    need(editor.redo() && undecided_relocations(editor.draft()).total() == 0, "Redo did not restore conversion");
    const auto changes = editor.prepare_save("Convert undecided relocations");
    const auto saved = commit_project_changes(base, changes);
    need(undecided_relocations(saved.snapshot.project()).total() == 0, "Save retained undecided records");
    const auto reversed = commit_project_changes(saved.snapshot, reverse_project_changes(changes));
    need(reversed.snapshot.project().files == before, "Durable Undo changed the original bytes");
}

void service_opens_read_only_and_names_the_command()
{
    test::TempDir temporary("diffzilla-convert-service");
    const auto root = temporary.path() / "project";
    save_project_new(fixture(), root);
    const auto before = load_project_snapshot(root).project().files;
    const auto allowed = temporary.path();
    MappingService service({{allowed}, {allowed}, {allowed}, {allowed}});
    const auto opened = service.open_project(root);
    need(std::ranges::any_of(opened.warnings, [](const auto& text) { return text.find("convert-relocations") != text.npos; }),
        "Service open omitted the conversion notice");
    const auto view = service.open_view(opened.snapshot.handle);
    service.close_view(view);
    const auto refused = [&](auto action) {
        bool rejected = false;
        try { action(); }
        catch (const ServiceError& error) {
            rejected = error.code() == ServiceErrorCode::InvalidRequest
                && std::string_view(error.what()).find("convert-relocations") != std::string_view::npos;
        }
        need(rejected, "Service write did not refuse with the conversion command");
    };
    refused([&] { service.begin_draft(opened.snapshot.handle); });
    ServiceJobs jobs(service);
    refused([&] { jobs.start_repack(opened.snapshot.handle, temporary.path() / "repacked"); });
    need(load_project(root).files == before, "Read-only service open or refused write changed the mapping");
}

void conversion_preserves_user_records_and_erases_scan_evidence()
{
    test::TempDir temporary("diffzilla-conversion-user-records");
    auto p = fixture();
    p.extra_tables[0].rows[0][3] = "4";
    p.references.push_back({"manual", "data", Rva{0x2008}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Unresolved});
    p.references.push_back({"formerly-decided", "data", Rva{0x200c}, RelocationKind::Dir32, "gone", 0, {}, ReferenceState::Unresolved,
        derived_id(p.image.sha256, "source", "scan") + ":4"});
    p.references.push_back({"accepted-dangling", "data", Rva{0x2010}, RelocationKind::Dir32, "gone", 0, {}, ReferenceState::Accepted});
    const auto root = temporary.path() / "project"; save_project_new(p, root);
    const auto base = load_project_snapshot(root); ProjectEditor editor(base);
    const auto counts = relocation_conversion_preview(base.project());
    need(counts.scanner_code == 1 && counts.scanner_data == 1 && counts.scanner_without_owner == 1
        && counts.hand_added == 1 && counts.dangling_decision == 1 && counts.existing_without_target == 1,
        "Conversion preview did not distinguish untouched scanner proposals from user knowledge");
    editor.apply("Convert undecided relocations", [](Project& draft) { convert_undecided_relocations(draft); });
    for (const auto id : {"manual", "formerly-decided", "accepted-dangling"}) {
        const auto found = std::ranges::find(editor.draft().references, id, &ProjectReference::id);
        need(found != editor.draft().references.end() && found->state == ReferenceState::Accepted,
             "Conversion deleted or struck out user knowledge");
        if (std::string_view(id) != "manual") need(found->target_id == "gone", "Conversion discarded a dangling target ID");
    }
    for (const auto& table : editor.draft().extra_tables) if (table.path.starts_with("evidence/"))
        for (const auto& row : table.rows) if (row[1] == "scan")
            need(!row[2].empty() && row[2] != "legacy-data" && row[2] != "legacy-ownerless", "Removed scanner record left an empty scan evidence row");
    const auto saved = commit_project_changes(base, editor.prepare_save("Convert undecided relocations"));
    const auto undone = commit_project_changes(saved.snapshot, reverse_project_changes(read_project_changes(saved.snapshot, saved.change_id)));
    need(undone.snapshot.project().files == base.project().files, "Conversion Undo did not restore user records and evidence exactly");
}

void conversion_reports_all_blockers_without_mutation() {
    auto p=fixture();
    for(unsigned n=0;n<3;++n) p.references.push_back({"blocked-"+std::to_string(n),{},Rva{0x3000+4*n},RelocationKind::Dir32,{},0,{},ReferenceState::Unresolved});
    std::string message;
    try{convert_undecided_relocations(p);}catch(const ValidationError& e){message=e.what();}
    for(unsigned n=0;n<3;++n) need(message.find("blocked-"+std::to_string(n))!=message.npos,"Conversion omitted an ownerless blocker");
    need(message.find("3 relocations")!=message.npos,"Conversion omitted its blocker count");
    need(p.references.front().state==ReferenceState::Unresolved,"Refused conversion partly changed the project");
}

void conversion_bounds_messages_and_checks_the_whole_field() {
    auto p=fixture();for(unsigned n=0;n<70;++n)p.references.push_back({"orphan-"+std::to_string(n),{},Rva{0x3000+4*n},RelocationKind::Dir32,{},0,{},ReferenceState::Unresolved});
    std::string reason;try{convert_undecided_relocations(p);}catch(const ValidationError& e){reason=e.what();}
    need(reason.find("70 relocations")!=reason.npos && reason.find("Showing 64 of 70")!=reason.npos && reason.find("orphan-63")!=reason.npos && reason.find("orphan-64")==reason.npos,"Conversion's complete count or bounded blocker list is wrong");
    p=fixture();p.references.push_back({"crossing",{},Rva{0x20ff},RelocationKind::Dir32,{},0,{},ReferenceState::Unresolved});
    reason.clear();try{convert_undecided_relocations(p);}catch(const ValidationError& e){reason=e.what();}
    need(reason.find("crossing")!=reason.npos && p.references.front().state==ReferenceState::Unresolved,"Conversion attached a field that crosses an allocation end or partly changed the project");
}

void conversion_work_is_linear()
{
    for (const std::size_t size : {30000u, 300000u}) {
        auto p = fixture(); p.references.clear(); p.extra_tables.clear();
        CsvDocument evidence{"evidence/scale.csv", {"id", "kind", "entity", "source", "record", "detail"}, {}};
        for (std::size_t i = 0; i < size; ++i) {
            const auto id = "field-" + std::to_string(i);
            p.references.push_back({id, i % 3 == 0 ? "code" : i % 3 == 1 ? "data" : "",
                Rva{0x1000 + static_cast<std::uint32_t>(4 * i)}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Unresolved, derived_id(p.image.sha256, "source", "scan") + ":1"});
            evidence.rows.push_back({"proof-" + std::to_string(i), "scan", id, "source", "1", "Synthetic proof"});
        }
        p.extra_tables.push_back(std::move(evidence));
        RelocationConversionWork work;
        const auto counts = convert_undecided_relocations(p, nullptr, &work);
        need(counts.in_code == size / 3 && counts.in_data == size / 3 && counts.without_owner == size / 3
            && p.references.size() == size / 3, "Large conversion omitted or retained records");
        need(work.allocations_examined == 2 && work.references_examined == 2 * size
            && work.auxiliary_rows_examined == size, "Conversion repeats searches or metadata cleanup");
        std::cout << size << " relocations: " << work.references_examined << " record visits, "
                  << work.auxiliary_rows_examined << " metadata visits\n";
    }
}
}

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"counts_undo_and_explicit_save", counts_undo_and_explicit_save},
        {"service_opens_read_only_and_names_the_command", service_opens_read_only_and_names_the_command},
        {"conversion_reports_all_blockers_without_mutation",conversion_reports_all_blockers_without_mutation},
        {"conversion_bounds_messages_and_checks_the_whole_field",conversion_bounds_messages_and_checks_the_whole_field},
        {"conversion_work_is_linear", conversion_work_is_linear},
        {"conversion_preserves_user_records_and_erases_scan_evidence", conversion_preserves_user_records_and_erases_scan_evidence},
    });
}
