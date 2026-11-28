#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/reference.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {
struct Context {
    std::unordered_map<std::string_view, const Contribution*> owners;
    std::unordered_set<std::string_view> targets;
    std::string scanner;
    Context(const Project& p, const NativeTaskControl* control, RelocationConversionWork* work = nullptr)
        : scanner(derived_id(p.image.sha256, "source", "scan") + ":") {
        owners.reserve(p.contributions.size()); targets.reserve(p.symbols.size());
        for (const auto& owner : p.contributions) {
            detail::task_checkpoint(control); if (work) ++work->allocations_examined;
            owners.emplace(owner.id, &owner);
        }
        for (const auto& symbol : p.symbols) { detail::task_checkpoint(control); targets.insert(symbol.id); }
    }
    bool has_target(const ProjectReference& r) const {
        return r.target_id.starts_with("anchor:") ? owners.contains(std::string_view(r.target_id).substr(7))
            : targets.contains(r.target_id);
    }
    bool classify(const ProjectReference& r, UndecidedRelocations& count) const {
        const auto owner = owners.find(r.contribution_id);
        if (owner == owners.end()) ++count.without_owner;
        else if (owner->second->kind == SectionKind::Code) ++count.in_code;
        else ++count.in_data;
        // A dangling saved target may be a decision that an older reader flagged.
        // Preserve it conservatively; only untouched scanner proposals may go.
        if (!r.provenance.starts_with(scanner)) { ++count.hand_added; return true; }
        if (!r.target_id.empty() && !has_target(r)) { ++count.dangling_decision; return true; }
        if (owner == owners.end()) { ++count.scanner_without_owner; return false; }
        if (owner->second->kind == SectionKind::Code) { ++count.scanner_code; return true; }
        ++count.scanner_data; return false;
    }
};
}

UndecidedRelocations relocation_conversion_preview(const Project& project, const NativeTaskControl* control)
{
    const Context context(project, control);
    UndecidedRelocations result;
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        if (reference.state == ReferenceState::Unresolved) context.classify(reference, result);
        else if (reference.state == ReferenceState::Accepted && !context.has_target(reference)) ++result.existing_without_target;
    }
    return result;
}

UndecidedRelocations undecided_relocations(const Project& project, const NativeTaskControl* control)
{
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        if (reference.state == ReferenceState::Unresolved) return relocation_conversion_preview(project, control);
    }
    return {};
}

UndecidedRelocations convert_undecided_relocations(Project& project, const NativeTaskControl* control,
                                                 RelocationConversionWork* work)
{
    if (work) *work = {};
    const Context context(project, control, work);
    const ReferenceBinder binder(project);
    UndecidedRelocations result;
    std::unordered_set<StableId> removed;
    std::vector<StableId> assigned(project.references.size());
    std::vector<std::string> blockers;
    std::size_t blocker_count=0;
    constexpr std::size_t blocker_sample=64;
    // Plan the complete conversion before changing any record.
    for(std::size_t n=0;n<project.references.size();++n) {
        const auto& reference=project.references[n];
        detail::task_checkpoint(control); if(work) ++work->references_examined;
        if(reference.state!=ReferenceState::Unresolved) {
            if(reference.state==ReferenceState::Accepted && !context.has_target(reference)) ++result.existing_without_target;
            continue;
        }
        if(!context.classify(reference,result)) {removed.insert(reference.id);continue;}
        if(!reference.contribution_id.empty()) continue;
        const auto owner=binder.owner(reference.source);
        const auto at=owner?context.owners.find(*owner):context.owners.end();
        if(at!=context.owners.end() && std::uint64_t(reference.source.value)+4<=std::uint64_t(at->second->rva.value)+at->second->size) assigned[n]=*owner;
        else {
            ++blocker_count;
            if(blockers.size()<blocker_sample) blockers.push_back(reference.id);
        }
    }
    if(blocker_count) {
        std::string ids;
        for(const auto& id:blockers) {if(!ids.empty())ids+=", ";ids+=detail::quote_toml_string(id);}
        throw ValidationError(std::to_string(blocker_count)+" relocations have no allocation that covers the whole field. "
            "Showing "+std::to_string(blockers.size())+" of "+std::to_string(blocker_count)+": "+ids+". "
            "Give each field an allocation, or strike it out. To strike these out by ID, put this request in REQUEST.toml "
            "(use Mapping snapshot from diffzilla inspect PROJECT for base_digest):\n"
            "schema_version = 1\ndescription = \"Strike out relocations without an owner\"\nbase_digest = "
            +detail::quote_toml_string(project.digest)+"\n[[edit]]\nop = \"decide\"\nid = ["+ids+"]\nstate = \"rejected\"\nRun diffzilla edit "
            "PROJECT --changes REQUEST.toml, then diffzilla convert-relocations PROJECT. For any "
            "relocations this list omits, use the relocation list to give them allocations or strike them out before converting again.");
    }
    std::size_t kept_references=0;
    for(std::size_t n=0;n<project.references.size();++n) {
        auto& reference=project.references[n];
        detail::task_checkpoint(control);if(work) ++work->references_examined;
        if(removed.contains(reference.id))continue;
        if(reference.state==ReferenceState::Unresolved) {
            if(reference.contribution_id.empty()) reference.contribution_id=std::move(assigned[n]);
            reference.state=ReferenceState::Accepted;
        }
        if(kept_references!=n) project.references[kept_references]=std::move(reference);
        ++kept_references;
    }
    project.references.resize(kept_references);
    for (auto& table : project.extra_tables) {
        const bool evidence = table.path.starts_with("evidence/");
        const auto column = evidence ? 2u : table.path.starts_with("aliases/") ? 1u : static_cast<unsigned>(table.header.size());
        // Erase scan evidence with its proposal; source record numbers are explicit.
        std::size_t kept = 0;
        for (std::size_t index = 0; index < table.rows.size(); ++index) {
            auto& row = table.rows[index];
            detail::task_checkpoint(control); if (work) ++work->auxiliary_rows_examined;
            if (column < row.size() && removed.contains(row[column])) {
                if (evidence && row.size() > 1 && row[1] == "scan") continue;
                row[column].clear();
            }
            if (kept != index) table.rows[kept] = std::move(row);
            ++kept;
        }
        table.rows.resize(kept);
    }
    std::erase_if(project.diagnostics, [&](const auto& diagnostic) {
        detail::task_checkpoint(control); if (work) ++work->diagnostics_examined;
        return removed.contains(diagnostic.entity_id);
    });
    return result;
}

std::string relocation_conversion_required_message(const UndecidedRelocations& counts)
{
    return "This project has " + std::to_string(counts.total())
        + " undecided relocations from an older version. Convert them first: diffzilla convert-relocations PROJECT";
}

void require_converted_relocations(const Project& project)
{
    const auto counts = undecided_relocations(project);
    if (counts.total()) throw ValidationError(relocation_conversion_required_message(counts));
}
} // namespace diffzilla
