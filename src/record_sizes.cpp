#include "diffzilla/record_sizes.hpp"
#include "diffzilla/diff_records.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diff_project.hpp"
#include "diff_project_weak.hpp"
#include "switch_storage_v2.hpp"
#include <algorithm>
#include <sstream>

namespace diffzilla
{
namespace
{
CsvDocument& table(Project& project, std::string_view prefix, std::string path, std::vector<std::string> header)
{
    for (auto& document : project.extra_tables)
        if (document.path.starts_with(prefix))
            return document;
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.back();
}
bool record_candidate(std::string_view name)
{
    return name.starts_with("??_R1") || name.starts_with("??_R3") || name.starts_with("??_R4");
}
} // namespace

std::string_view record_size_status(RecordSizeStatus status) noexcept
{
    switch (status) {
    case RecordSizeStatus::Sized: return "sized";
    case RecordSizeStatus::Current: return "current";
    case RecordSizeStatus::Conflict: return "conflict";
    case RecordSizeStatus::Refused: return "refused";
    }
    return "refused";
}

RecordSizeSummary review_record_sizes(const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                      std::string_view module_id, const NativeTaskControl* control)
{
    const auto& profile = model.toolchain();
    if (!toolchain_profile(profile).fixed_rtti_records)
        throw ValidationError("Record sizes require toolchain msvc5 or msvc6");
    if (model.image().sha256 != image.sha256())
        throw ValidationError("Record sizes require the mapping's original image");
    RecordSizeSummary summary;
    summary.profile = profile;
    diff::ProjectWeakReads weak_reads; // read the weak model once, not once per symbol
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        if (symbol.kind != SymbolKind::Data || !symbol.rva || symbol.contribution_id.empty() ||
            !record_candidate(symbol.name))
            continue;
        if (!module_id.empty()) {
            const auto contributions = model.contributions();
            const auto owner = std::ranges::find(contributions, symbol.contribution_id, &Contribution::id);
            if (owner == contributions.end() || owner->module_id != module_id) continue;
        }
        RecordSizeResult result;
        result.symbol = symbol.id;
        result.name = symbol.name;
        result.mapped = symbol.size;
        try {
            const auto input = diff::project_symbol_input(model, image, listing, symbol.id, {}, control, true, {}, {},
                                                          nullptr, nullptr, nullptr, nullptr, nullptr, &weak_reads);
            const auto scope = diff::capture_data_record_scope(input, profile, control);
            if (!scope || !scope->fixed_size()) {
                result.reason = "Name is outside the confirmed fixed-record grammar";
                continue; // Not a supported record at all; nothing to report.
            }
            result.size = *scope->fixed_size();
            result.reason = std::string(scope->explanation());
            if (symbol.size)
                result.status = *symbol.size == result.size ? RecordSizeStatus::Current : RecordSizeStatus::Conflict;
            else if (scope->state() == diff::RecordScopeState::Profile)
                result.status = RecordSizeStatus::Sized;
        } catch (const ValidationError& error) {
            result.reason = error.what();
        }
        switch (result.status) {
        case RecordSizeStatus::Sized: ++summary.sized; break;
        case RecordSizeStatus::Current: ++summary.current; break;
        case RecordSizeStatus::Conflict: ++summary.conflicts; break;
        case RecordSizeStatus::Refused: ++summary.refused; break;
        }
        summary.records.push_back(std::move(result));
    }
    return summary;
}

void apply_record_sizes(Project& draft, const PeImage& image, const RecordSizeSummary& summary)
{
    std::vector<std::pair<ProjectSymbol*, const RecordSizeResult*>> changes;
    for (const auto& result : summary.records) {
        if (result.status != RecordSizeStatus::Sized) continue;
        const auto symbol = std::ranges::find(draft.symbols, result.symbol, &ProjectSymbol::id);
        if (symbol == draft.symbols.end() || symbol->size)
            throw ValidationError("Reviewed record changed before its size was applied: " + result.symbol);
        changes.emplace_back(&*symbol, &result);
    }
    if (changes.empty()) return;
    const auto source = derived_id(image.sha256(), "source", "record-sizes");
    auto& sources = table(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    auto row = std::ranges::find_if(sources.rows, [&](const auto& r) { return !r.empty() && r[0] == source; });
    std::uint64_t record = 0;
    if (row == sources.rows.end()) {
        sources.rows.push_back({source, draft.image.name + "#record-sizes", image.sha256(), "0"});
        row = std::prev(sources.rows.end());
    } else
        record = std::stoull((*row)[3]);
    auto& evidence = table(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                           {"id", "kind", "entity", "source", "record", "detail"});
    for (auto [symbol, result] : changes) {
        ++record;
        symbol->size = result->size;
        evidence.rows.push_back({derived_id(image.sha256(), "evidence-record-size", symbol->id), "record-size",
                                 symbol->id, source, std::to_string(record),
                                 summary.profile + " fixed RTTI record of " + std::to_string(result->size) +
                                     " bytes; was unsized"});
    }
    (*row)[3] = std::to_string(record);
}

bool apply_record_sizes(ProjectEditor& editor, const PeImage& image, const RecordSizeSummary& summary)
{
    try {
        return editor.apply("Size RTTI records", [&](Project& draft) { apply_record_sizes(draft, image, summary); }, nullptr, &image);
    } catch (const detail::StaleStorageProof& stale) {
        const auto& project = editor.draft();
        const auto rows = detail::storage_proof_rows(project);
        std::string names;
        std::size_t count = 0;
        for (const auto& result : summary.records) {
            if (result.status != RecordSizeStatus::Sized) continue;
            const auto before = std::ranges::find(project.symbols, result.symbol, &ProjectSymbol::id);
            if (before == project.symbols.end()) continue;
            auto after = *before;
            after.size = result.size;
            const detail::ResizedSymbol resized{&*before, &after};
            if (detail::storage_size_use(project, rows, std::span(&resized, 1)) == detail::StorageSizeUse::None) continue;
            if (++count <= 8) names += (count > 1 ? ", " : "") + result.name;
        }
        if (!count) throw;
        if (count > 8) names += " and " + std::to_string(count - 8) + " more";
        throw detail::StaleStorageProof(std::string(stale.what()) + " record-sizes does not renew storage proofs. Set the sizes of "
            "these records first, with an edit request and the original image: " + names
            + ". That edit can prove the owner again, unless the record overlaps the owner's storage.");
    }
}

std::string record_sizes_report(const RecordSizeSummary& summary)
{
    std::ostringstream out;
    out << summary.records.size() << " RTTI records (" << summary.profile << "): " << summary.sized << " sized, "
        << summary.current << " current, " << summary.conflicts << " conflicting, " << summary.refused << " refused\n";
    for (const auto& result : summary.records) {
        if (result.status == RecordSizeStatus::Current) continue;
        out << record_size_status(result.status) << ' ' << result.name << ' ' << result.symbol;
        if (result.size) out << " profile " << result.size;
        if (result.mapped) out << " mapped " << *result.mapped;
        if (result.status != RecordSizeStatus::Sized) out << ": " << result.reason;
        out << '\n';
    }
    return out.str();
}
} // namespace diffzilla
