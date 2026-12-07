#include "diffzilla/literal_names.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/seed.hpp"
#include <algorithm>
#include <map>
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
} // namespace

std::string_view literal_name_status(LiteralNameStatus status) noexcept
{
    switch (status) {
    case LiteralNameStatus::Renamed: return "renamed";
    case LiteralNameStatus::Current: return "current";
    case LiteralNameStatus::Duplicate: return "duplicate";
    case LiteralNameStatus::Refused: return "refused";
    }
    return "refused";
}

LiteralNameSummary review_literal_names(const Project& project, const PeImage& image, std::string_view module_id,
                                        const NativeTaskControl* control)
{
    if (project.image.sha256 != image.sha256())
        throw ValidationError("Literal names require the mapping's original image");
    std::map<std::string_view, std::string_view> modules;
    for (const auto& c : project.contributions) modules.emplace(c.id, c.module_id);
    std::map<std::string_view, std::size_t> users;
    for (const auto& s : project.symbols) ++users[s.name];
    LiteralNameSummary summary;
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        if (symbol.kind != SymbolKind::Data || !symbol.rva || symbol.lead) continue;
        const auto parsed = diff::parse_real_literal_name(symbol.name);
        if (parsed.status != diff::RealNameStatus::Value) continue;
        if (!module_id.empty()) {
            const auto owner = modules.find(symbol.contribution_id);
            if (owner == modules.end() || owner->second != module_id) continue;
        }
        LiteralNameResult result;
        result.symbol = symbol.id;
        result.before = symbol.name;
        const auto width = parsed.width;
        const auto relocated = std::ranges::any_of(project.references, [&](const ProjectReference& r) {
            return r.state != ReferenceState::Rejected && r.source.value + 4 > symbol.rva->value &&
                   r.source.value < std::uint64_t(symbol.rva->value) + width;
        });
        if (symbol.size && *symbol.size != width)
            result.reason = "mapped size " + std::to_string(*symbol.size) + " differs from the named width " +
                            std::to_string(width);
        else if (!image.file_offset(*symbol.rva, width))
            result.reason = "no initialized original bytes";
        else if (relocated)
            result.reason = "a reference field overlaps the named value";
        else if (const auto bytes = image.read(*symbol.rva, width);
                 parsed.format == diff::RealNameFormat::Extended && [&] {
                     // The corpus pins VC6 names for normal values and zero only.
                     std::uint64_t value = 0;
                     for (unsigned n = 0; n < width; ++n) value |= std::uint64_t(std::to_integer<unsigned>(bytes[n])) << (8 * n);
                     const unsigned precision = width == 4 ? 23 : 52, exponent_bits = width == 4 ? 8 : 11;
                     const auto fraction = value & ((std::uint64_t{1} << precision) - 1);
                     return ((value >> precision) & ((std::uint64_t{1} << exponent_bits) - 1)) == 0 && fraction != 0;
                 }())
            result.reason = "subnormal VC6 value names lack compiler fixtures";
        else if (const auto computed = diff::real_literal_name(bytes, parsed.format)) {
            result.after = *computed;
            if (result.after == result.before) result.status = LiteralNameStatus::Current;
            else if (users[result.after] != 0) {
                result.status = LiteralNameStatus::Duplicate;
                result.reason = "another symbol already has the computed name";
            } else {
                result.status = LiteralNameStatus::Renamed;
                ++users[result.after];
            }
        } else
            result.reason = "stored bits have no supported value name";
        switch (result.status) {
        case LiteralNameStatus::Renamed: ++summary.renamed; break;
        case LiteralNameStatus::Current: ++summary.current; break;
        case LiteralNameStatus::Duplicate: ++summary.duplicates; break;
        case LiteralNameStatus::Refused: ++summary.refused; break;
        }
        summary.literals.push_back(std::move(result));
    }
    return summary;
}

void apply_literal_names(Project& draft, const PeImage& image, const LiteralNameSummary& summary)
{
    std::vector<std::pair<ProjectSymbol*, const LiteralNameResult*>> changes;
    for (const auto& result : summary.literals) {
        if (result.status != LiteralNameStatus::Renamed) continue;
        const auto symbol = std::ranges::find(draft.symbols, result.symbol, &ProjectSymbol::id);
        if (symbol == draft.symbols.end() || symbol->name != result.before)
            throw ValidationError("Reviewed literal changed before its name was applied: " + result.symbol);
        changes.emplace_back(&*symbol, &result);
    }
    if (changes.empty()) return;
    const auto source = derived_id(image.sha256(), "source", "literal-names");
    auto& sources = table(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    auto row = std::ranges::find_if(sources.rows, [&](const auto& r) { return !r.empty() && r[0] == source; });
    std::uint64_t record = 0;
    if (row == sources.rows.end()) {
        sources.rows.push_back({source, draft.image.name + "#literal-names", image.sha256(), "0"});
        row = std::prev(sources.rows.end());
    } else
        record = std::stoull((*row)[3]);
    auto& evidence = table(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                           {"id", "kind", "entity", "source", "record", "detail"});
    for (auto [symbol, result] : changes) {
        ++record;
        symbol->name = result->after;
        evidence.rows.push_back({derived_id(image.sha256(), "evidence-literal-name", symbol->id + ":" + result->after),
                                 "literal-name", symbol->id, source, std::to_string(record),
                                 "value name computed from the original bytes; was " + result->before});
    }
    (*row)[3] = std::to_string(record);
}

std::string literal_names_report(const LiteralNameSummary& summary)
{
    std::ostringstream out;
    out << summary.literals.size() << " value-named literals: " << summary.renamed << " renamed, " << summary.current
        << " current, " << summary.duplicates << " duplicate, " << summary.refused << " refused\n";
    for (const auto& r : summary.literals) {
        if (r.status == LiteralNameStatus::Current) continue;
        out << literal_name_status(r.status) << ' ' << r.symbol << ' ' << r.before;
        if (!r.after.empty()) out << " -> " << r.after;
        if (!r.reason.empty()) out << ": " << r.reason;
        out << '\n';
    }
    return out.str();
}
} // namespace diffzilla
