#include "diffzilla/literal_names.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "project_read_access.hpp"
#include "text_format.hpp"
#include <algorithm>
#include <map>
#include <set>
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

// A reference field, other than a struck-out one, that overlaps [start, end).
template<class References>
const ProjectReference* field_inside(const References& references, std::uint64_t start, std::uint64_t end)
{
    for (const auto& r : references)
        if (r.state != ReferenceState::Rejected && std::uint64_t{r.source.value} + 4 > start && r.source.value < end) return &r;
    return nullptr;
}

// Printable text before one terminator at the end: bytes for narrow text, code units for wide text.
bool printable_text(std::span<const std::byte> bytes, bool wide)
{
    const std::size_t unit = wide ? 2 : 1;
    if (bytes.size() < 2 * unit || bytes.size() % unit) return false;
    const auto value = [&](std::size_t at) {
        return wide ? std::to_integer<unsigned>(bytes[at]) | std::to_integer<unsigned>(bytes[at + 1]) << 8
                    : std::to_integer<unsigned>(bytes[at]);
    };
    for (std::size_t at = 0; at + unit < bytes.size(); at += unit) {
        const auto c = value(at);
        if (!((c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r')) return false;
    }
    return value(bytes.size() - unit) == 0;
}

// A literal renamed back to an earlier name needs a new evidence row, so a repeated key takes a suffix.
template<class Taken>
StableId literal_evidence_id(std::string_view sha256, const std::string& key, Taken taken)
{
    auto id = derived_id(sha256, "evidence-literal-name", key);
    for (unsigned attempt = 2; taken(id); ++attempt)
        id = derived_id(sha256, "evidence-literal-name", key + "#" + std::to_string(attempt));
    return id;
}

std::string literal_evidence_detail(bool string, const std::string& before)
{
    return std::string(string ? "string literal" : "value") + " name computed from the original bytes; was " + before;
}
} // namespace

std::string string_literal_support(std::string_view toolchain)
{
    if (toolchain_profile(toolchain).names == NameScheme::Microsoft) return {};
    return toolchain.empty() ? "not supported for this compiler: the project sets no compiler profile, and string literal names need msvc5 or msvc6"
                             : "not supported for this compiler: the profile is " + std::string(toolchain)
                                   + ", and string literal names need msvc5 or msvc6";
}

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
    require_microsoft_names(project.toolchain, "literal-names");
    std::map<std::string_view, std::string_view> modules;
    for (const auto& c : project.contributions) modules.emplace(c.id, c.module_id);
    // Computed names are added as they are planned, so the map owns its keys.
    std::map<std::string, std::size_t, std::less<>> users;
    for (const auto& s : project.symbols) ++users[s.name];
    LiteralNameSummary summary;
    summary.strings_unsupported = string_literal_support(project.toolchain);
    const auto count = [&](LiteralNameResult result) {
        auto& family = result.string ? summary.strings : summary.reals;
        ++family.total;
        switch (result.status) {
        case LiteralNameStatus::Renamed: ++summary.renamed; ++family.renamed; break;
        case LiteralNameStatus::Current: ++summary.current; ++family.current; break;
        case LiteralNameStatus::Duplicate: ++summary.duplicates; ++family.duplicates; break;
        case LiteralNameStatus::Refused: ++summary.refused; ++family.refused; break;
        }
        summary.literals.push_back(std::move(result));
    };
    const auto settle = [&](LiteralNameResult& result, std::string computed) {
        result.after = std::move(computed);
        if (result.after == result.before) result.status = LiteralNameStatus::Current;
        else if (users[result.after] != 0) {
            result.status = LiteralNameStatus::Duplicate;
            result.reason = "another symbol already has the computed name";
        } else {
            result.status = LiteralNameStatus::Renamed;
            ++users[result.after];
        }
    };
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        if (symbol.kind != SymbolKind::Data || !symbol.rva || symbol.lead) continue;
        const auto parsed = diff::parse_real_literal_name(symbol.name);
        const auto string = parsed.status == diff::RealNameStatus::Value || !summary.strings_unsupported.empty()
            ? std::nullopt : diff::parse_string_literal_name(symbol.name);
        if (parsed.status != diff::RealNameStatus::Value && !string) continue;
        if (!module_id.empty()) {
            const auto owner = modules.find(symbol.contribution_id);
            if (owner == modules.end() || owner->second != module_id) continue;
        }
        LiteralNameResult result;
        result.symbol = symbol.id;
        result.before = symbol.name;
        if (string) {
            result.string = true;
            const auto size = symbol.size.value_or(0);
            if (!size) result.reason = "no size";
            else if (size != string->length)
                result.reason = "mapped size " + std::to_string(size) + " differs from the length " + std::to_string(string->length)
                    + " in the name";
            else if (!image.file_offset(*symbol.rva, size)) result.reason = "no initialized original bytes";
            else if (field_inside(project.references, symbol.rva->value, std::uint64_t{symbol.rva->value} + size))
                result.reason = "a reference field lies inside the string";
            else settle(result, diff::string_literal_name(image.read(*symbol.rva, size), string->wide));
            count(std::move(result));
            continue;
        }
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
        else if (const auto bytes = image.read(*symbol.rva, width); std::ranges::equal(parsed.bytes(), bytes)) {
            // The name already gives the stored bytes. A VC6 name with bits below the stored width is what the
            // compiler emits, and its exact spelling can already be taken in the same object.
            result.after = result.before;
            result.status = LiteralNameStatus::Current;
        } else if (parsed.format == diff::RealNameFormat::Extended && [&] {
                     // The corpus pins VC6 names for normal values and zero only.
                     std::uint64_t value = 0;
                     for (unsigned n = 0; n < width; ++n) value |= std::uint64_t(std::to_integer<unsigned>(bytes[n])) << (8 * n);
                     const unsigned precision = width == 4 ? 23 : 52, exponent_bits = width == 4 ? 8 : 11;
                     const auto fraction = value & ((std::uint64_t{1} << precision) - 1);
                     return ((value >> precision) & ((std::uint64_t{1} << exponent_bits) - 1)) == 0 && fraction != 0;
                 }())
            result.reason = "subnormal VC6 value names lack compiler fixtures";
        else if (const auto computed = diff::real_literal_name(bytes, parsed.format))
            settle(result, *computed);
        else
            result.reason = "stored bits have no supported value name";
        count(std::move(result));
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
    std::set<std::string, std::less<>> taken;
    for (const auto& other : draft.extra_tables)
        if (metadata_kind(other.path) == MetadataKind::Evidence)
            for (const auto& existing : other.rows) if (!existing.empty()) taken.insert(existing[0]);
    for (auto [symbol, result] : changes) {
        ++record;
        symbol->name = result->after;
        const auto id = literal_evidence_id(image.sha256(), symbol->id + ":" + result->after,
                                            [&](const StableId& candidate) { return taken.contains(candidate); });
        taken.insert(id);
        evidence.rows.push_back({id,
                                 "literal-name", symbol->id, source, std::to_string(record),
                                 literal_evidence_detail(result->string, result->before)});
    }
    (*row)[3] = std::to_string(record);
}

std::string literal_names_report(const LiteralNameSummary& summary)
{
    std::ostringstream out;
    const auto counts = [&](const LiteralNameCounts& family) {
        out << family.renamed << " renamed, " << family.current << " current, " << family.duplicates << " duplicate, "
            << family.refused << " refused\n";
    };
    out << summary.reals.total << " value-named literals: ";
    counts(summary.reals);
    if (!summary.strings_unsupported.empty()) out << "String literal names: " << summary.strings_unsupported << '\n';
    else {
        out << summary.strings.total << " string literals: ";
        counts(summary.strings);
    }
    // Most string literals in a fresh mapping have no size: one line says so instead of thousands.
    std::size_t unsized = 0;
    for (const auto& r : summary.literals) {
        if (r.status == LiteralNameStatus::Current) continue;
        if (r.string && r.status == LiteralNameStatus::Refused && r.reason == "no size") { ++unsized; continue; }
        out << literal_name_status(r.status) << ' ' << r.symbol << ' ' << r.before;
        if (!r.after.empty()) out << " -> " << r.after;
        if (!r.reason.empty()) out << ": " << r.reason;
        out << '\n';
    }
    if (unsized)
        out << unsized << (unsized == 1 ? " string literal has" : " string literals have")
            << " no size, so the bytes were not checked. literal-names --symbol ID records a size.\n";
    return out.str();
}

namespace {
std::string va_text(const ProjectReadView& model, std::uint64_t rva) { return "VA " + detail::hex(model.image().image_base + rva); }

// The file bytes from an address to the end of its section's file data, at most `limit`.
std::uint64_t file_bytes_from(const PeImage& image, Rva start, std::uint64_t limit)
{
    for (const auto& section : image.sections()) {
        const auto stored = std::min(section.raw_size, loaded_section_size(section));
        if (start.value < section.rva || start.value >= std::uint64_t{section.rva} + stored) continue;
        return std::min<std::uint64_t>(limit, std::uint64_t{section.rva} + stored - start.value);
    }
    return 0;
}

const std::vector<std::string>* metadata_row(const ProjectReadView& model, MetadataKind kind, std::string_view id)
{
    for (const auto& table : model.extra_tables()) {
        if (metadata_kind(table.path) != kind) continue;
        for (const auto& row : table.rows) if (!row.empty() && row[0] == id) return &row;
    }
    return nullptr;
}
} // namespace

StringLiteralNaming plan_string_literal_name(const ProjectReadView& model, const PeImage& image, std::string_view symbol_id,
                                             bool wide)
{
    constexpr std::uint64_t search_limit = 64 * 1024;
    StringLiteralNaming plan;
    plan.symbol = symbol_id;
    plan.wide = wide;
    const auto* symbol = find_by_id(nullptr, model.symbols(), symbol_id);
    if (!symbol) throw ValidationError("No symbol has the identity " + std::string(symbol_id));
    if (model.image().sha256 != image.sha256()) throw ValidationError("String literal names require the mapping's original image");
    plan.before = symbol->name;
    const auto refuse = [&](std::string reason) { plan.refusal = std::move(reason); return plan; };
    if (symbol->kind != SymbolKind::Data) return refuse("Only a data symbol can be named as a string literal.");
    if (!symbol->rva || symbol->absolute_value) return refuse("The symbol has no address in the original.");
    const auto start = *symbol->rva;
    const std::uint64_t unit = wide ? 2 : 1;
    std::vector<std::byte> bytes;
    if (symbol->size) {
        plan.length = *symbol->size;
        if (!plan.length) return refuse("The symbol's size is zero.");
        if (plan.length % unit) return refuse("A wide string needs an even size.");
        if (!image.file_offset(start, plan.length))
            return refuse("The original file has no bytes for all " + std::to_string(plan.length) + " bytes at "
                          + va_text(model, start.value) + ".");
        bytes = image.read(start, plan.length);
    } else {
        const auto available = file_bytes_from(image, start, search_limit);
        if (!available) return refuse("The original file has no bytes at " + va_text(model, start.value) + ".");
        const auto read = image.read(start, available);
        for (std::uint64_t at = 0; at + unit <= read.size(); at += unit) {
            if (read[at] != std::byte{0} || (wide && read[at + 1] != std::byte{0})) continue;
            plan.length = at + unit;
            break;
        }
        if (!plan.length)
            return refuse(std::string("No ") + (wide ? "zero word" : "zero byte") + " ends the text in the "
                          + std::to_string(available) + " file bytes after " + va_text(model, start.value) + ".");
        bytes.assign(read.begin(), read.begin() + static_cast<std::ptrdiff_t>(plan.length));
        plan.records_size = true;
    }
    plan.text = printable_text(bytes, wide);
    plan.after = diff::string_literal_name(bytes, wide);
    // Read the bytes first, so a caller can tell text from other data even when the profile refuses.
    if (const auto support = string_literal_support(model.toolchain()); !support.empty())
        return refuse("String literal names are " + support + ".");
    const auto end = std::uint64_t{start.value} + plan.length;
    if (const auto* field = field_inside(model.references(), start.value, end))
        return refuse("A reference field at " + va_text(model, field->source.value) + " lies inside the string.");
    if (plan.after != plan.before)
        for (const auto& other : model.symbols())
            if (other.name == plan.after && other.id != symbol->id)
                return refuse("Another symbol already has the name " + plan.after + ": " + other.id + ".");
    if (plan.after == plan.before && !plan.records_size) return plan;
    if (plan.records_size) {
        const auto growth = plan_symbol_growth(model, symbol_id, plan.length);
        if (growth.blocker) {
            plan.blocker = growth.blocker;
            return refuse("The string needs " + std::to_string(end - growth.allocation_end) + " more bytes. "
                          + growth.blocker->reason);
        }
        plan.grown = growth.grown;
        plan.removed_claims = symbol_growth_claims_text(growth);
        plan.operations = growth.operations;
    }
    SymbolPatch patch;
    if (plan.after != plan.before) patch.name = plan.after;
    if (plan.records_size) patch.size = plan.length;
    plan.operations.emplace_back(SymbolOperation{plan.symbol, EditMode::Update, std::move(patch)});
    if (plan.after == plan.before) return plan;
    // The same source and evidence rows as the bulk check writes.
    const auto source = derived_id(image.sha256(), "source", "literal-names");
    std::uint64_t record = 1;
    if (const auto* row = metadata_row(model, MetadataKind::Source, source); row && row->size() > 3) {
        record = std::stoull((*row)[3]) + 1;
        plan.operations.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Update,
                                                       {{"records", std::to_string(record)}}});
    } else
        plan.operations.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Add,
            {{"label", model.image().name + "#literal-names"}, {"sha256", image.sha256()}, {"records", "1"}}});
    const auto evidence = literal_evidence_id(image.sha256(), symbol->id + ":" + plan.after, [&](const StableId& candidate) {
        return metadata_row(model, MetadataKind::Evidence, candidate) != nullptr;
    });
    plan.operations.emplace_back(MetadataOperation{MetadataKind::Evidence, evidence, EditMode::Add,
        {{"kind", "literal-name"}, {"entity", symbol->id}, {"source", source}, {"record", std::to_string(record)},
         {"detail", literal_evidence_detail(true, plan.before)}}});
    return plan;
}

StringLiteralNaming plan_string_literal_name(const Project& project, const PeImage& image, std::string_view symbol_id, bool wide)
{
    return plan_string_literal_name(detail::ProjectReadAccess::borrow(project), image, symbol_id, wide);
}

std::string string_literal_naming_report(const StringLiteralNaming& plan)
{
    std::ostringstream out;
    if (!plan.refusal.empty()) out << "refused " << plan.symbol << ' ' << plan.before << ": " << plan.refusal << '\n';
    else if (plan.operations.empty()) out << "current " << plan.symbol << ' ' << plan.before << '\n';
    else {
        out << (plan.after == plan.before ? "sized " : "renamed ") << plan.symbol << ' ' << plan.before;
        if (plan.after != plan.before) out << " -> " << plan.after;
        out << " (" << plan.length << " bytes" << (plan.records_size ? ", size recorded" : "") << ")\n";
        if (plan.grown) out << "The allocation grew by " << plan.grown << (plan.grown == 1 ? " byte" : " bytes") << " to fit the symbol.\n";
        if (!plan.removed_claims.empty()) out << plan.removed_claims << '\n';
    }
    if (!plan.refusal.empty() || plan.text) return out.str();
    out << "The bytes are not printable text.\n";
    return out.str();
}
} // namespace diffzilla
