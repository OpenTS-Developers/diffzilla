#include "diffzilla/import_names.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/pe_imports.hpp"
#include "text_format.hpp"
#include "import_library_descriptor.hpp"
#include <algorithm>
#include <exception>
#include <map>
#include <set>
#include <sstream>

namespace diffzilla
{
namespace
{
std::string lower(std::string_view text)
{
    std::string out(text);
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}
// A library can give an import any bytes as its name, but the mapping's text and the reports cannot show them all.
void check_name(const std::string& name, const std::string& imported)
{
    constexpr std::string_view prefix = "__imp_";
    const auto symbol = std::string_view(name).substr(name.starts_with(prefix) ? prefix.size() : 0);
    const bool blank = symbol.find_first_not_of(' ') == symbol.npos;
    bool text = std::ranges::none_of(name, [](unsigned char c) { return c < 32 || c == 127; });
    try { validate_metadata_text(name); } catch (const ValidationError&) { text = false; }
    if (blank || !text)
        throw ValidationError("The library gives " + imported + (blank ? " a blank name" : " the name " + detail::printable_name(name) +
                              ", which has control characters or is not UTF-8") + ". Nothing was renamed.");
}
struct LongImport {
    std::string symbol, descriptor, name;
    std::optional<std::uint16_t> ordinal;
};
std::optional<LongImport> long_import(const diff::Object& object)
{
    const auto sections = object.sections();
    const auto symbols = object.symbols();
    const diff::Symbol* imported = nullptr;
    LongImport out;
    for (const auto& symbol : symbols) {
        if (symbol.location == diff::Location::Defined && symbol.section && symbol.name.starts_with("__imp_") &&
            sections[*symbol.section].name == ".idata$5") {
            if (imported || symbol.storage_class != 2 || symbol.function())
                return std::nullopt;
            imported = &symbol;
        } else if (symbol.location == diff::Location::Undefined && symbol.name.starts_with("__IMPORT_DESCRIPTOR_")) {
            if (symbol.storage_class != 2 || symbol.weak || (!out.descriptor.empty() && out.descriptor != symbol.name))
                return std::nullopt;
            out.descriptor = symbol.name;
        }
    }
    if (!imported || out.descriptor.empty())
        return std::nullopt;
    const auto& slot = sections[*imported->section];
    if (!(slot.characteristics & 0x40) || (slot.characteristics & (0x80 | 0x200 | 0x800)))
        return std::nullopt;
    const auto bytes = object.bytes(slot);
    if (bytes.size() < 4 || imported->value > bytes.size() - 4)
        return std::nullopt;
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n)
        value |= std::to_integer<std::uint32_t>(bytes[imported->value + n]) << (8 * n);
    const diff::Relocation* expression = nullptr;
    for (const auto& field : slot.relocations) {
        if (!field.raw_type)
            continue;
        if (!field.width)
            return std::nullopt;
        if (field.offset < std::uint64_t(imported->value) + 4 &&
            std::uint64_t(field.offset) + field.width > imported->value) {
            if (expression || field.offset != imported->value || field.raw_type != 7 || field.width != 4)
                return std::nullopt;
            expression = &field;
        }
    }
    out.symbol = imported->name;
    if (!expression) {
        if (!(value & 0x80000000u) || (value & 0x7fff0000u))
            return std::nullopt;
        out.ordinal = static_cast<std::uint16_t>(value);
        return out;
    }
    if (expression->target >= symbols.size())
        return std::nullopt;
    const auto& target = symbols[expression->target];
    if (target.location != diff::Location::Defined || !target.section || target.function() ||
        (target.storage_class != 2 && target.storage_class != 3) || sections[*target.section].name != ".idata$6")
        return std::nullopt;
    const auto& name_section = sections[*target.section];
    if (!(name_section.characteristics & 0x40) || (name_section.characteristics & (0x80 | 0x200 | 0x800)))
        return std::nullopt;
    const auto names = object.bytes(name_section);
    // A relocated DWORD is an expression, even when its addend has the high bit.
    const auto at = std::int64_t(target.value) + static_cast<std::int32_t>(value);
    if (at < 0 || names.size() < 3 || std::uint64_t(at) > names.size() - 3)
        return std::nullopt;
    for (auto n = static_cast<std::size_t>(at) + 2; n < names.size(); ++n) {
        const auto c = std::to_integer<char>(names[n]);
        if (!c)
            return out.name.empty() ? std::nullopt : std::optional{out};
        if (out.name.size() == 512)
            return std::nullopt;
        out.name += c;
    }
    return std::nullopt;
}
CsvDocument& table(Project& project, std::string_view prefix, std::string path, std::vector<std::string> header)
{
    for (auto& document : project.extra_tables)
        if (document.path.starts_with(prefix))
            return document;
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.back();
}
} // namespace

std::string_view import_name_status(ImportNameStatus status) noexcept
{
    switch (status) {
    case ImportNameStatus::Renamed:
        return "renamed";
    case ImportNameStatus::Current:
        return "current";
    case ImportNameStatus::Unmatched:
        return "unmatched";
    case ImportNameStatus::Ambiguous:
        return "ambiguous";
    case ImportNameStatus::Conflict:
        return "conflict";
    case ImportNameStatus::Unmapped:
        return "unmapped";
    }
    return "unmatched";
}

ImportNameSummary rename_imports(Project& draft, const PeImage& image, const diff::Archive& public_library,
                                 std::string_view public_label, const NativeTaskControl* control)
{
    const auto image_base = image.image_base(), image_size = image.image_size();
    if (draft.image.sha256 != image.sha256() || draft.image.image_base != image_base ||
        draft.image.image_size != image_size)
        throw ValidationError("Import names require the mapping's original image");
    detail::task_checkpoint(control);
    // Retain the archive, label and observer before member parsing can call
    // external code. A callback may replace the caller's handles or control.
    const auto library = public_library;
    const std::string library_label(public_label);
    NativeTaskControl owned_control;
    std::exception_ptr observer_error;
    if (control) {
        owned_control.stop_token = control->stop_token;
        if (control->progress)
            owned_control.progress = [progress = control->progress, &observer_error](const NativeTaskProgress& update) {
                try {
                    progress(update);
                } catch (...) {
                    observer_error = std::current_exception();
                    throw;
                }
            };
    }
    control = &owned_control;
    // Preserve cancellation during source capture. Mapping progress remains at
    // the operation's existing boundaries while its mutable draft is in use.
    NativeTaskControl import_control;
    if (control)
        import_control.stop_token = control->stop_token;
    const auto imports = inspect_pe_imports(image, {}, &import_control);
    const auto imported_entries = read_imports(imports, &import_control);
    ImportNameSummary summary;
    summary.library_sha256 = library.sha256();
    // Only i386 short-import records, OMF import definitions and long-format import
    // objects are evidence; archive offsets, linker indexes and member names are not.
    struct Match {
        std::string symbol, member;
        bool ambiguous_descriptor = false;
    };
    // One executable can import a DLL under two spellings, from two libraries with different names for its
    // functions. A linker writes the spelling of the library, so a definition serves the imports with its own
    // spelling. Without one, a COFF library serves every spelling, as the case can change on the way; an OMF
    // library serves none, because WLINK copies the DLL name unchanged.
    std::map<std::string, std::set<std::string>> spellings;
    for (const auto& entry : imported_entries) spellings[lower(entry.library)].insert(entry.library);
    const auto served = [&](const std::string& dll, bool omf) -> std::set<std::string> {
        const auto found = spellings.find(lower(dll));
        if (found == spellings.end()) return {};
        if (found->second.contains(dll)) return {dll};
        return omf ? std::set<std::string>{} : found->second;
    };
    using ByName = std::pair<std::string, std::string>;
    using ByOrdinal = std::pair<std::string, std::uint16_t>;
    std::map<ByName, std::vector<Match>> names;
    std::map<ByOrdinal, std::vector<Match>> ordinals;
    std::map<std::string, std::set<std::string>> descriptors;
    std::set<std::string> refused_descriptors;
    bool incomplete_descriptors = false;
    std::vector<std::pair<LongImport, std::string>> pending;
    const auto members = library.members();
    for (std::size_t index = 0; index < members.size(); ++index) {
        detail::task_checkpoint(control);
        const auto& member = members[index];
        if (member.kind == diff::ArchiveMemberKind::ShortImport && member.import &&
            (member.import->machine == 0x14c || member.import->omf)) {
            const auto& imported = *member.import;
            const Match match{"__imp_" + imported.symbol, member.identity};
            for (const auto& dll : served(imported.dll, imported.omf)) {
                if (imported.by_ordinal())
                    ordinals[{dll, imported.ordinal_or_hint}].push_back(match);
                else
                    names[{dll, imported.import_name}].push_back(match);
            }
        } else if (member.kind == diff::ArchiveMemberKind::CoffObject ||
                   member.kind == diff::ArchiveMemberKind::Unsupported) {
            observer_error = {};
            try {
                if (const auto descriptor = detail::inspect_import_descriptor(library.bytes(index), control)) {
                    descriptors[descriptor->symbol].insert(descriptor->library);
                } else if (member.kind == diff::ArchiveMemberKind::CoffObject) {
                    const auto object = library.object(index, {}, control);
                    for (const auto& symbol : object.symbols())
                        if (symbol.storage_class == 2 && symbol.name.starts_with("__IMPORT_DESCRIPTOR_") &&
                            (symbol.location == diff::Location::Defined ||
                             symbol.location == diff::Location::Absolute || symbol.location == diff::Location::Common))
                            refused_descriptors.insert(symbol.name);
                    if (auto imported = long_import(object))
                        pending.emplace_back(std::move(*imported), member.identity);
                }
                if (observer_error)
                    std::rethrow_exception(observer_error);
            } catch (const detail::ImportDescriptorRefusal& error) {
                if (observer_error)
                    std::rethrow_exception(observer_error);
                if (error.symbol.empty())
                    incomplete_descriptors = true;
                else
                    refused_descriptors.insert(error.symbol);
            } catch (const ValidationError&) {
                if (observer_error)
                    std::rethrow_exception(observer_error);
                continue; // Malformed ordinary members are not definitions.
            } catch (...) {
                if (observer_error)
                    std::rethrow_exception(observer_error);
                throw;
            }
        }
    }
    for (const auto& [imported, member] : pending) {
        detail::task_checkpoint(control);
        const auto found = descriptors.find(imported.descriptor);
        if (found == descriptors.end())
            continue;
        std::set<std::string> libraries;
        for (const auto& dll : found->second) libraries.insert(lower(dll));
        const Match match{imported.symbol, member,
                          libraries.size() != 1 || incomplete_descriptors ||
                              refused_descriptors.contains(imported.descriptor)};
        for (const auto& written : found->second)
            for (const auto& dll : served(written, false)) {
                if (imported.ordinal)
                    ordinals[{dll, *imported.ordinal}].push_back(match);
                else
                    names[{dll, imported.name}].push_back(match);
            }
    }
    if (draft.image.sha256 != imports.sha256() || draft.image.image_base != image_base ||
        draft.image.image_size != image_size)
        throw ValidationError("The draft image changed while the import library was being read");
    std::map<std::string_view, std::size_t> name_users;
    for (const auto& symbol : draft.symbols)
        ++name_users[symbol.name];
    std::vector<std::pair<ProjectSymbol*, std::size_t>> renames; // Results may still grow.
    for (const auto& entry : imported_entries) {
        detail::task_checkpoint(control);
        auto& result = summary.imports.emplace_back();
        result.slot = entry.slot;
        result.library = entry.library;
        result.imported = entry.ordinal ? std::string{} : entry.name;
        result.ordinal = entry.ordinal;
        // The seeded address-table symbol owns no allocation.
        std::vector<ProjectSymbol*> owners;
        for (auto& symbol : draft.symbols)
            if (symbol.rva && *symbol.rva == entry.slot && symbol.contribution_id.empty() &&
                symbol.binding == SymbolBinding::External && symbol.kind == SymbolKind::Data)
                owners.push_back(&symbol);
        if (owners.size() != 1) {
            result.status = ImportNameStatus::Unmapped;
            ++summary.unmapped;
            continue;
        }
        result.symbol = owners.front()->id;
        result.before = owners.front()->name;
        const std::vector<Match>* matches = nullptr;
        if (entry.ordinal) {
            if (const auto at = ordinals.find({entry.library, *entry.ordinal}); at != ordinals.end())
                matches = &at->second;
        } else if (const auto at = names.find({entry.library, entry.name}); at != names.end())
            matches = &at->second;
        if (!matches) {
            result.status = ImportNameStatus::Unmatched;
            ++summary.unmatched;
            continue;
        }
        std::set<std::string> proposed;
        bool ambiguous_descriptor = false;
        for (const auto& match : *matches) {
            proposed.insert(match.symbol);
            ambiguous_descriptor |= match.ambiguous_descriptor;
        }
        if (proposed.size() != 1 || ambiguous_descriptor) {
            result.status = ImportNameStatus::Ambiguous;
            ++summary.ambiguous;
            continue;
        }
        result.after = *proposed.begin();
        result.member = matches->front().member;
        check_name(result.after, entry.library + " " + (entry.ordinal ? "ordinal " + std::to_string(*entry.ordinal) : entry.name));
        if (result.after == result.before) {
            result.status = ImportNameStatus::Current;
            ++summary.current;
            continue;
        }
        if (name_users[result.after] != 0) {
            result.status = ImportNameStatus::Conflict;
            ++summary.conflicts;
            continue;
        }
        result.status = ImportNameStatus::Renamed;
        ++summary.renamed;
        ++name_users[result.after];
        renames.emplace_back(owners.front(), summary.imports.size() - 1);
    }
    if (renames.empty())
        return summary;
    // One source per library digest; record numbers only grow across runs.
    const auto source = derived_id(imports.sha256(), "source", "import-names:" + summary.library_sha256);
    auto& sources = table(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    auto row = std::ranges::find_if(sources.rows, [&](const auto& r) { return !r.empty() && r[0] == source; });
    std::uint64_t record = 0;
    if (row == sources.rows.end()) {
        sources.rows.push_back({source, std::string(library_label) + "#import-names", summary.library_sha256, "0"});
        row = std::prev(sources.rows.end());
    } else
        record = std::stoull((*row)[3]);
    auto& evidence = table(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                           {"id", "kind", "entity", "source", "record", "detail"});
    for (auto [symbol, index] : renames) {
        const auto* result = &summary.imports[index];
        ++record;
        symbol->name = result->after;
        const auto imported = result->ordinal ? "ordinal " + std::to_string(*result->ordinal) : result->imported;
        auto id = derived_id(imports.sha256(), "evidence-import-name",
                             detail::hex(result->slot.value) + ":" + summary.library_sha256);
        evidence.rows.push_back({std::move(id), "import-name", symbol->id, source, std::to_string(record),
                                 result->library + " " + imported + " is " + result->after +
                                     " in an object in a library " + result->member + "; was " +
                                     result->before});
    }
    (*row)[3] = std::to_string(record);
    return summary;
}

std::string import_names_report(const ImportNameSummary& summary)
{
    std::ostringstream out;
    out << summary.imports.size() << " imports: " << summary.renamed << " renamed, " << summary.current << " current, "
        << summary.unmatched << " unmatched, " << summary.ambiguous << " ambiguous, " << summary.conflicts
        << " conflicting, " << summary.unmapped << " unmapped\n";
    for (const auto& result : summary.imports) {
        if (result.status == ImportNameStatus::Current)
            continue;
        out << import_name_status(result.status) << ' ' << detail::hex(result.slot.value) << ' ' << result.library
            << ' ' << (result.ordinal ? "ordinal " + std::to_string(*result.ordinal) : result.imported);
        if (!result.before.empty())
            out << ' ' << result.before;
        if (!result.after.empty())
            out << " -> " << result.after;
        out << '\n';
    }
    return out.str();
}
} // namespace diffzilla
