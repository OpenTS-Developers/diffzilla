#include "text_format.hpp"
#include "format_constants.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/pe_imports.hpp"

#include <algorithm>

namespace diffzilla {
namespace {

constexpr std::string_view table_section_name = ".idata$5";

[[noreturn]] void refuse(const std::string& message)
{
    throw ValidationError("Cannot seed imports: " + message);
}

using detail::hex;

std::string import_symbol_name(const ImportEntry& entry)
{
    if (!entry.ordinal) return "__imp__" + entry.name;
    std::string stem = entry.library.substr(0, entry.library.find('.'));
    for (auto& letter : stem) {
        const auto value = static_cast<unsigned char>(letter);
        const bool plain = (value >= '0' && value <= '9') || (value >= 'A' && value <= 'Z')
            || (value >= 'a' && value <= 'z') || value == '_';
        if (!plain) letter = '_';
    }
    if (stem.empty()) stem = "ordinal";
    return "__imp__" + stem + "_" + std::to_string(*entry.ordinal);
}

std::string import_detail(const ImportEntry& entry)
{
    const auto imported = entry.ordinal ? "ordinal " + std::to_string(*entry.ordinal) : entry.name;
    return entry.library + " " + imported + " at import address table slot " + hex(entry.slot.value);
}

// Rows are pooled by family when the project is written, so any existing
// document of that family can carry the new records.
CsvDocument& document(Project& project, std::string_view prefix, std::string path,
                      std::vector<std::string> header)
{
    for (auto& table : project.extra_tables) {
        if (table.path.starts_with(prefix)) return table;
    }
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.back();
}

} // namespace

StableId derived_id(std::string_view image_sha256, std::string_view kind, std::string_view key)
{
    std::string seed(stored_format::pe_id_seed);
    seed += image_sha256;
    seed += ':';
    seed += kind;
    seed += ':';
    seed += key;
    const auto digest = sha256(seed);
    return digest.substr(0, 8) + "-" + digest.substr(8, 4) + "-" + digest.substr(12, 4) + "-"
        + digest.substr(16, 4) + "-" + digest.substr(20, 12);
}

Project create_project(const PeImage& image, std::string_view name, std::string_view image_name)
{
    Project project;
    project.id = derived_id(image.sha256(), "project", {});
    project.name = std::string(name);
    project.image = {derived_id(image.sha256(), "image", {}), std::string(image_name), image.sha256(),
                     image.image_base(), image.image_size()};
    std::uint32_t index = 0;
    for (const auto& section : image.sections()) {
        ++index;
        const auto extent = std::max(section.virtual_size, section.raw_size);
        if (extent == 0) continue;
        const auto key = std::to_string(index);
        project.sections.push_back({derived_id(image.sha256(), "section", key),
                                    section.name.empty() ? "section" + key : section.name,
                                    Rva{section.rva}, std::uint64_t{section.rva} + extent});
    }
    std::ranges::sort(project.sections, {}, [](const LogicalSection& section) { return section.start.value; });
    validate_structure(project);
    return project;
}

SeedSummary seed_imports(Project& project, const PeImage& image)
{
    if (project.image.sha256 != image.sha256() || project.image.image_base != image.image_base()
        || project.image.image_size != image.image_size()) {
        refuse("the executable does not match this project");
    }
    const auto imports = inspect_pe_imports(image);
    const auto table = import_address_table(imports);
    if (!table) refuse("the executable declares no import address table");
    const auto entries = read_imports(imports);
    if (entries.empty()) refuse("the executable imports no functions");
    for (const auto& entry : entries)
        if (entry.slot.value < table->start.value || std::uint64_t{entry.slot.value} + 4 > table->end)
            refuse("an import slot is outside the declared import address table");
    for (const auto& symbol : project.symbols) {
        if (symbol.rva && symbol.rva->value >= table->start.value && symbol.rva->value < table->end) {
            refuse("symbol " + symbol.id + " already describes " + hex(symbol.rva->value)
                   + " inside the import address table");
        }
    }
    for (const auto& contribution : project.contributions) {
        if (contribution.size != 0 && contribution.rva.value < table->end
            && table->start.value < std::uint64_t{contribution.rva.value} + contribution.size) {
            refuse("contribution " + contribution.id + " already claims part of the import address table");
        }
    }
    LogicalSection* owner = nullptr;
    std::size_t owners = 0;
    for (auto& section : project.sections) {
        if (section.start.value <= table->start.value && table->end <= section.end) {
            ++owners;
            owner = &section;
        }
    }
    if (owners != 1) {
        refuse("exactly one logical section must contain " + hex(table->start.value) + ".."
               + hex(table->end) + ", but " + std::to_string(owners) + " do");
    }

    SeedSummary summary;
    auto& parent = *owner;
    const auto parent_start = parent.start;
    const auto parent_end = parent.end;
    const auto parent_name = parent.name;
    std::vector<LogicalSection> added;
    if (parent_start == table->start && parent_end == table->end) {
        parent.name = std::string(table_section_name);
    } else {
        added.push_back({derived_id(image.sha256(), "iat", {}), std::string(table_section_name),
                         table->start, table->end});
        if (parent_start == table->start) {
            parent.start = Rva{static_cast<std::uint32_t>(table->end)};
        } else {
            parent.end = table->start.value;
            if (parent_end != table->end) {
                const auto tail = derived_id(image.sha256(), "section-tail", parent.id);
                added.push_back({tail, parent_name, Rva{static_cast<std::uint32_t>(table->end)}, parent_end});
                for (auto& contribution : project.contributions) {
                    if (contribution.section_id == parent.id && contribution.rva.value >= table->end) {
                        contribution.section_id = tail;
                    }
                }
            }
        }
    }
    summary.sections_changed = 1;
    summary.sections_added = added.size();

    const auto source = derived_id(image.sha256(), "source", "imports");
    auto& sources = document(project, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    sources.rows.push_back({source, project.image.name + "#imports", image.sha256(),
                            std::to_string(entries.size())});
    auto& evidence = document(project, "evidence/", "evidence/idrange-00000000-100000000.csv",
                              {"id", "kind", "entity", "source", "record", "detail"});
    std::size_t record = 0;
    for (const auto& entry : entries) {
        ++record;
        const auto slot = hex(entry.slot.value);
        ProjectSymbol symbol;
        symbol.id = derived_id(image.sha256(), "import", slot);
        symbol.name = import_symbol_name(entry);
        symbol.rva = entry.slot;
        symbol.binding = SymbolBinding::External;
        symbol.kind = SymbolKind::Data;
        symbol.size = 4;
        symbol.provenance = source + ":" + std::to_string(record);
        evidence.rows.push_back({derived_id(image.sha256(), "evidence-import", slot), "import", symbol.id,
                                 source, std::to_string(record), import_detail(entry)});
        project.symbols.push_back(std::move(symbol));
    }
    summary.symbols = entries.size();
    project.sections.insert(project.sections.end(), added.begin(), added.end());
    std::ranges::sort(project.sections, {}, [](const LogicalSection& section) { return section.start.value; });
    return summary;
}

} // namespace diffzilla
