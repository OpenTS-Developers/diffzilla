#include "diffzilla/grouped_sections.hpp"
#include "base_relocations.hpp"
#include "portable_path.hpp"
#include "text_format.hpp"
#include "export_context.hpp"
#include "export_bytes.hpp"
#include "compiler_proof_bytes.hpp"
#include "sha256.hpp"
#include "data_view.hpp"
#include "diffzilla/export.hpp"
#include "switch_storage_v2.hpp"
#include "source_classification.hpp"
#include "diffzilla/coff.hpp"
#include "replicated_package.hpp"
#include "diff_project.hpp"
#include "diff_replica_routes.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/weak.hpp"
#include "omf_records.hpp"
#include "output_reads.hpp"

#include <algorithm>
#include <fstream>
#include <map>
#include <random>
#include <set>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla {
namespace {

std::filesystem::path native_path(std::string_view text)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

std::string path_text(const std::filesystem::path& path)
{
    const auto text = path.generic_u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

// Cleanup must not follow a staging parent replaced with a symlink or junction.
// The ordinary ancestors are walked; each is checked through its extended form.
bool cleanup_path_safe(const std::filesystem::path& path) noexcept
{
    try {
        if (!path.is_absolute()) return false;
        for (auto ancestor = detail::logical_path(path);;) {
            const auto physical = detail::physical_path(ancestor);
            std::error_code error;
            const auto status = std::filesystem::symlink_status(physical, error);
            if (error || !std::filesystem::is_directory(status) || std::filesystem::is_symlink(status)) return false;
#ifdef _WIN32
            const auto attributes = GetFileAttributesW(physical.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
#endif
            const auto parent = ancestor.parent_path();
            if (parent == ancestor) return true;
            if (parent.empty()) return false;
            ancestor = parent;
        }
    } catch (...) { return false; }
}

using detail::hex;

using detail::quote_toml_string;

// A package file under rebuilt/ is a copy of a compiler object.
bool rebuilt_payload(const std::filesystem::path& relative)
{
    return !relative.empty() && *relative.begin() == "rebuilt";
}

void write_file(const std::filesystem::path& target, std::span<const std::byte> bytes, const NativeTaskControl* control,
                bool compiler_output = false)
{
    detail::task_checkpoint(control);
    // Staging paths are extended-length, where only backslashes separate components.
    auto path = target;
    path.make_preferred();
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    detail::task_checkpoint(control);
    if (compiler_output)
        detail::note_output_read(detail::OutputRead::Object, path);
    const auto saved = read_binary(path);
    if (!std::ranges::equal(saved, bytes)) throw ValidationError("The exported file did not contain all the written bytes");
}

void write_file(const std::filesystem::path& path, std::string_view text, const NativeTaskControl* control)
{
    write_file(path, std::as_bytes(std::span(text.data(), text.size())), control);
}

struct AddressedRow {
    std::optional<Rva> original_rva;
    std::vector<std::string> fields;
};

const std::vector<std::string>& table_fields(const std::vector<std::string>& row)
{
    return row;
}

const std::vector<std::string>& table_fields(const AddressedRow& row)
{
    return row.fields;
}

void sort_address_rows(std::vector<AddressedRow>& rows)
{
    std::ranges::sort(rows, [](const auto& left, const auto& right) {
        if (left.original_rva != right.original_rva) {
            return left.original_rva && (!right.original_rva || left.original_rva->value < right.original_rva->value);
        }
        if (left.fields[0] != right.fields[0]) return left.fields[0] < right.fields[0];
        return left.fields[1] < right.fields[1];
    });
}

template <typename Row>
void write_table(const std::filesystem::path& directory, const std::string& name,
                 const std::vector<std::string>& header, const std::vector<Row>& rows,
                 const NativeTaskControl* control)
{
    std::vector<std::vector<std::string>> part;
    std::size_t size = write_csv(header, {}).size();
    unsigned index = 0;
    auto flush = [&] {
        auto suffix = index == 0 ? "" : "-" + std::to_string(index);
        write_file(directory / (name + suffix + ".csv"), write_csv(header, part), control);
        ++index;
        part.clear();
        size = write_csv(header, {}).size();
    };
    for (const auto& entry : rows) {
        detail::task_checkpoint(control);
        const auto& row = table_fields(entry);
        const auto encoded = write_csv(row, {});
        if (encoded.size() > 4096) throw ValidationError("export CSV record exceeds 4 KiB");
        if (!part.empty() && (part.size() == 4096 || size + encoded.size() > 512 * 1024)) flush();
        size += encoded.size();
        part.push_back(row);
    }
    if (!part.empty() || index == 0) flush();
}

std::string kind_name(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code: return "code";
    case SectionKind::ReadOnlyData: return "rodata";
    case SectionKind::Data: return "data";
    case SectionKind::Bss: return "bss";
    }
    throw ValidationError("invalid storage kind");
}

std::string status_name(ExportStatus status)
{
    switch (status) {
    case ExportStatus::Exported: return "exported";
    case ExportStatus::Blocked: return "blocked";
    case ExportStatus::Empty: return "empty";
    }
    throw ValidationError("invalid export status");
}

struct Selection {
    ComparisonUnit unit;
    std::vector<std::byte> rebuilt;
    bool has_rebuilt = false;
};

std::vector<std::byte> read_rebuilt(const std::filesystem::path& path)
{
    const auto size = std::filesystem::file_size(path);
    if (size > 64 * 1024 * 1024) throw ExportLimitError("rebuilt object exceeds the 64 MiB limit");
    detail::note_output_read(detail::OutputRead::Object, path);
    std::ifstream stream(path, std::ios::binary);
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    if (!stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)) || stream.peek() != EOF)
        throw ValidationError("Your object changed while it was being read");
    if (bytes.size() < 20 || !(omf::is_module(bytes) || (bytes[0] == std::byte{0x4c} && bytes[1] == std::byte{0x01})))
        throw ValidationError("rebuilt input must be an i386 COFF object or an OMF object");
    return bytes;
}

// By module: why the jump tables in front of one of its functions can't be exported. An address in a table or in the jump
// through it that has no accepted relocation would be a number in the object, and nothing would find the table there.
std::unordered_map<std::string_view, std::string> table_relocation_problems(const Project& project, const PeImage& image,
                                                                          const NativeTaskControl* control)
{
    struct Table { std::uint32_t start = 0; const ProjectSymbol* function = nullptr; std::string_view module; };
    std::unordered_map<std::string_view, std::string> problems;
    if (!project.required_features.contains(symbol_lead_feature)) return problems;
    std::unordered_map<std::string_view, std::string_view> modules;
    for (const auto& contribution : project.contributions) modules.emplace(contribution.id, contribution.module_id);
    std::vector<Table> tables;
    for (const auto& symbol : project.symbols)
        if (symbol.lead && symbol.kind == SymbolKind::Function)
            if (const auto owner = modules.find(symbol.contribution_id); owner != modules.end())
                tables.push_back({symbol.extent_start().value, &symbol, owner->second});
    if (tables.empty()) return problems;
    const auto addresses = detail::recorded_addresses(image);
    if (addresses.empty()) {
        for (const auto& table : tables)
            problems.emplace(table.module, table.function->name + " has jump tables in front of it, and the original has no relocations "
                "that show which addresses belong to them, so it cannot be exported");
        return problems;
    }
    std::ranges::sort(tables, {}, &Table::start);
    std::unordered_set<std::uint32_t> accepted;
    for (const auto& reference : project.references)
        if (reference.state == ReferenceState::Accepted && reference.kind == RelocationKind::Dir32) accepted.insert(reference.source.value);
    const auto table_at = [&](std::uint64_t address) -> const Table* {
        const auto after = std::ranges::upper_bound(tables, address, {}, [](const Table& table) { return std::uint64_t{table.start}; });
        return after != tables.begin() && address < std::prev(after)->function->rva->value ? &*std::prev(after) : nullptr;
    };
    for (const auto field : addresses) {
        detail::task_checkpoint(control);
        if (accepted.contains(field)) continue;
        const auto* table = table_at(field);
        if (const auto at = image.file_offset(Rva{field}, 4); !table && at) {
            std::uint32_t value = 0;
            for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(image.bytes()[*at + i]) << (8 * i);
            if (value >= image.image_base()) table = table_at(value - image.image_base());
        }
        if (table)
            problems.emplace(table->module, "The address at " + hex(field) + " belongs to the jump tables in front of " + table->function->name
                + " and has no accepted relocation. Scan the module for references and accept it, then export again");
    }
    return problems;
}

// An object can only refer to a static that it doesn't have as an external symbol. The mapping still has it as a static.
std::string statics_without_a_module(const Project& project, const ExportSummary& summary)
{
    std::unordered_map<std::string_view, std::string_view> names;
    for (const auto& s : project.symbols)
        if (s.binding == SymbolBinding::Local && s.contribution_id.empty() && !s.absolute_value) names.emplace(s.id, s.name);
    if (names.empty()) return {};
    std::unordered_set<std::string_view> modules, allocations;
    for (const auto& unit : summary.units) if (unit.status == ExportStatus::Exported) modules.insert(unit.module_id);
    for (const auto& c : project.contributions) if (modules.contains(c.module_id)) allocations.insert(c.id);
    std::set<std::string_view> used;
    for (const auto& r : project.references)
        if (r.state == ReferenceState::Accepted && allocations.contains(r.contribution_id))
            if (const auto name = names.find(r.target_id); name != names.end()) used.insert(name->second);
    if (used.empty()) return {};
    std::string list;
    std::size_t shown = 0;
    for (const auto name : used) {
        if (++shown > 3) { list += " and " + std::to_string(used.size() - 3) + " more"; break; }
        list += (list.empty() ? "" : ", ") + std::string(name);
    }
    return (used.size() == 1 ? "1 static has no module in the mapping, so the exported object refers to it as an external symbol: "
                             : std::to_string(used.size()) + " statics have no module in the mapping, so the exported objects refer to them as external symbols: ") + list;
}

ExportSummary publish(const ProjectSnapshot& snapshot, const PeImage& input_image, std::vector<Selection> selection,
                      bool whole_project, const std::filesystem::path& directory, const NativeTaskControl* control, const ExportOptions& options, const ExportAdmission& admission)
{
    NativeTaskControl observer;
    if (control)
        observer = *control;
    NativeTaskControl quiet;
    quiet.stop_token = observer.stop_token;
    const auto* callbacks = control ? &observer : nullptr;
    control = &quiet;
    const auto publication_admission = admission;
    const auto package_file_limit = options.package_files;
    detail::task_checkpoint(control);
    const auto pinned_snapshot=snapshot;
    const auto& project = pinned_snapshot.project();
    // Objects keep every copy in its real module whatever the policy says (Model D, D25); an adopted policy only
    // travels with the package, so its reports read the same verdicts as the project's.
    const bool replica_package=project.required_features.contains("replicated-definitions");
    // A weak package always carries the declaration, projection and ordinary-override tables.
    const bool weak_package=project.required_features.contains("weak-externals");
    if (input_image.sha256() != project.image.sha256 || input_image.image_base() != project.image.image_base
        || input_image.image_size() != project.image.image_size)
        throw ValidationError("executable identity or PE layout does not match the project");
    const auto destination = detail::physical_path(directory);
    if (destination.filename().empty() || std::filesystem::exists(std::filesystem::symlink_status(destination)))
        throw ValidationError("export requires a new output directory");
    std::uint64_t publisher_charge = 128ull * (project.contributions.size() + project.symbols.size());
    for (const auto& chosen : selection) {
        const auto& u = chosen.unit;
        const auto strings = u.id.size()+u.module_id.size()+u.name.size()+u.object_path.size()
            +u.translation_unit.size()+u.source_view.size()+u.provenance.size();
        const auto charge = 8ull * (sizeof(Selection)+sizeof(ExportUnit)+strings+1024);
        if (publisher_charge > options.staging_bytes || charge > options.staging_bytes-publisher_charge)
            throw ExportLimitError("selected comparison units exceed export staging limit");
        publisher_charge += charge;
    }
    if (publisher_charge > options.staging_bytes) throw ExportLimitError("export indexes exceed staging admission limit");
    std::map<std::string_view, const Contribution*> contributions;
    std::map<std::string_view, const ProjectSymbol*> symbols;
    for (const auto& c : project.contributions) { detail::task_checkpoint(control); contributions.emplace(c.id, &c); }
    for (const auto& s : project.symbols) { detail::task_checkpoint(control); symbols.emplace(s.id, &s); }

    const PeImage& image=input_image;
    for (const auto& chosen : selection) {
        if (chosen.rebuilt.size() > (options.staging_bytes - publisher_charge) / 4)
            throw ExportLimitError("rebuilt input exceeds export staging");
        publisher_charge += chosen.rebuilt.size() * 4;
    }
    std::optional<detail::ExportContext> ordinary_context;
    std::shared_ptr<const detail::OrdinaryDataViewProofs> data_proofs;
    std::shared_ptr<const PostLinkPatchSet> compiler_source;
    {
        auto capture_options = options;
        if (publisher_charge >= options.staging_bytes)
            throw ExportLimitError("Export context staging admission exhausted");
        capture_options.staging_bytes -= publisher_charge;
        ordinary_context = detail::make_export_context(project, image, capture_options, control);
        std::vector<ComparisonUnit> selected;
        for (const auto& chosen : selection) selected.push_back(chosen.unit);
        ordinary_context->name_clashes = detail::export_name_clashes(project, *ordinary_context, options, selected, control);
        ordinary_context->alias_definitions = detail::export_alias_definitions(project, *ordinary_context, options, selected, control);
        data_proofs = ordinary_context->data_proofs;
        compiler_source = ordinary_context->post_link;
    }
    const auto data_views = detail::ordinary_data_view_records(data_proofs, project, image);
    const auto proof_charge = detail::ordinary_data_view_proof_bytes(data_proofs);
    if (proof_charge > options.staging_bytes - publisher_charge)
        throw ExportLimitError("Data-view result staging exceeds admission");
    publisher_charge += proof_charge;
    std::optional<detail::ScopedCompilerProofBytes> source_scope;
    source_scope.emplace(project, image, compiler_source);
    detail::ScopedOrdinaryDataViewProofs data_scope(project, image, data_proofs);
    // A policy that can't be applied now (unreviewed, stale or refused) changes no object; the package then carries
    // none, and the export says why.
    std::shared_ptr<const diff::ProjectReplicaRoutes> replicas;
    std::string replica_note;
    ProjectReadView replica_view;
    if(replica_package) {
        replica_view = ProjectReadView::retain(ProjectRevision(pinned_snapshot));
        try {replicas=diff::project_replica_routes(replica_view,image,
            options.mode,control);}
        catch(const ExportLimitError&) {throw;}
        catch(const diff::ReplicatedDiffUnavailable& e) {
            replica_note="This package has no applied replicated policy: "+std::string(e.detail());
        }
        if(replicas) {
            const auto recorded=replicated_definitions(project,{},control).groups.size();
            const auto applied=replicas->summary.groups.size();
            if(!applied) {
                replicas.reset();
                replica_note="This package has no replicated policy because no group has a current review";
            } else if(applied<recorded)
                replica_note=std::to_string(recorded-applied)+" of "+std::to_string(recorded)
                    +" replicated groups have no current review, so this package doesn't apply them";
        }
    }
    std::map<std::string_view, const Contribution*> data_owners;
    std::map<std::string_view, std::vector<std::uint32_t>> data_starts, evidence_fields;
    for (const auto& owner : project.contributions) {
        detail::task_checkpoint(control);
        if (owner.kind == SectionKind::Data || owner.kind == SectionKind::ReadOnlyData)
            data_owners.emplace(owner.id, &owner);
    }
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        if (symbol.rva && data_owners.contains(symbol.contribution_id)) data_starts[symbol.contribution_id].push_back(symbol.extent_start().value);
    }
    // Every relocation, any state, rules a word out as a possible pointer, as in the Possible pointers panel.
    detail::RelocationSources relocation_sources;
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        relocation_sources.add(reference.source);
        if (data_owners.contains(reference.contribution_id)) evidence_fields[reference.contribution_id].push_back(reference.source.value);
    }
    relocation_sources.seal();
    for (auto& [id, starts] : data_starts) { (void)id; std::ranges::sort(starts); }
    for (auto& [id, fields] : evidence_fields) { (void)id; std::ranges::sort(fields); }
    std::set<std::string_view> scanned_modules;
    for (const auto& chosen : selection) scanned_modules.insert(chosen.unit.module_id);
    std::set<std::string_view> resource_modules;
    for (const auto& module : project.modules)
        if (module.origin == ModuleOrigin::Resources && scanned_modules.contains(module.id))
            resource_modules.insert(module.id);
    const auto sections = image.sections();
    const auto resource_section = std::ranges::find(sections, ".rsrc", &ImageSection::name);
    const auto in_section = [](std::uint32_t rva, const ImageSection& section) {
        return rva >= section.rva && rva - section.rva < loaded_section_size(section);
    };
    std::map<std::string_view, std::unordered_set<std::uint32_t>> resource_offsets;
    std::map<std::string_view, std::size_t> raw_data_symbols;
    // Per module: each data symbol with relocations and the possible pointers in it, as count, address and name.
    struct PointerSymbol { std::size_t count = 0; std::uint32_t rva = 0; std::string_view name; };
    std::map<std::string_view, std::vector<PointerSymbol>> pointer_symbols;
    // Data symbols with relocations to scan, so that a word two symbols cover (an alias, or a symbol inside
    // another) is counted once, for the first symbol that covers it.
    struct PointerScan { std::uint32_t rva = 0; std::uint64_t end = 0; const Contribution* owner = nullptr; std::string_view name; };
    std::vector<PointerScan> pointer_scans;
    const auto lead_problems = table_relocation_problems(project, image, control);
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        if (!symbol.rva || symbol.kind != SymbolKind::Data) continue;
        const auto owner = data_owners.find(symbol.contribution_id);
        if (owner == data_owners.end()) continue;
        auto end = std::uint64_t{owner->second->rva.value} + owner->second->size;
        const auto& starts = data_starts.at(symbol.contribution_id);
        const auto start = symbol.extent_start().value;
        const auto next = std::ranges::upper_bound(starts, start);
        if (symbol.size) end = std::min(end, symbol.extent_end());
        else if (next != starts.end()) end = std::min(end, std::uint64_t{*next});
        const auto& fields = evidence_fields[symbol.contribution_id];
        const auto field = std::ranges::lower_bound(fields, start);
        if (start >= end) continue;
        const auto& module_id = owner->second->module_id;
        if (field == fields.end() || std::uint64_t{*field} + 4 > end) {
            // The loader never relocates the resource tree, so a resources module gets no relocation warning.
            // Its RVAs inside .rsrc are counted instead; other words are header fields or payload bytes.
            const bool resource_symbol = resource_modules.contains(module_id);
            if (resource_symbol && resource_section != sections.end()) {
                const auto allocation_start = std::uint64_t{owner->second->rva.value};
                for (auto at = allocation_start + (start - allocation_start + 3) / 4 * 4; at + 4 <= end; at += 4) {
                    detail::task_checkpoint(control);
                    if (relocation_sources.overlaps(at)) continue;
                    const auto source = Rva{static_cast<std::uint32_t>(at)};
                    const auto offset = image.file_offset(source, 4);
                    if (!offset) continue;
                    std::uint32_t value = 0;
                    for (unsigned i = 0; i < 4; ++i)
                        value |= std::to_integer<std::uint32_t>(image.bytes()[*offset + i]) << (8 * i);
                    if (in_section(value, *resource_section)) resource_offsets[module_id].insert(source.value);
                }
            }
            if (!resource_symbol) ++raw_data_symbols[module_id];
        } else if (scanned_modules.contains(module_id)) {
            pointer_scans.push_back({start, end, owner->second, symbol.name});
        }
    }
    // By address, the longer first, then by name, so the same mapping always gives a word to the same symbol.
    std::ranges::sort(pointer_scans, [](const PointerScan& a, const PointerScan& b) {
        return a.rva != b.rva ? a.rva < b.rva : a.end != b.end ? a.end > b.end : a.name < b.name;
    });
    std::map<std::string_view, std::unordered_set<std::uint32_t>> counted_pointers;
    for (const auto& scan : pointer_scans) {
        detail::task_checkpoint(control);
        auto& counted = counted_pointers[scan.owner->module_id];
        std::size_t count = 0;
        detail::possible_pointers(image, relocation_sources, *scan.owner, scan.rva, scan.end,
            [&](Rva source, Rva) { count += counted.insert(source.value).second; }, nullptr, control);
        if (count) pointer_symbols[scan.owner->module_id].push_back({count, scan.rva, scan.name});
    }
    const auto pointer_warning = [](std::vector<PointerSymbol> symbols) {
        std::ranges::sort(symbols, [](const PointerSymbol& a, const PointerSymbol& b) {
            return a.count != b.count ? a.count > b.count : a.rva < b.rva;
        });
        std::size_t total = 0;
        for (const auto& symbol : symbols) total += symbol.count;
        const auto review = total == 1 ? std::string(" Review it in the mapper's Possible pointers panel.")
                                       : std::string(" Review them in the mapper's Possible pointers panel.");
        if (symbols.size() == 1)
            return std::to_string(total) + (total == 1 ? " possible pointer in " : " possible pointers in ")
                + std::string(symbols[0].name) + (total == 1 ? " exports as a number." : " export as numbers.") + review;
        std::string listed;
        const auto shown = std::min<std::size_t>(symbols.size(), 3);
        for (std::size_t n = 0; n < shown; ++n) {
            if (n) listed += n + 1 == shown && symbols.size() <= 3 ? " and " : ", ";
            listed += std::string(symbols[n].name) + " (" + std::to_string(symbols[n].count) + ")";
        }
        if (symbols.size() > 3) listed += " and " + std::to_string(symbols.size() - 3) + " more";
        return std::to_string(total) + " possible pointers in " + std::to_string(symbols.size())
            + " data symbols export as numbers: " + listed + "." + review;
    };
    ExportSummary summary;
    std::vector<detail::ReplicaPackageUnit> replica_units;
    std::vector<AddressedRow> contribution_rows, symbol_rows;
    std::vector<std::vector<std::string>> unit_rows, join_rows, diagnostic_rows, relocation_rows, selected_rows, switch_v2_rows, comparison_rows, data_view_rows;
    std::vector<std::vector<std::string>> weak_rows, weak_projection_rows, ordinary_rows, common_rows, alias_rows;
    std::uint64_t held_bytes = publisher_charge;
    std::vector<std::pair<std::filesystem::path, std::vector<std::byte>>> payloads;
    // Contexts already own the completed image-backed checks shared by each unit.
    const detail::ExportContext* context = &*ordinary_context;
    if(context && context->post_link) {
        if(context->post_link_charge>options.staging_bytes-held_bytes)throw ExportLimitError("Reading compiler bytes for the package exceeds staging space");
        held_bytes+=context->post_link_charge;
    }
    for (auto& chosen : selection) {
        detail::task_progress(control, "export-units", summary.units.size(), selection.size());
        const auto& comparison = chosen.unit;
        const auto& module = resolve_module(project, comparison.module_id);
        ExportUnit unit;
        unit.module_id = module.id;
        unit.name = comparison.name;
        unit.unit_id = comparison.id; unit.translation_unit = comparison.translation_unit; unit.source_view = comparison.source_view;
        // An absolute definition alone still makes an object: other modules need the symbol defined.
        const bool owns = (options.mode == ExportMode::Physical || comparison_unit_owns_layout(project, comparison))
            && ((context && context->module_absolutes.contains(module.id)) || std::ranges::any_of(project.contributions,
            [&](const auto& c) { detail::task_checkpoint(control); return c.module_id == module.id; }));
        const auto staged = payloads.size();
        const auto staged_relocations = relocation_rows.size();
        const auto staged_held = held_bytes;
        const bool has_emissions = options.mode == ExportMode::Unfolded && std::ranges::any_of(project.fold_emissions, [&](const auto& e) {
            return e.unit_id == comparison.id && e.enabled && (options.emissions.empty() || std::ranges::find(options.emissions, e.id) != options.emissions.end());
        });
        const auto scope=detail::ExportContext::WeakScope{
            std::ranges::find(project.comparison_units,comparison.id,&ComparisonUnit::id)==project.comparison_units.end()
                ?WeakUnitKind::Module:WeakUnitKind::Unit,comparison.id};
        const bool has_weak=context && (context->weak_units.contains(scope)
            || (options.mode==ExportMode::Physical && context->explicit_weak_modules.contains(module.id)));
        if (!owns && !has_emissions && !has_weak) unit.status = ExportStatus::Empty;
        else try {
            if (const auto found = lead_problems.find(module.id); found != lead_problems.end()) throw ValidationError(found->second);
            auto unit_options = options;
            if (held_bytes >= options.staging_bytes) throw ExportLimitError("export staging limit exceeded");
            unit_options.staging_bytes -= held_bytes;
            // Preparation accounts for this shared capture itself.
            if (context)
                unit_options.staging_bytes += context->post_link_charge + context->data_proof_charge;
            const auto prepared = detail::prepare_unit_export(project, comparison.id, image, unit_options, control, *context);
            detail::task_checkpoint(control);
            if (prepared.plan.sections().empty() && std::ranges::none_of(prepared.plan.symbols(),[](const auto& s) {
                const auto* external = std::get_if<UndefinedSymbol>(&s.location);
                return std::holds_alternative<WeakUndefinedSymbol>(s.location) || (external && external->defines_absolute);
            })) {
                unit.status = ExportStatus::Empty;
                unit.diagnostics = prepared.diagnostics;
            } else {
            std::vector<CoffDataView> emitted_views;
            std::vector<std::vector<std::string>> unit_data_view_rows;
            std::set<std::string_view> planned_ids;
            if (!data_views.empty()) for (const auto& symbol : prepared.plan.symbols()) planned_ids.insert(symbol.id);
            for(const auto& view:data_views) {
                if(!planned_ids.contains(view.view_id))continue;
                emitted_views.push_back({view.evidence_id,view.owner_id,view.view_id,view.owner_rva,view.view_rva,
                    view.owner_size,view.byte_offset,view.extent,view.dependency_digest});
                unit_data_view_rows.push_back({comparison.id,view.evidence_id,view.owner_id,view.view_id,
                    hex(view.owner_rva.value),hex(view.view_rva.value),hex(view.owner_size),hex(view.byte_offset),
                    view.extent?hex(*view.extent):"",view.dependency_digest});
            }
            const auto artifact = emit_coff(prepared.plan, options.object_bytes,emitted_views);
            if (artifact.writer_version != coff_writer_version && (!weak_package || artifact.writer_version != weak_coff_writer_version))
                throw ValidationError("This package's provenance does not support the object writer profile");
            detail::task_checkpoint(control);
            const auto object_path = std::filesystem::path("objects") / native_path(comparison.object_path);
            unit.object_path = path_text(object_path);
            unit.sha256 = sha256(artifact.bytes);
            unit.diagnostics = prepared.diagnostics;
            std::vector<AddressedRow> unit_contributions, unit_symbols;
            detail::ReplicaPackageUnit unit_replica{comparison.id, {}};
            std::vector<std::vector<std::string>> unit_joins, unit_switch_v2_rows, unit_comparison_rows,
                unit_weak_rows, unit_weak_projection_rows, unit_ordinary_rows, unit_common_rows, unit_alias_rows;
            for(const auto& storage:prepared.switch_storage) {
                detail::task_checkpoint(control);
                if(!std::ranges::any_of(prepared.plan.symbols(),[&](const auto& s) {
                    return s.id==storage.function_id && std::holds_alternative<DefinedSymbol>(s.location);
                })) continue;
                for (const auto& range : storage.ranges) {
                    detail::task_checkpoint(control);
                    std::string role, symbol = range.symbol_id;
                    switch (range.kind) {
                    case FunctionStorageRangeKind::Executable: role="executable"; symbol=storage.function_id; break;
                    case FunctionStorageRangeKind::Pointer: role="pointer"; break;
                    case FunctionStorageRangeKind::Selector: role="selector"; break;
                    case FunctionStorageRangeKind::Padding: role="padding"; symbol.clear(); break;
                    }
                    std::vector<std::string> row={comparison.id,storage.evidence_id,storage.function_id,role,symbol,
                        hex(range.start.value),hex(range.size),hex(storage.executable_size),hex(storage.owner_size),
                        hex(storage.storage_end-storage.start.value),storage.dependency_digest};
                    if(storage.comparison_only) {
                        std::string calls;for(auto at:storage.unresolved_calls){if(!calls.empty())calls+=';';calls+=hex(at.value);}
                        row.push_back("unproved");row.push_back(calls);unit_comparison_rows.push_back(std::move(row));
                    } else unit_switch_v2_rows.push_back(std::move(row));
                }
            }
            std::map<std::string_view, const Section*> plan_sections;
            for (const auto& section : prepared.plan.sections()) plan_sections.emplace(section.id, &section);
            std::map<std::string_view, const ExportSymbolOrigin*> origins;
            for (const auto& origin : prepared.symbol_origins) origins.emplace(origin.symbol_id, &origin);
            std::map<std::string_view, const Symbol*> plan_symbols;
            for (const auto& symbol : prepared.plan.symbols()) plan_symbols.emplace(symbol.id, &symbol);
            const auto& groups = context->groups;
            const auto& members = context->members;
            std::map<std::string_view, std::uint32_t> raw_symbols, raw_sections;
            for (const auto& record : artifact.sections) {
                detail::task_checkpoint(control);
                const auto& section = *plan_sections.at(record.id);
                const auto& origin = *section.origin;
                const auto* c = contributions.at(origin.contribution_id);
                unit_contributions.push_back({section.original_rva, {comparison.id, record.id, c->module_id, c->section_id,
                    hex(section.original_rva.value), hex(section_size(section)), kind_name(section.kind),
                    c->alignment ? hex(*c->alignment) : "", hex(section.alignment), unit.object_path,
                    std::to_string(record.index), hex(record.raw_offset), c->id, origin.group_id,
                    origin.member_id, origin.emission_id, origin.verification_digest}});
                raw_sections.emplace(record.id, (record.index - 1u) * 2u);
            }
            for (const auto& record : artifact.symbols) {
                detail::task_checkpoint(control);
                const auto* symbol = plan_symbols.at(record.id);
                const auto& origin = *origins.at(record.id);
                std::string display, type, catalog, size, provenance, contribution, owner;
                std::optional<Rva> original;
                std::optional<std::uint32_t> absolute;
                if(!origin.weak_declaration_id.empty()) {
                    provenance=context->weak_declarations.at(origin.weak_declaration_id)->provenance;
                } else if (!origin.member_id.empty()) {
                    const auto* member = members.at(origin.member_id);
                    const auto* group = groups.at(member->group_id);
                    original = group->start; contribution = group->contribution_id;
                    display = member->declaration_key; size = hex(member->size); provenance = member->provenance;
                } else if (origin.canonical_symbol_id.starts_with("anchor:")) {
                    const auto* c = contributions.at(std::string_view(origin.canonical_symbol_id).substr(7));
                    contribution = c->id; original = c->rva;
                } else {
                    const auto* original_symbol = symbols.at(origin.canonical_symbol_id);
                    original = original_symbol->rva; absolute = original_symbol->absolute_value; contribution = original_symbol->contribution_id;
                    display = original_symbol->display_name; type = original_symbol->type_id; catalog = original_symbol->catalog_id;
                    size = original_symbol->size ? hex(*original_symbol->size) : ""; provenance = original_symbol->provenance;
                    // The display name is that of the default, not of its library alias.
                    if (!origin.alias_id.empty()) display.clear();
                }
                // A COMMON symbol has no section in the object. Its row gives the allocation that a section row would.
                const auto* defined = std::get_if<DefinedSymbol>(&symbol->location);
                const auto* common = defined ? plan_sections.at(defined->section_id) : nullptr;
                if (common && !common->common) common = nullptr;
                if (common)
                    unit_common_rows.push_back({comparison.id, record.id, contributions.at(common->origin->contribution_id)->section_id,
                        common->name, hex(common->original_rva.value), hex(section_size(*common))});
                if(replicas && (record.section_index || common) && !origin.canonical_symbol_id.empty())
                    unit_replica.symbols.emplace_back(record.id,origin.canonical_symbol_id);
                if (!contribution.empty()) owner = contributions.at(contribution)->module_id;
                // An absolute symbol this object defines is listed with its defining module.
                if (const auto* external = std::get_if<UndefinedSymbol>(&symbol->location); external && external->defines_absolute)
                    owner = symbols.at(origin.canonical_symbol_id)->absolute_module_id;
                const auto file = original ? image.file_offset(*original) : std::nullopt;
                unit_symbols.push_back({original, {comparison.id, record.id, symbol->name, display,
                    symbol->kind == SymbolKind::Function ? "function" : "data",
                    symbol->binding == SymbolBinding::Local ? "local" : "external",
                    original ? hex(original->value) : "", file ? hex(*file) : "", size, owner,
                    contribution, type, catalog, provenance, origin.canonical_symbol_id, origin.group_id,
                    origin.member_id, origin.emission_id, std::to_string(record.section_index), hex(record.offset), absolute ? hex(*absolute) : ""}});
                if(weak_package) unit_symbols.back().fields.push_back(origin.weak_declaration_id);
                unit_joins.push_back({"reference", unit.sha256, std::to_string(record.index), comparison.id,
                    std::to_string(record.section_index), hex(record.offset), record.id});
                raw_symbols.emplace(record.id, record.index);
            }
            for(const auto& origin:prepared.symbol_origins) if(!origin.weak_declaration_id.empty()) {
                detail::task_checkpoint(control);
                const auto& d=*context->weak_declarations.at(origin.weak_declaration_id);
                const auto& weak=std::get<WeakUndefinedSymbol>(plan_symbols.at(origin.symbol_id)->location);
                unit_weak_rows.push_back({comparison.id,d.id,origin.symbol_id,d.name,weak.fallback_symbol_id,
                    std::to_string(d.search),d.unit_kind==WeakUnitKind::Module?"module":"unit",d.unit_id,
                    d.fallback_kind==WeakFallbackKind::Symbol?"symbol":"member",d.fallback_id,d.provenance});
            }
            std::map<std::string_view, const ExportReferenceOrigin*> reference_origins;
            for (const auto& origin : prepared.reference_origins) reference_origins.emplace(origin.id, &origin);
            const auto& original_references = context->references;
            for (const auto& reference : prepared.plan.relocations()) {
                const auto& origin = *reference_origins.at(reference.id);
                relocation_rows.push_back({comparison.id, reference.id, origin.reference_id,
                    reference.source_section_id, hex(reference.offset), reference.kind == RelocationKind::Dir32 ? "dir32" : "rel32",
                    reference.target_symbol_id, reference.target_section_id, std::to_string(reference.addend),
                    hex(origin.original_source.value), origin.original_destination ? hex(origin.original_destination->value) : "", std::to_string(origin.original_addend),
                    origin.source_member_id, origin.source_emission_id, origin.choice_id, origin.target_member_id,
                    unit.object_path, unit.sha256, std::to_string(reference.target_section_id.empty()
                        ? raw_symbols.at(reference.target_symbol_id) : raw_sections.at(reference.target_section_id)),
                    original_references.at(origin.reference_id)->provenance,
                    origin.original_absolute_destination ? hex(*origin.original_absolute_destination) : "",
                    original_references.at(origin.reference_id)->observed_absolute_value
                        ? hex(*original_references.at(origin.reference_id)->observed_absolute_value) : ""});
                if(weak_package) {
                    relocation_rows.back().push_back(origin.weak_declaration_id);
                    relocation_rows.back().push_back(origin.weak_projection_id);
                    relocation_rows.back().push_back(origin.ordinary_override_id);
                }
                if(!origin.weak_projection_id.empty()) {
                    const auto& projection=*context->weak_projection_ids.at(origin.weak_projection_id);
                    const auto kind=projection.context==FoldSourceContext::Canonical?"canonical"
                        :projection.context==FoldSourceContext::Member?"member":"emission";
                    unit_weak_projection_rows.push_back({comparison.id,projection.id,origin.id,origin.reference_id,
                        projection.declaration_id,kind,projection.source_id,std::to_string(projection.addend),projection.provenance});
                }
                if(!origin.alias_id.empty()) {
                    const auto& alias=*context->weak_declarations.at(origin.alias_id);
                    unit_alias_rows.push_back({comparison.id,origin.id,origin.reference_id,reference.target_symbol_id,
                        alias.id,alias.name,alias.fallback_id,alias.fallback_name});
                }
                if(!origin.ordinary_override_id.empty()) {
                    const auto& ordinary=*context->ordinary_override_ids.at(origin.ordinary_override_id);
                    const auto kind=ordinary.context==FoldSourceContext::Canonical?"canonical"
                        :ordinary.context==FoldSourceContext::Member?"member":"emission";
                    unit_ordinary_rows.push_back({comparison.id,ordinary.id,origin.id,origin.reference_id,
                        ordinary.unit_kind==WeakUnitKind::Module?"module":"unit",ordinary.unit_id,
                        kind,ordinary.source_id,ordinary.provenance});
                }
            }
            held_bytes += prepared.retained_charge;
            if (held_bytes > options.staging_bytes) throw ExportLimitError("export package staging exceeds its byte limit");
            payloads.emplace_back(object_path, artifact.bytes);
            if (chosen.has_rebuilt) {
                const auto rebuilt_path = std::filesystem::path("rebuilt") / native_path(comparison.object_path);
                unit.rebuilt_path = path_text(rebuilt_path);
                unit.rebuilt_sha256 = sha256(chosen.rebuilt);
                payloads.emplace_back(rebuilt_path, std::move(chosen.rebuilt));
            }
            weak_rows.insert(weak_rows.end(),unit_weak_rows.begin(),unit_weak_rows.end());
            weak_projection_rows.insert(weak_projection_rows.end(),unit_weak_projection_rows.begin(),unit_weak_projection_rows.end());
            ordinary_rows.insert(ordinary_rows.end(),unit_ordinary_rows.begin(),unit_ordinary_rows.end());
            common_rows.insert(common_rows.end(),unit_common_rows.begin(),unit_common_rows.end());
            alias_rows.insert(alias_rows.end(),unit_alias_rows.begin(),unit_alias_rows.end());
            data_view_rows.insert(data_view_rows.end(),unit_data_view_rows.begin(),unit_data_view_rows.end());
            contribution_rows.insert(contribution_rows.end(), unit_contributions.begin(), unit_contributions.end());
            symbol_rows.insert(symbol_rows.end(), unit_symbols.begin(), unit_symbols.end());
            join_rows.insert(join_rows.end(), unit_joins.begin(), unit_joins.end());
            switch_v2_rows.insert(switch_v2_rows.end(), unit_switch_v2_rows.begin(), unit_switch_v2_rows.end());
            comparison_rows.insert(comparison_rows.end(),unit_comparison_rows.begin(),unit_comparison_rows.end());
            if(replicas) replica_units.push_back(std::move(unit_replica));
            }
        } catch (const ValidationError& refusal) {
            // A named module still refuses; only a whole-project run reports a
            // failing module and keeps going.
            if (!whole_project || dynamic_cast<const ExportLimitError*>(&refusal)) throw;
            unit.status = ExportStatus::Blocked;
            unit.object_path.clear(); unit.sha256.clear();
            unit.rebuilt_path.clear(); unit.rebuilt_sha256.clear();
            payloads.resize(staged);
            relocation_rows.resize(staged_relocations);
            held_bytes=staged_held;
            unit.diagnostics = detail::check_validated_project(project, module.id, &image, control, nullptr,{},false,context->post_link,true);
            detail::add_name_clashes(unit.diagnostics, *context->name_clashes, comparison.id);
            if (lead_problems.contains(module.id)
                || std::ranges::none_of(unit.diagnostics, [](const auto& d) { return d.severity == Severity::Error; }))
                unit.diagnostics.push_back({Severity::Error, "export-failed", module.id, module.id, refusal.what()});
        }
        if (const auto raw = raw_data_symbols.find(module.id); raw != raw_data_symbols.end() && raw->second) {
            const auto count = raw->second;
            unit.diagnostics.push_back({Severity::Warning, "data-without-relocation-evidence", module.id, module.id,
                std::to_string(count) + (count == 1 ? " data symbol has no relocation records; its pointers export as numbers"
                    : " data symbols have no relocation records; their pointers export as numbers")});
        }
        if (const auto offsets = resource_offsets.find(module.id); offsets != resource_offsets.end()) {
            const auto count = offsets->second.size();
            unit.diagnostics.push_back({Severity::Warning, "resource-tree-offset", module.id, module.id,
                std::to_string(count) + (count == 1 ? " resource tree offset exports as a plain number."
                    : " resource tree offsets export as plain numbers.")
                    + " Relinking .rsrc byte for byte requires a resource compiler step."});
        }
        if (const auto pointers = pointer_symbols.find(module.id); pointers != pointer_symbols.end())
            unit.diagnostics.push_back({Severity::Warning, "possible-pointers-without-relocation", module.id, module.id,
                pointer_warning(pointers->second)});
        for (const auto& diagnostic : unit.diagnostics) {
            detail::task_checkpoint(control);
            (diagnostic.severity == Severity::Error ? unit.errors : unit.warnings) += 1;
            diagnostic_rows.push_back({comparison.id, diagnostic.severity == Severity::Error ? "error" : "warning",
                diagnostic.code, diagnostic.entity_id, diagnostic.module_id, diagnostic.message});
        }
        if (unit.status == ExportStatus::Exported) {
            ++summary.exported;
        } else if (unit.status == ExportStatus::Blocked) ++summary.blocked;
        else ++summary.empty;
        unit_rows.push_back({unit.unit_id, unit.name, status_name(unit.status), unit.object_path, unit.sha256,
            std::to_string(unit.errors), std::to_string(unit.warnings), unit.rebuilt_path, unit.rebuilt_sha256,
            unit.module_id, unit.translation_unit, unit.source_view});
        summary.units.push_back(std::move(unit));
    }

    detail::task_progress(control, "export-units", selection.size(), selection.size());
    detail::ReplicaPackageTables replica_tables;
    if(replicas) replica_tables=detail::replica_package_tables(replica_view,*replicas,options.mode,replica_units,control);
    sort_address_rows(contribution_rows);
    detail::task_checkpoint(control);
    sort_address_rows(symbol_rows);
    detail::task_checkpoint(control);
    std::ranges::sort(switch_v2_rows);
    std::ranges::sort(comparison_rows);
    std::vector<std::vector<std::string>> classification_rows;
    const auto classifications=detail::reference_source_classifications(project,&image,control);
    std::map<std::string_view,const ProjectReference*> classified;
    if(!classifications.empty()) for(const auto& reference:project.references) classified.emplace(reference.id,&reference);
    std::set<std::string_view> selected_modules;
    for(const auto& chosen:selection) selected_modules.insert(chosen.unit.module_id);
    for(const auto& classification:classifications) {
        detail::task_checkpoint(control);
        const auto* ref=classified.at(classification.reference_id);
        bool selected=false;
        const auto owns=[&](std::string_view contribution){
            auto c=contributions.find(contribution);
            return c!=contributions.end() && selected_modules.contains(c->second->module_id);
        };
        selected|=owns(ref->contribution_id);
        auto target=symbols.find(ref->target_id);
        if(target!=symbols.end())selected|=owns(target->second->contribution_id);
        if(selected)classification_rows.push_back({classification.evidence_id,classification.reference_id,"nul-terminated-ascii-row-byte-span",
            hex(classification.source.value),"4","1",classification.view_symbol,hex(classification.view.value),hex(classification.view_size),
            classification.dependency_digest});
    }
    std::ranges::sort(classification_rows);
    std::ranges::sort(data_view_rows);
    // The format and revision come first; which optional parts the package uses follows from its tables
    // and the keys below, so the manifest carries no version numbers for them.
    std::string manifest = "format = " + quote_toml_string(package_format_name) + "\nrevision = " + std::to_string(package_format_revision)
        + "\nexport_mode = " + quote_toml_string(options.mode == ExportMode::Physical ? "physical" : "unfolded") + "\nproject_id = " + quote_toml_string(project.id) + "\nimage_id = " + quote_toml_string(project.image.id)
        + "\nimage_sha256 = " + quote_toml_string(image.sha256()) + "\nimage_base = " + hex(image.image_base())
        + "\nimage_format = \"pe32\"\nmachine = \"i386\"\nmapping_digest = " + quote_toml_string(project.mapping_digest)
        + "\nexporter_version = " + quote_toml_string(DIFFZILLA_VERSION) + "\n"
        + "export_scope = " + quote_toml_string(whole_project ? "project" : "module")
        + "\nunits = " + std::to_string(summary.units.size()) + "\nexported = " + std::to_string(summary.exported)
        + "\nblocked = " + std::to_string(summary.blocked) + "\nempty = " + std::to_string(summary.empty) + "\n"
          "checks = [\"project_structure\", \"dependency_closure\", \"image_identity\", \"file_backing\", \"coff_validation\"]\n";
    if(context && context->post_link)manifest+="post_link_patch_set_sha256 = "+quote_toml_string(context->post_link->sha256())+"\n";
    // Reviewed grouped names cover the whole project, including units this package leaves out.
    if(project.required_features.contains("grouped-section-names")) manifest+="grouped_section_names = true\n";
    std::vector<std::vector<std::string>> lead_rows;
    if (project.required_features.contains(symbol_lead_feature)) for (const auto& entry : symbol_rows) {
        const auto& row = entry.fields;
        if (row[18] == "0") continue;
        const auto original = symbols.find(row[14]);
        if (original != symbols.end() && original->second->lead)
            lead_rows.push_back({row[0], row[1], hex(original->second->lead)});
    }
    // Readers from before Watcom support would compare by Microsoft's rules. They refuse a key that they don't know.
    if (toolchain_profile(project.toolchain).names == NameScheme::Watcom)
        manifest += "compiler = " + quote_toml_string(project.toolchain) + "\n";
    // Such a comparison also asks what the mapping has at an address and where it has a name, also outside the package's units.
    std::vector<std::vector<std::string>> place_rows;
    if (toolchain_profile(project.toolchain).names == NameScheme::Watcom) {
        std::unordered_map<std::string_view, std::string_view> module_of;
        for (const auto& contribution : project.contributions) module_of.emplace(contribution.id, contribution.module_id);
        // One without an address comes last. It can make a name ambiguous.
        std::vector<const ProjectSymbol*> placed;
        for (const auto& symbol : project.symbols) placed.push_back(&symbol);
        std::ranges::sort(placed, {}, [](const ProjectSymbol* symbol) {
            return std::tuple(!symbol->rva, symbol->rva.value_or(Rva{}).value, std::string_view(symbol->id));
        });
        const auto rva = [](const ProjectSymbol& symbol) { return symbol.rva ? hex(symbol.rva->value) : std::string(); };
        for (const auto* symbol : placed) {
            const auto owner = module_of.find(symbol->contribution_id);
            place_rows.push_back({rva(*symbol), symbol->name, symbol->binding == SymbolBinding::Local ? "local" : "external",
                                  owner == module_of.end() ? std::string() : std::string(owner->second)});
        }
        for (const auto& table : project.extra_tables) if (table.path.starts_with("aliases/"))
            for (const auto& row : table.rows)
                if (const auto symbol = symbols.find(row[1]); symbol != symbols.end() && symbol->second->name != row[2])
                    place_rows.push_back({rva(*symbol->second), row[2], "alias", ""});
    }
    if (!place_rows.empty()) manifest += "symbol_place_version = 1\n";
    if (!lead_rows.empty()) manifest += "symbol_lead_version = 1\n";
    if (!common_rows.empty()) manifest += "common_symbol_version = 1\n";
    std::ranges::sort(common_rows);
    if (!alias_rows.empty()) manifest += std::string(reference_alias_marker) + " = 1\n";
    std::ranges::sort(alias_rows);
    std::ranges::sort(weak_rows);std::ranges::sort(weak_projection_rows);std::ranges::sort(ordinary_rows);

    std::set<std::string> selected_units;
    for (const auto& choice : selection) selected_units.insert(choice.unit.id);
    std::vector<std::string> selected_ids;
    if (options.mode == ExportMode::Unfolded) for (const auto& emission : project.fold_emissions)
        if (emission.enabled && selected_units.contains(emission.unit_id)
            && (options.emissions.empty() || std::ranges::find(options.emissions, emission.id) != options.emissions.end())) {
            selected_ids.push_back(emission.id);
            selected_rows.push_back({emission.id, emission.member_id, emission.unit_id, emission.source_view,
                emission.required ? "true" : "false", emission.provenance});
        }
    std::ranges::sort(selected_ids); std::ranges::sort(selected_rows);
    std::string selected_frame; for (const auto& id : selected_ids) selected_frame += id + "\n";
    std::string unit_frame;
    for (const auto& id : selected_units) unit_frame += id + "\n";
    manifest += "comparison_unit_selection = " + quote_toml_string(options.comparison_units.empty() ? "all" : "explicit")
        + "\nselected_unit_digest = " + quote_toml_string(sha256(unit_frame)) + "\n";
    manifest += "emission_selection = " + quote_toml_string(options.emissions.empty() ? "all" : "explicit") + "\n";
    manifest += "selected_emissions = " + std::to_string(selected_ids.size())
        + "\nselected_emission_digest = " + quote_toml_string(sha256(selected_frame)) + "\n";
    control = callbacks;
    if (whole_project)
        detail::task_progress(control, "export-selection", selection.size(), selection.size());
    if (replicas)
        detail::task_progress(control, "replicated-source-ready", 1, 1);
    if (!replica_note.empty()) summary.notes.push_back(replica_note);
    if (const auto note = statics_without_a_module(project, summary); !note.empty()) summary.notes.push_back(note);
    if (context && context->post_link)
        detail::task_progress(control, "post-link-patches-owned", context->post_link->records().size(),
                              context->post_link->records().size());
    detail::task_progress(control, "export-units", selection.size(), selection.size());
    detail::task_progress(control, "export-inputs-owned", 1, 1);
    std::filesystem::create_directories(destination.parent_path());
    std::random_device random;
    std::filesystem::path staging;
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        detail::task_checkpoint(control);
        staging = destination.parent_path() / (native_path(path_text(destination.filename()) + ".tmp-" + std::to_string(random())));
        if (std::filesystem::create_directory(staging)) break;
        staging.clear();
    }
    if (staging.empty()) throw ValidationError("could not create a private export staging directory");
    try {
        std::size_t written = 0;
        for (const auto& [path, bytes] : payloads) {
            detail::task_progress(control, "export-payloads", written, payloads.size());
            write_file(staging / path, bytes, control, rebuilt_payload(path));
            ++written;
        }
        detail::task_progress(control, "export-payloads", written, payloads.size());
        write_file(staging / "export.toml", manifest, control);
        write_table(staging, "units", {"id", "name", "status", "object_path", "sha256", "errors", "warnings", "rebuilt_path", "rebuilt_sha256", "module", "translation_unit", "source_view"}, unit_rows, control);
        write_table(staging, "contributions", {"unit", "id", "module", "section", "rva", "size", "kind", "alignment", "emitted_alignment", "object_path", "object_section", "raw_offset", "canonical_contribution", "group", "member", "emission", "verification_digest"}, contribution_rows, control);
        std::vector<std::string> symbols_header={"unit", "id", "name", "display_name", "kind", "binding", "rva", "file_offset", "size", "module", "contribution", "type", "catalog", "provenance", "canonical_symbol", "group", "member", "emission", "definition_section", "definition_offset", "absolute_value"};
        if(weak_package) symbols_header.push_back("weak_declaration");
        write_table(staging, "symbols", symbols_header, symbol_rows, control);
        if (!lead_rows.empty()) write_table(staging, "symbol-lead-v1", {"unit", "symbol", "lead"}, lead_rows, control);
        if (!place_rows.empty()) write_table(staging, "symbol-places-v1", {"rva", "name", "binding", "module"}, place_rows, control);
        if (!common_rows.empty()) write_table(staging, "common-symbols-v1",
            {"unit", "symbol", "section", "section_name", "allocation_rva", "allocation_size"}, common_rows, control);
        if (!alias_rows.empty()) write_table(staging, "reference-aliases-v1",
            {"unit", "relocation", "reference", "symbol", "alias", "name", "default_symbol", "default_name"}, alias_rows, control);
        write_table(staging, "object-symbols", {"role", "object_sha256", "symbol_index", "unit", "section_index", "offset", "symbol"}, join_rows, control);
        std::vector<std::string> relocations_header={"unit", "id", "reference", "section", "offset", "kind", "target_symbol", "target_section", "addend", "original_source", "original_destination", "original_addend", "source_member", "source_emission", "choice", "target_member", "object_path", "object_sha256", "target_symbol_index", "provenance", "original_absolute_destination", "observed_absolute_value"};
        if(weak_package) relocations_header.push_back("weak_declaration");
        if(weak_package) relocations_header.push_back("weak_projection");
        if(weak_package) relocations_header.push_back("ordinary_override");
        write_table(staging, "relocations", relocations_header, relocation_rows, control);
        if (!switch_v2_rows.empty()) write_table(staging, "function-storage-v2",
            {"unit", "evidence", "function", "role", "symbol", "rva", "size", "executable_size", "owner_size", "comparison_size", "dependency_digest"},
            switch_v2_rows, control);
        if (!comparison_rows.empty()) write_table(staging,"function-comparison-storage-v1",
            {"unit","evidence","function","role","symbol","rva","size","executable_size","owner_size","comparison_size","dependency_digest",
                "index_domains","indirect_calls"},comparison_rows,control);
        if(!classification_rows.empty())write_table(staging,"reference-source-classification-v1",
            {"evidence","reference","classification","source","candidate_size","element_size","view_symbol","view_rva","view_size","dependency_digest"},
            classification_rows,control);
        if(!data_view_rows.empty())write_table(staging,"ordinary-data-views-v1",
            {"unit","evidence","owner","view","owner_rva","view_rva","owner_size","byte_offset","extent","dependency_digest"},
            data_view_rows,control);
        if(weak_package) {
            write_table(staging,"weak-externals-v1",
                {"unit","declaration","symbol","name","fallback","search","unit_kind","native_unit","fallback_kind","fallback_id","provenance"},
                weak_rows,control);
            write_table(staging,"weak-reference-projections-v1",
                {"unit","projection","relocation","reference","declaration","context","source","addend","provenance"},
                weak_projection_rows,control);
            write_table(staging,"weak-ordinary-overrides-v2",
                {"unit","override","relocation","reference","unit_kind","native_unit","context","source","provenance"},
                ordinary_rows,control);
        }
        if(replicas) for(const auto& [name,rows]:replica_tables)
            write_table(staging,name,detail::replica_package_headers().at(name),rows,control);
        write_table(staging, "selected-emissions", {"id", "member", "unit", "source_view", "required", "provenance"}, selected_rows, control);
        write_table(staging, "validation", {"unit", "severity", "code", "entity", "module", "message"}, diagnostic_rows, control);
        // The export ID hashes every staged file, framed in path order, as read back.
        std::map<std::string, std::filesystem::path> package;
        std::size_t verified = 0;
        detail::task_progress(control, "export-verification", 0);
        for (const auto& entry : std::filesystem::recursive_directory_iterator(staging)) {
            detail::task_checkpoint(control);
            if (entry.is_regular_file()) {
                if (package.size() >= package_file_limit)
                    throw ExportLimitError("export package exceeds its file-count admission limit");
                package.emplace(path_text(entry.path().lexically_relative(staging)), entry.path());
                detail::task_progress(control, "export-verification", ++verified);
            }
        }
        detail::Sha256 framed;
        const auto length = [&](std::uint64_t value) {
            std::array<char, 8> encoded;
            for (unsigned i = 0; i < 8; ++i) encoded[i] = static_cast<char>(value >> (i * 8));
            framed.update(std::string_view(encoded.data(), encoded.size()));
        };
        std::size_t framed_files = 0;
        for (const auto& [path, file] : package) {
            detail::task_progress(control, "export-package", framed_files++, package.size());
            if (path.starts_with("rebuilt/"))
                detail::note_output_read(detail::OutputRead::Object, file);
            const auto bytes = read_binary(file);
            length(path.size()); framed.update(path);
            length(bytes.size()); framed.update(bytes);
        }
        detail::task_progress(control, "export-package", framed_files, package.size());
        summary.export_id = framed.finish();
        write_file(staging / "export.toml", manifest + "export_id = " + quote_toml_string(summary.export_id) + "\n", control);
        if (std::filesystem::exists(std::filesystem::symlink_status(destination)))
            throw ValidationError("export destination appeared during generation");
        if (publication_admission)
            publication_admission(summary, staging);
        detail::task_publishing(control);
        std::filesystem::rename(staging, destination);
    } catch (...) {
        try {
            std::error_code ignored;
            if (staging.parent_path() == destination.parent_path() && cleanup_path_safe(staging))
                std::filesystem::remove_all(staging, ignored);
        } catch (...) {}
        throw;
    }
    return summary;
}

} // namespace

ExportSummary export_module(const ProjectSnapshot& snapshot, const PeImage& image, std::string_view module_id,
                            const std::filesystem::path& directory,
                            const std::optional<std::filesystem::path>& rebuilt_object, const NativeTaskControl* control,
                            const ExportOptions& options, const ExportAdmission& admission)
{
    const detail::StorageProofReuse reuse;
    const auto retained_snapshot=snapshot;
    auto units = detail::select_snapshot_comparison_units(retained_snapshot, module_id, options);
    if (rebuilt_object && units.size() != 1) throw ValidationError("Select one comparison unit when supplying one rebuilt object");
    std::vector<Selection> selection;
    std::uint64_t rebuilt_bytes = 0;
    for (auto& unit : units) {
        Selection selected; selected.unit = std::move(unit);
        if (rebuilt_object) {
            const auto bytes = std::filesystem::file_size(*rebuilt_object);
            if (bytes > options.object_bytes || bytes > (options.staging_bytes - rebuilt_bytes) / 4)
                throw ExportLimitError("rebuilt input exceeds export admission");
            rebuilt_bytes += bytes * 4;
            selected.rebuilt = read_rebuilt(*rebuilt_object); selected.has_rebuilt = true; }
        selection.push_back(std::move(selected));
    }
    return publish(retained_snapshot, image, std::move(selection), false, directory, control, options, admission);
}

ExportSummary export_project(const ProjectSnapshot& snapshot, const PeImage& image,
                             const std::filesystem::path& directory,
                             const std::optional<std::filesystem::path>& rebuilt_root, const NativeTaskControl* control,
                             const ExportOptions& options, const ExportAdmission& admission)
{
    const detail::StorageProofReuse reuse;
    NativeTaskControl observer;
    if (control)
        observer = *control;
    NativeTaskControl quiet;
    quiet.stop_token = observer.stop_token;
    const auto* callbacks = control ? &observer : nullptr;
    control = &quiet;
    const auto retained_snapshot=snapshot;
    auto units = detail::select_snapshot_comparison_units(retained_snapshot, {}, options);
    // A library alias's module (origin library, no contributions) is a library member, not part of the program. The
    // link takes it from the library, so --all leaves it out; --module still writes it. A program module with no
    // contributions that only declares weak externals still exports. A module that defines an absolute symbol also
    // still exports: no other object of the package defines that symbol.
    if (const auto& project = retained_snapshot.project(); project.required_features.contains("weak-externals")) {
        std::set<StableId, std::less<>> library;
        for (const auto& module : project.modules)
            if (module.origin == ModuleOrigin::Library) library.insert(module.id);
        for (const auto& symbol : project.symbols)
            if (symbol.absolute_value && !symbol.absolute_module_id.empty()) library.erase(symbol.absolute_module_id);
        std::set<StableId, std::less<>> aliases;
        for (const auto& declaration : weak_externals(project, {}, control).declarations)
            if (declaration.link_visible && library.contains(declaration.module_id)) aliases.insert(declaration.module_id);
        std::erase_if(units, [&](const ComparisonUnit& unit) { return aliases.contains(unit.module_id); });
    }
    if (units.empty()) throw ValidationError("the project owns no module to export");
    std::vector<Selection> selection;
    std::uint64_t rebuilt_bytes = 0;
    for (auto& unit : units) {
        detail::task_progress(control, "export-selection", selection.size(), units.size());
        Selection selected; selected.unit = std::move(unit);
        if (rebuilt_root) {
            auto candidate = detail::physical_path(*rebuilt_root) / native_path(selected.unit.object_path);
            candidate.make_preferred();
            if (std::filesystem::is_regular_file(candidate)) {
                const auto bytes = std::filesystem::file_size(candidate);
                if (bytes > options.object_bytes || bytes > (options.staging_bytes - rebuilt_bytes) / 4)
                    throw ExportLimitError("rebuilt input exceeds export admission");
                rebuilt_bytes += bytes * 4;
                selected.rebuilt = read_rebuilt(candidate); selected.has_rebuilt = true; }
        }
        selection.push_back(std::move(selected));
    }
    return publish(retained_snapshot, image, std::move(selection), true, directory, callbacks, options, admission);
}

} // namespace diffzilla
