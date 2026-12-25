#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/project.hpp"
#include "mapped_place.hpp"
#include "output_reads.hpp"
#include "portable_path.hpp"
#include "sha256.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "storage_padding.hpp"
#include "table_leads.hpp"
#include "json.hpp"
#include "toml.hpp"
#include "diff_package_replicated.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <fstream>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>

namespace diffzilla::diff {
namespace {
using CsvRow = std::vector<std::string>;
using Key = std::pair<std::string, std::string>;
using FieldKey = std::tuple<std::string, std::size_t, std::uint32_t>;
void need(bool ok, std::string_view message) { if (!ok) throw ValidationError("Diff package: " + std::string(message)); }
std::uint64_t number(std::string_view text)
{
    auto digits = text; int base = 10;
    if (digits.starts_with("0x")) { digits.remove_prefix(2); base = 16; }
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), value, base);
    need(!digits.empty() && parsed.ec == std::errc{} && parsed.ptr == digits.data() + digits.size(), "invalid unsigned number");
    return value;
}
std::int64_t signed_number(std::string_view text)
{
    std::int64_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    need(!text.empty() && parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), "invalid signed addend");
    need(value >= INT32_MIN && value <= INT32_MAX, "addend exceeds i386 range"); return value;
}
bool digest(std::string_view value)
{
    return value.size() == 64 && std::ranges::all_of(value, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
std::string text_path(const std::filesystem::path& value)
{
    const auto text = value.generic_u8string(); return {reinterpret_cast<const char*>(text.data()), text.size()};
}
void ordinary(const std::filesystem::path& value, bool directory)
{
    const auto physical = detail::physical_path(value);
    const auto status = std::filesystem::symlink_status(physical);
    need(!std::filesystem::is_symlink(status) && (directory ? std::filesystem::is_directory(status) : std::filesystem::is_regular_file(status)),
        "package path is not a regular file/directory");
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(physical.c_str());
    need(attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT), "package path is a reparse point");
#endif
}
const std::map<std::string, CsvRow> headers=[] {std::map<std::string,CsvRow> result{
    {"units", {"id","name","status","object_path","sha256","errors","warnings","rebuilt_path","rebuilt_sha256","module","translation_unit","source_view"}},
    {"contributions", {"unit","id","module","section","rva","size","kind","alignment","emitted_alignment","object_path","object_section","raw_offset","canonical_contribution","group","member","emission","verification_digest"}},
    {"symbols", {"unit","id","name","display_name","kind","binding","rva","file_offset","size","module","contribution","type","catalog","provenance","canonical_symbol","group","member","emission","definition_section","definition_offset"}},
    {"symbol-lead-v1", {"unit","symbol","lead"}},
    {"symbol-places-v1", {"rva","name","binding","module"}},
    {"common-symbols-v1", {"unit","symbol","section","section_name","allocation_rva","allocation_size"}},
    {"reference-aliases-v1", {"unit","relocation","reference","symbol","alias","name","default_symbol","default_name"}},
    {"object-symbols", {"role","object_sha256","symbol_index","unit","section_index","offset","symbol"}},
    {"relocations", {"unit","id","reference","section","offset","kind","target_symbol","target_section","addend","original_source","original_destination","original_addend","source_member","source_emission","choice","target_member","object_path","object_sha256","target_symbol_index","provenance"}},
    {"function-storage-v2", {"unit","evidence","function","role","symbol","rva","size","executable_size","owner_size","comparison_size","dependency_digest"}},
    {"function-comparison-storage-v1", {"unit","evidence","function","role","symbol","rva","size","executable_size","owner_size","comparison_size","dependency_digest","index_domains","indirect_calls"}},
    {"reference-source-classification-v1", {"evidence","reference","classification","source","candidate_size","element_size","view_symbol","view_rva","view_size","dependency_digest"}},
    {"ordinary-data-views-v1", {"unit","evidence","owner","view","owner_rva","view_rva","owner_size","byte_offset","extent","dependency_digest"}},
    {"weak-externals-v1", {"unit","declaration","symbol","name","fallback","search","unit_kind","native_unit","fallback_kind","fallback_id","provenance"}},
    {"weak-reference-projections-v1", {"unit","projection","relocation","reference","declaration","context","source","addend","provenance"}},
    {"weak-ordinary-overrides-v2", {"unit","override","relocation","reference","unit_kind","native_unit","context","source","provenance"}},
    {"selected-emissions", {"id","member","unit","source_view","required","provenance"}},
    {"validation", {"unit","severity","code","entity","module","message"}}
};for(const auto& [name,row]:detail::replica_package_headers())result.emplace(name,row);return result;}();
std::optional<std::pair<std::string, std::size_t>> family(std::string_view name)
{
    if (!name.ends_with(".csv") || name.find('/') != name.npos) return {};
    name.remove_suffix(4);
    if (headers.contains(std::string(name))) return std::pair{std::string(name), std::size_t{0}};
    const auto split = name.rfind('-');
    if (split == name.npos || !headers.contains(std::string(name.substr(0, split)))) return {};
    const auto digits = name.substr(split + 1);
    if (digits.empty() || digits.front() == '0') return {};
    const auto part = number(digits); need(part <= 4096, "CSV part number exceeds limit");
    return std::pair{std::string(name.substr(0, split)), static_cast<std::size_t>(part)};
}
Storage storage(std::string_view value)
{
    if (value == "code") return Storage::Code;
    if (value == "rodata") return Storage::ReadOnlyData;
    if (value == "data") return Storage::Data;
    need(value == "bss", "unknown contribution storage kind"); return Storage::Bss;
}
}
enum class PackageStorageRole { Executable, Pointer, Selector, Padding };
struct PackageStorageSpan {
    PackageStorageRole role;
    std::uint32_t offset, size;
};
struct PackageEnvelope {
    std::string contract, evidence, dependency, calls;
    std::uint32_t size = 0, owner_size = 0, code_size = 0;
    std::size_t symbol_index = 0;
    std::vector<PackageStorageSpan> spans;
};
struct PackageView {
    std::string owner;
    std::uint64_t offset = 0, owner_size = 0;
    std::optional<std::uint64_t> extent;
    std::size_t views = 0;
};
using LiteralKey=std::tuple<StableId,std::uint64_t,std::uint8_t>;
struct LiteralEvidence {std::optional<std::string> hash;bool conflict=false;};
struct PackageData {
    PackageIdentity identity;
    std::vector<PackageUnit> units;
    std::vector<PackageSymbol> symbols;
    std::vector<PackageSymbolInfo> symbol_info;
    std::vector<PackageDiagnostic> diagnostics;
    std::map<std::string, Object> objects;
    std::map<std::string, std::vector<CsvRow>> tables;
    std::map<Key, std::size_t> symbol_ids;
    std::map<Key, const CsvRow*> contributions;
    std::map<FieldKey, const CsvRow*> fields;
    // The allocation of each COMMON definition, which has no section in its object.
    std::map<Key, const CsvRow*> common;
    std::map<Key,const CsvRow*> weak_declarations, weak_projections, ordinary_overrides;
    std::optional<detail_package::ReplicaCapture> replicas;
    std::map<Key, PackageEnvelope> envelopes;
    std::map<std::string, std::vector<std::size_t>> symbol_indices;
    std::set<std::pair<std::string,std::size_t>> envelope_sections;
    std::map<Key,PackageView> data_views;
    std::map<LiteralKey,LiteralEvidence> literal_values;
    // From symbol-places-v1: the first symbol at an address, and the only symbol with a name. No value: several have it.
    std::map<std::uint32_t,const CsvRow*> place_names;
    std::unordered_map<std::string_view,const CsvRow*> places;
};
namespace {
void apply_view(SymbolInput& input, const PackageView& view)
{
    if (view.views) input.annotations.push_back("Package-declared ordinary data owner: " + std::to_string(view.views)
        + " views; overlapping views share this allocation");
    else input.annotations.push_back("Package-declared ordinary data view of " + view.owner.substr(0,512) + " at byte offset "
        + std::to_string(view.offset) + (view.extent ? "; declared extent " + std::to_string(*view.extent)
            : "; extent unconfirmed, preview limited to the owner"));
}
void apply_common(SymbolInput& input, const CsvRow& allocation)
{
    input.section_name = allocation[3]; input.extent_source = ExtentSource::PackageMetadata;
}
void apply_envelope(SymbolInput& input, const PackageEnvelope& envelope)
{
    for (const auto& span : envelope.spans) if (span.role != PackageStorageRole::Executable)
        input.storage_ranges.push_back({span.offset,span.size,
            span.role == PackageStorageRole::Padding ? StorageRangeKind::Padding : StorageRangeKind::Data});
    input.annotations.push_back("Package-declared " + envelope.contract + ": " + std::to_string(envelope.code_size)
        + " executable bytes, " + std::to_string(envelope.size) + " comparison bytes");
    if (envelope.contract == "function-comparison-storage-v1") {
        input.annotations.push_back("Runtime index domains are unproved (comparison-only storage contract)");
        if (!envelope.calls.empty()) input.annotations.push_back("Unproved indirect call sites (original RVAs): " + envelope.calls);
    }
}
// The carried policy sends a reference to a copy or placed alias to its home, as the unit report does (Model D, D25).
void route_replica(SymbolInput& input, Reference& field, const PackageData& data, std::string_view unit, const CsvRow* origin)
{
    const ReplicaTarget* target = nullptr;
    if (field.weak_target) {
        if (!origin || (*origin)[6].empty()) return;
        const auto& primary = data.symbols[data.symbol_ids.at({std::string(unit),(*origin)[6]})];
        if (primary.weak_declaration.empty()) return;
        const auto& declaration = *data.weak_declarations.at({std::string(unit),primary.weak_declaration});
        if (!(target = data.replicas->target(declaration[9]))) return;
        apply_replica_weak_fallback(field, *target, unit);
    } else {
        if (!(target = data.replicas->target(field.native_target))) return;
        // Routed once already: a rebuilt field is resolved by name and then by its captured origin.
        if (field.native_target == target->output_symbol && field.target_name == target->name &&
            field.target_address == std::uint64_t(data.identity.image_base) + target->home_start.value)
            return;
        apply_replica_target(field, *target, unit, data.identity.image_base,
                             [&](std::string_view why) { input.diagnostics.emplace_back(why); });
    }
    auto note = "Replicated policy: " + target->symbol.substr(0, 256) + " compares as " + target->name.substr(0, 256) +
                " at " + detail::hex(target->home_start.value) + " in " + target->home_unit.substr(0, 256);
    if (input.annotations.size() < 256 && std::ranges::find(input.annotations, note) == input.annotations.end())
        input.annotations.push_back(std::move(note));
}
void apply_origins(SymbolInput& input, const PackageData& data, const PackageSymbol& symbol, bool restore_bytes, const NativeTaskControl* control)
{
    const auto& raw = data.objects.at(symbol.unit).symbols()[symbol.object_index];
    std::size_t ordinary_text=0;
    for (auto& field : input.references) {
        detail::task_checkpoint(control);
        // A COFF absolute target is the definition of an absolute symbol in this object, so its origin must be
        // the same absolute symbol with the same value.
        const bool coff_absolute = field.target_absolute_value && field.coff_target_location==Location::Absolute;
        // A lead starts the input before the symbol, so field offsets count from raw.value - lead.
        const auto& origin = *data.fields.at({symbol.unit,*raw.section,raw.value - symbol.lead + field.offset});
        if (coff_absolute) {
            const auto* target = origin[6].empty() ? nullptr : &data.symbols[data.symbol_ids.at({symbol.unit,origin[6]})];
            if (!target || target->rva || target->absolute_value != field.target_absolute_value)
                throw ValidationError("Package image origin cannot replace a COFF absolute value");
        }
        if (restore_bytes) field.native_id = origin[2];
        // A reviewed decision belongs to the restored original, not the raw rebuilt input.
        if(restore_bytes && origin.size()==25) {
            need(origin[24].size()<=16*1024*1024-ordinary_text,"Source text of not-weak decisions exceeded its size limit");
            ordinary_text+=origin[24].size();
            field.native_ordinary_override=origin[24];
        }
        if (!origin[6].empty()) {
            const auto& target = data.symbols[data.symbol_ids.at({symbol.unit,origin[6]})];
            field.native_target = target.weak_declaration.empty()
                ?(target.member.empty()?target.canonical_symbol:target.member):target.id;
            field.target_absolute_value = target.absolute_value;
            // A COMMON definition compares as the BSS definition that the link makes of it.
            if (field.coff_target_location == Location::Common && data.common.contains({target.unit,target.id})) {
                field.target_storage = Storage::Bss;
                field.coff_target_location = Location::Defined;
            }
            if (target.rva) field.target_address = std::uint64_t(data.identity.image_base) + *target.rva;
        } else {
            const auto& section = *data.contributions.at({symbol.unit,origin[7]});
            field.native_target = origin[7]; field.target_address = std::uint64_t(data.identity.image_base) + number(section[4]);
        }
        if(field.weak_target) {
            need(data.identity.weak_externals && (origin.size()==24 || origin.size()==25) && !origin[22].empty() && !origin[23].empty(),
                "weak field lacks versioned projection provenance");
            field.target_address.reset();field.target_absolute_value.reset();field.target_value_hash.reset();
            field.local_target_offset.reset();
        }
        if (data.replicas) route_replica(input, field, data, symbol.unit, &origin);
        if (!restore_bytes) continue;
        const auto literal=parse_real_literal_name(field.target_name);
        if(literal.status==RealNameStatus::Value) {
            field.target_value_hash.reset();
            if(field.target_address) {
                const auto found=data.literal_values.find({field.native_target,*field.target_address,literal.width});
                if(found!=data.literal_values.end()) {
                    field.target_value_hash=found->second.hash;
                    if(found->second.conflict && input.diagnostics.size()<256)
                        input.diagnostics.push_back("Package real literal has conflicting or symbolic information about its payload");
                }
            }
        }
        const bool absolute = origin.size() > 20 && !origin[20].empty();
        const auto source = number(origin[9]), destination = number(origin[absolute ? 20 : 10]);
        const auto encoded = field.type == 6 ? std::int64_t(absolute ? 0 : data.identity.image_base) + static_cast<std::int64_t>(destination)
            : static_cast<std::int64_t>(destination) - static_cast<std::int64_t>(source) - 4;
        need(field.type == 6 || (encoded >= INT32_MIN && encoded <= INT32_MAX), "original relative field exceeds i386 range");
        for (unsigned i = 0; i < 4; ++i) input.bytes.at(field.offset + i) = static_cast<std::byte>(static_cast<std::uint32_t>(encoded) >> (8 * i));
    }
    if (restore_bytes && !input.bytes.empty()) {
        const auto begin = raw.value - symbol.lead;
        const auto end = std::uint64_t(begin) + input.size;
        for (auto at = data.fields.lower_bound({symbol.unit,*raw.section,begin > 3 ? begin - 3 : 0});
            at != data.fields.end() && std::get<0>(at->first) == symbol.unit && std::get<1>(at->first) == *raw.section
                && std::get<2>(at->first) < end; ++at) {
            detail::task_checkpoint(control);
            const auto start = std::get<2>(at->first);
            if (std::uint64_t(start) + 4 <= begin || (start >= begin && std::uint64_t(start) + 4 <= end)) continue;
            const auto& origin = *at->second;
            const auto source = number(origin[9]), destination = number(origin[10]);
            const auto encoded = origin[5] == "dir32" ? std::int64_t(data.identity.image_base) + static_cast<std::int64_t>(destination)
                : static_cast<std::int64_t>(destination) - static_cast<std::int64_t>(source) - 4;
            need(origin[5] == "dir32" || (encoded >= INT32_MIN && encoded <= INT32_MAX), "original relative field exceeds i386 range");
            for (auto byte = std::max<std::uint64_t>(start,begin); byte < std::min<std::uint64_t>(std::uint64_t(start) + 4,end); ++byte)
                input.bytes.at(static_cast<std::size_t>(byte - begin)) = static_cast<std::byte>(static_cast<std::uint32_t>(encoded) >> (8 * (byte - start)));
            input.diagnostics.push_back("Selected view intersects part of a relocation field; symbolic comparison is unavailable");
        }
    }
}
}
Package load_package(const std::filesystem::path& root, PackageLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(limits.files && limits.files <= 4096 && limits.units && limits.units <= 4096 && limits.rows && limits.rows <= 1000000
        && limits.input_bytes && limits.input_bytes <= 512 * 1024 * 1024 && limits.retained_bytes && limits.retained_bytes <= 512 * 1024 * 1024,
        "invalid package admission limits");
    auto data = std::make_shared<PackageData>();
    std::size_t retained = 0, captured = 0, rows = 0;
    const auto charge = [&](std::size_t bytes) {
        need(bytes <= limits.retained_bytes - retained, "memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT); retained += bytes;
    };
    const auto logical = detail::logical_path(std::filesystem::absolute(root).lexically_normal());
    for (auto ancestor = logical;; ancestor = ancestor.parent_path()) {
        ordinary(ancestor, true); if (ancestor.parent_path() == ancestor) break;
    }
    const auto physical = detail::physical_path(logical);
    // A build folder is the likely mistake. Say so before its files trip a limit meant for packages.
    // The name must match exactly and be a file: Export.toml or a folder named export.toml is not a manifest.
    bool has_manifest = false;
    std::error_code listing;
    for (std::filesystem::directory_iterator at(physical, listing), end; !listing && at != end; at.increment(listing)) {
        std::error_code kind;
        if (at->path().filename() == "export.toml" && at->is_regular_file(kind) && !kind) { has_manifest = true; break; }
    }
    if (!has_manifest) {
        const auto shown = logical.u8string();
        throw ValidationError(std::string(reinterpret_cast<const char*>(shown.data()), shown.size())
            + " is not an export package: it has no export.toml.");
    }
    std::map<std::string, std::string> files;
    std::set<std::string, detail::PortablePathLess> names;
    std::size_t visited = 0;
    for (auto at = std::filesystem::recursive_directory_iterator(physical); at != std::filesystem::recursive_directory_iterator{}; ++at) {
        detail::task_checkpoint(control);
        need(++visited <= limits.files * 4 && at.depth() < 64, "directory inventory limit exceeded");
        const bool directory = std::filesystem::is_directory(at->symlink_status()); ordinary(at->path(), directory);
        const auto relative = text_path(at->path().lexically_relative(physical));
        need(relative.size() <= 4096 && detail::portable_relative_path(relative), "invalid package-relative path");
        if (directory) continue;
        need(files.size() < limits.files && names.insert(relative).second, "too many files or case-colliding paths");
        const auto length = std::filesystem::file_size(at->path());
        const bool payload = relative.starts_with("objects/") || relative.starts_with("rebuilt/");
        if (length > (payload ? 64 * 1024 * 1024 : 512 * 1024))
            throw ValidationError(relative + " is " + std::to_string(length) + (payload
                ? " bytes; files under objects/ and rebuilt/ may be at most 64 MiB."
                : " bytes; other package files may be at most 512 KiB."));
        need(length <= limits.input_bytes - captured, "aggregate package input limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        captured += static_cast<std::size_t>(length); charge(static_cast<std::size_t>(length) + relative.size() + 256);
        std::string bytes(static_cast<std::size_t>(length), '\0');
        // Files under rebuilt/ are copies of compiler objects; the objects under objects/ are generated.
        if (relative.starts_with("rebuilt/"))
            diffzilla::detail::note_output_read(diffzilla::detail::OutputRead::Object, at->path());
        std::ifstream stream(at->path(), std::ios::binary); need(bool(stream), "cannot open package file");
        for (std::size_t offset = 0; offset < bytes.size();) {
            detail::task_checkpoint(control); const auto count = std::min(std::size_t{65536}, bytes.size() - offset);
            stream.read(bytes.data() + offset, static_cast<std::streamsize>(count));
            need(stream.gcount() == static_cast<std::streamsize>(count), "short package read"); offset += count;
        }
        need(stream.peek() == std::char_traits<char>::eof() && !stream.bad(), "file changed while being read");
        ordinary(at->path(), false); files.emplace(relative, std::move(bytes));
    }
    detail::task_progress(control, "diff-package-parse", 0, files.size());
    need(files.contains("export.toml"), "missing export manifest");
    const auto& manifest_bytes = files.at("export.toml");
    need(manifest_bytes.ends_with('\n') && manifest_bytes.size() > 1, "manifest must end with export_id line");
    const auto last_line = manifest_bytes.rfind('\n', manifest_bytes.size() - 2);
    need(last_line != std::string::npos && std::string_view(manifest_bytes).substr(last_line + 1).starts_with("export_id = "), "manifest export_id must be last");
    charge(manifest_bytes.size() * 64);
    toml::table manifest;
    try { manifest = toml::parse(manifest_bytes); } catch (const toml::parse_error&) { throw ValidationError("Diff package: invalid manifest TOML"); }
    // Packages written before the format name carry version numbers instead. They are not converted: the
    // project is simply exported again.
    if (manifest.contains("schema_version") || manifest.contains("coff_writer_version"))
        throw ValidationError("Package from an older version: export it again with this one");
    const auto* format = manifest["format"].as_string();
    need(format && format->get() == package_format_name, "export.toml is not a diffzilla package");
    const auto* revision = manifest["revision"].as_integer();
    need(revision != nullptr, "manifest requires an integer revision");
    if (revision->get() >= 1 && revision->get() < package_format_revision)
        throw ValidationError("Package from an older version: export it again with this one");
    if (revision->get() != package_format_revision)
        throw ValidationError("Diff package: package revision " + std::to_string(revision->get())
            + (revision->get() > package_format_revision ? " needs a newer diffzilla" : " is not known")
            + "; this program reads revision " + std::to_string(package_format_revision));
    need(manifest_bytes.starts_with("format = \"" + std::string(package_format_name) + "\"\nrevision = "
        + std::to_string(package_format_revision) + "\n"), "format and revision must be the first two manifest lines");
    const std::set<std::string_view> allowed{"format","revision","export_mode","project_id","image_id","image_sha256",
        "image_base","image_format","machine","mapping_digest","exporter_version","export_scope","units","exported","blocked","empty","checks",
        "post_link_patch_set_sha256","grouped_section_names","symbol_lead_version","symbol_place_version","common_symbol_version","reference_alias_version","compiler",
        "comparison_unit_selection","selected_unit_digest","emission_selection","selected_emissions","selected_emission_digest","export_id"};
    for (const auto& [key, value] : manifest) { (void)value; need(allowed.contains(key.str()), "unsupported manifest feature/key"); }
    const auto text = [&](std::string_view key) { const auto* node = manifest[key].as_string(); need(node != nullptr, "manifest requires string field");
        auto value = node->get(); need(!value.empty() && value.size() <= 4096, "invalid manifest string"); validate_metadata_text(value); return value; };
    const auto integer = [&](std::string_view key) { const auto* node = manifest[key].as_integer(); need(node && node->get() >= 0, "manifest requires nonnegative integer");
        return static_cast<std::uint64_t>(node->get()); };
    auto& identity = data->identity;
    identity.revision = revision->get();
    if(manifest.contains("grouped_section_names")) {
        const auto* reviewed = manifest["grouped_section_names"].as_boolean();
        need(reviewed && reviewed->get(), "grouped_section_names must be true when present");
        identity.grouped_sections = true;
    }
    if(manifest.contains("compiler")) {
        identity.compiler = text("compiler");
        need(toolchain_profile(identity.compiler).names == NameScheme::Watcom, "The package is from a project with an unknown compiler");
    }
    if(manifest.contains("post_link_patch_set_sha256")) {
        identity.post_link_patches = true;
        identity.post_link_patch_set_sha256=text("post_link_patch_set_sha256");
        need(digest(identity.post_link_patch_set_sha256),"Invalid compiler-byte digest");
    }
    // The optional table sets the package holds. Each comes complete or not at all.
    std::set<std::string> present;
    for (const auto& [name, bytes] : files) { (void)bytes; if (const auto kind = family(name)) present.insert(kind->first); }
    const bool replica_package = std::ranges::any_of(detail::replica_package_headers(),
        [&](const auto& table) { return present.contains(table.first); });
    const bool lead_package = present.contains("symbol-lead-v1");
    need(lead_package == manifest.contains("symbol_lead_version")
        && (!lead_package || integer("symbol_lead_version") == 1), "symbol lead table and manifest version disagree");
    const bool place_package = present.contains("symbol-places-v1");
    need(place_package == manifest.contains("symbol_place_version")
        && (!place_package || (integer("symbol_place_version") == 1 && !identity.compiler.empty())), "symbol place table and manifest version disagree");
    const bool common_package = present.contains("common-symbols-v1");
    need(common_package == manifest.contains("common_symbol_version")
        && (!common_package || integer("common_symbol_version") == 1), "COMMON symbol table and manifest version disagree");
    const bool alias_package = present.contains("reference-aliases-v1");
    need(alias_package == manifest.contains("reference_alias_version")
        && (!alias_package || integer("reference_alias_version") == 1), "relocation alias table and manifest version disagree");
    const bool weak_package = present.contains("weak-externals-v1");
    need(!alias_package || weak_package, "relocation aliases need the weak external tables");
    const bool ordinary_overrides = present.contains("weak-ordinary-overrides-v2");
    identity.weak_externals = weak_package; identity.replicated_definitions = replica_package;
    need(text("image_format") == "pe32" && text("machine") == "i386", "unsupported image format");
    const auto image_base = integer("image_base"); need(image_base <= UINT32_MAX, "image base exceeds PE32"); identity.image_base = static_cast<std::uint32_t>(image_base);
    identity.mode = text("export_mode"); need(identity.mode == "physical" || identity.mode == "unfolded", "unknown export mode");
    const auto scope = text("export_scope"); need(scope == "module" || scope == "project", "unknown export scope");
    for (const auto* key : {"comparison_unit_selection","emission_selection"}) {
        const auto value = text(key); need(value == "all" || value == "explicit", "unknown selection mode");
    }
    (void)text("exporter_version");
    identity.project_id = text("project_id"); identity.image_id = text("image_id"); identity.image_sha256 = text("image_sha256");
    identity.mapping_digest = text("mapping_digest"); identity.export_id = text("export_id");
    need(digest(identity.image_sha256) && digest(identity.mapping_digest) && digest(identity.export_id), "invalid provenance digest");
    detail::Sha256 framed;
    const auto length = [&](std::uint64_t n) { std::array<char, 8> bytes{}; for (unsigned i = 0; i < 8; ++i) bytes[i] = static_cast<char>(n >> (8 * i));
        framed.update(std::string_view(bytes.data(), bytes.size())); };
    std::map<std::string, std::set<std::size_t>> parts;
    for (const auto& [name, bytes] : files) {
        detail::task_checkpoint(control);
        const auto hashed = name == "export.toml" ? std::string_view(bytes).substr(0, last_line + 1) : std::string_view(bytes);
        length(name.size()); framed.update(name); length(hashed.size());
        for (std::size_t offset = 0; offset < hashed.size(); offset += 65536) { detail::task_checkpoint(control); framed.update(hashed.substr(offset, 65536)); }
        if (const auto kind = family(name)) {
            auto header = headers.at(kind->first);
            if (kind->first == "symbols") {
                header.push_back("absolute_value");
                if (weak_package) header.push_back("weak_declaration");
            }
            if (kind->first == "relocations") {
                header.push_back("original_absolute_destination"); header.push_back("observed_absolute_value");
                if (weak_package) {
                    header.push_back("weak_declaration"); header.push_back("weak_projection");
                    if (ordinary_overrides) header.push_back("ordinary_override");
                }
            }
            const auto lines = static_cast<std::size_t>(std::ranges::count(bytes, '\n'));
            need(lines && lines <= 4097 && bytes.ends_with('\n') && bytes.find('\r') == bytes.npos && bytes.find('\0') == bytes.npos, "invalid CSV text/count limits");
            std::size_t begin = 0;
            for (std::size_t i = 0; i < bytes.size(); ++i) if (bytes[i] == '\n') { need(i - begin < 4096, "CSV record exceeds 4 KiB"); begin = i + 1; }
            charge(bytes.size() * 4 + lines * (header.size() * sizeof(std::string) + 1024));
            auto table = parse_csv(bytes); need(!table.empty() && table.front() == header, "unexpected CSV header");
            parts[kind->first].insert(kind->second); auto& target = data->tables[kind->first];
            for (std::size_t i = 1; i < table.size(); ++i) {
                detail::task_checkpoint(control); need(++rows <= limits.rows && table[i].size() == header.size(), "record count/width limit exceeded");
                for (const auto& cell : table[i]) validate_metadata_text(cell);
                target.push_back(std::move(table[i]));
            }
        } else need(name == "export.toml" || name.starts_with("objects/") || name.starts_with("rebuilt/"), "unknown package file family");
    }
    need(framed.finish() == identity.export_id, "complete package digest mismatch");
    for (const auto& [name, indexes] : parts) { (void)name; std::size_t expected = 0; for (const auto index : indexes) need(index == expected++, "CSV part sequence has a gap"); }
    for (const auto* name : {"units","contributions","symbols","object-symbols","relocations","selected-emissions","validation"})
        need(parts.contains(name), "missing required package table");
    // An annotation table is written only when it has rows.
    for (const auto* name : {"function-storage-v2","function-comparison-storage-v1","reference-source-classification-v1","ordinary-data-views-v1"})
        need(!parts.contains(name) || !data->tables.at(name).empty(), "annotation table is present but empty");
    need(weak_package == parts.contains("weak-reference-projections-v1") && weak_package == ordinary_overrides,
         "weak provenance tables are incomplete");
    for(const auto& [name,header]:detail::replica_package_headers()) {
        (void)header;need(replica_package==parts.contains(name),"replica tables are incomplete");
    }
    const auto* checks = manifest["checks"].as_array();
    const std::set<std::string> expected_checks{"project_structure","dependency_closure","image_identity","file_backing","coff_validation"};
    need(checks && checks->size() == expected_checks.size(), "invalid check profile");
    std::set<std::string> declared_checks;
    for (const auto& check : *checks) { const auto* value = check.as_string(); need(value != nullptr, "invalid check name"); declared_checks.insert(value->get()); }
    need(declared_checks == expected_checks, "unsupported check profile");
    std::set<std::string> used_payloads, unit_ids;
    std::map<std::string, const CsvRow*> unit_rows;
    std::map<std::string, std::vector<std::size_t>> raw_slots;
    std::map<FieldKey, const Relocation*> coff_fields;
    std::size_t exported = 0, blocked = 0, empty = 0;
    for (const auto& row : data->tables.at("units")) {
        detail::task_checkpoint(control);
        need(data->units.size() < limits.units && !row[0].empty() && !row[9].empty() && unit_ids.insert(row[0]).second, "invalid/repeated unit");
        (void)number(row[5]); (void)number(row[6]); unit_rows.emplace(row[0], &row);
        data->units.push_back({row[0],row[9],row[1],row[2],row[3],row[4]});
        need(number(row[5]) <= limits.rows && number(row[6]) <= limits.rows, "diagnostic counts exceed row limit");
        data->units.back().errors = static_cast<std::size_t>(number(row[5]));
        data->units.back().warnings = static_cast<std::size_t>(number(row[6]));
        if (row[2] == "exported") {
            need(detail::portable_relative_path(row[3]) && row[3].starts_with("objects/"), "invalid unit object path");
            ++exported; need(digest(row[4]) && files.contains(row[3]) && used_payloads.insert(row[3]).second, "missing/reused object payload");
            const auto& raw = files.at(row[3]); need(sha256(raw) == row[4], "object SHA-256 mismatch");
            auto object = parse_coff(std::as_bytes(std::span(raw.data(), raw.size())), object_limits(data->identity.compiler), control); charge(object.retained_bytes());
            const auto& stored = data->objects.emplace(row[0], std::move(object)).first->second;
            // The writer emits only code, data and BSS sections, so anything else was not written by it.
            for (const auto& section : stored.sections()) need(section.storage != Storage::Metadata, "object contains a metadata section");
            auto& slots = raw_slots[row[0]];
            const auto raw_count = stored.symbols().empty() ? 0 : std::size_t(stored.symbols().back().raw_index) + 1;
            charge(raw_count * sizeof(std::size_t)); slots.assign(raw_count, SIZE_MAX);
            for (std::size_t i = 0; i < stored.symbols().size(); ++i) slots[stored.symbols()[i].raw_index] = i;
            for (std::size_t i = 0; i < stored.sections().size(); ++i) {
                charge(stored.sections()[i].relocations.size() * 128);
                for (const auto& field : stored.sections()[i].relocations)
                    need(coff_fields.emplace(FieldKey{row[0],i,field.offset}, &field).second, "duplicate object relocation field");
            }
            if (!row[7].empty()) {
                need(row[7].starts_with("rebuilt/") && detail::portable_relative_path(row[7]) && digest(row[8]) && files.contains(row[7])
                    && used_payloads.insert(row[7]).second && sha256(files.at(row[7])) == row[8], "invalid rebuilt payload/hash");
            } else need(row[8].empty(), "rebuilt hash has no payload");
        } else {
            need(row[2] == "blocked" || row[2] == "empty", "unknown unit status"); row[2] == "blocked" ? ++blocked : ++empty;
            need(row[3].empty() && row[4].empty() && row[7].empty() && row[8].empty(), "unavailable unit declares payload");
        }
    }
    need(integer("units") == data->units.size() && integer("exported") == exported && integer("blocked") == blocked && integer("empty") == empty,
        "manifest unit totals disagree");
    std::map<std::string, std::pair<std::size_t,std::size_t>> diagnostic_counts;
    for (const auto& row : data->tables.at("validation")) {
        need(unit_rows.contains(row[0]) && (row[1] == "error" || row[1] == "warning") && !row[2].empty(), "invalid unit diagnostic");
        auto& counts = diagnostic_counts[row[0]]; row[1] == "error" ? ++counts.first : ++counts.second;
        data->diagnostics.push_back({row[0],row[3],row[4],row[1],row[2],row[5]});
    }
    for (const auto& unit : data->units) {
        const auto counts = diagnostic_counts[unit.id];
        need(counts.first == unit.errors && counts.second == unit.warnings, "diagnostic totals disagree with unit");
        need(unit.status == "blocked" ? unit.errors != 0 : unit.errors == 0, "unit status disagrees with diagnostics");
    }
    for (const auto& [name, bytes] : files) { (void)bytes; if (name.starts_with("objects/") || name.starts_with("rebuilt/")) need(used_payloads.contains(name), "undeclared object payload"); }
    std::map<std::pair<std::string, std::size_t>, const CsvRow*> section_rows;
    for (const auto& row : data->tables.at("contributions")) {
        detail::task_checkpoint(control); const auto object = data->objects.find(row[0]); need(object != data->objects.end(), "contribution has no exported unit");
        const auto index = number(row[10]); need(index && index <= object->second.sections().size(), "invalid object section join");
        const auto& section = object->second.sections()[static_cast<std::size_t>(index - 1)];
        need(number(row[5]) == section.size && storage(row[6]) == section.storage && number(row[11]) == section.raw_offset
            && number(row[8]) == section.alignment && row[9] == unit_rows.at(row[0])->at(3), "contribution/object section disagreement");
        const auto rva = number(row[4]), size = number(row[5]);
        need(rva <= UINT32_MAX - identity.image_base && size <= UINT32_MAX - identity.image_base - rva + 1 && !row[12].empty(),
            "invalid original contribution geometry");
        need(data->contributions.emplace(Key{row[0],row[1]}, &row).second
            && section_rows.emplace(std::pair{row[0],static_cast<std::size_t>(index - 1)}, &row).second, "duplicate contribution/section join");
        need(row[13].empty() ? row[14].empty() && row[15].empty() && row[16].empty()
            : !row[14].empty() && !row[15].empty() && digest(row[16]), "incomplete fold section provenance");
    }
    for (const auto& [unit, object] : data->objects) for (std::size_t index = 0; index < object.sections().size(); ++index)
        need(section_rows.contains({unit,index}), "object section lacks original provenance");
    std::map<Key, std::size_t> joins;
    std::set<std::pair<std::string,std::uint64_t>> joined_slots;
    for (const auto& row : data->tables.at("object-symbols")) {
        detail::task_checkpoint(control); need(unit_rows.contains(row[3]), "symbol join has no unit");
        need(row[0] == "reference" && data->objects.contains(row[3]) && row[1] == unit_rows.at(row[3])->at(4), "invalid symbol join role/hash");
        const auto& object = data->objects.at(row[3]); const auto raw = number(row[2]); const auto& slots = raw_slots.at(row[3]);
        need(raw < slots.size() && slots[static_cast<std::size_t>(raw)] != SIZE_MAX && !row[6].empty(), "symbol join points at auxiliary/missing slot");
        const auto index = slots[static_cast<std::size_t>(raw)]; const auto& symbol = object.symbols()[index];
        need(!symbol.section_symbol && number(row[4]) == (symbol.section ? *symbol.section + 1 : 0) && number(row[5]) == symbol.value,
            "raw symbol join location disagreement");
        need(joined_slots.insert({row[3],raw}).second, "raw symbol slot is joined more than once");
        need(joins.emplace(Key{row[3],row[6]}, index).second, "duplicate raw symbol join");
    }
    data->symbols.reserve(data->tables.at("symbols").size());
    charge(data->tables.at("symbols").size()*sizeof(PackageSymbolInfo));
    data->symbol_info.reserve(data->tables.at("symbols").size());
    for (const auto& [unit, object] : data->objects) {
        charge(object.symbols().size() * sizeof(std::size_t) + 128);
        data->symbol_indices.emplace(unit, std::vector<std::size_t>(object.symbols().size(), SIZE_MAX));
    }
    std::map<std::string, std::size_t> symbol_counts;
    std::map<std::string, Key> emitted_definitions;
    auto& replicas = data->replicas;
    if(replica_package)replicas.emplace(data->tables,identity,data->units,charge,control);
    std::map<Key, std::pair<std::size_t,std::size_t>> defined_functions;
    std::map<Key,const CsvRow*> symbol_metadata;
    std::size_t common_definitions = 0;
    if (common_package) {
        const auto& rows_common = data->tables.at("common-symbols-v1");
        need(!rows_common.empty(), "empty COMMON symbol table");
        for (const auto& row : rows_common) {
            detail::task_checkpoint(control);
            const auto start = number(row[4]), size = number(row[5]);
            need(!row[2].empty() && size && start <= UINT32_MAX - identity.image_base && size <= UINT32_MAX - identity.image_base - start + 1,
                "invalid COMMON allocation geometry");
            charge(sizeof(std::pair<const Key,const CsvRow*>)*2 + row[0].size() + row[1].size() + 64);
            need(data->common.emplace(Key{row[0],row[1]},&row).second, "duplicate COMMON symbol");
        }
    }
    for (const auto& row : data->tables.at("symbols")) {
        detail::task_checkpoint(control); const auto joined = joins.find({row[0],row[1]}); need(joined != joins.end(), "symbol lacks raw-index join");
        const auto& symbol = data->objects.at(row[0]).symbols()[joined->second];
        need(symbol.name == row[2] && (row[4] == "function" || row[4] == "data") && (row[5] == "local" || row[5] == "external"), "symbol name/kind/binding disagreement");
        // An object can define an absolute symbol of its module (COFF section -1).
        const bool absolute_definition = symbol.location == Location::Absolute && row.size() > 20 && !row[20].empty();
        // In every package, a mapping symbol that the object defines as absolute has a row with its value and module.
        need(symbol.location != Location::Absolute || absolute_definition, "invalid absolute symbol provenance");
        const auto common_row = data->common.find({row[0],row[1]});
        const bool common_definition = common_row != data->common.end();
        need((symbol.location == Location::Common) == common_definition, "COMMON symbol and its allocation row disagree");
        if(weak_package) need(symbol.location==Location::Defined || symbol.location==Location::Undefined || absolute_definition
            || common_definition, "The mapping symbol must be a definition or an external declaration");
        const bool weak=weak_package && !row[21].empty();
        need(symbol.function() == (row[4] == "function") && symbol.storage_class == (weak?105:row[5] == "local" ? 3 : 2)
            && bool(symbol.weak)==weak, "COFF symbol type/binding disagreement");
        need(number(row[18]) == (symbol.section ? *symbol.section + 1 : 0) && number(row[19]) == symbol.value
            && !row[1].empty() && (weak || !row[14].empty()), "symbol definition/origin disagreement");
        if(weak) {
            need(row[1]=="weak:"+row[21] && row[5]=="external" && symbol.location==Location::Undefined
                && !symbol.section && symbol.value==0 && !symbol.size,"weak primary has storage or a false identity");
            for(const auto cell:{3u,6u,7u,8u,9u,10u,11u,12u,14u,15u,16u,17u,20u})
                need(row[cell].empty(),"The weak primary has storage provenance absent from the mapping");
            need(!row[13].empty(),"weak primary lacks review provenance");
        }
        PackageSymbolInfo info;
        const auto& logical_owner=row[16].empty()?row[14]:row[16];
        charge(logical_owner.size()+128);info.owner=logical_owner;
        PackageSymbol result; result.unit = row[0]; result.id = row[1]; result.name = row[2]; result.canonical_symbol = row[14];
        result.canonical_contribution = row[10]; result.member = row[16]; result.emission = row[17]; result.object_index = joined->second;
        if(weak) {result.weak_declaration=row[21];info.owner=row[21];}
        if (!row[6].empty()) { need(number(row[6]) <= UINT32_MAX - identity.image_base, "symbol VA exceeds PE32"); result.rva = static_cast<std::uint32_t>(number(row[6])); }
        if (row.size() > 20 && !row[20].empty()) {
            need(number(row[20]) <= UINT32_MAX && !result.rva && row[7].empty() && row[8].empty()
                && row[10].empty() && row[4] == "data" && row[5] == "external" && !symbol.section
                && (absolute_definition ? row[9] == unit_rows.at(row[0])->at(9) && symbol.value == number(row[20])
                                        : row[9].empty() && symbol.location == Location::Undefined && symbol.value == 0),
                "invalid absolute symbol provenance");
            result.absolute_value = static_cast<std::uint32_t>(number(row[20]));
        }
        if (!row[8].empty()) { result.size = number(row[8]); need(*result.size != 0, "declared extent must be positive"); }
        need(row[15].empty() ? result.member.empty() && result.emission.empty() : !result.member.empty() && result.rva && result.size,
            "incomplete logical declaration provenance");
        if (symbol.section) {
            need(section_rows.contains({row[0],*symbol.section}), "symbol has no original section provenance");
            const auto& section = *section_rows.at({row[0],*symbol.section});
            charge(section[3].size()+section[2].size());info.section=section[3];info.source_module=section[2];
            need(result.rva && *result.rva == number(section[4]) + symbol.value && result.canonical_contribution == section[12], "symbol original position disagrees with section");
            if (result.size) need(*result.size <= number(section[5]) - symbol.value, "declared symbol extent crosses section");
            need(row[15] == section[13] && result.member == section[14] && result.emission == section[15], "symbol/section occurrence disagreement");
        } else if (common_definition) {
            const auto& allocation = *common_row->second;
            const auto start = number(allocation[4]), size = number(allocation[5]);
            need(row[4] == "data" && row[5] == "external" && row[15].empty() && result.member.empty() && result.emission.empty()
                && !result.canonical_contribution.empty() && row[9] == unit_rows.at(row[0])->at(9) && result.rva && result.size
                && *result.size == symbol.value && *result.rva >= start && *result.rva - start <= size
                && *result.size <= size - (*result.rva - start), "COMMON symbol disagrees with its allocation");
            charge(allocation[2].size()+row[9].size());info.section=allocation[2];info.source_module=row[9];
            ++common_definitions;
        } else need(result.emission.empty(), "undefined symbol declares an emitted copy");
        need(data->symbol_ids.emplace(Key{row[0],row[1]},data->symbols.size()).second, "duplicate symbol ID in unit");
        if(weak) {charge(128+row[0].size()+row[1].size());symbol_metadata.emplace(Key{row[0],row[1]},&row);}
        ++symbol_counts[row[0]];
        data->symbol_indices.at(row[0])[joined->second] = data->symbols.size();
        if (symbol.section && symbol.function()) {
            auto& match = defined_functions[{result.unit,result.canonical_symbol}];
            ++match.first; match.second = data->symbols.size();
        }
        if (!result.emission.empty()) need(emitted_definitions.emplace(result.emission,Key{result.unit,result.member}).second, "duplicate emitted definition");
        data->symbols.push_back(std::move(result));
        data->symbol_info.push_back(std::move(info));
    }
    need(joins.size() == data->symbols.size(), "unconsumed raw symbol joins");
    need(common_definitions == data->common.size(), "COMMON allocation row has no symbol");
    if (common_package) {
        // The symbols of one allocation have to describe the same allocation, and none can share its bytes.
        struct Allocation { const CsvRow* row; std::vector<std::pair<std::uint64_t,std::uint64_t>> extents; };
        std::map<Key,Allocation> allocations;
        for (const auto& [key, row] : data->common) {
            detail::task_checkpoint(control);
            const auto& symbol = data->symbols[data->symbol_ids.at(key)];
            charge(sizeof(std::pair<const Key,Allocation>) + symbol.canonical_contribution.size() + key.first.size() + 96);
            auto& allocation = allocations.try_emplace(Key{key.first,symbol.canonical_contribution}, Allocation{row,{}}).first->second;
            const auto& first = *allocation.row;
            need((*row)[2] == first[2] && (*row)[3] == first[3] && number((*row)[4]) == number(first[4]) && number((*row)[5]) == number(first[5]),
                "COMMON symbols disagree about their allocation");
            allocation.extents.emplace_back(*symbol.rva, *symbol.rva + *symbol.size);
        }
        for (auto& [key, allocation] : allocations) {
            detail::task_checkpoint(control);
            std::ranges::sort(allocation.extents);
            for (std::size_t i = 1; i < allocation.extents.size(); ++i)
                need(allocation.extents[i-1].second <= allocation.extents[i].first, "COMMON symbols overlap");
        }
        for (const auto& row : data->tables.at("contributions"))
            need(!allocations.contains({row[0],row[12]}), "COMMON allocation also has a section");
    }
    if (place_package) {
        for (const auto& row : data->tables.at("symbol-places-v1")) {
            detail::task_checkpoint(control);
            const auto rva = row[0].empty() ? std::optional<std::uint64_t>{} : number(row[0]);
            need(rva.value_or(0) <= UINT32_MAX && !row[1].empty() && (row[2] == "local" || row[2] == "external" || (row[2] == "alias" && row[3].empty())),
                "invalid symbol place");
            if (rva && row[2] != "alias") data->place_names.emplace(static_cast<std::uint32_t>(*rva), &row);
            const auto [at, added] = data->places.emplace(row[1], &row);
            if (!added) at->second = nullptr;
        }
    }
    if (lead_package) {
        const auto& leads = data->tables.at("symbol-lead-v1");
        need(!leads.empty(), "empty symbol lead table");
        for (const auto& row : leads) {
            const auto found = data->symbol_ids.find({row[0], row[1]});
            need(found != data->symbol_ids.end(), "unknown symbol lead subject");
            auto& symbol = data->symbols[found->second];
            const auto& object = data->objects.at(symbol.unit);
            const auto& raw = object.symbols()[symbol.object_index];
            const auto lead = number(row[2]);
            need(!raw.function() || !data->identity.compiler.empty(),
                "a function has jump tables in front of it, and the package does not say which compiler puts them there");
            need(lead && !symbol.lead && symbol.rva && lead <= *symbol.rva && raw.section
                && (raw.function() ? lead >= 4 : symbol.size.has_value()) && symbol.member.empty() && lead <= raw.value,
                "invalid or repeated symbol lead");
            const auto& section = object.sections()[*raw.section];
            need((raw.function() ? section.storage == Storage::Code
                    : section.storage == Storage::Data || section.storage == Storage::ReadOnlyData)
                && symbol.size.value_or(0) <= section.size - raw.value, "symbol lead range crosses initialized section storage");
            symbol.lead = static_cast<std::uint32_t>(lead);
        }
    }
    for (const auto& [unit, object] : data->objects) {
        std::size_t count = 0; for (const auto& symbol : object.symbols()) if (!symbol.section_symbol) ++count;
        need(symbol_counts[unit] == count, "object has unjoined primary definitions");
    }
    if(replicas)replicas->complete(data->symbol_ids,data->symbols);
    // Validate the resolver contract against primary/auxiliary raw slots before
    // admitting any projected field. These are captured claims, not link results.
    need(data->tables["weak-externals-v1"].size()<=4096
        && data->tables["weak-reference-projections-v1"].size()<=65536
        && data->tables["weak-ordinary-overrides-v2"].size()<=65536-data->tables["weak-reference-projections-v1"].size(),
        "weak project record limits exceeded");
    std::set<Key> weak_symbols;
    std::set<std::string> weak_declaration_ids;
    std::map<Key,std::size_t> weak_names;
    const auto weak_review_provenance=[](std::string_view value) {
        const auto split=value.rfind(':');
        need(split!=value.npos && split && split+1<value.size(),"weak review provenance is missing");
        need(number(value.substr(split+1))>0,"weak review record must be positive");
    };
    for(const auto& row:data->tables["weak-externals-v1"]) {
        detail::task_checkpoint(control);
        need(weak_package && !row[1].empty() && data->objects.contains(row[0])
            && data->symbol_ids.contains({row[0],row[2]}) && data->symbol_ids.contains({row[0],row[4]}),
            "weak declaration has missing unit/symbol/fallback joins");
        const auto& selected=data->symbols[data->symbol_ids.at({row[0],row[2]})];
        const auto& fallback=data->symbols[data->symbol_ids.at({row[0],row[4]})];
        const auto& object=data->objects.at(row[0]);
        const auto& raw=object.symbols()[selected.object_index];
        const auto& raw_fallback=object.symbols()[fallback.object_index];
        need(selected.weak_declaration==row[1] && selected.id=="weak:"+row[1]
            && selected.name==row[3] && raw.weak && raw.weak->fallback==fallback.object_index
            && raw.weak->search==number(row[5]) && number(row[5])>=1 && number(row[5])<=3,
            "weak declaration/raw resolver disagreement");
        need(fallback.weak_declaration.empty() && !raw_fallback.weak && raw_fallback.storage_class==2
            && (raw_fallback.location==Location::Defined || raw_fallback.location==Location::Undefined)
            && !fallback.absolute_value && fallback.rva && raw.function()==raw_fallback.function(),
            "A weak fallback must be an external definition or declaration that is not weak itself, with an image address and the same symbol kind");
        need((row[6]=="unit" || row[6]=="module") && row[7]==row[0]
            && (row[6]!="module" || unit_rows.at(row[0])->at(9)==row[0])
            && (identity.mode!="physical" || row[6]=="module"),"weak declaration unit scope disagrees");
        need(row[8]=="symbol" || row[8]=="member","unknown weak fallback identity kind");
        if(row[8]=="symbol") need(fallback.canonical_symbol==row[9] && fallback.id==row[9] && fallback.member.empty(),
            "The weak fallback ID differs from the mapping");
        else need(!row[9].empty() && fallback.member==row[9]
            && fallback.id==(fallback.emission.empty()?"logical:"+row[9]:"emission:"+fallback.emission),
            "weak member fallback identity disagrees");
        weak_review_provenance(row[10]);
        need(symbol_metadata.at({row[0],row[2]})->at(13)==row[10],"weak symbol review provenance disagrees");
        const auto& bytes=files.at(unit_rows.at(row[0])->at(3));
        std::uint32_t table=0;for(unsigned b=0;b<4;++b)table|=std::uint32_t(static_cast<unsigned char>(bytes.at(8+b)))<<(8*b);
        const auto at=std::uint64_t(table)+std::uint64_t(raw.raw_index)*18;
        need(at+36<=bytes.size() && static_cast<unsigned char>(bytes[static_cast<std::size_t>(at)+17])==1,
            "weak project auxiliary shape disagrees");
        for(unsigned b=26;b<36;++b)need(bytes[static_cast<std::size_t>(at)+b]==0,"weak auxiliary reserved bytes are nonzero");
        charge(384+row[0].size()*4+row[1].size()*2+row[3].size());
        need(weak_declaration_ids.insert(row[1]).second && weak_names.emplace(Key{row[0],row[3]},0).second,
            "duplicate weak declaration identity/name");
        need(data->weak_declarations.emplace(Key{row[0],row[1]},&row).second
            && weak_symbols.insert({row[0],row[2]}).second,"duplicate weak declaration");
    }
    for(const auto& symbol:data->symbols)
        need(symbol.weak_declaration.empty() || weak_symbols.contains({symbol.unit,symbol.id}),"weak primary lacks declaration provenance");
    if(!weak_names.empty()) {
        for(const auto& symbol:data->symbols) {
            detail::task_checkpoint(control);
            if(auto at=weak_names.find({symbol.unit,symbol.name});at!=weak_names.end()) ++at->second;
        }
        for(const auto& [name,count]:weak_names) {(void)name;need(count==1,"weak raw name collides with another declaration");}
    }
    std::set<std::string> projection_ids;
    std::set<std::tuple<std::string,std::string,std::string,std::string>> projection_scopes;
    for(const auto& row:data->tables["weak-reference-projections-v1"]) {
        detail::task_checkpoint(control);
        need(weak_package && !row[1].empty() && !row[2].empty() && !row[3].empty()
            && data->weak_declarations.contains({row[0],row[4]}) && projection_ids.insert(row[1]).second,
            "weak projection has missing/repeated identities");
        need((row[5]=="canonical" && row[6].empty())
            || ((row[5]=="member" || row[5]=="emission") && !row[6].empty()),"invalid weak projection source context");
        (void)signed_number(row[7]);weak_review_provenance(row[8]);
        charge(384+row[0].size()*2+row[1].size()+row[2].size()+row[3].size()+row[5].size()+row[6].size());
        need(data->weak_projections.emplace(Key{row[0],row[2]},&row).second
            && projection_scopes.emplace(row[0],row[3],row[5],row[6]).second,"duplicate weak projection scope");
    }
    std::set<std::string> ordinary_ids;
    for(const auto& row:data->tables["weak-ordinary-overrides-v2"]) {
        detail::task_checkpoint(control);
        need(ordinary_overrides && data->objects.contains(row[0]) && !row[1].empty() && !row[2].empty() && !row[3].empty()
            && ordinary_ids.insert(row[1]).second && !weak_declaration_ids.contains(row[1]) && !projection_ids.contains(row[1]),
            "not-weak decision has missing/repeated identities");
        need((row[4]=="unit" || row[4]=="module") && row[5]==row[0]
            && (row[4]!="module" || unit_rows.at(row[0])->at(9)==row[0])
            && (identity.mode!="physical" || row[4]=="module"),"not-weak decision unit scope disagrees");
        need((row[6]=="canonical" && row[7].empty())
            || ((row[6]=="member" || row[6]=="emission") && !row[7].empty() && row[4]=="unit"),
            "invalid not-weak decision source context");
        weak_review_provenance(row[8]);
        std::size_t decision_text=0;for(const auto& cell:row)decision_text+=cell.size();
        charge(512+decision_text*2);
        need(!data->weak_projections.contains({row[0],row[2]})
            && data->ordinary_overrides.emplace(Key{row[0],row[2]},&row).second
            && projection_scopes.emplace(row[0],row[3],row[6],row[7]).second,"duplicate not-weak decision scope");
    }
    std::set<Key> consumed_weak_projections,consumed_ordinary_overrides;
    // The symbol of a library alias is the only one whose alias: ID differs from its mapping symbol.
    const auto alias_symbol = [&](const PackageSymbol& symbol) {
        return symbol.id.starts_with("alias:") && symbol.id != symbol.canonical_symbol;
    };
    std::map<Key, const CsvRow*> alias_uses;
    if (alias_package) {
        const auto& aliases = data->tables.at("reference-aliases-v1");
        need(!aliases.empty(), "empty relocation alias table");
        std::map<std::string_view, const CsvRow*> records, names;
        const auto agrees = [](const CsvRow& a, const CsvRow& b) { return a[3] == b[3] && std::equal(a.begin() + 5, a.end(), b.begin() + 5); };
        for (const auto& row : aliases) {
            detail::task_checkpoint(control);
            need(std::ranges::none_of(row, [](const auto& cell) { return cell.empty(); }) && row[5] != row[7], "incomplete relocation alias row");
            const auto found = data->symbol_ids.find({row[0],row[3]});
            need(found != data->symbol_ids.end() && alias_symbol(data->symbols[found->second]), "relocation alias row has no alias symbol");
            const auto& symbol = data->symbols[found->second];
            const auto& raw = data->objects.at(row[0]).symbols()[symbol.object_index];
            need(symbol.name == row[5] && symbol.canonical_symbol == row[6] && symbol.member.empty() && symbol.weak_declaration.empty()
                && symbol.rva && raw.location == Location::Undefined && raw.storage_class == 2 && !raw.weak,
                "relocation alias disagrees with its symbol");
            if (const auto own = data->symbol_ids.find({row[0],row[6]}); own != data->symbol_ids.end())
                need(data->symbols[own->second].name == row[7], "relocation alias default has another name in the object");
            // One record has one name, and one name has one default, in every object of the package.
            need(agrees(*records.try_emplace(row[4], &row).first->second, row) && agrees(*names.try_emplace(row[5], &row).first->second, row),
                "relocation alias rows disagree about an alias");
            charge(row[0].size() + row[1].size() + 384);
            need(alias_uses.emplace(Key{row[0],row[1]}, &row).second, "duplicate relocation alias row");
        }
    }
    std::set<std::size_t> used_alias_symbols;
    std::size_t aliased_relocations = 0;
    std::set<Key> reference_ids;
    for (const auto& row : data->tables.at("relocations")) {
        detail::task_checkpoint(control); need(data->contributions.contains({row[0],row[3]}), "relocation source has no section provenance");
        const auto& source = *data->contributions.at({row[0],row[3]}); const auto index = static_cast<std::size_t>(number(source[10]) - 1);
        const auto offset = number(row[4]); const auto& object = data->objects.at(row[0]);
        need(offset <= UINT32_MAX && coff_fields.contains({row[0],index,static_cast<std::uint32_t>(offset)}), "missing object relocation field");
        const auto* field = coff_fields.at({row[0],index,static_cast<std::uint32_t>(offset)});
        need(field->executable() && field->width == 4 && field->addend == signed_number(row[8])
            && row[5] == (field->raw_type == 6 ? "dir32" : "rel32"), "relocation expression disagrees with object");
        const auto& target = object.symbols()[field->target]; need(number(row[18]) == target.raw_index, "relocation target raw index mismatch");
        need(row[16] == source[9] && row[17] == unit_rows.at(row[0])->at(4) && !row[1].empty() && !row[2].empty()
            && reference_ids.insert({row[0],row[1]}).second, "invalid relocation identity/object provenance");
        const bool absolute = row.size() > 20 && !row[20].empty();
        need(absolute ? row[10].empty() && number(row[20]) <= UINT32_MAX && field->raw_type == 6
            : (!row[10].empty() && (row.size() <= 21 || row[21].empty())), "invalid original destination domain");
        const auto destination = number(row[absolute ? 20 : 10]);
        need(number(row[9]) == number(source[4]) + offset && (absolute || destination <= UINT32_MAX - identity.image_base)
            && row[12] == source[14] && row[13] == source[15], "original relocation source/occurrence disagreement");
        const auto original_anchor = static_cast<std::int64_t>(destination) - signed_number(row[11]);
        need(original_anchor >= 0 && original_anchor <= UINT32_MAX, "original anchor exceeds RVA coordinates");
        need(row[14].empty() == row[15].empty(), "choice and logical-target provenance disagree");
        std::uint64_t anchor = 0;
        StableId placed_target;
        if (!row[6].empty()) {
            need(row[7].empty() && data->symbol_ids.contains({row[0],row[6]}) && !target.section_symbol, "invalid symbolic relocation target");
            const auto& selected = data->symbols[data->symbol_ids.at({row[0],row[6]})];
            const bool weak=!selected.weak_declaration.empty();
            need(selected.object_index == field->target,"relocation target disagrees with symbol join");
            const auto aliased = alias_uses.find({row[0],row[1]});
            need(alias_symbol(selected) == (aliased != alias_uses.end()), "relocation alias row and target symbol disagree");
            if (aliased != alias_uses.end()) {
                need((*aliased->second)[2] == row[2] && (*aliased->second)[3] == row[6] && row[14].empty(), "relocation alias row has another relocation");
                used_alias_symbols.insert(data->symbol_ids.at({row[0],row[6]}));
                ++aliased_relocations;
            }
            if(weak) {
                need(!absolute && (row.size()==24 || row.size()==25) && (row.size()!=25 || row[24].empty())
                    && row[22]==selected.weak_declaration && !row[23].empty()
                    && data->weak_declarations.contains({row[0],row[22]}) && data->weak_projections.contains({row[0],row[1]}),
                    "weak field lacks matching declaration/projection provenance");
                const auto& declaration=*data->weak_declarations.at({row[0],row[22]});
                const auto& projection=*data->weak_projections.at({row[0],row[1]});
                const auto& fallback=data->symbols[data->symbol_ids.at({row[0],declaration[4]})];
                need(projection[1]==row[23] && projection[3]==row[2] && projection[4]==row[22]
                    && signed_number(projection[7])==field->addend,"weak projected expression/identity disagrees");
                need(projection[5]=="canonical"?row[12].empty() && row[13].empty()
                    :projection[6]==row[projection[5]=="member"?12:13],"weak projection source occurrence disagrees");
                need(row[14].empty()?row[15].empty()
                    :declaration[8]=="member" && declaration[9]==row[15] && fallback.member==row[15],
                    "weak fallback conflicts with logical target choice");
                anchor=*fallback.rva;placed_target=fallback.id;
                consumed_weak_projections.insert({row[0],row[1]});
            } else {
                need((absolute ? selected.absolute_value.has_value() : selected.rva.has_value()) && row[15]==selected.member,
                    "relocation logical target disagrees with symbol join");
                need(row.size()<24 || (row[22].empty() && row[23].empty()),"field marked not weak claims a weak projection");
                anchor = absolute ? *selected.absolute_value : *selected.rva;placed_target=selected.id;
            }
            need(absolute == selected.absolute_value.has_value(), "relocation/symbol domain mismatch");
            if (absolute) need(row[14].empty() && row[15].empty() && signed_number(row[11]) == field->addend
                && original_anchor == static_cast<std::int64_t>(anchor), "absolute original expression or fold choice disagrees");
        } else {
            need(row.size()<24 || (row[22].empty() && row[23].empty()),"internal branch claims a weak projection");
            need(!absolute && data->contributions.contains({row[0],row[7]}) && target.section_symbol && target.section, "invalid internal section target");
            const auto& selected = *data->contributions.at({row[0],row[7]});
            need(number(selected[10]) == *target.section + 1 && row[15].empty(), "internal section relocation target mismatch"); anchor = number(selected[4]);
        }
        const auto ordinary=data->ordinary_overrides.find({row[0],row[1]});
        const bool explicit_ordinary=row.size()==25 && !row[24].empty();
        need(explicit_ordinary==(ordinary!=data->ordinary_overrides.end()),"field marked not weak lacks matching decision provenance");
        if(explicit_ordinary) {
            const auto& decision=*ordinary->second;
            need(!target.weak && row[22].empty() && row[23].empty() && decision[1]==row[24] && decision[3]==row[2],
                "field marked not weak: expression/identity disagrees");
            need(decision[6]=="canonical"?row[12].empty() && row[13].empty()
                :decision[7]==row[decision[6]=="member"?12:13],"not-weak decision source occurrence disagrees");
            consumed_ordinary_overrides.insert({row[0],row[1]});
        }
        need(static_cast<std::int64_t>(anchor) + field->addend == static_cast<std::int64_t>(destination), "original destination disagrees with symbolic expression");
        if (absolute && !row[21].empty() && !identity.post_link_patches) need(number(row[21]) == destination, "absolute observation disagrees with original destination");
        need(data->fields.emplace(FieldKey{row[0],index,static_cast<std::uint32_t>(offset)},&row).second, "duplicate relocation source field");
    }
    for (const auto& [unit, object] : data->objects) for (std::size_t i = 0; i < object.sections().size(); ++i)
        for (const auto& field : object.sections()[i].relocations)
            need(field.executable() && data->fields.contains({unit,i,field.offset}), "object relocation lacks supported origin metadata");
    need(aliased_relocations == alias_uses.size(), "relocation alias row has no relocation");
    for (std::size_t i = 0; i < data->symbols.size(); ++i)
        need(!alias_symbol(data->symbols[i]) || used_alias_symbols.contains(i), "no relocation uses the alias symbol");
    need(consumed_weak_projections.size()==data->weak_projections.size(),"unconsumed weak projection provenance");
    need(consumed_ordinary_overrides.size()==data->ordinary_overrides.size(),"unconsumed not-weak decision provenance");
    struct StorageMember {std::size_t owner;std::uint32_t rva,size;};
    std::map<Key,std::vector<StorageMember>> storage_members;
    std::set<std::string> admitted_storage_owners;
    for (const auto* family_name : {"function-storage-v2","function-comparison-storage-v1"})
        for (const auto& row : data->tables[family_name]) {
            detail::task_checkpoint(control);
            const auto definition = defined_functions.find({row[0],row[2]});
            need(definition != defined_functions.end() && definition->second.first == 1,
                "storage annotation needs one unambiguous defined function");
            const auto& symbol = data->symbols[definition->second.second];
            const auto& raw = data->objects.at(symbol.unit).symbols()[symbol.object_index];
            const bool comparison = std::string_view(family_name) == "function-comparison-storage-v1";
            const auto size = number(row[9]), code_size = number(row[7]);
            const auto owner_size = number(row[8]);
            need(!row[1].empty() && size && size <= 65536 && code_size && code_size <= size && owner_size && owner_size <= size,
                "invalid declared storage envelope sizes");
            need(symbol.rva && std::uint64_t(*symbol.rva) + size <= UINT32_MAX
                && symbol.size && *symbol.size == owner_size && raw.size && *raw.size == size
                && data->objects.at(symbol.unit).sections()[*raw.section].storage == Storage::Code,
                "storage envelope disagrees with owner/auxiliary geometry");
            need(size <= data->objects.at(symbol.unit).sections()[*raw.section].size - raw.value,
                "storage envelope crosses its object section");
            need(digest(row[10]), "invalid storage dependency digest");
            need(!comparison || (row[11] == "unproved" && owner_size == code_size), "comparison storage changed its uncertainty contract");
            auto& envelope = data->envelopes[{row[0],row[2]}];
            if (envelope.contract.empty()) {
                admitted_storage_owners.insert(row[2]);
                need(admitted_storage_owners.size() <= 64, "The storage owner count exceeds the mapping limit");
                charge(sizeof(PackageEnvelope) + 4096);
                envelope.contract = family_name; envelope.evidence = row[1]; envelope.dependency = row[10];
                envelope.calls = comparison ? row[12] : "";
                envelope.size = static_cast<std::uint32_t>(size); envelope.code_size = static_cast<std::uint32_t>(code_size);
                envelope.owner_size = static_cast<std::uint32_t>(owner_size); envelope.symbol_index = definition->second.second;
            }
            need(envelope.contract == family_name && envelope.evidence == row[1] && envelope.size == size
                && envelope.code_size == code_size && envelope.owner_size == owner_size
                && envelope.dependency == row[10] && envelope.calls == (comparison ? row[12] : ""),
                "inconsistent storage envelope rows");
            const auto rva = number(row[5]), range_size = number(row[6]);
            need(symbol.rva && rva >= *symbol.rva && rva - *symbol.rva < size && range_size && range_size <= size - (rva - *symbol.rva),
                "storage range crosses its owner envelope");
            PackageStorageRole role = PackageStorageRole::Pointer;
            if (row[3] == "executable") { role = PackageStorageRole::Executable; need(row[4] == row[2], "executable range has a different owner"); }
            else if (row[3] == "pointer") role = PackageStorageRole::Pointer;
            else if (row[3] == "selector") role = PackageStorageRole::Selector;
            else { need(row[3] == "padding" && row[4].empty(), "unknown storage role or named padding"); role = PackageStorageRole::Padding; }
            if (role == PackageStorageRole::Pointer || role == PackageStorageRole::Selector) need(!row[4].empty(), "The storage range has no mapping ID");
            need(envelope.spans.size() < 32, "storage range count exceeds project contract");
            envelope.spans.push_back({role,static_cast<std::uint32_t>(rva - *symbol.rva),static_cast<std::uint32_t>(range_size)});
            if(role==PackageStorageRole::Pointer||role==PackageStorageRole::Selector){
                const auto& member_id=row[4];charge(member_id.size()+256);
                storage_members[{row[0],member_id}].push_back({envelope.symbol_index,static_cast<std::uint32_t>(rva),static_cast<std::uint32_t>(range_size)});
            }

        }
    for(const auto& [key,declaration]:data->weak_declarations) {
        detail::task_checkpoint(control);
        const auto& fallback=data->symbols[data->symbol_ids.at({key.first,declaration->at(4)})];
        need(!storage_members.contains({fallback.unit,fallback.canonical_symbol}),
            "weak fallback is a function-owned internal storage member");
    }
    std::map<std::string,std::tuple<std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t>> storage_owners;
    std::map<std::pair<std::string,std::size_t>,std::vector<std::pair<std::uint32_t,std::uint32_t>>> envelope_intervals;
    for (auto& [key, envelope] : data->envelopes) {
        detail::task_checkpoint(control);
        const auto& symbol = data->symbols[envelope.symbol_index];
        const auto shape = std::tuple{*symbol.rva,envelope.size,envelope.code_size,envelope.owner_size};
        if (const auto previous = storage_owners.find(symbol.canonical_symbol); previous != storage_owners.end())
            need(previous->second == shape, "mapped storage owner has inconsistent geometry across units");
        else storage_owners.emplace(symbol.canonical_symbol,shape);
        auto& spans = envelope.spans;
        std::ranges::sort(spans, {}, &PackageStorageSpan::offset);
        std::uint32_t end = 0, code_bytes = 0, selector_bytes = 0;
        unsigned code_count = 0, pointer_count = 0;
        for (const auto& span : spans) {
            need(span.offset == end, "storage ranges overlap or leave unknown gaps"); end += span.size;
            if (span.role == PackageStorageRole::Executable) { ++code_count; code_bytes += span.size; }
            else if (span.role == PackageStorageRole::Pointer) { ++pointer_count; need(span.size % 4 == 0 && span.size <= 1024, "invalid pointer storage range"); }
            else if (span.role == PackageStorageRole::Selector) { need(span.size <= 1024, "selector range exceeds project limit"); selector_bytes += span.size; }
            else need(span.size <= 15, "The padding range exceeds the limit in the mapping");
        }
        need(end == envelope.size && code_bytes == envelope.code_size && code_count && code_count <= 16
            && pointer_count && pointer_count <= 8 && selector_bytes <= 8192 && spans.front().role == PackageStorageRole::Executable,
            "storage coverage or project role totals disagree");
        const auto role_at = [&](std::uint32_t offset) -> const PackageStorageSpan& {
            auto at = std::upper_bound(spans.begin(),spans.end(),offset,[](auto value,const auto& span) { return value < span.offset; });
            need(at != spans.begin(), "storage coordinate precedes owner"); return *std::prev(at);
        };
        const auto& object = data->objects.at(symbol.unit); const auto& raw = object.symbols()[symbol.object_index];
        const auto bytes = object.bytes(object.sections()[*raw.section]);
        for (const auto& span : spans) if (span.role == PackageStorageRole::Padding) {
            const auto padding = bytes.subspan(raw.value + span.offset,span.size);
            need(detail::strict_storage_padding(padding) || (envelope.contract == "function-comparison-storage-v1" && detail::comparison_padding(padding)),
                "The padding bytes differ from the storage descriptor");
        } else if (span.role == PackageStorageRole::Pointer) {
            for (std::uint32_t at = 0; at < span.size; at += 4) {
                const auto field = data->fields.find({symbol.unit,*raw.section,raw.value + span.offset + at});
                need(field != data->fields.end() && field->second->at(5) == "dir32", "pointer storage lacks one DIR32 per slot");
                need(field->second->size()<24 || field->second->at(22).empty(),
                    "closed pointer storage cannot include a weak projection");
                const auto destination = number(field->second->at(10));
                need(destination >= *symbol.rva && destination - *symbol.rva < envelope.size
                    && role_at(static_cast<std::uint32_t>(destination - *symbol.rva)).role == PackageStorageRole::Executable,
                    "pointer storage targets outside declared executable ranges");
            }
        }
        auto first = coff_fields.lower_bound({symbol.unit,*raw.section,raw.value > 3 ? raw.value - 3 : 0});
        for (auto at = first; at != coff_fields.end() && std::get<0>(at->first) == symbol.unit
            && std::get<1>(at->first) == *raw.section && std::get<2>(at->first) < raw.value + envelope.size; ++at) {
            detail::task_checkpoint(control);
            const auto& field = *at->second;
            need(field.offset >= raw.value, "relocation crosses storage owner start");
            const auto offset = field.offset - raw.value; const auto& span = role_at(offset);
            need(field.width == 4 && field.width <= span.size - (offset - span.offset)
                && span.role != PackageStorageRole::Selector && span.role != PackageStorageRole::Padding,
                "relocation crosses a typed boundary or occupies selector/padding bytes");
            if (span.role == PackageStorageRole::Pointer) need((offset - span.offset) % 4 == 0, "misaligned pointer field within storage range");
        }
        if (!envelope.calls.empty()) {
            std::set<std::uint32_t> calls; std::string_view remaining = envelope.calls;
            while (!remaining.empty()) {
                const auto separator = remaining.find(';'); const auto site = number(remaining.substr(0,separator));
                need(calls.size() < comparison_calls_limit && site >= *symbol.rva && site - *symbol.rva < envelope.size
                    && calls.insert(static_cast<std::uint32_t>(site)).second
                    && role_at(static_cast<std::uint32_t>(site - *symbol.rva)).role == PackageStorageRole::Executable,
                    "unproved indirect call site is outside code or duplicated");
                if (separator == remaining.npos) break;
                remaining.remove_prefix(separator + 1); need(!remaining.empty(), "empty unproved call site");
            }
        }
        data->envelope_sections.insert({key.first,*raw.section});
        envelope_intervals[{key.first,*raw.section}].emplace_back(raw.value,raw.value + envelope.size);
    }
    for (auto& [key, intervals] : envelope_intervals) {
        (void)key; std::ranges::sort(intervals);
        std::uint32_t end = 0;
        for (const auto& interval : intervals) { need(interval.first >= end, "storage owners overlap within one object section"); end = interval.second; }
    }
    std::set<Key> view_ids, owner_ids;
    std::set<std::string> canonical_view_owners;
    std::map<std::string,std::tuple<std::uint32_t,std::uint64_t,std::string,std::string>> view_owner_shapes;
    std::map<Key,std::pair<std::string,std::string>> owner_provenance;
    std::map<std::string,std::vector<const CsvRow*>> unit_views;
    for (const auto& row : data->tables["ordinary-data-views-v1"]) {
        detail::task_checkpoint(control);
        charge(4096 + row[1].size() * 2 + row[2].size() * 2 + row[3].size() * 2);
        const Key owner_key{row[0],row[2]}, view_key{row[0],row[3]};
        need(!row[1].empty() && digest(row[9]) && owner_key != view_key
            && data->symbol_ids.contains(owner_key) && data->symbol_ids.contains(view_key), "The data view IDs or digest are invalid");
        const auto& owner = data->symbols[data->symbol_ids.at(owner_key)];
        const auto& view = data->symbols[data->symbol_ids.at(view_key)];
        const auto& object = data->objects.at(row[0]);
        const auto& raw_owner = object.symbols()[owner.object_index]; const auto& raw_view = object.symbols()[view.object_index];
        const auto offset = number(row[7]), size = number(row[6]);
        const auto extent = row[8].empty() ? std::nullopt : std::optional{number(row[8])};
        need(!raw_owner.function() && !raw_view.function() && owner.member.empty() && view.member.empty()
            && owner.rva && view.rva && owner.size && size == *owner.size && size && offset < size
            && size <= std::uint64_t(UINT32_MAX) - identity.image_base - *owner.rva + 1
            && number(row[4]) == *owner.rva && number(row[5]) == *view.rva
            && std::uint64_t(*owner.rva) + offset == *view.rva && view.size == extent
            && (!extent || (*extent && *extent <= size - offset)), "data view geometry disagrees with symbols");
        need(raw_owner.section == raw_view.section, "data view and owner have different object sections");
        if (raw_owner.section) {
            need(object.sections()[*raw_owner.section].storage != Storage::Code
                && raw_owner.value + offset == raw_view.value && owner.canonical_contribution == view.canonical_contribution,
                "data view definition geometry disagrees");
        } else need(raw_owner.location == Location::Undefined && raw_view.location == Location::Undefined
            && raw_owner.storage_class == 2 && raw_view.storage_class == 2, "A data view defined in another object must be external");
        need(view_ids.insert(view_key).second, "duplicate data view claim");
        owner_ids.insert(owner_key); canonical_view_owners.insert(row[2]);
        need(canonical_view_owners.size() <= 64, "data owner count exceeds project limit");
        const auto shape = std::tuple{*owner.rva,size,row[1],row[9]};
        const auto [shape_at,new_shape] = view_owner_shapes.emplace(row[2],shape);
        need(new_shape || shape_at->second == shape, "data owner differs across units");
        auto [provenance, inserted] = owner_provenance.emplace(owner_key,std::pair{row[1],row[9]});
        need(inserted || provenance->second == std::pair{row[1],row[9]}, "The data owner verification record or digest differs");
        auto [owner_at, new_owner] = data->data_views.emplace(owner_key,PackageView{row[2],0,size,size,0});
        need(new_owner || owner_at->second.owner_size == size, "data owner size differs");
        need(++owner_at->second.views <= 64, "data view count exceeds project limit");
        need(data->data_views.emplace(view_key,PackageView{row[2],offset,size,extent,0}).second,
            "data view is also an owner");
        unit_views[row[0]].push_back(&row);
    }
    for (const auto& owner : owner_ids) need(!view_ids.contains(owner), "The data owners and views form a chain or cycle");
    for (const auto& [unit, relations] : unit_views) { (void)unit; need(relations.size() <= 4096, "data relation limit exceeded in one unit"); }
    for (const auto& symbol : data->symbols) if (symbol.size) {
        const auto& raw = data->objects.at(symbol.unit).symbols()[symbol.object_index];
        need(!raw.size || raw.size == symbol.size || data->envelopes.contains({symbol.unit,symbol.canonical_symbol}), "function extent disagrees with transported auxiliary");
    }
    std::string unit_frame; for (const auto& id : unit_ids) unit_frame += id + "\n";
    need(text("selected_unit_digest") == sha256(unit_frame), "selected-unit digest disagreement");
    std::map<std::string, const CsvRow*> emissions;
    for (const auto& row : data->tables.at("selected-emissions")) {
        need(!row[0].empty() && emissions.emplace(row[0],&row).second && unit_ids.contains(row[2]) && (row[4] == "true" || row[4] == "false"), "invalid selected emission");
        if (data->objects.contains(row[2])) need(emitted_definitions.contains(row[0])
            && emitted_definitions.at(row[0]) == Key{row[2],row[1]}, "selected copy lacks definition");
    }
    std::string emission_frame; for (const auto& [id, row] : emissions) { (void)row; emission_frame += id + "\n"; }
    need(integer("selected_emissions") == emissions.size() && text("selected_emission_digest") == sha256(emission_frame), "selected-emission digest disagreement");
    need(identity.mode != "physical" || emissions.empty(), "physical package declares emitted copies");
    for (const auto& symbol : data->symbols) if (!symbol.emission.empty()) {
        const auto at = emissions.find(symbol.emission);
        need(at != emissions.end() && at->second->at(1) == symbol.member && at->second->at(2) == symbol.unit, "definition lacks selected-emission origin");
    }
    for(std::size_t index=0;index<data->symbols.size();++index){
        detail::task_checkpoint(control);const auto& symbol=data->symbols[index];auto& info=data->symbol_info[index];
        if(!symbol.emission.empty())info.required=emissions.at(symbol.emission)->at(4)=="true";
        const auto view=data->data_views.find({symbol.unit,symbol.id});
        if(view!=data->data_views.end()&&!view->second.views){
            const auto& owner=data->symbols[data->symbol_ids.at({symbol.unit,view->second.owner})];
            charge(owner.canonical_symbol.size());info.owner=owner.canonical_symbol;info.view_only=true;
        }
        const auto members=storage_members.find({symbol.unit,symbol.canonical_symbol});
        const auto& raw=data->objects.at(symbol.unit).symbols()[symbol.object_index];
        if(members!=storage_members.end()&&raw.section&&!raw.function()&&symbol.rva){
            for(const auto& member:members->second){const auto& owner=data->symbols[member.owner];
                const auto& owner_raw=data->objects.at(owner.unit).symbols()[owner.object_index];
                if(raw.section!=owner_raw.section||*symbol.rva<member.rva||std::uint64_t(*symbol.rva)>=std::uint64_t(member.rva)+member.size)continue;
                if(symbol.size&&*symbol.size>std::uint64_t(member.rva)+member.size-*symbol.rva)continue;
                need(!info.view_only||info.owner==owner.canonical_symbol,"data member has competing declared owners");
                charge(owner.canonical_symbol.size());info.owner=owner.canonical_symbol;info.view_only=true;
            }
        }
    }
    // Value evidence is joined by captured native identity and original address,
    // not a fuzzy name match or a rebuilt-side value. Partial packages may lack it.
    for(const auto& symbol:data->symbols) {
        detail::task_checkpoint(control);const auto literal=parse_real_literal_name(symbol.name);
        if(literal.status!=RealNameStatus::Value || !symbol.rva)continue;
        const auto& id=symbol.member.empty()?symbol.canonical_symbol:symbol.member;
        LiteralKey key{id,std::uint64_t(data->identity.image_base)+*symbol.rva,literal.width};
        if(!data->literal_values.contains(key)) {
            charge(sizeof(std::pair<const LiteralKey,LiteralEvidence>)*4+id.size()*2+128);
            data->literal_values.emplace(std::move(key),LiteralEvidence{});
        }
    }
    // A reference the policy routes names the home under the rebuilt name; a literal name's value is the home's.
    if(replicas)for(const auto& [id,target]:replicas->targets()) {
        detail::task_checkpoint(control);const auto literal=parse_real_literal_name(target.name);
        if(literal.status!=RealNameStatus::Value)continue;
        LiteralKey key{target.output_symbol,std::uint64_t(data->identity.image_base)+target.home_start.value,literal.width};
        if(!data->literal_values.contains(key)) {
            charge(sizeof(std::pair<const LiteralKey,LiteralEvidence>)*4+target.output_symbol.size()*2+128);
            data->literal_values.emplace(std::move(key),LiteralEvidence{});
        }
    }
    if(!data->literal_values.empty())for(const auto& symbol:data->symbols) {
        detail::task_checkpoint(control);if(!symbol.rva)continue;
        const auto& object=data->objects.at(symbol.unit);const auto& raw=object.symbols()[symbol.object_index];
        if(!raw.section || raw.function())continue;
        const auto& section=object.sections()[*raw.section];if(section.storage==Storage::Bss)continue;
        const auto& id=symbol.member.empty()?symbol.canonical_symbol:symbol.member;
        for(const std::uint8_t width:{std::uint8_t{4},std::uint8_t{8}}) {
            auto found=data->literal_values.find({id,std::uint64_t(data->identity.image_base)+*symbol.rva,width});
            if(found==data->literal_values.end() || raw.value>section.size || width>section.size-raw.value)continue;
            const auto field=data->fields.lower_bound({symbol.unit,*raw.section,raw.value>3?raw.value-3:0});
            const bool symbolic=field!=data->fields.end() && std::get<0>(field->first)==symbol.unit && std::get<1>(field->first)==*raw.section
                && std::get<2>(field->first)<std::uint64_t(raw.value)+width && std::uint64_t(std::get<2>(field->first))+4>raw.value;
            auto& evidence=found->second;if(evidence.conflict)continue;
            if(symbolic){evidence.hash.reset();evidence.conflict=true;continue;}
            const auto hash=sha256(object.bytes(section).subspan(raw.value,width));
            if(evidence.hash && *evidence.hash!=hash){evidence.hash.reset();evidence.conflict=true;}
            else evidence.hash=hash;
        }
    }
    // A routed literal whose output is a placed alias has no symbol of its own: its value is the home's bytes there.
    if(replicas) {
        std::map<std::string,std::vector<const PackageSymbol*>,std::less<>> by_unit;
        for(const auto& [id,target]:replicas->targets()) {
            detail::task_checkpoint(control);const auto literal=parse_real_literal_name(target.name);
            if(literal.status!=RealNameStatus::Value)continue;
            auto found=data->literal_values.find({target.output_symbol,
                std::uint64_t(data->identity.image_base)+target.home_start.value,literal.width});
            if(found==data->literal_values.end() || found->second.hash || found->second.conflict)continue;
            if(by_unit.empty())for(const auto& symbol:data->symbols)if(symbol.rva && symbol.size)by_unit[symbol.unit].push_back(&symbol);
            const auto unit=by_unit.find(target.home_unit);
            if(unit==by_unit.end())continue;
            for(const auto* symbol:unit->second) {
                const auto& object=data->objects.at(symbol->unit);const auto& raw=object.symbols()[symbol->object_index];
                if(!raw.section || raw.function() || target.home_start.value<*symbol->rva
                   || target.home_start.value-*symbol->rva+std::uint64_t(literal.width)>*symbol->size)continue;
                const auto& section=object.sections()[*raw.section];
                if(section.storage==Storage::Bss)continue;
                const auto at=std::uint64_t(raw.value)+(target.home_start.value-*symbol->rva);
                if(at+literal.width>section.size)continue;
                const auto field=data->fields.lower_bound({symbol->unit,*raw.section,at>3?static_cast<std::uint32_t>(at-3):0});
                if(field!=data->fields.end() && std::get<0>(field->first)==symbol->unit && std::get<1>(field->first)==*raw.section
                   && std::get<2>(field->first)<at+literal.width)continue;
                found->second.hash=sha256(object.bytes(section).subspan(static_cast<std::size_t>(at),literal.width));
                break;
            }
        }
    }
    detail::task_progress(control, "diff-package-ready", files.size(), files.size());
    return Package(std::move(data));
}
const PackageIdentity& Package::identity() const noexcept { return data_->identity; }
std::span<const PackageUnit> Package::units() const noexcept { return data_->units; }
std::span<const PackageSymbol> Package::symbols() const noexcept { return data_->symbols; }
std::span<const PackageDiagnostic> Package::diagnostics() const noexcept { return data_->diagnostics; }
const Object& Package::object(std::string_view unit) const
{
    const auto at = data_->objects.find(std::string(unit)); need(at != data_->objects.end(), "unit has no exported object"); return at->second;
}
const PackageSymbol& Package::select(std::string_view unit, std::string_view selector, bool exact_id, const NativeTaskControl* control) const
{
    (void)object(unit);
    if (const auto at = data_->symbol_ids.find({std::string(unit),std::string(selector)}); at != data_->symbol_ids.end()) return data_->symbols[at->second];
    const PackageSymbol* selected = nullptr;
    for (const auto& symbol : data_->symbols) {
        detail::task_checkpoint(control);
        if (symbol.unit == unit && symbol.emission == selector && !selector.empty()) { need(!selected, "ambiguous emission ID"); selected = &symbol; }
    }
    if (selected) return *selected;
    need(!exact_id, "selected package ID is absent");
    for (const auto& symbol : data_->symbols) {
        detail::task_checkpoint(control);
        if (symbol.unit == unit && (symbol.name == selector || symbol.canonical_symbol == selector || symbol.member == selector)) {
            const auto& raw = object(unit).symbols()[symbol.object_index]; if (!raw.section && raw.location != Location::Common) continue;
            need(!selected, "ambiguous package symbol; select its emitted ID"); selected = &symbol;
        }
    }
    need(selected != nullptr, "no matching defined package symbol"); return *selected;
}
PackageSymbolInfo Package::symbol_info(const PackageSymbol& symbol) const {
    const auto owned=data_->symbol_ids.find({symbol.unit,symbol.id});
    need(owned!=data_->symbol_ids.end()&&&data_->symbols[owned->second]==&symbol,"The symbol is from a different package");
    return data_->symbol_info[owned->second];
}
SymbolInput Package::input(const PackageSymbol& symbol, const NativeTaskControl* control) const
{
    const auto owned = data_->symbol_ids.find({symbol.unit,symbol.id});
    need(owned != data_->symbol_ids.end() && &data_->symbols[owned->second] == &symbol, "The symbol is from a different package");
    const auto& coff = object(symbol.unit); const auto& raw = coff.symbols()[symbol.object_index];
    const auto common = data_->common.find({symbol.unit,symbol.id});
    need((raw.section || common != data_->common.end()) && symbol.rva, "package target requires an allocated definition");
    const auto envelope = data_->envelopes.find({symbol.unit,symbol.canonical_symbol});
    const bool shared_section = raw.section && data_->envelope_sections.contains({symbol.unit,*raw.section});
    // The reader takes a COMMON symbol's size from the object, where the package row was checked against it.
    auto extent = common != data_->common.end() ? std::optional<SymbolExtent>{} : envelope != data_->envelopes.end()
        ? std::optional{SymbolExtent{envelope->second.size,ExtentSource::PackageMetadata}}
        : !shared_section && symbol.size ? std::optional{SymbolExtent{*symbol.size, ExtentSource::PackageMetadata}} : std::nullopt;
    const auto view = data_->data_views.find({symbol.unit,symbol.id});
    if (view != data_->data_views.end() && !view->second.views && !view->second.extent)
        extent = SymbolExtent{view->second.owner_size - view->second.offset,ExtentSource::Inferred};
    auto input = read_symbol(coff, symbol.object_index, control, extent, symbol.lead);
    if (common != data_->common.end()) apply_common(input,*common->second);
    input.native_symbol = symbol.canonical_symbol; input.native_owner = symbol.canonical_contribution;
    input.native_unit = symbol.unit; input.native_member = symbol.member; input.native_emission = symbol.emission;
    input.address = std::uint64_t(identity().image_base) + *symbol.rva - symbol.lead;
    input.grouped_sections_reviewed = identity().grouped_sections;
    if(identity().post_link_patches)input.annotations.push_back("Compiler-preimage package bytes; the original PE hash identifies the raw source");
    if (envelope != data_->envelopes.end()) apply_envelope(input,envelope->second);
    else if (shared_section) input.diagnostics.push_back("Symbol shares a function-owned storage section; select the declared owner");
    if (view != data_->data_views.end()) apply_view(input,view->second);
    if(!raw.function()&&!shared_section&&input.storage==Storage::Code&&input.size){
        need(input.size<=UINT32_MAX,"declared executable-storage data exceeds PE32");
        input.storage_ranges={{0,static_cast<std::uint32_t>(input.size),StorageRangeKind::Data}};
        input.annotations.push_back("Package-declared data in executable storage");
    }

    if(raw.function() && symbol.lead)input.storage_ranges.push_back({0,symbol.lead,StorageRangeKind::Data});
    if(raw.function() && raw.section && !identity().compiler.empty()) {
        // The object has to prove the same tables as the package says, or the end of a function is uncertain.
        const auto& leads=coff.table_leads(*raw.section);const auto begin=raw.value-symbol.lead;
        if(leads.start_of(raw.value)!=begin)
            input.diagnostics.push_back("The jump tables in front of "+symbol.name+" in the package are not those that its object shows");
        if(const auto* table=leads.unproven_in(begin,begin+input.size))
            input.diagnostics.push_back("The jump table at section offset "+std::to_string(table->table)
                +" is not proven to belong to one function, so the end of a function here is uncertain: "+table->reason);
    }
    apply_origins(input,*data_,symbol,true,control);
    for (auto& field : input.references) {
        if (data_->place_names.empty()) break;
        const auto address = led_to(input, field, identity().image_base);
        if (!address) continue;
        if (auto at = data_->place_names.upper_bound(*address); at != data_->place_names.begin()) {
            --at;
            set_nearest(field, (*at->second)[1], Rva{at->first}, *address, identity().image_base);
        }
    }
    if (data_->replicas && !data_->replicas->hidden(symbol.unit,symbol.id))
        if (const auto* target = data_->replicas->target(symbol.canonical_symbol)) input.name = target->name;
    annotate_generated_symbol(input,identity().compiler,control);
    return input;
}
SymbolPair Package::select_base_pair(const PackageSymbol& target,const Object& rebuilt,std::optional<std::string_view> explicit_name,
    const NativeTaskControl* control) const
{
    const auto owned=data_->symbol_ids.find({target.unit,target.id});
    need(owned!=data_->symbol_ids.end() && &data_->symbols[owned->second]==&target,"The original symbol is from a different package");
    if(!explicit_name && rebuilt.sha256()==object(target.unit).sha256())return {target.object_index,PairingRule::PackageIdentity};
    std::string_view name=target.name;
    if (data_->replicas && !data_->replicas->hidden(target.unit,target.id))
        if (const auto* routed = data_->replicas->target(target.canonical_symbol)) name = routed->name;
    if(const auto exact=find_definition(rebuilt,explicit_name?*explicit_name:name,control))
        return {*exact,explicit_name?PairingRule::Explicit:PairingRule::Exact};
    need(!explicit_name,"Your object has no definition for the selected pair");
    if(const auto normalized=find_anonymous_definition(rebuilt,target.name,control)) {
        const auto key=*anonymous_namespace_key(target.name,control);std::size_t work=0;
        for(const auto& symbol:data_->symbols) {
            detail::task_checkpoint(control);const auto cost=std::size_t{1}+symbol.name.size();
            need(cost<=4000000-work,"Pairing reached its work limit. Choose a pair");work+=cost;
            if(symbol.unit!=target.unit || symbol.id==target.id)continue;
            const auto& raw=object(symbol.unit).symbols()[symbol.object_index];if(!raw.section && raw.location!=Location::Common)continue;
            const auto candidate=anonymous_namespace_key(symbol.name,control);
            need(!candidate || *candidate!=key,"anonymous-namespace name is ambiguous within this package unit");
        }
        return {*normalized,PairingRule::MsvcAnonymous};
    }
    throw MissingRebuiltDefinition("No rebuilt definition matches this package symbol");
}
SymbolInput Package::read_base(const PackageSymbol& target, const Object& rebuilt, std::size_t index, const NativeTaskControl* control) const
{
    const auto owned = data_->symbol_ids.find({target.unit,target.id});
    need(owned != data_->symbol_ids.end() && &data_->symbols[owned->second] == &target, "The original symbol is from a different package");
    need(index < rebuilt.symbols().size(), "rebuilt symbol index is out of range");
    const bool captured = rebuilt.sha256() == object(target.unit).sha256();
    const PackageSymbol* record = nullptr;
    if (captured) {
        const auto at = data_->symbol_indices.at(target.unit).at(index);
        if (at != SIZE_MAX) record = &data_->symbols[at];
    }
    const auto common = record ? data_->common.find({record->unit,record->id}) : data_->common.end();
    const auto envelope = record ? data_->envelopes.find({record->unit,record->canonical_symbol}) : data_->envelopes.end();
    const bool shared_section = captured && rebuilt.symbols()[index].section
        && data_->envelope_sections.contains({target.unit,*rebuilt.symbols()[index].section});
    auto extent = common != data_->common.end() ? std::optional<SymbolExtent>{}
        : envelope != data_->envelopes.end() ? std::optional{SymbolExtent{envelope->second.size,ExtentSource::PackageMetadata}}
        : record && record->size && !shared_section ? std::optional{SymbolExtent{*record->size,ExtentSource::PackageMetadata}} : std::nullopt;
    const auto view = record ? data_->data_views.find({record->unit,record->id}) : data_->data_views.end();
    if (view != data_->data_views.end() && !view->second.views && !view->second.extent)
        extent = SymbolExtent{view->second.owner_size - view->second.offset,ExtentSource::Inferred};
    SymbolInput target_geometry;
    target_geometry.lead = target.lead;
    auto input = captured ? read_symbol(rebuilt,index,control,extent,record ? record->lead : 0)
        : read_paired_rebuilt_symbol(rebuilt,index,target_geometry,control);
    if (common != data_->common.end()) apply_common(input,*common->second);
    resolve_references(input,target.unit,control);
    if (envelope != data_->envelopes.end()) apply_envelope(input,envelope->second);
    else if (shared_section) input.diagnostics.push_back("Rebuilt symbol shares a function-owned storage section; select its declared owner");
    if (view != data_->data_views.end()) apply_view(input,view->second);
    if(record&&!rebuilt.symbols()[index].function()&&!shared_section&&input.storage==Storage::Code&&input.size){
        need(input.size<=UINT32_MAX,"declared executable-storage data exceeds PE32");
        input.storage_ranges={{0,static_cast<std::uint32_t>(input.size),StorageRangeKind::Data}};
        input.annotations.push_back("Package-declared data in executable storage");
    }

    if (!captured && input.storage_ranges.empty() && data_->envelopes.contains({target.unit,target.canonical_symbol}))
        input.diagnostics.push_back("A different rebuilt object requires its own storage-range information; target ranges were not copied");
    if (record) {
        if (record->rva) input.address = std::uint64_t(identity().image_base) + *record->rva - input.lead;
        apply_origins(input,*data_,*record,false,control);
    }
    annotate_generated_symbol(input,identity().compiler,control);
    return input;
}
void Package::apply_compiler_rules(const PackageSymbol& symbol, SymbolInput& target, SymbolInput& base, const Object& rebuilt,
    std::size_t base_index, const PeImage* image, const NativeTaskControl* control) const
{
    const auto& compiler=identity().compiler;
    match_repeated_bases(target,base,rebuilt,base_index,image,compiler,control);
    if(compiler.empty())return;
    trim_fill(target,base,object(symbol.unit).symbols()[symbol.object_index].function(),compiler,control);
    if(data_->places.empty()) {
        if(std::ranges::any_of(base.references,&Reference::coff_section_target))
            base.annotations.push_back("Constants without a name differ, because this package doesn't say where the mapping has symbols. Export it again");
    } else if(image)match_unnamed_data(target,base,rebuilt,*image,compiler,control);
    else if(std::ranges::any_of(base.references,&Reference::coff_section_target))
        base.annotations.push_back("Constants without a name are matched by their contents in the original, which this comparison did not have");
}
void Package::resolve_references(SymbolInput& input, std::string_view unit, const NativeTaskControl* control) const
{
    (void)object(unit);
    struct Match { std::size_t count = 0; const PackageSymbol* symbol = nullptr; };
    std::map<std::string, Match> requested;
    for (auto& field : input.references) {
        if (field.native_id.empty() && !field.native_target.empty()) {
            field.native_target.clear();
            field.target_address.reset();
            // Mapped undefined externals are decorations of this revision/unit,
            // unlike fixed values actually defined by the captured COFF object.
            if (field.coff_undefined_external && field.coff_target_location == Location::Undefined)
                field.target_absolute_value.reset();
        }
        if (field.weak_target || field.target_absolute_value) continue;
        if (!field.target_address && !field.target_name.empty()) requested.try_emplace(field.target_name);
    }
    for (const auto& symbol : data_->symbols) {
        detail::task_checkpoint(control); if (symbol.unit != unit) continue;
        if (const auto at = requested.find(symbol.name); at != requested.end()) { ++at->second.count; at->second.symbol = &symbol; }
    }
    std::string_view module;
    if (!data_->places.empty())
        for (const auto& row : data_->tables.at("units")) if (row[0] == unit) module = row[9];
    for (auto& field : input.references) { // As resolve_reference_addresses() does it with the project.
        field.mapped_address.reset();
        if (field.weak_target || field.target_absolute_value) continue;
        const auto at = data_->places.find(field.target_name);
        if (at == data_->places.end() || !at->second || (*at->second)[0].empty() || (*at->second)[2] == "alias") continue;
        const auto& place = *at->second;
        if (field.coff_target_own_static ? !place[3].empty() && place[3] != module : !place[3].empty() && place[2] == "local") continue;
        field.mapped_address = std::uint64_t(identity().image_base) + number(place[0]);
        if (field.coff_target_own_static && place[3].empty()) note_unchecked_static(input, field);
    }
    for (auto& field : input.references) if (const auto at = requested.find(field.target_name); !field.weak_target && !field.target_absolute_value && at != requested.end() && at->second.count == 1) {
        const auto& symbol = *at->second.symbol;
        if (symbol.absolute_value && field.coff_undefined_external && field.coff_target_location == Location::Undefined) {
            field.target_absolute_value = symbol.absolute_value; field.native_target = symbol.canonical_symbol;
        }
        if (symbol.rva) { field.target_address = std::uint64_t(identity().image_base) + *symbol.rva;
            field.native_target = symbol.member.empty() ? symbol.canonical_symbol : symbol.member;
            if (data_->replicas) route_replica(input, field, *data_, unit, nullptr); }
    }
}
bool detail_package::PackageAccess::hidden(const Package& package, const PackageSymbol& symbol)
{
    return package.data_->replicas && package.data_->replicas->hidden(symbol.unit, symbol.id);
}
std::vector<ReplicaOmission> detail_package::PackageAccess::omissions(const Package& package, std::string_view unit)
{
    return package.data_->replicas ? package.data_->replicas->omissions(unit) : std::vector<ReplicaOmission>{};
}
} // namespace diffzilla::diff
