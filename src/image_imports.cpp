#include "diffzilla/pe_imports.hpp"
#include <algorithm>
#include <map>
namespace diffzilla
{
namespace
{
constexpr std::uint64_t mapping_output_limit = 64ull * 1024 * 1024;
[[noreturn]] void invalid_imports(std::string message) { throw ValidationError("PE imports: " + message); }
void mapping_name(std::string_view value)
{
    if (value.empty())
        invalid_imports("import name is empty");
    if (value.size() > 512)
        invalid_imports("import name exceeds its supported length");
    for (const auto c : value)
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e)
            invalid_imports("import name contains unsupported characters");
}
const PeImportTable& ordinary(const PeImportLayout& input)
{
    const auto& table = input.normal();
    if (table.state != PeImportState::Complete && table.state != PeImportState::NotPresent)
        invalid_imports(table.problem);
    return table;
}
std::optional<ImageRange> declared_range(DataDirectory directory, std::uint32_t image_size)
{
    // Incomplete directory fields cannot establish geometry. Complete ordinary
    // descriptor arrays can still supply it, as in the legacy image API.
    if (!directory.rva || !directory.size)
        return {};
    if (std::uint64_t{directory.rva} + directory.size > image_size)
        invalid_imports("declared import address table is outside the image");
    return ImageRange{Rva{directory.rva}, std::uint64_t{directory.rva} + directory.size};
}
} // namespace
std::vector<ImportEntry> read_imports(const PeImportLayout& public_input, const NativeTaskControl* control)
{
    // Callback replacement of the public handle cannot invalidate these views.
    const auto input = public_input;
    detail::task_checkpoint(control);
    const auto& table = ordinary(input);
    if (!table.identities_complete)
        invalid_imports("import identities are unavailable for bound or aliased IAT storage");
    struct Observation {
        const PeImportDescriptor* descriptor;
        const PeImportedSymbol* symbol;
    };
    const auto count = table.import_count.value_or(0);
    std::uint64_t retained = 65536 + count * 2 * sizeof(Observation);
    if (retained > mapping_output_limit)
        throw ExportLimitError("PE import mapping output exceeds its retention limit");
    detail::task_progress(control, "pe-import-mapping-owned", 0, static_cast<std::size_t>(count));
    std::vector<Observation> unique;
    unique.reserve(static_cast<std::size_t>(count));
    std::map<std::uint32_t, std::size_t> by_rva;
    for (const auto& descriptor : table.descriptors) {
        detail::task_checkpoint(control);
        mapping_name(descriptor.library);
        for (const auto& symbol : descriptor.symbols) {
            detail::task_checkpoint(control);
            if (symbol.kind == PeImportedSymbolKind::Name)
                mapping_name(symbol.name);
            else if (symbol.kind != PeImportedSymbolKind::Ordinal)
                invalid_imports("import identities are unavailable for this IAT slot");
            if (const auto found = by_rva.find(symbol.iat_rva); found != by_rva.end()) {
                const auto& prior = unique[found->second];
                if (prior.descriptor->library != descriptor.library || prior.symbol->kind != symbol.kind ||
                    prior.symbol->name != symbol.name || prior.symbol->ordinal != symbol.ordinal)
                    invalid_imports("conflicting IAT declarations require reviewed mapping");
                continue;
            }
            const auto charge = 256 + 2 * sizeof(ImportEntry) + 4 * (descriptor.library.size() + symbol.name.size());
            if (charge > mapping_output_limit - retained)
                throw ExportLimitError("PE import mapping output exceeds its retention limit");
            retained += charge;
            by_rva.emplace(symbol.iat_rva, unique.size());
            unique.push_back({&descriptor, &symbol});
        }
    }
    std::optional<std::uint32_t> previous;
    for (const auto& [rva, index] : by_rva) {
        (void)index;
        detail::task_checkpoint(control);
        if (previous && std::uint64_t{*previous} + 4 > rva)
            invalid_imports("overlapping IAT slots require reviewed mapping");
        previous = rva;
    }
    std::vector<ImportEntry> result;
    result.reserve(unique.size());
    for (const auto& row : unique) {
        detail::task_checkpoint(control);
        result.push_back({row.descriptor->library, row.symbol->name, row.symbol->ordinal, row.symbol->hint.value_or(0),
                          Rva{row.symbol->iat_rva}});
    }
    detail::task_progress(control, "pe-import-mapping-ready", result.size(), result.size());
    return result;
}
std::optional<ImageRange> import_address_table(const PeImportLayout& public_input, const NativeTaskControl* control)
{
    const auto input = public_input;
    detail::task_checkpoint(control);
    if (const auto declared = declared_range(input.declared_iat().directory, input.image_size()))
        return declared;
    const auto& table = ordinary(input);
    std::optional<ImageRange> result;
    for (const auto& descriptor : table.descriptors) {
        detail::task_checkpoint(control);
        const ImageRange range{Rva{descriptor.iat_rva}, std::uint64_t{descriptor.iat_terminator_rva} + 4};
        if (!result)
            result = range;
        else {
            result->start.value = std::min(result->start.value, range.start.value);
            result->end = std::max(result->end, range.end);
        }
    }
    return result;
}
std::vector<ImportEntry> read_imports(const PeImage& image)
{
    PeImportLimits limits;
    limits.name_bytes = 512;
    return read_imports(inspect_pe_imports(image, limits));
}
std::optional<ImageRange> import_address_table(const PeImage& image)
{
    if (const auto declared = declared_range(image.directory(ImageDirectory::ImportAddressTable), image.image_size()))
        return declared;
    const auto directory = image.directory(ImageDirectory::Import);
    if (!directory.rva && !directory.size)
        return {};
    return import_address_table(inspect_pe_imports(image));
}
} // namespace diffzilla
