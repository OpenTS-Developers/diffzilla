#pragma once

#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/diff_pdb.hpp"
#include <algorithm>

namespace diffzilla::diff
{
// Retain the container until consumers have captured its coordinate provenance.
// The object owns its payload too; member names never authorize filesystem IO.
struct RebuiltInput {
    Object object;
    std::optional<Archive> archive;
    std::optional<std::size_t> member;
};
// The member chosen for a comparison is a short import record. LINK makes the
// thunk and IAT slot from it, so there is no object to compare. The message is
// import_record_text; a single-symbol report gives it as "not compared".
class ImportRecordSelected : public ValidationError
{
  public:
    ImportRecordSelected(Archive selected_archive, std::size_t index)
        : ValidationError(import_record_text(selected_archive.members()[index])), archive(std::move(selected_archive)),
          member(index) {}
    Archive archive;
    std::size_t member;
};
struct RebuiltInputLimits {
    std::size_t retained_bytes = 512 * 1024 * 1024;
    Limits object;
    ArchiveLimits archive;
};
// Explicitly selected PDB only. Object, archive and type capture share a bound;
// input is an owned immutable handle, so failure cannot change the caller.
inline RebuiltInput capture_rebuilt_type_server(RebuiltInput input, const std::filesystem::path& file,
                                                const NativeTaskControl* control = nullptr,
                                                std::size_t retained_limit = 512 * 1024 * 1024)
{
    detail::task_checkpoint(control);
    const auto cap = std::min(retained_limit, std::size_t{512 * 1024 * 1024});
    constexpr std::size_t overhead = 4096;
    const auto archive_bytes = input.archive ? input.archive->retained_bytes() : 0;
    if (cap < overhead || archive_bytes > cap - overhead ||
        input.object.retained_bytes() > cap - overhead - archive_bytes)
        throw ValidationError("Rebuilt input leaves no PDB input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    PdbTypeLimits limits;
    limits.retained_bytes = cap - overhead - archive_bytes - input.object.retained_bytes();
    const auto pdb = load_pdb_types(file, limits, control);
    if (pdb.retained_bytes() > cap - overhead - archive_bytes)
        throw ValidationError("Reading the PDB used the memory needed for the object");
    input.object = with_type_server(input.object, pdb, control, cap - overhead - archive_bytes - pdb.retained_bytes());
    return input;
}
inline RebuiltInput capture_rebuilt_member(const Archive& public_archive, std::size_t index,
                                           const NativeTaskControl* control = nullptr, RebuiltInputLimits limits = {})
{
    detail::task_checkpoint(control);
    const auto archive = public_archive;
    constexpr auto overhead = sizeof(RebuiltInput) + sizeof(RebuiltInputLimits) + 1024;
    if (limits.retained_bytes <= overhead || archive.retained_bytes() >= limits.retained_bytes - overhead)
        throw ValidationError("Rebuilt archive leaves no member input budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    limits.object.retained_bytes =
        std::min(limits.object.retained_bytes, limits.retained_bytes - overhead - archive.retained_bytes());
    return {archive.object(index, limits.object, control), archive, index};
}
// What is left of limits.retained_bytes for the parsed inputs after the fixed
// overhead and the owned copies of the path, member selector and symbol.
inline std::size_t rebuilt_input_allowance(const std::filesystem::path& public_file,
                                           std::optional<std::string_view> public_member,
                                           std::string_view public_symbol, const RebuiltInputLimits& limits)
{
    if (public_member && (public_member->empty() || public_member->size() > 1024 * 1024 + 5))
        throw ValidationError("Rebuilt archive member selector is empty or oversized");
    auto remaining = limits.retained_bytes;
    const auto charge = [&](std::size_t count) {
        if (count > remaining)
            throw ValidationError("Rebuilt input memory budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        remaining -= count;
    };
    charge(sizeof(RebuiltInput) + sizeof(RebuiltInputLimits) + 1024);
    if (public_file.native().size() > remaining / (2 * sizeof(std::filesystem::path::value_type)))
        throw ValidationError("Rebuilt input path budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    charge(public_file.native().size() * 2 * sizeof(std::filesystem::path::value_type));
    if (public_member) {
        if (public_member->size() > remaining / 2)
            throw ValidationError("Rebuilt member selector budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        charge(public_member->size() * 2);
    }
    if (public_symbol.size() > remaining / 2)
        throw ValidationError("Rebuilt member selector budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    charge(public_symbol.size() * 2);
    return remaining;
}
// symbol, when known, chooses among archive members whose names match the selector
// (Archive::select). A selected import record throws ImportRecordSelected.
inline RebuiltInput capture_rebuilt_input(const std::filesystem::path& public_file,
                                          std::optional<std::string_view> public_member = {},
                                          const NativeTaskControl* control = nullptr, RebuiltInputLimits limits = {},
                                          std::string_view public_symbol = {})
{
    detail::task_checkpoint(control);
    // Charge owned selector/path state conservatively before callbacks. Both
    // retained parsed inputs share the remaining allowance.
    const auto remaining = rebuilt_input_allowance(public_file, public_member, public_symbol, limits);
    const auto file = public_file;
    const auto selector = public_member ? std::optional<std::string>{*public_member} : std::nullopt;
    const std::string symbol(public_symbol);
    limits.object.retained_bytes = std::min(limits.object.retained_bytes, remaining);
    if (!selector)
        return {load_coff(file, limits.object, control), {}, {}};
    limits.archive.retained_bytes = std::min(limits.archive.retained_bytes, remaining);
    const auto archive = load_archive(file, limits.archive, control);
    const auto index = archive.select(*selector, control, symbol);
    if (archive.members()[index].kind == ArchiveMemberKind::ShortImport)
        throw ImportRecordSelected(archive, index);
    limits.retained_bytes = remaining;
    return capture_rebuilt_member(archive, index, control, limits);
}
} // namespace diffzilla::diff
