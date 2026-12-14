#include "diff_shared_input_limit.hpp"
#include "diff_unit_type_snapshot.hpp"
#include "input_path.hpp"
#include "diffzilla/image.hpp"
namespace diffzilla::diff
{
struct UnitTypeSnapshotEntry {
    std::optional<PdbTypeServer> server;
    std::string problem;
};
struct UnitTypeSnapshotData {
    UnitTypeServers selections;
    std::map<std::filesystem::path, UnitTypeSnapshotEntry> files;
    std::map<std::string, std::filesystem::path, std::less<>> units;
    std::size_t retained = 0;
};
const UnitTypeServers& UnitTypeSnapshot::selections() const noexcept { return data_->selections; }
std::size_t UnitTypeSnapshot::retained_bytes() const noexcept { return data_->retained; }
std::string UnitTypeSnapshot::content_digest() const
{
    std::string text;
    const auto add = [&](std::string_view part) {
        text += std::to_string(part.size());
        text += ':';
        text += part;
    };
    for (const auto& [unit, file] : data_->units) {
        add(unit);
        const auto bytes = file.u8string();
        add({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
        const auto entry = data_->files.find(file);
        if (entry == data_->files.end())
            add("missing");
        else if (entry->second.server)
            add("read"), add(entry->second.server->sha256());
        else
            add("problem"), add(entry->second.problem);
    }
    return sha256(text);
}
UnitTypeSnapshot capture_unit_type_snapshot(const UnitTypeServers& public_selections, std::size_t limit,
                                            const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (!limit || limit > 512ull * 1024 * 1024 || public_selections.retained_bytes() > limit ||
        limit - public_selections.retained_bytes() < 65536)
        throw ExportLimitError("The PDB selections exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    auto out = std::make_shared<UnitTypeSnapshotData>();
    out->selections = public_selections;
    out->retained = 65536 + public_selections.retained_bytes();
    const auto charge = [&](std::size_t bytes) {
        if (bytes > limit - out->retained)
            throw ExportLimitError("The PDB inputs exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        out->retained += bytes;
    };
    detail::task_progress(control, "unit-type-inputs-sealed", 0, out->selections.files().size());
    for (const auto& [unit, selected] : out->selections.files()) {
        detail::task_checkpoint(control);
        charge(4096 + 4 * unit.size() + 4 * selected.native().size() * sizeof(std::filesystem::path::value_type));
        const auto file = detail::ordered_input_path(selected, control ? control->stop_token : std::stop_token{});
        out->units.emplace(unit, file);
        if (out->files.contains(file))
            continue;
        UnitTypeSnapshotEntry entry;
        try {
            PdbTypeLimits bounds;
            bounds.retained_bytes = std::min(bounds.retained_bytes, limit - out->retained);
            if (!bounds.retained_bytes)
                throw ExportLimitError("There is no memory available to read the PDB" DIFFZILLA_SHARED_INPUT_LIMIT);
            entry.server = load_pdb_types(file, bounds, control);
            charge(entry.server->retained_bytes());
        } catch (const ExportLimitError&) {
            throw;
        } catch (const ValidationError& error) {
            entry.problem = std::string(error.what()).substr(0, 4096);
            charge(entry.problem.size() * 4 + 256);
        }
        out->files.emplace(file, std::move(entry));
    }
    detail::task_progress(control, "unit-type-inputs-captured", out->units.size(), out->units.size());
    return UnitTypeSnapshot(std::move(out));
}
Object UnitTypeSnapshot::apply(const Object& public_object, std::string_view public_unit, std::size_t previous,
                               UnitTypeServerCapture& capture, const NativeTaskControl* control) const
{
    const auto owner = data_;
    detail::task_checkpoint(control);
    constexpr std::size_t total = 512ull * 1024 * 1024;
    if (public_unit.size() > 4096)
        throw ExportLimitError("The object ID is longer than 4096 bytes");
    if (previous > total || owner->retained > total - previous ||
        public_object.retained_bytes() > total - previous - owner->retained)
        throw ExportLimitError("Applying PDB types would exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    const auto object = public_object;
    const std::string unit(public_unit);
    detail::task_progress(control, "unit-type-application-sealed", 0, 1);
    capture.pdb_sha256.clear();
    const auto selected = owner->units.find(unit);
    if (selected == owner->units.end())
        return object;
    const auto entry = owner->files.find(selected->second);
    if (entry == owner->files.end())
        throw ValidationError("The PDB input is unavailable");
    if (!entry->second.server)
        throw ValidationError(entry->second.problem);
    auto hash = entry->second.server->sha256();
    try {
        auto result = with_type_server(object, *entry->second.server, control, total - previous - owner->retained);
        capture.pdb_sha256.swap(hash);
        return result;
    } catch (...) {
        capture.pdb_sha256.swap(hash);
        throw;
    }
}
} // namespace diffzilla::diff
