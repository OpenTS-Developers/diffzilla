#pragma once
#include "diffzilla/diff_thunks.hpp"
#include "diff_link_map_json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json link_thunk_json(const LinkThunkEquivalence& proof)
{
    using Json = nlohmann::json;
    const auto path = [](const LinkThunkPath& value) {
        Json steps = Json::array(), imported = nullptr;
        for (const auto& s : value.steps)
            steps.push_back(
                {{"kind", thunk_step_name(s.kind)},
                 {"source_rva", s.source_rva},
                 {"size", s.size},
                 {"target_rva", s.kind == ThunkStepKind::IndirectIat ? Json(nullptr) : Json(s.destination_rva)},
                 {"iat_slot_rva", s.kind == ThunkStepKind::IndirectIat ? Json(s.destination_rva) : Json(nullptr)}});
        if (value.imported) {
            const auto& i = *value.imported;
            imported = {{"slot_rva", i.slot_rva},
                        {"descriptor_rva", i.descriptor_rva},
                        {"lookup_rva", i.lookup_rva},
                        {"identity_basis", pe_import_identity_basis_name(i.identity_basis)},
                        {"library", i.library},
                        {"library_hex", link_map_bytes_hex(i.library)},
                        {"name", i.name},
                        {"name_hex", link_map_bytes_hex(i.name)},
                        {"ordinal", i.ordinal ? Json(*i.ordinal) : Json(nullptr)},
                        {"hint", i.hint},
                        {"bound_value", i.bound_value ? Json(*i.bound_value) : Json(nullptr)},
                        {"bound_name_unavailable", i.bound_value.has_value()}};
        }
        return Json{{"start_rva", value.start_rva},
                    {"terminal_code_rva", value.terminal_rva},
                    {"stop", thunk_stop_name(value.stop)},
                    {"steps", steps},
                    {"import", imported}};
    };
    return {{"schema", "diffzilla.link-thunk-evidence"},
            {"schema_version", 1},
            {"image_sha256", proof.image_sha256()},
            {"equivalent_paths", proof.equivalent()},
            {"relation", thunk_relation_name(proof.relation())},
            {"import_problem", proof.import_problem()},
            {"actual", path(proof.actual())},
            {"expected", path(proof.expected())}};
}
} // namespace diffzilla::diff
