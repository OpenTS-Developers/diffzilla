#pragma once
#include "json.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/seed.hpp"
#include "project_read_access.hpp"
#include "sha256.hpp"
#include "diffzilla/task.hpp"

namespace diffzilla::detail {
// Each family retains the original guard's ordered, fixed-width row digests.
// The view owns the backing passed to the identity checks below.
struct MappingRecordDigests {
    ProjectReadView source;
    std::vector<std::shared_ptr<const std::string>> families;
    std::size_t bytes = 0;
    std::size_t reused = 0;

    std::size_t retained_bytes() const noexcept
    {
        std::size_t size = sizeof(*this) + families.capacity() * sizeof(families.front());
        for (const auto& family : families)
            if (family) size += sizeof(*family) + family->capacity();
        return size;
    }
};

inline std::string mapping_row_digest(const nlohmann::json& row)
{
    return sha256(row.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
}

inline void append_mapping_record_digests(Sha256& digest, const ProjectReadView& p,
    const NativeTaskControl* control, MappingRecordDigests* capture, const MappingRecordDigests* previous,
    bool omit_annotations = false, std::size_t* work = nullptr)
{
    using Json = nlohmann::json;
    constexpr std::size_t digest_size = 64;
    constexpr std::size_t cache_limit = 16 * 1024 * 1024;
    std::size_t family = 0;
    const auto add_rows = [&]<class T>(const ProjectRecords<T>& rows, auto fields) {
        task_checkpoint(control);
        const auto add = [&](const T& row) {
            if constexpr (std::is_same_v<T, CsvDocument>)
                if (omit_annotations && annotation_table(row.path)) return false;
            if (work) ++*work;
            return true;
        };
        const auto old_rows = previous ? ProjectReadAccess::family<T>(previous->source) : ProjectRecords<T>{};
        const auto old_part = previous ? previous->families[family] : nullptr;
        ++family;
        std::shared_ptr<const std::string> part;
        if (old_part && ProjectReadAccess::retained(old_rows) && ProjectReadAccess::same_retained_rows(rows, old_rows)) {
            part = old_part;
            if (capture) capture->reused += rows.size();
        } else if (capture && ProjectReadAccess::retained(rows) &&
                   rows.size() <= (cache_limit - capture->bytes) / digest_size) {
            auto bytes = std::make_shared<std::string>();
            bytes->reserve(rows.size() * digest_size);
            // A replaced native table can still share unchanged immutable rows.
            const bool check_rows = old_part && ProjectReadAccess::retained(old_rows) &&
                                    old_rows.size() == rows.size();
            auto old_row = check_rows ? old_rows.begin() : old_rows.end();
            for (const auto& row : rows) {
                task_checkpoint(control);
                if (check_rows && &row == &*old_row) {
                    bytes->append(*old_part, bytes->size(), digest_size);
                    ++capture->reused;
                } else {
                    *bytes += mapping_row_digest(fields(row));
                }
                if (check_rows) ++old_row;
            }
            part = std::move(bytes);
        }
        if (capture) {
            // A previous family can fit on its own and still exceed this run's
            // combined budget after an earlier family grew.
            if (part && part->size() <= cache_limit - capture->bytes) {
                capture->bytes += part->size();
                capture->families.push_back(part);
            } else {
                capture->families.emplace_back();
            }
        }
        if (!part) {
            for (const auto& row : rows) {
                task_checkpoint(control);
                if (add(row)) digest.update(mapping_row_digest(fields(row)));
            }
        } else {
            if constexpr (std::is_same_v<T, CsvDocument>) {
                if (omit_annotations) {
                    std::size_t offset = 0;
                    for (const auto& row : rows) {
                        if (add(row)) digest.update(std::string_view(*part).substr(offset, digest_size));
                        offset += digest_size;
                    }
                    return;
                }
            }
            if (work) *work += rows.size();
            digest.update(*part);
        }
    };
    add_rows(p.diagnostics(), [](const auto& x) { return Json{static_cast<int>(x.severity),x.code,x.entity_id,x.module_id,x.message}; });
    add_rows(p.sections(), [](const auto& x) { return Json{x.id,x.name,x.start.value,x.end}; });
    add_rows(p.modules(), [](const auto& x) { return Json{x.id,x.name,x.object_path,x.file,static_cast<int>(x.origin)}; });
    add_rows(p.contributions(), [](const auto& x) {
        Json row{x.id,x.module_id,x.section_id,x.rva.value,x.size,static_cast<int>(x.kind),x.alignment,x.comdat,x.provenance};
        if (x.common) row.push_back(true);
        return row;
    });
    add_rows(p.symbols(), [](const auto& x) {
        Json row{x.id,x.name,x.display_name,x.contribution_id,x.rva ? Json(x.rva->value) : Json(),static_cast<int>(x.binding),static_cast<int>(x.kind),x.size,x.type_id,x.catalog_id,x.provenance,x.absolute_value,x.lead};
        if (!x.absolute_module_id.empty()) row.push_back(x.absolute_module_id);
        return row;
    });
    add_rows(p.references(), [](const auto& x) {
        Json row{x.id,x.contribution_id,x.source.value,static_cast<int>(x.kind),x.target_id,x.addend,x.observed_target ? Json(x.observed_target->value) : Json(),static_cast<int>(x.state),x.provenance,x.observed_absolute_value};
        if (!x.alias_id.empty()) row.push_back(x.alias_id);
        return row;
    });
    add_rows(p.types(), [](const auto& x) { return Json{x.id,x.name,x.size,x.alignment,x.bundle}; });
    add_rows(p.extra_tables(), [](const auto& x) { return Json{x.path,x.header,x.rows}; });
    // Fold records are immutable for a preview's source. Their source is also
    // included in the guard even when the project has no physical changes.
    add_rows(p.fold_groups(), [](const auto& x) { return Json{x.id,x.body_symbol_id,x.contribution_id,x.start.value,x.size,x.evidence_id,x.provenance,x.verification_digest}; });
    add_rows(p.fold_members(), [](const auto& x) { return Json{x.id,x.group_id,x.declaration_key,x.name,x.scope,static_cast<int>(x.binding),x.size,static_cast<int>(x.name_evidence),static_cast<int>(x.declaration),x.evidence_id,x.provenance}; });
    add_rows(p.comparison_units(), [](const auto& x) { return Json{x.id,x.module_id,x.name,x.object_path,x.translation_unit,x.source_view,x.provenance}; });
    add_rows(p.fold_emissions(), [](const auto& x) { return Json{x.id,x.member_id,x.unit_id,x.source_view,x.enabled,x.required,x.provenance}; });
    add_rows(p.fold_choices(), [](const auto& x) { return Json{x.id,x.reference_id,x.unit_id,static_cast<int>(x.context),x.source_id,x.target_member_id,x.evidence_id,x.provenance}; });
}

inline std::string names_mapping_guard(const ProjectReadView& p, std::size_t* work = nullptr,
                                       const MappingRecordDigests* records = nullptr)
{
    // The saved digest can describe a draft's base. Hash the live records too.
    Sha256 hash;
    const auto add = [&](const nlohmann::json& row) {
        if (work) ++*work;
        hash.update(mapping_row_digest(row));
    };
    const auto features = comparison_features(p);
    const auto digest = std::ranges::any_of(p.files(), [](const auto& entry) { return annotation_table(entry.first); })
        ? annotation_free_files_digest(p.files().view()) : p.digest();
    add({p.id(),p.name(),p.image().id,p.image().name,p.image().sha256,p.image().image_base,p.image().image_size,
         digest,p.diff_configuration().digest(),p.toolchain(),comparison_schema(p, features),features});
    const auto root=p.root().generic_u8string();
    add(std::string(reinterpret_cast<const char*>(root.data()),root.size()));
    append_mapping_record_digests(hash, p, nullptr, nullptr, records, true, work);
    return hash.finish();
}
}
