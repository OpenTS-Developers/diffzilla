#pragma once
#include "compiler_proof_bytes.hpp"
#include "diff_project_bytes.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "export_bytes.hpp"
#include "project_read_access.hpp"
#include "switch_storage_v2.hpp"
#include "switch_storage_budget.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "json.hpp"
#include "../tools/allocation_counter.hpp"
#include "test_case.hpp"
#include <algorithm>
#include <stop_token>

namespace diffzilla::testing
{
// Counts as a check, so a case that only uses these helpers still proves something.
inline void storage_compiler_need(bool value, std::string_view message)
{
    ::diffzilla::test::count_check();
    if (!value || ::diffzilla::test::detail_forced_failure())
        throw std::runtime_error(std::string(message));
}
template <class F> void storage_compiler_refuses(F action, std::string_view part = {})
{
    try {
        action();
    } catch (const ValidationError& error) {
        storage_compiler_need(part.empty() || std::string_view(error.what()).find(part) != std::string_view::npos,
                              error.what());
        return;
    }
    throw std::runtime_error("Invalid compiler storage proof accepted: " + std::string(part));
}
inline void storage_compiler_patch(Project& p, std::uint32_t at, std::uint64_t size,
                                   std::optional<std::vector<std::byte>> bytes)
{
    using J = nlohmann::json;
    p.schema_version = 3;
    p.required_features["post-link-patches"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    storage_compiler_need(sources != p.extra_tables.end(), "Missing fixture source rows");
    sources->rows.push_back(
        {"patch-source", "Synthetic storage compiler notes", sha256("Storage compiler notes"), "2"});
    J descriptor = {{"version", 1},
                    {"location", "rva"},
                    {"offset", at},
                    {"size", size},
                    {"preimage_sha256", bytes ? J(sha256(*bytes)) : J(nullptr)},
                    {"note", "Synthetic compiler proof"}};
    CsvDocument document{
        "evidence/storage-compiler.csv",
        {"id", "kind", "entity", "source", "record", "detail"},
        {{"compiler-patch", "post-link-patch-v1", p.image.id, "patch-source", "1", descriptor.dump()}}};
    if (bytes) {
        std::string hex;
        for (auto b : *bytes) {
            const auto value = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[value >> 4];
            hex += "0123456789abcdef"[value & 15];
        }
        document.rows.push_back({"compiler-bytes", "post-link-preimage-v1", "compiler-patch", "patch-source", "2",
                                 J{{"version", 1}, {"offset", 0}, {"bytes", hex}}.dump()});
    }
    p.extra_tables.push_back(std::move(document));
}
inline std::vector<std::byte> storage_compiler_word(std::uint32_t word)
{
    std::vector<std::byte> result(4);
    for (unsigned i = 0; i < 4; ++i)
        result[i] = std::byte(word >> (i * 8));
    return result;
}
// Run both existing native fixture families through the same adversarial source
// controls. Their instruction grammars and actual selector layouts remain distinct.
template <class Fixture, class Prepare> void storage_compiler_controls(Fixture seed, Prepare prepare, bool comparison)
{
    using J = nlohmann::json;
    const std::string family = comparison ? "function-owned-comparison-storage-v1" : "function-owned-switch-storage-v2";
    seed.project.schema_version = 3;
    seed.project.required_features[comparison ? "function-owned-comparison-storage" : "function-owned-switch-storage"] =
        comparison ? 1 : 2;
    const auto seal = [&](Fixture& f) {
        auto text = prepare(f);
        for (auto& table : f.project.extra_tables)
            for (auto& row : table.rows)
                if (row[0] == "compiler-proof") {
                    row[5] = text;
                    return text;
                }
        auto table = std::ranges::find_if(f.project.extra_tables,
                                          [](const auto& value) { return value.path.starts_with("evidence/"); });
        if (table == f.project.extra_tables.end()) {
            f.project.extra_tables.push_back(
                {"evidence/storage.csv", {"id", "kind", "entity", "source", "record", "detail"}, {}});
            table = std::prev(f.project.extra_tables.end());
        }
        table->rows.push_back({"compiler-proof", family, "function", "source", "1", text});
        return text;
    };
    const auto read = [&](const Fixture& f) {
        return detail::function_switch_storage_v2(f.project, &f.image, "", nullptr);
    };
    const auto retained = [&](const Fixture& f) {
        auto p = f.project;
        validate_structure(p);
        const auto model =
            ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
        const auto owner = detail::function_storage_layout(model, f.image, "function");
        const auto member = detail::function_storage_member_layout(model, f.image, "table");
        storage_compiler_need(owner && member && owner->dependency_digest == member->dependency_digest,
                              "Retained owner/member replay differs");
        storage_compiler_need(model.work_stats().legacy_materializations == 0,
                              "Compiler storage proof flattened mapping");
        const auto bytes = detail::capture_compiler_proof_bytes(model, f.image);
        NativeTaskControl quiet;
        quiet.progress = [](const auto&) { throw std::runtime_error("Storage verifier called a borrowed observer"); };
        detail::verify_function_storage_with_bytes(model, f.image, bytes, 128u * 1024 * 1024, &quiet);
        storage_compiler_refuses([&] {
            detail::verify_function_storage_with_bytes(model, f.image, bytes, 0);
        }, "memory");
        {
            detail::SwitchProofBudget lower;
            lower.staging_limit = 0;
            detail::ScopedSwitchProofBudget scope(lower);
            storage_compiler_refuses([&] {
                detail::verify_function_storage_with_bytes(model, f.image, bytes, 128u * 1024 * 1024);
            }, "memory");
            storage_compiler_need(lower.staging_limit == 0 && lower.control == nullptr,
                                  "Storage verifier replaced its outer admission/control");
        }
        if (bytes)
            storage_compiler_refuses([&] {
                detail::verify_function_storage_with_bytes(model, f.image, {}, 128u * 1024 * 1024);
            }, "compiler basis");
        std::stop_source stop;
        stop.request_stop();
        NativeTaskControl cancel;
        cancel.stop_token = stop.get_token();
        bool cancelled = false;
        try {
            (void)detail::function_storage_layout(model, f.image, "function", &cancel);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        storage_compiler_need(cancelled, "Retained compiler proof ignored cancellation");
        cancelled = false;
        try {
            detail::verify_function_storage_with_bytes(model, f.image, bytes, 128u * 1024 * 1024, &cancel);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        storage_compiler_need(cancelled && model.work_stats().legacy_materializations == 0,
                              "Whole-revision storage check ignored cancellation or flattened mapping");
        return owner->dependency_digest;
    };
    const auto raw = seal(seed);
    const auto raw_layout = read(seed).front();
    const auto table_at = raw_layout.tables.front().start;
    const auto entry = std::ranges::find(seed.project.references, table_at, &ProjectReference::source);
    storage_compiler_need(entry != seed.project.references.end(), "Missing fixture pointer entry");
    const auto entry_index = static_cast<std::size_t>(entry - seed.project.references.begin());
    {
        auto known = seed;
        storage_compiler_patch(known.project, table_at.value, 4, known.image.read(table_at, 4));
        storage_compiler_refuses([&] { (void)read(known); }, "stale");
        const auto ready = seal(known);
        storage_compiler_need(ready != raw && read(known).size() == 1, "Compiler basis did not bind dependency");
        storage_compiler_need(retained(known) == J::parse(ready)["dependency_digest"].template get<std::string>(),
                              "Owned/retained compiler dependencies differ");
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget, known.image);
        (void)detail::function_switch_storage_v2(known.project, nullptr, "", nullptr);
        (void)read(known);
        (void)read(known);
        storage_compiler_need(budget.reuse_upgrades == 1 && budget.reuse_hits >= 1,
                              "Compiler proof reuse/upgrade missed");
        auto invalid = known;
        for (auto& doc : invalid.project.extra_tables)
            for (auto& row : doc.rows)
                if (row[1] == "post-link-preimage-v1") {
                    auto d = J::parse(row[5]);
                    auto hex = d["bytes"].template get<std::string>();
                    hex[0] = hex[0] == '0' ? '1' : '0';
                    d["bytes"] = hex;
                    row[5] = d.dump();
                }
        storage_compiler_refuses([&] { (void)read(invalid); });
        (void)read(known);
        auto post = known;
        auto owner = std::ranges::find(post.project.symbols, std::string("function"), &ProjectSymbol::id);
        storage_compiler_need(owner != post.project.symbols.end(), "Missing reproof owner");
        owner->name = "_reviewed_storage_owner";
        auto proposal = J::parse(ready);
        proposal["dependency_digest"] = "";
        const detail::SwitchReproofRoot root{"function", "compiler-proof", proposal.dump()};
        const auto refreshed =
            detail::reprove_switch_storage_v2(known.project, post.project, known.image, std::span(&root, 1), budget);
        storage_compiler_need(refreshed.updates.size() == 1 &&
                                  refreshed.affected_evidence_ids == std::vector<StableId>{"compiler-proof"},
                              "Compiler reproof lost affected root");
        for (auto& doc : post.project.extra_tables)
            for (auto& row : doc.rows)
                if (row[0] == "compiler-proof")
                    row[5] = refreshed.updates[0].detail;
        storage_compiler_need(read(post).front().dependency_digest != read(known).front().dependency_digest,
                              "Compiler reproof did not bind changed owner name");
    }
    {
        auto changed = seed;
        auto& r = changed.project.references[entry_index];
        const auto observed = r.observed_target;
        r.target_id = "function";
        r.addend = 0;
        storage_compiler_patch(changed.project, table_at.value, 4,
                               storage_compiler_word(changed.image.image_base() + raw_layout.start.value));
        (void)seal(changed);
        storage_compiler_need(read(changed).size() == 1, "Changed compiler pointer refused");
        (void)retained(changed);
        storage_compiler_need(r.observed_target == observed, "Compiler replay rewrote saved observation");
        auto wrong = changed;
        wrong.project.references[entry_index].observed_target = raw_layout.start;
        storage_compiler_refuses([&] { (void)prepare(wrong); }, "observation");
        const auto source = detail::capture_compiler_proof_bytes(changed.project, changed.image);
        storage_compiler_need(bool(source), "Missing source capture");
        detail::validate_compiler_proof_basis(changed.project, *source, nullptr);
    }
    {
        auto restored = seed;
        const auto code = restored.image.read(raw_layout.start, 1);
        auto bytes = std::vector<std::byte>(restored.image.bytes().begin(), restored.image.bytes().end());
        const auto code_offset = restored.image.file_offset(raw_layout.start, 1);
        storage_compiler_need(code_offset.has_value(), "Synthetic code has no initialized backing");
        bytes.at(*code_offset) = std::byte{0xcc};
        restored.image = parse_pe(std::move(bytes));
        restored.project.image.sha256 = restored.image.sha256();
        restored.detail["image_sha256"] = restored.image.sha256();
        storage_compiler_patch(restored.project, raw_layout.start.value, 1, code);
        (void)seal(restored);
        storage_compiler_need(read(restored).size() == 1, "Restored compiler instruction refused");
        (void)retained(restored);
    }
    {
        auto incoming = seed;
        auto bytes = std::vector<std::byte>(incoming.image.bytes().begin(), incoming.image.bytes().end());
        const auto at = Rva{0x1100};
        const auto raw_target = raw_layout.start.value + 1;
        const auto encoded = storage_compiler_word(incoming.image.image_base() + raw_target);
        const auto incoming_offset = incoming.image.file_offset(at, 4);
        storage_compiler_need(incoming_offset.has_value(), "Synthetic incoming field has no initialized backing");
        std::copy(encoded.begin(), encoded.end(), bytes.begin() + *incoming_offset);
        incoming.image = parse_pe(std::move(bytes));
        incoming.project.image.sha256 = incoming.image.sha256();
        incoming.detail["image_sha256"] = incoming.image.sha256();
        incoming.project.contributions.push_back(
            {"incoming-allocation", "module", "text", at, 4, SectionKind::Code, 1});
        incoming.project.references.push_back({"incoming", "incoming-allocation", at, RelocationKind::Dir32, "function",
                                               0, Rva{raw_target}, ReferenceState::Accepted});
        storage_compiler_patch(incoming.project, at.value, 4,
                               storage_compiler_word(incoming.image.image_base() + raw_layout.start.value));
        (void)seal(incoming);
        storage_compiler_need(read(incoming).size() == 1, "Restored incoming head refused");
        (void)retained(incoming);
        auto wrong = incoming;
        wrong.project.references.back().observed_target = raw_layout.start;
        storage_compiler_refuses([&] { (void)prepare(wrong); }, "observation");
    }
    const auto selector =
        std::ranges::find(raw_layout.ranges, FunctionStorageRangeKind::Selector, &FunctionStorageRange::kind);
    storage_compiler_need(selector != raw_layout.ranges.end(), "Missing selector fixture");
    {
        auto changed = seed;
        const auto slot_count = raw_layout.tables.front().size / 4;
        storage_compiler_patch(changed.project, selector->start.value, 1, std::vector{std::byte(slot_count - 1)});
        (void)seal(changed);
        storage_compiler_need(read(changed).size() == 1, "Changed valid selector refused");
        (void)retained(changed);
        auto bad = seed;
        storage_compiler_patch(bad.project, selector->start.value, 1, std::vector{std::byte(slot_count)});
        storage_compiler_refuses([&] { (void)prepare(bad); }, "selector byte");
    }
    const auto padding =
        std::ranges::find(raw_layout.ranges, FunctionStorageRangeKind::Padding, &FunctionStorageRange::kind);
    storage_compiler_need(padding != raw_layout.ranges.end(), "Missing padding fixture");
    {
        auto bad = seed;
        storage_compiler_patch(bad.project, padding->start.value, 1, std::vector{std::byte{0xcc}});
        storage_compiler_refuses([&] { (void)prepare(bad); }, "exact padding within the limit");
    }
    for (auto at : {raw_layout.start, table_at, selector->start, padding->start}) {
        auto unknown = seed;
        storage_compiler_patch(unknown.project, at.value, 1, std::nullopt);
        storage_compiler_refuses([&] { (void)prepare(unknown); });
    }
    {
        auto disjoint = seed;
        storage_compiler_patch(disjoint.project, 0, 1, std::nullopt);
        (void)seal(disjoint);
        storage_compiler_need(read(disjoint).size() == 1, "Unneeded header preimage affected storage proof");
        (void)retained(disjoint);
        auto bytes = std::vector<std::byte>(disjoint.image.bytes().begin(), disjoint.image.bytes().end());
        bytes.back() ^= std::byte{1};
        const auto wrong = parse_pe(std::move(bytes));
        storage_compiler_refuses(
            [&] { (void)detail::function_switch_storage_v2(disjoint.project, &wrong, "", nullptr); },
            "original image identity");
        detail::SwitchProofBudget lower;
        lower.staging_limit = 0;
        detail::ScopedSwitchProofBudget scope(lower);
        storage_compiler_refuses([&] { (void)prepare(disjoint); }, "memory");
    }
    {
        auto large = seed;
        auto bytes = std::vector<std::byte>(large.image.bytes().begin(), large.image.bytes().end());
        bytes.resize(16u * 1024 * 1024);
        large.image = parse_pe(std::move(bytes));
        large.project.image.sha256 = large.image.sha256();
        large.detail["image_sha256"] = large.image.sha256();
        storage_compiler_patch(large.project, 0, 1, std::nullopt);
        benchmark::begin_allocations();
        const auto text = prepare(large);
        const auto traffic = benchmark::end_allocations();
        storage_compiler_need(!text.empty() && traffic.largest_request < 1024 * 1024,
                              "Storage proof copied full image/model");
    }
}
} // namespace diffzilla::testing
