#include "../src/diff_replicated_object.hpp"
#include "../src/diff_project.hpp"
#include "../src/project_read_access.hpp"
#include "../src/replicated_package.hpp"
#include "../src/revision_editor.hpp"
#include "../src/text_format.hpp"
#include "diff_replica_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/metadata.hpp"
#include "replicated_lifecycle_fixture.hpp"
#include <chrono>
#ifdef DIFFZILLA_OBJECT_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#include <cstdlib>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f, std::string_view reason = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError& e) {
        need(reason.empty() || std::string_view(e.what()).find(reason) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected object-preparation refusal");
}

nlohmann::json alias_fact(const d::ReplicatedObjectAlias& a)
{
    return {{"group", a.group},
            {"placement", a.placement},
            {"copy", a.copy},
            {"symbol", a.symbol},
            {"output_symbol", a.output_symbol},
            {"original_owner", a.original_owner},
            {"home_symbol", a.home_symbol},
            {"home_owner", a.home_owner},
            {"home_unit", a.home_unit},
            {"name", a.name},
            {"original_start", a.original_start.value},
            {"home_start", a.home_start.value},
            {"size", a.size},
            {"representative", a.representative}};
}

bool emit_evidence = false;
struct Fixture {
    fs::path root;
    std::shared_ptr<PeImage> image;
    ProjectReadView model;
    std::vector<std::byte> bytes;
    Fixture(const fs::path& path, ReplicatedPolicy policy, std::string shape = "plain", bool adopt = true,
            bool compiler_view = false)
        : root(path), bytes(testing::DiffReplicaFixture::image_bytes())
    {
        const bool alias_shape = shape == "alias" || shape.starts_with("alias-") || shape == "per-unit-alias";
        const bool bss_shape = shape == "bss" || shape == "common" || shape == "alias-bss" || shape == "alias-coalesced-bss";
        const bool partial_shape = shape == "partial" || shape == "alias-partial";
        const bool unused_shape = shape == "unused" || shape == "alias-unused";
        if (bss_shape) {
            testing::put_section(bytes, 2, ".bss", 0x3000, 0x200, 0, 0, 0xc0000080);
            testing::put32(bytes, 0x202, 0x403020);
        }
        if (partial_shape) {
            testing::put32(bytes, 0x202, 0x402124);
            testing::put32(bytes, testing::SyntheticPe::at(0x2120), 0x11223344);
            testing::put32(bytes, testing::SyntheticPe::at(0x2124), 0x3fa00000);
            testing::put32(bytes, testing::SyntheticPe::at(0x2128), 0x55667788);
        }
        if (shape == "signed" || shape == "alias-outside")
            testing::put32(bytes, 0x202, 0x40211c);
        if (shape == "char") {
            testing::put32(bytes, testing::SyntheticPe::at(0x2100), 0x00420041);
            testing::put32(bytes, testing::SyntheticPe::at(0x2120), 0x00420041);
        }
        if (shape == "legacy-real") {
            bytes[0x200] = std::byte{0xdd};
            for (const auto rva : {0x2100u, 0x2120u}) {
                testing::put32(bytes, testing::SyntheticPe::at(rva), 0);
                testing::put32(bytes, testing::SyntheticPe::at(rva + 4), 0x3ff40000);
            }
        }
        if (shape == "symbolic-real")
            for (const auto rva : {0x2100u, 0x2120u})
                testing::put32(bytes, testing::SyntheticPe::at(rva), 0x00402120);
        image = std::make_shared<PeImage>(parse_pe(bytes));
        auto p = testing::DiffReplicaFixture::mapping(*image);
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        for (auto& symbol : p.symbols)
            if (symbol.id == "copy-a" || symbol.id == "copy-b")
                symbol.name = symbol.id == "copy-a" ? "_PrivateA" : "_PrivateB";
        const std::string linkage = shape == "bad-name"                               ? "__real@3f800000"
                                    : (shape == "real" || shape == "alias-root-real") ? "__real@3fa00000"
                                    : shape == "legacy-real"                          ? "__real@8@3fffa000000000000000"
                                    : shape == "symbolic-real"                        ? "__real@00402120"
                                    : shape == "char"                                 ? "_Chars"
                                                                                      : "?ONE_RAD@@3MB";
        if (shape == "real" || shape == "alias-root-real" || shape == "legacy-real" || shape == "symbolic-real")
            for (auto& symbol : p.symbols)
                if (symbol.id == "copy-a" || symbol.id == "copy-b")
                    symbol.name = linkage;
        if (shape == "char") {
            p.types[0].name = "char[4]";
            p.types[0].alignment = 1;
        }
        if (shape == "legacy-real") {
            p.toolchain = "msvc6";
            p.required_features["toolchain"] = 1;
            p.types[0].name = "double";
            p.types[0].size = 8;
            p.types[0].alignment = 8;
            for (auto& owner : p.contributions)
                if (owner.id == "data-a" || owner.id == "data-b") {
                    owner.size = 8;
                    owner.alignment = 8;
                }
            for (auto& symbol : p.symbols)
                if (symbol.id == "copy-a" || symbol.id == "copy-b")
                    symbol.size = 8;
        }
        if (shape == "comdat")
            std::ranges::find(p.contributions, "data-b", &Contribution::id)->comdat = true;
        if (unused_shape) {
            std::erase_if(p.contributions, [](const auto& owner) { return owner.id == "code"; });
            std::erase_if(p.symbols, [](const auto& symbol) { return symbol.id == "entry"; });
            p.references.clear();
        }
        if (shape == "symbolic-real") {
            p.references.push_back(
                {"data-field-a", "data-a", Rva{0x2100}, RelocationKind::Dir32, "copy-b", 0, Rva{0x2120}});
            p.references.push_back(
                {"data-field-b", "data-b", Rva{0x2120}, RelocationKind::Dir32, "copy-b", 0, Rva{0x2120}});
        }
        if (partial_shape) {
            auto& owner = *std::ranges::find(p.contributions, "data-b", &Contribution::id);
            owner.size = 12;
            std::ranges::find(p.symbols, "copy-b", &ProjectSymbol::id)->rva = Rva{0x2124};
            p.references.front().observed_target = Rva{0x2124};
            p.symbols.push_back(
                {"prefix", "_Prefix", {}, "data-b", Rva{0x2120}, SymbolBinding::Local, SymbolKind::Data, 4});
            p.symbols.push_back(
                {"suffix", "_Suffix", {}, "data-b", Rva{0x2128}, SymbolBinding::Local, SymbolKind::Data, 4});
        }
        if (bss_shape) {
            const auto section =
                std::ranges::find_if(p.sections, [](const auto& row) { return row.start.value == 0x3000; })->id;
            for (auto& c : p.contributions)
                if (c.id == "data-a" || c.id == "data-b") {
                    c.kind = SectionKind::Bss;
                    c.section_id = section;
                    c.rva = Rva{c.id == "data-a" ? 0x3000u : 0x3020u};
                }
            std::ranges::find(p.symbols, "copy-a", &ProjectSymbol::id)->rva = Rva{0x3000};
            std::ranges::find(p.symbols, "copy-b", &ProjectSymbol::id)->rva = Rva{0x3020};
            p.references.front().observed_target = Rva{0x3020};
        }
        if (shape == "common")
            std::ranges::find(p.contributions, "data-b", &Contribution::id)->common = true;
        if (shape == "signed") {
            p.references.front().addend = -4;
            p.references.front().observed_target = Rva{0x211c};
        }
        std::vector<d::ReplicatedAliasChoice> alias_choices;
        if (alias_shape) {
            if (shape == "alias") {
                p.symbols.push_back(
                    {"alias", "_Alias", {}, "data-b", Rva{0x2121}, SymbolBinding::Local, SymbolKind::Data, 1});
                alias_choices.push_back({"alias", "member-b", "_Alias"});
            } else if (shape == "alias-real" || shape == "alias-bad-real") {
                p.symbols.push_back(
                    {"alias-b", "_NamedFloat", {}, "data-b", Rva{0x2120}, SymbolBinding::Local, SymbolKind::Data, 4});
                alias_choices.push_back(
                    {"alias-b", "member-b", shape == "alias-real" ? "__real@3fa00000" : "__real@3f800000"});
                p.references.front().target_id = "alias-b";
            } else {
                const auto native = p.symbols;
                for (const auto side : {'a', 'b'}) {
                    if (shape == "alias-coalesced-nohome" && side == 'a')
                        continue;
                    const bool full =
                        shape == "alias-root" || shape == "alias-root-real" || shape == "alias-coalesced-real";
                    const auto original = std::ranges::find(native, "copy-" + std::string(1, side), &ProjectSymbol::id);
                    need(original != native.end() && original->rva, "Missing native alias copy");
                    const auto id = "alias-" + std::string(1, side);
                    p.symbols.push_back({id,
                                         side == 'a' ? "_AliasA" : "_AliasB",
                                         {},
                                         original->contribution_id,
                                         Rva{original->rva->value + (full ? 0u : 1u)},
                                         SymbolBinding::Local,
                                         SymbolKind::Data,
                                         full ? 4u : 2u});
                    alias_choices.push_back(
                        {id, "member-" + std::string(1, side), side == 'a' ? "_ProjectedA" : "_ProjectedB"});
                }
                if (shape == "alias-coalesced-home-last") {
                    const auto a = std::ranges::find(p.symbols, std::string("alias-a"), &ProjectSymbol::id);
                    need(a != p.symbols.end(), "Missing home alias");
                    a->id = "alias-z";
                    for (auto& choice : alias_choices)
                        if (choice.alias == "alias-a")
                            choice.alias = "alias-z";
                }
                if (shape == "alias-coalesced-nohome")
                    p.symbols.push_back({"alias-extra",
                                         "_OtherAlias",
                                         {},
                                         "data-b",
                                         Rva{0x2121},
                                         SymbolBinding::Local,
                                         SymbolKind::Data,
                                         2});
                if (shape.starts_with("alias-coalesced") || shape.starts_with("alias-root")) {
                    if (shape == "alias-coalesced-nohome")
                        alias_choices.push_back({"alias-extra", "member-b", "_Coalesced"});
                    for (auto& a : alias_choices)
                        a.linkage = shape.starts_with("alias-root")   ? linkage
                                    : shape == "alias-coalesced-real" ? "__real@3fa00000"
                                                                      : "_Coalesced";
                }
                if (!p.references.empty()) {
                    auto& r = p.references.front();
                    r.target_id = "alias-b";
                    r.addend = shape == "alias-outside"                                               ? -5
                               : (shape.starts_with("alias-root") || shape == "alias-coalesced-real") ? 0
                                                                                                      : -1;
                    if (shape == "alias-outside")
                        r.observed_target = Rva{0x211c};
                }
            }
        }
        if (shape == "alias-collision")
            std::ranges::find(p.symbols, std::string("entry"), &ProjectSymbol::id)->name = "_ProjectedB";
        p.extra_tables = {{"sources.csv",
                           metadata_schema(MetadataKind::Source).header,
                           {{"source", "Synthetic object declarations", sha256("data declarations"), "1"}}},
                          {"evidence/group.csv",
                           metadata_schema(MetadataKind::Evidence).header,
                           {{"group", "replicated-definition-v1", "copy-a", "source", "1",
                             nlohmann::json{{"version", 1},
                                            {"linkage", linkage},
                                            {"home", "member-a"},
                                            {"policy", policy == ReplicatedPolicy::Single ? "single" : "per-unit"},
                                            {"verification_digest", ""}}
                                 .dump()},
                            {"member-a", "replicated-copy-v1", "copy-a", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"a"})"},
                            {"member-b", "replicated-copy-v1", "copy-b", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"b"})"}}}};
        if (shape == "alias-weak") {
            const auto alias = std::ranges::find(p.symbols, std::string("alias-b"), &ProjectSymbol::id);
            need(alias != p.symbols.end(), "Missing weak fallback alias");
            alias->binding = SymbolBinding::External;
            p.required_features["weak-externals"] = 1;
            p.extra_tables.back().rows.push_back(
                {"unused-weak", "weak-external-v1", "alias-b", "source", "1",
                 R"({"version":1,"unit_kind":"module","unit":"b","name":"_WeakAlias","fallback_kind":"symbol","search":2})"});
        }
        if (compiler_view) {
            testing::add_post_link_fixture(p);
            auto& table = p.extra_tables.back();
            table.path = "evidence/compiler.csv";
            table.rows.clear();
            const auto payload = image->read(Rva{0x1002}, 4);
            std::string hex;
            for (auto byte : payload) {
                const auto n = std::to_integer<unsigned>(byte);
                hex += "0123456789abcdef"[n >> 4];
                hex += "0123456789abcdef"[n & 15];
            }
            table.rows.push_back({"compiler-stamp", "post-link-patch-v1", p.image.id, "patch-source", "1",
                                  nlohmann::json{{"version", 1},
                                                 {"location", "rva"},
                                                 {"offset", 0x1002},
                                                 {"size", 4},
                                                 {"preimage_sha256", sha256(payload)},
                                                 {"note", "Unchanged synthetic compiler bytes"}}
                                      .dump()});
            table.rows.push_back({"compiler-bytes", "post-link-preimage-v1", "compiler-stamp", "patch-source", "2",
                                  nlohmann::json{{"version", 1}, {"offset", 0}, {"bytes", hex}}.dump()});
        }
        save_project_new(p, root);
        detail::RevisionEditor editor(load_project_snapshot(root));
        if (adopt) {
            auto data = d::review_replicated_data(editor.draft(), image, "group");
            auto life = d::review_replicated_lifecycle(editor.draft(), image, data);
            auto reviewed = d::review_replicated_policy(editor.draft(), image, data, life, {policy, {}});
            auto adoption =
                alias_shape && policy == ReplicatedPolicy::Single
                    ? d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, reviewed,
                                                                         {true, true, true, true}, alias_choices)
                    : d::prepare_replicated_policy_adoption(editor.draft(), image, reviewed, {true, true, true, true});
            need(d::apply_replicated_policy_adoption(editor, adoption, image), "Fixture review was not installed");
            auto committed = commit_project_changes(editor.base(), editor.prepare_save("Save synthetic policy"));
            editor.mark_saved(committed.snapshot);
        }
        model = editor.draft();
        if (emit_evidence && adopt && shape != "alias-collision" && shape != "alias-weak" && shape != "bad-name" &&
            shape != "comdat" && shape != "common" && shape != "symbolic-real") {
            testing::DiffReplicaFixture::write(root / "original.exe", bytes);
            for (const auto* unit : {"a", "b"}) {
                const auto prepared = d::prepare_replicated_object(model, image, unit);
                const auto object = emit_coff(prepared.prepared().plan);
                testing::DiffReplicaFixture::write(root / (std::string(unit) + ".obj"), object.bytes);
                nlohmann::json facts = {{"unit", unit},
                                        {"aliases", nlohmann::json::array()},
                                        {"symbols", nlohmann::json::array()},
                                        {"references", nlohmann::json::array()}};
                for (const auto& a : prepared.summary().aliases)
                    facts["aliases"].push_back(alias_fact(a));
                for (const auto& o : prepared.prepared().symbol_origins)
                    facts["symbols"].push_back({o.symbol_id, o.canonical_symbol_id, o.group_id, o.member_id,
                                                o.emission_id, o.unit_id, o.weak_declaration_id});
                for (const auto& o : prepared.prepared().reference_origins)
                    facts["references"].push_back({o.id, o.reference_id, o.unit_id, o.original_source.value,
                                                   o.original_destination
                                                       ? nlohmann::json(o.original_destination->value)
                                                       : nlohmann::json(nullptr),
                                                   o.original_addend});
                std::ofstream receipt(root / (std::string(unit) + ".facts.json"), std::ios::binary);
                receipt.exceptions(std::ios::badbit | std::ios::failbit);
                receipt << facts.dump(2) << '\n';
            }
        }
    }
};
const Symbol* symbol(const ExportPlan& plan, std::string_view id)
{
    const auto found = std::ranges::find(plan.symbols(), id, &Symbol::id);
    return found == plan.symbols().end() ? nullptr : &*found;
}
void basic(const fs::path& parent)
{
    Fixture f(parent / "single", ReplicatedPolicy::Single);
    const auto old_materializations = f.model.work_stats().legacy_materializations;
    auto right = d::prepare_replicated_object(f.model, f.image, "b");
    need(right.is_current(f.model, *f.image) && right.summary().omissions.size() == 1 &&
             right.summary().omissions.front().symbol == "copy-b",
         "Missing exact omitted copy");
    const auto& plan = right.prepared().plan;
    need(!symbol(plan, "copy-b"), "Removed private copy remained defined");
    const auto* home = symbol(plan, "copy-a");
    need(home && home->name == testing::DiffReplicaFixture::linkage && home->binding == SymbolBinding::External &&
             std::holds_alternative<UndefinedSymbol>(home->location),
         "Foreign home is not an external requirement");
    need(plan.relocations().size() == 1 && plan.relocations()[0].target_symbol_id == "copy-a" &&
             plan.relocations()[0].addend == 0 && plan.sections().size() == 1,
         "Reference was not routed through the kept home");
    const auto object = d::parse_coff(emit_coff(plan).bytes);
    need(object.sections().size() == 1 && object.sections()[0].relocations[0].addend == 0,
         "COFF object did not normalize the emitted field");
    auto left = d::prepare_replicated_object(f.model, f.image, "a");
    need(left.summary().omissions.empty() && symbol(left.prepared().plan, "copy-a") &&
             std::holds_alternative<DefinedSymbol>(symbol(left.prepared().plan, "copy-a")->location),
         "Home definition is not allocated in its unit");
    need(f.model.work_stats().legacy_materializations == old_materializations + 2, "Unexpected hidden project copies");
    const auto copy = std::move(right);
    need(copy.is_current(f.model, *f.image) && right.is_current(f.model, *f.image),
         "Rvalue invalidated a preparation handle");
    // An export cuts objects from the mapping, so module b keeps its own copy whatever the policy (Model D, D25).
    const auto ordinary = prepare_unit_export(f.model.materialize(), "b", *f.image);
    need(symbol(ordinary.plan, "copy-b") &&
             std::holds_alternative<DefinedSymbol>(symbol(ordinary.plan, "copy-b")->location),
         "An export left out the module's own copy");
}

void unchanged_compiler_package(const fs::path& parent)
{
    Fixture f(parent / "same-compiler", ReplicatedPolicy::Single, "plain", true, true);
    const auto snapshot = load_project_snapshot(f.root);
    unsigned notifications = 0;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& step) {
        if (step.phase == "post-link-patches-owned")
            ++notifications;
    };
    fs::create_directories(f.root / ".local");
    const auto package =
        export_project(snapshot, *f.image, f.root / ".local" / "compiler-package", std::nullopt, &control);
    need(package.exported == 2 && !package.blocked, "Unchanged compiler bytes blocked replica publication");
    need(notifications == 1, "Completed compiler capture notification was not delivered once");
}

void source_callback_replacement(const fs::path& parent)
{
    Fixture original(parent / "source-callback-original", ReplicatedPolicy::Single);
    Fixture alternate(parent / "source-callback-alternate", ReplicatedPolicy::PerUnit);
    auto selected = d::prepare_replicated_source(original.model, original.image);
    const auto replacement = d::prepare_replicated_source(alternate.model, alternate.image);
    const auto expected = emit_coff(selected.object("b").prepared().plan).bytes;
    NativeTaskControl control;
    bool replaced = false;
    control.progress = [&](const NativeTaskProgress& phase) {
        if (phase.phase == "replicated-unit-ready") {
            selected = replacement;
            control.progress = {};
            replaced = true;
        }
    };
    const auto captured = selected.object("b", {}, &control);
    need(replaced && selected.is_current(alternate.model, *alternate.image), "Source replacement did not run");
    need(captured.is_current(original.model, *original.image) &&
             !captured.is_current(alternate.model, *alternate.image),
         "Source replacement changed the returned object capability");
    need(emit_coff(captured.prepared().plan).bytes == expected && captured.summary().omissions.size() == 1,
         "Object bytes and summary came from different source snapshots");
}

void reusable_source(const fs::path& parent)
{
    Fixture f(parent / "reusable", ReplicatedPolicy::Single, "alias-coalesced");
    auto source = d::prepare_replicated_source(f.model, f.image);
    const auto setup = f.model.work_stats().legacy_materializations;
    need(source.summary().unit.empty() && source.summary().copies.size() == 2 &&
             source.summary().omissions.size() == 1 && source.summary().retained_bytes > 0,
         "Missing global source facts");
    const auto* index = &source.indexes();
    for (const auto* unit : {"a", "b", "a", "b"}) {
        const auto plan = source.prepare_unit(unit);
        const auto object = source.object(unit);
        need(emit_coff(plan.plan).bytes == emit_coff(object.prepared().plan).bytes,
             "Reusable source changed an object");
        need(object.summary().unit == unit &&
                 object.summary().omissions.size() == (std::string_view(unit) == "b" ? 1 : 0),
             "Unit omission facts leaked");
        need(&source.indexes() == index && f.model.work_stats().legacy_materializations == setup,
             "Preparing another unit rebuilt or flattened the source");
    }
    ExportOptions wrong;
    wrong.mode = ExportMode::Physical;
    refuses([&] { source.prepare_unit("a", wrong); }, "unit mode differs");
    refuses([&] { source.prepare_unit("missing"); });
    auto low = d::ReplicatedObjectLimits{};
    low.retained_bytes = 1;
    refuses([&] { d::prepare_replicated_source(f.model, f.image, ExportMode::Unfolded, low); }, "exceeded its memory limit");
    std::stop_source stop;
    NativeTaskControl cancel;
    cancel.stop_token = stop.get_token();
    cancel.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "replicated-source-ready")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        d::prepare_replicated_source(f.model, f.image, ExportMode::Unfolded, {}, &cancel);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled source review returned a capability");
    std::stop_source unit_stop;
    NativeTaskControl unit_cancel;
    unit_cancel.stop_token = unit_stop.get_token();
    unit_cancel.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "replicated-unit-ready")
            unit_stop.request_stop();
    };
    cancelled = false;
    try {
        source.prepare_unit("b", {}, &unit_cancel);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && &source.indexes() == index, "Cancelled unit preparation poisoned shared indexes");
    const auto expected = emit_coff(source.prepare_unit("a").plan).bytes;
    auto alternate = f.bytes;
    alternate.back() ^= std::byte{1};
    *f.image = parse_pe(alternate);
    refuses([&] { source.prepare_unit("a"); }, "original image changed");
    *f.image = parse_pe(f.bytes);
    need(emit_coff(source.prepare_unit("a").plan).bytes == expected, "Image refusal poisoned the source");

    const auto from_snapshot = ProjectReadView::retain(ProjectRevision(load_project_snapshot(f.root)));
    const auto object = [&] {
        const auto pinned = d::prepare_replicated_source(from_snapshot, f.image);
        need(from_snapshot.work_stats().legacy_materializations == 0,
             "Contiguous immutable snapshot was needlessly cloned");
        auto retained = pinned;
        return retained.object("b");
    }();
    need(object.is_current(from_snapshot, *f.image) && !object.prepared().plan.relocations().empty(),
         "Source lifetime did not retain its indexes/image");
}

// Every module's definitions, as an export of the whole project lists them.
std::vector<detail::ReplicaPackageUnit> package_units(const Project& p)
{
    std::map<StableId, StableId> modules;
    for (const auto& c : p.contributions)
        modules.emplace(c.id, c.module_id);
    std::map<StableId, detail::ReplicaPackageUnit> units;
    for (const auto& s : p.symbols)
        if (s.rva && modules.contains(s.contribution_id)) {
            auto& unit = units[modules.at(s.contribution_id)];
            unit.unit = modules.at(s.contribution_id);
            unit.symbols.emplace_back(s.id, s.id);
        }
    std::vector<detail::ReplicaPackageUnit> out;
    for (auto& [id, unit] : units)
        out.push_back(std::move(unit));
    return out;
}
detail::ReplicaPackageTables package_tables(const ProjectReadView& model, const PeImage& image, ExportMode mode,
                                            const NativeTaskControl* control = nullptr)
{
    const auto routes = d::project_replica_routes(model, image, mode, control);
    need(routes != nullptr, "A replicated fixture has no routes");
    const auto p = model.materialize();
    return detail::replica_package_tables(model, *routes, mode, package_units(p), control);
}

void package_inventory(const fs::path& parent)
{
    Fixture f(parent / "package-inventory", ReplicatedPolicy::Single, "alias-coalesced");
    const auto tables = package_tables(f.model, *f.image, ExportMode::Unfolded);
    need(package_tables(f.model, *f.image, ExportMode::Unfolded) == tables, "The policy tables are not repeatable");
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "replicated-package-ready")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)package_tables(f.model, *f.image, ExportMode::Unfolded, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && package_tables(f.model, *f.image, ExportMode::Unfolded) == tables,
         "A cancelled inventory changed the next one");
    if (emit_evidence)
        for (const auto& [name, rows] : tables) {
            const auto directory = f.root / ".local" / "replica-inventory";
            fs::create_directories(directory);
            std::ofstream file(directory / (name + ".csv"), std::ios::binary);
            file.exceptions(std::ios::failbit | std::ios::badbit);
            file << write_csv(detail::replica_package_headers().at(name), rows);
        }
    for (const auto& [name, rows] : tables)
        for (const auto& row : rows)
            need(row.size() == detail::replica_package_headers().at(name).size(),
                 "Replica metadata schema width changed");
    // Module b's copy is omitted and left out of its comparison; references to either copy go to a's.
    const auto& omissions = tables.at("replicated-omissions-v1");
    need(tables.at("replicated-groups-v1").size() == 1 && tables.at("replicated-copies-v1").size() == 2 &&
             omissions.size() == 1 && omissions[0][0] == "b" && omissions[0][1] == "copy-b" &&
             omissions[0][3] == "copy" && omissions[0][4] == "false" && omissions[0][10] == detail::hex(0x2120),
         "Replica metadata lost copy membership or the exact omission");
    const auto& hidden = tables.at("replicated-hidden-v1");
    need(std::ranges::any_of(hidden, [](const auto& r) { return r[0] == "b" && r[2] == "copy-b"; }) &&
             std::ranges::none_of(hidden, [](const auto& r) { return r[0] == "a" && r[2] == "copy-a"; }),
         "The home copy was hidden or the omitted copy compared");
    const auto& targets = tables.at("replicated-targets-v1");
    for (const auto* copy : {"copy-a", "copy-b"})
        need(std::ranges::any_of(targets,
                                 [&](const auto& r) {
                                     return r[0] == copy && r[2] == "copy" && r[4] == "copy-a" && r[5] == "a" &&
                                            r[8] == detail::hex(0x2100);
                                 }),
             "A copy does not route to the home");
    need(std::ranges::count_if(targets, [](const auto& r) { return r[2] == "alias"; }) == 2,
         "A placed alias has no target");
    Fixture per(parent / "package-per-unit", ReplicatedPolicy::PerUnit);
    const auto per_tables = package_tables(per.model, *per.image, ExportMode::Unfolded);
    need(per_tables.at("replicated-omissions-v1").empty() && per_tables.at("replicated-targets-v1").empty() &&
             per_tables.at("replicated-hidden-v1").empty() && per_tables.at("replicated-copies-v1").size() == 2,
         "Per-unit inventory invented a route or omission");
}

void shared_copy_inventory(const fs::path& parent)
{
    Fixture f(parent / "shared-copy-original", ReplicatedPolicy::PerUnit);
    auto p = f.model.materialize();
    p.comparison_units = {{"a-one", "a", "One", "one.obj", "one.cpp", {}, "source:1"},
                          {"a-two", "a", "Two", "two.obj", "two.cpp", {}, "source:1"}};
    for (auto& table : p.extra_tables)
        for (auto& row : table.rows) {
            if (row.size() != 6 || row[1] != "replicated-copy-v1")
                continue;
            row[2] = "copy-a";
            row[5] = nlohmann::json{{"version", 1},
                                    {"group", "group"},
                                    {"unit_kind", "unit"},
                                    {"unit", row[0] == "member-a" ? "a-one" : "a-two"}}
                         .dump();
        }
    save_project_new(p, parent / "shared-copy-review");
    detail::RevisionEditor editor(load_project_snapshot(parent / "shared-copy-review"));
    const auto data = d::review_replicated_data(editor.draft(), f.image, "group");
    const auto life = d::review_replicated_lifecycle(editor.draft(), f.image, data);
    const auto policy =
        d::review_replicated_policy(editor.draft(), f.image, data, life, {ReplicatedPolicy::PerUnit, {}});
    const auto adoption =
        d::prepare_replicated_policy_adoption(editor.draft(), f.image, policy, {true, true, true, true});
    need(d::apply_replicated_policy_adoption(editor, adoption, f.image), "Shared copy review did not adopt");
    const auto tables = package_tables(editor.draft(), *f.image, ExportMode::Physical);
    const auto& copies = tables.at("replicated-copies-v1");
    need(copies.size() == 2 && copies[0][2] == "copy-a" && copies[1][2] == "copy-a" && copies[0][3] == "a-one" &&
             copies[1][3] == "a-two" && copies[0][6] == "a" && copies[1][6] == "a" &&
             tables.at("replicated-targets-v1").empty(),
         "Physical identity collapsed distinct native unit copies");
}
void shapes(const fs::path& parent)
{
    Fixture p(parent / "per-unit", ReplicatedPolicy::PerUnit);
    auto keep = d::prepare_replicated_object(p.model, p.image, "b");
    need(keep.summary().omissions.empty() && symbol(keep.prepared().plan, "copy-b") &&
             symbol(keep.prepared().plan, "copy-b")->binding == SymbolBinding::Local &&
             keep.prepared().plan.relocations()[0].target_symbol_id == "copy-b",
         "Per-unit policy changed local intent");
    for (const auto* name : {"char", "real", "legacy-real"}) {
        Fixture value(parent / name, ReplicatedPolicy::Single, name);
        const auto object = d::prepare_replicated_object(value.model, value.image, "a");
        need(symbol(object.prepared().plan, "copy-a") &&
                 symbol(object.prepared().plan, "copy-a")->binding == SymbolBinding::External,
             "Reviewed literal/array data was not retained under its exact linkage");
    }
    Fixture unused(parent / "unused", ReplicatedPolicy::Single, "unused");
    const auto empty = d::prepare_replicated_object(unused.model, unused.image, "b");
    need(empty.prepared().plan.sections().empty() && empty.prepared().plan.symbols().empty() &&
             empty.summary().omissions.size() == 1,
         "Unused external declaration invented a required definition");
    Fixture b(parent / "bss", ReplicatedPolicy::Single, "bss");
    auto home = d::prepare_replicated_object(b.model, b.image, "a");
    need(home.prepared().plan.sections().size() == 1 && home.prepared().plan.sections()[0].kind == SectionKind::Bss &&
             std::holds_alternative<UninitializedData>(home.prepared().plan.sections()[0].storage),
         "BSS reserved geometry became initialized bytes");
    Fixture signed_case(parent / "signed", ReplicatedPolicy::Single, "signed");
    const auto signed_object = d::prepare_replicated_object(signed_case.model, signed_case.image, "b");
    need(signed_object.prepared().plan.relocations().front().addend == -4,
         "Named signed expression was rebased to numerical address coincidence");
    Fixture f(parent / "partial", ReplicatedPolicy::Single, "partial");
    auto sliced = d::prepare_replicated_object(f.model, f.image, "b");
    const auto& plan = sliced.prepared().plan;
    need(plan.sections().size() == 3 && symbol(plan, "prefix") && symbol(plan, "suffix") && !symbol(plan, "copy-b"),
         "Partial data omission discarded adjacent definitions");
    std::vector<std::byte> kept;
    for (const auto& s : plan.sections())
        if (s.kind == SectionKind::ReadOnlyData) {
            need(s.alignment == 4, "Kept data slice lost established alignment");
            const auto& bytes = std::get<InitializedData>(s.storage).bytes;
            kept.insert(kept.end(), bytes.begin(), bytes.end());
        }
    const std::vector<std::byte> expected{std::byte{0x44}, std::byte{0x33}, std::byte{0x22}, std::byte{0x11},
                                          std::byte{0x88}, std::byte{0x77}, std::byte{0x66}, std::byte{0x55}};
    need(kept == expected, "Kept data bytes changed or unconfirmed tail was hidden");
}

void aliases(const fs::path& parent)
{
    for (const auto* shape :
         {"alias", "alias-signed", "alias-outside", "alias-real", "alias-bss", "alias-partial", "alias-unused",
          "per-unit-alias", "alias-coalesced", "alias-coalesced-bss", "alias-coalesced-nohome", "alias-coalesced-real",
          "alias-root", "alias-root-real", "alias-coalesced-home-last"}) {
        const bool per = std::string_view(shape) == "per-unit-alias";
        Fixture f(parent / shape, per ? ReplicatedPolicy::PerUnit : ReplicatedPolicy::Single, shape);
        const auto digest = load_project_snapshot(f.root).project().digest;
        const auto records = replicated_definitions(f.model);
        const auto native = f.model.symbols();
        const auto home_at = std::ranges::find(records.copies, std::string("member-a"), &ReplicatedCopy::id);
        need(home_at != records.copies.end(), "Missing home copy");
        const auto& home = *home_at;
        for (const auto* unit : {"a", "b"}) {
            const auto prepared = d::prepare_replicated_object(f.model, f.image, unit);
            ExportOptions physical;
            physical.mode = ExportMode::Physical;
            const auto direct = d::prepare_replicated_object(f.model, f.image, unit, physical);
            need(emit_coff(prepared.prepared().plan).bytes == emit_coff(direct.prepared().plan).bytes,
                 "Ordinary module alias placement changed between physical and unfolded modes");
            const auto& plan = prepared.prepared().plan;
            if (per) {
                need(prepared.summary().aliases.empty() && prepared.summary().omissions.empty(),
                     "Per-unit policy projected an alias");
                const auto* raw = symbol(plan, std::string(unit) == "a" ? "alias-a" : "alias-b");
                need(raw && raw->binding == SymbolBinding::Local &&
                         std::holds_alternative<DefinedSymbol>(raw->location),
                     "Per-unit alias lost its native local definition");
                continue;
            }
            need(prepared.summary().aliases.size() ==
                         ((std::string_view(shape) == "alias" || std::string_view(shape) == "alias-real") ? 1 : 2) &&
                     prepared.summary().omissions.size() == (std::string_view(unit) == "b" ? 1 : 0),
                 "Alias facts were lost or counted as additional byte omissions");
            for (const auto& a : prepared.summary().aliases) {
                const auto placed = std::ranges::find(records.aliases, a.placement, &ReplicatedAliasPlacement::id);
                need(placed != records.aliases.end(), "Missing placed alias");
                const auto& placement = *placed;
                const auto source_at = std::ranges::find(records.copies, placement.copy, &ReplicatedCopy::id);
                need(source_at != records.copies.end(), "Missing alias copy");
                const auto& source = *source_at;
                const auto at = std::ranges::find(native, a.symbol, &ProjectSymbol::id);
                need(at != native.end() && at->rva && at->size, "Missing original alias geometry");
                const std::string_view kind = shape;
                const bool root = kind.starts_with("alias-root");
                const bool merged = kind.starts_with("alias-coalesced");
                const auto representative = root     ? home.symbol
                                            : merged ? StableId{kind == "alias-coalesced-nohome"      ? "alias-b"
                                                                : kind == "alias-coalesced-home-last" ? "alias-z"
                                                                                                      : "alias-a"}
                                                     : a.symbol;
                StableId expected_output = home.symbol;
                if (!root) {
                    const auto chosen =
                        std::ranges::find(records.aliases, representative, &ReplicatedAliasPlacement::alias);
                    need(chosen != records.aliases.end(), "Missing representative placement");
                    expected_output = "replicated-alias:" + chosen->id;
                }
                need(a.original_start == *at->rva && a.original_owner == at->contribution_id &&
                         a.home_symbol == home.symbol && a.home_owner == home.owner &&
                         a.home_start.value == home.start.value + at->rva->value - source.start.value &&
                         a.size == *at->size && a.name == placement.linkage && a.output_symbol == expected_output &&
                         a.representative == representative,
                     "Alias summary lost original identity or home offset");
                need(!symbol(plan, a.symbol), "Original alias was also automatically emitted");
                const auto* out = symbol(plan, a.output_symbol);
                const auto fields = f.model.references();
                const bool referred = std::ranges::any_of(fields, [&](const auto& r) {
                    return std::ranges::any_of(
                        records.aliases, [&](const auto& p) { return p.alias == r.target_id && p.linkage == a.name; });
                });
                const bool required = std::string_view(unit) == "a" || referred;
                if (!required) {
                    need(!out, "Unused nonhome alias invented a requirement");
                    continue;
                }
                need(out && out->name == a.name && out->binding == SymbolBinding::External,
                     "Alias output lost its reviewed name/visibility");
                if (std::string_view(unit) == "a") {
                    const auto* location = std::get_if<DefinedSymbol>(&out->location);
                    need(location && location->offset == at->rva->value - source.start.value,
                         "Alias was not defined at the corresponding home offset");
                } else
                    need(std::holds_alternative<UndefinedSymbol>(out->location),
                         "Foreign alias unexpectedly retained a native definition");
                const auto origins = prepared.prepared().symbol_origins;
                const auto origin = std::ranges::find(origins, a.output_symbol, &ExportSymbolOrigin::symbol_id);
                need(origin != origins.end() && origin->canonical_symbol_id == a.representative &&
                         origin->group_id.empty() && origin->member_id.empty() && origin->emission_id.empty(),
                     "Alias origin was rebased or mislabeled as a folded function");
                if (std::string_view(unit) == "b" && a.symbol == "alias-b")
                    need(plan.relocations().size() == 1 && prepared.prepared().reference_origins.size() == 1 &&
                             plan.relocations()[0].target_symbol_id == a.output_symbol &&
                             plan.relocations()[0].addend == f.model.references()[0].addend &&
                             prepared.prepared().reference_origins[0].original_addend ==
                                 f.model.references()[0].addend &&
                             prepared.prepared().reference_origins[0].original_destination ==
                                 f.model.references()[0].observed_target,
                         "Signed alias reference was rebased or lost its original destination");
            }
        }
        need(load_project_snapshot(f.root).project().digest == digest, "Object alias lowering changed native mapping");
    }
    refuses([&] { Fixture bad(parent / "alias-bad-real", ReplicatedPolicy::Single, "alias-bad-real"); },
            "compiler value alias disagrees with original bytes");
    refuses([&] { Fixture weak(parent / "alias-weak", ReplicatedPolicy::Single, "alias-weak"); },
            "data placement must leave weak fallback linkage unchanged");

    for (const auto* shape : {"alias-coalesced", "alias-root", "alias-coalesced-home-last"}) {
        Fixture f(parent / (std::string(shape) + "-order"), ReplicatedPolicy::Single, shape);
        auto p = f.model.materialize();
        for (auto& table : p.extra_tables)
            std::ranges::reverse(table.rows);
        const auto reversed =
            ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
        for (const auto* unit : {"a", "b"}) {
            const auto a = d::prepare_replicated_object(f.model, f.image, unit);
            const auto b = d::prepare_replicated_object(reversed, f.image, unit);
            need(emit_coff(a.prepared().plan).bytes == emit_coff(b.prepared().plan).bytes,
                 "Evidence row order changed the emitted alias representative");
        }
    }
    Fixture collision(parent / "alias-collision", ReplicatedPolicy::Single, "alias-collision");
    for (const auto mode : {ExportMode::Physical, ExportMode::Unfolded}) {
        ExportOptions options;
        options.mode = mode;
        refuses([&] { d::prepare_replicated_object(collision.model, collision.image, "b", options); });
    }
}

void controls(const fs::path& parent)
{
    Fixture f(parent / "controls", ReplicatedPolicy::Single);
    auto other = std::make_shared<PeImage>(parse_pe(testing::DiffReplicaFixture::image_bytes()));
    auto bytes = f.bytes;
    bytes[0x207] = std::byte{0x90};
    *other = parse_pe(bytes);
    refuses([&] { d::prepare_replicated_object(f.model, other, "b"); });
    Fixture no(parent / "unreviewed", ReplicatedPolicy::Single, "plain", false);
    // Without an adopted policy nothing is grouped (Model D, D18): the object keeps the copy the mapping gives b.
    const auto plain = d::prepare_replicated_object(no.model, no.image, "b");
    need(plain.summary().groups.empty() && plain.summary().omissions.empty() && plain.summary().role_omissions.empty(),
         "An unreviewed group was grouped");
    for (const auto* name : {"bad-name", "comdat"}) {
        Fixture unsupported(parent / name, ReplicatedPolicy::Single, name);
        refuses([&] { d::prepare_replicated_object(unsupported.model, unsupported.image, "b"); });
    }
    Fixture common(parent / "common", ReplicatedPolicy::Single, "common");
    refuses([&] { d::prepare_replicated_object(common.model, common.image, "b"); }, "COMMON data allocation");
    refuses([&] {
        Fixture symbolic(parent / "symbolic-real", ReplicatedPolicy::Single, "symbolic-real");
        d::prepare_replicated_object(symbolic.model, symbolic.image, "a");
    });
    const auto prepared = d::prepare_replicated_object(f.model, f.image, "b");
    Fixture twin(parent / "twin", ReplicatedPolicy::Single);
    need(!prepared.is_current(twin.model, *twin.image), "A different retained revision inherited object admission");
    auto limits = d::ReplicatedObjectLimits{};
    limits.visits = 0;
    refuses([&] { d::prepare_replicated_object(f.model, f.image, "b", {}, limits); });
    limits = {};
    limits.project_bytes = 1;
    refuses([&] { d::prepare_replicated_object(f.model, f.image, "b", {}, limits); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    bool did_cancel = false;
    try {
        d::prepare_replicated_object(f.model, f.image, "b", {}, {}, &cancelled);
    } catch (const TaskCancelled&) {
        did_cancel = true;
    }
    need(did_cancel, "Pre-cancelled preparation returned an object");
    NativeTaskControl delivery;
    delivery.progress = [&](const NativeTaskProgress&) { *f.image = parse_pe(bytes); };
    refuses([&] { d::prepare_replicated_object(f.model, f.image, "b", {}, {}, &delivery); });
}
#ifdef DIFFZILLA_OBJECT_FAILURE_TEST
using Product = std::pair<d::ReplicatedObjectPreparation, CoffArtifact>;
struct Signature {
    std::vector<std::byte> bytes;
    nlohmann::json facts;
    bool operator==(const Signature&) const = default;
};
Signature signature(const Product& p)
{
    const auto& prepared = p.first.prepared();
    const auto& s = p.first.summary();
    nlohmann::json facts = {{"unit", s.unit},
                            {"mode", int(s.mode)},
                            {"image", s.image_sha256},
                            {"writer", p.second.writer_version},
                            {"groups", nlohmann::json::array()},
                            {"omissions", nlohmann::json::array()},
                            {"aliases", nlohmann::json::array()},
                            {"symbols", nlohmann::json::array()},
                            {"references", nlohmann::json::array()},
                            {"diagnostics", nlohmann::json::array()}};
    for (const auto& g : s.groups)
        facts["groups"].push_back(
            {g.group, g.review, int(g.policy), g.data_digest, g.lifecycle_digest, g.comparison_digest});
    for (const auto& c : s.copies)
        facts["copies"].push_back({c.id, c.group, c.symbol, c.unit, c.module, c.owner, int(c.unit_kind), c.raw_name,
                                   c.provenance, c.start.value,
                                   c.size ? nlohmann::json(*c.size) : nlohmann::json(nullptr), int(c.storage),
                                   int(c.binding)});
    for (const auto& o : s.omissions)
        facts["omissions"].push_back({o.group, o.copy, o.symbol, o.owner, o.unit, o.start.value, o.size});
    for (const auto& a : s.aliases)
        facts["aliases"].push_back(alias_fact(a));
    for (const auto& o : prepared.symbol_origins)
        facts["symbols"].push_back({o.symbol_id, o.canonical_symbol_id, o.group_id, o.member_id, o.emission_id,
                                    o.unit_id, o.weak_declaration_id});
    for (const auto& o : prepared.reference_origins)
        facts["references"].push_back(nlohmann::json::array(
            {o.id, o.reference_id, o.unit_id, o.source_member_id, o.source_emission_id, o.choice_id, o.target_member_id,
             o.original_source.value,
             o.original_destination ? nlohmann::json(o.original_destination->value) : nlohmann::json(nullptr),
             o.original_addend,
             o.original_absolute_destination ? nlohmann::json(*o.original_absolute_destination)
                                             : nlohmann::json(nullptr),
             o.weak_declaration_id, o.weak_projection_id, o.ordinary_override_id}));
    for (const auto& o : prepared.diagnostics)
        facts["diagnostics"].push_back({int(o.severity), o.code, o.entity_id, o.module_id, o.message});
    return {p.second.bytes, std::move(facts)};
}
void shared_source_faults(const fs::path& parent)
{
    using namespace diffzilla::benchmark;
    Fixture f(parent / "fault-shared-source", ReplicatedPolicy::Single, "alias-coalesced");
    const auto source = d::prepare_replicated_source(f.model, f.image);
    const auto materializations = f.model.work_stats().legacy_materializations;
    const auto* indexes = &source.indexes();
    const auto home = emit_coff(source.prepare_unit("a").plan).bytes;
    const auto operation = [&] {
        const auto prepared = source.object("b");
        return Product{prepared, emit_coff(prepared.prepared().plan)};
    };
    const auto expected = signature(operation());
    begin_allocations();
    const auto baseline = operation();
    const auto count = end_allocations().calls;
    need(count && signature(baseline) == expected, "Missing cached-source allocation baseline");
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<Product> result;
        fail_allocation_after(n);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Unreached shared-source allocation");
        if (result) {
            need(signature(*result) == expected, "Recovered cached source lost provenance");
            ++recovered;
        } else
            ++refused;
        need(&source.indexes() == indexes && emit_coff(source.prepare_unit("a").plan).bytes == home &&
                 f.model.work_stats().legacy_materializations == materializations,
             "One failed unit poisoned another unit or rebuilt the source");
    }
    need(refused && signature(operation()) == expected, "Cached-source retry was not deterministic");
    std::cout << "Shared-source unit: " << count << " positions; " << refused << " refusals; " << recovered
              << " identical results" << std::endl;
}

void inventory_faults(const fs::path& parent)
{
    using namespace diffzilla::benchmark;
    Fixture f(parent / "fault-inventory", ReplicatedPolicy::Single, "alias-coalesced");
    const auto operation = [&] { return package_tables(f.model, *f.image, ExportMode::Unfolded); };
    const auto expected = operation();
    begin_allocations();
    const auto baseline = operation();
    const auto count = end_allocations().calls;
    need(count && baseline == expected, "Inventory allocation baseline changed");
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<detail::ReplicaPackageTables> result;
        fail_allocation_after(n);
        try {
            result = operation();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "Unreached inventory allocation");
        if (result) {
            need(*result == expected, "Recovered inventory lost facts");
            ++recovered;
        } else
            ++refused;
    }
    need(refused && operation() == expected, "Inventory retry changed facts");
    std::cout << "Replica inventory: " << count << " positions; " << refused << " refusals; " << recovered
              << " identical results" << std::endl;
}
void faults(const fs::path& parent)
{
    using namespace diffzilla::benchmark;
    for (unsigned mode : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u}) {
        const auto shape = mode == 1                  ? "partial"
                           : mode == 2                ? "bss"
                           : mode == 4 || mode == 7   ? "alias-signed"
                           : mode == 5                ? "alias-bss"
                           : mode == 6                ? "alias-partial"
                           : mode == 8 || mode == 9   ? "alias-coalesced"
                           : mode == 10 || mode == 11 ? "alias-root"
                                                      : "plain";
        Fixture f(parent / ("fault-" + std::to_string(mode)),
                  mode == 3 ? ReplicatedPolicy::PerUnit : ReplicatedPolicy::Single, shape);
        const auto digest = load_project_snapshot(f.root).project().digest;
        const auto operation = [&] {
            const auto prepared =
                d::prepare_replicated_object(f.model, f.image, (mode == 7 || mode == 9 || mode == 11) ? "a" : "b");
            return Product{prepared, emit_coff(prepared.prepared().plan)};
        };
        const auto expected = signature(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(count && signature(baseline) == expected, "Missing object allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<Product> result;
            fail_allocation_after(n);
            try {
                result = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const auto triggered = end_allocation_failure();
            need(triggered, "Unreached object allocation");
            if (!result) {
                ++refused;
                continue;
            }
            need(result->first.is_current(f.model, *f.image) && signature(*result) == expected,
                 "Completed recovery changed object bytes, origins or omission facts");
            ++recovered;
        }
        need(refused && signature(operation()) == expected && load_project_snapshot(f.root).project().digest == digest,
             "Object retry changed native metadata or preparation");
        std::cout << "Object mode " << mode << ": " << count << " positions; " << refused << " refusals; " << recovered
                  << " identical results" << std::endl;
    }
}
#endif
void lifecycle_gate(const fs::path& parent)
{
    testing::replicated_fixture::Fixture f;
    save_project_new(f.p, parent / "class");
    detail::RevisionEditor editor(load_project_snapshot(parent / "class"));
    const auto data = d::review_replicated_data(editor.draft(), f.image, "group");
    const auto life = d::review_replicated_lifecycle(editor.draft(), f.image, data);
    d::ReplicatedPolicyRequest request;
    request.policy = ReplicatedPolicy::Single;
    for (const auto* name : {"init", "helper", "dtor", "storage", "slot"})
        request.pairs.push_back({"role-" + std::string(name) + "-a", "role-" + std::string(name) + "-b"});
    const auto reviewed = d::review_replicated_policy(editor.draft(), f.image, data, life, request);
    const auto adoption =
        d::prepare_replicated_policy_adoption(editor.draft(), f.image, reviewed, {true, true, true, true});
    need(d::apply_replicated_policy_adoption(editor, adoption, f.image), "Class review was not installed");
    refuses([&] { d::prepare_replicated_object(editor.draft(), f.image, "right"); });
}
} // namespace
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    if (argc == 7 && std::string_view(argv[1]) == "--prepare-existing") {
        try {
            const auto model = load_project_read_view(fs::absolute(argv[2]));
            const auto image = std::make_shared<const PeImage>(load_pe(fs::absolute(argv[3])));
            const std::string_view mode = argv[5];
            need(mode == "physical" || mode == "unfolded", "Unknown object mode");
            ExportOptions options;
            options.mode = mode == "physical" ? ExportMode::Physical : ExportMode::Unfolded;
            const auto result = d::prepare_replicated_object(model, image, argv[4], options);
            const auto artifact = emit_coff(result.prepared().plan);
            testing::DiffReplicaFixture::write(fs::absolute(argv[6]), artifact.bytes);
            return 0;
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return 1;
        }
    }
    // --work-dir NEW_DIRECTORY: every case writes its evidence there, as before, and the directory is kept.
    if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
        emit_evidence = true;
        const auto root = fs::absolute(argv[2]);
        try {
            need(fs::create_directory(root), "Fixture root must be new");
            basic(root);
            reusable_source(root);
            unchanged_compiler_package(root);
            source_callback_replacement(root);
            package_inventory(root);
            shared_copy_inventory(root);
            shapes(root);
            aliases(root);
            controls(root);
            lifecycle_gate(root);
#ifdef DIFFZILLA_OBJECT_FAILURE_TEST
            faults(root);
            shared_source_faults(root);
            inventory_faults(root);
#endif
            return 0;
        } catch (const std::exception& e) {
            std::cerr << e.what() << "\nEvidence: " << root << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"basic", [] { ::diffzilla::test::TempDir root; basic(root.path()); }},
        {"reusable_source", [] { ::diffzilla::test::TempDir root; reusable_source(root.path()); }},
        {"unchanged_compiler_package", [] { ::diffzilla::test::TempDir root; unchanged_compiler_package(root.path()); }},
        {"source_callback_replacement", [] { ::diffzilla::test::TempDir root; source_callback_replacement(root.path()); }},
        {"package_inventory", [] { ::diffzilla::test::TempDir root; package_inventory(root.path()); }},
        {"shared_copy_inventory", [] { ::diffzilla::test::TempDir root; shared_copy_inventory(root.path()); }},
        {"shapes", [] { ::diffzilla::test::TempDir root; shapes(root.path()); }},
        {"aliases", [] { ::diffzilla::test::TempDir root; aliases(root.path()); }},
        {"controls", [] { ::diffzilla::test::TempDir root; controls(root.path()); }},
        {"lifecycle_gate", [] { ::diffzilla::test::TempDir root; lifecycle_gate(root.path()); }},
#ifdef DIFFZILLA_OBJECT_FAILURE_TEST
        {"faults", [] { ::diffzilla::test::TempDir root; faults(root.path()); }},
        {"shared_source_faults", [] { ::diffzilla::test::TempDir root; shared_source_faults(root.path()); }},
        {"inventory_faults", [] { ::diffzilla::test::TempDir root; inventory_faults(root.path()); }},
#endif
    });
}
