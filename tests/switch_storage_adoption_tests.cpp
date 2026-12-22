// Adoption replays only the relations an edit can affect. Check and export, and
// every refusal an affected relation can raise, stay as they were.
#include "switch_storage_v2.hpp"
#include "operations_execution.hpp"
#include "project_read_access.hpp"
#include "switch_storage_budget.hpp"
#include "synthetic_pe.hpp"
#include "json.hpp"
#include "diffzilla/operations.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include "test_case.hpp"

using namespace diffzilla;
using Json = nlohmann::json;
namespace {

using ::diffzilla::test::require;
template <class F> void refuses(F run, std::string_view part)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        run();
    } catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(part) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("expected a refusal: " + std::string(part));
}

constexpr std::uint32_t text_rva = 0x1000, stride = 0x40, data_rva = 0x1000000, foreign_field = data_rva + 0x10;
constexpr std::uint32_t padding_rva = data_rva + 0x1000, slots = 2;
constexpr std::size_t text_file = 0x200, data_file = 0x10200;
const char* const v2_kind = "function-owned-switch-storage-v2";
const char* const comparison_kind = "function-owned-comparison-storage-v1";

// One switch per owner: a guarded indexed jump over a two-entry pointer table.
const std::vector<unsigned char> switch_code = {
    0x8b, 0x44, 0x24, 0x04,                   // mov eax,[esp+4]
    0x83, 0xf8, slots - 1,                    // cmp eax,slots-1
    0x89, 0xf6,                               // mov esi,esi
    0x77, 0x0d,                               // ja default
    0xff, 0x24, 0x85, 0, 0, 0, 0,             // jmp [eax*4+table]
    0xb8, 0x2a, 0, 0, 0, 0xc3,                // case: mov eax,42; ret
    0x31, 0xc0, 0xc3,                         // default: xor eax,eax; ret
};
constexpr std::uint32_t dispatch_field = 14, case_at = 18, case_operand = 19;

struct Owner {
    std::string function, table, contribution, dispatch, evidence;
    // `entry` is where the switch starts; a long owner runs `sled` NOPs into it first.
    std::uint32_t rva = 0, entry = 0, pointer_at = 0, end = 0;
};
constexpr std::uint32_t owner_stride(std::uint32_t sled) { return stride + (sled + 0xf) / 0x10 * 0x10; }
Owner owner_at(std::size_t index, std::uint32_t sled = 0)
{
    const auto number = std::to_string(index);
    Owner owner{"function" + number, "table" + number, "allocation" + number, "dispatch" + number, "proof" + number};
    owner.rva = text_rva + static_cast<std::uint32_t>(index) * owner_stride(sled);
    owner.entry = owner.rva + sled;
    owner.pointer_at = owner.entry + static_cast<std::uint32_t>(switch_code.size()) + 2;
    owner.end = owner.pointer_at + 4 * slots;
    return owner;
}

struct Fixture {
    PeImage image;
    Project project;
    std::uint32_t sled = 0;
};
// `owners` functions in .text. Each is described natively; none has proof evidence yet.
Fixture fixture(std::size_t owners, std::uint32_t sled = 0, std::uint32_t data_raw = 0x200)
{
    testing::SyntheticPe shape;
    shape.imports = false;
    auto bytes = shape.build();
    const auto text_size = (std::max<std::uint32_t>(0x10000, static_cast<std::uint32_t>(owners) * owner_stride(sled)) + 0x1ff) & ~0x1ffu;
    const std::size_t data_at = text_file + text_size;
    bytes.resize(data_at + data_raw);
    testing::put16(bytes, shape.pe + 6, 2);
    testing::put32(bytes, shape.optional + 56, data_rva + 0x2000000);
    testing::put_section(bytes, 0, ".text", text_rva, text_size, text_file, text_size, 0x60000020);
    testing::put_section(bytes, 1, ".data", data_rva, 0x2000000, static_cast<std::uint32_t>(data_at), data_raw, 0xc0000040);

    Project p;
    p.id = "p";
    p.name = "Synthetic adoption";
    p.schema_version = 3;
    p.required_features = {{"function-owned-switch-storage", 2}, {"function-owned-comparison-storage", 1}};
    p.sections = {{"text", ".text", Rva{text_rva}, std::uint64_t{text_rva} + text_size},
                  {"data", ".data", Rva{data_rva}, std::uint64_t{data_rva} + 0x2000000}};
    p.modules = {{"module", "module", "module.obj", {}}};
    p.contributions.push_back({"foreign-data", "module", "data", Rva{data_rva}, 0x40, SectionKind::Data, 1});
    p.symbols.push_back({"foreign-target", "foreign_target", {}, "foreign-data", Rva{data_rva + 0x20},
                         SymbolBinding::Local, SymbolKind::Data, 4});
    for (std::size_t index = 0; index < owners; ++index) {
        const auto owner = owner_at(index, sled);
        for (std::uint32_t i = 0; i < sled; ++i) bytes[text_file + (owner.rva - text_rva) + i] = std::byte{0x90};
        const auto at = text_file + (owner.entry - text_rva);
        for (std::size_t i = 0; i < switch_code.size(); ++i) bytes[at + i] = std::byte{switch_code[i]};
        const auto pad = at + switch_code.size();
        bytes[pad] = bytes[pad + 1] = std::byte{0x90};
        testing::put32(bytes, at + dispatch_field, 0x400000 + owner.pointer_at);
        for (unsigned slot = 0; slot < slots; ++slot)
            testing::put32(bytes, at + (owner.pointer_at - owner.entry) + 4 * slot, 0x400000 + owner.entry + case_at);
        const auto executable = static_cast<std::uint64_t>(sled) + switch_code.size();
        p.contributions.push_back({owner.contribution, "module", "text", Rva{owner.rva}, owner.end - owner.rva, SectionKind::Code, 1});
        p.symbols.push_back({owner.function, "_switch" + std::to_string(index), {}, owner.contribution, Rva{owner.rva},
                             SymbolBinding::External, SymbolKind::Function, executable});
        p.symbols.push_back({owner.table, "table" + std::to_string(index), {}, owner.contribution, Rva{owner.pointer_at},
                             SymbolBinding::Local, SymbolKind::Data, 4 * slots});
        const auto label = "case" + std::to_string(index);
        p.symbols.push_back({label, label, {}, owner.contribution, Rva{owner.entry + case_at}, SymbolBinding::Local, SymbolKind::Data, {}});
        p.references.push_back({owner.dispatch, owner.contribution, Rva{owner.entry + dispatch_field}, RelocationKind::Dir32,
                                owner.table, 0, Rva{owner.pointer_at}});
        for (unsigned slot = 0; slot < slots; ++slot)
            p.references.push_back({"slot" + std::to_string(index) + "-" + std::to_string(slot), owner.contribution,
                                    Rva{owner.pointer_at + 4 * slot}, RelocationKind::Dir32, label, 0, Rva{owner.entry + case_at}});
    }
    auto image = parse_pe(std::move(bytes));
    p.image = {"image", "synthetic", image.sha256(), image.image_base(), image.image_size()};
    p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic reviewed fixture", sha256("fixture"), "1"}}},
                      {"evidence/storage.csv", {"id", "kind", "entity", "source", "record", "detail"}, {}}};
    return {std::move(image), std::move(p), sled};
}
bool comparison_root(std::size_t index) { return index % 4 == 3; }
Json proposal(const Fixture& f, std::size_t index)
{
    const auto owner = owner_at(index, f.sled);
    const auto executable = std::to_string(f.sled + switch_code.size());
    Json descriptor = {{"version", comparison_root(index) ? 1 : 2}, {"image_sha256", f.image.sha256()},
        {"owner_rva", std::to_string(owner.rva)}, {"owner_size", executable}, {"executable_size", executable},
        {"storage_end", std::to_string(owner.end)},
        {"code", Json::array({{{"rva", std::to_string(owner.rva)}, {"size", executable}}})},
        {"tables", Json::array({{{"symbol", owner.table}, {"rva", std::to_string(owner.pointer_at)}, {"size", std::to_string(4 * slots)},
            {"dispatches", Json::array({owner.dispatch})}, {"selectors", Json::array()}}})},
        {"aliases", Json::array()}, {"dependency_digest", ""}};
    if (comparison_root(index)) {
        descriptor["contract"] = comparison_kind;
        descriptor["uncertainties"] = {{"index_domains", "unproved"}, {"indirect_calls", Json::array()}};
    }
    return descriptor;
}
std::vector<std::string> proof_row(const Fixture& f, std::size_t index)
{
    const auto owner = owner_at(index, f.sled);
    const auto descriptor = proposal(f, index).dump();
    return {owner.evidence, comparison_root(index) ? comparison_kind : v2_kind, owner.function, "source", "1",
            comparison_root(index) ? prepare_function_comparison_storage_v1(f.project, f.image, owner.function, descriptor)
                                   : prepare_function_switch_storage_v2(f.project, f.image, owner.function, descriptor)};
}
auto& proofs(Project& project) { return project.extra_tables[1].rows; }
const auto& proofs(const Project& project) { return project.extra_tables[1].rows; }
detail::SwitchAdoptionReplay replay(const Project& before, const Project& candidate, const PeImage& image)
{
    (void)function_switch_storage(candidate, nullptr);
    return detail::replay_changed_function_storage(before, candidate, image);
}
void flip_digest(std::vector<std::string>& row)
{
    auto descriptor = Json::parse(row[5]);
    auto digest = descriptor["dependency_digest"].get<std::string>();
    digest[0] = digest[0] == '0' ? '1' : '0';
    descriptor["dependency_digest"] = digest;
    row[5] = descriptor.dump();
}

// Records nothing frames: reference sources without file backing, far from any
// owner. They add model size, and so per-root work, without adding proof content.
void pad_model(Project& project, std::size_t references, std::size_t symbols, std::size_t contributions)
{
    project.contributions.push_back({"padding", "module", "data", Rva{padding_rva}, 0x800000, SectionKind::Bss, 1});
    for (std::size_t i = 0; i < symbols; ++i)
        project.symbols.push_back({"padding-symbol" + std::to_string(i), "padding" + std::to_string(i), {}, "padding",
                                   Rva{padding_rva + 0x1000 + static_cast<std::uint32_t>(i)}, SymbolBinding::Local, SymbolKind::Data, 1});
    for (std::size_t i = 0; i < contributions; ++i)
        project.contributions.push_back({"padding" + std::to_string(i), "module", "data",
                                         Rva{padding_rva + 0x800000 + static_cast<std::uint32_t>(i) * 16}, 16, SectionKind::Bss, 1});
    for (std::size_t i = 0; i < references; ++i)
        project.references.push_back({"padding-reference" + std::to_string(i), "padding",
                                      Rva{padding_rva + 0x400000 + static_cast<std::uint32_t>(i) * 4}, RelocationKind::Dir32,
                                      "foreign-target", 0, std::nullopt});
}

// Reseals one row to `project` as it stands: its digest is fresh and says nothing
// about whether the image proves it.
void reseal(const Project& project, std::vector<std::string>& row)
{
    auto descriptor = Json::parse(row[5]);
    descriptor["image_sha256"] = project.image.sha256;
    detail::SwitchProofBudget budget;
    descriptor["dependency_digest"] = detail::switch_dependency_probe(project, row[2], descriptor.dump(), budget, false).digest;
    row[5] = descriptor.dump();
}
// `base`, on a copy of its image with `edit` applied, every digest fresh.
struct Rebound {
    PeImage image;
    Project project;
};
template <class Edit> Rebound rebound(const PeImage& image, const Project& base, Edit edit)
{
    auto bytes = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    edit(bytes);
    Rebound result{parse_pe(std::move(bytes)), base};
    result.project.image.sha256 = result.image.sha256();
    for (auto& row : proofs(result.project)) reseal(result.project, row);
    return result;
}
struct ProvenProject {
    Fixture f;
    std::vector<std::string> next;
};
ProvenProject proven_project(std::size_t proven = 8)
{
    auto clean = fixture(proven + 1);
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < proven + 1; ++i) rows.push_back(proof_row(clean, i));
    for (std::size_t i = 0; i < proven; ++i) proofs(clean.project).push_back(rows[i]);
    return {std::move(clean), rows[proven]};
}

// Reuse must not reach further than the digest proves: these leave every digest
// fresh and every row unchanged, and only an image replay can refuse them.
void changes_outside_the_digest_still_replay()
{
    const auto proven = proven_project();
    const auto owner = owner_at(5);

    // A foreign field whose original bytes decode into an owner it does not target.
    {
        auto aliased = rebound(proven.f.image, proven.f.project, [&](std::vector<std::byte>& bytes) {
            testing::put32(bytes, data_file + (foreign_field - data_rva), 0x400000 + owner.rva + case_at);
        });
        require(function_switch_storage(aliased.project, &aliased.image).size() == 8, "alias bytes alone must not refuse");
        auto candidate = aliased.project;
        candidate.references.push_back({"foreign-field", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32,
                                        "foreign-target", 0, std::nullopt, ReferenceState::Rejected});
        (void)function_switch_storage(candidate, nullptr);
        refuses([&] { (void)function_switch_storage(candidate, &aliased.image); }, "closure differs");
        refuses([&] { validate_switch_storage_adoption(aliased.project, candidate, &aliased.image); }, "closure differs");
    }

    // A framed `anchor:` target frames its spelling, not where the anchor is.
    {
        auto with_operand = proven.f.project;
        with_operand.references.push_back({"operand", owner.contribution, Rva{owner.rva + case_operand}, RelocationKind::Dir32,
                                           "anchor:foreign-data", 0, std::nullopt});
        auto anchored = rebound(proven.f.image, with_operand, [&](std::vector<std::byte>& bytes) {
            testing::put32(bytes, text_file + (owner.rva - text_rva) + case_operand, 0x400000 + data_rva);
        });
        require(function_switch_storage(anchored.project, &anchored.image).size() == 8, "anchored operand must prove");
        auto candidate = anchored.project;
        std::ranges::find(candidate.contributions, "foreign-data", &Contribution::id)->rva = Rva{data_rva + 0x80};
        (void)function_switch_storage(candidate, nullptr);
        refuses([&] { (void)function_switch_storage(candidate, &anchored.image); }, "closure differs");
        refuses([&] { validate_switch_storage_adoption(anchored.project, candidate, &anchored.image); }, "closure differs");
    }

    // Retargeting the same foreign field is a change even though its identity is old.
    {
        auto aliased = rebound(proven.f.image, proven.f.project, [&](std::vector<std::byte>& bytes) {
            testing::put32(bytes, data_file + (foreign_field - data_rva), 0x400000 + owner.rva + case_at);
        });
        auto harmless = aliased.project;
        harmless.references.push_back({"foreign-field", "foreign-data", Rva{foreign_field + 0x100}, RelocationKind::Dir32,
                                       "foreign-target", 0, std::nullopt, ReferenceState::Rejected});
        auto candidate = harmless;
        std::ranges::find(candidate.references, "foreign-field", &ProjectReference::id)->source = Rva{foreign_field};
        refuses([&] { validate_switch_storage_adoption(harmless, candidate, &aliased.image); }, "closure differs");
    }
    const auto aliased_to = [&](std::uint32_t encoded) {
        return rebound(proven.f.image, proven.f.project, [&](std::vector<std::byte>& bytes) {
            testing::put32(bytes, data_file + (foreign_field - data_rva), encoded);
        });
    };
    const ProjectReference foreign{"foreign-field", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32,
                                   "foreign-target", 0, std::nullopt, ReferenceState::Rejected};

    // The first and last address of an envelope are in it; the ones beside it are not.
    for (const auto inside : {owner.rva, owner.end - 1}) {
        const auto aliased = aliased_to(0x400000 + inside);
        auto candidate = aliased.project;
        candidate.references.push_back(foreign);
        refuses([&] { validate_switch_storage_adoption(aliased.project, candidate, &aliased.image); }, "closure differs");
    }
    for (const auto outside : {owner.rva - 1, owner.end}) {
        const auto aliased = aliased_to(0x400000 + outside);
        auto candidate = aliased.project;
        candidate.references.push_back(foreign);
        const auto kept = replay(aliased.project, candidate, aliased.image);
        require(kept.replayed == 0 && kept.reused == 8, "bytes beside an envelope selected its relation");
        require(function_switch_storage(candidate, &aliased.image).size() == 8, "bytes beside an envelope refused");
    }

    // A field's kind decides what its unchanged bytes decode to, and no digest frames it here.
    {
        const auto encoded = static_cast<std::uint32_t>(std::int64_t(owner.rva + case_at) - std::int64_t(foreign_field) - 4);
        const auto aliased = aliased_to(encoded);
        auto base = aliased.project;
        base.references.push_back(foreign);
        require(function_switch_storage(base, &aliased.image).size() == 8, "as DIR32 the bytes must not reach the envelope");
        auto candidate = base;
        std::ranges::find(candidate.references, "foreign-field", &ProjectReference::id)->kind = RelocationKind::Rel32;
        (void)function_switch_storage(candidate, nullptr);
        refuses([&] { validate_switch_storage_adoption(base, candidate, &aliased.image); }, "closure differs");
    }

    // A size that runs off the address space must not hide what else the edit reaches.
    {
        const auto aliased = aliased_to(0x400000 + owner.rva + case_at);
        auto candidate = aliased.project;
        candidate.references.push_back(foreign);
        const std::uint32_t huge_at = data_rva + 0x30;
        candidate.symbols.push_back({"huge", "huge", {}, "foreign-data", Rva{huge_at}, SymbolBinding::Local, SymbolKind::Data,
                                     std::uint64_t{0} - huge_at + 5});
        for (std::uint32_t i = 0; i < 3; ++i)
            candidate.symbols.push_back({"above" + std::to_string(i), "above", {}, "foreign-data", Rva{huge_at + 0x10 + i * 0x10},
                                         SymbolBinding::Local, SymbolKind::Data, 1});
        (void)function_switch_storage(candidate, nullptr);
        refuses([&] { validate_switch_storage_adoption(aliased.project, candidate, &aliased.image); }, "closure differs");
    }
    std::cout << "changes a digest does not frame still replayed\n";
}

// What is selected follows what changed, and how far it reaches.
void selection_follows_the_change()
{
    auto proven = proven_project();
    const auto& image = proven.f.image;
    const auto& before = proven.f.project;
    const auto counts = [&](const Project& candidate, std::size_t replayed, std::size_t reused, std::string_view what) {
        const auto result = replay(before, candidate, image);
        require(result.replayed == replayed && result.reused == reused,
                std::string(what) + ": replayed " + std::to_string(result.replayed) + ", reused " + std::to_string(result.reused));
    };
    counts(before, 0, 8, "nothing changed");
    {
        auto candidate = before;
        proofs(candidate).push_back(proven.next);
        counts(candidate, 1, 8, "one new relation");
    }
    {
        // References elsewhere, none of which reach an envelope.
        auto candidate = before;
        candidate.references.push_back({"elsewhere", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32,
                                        "foreign-target", 0, std::nullopt});
        candidate.symbols.push_back({"elsewhere-symbol", "elsewhere", {}, "foreign-data", Rva{data_rva + 0x30},
                                     SymbolBinding::Local, SymbolKind::Data, 4});
        std::ranges::find(candidate.symbols, "foreign-target", &ProjectSymbol::id)->name = "renamed";
        counts(candidate, 0, 8, "records elsewhere");
    }
    {
        // Refreshing one relation after its own rename replays that relation alone.
        auto candidate = before;
        std::ranges::find(candidate.symbols, owner_at(3).function, &ProjectSymbol::id)->name = "_renamed";
        reseal(candidate, proofs(candidate)[3]);
        counts(candidate, 1, 7, "one refreshed relation");
    }
    {
        // A global fact every proof reads leaves nothing to reuse.
        auto candidate = before;
        candidate.required_features["absolute-references"] = 1;
        counts(candidate, 8, 0, "a proof-wide feature");
    }
    {
        // The schema gates absolute targets in every proof, and no digest frames it.
        auto candidate = before;
        candidate.schema_version = 4;
        counts(candidate, 8, 0, "a schema change");
    }
    {
        // Post-link declarations reach every proof too, but every digest frames them,
        // so unchanged rows cannot pair with a change: these refuse before any reuse.
        auto candidate = before;
        candidate.required_features["post-link-patches"] = 1;
        refuses([&] { (void)function_switch_storage(candidate, nullptr); }, "stale project dependency");
    }
    {
        // Removing a relation replays nothing and leaves the others' freshness checked.
        auto candidate = before;
        proofs(candidate).erase(proofs(candidate).begin() + 2);
        counts(candidate, 0, 7, "a removed relation");
    }

    // The attached-image guards are ahead of any reuse.
    auto candidate = before;
    proofs(candidate).push_back(proven.next);
    refuses([&] { validate_switch_storage_adoption(before, candidate, nullptr); }, "requires an attached verified image");
    auto other = fixture(1);
    refuses([&] { validate_switch_storage_adoption(before, candidate, &other.image); }, "requires the original image identity");
    std::cout << "selection followed each change\n";
}

// Reuse rests on the reviewed row. Whether the image proves it stays the business
// of a new relation's own adoption, of the switch storage model itself and of check --full.
void check_and_export_replay_everything()
{
    const auto proven = proven_project();
    const auto broken = rebound(proven.f.image, proven.f.project, [&](std::vector<std::byte>& bytes) {
        bytes[text_file + (owner_at(2).rva - text_rva) + switch_code.size()] = std::byte{0xcc};
    });
    auto next_row = proven.next;
    auto candidate = broken.project;
    reseal(candidate, next_row);
    proofs(candidate).push_back(next_row);

    const auto kept = replay(broken.project, candidate, broken.image);
    require(kept.replayed == 1 && kept.reused == 8, "adoption did not keep the unchanged relations");
    refuses([&] { (void)function_switch_storage(candidate, &broken.image); }, "exact padding within the limit");
    refuses([&] { (void)function_switch_storage(candidate, &broken.image, "module"); }, "exact padding within the limit");
    // A plain check takes a stored relation whose dependency digest still matches as proven; check --full proves
    // every one again.
    const auto storage_error = [](const std::vector<Diagnostic>& diagnostics) {
        return std::ranges::any_of(diagnostics, [](const Diagnostic& d) { return d.code == "function-owned-switch-storage"; });
    };
    require(!storage_error(check_project(candidate, {}, &broken.image)), "plain check proved an unchanged relation again");
    {
        const FullStorageReproof full;
        require(storage_error(check_project(candidate, {}, &broken.image)), "check --full did not replay an unchanged relation");
    }

    // The same relation is refused the moment it is what the edit adds or changes.
    auto base = broken.project;
    const auto row = proofs(base)[2];
    proofs(base).erase(proofs(base).begin() + 2);
    auto adding = base;
    proofs(adding).push_back(row);
    refuses([&] { validate_switch_storage_adoption(base, adding, &broken.image); }, "exact padding within the limit");
    auto changed = broken.project;
    auto descriptor = Json::parse(proofs(changed)[2][5]);
    descriptor["aliases"] = Json::array();
    proofs(changed)[2][5] = descriptor.dump() + " ";
    refuses([&] { validate_switch_storage_adoption(broken.project, changed, &broken.image); }, "exact padding within the limit");
    std::cout << "check and export replayed the relation adoption kept\n";
}
std::size_t storage_steps(const Project& project, const PeImage* image, std::string_view module = {})
{
    detail::SwitchProofBudget budget;
    detail::ScopedSwitchProofBudget scope(budget);
    (void)detail::function_switch_storage_v2(project, image, module, nullptr);
    return budget.steps;
}
bool storage_refused(const std::vector<Diagnostic>& diagnostics)
{
    return std::ranges::any_of(diagnostics, [](const Diagnostic& d) { return d.code == "function-owned-switch-storage"; });
}

// The defect: every proof paid for the whole model, so relations times model size
// ran into the one budget. One scan per relation of these models is already over it.
void total_relation_count_does_not_limit_proofs(std::size_t references)
{
    constexpr std::size_t owners = 220;
    require(owners * references > 16777216, "the fixture is within the budget even by scanning");
    auto f = fixture(owners + 1);
    // Proof descriptors come from the small model: padding must leave their digests fresh.
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < owners + 1; ++i) rows.push_back(proof_row(f, i));
    pad_model(f.project, references, references / 6, references / 6);
    for (std::size_t i = 0; i < owners; ++i) proofs(f.project).push_back(rows[i]);
    for (std::size_t i = 0; i < references * 3 / 2; ++i)
        proofs(f.project).push_back({"padding-evidence" + std::to_string(i), "analysis", "foreign-target", "source", "1", "unrelated"});
    const Project before = f.project;
    auto candidate = before;
    proofs(candidate).push_back(rows[owners]);

    // Previewing it fits one owner's limit too, on a model no owner could scan.
    auto unproved = proposal(f, owners);
    std::size_t preview_steps = 0;
    {
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        (void)prepare_function_switch_storage_v2(before, f.image, owner_at(owners).function, unproved.dump());
        preview_steps = budget.steps;
    }

    // A read of one owner builds the same indexes as the preview, so it fits the owner's limit too.
    {
        const auto retained = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(before)));
        std::string refused;
        try {
            (void)detail::function_storage_layout(retained, f.image, owner_at(17).function);
        } catch (const detail::SwitchProofLimit& limit) {
            refused = limit.what();
        }
        require(refused.empty(), "a one-owner read on this model scans it again and runs out of budget; update the docs");
    }

    // Adding one relation replays that relation and keeps the rest.
    validate_switch_storage_adoption(before, candidate, &f.image);
    std::size_t replay_steps = 0;
    {
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        const auto replayed = detail::replay_changed_function_storage(before, candidate, f.image);
        require(replayed.replayed == 1 && replayed.reused == owners, "adoption replayed more than the new relation");
        require(budget.steps < 16777216 / 2, "adopting one relation spent most of the budget");
        replay_steps = budget.steps;
    }

    // Everything adoption kept still replays, in one invocation, under the same limits.
    const auto freshness_steps = storage_steps(candidate, nullptr);
    const auto check_steps = storage_steps(candidate, &f.image);
    const auto export_steps = storage_steps(candidate, &f.image, "module");
    require(check_steps < 16777216 / 2 && export_steps < 16777216 / 2, "whole-model replay spent most of the budget");
    require(function_switch_storage(candidate, &f.image).size() == owners + 1, "whole-model replay omitted a relation");
    require(function_switch_storage(candidate, &f.image, "module").size() == owners + 1, "export replay omitted a relation");
    require(!storage_refused(check_project(candidate, {}, &f.image)), "image-backed check refused the project");
    require(!storage_refused(check_project(candidate, "module", &f.image)), "module check refused the project");
    // The retained whole-roster proof behind the diff byte cache is under the same budget.
    validate_structure(candidate);
    const auto retained = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(candidate)));
    std::size_t retained_steps = 0;
    {
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        detail::verify_function_storage_with_bytes(retained, f.image, nullptr, 128u * 1024 * 1024);
        retained_steps = budget.steps;
    }
    require(retained_steps < 16777216 / 2, "the retained whole-roster proof spent most of the budget");

    // Refreshing one relation after a rename compares every relation, also in one invocation.
    std::size_t rename_steps = 0, rename_adoption_steps = 0;
    {
        auto renamed = before;
        std::ranges::find(renamed.symbols, owner_at(17).function, &ProjectSymbol::id)->name = "_renamed";
        auto descriptor = Json::parse(proofs(renamed)[17][5]);
        descriptor["dependency_digest"] = "";
        const std::vector<detail::SwitchReproofRoot> selected{{owner_at(17).function, owner_at(17).evidence, descriptor.dump()}};
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        // As its callers do: it returns only retained-charged updates, so what it staged
        // is released before adoption validates the result on the same ledger.
        const auto reproved = [&] {
            detail::ScopedSwitchProofStaging temporary(budget);
            return detail::reprove_switch_storage_v2(before, renamed, f.image, selected, budget);
        }();
        require(reproved.updates.size() == 1 && reproved.affected_evidence_ids == std::vector<StableId>{owner_at(17).evidence},
                "the rename did not affect exactly its owner");
        require(budget.steps < 16777216 / 2, "refreshing one relation spent most of the budget");
        rename_steps = budget.steps;
        proofs(renamed)[17][5] = reproved.updates[0].detail;
        validate_switch_storage_adoption(before, renamed, &f.image);
        rename_adoption_steps = budget.steps;
    }

    // A stale digest on an unrelated relation still refuses that adoption.
    {
        auto stale = candidate;
        flip_digest(proofs(stale)[17]);
        refuses([&] { validate_switch_storage_adoption(before, stale, &f.image); }, "stale project dependency");
    }
    {
        auto stale = before;
        flip_digest(proofs(stale)[17]);
        auto next = stale;
        proofs(next).push_back(rows[owners]);
        refuses([&] { validate_switch_storage_adoption(stale, next, &f.image); }, "stale project dependency");
    }
    {
        auto stale = candidate;
        auto at = std::ranges::find(stale.symbols, owner_at(17).function, &ProjectSymbol::id);
        at->name = "_renamed_without_refresh";
        refuses([&] { validate_switch_storage_adoption(before, stale, &f.image); }, "stale project dependency");
    }
    // Roster rules still cover the relations that were kept.
    {
        auto bad = candidate;
        proofs(bad).back()[2] = owner_at(17).function;
        refuses([&] { validate_switch_storage_adoption(before, bad, &f.image); }, "duplicate owner");
    }
    std::cout << owners + 1 << " relations over " << references << " references: adoption " << replay_steps
              << " steps, freshness " << freshness_steps << ", check " << check_steps << ", export " << export_steps << ", retained " << retained_steps << ", rename " << rename_steps << " then adopted " << rename_adoption_steps << ", preview " << preview_steps << '\n';
}

// Shared indexes must change what a proof visits and nothing it decides: each single
// defect here is refused with the same words on the small model, which scans, and on
// the padded one, which does not, for both families and through the retained path.
// With several defects the two can report a different one first.
void indexed_proofs_refuse_what_scans_refuse()
{
    constexpr std::size_t owners = 40;
    auto f = fixture(owners);
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < owners; ++i) rows.push_back(proof_row(f, i));
    for (std::size_t i = 0; i < owners; ++i) proofs(f.project).push_back(rows[i]);
    auto padded = f.project;
    pad_model(padded, 5000, 500, 500);
    bool indexed = false;
    {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            indexed = indexed || phase.phase == "reference.candidates.image.complete";
        });
        require(function_switch_storage(padded, &f.image).size() == owners, "padded model does not prove");
    }
    require(indexed, "the padded model scanned");
    {
        indexed = false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            indexed = indexed || phase.phase == "reference.candidates.image.complete";
        });
        require(function_switch_storage(f.project, &f.image).size() == owners, "small model does not prove");
        require(!indexed, "the small model did not scan");
    }
    for (const std::size_t which : {std::size_t{9}, std::size_t{11}}) {
    require(comparison_root(which) == (which == 11), "the parity cases must cover both families");
    const auto owner = owner_at(which);
    // Resealing keeps digests fresh, so what is decided is the rule under test. It runs
    // the relation by scanning, so a rule the relation holds must not refuse there: the
    // pass below has to reach that rule itself, before it reads the row's digest.
    const auto refusal = [&](Project& project, const PeImage& image) -> std::string {
        for (auto& row : proofs(project)) {
            try {
                reseal(project, row);
            } catch (const ValidationError&) {
            }
        }
        try {
            (void)function_switch_storage(project, &image);
        } catch (const ValidationError& error) {
            return error.what();
        }
        return {};
    };
    // The retained whole-roster proof names its owner ahead of the same refusal.
    const auto retained_refusal = [&](const Project& project, const PeImage& image) -> std::string {
        const auto model = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(project)));
        try {
            detail::verify_function_storage_with_bytes(model, image, nullptr, 128u * 1024 * 1024);
        } catch (const ValidationError& error) {
            return error.what();
        }
        return {};
    };
    const auto same = [&](std::string_view what, const auto& edit, const PeImage& image) {
        auto small = f.project, large = padded;
        edit(small);
        edit(large);
        const auto scanned = refusal(small, image), through_index = refusal(large, image);
        require(!scanned.empty(), std::string(what) + ": the scan accepted it");
        require(scanned == through_index, std::string(what) + ": " + scanned + " | " + through_index);
        const auto retained_scan = retained_refusal(small, image), retained_index = retained_refusal(large, image);
        require(retained_scan.ends_with(scanned) && retained_index.ends_with(scanned),
                std::string(what) + ": retained: " + retained_scan + " | " + retained_index + " | " + scanned);
    };
    const auto foreign_symbol = [&](ProjectSymbol symbol) {
        return [symbol](Project& p) { p.symbols.push_back(symbol); };
    };
    same("foreign symbol", foreign_symbol({"overlap", "overlap", {}, "foreign-data", Rva{owner.pointer_at + 1},
                                           SymbolBinding::Local, SymbolKind::Data, 2}), f.image);
    same("function across the envelope", foreign_symbol({"overlap", "overlap", {}, "foreign-data", Rva{owner.rva - 8},
                                                         SymbolBinding::External, SymbolKind::Function, 16}), f.image);
    same("long symbol reaching past a short one", [&](Project& p) {
        // Between owners, so only the long one reaches the next owner's envelope.
        const auto before = owner_at(which - 1);
        p.symbols.push_back({"long", "long", {}, "foreign-data", Rva{before.end + 1}, SymbolBinding::Local, SymbolKind::Data,
                             std::uint64_t{owner.rva + 1 - (before.end + 1)}});
        p.symbols.push_back({"short", "short", {}, "foreign-data", Rva{before.end + 2}, SymbolBinding::Local, SymbolKind::Data, 1});
    }, f.image);
    same("case label off an instruction head", foreign_symbol({"label", "label", {}, owner.contribution, Rva{owner.rva + 1},
                                                               SymbolBinding::Local, SymbolKind::Data, {}}), f.image);
    same("field crossing the owner's start", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{owner.rva - 3}, RelocationKind::Dir32, "foreign-target", 0, std::nullopt});
    }, f.image);
    same("foreign contribution", [&](Project& p) {
        p.contributions.push_back({"overlap", "module", "text", Rva{owner.end - 1}, 4, SectionKind::Data, 1});
    }, f.image);
    same("fold", [&](Project& p) {
        FoldGroup group;
        group.id = "fold";
        group.start = Rva{owner.rva + 4};
        group.size = 8;
        p.fold_groups.push_back(group);
    }, f.image);
    same("reference into storage", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, owner.table, 0, std::nullopt});
    }, f.image);
    same("reference into storage from far away", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, owner.table, 0x100000, std::nullopt});
    }, f.image);
    {
        // Framed by what it targets alone. Both must accept it and agree on its digest.
        const auto far = [&](Project& p) {
            p.references.push_back({"incoming", "foreign-data", Rva{padding_rva + 0x800000}, RelocationKind::Dir32, owner.function,
                                    0x100000, std::nullopt});
        };
        auto small = f.project, large = padded;
        far(small);
        far(large);
        for (auto* project : {&small, &large}) {
            const auto answer = refusal(*project, f.image);
            require(answer.empty(), "a far reference to the owner: " + answer);
            const auto retained_answer = retained_refusal(*project, f.image);
            require(retained_answer.empty(), "a far reference to the owner, retained: " + retained_answer);
        }
    }
    same("reference to an interior address", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, owner.function,
                                static_cast<std::int64_t>(case_at), std::nullopt});
    }, f.image);
    same("reference to the owner's entry that its bytes do not encode", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, owner.function, 0, std::nullopt});
    }, f.image);
    same("anchored reference to the owner's entry that its bytes do not encode", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, "anchor:" + owner.contribution, 0, std::nullopt});
    }, f.image);
    same("observed interior address", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, "foreign-target", 0,
                                Rva{owner.rva + case_at}});
    }, f.image);
    same("reference without backing into the code", [&](Project& p) {
        p.references.push_back({"incoming", "foreign-data", Rva{padding_rva + 0x800000}, RelocationKind::Dir32, owner.function,
                                static_cast<std::int64_t>(case_at), std::nullopt});
    }, f.image);
    same("field crossing a table", [&](Project& p) {
        p.references.push_back({"incoming", owner.contribution, Rva{owner.pointer_at + 2}, RelocationKind::Dir32, "foreign-target", 0, std::nullopt});
    }, f.image);
    same("accepted operand no instruction has", [&](Project& p) {
        p.references.push_back({"incoming", owner.contribution, Rva{owner.rva + 1}, RelocationKind::Dir32, "foreign-target", 0, std::nullopt});
    }, f.image);
    same("absolute target with storage", [&](Project& p) {
        p.required_features["absolute-references"] = 1;
        auto& target = *std::ranges::find(p.symbols, "foreign-target", &ProjectSymbol::id);
        target.absolute_value = 0x1000;
        p.references.push_back({"elsewhere", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, "foreign-target", 0, std::nullopt});
    }, f.image);
    for (const auto address : {owner.rva, owner.rva + case_at, owner.end - 1}) {
        auto aliased_bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
        testing::put32(aliased_bytes, data_file + (foreign_field - data_rva), 0x400000 + address);
        const auto aliased = parse_pe(std::move(aliased_bytes));
        same("field whose bytes reach the envelope", [&](Project& p) {
            p.image.sha256 = aliased.sha256();
            p.references.push_back({"incoming", "foreign-data", Rva{foreign_field}, RelocationKind::Dir32, "foreign-target", 0, std::nullopt});
        }, aliased);
    }
    }
    std::cout << "shared indexes refused what scans refuse\n";
}

// A popular owner: every reference to its entry reaches its proof, and on a large model
// its passes must not spend what a scan would not have. Past what a scan can do at all,
// the indexed route is the only one, so both have to hold at their own sizes.
struct PopularOwner {
    PeImage image;
    Project project;
    std::size_t last = 0;
};
PopularOwner popular_owner(std::size_t incoming, std::size_t references, bool defect = false, bool anchored = false)
{
    constexpr std::size_t proven = 8, hot = proven - 1;
    auto f = fixture(proven, 0, 0x20000);
    for (std::size_t i = 0; i < proven; ++i) proofs(f.project).push_back(proof_row(f, i));
    auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    const auto owner = owner_at(hot);
    const auto data_at = bytes.size() - 0x20000;
    for (std::size_t i = 0; i < incoming; ++i) {
        const auto field = static_cast<std::uint32_t>(0x100 + i * 4);
        // One of them, if asked, has bytes that disagree with what it targets.
        testing::put32(bytes, data_at + field, 0x400000 + owner.rva + (defect && i == incoming - 7 ? case_at : 0));
        f.project.references.push_back({"incoming" + std::to_string(i), "foreign-data", Rva{data_rva + field}, RelocationKind::Dir32,
                                        anchored ? "anchor:" + owner.contribution : owner.function, 0, std::nullopt});
    }
    auto image = parse_pe(std::move(bytes));
    f.project.image.sha256 = image.sha256();
    // Sealed here because padding is framed by nothing, and a scan could not seal it at size.
    for (auto& row : proofs(f.project)) reseal(f.project, row);
    pad_model(f.project, references - incoming, references / 6, references / 6);
    for (std::size_t i = 0; i < references * 3 / 2; ++i)
        proofs(f.project).push_back({"padding-evidence" + std::to_string(i), "analysis", "foreign-target", "source", "1", "unrelated"});
    return {std::move(image), std::move(f.project), hot};
}
void popular_owners_stay_within_their_limit()
{
    // A scan fits the first three, and the indexed route would refuse the last of them.
    // No scan fits the others: three passes over the model exceed what an owner may spend.
    const struct { std::size_t incoming, references; } sizes[] = {
        {3000, 40000}, {16384, 40000}, {30000, 40000},
        {3000, 130000}, {16384, 130000}, {3000, 172000}, {16384, 172000}};
    for (const auto& size : sizes) {
        const auto model = popular_owner(size.incoming, size.references);
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        // The popular relation is proved last, so what is left in owner_steps is its own.
        require(detail::function_switch_storage_v2(model.project, &model.image, {}, nullptr).size() == 8, "popular owner lost a relation");
        std::cout << size.incoming << " references to one owner in a model of " << size.references << ": check "
                  << budget.steps << " steps, that owner " << budget.owner_steps << std::endl;
    }
    // References through a contribution anchor reach the owner by address, so how many
    // there are is known only by collecting them. A scan fits the middle three, and the
    // fourth fits only if the owner does not also pay for the collection given up on it.
    const struct { std::size_t incoming, references; } anchored_sizes[] = {
        {3000, 40000}, {16384, 40000}, {30000, 40000}, {20000, 70000}, {16384, 172000}};
    for (const auto& size : anchored_sizes) {
        const auto model = popular_owner(size.incoming, size.references, false, true);
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        require(detail::function_switch_storage_v2(model.project, &model.image, {}, nullptr).size() == 8, "anchored popular owner lost a relation");
        std::cout << size.incoming << " anchored references to one owner in a model of " << size.references << ": check "
                  << budget.steps << " steps, that owner " << budget.owner_steps << std::endl;
    }
    // Both routes still refuse the one reference that disagrees with its bytes.
    for (const auto& size : {sizes[1], sizes[6]}) {
        const auto model = popular_owner(size.incoming, size.references, true);
        refuses([&] { (void)function_switch_storage(model.project, &model.image); }, "closure differs");
    }
    {
        const auto model = popular_owner(30000, 40000, true, true);
        refuses([&] { (void)function_switch_storage(model.project, &model.image); }, "closure differs");
    }
    // Adoption beside a popular owner, and of that owner's own relation.
    const auto model = popular_owner(16384, 172000);
    auto without = model.project;
    proofs(without).erase(proofs(without).begin() + static_cast<std::ptrdiff_t>(model.last));
    auto candidate = model.project;
    validate_switch_storage_adoption(without, candidate, &model.image);
    const auto adopted = replay(without, candidate, model.image);
    require(adopted.replayed == 1 && adopted.reused == 7, "adoption of a popular owner replayed more than its relation");
}

// What one edit spends through the operation path. A new ledger starts each time steps
// fall, so `ledgers` holds the refresh and then the passes validation makes.
struct OperationSpend {
    std::vector<std::size_t> ledgers;
    std::size_t digest_checks = 0, heaviest_owner = 0;
};
OperationSpend run_operation(const Project& before, Project& candidate, const std::vector<Operation>& operations, const PeImage& image)
{
    OperationSpend spend;
    std::size_t previous = 0;
    detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
        if (spend.ledgers.empty() || phase.steps < previous) spend.ledgers.push_back(0);
        spend.ledgers.back() = previous = phase.steps;
        if (phase.phase == "dependency.digests.root.complete") {
            ++spend.digest_checks;
            spend.heaviest_owner = std::max(spend.heaviest_owner, phase.owner_steps);
        }
    });
    (void)detail::execute_typed_candidate(before, candidate, operations, &image, nullptr, detail::typed_native_dependencies(operations));
    return spend;
}
std::vector<Operation> rename_of(std::string_view symbol)
{
    SymbolPatch patch;
    patch.name = "_renamed";
    return {SymbolOperation{StableId(symbol), EditMode::Update, patch}};
}
// A rename through the operation that performs it, at sizes where one owner cannot
// afford to scan the model. Its own relation is refreshed and no other row moves.
void renames_refresh_at_size(std::size_t references)
{
    constexpr std::size_t owners = 220;
    auto f = fixture(owners + 1);
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < owners; ++i) rows.push_back(proof_row(f, i));
    pad_model(f.project, references, references / 6, references / 6);
    for (std::size_t i = 0; i < owners; ++i) proofs(f.project).push_back(rows[i]);
    for (std::size_t i = 0; i < references * 3 / 2; ++i)
        proofs(f.project).push_back({"padding-evidence" + std::to_string(i), "analysis", "foreign-target", "source", "1", "unrelated"});
    const Project before = f.project;
    const auto renamed_owner = owner_at(17).function;

    auto candidate = before;
    const auto spend = run_operation(before, candidate, rename_of(renamed_owner), f.image);
    require(spend.ledgers.size() == 3, "the refresh did not stay on one ledger");
    require(std::ranges::find(candidate.symbols, renamed_owner, &ProjectSymbol::id)->name == "_renamed", "the rename did not apply");
    for (std::size_t i = 0; i < proofs(candidate).size(); ++i)
        require((proofs(candidate)[i] == proofs(f.project)[i]) == (i != 17), "the rename refreshed the wrong relations");
    require(Json::parse(proofs(candidate)[17][5])["dependency_digest"] != Json::parse(proofs(f.project)[17][5])["dependency_digest"], "the digest was not refreshed");
    std::cout << "rename at " << references << " references: refresh " << spend.ledgers.front() << " steps, heaviest owner in its digest checks "
              << spend.heaviest_owner << ", validation";
    for (std::size_t i = 1; i < spend.ledgers.size(); ++i) std::cout << ' ' << spend.ledgers[i];
    std::cout << std::endl;

    // A rename does not excuse anything else that moved beside it.
    auto beside = before;
    std::ranges::find(beside.symbols, owner_at(17).table, &ProjectSymbol::id)->provenance = "changed beside the rename";
    refuses([&] { (void)run_operation(before, beside, rename_of(renamed_owner), f.image); }, "stale project dependency digest");

    // A rename no digest frames changes no relation.
    auto unframed = before;
    (void)run_operation(before, unframed, rename_of("padding-symbol0"), f.image);
    require(proofs(unframed) == proofs(before), "a rename no digest frames changed a relation");

    // Without a rename there is nothing to refresh, so nothing is spent on looking.
    auto unrelated = before;
    SymbolPatch note;
    note.provenance = "noted";
    const auto kept = run_operation(before, unrelated, {SymbolOperation{"padding-symbol0", EditMode::Update, note}}, f.image);
    require(kept.digest_checks == 0, "an edit without a rename ran the rename's digest checks");
    require(proofs(unrelated) == proofs(before), "an edit without a rename changed a relation");
}
// Owners of which `callers` have a case body that refers to one function with no recorded size. That function's
// record is in their digests, though no part of it is in an owner's envelope. The fourth of four owners has
// comparison storage.
constexpr std::uint32_t callee_rva = text_rva + 0x8000;
Fixture fixture_with_callee(std::size_t owners = 4, const std::vector<std::size_t>& callers = {3},
                            std::uint32_t at = callee_rva, std::uint32_t sled = 0)
{
    auto f = fixture(owners, sled);
    auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[text_file + (at - text_rva)] = std::byte{0xc3};
    f.project.contributions.push_back({"callee-code", "module", "text", Rva{at}, 0x10, SectionKind::Code, 1});
    f.project.symbols.push_back({"callee", "_callee", {}, "callee-code", Rva{at}, SymbolBinding::External, SymbolKind::Function, {}});
    for (const auto caller : callers) {
        const auto owner = owner_at(caller, sled);
        testing::put32(bytes, text_file + (owner.entry + case_operand - text_rva), 0x400000 + at);
        f.project.references.push_back({"callee-field" + std::to_string(caller), owner.contribution, Rva{owner.entry + case_operand},
                                        RelocationKind::Dir32, "callee", 0, Rva{at}});
    }
    f.image = parse_pe(std::move(bytes));
    f.project.image.sha256 = f.image.sha256();
    return f;
}
void prove_owners(Fixture& f, std::size_t owners)
{
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < owners; ++i) rows.push_back(proof_row(f, i));
    for (auto& row : rows) proofs(f.project).push_back(std::move(row));
}
Operation size_of(std::string_view symbol, std::optional<std::uint64_t> size)
{
    SymbolPatch patch;
    if (size) patch.size = *size;
    else patch.size = ClearField{};
    return SymbolOperation{StableId(symbol), EditMode::Update, patch};
}
// The indexes of the proofs that differ. Each may differ in its digest alone.
std::vector<std::size_t> renewed_proofs(const Project& before, const Project& after)
{
    require(proofs(before).size() == proofs(after).size(), "an edit added or removed a proof");
    std::vector<std::size_t> result;
    for (std::size_t i = 0; i < proofs(before).size(); ++i) {
        auto old = proofs(before)[i], now = proofs(after)[i];
        if (old == now) continue;
        auto old_detail = Json::parse(old[5]), now_detail = Json::parse(now[5]);
        require(old_detail["dependency_digest"] != now_detail["dependency_digest"], "a proof changed without a new digest");
        old_detail["dependency_digest"] = now_detail["dependency_digest"] = "";
        old[5] = now[5] = "";
        require(old == now && old_detail == now_detail, "renewing a proof changed more than its digest");
        result.push_back(i);
    }
    return result;
}
using Renewed = std::vector<std::size_t>;
void a_size_an_owner_refers_to_renews_its_proof()
{
    auto f = fixture_with_callee(4, {1, 3});
    prove_owners(f, 4);
    auto project = f.project;
    for (const std::optional<std::uint64_t> size : {std::optional<std::uint64_t>{8}, std::optional<std::uint64_t>{12}, std::optional<std::uint64_t>{}}) {
        const Project before = project;
        (void)run_operation(before, project, {size_of("callee", size)}, f.image);
        require(std::ranges::find(project.symbols, "callee", &ProjectSymbol::id)->size == size, "the size was not applied");
        require(renewed_proofs(before, project) == Renewed{1, 3}, "a size renewed the wrong proofs");
        require(function_switch_storage(project, &f.image).size() == 4, "a renewed proof does not verify");
    }
    require(proofs(project) == proofs(f.project), "clearing the size did not restore the first digests");
}
void one_edit_renews_every_affected_proof()
{
    constexpr std::size_t owners = 64;
    std::vector<std::size_t> callers;
    for (std::size_t i = 0; i + 1 < owners; ++i) callers.push_back(i);
    auto f = fixture_with_callee(owners, callers);
    prove_owners(f, owners);
    pad_model(f.project, 130000, 20000, 20000);
    const Project before = f.project;
    // Sizes of many symbols, of which one reaches proofs, beside a rename and a change of kind.
    std::vector<Operation> operations{size_of("callee", 8), size_of("foreign-target", 8)};
    for (std::size_t i = 0; i < 200; ++i) operations.push_back(size_of("padding-symbol" + std::to_string(i * 7), 3));
    operations.push_back(rename_of("table5").front());
    SymbolPatch kind;
    kind.kind = SymbolKind::Function;
    operations.push_back(SymbolOperation{"padding-symbol1", EditMode::Update, kind});
    auto candidate = before;
    const auto spend = run_operation(before, candidate, operations, f.image);
    require(renewed_proofs(before, candidate) == callers, "a batch renewed the wrong proofs");
    require(function_switch_storage(candidate, &f.image).size() == owners, "a batch left a proof that does not verify");
    require(spend.digest_checks == owners + callers.size(), "a batch checked digests more than twice");
    std::cout << "batch with " << callers.size() << " affected owners: refresh " << spend.ledgers.front() << " steps, heaviest owner "
              << spend.heaviest_owner << std::endl;
}
void a_size_no_proof_uses_checks_no_digest()
{
    auto f = fixture_with_callee();
    prove_owners(f, 4);
    pad_model(f.project, 1000, 100, 100);
    const Project before = f.project;
    auto candidate = before;
    const auto spend = run_operation(before, candidate, {size_of("padding-symbol3", 2), size_of("foreign-target", 8)}, f.image);
    require(spend.digest_checks == 0, "sizes that reach no proof ran the digest checks");
    require(proofs(candidate) == proofs(before), "sizes that reach no proof changed one");
    require(!detail::storage_proofs_may_change(before, candidate, nullptr), "sizes that reach no proof seem to reach one");
    require(!detail::storage_proofs_may_change(before, before, nullptr), "no change seems to reach a proof");
}
void sizes_in_an_owners_storage_are_refused()
{
    // Owner 3 refers to a function 16 bytes before owner 1. It has no allocation, which would limit its size.
    auto f = fixture_with_callee(4, {3}, owner_at(1).rva - 0x10);
    std::erase_if(f.project.contributions, [](const auto& contribution) { return contribution.id == "callee-code"; });
    f.project.symbols.back().contribution_id.clear();
    prove_owners(f, 4);
    const Project before = f.project;
    const auto refused = [&](const std::vector<Operation>& operations, std::string_view part) {
        for (const PeImage* image : {static_cast<const PeImage*>(&f.image), static_cast<const PeImage*>(nullptr)}) {
            auto candidate = before;
            try {
                (void)detail::execute_typed_candidate(before, candidate, operations, image, nullptr, true);
            } catch (const ValidationError& error) {
                const std::string_view what = error.what();
                require(what.find(part) != what.npos, what);
                require(what.find("With the original image") == what.npos && what.find("with the original image attached") == what.npos,
                        "the image was suggested for an edit it cannot help");
                continue;
            }
            throw std::runtime_error("an edit of an owner's storage was accepted: " + std::string(part));
        }
    };
    auto candidate = before;
    (void)run_operation(before, candidate, {size_of("callee", 0x10)}, f.image);
    require(renewed_proofs(before, candidate) == Renewed{3}, "a size up to an owner's start did not renew the proof");
    refused({size_of("callee", 0x11)}, "overlaps owner envelope");
    refused({size_of("function1", switch_code.size() - 1)}, "geometry");
    refused({size_of("table1", 4)}, "function-owned-switch-storage-v2");
    refused({size_of("case1", 1)}, "overlaps owner envelope");
    // A size that could be renewed does not carry another one through.
    refused({size_of("callee", 8), size_of("case1", 1)}, "overlaps owner envelope");
    // Nor does it carry another change that the digest covers.
    SymbolPatch note;
    note.provenance = "changed beside the size";
    refused({size_of("callee", 8), SymbolOperation{"callee", EditMode::Update, note}}, "stale project dependency digest");
    RelocationPatch reference;
    reference.provenance = "changed beside the size";
    refused({size_of("callee", 8), RelocationOperation{"callee-field3", EditMode::Update, reference}}, "stale project dependency digest");
}
void without_the_image_a_size_says_what_would_renew_the_proof()
{
    auto f = fixture_with_callee();
    prove_owners(f, 4);
    const Project before = f.project;
    for (const auto& operations : {std::vector<Operation>{size_of("callee", 8)}, rename_of("function3")}) {
        auto candidate = before;
        try {
            (void)detail::execute_typed_candidate(before, candidate, operations, nullptr, nullptr, true);
        } catch (const ValidationError& error) {
            const std::string_view what = error.what();
            require(what.find("stale project dependency digest: evidence proof3") != what.npos, what);
            require(what.find("with the original image attached this edit can also prove the owner again") != what.npos, what);
            continue;
        }
        throw std::runtime_error("an edit renewed a proof without the image");
    }
}
// The digests fit the budget. Proving every owner's code again does not.
void a_size_out_of_budget_says_so()
{
    constexpr std::size_t owners = 220;
    constexpr std::uint32_t sled = 8000;
    std::vector<std::size_t> callers;
    for (std::size_t i = 0; i < owners; ++i) callers.push_back(i);
    auto f = fixture_with_callee(owners, callers, text_rva + owners * owner_stride(sled) - 0x10, sled);
    prove_owners(f, owners);
    auto candidate = f.project;
    try {
        (void)run_operation(f.project, candidate, {size_of("callee", 8)}, f.image);
    } catch (const ExportLimitError& limit) {
        const std::string_view what = limit.what();
        require(what.find("cannot refresh its storage verification records, because proving 220 owners again") != what.npos, what);
        require(what.find("takes too much work") != what.npos, what);
        require(what.find("stale project dependency digest") == what.npos, what);
        require(proofs(candidate) == proofs(f.project), "an edit out of budget changed a proof");
        return;
    }
    throw std::runtime_error("proving every owner again stayed within the budget");
}
// Rechecks the last owner for a size of the function it refers to, as the service does, then applies the size and
// the new digest as one edit. Returns the most steps any owner was charged.
std::size_t renew_with_size_edit(std::size_t references)
{
    auto f = fixture_with_callee();
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < 4; ++i) rows.push_back(proof_row(f, i));
    for (const auto& row : rows) proofs(f.project).push_back(row);
    pad_model(f.project, references, references / 6, references / 6);
    for (std::size_t i = 0; i < references * 3 / 2; ++i)
        proofs(f.project).push_back({"padding-evidence" + std::to_string(i), "analysis", "foreign-target", "source", "1", "unrelated"});
    const Project before = f.project;
    SymbolPatch patch;
    patch.size = std::uint64_t{0x10};
    const Operation size = SymbolOperation{"callee", EditMode::Update, patch};

    // A size that skips the refresh is refused, and the refusal says which record it makes stale.
    auto alone = before;
    std::ranges::find(alone.symbols, "callee", &ProjectSymbol::id)->size = 0x10;
    refuses([&] { validate_switch_storage_adoption(before, alone, &f.image); },
            "function-owned-comparison-storage-v1: stale project dependency digest: evidence proof3, owner _switch3 at RVA 0x10c0.");

    std::size_t heaviest = 0;
    std::string renewed;
    {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) { heaviest = std::max(heaviest, phase.owner_steps); });
        {
            detail::SwitchProofBudget budget;
            detail::ScopedSwitchProofBudget scope(budget);
            detail::enable_switch_proof_reuse(budget, f.image);
            require(detail::function_switch_storage_v2(before, nullptr, {}, nullptr).size() == 4, "the structural pass lost a relation");
        }
        detail::SwitchProofBudget budget;
        detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget, f.image);
        require(detail::function_switch_storage_v2(before, &f.image, {}, nullptr).size() == 4, "the image pass lost a relation");
        auto edited = before;
        std::ranges::find(edited.symbols, "callee", &ProjectSymbol::id)->size = 0x10;
        const std::vector<detail::SwitchReproofRoot> roots{{"function3", "proof3", proposal(f, 3).dump()}};
        const auto result = detail::reprove_switch_storage_v2(before, edited, f.image, roots, budget);
        require(budget.reuse_before == 4, "the recheck did not reuse the proof of the state before the edit");
        require(result.updates.size() == 1 && result.affected_evidence_ids == std::vector<StableId>{"proof3"}, "the recheck renewed the wrong relations");
        renewed = result.updates[0].detail;
    }
    auto candidate = before;
    (void)run_operation(before, candidate, {size, MetadataOperation{MetadataKind::Evidence, "proof3", EditMode::Update, {{"detail", renewed}}}}, f.image);
    require(std::ranges::find(candidate.symbols, "callee", &ProjectSymbol::id)->size == std::uint64_t{0x10}, "the size was not set");
    auto expected = proofs(before);
    require(expected[3][5] != renewed, "the digest was not renewed");
    expected[3][5] = renewed;
    require(proofs(candidate) == expected, "the edit changed another relation");
    require(function_switch_storage(candidate, &f.image).size() == 4, "the renewed relation does not prove");
    return heaviest;
}
void a_recheck_costs_an_owner_only_its_own_records()
{
    // Both are too large for one owner to scan. The second has twice the unrelated records of the first.
    const auto smaller = renew_with_size_edit(130000), larger = renew_with_size_edit(260000);
    std::cout << "recheck with an edit: heaviest owner " << smaller << " steps, and " << larger << " with twice the unrelated records\n";
    require(larger <= smaller + smaller / 4 && larger < 32768, "an owner's recheck pays for unrelated records");
}
// An owner too popular for its limit: the check cannot finish, and that is what the
// refusal says, even though a stale digest on an earlier relation comes first.
void a_rename_out_of_budget_says_so()
{
    auto model = popular_owner(32000, 130000);
    auto candidate = model.project;
    try {
        (void)run_operation(model.project, candidate, rename_of(owner_at(0).function), model.image);
    } catch (const ExportLimitError& limit) {
        const std::string_view what = limit.what();
        require(what.find("step limit exhausted") != what.npos, what);
        require(what.find("refresh its storage verification records") != what.npos, what);
        require(what.find("stale project dependency digest") == what.npos, what);
        return;
    }
    throw std::runtime_error("an owner over its limit did not refuse the rename");
}

// What remains is the code a proof must walk, which no index removes. A project whose
// relations need more of that in total than one invocation admits is still refused
// when every relation is proved again (check --full), and adoption does not look ahead to prevent it.
// Reaching this takes about this much code in every relation, up to the owner limit.
void proof_work_on_the_code_itself_still_bounds_check_and_export()
{
    constexpr std::size_t owners = 220;
    constexpr std::uint32_t sled = 8000;
    auto f = fixture(owners + 1, sled);
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < owners + 1; ++i) rows.push_back(proof_row(f, i));
    for (std::size_t i = 0; i < owners; ++i) proofs(f.project).push_back(rows[i]);
    const Project before = f.project;
    auto candidate = before;
    proofs(candidate).push_back(rows[owners]);

    // One relation's cost, on its own.
    auto single = f.project;
    proofs(single).clear();
    proofs(single).push_back(rows[0]);
    const auto one_relation = storage_steps(single, &f.image);

    // Adoption is unaffected, and what it spends does not include the kept relations' code.
    validate_switch_storage_adoption(before, candidate, &f.image);
    const auto kept = replay(before, candidate, f.image);
    require(kept.replayed == 1 && kept.reused == owners, "adoption replayed more than the new relation");
    auto stale = candidate;
    flip_digest(proofs(stale)[17]);
    refuses([&] { validate_switch_storage_adoption(before, stale, &f.image); }, "stale project dependency");

    // The full replay refuses outright. It never reports a partial success.
    const auto over_budget = [](auto run) {
        try {
            run();
        } catch (const detail::SwitchProofLimit& limit) {
            return std::string_view(limit.what()).find("aggregate") != std::string_view::npos;
        }
        return false;
    };
    require(over_budget([&] { (void)function_switch_storage(candidate, &f.image); }), "whole-model replay did not refuse");
    require(over_budget([&] { (void)function_switch_storage(candidate, &f.image, "module"); }), "export replay did not refuse");
    // A plain check reuses the stored relations and does none of that work; check --full does all of it.
    require(!over_budget([&] { (void)check_project(candidate, {}, &f.image); }), "plain check proved the stored relations again");
    {
        const FullStorageReproof full;
        require(over_budget([&] { (void)check_project(candidate, {}, &f.image); }), "check --full did not refuse");
    }
    std::cout << "code-heavy relations cost " << one_relation << " steps each; " << owners + 1
              << " of them exceed the aggregate limit and check and export refuse\n";
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"selection_follows_the_change", selection_follows_the_change},
        {"changes_outside_the_digest_still_replay", changes_outside_the_digest_still_replay},
        {"check_and_export_replay_everything", check_and_export_replay_everything},
        {"indexed_proofs_refuse_what_scans_refuse", indexed_proofs_refuse_what_scans_refuse},
        {"popular_owners_stay_within_their_limit", popular_owners_stay_within_their_limit},
        {"proof_work_on_the_code_itself_still_bounds_check_and_export", proof_work_on_the_code_itself_still_bounds_check_and_export},
        {"total_relation_count_does_not_limit_proofs", [] { total_relation_count_does_not_limit_proofs(130000); }},
        {"total_relation_count_does_not_limit_proofs_2", [] { total_relation_count_does_not_limit_proofs(172000); }},
        {"a_rename_out_of_budget_says_so", a_rename_out_of_budget_says_so},
        {"a_recheck_costs_an_owner_only_its_own_records", a_recheck_costs_an_owner_only_its_own_records},
        {"a_size_an_owner_refers_to_renews_its_proof", a_size_an_owner_refers_to_renews_its_proof},
        {"one_edit_renews_every_affected_proof", one_edit_renews_every_affected_proof},
        {"a_size_no_proof_uses_checks_no_digest", a_size_no_proof_uses_checks_no_digest},
        {"sizes_in_an_owners_storage_are_refused", sizes_in_an_owners_storage_are_refused},
        {"without_the_image_a_size_says_what_would_renew_the_proof", without_the_image_a_size_says_what_would_renew_the_proof},
        {"a_size_out_of_budget_says_so", a_size_out_of_budget_says_so},
        {"renames_refresh_at_size", [] { for (const std::size_t references : {40000u, 130000u, 172000u}) renames_refresh_at_size(references); }},
    });
}
