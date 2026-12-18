#include "diffzilla/metadata.hpp"
#include "../src/diff_replicated_review.hpp"
#include "../src/compiler_proof_bytes.hpp"
#include "../src/export_bytes.hpp"
#include "../src/project_read_access.hpp"
#include "../src/replicated_image_index.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "json.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
#ifdef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
#if defined(DIFFZILLA_REPLICATED_DATA_FAILURE_TEST) && defined(_MSC_VER) && _ITERATOR_DEBUG_LEVEL != 0
int main()
{
    std::cerr << "Global allocation fault injection requires MSVC checked iterators disabled. "
                 "Use Release for this sweep.\n";
    return 77;
}
#else
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F call, std::string_view why = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        call();
    } catch (const ValidationError& e) {
        need(why.empty() || std::string_view(e.what()).find(why) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(why));
}
ProjectReadView view(Project p)
{
    validate_structure(p);
    return ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
}
struct Fixture {
    std::vector<std::byte> bytes;
    std::shared_ptr<PeImage> image;
    Project p;
    Fixture()
    {
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        const std::array<unsigned char, 8> value{0x41, 0, 0x42, 0, 0xff, 0x7f, 0, 1};
        for (unsigned n = 0; n < 8; ++n)
            bytes[0x400 + n] = bytes[0x420 + n] = std::byte{value[n]};
        bytes[0x200] = std::byte{0xa1};
        testing::put32(bytes, 0x201, 0x402001);
        bytes[0x205] = std::byte{0xc3};
        image = std::make_shared<PeImage>(parse_pe(bytes));
        p = create_project(*image, "Replicated data", "original.exe");
        const auto section = [&](unsigned rva) {
            const auto at = std::ranges::find_if(p.sections, [&](const auto& s) { return s.start.value == rva; });
            need(at != p.sections.end(), "Missing synthetic section");
            return at->id;
        };
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        p.modules = {{"left", "Left", "left.obj", "modules/left.toml"},
                     {"right", "Right", "right.obj", "modules/right.toml"}};
        p.contributions = {{"code", "left", section(0x1000), Rva{0x1000}, 6, SectionKind::Code, 1},
                           {"data-a", "left", section(0x2000), Rva{0x2000}, 8, SectionKind::ReadOnlyData, 4},
                           {"data-b", "right", section(0x2000), Rva{0x2020}, 16, SectionKind::ReadOnlyData, 4}};
        p.symbols = {{"entry", "_Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
                     {"a", "_value$S184", {}, "data-a", Rva{0x2000}, SymbolBinding::Local, SymbolKind::Data, 8},
                     {"b", "_value", {}, "data-b", Rva{0x2020}, SymbolBinding::Local, SymbolKind::Data, 8}};
        p.references = {{"incoming", "code", Rva{0x1001}, RelocationKind::Dir32, "a", 1, Rva{0x2001}}};
        p.extra_tables = {
            {"sources.csv",
             metadata_schema(MetadataKind::Source).header,
             {{"source", "Synthetic source relationship", sha256("Synthetic source relationship"), "1"}}},
            {"evidence/replicated.csv",
             metadata_schema(MetadataKind::Evidence).header,
             {{"group", "replicated-definition-v1", "a", "source", "1",
               R"({"version":1,"linkage":"?Shared@@3NB","home":"copy-a","policy":"single","verification_digest":""})"},
              {"copy-a", "replicated-copy-v1", "a", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"left"})"},
              {"copy-b", "replicated-copy-v1", "b", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"right"})"}}}};
    }
    void refresh()
    {
        image = std::make_shared<PeImage>(parse_pe(bytes));
        p.image.sha256 = image->sha256();
        p.image.image_base = image->image_base();
        p.image.image_size = image->image_size();
    }
    d::ReplicatedDataReview review(d::ReplicatedDataReviewLimits limits = {},
                                   const NativeTaskControl* control = nullptr)
    {
        return d::review_replicated_data(view(p), image, "group", limits, control);
    }
    void self_fields()
    {
        testing::put32(bytes, 0x400, 0x402004);
        testing::put32(bytes, 0x420, 0x402024);
        p.references.push_back({"self-a", "data-a", Rva{0x2000}, RelocationKind::Dir32, "a", 4, Rva{0x2004}});
        p.references.push_back({"self-b", "data-b", Rva{0x2020}, RelocationKind::Dir32, "b", 4, Rva{0x2024}});
        refresh();
    }
    void bss(bool large = false)
    {
        const auto size = large ? 0x100000u : 8u, right = large ? 0x103000u : 0x3020u;
        testing::put_section(bytes, 2, ".bss", 0x3000, large ? 0x200000 : 0x200, 0, 0, 0xc0000080);
        testing::put32(bytes, testing::SyntheticPe::optional + 56, large ? 0x204000 : 0x4000);
        testing::put32(bytes, 0x201, 0x403001);
        refresh();
        const auto at = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x3000; });
        need(at != p.sections.end(), "Missing BSS section");
        at->end = large ? 0x203000 : 0x3200;
        at->name = ".bss";
        for (auto n : {1u, 2u}) {
            p.contributions[n].section_id = at->id;
            p.contributions[n].rva = Rva{n == 1 ? 0x3000 : right};
            p.contributions[n].size = size;
            p.contributions[n].kind = SectionKind::Bss;
            p.symbols[n].rva = p.contributions[n].rva;
            p.symbols[n].size = size;
        }
        p.references[0].observed_target = Rva{0x3001};
    }
};
bool has(const d::ReplicatedDataReviewSummary& s, std::string_view code)
{
    return std::ranges::any_of(s.diagnostics, [&](const auto& issue) { return issue.code == code; });
}
Json signature(const d::ReplicatedDataReview& review)
{
    const auto& s = review.summary();
    Json j = {{"group", s.group.id},
              {"image", s.image_sha256},
              {"digest", s.dependency_digest},
              {"payload_equal", s.payload_equivalent},
              {"fields_consistent", s.original_fields_consistent},
              {"ordinary_routable", s.ordinary_consumers_routable},
              {"visits", s.visits},
              {"retained", s.retained_bytes},
              {"payload_bytes", s.payload_bytes},
              {"copies", Json::array()},
              {"fields", Json::array()},
              {"aliases", Json::array()},
              {"diagnostics", Json::array()},
              {"lifecycle", Json::array()}};
    for (const auto& copy : s.copies)
        j["copies"].push_back({{"id", copy.original.id},
                               {"symbol", copy.original.symbol},
                               {"name", copy.original.raw_name},
                               {"rva", copy.original.start.value},
                               {"storage", static_cast<int>(copy.original.storage)},
                               {"size", copy.size ? Json(*copy.size) : Json(nullptr)},
                               {"extent", static_cast<int>(copy.extent)},
                               {"backed", copy.backed},
                               {"unique", copy.unique_owner},
                               {"valid", copy.payload_valid},
                               {"raw", copy.payload_sha256},
                               {"normalized", copy.normalized_sha256},
                               {"symbolic", copy.symbolic_fields},
                               {"numeric", copy.numeric_fields}});
    for (const auto& f : s.fields)
        j["fields"].push_back({{"id", f.original.id},
                               {"source", f.original.source.value},
                               {"owner", f.original.contribution_id},
                               {"target", f.original.target_id},
                               {"name", f.target_name},
                               {"addend", f.original.addend},
                               {"kind", static_cast<int>(f.original.kind)},
                               {"state", static_cast<int>(f.original.state)},
                               {"source_copies", f.source_copies},
                               {"target_copies", f.target_copies},
                               {"word", f.word ? Json(*f.word) : Json(nullptr)},
                               {"file", f.file_offset ? Json(*f.file_offset) : Json(nullptr)},
                               {"intended", f.intended ? Json(f.intended->value) : Json(nullptr)},
                               {"observed", f.observed ? Json(f.observed->value) : Json(nullptr)},
                               {"fixed", f.intended && f.intended->absolute},
                               {"consumer", static_cast<int>(f.consumer)},
                               {"consistent", f.consistent},
                               {"symbolic", f.symbolic}});
    for (const auto& a : s.aliases)
        j["aliases"].push_back({{"id", a.symbol.id}, {"name", a.symbol.name}, {"copies", a.copies}});
    for (const auto& i : s.diagnostics)
        j["diagnostics"].push_back({static_cast<int>(i.severity), i.code, i.entity_id, i.message});
    for (const auto& r : s.lifecycle)
        j["lifecycle"].push_back({r.id, r.copy, r.entity, r.parent, r.raw_name});
    if (!s.compiler_patch_set_sha256.empty()) {
        j["compiler_patch_set_sha256"] = s.compiler_patch_set_sha256;
        for (std::size_t n = 0; n < s.fields.size(); ++n) {
            const auto& f = s.fields[n];
            j["fields"][n]["compiler_word"] = f.compiler_word ? Json(*f.compiler_word) : Json(nullptr);
            j["fields"][n]["compiler_observed"] = f.compiler_observed ? Json(f.compiler_observed->value) : Json(nullptr);
        }
    }
    return j;
}

Json record_signature(const ReplicatedDefinitions& records)
{
    Json result;
    for (const auto* family : {"groups", "copies", "roles", "reviews", "pairs", "aliases"})
        result[family] = Json::array();
    const auto unit = [](ReplicatedUnitKind value) { return value == ReplicatedUnitKind::Module ? "module" : "unit"; };
    const auto policy = [](ReplicatedPolicy value) {
        return value == ReplicatedPolicy::Single ? "single" : "per-unit";
    };
    const std::array role_names{"initializer",         "initializer-helper", "destructor",      "destructor-helper",
                                "initializer-storage", "destructor-storage", "initializer-slot"};
    const std::array entities{"symbol", "emission", "reference"};
    const std::array storage{"code", "rodata", "data", "bss"};
    for (const auto& r : records.groups)
        result["groups"].push_back({{"version", 1},
                                    {"id", r.id},
                                    {"home", r.home_copy},
                                    {"home_symbol", r.home_symbol},
                                    {"linkage", r.linkage_name},
                                    {"policy", policy(r.policy)},
                                    {"verification_digest", r.verification_digest},
                                    {"provenance", r.provenance}});
    for (const auto& r : records.copies)
        result["copies"].push_back({{"version", 1},
                                    {"id", r.id},
                                    {"symbol", r.symbol},
                                    {"group", r.group},
                                    {"unit_kind", unit(r.unit_kind)},
                                    {"unit", r.unit},
                                    {"module", r.module},
                                    {"owner", r.owner},
                                    {"name", r.raw_name},
                                    {"rva", r.start.value},
                                    {"size", r.size ? Json(*r.size) : Json(nullptr)},
                                    {"storage", storage.at(static_cast<std::size_t>(r.storage))},
                                    {"binding", r.binding == SymbolBinding::Local ? "local" : "external"},
                                    {"provenance", r.provenance}});
    for (const auto& r : records.roles)
        result["roles"].push_back({{"version", 1},
                                   {"id", r.id},
                                   {"copy", r.copy},
                                   {"role", role_names.at(static_cast<std::size_t>(r.role))},
                                   {"entity_kind", entities.at(static_cast<std::size_t>(r.entity_kind))},
                                   {"entity", r.entity},
                                   {"unit_kind", unit(r.unit_kind)},
                                   {"unit", r.unit},
                                   {"module", r.module},
                                   {"owner", r.owner},
                                   {"name", r.raw_name},
                                   {"rva", r.start.value},
                                   {"size", r.size ? Json(*r.size) : Json(nullptr)},
                                   {"enabled", r.enabled},
                                   {"parent", r.parent},
                                   {"provenance", r.provenance}});
    for (const auto& r : records.reviews)
        result["reviews"].push_back({{"version", 1},
                                     {"id", r.id},
                                     {"group", r.group},
                                     {"home", r.home_copy},
                                     {"policy", policy(r.policy)},
                                     {"linkage", r.linkage_name},
                                     {"image_sha256", r.image_sha256},
                                     {"data_digest", r.data_digest},
                                     {"lifecycle_digest", r.lifecycle_digest},
                                     {"comparison_digest", r.comparison_digest},
                                     {"address_identity", r.acknowledgements.address_identity},
                                     {"initialization", r.acknowledgements.initialization},
                                     {"destruction", r.acknowledgements.destruction},
                                     {"runtime_scope", r.acknowledgements.runtime_scope},
                                     {"nonhome_initializers", r.nonhome_initializers},
                                     {"nonhome_destructors", r.nonhome_destructors},
                                     {"nonhome_slots", r.nonhome_slots},
                                     {"suppress_all_initializers", r.suppress_all_initializers},
                                     {"provenance", r.provenance}});
    for (const auto& r : records.correspondences)
        result["pairs"].push_back({{"version", 1},
                                   {"id", r.id},
                                   {"review", r.review},
                                   {"home", r.home},
                                   {"member", r.member},
                                   {"copy", r.copy},
                                   {"provenance", r.provenance}});
    for (const auto& r : records.aliases)
        result["aliases"].push_back({{"version", 1},
                                     {"id", r.id},
                                     {"review", r.review},
                                     {"alias", r.alias},
                                     {"copy", r.copy},
                                     {"linkage", r.linkage},
                                     {"provenance", r.provenance}});
    return result;
}

void basic()
{
    Fixture f;
    const auto v = view(f.p);
    const auto review = d::review_replicated_data(v, f.image, "group");
    const auto& s = review.summary();
    need(s.payload_equivalent && s.original_fields_consistent && s.ordinary_consumers_routable,
         "Equal embedded-NUL data refused");
    need(s.copies.size() == 2 && s.copies[0].size == 8 && s.copies[1].size == 8 && s.payload_bytes == 16,
         "Extent or payload accounting changed");
    need(s.copies[0].original.raw_name == "_value$S184" && s.copies[1].original.raw_name == "_value",
         "Private names changed");
    need(s.fields.size() == 1 && s.fields[0].original.addend == 1 &&
             s.fields[0].consumer == d::ReplicatedConsumerKind::Interior,
         "Incoming interior intent changed");
    need(review.is_current(v, *f.image) && v.work_stats().legacy_materializations == 0,
         "Review flattened or lost identity");
    auto copy = review;
    need(&copy.summary() == &review.summary(), "Sealed review copied mutable facts");
    f.bytes[0x427] = std::byte{9};
    f.refresh();
    need(!f.review().summary().payload_equivalent && !review.is_current(v, *f.image),
         "Different payload or image was ignored");
    f = Fixture{};
    f.p.symbols[1].size.reset();
    f.p.symbols[2].size.reset();
    need(has(f.review().summary(), "replica-extent-unknown"), "Unknown extents guessed");
    f.p.types = {{"type", "Native original type", 8, 4, {}}};
    f.p.symbols[1].type_id = f.p.symbols[2].type_id = "type";
    need(f.review().summary().payload_equivalent &&
             f.review().summary().copies[0].extent == d::ReplicatedExtentKind::Type,
         "Native type extent ignored");
    f.p.types[0].size = 12;
    f.p.symbols[1].size = 8;
    need(has(f.review().summary(), "replica-extent-conflict"), "Extent disagreement ignored");
    f = Fixture{};
    f.bss();
    need(f.review().summary().payload_equivalent && f.review().summary().payload_bytes == 0,
         "BSS synthesized or refused");
    f = Fixture{};
    f.bss(true);
    d::ReplicatedDataReviewLimits low;
    low.member_bytes = 1;
    low.payload_bytes = 0;
    need(f.review(low).summary().payload_equivalent, "BSS geometry spent initialized-payload budget");
    {
        Fixture reserved;
        reserved.bss();
        reserved.p.references.push_back(
            {"reserved-field", "data-a", Rva{0x3000}, RelocationKind::Dir32, "a", 0, Rva{0x3000}});
        const auto reviewed = reserved.review();
        const auto& summary = reviewed.summary();
        const auto found = std::ranges::find(summary.copies, std::string("copy-a"),
                                            [](const auto& value) { return value.original.id; });
        need(found != summary.copies.end() && !summary.payload_equivalent && !summary.original_fields_consistent &&
                 !found->payload_valid && found->symbolic_fields == 0 && found->numeric_fields == 1,
             "An unbacked BSS field retained a valid copy or lost its numeric count");
    }
    f = Fixture{};
    f.p.contributions[1].kind = f.p.contributions[2].kind = SectionKind::Bss;
    need(has(f.review().summary(), "replica-bss-backing"), "File bytes counted as BSS");
    // A linker pads the raw data of the section that BSS follows to the file alignment, so the first BSS copies can
    // sit on file bytes. Zero file bytes load as zero, like virtual zero-fill.
    f = Fixture{};
    for (unsigned n = 0; n < 8; ++n)
        f.bytes[0x400 + n] = f.bytes[0x420 + n] = std::byte{};
    f.refresh();
    f.p.contributions[1].kind = f.p.contributions[2].kind = SectionKind::Bss;
    const auto padded = f.review();
    need(!has(padded.summary(), "replica-bss-backing") && padded.summary().payload_equivalent &&
             padded.summary().payload_bytes == 0,
         "BSS copies on zero file bytes are zero-fill, without a payload");
    f.bytes[0x427] = std::byte{1};
    f.refresh();
    need(has(f.review().summary(), "replica-bss-backing"), "One non-zero file byte under a BSS copy is not zero-fill");
}
void symbolic()
{
    Fixture f;
    f.self_fields();
    const auto review = f.review();
    const auto& s = review.summary();
    need(s.payload_equivalent && s.original_fields_consistent, "Equivalent self expressions refused");
    need(s.copies[0].payload_sha256 != s.copies[1].payload_sha256 &&
             s.copies[0].normalized_sha256 == s.copies[1].normalized_sha256,
         "Self references compared as raw words");
    need(s.copies[0].symbolic_fields == 1 && s.copies[1].symbolic_fields == 1, "Symbolic word counted incorrectly");
    f.p.references[2].state = ReferenceState::Rejected;
    f.p.references[2].target_id.clear();
    const auto rejected = f.review();
    need(!rejected.summary().payload_equivalent && !rejected.summary().ordinary_consumers_routable,
         "Rejected numeric pointer was excused");
    need(rejected.summary().fields[2].original.state == ReferenceState::Rejected &&
             !rejected.summary().fields[2].symbolic,
         "Rejected state changed");
    f = Fixture{};
    f.p.references[0].state = ReferenceState::Rejected;
    f.p.references[0].target_id.clear();
    need(f.review().summary().payload_equivalent && !f.review().summary().ordinary_consumers_routable,
         "Rejected consumer became routable");
    f = Fixture{};
    f.p.references[0].state = ReferenceState::Unresolved;
    f.p.references[0].target_id.clear();
    need(has(f.review().summary(), "replica-unresolved-field"), "Unresolved field excused");
    f = Fixture{};
    f.p.references[0].addend = 2;
    need(has(f.review().summary(), "replica-field-disagreement"), "Original/intent disagreement ignored");
    f = Fixture{};
    f.p.symbols.push_back({"alias", "_Alias", {}, "data-a", Rva{0x2001}, SymbolBinding::Local, SymbolKind::Data, 1});
    f.p.references[0].target_id = "alias";
    f.p.references[0].addend = 0;
    const auto alias = f.review();
    need(alias.summary().aliases.size() == 1 && alias.summary().payload_equivalent &&
             !alias.summary().ordinary_consumers_routable &&
             alias.summary().fields[0].consumer == d::ReplicatedConsumerKind::Alias,
         "Alias coincidence became copy identity");
    f = Fixture{};
    f.self_fields();
    f.p.references[1].target_id = "anchor:data-a";
    f.p.references[2].target_id = "anchor:data-b";
    need(!f.review().summary().payload_equivalent, "Owner anchors silently normalized as copies");
    f = Fixture{};
    f.self_fields();
    f.p.references.push_back(f.p.references[1]);
    f.p.references.back().id = "duplicate";
    need(!f.review().summary().original_fields_consistent, "Overlapping accepted fields normalized");
    f = Fixture{};
    f.p.contributions.push_back(f.p.contributions[1]);
    f.p.contributions.back().id = "competing";
    need(has(f.review().summary(), "replica-ownership-overlap"), "Competing owner ignored");
    f = Fixture{};
    f.p.contributions.push_back(f.p.contributions[0]);
    f.p.contributions.back().id = "competing-code";
    need(!f.review().summary().original_fields_consistent, "Incoming source overlap ignored");
    // Fixed ABS data with the same numerical word is never an original-image copy identity.
    f = Fixture{};
    f.p.required_features["absolute-references"] = 1;
    ProjectSymbol absolute;
    absolute.id = "fixed";
    absolute.name = "Fixed";
    absolute.absolute_value = 0x402001;
    f.p.symbols.push_back(absolute);
    f.p.references[0].target_id = "fixed";
    f.p.references[0].addend = 0;
    f.p.references[0].observed_target.reset();
    f.p.references[0].observed_absolute_value = 0x402001;
    need(f.review().summary().fields.empty(), "Fixed numeric domain was mistaken for an RVA");
}
void literals_and_context()
{
    {
        Fixture literal;
        literal.self_fields();
        literal.p.symbols[1].name = "__real@00402004";
        literal.p.symbols[2].name = "__real@00402024";
        literal.p.symbols[1].size = literal.p.symbols[2].size = 4;
        const auto reviewed = literal.review();
        const auto& summary = reviewed.summary();
        need(!summary.payload_equivalent && !summary.original_fields_consistent &&
                 std::ranges::all_of(summary.copies, [](const auto& copy) {
                     return !copy.payload_valid && copy.symbolic_fields == 0 && copy.numeric_fields == 1;
                 }),
             "Invalid literal fields retained symbolic counts or valid payload flags");
    }
    Fixture f;
    for (auto n : {1u, 2u})
        f.p.symbols[n].name = "__real@8@3fffa000000000000000";
    need(has(f.review().summary(), "replica-value-name"), "Value name accepted unrelated bytes");
    const std::array<unsigned char, 8> bits{0, 0, 0, 0, 0, 0, 0xf4, 0x3f};
    for (unsigned n = 0; n < 8; ++n)
        f.bytes[0x400 + n] = f.bytes[0x420 + n] = std::byte{bits[n]};
    f.refresh();
    need(f.review().summary().payload_equivalent, "Exact compiler value refused");
    f.p.symbols[1].name = "UserNamedDouble";
    f.p.symbols[2].name = "DifferentUserName";
    need(f.review().summary().payload_equivalent, "Named doubles treated as compiler literals");
    f = Fixture{};
    f.p.required_features["weak-externals"] = 1;
    f.p.symbols[1].binding = SymbolBinding::External;
    auto& rows = f.p.extra_tables[1].rows;
    rows.push_back(
        {"weak", "weak-external-v1", "a", "source", "1",
         R"({"version":1,"unit_kind":"module","unit":"left","name":"_Weak","fallback_kind":"symbol","search":2})"});
    rows.push_back({"projection", "weak-reference-v1", "incoming", "source", "1",
                    R"({"version":1,"declaration":"weak","context":"canonical","source":"","addend":1})"});
    const auto weak = f.review();
    need(weak.summary().payload_equivalent &&
             weak.summary().fields[0].consumer == d::ReplicatedConsumerKind::Contextual &&
             !weak.summary().ordinary_consumers_routable,
         signature(weak).dump());
    f = Fixture{};
    f.p.extra_tables[1].rows.push_back(
        {"init", "replicated-role-v1", "entry", "source", "1",
         R"({"version":1,"copy":"copy-a","role":"initializer","entity_kind":"symbol","unit_kind":"module","unit":"left","parent":""})"});
    const auto lifecycle = f.review();
    need(lifecycle.summary().lifecycle.size() == 1 && lifecycle.summary().payload_equivalent,
         "Lifecycle inventory changed payload facts");
}
// A field belongs to the symbol it names. An array's end pointer that lands on the copy after it is the array's,
// not a use of the copy; a field naming a leftover symbol inside the copy reads the copy; an observation that
// differs from the named intent still counts.
void named_neighbours()
{
    const auto with = [](std::string target, std::int64_t addend, std::uint32_t word, std::uint32_t observed) {
        Fixture f;
        testing::put32(f.bytes, 0x201, 0x400000 + word);
        f.refresh();
        f.p.contributions.push_back({"table-owner", "left", f.p.contributions[1].section_id, Rva{0x2010}, 0x10,
                                     SectionKind::ReadOnlyData, 4});
        f.p.symbols.push_back({"table", "_table", {}, "table-owner", Rva{0x2010}, SymbolBinding::External,
                               SymbolKind::Data, 0x10});
        f.p.symbols.push_back({"inner", "byte_402021", {}, "data-b", Rva{0x2021}, SymbolBinding::External,
                               SymbolKind::Data});
        f.p.references = {{"incoming", "code", Rva{0x1001}, RelocationKind::Dir32, std::move(target), addend,
                           Rva{observed}}};
        return f.review().summary();
    };
    const auto end = with("table", 0x10, 0x2020, 0x2020);
    need(end.fields.empty() && end.ordinary_consumers_routable && end.original_fields_consistent,
         "An array's end pointer that lands on the next copy is the array's own field");
    const auto alias = with("inner", 0, 0x2021, 0x2021);
    need(alias.fields.size() == 1 && alias.fields.front().target_copies == std::vector<StableId>{"copy-b"} &&
             alias.fields.front().consumer == d::ReplicatedConsumerKind::Alias && !alias.ordinary_consumers_routable,
         "A field naming a symbol inside a copy reads that copy");
    const auto differs = with("table", 0x10, 0x2020, 0x2001);
    need(differs.fields.size() == 1 && differs.fields.front().target_copies == std::vector<StableId>{"copy-a"} &&
             !differs.original_fields_consistent,
         "An observation that differs from the named intent still counts as reaching the copy it holds");
}
void scale_and_overflow()
{
    Fixture f;
    f.bss();
    f.p.symbols[1].size.reset();
    f.p.symbols[2].size.reset();
    f.p.types = {{"huge", "Malformed native extent", UINT64_MAX, 4, {}}};
    f.p.symbols[1].type_id = f.p.symbols[2].type_id = "huge";
    const auto bad = f.review();
    need(!bad.summary().payload_equivalent && has(bad.summary(), "replica-extent-domain"),
         "Wrapped BSS type extent was admitted");
    f = Fixture{};
    f.p.contributions.push_back(
        {"outside-data", "left", f.p.contributions[1].section_id, Rva{0x2200}, 4, SectionKind::ReadOnlyData, 4});
    f.p.symbols.push_back(
        {"outside", "_Outside", {}, "outside-data", Rva{0x2200}, SymbolBinding::External, SymbolKind::Data, 4});
    for (unsigned n = 0; n < 20000; ++n)
        f.p.symbols.push_back({"unrelated-" + std::to_string(n),
                               "_Other" + std::to_string(n),
                               {},
                               {},
                               Rva{0x2200},
                               SymbolBinding::External,
                               SymbolKind::Data,
                               {}});
    for (unsigned n = 0; n < 100000; ++n)
        f.p.references.push_back({"unrelated-field-" + std::to_string(n),
                                  "outside-data",
                                  Rva{0x2200},
                                  RelocationKind::Dir32,
                                  "outside",
                                  0,
                                  {}});
    const auto model = view(f.p);
    const auto result = d::review_replicated_data(model, f.image, "group");
    need(result.summary().payload_equivalent && result.summary().fields.size() == 1 &&
             result.summary().payload_bytes == 16 && model.work_stats().legacy_materializations == 0,
         "Large unrelated mapping changed selected data facts or caused materialization");
    std::cout << "Large mapping review: " << result.summary().visits << " work; " << result.summary().retained_bytes
              << " charged bytes; 16 payload bytes\n";
}

struct ImageBudget {
    std::size_t work = 0, bytes = 0, limit = 4000000;
    void step(std::size_t n = 1)
    {
        if (n > limit - work)
            throw ExportLimitError("image test work budget");
        work += n;
    }
    void charge(std::size_t n)
    {
        need(n <= 128 * 1024 * 1024 - bytes, "image test retention budget");
        bytes += n;
    }
};
void many_sections(Fixture& f, unsigned count)
{
    need(count >= 3 && count < 65536, "Invalid generated section count");
    const auto old = f.bytes;
    const auto sections = std::vector<ImageSection>(f.image->sections().begin(), f.image->sections().end());
    const auto header = (testing::SyntheticPe::section_table + count * 40 + 511) & ~std::size_t(511);
    const auto delta = static_cast<std::uint32_t>((header + 4095) & ~std::size_t(4095));
    std::vector<std::byte> bytes(header + old.size() - 0x200);
    std::copy_n(old.begin(), 0x200, bytes.begin());
    std::copy(old.begin() + 0x200, old.end(), bytes.begin() + header);
    testing::put16(bytes, testing::SyntheticPe::pe + 6, static_cast<std::uint16_t>(count));
    testing::put32(bytes, testing::SyntheticPe::optional + 60, static_cast<std::uint32_t>(header));
    testing::put32(bytes, testing::SyntheticPe::optional + 56, f.image->image_size() + delta);
    for (unsigned n = 0; n < count - 3; ++n)
        testing::put_section(bytes, n, ".empty", 0, 0, 0, 0, 0);
    for (unsigned n = 0; n < 3; ++n) {
        const auto& section = sections[n];
        testing::put_section(bytes, count - 3 + n, section.name, section.rva + delta, section.virtual_size,
                             section.raw_size ? static_cast<std::uint32_t>(header + section.raw_offset - 0x200) : 0,
                             section.raw_size, section.characteristics);
    }
    testing::put32(bytes, header + 1, 0x402001 + delta);
    f.bytes = std::move(bytes);
    for (auto& section : f.p.sections) {
        section.start.value += delta;
        section.end += delta;
    }
    for (auto& owner : f.p.contributions)
        owner.rva.value += delta;
    for (auto& symbol : f.p.symbols)
        if (symbol.rva)
            symbol.rva->value += delta;
    for (auto& ref : f.p.references) {
        ref.source.value += delta;
        if (ref.observed_target)
            ref.observed_target->value += delta;
    }
    f.refresh();
}
void backing_index()
{
    using d::review_detail::ReplicatedImageIndex;
    for (bool bss : {false, true}) {
        Fixture f;
        if (bss)
            f.bss();
        ImageBudget budget;
        ReplicatedImageIndex index(*f.image, budget);
        for (std::uint32_t start = 0; start <= f.image->image_size() + 1; ++start) {
            if (start % 127 && start % 0x1000 > 8 && start % 0x1000 < 0xff8)
                continue;
            for (const auto size : std::array<std::uint64_t, 6>{0, 1, 4, 8, 512, UINT64_MAX}) {
                const auto indexed = index.file_offset(Rva{start}, size, budget);
                need(indexed == f.image->file_offset(Rva{start}, size),
                     "Indexed backing differs from native image mapping");
                const bool bounded =
                    start < f.image->image_size() && size <= std::uint64_t(f.image->image_size()) - start;
                const bool zero = bounded && std::ranges::any_of(f.image->sections(), [&](const auto& section) {
                                      return start >= std::uint64_t(section.rva) + section.raw_size &&
                                             start < std::uint64_t(section.rva) + section.virtual_size &&
                                             size <= std::uint64_t(section.rva) + section.virtual_size - start;
                                  });
                const bool executable =
                    bounded && std::ranges::any_of(f.image->sections(), [&](const auto& section) {
                        const auto end = std::uint64_t(section.rva) + std::max(section.raw_size, section.virtual_size);
                        return start >= section.rva && start < end && size <= end - start &&
                               (section.characteristics & 0x20000020u);
                    });
                need(index.zero_fill(Rva{start}, size, budget) == zero, "Indexed zero-fill differs");
                need(index.executable(Rva{start}, size, budget) == executable,
                     "Indexed execute classification differs");
            }
        }
        need(budget.work < 4000000, "Image differential work overflowed");
    }
    Fixture f;
    f.bss();
    f.p.contributions[1].kind = f.p.contributions[2].kind = SectionKind::ReadOnlyData;
    const auto missing = f.review();
    need(!missing.summary().payload_equivalent && has(missing.summary(), "replica-backing"),
         "Unbacked initialized data did not retain its diagnostic");
    f = Fixture{};
    testing::put_section(f.bytes, 0, ".text", 0x1000, 0x200, 0, 0, 0x60000080);
    f.refresh();
    const auto source = f.review();
    need(source.summary().payload_equivalent && !source.summary().original_fields_consistent &&
             !source.summary().fields[0].file_offset,
         "Unbacked source acquired an original word");
    f = Fixture{};
    f.p.symbols[0].size = UINT64_MAX;
    const auto alias = f.review();
    need(has(alias.summary(), "replica-alias-extent") &&
             std::ranges::any_of(alias.summary().aliases, [](const auto& row) { return row.symbol.id == "entry"; }),
         "Overflowing function span disappeared from dependencies");
    f = Fixture{};
    f.p.contributions.push_back(
        {"outside-data", "left", f.p.contributions[1].section_id, Rva{0x2200}, 4, SectionKind::ReadOnlyData, 4});
    f.p.symbols.push_back(
        {"outside", "_Outside", {}, "outside-data", Rva{0x2200}, SymbolBinding::External, SymbolKind::Data, 4});
    for (unsigned n = 0; n < 5000; ++n)
        f.p.references.push_back({"section-field-" + std::to_string(n),
                                  "outside-data",
                                  Rva{0x2200},
                                  RelocationKind::Dir32,
                                  "outside",
                                  0,
                                  {}});
    const auto small = f.review().summary().visits;
    many_sections(f, 4096);
    const auto large = f.review();
    need(f.image->sections().size() == 4096 && large.summary().payload_equivalent &&
             large.summary().fields.size() == 1 && large.summary().payload_bytes == 16,
         "Many-section review changed selected facts");
    need(large.summary().visits > small && large.summary().visits - small < 8192,
         "Section work scales with fields times sections");
    ImageBudget budget;
    ReplicatedImageIndex index(*f.image, budget);
    const auto begin = budget.work;
    for (const auto& ref : f.p.references)
        need(index.file_offset(ref.source, 4, budget) == f.image->file_offset(ref.source, 4),
             "Many-section index mapping differs");
    need(budget.work - begin < 5 * f.p.references.size(), "Lookup rescans all declared sections");
    ImageBudget low;
    low.limit = 4095;
    refuses([&] { ReplicatedImageIndex refused(*f.image, low); }, "budget");
    std::cout << "Many-section backing: 4096 sections, 5001 fields; " << large.summary().visits - small
              << " extra review visits; " << budget.work - begin << " lookup visits\n";
}

void identity_and_limits()
{
    Fixture f;
    const auto model = view(f.p);
    const auto review = d::review_replicated_data(model, f.image, "group");
    auto p = f.p;
    const auto& grades = metadata_schema(MetadataKind::Grade);
    p.extra_tables.push_back({std::string(grades.default_path), grades.header,
        {{"copy-grade", "symbol", p.symbols[1].id, "identity", "inferred", "Reviewed copy", "", "", "", "", "", ""}}});
    derive_format_state(p);
    const auto annotated = d::review_replicated_data(view(p), f.image, "group").summary();
    need(annotated.dependency_digest == review.summary().dependency_digest &&
             annotated.dependency_digest_v1 == review.summary().dependency_digest_v1,
         "An annotation invalidated the retained replica review");
    p = f.p;
    p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\npadding='report'\n"}});
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest ==
             review.summary().dependency_digest,
         "Diff settings entered mapping dependency domain");
    // A name is not a dependency in generation 2 (D20); generation 1, which older records store, still frames it.
    p = f.p;
    p.symbols[1].name = "_Changed";
    const auto renamed = d::review_replicated_data(view(p), f.image, "group").summary();
    need(renamed.dependency_digest == review.summary().dependency_digest &&
             renamed.dependency_digest_v1 != review.summary().dependency_digest_v1,
         "A rename changed generation 2, or generation 1 missed it");
    p = f.p;
    p.symbols[1].size = 4;
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest !=
             review.summary().dependency_digest,
         "Mapping change missed dependency");
    // A library alias of a relocation changes no byte, address or target.
    p = f.p;
    p.required_features["weak-externals"] = 1;
    p.modules.push_back({"oldnames", "oldnames/old", "oldnames/old.obj", "modules/oldnames.toml", ModuleOrigin::Library});
    p.symbols.push_back({"named", "__named", {}, {}, Rva{0x1040}, SymbolBinding::External, SymbolKind::Function});
    p.references.push_back({"aliased", "code", Rva{0x1008}, RelocationKind::Dir32, "named", 0});
    const auto evidence = std::ranges::find_if(p.extra_tables, [](const auto& table) { return table.path.starts_with("evidence/"); });
    evidence->rows.push_back({"library-alias", "weak-external-v1", "named", evidence->rows[0][3], "1",
        R"({"version":1,"unit_kind":"module","unit":"oldnames","name":"_named","fallback_kind":"symbol","search":3})"});
    const auto without_alias = d::review_replicated_data(view(p), f.image, "group").summary();
    p.references.back().alias_id = "library-alias";
    const auto with_alias = d::review_replicated_data(view(p), f.image, "group").summary();
    need(with_alias.dependency_digest == without_alias.dependency_digest &&
             with_alias.dependency_digest_v1 == without_alias.dependency_digest_v1,
         "A relocation's library alias invalidated the retained replica review");
    // A lead on a symbol outside the group's facts adds the project feature but must not stale the review.
    p = f.p;
    p.contributions.push_back({"table", "right", p.contributions[1].section_id, Rva{0x2040}, 8, SectionKind::ReadOnlyData, 4});
    p.symbols.push_back({"vft", "??_7A@@6B@", {}, "table", Rva{0x2044}, SymbolBinding::External, SymbolKind::Data, 4});
    const auto without_lead = d::review_replicated_data(view(p), f.image, "group").summary();
    p.required_features[symbol_lead_feature] = 1;
    p.symbols.back().lead = 4;
    const auto unrelated_lead = d::review_replicated_data(view(p), f.image, "group").summary();
    need(unrelated_lead.dependency_digest == without_lead.dependency_digest &&
             unrelated_lead.dependency_digest_v1 == without_lead.dependency_digest_v1,
         "A lead outside the group's facts invalidated the retained replica review");
    p = f.p;
    p.contributions.push_back({"unrelated", "right", p.contributions[0].section_id, Rva{0x1008}, 4, SectionKind::Code, 1});
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest ==
             review.summary().dependency_digest,
         "An allocation that neither owns nor overlaps the group's facts entered generation 2");
    p.contributions.back().rva = Rva{0x2004};
    p.contributions.back().size = 2;
    p.contributions.back().kind = SectionKind::ReadOnlyData;
    p.contributions.back().section_id = p.contributions[1].section_id;
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest !=
             review.summary().dependency_digest,
         "An allocation overlapping a copy is missing from generation 2");
    p = f.p;
    std::ranges::reverse(p.symbols);
    std::ranges::reverse(p.contributions);
    std::ranges::reverse(p.extra_tables[1].rows);
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest ==
             review.summary().dependency_digest,
         "Row ordering changed dependency domain");
    p = f.p;
    auto detail = Json::parse(p.extra_tables[1].rows[0][5]);
    detail["verification_digest"] = std::string(64, 'a');
    p.extra_tables[1].rows[0][5] = detail.dump();
    need(d::review_replicated_data(view(p), f.image, "group").summary().dependency_digest ==
             review.summary().dependency_digest,
         "Stored marker gained proof authority");
    for (int which = 0; which < 6; ++which) {
        d::ReplicatedDataReviewLimits limits;
        if (which == 0)
            limits.visits = 1;
        if (which == 1)
            limits.retained_bytes = 1;
        if (which == 2)
            limits.copies = 1;
        if (which == 3)
            limits.fields = 0;
        if (which == 4)
            limits.member_bytes = 7;
        if (which == 5)
            limits.payload_bytes = 15;
        refuses([&] { f.review(limits); });
    }
    d::ReplicatedDataReviewLimits high;
    high.payload_bytes *= 2;
    refuses([&] { f.review(high); }, "lowered");
    refuses([&] { d::review_replicated_data(model, {}, "group"); }, "immutable");
    refuses([&] { d::review_replicated_data(model, f.image, "missing"); }, "No replicated group has this ID");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        f.review({}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancellation ignored");
    NativeTaskControl callback;
    unsigned calls = 0;
    const auto old_image = f.image;
    const auto old_model = model;
    callback.progress = [&](const auto& progress) {
        ++calls;
        need(progress.phase == "replicated-data-ready", "Borrowed progress escaped");
        f.bytes[0x427] = std::byte{9};
        *f.image = parse_pe(f.bytes);
    };
    const auto captured = d::review_replicated_data(model, old_image, "group", {}, &callback);
    need(calls == 1 && captured.summary().payload_equivalent && !captured.is_current(old_model, *old_image),
         "Image alias mutation invalidated sealed facts");
    f = Fixture{};
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    cancelled = false;
    try {
        f.review({}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Final cancellation ignored");
    // Native selected-owner arithmetic must fail before unsigned wrap can admit a false span.
    p = f.p;
    p.contributions[1].size = UINT64_MAX - 0x1000;
    refuses([&] { replicated_definitions(p); }, "address domain");
}
Fixture compiler_fixture(std::string_view);
#ifdef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
void faults()
{
    {
        using namespace diffzilla::benchmark;
        auto large = compiler_fixture("weak-dir32");
        large.bytes.resize(16u * 1024 * 1024); large.refresh();
        const auto model = view(large.p);
        begin_allocations();
        const auto reviewed = d::review_replicated_data(model,large.image,"group");
        const auto counts = end_allocations();
        need(reviewed.summary().payload_equivalent && counts.largest_request < 1024 * 1024 &&
             model.work_stats().legacy_materializations == 0,"Compiler replica review cloned its PE or flattened its model");
        std::cout << "16 MiB compiler image: largest review allocation " << counts.largest_request << " bytes\n";
    }
    for (unsigned context : {0u, 1u, 2u, 3u}) {
        using namespace diffzilla::benchmark;
        Fixture f = context >= 2 ? compiler_fixture(context == 2 ? "dir32" : "weak-dir32") : Fixture{};
        if (context < 2) f.self_fields();
        if (context == 1) {
            f.p.required_features["weak-externals"] = 1;
            f.p.symbols[1].binding = SymbolBinding::External;
            f.p.extra_tables[1].rows.push_back(
                {"weak", "weak-external-v1", "a", "source", "1",
                 R"({"version":1,"unit_kind":"module","unit":"left","name":"_Weak","fallback_kind":"symbol","search":2})"});
            f.p.extra_tables[1].rows.push_back(
                {"projection", "weak-reference-v1", "incoming", "source", "1",
                 R"({"version":1,"declaration":"weak","context":"canonical","source":"","addend":1})"});
        }
        const auto model = view(f.p);
        const auto operation = [&] { return d::review_replicated_data(model, f.image, "group"); };
        const auto expected = signature(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(signature(baseline) == expected && count, "Missing review allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t at = 0; at < count; ++at) {
            std::optional<d::ReplicatedDataReview> value;
            fail_allocation_after(at);
            try {
                value = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached review fault");
            if (!value) {
                ++refused;
                continue;
            }
            need(signature(*value) == expected, "Fault changed complete review");
            ++recovered;
        }
        need(refused && signature(operation()) == expected, "Review retry changed facts");
        const std::array names{"Ordinary", "Weak", "Compiler ordinary", "Compiler weak"};
        std::cout << names[context] << " replicated review: " << count
                  << " positions; " << refused << " refusals; " << recovered << " identical results\n";
    }
}
#endif
const std::array compiler_cases{"equal", "changed", "different", "unknown-payload", "unknown-header",
    "unknown-field", "dir32", "stale-observation", "wrong-word", "rel32", "self", "rejected",
    "literal", "literal-wrong", "named", "absolute-zero", "weak-dir32", "numeric-consumer", "compiler-consumer"};
std::vector<std::byte> encoded(std::uint32_t value)
{
    std::vector<std::byte> bytes(4);
    testing::put32(bytes, 0, value);
    return bytes;
}
void patch(Fixture& f, std::string id, std::uint32_t start, std::uint64_t size,
           std::optional<std::vector<std::byte>> bytes)
{
    f.p.required_features["post-link-patches"] = 1;
    auto& sources = f.p.extra_tables.front().rows;
    if (std::ranges::none_of(sources, [](const auto& row) { return row[0] == "patch-source"; }))
        sources.push_back({"patch-source", "Synthetic replica compiler capture", sha256("replica capture"), "128"});
    const auto owner = id + "-patch";
    CsvDocument table{"evidence/compiler-" + id + ".csv", metadata_schema(MetadataKind::Evidence).header,
        {{owner, "post-link-patch-v1", f.p.image.id, "patch-source", "1",
          Json{{"version",1},{"location","rva"},{"offset",start},{"size",size},
               {"preimage_sha256",bytes ? Json(sha256(*bytes)) : Json(nullptr)},
               {"note","Synthetic replica compiler capture"}}.dump()}}};
    if (bytes) {
        std::string hex;
        for (auto b : *bytes) { const auto v = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[v >> 4]; hex += "0123456789abcdef"[v & 15]; }
        table.rows.push_back({id + "-bytes", "post-link-preimage-v1", owner, "patch-source", "2",
            Json{{"version",1},{"offset",0},{"bytes",hex}}.dump()});
    }
    f.p.extra_tables.push_back(std::move(table));
}
Fixture compiler_fixture(std::string_view name)
{
    Fixture f;
    if (name == "changed") {
        f.bytes[0x427] = std::byte{9}; f.refresh();
        patch(f,"payload",0x2020,8,f.image->read(Rva{0x2000},8));
    } else if (name == "different") {
        auto bytes = f.image->read(Rva{0x2020},8); bytes.back() = std::byte{9};
        patch(f,"payload",0x2020,8,std::move(bytes));
    } else if (name == "unknown-payload") patch(f,"payload",0x2020,8,{});
    else if (name == "unknown-header") patch(f,"header",0x100,1,{});
    else if (name == "unknown-field") patch(f,"field",0x1001,4,{});
    else if (name == "dir32" || name == "stale-observation" || name == "wrong-word" || name == "rel32" || name == "weak-dir32") {
        auto& r = f.p.references.front(); r.addend = 2;
        if (name == "rel32") {
            f.bytes[0x200] = std::byte{0xe8}; testing::put32(f.bytes,0x201,0x2001-0x1005);
            r.kind = RelocationKind::Rel32; f.refresh();
        }
        if (name == "stale-observation") r.observed_target = Rva{0x2002};
        patch(f,"field",0x1001,4,encoded(name == "rel32" ? 0x2002-0x1005 : name == "wrong-word" ? 0x402003 : 0x402002));
    } else if (name == "numeric-consumer" || name == "compiler-consumer") {
        f.p.symbols.push_back({"outside","_Outside",{},{},Rva{0x2100},SymbolBinding::External,SymbolKind::Data});
        auto& r = f.p.references.front(); r.target_id = "outside"; r.addend = 0; r.observed_target = Rva{0x2100};
        r.state = name == "numeric-consumer" ? diffzilla::ReferenceState::Rejected : diffzilla::ReferenceState::Accepted;
        testing::put32(f.bytes,0x201,0x402100); f.refresh();
        patch(f,"field",0x1001,4,encoded(0x402001));
    } else if (name == "self" || name == "rejected") {
        f.self_fields();
        for (unsigned n = 1; n <= 2; ++n) {
            auto& r = f.p.references[n]; r.addend = 5;
            if (name == "rejected") r.state = diffzilla::ReferenceState::Rejected;
            patch(f,"self-" + std::to_string(n),r.source.value,4,encoded(n == 1 ? 0x402005 : 0x402025));
        }
    } else if (name == "literal" || name == "literal-wrong" || name == "named") {
        for (unsigned n = 1; n <= 2; ++n) {
            f.p.symbols[n].name = name != "named" ? "__real@3fa00000" : n == 1 ? "_FloatA" : "_FloatB";
            f.p.symbols[n].size = 4;
            testing::put32(f.bytes,n == 1 ? 0x400 : 0x420,0x3fa00000 + n);
            patch(f,"literal-" + std::to_string(n),n == 1 ? 0x2000 : 0x2020,4,
                  encoded(name == "named" || (name == "literal-wrong" && n == 2) ? 0x3fa00000 + n : 0x3fa00000));
        }
        f.refresh();
    } else if (name == "absolute-zero") {
        f.p.required_features["absolute-references"] = 1;
        ProjectSymbol fixed; fixed.id = "fixed"; fixed.name = "__except_list";
        fixed.absolute_value = 0; fixed.binding = SymbolBinding::External;
        f.p.symbols.push_back(std::move(fixed));
        for (unsigned n = 1; n <= 2; ++n) {
            const auto rva = n == 1 ? 0x2000u : 0x2020u;
            testing::put32(f.bytes,n == 1 ? 0x400 : 0x420,4);
            ProjectReference r{"absolute-" + std::to_string(n), n == 1 ? "data-a" : "data-b",
                Rva{rva},RelocationKind::Dir32,"fixed",0}; r.observed_absolute_value = 4;
            f.p.references.push_back(std::move(r)); patch(f,"absolute-" + std::to_string(n),rva,4,encoded(0));
        }
        f.refresh();
    } else {
        need(name == "equal", "Unknown compiler fixture");
        patch(f,"payload",0x2020,8,f.image->read(Rva{0x2020},8));
    }
    if (name == "weak-dir32") {
        f.p.required_features["weak-externals"] = 1; f.p.symbols[1].binding = SymbolBinding::External;
        f.p.extra_tables[1].rows.push_back({"weak", "weak-external-v1", "a", "source", "1",
            R"({"version":1,"unit_kind":"module","unit":"left","name":"_Weak","fallback_kind":"symbol","search":2})"});
        f.p.extra_tables[1].rows.push_back({"projection", "weak-reference-v1", "incoming", "source", "1",
            R"({"version":1,"declaration":"weak","context":"canonical","source":"","addend":2})"});
    }
    return f;
}
void compiler_reviews(const fs::path& root = {})
{
    if (!root.empty()) need(fs::create_directory(root), "Compiler evidence root must be new");
    for (const auto name : compiler_cases) {
        auto f = compiler_fixture(name);
        const auto model = view(f.p);
        const auto source = detail::capture_compiler_proof_bytes(model,*f.image);
        need(bool(source), "Missing compiler capture");
        const bool changed = std::ranges::any_of(source->records(), [](const auto& r) {
            return !r.preimage_sha256 || *r.preimage_sha256 != r.observed_sha256;
        });
        if (changed) refuses([&] { detail::validate_compiler_proof_basis(f.p,*source,nullptr); }, "post-link-proof-basis");
        else detail::validate_compiler_proof_basis(f.p,*source,nullptr);
        const bool unknown = std::string_view(name).starts_with("unknown-") && std::string_view(name) != "unknown-header";
        std::optional<d::ReplicatedDataReview> review;
        try { review = d::review_replicated_data(model,f.image,"group"); }
        catch (const ValidationError& error) {
            need(unknown && std::string_view(error.what()).find("unknown preimage") != std::string_view::npos,error.what());
        }
        need(bool(review) != unknown,"Unexpected compiler review refusal/admission");
        Json result{{"name",name},{"compiler_patch_set_sha256",source->sha256()}};
        if (review) {
            const auto& s = review->summary();
            const bool payload = std::string_view(name) != "different" && std::string_view(name) != "rejected" && std::string_view(name) != "named" && std::string_view(name) != "literal-wrong";
            const bool fields = std::string_view(name) != "stale-observation" && std::string_view(name) != "wrong-word" && std::string_view(name) != "compiler-consumer";
            need(s.payload_equivalent == payload && s.original_fields_consistent == fields,
                 std::string("Compiler review outcome differs: ") + name);
            need(s.compiler_patch_set_sha256 == source->sha256() && review->is_current(model,*f.image) &&
                 model.work_stats().legacy_materializations == 0,"Compiler review identity/materialization changed");
            if (std::string_view(name) == "dir32") {
                need(s.fields.front().observed == TargetValue(Rva{0x2001}) &&
                     s.fields.front().compiler_observed == TargetValue(Rva{0x2002}) &&
                     s.fields.front().word == 0x402001 && s.fields.front().compiler_word == 0x402002,
                     "Compiler current intent overwrote original observation");
                auto altered = f;
                for (auto& table : altered.p.extra_tables) for (auto& row : table.rows)
                    if (row[1] == "post-link-patch-v1") {
                        row[4] = "2"; // Same bytes/capture; distinct authored provenance.
                    }
                need(altered.review().summary().dependency_digest != s.dependency_digest,
                     "Compiler declaration provenance did not invalidate review");
                auto low = d::ReplicatedDataReviewLimits{}; low.retained_bytes = source->retained_bytes();
                refuses([&] { f.review(low); });
                std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled;
                cancelled.stop_token = stop.get_token(); bool stopped = false;
                try { (void)f.review({},&cancelled); } catch (const TaskCancelled&) { stopped = true; }
                need(stopped,"Compiler review ignored cancellation");
                // Native reference domains remain closed. A compiler capture
                // cannot authorize reinterpreting a saved RVA as an ABS value.
                auto mixed = f.p; mixed.required_features["absolute-references"] = 1;
                mixed.references.front().observed_target.reset();
                mixed.references.front().observed_absolute_value = 4;
                refuses([&] { (void)view(std::move(mixed)); }, "absolute observation");
            }
            if (std::string_view(name) == "numeric-consumer" || std::string_view(name) == "compiler-consumer")
                need(s.fields.size() == 1 && s.fields.front().target_copies == std::vector<StableId>{"copy-a"} &&
                     !s.ordinary_consumers_routable && !s.fields.front().symbolic,
                     "Compiler-only consumer disappeared or gained symbolic authority");
            if (std::string_view(name) == "literal-wrong")
                need(has(s,"replica-value-name") && !s.copies.back().payload_valid,
                     "Compiler literal name was not checked against its selected bytes");
            if (std::string_view(name) == "named")
                need(!has(s,"replica-value-name") && std::ranges::all_of(s.copies,[](const auto& c) { return c.payload_valid; }),
                     "User-named floats acquired compiler literal restrictions");
            if (std::string_view(name) == "rejected")
                need(std::ranges::all_of(s.copies,[](const auto& c) { return c.symbolic_fields == 0 && c.numeric_fields == 1; }),
                     "Rejected numeric data became symbolic");
            result["review"] = signature(*review);
        } else result["review"] = nullptr;
        if (!root.empty()) {
            const auto directory = root / name; fs::create_directory(directory);
            save_project_new(f.p,directory / "project");
            if (review) {
                // Digest the saved rows, including their admitted file/line
                // provenance, rather than comparing an unsaved projection.
                const auto saved = load_project_read_view(directory / "project");
                result["review"] = signature(d::review_replicated_data(saved,f.image,"group"));
            }
            std::ofstream image(directory / "original.exe",std::ios::binary);
            image.exceptions(std::ios::badbit | std::ios::failbit);
            image.write(reinterpret_cast<const char*>(f.bytes.data()),static_cast<std::streamsize>(f.bytes.size())); image.close();
            std::ofstream output(directory / "capture.json",std::ios::binary);
            output.exceptions(std::ios::badbit | std::ios::failbit); output << result.dump(2) << '\n';
        }
    }
}
void emit(const fs::path& root)
{
    need(fs::create_directory(root), "Evidence directory must be new");
    for (const auto kind : {"raw", "symbolic", "bss", "large-bss"}) {
        const auto directory = root / kind;
        fs::create_directory(directory);
        Fixture f;
        if (std::string_view(kind) == "symbolic")
            f.self_fields();
        else if (std::string_view(kind) == "bss" || std::string_view(kind) == "large-bss")
            f.bss(std::string_view(kind) == "large-bss");
        save_project_new(f.p, directory / "project");
        std::ofstream image(directory / "original.exe", std::ios::binary);
        image.exceptions(std::ios::badbit | std::ios::failbit);
        image.write(reinterpret_cast<const char*>(f.bytes.data()), static_cast<std::streamsize>(f.bytes.size()));
        image.close();
        const auto model = load_project_read_view(directory / "project");
        const auto result = d::review_replicated_data(model, f.image, "group");
        std::ofstream json(directory / "review.json", std::ios::binary);
        json.exceptions(std::ios::badbit | std::ios::failbit);
        json << signature(result).dump(2) << '\n';
    }
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--records-existing") {
            const auto model = load_project_read_view(fs::absolute(argv[2]));
            std::cout << record_signature(replicated_definitions(model)).dump() << '\n';
            return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--review-existing") {
            const auto model = load_project_read_view(fs::absolute(argv[2]));
            const auto image = std::make_shared<const PeImage>(load_pe(fs::absolute(argv[3])));
            std::cout << signature(d::review_replicated_data(model, image, argv[4])).dump() << '\n';
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--compiler-work-dir") {
            compiler_reviews(fs::absolute(argv[2]));
            return 0;
        }
        basic();
        compiler_reviews();
        symbolic();
        literals_and_context();
        identity_and_limits();
#ifndef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
        scale_and_overflow();
        backing_index();
#endif
#ifdef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
        faults();
#endif
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir")
            emit(fs::absolute(argv[2]));
        std::cout << "Replicated data review tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"basic", basic},
        {"compiler_reviews", [] { compiler_reviews(); }},
        {"symbolic", symbolic},
        {"literals_and_context", literals_and_context},
        {"identity_and_limits", identity_and_limits},
        {"named_neighbours", named_neighbours},
#ifndef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
        {"scale_and_overflow", scale_and_overflow},
        {"backing_index", backing_index},
#endif
#ifdef DIFFZILLA_REPLICATED_DATA_FAILURE_TEST
        {"faults", faults},
#endif
    });
}

#endif
