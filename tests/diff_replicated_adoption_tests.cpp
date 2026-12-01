#include "../src/diff_replicated_adoption.hpp"
#include "../src/diff_cli.hpp"
#include "../src/revision_editor.hpp"
#include "diff_replica_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "replicated_lifecycle_fixture.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stop_token>
#include "test_case.hpp"
#ifdef DIFFZILLA_ADOPTION_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
using Fixture = testing::replicated_fixture::Fixture;
using testing::replicated_fixture::need;
using testing::replicated_fixture::view;
d::ReplicatedPolicyRequest request(ReplicatedPolicy mode = ReplicatedPolicy::Single)
{
    d::ReplicatedPolicyRequest result;
    result.policy = mode;
    for (const auto* kind : {"init", "helper", "dtor", "storage", "slot"})
        result.pairs.push_back({"role-" + std::string(kind) + "-a", "role-" + std::string(kind) + "-b"});
    return result;
}
d::ReplicatedPolicyReview review(const ProjectReadView& model, std::shared_ptr<const PeImage> image,
                                 d::ReplicatedPolicyRequest req = request(), std::string group = "group")
{
    const auto data = d::review_replicated_data(model, image, std::move(group));
    const auto lifecycle = d::review_replicated_lifecycle(model, image, data);
    return d::review_replicated_policy(model, image, data, lifecycle, std::move(req));
}
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected policy adoption refusal");
}
auto all_ack() { return ReplicatedPolicyAcknowledgements{true, true, true, true}; }
void save(detail::RevisionEditor& editor, const fs::path&)
{
    auto changes = editor.prepare_save("Save reviewed policy");
    const auto committed = commit_project_changes(editor.base(), changes);
    editor.mark_saved(committed.snapshot);
}
Json review_descriptor()
{
    return {{"version", 1},
            {"home", "copy-a"},
            {"policy", "single"},
            {"linkage", "?Payload@@3UClass@@A"},
            {"image_sha256", std::string(64, '0')},
            {"data_digest", std::string(64, '0')},
            {"lifecycle_digest", std::string(64, '0')},
            {"comparison_digest", std::string(64, '0')},
            {"address_identity", true},
            {"initialization", true},
            {"destruction", true},
            {"runtime_scope", true},
            {"nonhome_initializers", 1},
            {"nonhome_destructors", 1},
            {"nonhome_slots", 1},
            {"suppress_all_initializers", false}};
}
void closed_records()
{
    Fixture f;
    f.p.required_features["replicated-definitions"] = 1;
    f.evidence().push_back(
        {"review", "replicated-policy-review-v1", "group", "source", "1", review_descriptor().dump()});
    f.evidence().push_back(
        {"pair", "replicated-policy-pair-v1", "review", "source", "1",
         R"({"version":1,"home":"deleted-home-role","member":"deleted-member-role","copy":"deleted-copy"})"});
    validate_structure(f.p);
    need(replicated_definitions(f.p).reviews.size() == 1 && replicated_definitions(f.p).correspondences.size() == 1,
         "Closed stored records were not retained");
    const auto invalid = [&](auto mutate) {
        auto bad = f.p;
        auto& rows = bad.extra_tables[1].rows;
        auto at = std::ranges::find(rows, std::string("review"), [](const auto& row) { return row[0]; });
        need(at != rows.end(), "Missing review fixture");
        auto j = Json::parse((*at)[5]);
        mutate(j);
        (*at)[5] = j.dump();
        refuses([&] { validate_structure(bad); });
    };
    invalid([](auto& j) { j["runtime_scope"] = 1; });
    invalid([](auto& j) { j["version"] = 1.0; });
    invalid([](auto& j) { j["data_digest"] = "BAD"; });
    invalid([](auto& j) { j["nonhome_slots"] = -1; });
    invalid([](auto& j) { j["program"] = "cmd.exe"; });
    auto old = f.p;
    old.extra_tables[1].rows.push_back(
        {"pair2", "replicated-policy-pair-v1", "review", "source", "1",
         R"({"version":1,"home":"other","member":"deleted-member-role","copy":"deleted-copy"})"});
    refuses([&] { validate_structure(old); });
}
void write_image(const Fixture& f, const fs::path& project)
{
    std::ofstream out(project.parent_path() / (project.filename().string() + ".exe"), std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(f.bytes.data()), static_cast<std::streamsize>(f.bytes.size()));
}
// Two groups, the way a header constant reads another: each module's X initializer is fld [its Y]; fstp [its X];
// ret, called from its .CRT$XCU slot. Y is data only. Until Y's single policy is recorded, each initializer reads
// another Y and the comparison differs; once it is recorded and still matches the data, every Y compares as Y's home.
// With `third`, a group Z whose initializers read X the same way (fld [its X]; fstp [its Z]), so Z reads X reads Y.
struct TwoGroups {
    std::vector<std::byte> bytes;
    std::shared_ptr<PeImage> image;
    Project p;
    static std::size_t at(unsigned rva) { return rva >= 0x2000 ? rva - 0x2000 + 0x400 : rva - 0x1000 + 0x200; }
    explicit TwoGroups(bool third = false)
    {
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        testing::put_section(bytes, 2, ".bss", 0x3000, 0x200, 0, 0, 0xc0000080);
        const auto initializer = [&](unsigned start, unsigned y, unsigned x) {
            const unsigned char code[] = {0xdd, 0x05, 0, 0, 0, 0, 0xdd, 0x1d, 0, 0, 0, 0, 0xc3};
            for (unsigned n = 0; n < sizeof code; ++n)
                bytes.at(at(start) + n) = std::byte{code[n]};
            testing::put32(bytes, at(start + 2), 0x400000 + y);
            testing::put32(bytes, at(start + 8), 0x400000 + x);
        };
        initializer(0x1020, 0x2000, 0x3000);
        initializer(0x1040, 0x2020, 0x3020);
        if (third) {
            initializer(0x1060, 0x3000, 0x3040);
            initializer(0x1080, 0x3020, 0x3060);
            testing::put32(bytes, at(0x2108), 0x401060);
            testing::put32(bytes, at(0x210c), 0x401080);
        }
        for (const auto y : {0x2000u, 0x2020u})
            testing::put32(bytes, at(y + 4), 0x3ff00000); // 1.0
        testing::put32(bytes, at(0x2100), 0x401020);
        testing::put32(bytes, at(0x2104), 0x401040);
        image = std::make_shared<PeImage>(parse_pe(bytes));
        p = create_project(*image, "Two groups", "original.exe");
        const auto section = [&](unsigned rva) {
            const auto i = std::ranges::find_if(p.sections, [&](const auto& s) { return s.start.value == rva; });
            need(i != p.sections.end(), "Missing section");
            return i->id;
        };
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        p.modules = {{"left", "Left", "left.obj", "modules/left.toml"}, {"right", "Right", "right.obj", "modules/right.toml"}};
        p.contributions = {{"code-left", "left", section(0x1000), Rva{0x1020}, 0x10, SectionKind::Code, 1},
                           {"code-right", "right", section(0x1000), Rva{0x1040}, 0x10, SectionKind::Code, 1},
                           {"y-owner-left", "left", section(0x2000), Rva{0x2000}, 8, SectionKind::ReadOnlyData, 8},
                           {"y-owner-right", "right", section(0x2000), Rva{0x2020}, 8, SectionKind::ReadOnlyData, 8},
                           {"slot-owner-left", "left", section(0x2000), Rva{0x2100}, 4, SectionKind::ReadOnlyData, 4},
                           {"slot-owner-right", "right", section(0x2000), Rva{0x2104}, 4, SectionKind::ReadOnlyData, 4},
                           {"x-owner-left", "left", section(0x3000), Rva{0x3000}, 8, SectionKind::Bss, 8},
                           {"x-owner-right", "right", section(0x3000), Rva{0x3020}, 8, SectionKind::Bss, 8}};
        for (const auto* side : {"left", "right"}) {
            const std::string s = side;
            const bool left = s == "left";
            p.symbols.push_back({"init-" + s, "_$E1", {}, "code-" + s, Rva{left ? 0x1020u : 0x1040u},
                                 SymbolBinding::Local, SymbolKind::Function, 13});
            p.symbols.push_back({"y-" + s, "?Y@@3NB", {}, "y-owner-" + s, Rva{left ? 0x2000u : 0x2020u},
                                 left ? SymbolBinding::External : SymbolBinding::Local, SymbolKind::Data, 8});
            p.symbols.push_back({"x-" + s, "?X@@3NB", {}, "x-owner-" + s, Rva{left ? 0x3000u : 0x3020u},
                                 left ? SymbolBinding::External : SymbolBinding::Local, SymbolKind::Data, 8});
            const unsigned init = left ? 0x1020 : 0x1040, y = left ? 0x2000 : 0x2020, x = left ? 0x3000 : 0x3020;
            p.references.push_back({"read-" + s, "code-" + s, Rva{init + 2}, RelocationKind::Dir32, "y-" + s, 0, Rva{y}});
            p.references.push_back({"store-" + s, "code-" + s, Rva{init + 8}, RelocationKind::Dir32, "x-" + s, 0, Rva{x}});
            p.references.push_back({"slot-" + s, "slot-owner-" + s, Rva{left ? 0x2100u : 0x2104u}, RelocationKind::Dir32,
                                    "init-" + s, 0, Rva{init}});
        }
        const auto record = [](std::string id, std::string kind, std::string entity, Json detail) {
            detail["version"] = 1;
            return std::vector<std::string>{std::move(id), std::move(kind), std::move(entity), "source", "1", detail.dump()};
        };
        std::vector<std::vector<std::string>> evidence = {
            record("gx", "replicated-definition-v1", "x-left",
                   {{"linkage", "?X@@3NB"}, {"home", "copy-x-left"}, {"policy", "single"}, {"verification_digest", ""}}),
            record("gy", "replicated-definition-v1", "y-left",
                   {{"linkage", "?Y@@3NB"}, {"home", "copy-y-left"}, {"policy", "single"}, {"verification_digest", ""}})};
        for (const auto* side : {"left", "right"}) {
            const std::string s = side;
            for (const auto* g : {"x", "y"})
                evidence.push_back(record(std::string("copy-") + g + "-" + s, "replicated-copy-v1", std::string(g) + "-" + s,
                                          {{"group", std::string("g") + g}, {"unit_kind", "module"}, {"unit", s}}));
            evidence.push_back(record("role-init-" + s, "replicated-role-v1", "init-" + s,
                                      {{"copy", "copy-x-" + s}, {"role", "initializer"}, {"entity_kind", "symbol"},
                                       {"unit_kind", "module"}, {"unit", s}, {"parent", ""}}));
            evidence.push_back(record("role-slot-" + s, "replicated-role-v1", "slot-" + s,
                                      {{"copy", "copy-x-" + s}, {"role", "initializer-slot"}, {"entity_kind", "reference"},
                                       {"unit_kind", "module"}, {"unit", s}, {"parent", "role-init-" + s}}));
        }
        if (third) {
            for (const auto* side : {"left", "right"}) {
                const std::string s = side;
                const bool left = s == "left";
                const unsigned init = left ? 0x1060 : 0x1080, slot = left ? 0x2108 : 0x210c,
                               x = left ? 0x3000 : 0x3020, z = left ? 0x3040 : 0x3060;
                p.contributions.push_back({"code-z-" + s, s, section(0x1000), Rva{init}, 0x10, SectionKind::Code, 1});
                p.contributions.push_back(
                    {"slot-z-owner-" + s, s, section(0x2000), Rva{slot}, 4, SectionKind::ReadOnlyData, 4});
                p.contributions.push_back({"z-owner-" + s, s, section(0x3000), Rva{z}, 8, SectionKind::Bss, 8});
                p.symbols.push_back({"initz-" + s, "_$E2", {}, "code-z-" + s, Rva{init}, SymbolBinding::Local,
                                     SymbolKind::Function, 13});
                p.symbols.push_back({"z-" + s, "?Z@@3NB", {}, "z-owner-" + s, Rva{z},
                                     left ? SymbolBinding::External : SymbolBinding::Local, SymbolKind::Data, 8});
                p.references.push_back({"readz-" + s, "code-z-" + s, Rva{init + 2}, RelocationKind::Dir32, "x-" + s, 0, Rva{x}});
                p.references.push_back({"storez-" + s, "code-z-" + s, Rva{init + 8}, RelocationKind::Dir32, "z-" + s, 0, Rva{z}});
                p.references.push_back({"slotz-" + s, "slot-z-owner-" + s, Rva{slot}, RelocationKind::Dir32, "initz-" + s, 0, Rva{init}});
                evidence.push_back(record("copy-z-" + s, "replicated-copy-v1", "z-" + s,
                                          {{"group", "gz"}, {"unit_kind", "module"}, {"unit", s}}));
                evidence.push_back(record("role-initz-" + s, "replicated-role-v1", "initz-" + s,
                                          {{"copy", "copy-z-" + s}, {"role", "initializer"}, {"entity_kind", "symbol"},
                                           {"unit_kind", "module"}, {"unit", s}, {"parent", ""}}));
                evidence.push_back(record("role-slotz-" + s, "replicated-role-v1", "slotz-" + s,
                                          {{"copy", "copy-z-" + s}, {"role", "initializer-slot"}, {"entity_kind", "reference"},
                                           {"unit_kind", "module"}, {"unit", s}, {"parent", "role-initz-" + s}}));
            }
            evidence.push_back(record("gz", "replicated-definition-v1", "z-left",
                                      {{"linkage", "?Z@@3NB"}, {"home", "copy-z-left"}, {"policy", "single"}, {"verification_digest", ""}}));
            std::ranges::sort(p.contributions, {}, [](const auto& c) { return c.rva.value; });
        }
        p.extra_tables = {{"sources.csv", metadata_schema(MetadataKind::Source).header,
                           {{"source", "Synthetic groups", sha256("Synthetic groups"), "1"}}},
                          {"evidence/replicated.csv", metadata_schema(MetadataKind::Evidence).header, std::move(evidence)}};
    }
};
void reads_another_group(const fs::path& root)
{
    TwoGroups t;
    save_project_new(t.p, root / "project");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto x_review = [&] {
        d::ReplicatedPolicyRequest r;
        r.policy = ReplicatedPolicy::Single;
        r.pairs = {{"role-init-left", "role-init-right"}, {"role-slot-left", "role-slot-right"}};
        const auto data = d::review_replicated_data(editor.draft(), t.image, "gx");
        const auto lifecycle = d::review_replicated_lifecycle(editor.draft(), t.image, data);
        return d::review_replicated_policy(editor.draft(), t.image, data, lifecycle, std::move(r));
    };
    const auto before = x_review();
    need(before.summary().comparisons_complete && !before.summary().corresponding_roles_equal,
         "An initializer reading another group's copy differs while that group has no recorded policy");
    refuses([&] { d::prepare_replicated_policy_adoption(editor.draft(), t.image, before, all_ack()); });
    const auto y_data = d::review_replicated_data(editor.draft(), t.image, "gy");
    const auto y_life = d::review_replicated_lifecycle(editor.draft(), t.image, y_data);
    const auto y = d::review_replicated_policy(editor.draft(), t.image, y_data, y_life, {ReplicatedPolicy::Single, {}});
    need(y_data.summary().payload_equivalent, "The two Y copies hold the same value");
    need(d::apply_replicated_policy_adoption(editor, d::prepare_replicated_policy_adoption(editor.draft(), t.image, y, all_ack()),
                                             t.image),
         "Y's single policy adopts");
    const auto after = x_review();
    need(after.summary().comparisons_complete && after.summary().corresponding_roles_equal,
         "Once Y's policy is recorded and current, each initializer reads Y's one definition");
    need(after.summary().dependency_digest != before.summary().dependency_digest,
         "The review that relies on Y's policy depends on it");
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), t.image, after, all_ack());
    need(d::apply_replicated_policy_adoption(editor, planned, t.image), "X's single policy adopts after Y's");
    save(editor, root);
}
// The replicated command: list the groups, review one, adopt it (refused until it compares equal), withdraw it.
void command(const fs::path& root)
{
    TwoGroups t;
    save_project_new(t.p, root / "project");
    {
        std::ofstream file(root / "original.exe", std::ios::binary);
        file.write(reinterpret_cast<const char*>(t.bytes.data()), static_cast<std::streamsize>(t.bytes.size()));
    }
    const auto u8 = [](const fs::path& path) {
        const auto text = path.u8string();
        return std::string(reinterpret_cast<const char*>(text.data()), text.size());
    };
    const auto run = [&](std::map<std::string, std::string> options) {
        std::ostringstream out;
        auto* old = std::cout.rdbuf(out.rdbuf());
        struct Restore {
            std::streambuf* old;
            ~Restore() { std::cout.rdbuf(old); }
        } restore{old};
        const auto snapshot = load_project_snapshot(root / "project");
        (void)detail::run_replicated_cli(snapshot, options, [&](const ProjectChanges& changes, bool preview) {
            if (!preview)
                (void)commit_project_changes(snapshot, changes);
            return 0;
        });
        return out.str();
    };
    const auto has = [](const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; };
    const auto image = u8(root / "original.exe");
    const std::string all = "address-identity,initialization,destruction,runtime-scope";
    auto listed = run({});
    need(has(listed, "2 replicated groups") && has(listed, "?X@@3NB: 2 copies, 4 roles, single, no policy recorded") &&
             has(listed, "?Y@@3NB: 2 copies, 0 roles, single, no policy recorded"),
         "The list names each group with its copies, roles and whether a policy is recorded");
    need(has(run({{"--image", image}, {"--group", "?X@@3NB"}}), "corresponding roles equal no"),
         "X's initializers differ while each reads another Y");
    refuses([&] { run({{"--image", image}, {"--group", "gx"}, {"--adopt", all}}); });
    refuses([&] { run({{"--image", image}, {"--group", "gy"}, {"--adopt", "everything"}}); });
    run({{"--image", image}, {"--group", "gy"}, {"--adopt", all}, {"--preview", ""}});
    need(has(run({}), "?Y@@3NB: 2 copies, 0 roles, single, no policy recorded"), "A preview records nothing");
    run({{"--image", image}, {"--group", "gy"}, {"--adopt", all}});
    need(has(run({}), "?Y@@3NB: 2 copies, 0 roles, single, policy recorded"), "Adopting Y records its policy");
    const auto x = run({{"--image", image}, {"--group", "gx"}, {"--adopt", all}});
    need(has(x, "corresponding roles equal yes") && has(run({}), "?X@@3NB: 2 copies, 4 roles, single, policy recorded"),
         "With Y's policy recorded, X compares equal and adopts");
    need(has(run({{"--image", image}, {"--group", "gx"}}), "Recorded policy: current"), "X's recorded policy is current");
    run({{"--group", "gy"}, {"--withdraw", ""}});
    need(has(run({}), "?Y@@3NB: 2 copies, 0 roles, single, no policy recorded"), "Withdrawing Y removes its policy");
    need(has(run({{"--image", image}, {"--group", "gx"}}), "Recorded policy: stale"),
         "X's recorded policy relied on Y's, so it is stale once Y's is withdrawn");
    refuses([&] { run({{"--group", "gy"}, {"--withdraw", ""}}); });
}
// TwoGroups' reviews: X pairs its initializers and slots, Y has no roles.
d::ReplicatedPolicyReview group_review(const ProjectReadView& model, const std::shared_ptr<PeImage>& image,
                                       std::string_view group, ReplicatedPolicy policy = ReplicatedPolicy::Single)
{
    d::ReplicatedPolicyRequest r;
    r.policy = policy;
    if (group == "gx")
        r.pairs = {{"role-init-left", "role-init-right"}, {"role-slot-left", "role-slot-right"}};
    const auto data = d::review_replicated_data(model, image, StableId(group));
    const auto lifecycle = d::review_replicated_lifecycle(model, image, data);
    return d::review_replicated_policy(model, image, data, lifecycle, std::move(r));
}
// The generation a group's recorded policy is current under, or 0 when it is stale.
int generation(const ProjectReadView& model, const std::shared_ptr<PeImage>& image, std::string_view group,
               ReplicatedPolicy policy = ReplicatedPolicy::Single)
{
    try {
        return d::stored_replicated_policy_generation(model, image, group_review(model, image, group, policy));
    } catch (const ValidationError&) {
        return 0;
    }
}
// Y first: X's initializers read Y, so they compare equal once Y's policy is recorded.
void adopt_both(detail::RevisionEditor& editor, const std::shared_ptr<PeImage>& image,
                ReplicatedPolicy policy = ReplicatedPolicy::Single)
{
    const auto ack = policy == ReplicatedPolicy::Single ? all_ack() : ReplicatedPolicyAcknowledgements{};
    for (const auto* g : {"gy", "gx"})
        need(d::apply_replicated_policy_adoption(
                 editor,
                 d::prepare_replicated_policy_adoption(editor.draft(), image,
                                                       group_review(editor.draft(), image, g, policy), ack),
                 image),
             std::string(g) + "'s policy adopts");
}
// Rewrites both records with generation 1 digests, as a build before generation 2 wrote them.
void write_first_generation(detail::RevisionEditor& editor, const std::shared_ptr<PeImage>& image)
{
    for (const auto* g : {"gy", "gx"})
        editor.apply(d::replicated_policy_reseal(editor.draft(), group_review(editor.draft(), image, g), 1),
                     std::string("Write generation 1 for ") + g);
}
// A real change to the group's data: both Y copies shrink to their first four bytes, which still agree.
void shrink_y(Project& p)
{
    for (auto& s : p.symbols)
        if (s.id == "y-left" || s.id == "y-right")
            s.size = 4;
}
std::string run_cli(const fs::path& root, std::map<std::string, std::string> options)
{
    std::ostringstream out;
    auto* old = std::cout.rdbuf(out.rdbuf());
    struct Restore {
        std::streambuf* old;
        ~Restore() { std::cout.rdbuf(old); }
    } restore{old};
    const auto snapshot = load_project_snapshot(root / "project");
    (void)detail::run_replicated_cli(snapshot, options, [&](const ProjectChanges& changes, bool preview) {
        if (!preview)
            (void)commit_project_changes(snapshot, changes);
        return 0;
    });
    return out.str();
}
void write_bytes(const std::vector<std::byte>& bytes, const fs::path& path)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
std::string native_text(const fs::path& path)
{
    const auto text = path.u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}
bool contains(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }
// D20: names, historical range rows and allocations outside the group are not what its review decided. Renaming a
// module, a copy or the home initializer, removing a range row, splitting an unrelated allocation and moving two
// 4-byte alignment fills between modules with no copy, role or slot all leave both recorded policies current.
void unrelated_edits_stay_current(const fs::path& root)
{
    TwoGroups t;
    const auto code = t.p.contributions[0].section_id;
    t.p.modules.push_back({"other-a", "OtherA", "other_a.obj", "modules/other_a.toml"});
    t.p.modules.push_back({"other-b", "OtherB", "other_b.obj", "modules/other_b.toml"});
    t.p.contributions.push_back({"other-code", "other-a", code, Rva{0x1000}, 0x10, SectionKind::Code, 1});
    t.p.contributions.push_back({"fill-1", "other-a", code, Rva{0x1018}, 4, SectionKind::Code, 4});
    t.p.contributions.push_back({"fill-2", "other-a", code, Rva{0x1034}, 4, SectionKind::Code, 4});
    std::ranges::sort(t.p.contributions, {}, [](const auto& c) { return c.rva.value; });
    t.p.extra_tables.push_back({"ranges/idrange-00000000-100000000.csv", metadata_schema(MetadataKind::Range).header,
                                {{"range-left", "left", code, "0x1020", "0x1030", "false", "source", "1"}}});
    derive_format_state(t.p);
    save_project_new(t.p, root / "project");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    adopt_both(editor, t.image);
    need(generation(editor.draft(), t.image, "gx") == 2 && generation(editor.draft(), t.image, "gy") == 2,
         "Both policies are current under generation 2 once adopted");
    const auto find = [](auto& rows, std::string_view id) -> auto& {
        const auto at = std::ranges::find_if(rows, [&](const auto& row) { return row.id == id; });
        need(at != rows.end(), "Missing record " + std::string(id));
        return *at;
    };
    const std::vector<std::pair<std::string, std::function<void(Project&)>>> edits = {
        {"Rename a module with copies",
         [&](Project& p) {
             auto& m = find(p.modules, "left");
             m.name = "RenamedLeft";
             m.object_path = "renamed_left.obj";
         }},
        {"Rename a copy",
         [&](Project& p) {
             auto& s = find(p.symbols, "x-right");
             s.name = "?XRenamed@@3NB";
             s.display_name = "Renamed copy";
         }},
        {"Rename the home initializer",
         [&](Project& p) {
             auto& s = find(p.symbols, "init-left");
             s.name = "_$E_home_renamed";
             s.display_name = "Home initializer";
         }},
        {"Remove a range row",
         [](Project& p) {
             for (auto& table : p.extra_tables)
                 if (table.path.starts_with("ranges/"))
                     std::erase_if(table.rows, [](const auto& row) { return row[0] == "range-left"; });
         }},
        {"Split an unrelated allocation",
         [&](Project& p) {
             auto& c = find(p.contributions, "other-code");
             c.size = 8;
             auto second = c;
             second.id = "other-code-2";
             second.rva = Rva{0x1008};
             p.contributions.push_back(second);
         }},
        {"Move two alignment fills to another module",
         [&](Project& p) {
             find(p.contributions, "fill-1").module_id = "other-b";
             find(p.contributions, "fill-2").module_id = "other-b";
         }}};
    for (const auto& [label, edit] : edits) {
        editor.apply(label, edit);
        need(generation(editor.draft(), t.image, "gx") == 2 && generation(editor.draft(), t.image, "gy") == 2,
             "Both policies stay current after: " + label);
    }
    save(editor, root);
    detail::RevisionEditor reloaded(load_project_snapshot(root / "project"));
    need(generation(reloaded.draft(), t.image, "gx") == 2 && generation(reloaded.draft(), t.image, "gy") == 2,
         "Both policies stay current after Save and reload");
    // A real change still counts: the bytes and sizes of the copies.
    reloaded.apply("Shrink the Y copies", shrink_y);
    need(generation(reloaded.draft(), t.image, "gy") == 0, "A change to the copies makes the policy stale");
}
// The same for a unit: with copies recorded by comparison unit, renaming one leaves both recorded policies current.
// Per-unit policies, which compare each copy in its own unit.
void unit_rename_stays_current(const fs::path& root)
{
    TwoGroups t;
    t.p.comparison_units = {{"unit-left", "left", "Left unit", "left.obj", "src/left.cpp"},
                            {"unit-right", "right", "Right unit", "right.obj", "src/right.cpp"}};
    for (auto& table : t.p.extra_tables)
        for (auto& row : table.rows)
            if (row.size() == 6 && (row[1] == "replicated-copy-v1" || row[1] == "replicated-role-v1")) {
                auto j = Json::parse(row[5]);
                j["unit_kind"] = "unit";
                j["unit"] = "unit-" + j["unit"].get<std::string>();
                row[5] = j.dump();
            }
    derive_format_state(t.p);
    save_project_new(t.p, root / "project");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto per = ReplicatedPolicy::PerUnit;
    adopt_both(editor, t.image, per);
    need(generation(editor.draft(), t.image, "gx", per) == 2 && generation(editor.draft(), t.image, "gy", per) == 2,
         "Both per-unit policies are current once adopted");
    editor.apply("Rename a unit", [](Project& p) {
        const auto at = std::ranges::find(p.comparison_units, std::string("unit-left"), &ComparisonUnit::id);
        need(at != p.comparison_units.end(), "Missing unit");
        at->name = "Renamed unit";
        at->object_path = "renamed_unit.obj";
        at->translation_unit = "src/renamed.cpp";
    });
    need(generation(editor.draft(), t.image, "gx", per) == 2 && generation(editor.draft(), t.image, "gy", per) == 2,
         "Both policies stay current after a unit is renamed");
}
// A record written with the first formula still verifies, for the whole record, and goes stale on a real change.
void first_generation_records(const fs::path& root)
{
    TwoGroups t;
    save_project_new(t.p, root / "project");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    adopt_both(editor, t.image);
    write_first_generation(editor, t.image);
    need(generation(editor.draft(), t.image, "gy") == 1 && generation(editor.draft(), t.image, "gx") == 1,
         "Generation 1 records still verify");
    save(editor, root);
    detail::RevisionEditor reloaded(load_project_snapshot(root / "project"));
    need(generation(reloaded.draft(), t.image, "gy") == 1 && generation(reloaded.draft(), t.image, "gx") == 1,
         "Generation 1 records verify after Save and reload");
    const auto records = replicated_definitions(reloaded.draft());
    const auto y = std::ranges::find(records.reviews, std::string("gy"), &ReplicatedPolicyRecord::group);
    const auto review = group_review(reloaded.draft(), t.image, "gy");
    need(y != records.reviews.end() && y->data_digest == review.data_summary().dependency_digest_v1 &&
             y->data_digest != review.data_summary().dependency_digest,
         "The rewritten record stores the generation 1 data digest");
    // Mixed generations never verify: generation 2 data with generation 1 lifecycle and comparison digests, sealed
    // as adoption seals a record (Y has no pairs and no aliases).
    const auto sealed_with = [&](std::string_view key, const std::string& value) {
        auto p = reloaded.draft().materialize();
        std::string source, seal;
        for (auto& table : p.extra_tables)
            for (auto& row : table.rows)
                if (row.size() == 6 && row[1] == "replicated-policy-review-v1" && row[2] == "gy") {
                    auto j = Json::parse(row[5]);
                    if (!key.empty())
                        j[std::string(key)] = value;
                    row[5] = j.dump();
                    j["group"] = "gy";
                    j["pairs"] = Json::array();
                    seal = sha256(j.dump());
                    source = row[3];
                }
        for (auto& table : p.extra_tables)
            if (table.path == "sources.csv")
                for (auto& row : table.rows)
                    if (row[0] == source)
                        row[2] = seal;
        return p;
    };
    need(generation(view(sealed_with({}, {})), t.image, "gy") == 1, "A record sealed again unchanged still verifies");
    need(generation(view(sealed_with("data_digest", review.data_summary().dependency_digest)), t.image, "gy") == 0,
         "A record that mixes generations is stale");
    reloaded.apply("Shrink the Y copies", shrink_y);
    need(generation(reloaded.draft(), t.image, "gy") == 0, "A generation 1 record goes stale on a real change");
}
// diffzilla replicated --refresh: a current generation 1 record is rewritten in generation 2 and no row moves; a
// stale one is refused.
void refresh_command(const fs::path& root)
{
    TwoGroups t;
    save_project_new(t.p, root / "project");
    write_bytes(t.bytes, root / "original.exe");
    const auto image = native_text(root / "original.exe");
    {
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        adopt_both(editor, t.image);
        write_first_generation(editor, t.image);
        save(editor, root);
    }
    const auto listed = run_cli(root, {{"--image", image}});
    const auto preview = run_cli(root, {{"--image", image}, {"--refresh", ""}, {"--preview", ""}});
    need(contains(preview, "gx ?X@@3NB: would be refreshed to generation 2") &&
             contains(preview, "gy ?Y@@3NB: would be refreshed to generation 2") &&
             contains(preview, "Refreshes 2 of 2 recorded policies; rows that move in the reports: 0"),
         "The preview lists each record it refreshes and that no row moves");
    {
        detail::RevisionEditor unchanged(load_project_snapshot(root / "project"));
        need(generation(unchanged.draft(), t.image, "gx") == 1 && generation(unchanged.draft(), t.image, "gy") == 1,
             "A preview writes nothing");
    }
    const auto done = run_cli(root, {{"--image", image}, {"--refresh", ""}});
    need(contains(done, "gx ?X@@3NB: refreshed to generation 2"), "The refresh reports each record");
    {
        detail::RevisionEditor refreshed(load_project_snapshot(root / "project"));
        need(generation(refreshed.draft(), t.image, "gx") == 2 && generation(refreshed.draft(), t.image, "gy") == 2,
             "Both records are current under generation 2 after the refresh");
        const auto records = replicated_definitions(refreshed.draft());
        for (const auto& r : records.reviews) {
            const auto colon = r.provenance.rfind(':');
            const auto source = r.provenance.substr(0, colon);
            std::size_t sealed = 0;
            for (const auto& table : refreshed.draft().extra_tables())
                if (table.path == "sources.csv")
                    for (const auto& row : table.rows)
                        sealed += row[0] == source;
            need(sealed == 1, "Each refreshed record has its own sealing source");
        }
        std::size_t sources = 0;
        for (const auto& table : refreshed.draft().extra_tables())
            if (table.path == "sources.csv")
                sources += table.rows.size();
        need(sources == 3, "The refresh removed the old sealing sources");
    }
    need(run_cli(root, {{"--image", image}}) == listed, "The group list is the same after the refresh");
    const auto again = run_cli(root, {{"--image", image}, {"--refresh", ""}});
    need(contains(again, "already generation 2") && contains(again, "Nothing to refresh"),
         "A second refresh has nothing to do");
    {
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        write_first_generation(editor, t.image);
        editor.apply("Shrink the Y copies", shrink_y);
        save(editor, root);
    }
    refuses([&] { run_cli(root, {{"--image", image}, {"--refresh", ""}, {"--group", "gy"}}); });
    refuses([&] { run_cli(root, {{"--image", image}, {"--refresh", ""}}); });
    detail::RevisionEditor stale(load_project_snapshot(root / "project"));
    const auto records = replicated_definitions(stale.draft());
    const auto y = std::ranges::find(records.reviews, std::string("gy"), &ReplicatedPolicyRecord::group);
    need(y != records.reviews.end() &&
             y->data_digest != group_review(stale.draft(), t.image, "gy").data_summary().dependency_digest,
         "A refused refresh leaves the stale record as it was");
}
// The stale reason names the kind of fact that changed, and the details give each old and new value.
void stale_details(const fs::path& root)
{
    TwoGroups t;
    save_project_new(t.p, root / "project");
    write_bytes(t.bytes, root / "original.exe");
    const auto image = native_text(root / "original.exe");
    const std::string all = "address-identity,initialization,destruction,runtime-scope";
    run_cli(root, {{"--image", image}, {"--group", "gy"}, {"--adopt", all}});
    run_cli(root, {{"--image", image}, {"--group", "gx"}, {"--adopt", all}});
    {
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        editor.apply("Shrink the Y copies", shrink_y);
        save(editor, root);
    }
    const auto text = run_cli(root, {{"--image", image}, {"--group", "gy"}});
    need(contains(text, "Recorded policy: stale: its copies changed since review: sizes and bytes differ"),
         "The stale reason names the kinds of fact that changed");
    need(contains(text, "  size ?Y@@3NB (copy-y-left): was 8, now 4") &&
             contains(text, "  size ?Y@@3NB (copy-y-right): was 8, now 4") &&
             contains(text, "  bytes ?Y@@3NB (copy-y-left): was 000000000000f03f, now 00000000"),
         "The details give the old and new value of each copy fact that changed");
    need(!contains(text, "place ?Y@@3NB") && !contains(text, "member ?Y@@3NB"),
         "The details leave out facts that did not change");
    const auto listed = run_cli(root, {{"--image", image}});
    need(contains(listed, "stale: its copies changed since review: sizes and bytes differ"),
         "The group list gives the same reason");
    fs::remove_all(root / "project" / ".local" / "diffzilla" / "replicated");
    need(contains(run_cli(root, {{"--image", image}, {"--group", "gy"}}),
                  "The values this policy was reviewed with are not saved on this machine"),
         "Without the saved facts, the details say so");
}
// The generation a group's recorded policy is current under, reviewed with its recorded pairs, or 0 when stale.
int recorded_generation(const ProjectReadView& model, const std::shared_ptr<PeImage>& image, std::string_view group)
{
    const auto records = replicated_definitions(model);
    if (std::ranges::find(records.reviews, group, &ReplicatedPolicyRecord::group) == records.reviews.end())
        return 0;
    const auto review = d::review_recorded_replicated_policy(model, image, records, group, nullptr);
    return review ? d::stored_replicated_policy_generation(model, image, *review) : 0;
}
// A real change to every group's data that leaves each review passing: each copy's allocation records 16-byte
// alignment.
void realign(Project& p)
{
    for (auto& c : p.contributions)
        if (c.id.starts_with("y-owner") || c.id.starts_with("x-owner") || c.id.starts_with("z-owner"))
            c.alignment = 16;
}
// Saves the fixture, adopts `adopted` one at a time with the replicated command, then saves `change`.
void adopt_then_change(const fs::path& root, const TwoGroups& t, std::initializer_list<const char*> adopted,
                       const std::function<void(Project&)>& change)
{
    save_project_new(t.p, root / "project");
    write_bytes(t.bytes, root / "original.exe");
    const auto image = native_text(root / "original.exe");
    for (const auto* g : adopted)
        run_cli(root, {{"--image", image}, {"--group", g}, {"--adopt", "address-identity,initialization,destruction,runtime-scope"}});
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    editor.apply("A real change", change);
    save(editor, root);
}
// A change only to the alignment of the copies' allocations: the stale reason names alignments and the details give
// each old and new alignment. Facts saved before alignments were recorded still load and report no such change.
void alignment_stale_details(const fs::path& root)
{
    const TwoGroups t;
    adopt_then_change(root, t, {"gy"}, realign);
    const auto image = native_text(root / "original.exe");
    const auto text = run_cli(root, {{"--image", image}, {"--group", "gy"}});
    need(contains(text, "Recorded policy: stale: its copies changed since review: alignments differ"),
         "The stale reason names the alignment: " + text);
    need(contains(text, "  alignment ?Y@@3NB (copy-y-left): was 8, now 16") &&
             contains(text, "  alignment ?Y@@3NB (copy-y-right): was 8, now 16"),
         "The details give each old and new alignment: " + text);
    need(!contains(text, "allocation ?Y@@3NB") && !contains(text, "allocation fields ?Y@@3NB") &&
             !contains(text, "symbol fields ?Y@@3NB"),
         "The details leave out the facts that did not change");
    // The same facts as an older build saved them: the version 1 header and no alignment or field facts.
    std::size_t files = 0;
    for (const auto& entry : fs::directory_iterator(root / "project" / ".local" / "diffzilla" / "replicated")) {
        std::ifstream in(entry.path(), std::ios::binary);
        std::string line, older;
        std::getline(in, line);
        need(line == "diffzilla-replicated-facts-v2", "Facts are saved with the version 2 header");
        older = "diffzilla-replicated-facts-v1\n";
        while (std::getline(in, line))
            if (!line.starts_with("alignment\t") && !line.starts_with("allocation fields\t") &&
                !line.starts_with("symbol fields\t"))
                older += line + "\n";
        in.close();
        std::ofstream(entry.path(), std::ios::binary | std::ios::trunc) << older;
        ++files;
    }
    need(files != 0, "The adoption saved its facts");
    const auto older = run_cli(root, {{"--image", image}, {"--group", "gy"}});
    need(!contains(older, "not saved on this machine") && !contains(older, "alignment ?Y@@3NB"),
         "Facts saved without alignments load and report no alignment change: " + older);
    need(contains(older, "but no member, place, size, byte, allocation, alignment, allocation field, symbol field or "
                         "reference differs"),
         "Without the alignment facts, the reason says that no recorded fact differs: " + older);
}
std::string replaced(std::string text, std::string_view from, std::string_view to)
{
    for (auto at = text.find(from); at != text.npos; at = text.find(from, at + to.size()))
        text.replace(at, from.size(), to);
    return text;
}
// diffzilla replicated --all: Z reads X reads Y, and a real change makes all three stale while each review still
// passes. The preview lists each group with the groups it waits for; --readopt adopts all three as one undoable
// edit and prints what the preview printed.
void readopt_chain(const fs::path& root)
{
    const TwoGroups t(true);
    adopt_then_change(root, t, {"gy", "gx", "gz"}, realign);
    const auto image = native_text(root / "project" / ".." / "original.exe");
    {
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        for (const auto* g : {"gx", "gy", "gz"})
            need(recorded_generation(editor.draft(), t.image, g) == 0, std::string(g) + " is stale after the change");
    }
    const auto preview = run_cli(root, {{"--image", image}, {"--all", ""}, {"--preview", ""}});
    need(contains(preview, "gy ?Y@@3NB: stale (") &&
             contains(preview, "gx ?X@@3NB: stale (") && contains(preview, "gz ?Z@@3NB: stale ("),
         "The preview lists each stale group with its reason");
    need(contains(preview, "would be re-adopted in pass") && contains(preview, ", after group ?Y@@3NB") &&
             contains(preview, ", after group ?X@@3NB"),
         "X is re-adopted after Y, and Z after X");
    need(contains(preview, "Would re-adopt 3 of 3 stale recorded policies in "), "The preview counts the re-adoptions");
    need(run_cli(root, {{"--image", image}, {"--all", ""}}) == preview, "--all alone is the preview");
    {
        // One undoable edit in memory, and undo restores the stale records.
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        const auto before = replicated_definitions(editor.draft()).reviews;
        const auto plan = d::plan_replicated_policy_readoption(editor.draft(), t.image);
        need(plan.adopted() == 3 && plan.stale() == 3, "The plan re-adopts all three");
        need(!editor.is_dirty() && !editor.can_undo(), "Planning changes nothing");
        need(d::apply_replicated_policy_readoption(editor, plan, t.image), "The plan applies");
        need(editor.undo_labels() == std::vector<std::string>{"Re-adopt 3 replicated policies"},
             "The re-adoption is one undoable edit");
        for (const auto* g : {"gx", "gy", "gz"})
            need(recorded_generation(editor.draft(), t.image, g) == 2, std::string(g) + " is current once re-adopted");
        need(editor.undo() && !editor.is_dirty(), "Undo restores the saved project");
        const auto after = replicated_definitions(editor.draft()).reviews;
        need(after.size() == before.size(), "Undo restores the records");
        for (std::size_t n = 0; n < after.size(); ++n)
            need(after[n].id == before[n].id && after[n].data_digest == before[n].data_digest &&
                     after[n].comparison_digest == before[n].comparison_digest,
                 "Undo restores each record");
        for (const auto* g : {"gx", "gy", "gz"})
            need(recorded_generation(editor.draft(), t.image, g) == 0, std::string(g) + " is stale again after undo");
    }
    {
        detail::RevisionEditor unchanged(load_project_snapshot(root / "project"));
        need(recorded_generation(unchanged.draft(), t.image, "gy") == 0, "A preview writes nothing");
    }
    const auto done = run_cli(root, {{"--image", image}, {"--all", ""}, {"--readopt", ""}});
    need(done == replaced(replaced(preview, "would be re-adopted", "re-adopted"), "Would re-adopt ", "Re-adopts "),
         "The re-adoption gives what the preview showed");
    detail::RevisionEditor saved(load_project_snapshot(root / "project"));
    for (const auto* g : {"gx", "gy", "gz"})
        need(recorded_generation(saved.draft(), t.image, g) == 2, std::string(g) + " is current after Save");
    const auto again = run_cli(root, {{"--image", image}, {"--all", ""}, {"--preview", ""}});
    need(contains(again, "gz ?Z@@3NB: current") && contains(again, "No recorded policy is stale"),
         "Nothing is stale afterwards");
    need(run_cli(root, {{"--image", image}, {"--all", ""}, {"--readopt", ""}}) == again,
         "A second re-adoption has nothing to do");
}
// A group whose review fails stays stale and is listed with its reason; the others are still re-adopted.
void readopt_leaves_failing_groups(const fs::path& root)
{
    const TwoGroups t(true);
    adopt_then_change(root, t, {"gy", "gx", "gz"}, [](Project& p) {
        realign(p);
        for (auto& s : p.symbols)
            if (s.id == "z-right")
                s.size = 4;
    });
    const auto image = native_text(root / "original.exe");
    const auto preview = run_cli(root, {{"--image", image}, {"--all", ""}, {"--preview", ""}});
    need(contains(preview, "gz ?Z@@3NB: stale (") && contains(preview, "its review is refused: ") &&
             contains(preview, "; left stale"),
         "The failing group is listed with its reason");
    need(contains(preview, "Would re-adopt 2 of 3 stale recorded policies") && contains(preview, "1 left stale"),
         "The summary counts the group left stale");
    const auto done = run_cli(root, {{"--image", image}, {"--all", ""}, {"--readopt", ""}});
    need(contains(done, "Re-adopts 2 of 3"), "The others are re-adopted");
    detail::RevisionEditor saved(load_project_snapshot(root / "project"));
    need(recorded_generation(saved.draft(), t.image, "gy") == 2 && recorded_generation(saved.draft(), t.image, "gx") == 2,
         "Y and X are current");
    need(recorded_generation(saved.draft(), t.image, "gz") == 0, "Z stays stale");
}
// A group without a review record is never adopted here: a new group needs its own review (D21).
void readopt_skips_unrecorded_groups(const fs::path& root)
{
    const TwoGroups t(true);
    adopt_then_change(root, t, {"gy", "gx"}, realign);
    const auto image = native_text(root / "original.exe");
    const auto done = run_cli(root, {{"--image", image}, {"--all", ""}, {"--readopt", ""}});
    need(contains(done, "gz ?Z@@3NB: no policy recorded; review it and adopt it on its own") &&
             contains(done, "Re-adopts 2 of 2 stale recorded policies"),
         "The group without a record is listed and left out");
    const auto records = replicated_definitions(load_project_snapshot(root / "project").project());
    need(records.reviews.size() == 2 &&
             std::ranges::find(records.reviews, std::string("gz"), &ReplicatedPolicyRecord::group) == records.reviews.end(),
         "No record is written for the group without one");
}
// A group whose roles read a group without a current single policy waits for it, and adopting it alone is refused
// with the group to adopt first.
void readopt_waits_and_single_refusal(const fs::path& root)
{
    const TwoGroups t;
    save_project_new(t.p, root / "project");
    write_bytes(t.bytes, root / "original.exe");
    const auto image = native_text(root / "original.exe");
    const std::string all = "address-identity,initialization,destruction,runtime-scope";
    const auto refusal = [&] {
        try {
            run_cli(root, {{"--image", image}, {"--group", "gx"}, {"--adopt", all}});
        } catch (const ValidationError& e) {
            return std::string(e.what());
        }
        return std::string();
    };
    const std::string first = "selected role comparison is incomplete or differs; it reads group ?Y@@3NB, which has "
                              "no current single policy: adopt group ?Y@@3NB first";
    need(contains(refusal(), first), "Adopting X before Y is refused with the group to adopt first");
    run_cli(root, {{"--image", image}, {"--group", "gy"}, {"--adopt", all}});
    run_cli(root, {{"--image", image}, {"--group", "gx"}, {"--adopt", all}});
    {
        // Y's copies no longer agree, so its review fails, and X's initializers read two different Ys again.
        detail::RevisionEditor editor(load_project_snapshot(root / "project"));
        editor.apply("Shrink one Y copy", [](Project& p) {
            for (auto& s : p.symbols)
                if (s.id == "y-right")
                    s.size = 4;
        });
        save(editor, root);
    }
    const auto preview = run_cli(root, {{"--image", image}, {"--all", ""}, {"--preview", ""}});
    need(contains(preview, "gy ?Y@@3NB: stale (") && contains(preview, "its review is refused: "),
         "Y's review fails");
    need(contains(preview, "gx ?X@@3NB: stale (") &&
             contains(preview, "waiting for group ?Y@@3NB, which has no current single policy; left stale"),
         "X waits for Y");
    need(contains(preview, "No stale recorded policy passes its review again; 2 left stale"), "Nothing would be re-adopted");
    refuses([&] { run_cli(root, {{"--image", image}, {"--all", ""}, {"--readopt", ""}}); });
    need(contains(refusal(), first), "Adopting X alone names Y while Y's policy is stale");
}
void workflow(const fs::path& directory)
{
    Fixture f;
    const auto root = directory / "project";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto initial = editor.base().project().digest;
    const auto captured = review(editor.draft(), f.image);
    refuses([&] { d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, {}); });
    need(!editor.is_dirty() && !editor.can_undo(), "Refused preparation changed history");
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack());
    need(planned.summary().changed && planned.summary().correspondences == 5, "Preparation omitted reviewed roles");
    need(d::apply_replicated_policy_adoption(editor, planned, f.image), "Prepared policy did not adopt");
    const auto records = replicated_definitions(editor.draft());
    need(editor.draft().required_features().at("replicated-definitions") == 1 && records.reviews.size() == 1 &&
             records.correspondences.size() == 5 && records.groups[0].verification_digest.empty(),
         "Adoption did not persist closed review knowledge separately from output authority");
    need(editor.undo_labels().size() == 1 && editor.undo() && !editor.is_dirty() &&
             editor.draft().required_features().at("replicated-definitions") == 1,
         "Adoption undo was not one group");
    need(editor.redo() && replicated_definitions(editor.draft()).reviews[0].id == planned.summary().review,
         "Redo changed review identities");
    auto current = review(editor.draft(), f.image);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, current), "Adopted review immediately stale");
    const auto noop = d::prepare_replicated_policy_adoption(editor.draft(), f.image, current, all_ack());
    const auto labels = editor.undo_labels();
    need(!noop.summary().changed && !d::apply_replicated_policy_adoption(editor, noop, f.image) &&
             editor.undo_labels() == labels,
         "No-op adoption wrote history");
    // D20: a name is not what the review decided, so a rename leaves it current; the evidence it cites is.
    editor.apply("Change a mapped name", [](Project& p) {
        auto at = std::ranges::find(p.symbols, std::string("a"), &ProjectSymbol::id);
        need(at != p.symbols.end(), "Missing member");
        at->display_name = "Changed display";
    });
    refuses([&] { d::apply_replicated_policy_adoption(editor, noop, f.image); });
    current = review(editor.draft(), f.image);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, current), "A changed name made the review stale");
    need(editor.undo(), "Cannot restore reviewed mapping");
    editor.apply("Change the cited declarations", [](Project& p) {
        for (auto& table : p.extra_tables)
            if (table.path == "sources.csv")
                for (auto& row : table.rows)
                    if (row[0] == "source")
                        row[2] = sha256("changed declarations");
    });
    current = review(editor.draft(), f.image);
    need(!d::stored_replicated_policy_current(editor.draft(), f.image, current),
         "Changed mapping retained current review");
    need(editor.undo(), "Cannot restore reviewed mapping");
    const auto config = parse_diff_configuration({{"diff.toml", "schema_version = 1\npadding = 'report'\n"}});
    editor.update_diff_configuration("Change diff preferences", config);
    current = review(editor.draft(), f.image);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, current),
         "Diff settings invalidated mapping review");
    save(editor, root);
    need(editor.base().project().digest != initial && !editor.is_dirty(),
         "Explicit save did not adopt a new full identity");
    current = review(editor.draft(), f.image);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, current), "Saved/reloaded review is stale");
    const auto single_ids = replicated_definitions(editor.draft()).correspondences;
    const auto per = review(editor.draft(), f.image, request(ReplicatedPolicy::PerUnit));
    const auto change = d::prepare_replicated_policy_adoption(editor.draft(), f.image, per, {});
    need(d::apply_replicated_policy_adoption(editor, change, f.image), "Per-unit policy did not adopt");
    const auto keep = review(editor.draft(), f.image, request(ReplicatedPolicy::PerUnit));
    need(d::stored_replicated_policy_current(editor.draft(), f.image, keep), "Changed policy immediately stale");
    const auto per_ids = replicated_definitions(editor.draft()).correspondences;
    need(per_ids.size() == single_ids.size(), "Policy switch lost correspondence identities");
    for (const auto& pair : single_ids)
        need(std::ranges::any_of(per_ids, [&](const auto& p) { return p.id == pair.id; }),
             "Policy refresh replaced a stable correspondence ID");
    save(editor, root);
    // A settings-only writer must still defeat an older full-snapshot save.
    detail::RevisionEditor stale(editor.base());
    stale.apply("Stale descriptive edit", [](Project& p) { p.name = "Stale"; });
    auto pending = stale.prepare_save("Stale save");
    editor.update_diff_configuration(
        "Another diff preference",
        parse_diff_configuration({{"diff.toml", "schema_version = 1\npadding = 'ignore'\n"}}));
    const auto mapping = editor.base().project().mapping_digest;
    save(editor, root);
    need(editor.base().project().mapping_digest == mapping, "Settings-only save changed mapping identity");
    const auto latest = editor.base().project().digest;
    refuses([&] { (void)commit_project_changes(stale.base(), pending); });
    need(load_project_snapshot(root).project().digest == latest, "Stale writer changed the saved project");
}
void missing_home_and_outside(const fs::path& directory)
{
    Fixture f;
    std::erase_if(f.evidence(), [](const auto& row) {
        return row[1] == "replicated-role-v1" && Json::parse(row[5])["copy"] == "copy-a";
    });
    const auto root = directory / "no-home";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    auto req = request();
    req.pairs.clear();
    const auto captured = review(editor.draft(), f.image, req);
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack());
    need(d::apply_replicated_policy_adoption(editor, planned, f.image), "No-home declared lifecycle policy refused");
    need(replicated_definitions(editor.draft()).reviews[0].suppress_all_initializers,
         "Suppressed declared initialization was not persisted");
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image, req)),
         "No-home review did not remain current");
    save(editor, root);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image, req)),
         "No-home review became stale after Save/reload");
    f = Fixture{};
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x4010c1);
    f.refresh();
    f.p.references.push_back(
        {"outside-link", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, "dtor-b", 1, Rva{0x10c1}});
    const auto model = view(f.p);
    const auto outside = review(model, f.image);
    need(outside.summary().comparisons_complete && outside.summary().corresponding_roles_equal &&
             !outside.summary().known_consumer_closed,
         "Outside fixture lost its dependency");
    refuses([&] { d::prepare_replicated_policy_adoption(model, f.image, outside, all_ack()); });
}
void unrelated_reviews(const fs::path& directory)
{
    Fixture f;
    const auto bss = std::ranges::find(f.p.contributions, std::string("data-a"), &Contribution::id);
    need(bss != f.p.contributions.end(), "Missing BSS section");
    const auto section = bss->section_id;
    f.p.contributions.push_back({"other-data-a", "left", section, Rva{0x3040}, 8, SectionKind::Bss, 4});
    f.p.contributions.push_back({"other-data-b", "right", section, Rva{0x3060}, 8, SectionKind::Bss, 4});
    f.p.symbols.push_back(
        {"other-value-a", "_OtherA", {}, "other-data-a", Rva{0x3040}, SymbolBinding::Local, SymbolKind::Data, 8});
    f.p.symbols.push_back(
        {"other-value-b", "_OtherB", {}, "other-data-b", Rva{0x3060}, SymbolBinding::Local, SymbolKind::Data, 8});
    f.evidence().push_back(
        {"other-group", "replicated-definition-v1", "other-value-a", "source", "1",
         R"({"version":1,"linkage":"_Other","home":"other-copy-a","policy":"per-unit","verification_digest":""})"});
    f.evidence().push_back({"other-copy-a", "replicated-copy-v1", "other-value-a", "source", "1",
                            R"({"version":1,"group":"other-group","unit_kind":"module","unit":"left"})"});
    f.evidence().push_back({"other-copy-b", "replicated-copy-v1", "other-value-b", "source", "1",
                            R"({"version":1,"group":"other-group","unit_kind":"module","unit":"right"})"});
    const auto root = directory / "unrelated";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    auto first = review(editor.draft(), f.image);
    auto proposed = d::prepare_replicated_policy_adoption(editor.draft(), f.image, first, all_ack());
    need(d::apply_replicated_policy_adoption(editor, proposed, f.image), "First review did not adopt");
    d::ReplicatedPolicyRequest second;
    second.policy = ReplicatedPolicy::Single;
    const auto other = review(editor.draft(), f.image, second, "other-group");
    proposed = d::prepare_replicated_policy_adoption(editor.draft(), f.image, other, all_ack());
    need(d::apply_replicated_policy_adoption(editor, proposed, f.image), "Other review did not adopt");
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image)),
         "Unrelated policy-choice source invalidated a reviewed group");
    need(d::stored_replicated_policy_current(editor.draft(), f.image,
                                             review(editor.draft(), f.image, second, "other-group")),
         "Second reviewed group is stale");
    save(editor, root);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image)),
         "Saving another group invalidated a reviewed group");
    auto definitions = replicated_definitions(editor.draft());
    auto old = std::ranges::find(definitions.reviews, std::string("group"), &ReplicatedPolicyRecord::group);
    need(old != definitions.reviews.end(), "Missing first review");
    const auto shared_source = old->provenance.substr(0, old->provenance.rfind(':'));
    editor.apply("Reuse provenance in mapping", [&](Project& p) {
        auto at = std::ranges::find(p.symbols, std::string("a"), &ProjectSymbol::id);
        need(at != p.symbols.end(), "Missing member");
        at->provenance = shared_source + ":1";
    });
    proposed =
        d::prepare_replicated_policy_adoption(editor.draft(), f.image, review(editor.draft(), f.image), all_ack());
    need(d::apply_replicated_policy_adoption(editor, proposed, f.image), "Shared-source refresh did not adopt");
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image)),
         "Shared-source refresh became stale");
    editor.apply("Change shared source", [&](Project& p) {
        bool changed = false;
        for (auto& table : p.extra_tables)
            if (table.path == "sources.csv")
                for (auto& row : table.rows)
                    if (row[0] == shared_source) {
                        row[2] = sha256("changed original provenance");
                        changed = true;
                    }
        need(changed, "Refresh deleted provenance still used by a mapping symbol");
    });
    need(!d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image)),
         "Source used by original mapping evidence was incorrectly excluded from freshness");
}
void native_storage(const fs::path& directory)
{
    Fixture f;
    f.native_storage();
    f.role("home-native", "copy-a", "initializer-helper", "register", "role-helper-a", "common");
    f.role("home-table", "copy-a", "initializer-storage", "table", "home-native", "common");
    f.prove_native_storage();
    auto req = request();
    req.pairs.push_back({"home-native", "native-helper"});
    req.pairs.push_back({"home-table", "native-table"});
    const auto root = directory / "native";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto captured = review(editor.draft(), f.image, req);
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack());
    need(d::apply_replicated_policy_adoption(editor, planned, f.image), "Native-storage policy did not adopt");
    save(editor, root);
    need(d::stored_replicated_policy_current(editor.draft(), f.image, review(editor.draft(), f.image, req)),
         "Native-storage review did not survive Save/reload");
}
#ifdef DIFFZILLA_ADOPTION_FAILURE_TEST
Json adoption_signature(const d::ReplicatedPolicyAdoption& p)
{
    const auto& s = p.summary();
    Json aliases = Json::array();
    for (const auto& a : s.aliases)
        aliases.push_back({a.choice.alias, a.choice.copy, a.choice.linkage, a.home_symbol, a.original_name,
                           a.original_start.value, a.home_start.value, a.size, static_cast<int>(a.original_binding),
                           a.representative});
    return {{"aliases", aliases},
            {"group", s.group},
            {"review", s.review},
            {"source", s.source},
            {"policy", static_cast<int>(s.policy)},
            {"image", s.image_sha256},
            {"data", s.data_digest},
            {"lifecycle", s.lifecycle_digest},
            {"comparison", s.comparison_digest},
            {"count", s.correspondences},
            {"changed", s.changed}};
}
void faults(const fs::path& directory)
{
    using namespace diffzilla::benchmark;
    Fixture f;
    const auto root = directory / "faults";
    save_project_new(f.p, root);
    write_image(f, root);
    const auto snapshot = load_project_snapshot(root);
    detail::RevisionEditor base(snapshot);
    const auto captured = review(base.draft(), f.image);
    const auto operation = [&] {
        return d::prepare_replicated_policy_adoption(base.draft(), f.image, captured, all_ack());
    };
    begin_allocations();
    const auto expected_plan = operation();
    const auto count = end_allocations().calls;
    const auto expected = adoption_signature(expected_plan);
    std::size_t refused = 0, recovered = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<d::ReplicatedPolicyAdoption> value;
        fail_allocation_after(n);
        try {
            value = operation();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const bool triggered = end_allocation_failure();
        need(triggered, "Unreached preparation allocation");
        if (!value) {
            ++refused;
            continue;
        }
        need(adoption_signature(*value) == expected, "Allocation fault changed completed adoption preparation");
        ++recovered;
    }
    need(refused && !base.is_dirty() && !base.can_undo(), "Preparation fault altered history");
    std::cout << "Policy preparation: " << count << " positions; " << refused << " refusals; " << recovered
              << " identical results\n";
    const auto measure = [&](detail::RevisionEditor& editor, const d::ReplicatedPolicyAdoption& plan) {
        return d::apply_replicated_policy_adoption(editor, plan, f.image);
    };
    detail::RevisionEditor baseline(snapshot);
    auto plan =
        d::prepare_replicated_policy_adoption(baseline.draft(), f.image, review(baseline.draft(), f.image), all_ack());
    begin_allocations();
    need(measure(baseline, plan), "Missing successful adoption");
    const auto apply_count = end_allocations().calls;
    refused = 0;
    recovered = 0;
    for (std::uint64_t n = 0; n < apply_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        auto prepared =
            d::prepare_replicated_policy_adoption(editor.draft(), f.image, review(editor.draft(), f.image), all_ack());
        bool success = false;
        fail_allocation_after(n);
        try {
            success = measure(editor, prepared);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        const bool triggered = end_allocation_failure();
        need(triggered, "Unreached adoption allocation");
        if (success) {
            need(editor.can_undo() && editor.undo_labels().size() == 1 &&
                     replicated_definitions(editor.draft()).reviews.size() == 1,
                 "Recovered adoption lost its single history group");
            ++recovered;
        } else {
            need(!editor.can_undo() && !editor.is_dirty() &&
                     editor.draft().required_features().at("replicated-definitions") == 1,
                 "Failed adoption changed draft or history");
            ++refused;
        }
    }
    need(refused && load_project_snapshot(root).project().digest == snapshot.project().digest,
         "In-memory allocation replay wrote the project");
    std::cout << "Policy adoption: " << apply_count << " positions; " << refused << " atomic refusals; " << recovered
              << " complete results\n";
}
#endif

void stale_dependencies(const fs::path& directory)
{
    Fixture f;
    const auto root = directory / "fences";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto captured = review(editor.draft(), f.image);
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack());
    Fixture other;
    other.body(0x10e0, {0x90, 0xc3});
    other.refresh();
    refuses([&] { d::apply_replicated_policy_adoption(editor, planned, other.image); });
    need(!editor.is_dirty() && !editor.can_undo(), "Changed image adopted reviewed choices");
    need(!d::stored_replicated_policy_current(editor.draft(), other.image, captured),
         "Foreign image retained review freshness");
    need(d::apply_replicated_policy_adoption(editor, planned, f.image), "Fresh image adoption failed");
    save(editor, root);
    const auto base = editor.base();
    const auto initial = base.project().digest;
    {
        detail::RevisionEditor changed(base);
        changed.apply("Change correspondence provenance", [](Project& p) {
            bool found = false;
            for (auto& table : p.extra_tables)
                if (table.path.starts_with("evidence/"))
                    for (auto& row : table.rows)
                        if (row[1] == "replicated-policy-pair-v1") {
                            row[3] = "source";
                            row[4] = "1";
                            found = true;
                            break;
                        }
            need(found, "Missing correspondence provenance control");
        });
        need(!d::stored_replicated_policy_current(changed.draft(), f.image, review(changed.draft(), f.image)),
             "Changed correspondence provenance retained a sealed policy review");
    }
    {
        detail::RevisionEditor changed(base);
        changed.apply("Replace role with identical native definition", [](Project& p) {
            for (auto& table : p.extra_tables)
                if (table.path.starts_with("evidence/"))
                    for (auto& row : table.rows)
                        if (row[0] == "role-storage-b")
                            row[0] = "replacement-storage";
        });
        auto selected = request();
        for (auto& pair : selected.pairs)
            if (pair.member == "role-storage-b")
                pair.member = "replacement-storage";
        const auto records = replicated_definitions(changed.draft());
        need(std::ranges::any_of(records.correspondences,
                                 [](const auto& pair) { return pair.member == "role-storage-b"; }),
             "Role replacement rewrote historical correspondence identity");
        need(!d::stored_replicated_policy_current(changed.draft(), f.image, review(changed.draft(), f.image, selected)),
             "Replacement role inherited the deleted role's acknowledgement");
    }
    {
        detail::RevisionEditor changed(base);
        changed.apply("Remove a declared slot role", [](Project& p) {
            for (auto& table : p.extra_tables)
                if (table.path.starts_with("evidence/"))
                    std::erase_if(table.rows, [](const auto& row) { return row[0] == "role-slot-b"; });
        });
        auto selected = request();
        std::erase_if(selected.pairs, [](const auto& pair) { return pair.member == "role-slot-b"; });
        need(!d::stored_replicated_policy_current(changed.draft(), f.image, review(changed.draft(), f.image, selected)),
             "Deleted slot left its prior policy acknowledgement current");
    }
    {
        detail::RevisionEditor changed(base);
        const auto before = changed.draft();
        std::size_t callbacks = 0;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase != "replicated-policy-adoption-ready")
                return;
            ++callbacks;
            changed.apply("Edit while review is delivered", [](Project& project) { project.name = "New name"; });
        };
        const auto pending = d::prepare_replicated_policy_adoption(
            before, f.image, review(before, f.image, request(ReplicatedPolicy::PerUnit)), {}, &control);
        need(callbacks == 1 && changed.undo_labels().size() == 1,
             "Sealed review callback did not retain the live edit");
        refuses([&] { d::apply_replicated_policy_adoption(changed, pending, f.image); });
        need(changed.undo_labels().size() == 1 && changed.draft().name() == "New name",
             "Stale adoption overwrote a callback edit");
    }
    need(load_project_snapshot(root).project().digest == initial, "Stale review controls changed saved metadata");
}

void alias_workflow(const fs::path& directory)
{
    auto bytes = testing::DiffReplicaFixture::image_bytes();
    testing::put32(bytes, 0x202, 0x402122);
    const auto image = std::make_shared<const PeImage>(parse_pe(bytes));
    auto project = testing::DiffReplicaFixture::mapping(*image);
    project.schema_version = 3;
    project.required_features["replicated-definitions"] = 1;
    for (auto& symbol : project.symbols)
        if (symbol.id == "copy-a" || symbol.id == "copy-b")
            symbol.name = symbol.id == "copy-a" ? "_PrivateA" : "_PrivateB";
    project.symbols.push_back(
        {"alias-a", "_LocalA", {}, "data-a", Rva{0x2101}, SymbolBinding::Local, SymbolKind::Data, 2});
    project.symbols.push_back(
        {"alias-b", "_LocalB", {}, "data-b", Rva{0x2121}, SymbolBinding::Local, SymbolKind::Data, 2});
    project.references.front().target_id = "alias-b";
    project.references.front().addend = 1;
    project.references.front().observed_target = Rva{0x2122};
    project.extra_tables = {{"sources.csv",
                             metadata_schema(MetadataKind::Source).header,
                             {{"source", "Original data declarations", sha256("original data declarations"), "1"}}},
                            {"evidence/group.csv",
                             metadata_schema(MetadataKind::Evidence).header,
                             {{"group", "replicated-definition-v1", "copy-a", "source", "1",
                               Json{{"version", 1},
                                    {"linkage", "_Shared"},
                                    {"home", "member-a"},
                                    {"policy", "single"},
                                    {"verification_digest", ""}}
                                   .dump()},
                              {"member-a", "replicated-copy-v1", "copy-a", "source", "1",
                               R"({"version":1,"group":"group","unit_kind":"module","unit":"a"})"},
                              {"member-b", "replicated-copy-v1", "copy-b", "source", "1",
                               R"({"version":1,"group":"group","unit_kind":"module","unit":"b"})"}}}};
    const auto root = directory / "aliases";
    save_project_new(project, root);
    testing::DiffReplicaFixture::write(directory / "aliases.exe", bytes);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto initial_digest = editor.base().project().digest;
    const auto original_reference = editor.draft().references()[0];
    const auto captured = review(editor.draft(), image, {ReplicatedPolicy::Single, {}});
    const std::vector<d::ReplicatedAliasChoice> choices{{"alias-b", "member-b", "_PlacedB"},
                                                        {"alias-a", "member-a", "_PlacedA"}};
    refuses([&] { d::prepare_replicated_policy_adoption(editor.draft(), image, captured, all_ack()); });
    const auto prepare = [&](auto selected) {
        return d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, captured, all_ack(),
                                                                  std::move(selected));
    };
    auto bad = choices;
    bad.pop_back();
    refuses([&] { prepare(bad); });
    bad = choices;
    bad[0].copy = "member-a";
    refuses([&] { prepare(bad); });
    bad = choices;
    bad.push_back(bad.front());
    refuses([&] { prepare(bad); });
    bad = choices;
    bad[0].linkage = bad[1].linkage;
    const auto merged = prepare(bad);
    need(merged.summary().aliases.size() == 2 && merged.summary().aliases[0].representative == "alias-a" &&
             merged.summary().aliases[1].representative == "alias-a",
         "Explicit equal-name aliases lost their home representative");
    for (const bool offset : {false, true}) {
        auto conflict = editor.draft().materialize();
        const auto a = std::ranges::find(conflict.symbols, std::string("alias-a"), &ProjectSymbol::id);
        need(a != conflict.symbols.end(), "Missing conflicting alias");
        if (offset)
            a->rva = Rva{0x2100};
        else
            a->size = 1;
        const auto model = view(conflict);
        const auto reviewed = review(model, image, {ReplicatedPolicy::Single, {}});
        refuses([&] { d::prepare_replicated_policy_adoption_with_aliases(model, image, reviewed, all_ack(), bad); });
    }
    bad = choices;
    bad[0].linkage = "_Shared";
    refuses([&] { prepare(bad); });
    bad = choices;
    bad[0].alias.assign(4097, 'x');
    refuses([&] { prepare(bad); });
    bad = choices;
    bad[0].linkage = "__real@3f800000";
    refuses([&] { prepare(bad); });
    bad = choices;
    bad[0].linkage = "??_C@not-proven";
    refuses([&] { prepare(bad); });
    need(!editor.can_undo() && !editor.is_dirty(), "Refused alias choices mutated the draft");

    std::stop_source alias_stop;
    NativeTaskControl cancelled;
    cancelled.stop_token = alias_stop.get_token();
    cancelled.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "replicated-policy-adoption-ready")
            alias_stop.request_stop();
    };
    bool was_cancelled = false;
    try {
        d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, captured, all_ack(), choices,
                                                           &cancelled);
    } catch (const TaskCancelled&) {
        was_cancelled = true;
    }
    need(was_cancelled && !editor.can_undo(), "Cancelled alias review changed history");
    const auto planned = prepare(choices);
    need(planned.summary().aliases.size() == 2 && planned.summary().aliases[0].choice.alias == "alias-a" &&
             planned.summary().aliases[1].original_name == "_LocalB" &&
             planned.summary().aliases[1].original_start == Rva{0x2121} &&
             planned.summary().aliases[1].home_start == Rva{0x2101} && planned.summary().aliases[1].size == 2 &&
             planned.summary().aliases[1].original_binding == SymbolBinding::Local,
         "Review omitted alias geometry/name/visibility consequences");
    need(d::apply_replicated_policy_adoption(editor, planned, image), "Alias review did not adopt");
    auto records = replicated_definitions(editor.draft());
    need(records.aliases.size() == 2 && editor.draft().required_features().at("replicated-definitions") == 1,
         "Alias records did not upgrade native knowledge");
    const auto alias_ids = records.aliases;
    auto current = review(editor.draft(), image, {ReplicatedPolicy::Single, {}});
    need(d::stored_replicated_policy_current(editor.draft(), image, current), "Fresh alias choices are stale");
    const auto noop =
        d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, current, all_ack(), choices);
    need(!noop.summary().changed && !d::apply_replicated_policy_adoption(editor, noop, image) &&
             editor.undo_labels().size() == 1,
         "Reordered alias choices churned history");
    const auto& ref = editor.draft().references()[0];
    need(ref.target_id == original_reference.target_id && ref.addend == original_reference.addend &&
             ref.observed_target == original_reference.observed_target && ref.state == original_reference.state,
         "Alias adoption rewrote canonical signed reference arithmetic");
    need(editor.undo() && !editor.is_dirty() && replicated_definitions(editor.draft()).aliases.empty() &&
             editor.draft().required_features().at("replicated-definitions") == 1 && editor.redo(),
         "Alias decisions did not undo/redo atomically");
    save(editor, root);
    need(editor.base().project().digest != initial_digest &&
             d::stored_replicated_policy_current(editor.draft(), image,
                                                 review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Alias save/reload lost reviewed identity");
    editor.apply("Tamper with saved alias choice", [](Project& p) {
        for (auto& table : p.extra_tables)
            for (auto& row : table.rows)
                if (row.size() == 6 && row[1] == "replicated-policy-alias-v1") {
                    auto j = Json::parse(row[5]);
                    j["linkage"] = "_Unreviewed";
                    row[5] = j.dump();
                    return;
                }
    });
    need(!d::stored_replicated_policy_current(editor.draft(), image,
                                              review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Unsealed alias change retained current review");
    need(editor.undo(), "Cannot undo alias tamper");
    editor.apply("Move alias", [](Project& p) {
        const auto at = std::ranges::find(p.symbols, std::string("alias-b"), &ProjectSymbol::id);
        need(at != p.symbols.end(), "Missing alias");
        at->rva = Rva{0x2122};
        at->size = 1;
    });
    need(!d::stored_replicated_policy_current(editor.draft(), image,
                                              review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Moved alias retargeted a saved placement");
    need(editor.undo(), "Cannot undo alias move");
    current = review(editor.draft(), image, {ReplicatedPolicy::Single, {}});
    auto renamed = choices;
    renamed[0].linkage = "_FinalB";
    const auto refresh =
        d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, current, all_ack(), renamed);
    need(d::apply_replicated_policy_adoption(editor, refresh, image), "Alias output rename failed");
    records = replicated_definitions(editor.draft());
    for (const auto& old : alias_ids) {
        const auto found = std::ranges::find(records.aliases, old.alias, &ReplicatedAliasPlacement::alias);
        need(found != records.aliases.end() && found->id == old.id, "Alias refresh replaced stable identity");
    }

    const auto before_merge = replicated_definitions(editor.draft()).aliases;
    auto joined = renamed;
    for (auto& a : joined)
        a.linkage = "_Joint";
    const auto merge_review = review(editor.draft(), image, {ReplicatedPolicy::Single, {}});
    const auto merge =
        d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, merge_review, all_ack(), joined);
    need(d::apply_replicated_policy_adoption(editor, merge, image), "Coalescing did not adopt atomically");
    for (const auto& a : replicated_definitions(editor.draft()).aliases) {
        const auto old = std::ranges::find(before_merge, a.alias, &ReplicatedAliasPlacement::alias);
        need(old != before_merge.end() && old->id == a.id && a.linkage == "_Joint",
             "Coalescing lost a stable original placement identity");
    }
    need(d::stored_replicated_policy_current(editor.draft(), image,
                                             review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Coalesced acknowledgement is stale");
    editor.apply("Remove one coalesced member", [](Project& p) {
        for (auto& t : p.extra_tables)
            if (t.path.starts_with("evidence/")) {
                const auto a = std::ranges::find_if(
                    t.rows, [](const auto& r) { return r.size() == 6 && r[1] == "replicated-policy-alias-v1"; });
                if (a != t.rows.end()) {
                    t.rows.erase(a);
                    return;
                }
            }
    });
    need(!d::stored_replicated_policy_current(editor.draft(), image,
                                              review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Removing one coalesced member preserved a false current seal");
    need(editor.undo() && editor.undo() && replicated_definitions(editor.draft()).aliases == before_merge,
         "Coalescing undo did not restore all original choices");
    need(editor.redo() &&
             d::stored_replicated_policy_current(editor.draft(), image,
                                                 review(editor.draft(), image, {ReplicatedPolicy::Single, {}})) &&
             editor.undo(),
         "Coalescing redo lost its exact choice set");

    // A capture callback can replace the image held by a mutable owner. Freshness
    // must be rechecked after delivery, even when none of the alias bytes changed.
    const auto mutable_image = std::make_shared<PeImage>(parse_pe(bytes));
    const auto pinned = review(editor.draft(), mutable_image, {ReplicatedPolicy::Single, {}});
    bool image_changed = false;
    NativeTaskControl delivered;
    delivered.progress = [&](const NativeTaskProgress& p) {
        if (p.phase != "replicated-mapping-captured" || image_changed)
            return;
        auto altered = bytes;
        altered[0x2ff] ^= std::byte{1};
        *mutable_image = parse_pe(altered);
        image_changed = true;
    };
    need(!d::stored_replicated_policy_current(editor.draft(), mutable_image, pinned, &delivered) && image_changed,
         "Image replacement during freshness delivery retained current alias choices");
    const auto per = review(editor.draft(), image, {ReplicatedPolicy::PerUnit, {}});
    refuses([&] { d::prepare_replicated_policy_adoption_with_aliases(editor.draft(), image, per, {}, choices); });
    const auto keep = d::prepare_replicated_policy_adoption(editor.draft(), image, per, {});
    need(d::apply_replicated_policy_adoption(editor, keep, image) &&
             replicated_definitions(editor.draft()).aliases.empty() &&
             editor.draft().required_features().at("replicated-definitions") == 1,
         "Policy switch left alias children, or the derived feature still names aliases with none left");
    need(d::stored_replicated_policy_current(editor.draft(), image,
                                             review(editor.draft(), image, {ReplicatedPolicy::PerUnit, {}})),
         "Per-unit alias removal broke source currentness");
    need(editor.undo(), "Cannot restore alias placements");
    save(editor, root);
    records = replicated_definitions(editor.draft());
    need(records.aliases.size() == 2 &&
             d::stored_replicated_policy_current(editor.draft(), image,
                                                 review(editor.draft(), image, {ReplicatedPolicy::Single, {}})),
         "Final alias placements were not saved current");
    for (const auto& operation :
         {std::function<void(Project&)>([](Project& p) { p.required_features["replicated-definitions"] = 2; }),
          std::function<void(Project&)>([](Project& p) { p.required_features["replicated-definitions"] = 4; })}) {
        auto p = editor.draft().materialize();
        operation(p);
        refuses([&] { validate_structure(p); });
    }

#ifdef DIFFZILLA_ADOPTION_FAILURE_TEST
    {
        using namespace diffzilla::benchmark;
        const auto before = editor.draft();
        const auto captured_aliases = review(before, image, {ReplicatedPolicy::Single, {}});
        auto changed = renamed;
        changed[0].linkage = "_FaultB";
        const auto operation = [&] {
            return d::prepare_replicated_policy_adoption_with_aliases(before, image, captured_aliases, all_ack(),
                                                                      changed);
        };
        begin_allocations();
        const auto expected_plan = operation();
        const auto count = end_allocations().calls;
        const auto expected = adoption_signature(expected_plan);
        std::size_t refused = 0, identical = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<d::ReplicatedPolicyAdoption> result;
            fail_allocation_after(n);
            try {
                result = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached alias preparation allocation");
            if (!result)
                ++refused;
            else {
                need(adoption_signature(*result) == expected, "Alias allocation changed a completed review");
                ++identical;
            }
            need(!editor.is_dirty(), "Alias preparation fault changed the editor");
        }
        need(refused && adoption_signature(operation()) == expected &&
                 load_project_snapshot(root).project().digest == editor.base().project().digest,
             "Alias fault/retry changed mapping state");
        std::cout << "Alias preparation: " << count << " positions; " << refused << " refusals; " << identical
                  << " identical results\n";
    }
#endif
    // Historical IDs survive structural reload but cannot acquire freshness by name.
    auto historical = editor.draft().materialize();
    for (auto& table : historical.extra_tables)
        for (auto& row : table.rows)
            if (row.size() == 6 && row[1] == "replicated-policy-alias-v1") {
                auto j = Json::parse(row[5]);
                j["alias"] = "deleted-" + j["alias"].template get<std::string>();
                row[5] = j.dump();
            }
    validate_structure(historical);
    const auto historical_view = view(historical);
    need(!d::stored_replicated_policy_current(historical_view, image,
                                              review(historical_view, image, {ReplicatedPolicy::Single, {}})),
         "Deleted alias identity acquired freshness");
}

void cancellation(const fs::path& directory)
{
    Fixture f;
    const auto root = directory / "cancel";
    save_project_new(f.p, root);
    write_image(f, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto captured = review(editor.draft(), f.image);
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    bool cancelled = false;
    try {
        d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack(), &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && !editor.can_undo() && !editor.is_dirty(), "Preparation cancellation adopted state");
    const auto planned = d::prepare_replicated_policy_adoption(editor.draft(), f.image, captured, all_ack());
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    cancelled = false;
    control.progress = [&](const auto& p) {
        if (p.phase == "draft-adopting")
            stop.request_stop();
    };
    try {
        d::apply_replicated_policy_adoption(editor, planned, f.image, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && !editor.can_undo() && !editor.is_dirty(), "Adoption cancellation left history");
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        const auto root = argc == 3 && std::string_view(argv[1]) == "--work-dir"
                              ? fs::absolute(argv[2])
                              : fs::temp_directory_path() /
                                    ("diffzilla-policy-adoption-" +
                                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence directory must be new");
        const bool keep = argc == 3;
        const auto cleanup = [&] {
            if (!keep) {
                need(fs::weakly_canonical(root).parent_path() == fs::weakly_canonical(fs::temp_directory_path()),
                     "Temporary cleanup path escaped its parent");
                fs::remove_all(root);
            }
        };
        try {
            closed_records();
            workflow(root);
            missing_home_and_outside(root);
            unrelated_reviews(root);
            native_storage(root);
            stale_dependencies(root);
            cancellation(root);
            alias_workflow(root);
#ifdef DIFFZILLA_ADOPTION_FAILURE_TEST
            faults(root);
#endif
        } catch (...) {
            cleanup();
            throw;
        }
        cleanup();
        std::cout << "Replicated policy adoption tests passed\n";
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
        {"closed_records", closed_records},
        {"workflow", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); workflow(root); }},
        {"reads_another_group", [] { ::diffzilla::test::TempDir root_dir; reads_another_group(root_dir.path()); }},
        {"command", [] { ::diffzilla::test::TempDir root_dir; command(root_dir.path()); }},
        {"missing_home_and_outside", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); missing_home_and_outside(root); }},
        {"unrelated_reviews", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); unrelated_reviews(root); }},
        {"native_storage", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); native_storage(root); }},
        {"stale_dependencies", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); stale_dependencies(root); }},
        {"cancellation", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); cancellation(root); }},
        {"alias_workflow", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); alias_workflow(root); }},
        {"unrelated_edits_stay_current", [] { ::diffzilla::test::TempDir root_dir; unrelated_edits_stay_current(root_dir.path()); }},
        {"unit_rename_stays_current", [] { ::diffzilla::test::TempDir root_dir; unit_rename_stays_current(root_dir.path()); }},
        {"first_generation_records", [] { ::diffzilla::test::TempDir root_dir; first_generation_records(root_dir.path()); }},
        {"refresh_command", [] { ::diffzilla::test::TempDir root_dir; refresh_command(root_dir.path()); }},
        {"stale_details", [] { ::diffzilla::test::TempDir root_dir; stale_details(root_dir.path()); }},
        {"alignment_stale_details", [] { ::diffzilla::test::TempDir root_dir; alignment_stale_details(root_dir.path()); }},
        {"readopt_chain", [] { ::diffzilla::test::TempDir root_dir; readopt_chain(root_dir.path()); }},
        {"readopt_leaves_failing_groups", [] { ::diffzilla::test::TempDir root_dir; readopt_leaves_failing_groups(root_dir.path()); }},
        {"readopt_skips_unrecorded_groups", [] { ::diffzilla::test::TempDir root_dir; readopt_skips_unrecorded_groups(root_dir.path()); }},
        {"readopt_waits_and_single_refusal", [] { ::diffzilla::test::TempDir root_dir; readopt_waits_and_single_refusal(root_dir.path()); }},
#ifdef DIFFZILLA_ADOPTION_FAILURE_TEST
        {"faults", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); faults(root); }},
#endif
    });
}
