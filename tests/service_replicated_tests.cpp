// Model D, D22: through the service an agent may propose a replicated group, but never review, adopt or withdraw
// its policy. Those stay with a person, in the window or with the replicated command.
#include "../src/diff_replicated_adoption.hpp"
#include "../src/revision_editor.hpp"
#include "diff_replica_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/service.hpp"
#include "json.hpp"
#include "test_case.hpp"

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;

namespace
{
// The fixture's project and image, with the project saved at schema 3 and no replicated records yet.
struct Mapping {
    test::TempDir directory{"diffzilla-service-replicated"};
    fs::path root = directory.path() / "project", image_path = directory.path() / "original.exe";
    std::shared_ptr<const PeImage> image;
    explicit Mapping(bool grouped)
    {
        auto bytes = testing::DiffReplicaFixture::image_bytes();
        image = std::make_shared<const PeImage>(parse_pe(bytes));
        auto p = testing::DiffReplicaFixture::mapping(*image);
        p.schema_version = 3;
        if (grouped)
            testing::DiffReplicaFixture::group(p);
        save_project_new(p, root);
        testing::DiffReplicaFixture::write(image_path, bytes);
    }
    ServiceRoots roots() const { return {{directory.path()}, {directory.path()}, {directory.path()}}; }
    // A person adopts the group's policy and saves it. Returns the saved change's ID.
    std::string adopt() const
    {
        detail::RevisionEditor editor(load_project_snapshot(root));
        const auto data = d::review_replicated_data(editor.draft(), image, "group");
        const auto life = d::review_replicated_lifecycle(editor.draft(), image, data);
        const auto reviewed = d::review_replicated_policy(editor.draft(), image, data, life, {ReplicatedPolicy::Single, {}});
        const auto adoption =
            d::prepare_replicated_policy_adoption(editor.draft(), image, reviewed, {true, true, true, true});
        need(d::apply_replicated_policy_adoption(editor, adoption, image), "The person's adoption changed nothing");
        return commit_project_changes(editor.base(), editor.prepare_save("A person adopts the policy")).change_id;
    }
};

MetadataOperation row(MetadataKind kind, std::string id, EditMode mode, std::vector<std::string> values = {})
{
    MetadataOperation op{kind, std::move(id), mode, {}};
    const auto& header = metadata_schema(kind).header;
    for (std::size_t i = 0; i < values.size(); ++i)
        op.fields.emplace(header.at(i + 1), std::move(values[i]));
    return op;
}

template <class F> void refused(F f, std::string_view what)
{
    try {
        f();
    } catch (const ServiceError& e) {
        need(e.code() == ServiceErrorCode::InvalidRequest &&
                 std::string_view(e.what()).find("replicated-review-person-only") != std::string_view::npos,
             e.what());
        return;
    }
    need(false, std::string("The service accepted ") + std::string(what));
}

std::size_t reviews(const fs::path& root) { return replicated_definitions(load_project_snapshot(root).project()).reviews.size(); }
} // namespace

TEST_CASE(an_agent_may_propose_a_replicated_group)
{
    Mapping m(false);
    MappingService service(m.roots());
    const auto opened = service.open_project(m.root, m.image_path);
    auto draft = service.begin_draft(opened.snapshot.handle);
    const std::vector<Operation> proposal{
        row(MetadataKind::Source, "agent", EditMode::Add, {"Agent's proposed group", sha256("proposal"), "1"}),
        row(MetadataKind::Evidence, "group", EditMode::Add,
            {"replicated-definition-v1", "copy-a", "agent", "1",
             R"({"home":"member-a","linkage":"?ONE_RAD@@3MB","policy":"single","verification_digest":"","version":1})"}),
        row(MetadataKind::Evidence, "member-a", EditMode::Add,
            {"replicated-copy-v1", "copy-a", "agent", "1",
             R"({"version":1,"group":"group","unit_kind":"module","unit":"a"})"}),
        row(MetadataKind::Evidence, "member-b", EditMode::Add,
            {"replicated-copy-v1", "copy-b", "agent", "1",
             R"({"version":1,"group":"group","unit_kind":"module","unit":"b"})"})};
    draft = service.apply(draft.handle, draft.generation, proposal, "Propose a replicated group").draft;
    (void)service.commit(opened.handle, {draft.handle, draft.generation, "propose-group", "Save the proposal"});
    const auto saved = replicated_definitions(load_project_snapshot(m.root).project());
    need(saved.groups.size() == 1 && saved.copies.size() == 2, "The proposed group was not saved");
    need(saved.reviews.empty(), "A proposal carried a review");
}

TEST_CASE(an_agent_cannot_write_change_or_remove_a_replicated_review)
{
    Mapping m(true);
    (void)m.adopt();
    const auto saved = load_project_snapshot(m.root);
    const auto records = replicated_definitions(saved.project());
    need(records.reviews.size() == 1, "The fixture has no review");
    const auto review = records.reviews.front().id;
    MappingService service(m.roots());
    const auto opened = service.open_project(m.root, m.image_path);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    const auto apply = [&](Operation op) {
        (void)service.apply(draft.handle, draft.generation, std::vector<Operation>{std::move(op)}, "Agent edit");
    };
    // A valid change to its detail alone: the record is found by its ID, not by a kind the edit names.
    std::string detail;
    for (const auto& table : saved.project().extra_tables)
        for (const auto& r : table.rows)
            if (!r.empty() && r[0] == review)
                detail = r.back();
    auto changed = nlohmann::json::parse(detail);
    changed["destruction"] = !changed["destruction"].get<bool>();
    refused([&] { apply(MetadataOperation{MetadataKind::Evidence, review, EditMode::Update, {{"detail", changed.dump()}}}); },
            "a changed review");
    refused([&] { apply(row(MetadataKind::Evidence, review, EditMode::Remove)); }, "a removed review");
    refused(
        [&] {
            apply(row(MetadataKind::Evidence, "forged", EditMode::Add,
                      {"replicated-policy-review-v1", "group", "source", "1", "{}"}));
        },
        "a new review");
    const auto after = service.draft_info(draft.handle);
    need(after.generation == draft.generation && !after.dirty, "A refused edit changed the draft");
    need(load_project_snapshot(m.root).project().digest == saved.project().digest, "A refused edit changed the project");
}

TEST_CASE(an_agent_cannot_reverse_a_persons_adoption)
{
    Mapping m(true);
    const auto change = m.adopt();
    const auto before = load_project_snapshot(m.root).project().digest;
    MappingService service(m.roots());
    const auto opened = service.open_project(m.root, m.image_path);
    const auto draft = service.begin_reversal(opened.handle, change, "Reverse the adoption");
    refused([&] { (void)service.commit(opened.handle, {draft.handle, draft.generation, "reverse", "Reverse it"}); },
            "a reversal that removes a review");
    need(load_project_snapshot(m.root).project().digest == before && reviews(m.root) == 1,
         "A refused reversal changed the project");
}

TEST_CASE(an_agent_cannot_readopt_stale_policies)
{
    Mapping m(true);
    (void)m.adopt();
    {
        // A real change that leaves the review passing makes the person's policy stale.
        detail::RevisionEditor editor(load_project_snapshot(m.root));
        editor.apply("Record 2-byte alignment", [](Project& p) {
            for (auto& c : p.contributions)
                if (c.id == "data-a" || c.id == "data-b")
                    c.alignment = 2;
        });
        (void)commit_project_changes(editor.base(), editor.prepare_save("A real change"));
    }
    const auto saved = load_project_snapshot(m.root);
    const detail::RevisionEditor person(saved);
    const auto plan = d::plan_replicated_policy_readoption(person.draft(), m.image);
    need(plan.adopted() == 1, "A person could re-adopt the stale policy");
    // The same edits, sent by an agent, are refused.
    MappingService service(m.roots());
    const auto opened = service.open_project(m.root, m.image_path);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    refused([&] { (void)service.apply(draft.handle, draft.generation, plan.operations(), "Agent re-adoption"); },
            "a re-adoption");
    const auto after = service.draft_info(draft.handle);
    need(after.generation == draft.generation && !after.dirty, "A refused re-adoption changed the draft");
    need(load_project_snapshot(m.root).project().digest == saved.project().digest, "A refused edit changed the project");
}

int main(int argc, char** argv) { return ::diffzilla::test::run(argc, argv); }
