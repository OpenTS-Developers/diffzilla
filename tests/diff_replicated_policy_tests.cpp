#include "../src/diff_replicated_policy.hpp"
#include "replicated_lifecycle_fixture.hpp"
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
#ifdef DIFFZILLA_POLICY_FAILURE_TEST
#include "allocation_counter.hpp"
#endif
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
namespace
{
using Fixture = testing::replicated_fixture::Fixture;
using testing::replicated_fixture::need;
using testing::replicated_fixture::view;
struct Capture {
    ProjectReadView model;
    d::ReplicatedDataReview data;
    d::ReplicatedLifecycleReview lifecycle;
    explicit Capture(const Fixture& f)
        : model(view(f.p)), data(d::review_replicated_data(model, f.image, "group")),
          lifecycle(d::review_replicated_lifecycle(model, f.image, data))
    {
    }
};
d::ReplicatedPolicyRequest request()
{
    d::ReplicatedPolicyRequest r;
    r.policy = ReplicatedPolicy::Single;
    for (const auto* kind : {"init", "helper", "dtor", "storage", "slot"})
        r.pairs.push_back({"role-" + std::string(kind) + "-a", "role-" + std::string(kind) + "-b"});
    return r;
}
d::ReplicatedPolicyReview review(Fixture& f, d::ReplicatedPolicyRequest r = request(),
                                 d::ReplicatedPolicyReviewLimits limits = {},
                                 const NativeTaskControl* control = nullptr)
{
    Capture c(f);
    return d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, std::move(r), limits, control);
}
const auto& comparison(const d::ReplicatedPolicyReview& r, std::string_view member)
{
    const auto at = std::ranges::find(r.summary().comparisons, member, [](const auto& c) { return c.pair.member; });
    need(at != r.summary().comparisons.end(), "Missing explicit comparison");
    return *at;
}
template <class F> void refuses(F call)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        call();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected policy review refusal");
}
Json signature(const d::ReplicatedPolicyReview& r)
{
    const auto& s = r.summary();
    Json j = {{"group", s.group},
              {"image", s.image_sha256},
              {"digest", s.dependency_digest},
              {"policy", static_cast<int>(s.policy)},
              {"data_equal", s.payload_equivalent},
              {"closed", s.known_consumer_closed},
              {"complete", s.comparisons_complete},
              {"equal", s.corresponding_roles_equal},
              {"paired", s.all_declared_roles_paired},
              {"unpaired", s.unpaired_roles},
              {"identity", s.changes_data_identity},
              {"all_initializers", s.suppresses_all_declared_initializers},
              {"initializers", s.declared_nonhome_initializers},
              {"destructors", s.declared_nonhome_destructors},
              {"slots", s.declared_nonhome_slots},
              {"comparisons", Json::array()}};
    for (const auto& pair : s.comparisons) {
        Json item = {{"home", pair.pair.home},
                     {"member", pair.pair.member},
                     {"raw", pair.raw.strict_percent},
                     {"score", pair.corresponding.strict_percent},
                     {"complete", pair.corresponding.complete},
                     {"equal", pair.corresponding.equivalent},
                     {"rows", Json::array()},
                     {"problems", pair.corresponding.diagnostics}};
        for (const auto& row : pair.corresponding.rows) {
            Json x = {{"change", static_cast<int>(row.change)},
                      {"causes", row.causes},
                      {"left", Json::array()},
                      {"right", Json::array()}};
            for (auto [line, key] : {std::pair{&row.target, "left"}, std::pair{&row.base, "right"}})
                if (*line)
                    for (const auto& token : (**line).tokens)
                        x[key].push_back({token.text, token.differs});
            item["rows"].push_back(std::move(x));
        }
        j["comparisons"].push_back(std::move(item));
    }
    return j;
}
void basic()
{
    Fixture f;
    Capture c(f);
    const auto r = d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, request());
    need(&r.data_summary() == &c.data.summary() && &r.lifecycle_summary() == &c.lifecycle.summary() &&
             r.lifecycle_summary().unscanned_executable_bytes > 0,
         "Selected comparison hid original evidence or unknown executable coverage");
    const auto& s = r.summary();
    need(s.comparisons.size() == 5 && s.all_declared_roles_paired && s.comparisons_complete &&
             s.corresponding_roles_equal,
         signature(r).dump());
    need(comparison(r, "role-helper-b").raw.strict_percent < 100 &&
             comparison(r, "role-helper-b").corresponding.strict_percent == 100 &&
             comparison(r, "role-slot-b").corresponding.equivalent,
         "Explicit correspondence did not preserve both comparisons");
    need(s.changes_data_identity && s.declared_nonhome_initializers == 1 && s.declared_nonhome_destructors == 1 &&
             s.declared_nonhome_slots == 1 && !s.suppresses_all_declared_initializers,
         "Single consequences lost");
    need(c.model.work_stats().legacy_materializations == 0 && r.is_current(c.model, *f.image),
         "Policy review flattened or stale");
    auto copy = r;
    need(&copy.summary() == &r.summary(), "Policy review copied mutable facts");
    auto per = request();
    per.policy = ReplicatedPolicy::PerUnit;
    const auto kept = review(f, per);
    need(!kept.summary().changes_data_identity && !kept.summary().declared_nonhome_initializers &&
             !kept.summary().declared_nonhome_slots && kept.summary().dependency_digest != s.dependency_digest,
         "Policy consequences or identity did not change");
    auto shuffled = request();
    std::ranges::reverse(shuffled.pairs);
    need(review(f, shuffled).summary().dependency_digest == s.dependency_digest, "Pair order changed dependencies");
    auto none = request();
    none.pairs.clear();
    const auto missing = review(f, none);
    need(missing.summary().unpaired_roles.size() == 5 && !missing.summary().all_declared_roles_paired &&
             !missing.summary().comparisons_complete,
         "Missing correspondences inferred from helper names");
    auto bad = request();
    bad.pairs.front().member = "role-helper-b";
    refuses([&] { review(f, bad); });
    bad = request();
    bad.pairs.push_back(bad.pairs.front());
    refuses([&] { review(f, bad); });
    bad = request();
    bad.pairs.erase(bad.pairs.begin());
    refuses([&] { review(f, bad); });
    bad = request();
    bad.pairs.front().home = "deleted";
    refuses([&] { review(f, bad); });
}
void differences()
{
    Fixture f;
    f.bytes[Fixture::at(0x10a0)] = std::byte{0xba};
    f.refresh();
    const auto changed = review(f);
    need(changed.summary().comparisons_complete && !changed.summary().corresponding_roles_equal &&
             comparison(changed, "role-helper-b").corresponding.penalty > 0,
         "Changed register was excused");
    f = Fixture{};
    auto destructor = std::ranges::find(f.p.symbols, "dtor-b", &ProjectSymbol::id);
    auto allocation = std::ranges::find(f.p.contributions, "code-b", &Contribution::id);
    need(destructor != f.p.symbols.end() && allocation != f.p.contributions.end(), "Missing destructor storage");
    destructor->size = 2;
    ++allocation->size;
    f.body(0x10c0, {0xc3, 0x90});
    f.refresh();
    need(!comparison(review(f), "role-dtor-b").corresponding.equivalent,
         "Physical no-op tail was excused by a padding policy");
    f = Fixture{};
    auto field = std::ranges::find(f.p.references, "dtor-use-b", &ProjectReference::id);
    need(field != f.p.references.end(), "Missing fixture field");
    field->state = ReferenceState::Rejected;
    field->target_id.clear();
    field->observed_target.reset();
    const auto numeric = review(f);
    need(!comparison(numeric, "role-helper-b").corresponding.equivalent && field->state == ReferenceState::Rejected,
         "Numeric rejection became a symbolic match");
    f = Fixture{};
    f.weak();
    const auto weak = review(f);
    need(!weak.summary().comparisons_complete && !comparison(weak, "role-helper-b").corresponding.complete,
         "Weak field was silently resolved");
    f = Fixture{};
    std::erase_if(f.evidence(), [](const auto& row) {
        return row[1] == "replicated-role-v1" && Json::parse(row[5])["copy"] == "copy-a";
    });
    auto no_pairs = request();
    no_pairs.pairs.clear();
    const auto no_home = review(f, no_pairs);
    need(no_home.summary().suppresses_all_declared_initializers &&
             no_home.summary().declared_nonhome_initializers == 1 && no_home.summary().unpaired_roles.size() == 5,
         "Suppressed initialization consequences disappeared");
    f = Fixture{};
    ProjectSymbol absolute;
    absolute.id = "absolute-zero";
    absolute.name = "__except_list";
    absolute.binding = SymbolBinding::External;
    absolute.kind = SymbolKind::Data;
    absolute.absolute_value = 0;
    f.p.symbols.push_back(absolute);
    f.p.required_features["absolute-references"] = 1;
    for (auto& r : f.p.references)
        if (r.id == "this-a" || r.id == "this-b") {
            f.word(r.source.value, 0);
            r.target_id = absolute.id;
            r.observed_target.reset();
            r.observed_absolute_value = 0;
        }
    f.refresh();
    need(review(f).summary().corresponding_roles_equal, "Fixed ABS zero became an image address");
}
void outside_definition()
{
    Fixture f;
    f.body(0x10e0, {0xb8, 0, 0, 0, 0, 0xc3});
    f.word(0x10e1, 0x4010c1);
    f.refresh();
    f.p.references.push_back(
        {"outside-symbol", "outside-code", Rva{0x10e1}, RelocationKind::Dir32, "dtor-b", 1, Rva{0x10c1}});
    const auto reviewed = review(f);
    need(reviewed.summary().comparisons_complete && reviewed.summary().corresponding_roles_equal &&
             !reviewed.summary().known_consumer_closed,
         "Equal selected code comparisons hid a required outside definition");
}
void literal_controls()
{
    const auto change = [](Fixture& f, std::string name, std::uint32_t bits) {
        for (auto& symbol : f.p.symbols)
            if (symbol.id == "storage-a" || symbol.id == "storage-b")
                symbol.name = name;
        std::erase_if(f.p.references, [](const auto& field) { return field.id.starts_with("storage-ref-"); });
        f.word(0x2110, bits);
        f.word(0x2114, bits);
        f.refresh();
    };
    Fixture f;
    change(f, "__real@3fa00000", 0x3fa00000);
    const auto matching = review(f);
    need(matching.summary().corresponding_roles_equal, signature(matching).dump());
    change(f, "__real@3fa00000", 0x3f800000);
    need(!review(f).summary().comparisons_complete, "Literal name with wrong bytes was trusted");
    change(f, "UserNamedFloat", 0x3f800000);
    need(review(f).summary().corresponding_roles_equal, "Ordinary floating constant acquired value-name rules");
    auto at = std::ranges::find(f.p.symbols, "storage-a", &ProjectSymbol::id);
    need(at != f.p.symbols.end(), "Missing literal fixture");
    at->name = "__real@3f800000";
    refuses([&] { review(f); });
    f = Fixture{};
    f.role("home-common", "copy-a", "initializer-helper", "register", "role-helper-a", "common");
    f.role("member-shared", "copy-b", "initializer-helper", "helper-b", "role-helper-b", "right");
    auto ambiguous = request();
    ambiguous.pairs.push_back({"home-common", "member-shared"});
    refuses([&] { review(f, ambiguous); });
}
void native(Fixture& f)
{
    f.native_storage();
    f.role("native-home-helper", "copy-a", "initializer-helper", "register", "role-helper-a", "common");
    f.role("native-home-table", "copy-a", "initializer-storage", "table", "native-home-helper", "common");
    f.prove_native_storage();
}
d::ReplicatedPolicyRequest native_request()
{
    auto r = request();
    r.pairs.push_back({"native-home-helper", "native-helper"});
    r.pairs.push_back({"native-home-table", "native-table"});
    return r;
}
void encoded_reference_kinds()
{
    for (unsigned mode = 0; mode < 3; ++mode) {
        Fixture f;
        for (auto& field : f.p.references) {
            if (mode == 0 && (field.id == "call-a" || field.id == "call-b")) {
                field.kind = RelocationKind::Dir32;
                need(field.observed_target.has_value(), "Missing fixture destination");
                f.word(field.source.value, 0x400000 + field.observed_target->value);
            }
            if (mode != 0 && (field.id == "this-a" || field.id == "this-b")) {
                field.kind = RelocationKind::Rel32;
                need(field.observed_target.has_value(), "Missing fixture destination");
                f.word(field.source.value, field.observed_target->value - (field.source.value + 4));
                if (mode == 2)
                    f.body(field.source.value - 1, {0xa1});
            }
        }
        f.refresh();
        const auto result = review(f);
        need(!result.summary().comparisons_complete && !result.summary().corresponding_roles_equal,
             "Wrong encoded reference kind became complete original-role equality");
    }
}
void storage_and_fences()
{
    Fixture f;
    native(f);
    const auto r = review(f, native_request());
    need(r.summary().native_proof_steps > 0 && comparison(r, "native-helper").corresponding.equivalent &&
             comparison(r, "native-table").corresponding.equivalent,
         "Native function storage was not compared through its proof");
    f = Fixture{};
    Capture c(f);
    auto changed = f.p;
    changed.name = "Changed";
    const auto next = view(changed);
    refuses([&] { d::review_replicated_policy(next, f.image, c.data, c.lifecycle, request()); });
    need(!review(f).is_current(next, *f.image), "Stale policy view remained current");
    for (unsigned mode = 0; mode < 3; ++mode) {
        auto limits = d::ReplicatedPolicyReviewLimits{};
        if (mode == 0)
            limits.visits = 1;
        if (mode == 1)
            limits.input_bytes = 0;
        if (mode == 2)
            limits.pairs = 1;
        refuses([&] { d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, request(), limits); });
    }
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    stop.request_stop();
    bool cancelled = false;
    try {
        d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, request(), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Pre-cancellation ignored");
    stop = std::stop_source{};
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    cancelled = false;
    try {
        d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, request(), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Final cancellation returned a review");
    control = {};
    auto req = request();
    control.progress = [&](const auto&) { req.pairs.clear(); };
    need(d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, req, {}, &control)
                 .summary()
                 .comparisons.size() == 5,
         "Callback changed captured correspondence facts");
}
#ifdef DIFFZILLA_POLICY_FAILURE_TEST
void faults()
{
    using namespace diffzilla::benchmark;
    for (unsigned mode : {0u, 1u, 2u}) {
        Fixture f;
        if (mode == 1)
            f.weak();
        if (mode == 2)
            native(f);
        Capture c(f);
        auto req = mode == 2 ? native_request() : request();
        const auto operation = [&] { return d::review_replicated_policy(c.model, f.image, c.data, c.lifecycle, req); };
        const auto expected = signature(operation());
        begin_allocations();
        const auto baseline = operation();
        const auto count = end_allocations().calls;
        need(count && signature(baseline) == expected, "Missing policy allocation baseline");
        std::size_t refused = 0, recovered = 0;
        for (std::uint64_t n = 0; n < count; ++n) {
            std::optional<d::ReplicatedPolicyReview> value;
            fail_allocation_after(n);
            try {
                value = operation();
            } catch (const std::bad_alloc&) {
            } catch (const ValidationError&) {
            }
            const bool triggered = end_allocation_failure();
            need(triggered, "Unreached policy allocation");
            if (!value) {
                ++refused;
                continue;
            }
            need(signature(*value) == expected, "Fault changed completed policy comparison");
            ++recovered;
        }
        need(refused && signature(operation()) == expected, "Policy retry changed facts");
        std::cout << (mode == 0   ? "Ordinary policy"
                      : mode == 1 ? "Weak policy"
                                  : "Storage policy")
                  << ": " << count << " positions; " << refused << " refusals; " << recovered << " identical results\n";
    }
}
#endif
void emit(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Evidence root must be new");
    for (const auto* mode : {"plain", "changed", "numeric", "weak", "native-storage", "no-home", "per-unit"}) {
        Fixture f;
        auto req = request();
        const std::string name = mode;
        if (name == "changed") {
            f.bytes[Fixture::at(0x10a0)] = std::byte{0xba};
            f.refresh();
        }
        if (name == "numeric") {
            const auto at = std::ranges::find(f.p.references, "dtor-use-b", &ProjectReference::id);
            need(at != f.p.references.end(), "Missing numeric fixture");
            at->state = ReferenceState::Rejected;
            at->target_id.clear();
            at->observed_target.reset();
        }
        if (name == "weak")
            f.weak();
        if (name == "native-storage") {
            native(f);
            req = native_request();
        }
        if (name == "no-home") {
            std::erase_if(f.evidence(), [](const auto& row) {
                return row[1] == "replicated-role-v1" && Json::parse(row[5])["copy"] == "copy-a";
            });
            req.pairs.clear();
        }
        if (name == "per-unit")
            req.policy = ReplicatedPolicy::PerUnit;
        const auto path = root / name;
        std::filesystem::create_directory(path);
        save_project_new(f.p, path / "project");
        std::ofstream image(path / "original.exe", std::ios::binary);
        image.exceptions(std::ios::badbit | std::ios::failbit);
        image.write(reinterpret_cast<const char*>(f.bytes.data()), static_cast<std::streamsize>(f.bytes.size()));
        image.close();
        const auto model = load_project_read_view(path / "project");
        const auto data = d::review_replicated_data(model, f.image, "group");
        const auto lifecycle = d::review_replicated_lifecycle(model, f.image, data);
        const auto result = d::review_replicated_policy(model, f.image, data, lifecycle, req);
        std::ofstream report(path / "policy.json", std::ios::binary);
        report.exceptions(std::ios::badbit | std::ios::failbit);
        report << signature(result).dump(2) << '\n';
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
        if (argc >= 6 && std::string_view(argv[1]) == "--policy-existing") {
            need((argc - 6) % 2 == 0, "Expected home/member pairs");
            const auto model = load_project_read_view(std::filesystem::absolute(argv[2]));
            const auto image = std::make_shared<const PeImage>(load_pe(std::filesystem::absolute(argv[3])));
            const auto data = d::review_replicated_data(model, image, argv[4]);
            const auto life = d::review_replicated_lifecycle(model, image, data);
            d::ReplicatedPolicyRequest req;
            need(std::string_view(argv[5]) == "per-unit" || std::string_view(argv[5]) == "single", "Expected exact policy");
            req.policy = std::string_view(argv[5]) == "single" ? ReplicatedPolicy::Single : ReplicatedPolicy::PerUnit;
            for (int n = 6; n < argc; n += 2)
                req.pairs.push_back({argv[n], argv[n + 1]});
            std::cout << signature(d::review_replicated_policy(model, image, data, life, req)).dump() << '\n';
            return 0;
        }
        basic();
        differences();
        encoded_reference_kinds();
        storage_and_fences();
        literal_controls();
        outside_definition();
#ifdef DIFFZILLA_POLICY_FAILURE_TEST
        faults();
#endif
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir")
            emit(std::filesystem::absolute(argv[2]));
        std::cout << "Replicated policy comparison tests passed\n";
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
        {"differences", differences},
        {"encoded_reference_kinds", encoded_reference_kinds},
        {"storage_and_fences", storage_and_fences},
        {"literal_controls", literal_controls},
        {"outside_definition", outside_definition},
#ifdef DIFFZILLA_POLICY_FAILURE_TEST
        {"faults", faults},
#endif
    });
}
