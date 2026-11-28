#include "../src/diff_replicated_adoption.hpp"
#include "diffzilla/image.hpp"
#include "json.hpp"
#include <algorithm>
#include <filesystem>
#include <iostream>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#include <cstdlib>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
Json weak_facts(const d::ReplicatedWeakDataSummary& value)
{
    Json result = {{"declarations", Json::array()},
                   {"references", Json::array()},
                   {"sources", Json::array()},
                   {"contexts", Json::array()},
                   {"context-intents", Json::array()}};
    for (const auto& r : value.declarations) {
        const auto& d = r.original;
        const auto& a = r.projected;
        result["declarations"].push_back({r.group,
                                          d.id,
                                          d.unit_id,
                                          int(d.unit_kind),
                                          d.module_id,
                                          d.name,
                                          int(d.fallback_kind),
                                          d.fallback_id,
                                          d.fallback_name,
                                          d.fallback_rva.value,
                                          int(d.kind),
                                          d.search,
                                          d.provenance,
                                          int(a.kind),
                                          a.target,
                                          a.group,
                                          a.home_copy,
                                          a.copy,
                                          a.name,
                                          a.original_anchor.value,
                                          a.original_anchor.absolute,
                                          a.addend,
                                          a.alias_offset,
                                          int(a.symbol_kind),
                                          int(a.binding)});
    }
    for (const auto& r : value.references)
        result["references"].push_back({r.group, r.reference, r.declaration, r.projection, int(r.unit_kind), r.unit,
                                        r.source.value, r.original_destination, r.original_addend, r.emitted_addend,
                                        int(r.context), r.context_source, r.active, r.future_default});
    for (const auto& r : value.sources)
        result["sources"].push_back({r.group, r.unit, r.source, int(r.unit_kind), int(r.context), r.routing_digest,
                                     r.proof_bytes, r.proof_checked});
    for (const auto& r : value.contexts) {
        const auto& e = r.selected;
        const auto& a = r.projected;
        result["contexts"].push_back({e.unit,
                                      e.source,
                                      int(e.unit_kind),
                                      int(e.context),
                                      e.original.id,
                                      e.before.projection,
                                      e.before.declaration,
                                      e.before.ordinary_override,
                                      e.before.addend,
                                      e.before.search,
                                      int(e.before.decision_context),
                                      e.before.decision_source,
                                      e.active,
                                      e.future_default,
                                      int(a.kind),
                                      a.target,
                                      a.group,
                                      a.home_copy,
                                      a.copy,
                                      a.role,
                                      a.name,
                                      a.original_anchor.value,
                                      a.original_anchor.absolute,
                                      a.addend,
                                      a.alias_offset,
                                      int(a.symbol_kind),
                                      int(a.binding)});
        const auto intent = [](const std::optional<detail::ReferenceIntent>& v) -> Json {
            if (!v)
                return nullptr;
            return Json::array({int(v->kind), v->target, v->choice, v->projection, v->declaration, v->fallback, v->name,
                                v->fallback_name, v->target_anchor.value, v->target_anchor.absolute,
                                v->original_destination, v->addend, int(v->fallback_kind), v->search});
        };
        result["context-intents"].push_back({intent(e.before_intent), intent(e.after_intent), e.before_intent_problem,
                                             e.after_intent_problem, e.original.contribution_id,
                                             e.original.source.value, int(e.original.kind), e.original.target_id,
                                             e.original.addend, int(e.original.state), e.original.provenance});
    }
    return result;
}

int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    try {
        if (argc < 4)
            throw ValidationError("Expected project, original image and exact group ID");
        const auto model = load_project_read_view(std::filesystem::absolute(argv[1]));
        const auto image = std::make_shared<const PeImage>(load_pe(std::filesystem::absolute(argv[2])));
        const auto records = replicated_definitions(model);
        const auto review = std::ranges::find(records.reviews, std::string(argv[3]), &ReplicatedPolicyRecord::group);
        if (review == records.reviews.end())
            throw ValidationError("Expected one saved group policy review");
        d::ReplicatedPolicyRequest request;
        request.policy = review->policy;
        for (const auto& p : records.correspondences)
            if (p.review == review->id)
                request.pairs.push_back({p.home, p.member});
        // Optional test-only acknowledgement override: four exact 0/1 flags in
        // address-identity, initialization, destruction, runtime-scope order.
        auto ack = review->acknowledgements;
        int next = 4;
        if (argc > 4 && std::string_view(argv[4]) == "--acknowledgements") {
            if (argc < 9)
                throw ValidationError("Expected four acknowledgement flags");
            bool* flags[] = {&ack.address_identity, &ack.initialization, &ack.destruction, &ack.runtime_scope};
            for (int n = 0; n < 4; ++n) {
                const std::string_view value = argv[5 + n];
                if (value != "0" && value != "1")
                    throw ValidationError("Acknowledgement flags must be 0 or 1");
                *flags[n] = value == "1";
            }
            next = 9;
        }
        std::vector<d::ReplicatedAliasChoice> choices;
        if (argc == next) {
            for (const auto& p : records.aliases)
                if (p.review == review->id)
                    choices.push_back({p.alias, p.copy, p.linkage});
        } else {
            if (std::string_view(argv[next]) != "--choices" || (argc - next - 1) % 3)
                throw ValidationError("Expected explicit alias/copy/linkage triples");
            for (int n = next + 1; n < argc; n += 3)
                choices.push_back({argv[n], argv[n + 1], argv[n + 2]});
        }
        const auto data = d::review_replicated_data(model, image, argv[3]);
        const auto lifecycle = d::review_replicated_lifecycle(model, image, data);
        const auto policy = d::review_replicated_policy(model, image, data, lifecycle, request);
        const auto plan =
            d::prepare_replicated_policy_adoption_with_aliases(model, image, policy, ack, choices);
        Json aliases = Json::array();
        for (const auto& a : plan.summary().aliases)
            aliases.push_back({a.choice.alias, a.choice.copy, a.choice.linkage, a.home_symbol, a.original_name,
                               a.original_start.value, a.home_start.value, a.size, int(a.original_binding),
                               a.representative});
        static constexpr const char* kinds[] = {"direct",  "self",       "interior",   "alias",
                                                "numeric", "unresolved", "contextual", "inconsistent"};
        Json consumers = Json::array();
        for (const auto& f : data.summary().fields)
            consumers.push_back({f.original.id, kinds[int(f.consumer)], f.consistent});
        std::cout << Json({{"aliases", aliases},
                           {"consumers", consumers},
                           {"saved_current", d::stored_replicated_policy_current(model, image, policy)},
                           {"policy", int(review->policy)},
                           {"weak_declarations", plan.summary().weak.declarations.size()},
                           {"weak_references", plan.summary().weak.references.size()},
                           {"weak_contexts", plan.summary().weak.contexts.size()},
                           {"weak", weak_facts(plan.summary().weak)}})
                         .dump()
                  << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
