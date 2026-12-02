#include "diff_cli.hpp"
#include "diff_replicated_adoption.hpp"
#include "diff_replica_routes.hpp"
#include "replicated_group_review.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/replicated.hpp"
#include "revision_editor.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <set>

namespace diffzilla::detail {
namespace {

std::filesystem::path native_path(std::string_view text)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

ReplicatedPolicyAcknowledgements acknowledgements(std::string_view list)
{
    ReplicatedPolicyAcknowledgements out;
    for (std::string_view rest = list; !rest.empty();) {
        const auto comma = rest.find(',');
        const auto item = rest.substr(0, comma);
        rest = comma == rest.npos ? std::string_view{} : rest.substr(comma + 1);
        if (item == "address-identity") out.address_identity = true;
        else if (item == "initialization") out.initialization = true;
        else if (item == "destruction") out.destruction = true;
        else if (item == "runtime-scope") out.runtime_scope = true;
        else throw ValidationError("unknown acknowledgement " + std::string(item) +
                                   "; use address-identity, initialization, destruction or runtime-scope");
    }
    return out;
}

} // namespace

int run_replicated_cli(const ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options,
                       const std::function<int(const ProjectChanges&, bool)>& publish)
{
    RevisionEditor editor(snapshot);
    const auto records = replicated_definitions(editor.draft());
    const bool preview = options.contains("--preview");
    if (options.contains("--refresh")) {
        if (options.contains("--adopt") || options.contains("--withdraw") || options.contains("--all"))
            throw ValidationError("--refresh is a separate request from --adopt, --withdraw and --all");
        if (!options.contains("--image")) throw ValidationError("a refresh needs --image");
        const auto image = std::make_shared<const PeImage>(load_pe(native_path(options.at("--image"))));
        std::optional<std::string_view> only;
        if (options.contains("--group")) only = diff::replicated_group(records, options.at("--group")).id;
        const auto plan = diff::plan_replicated_policy_refresh(editor.draft(), image, only);
        for (const auto& g : plan.groups) {
            std::cout << g.group << " " << g.linkage_name << ": ";
            if (g.generation == 1) std::cout << (preview ? "would be refreshed" : "refreshed") << " to generation 2\n";
            else if (g.generation == 2) std::cout << "already generation 2\n";
            else std::cout << "stale, refused: " << g.reason << '\n';
        }
        if (!plan.refreshed) {
            if (plan.stale)
                throw ValidationError("no recorded policy to refresh: a stale one is refused; review it and adopt it again");
            std::cout << "Nothing to refresh\n";
            return 0;
        }
        diff::apply_replicated_policy_refresh(editor, plan, image);
        // The refresh changes fingerprints only, and apply checked that the same policies are current.
        std::cout << "Refreshes " << plan.refreshed << " of " << plan.groups.size()
                  << " recorded policies; rows that move in the reports: 0\n";
        const auto result = publish(editor.prepare_save("Refresh replicated review fingerprints"), preview);
        if (!preview && result == 0)
            for (const auto& g : plan.groups)
                if (g.generation == 1)
                    diff::save_replicated_review_facts(editor.draft().root(), g.comparison_digest, g.facts);
        return result;
    }
    if (options.contains("--readopt") && !options.contains("--all"))
        throw ValidationError("--readopt needs --all");
    if (options.contains("--all")) {
        if (options.contains("--group") || options.contains("--adopt") || options.contains("--withdraw"))
            throw ValidationError("--all is a separate request from --group, --adopt and --withdraw");
        if (!options.contains("--image")) throw ValidationError("--all needs --image");
        const auto image = std::make_shared<const PeImage>(load_pe(native_path(options.at("--image"))));
        // The same plan is the preview and the edit, so re-adoption gives what the preview lists (D21).
        const auto plan = diff::plan_replicated_policy_readoption(editor.draft(), image);
        const bool readopt = options.contains("--readopt");
        for (const auto& line : diff::replicated_readoption_lines(plan, readopt && !preview)) std::cout << line << '\n';
        if (!readopt) return 0;
        if (!plan.adopted()) {
            // Groups current again need no edit; the command fails only when no stale group is resolved.
            if (plan.current_again()) {
                std::cout << "Nothing to save\n";
                return 0;
            }
            if (plan.stale())
                throw ValidationError("no stale recorded policy passes its review again; the reasons are listed above");
            return 0;
        }
        diff::apply_replicated_policy_readoption(editor, plan, image);
        const auto result = publish(editor.prepare_save("Re-adopt replicated policies"), preview);
        if (!preview && result == 0) diff::save_replicated_readoption_facts(editor.draft().root(), plan);
        return result;
    }
    if (!options.contains("--group")) {
        if (options.contains("--adopt") || options.contains("--withdraw"))
            throw ValidationError("--adopt and --withdraw need --group");
        // With the image, a recorded policy that no longer matches its review is listed as stale, with why.
        std::map<StableId, std::string, std::less<>> stale;
        if (options.contains("--image") && !records.reviews.empty()) {
            const auto image = load_pe(native_path(options.at("--image")));
            if (const auto routes = diff::project_replica_routes(editor.draft(), image))
                for (const auto& g : routes->summary.stale) stale.emplace(g.group, g.reason);
        }
        std::cout << records.groups.size() << " replicated groups\n";
        for (const auto& g : diff::replicated_group_rows(records)) {
            std::cout << g.id << " " << g.linkage_name << ": " << g.copies << " copies, " << g.roles << " roles, "
                      << (g.policy == ReplicatedPolicy::Single ? "single" : "per-unit")
                      << (g.recorded ? ", policy recorded" : ", no policy recorded");
            if (const auto at = stale.find(g.id); at != stale.end())
                std::cout << ", stale: " << at->second << ". Not applied until reviewed again";
            std::cout << '\n';
        }
        return 0;
    }
    const auto& group = diff::replicated_group(records, options.at("--group"));
    if (options.contains("--withdraw")) {
        if (options.contains("--adopt")) throw ValidationError("--adopt and --withdraw are separate requests");
        const auto operations = diff::replicated_policy_withdrawal(editor.draft(), group.id);
        const auto label = "Withdraw replicated policy for " + group.linkage_name;
        editor.apply(operations, label);
        std::cout << "Withdraws " << operations.size() << " policy records and sources\n";
        return publish(editor.prepare_save(label), preview);
    }
    if (!options.contains("--image")) throw ValidationError("a review needs --image");
    const auto image = std::make_shared<const PeImage>(load_pe(native_path(options.at("--image"))));
    const auto review = diff::review_replicated_group(editor.draft(), image, records, group);
    for (const auto& line : diff::replicated_review_lines(editor.draft(), review, records, group, 20)) std::cout << line << '\n';
    if (preview)
        for (const auto& line : diff::replicated_preview_lines(editor.draft(), review)) std::cout << line << '\n';
    const bool recorded = std::ranges::count(records.reviews, group.id, &ReplicatedPolicyRecord::group) > 0;
    if (recorded) {
        const auto generation = diff::stored_replicated_policy_generation(editor.draft(), image, review);
        if (generation) {
            std::cout << "Recorded policy: current"
                      << (generation == 1 ? " (first-generation fingerprints; --refresh rewrites them)" : "") << '\n';
            if (!preview) diff::remember_replicated_review_facts(editor.draft(), review);
        } else {
            std::cout << "Recorded policy: stale: " << diff::replicated_policy_stale_reason(editor.draft(), review, records)
                      << '\n';
            for (const auto& line : diff::replicated_policy_stale_details(editor.draft(), review, records, 5))
                std::cout << "  " << line << '\n';
        }
    }
    if (!options.contains("--adopt")) return 0;
    const auto planned =
        diff::prepare_replicated_policy_adoption(editor.draft(), image, review, acknowledgements(options.at("--adopt")));
    const auto label = "Adopt replicated policy for " + group.linkage_name;
    if (!diff::apply_replicated_policy_adoption(editor, planned, image)) {
        std::cout << "The recorded policy already matches this review\n";
        return 0;
    }
    std::cout << "Records " << planned.summary().correspondences << " role correspondences\n";
    const auto facts = diff::replicated_review_facts(editor.draft(), review);
    const auto result = publish(editor.prepare_save(label), preview);
    // The facts the review saw, for stale details later; the record stores only their digests.
    if (!preview && result == 0)
        diff::save_replicated_review_facts(editor.draft().root(), planned.summary().comparison_digest, facts);
    return result;
}

} // namespace diffzilla::detail
