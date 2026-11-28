#pragma once
#include "process_runner.hpp"
#include <memory>

namespace diffzilla::build
{
struct CommandSpecification {
    std::filesystem::path project_root;
    detail::ProcessCommand process;
};
struct CommandData;
// An owned, immutable proposal. Creating or importing one never grants approval.
class CommandProposal
{
  public:
    CommandProposal(const CommandProposal&) = default;
    CommandProposal& operator=(const CommandProposal&) = default;
    const CommandSpecification& specification() const noexcept;
    const std::string& fingerprint() const noexcept;
    // Opaque, versioned exact configuration for machine-local approval storage.
    // Contains environment values. Never put this in project/report output.
    const std::string& configuration_key() const noexcept;

  private:
    std::shared_ptr<const CommandData> data_;
    explicit CommandProposal(std::shared_ptr<const CommandData>);
    friend CommandProposal propose_command(CommandSpecification, std::stop_token);
    friend class LocalCommandApprovals;
};
CommandProposal propose_command(CommandSpecification, std::stop_token = {});

// Runs only after exact authorization and accepted-run registration. It receives
// the combined caller/revocation token and the original absolute deadline.
// A refusal prevents launch; exceptions unwind registration before propagation.
using CommandPreparation =
    std::function<std::optional<detail::ProcessResult>(std::stop_token, std::chrono::steady_clock::time_point)>;
// Called only after run_process has cleaned up the attempted process and its
// descendants, while the accepted grant/combined token/deadline remain alive.
// May replace the result. Preparation refusal or exceptions skip completion;
// callback exceptions propagate after process cleanup and retire registration.
using CommandCompletion = std::function<std::optional<detail::ProcessResult>(
    const detail::ProcessResult&, std::stop_token, std::chrono::steady_clock::time_point)>;
struct ApprovalState;
struct CommandGrant;
// A local capability; not a serialized digest or a project setting.
class CommandApproval
{
  public:
    CommandApproval(const CommandApproval&) = default;
    CommandApproval& operator=(const CommandApproval&) = default;

  private:
    std::weak_ptr<ApprovalState> owner_;
    std::shared_ptr<CommandGrant> grant_;
    CommandApproval(std::shared_ptr<ApprovalState>, std::shared_ptr<CommandGrant>);
    friend class LocalCommandApprovals;
};
// Private application mechanism. approve() requires a deliberate local review or an exact previously
// approved record from machine-local settings;
// it must never be called by project loading, imports, service or MCP handlers.
// The GUI integration owns machine-local persistence and deliberate review.
class LocalCommandApprovals
{
  public:
    LocalCommandApprovals();
    ~LocalCommandApprovals();
    LocalCommandApprovals(const LocalCommandApprovals&) = delete;
    LocalCommandApprovals& operator=(const LocalCommandApprovals&) = delete;
    CommandApproval approve(const CommandProposal&, std::string_view context = {});
    // Retire one local use context without cancelling its accepted runs.
    void invalidate(const CommandProposal&, std::string_view context = {});
    bool approved(const CommandProposal&, const CommandApproval*) const;
    // Reject future uses of existing grants without cancelling accepted runs.
    // Explicit revocation still cancels those runs until they finish.
    void invalidate_all();
    bool has_active_runs() const;
    void revoke(const CommandProposal&);
    void revoke_all();
    detail::ProcessResult run(const CommandProposal&, const CommandApproval*, std::stop_token,
                              std::chrono::steady_clock::time_point, detail::ProcessOutputObserver = {},
                              CommandPreparation = {}, CommandCompletion = {});

  private:
    std::shared_ptr<ApprovalState> state_;
};
} // namespace diffzilla::build
