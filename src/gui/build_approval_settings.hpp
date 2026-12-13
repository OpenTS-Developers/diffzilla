#pragma once
// Build approvals and the earlier panel's commands in the application settings (gui.ini).
// QtCore only: no widgets.
#include "build_setup.hpp"
#include <QByteArray>
#include <QSettings>
#include <QString>

namespace diffzilla::gui
{
// Binds approvals to this machine and user profile. Without a machine identity it changes at each start,
// so approvals last until diffzilla closes.
QByteArray build_approval_authority();
// "localBuild/v1/<SHA-256 of the project folder text>", the earlier panel's group.
QString earlier_build_group(const QString& project_root);

class SettingsApprovalStore final : public build::BuildApprovalStore
{
  public:
    std::optional<std::string> value(const std::string& key) const override;
    void set(const std::string& key, const std::string& value) override;
    void remove(const std::string& key) override;
    std::vector<std::string> child_keys(const std::string& group) const override;
    bool sync() override;

  private:
    mutable QSettings settings_;
};
// This project's approvals, with the earlier panel's Command line approval counted for the same text
// and Run in.
build::BuildApprovals build_approvals(build::BuildApprovalStore&, const QString& project_root);

// Commands the earlier panel saved for this project, for the move to command lines.
struct EarlierBuildCommands {
    std::optional<build::EarlierLocalCommand> project;
    std::vector<build::EarlierLocalCommand> objects;
    // A saved command that could not be read, in words for the user.
    std::vector<QString> problems;
};
EarlierBuildCommands read_earlier_build_commands(const QString& project_root);
} // namespace diffzilla::gui
