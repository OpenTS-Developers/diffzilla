#pragma once
// Commands the earlier build panel saved in the application settings (gui.ini): one JSON record per
// command. The panel reads them, and the move to command lines reads them once.
#include "build_command.hpp"
#include <QByteArray>
#include <QJsonArray>
#include <QString>

namespace diffzilla::gui
{
std::filesystem::path local_record_path(const QString&);
detail::ProcessEnvironment local_record_environment(bool inherit, const QJsonArray& values);
std::vector<std::filesystem::path> local_record_arguments(const QJsonArray& values);
// The record as a proposal. A record of a reviewed shared command sets scope, inputs and paths.
build::CommandProposal decode_local_record(const QString& root, const QByteArray& raw, std::string& scope,
                                           std::string& inputs, std::string& paths, bool& program_override);
} // namespace diffzilla::gui
