#pragma once
#include "json.hpp"
#include <filesystem>
#include <iosfwd>
#include <map>
#include <stop_token>
#include <string>

namespace diffzilla::detail
{
std::filesystem::path type_build_coordination_directory();
// diffzilla type-build: plans the isolated /Z7 type compile of one compile
// record and prints it for review. Only with --approve set to the exact
// command fingerprint does it run, under the same machine-local coordination
// as GUI builds, and publish the type object with a receipt. Type objects are
// hints: their listed inputs are not complete dependency evidence, and they
// are never diffed or linked.
struct TypeBuildOutcome {
    std::string fingerprint;           // The reviewed command's fingerprint, once planned.
    std::filesystem::path type_object; // The published (or unchanged) type object.
};
// A stop request ends a running compile and publishes nothing.
int run_type_build_cli(const std::string& database, const std::map<std::string, std::string>& options,
                       std::ostream& out, std::ostream& err, TypeBuildOutcome* outcome = nullptr,
                       std::stop_token stop = {});
// The CodeView type a published type object declares for one linkage name,
// after checking the object against its receipt. Sets a one-line annotation.
// The result is display evidence only: callers must not let it change an
// extent, a data scope, a mask or a score.
nlohmann::json type_object_hint(const std::filesystem::path& type_object, std::string_view linkage_name,
                                std::string& annotation);
} // namespace diffzilla::detail
