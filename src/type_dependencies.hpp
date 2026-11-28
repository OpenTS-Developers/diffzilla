#pragma once
#include "type_compile_plan.hpp"
#include "json.hpp"
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::build
{
// The dependency pass of a type build: the type command's compiler, directory,
// sealed environment and options, without outputs, debug or PCH options, and
// with /E. It writes nothing; its output is read only for #line directives.
// Approving the type command's fingerprint covers this derived command.
CommandProposal type_preprocess_command(const TypeCompilePlan&);

// Collects every file /E names in a "#line N "path"" directive. VC5 and VC6
// emit one on entering each file the front end opens, including empty and
// guarded headers; a #pragma once skip opens nothing.
class PreprocessedFiles
{
  public:
    explicit PreprocessedFiles(std::filesystem::path cwd);
    void feed(std::string_view bytes);
    // Opened files in first-open order, absolute and normalized. Throws when
    // the output held more names than the limit.
    std::vector<std::filesystem::path> finish();

  private:
    std::filesystem::path cwd_;
    std::string line_;
    std::vector<std::filesystem::path> files_;
    bool overflow_ = false;
};

// Dependency evidence of one type compile: the bytes of every opened file, the
// existence of every include candidate the search could have chosen instead,
// and the compiler's own files. Candidates are a superset of the real search:
// each opened file's spelling relative to any search directory (/I, INCLUDE,
// the working directory and every opened file's directory), tried in every
// one of those directories. Compiler files are the compiler's directory and the
// DLLs its executables import, along the Windows search order.
nlohmann::json observe_type_dependencies(const TypeCompilePlan&, const std::vector<std::filesystem::path>& opened);
// What changed since the evidence was recorded; empty means unchanged.
std::vector<std::string> check_type_dependencies(const nlohmann::json& evidence, std::size_t limit = 8);
} // namespace diffzilla::build
