#pragma once
#include "build_command.hpp"
#include "compile_responses.hpp"
#include <span>

namespace diffzilla::build
{
enum class LegacyResponseProfile { Vc5, Vc6 };
enum class OptionOrigin { CommandLine, PrefixEnvironment, SuffixEnvironment, ResponseFile };
struct OptionSource {
    OptionOrigin origin = OptionOrigin::CommandLine;
    // For argv this is the argument index (excluding the executable). For a
    // response file it identifies that particular expansion occurrence.
    std::size_t index = 0, begin = 0, end = 0, line = 1;
    bool operator==(const OptionSource&) const = default;
};
struct CapturedResponseFile {
    std::filesystem::path physical_path;
    std::string physical_identity, bytes, sha256;
};
struct ResponseOccurrence {
    std::size_t file = 0;
    OptionSource source;
    std::filesystem::path requested_path;
};
struct ExpandedOption {
    std::string value;
    OptionSource source;
};
struct ResponseCaptureLimits {
    std::size_t files = 256, occurrences = 4096, depth = 64, options = 65536;
    std::size_t file_bytes = 8 * 1024 * 1024, input_bytes = 32 * 1024 * 1024;
    std::size_t retained_bytes = 256 * 1024 * 1024;
};
struct ResponseCaptureData;
class ResponseCapture
{
  public:
    ResponseCapture(const ResponseCapture&) = default;
    ResponseCapture& operator=(const ResponseCapture&) = default;
    const CommandProposal& source() const noexcept;
    LegacyResponseProfile profile() const noexcept;
    unsigned codepage() const noexcept;
    std::span<const CapturedResponseFile> files() const noexcept;
    std::span<const ResponseOccurrence> occurrences() const noexcept;
    std::span<const ExpandedOption> options() const noexcept;
    const std::string& fingerprint() const noexcept;

  private:
    std::shared_ptr<const ResponseCaptureData> data_;
    explicit ResponseCapture(std::shared_ptr<const ResponseCaptureData>);
    friend ResponseCapture capture_legacy_msvc_responses(const CommandProposal&, LegacyResponseProfile, unsigned,
                                                         ResponseCaptureLimits, const NativeTaskControl*);
};
// Explicit worker-side disk capture. Requires a complete noninherited local
// environment and cwd. No compiler launch, approval, project IO or file writes.
// Current adapter is Windows ACP 1251 only, for the observed CL 11/12 grammar.
// UNC/device namespaces and drive-relative response paths are not admitted.
// Read leases prevent writes/deletion of admitted files until capture finishes.
// Source metadata is not proof of an earlier build or a replay authorization.
ResponseCapture capture_legacy_msvc_responses(const CommandProposal&, LegacyResponseProfile, unsigned codepage = 1251,
                                              ResponseCaptureLimits = {}, const NativeTaskControl* = nullptr);
// Bounded native record data, including the complete chosen environment and
// original response bytes. Machine-local only; no file IO or approval. Restore
// regenerates options/provenance from owned payloads instead of trusting rows.
} // namespace diffzilla::build
