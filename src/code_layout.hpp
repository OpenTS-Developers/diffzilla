#pragma once
#include "diffzilla/project_read.hpp"
#include "diffzilla/post_link.hpp"
#include <span>
#include <memory>

namespace diffzilla::detail {
enum class CodeLayoutChecks { All, AllocationBoundaries };
struct CodeLayoutWork {
    std::size_t owner_records_prepared = 0;
    std::size_t owner_candidates = 0;
    // Pointer lookup storage only; shared with analysis metadata, counted once.
    std::size_t record_positions_prepared = 0, record_position_bytes = 0;
};
// Reuse within one sequential check. Native inputs retain their model; legacy
// Project inputs and the image remain borrowed.
// Each call has its own diagnostic cap; preparation is lazy and cancellable.
class CodeLayoutContext {
public:
    CodeLayoutContext(const Project&, const PeImage&);
    CodeLayoutContext(ProjectReadView, const PeImage&);
    CodeLayoutContext(const Project&, const PeImage&, std::shared_ptr<const PostLinkPatchSet>);
    CodeLayoutContext(ProjectReadView, const PeImage&, std::shared_ptr<const PostLinkPatchSet>);
    ~CodeLayoutContext();
    std::vector<Diagnostic> diagnostics(std::string_view module, const NativeTaskControl* = nullptr,
                                      std::span<const StableId> owners = {},
                                      CodeLayoutChecks = CodeLayoutChecks::All);
    const CodeLayoutWork& work() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Empty module selects all modules. A nonempty owners list limits the owners
// checked, so inherited diagnostics cannot consume a new assignment's report.
// AllocationBoundaries filters before applying the diagnostic cap.
std::vector<Diagnostic> code_layout_diagnostics(ProjectReadView, const PeImage&, std::string_view module,
                                               const NativeTaskControl* = nullptr,
                                               std::span<const StableId> owners = {},
                                               CodeLayoutChecks = CodeLayoutChecks::All);
std::vector<Diagnostic> code_layout_diagnostics(const Project&, const PeImage&, std::string_view module,
                                               const NativeTaskControl* = nullptr,
                                               std::span<const StableId> owners = {},
                                               CodeLayoutChecks = CodeLayoutChecks::All);
}
