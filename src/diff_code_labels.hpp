#pragma once
#include "diff_project.hpp"

namespace diffzilla::diff {
// One report, one project view. The index borrows its rows from that view.
class CodeLabelIndex {
    struct Data;
    std::shared_ptr<Data> data_;
public:
    std::size_t model_reads = 0, code_comparisons = 0;
    std::optional<CodeLabelInputs> inputs(const ProjectReadView&, const Object&, std::size_t,
        const SymbolInput&, const SymbolInput&, const NativeTaskControl* = nullptr, const CompareOptions& = {});
};
}
