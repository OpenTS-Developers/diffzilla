#pragma once
#include "diffzilla/diff.hpp"
namespace diffzilla::diff {
// Uses the report's physical instruction alignment and operand rules, without scoring or rendering rows.
std::vector<OperandLink> aligned_operand_links(const SymbolInput&, const SymbolInput&, const CompareOptions&,
    const NativeTaskControl* = nullptr);
}
