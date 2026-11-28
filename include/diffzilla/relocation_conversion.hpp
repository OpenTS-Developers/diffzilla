#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla {

struct UndecidedRelocations {
    std::size_t in_code = 0;
    std::size_t in_data = 0;
    std::size_t without_owner = 0;
    std::size_t scanner_code = 0, scanner_data = 0, scanner_without_owner = 0;
    std::size_t hand_added = 0, dangling_decision = 0, existing_without_target = 0;
    std::size_t total() const noexcept { return in_code + in_data + without_owner; }
};

struct RelocationConversionWork {
    std::size_t allocations_examined = 0;
    std::size_t references_examined = 0;
    std::size_t auxiliary_rows_examined = 0;
    std::size_t diagnostics_examined = 0;
};

UndecidedRelocations relocation_conversion_preview(const Project&, const NativeTaskControl* = nullptr);
UndecidedRelocations undecided_relocations(const Project&, const NativeTaskControl* = nullptr);
// Call inside one ProjectEditor::apply group. This changes only the draft.
UndecidedRelocations convert_undecided_relocations(Project&, const NativeTaskControl* = nullptr,
                                                 RelocationConversionWork* = nullptr);
std::string relocation_conversion_required_message(const UndecidedRelocations&);
void require_converted_relocations(const Project&);

} // namespace diffzilla
