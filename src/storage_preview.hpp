#pragma once

#include "diffzilla/service.hpp"

namespace diffzilla::detail {

void validate_storage_preview_prerequisites(const Project&, std::span<const Operation>,
                                            const NativeTaskControl* = nullptr);

SwitchStoragePreview preview_storage(ProjectSnapshot, const Project&, const PeImage&, SwitchStoragePreview,
    std::string_view proposed_detail, std::span<const Operation> prerequisites, bool strict_v2,
    const NativeTaskControl* = nullptr, void (*replace_input)(Project&, const Project&) = nullptr);

} // namespace diffzilla::detail
