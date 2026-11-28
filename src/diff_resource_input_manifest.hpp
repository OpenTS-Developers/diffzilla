#pragma once
#include "diffzilla/diff_resource_inputs.hpp"
namespace diffzilla::diff
{
// Closed data-only manifest, independent of COFF/MAP inputs. Captures actual RES
// artifacts in supplied array order; repeated paths share storage, not identity.
CapturedResourceInputs capture_resource_inputs(const std::filesystem::path&, std::string_view image_sha256,
                                               const ResourceFileLimits& = {}, const NativeTaskControl* = nullptr,
                                               std::size_t retained_bytes = 256 * 1024 * 1024);
} // namespace diffzilla::diff
