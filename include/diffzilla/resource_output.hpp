#pragma once
#include "diffzilla/resource_file.hpp"
namespace diffzilla
{
struct ResourceOutputRecord {
    PeResourceName type, name;
    std::uint32_t data_version = 0, version = 0, characteristics = 0;
    std::uint16_t memory_flags = 0, language = 0;
    std::vector<std::byte> payload, header_extension;
};
struct ResourceOutputLimits {
    std::size_t output_bytes = 128 * 1024 * 1024, working_bytes = 256 * 1024 * 1024;
    std::size_t records = 65536, name_units = 4096, work = 4000000;
};
void validate_resource_output_limits(const ResourceOutputLimits&);
// Emit a canonical Win32 RES marker and explicit records in supplied order.
// Retains duplicate keys, empty payloads, raw UTF-16 units and header extensions.
// Identifiers must fit the RES name/ordinal encoding; extension sizes are DWORD
// aligned. Alignment padding is generated as zero, including final padding.
// Inputs, options and observer are owned before progress callbacks. Working
// admission includes sealed copies and the returned buffer, excluding caller
// storage. Limits, cancellation, allocation and observer errors publish nothing.
// Pure encoding: no IO, payload interpretation, link selection or mapping edits.
std::vector<std::byte> emit_resource_file(std::span<const ResourceOutputRecord>, const ResourceOutputLimits& = {},
                                          const NativeTaskControl* = nullptr);
} // namespace diffzilla
