#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace diffzilla::diff {
struct ImageObjectStamp {
    std::string path, member;
    std::uintmax_t size = 0;
    std::int64_t write_time = 0;
    bool valid = false;
    bool operator==(const ImageObjectStamp&) const = default;
};
// Metadata only. A stamp decides whether to capture again, never content identity.
ImageObjectStamp image_object_stamp(const std::filesystem::path&, std::string path, std::string member = {});
} // namespace diffzilla::diff
