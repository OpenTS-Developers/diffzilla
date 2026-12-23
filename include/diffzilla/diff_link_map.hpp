#pragma once
#include "diffzilla/diff_mask_rules.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <cstdint>
#include <map>
#include <memory>
namespace diffzilla::diff
{
// A MAP lists every symbol, so its size, lines, symbols and the work to place them grow with the
// project: by default only memory bounds them. Line, name and group limits guard against a damaged file.
struct LinkMapLimits {
    std::size_t input_bytes = SIZE_MAX, retained_bytes = SIZE_MAX;
    std::size_t lines = SIZE_MAX, line_bytes = 16384, name_bytes = 4096;
    std::size_t groups = 32768, symbols = SIZE_MAX, diagnostics = 256, placement_work = SIZE_MAX;
};
struct LinkMapAddress {
    std::uint16_t segment = 0;
    std::uint32_t offset = 0;
    bool operator==(const LinkMapAddress&) const = default;
};
struct LinkMapGroup {
    LinkMapAddress address;
    std::uint32_t size = 0;
    std::string name, classification;
    std::size_t line = 0;
};
struct LinkMapSymbol {
    LinkMapAddress address;
    std::uint32_t value = 0;
    std::string name, object;
    bool function = false, indirect = false, local = false;
    std::size_t line = 0;
};
struct LinkMapDiagnostic {
    std::size_t line = 0;
    std::string text;
};
// Wlink: the map of Watcom's linker, versions 10.x. It has the link time instead of a timestamp, no preferred
// base, no address besides segment:offset, and nothing says which symbols are functions or where a module's
// sections are. Its groups() are the rows of the Segments table.
enum class LinkMapFormat { Microsoft, Wlink };
// One segment number of a WLINK map: the segments that share it lie in one or more PE sections.
struct LinkMapSegment {
    std::uint16_t number = 0;
    std::string name;        // the group's name, or the first segment's when they are in no group
    std::uint64_t size = 0;  // without the STACK class, which gets no space in the image
};
struct LinkMapData;
class LinkMap
{
  public:
    LinkMap(const LinkMap&) = default;
    LinkMap& operator=(const LinkMap&) = default;
    const std::string& sha256() const noexcept;
    const std::string& module() const noexcept;
    LinkMapFormat format() const noexcept;
    // Absent in a WLINK map.
    std::optional<std::uint32_t> timestamp() const noexcept;
    std::optional<std::uint32_t> preferred_base() const noexcept;
    // A WLINK map's link time in seconds since 1970, in the linker's local time.
    std::optional<std::int64_t> created() const noexcept;
    std::optional<std::uint32_t> link_seconds() const noexcept; // how long a WLINK link took, rounded up
    std::span<const LinkMapSegment> segments() const noexcept;
    // Symbols a WLINK map gives by their readable C++ form, which no object has. Link with option mangledname.
    std::size_t readable_names() const noexcept;
    std::optional<LinkMapAddress> entry_point() const noexcept;
    std::span<const LinkMapGroup> groups() const noexcept;
    std::span<const LinkMapSymbol> symbols() const noexcept;
    std::span<const LinkMapDiagnostic> diagnostics() const noexcept;
    std::size_t unknown_lines() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit LinkMap(std::shared_ptr<const LinkMapData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkMapData> data_;
    friend LinkMap parse_link_map(std::string_view, LinkMapLimits, const NativeTaskControl*);
    friend LinkMap place_wlink_symbols(const LinkMap&, const PeImage&, const std::map<std::uint16_t, std::uint32_t>&);
};
LinkMap parse_link_map(std::string_view, LinkMapLimits = {}, const NativeTaskControl* = nullptr);
LinkMap load_link_map(const std::filesystem::path&, LinkMapLimits = {}, const NativeTaskControl* = nullptr);

enum class LinkMapStorage { Initialized, Reserved, Boundary, Absolute, Unmapped, Unlocated };
std::string_view link_map_storage_name(LinkMapStorage) noexcept;
struct LinkMapGroupPlacement {
    std::optional<std::uint32_t> rva;
    std::uint64_t initialized_bytes = 0, reserved_bytes = 0, unmapped_bytes = 0;
};
struct LinkMapSymbolPlacement {
    std::optional<std::uint32_t> rva, file_offset;
    LinkMapStorage storage = LinkMapStorage::Unlocated;
};
struct LinkMapEntryJump {
    std::uint32_t source_rva = 0, target_rva = 0;
    std::uint8_t size = 0;
};
struct LinkedLimits;
// A MAP written by a variant link: the real build's inputs and options plus
// /MAP, into a private directory. It describes the real executable only after
// the two images compare equal outside the selected PE rule masks.
class LinkMapVariant
{
  public:
    const std::string& image_sha256() const noexcept { return image_sha256_; }
    const std::string& real_image_sha256() const noexcept { return real_image_sha256_; }
    std::uint32_t timestamp() const noexcept { return timestamp_; }
    const DiffMaskRules& rules() const noexcept { return rules_; }
    // Bytes excluded by the rules on the real side; their values may differ.
    std::uint64_t excluded_bytes() const noexcept { return excluded_bytes_; }

  private:
    LinkMapVariant() = default;
    std::string image_sha256_, real_image_sha256_;
    std::uint32_t timestamp_ = 0;
    DiffMaskRules rules_;
    std::uint64_t excluded_bytes_ = 0;
    friend LinkMapVariant prove_link_map_variant(const PeImage&, const PeImage&, const DiffMaskRules&,
                                                 const LinkedLimits&, const NativeTaskControl*);
};
// Refuses unless the variant has the real image's geometry and file bytes
// outside the applied rule spans. Listed and symbol masks never take part.
LinkMapVariant prove_link_map_variant(const PeImage& real, const PeImage& variant, const DiffMaskRules&,
                                      const LinkedLimits&, const NativeTaskControl* = nullptr);
struct LinkMapEvidence {
    explicit LinkMapEvidence(LinkMap value) : map(std::move(value)) {}
    // Set when the MAP timestamp was checked against a proven variant link.
    std::optional<LinkMapVariant> variant;
    LinkMap map;
    std::string image_sha256;
    std::optional<std::uint32_t> entry_rva;
    bool entry_checked = false;
    std::vector<LinkMapEntryJump> entry_jumps;
    std::vector<LinkMapGroupPlacement> groups;
    std::vector<LinkMapSymbolPlacement> symbols;
    std::size_t located_groups = 0, initialized_symbols = 0, reserved_symbols = 0;
    std::size_t boundary_symbols = 0, absolute_symbols = 0, unmapped_symbols = 0, unlocated_symbols = 0;
    // Unique declared group coverage on the rebuilt side, not matching credit.
    std::uint64_t initialized_group_bytes = 0, reserved_group_bytes = 0, unlocated_group_bytes = 0;
    // Public lines whose address does not add up, by MAP line; their symbols are unlocated (A33).
    std::vector<LinkMapDiagnostic> inconsistent_lines;
};
// Validates header timestamp/base, entry and segment arithmetic against one
// captured PE. Segment numbers are not assumed to be PE section ordinals.
// Public points and declared group coverage never establish symbol extents.
// With a variant, its proof must name this image, and the MAP timestamp is
// checked against the variant link instead.
// A WLINK map is checked against the link time, the section names and sizes, and the entry point. The returned
// map's symbols have their addresses in value, as a Microsoft map gives them.
LinkMapEvidence bind_link_map(const LinkMap&, const PeImage&, LinkMapLimits = {}, const NativeTaskControl* = nullptr,
                              const LinkMapVariant* = nullptr);
} // namespace diffzilla::diff
