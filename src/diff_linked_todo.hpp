#pragma once
#include "diff_linked_workbench.hpp"
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
namespace diffzilla::diff
{
// What stands between a rebuilt executable and a byte-identical one. Every byte
// that differs at its file offset ends up in one class, or counts as unexplained.
enum class LinkedTodoGroup { Moves, CodeDiffers, DataDiffers, Imports, LinkSettings, NotProved };
inline constexpr std::size_t linked_todo_group_count = 6;
std::string_view linked_todo_group_name(LinkedTodoGroup) noexcept;
std::string_view linked_todo_group_hint(LinkedTodoGroup) noexcept;
enum class LinkedTodoKind {
    SizeDiffers,
    ExtraOrNotMapped,
    OutOfOrder,
    GapChanged,
    Missing,
    CodeDiffers,
    DataDiffers,
    WrongSection,
    Imports,
    Resources,
    RelocationTable,
    Overlay,
    LinkSetting,
    EntryPoint,
    SectionLayout,
    NotProved
};
enum class LinkedByteClass {
    Shifted,      // Equal once realigned; only earlier causes moved it.
    MovedAddress, // A relocated field that names the paired target.
    Fill,
    FollowsLayout, // Header, table or directory contents that follow from the layout.
    Masked,
    Cause,
    NotProved,
    Unexplained
};
inline constexpr std::size_t linked_byte_class_count = 8;
std::string_view linked_byte_class_name(LinkedByteClass) noexcept;
struct LinkedTodoItem {
    LinkedTodoGroup group = LinkedTodoGroup::Moves;
    LinkedTodoKind kind = LinkedTodoKind::GapChanged;
    std::string name, where, section, change, detail, row_id, input;
    std::optional<std::uint32_t> target_rva, base_rva;
    std::int64_t delta = 0;
    std::uint64_t bytes = 0;
    std::size_t fields = 0;
    std::optional<double> strict;
    bool own = true, code = false;
};
// One symbol from the mapped comparison.
struct LinkedTodoRow {
    std::string id, name, unit, kind, state, input;
    std::optional<std::uint32_t> target_rva, base_rva;
    std::optional<std::uint64_t> base_file_offset;
    std::uint64_t target_bytes = 0, base_bytes = 0;
    std::optional<double> strict;
    bool own = true;
    // Links paired it, so its number is no coincidence.
    bool linked = false;
    // Its RTTI flag for a repeated base class differs and doesn't count in its score.
    bool flag_ignored = false;
    // Zero bytes after it that its score left out. Not in base_bytes, though they still take up room.
    std::uint64_t padding = 0;
};
// A stretch of one section read side by side; realigned, so a size change doesn't shift what follows.
enum class LinkedTodoPieceKind { Symbol, Gap, Missing, Extra, Tail };
struct LinkedTodoPiece {
    std::uint32_t target_rva = 0, target_size = 0, base_rva = 0, base_size = 0;
    LinkedTodoPieceKind kind = LinkedTodoPieceKind::Gap;
    std::optional<std::size_t> row;
    // The next piece's differences start here in `differences`.
    std::size_t first_difference = 0, difference_count = 0;
};
struct LinkedTodoSection {
    std::string name;
    std::uint32_t target_rva = 0, target_size = 0, base_rva = 0, base_size = 0;
    bool paired = true, positional = false;
    std::vector<LinkedTodoPiece> pieces;
};
struct LinkedTodoDifference {
    std::uint32_t target_rva = 0, size = 0;
    std::optional<std::uint32_t> base_rva;
    LinkedByteClass kind = LinkedByteClass::Cause;
    std::optional<std::size_t> item;
};
struct LinkedTodoFileRange {
    std::uint64_t offset = 0, size = 0;
    LinkedByteClass kind = LinkedByteClass::Unexplained;
};
// How one header or record field counted, so the Headers list reads the same as the to-do list.
struct LinkedTodoHeaderField {
    std::string field;
    LinkedByteClass kind = LinkedByteClass::FollowsLayout;
};
struct LinkedTodoReport {
    std::optional<bool> identical;
    std::optional<double> raw_percent, image_percent, masked_percent;
    std::uint64_t raw_difference_bytes = 0;
    bool provisional = false, have_symbols = false;
    std::vector<LinkedTodoItem> items;
    std::array<std::uint64_t, linked_byte_class_count> bytes{};
    std::array<std::size_t, linked_todo_group_count> group_counts{};
    std::size_t moved_addresses = 0, shifted_functions = 0, shifted_data = 0, not_proved_fields = 0;
    bool entry_accounted = false;
    std::size_t section_fields_accounted = 0, header_fields_accounted = 0;
    std::vector<std::string> masked_names;
    std::vector<LinkedTodoHeaderField> header_fields;
    std::vector<LinkedTodoSection> sections;
    std::vector<LinkedTodoDifference> differences;
    std::vector<LinkedTodoRow> rows;
    // Coalesced runs of bytes that differ at their file offset, with their class.
    std::vector<LinkedTodoFileRange> file_ranges;
    std::optional<double> code_percent, exact_percent;
    std::optional<std::uint64_t> functions, functions_at_100;
    std::size_t to_fix() const noexcept;
    std::uint64_t unexplained() const noexcept { return bytes[static_cast<std::size_t>(LinkedByteClass::Unexplained)]; }
    std::uint64_t classified() const noexcept;
    std::size_t retained_bytes() const noexcept;
};
struct LinkedTodoInput {
    const PeImage* target = nullptr;
    const PeImage* base = nullptr;
    // Header and record rows must be complete, so ask for enough of them.
    const LinkedImageReport* raw = nullptr;
    const LinkObjectEvidence* objects = nullptr;
    const LinkMapEvidence* map = nullptr;
    const PeImportEvidence* imports = nullptr;
    const PeResourceEvidence* resources = nullptr;
    std::vector<LinkedTodoRow> rows;
    std::optional<double> code_percent, exact_percent;
    std::optional<std::uint64_t> functions, functions_at_100;
    bool provisional = false;
};
// Rows and the headline measures from a mapped report's JSON.
struct LinkedTodoSymbols {
    std::vector<LinkedTodoRow> rows;
    std::optional<double> code_percent, exact_percent;
    std::optional<std::uint64_t> functions, functions_at_100;
};
LinkedTodoSymbols linked_todo_symbols(std::string_view project_report_json, const NativeTaskControl* = nullptr);
struct ProjectReport;
// The same from a report: from its tree when the report has one (ProjectReportOptions::keep_document), as from
// the text that tree writes.
LinkedTodoSymbols linked_todo_symbols(const ProjectReport& report, const NativeTaskControl* = nullptr);
LinkedTodoReport linked_todo(LinkedTodoInput, const NativeTaskControl* = nullptr);
std::string linked_todo_text(const LinkedTodoReport&);
std::string linked_todo_verdict(const LinkedTodoReport&);
std::string linked_todo_accounted(const LinkedTodoReport&);
} // namespace diffzilla::diff
