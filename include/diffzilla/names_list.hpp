#pragma once

#include "diffzilla/edit.hpp"
#include "diffzilla/annotations.hpp"
#include <array>
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"

#include <limits>
#include <span>

namespace diffzilla {

// The names list: a CSV of the original's addresses and linkage names that a person writes by hand or
// exports from any tool. One row per symbol: address,name[,size][,kind].
//
// - UTF-8, with or without a byte order mark; lines end in LF or CRLF. Fields are separated by commas.
// - An optional header row names the columns in any order: address and name, and size and kind if
//   given, for example "address,name,kind". A column with another name is ignored, and the preview says so.
//   Without a header the order is address,name,size,kind.
// - Blank lines and lines that start with # are skipped.
// - Fields follow RFC 4180: a field in double quotes may hold commas and spaces, and "" is one quote.
//   Spaces around a field without quotes are dropped; a quoted name is kept exactly as written.
// - address: a virtual address in hex, 0x optional. It is not an RVA. When the digits read as decimal are
//   also an address in the original, the preview warns and the hex reading stays.
// - name: the linkage name, stored byte for byte. Nothing is demangled or compared after demangling.
// - size: decimal, or hex with 0x. It is stored for data only; a function's size is read and ignored.
// - binding, only with a header: external or local (a static). Without it, an added name is external.
// - second_name_of, only with a header: a name that this address has already. The row then adds one more symbol there.
// - kind: function or data. Without it, an address in an executable section is a function, else data.
//
// The list carries no relocations: the tool finds those in the original's bytes.
//
// The original itself can be the list when it is a PE file that Watcom's linker wrote with debug information. Each
// symbol is a row, and its number in that information, from 1, is the line.

// These only stop a file that is not a names list; they are far beyond any real one.
struct NamesListLimits {
    std::size_t input_bytes = std::size_t{4} * 1024 * 1024 * 1024;
    std::size_t rows = 16 * 1024 * 1024;
};

struct NamesListObjectStamp {
    std::string path, size, time;
    bool operator==(const NamesListObjectStamp&) const = default;
};
struct NamesListRow {
    std::size_t line = 0;               // where the row starts in the file, from 1
    std::uint64_t address = 0;          // a virtual address, as written
    std::optional<std::uint64_t> decimal; // the address read as decimal, when it has only the digits 0-9
    std::string name;
    std::optional<std::uint64_t> size;
    std::optional<SymbolKind> kind;
    std::optional<std::string> current;
    bool ticked = true;
    std::string object_path, object_size, object_time;
    bool selectable = true;
    std::string reason;
    std::vector<NamesListObjectStamp> objects;
    std::array<std::string, 2> grade_values, grade_bases;
    std::optional<std::uint64_t> extent_size;
    std::optional<SymbolBinding> binding;
    std::string second_name_of;
};
// The proposal_record of a row whose binding or second_name_of matters. Builds before these columns ignore them and
// would add another symbol, so they get a record that they refuse.
inline constexpr std::string_view name_record_with_binding = "name-2";
// The end of the reason of a proposal that is unticked only because it replaces a name.
inline constexpr std::string_view rename_is_your_choice = "To replace it, set ticked to 1 here and use names-list with --rename-ticked.";
// A line that is not a names list row, and why.
struct NamesListRejection {
    std::size_t line = 0;
    std::string reason;
};
struct NamesListFile {
    std::string sha256;
    std::string image_sha256; // the executable the names came from, when they did not come from a CSV
    std::size_t lines = 0;
    bool header = false;
    // Header columns with other names than address, name, size and kind are not read: the first five, quoted,
    // and how many there are.
    std::vector<std::string> ignored_columns;
    std::size_t ignored_column_count = 0;
    std::vector<NamesListRow> rows;
    std::vector<NamesListRejection> rejected;
    // Shared comparison guards, carried once in proposal_record rows of the CSV.
    std::vector<NamesListObjectStamp> comparison_objects;
    std::string comparison_root, comparison_mapping_guard;
};
// Refuses only a file that cannot be a names list: too large, UTF-16 or not text, a header without the
// address and name columns, or no readable row at all. A bad row is listed in rejected and the other rows still count.
NamesListFile parse_names_list(std::string_view bytes, NamesListLimits limits = {}, const NativeTaskControl* = nullptr);

// What applying one row does. Skip leaves the row out and says why.
enum class NamesListOutcome { Add, Unchanged, AddSize, Skip, Rename, Grade, SetBinding };
std::string_view names_list_outcome_name(NamesListOutcome) noexcept;

struct NamesListGradeChange {
    Grade assertion;
    bool clear = false;
    std::vector<std::string> previous;
};

struct NamesListEntry {
    std::size_t line = 0;
    std::optional<std::uint64_t> address;   // as written; absent when the row has no readable address
    std::string name;
    std::optional<SymbolKind> kind;         // the kind stored, or that would be
    std::optional<std::uint64_t> size;      // the size stored, or that would be (data only)
    std::optional<SymbolBinding> binding;   // the binding stored, or that would be
    std::string second_name_of;             // the first name, for a row that adds another one at its address
    NamesListOutcome outcome = NamesListOutcome::Skip;
    std::string reason;                     // for Skip
    StableId symbol;                        // the symbol added or given a size, or the one in the way
    std::string current_name;
    bool replacement_available = false;
    std::vector<NamesListGradeChange> grades;
    bool names_truncated = false;            // Service overview only; selected replacements report exact names.
};
// The jump tables in front of a function, with a compiler that puts them there. The original proves them once the list's
// names say where functions start, so the same change records them as the function's lead.
struct NamesListLead {
    StableId symbol;
    std::string name;
    std::uint64_t address = 0; // The function's entry, a virtual address.
    std::uint32_t lead = 0;    // How many bytes in front of it.
    std::string reason;        // Why it is not recorded, or empty.
};
struct NamesListCounts {
    std::size_t rows = 0, added = 0, unchanged = 0, sizes_added = 0, skipped = 0;
    std::size_t function_sizes_ignored = 0;
    std::size_t renamed = 0, rebound = 0, grades_changed = 0, bindings_changed = 0;
    std::size_t leads = 0; // The ones that are recorded.
};
struct NamesListPlan {
    std::string label, file_sha256, image_sha256;
    // Changes with the file, the mapping it was planned against, or any row's outcome.
    std::string digest;
    std::uint32_t image_base = 0, image_size = 0;
    std::size_t lines = 0;
    std::vector<std::string> warnings;
    // Few of the list's function addresses are called, stored or exported anywhere in the original, so the list
    // may be for another executable. Applying it needs confirmed, which only the user's command sets.
    bool needs_confirmation = false;
    bool confirmed = false;
    std::vector<NamesListEntry> entries;    // every row and rejected line, in file order
    NamesListCounts counts;
    StableId source_id;
    std::vector<std::pair<StableId, StableId>> rebinds;
    std::vector<NamesListLead> leads;
    std::string replacement_mapping_guard;
    bool replacement_review = false;
    // True when applying would change nothing: every name is already there or skipped, and no lead is missing.
    bool empty() const noexcept { return counts.added == 0 && counts.sizes_added == 0 && counts.renamed == 0 && counts.grades_changed == 0
        && counts.leads == 0 && counts.bindings_changed == 0; }
};
// Plans against the mapping and its original. A rename needs rename_ticked and a ticked row. Otherwise a name already at an
// address, a name used elsewhere, an address inside another symbol and two rows for one address are
// skipped and named, and so is a row that does not fit the original or a size that would cover a symbol.
NamesListPlan plan_names_list(const Project& mapping, const PeImage& original, const NamesListFile& file,
                              std::string label = {}, const NativeTaskControl* control = nullptr, bool rename_ticked = false);
// Review uses the same rename guards but leaves each eligible existing name alone unless its CSV line is selected.
NamesListPlan review_names_list(const Project&, const PeImage&, const NamesListFile&,
                                std::string label = {}, const NativeTaskControl* = nullptr);
NamesListPlan select_names_list_replacements(NamesListPlan review, std::span<const std::size_t> lines);
// Adds the plan's names and sizes to draft, which must be the mapping the plan read. Refuses a plan
// that needs confirmation when confirmed is not set.
void apply_names_list(Project& draft, const NamesListPlan& plan, const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
// The same as one undo step. Returns false when the plan changes nothing.
bool apply_names_list(ProjectEditor& editor, const NamesListPlan& plan, std::string description,
                      const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
// The preview as plain text: counts and warnings, then every skipped row with its line and reason,
// then the rows that change an existing symbol, then the first rows to add.
std::string names_list_report(const NamesListPlan& plan);

} // namespace diffzilla
