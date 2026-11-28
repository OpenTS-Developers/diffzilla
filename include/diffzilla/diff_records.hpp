#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
namespace diffzilla::diff
{
inline constexpr std::uint32_t data_record_scope_version = 2;
enum class RecordScopeState {
    Profile,
    Declared,
    EvidenceIncomplete,
    BoundaryConflict,
    UnsupportedStorage,
    Untyped,
    Typed
};
std::string_view record_scope_state_name(RecordScopeState) noexcept;
struct DataRecordScopeData;
class DataRecordPair;
// One sealed allocation and a logical record, with an explicit residual. The
// residual is unclassified data, never inferred padding or a second definition.
class DataRecordScope
{
  public:
    DataRecordScope(const DataRecordScope&) noexcept = default;
    DataRecordScope& operator=(const DataRecordScope&) noexcept = default;
    const SymbolInput& allocation() const noexcept;
    std::string_view profile() const noexcept;
    std::optional<GeneratedKind> kind() const noexcept;
    std::optional<std::uint32_t> fixed_size() const noexcept;
    std::optional<std::uint64_t> declared_type_size() const noexcept;
    ExtentSource comparison_source() const noexcept;
    std::size_t retained_bytes() const noexcept;
    RecordScopeState state() const noexcept;
    std::uint64_t comparison_size() const noexcept;
    std::uint64_t trailing_size() const noexcept;
    std::string_view explanation() const noexcept;
    // Own each projection. References and masks retain allocation coordinates
    // until slicing. Rebase already-bound masks to the selected range.
    // These operations never change the sealed allocation or caller's input.
    SymbolInput record_input(const NativeTaskControl* = nullptr) const;
    std::optional<SymbolInput> trailing_input(const NativeTaskControl* = nullptr) const;

  private:
    friend class DataRecordPair;
    std::shared_ptr<const DataRecordScopeData> data_;
    explicit DataRecordScope(std::shared_ptr<const DataRecordScopeData> data) : data_(std::move(data)) {}
    friend std::optional<DataRecordScope> capture_data_record_scope(const SymbolInput&, std::string_view,
                                                                    const NativeTaskControl*);
};
// Recognize only fixture-confirmed fixed-size R1/R3/R4 records under msvc5/6.
// Copy bounded inputs before callbacks. Explicit sizes and conflicting evidence
// win over profile inference. R0, R2 and vtable lengths are never guessed.
std::optional<DataRecordScope> capture_data_record_scope(const SymbolInput&, std::string_view profile,
                                                         const NativeTaskControl* = nullptr);
// Seal both sides before any progress callback. The one-profile overload describes
// only the original. Rebuilt bounds remain independent COFF evidence unless the
// caller supplies a separately established rebuilt profile. A rebuilt COMDAT
// may also carry its own positive CodeView declaration size. That size never
// trims the original, and all allocation bytes remain independently available.
class DataRecordPair
{
  public:
    DataRecordPair(const DataRecordPair&) noexcept = default;
    DataRecordPair& operator=(const DataRecordPair&) noexcept = default;
    static std::optional<DataRecordPair> capture(const SymbolInput&, const SymbolInput&, std::string_view profile,
                                                 const NativeTaskControl* = nullptr);
    static std::optional<DataRecordPair> capture(const SymbolInput&, const SymbolInput&,
                                                 std::string_view original_profile, std::string_view rebuilt_profile,
                                                 const NativeTaskControl* = nullptr);
    bool record_view_available() const noexcept
    {
        const auto available = [](const auto& side) {
            return side.state() == RecordScopeState::Profile || side.state() == RecordScopeState::Declared ||
                   side.state() == RecordScopeState::Typed;
        };
        return available(target_) || available(base_);
    }
    const DataRecordScope& target() const noexcept { return target_; }
    const DataRecordScope& base() const noexcept { return base_; }

  private:
    DataRecordScope target_, base_;
    DataRecordPair(DataRecordScope target, DataRecordScope base) : target_(std::move(target)), base_(std::move(base)) {}
};
struct DataRecordComparison {
    DataRecordPair inputs;
    Result allocation, record;
    std::optional<Result> trailing;
};
// Raw allocation and unclassified context retain every byte regardless of
// padding policy. Record comparison uses the caller's criteria and bound masks.
DataRecordComparison compare_data_record_pair(const DataRecordPair&, CompareOptions = {},
                                              const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
