#pragma once

#include "diffzilla/discovery.hpp"
#include "code_layout.hpp"
#include "code_metadata.hpp"
#include "value_search.hpp"
#include <memory>
#include <Zydis/Zydis.h>
#include <array>
#include <map>
#include <set>
#include <deque>

namespace diffzilla::detail {

enum class WalkPolicy { Function, Coverage };
struct InstructionFact {
    Rva start;
    ZydisDecodedInstruction instruction{};
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
};

// Owns transient state only. Every continuation spends a fresh work budget;
// total ceilings apply to the job, independently of the listing decode cache.
class CodeAnalysis {
public:
    CodeAnalysis(const Project& project, const PeImage& image, Rva entry,
                 WalkPolicy policy, DiscoveryLimits limits = {}, std::vector<Rva> roots = {},
                 std::shared_ptr<const CodeMetadataIndex> metadata = {}, const NativeTaskControl* = nullptr,
                 std::shared_ptr<const PostLinkPatchSet> compiler = {});
    // Given within, roots, reads and traversal also stay inside that span.
    CodeAnalysis(ProjectReadView model,const PeImage& image,Rva entry,
                 WalkPolicy policy,DiscoveryLimits limits = {},std::vector<Rva> roots = {},
                 std::shared_ptr<const CodeMetadataIndex> metadata = {},const NativeTaskControl* = nullptr,
                 std::shared_ptr<const PostLinkPatchSet> compiler = {}, std::optional<DiscoverySpan> within = {});
    bool advance(std::size_t work, const NativeTaskControl* control = nullptr);
    const CodeMetadataWork& metadata_work() const noexcept { return metadata_work_; }
    std::size_t input_bytes() const { return input_bytes_; }
    const FunctionProposal& result() const { return result_; }
    const std::map<std::uint32_t, InstructionFact>& instructions() const { return instructions_; }
    // Where the code has the address of the list of values in front of a table, if the table has one.
    std::optional<std::uint32_t> list_field(const DiscoveryTable& table) const;
private:
    std::shared_ptr<const CodeMetadataIndex> metadata_;
    CodeMetadataWork metadata_work_;
    const PeImage& image_;
    std::shared_ptr<const PostLinkPatchSet> compiler_;
    std::vector<std::byte> read(Rva,std::uint64_t) const;
    WalkPolicy policy_;
    DiscoveryLimits limits_;
    FunctionProposal result_;
    ZydisDecoder decoder_{};
    std::map<std::uint32_t, InstructionFact> instructions_;
    std::map<std::uint32_t, std::uint64_t> occupied_;
    std::deque<std::uint32_t> queue_;
    std::set<std::uint32_t> queued_;
    std::vector<std::uint32_t> roots_, dispatches_;
    std::set<std::uint32_t> handled_dispatches_;
    // Tables in a stored function lead, by address. The lead gives their end, so they need no guard. With a list of values
    // in front of its table, a `switch` searches the list first, and the list is a part of the lead too.
    struct LeadTable {
        std::uint32_t begin = 0;         // Of the list, or of the table.
        CodeMetadataIndex::FunctionLead lead;
        std::uint32_t search = 0;        // The first instruction of the search, or the jump.
        bool certain = true;
    };
    std::map<std::uint32_t, LeadTable> lead_tables_;
    std::optional<ValueSearch> search_of(std::uint32_t dispatch) const;
    void confirm_lead_tables();
    std::map<std::uint32_t, std::vector<std::uint32_t>> successors_;
    std::uint64_t lower_ = 0, upper_ = 0;
    // Where finishing starts to look for gaps: a requested span's start, else the primary start.
    std::uint64_t gaps_from_ = 0;
    const Contribution* owner_ = nullptr;
    std::string toolchain_;
    bool done_ = false;
    void exit(std::uint32_t source, std::optional<Rva> target, DiscoveryExitKind kind);
    void enqueue(std::uint32_t source, std::uint64_t target, DiscoveryEdgeKind kind);
    void stop_limit();
    std::size_t records() const;
    bool reserve_records(std::size_t count = 1);
    void note(std::string text);
    void decode_one(std::uint32_t address);
    bool table(std::uint32_t dispatch);
    void table_entry();
    void complete_table();
    void lead_table(std::uint32_t dispatch, Rva table, const CodeMetadataIndex::FunctionLead&, const std::optional<ValueSearch>&);
    struct TableWork {
        DiscoveryTable value;
        std::optional<std::size_t> count;
        std::size_t maximum = 0;
    };
    std::optional<TableWork> table_work_;
    std::size_t input_bytes_ = 0;
    std::optional<std::size_t> guarded_count(std::uint32_t dispatch, ZydisRegister index);
    const NativeTaskControl* control_ = nullptr;
    std::size_t proof_steps_ = 0, table_entries_ = 0;
    void finish();
};

void validate_discovery_request(const Project&, const PeImage&, Rva, DiscoveryLimits);
void validate_discovery_request(const ProjectReadView&,const PeImage&,Rva,DiscoveryLimits);
FunctionProposal analyze_function_prepared(const ProjectReadView&,const PeImage&,Rva,DiscoveryLimits,
                                           const NativeTaskControl*,std::shared_ptr<const CodeMetadataIndex>);
FunctionProposal analyze_function(const ProjectReadView&,const PeImage&,Rva,DiscoveryLimits = {},
                                 const NativeTaskControl* = nullptr);
FunctionProposal analyze_function_prepared(const Project&, const PeImage&, Rva, DiscoveryLimits,
                                           const NativeTaskControl*, std::shared_ptr<const CodeMetadataIndex>);
FunctionProposal analyze_function(const Project&, const PeImage&, Rva, DiscoveryLimits = {},
                                 const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
