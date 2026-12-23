#include "code_analysis.hpp"
#include "compiler_fill.hpp"
#include "x86_decoder.hpp"

#include <algorithm>
#include <limits>
#include <new>
#include <sstream>
#include <unordered_set>

namespace diffzilla::detail {
namespace {
std::uint64_t end(const Contribution& c) { return std::uint64_t{c.rva.value} + c.size; }
std::optional<Rva> rva(const PeImage& image, std::uint64_t va)
{
    if (va < image.image_base() || va - image.image_base() >= image.image_size()) return {};
    return Rva{static_cast<std::uint32_t>(va - image.image_base())};
}
bool writes(const InstructionFact& fact, ZydisRegister reg)
{
    if (fact.instruction.meta.category == ZYDIS_CATEGORY_CALL) return true;
    for (unsigned i = 0; i < fact.instruction.operand_count; ++i) {
        const auto& operand = fact.operands[i];
        if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER
            && (operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
            && ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, operand.reg.value) == reg) return true;
    }
    return false;
}
bool writes_memory(const InstructionFact& fact)
{
    for (unsigned i = 0; i < fact.instruction.operand_count; ++i)
        if (fact.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY
            && (fact.operands[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) return true;
    return false;
}
bool exceptional(const ZydisDecodedInstruction& instruction)
{
    return instruction.mnemonic == ZYDIS_MNEMONIC_INT3 || instruction.mnemonic == ZYDIS_MNEMONIC_INT
        || instruction.mnemonic == ZYDIS_MNEMONIC_INTO || instruction.mnemonic == ZYDIS_MNEMONIC_HLT
        || instruction.mnemonic == ZYDIS_MNEMONIC_UD2;
}
}

namespace {
void validate_discovery_identity(const ProjectImage& expected,const PeImage& image,Rva entry,DiscoveryLimits limits)
{
    if (entry.value >= image.image_size()) throw ValidationError("discovery entry is outside the image");
    if (image.sha256() != expected.sha256 || image.image_base() != expected.image_base
        || image.image_size() != expected.image_size) throw ValidationError("discovery image does not match the project");
    if (!limits.bytes || !limits.instructions || !limits.blocks || !limits.edges || !limits.queue
        || !limits.table_entries || !limits.tables || !limits.results || !limits.proof_steps
        || limits.bytes > 16 * 1024 * 1024 || limits.instructions > 1048576
        || limits.blocks > 1048576 || limits.edges > 2097152 || limits.queue > 1048576
        || limits.table_entries > 65536 || limits.tables > 1024 || limits.results > 4194304 || limits.proof_steps > 16777216)
        throw ValidationError("discovery limits must be nonzero and within supported ceilings");
}

}
void validate_discovery_request(const Project& project,const PeImage& image,Rva entry,DiscoveryLimits limits)
{ validate_discovery_identity(project.image,image,entry,limits); }
void validate_discovery_request(const ProjectReadView& model,const PeImage& image,Rva entry,DiscoveryLimits limits)
{ validate_discovery_identity(model.image(),image,entry,limits); }

CodeAnalysis::CodeAnalysis(const Project& project, const PeImage& image, Rva entry,
                           WalkPolicy policy, DiscoveryLimits limits, std::vector<Rva> roots,
                           std::shared_ptr<const CodeMetadataIndex> metadata, const NativeTaskControl* control,
                           std::shared_ptr<const PostLinkPatchSet> compiler)
    : CodeAnalysis(ProjectReadAccess::borrow(project),image,entry,policy,limits,std::move(roots),std::move(metadata),control,std::move(compiler)) {}
CodeAnalysis::CodeAnalysis(ProjectReadView model,const PeImage& image,Rva entry,
                           WalkPolicy policy,DiscoveryLimits limits,std::vector<Rva> roots,
                           std::shared_ptr<const CodeMetadataIndex> metadata,const NativeTaskControl* control,
                           std::shared_ptr<const PostLinkPatchSet> compiler, std::optional<DiscoverySpan> within)
    : image_(image),compiler_(std::move(compiler)),policy_(policy),limits_(limits)
{
    validate_discovery_request(model,image,entry,limits);
    if(compiler_ && compiler_->image_sha256()!=image.sha256())throw ValidationError("Compiler analysis belongs to another image");
    metadata_=metadata?std::move(metadata):std::make_shared<CodeMetadataIndex>(model,control);
    if(!metadata_->belongs_to(model)) throw ValidationError("analysis metadata belongs to a different project");
    toolchain_ = model.toolchain();
    decoder_ = detail::code_decoder();
    result_.entry = entry; result_.primary = {entry, entry.value}; result_.limits = limits;
    lower_ = entry.value; upper_ = image.image_size();
    const auto claims = metadata_->claims(entry.value, &metadata_work_);
    const auto owners = claims.count; owner_ = claims.owner;
    if (const auto next = metadata_->next_contribution(entry.value)) upper_ = std::min(upper_, std::uint64_t{*next});
    if (owners > 1 || (owner_ && owner_->kind != SectionKind::Code)) {
        exit(entry.value, {}, DiscoveryExitKind::Conflict); finish(); return;
    }
    if (owner_) {
        lower_ = owner_->rva.value; upper_ = end(*owner_); result_.existing_owner = owner_->id;
        result_.primary = {owner_->rva, upper_};
    }
    bool section = false;
    for (const auto& s : model.sections()) {
        task_checkpoint(control);
        if (entry.value >= s.start.value && entry.value < s.end) {
            upper_ = std::min(upper_, s.end); lower_ = std::max(lower_, std::uint64_t{s.start.value}); section = true;
        }
    }
    for (const auto& s : image.sections()) {
        if (entry.value >= s.rva && std::uint64_t{entry.value} < std::uint64_t{s.rva} + s.raw_size) {
            upper_ = std::min(upper_, std::uint64_t{s.rva} + s.raw_size); section = section && (owner_ || (s.characteristics & 0x20000000u));
        }
    }
    const auto* own_lead = metadata_->function_lead_at(entry.value);
    if (!owner_) if (const auto next = metadata_->next_function(own_lead ? own_lead->entry : entry.value)) upper_ = std::min(upper_, std::uint64_t{*next});
    if (within) {
        lower_ = std::max(lower_, std::uint64_t{within->start.value});
        upper_ = std::min(upper_, within->end);
        gaps_from_ = lower_;
    }
    if (!section || !image.file_offset(entry)) { exit(entry.value, {}, DiscoveryExitKind::Backing); finish(); return; }
    if (roots.empty()) roots.push_back(entry);
    for (auto root : roots) {
        task_checkpoint(control);
        if (const auto* lead = metadata_->function_lead_at(root.value)) root = Rva{lead->entry};
        if (root.value >= lower_ && root.value < upper_ && queued_.insert(root.value).second) {
            if (queue_.size() >= limits_.queue) { stop_limit(); return; }
            roots_.push_back(root.value); queue_.push_back(root.value);
        }
    }
}

std::size_t CodeAnalysis::records() const
{
    std::size_t count = result_.executable.size() + result_.alignment.size() + result_.edges.size()
        + result_.exits.size() + result_.tables.size() + result_.detached.size() + result_.reused.size()
        + result_.frontier.size() + result_.diagnostics.size();
    for (const auto& table : result_.tables) count += table.destinations.size();
    if (table_work_) count += 1 + table_work_->value.destinations.size();
    return count;
}
bool CodeAnalysis::reserve_records(std::size_t count)
{
    if (records() + count > limits_.results) { stop_limit(); return false; }
    return true;
}
void CodeAnalysis::note(std::string text)
{
    if (reserve_records()) result_.diagnostics.push_back(std::move(text));
}
void CodeAnalysis::stop_limit()
{
    if (done_) return;
    result_.limited = true;
    for (auto& table : result_.tables) table.confirmed = false;
    if (records() < limits_.results) result_.exits.push_back({result_.entry, {}, DiscoveryExitKind::Limit});
    if (records() < limits_.results) result_.diagnostics.push_back("analysis resource ceiling reached; unresolved frontier requires review");
    for (auto address : queue_) {
        if (records() == limits_.results) break;
        result_.frontier.push_back(Rva{address});
    }
    done_ = true; result_.complete = false; result_.safe_layout = false;
}
void CodeAnalysis::exit(std::uint32_t source, std::optional<Rva> target, DiscoveryExitKind kind)
{
    if (!reserve_records()) return;
    result_.exits.push_back({Rva{source}, target, kind});
}
void CodeAnalysis::enqueue(std::uint32_t source, std::uint64_t target, DiscoveryEdgeKind kind)
{
    if (done_) return;
    if (target > std::numeric_limits<std::uint32_t>::max() || target >= image_.image_size()) {
        exit(source, {}, DiscoveryExitKind::Boundary); return;
    }
    const auto address = static_cast<std::uint32_t>(target);
    if (result_.edges.size() >= limits_.edges
        || !reserve_records()) { stop_limit(); return; }
    result_.edges.push_back({Rva{source}, Rva{address}, kind});
    if (kind == DiscoveryEdgeKind::Call && policy_ == WalkPolicy::Function) return;
    if (policy_ == WalkPolicy::Function && address != result_.entry.value
        && metadata_->known_function(address, &metadata_work_)) {
        exit(source, Rva{address}, DiscoveryExitKind::KnownFunction); return;
    }
    const auto ownership = metadata_->claims(address, &metadata_work_);
    const auto claims = ownership.count; const auto* claim = ownership.owner;
    if (claims > 1 || (claim && claim != owner_)) {
        const auto shared = claims == 1 && claim->kind == SectionKind::Code;
        exit(source, Rva{address}, shared ? DiscoveryExitKind::SharedCode : DiscoveryExitKind::Conflict);
        if (shared && std::ranges::find(result_.reused, Rva{address}) == result_.reused.end() && reserve_records()) result_.reused.push_back(Rva{address});
        return;
    }
    if (target < lower_ || target >= upper_) {
        exit(source, Rva{address}, kind == DiscoveryEdgeKind::Fallthrough ? DiscoveryExitKind::Boundary : DiscoveryExitKind::Detached);
        if (kind != DiscoveryEdgeKind::Fallthrough
            && std::ranges::find(result_.detached, Rva{address}) == result_.detached.end() && reserve_records()) result_.detached.push_back(Rva{address});
        return;
    }
    if (metadata_->function_lead_at(address)) {
        exit(source, Rva{address}, kind == DiscoveryEdgeKind::Fallthrough ? DiscoveryExitKind::Boundary : DiscoveryExitKind::Conflict);
        return;
    }
    successors_[source].push_back(address);
    if (queued_.insert(address).second) {
        if (queue_.size() >= limits_.queue) { stop_limit(); return; }
        queue_.push_back(address);
    }
}

std::vector<std::byte> CodeAnalysis::read(Rva start,std::uint64_t size) const
{
    if(!compiler_)return image_.read(start,size);
    NativeTaskControl silent;if(control_)silent.stop_token=control_->stop_token;
    return read_pre_link(image_,*compiler_,PostLinkLocation::Rva,start.value,size,{},&silent).bytes;
}
void CodeAnalysis::decode_one(std::uint32_t address)
{
    if (instructions_.contains(address)) return;
    auto overlaps = [&](std::uint64_t begin, std::uint64_t finish) {
        auto at = occupied_.lower_bound(static_cast<std::uint32_t>(begin));
        if (at != occupied_.begin() && std::prev(at)->second > begin) return true;
        return at != occupied_.end() && at->first < finish;
    };
    if (overlaps(address, std::uint64_t{address} + 1)) { exit(address, {}, DiscoveryExitKind::Conflict); return; }
    if (++result_.blocks > limits_.blocks || instructions_.size() >= limits_.instructions) { stop_limit(); return; }
    auto length = static_cast<std::size_t>(std::min<std::uint64_t>(15, upper_ - address));
    while (length && !image_.file_offset(Rva{address}, length)) --length;
    if (!length) { exit(address, {}, DiscoveryExitKind::Backing); return; }
    const auto bytes = read(Rva{address}, length); input_bytes_ += bytes.size();
    InstructionFact fact; fact.start = Rva{address};
    const auto status = ZydisDecoderDecodeFull(&decoder_, bytes.data(), bytes.size(), &fact.instruction, fact.operands.data());
    if (!ZYAN_SUCCESS(status)) {
        exit(address, {}, status == ZYDIS_STATUS_NO_MORE_DATA ? DiscoveryExitKind::Backing : DiscoveryExitKind::Invalid); return;
    }
    const auto finish = std::uint64_t{address} + fact.instruction.length;
    if (metadata_->overlaps_other(address, finish, owner_, &metadata_work_)) {
        exit(address, {}, DiscoveryExitKind::Conflict); return;
    }
    if (overlaps(address, finish)) { exit(address, {}, DiscoveryExitKind::Conflict); return; }
    if (result_.analyzed_bytes + fact.instruction.length > limits_.bytes) { stop_limit(); return; }
    if (!reserve_records()) return;
    result_.analyzed_bytes += fact.instruction.length;
    occupied_[address] = finish; instructions_.emplace(address, fact);
    result_.executable.push_back({Rva{address}, finish});
    if (!owner_) result_.primary.end = std::max(result_.primary.end, finish);
    const auto& ins = fact.instruction;
    if (ins.meta.category == ZYDIS_CATEGORY_RET || ins.mnemonic == ZYDIS_MNEMONIC_IRET
        || ins.mnemonic == ZYDIS_MNEMONIC_IRETD || ins.mnemonic == ZYDIS_MNEMONIC_IRETQ) {
        exit(address, {}, DiscoveryExitKind::Return); return;
    }
    if (exceptional(ins)) {
        if (address == result_.entry.value) result_.membership_ambiguous = true;
        exit(address, {}, DiscoveryExitKind::Trap); return;
    }
    const auto branch = ins.meta.category == ZYDIS_CATEGORY_COND_BR || ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR;
    const auto call = ins.meta.category == ZYDIS_CATEGORY_CALL;
    if (branch || call) {
        bool direct = false, dispatch = false, far = false;
        for (unsigned i = 0; i < ins.operand_count_visible; ++i) {
            const auto& operand = fact.operands[i];
            far = far || operand.type == ZYDIS_OPERAND_TYPE_POINTER;
            if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand.imm.is_relative) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &operand, std::uint64_t{image_.image_base()} + address, &va))) {
                    const auto target = rva(image_, va);
                    if (target) enqueue(address, target->value, call ? DiscoveryEdgeKind::Call : DiscoveryEdgeKind::Branch);
                    else exit(address, {}, DiscoveryExitKind::Boundary);
                }
                direct = true;
            }
            if (ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR && operand.type == ZYDIS_OPERAND_TYPE_MEMORY
                && operand.mem.base == ZYDIS_REGISTER_NONE && operand.mem.index != ZYDIS_REGISTER_NONE
                && operand.mem.scale == 4 && ins.raw.disp.size == 32
                && operand.mem.segment != ZYDIS_REGISTER_FS && operand.mem.segment != ZYDIS_REGISTER_GS) dispatch = true;
            // Watcom also multiplies the index first. Only a stored lead says that such an address is a table.
            if (ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR && operand.type == ZYDIS_OPERAND_TYPE_MEMORY
                && operand.mem.base != ZYDIS_REGISTER_NONE && operand.mem.index == ZYDIS_REGISTER_NONE
                && operand.mem.segment == ZYDIS_REGISTER_CS && ins.raw.disp.size == 32)
                if (const auto target = rva(image_, static_cast<std::uint32_t>(ins.raw.disp.value)))
                    dispatch = dispatch || metadata_->function_lead_at(target->value);
            // After a search for a dword, the jump has no address of the table.
            if (!dispatch && ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR && operand.type == ZYDIS_OPERAND_TYPE_MEMORY
                && operand.mem.base == ZYDIS_REGISTER_EDI && metadata_->functions_can_have_leads())
                if (const auto search = search_of(address); search && search->problem.empty())
                    dispatch = metadata_->function_lead_at(search->table);
        }
        if (dispatch) dispatches_.push_back(address);
        else if (!direct) exit(address, {}, far ? DiscoveryExitKind::Far : DiscoveryExitKind::Indirect);
        if (ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
            if (direct) result_.membership_ambiguous = true;
            return;
        }
    }
    if (ins.meta.category == ZYDIS_CATEGORY_SYSCALL || ins.meta.category == ZYDIS_CATEGORY_SYSRET) {
        exit(address, {}, DiscoveryExitKind::Indirect); return;
    }
    enqueue(address, finish, DiscoveryEdgeKind::Fallthrough);
}

std::optional<std::size_t> CodeAnalysis::guarded_count(std::uint32_t dispatch, ZydisRegister index)
{
    // Prove edge domination, not proximity. Removing the guarded edge must
    // disconnect every root from dispatch. Every path on that edge must leave
    // the full-width index unchanged (including partial-register writes/calls).
    // An unmodeled branch could enter dispatch without the guarded edge. Calls
    // retain ordinary fallthrough; their callee identity is separate evidence.
    for (const auto& e : result_.exits) {
        if (e.kind != DiscoveryExitKind::Indirect && e.kind != DiscoveryExitKind::Far
            && e.kind != DiscoveryExitKind::Detached && e.kind != DiscoveryExitKind::Conflict) continue;
        const auto source = instructions_.find(e.source.value);
        if (source == instructions_.end() || source->second.instruction.meta.category != ZYDIS_CATEGORY_CALL) return {};
    }
    for (const auto& [at, fact] : instructions_) {
        task_checkpoint(control_);
        if (++proof_steps_ > limits_.proof_steps) { stop_limit(); return {}; }
        if (fact.instruction.mnemonic != ZYDIS_MNEMONIC_CMP || fact.instruction.operand_count_visible != 2
            || fact.operands[0].size != 32 || fact.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) continue;
        const auto& compared = fact.operands[0];
        const bool register_guard = compared.type == ZYDIS_OPERAND_TYPE_REGISTER && compared.reg.value == index;
        const bool stack_guard = compared.type == ZYDIS_OPERAND_TYPE_MEMORY
            && (compared.mem.base == ZYDIS_REGISTER_EBP || compared.mem.base == ZYDIS_REGISTER_ESP)
            && compared.mem.index == ZYDIS_REGISTER_NONE && compared.mem.segment == ZYDIS_REGISTER_SS;
        if (!register_guard && !stack_guard) continue;
        const auto branch_at = at + fact.instruction.length;
        const auto branch = instructions_.find(branch_at);
        if (branch == instructions_.end()) continue;
        const auto mnemonic = branch->second.instruction.mnemonic;
        if (mnemonic != ZYDIS_MNEMONIC_JNBE && mnemonic != ZYDIS_MNEMONIC_JBE) continue;
        const auto bound = fact.operands[1].imm.value.u;
        if (bound >= limits_.table_entries) continue;
        std::optional<std::uint32_t> guarded;
        for (const auto& edge : result_.edges) {
            if (edge.source.value == branch_at
                && edge.kind == (mnemonic == ZYDIS_MNEMONIC_JNBE ? DiscoveryEdgeKind::Fallthrough : DiscoveryEdgeKind::Branch))
                guarded = edge.target.value;
        }
        if (!guarded) continue;
        std::optional<std::uint32_t> guarded_load;
        if (stack_guard) {
            // MSVC /Od compares a full-width stack slot, then immediately loads
            // that exact unchanged slot into the dispatch index. The compare
            // and unsigned branch are adjacent; no intervening store or base
            // change is possible. This preserves the guarded index VALUE.
            const auto load = instructions_.find(*guarded);
            if (load == instructions_.end() || load->second.instruction.mnemonic != ZYDIS_MNEMONIC_MOV
                || load->second.instruction.operand_count_visible != 2) continue;
            const auto& to = load->second.operands[0]; const auto& from = load->second.operands[1];
            if (to.type != ZYDIS_OPERAND_TYPE_REGISTER || to.size != 32 || to.reg.value != index
                || from.type != ZYDIS_OPERAND_TYPE_MEMORY || from.size != 32
                || from.mem.base != compared.mem.base || from.mem.index != compared.mem.index
                || from.mem.segment != compared.mem.segment || from.mem.disp.value != compared.mem.disp.value) continue;
            guarded_load = *guarded;
        }
        const auto reachable = [&](const std::vector<std::uint32_t>& starts, bool remove_guard) {
            std::set<std::uint32_t> seen;
            std::vector<std::uint32_t> pending = starts;
            while (!pending.empty()) {
                task_checkpoint(control_);
                if (++proof_steps_ > limits_.proof_steps) { stop_limit(); break; }
                const auto node = pending.back(); pending.pop_back();
                if (!seen.insert(node).second) continue;
                const auto next = successors_.find(node);
                if (next == successors_.end()) continue;
                for (auto target : next->second)
                    if (!(remove_guard && node == branch_at && target == *guarded)) pending.push_back(target);
            }
            return seen;
        };
        if (reachable(roots_, true).contains(dispatch)) continue;
        if (done_) return {};
        const auto reached = reachable({*guarded}, false);
        if (!reached.contains(dispatch)) continue;
        std::map<std::uint32_t, std::vector<std::uint32_t>> predecessors;
        for (const auto& [source, next] : successors_) for (auto target : next) predecessors[target].push_back(source);
        std::set<std::uint32_t> ancestors;
        std::vector<std::uint32_t> pending{dispatch};
        while (!pending.empty()) {
            task_checkpoint(control_);
            if (++proof_steps_ > limits_.proof_steps) { stop_limit(); return {}; }
            const auto node = pending.back(); pending.pop_back();
            if (!ancestors.insert(node).second) continue;
            const auto found = predecessors.find(node);
            if (found != predecessors.end()) pending.insert(pending.end(), found->second.begin(), found->second.end());
        }
        bool modified = false;
        for (auto node : reached) {
            if (node == dispatch || node == guarded_load || !ancestors.contains(node)) continue;
            const auto ins = instructions_.find(node);
            if (ins != instructions_.end() && (writes(ins->second, index)
                || (stack_guard && writes_memory(ins->second)))) { modified = true; break; }
        }
        if (!modified) return static_cast<std::size_t>(bound + 1);
    }
    return {};
}

bool CodeAnalysis::table(std::uint32_t dispatch)
{
    const auto& fact = instructions_.at(dispatch);
    const auto& ins = fact.instruction;
    const ZydisDecodedOperand* memory = nullptr;
    for (unsigned i = 0; i < ins.operand_count_visible; ++i)
        if (fact.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) memory = &fact.operands[i];
    if (!memory) return false;
    const auto address = rva(image_, static_cast<std::uint32_t>(ins.raw.disp.value));
    auto search = search_of(dispatch);
    if (search && !search->problem.empty()) search.reset();
    if (const auto start = search ? std::optional(Rva{search->table}) : address)
        if (const auto* lead = metadata_->function_lead_at(start->value)) {
            lead_table(dispatch, *start, *lead, search);
            return true;
        }
    const auto count = guarded_count(dispatch, memory->mem.index);
    if (done_) return false;
    if (!address || address->value < lower_ || address->value >= upper_) {
        exit(dispatch, address, DiscoveryExitKind::Detached); return false;
    }
    if (!count && !owner_) {
        exit(dispatch, {}, DiscoveryExitKind::Indirect);
        note("absolute DWORD dispatch lacks a dominating unsigned guard with an unchanged full-width index");
        return false;
    }
    if (result_.tables.size() >= limits_.tables) { stop_limit(); return false; }
    TableWork work;
    work.value.dispatch = Rva{dispatch}; work.value.span = {*address, address->value};
    work.value.confirmed = count.has_value(); work.count = count;
    work.maximum = count.value_or(limits_.table_entries);
    if (!reserve_records()) return false;
    table_work_ = std::move(work);
    return true;
}

void CodeAnalysis::lead_table(std::uint32_t dispatch, Rva start, const CodeMetadataIndex::FunctionLead& lead,
                              const std::optional<ValueSearch>& search)
{
    // Tables of one lead follow each other. A table ends where another one or its list starts, or at the entry.
    const auto begin = search ? search->list : start.value;
    const auto most = search ? search->slots : limits_.table_entries;
    // A list that starts in front of the lead means that the lead is too short.
    LeadTable place{begin, lead, search ? search->first : dispatch, begin >= lead.start};
    std::uint64_t end = lead.entry;
    for (auto& known : result_.tables) {
        const auto at = lead_tables_.find(known.span.start.value);
        if (at == lead_tables_.end()) continue;
        if (known.span.start == start) return;
        if (known.span.start.value > start.value) end = std::min(end, std::uint64_t{at->second.begin});
        else if (known.span.end > begin) {
            // Values read as slots have already led somewhere.
            if (search) at->second.certain = false;
            known.destinations.resize((begin - known.span.start.value) / 4);
            known.span.end = known.span.start.value + 4 * known.destinations.size();
        }
    }
    if (result_.tables.size() >= limits_.tables) { stop_limit(); return; }
    DiscoveryTable table;
    table.dispatch = Rva{dispatch}; table.span = {start, start.value};
    for (std::uint64_t at = start.value; at + 4 <= end && table.destinations.size() < most
         && image_.file_offset(Rva{static_cast<std::uint32_t>(at)}, 4); at += 4) {
        if (table_entries_ >= limits_.table_entries) { stop_limit(); return; }
        const auto bytes = read(Rva{static_cast<std::uint32_t>(at)}, 4); input_bytes_ += bytes.size();
        std::uint32_t encoded = 0;
        for (unsigned j = 0; j < 4; ++j) encoded |= std::to_integer<std::uint32_t>(bytes[j]) << (j * 8);
        const auto target = rva(image_, encoded);
        if (!target) break;
        ++table_entries_; result_.analyzed_bytes += 4;
        table.destinations.push_back(*target); table.span.end = at + 4;
    }
    if (search && table.destinations.size() != search->slots) place.certain = false;
    if (table.destinations.empty() || !reserve_records(1 + table.destinations.size())) return;
    occupied_[start.value] = std::max(occupied_[start.value], table.span.end);
    if (search) occupied_[begin] = std::max(occupied_[begin], std::uint64_t{start.value});
    lead_tables_.emplace(start.value, place);
    const auto destinations = table.destinations;
    result_.tables.push_back(std::move(table));
    for (const auto target : destinations) enqueue(dispatch, target.value, DiscoveryEdgeKind::Table);
}

std::optional<ValueSearch> CodeAnalysis::search_of(std::uint32_t dispatch) const
{
    const auto step = [](const InstructionFact& fact) { return CodeStep{fact.start.value, fact.instruction, fact.operands}; };
    const auto before = [&](std::uint32_t at) -> std::optional<CodeStep> {
        const auto next = instructions_.lower_bound(at);
        if (next == instructions_.begin()) return {};
        const auto& fact = std::prev(next)->second;
        return fact.start.value + fact.instruction.length == at ? std::optional(step(fact)) : std::nullopt;
    };
    return value_search(step(instructions_.at(dispatch)), before, [&](std::uint32_t, std::uint32_t value) -> std::optional<std::uint32_t> {
        const auto target = rva(image_, value);
        return target ? std::optional(target->value) : std::nullopt;
    });
}

std::optional<std::uint32_t> CodeAnalysis::list_field(const DiscoveryTable& table) const
{
    const auto at = lead_tables_.find(table.span.start.value);
    if (at == lead_tables_.end() || at->second.begin == at->first) return {};
    const auto search = search_of(table.dispatch.value);
    return search && search->problem.empty() ? std::optional(search->list_field) : std::nullopt;
}

// Each table has to run up to the entry, to the fill in front of it or to another table that does.
void CodeAnalysis::confirm_lead_tables()
{
    if (lead_tables_.empty()) return;
    const auto entered = [&](const LeadTable& place, const DiscoveryTable& table) {
        if (place.search == table.dispatch.value) return false;
        const auto within = [&](std::uint32_t at) { return at > place.search && at <= table.dispatch.value; };
        return std::ranges::any_of(roots_, within) || std::ranges::any_of(result_.edges, [&](const DiscoveryEdge& edge) {
            return edge.kind != DiscoveryEdgeKind::Fallthrough && edge.kind != DiscoveryEdgeKind::Call && within(edge.target.value);
        });
    };
    for (auto& table : result_.tables)
        if (const auto at = lead_tables_.find(table.span.start.value); at != lead_tables_.end()) {
            table.confirmed = false;
            if (entered(at->second, table)) at->second.certain = false;
        }
    std::set<std::uint32_t> starts;
    for (bool more = true; more;) {
        more = false;
        for (auto& table : result_.tables) {
            const auto at = lead_tables_.find(table.span.start.value);
            if (at == lead_tables_.end() || table.confirmed || !at->second.certain) continue;
            const auto& [begin, lead, search, certain] = at->second;
            const auto left = lead.entry - table.span.end;
            // A build for the 486 aligns the entry to 16 with fill after the table.
            const bool filled = left && lead.entry % 16 == 0 && left < 16
                && compiler_fill(read(Rva{static_cast<std::uint32_t>(table.span.end)}, static_cast<std::uint32_t>(left)), table.span.end, toolchain_profile(toolchain_), false);
            if (left && !filled && !starts.contains(static_cast<std::uint32_t>(table.span.end))) continue;
            table.confirmed = more = true;
            starts.insert(begin);
        }
    }
    for (const auto& table : result_.tables)
        if (lead_tables_.contains(table.span.start.value) && !table.confirmed) note("a jump table in front of the function does not reach its entry");
}

void CodeAnalysis::complete_table()
{
    auto work = std::move(*table_work_); table_work_.reset();
    auto& table = work.value;
    if (!work.count || table.destinations.size() != *work.count || result_.limited) {
        table.confirmed = false;
        exit(table.dispatch.value, {}, DiscoveryExitKind::Indirect);
        note("provisional or incomplete inline DWORD table; automatic extent growth requires confirmed bounds");
    }
    if (!table.destinations.empty()) {
        if (!owner_ && table.confirmed) result_.primary.end = std::max(result_.primary.end, table.span.end);
        if (reserve_records(1 + table.destinations.size())) result_.tables.push_back(std::move(table));
    }
}

void CodeAnalysis::table_entry()
{
    auto& table = table_work_->value;
    const auto at = table.span.end;
    if (table.destinations.size() == table_work_->maximum) { complete_table(); return; }
    if (table_entries_ >= limits_.table_entries) { stop_limit(); complete_table(); return; }
    if (at + 4 > upper_ || !image_.file_offset(Rva{static_cast<std::uint32_t>(at)}, 4)) { complete_table(); return; }
    const auto bytes = read(Rva{static_cast<std::uint32_t>(at)}, 4); input_bytes_ += bytes.size();
    std::uint32_t encoded = 0;
    for (unsigned j = 0; j < 4; ++j) encoded |= std::to_integer<std::uint32_t>(bytes[j]) << (j * 8);
    const auto target = rva(image_, encoded);
    if (!target || target->value < lower_ || target->value >= upper_
        || (target->value >= table.span.start.value && std::uint64_t{target->value} < at + 4)) { complete_table(); return; }
    const auto occupied = occupied_.lower_bound(static_cast<std::uint32_t>(at));
    if ((occupied != occupied_.end() && occupied->first < at + 4)
        || (occupied != occupied_.begin() && std::prev(occupied)->second > at)) { complete_table(); return; }
    if (result_.analyzed_bytes + 4 > limits_.bytes) { stop_limit(); complete_table(); return; }
    auto usable = static_cast<std::size_t>(std::min<std::uint64_t>(15, upper_ - target->value));
    while (usable && !image_.file_offset(*target, usable)) --usable;
    if (!usable) { complete_table(); return; }
    const auto input = read(*target, usable); input_bytes_ += input.size();
    ZydisDecodedInstruction test{}; std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder_, input.data(), input.size(), &test, operands.data()))) { complete_table(); return; }
    occupied_[static_cast<std::uint32_t>(at)] = at + 4; result_.analyzed_bytes += 4; ++table_entries_;
    if (!reserve_records()) { complete_table(); return; }
    table.destinations.push_back(*target); table.span.end = at + 4;
    enqueue(table.dispatch.value, target->value, DiscoveryEdgeKind::Table);
    if (done_) complete_table();
}

bool CodeAnalysis::advance(std::size_t work, const NativeTaskControl* control)
{
    control_ = control;
    while (!done_ && work != 0) {
        --work;
        task_checkpoint(control);
        if (table_work_) table_entry();
        else if (!queue_.empty()) {
            const auto address = queue_.front(); queue_.pop_front(); decode_one(address);
        } else {
            const auto pending = std::ranges::find_if(dispatches_, [&](auto at) { return !handled_dispatches_.contains(at); });
            if (pending == dispatches_.end()) { finish(); break; }
            const auto at = *pending; handled_dispatches_.insert(at); (void)table(at);
        }
    }
    task_checkpoint(control);
    return done_;
}
void CodeAnalysis::finish()
{
    if (result_.limited) { done_ = true; return; }
    std::ranges::sort(result_.executable, {}, [](const auto& span) { return span.start.value; });
    confirm_lead_tables();
    for (auto& table : result_.tables) {
        if (!table.confirmed || lead_tables_.contains(table.span.start.value)) continue;
        const auto& fact = instructions_.at(table.dispatch.value);
        for (unsigned i = 0; i < fact.instruction.operand_count_visible; ++i) {
            if (fact.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY
                && !guarded_count(table.dispatch.value, fact.operands[i].mem.index)) table.confirmed = false;
        }
        for (auto target : table.destinations) if (!instructions_.contains(target.value)) table.confirmed = false;
    }
    if (!owner_) {
        result_.primary.end = result_.entry.value;
        for (const auto& span : result_.executable) result_.primary.end = std::max(result_.primary.end, span.end);
        for (const auto& table : result_.tables) if (table.confirmed) result_.primary.end = std::max(result_.primary.end, table.span.end);
    }
    if (result_.limited) return;
    result_.complete = std::ranges::all_of(result_.tables, [](const auto& t) { return t.confirmed; }) && !instructions_.empty() && std::ranges::all_of(result_.exits, [](const auto& e) {
        return e.kind == DiscoveryExitKind::Return || e.kind == DiscoveryExitKind::Trap
            || e.kind == DiscoveryExitKind::KnownFunction || e.kind == DiscoveryExitKind::SharedCode;
    });
    result_.safe_layout = !instructions_.empty();
    std::vector<DiscoverySpan> layout = result_.executable;
    for (const auto& table : result_.tables) {
        if (table.confirmed) layout.push_back(table.span); else result_.safe_layout = false;
        if (const auto at = lead_tables_.find(table.span.start.value); table.confirmed && at != lead_tables_.end() && at->second.begin < at->first)
            layout.push_back({Rva{at->second.begin}, at->first});
    }
    std::ranges::sort(layout, {}, [](const auto& span) { return span.start.value; });
    // Bytes before a requested span are not part of what was asked.
    auto at = std::max(std::uint64_t{result_.primary.start.value}, gaps_from_);
    for (const auto& span : layout) {
        if (span.start.value > at) {
            bool padding = span.start.value - at <= 4096 && image_.file_offset(Rva{static_cast<std::uint32_t>(at)}, span.start.value - at).has_value();
            if (padding && result_.analyzed_bytes + span.start.value - at > limits_.bytes) { stop_limit(); return; }
            if (padding) {
                result_.analyzed_bytes += span.start.value - at;
                const auto gap = read(Rva{static_cast<std::uint32_t>(at)}, span.start.value - at);
                padding = std::ranges::all_of(gap, [](auto b) { return b == std::byte{0x90} || b == std::byte{0xcc}; })
                    || compiler_fill(gap, at, toolchain_profile(toolchain_), true);
            }
            if (padding && reserve_records()) result_.alignment.push_back({Rva{static_cast<std::uint32_t>(at)}, span.start.value});
            else { result_.safe_layout = false; note("unknown gap bytes in the primary storage interval require review"); }
        }
        at = std::max(at, span.end);
    }
    if (std::ranges::any_of(result_.exits, [](const auto& e) { return e.kind == DiscoveryExitKind::Conflict; })) result_.safe_layout = false;
    if (!result_.complete) note("analysis has unresolved exits; the compiler allocation cannot be inferred automatically");
    if (result_.membership_ambiguous) note("unsymbolized direct jumps may be internal or tail transfers; review function membership");
    if (owner_) note("existing contribution is the hard allocation bound; discovery does not resize it");
    done_ = true;
}

FunctionProposal analyze_function_prepared(const Project& p, const PeImage& image, Rva entry, DiscoveryLimits limits,
                                 const NativeTaskControl* control, std::shared_ptr<const CodeMetadataIndex> metadata)
{
    return analyze_function_prepared(ProjectReadAccess::borrow(p),image,entry,limits,control,std::move(metadata));
}
FunctionProposal analyze_function_prepared(const ProjectReadView& model,const PeImage& image,Rva entry,DiscoveryLimits limits,
                                 const NativeTaskControl* control,std::shared_ptr<const CodeMetadataIndex> metadata)
{
    CodeAnalysis analysis(model,image,entry,WalkPolicy::Function,limits,{},std::move(metadata),control);
    while (!analysis.advance(256, control)) {
        task_progress(control, "function-discovery", analysis.result().analyzed_bytes, limits.bytes);
    }
    return analysis.result();
}
FunctionProposal analyze_function(const Project& p, const PeImage& image, Rva entry, DiscoveryLimits limits,
                                 const NativeTaskControl* control)
{
    return analyze_function_prepared(p, image, entry, limits, control, {});
}

FunctionProposal analyze_function(const ProjectReadView& model,const PeImage& image,Rva entry,DiscoveryLimits limits,
                                 const NativeTaskControl* control)
{ return analyze_function_prepared(model,image,entry,limits,control,{}); }

struct CodeLayoutContext::Impl {
    ProjectReadView model;
    std::shared_ptr<const PositionedRecords<Contribution>> contributions;
    const PeImage& image;
    std::shared_ptr<const PostLinkPatchSet> compiler;
    bool owners_ready = false, ids_ready = false, active = false;
    CodeLayoutWork work;
    std::vector<std::size_t> code_owners;
    std::unordered_map<std::string_view, std::vector<std::size_t>> modules;
    std::unordered_multimap<std::string_view, std::size_t> identities;
    std::shared_ptr<const CodeMetadataIndex> metadata;
    std::unique_ptr<CodeReferenceIndex> fields;

    Impl(ProjectReadView input, const PeImage& bytes,std::shared_ptr<const PostLinkPatchSet> basis = {}) : model(std::move(input)), image(bytes), compiler(std::move(basis))
    {
        if (!model.valid()) throw ValidationError("code-layout model is empty");
    }
    void prepare_positions(const NativeTaskControl* control)
    {
        if (contributions) return;
        auto prepared = std::make_shared<const PositionedRecords<Contribution>>(model.contributions(), control);
        work.record_positions_prepared = prepared->prepared_rows();
        work.record_position_bytes = prepared->storage_bytes();
        contributions = std::move(prepared);
    }
    void prepare_owners(const NativeTaskControl* control)
    {
        if (owners_ready) return;
        const auto records = model.contributions();
        if (records.empty()) { owners_ready = true; return; }
        decltype(code_owners) rows;
        decltype(modules) groups;
        task_progress(control, "analysis-owner-index", 0, records.size());
        std::size_t i = 0;
        for (const auto& owner : records) {
            if (i % 256 == 0) task_progress(control, "analysis-owner-index", i, records.size());
            ++work.owner_records_prepared;
            if (owner.kind == SectionKind::Code && owner.size) {
                rows.push_back(i); groups[owner.module_id].push_back(i);
            }
            ++i;
        }
        task_progress(control, "analysis-owner-index", records.size(), records.size());
        code_owners.swap(rows); modules.swap(groups); owners_ready = true;
    }
    void prepare_identities(const NativeTaskControl* control)
    {
        if (ids_ready) return;
        decltype(identities) prepared;
        if (!code_owners.empty()) prepare_positions(control);
        for (const auto i : code_owners) {
            task_checkpoint(control); prepared.emplace((*contributions)[i].id, i);
        }
        task_checkpoint(control);
        identities.swap(prepared); ids_ready = true;
    }
    std::span<const std::size_t> select(std::string_view module, std::span<const StableId> owners,
                                       std::vector<std::size_t>& selected, const NativeTaskControl* control)
    {
        // Own request identities before preparation invokes caller progress.
        const StableId module_id(module);
        std::unordered_set<StableId> requested;
        for (const auto& id : owners) { task_checkpoint(control); requested.insert(id); }
        prepare_owners(control);
        if (owners.empty()) {
            if (module_id.empty()) return code_owners;
            const auto found = modules.find(module_id);
            if (found == modules.end()) return {};
            return found->second;
        }
        prepare_identities(control);
        for (const auto& id : requested) {
            task_checkpoint(control);
            const auto [first,last] = identities.equal_range(id);
            for (auto at = first; at != last; ++at) {
                task_checkpoint(control);
                if (module_id.empty() || (*contributions)[at->second].module_id == module_id)
                    selected.push_back(at->second);
            }
        }
        std::size_t comparisons = 0;
        std::ranges::sort(selected, [&](auto a, auto b) {
            if (++comparisons % 256 == 0) task_checkpoint(control);
            return a < b;
        });
        task_checkpoint(control);
        return selected;
    }
};
CodeLayoutContext::CodeLayoutContext(const Project& project, const PeImage& image)
    : CodeLayoutContext(ProjectReadAccess::borrow(project), image) {}
CodeLayoutContext::CodeLayoutContext(ProjectReadView model, const PeImage& image)
    : impl_(std::make_unique<Impl>(std::move(model), image)) {}
CodeLayoutContext::CodeLayoutContext(const Project& project,const PeImage& image,std::shared_ptr<const PostLinkPatchSet> compiler)
    : CodeLayoutContext(ProjectReadAccess::borrow(project),image,std::move(compiler)) {}
CodeLayoutContext::CodeLayoutContext(ProjectReadView model,const PeImage& image,std::shared_ptr<const PostLinkPatchSet> compiler)
    : impl_(std::make_unique<Impl>(std::move(model),image,std::move(compiler))) {}
CodeLayoutContext::~CodeLayoutContext() = default;
const CodeLayoutWork& CodeLayoutContext::work() const noexcept { return impl_->work; }
std::vector<Diagnostic> CodeLayoutContext::diagnostics(std::string_view module, const NativeTaskControl* control,
                                                     std::span<const StableId> owners, CodeLayoutChecks checks)
{
    task_checkpoint(control);
    if (impl_->active) throw ValidationError("code-layout analysis is already active");
    struct ResetActive { bool& active; ~ResetActive() { active = false; } } reset{impl_->active};
    impl_->active = true;
    const auto& model = impl_->model; const auto& image = impl_->image;
    std::vector<Diagnostic> diagnostics;
    std::vector<std::size_t> storage;
    const auto selected = impl_->select(module, owners, storage, control);
    if (!selected.empty()) impl_->prepare_positions(control);
    auto& metadata = impl_->metadata;
    auto& fields = impl_->fields;
    const auto accepted = [&](std::uint32_t source, RelocationKind kind) {
        if (!fields) fields = std::make_unique<CodeReferenceIndex>(model, control);
        return fields->accepted(source, kind);
    };
    for (const auto index : selected) {
        task_checkpoint(control);
        ++impl_->work.owner_candidates;
        const auto& owner = (*impl_->contributions)[index];
        if (!metadata) metadata = std::make_shared<CodeMetadataIndex>(model, control, CodeMetadataFunctions::Include, impl_->contributions);
        std::vector<Rva> roots{owner.rva};
        for (const auto root : metadata->function_roots(owner.id)) { task_checkpoint(control); roots.push_back(root); }
        CodeAnalysis analysis(model, image, owner.rva, WalkPolicy::Coverage, {}, std::move(roots), metadata, control,impl_->compiler);
        while (!analysis.advance(256, control)) {}
        const auto add = [&](std::string code, std::string message) {
            if (checks == CodeLayoutChecks::AllocationBoundaries
                && code != "code-short-edge" && code != "code-fallthrough") return;
            if (diagnostics.size() < 64) diagnostics.push_back({Severity::Error, std::move(code), owner.id, owner.module_id, std::move(message)});
        };
        for (const auto& edge : analysis.result().edges) {
            if (edge.target.value >= owner.rva.value && std::uint64_t{edge.target.value} < end(owner)) continue;
            const auto fact = analysis.instructions().find(edge.source.value);
            if (fact == analysis.instructions().end()) continue;
            if (edge.kind == DiscoveryEdgeKind::Fallthrough) {
                if (metadata->starts_other(edge.target.value, owner.id)) add("code-fallthrough", "reachable implicit fallthrough crosses contributions whose COFF sections need not be adjacent");
            } else if (edge.kind == DiscoveryEdgeKind::Branch || edge.kind == DiscoveryEdgeKind::Call) {
                const auto& field = fact->second.instruction.raw.imm[0];
                if (field.size != 32) add("code-short-edge", "reachable short branch crosses a contribution boundary and cannot be relocated");
                else if (checks == CodeLayoutChecks::All && metadata->overlaps_other_id(edge.target.value, std::uint64_t{edge.target.value}+1, owner.id) && !accepted(edge.source.value + field.offset, RelocationKind::Rel32))
                    add("code-rel32-edge", "reachable cross-contribution branch requires an accepted REL32 field");
            }
        }
        for (const auto& table : analysis.result().tables) {
            if (checks != CodeLayoutChecks::All || !table.confirmed) continue;
            const auto& fact = analysis.instructions().at(table.dispatch.value);
            const auto& dispatch = fact.instruction;
            const auto field = analysis.list_field(table);
            if (field && !accepted(*field, RelocationKind::Dir32))
                add("code-table-address", "the start of the list of values that a switch searches requires an accepted DIR32 field");
            // After a search for a dword, the jump has no address of the table.
            const bool pointed = field && fact.operands[0].mem.base == ZYDIS_REGISTER_EDI;
            if (!pointed && !accepted(table.dispatch.value + dispatch.raw.disp.offset, RelocationKind::Dir32))
                add("code-table-address", "confirmed absolute dispatch requires an accepted DIR32 table-address field");
            for (std::size_t i = 0; i < table.destinations.size(); ++i)
                if (!accepted(table.span.start.value + static_cast<std::uint32_t>(i * 4), RelocationKind::Dir32))
                    add("code-table-entry", "confirmed absolute case entry requires an accepted DIR32 field");
        }
    }
    return diagnostics;
}
std::vector<Diagnostic> code_layout_diagnostics(const Project& project, const PeImage& image, std::string_view module,
                                               const NativeTaskControl* control, std::span<const StableId> owners,
                                               CodeLayoutChecks checks)
{
    CodeLayoutContext context(project,image);
    return context.diagnostics(module,control,owners,checks);
}
std::vector<Diagnostic> code_layout_diagnostics(ProjectReadView model, const PeImage& image, std::string_view module,
                                               const NativeTaskControl* control, std::span<const StableId> owners,
                                               CodeLayoutChecks checks)
{
    CodeLayoutContext context(std::move(model), image);
    return context.diagnostics(module, control, owners, checks);
}

} // namespace diffzilla::detail

namespace diffzilla {
FunctionProposal discover_function(const Project& project, const PeImage& image, Rva entry, DiscoveryLimits limits,
                                   const NativeTaskControl* control)
{
    return detail::analyze_function(project, image, entry, limits, control);
}
std::string discovery_report(const FunctionProposal& p)
{
    std::ostringstream out;
    out << "Primary RVA 0x" << std::hex << p.primary.start.value << "..0x" << p.primary.end << std::dec
        << "\n" << p.executable.size() << " instructions, " << p.analyzed_bytes << " unique bytes\n"
        << (p.complete ? "Supported exploration complete" : "Incomplete exploration") << "; "
        << (p.safe_layout ? "verified inline layout" : "storage layout requires review") << '\n';
    for (const auto& span : p.executable) out << "Code 0x" << std::hex << span.start.value << "..0x" << span.end << '\n';
    for (const auto& table : p.tables) out << (table.confirmed ? "Confirmed" : "Tentative") << " DWORD table 0x"
        << std::hex << table.span.start.value << "..0x" << table.span.end << std::dec << "; " << table.destinations.size() << " entries\n";
    for (auto target : p.reused) out << "Reused/shared target 0x" << std::hex << target.value << '\n';
    for (auto target : p.detached) out << "Detached target (unchecked) 0x" << std::hex << target.value << '\n';
    for (const auto& e : p.exits) {
        static constexpr std::string_view names[]{"return", "trap", "unresolved indirect", "far transfer", "invalid encoding",
            "file backing", "storage boundary", "known Function", "shared Code", "detached candidate", "decode conflict", "resource limit"};
        out << "Exit 0x" << std::hex << e.source.value << std::dec << " " << (static_cast<std::size_t>(e.kind) < std::size(names) ? names[static_cast<std::size_t>(e.kind)] : "unknown exit");
        if (e.target) out << " target 0x" << std::hex << e.target->value;
        out << '\n';
    }
    for (const auto& note : p.diagnostics) out << note << '\n';
    if (p.limited) out << "Resource limit reached; " << std::dec << p.frontier.size() << " frontier starts recorded\n";
    for (const auto& edge : p.edges) if (edge.kind == DiscoveryEdgeKind::Call)
        out << "Call evidence 0x" << std::hex << edge.source.value << " -> 0x" << edge.target.value << '\n';
    if (!out) throw std::bad_alloc{};
    return out.str();
}
} // namespace diffzilla
