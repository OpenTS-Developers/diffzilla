#include "switch_storage_analysis.hpp"
#include "switch_value_ranges.hpp"
#include <algorithm>
#include <limits>

namespace diffzilla::detail {
namespace {
thread_local SwitchProofBudget* invocation_budget = nullptr;
thread_local const std::function<void(const SwitchProofPhase&)>* proof_trace = nullptr;
}
ScopedSwitchProofTrace::ScopedSwitchProofTrace(std::function<void(const SwitchProofPhase&)> callback)
    : callback_(std::move(callback)), previous_(proof_trace) { proof_trace = &callback_; }
ScopedSwitchProofTrace::~ScopedSwitchProofTrace() { proof_trace = previous_; }
void switch_proof_phase(const SwitchProofBudget& budget, std::string_view phase) {
    task_checkpoint(budget.control);
    if (proof_trace) (*proof_trace)({phase, budget.steps, budget.owner_steps, budget.staging, budget.retained,
        budget.reuse_hits, budget.reuse_misses, budget.reuse_upgrades, budget.reuse_before, budget.reuse_post, budget.key_builds, budget.staging_peak});
    task_checkpoint(budget.control);
}
ScopedSwitchProofBudget::ScopedSwitchProofBudget(SwitchProofBudget& budget) : previous_(invocation_budget), budget_(&budget) {
    if (previous_ && previous_ != &budget)
        throw ValidationError("The switch storage check cannot replace its shared verification limit");
    if (!previous_) {
        const void* expected = nullptr;
        if (!budget.active_scope.compare_exchange_strong(expected, this))
            throw ValidationError("switch storage budget is already active in another invocation/thread");
    }
    invocation_budget = &budget;
}
ScopedSwitchProofBudget::~ScopedSwitchProofBudget() {
    if (!previous_) {
        budget_->reuse.reset();
        budget_->active_scope.store(nullptr);
    }
    invocation_budget = previous_;
}
bool switch_proof_budget_active(const SwitchProofBudget& budget) { return invocation_budget == &budget; }
SwitchProofBudget& acquire_switch_proof_budget(SwitchProofBudget& local, const NativeTaskControl* control) {
    if (invocation_budget) {
        if (control && invocation_budget->control != control)
            throw ValidationError("The switch storage check and its shared work limit have different task controls");
        return *invocation_budget;
    }
    local.control = control;
    return local;
}
void SwitchProofBudget::step(std::size_t count) {
    task_checkpoint(control);
    if (!shared_startup && count > 262144 - owner_steps) {
        switch_proof_phase(*this, "limit.owner_steps");
        throw SwitchProofLimit("switch storage proof step limit exhausted: owner; owner_steps="
            +std::to_string(owner_steps)+"; requested="+std::to_string(count)
            +"; owner_limit=262144; aggregate_steps="+std::to_string(steps)+"; aggregate_limit="+std::to_string(aggregate_step_limit));
    }
    if (steps > aggregate_step_limit || count > aggregate_step_limit - steps) {
        switch_proof_phase(*this, "limit.aggregate_steps");
        throw SwitchProofLimit("switch storage proof step limit exhausted: aggregate; owner_steps="
            +std::to_string(owner_steps)+"; requested="+std::to_string(count)
            +"; owner_limit=262144; aggregate_steps="+std::to_string(steps)+"; aggregate_limit="+std::to_string(aggregate_step_limit));
    }
    if (!shared_startup) owner_steps += count;
    else shared_steps += count;
    steps += count;
}
void SwitchProofBudget::memory(std::size_t count, bool result) {
    task_checkpoint(control);
    auto& used = result ? retained : staging;
    const std::size_t limit = result ? 64u * 1024 * 1024 : staging_admission();
    if (used > limit || count > limit - used) {
        switch_proof_phase(*this, result ? "limit.retained_bytes" : "limit.staging_bytes");
        throw SwitchProofLimit("The switch storage check exceeded its memory limit");
    }
    used += count;
    if (!result) staging_peak = std::max(staging_peak, staging);
}
namespace {
[[noreturn]] void bad(std::string_view message) {
    throw ValidationError("function-owned-switch-storage-v2: " + std::string(message));
}
void check(bool b, std::string_view m) { if (!b) bad(m); }
int reg(ZydisRegister r) { return switch_register(r); }
const ZydisDecodedOperand* memory(const InstructionFact& f) { return switch_memory_operand(f); }
struct ProofCost {
    SwitchProofBudget& budget;
    void step(std::size_t count = 1) { budget.step(count); }
    void memory(std::size_t count) { budget.memory(count); }
    void progress(std::string_view phase) { task_progress(budget.control, phase, budget.owner_steps); }
    [[noreturn]] void limit(std::string_view message) { throw SwitchProofLimit(message); }
};
bool absolute_index(const ZydisDecodedOperand& m, unsigned width, unsigned scale) {
    const bool sib=m.mem.base==ZYDIS_REGISTER_NONE && m.mem.index!=ZYDIS_REGISTER_NONE
        && reg(m.mem.index)>=0 && m.mem.scale==scale;
    const bool single=scale==1 && m.mem.index==ZYDIS_REGISTER_NONE && reg(m.mem.base)>=0;
    return m.type == ZYDIS_OPERAND_TYPE_MEMORY && m.size == width && (sib || single)
        && (m.mem.segment == ZYDIS_REGISTER_DS || m.mem.segment == ZYDIS_REGISTER_CS);
}
int index_reg(const ZydisDecodedOperand& m) { return switch_index_register(m); }
} // namespace

SwitchAnalysisResult prove_switch_storage_code(const PeImage& image, const FunctionSwitchStorage& storage,
    const std::vector<SwitchDispatch>& dispatches, const std::vector<SwitchLookup>& lookups, SwitchProofBudget& budget,
    const PostLinkPatchSet* compiler) {
    SwitchAnalysisResult result;
    task_progress(budget.control,"switch proof decode",budget.owner_steps);
    ZydisDecoder decoder{};
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    for (const auto& span : storage.ranges) if (span.kind == FunctionStorageRangeKind::Executable) {
        auto bytes = read_storage_proof_bytes(image, compiler, span.start, span.size, budget);
        for (std::size_t pos=0;pos<bytes.size();) {
            budget.step();
            if (result.instructions.size() >= 16384) throw SwitchProofLimit("switch storage instruction limit exhausted");
            budget.memory(sizeof(InstructionFact)+128);
            InstructionFact f; f.start = Rva{span.start.value+static_cast<std::uint32_t>(pos)};
            check(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data()+pos, bytes.size()-pos,
                &f.instruction, f.operands.data())) && f.instruction.length
                && pos+f.instruction.length<=bytes.size(), "unproved executable instruction boundary");
            check(f.instruction.address_width == 32 && !(f.instruction.attributes & ZYDIS_ATTRIB_HAS_LOCK),
                "unsupported instruction addressing/effects");
            // Flat image addressing must survive explicit and implicit selector writes.
            // A memory operand's segment is only read and is not a selector write.
            for (unsigned i=0;i<f.instruction.operand_count;++i) {
                const auto& operand=f.operands[i];
                if (operand.type!=ZYDIS_OPERAND_TYPE_REGISTER || !(operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
                const auto r=operand.reg.value;
                check(r!=ZYDIS_REGISTER_CS && r!=ZYDIS_REGISTER_DS && r!=ZYDIS_REGISTER_ES
                    && r!=ZYDIS_REGISTER_SS && r!=ZYDIS_REGISTER_FS && r!=ZYDIS_REGISTER_GS,
                    "unsupported segment selector write");
            }
            result.heads.insert(f.start.value); result.instructions.emplace(f.start.value,f);
            pos += f.instruction.length;
        }
    }
    check(result.heads.contains(storage.start.value), "owner entry is not a code head");
    std::map<std::uint32_t,const SwitchDispatch*> jumps;
    std::map<std::uint32_t,const SwitchLookup*> loads;
    auto operand_field=[&](std::uint32_t field) -> const InstructionFact* {
        budget.step();auto next=result.instructions.upper_bound(field);
        if(next==result.instructions.begin())return nullptr;
        const auto& f=std::prev(next)->second;
        return f.instruction.raw.disp.size==32 && f.start.value+f.instruction.raw.disp.offset==field ? &f : nullptr;
    };
    for (const auto& d : dispatches) {
        budget.step();
        const InstructionFact* found = operand_field(d.field.value);
        check(found && found->instruction.mnemonic == ZYDIS_MNEMONIC_JMP, "dispatch field is not an indexed jump operand");
        const auto* m = memory(*found);
        check(m && absolute_index(*m,32,4) && static_cast<std::uint32_t>(m->mem.disp.value)
            == std::uint64_t(image.image_base())+d.start.value, "unsupported pointer effective address (advanced CRT incomplete)");
        check(jumps.emplace(found->start.value,&d).second, "duplicate dispatch instruction");
        for (auto target : d.destinations) check(result.heads.contains(target.value), "pointer destination is not a code head");
    }
    for (const auto& l : lookups) {
        const InstructionFact* found = operand_field(l.field.value);
        check(found && (found->instruction.mnemonic == ZYDIS_MNEMONIC_MOVZX || found->instruction.mnemonic == ZYDIS_MNEMONIC_MOV),
            "selector field is not an unsigned byte load");
        const auto* m = memory(*found);
        check(m && absolute_index(*m,8,1) && static_cast<std::uint32_t>(m->mem.disp.value)
            == std::uint64_t(image.image_base())+l.start.value, "unsupported selector effective address");
        check(found->operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && reg(found->operands[0].reg.value)>=0
            && ((found->instruction.mnemonic == ZYDIS_MNEMONIC_MOVZX && found->operands[0].size==32)
                || (found->instruction.mnemonic==ZYDIS_MNEMONIC_MOV && found->operands[0].size==8
                    && ZydisRegisterGetId(found->operands[0].reg.value)<4)), "selector needs zero extension or low byte with zero high bits");
        check(loads.emplace(found->start.value,&l).second, "duplicate selector lookup instruction");
    }
    using Edge = SwitchEdge;
    SwitchEdges edges;
    std::size_t edge_count=0;
    task_progress(budget.control,"switch proof full CFG",budget.owner_steps);
    for (const auto& [at,f] : result.instructions) {
        budget.step();
        auto add = [&](std::uint64_t target, bool taken) {
            check(target<=UINT32_MAX && result.heads.contains(static_cast<std::uint32_t>(target)), "branch/fallthrough enters data, gap or non-head");
            if (++edge_count>32768) throw SwitchProofLimit("switch storage edge limit exhausted");
            budget.memory(sizeof(Edge)+32); edges[at].push_back({static_cast<std::uint32_t>(target),taken});
        };
        const auto category=f.instruction.meta.category;
        check(category!=ZYDIS_CATEGORY_SYSCALL && category!=ZYDIS_CATEGORY_SYSRET
            && f.instruction.meta.isa_set!=ZYDIS_ISA_SET_RTM, "unsupported system/transactional control effects");
        for (unsigned i=0;i<f.instruction.operand_count_visible;++i)
            if (f.operands[i].type==ZYDIS_OPERAND_TYPE_IMMEDIATE && f.operands[i].imm.is_relative)
                check(category==ZYDIS_CATEGORY_CALL || category==ZYDIS_CATEGORY_COND_BR || category==ZYDIS_CATEGORY_UNCOND_BR,
                    "unmodeled relative control effects");
        auto relative_target = [&](const ZydisDecodedOperand& operand) {
            check(f.instruction.operand_width!=16, "unsupported 16-bit relative control");
            ZyanU64 target=0;
            const auto va=std::uint64_t(image.image_base())+at;
            check(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&f.instruction,&operand,va,&target))
                && target<=UINT32_MAX, "unproved relative control target");
            return target;
        };
        check(category!=ZYDIS_CATEGORY_INTERRUPT, "unsupported interrupt control effects");
        if (category==ZYDIS_CATEGORY_RET) continue;
        if (category==ZYDIS_CATEGORY_CALL) {
            bool relative_call=false;
            for (unsigned i=0;i<f.instruction.operand_count_visible;++i) if (f.operands[i].type==ZYDIS_OPERAND_TYPE_IMMEDIATE && f.operands[i].imm.is_relative) {
                relative_call=true;
                const auto target=relative_target(f.operands[i]);
                check(target<std::uint64_t(image.image_base())+storage.start.value
                    || target>=std::uint64_t(image.image_base())+storage.storage_end,
                    "call creates alternate owner entry");
            }
            check(relative_call, "The owning function has an unsupported indirect or non-relative call");
        }
        if (category==ZYDIS_CATEGORY_UNCOND_BR || category==ZYDIS_CATEGORY_COND_BR) {
            bool relative=false;
            for (unsigned i=0;i<f.instruction.operand_count_visible;++i) if (f.operands[i].type==ZYDIS_OPERAND_TYPE_IMMEDIATE && f.operands[i].imm.is_relative) {
                const auto target=relative_target(f.operands[i]);
                check(target>=image.image_base() && target<std::uint64_t(image.image_base())+image.image_size(),
                    "relative branch target outside original image");
                add(target-image.image_base(),true); relative=true;
            }
            if (!relative) {
                check(category==ZYDIS_CATEGORY_UNCOND_BR && jumps.contains(at), "unreviewed indirect sibling dispatch");
                for (auto target : jumps.at(at)->destinations) add(target.value,true);
            }
            if (category==ZYDIS_CATEGORY_UNCOND_BR) continue;
        }
        // Calls have fallthrough but conservatively erase all value/flags facts.
        add(std::uint64_t(at)+f.instruction.length,false);
    }
    std::set<std::uint32_t> dispatch_at;
    for (const auto& [at,d] : jumps) { (void)d; dispatch_at.insert(at); }
    std::map<std::uint32_t,std::span<const std::byte>> lookup_bytes;
    for (const auto& [at,l] : loads) lookup_bytes.emplace(at,std::span<const std::byte>(l->bytes));
    ProofCost cost{budget};
    const auto states=propagate_switch_values(result.instructions,edges,storage.start.value,dispatch_at,lookup_bytes,cost);
    for (const auto& [at,l] : loads) {
        budget.step(); check(states.contains(at), "The unreachable selector lookup could not be fully verified");
        const auto& f=result.instructions.at(at); const auto& state=states.at(at);const auto* m=memory(f);
        const auto domain=state.values[static_cast<std::size_t>(index_reg(*m))];
        check(domain.low==0 && domain.high+std::uint64_t(1)==l->bytes.size(), "selector lookup domain/length lacks all-path unsigned bounds");
        if (f.instruction.mnemonic==ZYDIS_MNEMONIC_MOV)
            check(state.values[static_cast<std::size_t>(reg(f.operands[0].reg.value))].high<=255,
                "selector partial-register load has unproved high bits");
    }
    for (const auto& [at,d] : jumps) {
        budget.step(); check(states.contains(at), "The unreachable dispatch could not be fully verified");
        const auto* m=memory(result.instructions.at(at));
        const auto value=states.at(at).values[static_cast<std::size_t>(reg(m->mem.index))];
        check(value.high<d->slots, "dispatch lacks all-path unsigned pointer bounds (unsupported arithmetic or clobber/bypass)");
    }
    return result;
}
} // namespace diffzilla::detail
