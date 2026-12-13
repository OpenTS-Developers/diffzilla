#include "switch_storage_analysis.hpp"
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
int reg(ZydisRegister r) {
    switch (ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, r)) {
    case ZYDIS_REGISTER_EAX: return 0; case ZYDIS_REGISTER_ECX: return 1;
    case ZYDIS_REGISTER_EDX: return 2; case ZYDIS_REGISTER_EBX: return 3;
    case ZYDIS_REGISTER_ESP: return 4; case ZYDIS_REGISTER_EBP: return 5;
    case ZYDIS_REGISTER_ESI: return 6; case ZYDIS_REGISTER_EDI: return 7;
    default: return -1;
    }
}
struct Value {
    std::uint32_t low = 0, high = UINT32_MAX;
    bool operator==(const Value&) const = default;
};
struct Compare {
    int index = -1;
    std::uint32_t maximum = 0;
    bool operator==(const Compare&) const = default;
};
struct State {
    std::array<Value,8> values{};
    Compare compare;
    bool operator==(const State&) const = default;
};
Value immediate(const ZydisDecodedOperand& op) {
    auto v = static_cast<std::uint32_t>(op.imm.value.u);
    return {v,v};
}
bool merge(State& to, const State& from) {
    const auto before = to;
    for (std::size_t i=0;i<to.values.size();++i) {
        to.values[i].low = std::min(to.values[i].low, from.values[i].low);
        to.values[i].high = std::max(to.values[i].high, from.values[i].high);
    }
    if (to.compare != from.compare) to.compare = {};
    return to != before;
}
const ZydisDecodedOperand* memory(const InstructionFact& f) {
    for (unsigned i=0;i<f.instruction.operand_count_visible;++i)
        if (f.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) return &f.operands[i];
    return nullptr;
}
bool absolute_index(const ZydisDecodedOperand& m, unsigned width, unsigned scale) {
    const bool sib=m.mem.base==ZYDIS_REGISTER_NONE && m.mem.index!=ZYDIS_REGISTER_NONE
        && reg(m.mem.index)>=0 && m.mem.scale==scale;
    const bool single=scale==1 && m.mem.index==ZYDIS_REGISTER_NONE && reg(m.mem.base)>=0;
    return m.type == ZYDIS_OPERAND_TYPE_MEMORY && m.size == width && (sib || single)
        && (m.mem.segment == ZYDIS_REGISTER_DS || m.mem.segment == ZYDIS_REGISTER_CS);
}
int index_reg(const ZydisDecodedOperand& m) {
    return reg(m.mem.index==ZYDIS_REGISTER_NONE ? m.mem.base : m.mem.index);
}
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
    struct Edge { std::uint32_t target; bool taken; };
    std::map<std::uint32_t,std::vector<Edge>> edges;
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
    // Only value/flags propagation is sliced. The complete owner CFG and all
    // structural/control checks above remain authoritative for every instruction.
    task_progress(budget.control,"switch proof reverse cone",budget.owner_steps);
    std::map<std::uint32_t,std::vector<std::uint32_t>> predecessors;
    for (const auto& [at,next] : edges) {
        budget.step();
        for (const auto& edge : next) {
            budget.step(); budget.memory(sizeof(std::uint32_t)+128);
            predecessors[edge.target].push_back(at);
        }
    }
    std::set<std::uint32_t> proof_cone;
    std::deque<std::uint32_t> pending;
    auto mark = [&](std::uint32_t at) {
        budget.step();
        if (!proof_cone.contains(at)) {
            if (pending.size()>=8192) throw SwitchProofLimit("switch storage relevance queue limit exhausted");
            budget.memory(sizeof(std::uint32_t)+128);
            proof_cone.insert(at);
            pending.push_back(at);
        }
    };
    for (const auto& [at,d] : jumps) { (void)d; mark(at); }
    for (const auto& [at,l] : loads) { (void)l; mark(at); }
    while (!pending.empty()) {
        budget.step(); const auto at=pending.front(); pending.pop_front();
        const auto found=predecessors.find(at);
        if (found!=predecessors.end()) for (auto predecessor : found->second) mark(predecessor);
    }
    // Every directed cycle has a DFS feedback edge. Widen only at its target,
    // using the complete validated cone, never address order or client loop facts.
    task_progress(budget.control,"switch proof widening points",budget.owner_steps);
    struct Walk { std::uint32_t at; std::size_t next; };
    std::map<std::uint32_t,unsigned char> color;
    std::set<std::uint32_t> widening_points;
    std::vector<Walk> walk;
    auto visit = [&](std::uint32_t at) {
        budget.step();
        if (walk.size()>=8192) throw SwitchProofLimit("switch storage widening traversal limit exhausted");
        budget.memory(sizeof(Walk)+128); color.emplace(at,static_cast<unsigned char>(1)); walk.push_back({at,0});
    };
    for (auto root : proof_cone) {
        budget.step(); if (color.contains(root)) continue; visit(root);
        while (!walk.empty()) {
            budget.step(); auto& frame=walk.back(); const auto found=edges.find(frame.at);
            if (found==edges.end() || frame.next==found->second.size()) {
                color.at(frame.at)=2; walk.pop_back(); continue;
            }
            const auto target=found->second[frame.next++].target;
            if (!proof_cone.contains(target)) continue;
            const auto seen=color.find(target);
            if (seen==color.end()) visit(target);
            else if (seen->second==1 && !widening_points.contains(target)) {
                budget.memory(sizeof(std::uint32_t)+128); widening_points.insert(target);
            }
        }
    }
    task_progress(budget.control,"switch proof interval propagation",budget.owner_steps);
    std::map<std::uint32_t,std::array<unsigned char,8>> growth;
    std::map<std::uint32_t,State> states;
    std::deque<std::uint32_t> queue;
    std::set<std::uint32_t> queued;
    auto enqueue = [&](std::uint32_t at, const State& state) {
        budget.step();
        if (!proof_cone.contains(at)) return;
        auto existing=states.find(at); bool changed=false;
        if (existing==states.end()) {
            budget.memory(sizeof(State)+192); states.emplace(at,state); changed=true;
        } else {
            const auto before=existing->second; changed=merge(existing->second,state);
            if (changed && widening_points.contains(at)) {
                bool widened=false;
                for (std::size_t i=0;i<before.values.size();++i) {
                    budget.step(); auto& value=existing->second.values[i];
                    const auto low_grew=value.low<before.values[i].low;
                    const auto high_grew=value.high>before.values[i].high;
                    if (!low_grew && !high_grew) continue;
                    auto count=growth.find(at);
                    if (count==growth.end()) {
                        budget.memory(sizeof(std::array<unsigned char,8>)+128);
                        count=growth.emplace(at,std::array<unsigned char,8>{}).first;
                    }
                    auto& expansions=count->second[i];
                    if (expansions<2) ++expansions;
                    else {
                        if (low_grew) value.low=0;
                        if (high_grew) value.high=UINT32_MAX;
                        widened=true;
                    }
                }
                // Widening loses facts, not machine effects. Reestablish a
                // comparison only through an actual subsequent instruction.
                if (widened) existing->second.compare={};
                changed=existing->second!=before;
            }
        }
        if (changed && !queued.contains(at)) {
            if (queue.size()>=8192) throw SwitchProofLimit("switch storage queue limit exhausted");
            queue.push_back(at); queued.insert(at);
        }
    };
    enqueue(storage.start.value,State{});
    while (!queue.empty()) {
        budget.step(); auto at=queue.front(); queue.pop_front(); queued.erase(at);
        const auto& f=result.instructions.at(at); State state=states.at(at);
        const auto old=state; const auto mnemonic=f.instruction.mnemonic;
        if (f.instruction.meta.category==ZYDIS_CATEGORY_CALL) state=State{};
        else {
            if (f.instruction.cpu_flags && (f.instruction.cpu_flags->modified | f.instruction.cpu_flags->set_0
                | f.instruction.cpu_flags->set_1 | f.instruction.cpu_flags->undefined)) state.compare={};
            for (unsigned i=0;i<f.instruction.operand_count;++i) {
                const auto& o=f.operands[i];
                if (o.type==ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    auto r=reg(o.reg.value); if (r>=0) {
                        state.values[static_cast<std::size_t>(r)]={};
                        if (old.compare.index==r) state.compare={};
                    }
                }
            }
            // REP and implicit writes are handled by the operand-actions loop.
            if (f.instruction.operand_count_visible>=2 && f.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER) {
                const auto& dest=f.operands[0]; const auto& source=f.operands[1]; const int r=reg(dest.reg.value);
                if (r>=0) {
                    auto& v=state.values[static_cast<std::size_t>(r)];
                    auto value=[&]() -> Value {
                        if (source.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) return immediate(source);
                        if (source.type==ZYDIS_OPERAND_TYPE_REGISTER && source.size==32 && reg(source.reg.value)>=0)
                            return old.values[static_cast<std::size_t>(reg(source.reg.value))];
                        return {};
                    };
                    if (mnemonic==ZYDIS_MNEMONIC_MOV && dest.size==32) v=value();
                    else if (mnemonic==ZYDIS_MNEMONIC_XOR && dest.size==32 && source.type==ZYDIS_OPERAND_TYPE_REGISTER
                        && source.reg.value==dest.reg.value) v={0,0};
                    else if (mnemonic==ZYDIS_MNEMONIC_AND && dest.size==32 && source.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        v={0,static_cast<std::uint32_t>(source.imm.value.u)};
                    else if ((mnemonic==ZYDIS_MNEMONIC_ADD || mnemonic==ZYDIS_MNEMONIC_SUB) && dest.size==32
                        && source.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        const auto prior=old.values[static_cast<std::size_t>(r)];
                        const auto delta=static_cast<std::uint32_t>(source.imm.value.u);
                        if (mnemonic==ZYDIS_MNEMONIC_ADD && std::uint64_t(prior.high)+delta<=UINT32_MAX)
                            v={prior.low+delta,prior.high+delta};
                        else if (mnemonic==ZYDIS_MNEMONIC_SUB && prior.low>=delta)
                            v={prior.low-delta,prior.high-delta};
                    }
                    if (loads.contains(at)) {
                        const auto& l=*loads.at(at); const auto* m=memory(f);
                        const auto domain=old.values[static_cast<std::size_t>(index_reg(*m))];
                        // Delay refusal until convergence; a later merge can only weaken facts.
                        if (domain.high<l.bytes.size() && (mnemonic==ZYDIS_MNEMONIC_MOVZX
                            || old.values[static_cast<std::size_t>(r)].high<=255)) {
                            std::uint32_t lo=255,hi=0;
                            for (std::uint64_t i=domain.low;i<=domain.high;++i) {
                                budget.step(); auto b=std::to_integer<std::uint32_t>(l.bytes[static_cast<std::size_t>(i)]);
                                lo=std::min(lo,b);hi=std::max(hi,b);
                            }
                            v={lo,hi};
                        }
                    }
                }
            }
            if (mnemonic==ZYDIS_MNEMONIC_CMP && f.instruction.operand_count_visible==2
                && f.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER && f.operands[0].size==32
                && reg(f.operands[0].reg.value)>=0) {
                const auto& b=f.operands[1]; Value value;
                if (b.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) value=immediate(b);
                else if (b.type==ZYDIS_OPERAND_TYPE_REGISTER && b.size==32 && reg(b.reg.value)>=0)
                    value=old.values[static_cast<std::size_t>(reg(b.reg.value))];
                if (value.low==value.high) state.compare={reg(f.operands[0].reg.value),value.high};
            }
        }
        for (const auto& edge : edges[at]) {
            auto outgoing=state; bool possible=true;
            if ((mnemonic==ZYDIS_MNEMONIC_JNBE || mnemonic==ZYDIS_MNEMONIC_JBE
                || mnemonic==ZYDIS_MNEMONIC_JB || mnemonic==ZYDIS_MNEMONIC_JNB) && state.compare.index>=0) {
                auto& v=outgoing.values[static_cast<std::size_t>(state.compare.index)];
                const bool below=mnemonic==ZYDIS_MNEMONIC_JB || mnemonic==ZYDIS_MNEMONIC_JBE;
                const bool inclusive=mnemonic==ZYDIS_MNEMONIC_JBE || mnemonic==ZYDIS_MNEMONIC_JNBE;
                const bool upper=below ? edge.taken : !edge.taken;
                if (upper) {
                    if (!inclusive && state.compare.maximum==0) possible=false;
                    else {
                        const auto maximum=state.compare.maximum-(inclusive?0u:1u);
                        v.high=std::min(v.high,maximum);possible=v.low<=v.high;
                    }
                } else {
                    if (inclusive && state.compare.maximum==UINT32_MAX) possible=false;
                    else {
                        const auto minimum=state.compare.maximum+(inclusive?1u:0u);
                        v.low=std::max(v.low,minimum);possible=v.low<=v.high;
                    }
                }
            }
            if (possible) enqueue(edge.target,outgoing);
        }
    }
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
