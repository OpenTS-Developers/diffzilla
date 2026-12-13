#pragma once
#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <span>
#include <string_view>
#include <vector>

// The value ranges a switch proof tracks, shared by the strict switch storage records and by the comparison's check
// of an original's selector tables. A Cost supplies step(n), memory(n), progress(phase) and a [[noreturn]]
// limit(message) for when a work limit runs out.
namespace diffzilla::detail {
struct SwitchValue {
    std::uint32_t low = 0, high = UINT32_MAX;
    bool operator==(const SwitchValue&) const = default;
};
struct SwitchCompare {
    int index = -1;
    std::uint32_t maximum = 0;
    bool operator==(const SwitchCompare&) const = default;
};
struct SwitchState {
    std::array<SwitchValue,8> values{};
    SwitchCompare compare;
    bool operator==(const SwitchState&) const = default;
};
struct SwitchEdge { std::uint32_t target; bool taken; };
using SwitchEdges = std::map<std::uint32_t,std::vector<SwitchEdge>>;

inline int switch_register(ZydisRegister r) {
    switch (ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, r)) {
    case ZYDIS_REGISTER_EAX: return 0; case ZYDIS_REGISTER_ECX: return 1;
    case ZYDIS_REGISTER_EDX: return 2; case ZYDIS_REGISTER_EBX: return 3;
    case ZYDIS_REGISTER_ESP: return 4; case ZYDIS_REGISTER_EBP: return 5;
    case ZYDIS_REGISTER_ESI: return 6; case ZYDIS_REGISTER_EDI: return 7;
    default: return -1;
    }
}
template<class Fact>
const ZydisDecodedOperand* switch_memory_operand(const Fact& f) {
    for (unsigned i=0;i<f.instruction.operand_count_visible;++i)
        if (f.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) return &f.operands[i];
    return nullptr;
}
inline int switch_index_register(const ZydisDecodedOperand& m) {
    return switch_register(m.mem.index==ZYDIS_REGISTER_NONE ? m.mem.base : m.mem.index);
}

// Register ranges before each instruction that can reach a dispatch or a lookup, on every path from the entry.
// `instructions` maps a start to its decoded fact; `lookups` maps a selector load to the bytes its index may read.
template<class Facts, class Cost>
std::map<std::uint32_t,SwitchState> propagate_switch_values(const Facts& instructions, const SwitchEdges& edges,
    std::uint32_t entry, const std::set<std::uint32_t>& dispatches,
    const std::map<std::uint32_t,std::span<const std::byte>>& lookups, Cost& cost) {
    // Only value/flags propagation is sliced. The complete owner CFG and all
    // structural/control checks the caller made remain authoritative for every instruction.
    cost.progress("switch proof reverse cone");
    std::map<std::uint32_t,std::vector<std::uint32_t>> predecessors;
    for (const auto& [at,next] : edges) {
        cost.step();
        for (const auto& edge : next) {
            cost.step(); cost.memory(sizeof(std::uint32_t)+128);
            predecessors[edge.target].push_back(at);
        }
    }
    std::set<std::uint32_t> proof_cone;
    std::deque<std::uint32_t> pending;
    auto mark = [&](std::uint32_t at) {
        cost.step();
        if (!proof_cone.contains(at)) {
            if (pending.size()>=8192) cost.limit("switch storage relevance queue limit exhausted");
            cost.memory(sizeof(std::uint32_t)+128);
            proof_cone.insert(at);
            pending.push_back(at);
        }
    };
    for (const auto at : dispatches) mark(at);
    for (const auto& [at,bytes] : lookups) { (void)bytes; mark(at); }
    while (!pending.empty()) {
        cost.step(); const auto at=pending.front(); pending.pop_front();
        const auto found=predecessors.find(at);
        if (found!=predecessors.end()) for (auto predecessor : found->second) mark(predecessor);
    }
    // Every directed cycle has a DFS feedback edge. Widen only at its target,
    // using the complete validated cone, never address order or client loop facts.
    cost.progress("switch proof widening points");
    struct Walk { std::uint32_t at; std::size_t next; };
    std::map<std::uint32_t,unsigned char> color;
    std::set<std::uint32_t> widening_points;
    std::vector<Walk> walk;
    auto visit = [&](std::uint32_t at) {
        cost.step();
        if (walk.size()>=8192) cost.limit("switch storage widening traversal limit exhausted");
        cost.memory(sizeof(Walk)+128); color.emplace(at,static_cast<unsigned char>(1)); walk.push_back({at,0});
    };
    for (auto root : proof_cone) {
        cost.step(); if (color.contains(root)) continue; visit(root);
        while (!walk.empty()) {
            cost.step(); auto& frame=walk.back(); const auto found=edges.find(frame.at);
            if (found==edges.end() || frame.next==found->second.size()) {
                color.at(frame.at)=2; walk.pop_back(); continue;
            }
            const auto target=found->second[frame.next++].target;
            if (!proof_cone.contains(target)) continue;
            const auto seen=color.find(target);
            if (seen==color.end()) visit(target);
            else if (seen->second==1 && !widening_points.contains(target)) {
                cost.memory(sizeof(std::uint32_t)+128); widening_points.insert(target);
            }
        }
    }
    cost.progress("switch proof interval propagation");
    std::map<std::uint32_t,std::array<unsigned char,8>> growth;
    std::map<std::uint32_t,SwitchState> states;
    std::deque<std::uint32_t> queue;
    std::set<std::uint32_t> queued;
    const auto merge = [](SwitchState& to, const SwitchState& from) {
        const auto before = to;
        for (std::size_t i=0;i<to.values.size();++i) {
            to.values[i].low = std::min(to.values[i].low, from.values[i].low);
            to.values[i].high = std::max(to.values[i].high, from.values[i].high);
        }
        if (to.compare != from.compare) to.compare = {};
        return to != before;
    };
    auto enqueue = [&](std::uint32_t at, const SwitchState& state) {
        cost.step();
        if (!proof_cone.contains(at)) return;
        auto existing=states.find(at); bool changed=false;
        if (existing==states.end()) {
            cost.memory(sizeof(SwitchState)+192); states.emplace(at,state); changed=true;
        } else {
            const auto before=existing->second; changed=merge(existing->second,state);
            if (changed && widening_points.contains(at)) {
                bool widened=false;
                for (std::size_t i=0;i<before.values.size();++i) {
                    cost.step(); auto& value=existing->second.values[i];
                    const auto low_grew=value.low<before.values[i].low;
                    const auto high_grew=value.high>before.values[i].high;
                    if (!low_grew && !high_grew) continue;
                    auto count=growth.find(at);
                    if (count==growth.end()) {
                        cost.memory(sizeof(std::array<unsigned char,8>)+128);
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
            if (queue.size()>=8192) cost.limit("switch storage queue limit exhausted");
            queue.push_back(at); queued.insert(at);
        }
    };
    const auto immediate = [](const ZydisDecodedOperand& op) -> SwitchValue {
        auto v = static_cast<std::uint32_t>(op.imm.value.u);
        return {v,v};
    };
    enqueue(entry,SwitchState{});
    while (!queue.empty()) {
        cost.step(); auto at=queue.front(); queue.pop_front(); queued.erase(at);
        const auto& f=instructions.at(at); SwitchState state=states.at(at);
        const auto old=state; const auto mnemonic=f.instruction.mnemonic;
        if (f.instruction.meta.category==ZYDIS_CATEGORY_CALL) state=SwitchState{};
        else {
            if (f.instruction.cpu_flags && (f.instruction.cpu_flags->modified | f.instruction.cpu_flags->set_0
                | f.instruction.cpu_flags->set_1 | f.instruction.cpu_flags->undefined)) state.compare={};
            for (unsigned i=0;i<f.instruction.operand_count;++i) {
                const auto& o=f.operands[i];
                if (o.type==ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    auto r=switch_register(o.reg.value); if (r>=0) {
                        state.values[static_cast<std::size_t>(r)]={};
                        if (old.compare.index==r) state.compare={};
                    }
                }
            }
            // REP and implicit writes are handled by the operand-actions loop.
            if (f.instruction.operand_count_visible>=2 && f.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER) {
                const auto& dest=f.operands[0]; const auto& source=f.operands[1]; const int r=switch_register(dest.reg.value);
                if (r>=0) {
                    auto& v=state.values[static_cast<std::size_t>(r)];
                    auto value=[&]() -> SwitchValue {
                        if (source.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) return immediate(source);
                        if (source.type==ZYDIS_OPERAND_TYPE_REGISTER && source.size==32 && switch_register(source.reg.value)>=0)
                            return old.values[static_cast<std::size_t>(switch_register(source.reg.value))];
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
                    if (const auto lookup=lookups.find(at); lookup!=lookups.end()) {
                        const auto& bytes=lookup->second; const auto* m=switch_memory_operand(f);
                        const auto domain=old.values[static_cast<std::size_t>(switch_index_register(*m))];
                        // Delay refusal until convergence; a later merge can only weaken facts.
                        if (domain.high<bytes.size() && (mnemonic==ZYDIS_MNEMONIC_MOVZX
                            || old.values[static_cast<std::size_t>(r)].high<=255)) {
                            std::uint32_t lo=255,hi=0;
                            for (std::uint64_t i=domain.low;i<=domain.high;++i) {
                                cost.step(); auto b=std::to_integer<std::uint32_t>(bytes[static_cast<std::size_t>(i)]);
                                lo=std::min(lo,b);hi=std::max(hi,b);
                            }
                            v={lo,hi};
                        }
                    }
                }
            }
            if (mnemonic==ZYDIS_MNEMONIC_CMP && f.instruction.operand_count_visible==2
                && f.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER && f.operands[0].size==32
                && switch_register(f.operands[0].reg.value)>=0) {
                const auto& b=f.operands[1]; SwitchValue value;
                if (b.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) value=immediate(b);
                else if (b.type==ZYDIS_OPERAND_TYPE_REGISTER && b.size==32 && switch_register(b.reg.value)>=0)
                    value=old.values[static_cast<std::size_t>(switch_register(b.reg.value))];
                if (value.low==value.high) state.compare={switch_register(f.operands[0].reg.value),value.high};
            }
        }
        const auto out=edges.find(at);
        if (out!=edges.end()) for (const auto& edge : out->second) {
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
    return states;
}
} // namespace diffzilla::detail
