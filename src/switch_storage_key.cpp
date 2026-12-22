#include "switch_storage_key.hpp"
#include "diffzilla/metadata.hpp"
#include "picosha2.h"
#include <algorithm>
#include <array>
#include <type_traits>

namespace diffzilla::detail {
namespace {
// A fixed-size streaming wrapper around the same pinned compression primitive
// used by image.cpp. Neither native model copies nor a framed-model string exist.
class InputKey {
public:
    explicit InputKey(SwitchProofBudget& budget) : budget_(budget) {
        budget_.memory(sizeof(InputKey)+80*sizeof(picosha2::word_t)+128); // state, tail, numeric frame and compressor workspace
        std::copy_n(picosha2::detail::initial_message_digest,state_.size(),state_.data());
        text("diffzilla/switch-proof-input/v1");
    }
    void record(std::string_view family) {
        task_checkpoint(budget_.control);
        ++records_;
        budget_.step();tag('R');text(family);
    }
    void list(std::string_view family,std::size_t count) {tag('V');text(family);word(count);}
    void text(std::string_view value) {
        task_checkpoint(budget_.control);
        if(value.size()>4096)throw SwitchProofLimit("The switch storage fields exceeded their byte limit");
        tag('S');word(value.size());bytes(reinterpret_cast<const unsigned char*>(value.data()),value.size());
    }
    void value(std::uint64_t value) {tag('U');word(value);}
    void value(std::int64_t value) {tag('I');word(static_cast<std::uint64_t>(value));}
    void value(bool value) {tag('B');tag(value?1:0);}
    void value(Rva value) {tag('A');word(value.value);}
    template<class T> requires std::is_enum_v<T>
    void value(T value) {tag('E');word(static_cast<std::uint64_t>(value));}
    template<class T> void optional(const std::optional<T>& value) {
        tag('O');tag(value?1:0);if(value)this->value(*value);
    }
    // Native optional alignments and schema/feature versions are unsigned 32-bit.
    void value(std::uint32_t value) {this->value(static_cast<std::uint64_t>(value));}
    std::string finish() {
        if(chunk_bytes_)budget_.step();
        task_checkpoint(budget_.control);
        const auto bits=total_<<3;
        tail_[used_++]=0x80;
        if(used_>56) {
            std::fill(tail_.begin()+used_,tail_.end(),0);compress(tail_.data());used_=0;
        }
        std::fill(tail_.begin()+used_,tail_.begin()+56,0);
        for(unsigned i=0;i<8;++i)tail_[63-i]=static_cast<unsigned char>(bits>>(8*i));
        compress(tail_.data());
        budget_.memory(sizeof(std::string)+65,true);
        constexpr std::string_view digits="0123456789abcdef";
        std::string result(64,'0');
        for(std::size_t i=0;i<state_.size();++i)for(unsigned nibble=0;nibble<8;++nibble)
            result[i*8+nibble]=digits[(state_[i]>>((7-nibble)*4))&15];
        task_checkpoint(budget_.control);return result;
    }
private:
    void compress(const unsigned char* block) {picosha2::detail::hash256_block(state_.data(),block,block+64);}
    void tag(unsigned char value) {bytes(&value,1);}
    void word(std::uint64_t value) {
        std::array<unsigned char,8> encoded{};
        for(unsigned i=0;i<8;++i)encoded[i]=static_cast<unsigned char>(value>>(i*8));
        bytes(encoded.data(),encoded.size());
    }
    void bytes(const unsigned char* first,std::size_t size) {
        // Work is charged by records and combined framed bytes, not by individual
        // cells; 100k small rows must not become a million per-cell proof steps.
        chunk_bytes_+=size;
        if(chunk_bytes_>=4096) {budget_.step(chunk_bytes_/4096);chunk_bytes_%=4096;}
        total_+=size;
        while(size) {
            const auto count=std::min(size,tail_.size()-used_);
            std::copy_n(first,count,tail_.data()+used_);first+=count;used_+=count;size-=count;
            if(used_==tail_.size()) {compress(tail_.data());used_=0;}
        }
    }
    SwitchProofBudget& budget_;
    std::array<picosha2::word_t,8> state_{};
    std::array<unsigned char,64> tail_{};
    std::size_t used_=0,chunk_bytes_=0,records_=0;
    std::uint64_t total_=0;
};
}

std::string switch_proof_input_key(const Project& p,SwitchProofBudget& budget) {
    budget.owner_steps=0;
    ++budget.key_builds;
    // The key covers the whole model and belongs to no owner. Charged to one, it
    // would refuse every reused proof on a large model before any proof began.
    ScopedSwitchProofStartup startup(budget);
    task_checkpoint(budget.control);
    InputKey key(budget);
    auto features=p.required_features;
    const auto schema=features.erase(annotation_feature) ? derived_schema_version(p,features) : p.schema_version;
    key.record("project");key.text(p.id);key.text(p.name);key.value(schema);
    key.record("image");key.text(p.image.id);key.text(p.image.name);key.text(p.image.sha256);
    key.value(p.image.image_base);key.value(p.image.image_size);
    key.list("required_features",features.size());
    for(const auto& [name,version]:features) {key.record("required_feature");key.text(name);key.value(version);}
    key.list("sections",p.sections.size());
    for(const auto& s:p.sections) {key.record("section");key.text(s.id);key.text(s.name);key.value(s.start);key.value(s.end);}
    key.list("modules",p.modules.size());
    for(const auto& m:p.modules) {key.record("module");key.text(m.id);key.text(m.name);key.text(m.object_path);key.text(m.file);}
    key.list("contributions",p.contributions.size());
    for(const auto& c:p.contributions) {
        key.record("contribution");key.text(c.id);key.text(c.module_id);key.text(c.section_id);key.value(c.rva);key.value(c.size);
        key.value(c.kind);key.optional(c.alignment);key.value(c.comdat);key.text(c.provenance);
    }
    key.list("symbols",p.symbols.size());
    for(const auto& s:p.symbols) {
        key.record("symbol");key.text(s.id);key.text(s.name);key.text(s.display_name);key.text(s.contribution_id);key.optional(s.rva);
        key.value(s.binding);key.value(s.kind);key.optional(s.size);key.text(s.type_id);key.text(s.catalog_id);key.text(s.provenance);
        if (s.absolute_value) { key.record("absolute_symbol_v1"); key.value(*s.absolute_value); }
        if (s.lead) { key.record("symbol_lead_v1"); key.value(s.lead); }
    }
    key.list("references",p.references.size());
    for(const auto& r:p.references) {
        key.record("reference");key.text(r.id);key.text(r.contribution_id);key.value(r.source);key.value(r.kind);key.text(r.target_id);
        key.value(r.addend);key.optional(r.observed_target);key.value(r.state);key.text(r.provenance);
        if (r.observed_absolute_value) { key.record("absolute_observation_v1"); key.value(*r.observed_absolute_value); }
    }
    key.list("types",p.types.size());
    for(const auto& t:p.types) {key.record("type");key.text(t.id);key.text(t.name);key.optional(t.size);key.optional(t.alignment);key.text(t.bundle);}
    key.list("diagnostics",p.diagnostics.size());
    for(const auto& d:p.diagnostics) {key.record("diagnostic");key.value(d.severity);key.text(d.code);key.text(d.entity_id);key.text(d.module_id);key.text(d.message);}
    key.list("fold_groups",p.fold_groups.size());
    for(const auto& g:p.fold_groups) {
        key.record("fold_group");key.text(g.id);key.text(g.body_symbol_id);key.text(g.contribution_id);key.value(g.start);key.value(g.size);
        key.text(g.evidence_id);key.text(g.provenance);key.text(g.verification_digest);
    }
    key.list("fold_members",p.fold_members.size());
    for(const auto& m:p.fold_members) {
        key.record("fold_member");key.text(m.id);key.text(m.group_id);key.text(m.declaration_key);key.text(m.name);key.text(m.scope);
        key.value(m.binding);key.value(m.size);key.value(m.name_evidence);key.value(m.declaration);key.text(m.evidence_id);key.text(m.provenance);
    }
    key.list("comparison_units",p.comparison_units.size());
    for(const auto& u:p.comparison_units) {
        key.record("comparison_unit");key.text(u.id);key.text(u.module_id);key.text(u.name);key.text(u.object_path);
        key.text(u.translation_unit);key.text(u.source_view);key.text(u.provenance);
    }
    key.list("fold_emissions",p.fold_emissions.size());
    for(const auto& e:p.fold_emissions) {
        key.record("fold_emission");key.text(e.id);key.text(e.member_id);key.text(e.unit_id);key.text(e.source_view);
        key.value(e.enabled);key.value(e.required);key.text(e.provenance);
    }
    key.list("fold_choices",p.fold_choices.size());
    for(const auto& c:p.fold_choices) {
        key.record("fold_choice");key.text(c.id);key.text(c.reference_id);key.text(c.unit_id);key.value(c.context);
        key.text(c.source_id);key.text(c.target_member_id);key.text(c.evidence_id);key.text(c.provenance);
    }
    key.list("extra_tables",std::ranges::count_if(p.extra_tables,[](const auto& table) { return !annotation_table(table.path); }));
    for(const auto& table:p.extra_tables) {
        if(annotation_table(table.path)) continue;
        key.record("extra_table");key.text(table.path);key.list("header",table.header.size());
        for(const auto& cell:table.header)key.text(cell);
        key.list("rows",table.rows.size());
        for(const auto& row:table.rows) {key.record("row");key.list("cells",row.size());for(const auto& cell:row)key.text(cell);}
    }
    return key.finish();
}
} // namespace diffzilla::detail
