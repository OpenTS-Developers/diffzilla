#include "switch_storage_v2.hpp"
#include "format_constants.hpp"
#include "project_read_access.hpp"
#include "storage_padding.hpp"
#include "switch_storage_analysis.hpp"
#include "json.hpp"
#include "source_classification.hpp"
#include "switch_storage_key.hpp"
#include "compiler_proof_bytes.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <thread>
#include <limits>
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <set>
#include <unordered_map>
#include <array>
#include <bit>
#include <type_traits>
#include "picosha2.h"

namespace diffzilla {
namespace {
using Json=nlohmann::json;
constexpr std::string_view kind="function-owned-switch-storage-v2";
constexpr std::string_view comparison_kind="function-owned-comparison-storage-v1";
[[noreturn]] void fail(std::string_view message) { throw ValidationError("function-owned-switch-storage-v2: "+std::string(message)); }
void need(bool b,std::string_view m) { if(!b) fail(m); }
void keys(const Json& j,std::initializer_list<std::string_view> fields,std::string_view optional={}) {
    const bool extra=!optional.empty() && j.is_object() && j.contains(std::string(optional));
    need(j.is_object() && j.size()==fields.size()+extra,"Invalid fields in the verification record");
    for(auto k:fields) need(j.contains(std::string(k)),"Missing field in the verification record");
}
std::uint64_t number(const Json& j) {
    need(j.is_string(),"coordinates must be unsigned decimal/hex strings");
    auto s=j.get<std::string>();std::string_view text=s;int base=10;
    if(text.starts_with("0x")){text.remove_prefix(2);base=16;}
    std::uint64_t result=0;auto parsed=std::from_chars(text.data(),text.data()+text.size(),result,base);
    need(!text.empty() && parsed.ec==std::errc{} && parsed.ptr==text.data()+text.size(),"invalid coordinate");return result;
}
std::string string(const Json& j) { need(j.is_string(),"identity must be a string");auto s=j.get<std::string>();need(!s.empty() && s.size()<=4096,"invalid identity");return s; }
std::vector<StableId> ids(const Json& j,std::size_t limit,bool empty=false) {
    need(j.is_array() && (empty || !j.empty()),"Invalid ID list");
    if(j.size()>limit)throw detail::SwitchProofLimit("Switch storage reached its ID limit");
    std::vector<StableId> result;std::set<StableId> seen;
    for(const auto& v:j){auto s=string(v);need(seen.insert(s).second,"duplicate ID");result.push_back(std::move(s));}return result;
}
Json parse(std::string_view text,const NativeTaskControl* control=nullptr) {
    detail::task_checkpoint(control);
    need(text.size()<=4096,"The verification record exceeds the project record limit");
    std::vector<std::set<std::string>> object_keys;
    try {
        return Json::parse(text,[&](int depth,Json::parse_event_t event,Json& parsed){
            detail::task_checkpoint(control);
            need(depth<=8,"The verification record is nested deeper than the schema allows");
            if(event==Json::parse_event_t::object_start)object_keys.emplace_back();
            else if(event==Json::parse_event_t::key)need(object_keys.back().insert(parsed.get<std::string>()).second,"duplicate JSON key");
            else if(event==Json::parse_event_t::object_end)object_keys.pop_back();return true;
        });
    }catch(const Json::exception&){fail("Malformed verification record JSON");}
}
std::size_t csv_size(const std::vector<std::string>& row) {
    std::size_t size=row.size(); // commas plus newline
    for(const auto& field:row){size+=field.size();if(field.find_first_of(",\"\r\n")!=std::string::npos)
        size+=2+static_cast<std::size_t>(std::count(field.begin(),field.end(),'"'));}return size;
}
bool overlaps(std::uint64_t a,std::uint64_t size,std::uint64_t start,std::uint64_t end) {
    return a<end && (a>=start || size>start-a);
}
bool contains(const FunctionStorageRange& r,std::uint64_t at,std::uint64_t size=1) {
    return at>=r.start.value && size<=r.size && at-r.start.value<=r.size-size;
}
bool padding(std::span<const std::byte> bytes) {
    return detail::strict_storage_padding(bytes);
}
// Persisted dependency framing is decimal length, ':', raw bytes. It is not
// the typed/binary InputKey encoding. The optional oracle exists only in the
// internal differential probe and never participates in a production proof.
class DependencyHash {
public:
    explicit DependencyHash(detail::SwitchProofBudget& budget,std::string* oracle=nullptr):budget_(budget),oracle_(oracle) {
        detail::switch_proof_phase(budget_,"dependency.hash.allocate.begin");
        budget_.memory(sizeof(DependencyHash)+80*sizeof(picosha2::word_t)+128);
        std::copy_n(picosha2::detail::initial_message_digest,state_.size(),state_.data());
    }
    void frame(std::string_view value) {
        detail::task_checkpoint(budget_.control);
        if(value.size()>4096)throw detail::SwitchProofLimit("The switch storage fields exceeded their byte limit");
        if(oracle_){budget_.memory((value.size()+24)*4);*oracle_+=std::to_string(value.size());*oracle_+=':';oracle_->append(value);}
        const auto length=std::to_string(value.size());raw(length);raw(":");raw(value);
    }
    std::string finish() {
        if(work_bytes_)budget_.step();
        detail::task_checkpoint(budget_.control);
        const auto bits=total_<<3;tail_[used_++]=0x80;
        if(used_>56){std::fill(tail_.begin()+used_,tail_.end(),0);compress();used_=0;}
        std::fill(tail_.begin()+used_,tail_.begin()+56,0);
        for(unsigned i=0;i<8;++i)tail_[63-i]=static_cast<unsigned char>(bits>>(8*i));
        compress();budget_.memory(sizeof(std::string)+65);
        constexpr std::string_view digits="0123456789abcdef";std::string result(64,'0');
        for(std::size_t i=0;i<state_.size();++i)for(unsigned n=0;n<8;++n)result[i*8+n]=digits[(state_[i]>>((7-n)*4))&15];
        detail::task_checkpoint(budget_.control);return result;
    }
private:
    void compress(){picosha2::detail::hash256_block(state_.data(),tail_.data(),tail_.data()+tail_.size());}
    void raw(std::string_view bytes) {
        work_bytes_+=bytes.size();if(work_bytes_>=4096){budget_.step(work_bytes_/4096);work_bytes_%=4096;}
        total_+=bytes.size();
        while(!bytes.empty()){
            const auto count=std::min(bytes.size(),tail_.size()-used_);
            std::copy_n(reinterpret_cast<const unsigned char*>(bytes.data()),count,tail_.data()+used_);
            used_+=count;bytes.remove_prefix(count);if(used_==tail_.size()){compress();used_=0;}
        }
    }
    detail::SwitchProofBudget& budget_;
    std::string* oracle_;
    std::array<picosha2::word_t,8> state_{};
    std::array<unsigned char,64> tail_{};
    std::size_t used_=0,work_bytes_=0;
    std::uint64_t total_=0;
};
// Native indexing retains its existing checkpoint-only construction/lookup work
// policy. Auxiliary sorts and all downstream proof/key step debits are separate.
// Iterative heap sorting has fixed local workspace and no allocator/recursion.
template<class Pointer,class Less>
void sort_native(Pointer* rows,std::size_t count,Less less,detail::SwitchProofBudget& budget) {
    detail::switch_proof_phase(budget,"native.index.sort.workspace.begin");
    budget.memory(1024); // fixed sift/swap/comparator workspace, charged before use
    const auto sift=[&](std::size_t root,std::size_t end){
        auto value=rows[root];
        while(root<end/2){detail::task_checkpoint(budget.control);auto child=root*2+1;
            if(child+1<end && less(rows[child],rows[child+1]))++child;
            if(!less(value,rows[child]))break;rows[root]=rows[child];root=child;
        }
        rows[root]=value;
    };
    for(auto root=count/2;root;--root){detail::task_checkpoint(budget.control);sift(root-1,count);}
    for(auto end=count;end>1;--end){detail::task_checkpoint(budget.control);std::swap(rows[0],rows[end-1]);sift(0,end-1);}
}
// Arrays own their slots, not the records: only the current immutable Project
// may back them. Neither Index nor these borrowed pointers enter the proof cache.
template<class Record> class NativeLookup {
public:
    using Pointer=const Record*;
    using const_iterator=Pointer const*;
    void build(const auto& records,detail::SwitchProofBudget& budget,std::string_view duplicate) {
        detail::task_checkpoint(budget.control);control_=budget.control;
        detail::switch_proof_phase(budget,"native.index.allocate.begin");
        budget.memory(records.size()*sizeof(Pointer)+64); // fixed array plus allocator headroom; never grows
        auto owned=std::make_unique<Pointer[]>(records.size());
        for(std::size_t i=0;i<records.size();++i){detail::task_checkpoint(control_);owned[i]=&records[i];}
        std::size_t comparisons=0;
        sort_native(owned.get(),records.size(),[&](Pointer a,Pointer b){
            detail::task_checkpoint(control_);
            if((++comparisons&1023)==1)detail::task_progress(control_,"native index ID comparison",comparisons);
            return std::string_view(a->id)<std::string_view(b->id);
        },budget);
        for(std::size_t i=1;i<records.size();++i){detail::task_checkpoint(control_);need(owned[i-1]->id!=owned[i]->id,duplicate);}
        rows_=std::move(owned);size_=records.size();detail::task_checkpoint(control_);
    }
    const_iterator begin()const{return rows_.get();}
    const_iterator end()const{return size_?rows_.get()+size_:rows_.get();}
    const_iterator find(std::string_view id)const {
        detail::task_checkpoint(control_);
        if((++lookups_&1023)==1)detail::task_progress(control_,"native index lookup",lookups_);
        std::size_t first=0,last=size_;
        while(first<last){detail::task_checkpoint(control_);const auto middle=first+(last-first)/2;
            if(std::string_view(rows_[middle]->id)<id)first=middle+1;else last=middle;}
        detail::task_checkpoint(control_);
        return first<size_ && std::string_view(rows_[first]->id)==id?rows_.get()+first:end();
    }
    bool contains(std::string_view id)const{return find(id)!=end();}
private:
    std::unique_ptr<Pointer[]> rows_;
    std::size_t size_=0;
    const NativeTaskControl* control_=nullptr;
    mutable std::size_t lookups_=0;
};
template<class Model> struct BasicAuxiliaryIndex {
    const Model& p;
    static constexpr std::size_t none=std::numeric_limits<std::size_t>::max();
    struct AuxRow { std::size_t doc,row,symbol_next=none,reference_next=none;bool alias=false; };
    struct SourceRow { std::size_t doc,row; };
    mutable bool auxiliary_ready=false;
    mutable std::vector<AuxRow> auxiliary;
    mutable std::vector<std::size_t> symbol_heads,reference_heads;
    mutable std::vector<SourceRow> source_rows;
    explicit BasicAuxiliaryIndex(const Model& project):p(project){}
    void prepare(detail::SwitchProofBudget& budget,
        const NativeLookup<ProjectSymbol>& symbols,
        const NativeLookup<ProjectReference>& refs)const {
        if(auxiliary_ready)return;
        std::size_t entries=0,sources=0;
        for(const auto& doc:p.extra_tables)for(const auto& row:doc.rows) {
            budget.step();
            if((doc.path.starts_with("evidence/") && row.size()==6
                && !row[1].starts_with("function-owned-switch-storage-v") && !row[1].starts_with("function-owned-comparison-storage-v"))
                || (doc.path.starts_with("aliases/") && row.size()==5))++entries;
            if(doc.path=="sources.csv" && row.size()==4)++sources;
        }
        // Conservative doubled vector capacities are reserved before allocation.
        // Entries own only ordinals; no row/string/old-model borrowing is retained.
        const auto bytes=2*(entries*sizeof(AuxRow)+sources*sizeof(SourceRow)
            +(p.symbols.size()+p.references.size())*sizeof(std::size_t));
        detail::switch_proof_phase(budget,"dependency.auxiliary.allocate.begin");
        budget.memory(bytes+4*sizeof(std::vector<std::size_t>)+2048); // bounded source-sort stack
        auxiliary.reserve(entries);source_rows.reserve(sources);
        budget.step(p.symbols.size()+p.references.size());
        symbol_heads.assign(p.symbols.size(),none);reference_heads.assign(p.references.size(),none);
        need(auxiliary.capacity()*sizeof(AuxRow)+source_rows.capacity()*sizeof(SourceRow)
            +(symbol_heads.capacity()+reference_heads.capacity())*sizeof(std::size_t)<=bytes,"auxiliary index capacity exceeded reserved accounting");
        for(std::size_t d=0;d<p.extra_tables.size();++d) {
            const auto& doc=p.extra_tables[d];
            for(std::size_t r=0;r<doc.rows.size();++r) {
                budget.step();const auto& row=doc.rows[r];
                if(doc.path=="sources.csv" && row.size()==4)source_rows.push_back({d,r});
                const bool alias=doc.path.starts_with("aliases/") && row.size()==5;
                if(!alias && !(doc.path.starts_with("evidence/") && row.size()==6
                    && !row[1].starts_with("function-owned-switch-storage-v") && !row[1].starts_with("function-owned-comparison-storage-v")))continue;
                AuxRow entry{d,r,none,none,alias};const auto& entity=row[alias?1:2];
                const auto symbol=symbols.find(entity);
                if(symbol!=symbols.end()){
                    const auto ordinal=static_cast<std::size_t>(symbol-symbols.begin());
                    entry.symbol_next=symbol_heads[ordinal];symbol_heads[ordinal]=auxiliary.size();
                }
                if(!alias && row[1]=="reference-source-classification-v1"){
                    const auto ref=refs.find(entity);
                    if(ref!=refs.end()){
                        const auto ordinal=static_cast<std::size_t>(ref-refs.begin());
                        entry.reference_next=reference_heads[ordinal];reference_heads[ordinal]=auxiliary.size();
                    }
                }
                auxiliary.push_back(entry);
            }
        }
        std::ranges::sort(source_rows,[&](const auto& a,const auto& b){budget.step();return p.extra_tables[a.doc].rows[a.row][0]<p.extra_tables[b.doc].rows[b.row][0];});
        auxiliary_ready=true;
    }
};
const auto& index_sentinel_storage(const auto& project,detail::SwitchProofBudget& budget) {
    detail::switch_proof_phase(budget,"native.index.fixed.begin");
    budget.memory(sizeof(StableId)+64+6*64); // classified sentinel and bounded Debug container proxies, before member construction
    return project;
}
// The destination a field's original bytes encode, whatever the record intends.
std::int64_t encoded_destination(const ProjectReference& ref,std::uint32_t encoded,const PeImage& image) {
    return ref.kind==RelocationKind::Dir32 ? std::int64_t(encoded)-image.image_base()
        : std::int64_t(ref.source.value)+4+static_cast<std::int32_t>(encoded);
}
// Records by address, so a root visits what overlaps its envelope and not the whole
// table. `overlapping` yields a superset of any overlap test on the same extent; the
// caller keeps its exact predicate.
template<class Record> class ExtentIndex {
public:
    static std::size_t bytes(std::size_t count) { return count*sizeof(Entry)+64; }
    void reserve(std::size_t count) { entries_.reserve(count); }
    void add(const Record& record,std::uint64_t start,std::uint64_t size) {
        const auto extent=std::max<std::uint64_t>(size,1);
        const auto limit=std::numeric_limits<std::uint64_t>::max();
        entries_.push_back({start,extent>limit-start?limit:start+extent,0,&record});
    }
    void finish(detail::SwitchProofBudget& budget) {
        std::ranges::sort(entries_,[&](const Entry& a,const Entry& b){budget.step();return a.start<b.start;});
        std::uint64_t furthest=0;
        for(auto& entry:entries_){budget.step();furthest=std::max(furthest,entry.end);entry.furthest=furthest;}
    }
    template<class Visit> void overlapping(std::uint64_t start,std::uint64_t end,detail::SwitchProofBudget& budget,Visit visit) const {
        auto at=std::ranges::lower_bound(entries_,end,[&](std::uint64_t a,std::uint64_t b){budget.step();return a<b;},&Entry::start);
        while(at!=entries_.begin()) {
            --at;budget.step();
            if(at->furthest<=start)break;
            if(at->end>start)visit(*at->record);
        }
    }
private:
    struct Entry { std::uint64_t start,end,furthest;const Record* record; };
    std::vector<Entry> entries_;
};
struct AddressIndex {
    ExtentIndex<ProjectSymbol> symbols;
    ExtentIndex<Contribution> contributions;
    ExtentIndex<FoldGroup> folds;
};
using AuxiliaryIndex=BasicAuxiliaryIndex<Project>;
template<class Model> struct BasicIndex;
using Index=BasicIndex<Project>;
// Invocation-local postings borrow only the current immutable Project. Neither
// these links nor query scratch are part of an owned/completed proof result.
template<class Model> class BasicReferenceCandidates {
public:
    using Ordinal=std::uint32_t;
    static constexpr Ordinal none=UINT32_MAX;
    struct Bucket { Ordinal observed,intended; };
    struct Link { Ordinal observed,intended,symbol; };
    struct Workspace { std::size_t first,last,middle,root,end,child;Ordinal value; };
    static std::size_t bytes(std::size_t refs,std::size_t symbols) {
        return sizeof(BasicReferenceCandidates)+64+5*64+sizeof(Workspace)
            +65536*sizeof(Bucket)+refs*(sizeof(Link)+2*sizeof(Ordinal))+symbols*sizeof(Ordinal);
    }
    BasicReferenceCandidates(const BasicIndex<Model>&,detail::SwitchProofBudget&);
    std::span<const Ordinal> query(std::uint64_t start,std::uint64_t end,
        const std::set<StableId>& identities,std::string_view owner,bool dependency,detail::SwitchProofBudget&);
    static std::size_t proof_bytes(std::size_t refs,std::size_t symbols) {
        return 3*refs*sizeof(Ordinal)+symbols*sizeof(Ordinal)+radix_size*sizeof(Ordinal)+64+4096;
    }
    void prepare_proof(detail::SwitchProofBudget&);
    // One root's references for all of its proof passes: every record whose source,
    // target, observed address or original bytes can reach its envelope, in no
    // particular order, since each pass applies its own predicate to any record. Null
    // when scanning is cheaper for this root: a scan visits every reference once per
    // pass, and a selected reference costs about 13 steps more here than in a scan.
    // Those reaching the root by address are known only by collecting them, so giving
    // up on a collection is charged to the invocation, and the owner pays for its scan.
    std::optional<std::span<const Ordinal>> root_selection(std::uint64_t start,std::uint64_t end,
        const std::set<StableId>& identities,std::string_view owner,detail::SwitchProofBudget&);
    std::span<Ordinal> scratch() { return {kept_.get(),index_.p.references.size()}; }
    // Digest order, which is ID order, by each reference's position in that order.
    void order_by_id(std::span<Ordinal>,detail::SwitchProofBudget&);
    void force_epoch_wrap(){epoch_=none;} // internal differential probe only
    // What an image proof reads of every reference: its target's validity and where
    // its original bytes point. Read once here, the first time a proof needs them.
    void prepare_image(const PeImage&,const PostLinkPatchSet*,detail::SwitchProofBudget&);
private:
    const BasicIndex<Model>& index_;
    std::unique_ptr<Bucket[]> buckets_;
    // A retained model has no contiguous array to subtract from.
    std::unique_ptr<Ordinal[]> reference_ordinals_;
    Ordinal reference_ordinal(const ProjectReference* ref) const {
        if constexpr(std::is_same_v<Model,Project>)return static_cast<Ordinal>(ref-index_.p.references.data());
        else return reference_ordinals_[static_cast<std::size_t>(index_.refs.find(ref->id)-index_.refs.begin())];
    }
    std::unique_ptr<Link[]> links_;
    std::unique_ptr<Ordinal[]> symbol_heads_,seen_,selected_,encoded_heads_,encoded_links_,encoded_values_;
    Ordinal epoch_=0;
    std::size_t count_=0;
    // Native record admission bounds ranks well below two passes of this radix.
    static constexpr std::size_t radix_bits=11,radix_size=std::size_t{1}<<radix_bits,radix_passes=2;
    std::unique_ptr<Ordinal[]> ranks_,target_counts_,kept_,moved_,radix_counts_;
    bool root_known_=false,root_scans_=false,root_encoded_=false;
    std::uint64_t root_start_=0,root_end_=0;
    std::string root_owner_;
};
template<class Model> struct BasicIndex {
    const Model& p;
    NativeLookup<ProjectSymbol> symbols;
    NativeLookup<Contribution> contributions;
    NativeLookup<LogicalSection> sections;
    NativeLookup<ProjectReference> refs;
    std::vector<const ProjectReference*> ordered;
    std::set<StableId> classified;
    std::string compiler_basis;
    std::shared_ptr<const PostLinkPatchSet> compiler;
    mutable BasicAuxiliaryIndex<Model> auxiliary_index;
    std::unique_ptr<BasicReferenceCandidates<Model>> reference_candidates;
    std::unique_ptr<AddressIndex> addresses;
    // Candidates a proof can use. Without the proof tables its roots simply scan.
    bool prepare_proof_candidates(detail::SwitchProofBudget& budget) {
        if(!prepare_reference_candidates(budget))return false;
        using Candidates=BasicReferenceCandidates<Model>;
        const auto bytes=Candidates::proof_bytes(p.references.size(),p.symbols.size());
        if(bytes>budget.staging_admission()-budget.staging)return true;
        budget.memory(bytes);
        reference_candidates->prepare_proof(budget);
        return true;
    }
    std::optional<std::span<const std::uint32_t>> root_references(std::uint64_t start,std::uint64_t end,
        const std::set<StableId>& identities,std::string_view owner,detail::SwitchProofBudget& budget) const {
        if(!reference_candidates)return std::nullopt;
        return reference_candidates->root_selection(start,end,identities,owner,budget);
    }
    bool prepare_addresses(detail::SwitchProofBudget& budget) {
        const auto s=p.symbols.size(),c=p.contributions.size(),f=p.fold_groups.size();
        const auto bytes=sizeof(AddressIndex)+64+ExtentIndex<ProjectSymbol>::bytes(s)+ExtentIndex<Contribution>::bytes(c)+ExtentIndex<FoldGroup>::bytes(f);
        if(bytes>budget.staging_admission()-budget.staging)return false;
        budget.memory(bytes);
        auto built=std::make_unique<AddressIndex>();
        built->symbols.reserve(s);built->contributions.reserve(c);built->folds.reserve(f);
        for(const auto& symbol:p.symbols){budget.step();if(symbol.rva)built->symbols.add(symbol,symbol.extent_start().value,symbol.size ? symbol.extent_size() : 1);}
        for(const auto& contribution:p.contributions){budget.step();built->contributions.add(contribution,contribution.rva.value,contribution.size);}
        for(const auto& group:p.fold_groups){budget.step();built->folds.add(group,group.start.value,group.size);}
        built->symbols.finish(budget);built->contributions.finish(budget);built->folds.finish(budget);
        addresses=std::move(built);return true;
    }
    // Admission is decided before allocation/work, at an existing startup scope.
    // A construction refusal is never caught and retried as a scan.
    bool prepare_reference_candidates(detail::SwitchProofBudget& budget) {
        detail::task_checkpoint(budget.control);
        const auto r=p.references.size(),s=p.symbols.size();
        using Candidates=BasicReferenceCandidates<Model>;
        if(r>=Candidates::none || s>=Candidates::none)return false;
        const auto work=65536+s+4*r;
        auto bytes=Candidates::bytes(r,s);
        if constexpr(!std::is_same_v<Model,Project>)bytes+=r*sizeof(typename Candidates::Ordinal);
        if((!budget.shared_startup && work>262144-budget.owner_steps) || budget.steps>budget.aggregate_step_limit || work>budget.aggregate_step_limit-budget.steps
            || bytes>budget.staging_admission()-budget.staging)return false;
        detail::switch_proof_phase(budget,"reference.candidates.allocate.begin");
        budget.memory(bytes);
        auto complete=std::make_unique<Candidates>(*this,budget);
        reference_candidates=std::move(complete);return true;
    }
    BasicIndex(const Model& project,detail::SwitchProofBudget& budget,const PeImage* image=nullptr,
        const ProjectReadView* retained=nullptr,
        const std::shared_ptr<const PostLinkPatchSet>* provided=nullptr):p(index_sentinel_storage(project,budget)),auxiliary_index(project) {
        if constexpr(!std::is_same_v<Model,Project>)
            need(retained && retained->structurally_validated(),"The mapping index requires validated records");
        if(project.required_features.contains("post-link-patches")) {
            budget.memory(128);
            {
                detail::ScopedSwitchProofStaging framing(budget);
                std::size_t declarations=0;
                for(const auto& doc:project.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
                    detail::task_checkpoint(budget.control);
                    if(row.size()==6 && row[1]=="post-link-patch-v1") {
                        if(++declarations>65536)throw detail::SwitchProofLimit("switch storage compiler declaration limit exhausted");
                    }
                }
                budget.memory(2*(declarations*sizeof(const std::vector<std::string>*)+64));
                compiler_basis=detail::compiler_proof_declaration_digest(project,budget.control);
            }
            if(image) {
                need(image->sha256()==p.image.sha256 && image->image_base()==p.image.image_base
                    && image->image_size()==p.image.image_size,"original image identity differs");
                if(provided)compiler=*provided;
                else {
                    detail::ScopedSwitchProofStaging capture(budget);
                    budget.memory(0);
                    const auto remaining=budget.staging_admission()-budget.staging;
                    budget.memory(remaining);
                    if constexpr(std::is_same_v<Model,Project>)
                        compiler=detail::capture_compiler_proof_bytes(project,*image,budget.control,remaining);
                    else compiler=detail::capture_compiler_proof_bytes(*retained,*image,budget.control,remaining);
                }
                need(bool(compiler),"missing storage compiler source");
                budget.memory(compiler->retained_bytes());
            }
        }
        for(const auto& c:[&] {
            if constexpr(std::is_same_v<Model,Project>) {
                if(compiler) {
                    detail::ScopedCompilerProofBytes source(project,*image,compiler);
                    detail::ScopedSourceClassificationAdmission admission(
                        budget.staging_admission()-budget.staging);
                    return detail::reference_source_classifications(project,image,budget.control);
                }
                return detail::reference_source_classifications(project,image,budget.control);
            } else {
                if(compiler) {
                    detail::ScopedSourceClassificationAdmission admission(
                        budget.staging_admission()-budget.staging);
                    return detail::reference_source_classifications_with_bytes(*retained,*image,compiler,budget.control);
                }
                return detail::reference_source_classifications(*retained,image,budget.control);
            }
        }()){
            detail::task_checkpoint(budget.control);
            if(c.reference_id.size()>4096)throw detail::SwitchProofLimit("The switch storage fields exceeded their byte limit");
            if(!classified.contains(c.reference_id)){
                detail::switch_proof_phase(budget,"native.index.classification.allocate.begin");
                budget.memory(sizeof(StableId)+64+2*(c.reference_id.size()+1));
            }
            classified.insert(c.reference_id);
        }
        const auto cell=[&](std::string_view text) {
            if(text.size()>4096)throw detail::SwitchProofLimit("The switch storage fields exceeded their byte limit");
        };
        for(const auto& s:p.symbols){detail::task_checkpoint(budget.control);
            cell(s.id);cell(s.name);cell(s.display_name);cell(s.contribution_id);cell(s.type_id);cell(s.catalog_id);cell(s.provenance);}
        for(const auto& r:p.references){detail::task_checkpoint(budget.control);
            cell(r.id);cell(r.contribution_id);cell(r.target_id);cell(r.provenance);}
        for(const auto& c:p.contributions){detail::task_checkpoint(budget.control);cell(c.id);cell(c.module_id);cell(c.section_id);cell(c.provenance);}
        for(const auto& s:p.sections){detail::task_checkpoint(budget.control);cell(s.id);cell(s.name);}
        for(const auto& m:p.modules){detail::task_checkpoint(budget.control);cell(m.id);cell(m.name);cell(m.object_path);}
        for(const auto& doc:p.extra_tables)for(const auto& row:doc.rows){detail::task_checkpoint(budget.control);for(const auto& value:row)cell(value);}
        cell(p.image.id);cell(p.image.sha256);
        std::size_t count=p.symbols.size()+p.contributions.size()+p.sections.size()+p.references.size()
            +p.modules.size()+p.types.size()+p.fold_groups.size()+p.fold_members.size()+p.fold_choices.size()
            +p.fold_emissions.size()+p.comparison_units.size();
        for(const auto& doc:p.extra_tables){detail::task_checkpoint(budget.control);count+=doc.rows.size();}
        budget.admit_model(count); // The pointer arrays below are charged as memory; a project's size alone is no reason to refuse.
        // Admission still covers every native/auxiliary record. Storage now owns
        // four exact pointer arrays, not one tree node per native identity.
        symbols.build(p.symbols,budget,"duplicate mapping symbol identity");
        contributions.build(p.contributions,budget,"duplicate mapping allocation ID");
        sections.build(p.sections,budget,"duplicate mapping section ID");
        refs.build(p.references,budget,"duplicate mapping relocation ID");
        detail::switch_proof_phase(budget,"native.index.source.allocate.begin");
        budget.memory(p.references.size()*sizeof(const ProjectReference*)*2+64);
        ordered.reserve(p.references.size());need(ordered.capacity()<=p.references.size()*2,"The mapping source order exceeded the reserved capacity");
        for(const auto& r:p.references){detail::task_checkpoint(budget.control);ordered.push_back(&r);}
        std::size_t comparisons=0;
        sort_native(ordered.data(),ordered.size(),[&](auto a,auto b){
            detail::task_checkpoint(budget.control);
            if((++comparisons&1023)==1)detail::task_progress(budget.control,"native index source comparison",comparisons);
            return std::tie(a->source.value,a->id)<std::tie(b->source.value,b->id);
        },budget);
        detail::switch_proof_phase(budget,"native.index.complete");
        detail::task_checkpoint(budget.control);
    }
    template<class T> const T& get(const NativeLookup<T>& map,std::string_view id) const {
        auto f=map.find(id);need(f!=map.end(),"missing mapping dependency");return **f;
    }
    const ProjectSymbol& symbol(std::string_view id)const{return get(symbols,id);}
    const ProjectReference& reference(std::string_view id)const{return get(refs,id);}
    std::optional<Rva> anchor(const ProjectReference& r) const {
        if(r.target_id.starts_with("anchor:")) {
            const auto found=contributions.find(std::string_view(r.target_id).substr(7));
            if(found!=contributions.end())return (*found)->rva;
        } else {
            const auto found=symbols.find(r.target_id);
            if(found!=symbols.end())return (*found)->rva;
        }
        return {};
    }
    std::optional<TargetValue> value_anchor(const ProjectReference& r) const {
        if(!r.target_id.starts_with("anchor:")) {
            const auto found=symbols.find(r.target_id);
            if(found!=symbols.end() && (*found)->absolute_value) {
                const auto& s=**found;
                const auto feature=p.required_features.find("absolute-references");
                need(p.schema_version==3 && feature!=p.required_features.end() && feature->second==1,
                     "absolute code target requires its schema/feature");
                need(!s.rva && s.contribution_id.empty() && !s.size && s.binding==SymbolBinding::External
                    && s.kind==SymbolKind::Data,"absolute code target has image storage or invalid binding");
                return TargetValue{*s.absolute_value,true};
            }
        }
        if(const auto at=anchor(r))return TargetValue{*at};
        return {};
    }
    std::int64_t destination(const ProjectReference& r)const {
        std::optional<Rva> anchor;
        if(r.target_id.starts_with("anchor:"))anchor=get(contributions,std::string_view(r.target_id).substr(7)).rva;
        else anchor=symbol(r.target_id).rva;
        need(anchor.has_value(),"undefined reference target");
        need(r.addend>=-std::int64_t(anchor->value) && r.addend<=std::int64_t(UINT32_MAX)-anchor->value,"reference target overflow");
        return std::int64_t(anchor->value)+r.addend;
    }
};
// Classify numeric membership without throwing for a missing/addressless target
// or overflowing even a malformed wide internal addend. Ordered proof checks
// remain responsible for every relevant invalid reference.
std::optional<std::uint32_t> candidate_destination(const auto& index,const ProjectReference& ref) {
    const auto anchor=index.anchor(ref);
    if(!anchor || ref.addend< -std::int64_t(anchor->value) || ref.addend>std::int64_t(UINT32_MAX)-anchor->value)return {};
    return static_cast<std::uint32_t>(std::int64_t(anchor->value)+ref.addend);
}
template<class Model> BasicReferenceCandidates<Model>::BasicReferenceCandidates(const BasicIndex<Model>& index,detail::SwitchProofBudget& budget):index_(index) {
    detail::switch_proof_phase(budget,"reference.candidates.build.begin");
    // All capacities/object/allocator/workspace bytes were reserved by admission.
    buckets_.reset(new Bucket[65536]);links_.reset(new Link[index.p.references.size()]);
    symbol_heads_.reset(new Ordinal[index.p.symbols.size()]);seen_.reset(new Ordinal[index.p.references.size()]);
    selected_.reset(new Ordinal[index.p.references.size()]);
    if constexpr(!std::is_same_v<Model,Project>) {
        reference_ordinals_.reset(new Ordinal[index.p.references.size()]);
        for(std::size_t i=0;i<index.p.references.size();++i)
            reference_ordinals_[static_cast<std::size_t>(index.refs.find(index.p.references[i].id)-index.refs.begin())]=static_cast<Ordinal>(i);
    }
    for(std::size_t b=0;b<65536;++b){budget.step();buckets_[b]={none,none};
        if((b&1023)==0)detail::task_progress(budget.control,"reference candidate bucket initialization",b+1);}
    for(std::size_t s=0;s<index.p.symbols.size();++s){budget.step();symbol_heads_[s]=none;}
    for(std::size_t i=0;i<index.p.references.size();++i) {
        budget.step();links_[i]={none,none,none};seen_[i]=0;
        if((i&1023)==0)detail::task_progress(budget.control,"reference candidate construction",i+1);
        const auto ordinal=static_cast<Ordinal>(i);const auto& ref=index.p.references[i];
        if(ref.observed_target){budget.step();auto& head=buckets_[ref.observed_target->value>>16].observed;
            links_[i].observed=head;head=ordinal;}
        if(const auto at=candidate_destination(index,ref)){budget.step();auto& head=buckets_[*at>>16].intended;
            links_[i].intended=head;head=ordinal;}
        // Raw target identity is independent of the anchor: arithmetic spelling.
        const auto symbol=index.symbols.find(ref.target_id);
        if(symbol!=index.symbols.end()) {
            budget.step();const auto s=static_cast<std::size_t>(symbol-index.symbols.begin());
            need(s<index.p.symbols.size(),"candidate symbol ordinal outside current model");
            links_[i].symbol=symbol_heads_[s];symbol_heads_[s]=ordinal;
        }
    }
    detail::switch_proof_phase(budget,"reference.candidates.build.complete");
}
template<class Model> void BasicReferenceCandidates<Model>::prepare_proof(detail::SwitchProofBudget& budget) {
    detail::ScopedSwitchProofStartup startup(budget);
    const auto references=index_.p.references.size(),symbols=index_.p.symbols.size();
    ranks_.reset(new Ordinal[references]);kept_.reset(new Ordinal[references]);moved_.reset(new Ordinal[references]);
    target_counts_.reset(new Ordinal[symbols]);radix_counts_.reset(new Ordinal[radix_size]);
    Ordinal rank=0;
    for(const auto* ref:index_.refs){budget.step();ranks_[reference_ordinal(ref)]=rank++;}
    for(std::size_t s=0;s<symbols;++s) {
        budget.step();Ordinal count=0;
        for(auto at=symbol_heads_[s];at!=none;at=links_[at].symbol){budget.step();++count;}
        target_counts_[s]=count;
    }
    root_owner_.reserve(4096);
}
template<class Model> std::optional<std::span<const typename BasicReferenceCandidates<Model>::Ordinal>> BasicReferenceCandidates<Model>::root_selection(
    std::uint64_t start,std::uint64_t end,const std::set<StableId>& identities,std::string_view owner,detail::SwitchProofBudget& budget) {
    if(!ranks_)return std::nullopt;
    const bool encoded=bool(encoded_heads_);
    if(root_known_ && root_start_==start && root_end_==end && root_encoded_==encoded && root_owner_==owner) {
        if(root_scans_)return std::nullopt;
        return std::span<const Ordinal>{selected_.get(),count_};
    }
    need(start<end && end<=std::uint64_t(UINT32_MAX)+1,"candidate query outside original RVA domain");
    const auto references=index_.p.references.size();
    std::size_t targeting=0;
    const auto heading=[&](std::string_view id)->const Ordinal* {
        budget.step();const auto symbol=index_.symbols.find(id);if(symbol==index_.symbols.end())return nullptr;
        const auto s=static_cast<std::size_t>(symbol-index_.symbols.begin());
        targeting+=target_counts_[s];return &symbol_heads_[s];
    };
    for(const auto& id:identities)(void)heading(id);
    (void)heading(owner);
    root_known_=true;root_start_=start;root_end_=end;root_encoded_=encoded;root_owner_.assign(owner);
    const auto dearer=[&](std::size_t cost){return radix_passes*radix_size*2+cost>3*references;};
    root_scans_=dearer(13*targeting);
    if(root_scans_)return std::nullopt;
    if(epoch_==none) {
        for(std::size_t i=0;i<references;++i){budget.step();seen_[i]=0;}
        epoch_=0;
    }
    ++epoch_;count_=0;
    const auto owner_steps=budget.owner_steps;
    std::size_t visited=0;
    const auto over=[&]{return dearer(visited+12*count_);};
    // One step per record visited, and one more for each record selected.
    const auto add=[&](Ordinal ordinal) {
        need(ordinal<references,"candidate ordinal outside current model");
        if(seen_[ordinal]==epoch_)return;
        seen_[ordinal]=epoch_;budget.step();selected_[count_++]=ordinal;
    };
    auto first=std::lower_bound(index_.ordered.begin(),index_.ordered.end(),start>3?start-3:0,
        [&](auto ref,std::uint64_t at){budget.step();return ref->source.value<at;});
    for(;first!=index_.ordered.end() && !over();++first){budget.step();++visited;if((*first)->source.value>=end)break;add(reference_ordinal(*first));}
    for(auto b=start>>16;b<=((end-1)>>16) && !over();++b) {
        budget.step();
        for(auto at=buckets_[b].observed;at!=none && !over();at=links_[at].observed) {
            budget.step();++visited;const auto& observed=index_.p.references[at].observed_target;
            if(observed && observed->value>=start && observed->value<end)add(at);
        }
        for(auto at=buckets_[b].intended;at!=none && !over();at=links_[at].intended) {
            budget.step();++visited;const auto value=candidate_destination(index_,index_.p.references[at]);
            if(value && *value>=start && *value<end)add(at);
        }
        if(encoded)for(auto at=encoded_heads_[b];at!=none && !over();at=encoded_links_[at]) {
            budget.step();++visited;
            if(encoded_values_[at]>=start && encoded_values_[at]<end)add(at);
        }
    }
    const auto chain=[&](std::string_view id) {
        if(const auto* head=heading(id))for(auto at=*head;at!=none && !over();at=links_[at].symbol){budget.step();++visited;add(at);}
    };
    for(const auto& id:identities)chain(id);
    chain(owner);
    if(over()) {
        budget.owner_steps=owner_steps;
        root_scans_=true;return std::nullopt;
    }
    return std::span<const Ordinal>{selected_.get(),count_};
}
template<class Model> void BasicReferenceCandidates<Model>::order_by_id(std::span<Ordinal> rows,detail::SwitchProofBudget& budget) {
    const auto rows_size=rows.size();
    // A few records sort sooner than two full passes over the counters.
    if(rows_size*std::bit_width(rows_size)<2*rows_size+radix_passes*radix_size) {
        std::ranges::sort(rows,[&](Ordinal a,Ordinal b){budget.step();return ranks_[a]<ranks_[b];});
        return;
    }
    Ordinal* from=rows.data();Ordinal* to=moved_.get();
    for(std::size_t pass=0;pass<radix_passes;++pass) {
        const auto digit=[&](Ordinal row){return (ranks_[row]>>(pass*radix_bits))&(radix_size-1);};
        budget.step(radix_size);std::fill_n(radix_counts_.get(),radix_size,Ordinal{0});
        for(std::size_t i=0;i<rows_size;++i){budget.step();++radix_counts_[digit(from[i])];}
        budget.step(radix_size);
        Ordinal position=0;
        for(std::size_t at=0;at<radix_size;++at){const auto next=position+radix_counts_[at];radix_counts_[at]=position;position=next;}
        for(std::size_t i=0;i<rows_size;++i){budget.step();to[radix_counts_[digit(from[i])]++]=from[i];}
        std::swap(from,to);
    }
    // An even number of passes leaves the result back in `rows`.
    need(from==rows.data(),"digest order did not finish in its own storage");
}
template<class Model> void BasicReferenceCandidates<Model>::prepare_image(const PeImage& image,const PostLinkPatchSet* compiler,detail::SwitchProofBudget& budget) {
    if(encoded_heads_)return;
    detail::ScopedSwitchProofStartup startup(budget);
    const auto count=index_.p.references.size();
    detail::switch_proof_phase(budget,"reference.candidates.image.begin");
    budget.memory(65536*sizeof(Ordinal)+2*count*sizeof(Ordinal)+64);
    auto heads=std::make_unique<Ordinal[]>(65536);
    encoded_links_.reset(new Ordinal[count]);encoded_values_.reset(new Ordinal[count]);
    for(std::size_t b=0;b<65536;++b){budget.step();heads[b]=none;}
    for(std::size_t i=0;i<count;++i) {
        budget.step();const auto& ref=index_.p.references[i];
        if((i&1023)==0)detail::task_progress(budget.control,"reference candidate image read",i+1);
        encoded_links_[i]=none;
        (void)index_.value_anchor(ref);
        if(!image.file_offset(ref.source,4))continue;
        detail::ScopedSwitchProofStaging transient(budget);
        const auto bytes=detail::read_storage_proof_bytes(image,compiler,ref.source,4,budget);
        std::uint32_t encoded=0;
        for(unsigned at=0;at<4;++at)encoded|=std::to_integer<std::uint32_t>(bytes[at])<<(8*at);
        const auto actual=encoded_destination(ref,encoded,image);
        if(actual<0 || actual>UINT32_MAX)continue;
        encoded_values_[i]=static_cast<Ordinal>(actual);
        auto& head=heads[static_cast<std::uint64_t>(actual)>>16];
        encoded_links_[i]=head;head=static_cast<Ordinal>(i);
    }
    encoded_heads_=std::move(heads);
    detail::switch_proof_phase(budget,"reference.candidates.image.complete");
}
template<class Model> std::span<const typename BasicReferenceCandidates<Model>::Ordinal> BasicReferenceCandidates<Model>::query(std::uint64_t start,std::uint64_t end,
    const std::set<StableId>& identities,std::string_view owner,bool dependency,detail::SwitchProofBudget& budget) {
    need(start<end && end<=std::uint64_t(UINT32_MAX)+1,"candidate query outside original RVA domain");
    detail::switch_proof_phase(budget,"reference.candidates.query.begin");
    root_known_=false;
    if(epoch_==none) {
        for(std::size_t i=0;i<index_.p.references.size();++i){budget.step();seen_[i]=0;}
        epoch_=0;
    }
    ++epoch_;count_=0;
    const auto add=[&](Ordinal ordinal) {
        budget.step();need(ordinal<index_.p.references.size(),"candidate ordinal outside current model");
        if(seen_[ordinal]==epoch_)return;
        seen_[ordinal]=epoch_;budget.step();selected_[count_++]=ordinal;
    };
    // Source fields are four bytes in every state and kind. Include straddles.
    auto first=std::lower_bound(index_.ordered.begin(),index_.ordered.end(),start>3?start-3:0,
        [&](auto ref,std::uint64_t at){budget.step();return ref->source.value<at;});
    for(;first!=index_.ordered.end();++first){budget.step();if((*first)->source.value>=end)break;
        add(reference_ordinal(*first));}
    const auto numeric=[&](bool observed,std::uint64_t low) {
        if(low>=end)return;
        for(auto b=low>>16;b<=((end-1)>>16);++b) {
            budget.step();auto at=observed?buckets_[b].observed:buckets_[b].intended;
            std::size_t visited=0;
            while(at!=none) {
                budget.step();need(at<index_.p.references.size(),"candidate link outside current model");
                if((visited++&1023)==0)detail::task_progress(budget.control,"reference candidate numeric query",visited);
                const auto& ref=index_.p.references[at];
                const std::optional<std::uint32_t> value=observed
                    ?(ref.observed_target?std::optional<std::uint32_t>{ref.observed_target->value}:std::nullopt)
                    :candidate_destination(index_,ref);
                if(value && *value>=low && *value<end)add(at);
                at=observed?links_[at].observed:links_[at].intended;
            }
        }
    };
    numeric(true,start);numeric(false,dependency?start:start+1);
    const auto target=[&](std::string_view id) {
        budget.step();const auto symbol=index_.symbols.find(id);if(symbol==index_.symbols.end())return;
        const auto s=static_cast<std::size_t>(symbol-index_.symbols.begin());
        need(s<index_.p.symbols.size(),"candidate symbol ordinal outside current model");
        auto at=symbol_heads_[s];
        while(at!=none){budget.step();need(at<index_.p.references.size(),"candidate target link outside current model");
            add(at);at=links_[at].symbol;}
    };
    for(const auto& id:identities)target(id);
    if(dependency)target(owner);
    detail::switch_proof_phase(budget,"reference.candidates.sort.begin");
    const auto less=[&](Ordinal a,Ordinal b) {
        budget.step();return dependency?std::string_view(index_.p.references[a].id)<std::string_view(index_.p.references[b].id):a<b;
    };
    const auto sift=[&](std::size_t root,std::size_t end) {
        budget.step();auto value=selected_[root];
        while(root<end/2){budget.step();auto child=root*2+1;
            if(child+1<end && less(selected_[child],selected_[child+1]))++child;
            if(!less(value,selected_[child]))break;budget.step();selected_[root]=selected_[child];root=child;
        }
        budget.step();selected_[root]=value;
    };
    for(auto root=count_/2;root;--root){budget.step();sift(root-1,count_);}
    for(auto remaining=count_;remaining>1;--remaining){budget.step();std::swap(selected_[0],selected_[remaining-1]);sift(0,remaining-1);}
    detail::switch_proof_phase(budget,"reference.candidates.query.complete");
    return {selected_.get(),count_};
}
std::unique_ptr<Index> make_index(const Project& p,detail::SwitchProofBudget& budget,const PeImage* image) {
    detail::switch_proof_phase(budget,"native.index.object.allocate.begin");budget.memory(sizeof(Index)+64);
    return std::make_unique<Index>(p,budget,image);
}
struct Parsed {
    Json json;
    FunctionSwitchStorage storage;
    std::vector<detail::SwitchLookup> lookups;
    std::set<StableId> fields, identities;
    // Rejected references the review decided are not pointers; the image
    // has no relocation table that could prove it.
    std::set<StableId> assumed_rejected;
};
void field(const auto& idx,const ProjectReference& r,const FunctionSwitchStorage& s,bool allow_absolute=false) {
    need(r.contribution_id==s.contribution_id && r.kind==RelocationKind::Dir32 && r.state==ReferenceState::Accepted,
        "required field is not accepted owner DIR32");
    if(allow_absolute)if(const auto anchor=idx.value_anchor(r);anchor && anchor->absolute) {
        need(!r.observed_target && r.addend>=INT32_MIN && r.addend<=INT32_MAX,"Invalid saved absolute code relocation or address type");
        const auto value=std::int64_t(anchor->value)+r.addend;
        need(value>=0 && value<=UINT32_MAX,"absolute code destination overflow");
        need(!idx.compiler_basis.empty() || !r.observed_absolute_value || value==*r.observed_absolute_value,
             "observed/intended absolute code arithmetic differs");
        return;
    }
    const auto intended=idx.destination(r);
    need(!idx.compiler_basis.empty() || !r.observed_target || r.observed_target->value==intended,"observed/intended field arithmetic differs");
}
Parsed relation(const auto& idx,std::string_view owner,std::string_view evidence,std::string_view text,detail::SwitchProofBudget& budget) {
    budget.memory(text.size()*64+16384);
    Parsed out;out.json=parse(text,budget.control);const auto& j=out.json;
    const bool comparison=j.contains("contract");
    if(comparison) {
        keys(j,{"contract","version","image_sha256","owner_rva","owner_size","executable_size","storage_end","code","tables","aliases",
            "uncertainties","dependency_digest"},"assumed_rejected");
        need(j["contract"]==std::string(comparison_kind),"unknown comparison ownership contract");
        keys(j["uncertainties"],{"index_domains","indirect_calls"});
        need(j["uncertainties"]["index_domains"]=="unproved","comparison storage cannot certify runtime index domains");
        need(j["uncertainties"]["indirect_calls"].is_array() && j["uncertainties"]["indirect_calls"].size()<=comparison_calls_limit,"Invalid indirect call sites");
    } else keys(j,{"version","image_sha256","owner_rva","owner_size","executable_size","storage_end","code","tables","aliases","dependency_digest"},"assumed_rejected");
    if(j.contains("assumed_rejected"))for(auto& id:ids(j["assumed_rejected"],64)){
        need(idx.reference(id).state==ReferenceState::Rejected,"assumed reference is not rejected");out.assumed_rejected.insert(std::move(id));}
    need(j["version"].is_number_integer() && j["version"]==(comparison?1:2) && j["image_sha256"]==idx.p.image.sha256,"The verification version or image identity differs");
    need(j["dependency_digest"].is_string(),"dependency digest must be a string");
    const auto& f=idx.symbol(owner);const auto& c=idx.get(idx.contributions,f.contribution_id);
    // Comparison storage changes no export, so a static function can own it too.
    need(f.kind==SymbolKind::Function && (comparison || f.binding==SymbolBinding::External) && f.rva && f.size && *f.size,
        comparison?"owner needs reviewed function size":"owner needs reviewed external function size");
    need(!f.lead,"The owner has a symbol lead: its jump tables are in front of it, and function storage cannot describe them");
    need(c.kind==SectionKind::Code && idx.get(idx.sections,c.section_id).name==".text","The owner must still have code storage in .text");
    const auto start=number(j["owner_rva"]),end=number(j["storage_end"]),size=number(j["owner_size"]);
    need(start==f.rva->value && size==*f.size,"stale project owner geometry");
    need(end>start && end<=UINT32_MAX && end-start<=65536 && size<=end-start && start>=c.rva.value
        && end<=std::uint64_t(c.rva.value)+c.size,"Invalid owner range");
    out.storage={std::string(evidence),f.id,c.id,*f.rva,number(j["executable_size"]),end,{}};
    auto& s=out.storage;s.version=comparison?1:2;s.comparison_only=comparison;s.owner_size=size;s.dependency_digest=j["dependency_digest"].get<std::string>();
    need(j["code"].is_array() && !j["code"].empty(),"invalid executable span count");
    if(j["code"].size()>16)throw detail::SwitchProofLimit("switch storage executable span limit exhausted");
    std::uint64_t weight=0;
    auto range=[&](FunctionStorageRangeKind k,std::uint64_t at,std::uint64_t bytes,const StableId& id,std::vector<StableId> refs={}) {
        budget.step();need(bytes && at>=start && at<end && bytes<=end-at,"typed range outside owner envelope");
        if(s.ranges.size()>=32)throw detail::SwitchProofLimit("switch storage typed range limit exhausted");budget.memory(sizeof(FunctionStorageRange)+refs.size()*128,true);
        s.ranges.push_back({k,Rva{static_cast<std::uint32_t>(at)},bytes,id,std::move(refs)});
    };
    for(const auto& code:j["code"]){keys(code,{"rva","size"});auto bytes=number(code["size"]);range(FunctionStorageRangeKind::Executable,number(code["rva"]),bytes,f.id);weight+=bytes;}
    need(weight==s.executable_size && weight>0,"executable span byte sum differs");
    if(comparison) {
        need(size==weight,"comparison owner extent must be code-only");
        std::set<std::uint32_t> calls;
        for(const auto& item:j["uncertainties"]["indirect_calls"]) {
            auto at=number(item);need(at>=start && at<end && calls.insert(static_cast<std::uint32_t>(at)).second
                && std::ranges::any_of(s.ranges,[&](const auto& span){return contains(span,at);}),"invalid or duplicate unproved call site");
            s.unresolved_calls.push_back(Rva{static_cast<std::uint32_t>(at)});
        }
        std::ranges::sort(s.unresolved_calls,{},&Rva::value);
    }
    need(j["tables"].is_array() && !j["tables"].empty(),"Invalid table count");
    if(j["tables"].size()>8)throw detail::SwitchProofLimit("switch storage table limit exhausted");
    std::size_t selector_total=0;
    auto storage_symbol=[&](const StableId& id) {
        const auto& t=idx.symbol(id);
        need(t.kind==SymbolKind::Data && t.binding==SymbolBinding::Local && t.contribution_id==c.id
            && t.rva && t.size && *t.size && t.rva->value>=start && t.rva->value<end && *t.size<=end-t.rva->value,
            "foreign or incomplete storage ID");out.identities.insert(id);
    };
    const auto aliases=ids(j["aliases"],16,true);
    std::set<StableId> alias_ids(aliases.begin(),aliases.end());
    // Comparison anchors may use any proved table/selector identity, independent
    // of descriptor order. Strict v2 retains its original incremental rule.
    if(comparison)for(const auto& table:j["tables"]) {
        budget.step();keys(table,{"symbol","rva","size","dispatches","selectors"});storage_symbol(string(table["symbol"]));
        need(table["selectors"].is_array() && table["selectors"].size()<=8,"Invalid selector list");
        for(const auto& selector:table["selectors"]) {
            keys(selector,{"symbol","rva","size","lookups"});storage_symbol(string(selector["symbol"]));
        }
    }
    for(const auto& table:j["tables"]) {
        budget.step();keys(table,{"symbol","rva","size","dispatches","selectors"});auto id=string(table["symbol"]);storage_symbol(id);
        const auto at=number(table["rva"]),bytes=number(table["size"]);
        need(bytes && bytes%4==0,"invalid physical pointer range");
        if(bytes>1024)throw detail::SwitchProofLimit("switch storage pointer slot limit exhausted");
        auto dispatches=ids(table["dispatches"],8);std::vector<StableId> entries;
        // Include every canonical field, even rejected or crossing fields. No catalog list supplies slots.
        auto begin=std::lower_bound(idx.ordered.begin(),idx.ordered.end(),at>3?at-3:0,
            [](auto r,std::uint64_t address){return r->source.value<address;});
        for(auto it=begin;it!=idx.ordered.end() && (*it)->source.value<at+bytes;++it) {
            budget.step();const auto& r=**it;need(r.source.value>=at && (r.source.value-at)%4==0 && r.source.value+std::uint64_t(4)<=at+bytes,
                "extra or crossing pointer field");field(idx,r,s);
            need(r.source.value==at+entries.size()*4,"missing or duplicate physical pointer slot");
            budget.memory(r.id.size()*4+sizeof(StableId)*4);
            need(out.fields.insert(r.id).second,"duplicate physical pointer field");entries.push_back(r.id);
        }
        need(entries.size()==bytes/4,"missing physical pointer slot");
        for(const auto& ref:dispatches){const auto& r=idx.reference(ref);field(idx,r,s);
            if(comparison)need(std::ranges::any_of(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Executable
                && contains(span,r.source.value,4);}),"dispatch operand outside executable spans");
            need(out.fields.insert(ref).second,"repeated operand field");
            const auto base=idx.destination(r);
            if(comparison) {
                need(base>=static_cast<std::int64_t>(start) && base<=static_cast<std::int64_t>(end)
                    && base>=static_cast<std::int64_t>(at)-4 && base<=static_cast<std::int64_t>(at+bytes)
                    && (base-static_cast<std::int64_t>(at))%4==0,"The dispatch literal base is outside the owner's aligned range");
            } else need(base==static_cast<std::int64_t>(at),"dispatch displacement does not anchor physical pointer range");
            need(out.identities.contains(r.target_id) || r.target_id==id || alias_ids.contains(r.target_id)
                || (comparison && r.target_id==f.id),"The dispatch uses a mapping storage alias that needs review");}
        range(FunctionStorageRangeKind::Pointer,at,bytes,id,entries);
        s.tables.push_back({id,Rva{static_cast<std::uint32_t>(at)},bytes,std::move(dispatches),std::move(entries)});
        need(table["selectors"].is_array(),"invalid selector range count");
        if(table["selectors"].size()>8)throw detail::SwitchProofLimit("switch storage selector range limit exhausted");
        std::size_t lookup_count=0;
        for(const auto& selector:table["selectors"]) {
            keys(selector,{"symbol","rva","size","lookups"});auto sid=string(selector["symbol"]);storage_symbol(sid);
            const auto sat=number(selector["rva"]),length=number(selector["size"]);need(length,"invalid selector byte count");
            if(length>1024)throw detail::SwitchProofLimit("switch storage selector byte limit exhausted");
            selector_total+=static_cast<std::size_t>(length);if(selector_total>8192)throw detail::SwitchProofLimit("switch storage owner selector limit exhausted");
            auto refs=ids(selector["lookups"],8);lookup_count+=refs.size();if(lookup_count>8)throw detail::SwitchProofLimit("switch storage table lookup ID limit exhausted");
            for(const auto& ref:refs){const auto& r=idx.reference(ref);field(idx,r,s);need(out.fields.insert(ref).second,"repeated operand field");
                if(comparison)need(std::ranges::any_of(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Executable
                    && contains(span,r.source.value,4);}),"selector operand outside executable spans");
                need(r.target_id==sid || r.target_id==id || alias_ids.contains(r.target_id),"The lookup uses a mapping storage ID that needs review");
                need(idx.destination(r)==static_cast<std::int64_t>(sat),"lookup displacement does not anchor physical selector range");
                out.lookups.push_back({ref,r.source,Rva{static_cast<std::uint32_t>(sat)},{}});}
            range(FunctionStorageRangeKind::Selector,sat,length,sid,refs);
        }
    }
    for(const auto& id:aliases){need(!out.identities.contains(id),"alias repeats table identity");storage_symbol(id);}
    s.internal_symbol_ids.assign(out.identities.begin(),out.identities.end());
    std::ranges::sort(s.ranges,{},[](const auto& r){return r.start.value;});
    std::vector<FunctionStorageRange> complete;std::uint64_t cursor=start;
    for(auto& r:s.ranges){need(r.start.value>=cursor,"typed ranges overlap");
        if(r.start.value>cursor){need(r.start.value-cursor<=15,"unknown gap exceeds exact padding limit");complete.push_back({FunctionStorageRangeKind::Padding,Rva{static_cast<std::uint32_t>(cursor)},r.start.value-cursor,{},{}});}
        cursor=std::uint64_t(r.start.value)+r.size;complete.push_back(std::move(r));}
    if(cursor<end){need(end-cursor<=15,"unknown terminal gap");complete.push_back({FunctionStorageRangeKind::Padding,Rva{static_cast<std::uint32_t>(cursor)},end-cursor,{},{}});}
    if(complete.size()>32)throw detail::SwitchProofLimit("switch storage typed range limit exhausted");s.ranges=std::move(complete);
    for(const auto& id:out.identities){const auto& t=idx.symbol(id);std::uint64_t cursor2=t.rva->value,end2=cursor2+*t.size;
        for(const auto& r:s.ranges)if((r.kind==FunctionStorageRangeKind::Pointer || r.kind==FunctionStorageRangeKind::Selector)
            && r.start.value<=cursor2 && std::uint64_t(r.start.value)+r.size>cursor2)cursor2=std::min(end2,std::uint64_t(r.start.value)+r.size);
        need(cursor2==end2,"The storage does not cover the full compound or alias range in the mapping");}
    const auto check_symbol=[&](const ProjectSymbol& symbol){if(!symbol.rva || symbol.id==f.id || out.identities.contains(symbol.id))return;
        if(!overlaps(symbol.extent_start().value,symbol.size ? symbol.extent_size() : 1,start,end))return;
        need(symbol.kind==SymbolKind::Data && symbol.contribution_id==c.id && symbol.binding==SymbolBinding::Local
            && (!symbol.size || *symbol.size==0) && std::ranges::any_of(s.ranges,[&](const auto& r){return r.kind==FunctionStorageRangeKind::Executable && contains(r,symbol.rva->value);}),
            "foreign data/function/EH symbol overlaps owner envelope");};
    const auto check_contribution=[&](const Contribution& other){need(other.id==c.id || !overlaps(other.rva.value,other.size,start,end),"foreign contribution overlaps owner envelope");};
    const auto check_fold=[&](const FoldGroup& g){need(!overlaps(g.start.value,g.size,start,end),"fold overlaps owner storage");};
    if(idx.addresses) {
        idx.addresses->symbols.overlapping(start,end,budget,check_symbol);
        idx.addresses->contributions.overlapping(start,end,budget,check_contribution);
        idx.addresses->folds.overlapping(start,end,budget,check_fold);
    } else {
        for(const auto& symbol:idx.p.symbols){budget.step();check_symbol(symbol);}
        for(const auto& other:idx.p.contributions){budget.step();check_contribution(other);}
        for(const auto& g:idx.p.fold_groups){budget.step();check_fold(g);}
    }
    for(const auto& t:s.tables)for(const auto& id:t.entry_ids){auto destination=idx.destination(idx.reference(id));
        need(std::ranges::any_of(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Executable && contains(span,static_cast<std::uint64_t>(destination));}),"pointer destination outside executable spans");}
    std::set<StableId> assumed_used;
    const auto check_reference=[&](const ProjectReference& r){budget.step();
        if(overlaps(r.source.value,4,start,end)){
            const auto rr=std::ranges::find_if(s.ranges,[&](const auto& span){return contains(span,r.source.value,4);});
            need(rr!=s.ranges.end(),"reference crosses typed range boundary");
            if(rr->kind!=FunctionStorageRangeKind::Executable)need(out.fields.contains(r.id) && rr->kind==FunctionStorageRangeKind::Pointer,"extra field in selector/padding/storage");
        }
        if(out.identities.contains(r.target_id))need(out.fields.contains(r.id),"unreviewed incoming storage reference");
        const bool observed_inside=r.observed_target && r.observed_target->value>=start && r.observed_target->value<end;
        const auto anchor=idx.anchor(r);
        if(!anchor){need(!observed_inside,"unresolved observed incoming owner reference");return;}
        const auto destination=std::int64_t(anchor->value)+r.addend;
        if(destination<0 || destination>UINT32_MAX){
            need(!observed_inside && !overlaps(r.source.value,4,start,end),"invalid relevant reference target");return;
        }
        if(observed_inside && idx.compiler_basis.empty())need(r.observed_target->value==destination,"observed/intended incoming closure differs");
        if(idx.classified.contains(r.id))return;
        if(destination>static_cast<std::int64_t>(start) && destination<static_cast<std::int64_t>(end)) {
            bool own_code=r.contribution_id==c.id && std::ranges::any_of(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Executable && contains(span,r.source.value,4);});
            if(out.fields.contains(r.id) || own_code)return;
            if(out.assumed_rejected.contains(r.id)){assumed_used.insert(r.id);return;}
            fail("alternate incoming entry into owner interior from reference "+r.id);
        }
    };
    if(const auto selected=idx.root_references(start,end,out.identities,f.id,budget))
        for(const auto ordinal:*selected)check_reference(idx.p.references[ordinal]);
    else for(const auto& r:idx.p.references)check_reference(r);
    need(assumed_used==out.assumed_rejected,"assumed rejected reference is not an interior entry candidate");
    std::size_t retained=sizeof(FunctionSwitchStorage)+s.evidence_id.size()+s.function_id.size()+s.contribution_id.size()+s.dependency_digest.size()
        +s.unresolved_calls.size()*sizeof(Rva);
    for(const auto& r:s.ranges){retained+=sizeof(r)+r.symbol_id.size();for(const auto& id:r.reference_ids)retained+=sizeof(StableId)+id.size();}
    for(const auto& t:s.tables){retained+=sizeof(t)+t.symbol_id.size();for(const auto& id:t.entry_ids)retained+=sizeof(StableId)+id.size();for(const auto& id:t.dispatch_ids)retained+=sizeof(StableId)+id.size();}
    for(const auto& id:s.internal_symbol_ids)retained+=sizeof(StableId)+id.size();budget.memory(retained,true);
    return out;
}

enum class SupportingSelection { Scan, Indexed };
struct SupportingRows {
    std::vector<const std::vector<std::string>*> evidence,aliases,sources;
};
SupportingRows supporting_rows(const auto& p,const NativeLookup<ProjectSymbol>& symbols,
    const NativeLookup<ProjectReference>& refs,auto& index,
    const std::set<StableId>& relevant_symbols,const std::set<StableId>& relevant_refs,
    std::set<StableId>& source_ids,detail::SwitchProofBudget& budget,SupportingSelection selection) {
    budget.memory(sizeof(SupportingRows)+sizeof(StableId)+64); // selected vectors and Source-set sentinel
    SupportingRows out;auto& evidence=out.evidence;auto& aliases=out.aliases;auto& sources=out.sources;
    const auto select=[&](auto& rows,const auto& row){
        // Reserve before a real pointer-vector growth and owned source-ID node.
        if(rows.size()==rows.capacity())budget.memory((rows.size()+1)*2*sizeof(const std::vector<std::string>*));
        rows.push_back(&row);
        if(!row[3].empty() && !source_ids.contains(row[3])){
            budget.memory(sizeof(StableId)+64+row[3].size()+1);source_ids.insert(row[3]);
        }
    };
    if(selection==SupportingSelection::Scan) {
        for(const auto& doc:p.extra_tables){
            if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows){budget.step();
                if(row.size()==6 && !row[1].starts_with("function-owned-switch-storage-v") && !row[1].starts_with("function-owned-comparison-storage-v")
                    && (relevant_symbols.contains(row[2]) || (row[1]=="reference-source-classification-v1" && relevant_refs.contains(row[2]))))select(evidence,row);
            }
            else if(doc.path.starts_with("aliases/"))for(const auto& row:doc.rows){budget.step();
                if(row.size()==5 && relevant_symbols.contains(row[1]))select(aliases,row);
            }
        }
    } else {
        index.prepare(budget,symbols,refs);
        for(const auto& id:relevant_symbols){budget.step();const auto symbol=symbols.find(id);
            if(symbol==symbols.end())continue;
            for(auto at=index.symbol_heads[static_cast<std::size_t>(symbol-symbols.begin())];at!=AuxiliaryIndex::none;at=index.auxiliary[at].symbol_next){
                budget.step();const auto& entry=index.auxiliary[at];const auto& row=p.extra_tables[entry.doc].rows[entry.row];
                if(entry.alias)select(aliases,row);else select(evidence,row);
            }
        }
        for(const auto& id:relevant_refs){budget.step();const auto ref=refs.find(id);
            if(ref==refs.end())continue;
            for(auto at=index.reference_heads[static_cast<std::size_t>(ref-refs.begin())];at!=AuxiliaryIndex::none;at=index.auxiliary[at].reference_next){
                budget.step();const auto& entry=index.auxiliary[at];const auto& row=p.extra_tables[entry.doc].rows[entry.row];
                // A native symbol and reference may have the same spelling. The
                // original OR predicate selects that physical row only once.
                if(!relevant_symbols.contains(row[2]))select(evidence,row);
            }
        }
    }
    std::set<StableId> found_sources;
    const auto select_source=[&](const auto& row){
        budget.step();need(!found_sources.contains(row[0]),"duplicate supporting source");
        budget.memory(sizeof(StableId)+64+row[0].size()+1);
        if(sources.size()==sources.capacity())budget.memory((sources.size()+1)*2*sizeof(const std::vector<std::string>*));
        found_sources.insert(row[0]);sources.push_back(&row);
    };
    if(selection==SupportingSelection::Scan) {
        for(const auto& doc:p.extra_tables)if(doc.path=="sources.csv")for(const auto& row:doc.rows){budget.step();
            if(row.size()==4 && source_ids.contains(row[0]))select_source(row);}
    } else {
        for(const auto& id:source_ids){budget.step();
            auto first=std::lower_bound(index.source_rows.begin(),index.source_rows.end(),id,[&](const auto& entry,const auto& value){
                budget.step();return p.extra_tables[entry.doc].rows[entry.row][0]<value;});
            for(;first!=index.source_rows.end();++first){budget.step();const auto& row=p.extra_tables[first->doc].rows[first->row];
                if(row[0]!=id)break;select_source(row);}
        }
    }
    need(found_sources==source_ids,"missing supporting provenance source");
    auto ordered=[&](auto a,auto b){budget.step();return *a<*b;};
    detail::switch_proof_phase(budget,"dependency.supporting.order.begin");
    const auto canonicalize=[&](auto& rows) {
        detail::task_checkpoint(budget.control);
        // Saved metadata is commonly ordered; postings can return its reverse.
        // Charge every comparison/swap while avoiding an unnecessary O(N log N)
        // sort. Arbitrary input keeps the same full-row lexical ordering.
        if(std::ranges::is_sorted(rows,ordered))return;
        if(std::ranges::is_sorted(rows,[&](auto a,auto b){return ordered(b,a);})) {
            for(std::size_t i=0;i<rows.size()/2;++i){budget.step();std::swap(rows[i],rows[rows.size()-1-i]);}
        } else std::ranges::sort(rows,ordered);
    };
    canonicalize(evidence);canonicalize(aliases);canonicalize(sources);
    detail::switch_proof_phase(budget,"dependency.supporting.order.complete");
    return out;
}

// Every component is length framed (including numbers) and records are native-ID ordered.
// Only this owner's relevant facts are retained; proof rows are deliberately excluded.
std::string dependency(const auto& idx,const Parsed& parsed,detail::SwitchProofBudget& budget,SupportingSelection selection,
                       std::string* oracle=nullptr,std::set<StableId,std::less<>>* named_symbols=nullptr) {
    const auto& s=parsed.storage;DependencyHash hash(budget,oracle);
    auto frame=[&](std::string_view value){hash.frame(value);};
    auto n=[&](auto value){frame(std::to_string(value));};
    frame(s.comparison_only?stored_format::comparison_storage_dependencies:stored_format::switch_storage_dependencies);
    if(s.comparison_only) {
        frame("unproved");n(s.unresolved_calls.size());for(auto at:s.unresolved_calls)n(at.value);
    }
    frame(idx.p.image.id);frame(idx.p.image.sha256);
    if(!idx.compiler_basis.empty()) {
        frame("function-storage-compiler-byte-basis-v1");frame(idx.compiler_basis);
    }
    n(idx.p.image.image_base);n(idx.p.image.image_size);
    frame(s.function_id);n(s.start.value);n(s.owner_size);n(s.executable_size);n(s.storage_end);
    if(!parsed.assumed_rejected.empty()){frame("assumed-rejected-v1");n(parsed.assumed_rejected.size());for(const auto& id:parsed.assumed_rejected)frame(id);}
    n(s.tables.size());for(const auto& t:s.tables){frame(t.symbol_id);n(t.start.value);n(t.size);n(t.dispatch_ids.size());for(const auto& id:t.dispatch_ids)frame(id);}
    for(const auto& t:parsed.json["tables"]){n(t["selectors"].size());for(const auto& map:t["selectors"]){frame(string(map["symbol"]));n(number(map["rva"]));n(number(map["size"]));
        n(map["lookups"].size());for(const auto& id:map["lookups"])frame(string(id));}}
    for(const auto& r:s.ranges){n(static_cast<unsigned>(r.kind));n(r.start.value);n(r.size);frame(r.symbol_id);n(r.reference_ids.size());for(const auto& id:r.reference_ids)frame(id);}
    std::set<StableId> incoming_symbols=parsed.identities;incoming_symbols.insert(s.function_id);
    auto relevant_symbols=incoming_symbols;
    std::set<StableId> source_ids;
    const auto provenance_source=[&](std::string_view provenance) {
        const auto colon=provenance.rfind(':');
        if(colon!=provenance.npos)source_ids.emplace(provenance.substr(0,colon));
    };
    std::vector<const ProjectReference*> refs;
    const auto select_reference=[&](const ProjectReference* r){budget.step();bool relevant=overlaps(r->source.value,4,s.start.value,s.storage_end)
        || incoming_symbols.contains(r->target_id);
        if(!relevant && r->observed_target)relevant=r->observed_target->value>=s.start.value && r->observed_target->value<s.storage_end;
        if(!relevant){const auto anchor=idx.anchor(*r);if(anchor){const auto at=std::int64_t(anchor->value)+r->addend;
            relevant=at>=s.start.value && at<static_cast<std::int64_t>(s.storage_end);}}
        if(relevant){refs.push_back(r);if(idx.symbols.contains(r->target_id))relevant_symbols.insert(r->target_id);}
    };
    if(const auto selected=idx.root_references(s.start.value,s.storage_end,parsed.identities,s.function_id,budget)) {
        auto kept=idx.reference_candidates->scratch();
        std::size_t count=0;
        for(const auto ordinal:*selected) {
            const auto before=refs.size();
            select_reference(&idx.p.references[ordinal]);
            if(refs.size()!=before)kept[count++]=ordinal;
        }
        idx.reference_candidates->order_by_id(kept.first(count),budget);
        budget.step(count);
        for(std::size_t i=0;i<count;++i)refs[i]=&idx.p.references[kept[i]];
    } else for(const auto* r:idx.refs)select_reference(r);
    n(refs.size());for(auto r:refs){budget.step();frame("reference");frame(r->id);frame(r->contribution_id);n(r->source.value);n(static_cast<unsigned>(r->kind));frame(r->target_id);
        n(r->addend);n(static_cast<unsigned>(r->state));frame(r->observed_target?std::to_string(r->observed_target->value):"absent");frame(r->provenance);provenance_source(r->provenance);
        if (r->observed_absolute_value) { frame("absolute-observation-v1"); n(*r->observed_absolute_value); }}
    const auto frame_symbol=[&](const ProjectSymbol* t){
        if (named_symbols) named_symbols->insert(t->id);
        frame("symbol");frame(t->id);frame(t->name);frame(t->display_name);frame(t->contribution_id);frame(t->rva?std::to_string(t->rva->value):"absent");
        n(static_cast<unsigned>(t->kind));n(static_cast<unsigned>(t->binding));frame(t->size?std::to_string(*t->size):"absent");frame(t->type_id);frame(t->catalog_id);frame(t->provenance);provenance_source(t->provenance);relevant_symbols.insert(t->id);
        if (t->absolute_value) { frame("absolute-symbol-v1"); n(*t->absolute_value); }
        if (t->lead) { frame("symbol-lead-v1"); n(t->lead); }};
    // Hashed in ID order, the order the native lookups iterate.
    const auto id_ordered=[&](auto& chosen) {
        std::ranges::sort(chosen,[&](auto a,auto b){budget.step();return std::string_view(a->id)<std::string_view(b->id);});
        chosen.erase(std::unique(chosen.begin(),chosen.end()),chosen.end());
    };
    const auto choose=[&](auto& chosen,auto record) {
        if(chosen.size()==chosen.capacity())budget.memory((chosen.size()+1)*2*sizeof(record));
        chosen.push_back(record);
    };
    if(idx.addresses) {
        std::vector<const ProjectSymbol*> chosen;
        for(const auto& id:relevant_symbols){budget.step();const auto found=idx.symbols.find(id);if(found!=idx.symbols.end())choose(chosen,*found);}
        idx.addresses->symbols.overlapping(s.start.value,s.storage_end,budget,[&](const ProjectSymbol& t){
            if(t.rva && overlaps(t.extent_start().value,t.size?t.extent_size():1,s.start.value,s.storage_end))choose(chosen,&t);});
        id_ordered(chosen);
        for(const auto* t:chosen){budget.step();frame_symbol(t);}
    } else for(const auto* t:idx.symbols){budget.step();if(!relevant_symbols.contains(t->id) && (!t->rva || !overlaps(t->extent_start().value,t->size?t->extent_size():1,s.start.value,s.storage_end)))continue;
        frame_symbol(t);}
    const auto frame_contribution=[&](const Contribution* c){
        frame("contribution");frame(c->id);frame(c->module_id);frame(c->section_id);n(c->rva.value);n(c->size);n(static_cast<unsigned>(c->kind));frame(c->alignment?std::to_string(*c->alignment):"absent");n(c->comdat);frame(c->provenance);provenance_source(c->provenance);
        const auto& section=idx.get(idx.sections,c->section_id);frame(section.id);frame(section.name);n(section.start.value);n(section.end);
        for(const auto& module:idx.p.modules)if(module.id==c->module_id){frame(module.id);frame(module.name);frame(module.object_path);}};
    if(idx.addresses) {
        std::vector<const Contribution*> chosen;
        budget.step();
        if(const auto found=idx.contributions.find(s.contribution_id);found!=idx.contributions.end())choose(chosen,*found);
        idx.addresses->contributions.overlapping(s.start.value,s.storage_end,budget,[&](const Contribution& c){
            if(overlaps(c.rva.value,c.size,s.start.value,s.storage_end))choose(chosen,&c);});
        id_ordered(chosen);
        for(const auto* c:chosen){budget.step();frame_contribution(c);}
    } else for(const auto* c:idx.contributions){budget.step();if(c->id!=s.contribution_id && !overlaps(c->rva.value,c->size,s.start.value,s.storage_end))continue;
        frame_contribution(c);}
    // CSV shard paths, parser file/line locations and vector order are transport
    // details: saving/repartitioning must not invalidate unchanged native intent.
    std::set<StableId> relevant_refs;for(const auto* r:refs)relevant_refs.insert(r->id);
    auto supporting=supporting_rows(idx.p,idx.symbols,idx.refs,idx.auxiliary_index,relevant_symbols,relevant_refs,source_ids,budget,selection);
    const auto& evidence=supporting.evidence;const auto& aliases=supporting.aliases;const auto& sources=supporting.sources;
    frame("supporting-evidence");n(evidence.size());for(auto row:evidence){n(row->size());for(const auto& v:*row)frame(v);}
    frame("supporting-aliases");n(aliases.size());for(auto row:aliases){n(row->size());for(const auto& v:*row)frame(v);}
    // Overlapping folds are rejected before hashing; record the required empty closure.
    frame("fold-overlaps");n(0);
    frame("sources");n(sources.size());for(auto row:sources){n(row->size());for(const auto& v:*row)frame(v);}
    detail::task_checkpoint(budget.control);return hash.finish();
}
// `row` is a stored record whose digest no longer matches. An edit far from the owner can
// cause that, so the error has to say which record and owner it is about.
[[noreturn]] void stale_digest(const auto& index,const std::vector<std::string>& row,Rva start) {
    const auto owner=index.symbols.find(row[2]);
    char at[16];std::snprintf(at,sizeof(at),"0x%x",static_cast<unsigned>(start.value));
    throw detail::StaleStorageProof(row[1]+": stale project dependency digest: evidence "+row[0]+", owner "
        +(owner==index.symbols.end()?row[2]:(*owner)->name).substr(0,512)+" at RVA "+at
        +". To renew the proof in the same edit as the change it depends on, use inspect.switch_storage_reproof_preview.");
}
// Scans repeat over the whole model for every root, which ties a pass to the number
// of relations times the size of the model. When shared indexes cost less over
// `roots`, build them once: each proof then visits only the records that can reach
// its envelope and applies the same predicates, so what it refuses is unchanged. A
// pass that would not save work keeps its scans, unless one root's scans are a large
// part of what an owner may spend: then model size alone would refuse that owner.
// Startup works for every owner, so it is charged to the aggregate and to no owner.
// A pass that keeps its result for reuse (`retained`) indexes its supporting rows on
// a small model too, and its references when it has several roots.
template<class Model> SupportingSelection shared_selection(BasicIndex<Model>& index,std::size_t roots,detail::SwitchProofBudget& budget,
    bool retained=false) {
    if(!roots)return SupportingSelection::Scan;
    const auto& p=index.p;
    const std::size_t references=p.references.size(),symbols=p.symbols.size(),contributions=p.contributions.size();
    std::size_t rows=0,sources=0;
    for(const auto& doc:p.extra_tables){rows+=doc.rows.size();if(doc.path=="sources.csv")sources+=doc.rows.size();}
    const std::size_t auxiliary=2*rows+symbols+references+2*sources*std::bit_width(sources);
    const std::size_t addresses=(symbols+contributions+p.fold_groups.size())*(2+std::bit_width(symbols+contributions));
    const std::size_t scans=3*references+3*symbols+2*contributions+p.fold_groups.size()+rows;
    const bool small=scans<=65536 && roots*scans<=2*65536+symbols+5*references+auxiliary+addresses;
    if(small && !retained)return SupportingSelection::Scan;
    detail::ScopedSwitchProofStartup startup(budget);
    if(!small || roots>1)(void)index.prepare_proof_candidates(budget);
    if(!small)(void)index.prepare_addresses(budget);
    const std::size_t auxiliary_bytes=2*(rows*(sizeof(typename BasicAuxiliaryIndex<Model>::AuxRow)+sizeof(typename BasicAuxiliaryIndex<Model>::SourceRow))
        +(symbols+references)*sizeof(std::size_t))+4*sizeof(std::vector<std::size_t>)+2048;
    if(budget.steps>budget.aggregate_step_limit || auxiliary>budget.aggregate_step_limit-budget.steps || auxiliary_bytes>budget.staging_admission()-budget.staging)
        return SupportingSelection::Scan;
    index.auxiliary_index.prepare(budget,index.symbols,index.refs);
    return SupportingSelection::Indexed;
}
void compiler_arithmetic(const auto& idx,const ProjectReference& ref,const PeImage& image,detail::SwitchProofBudget& budget) {
    detail::ScopedSwitchProofStaging transient(budget);
    budget.memory(0);
    const auto remaining=budget.staging_admission()-budget.staging;
    const auto allowance=std::min(remaining,std::size_t{32u*1024*1024});
    if(allowance<4096)throw detail::SwitchProofLimit("switch storage compiler reference admission exhausted");
    budget.memory(allowance);
    PostLinkLimits limits;limits.working_bytes=idx.compiler->retained_bytes()+allowance;limits.read_bytes=4;
    NativeTaskControl quiet;if(budget.control)quiet.stop_token=budget.control->stop_token;
    const auto target=idx.value_anchor(ref);
    const auto audit=audit_post_link_reference(image,*idx.compiler,ref,target,limits,&quiet);
    need(audit.observations_match!=false,"saved original field observation differs");
    need(audit.compiler_value.has_value(),"compiler field intersects unknown preimage");
    need(!audit.invalid_intent && audit.intent_matches==true,"compiler/current field arithmetic differs");
}
void semantic(const auto& idx,Parsed& parsed,const PeImage& image,detail::SwitchProofBudget& budget) {
    auto& s=parsed.storage;
    need(image.sha256()==idx.p.image.sha256 && image.image_base()==idx.p.image.image_base && image.image_size()==idx.p.image.image_size,"original image identity differs");
    need(std::ranges::any_of(image.sections(),[&](const auto& section){return section.name==".text" && (section.characteristics&0x20000020u)==0x20000020u
        && !(section.characteristics&0x80000000u) && s.start.value>=section.rva
        && s.storage_end<=std::uint64_t(section.rva)+section.raw_size;}),"owner envelope lacks original read-only executable backing");
    need(bool(idx.compiler)==!idx.compiler_basis.empty(),"storage compiler basis is missing or unexpected");
    auto arithmetic=[&](const StableId& id){budget.step();const auto& r=idx.reference(id);
        if(idx.compiler){compiler_arithmetic(idx,r,image,budget);return;}
        auto bytes=image.read(r.source,4);std::uint32_t value=0;
        for(unsigned i=0;i<4;++i)value|=std::to_integer<std::uint32_t>(bytes[i])<<(8*i);
        need(std::int64_t(value)-image.image_base()==idx.destination(r),"original/observed/intended field arithmetic differs");};
    for(const auto& r:s.ranges){budget.step();if(r.kind==FunctionStorageRangeKind::Padding){
        detail::ScopedSwitchProofStaging transient(budget);
        const auto bytes=detail::read_storage_proof_bytes(image,idx.compiler.get(),r.start,r.size,budget);
        need(padding(bytes) || (s.comparison_only && detail::comparison_padding(bytes)),"gap is not exact padding within the limit");}}
    std::vector<detail::SwitchDispatch> dispatches;
    for(const auto& t:s.tables){std::vector<Rva> targets;
        for(const auto& id:t.entry_ids){arithmetic(id);targets.push_back(Rva{static_cast<std::uint32_t>(idx.destination(idx.reference(id)))});}
        for(const auto& id:t.dispatch_ids){arithmetic(id);dispatches.push_back({id,idx.reference(id).source,t.start,static_cast<std::size_t>(t.size/4),targets});}
    }
    for(auto& l:parsed.lookups){arithmetic(l.reference_id);const auto r=std::ranges::find_if(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Selector && span.start==l.start;});
        need(r!=s.ranges.end(),"missing selector range");l.bytes=detail::read_storage_proof_bytes(image,idx.compiler.get(),l.start,r->size,budget);
        const auto table=std::ranges::find_if(parsed.json["tables"],[&](const auto& t){return std::ranges::any_of(t["selectors"],[&](const auto& selector){return number(selector["rva"])==l.start.value;});});
        need(table!=parsed.json["tables"].end(),"missing selector table association");const auto slots=number((*table)["size"])/4;
        for(auto byte:l.bytes){budget.step();need(std::to_integer<unsigned>(byte)<slots,"selector byte outside physical pointer domain");}}
    const auto analysis=s.comparison_only?detail::prove_comparison_storage_code(image,s,dispatches,parsed.lookups,budget,idx.compiler.get())
        :detail::prove_switch_storage_code(image,s,dispatches,parsed.lookups,budget,idx.compiler.get());
    if(s.comparison_only)for(const auto& [at,f]:analysis.instructions) {
        budget.step();if(f.instruction.meta.category!=ZYDIS_CATEGORY_CALL || f.instruction.raw.disp.size!=32)continue;
        const ZydisDecodedOperand* memory=nullptr;
        for(unsigned i=0;i<f.instruction.operand_count_visible;++i)
            if(f.operands[i].type==ZYDIS_OPERAND_TYPE_MEMORY)memory=&f.operands[i];
        if(!memory || memory->mem.base!=ZYDIS_REGISTER_NONE)continue;
        need(memory->mem.segment==ZYDIS_REGISTER_DS && !(f.instruction.attributes&ZYDIS_ATTRIB_HAS_SEGMENT),
            "absolute CALL address needs default flat DS");
        const auto source=at+f.instruction.raw.disp.offset;
        auto first=std::lower_bound(idx.ordered.begin(),idx.ordered.end(),source>3?source-3:0,
            [](auto r,std::uint32_t address){return r->source.value<address;});
        need(first!=idx.ordered.end() && (*first)->source.value==source,"missing absolute CALL address field");
        auto next=std::next(first);
        need(next==idx.ordered.end() || (*next)->source.value>=std::uint64_t(source)+4,"duplicate/crossing absolute CALL address field");
        field(idx,**first,s,true);
    }
    std::set<std::uint32_t> direct_fields;
    for(const auto& [at,f]:analysis.instructions){budget.step();for(unsigned i=0;i<2;++i)
        if(f.instruction.raw.imm[i].is_relative && f.instruction.raw.imm[i].size==32)direct_fields.insert(at+f.instruction.raw.imm[i].offset);}
    const auto check_label=[&](const ProjectSymbol& symbol){if(symbol.rva && symbol.id!=s.function_id && !parsed.identities.contains(symbol.id)
        && symbol.rva->value>=s.start.value && symbol.rva->value<s.storage_end)need(analysis.heads.contains(symbol.rva->value),"case label is not a code head");};
    if(idx.addresses)idx.addresses->symbols.overlapping(s.start.value,s.storage_end,budget,check_label);
    else for(const auto& symbol:idx.p.symbols){budget.step();check_label(symbol);}
    const auto instruction_field=[&](const ProjectReference& ref) {
        auto it=analysis.instructions.upper_bound(ref.source.value);
        if(it==analysis.instructions.begin())return false;
        --it;const auto at=it->first;const auto& ins=it->second.instruction;
        if(ref.kind==RelocationKind::Dir32 && ins.raw.disp.size==32 && at+ins.raw.disp.offset==ref.source.value)return true;
        for(const auto& imm:ins.raw.imm)if(imm.size==32 && at+imm.offset==ref.source.value
            && ((ref.kind==RelocationKind::Rel32 && imm.is_relative)
                || (ref.kind==RelocationKind::Dir32 && !imm.is_relative)))return true;
        return false;
    };
    const auto unique_code_field=[&](const ProjectReference& ref) {
        const auto source=ref.source.value;
        auto first=std::lower_bound(idx.ordered.begin(),idx.ordered.end(),source>3?source-3:0,
            [&](auto r,std::uint32_t at){budget.step();return r->source.value<at;});
        need(first!=idx.ordered.end() && *first==&ref,"absolute code field has a crossing or competing reference");
        const auto next=std::next(first);
        need(next==idx.ordered.end() || (*next)->source.value>=std::uint64_t(source)+4,
             "absolute code field has a crossing or competing reference");
    };
    const auto check_reference=[&](const ProjectReference& ref){budget.step();if(parsed.fields.contains(ref.id))return;
        const bool source_code=std::ranges::any_of(s.ranges,[&](const auto& span){return span.kind==FunctionStorageRangeKind::Executable && contains(span,ref.source.value,4);});
        const auto anchor=idx.anchor(ref);
        const auto value_anchor=idx.value_anchor(ref);
        const bool fixed=value_anchor && value_anchor->absolute;
        std::optional<std::int64_t> target;
        if(anchor){const auto value=std::int64_t(anchor->value)+ref.addend;if(value>=0 && value<=UINT32_MAX)target=value;}
        const bool target_inside=target && *target>=s.start.value && *target<static_cast<std::int64_t>(s.storage_end);
        const bool observed_inside=ref.observed_target && ref.observed_target->value>=s.start.value && ref.observed_target->value<s.storage_end;
        if(source_code && ref.state==ReferenceState::Accepted)
            need((target || fixed) && instruction_field(ref),"The original operand and destination are unconfirmed for an accepted code relocation");
        if(image.file_offset(ref.source,4)) {
            detail::ScopedSwitchProofStaging transient(budget);
            const auto bytes=detail::read_storage_proof_bytes(image,idx.compiler.get(),ref.source,4,budget);
            std::uint32_t encoded=0;
            for(unsigned i=0;i<4;++i)encoded|=std::to_integer<std::uint32_t>(bytes[i])<<(8*i);
            const auto actual=encoded_destination(ref,encoded,image);
            const bool actual_inside=actual>=s.start.value && actual<static_cast<std::int64_t>(s.storage_end);
            if(source_code && fixed && ref.state==ReferenceState::Accepted) {
                unique_code_field(ref);
                need(ref.kind==RelocationKind::Dir32 && !ref.observed_target
                    && ref.addend>=INT32_MIN && ref.addend<=INT32_MAX,"Invalid saved absolute code relocation or address type");
                if(idx.compiler)compiler_arithmetic(idx,ref,image,budget);
                else {
                    const auto expected=std::int64_t(value_anchor->value)+ref.addend;
                    need(expected>=0 && expected<=UINT32_MAX && encoded==expected,"original/current absolute code arithmetic differs");
                    need(!ref.observed_absolute_value || encoded==*ref.observed_absolute_value,"saved original absolute code observation differs");
                }
                // Identity stays ABS. Separately retain the conservative physical
                // incoming-entry guard; numeric VA aliases cannot hide an entry.
                need(!actual_inside || actual==s.start.value,"absolute code field aliases owner interior");
                return;
            }
            if(actual_inside || target_inside || observed_inside || (source_code && ref.state==ReferenceState::Accepted)) {
                if(idx.compiler && ref.state==ReferenceState::Accepted)compiler_arithmetic(idx,ref,image,budget);
                else if(idx.compiler && ref.observed_target) {
                    const auto raw=image.read(ref.source,4);std::uint32_t value=0;
                    for(unsigned i=0;i<4;++i)value|=std::to_integer<std::uint32_t>(raw[i])<<(8*i);
                    const auto observed=ref.kind==RelocationKind::Dir32?std::int64_t(value)-image.image_base()
                        :std::int64_t(ref.source.value)+4+static_cast<std::int32_t>(value);
                    need(observed==ref.observed_target->value,"saved original incoming observation differs");
                }
                need(target && actual==*target && (idx.compiler || !ref.observed_target || ref.observed_target->value==actual),
                     "original/observed/intended source/incoming closure differs");
            }
        }else need(!target_inside && !observed_inside && !source_code,"relevant reference lacks original backing");
        if(idx.classified.contains(ref.id) || parsed.assumed_rejected.contains(ref.id))return;
        if(target_inside) {
            need(analysis.heads.contains(static_cast<std::uint32_t>(*target)),"incoming branch/reference enters storage or non-head");
            if(*target>s.start.value)
                need(direct_fields.contains(ref.source.value) && ref.kind==RelocationKind::Rel32 && ref.state==ReferenceState::Accepted,
                     "alternate address-taken owner entry");
        }
    };
    // A reference outside this selection has nothing in the envelope, so the checks
    // above have nothing to refuse beyond the reads prepare_image makes of it.
    if(idx.reference_candidates)idx.reference_candidates->prepare_image(image,idx.compiler.get(),budget);
    if(const auto selected=idx.root_references(s.start.value,s.storage_end,parsed.identities,s.function_id,budget))
        for(const auto ordinal:*selected)check_reference(idx.p.references[ordinal]);
    else for(const auto& ref:idx.p.references)check_reference(ref);
}
} // namespace

namespace detail {
namespace {
// Read-only old-tree oracle used solely by the existing private probe.
template<class Record>
std::map<std::string_view,const Record*> legacy_native_records(const std::vector<Record>& records,
    const NativeLookup<Record>* indexed,SwitchProofBudget& budget,std::string_view duplicate) {
    if(records.size()>1048576)throw SwitchProofLimit("switch storage metadata record limit exhausted");
    budget.memory(records.size()*160+512);
    std::map<std::string_view,const Record*> result;
    for(const auto& record:records){task_checkpoint(budget.control);need(result.emplace(record.id,&record).second,duplicate);}
    if(indexed){
        auto actual=indexed->begin();
        for(const auto& [id,record]:result){task_checkpoint(budget.control);
            need(actual!=indexed->end() && *actual==record && std::string_view((*actual)->id)==id,"ID iteration differs from the legacy lookup");++actual;
            const auto found=indexed->find(id);need(found!=indexed->end() && *found==record,"ID lookup differs from the legacy lookup");}
        need(actual==indexed->end(),"ID array has extra records");
        for(auto id:{std::string_view{},std::string_view("missing-native"),std::string_view("x\0z",3),std::string_view("\xc3\xa9")}){
            task_checkpoint(budget.control);const auto old=result.find(id);const auto found=indexed->find(id);
            need((old==result.end())==(found==indexed->end()) && indexed->contains(id)==result.contains(id),"The lookup disagrees with the legacy lookup about a missing ID");
        }
    }
    return result;
}
void legacy_native_precheck(const Project& p,SwitchProofBudget& budget) {
    (void)legacy_native_records(p.symbols,static_cast<const NativeLookup<ProjectSymbol>*>(nullptr),budget,"duplicate mapping symbol identity");
    (void)legacy_native_records(p.contributions,static_cast<const NativeLookup<Contribution>*>(nullptr),budget,"duplicate mapping allocation ID");
    (void)legacy_native_records(p.sections,static_cast<const NativeLookup<LogicalSection>*>(nullptr),budget,"duplicate mapping section ID");
    (void)legacy_native_records(p.references,static_cast<const NativeLookup<ProjectReference>*>(nullptr),budget,"duplicate mapping relocation ID");
}
void audit_native_index(const Index& index,SwitchProofBudget& budget) {
    const auto& p=index.p;
    const auto symbols=legacy_native_records(p.symbols,&index.symbols,budget,"duplicate mapping symbol identity");
    const auto contributions=legacy_native_records(p.contributions,&index.contributions,budget,"duplicate mapping allocation ID");
    (void)legacy_native_records(p.sections,&index.sections,budget,"duplicate mapping section ID");
    (void)legacy_native_records(p.references,&index.refs,budget,"duplicate mapping relocation ID");
    budget.memory(p.references.size()*sizeof(const ProjectReference*)*2+64);
    std::vector<const ProjectReference*> ordered;ordered.reserve(p.references.size());
    for(const auto& ref:p.references){task_checkpoint(budget.control);ordered.push_back(&ref);std::optional<Rva> anchor;
        if(ref.target_id.starts_with("anchor:")){auto found=contributions.find(std::string_view(ref.target_id).substr(7));if(found!=contributions.end())anchor=found->second->rva;}
        else {auto found=symbols.find(ref.target_id);if(found!=symbols.end())anchor=found->second->rva;}
        need(index.anchor(ref)==anchor,"Anchor or absent address differs from the legacy lookup");
        if(anchor && ref.addend>=-std::int64_t(anchor->value) && ref.addend<=std::int64_t(UINT32_MAX)-anchor->value)
            need(index.destination(ref)==std::int64_t(anchor->value)+ref.addend,"Anchor and addend give a different address from the legacy lookup");
    }
    std::ranges::sort(ordered,[&](auto a,auto b){task_checkpoint(budget.control);return std::tie(a->source.value,a->id)<std::tie(b->source.value,b->id);});
    need(ordered==index.ordered,"Source and ID order differs from the legacy lookup");
    for(const auto* ref:ordered)for(auto at:{std::uint64_t(ref->source.value)>3?std::uint64_t(ref->source.value)-3:0,std::uint64_t(ref->source.value),std::uint64_t(ref->source.value)+4}){
        task_checkpoint(budget.control);const auto lower=[&](auto row,auto value){task_checkpoint(budget.control);return row->source.value<value;};
        const auto old=std::lower_bound(ordered.begin(),ordered.end(),at,lower);const auto actual=std::lower_bound(index.ordered.begin(),index.ordered.end(),at,lower);
        need((old==ordered.end())==(actual==index.ordered.end()) && (old==ordered.end() || *old==*actual),"Source range differs from the legacy lookup");
    }
}
} // namespace
SwitchDependencyProbe switch_auxiliary_selection_probe(const Project& p,const std::set<StableId>& selected_symbols,
    const std::set<StableId>& selected_refs,std::set<StableId> sources,SwitchProofBudget& budget,bool scan_oracle) {
    budget.memory(sizeof(NativeLookup<ProjectSymbol>)+sizeof(NativeLookup<ProjectReference>)+sizeof(AuxiliaryIndex)+4*64);
    NativeLookup<ProjectSymbol> symbols;
    NativeLookup<ProjectReference> refs;
    // Preserve the probe's existing explicit native-record debits as well.
    for(const auto& symbol:p.symbols){budget.step();(void)symbol;}
    for(const auto& ref:p.references){budget.step();(void)ref;}
    symbols.build(p.symbols,budget,"duplicate mapping symbol identity");
    refs.build(p.references,budget,"duplicate mapping relocation ID");
    AuxiliaryIndex index(p);const auto selected=supporting_rows(p,symbols,refs,index,selected_symbols,selected_refs,sources,budget,scan_oracle?SupportingSelection::Scan:SupportingSelection::Indexed);
    SwitchDependencyProbe result;DependencyHash hash(budget,&result.framed_bytes);
    const auto emit=[&](std::string_view family,const auto& rows){hash.frame(family);hash.frame(std::to_string(rows.size()));
        for(const auto* row:rows){hash.frame(std::to_string(row->size()));for(const auto& cell:*row)hash.frame(cell);}};
    emit("evidence",selected.evidence);emit("aliases",selected.aliases);emit("sources",selected.sources);
    result.digest=hash.finish();return result;
}
SwitchDependencyProbe switch_dependency_frame_probe(std::span<const std::string> fields,SwitchProofBudget& budget) {
    SwitchDependencyProbe result;DependencyHash hash(budget,&result.framed_bytes);
    for(const auto& field:fields)hash.frame(field);result.digest=hash.finish();return result;
}
SwitchReferenceSelectionProbe switch_reference_selection_probe(const Project& p,std::uint64_t start,std::uint64_t end,
    const std::set<StableId>& identities,std::string_view owner,bool dependency,SwitchProofBudget& budget,bool epoch_wrap) {
    budget.memory(sizeof(Index));Index index(p,budget);
    SwitchReferenceSelectionProbe result;const auto steps=budget.steps,staging=budget.staging;
    result.indexed=index.prepare_reference_candidates(budget);
    result.construction_steps=budget.steps-steps;result.staging_bytes=budget.staging-staging;
    if(!result.indexed)return result;
    if(epoch_wrap)index.reference_candidates->force_epoch_wrap();
    const auto query_steps=budget.steps;
    const auto selected=index.reference_candidates->query(start,end,identities,owner,dependency,budget);
    result.query_steps=budget.steps-query_steps;
    budget.memory(sizeof(result)+selected.size()*sizeof(std::uint32_t)+64,true);
    result.ordinals.assign(selected.begin(),selected.end());
    need(result.ordinals.capacity()<=selected.size(),"candidate probe capacity exceeded reserved accounting");
    return result;
}
SwitchDependencyProbe switch_dependency_probe(const Project& p,std::string_view owner,std::string_view text,
    SwitchProofBudget& budget,bool scan_oracle,bool candidate_references) {
    if(scan_oracle)legacy_native_precheck(p,budget);
    budget.memory(sizeof(Index));Index index(p,budget);
    if(scan_oracle)audit_native_index(index,budget);
    if(candidate_references)need(index.prepare_proof_candidates(budget),"candidate probe pre-work admission selected Scan");
    auto parsed=relation(index,owner,"probe",text,budget);SwitchDependencyProbe result;
    result.digest=dependency(index,parsed,budget,scan_oracle?SupportingSelection::Scan:SupportingSelection::Indexed,&result.framed_bytes);return result;
}
std::vector<std::string> switch_dependency_digests(const Project& p,std::span<const std::vector<std::string>* const> rows,SwitchProofBudget& budget) {
    budget.memory(sizeof(std::vector<std::string>)+rows.size()*(sizeof(std::string)+128),true);
    std::vector<std::string> digests(rows.size());
    ScopedSwitchProofStaging staging(budget);
    try {
        budget.owner_steps=0;
        const auto index=make_index(p,budget,nullptr);
        const auto selection=shared_selection(*index,rows.size(),budget);
        for(std::size_t i=0;i<rows.size();++i) {
            budget.owner_steps=0;
            ScopedSwitchProofStaging root(budget);
            const auto parsed=relation(*index,(*rows[i])[2],(*rows[i])[0],(*rows[i])[5],budget);
            digests[i]=dependency(*index,parsed,budget,selection);
            switch_proof_phase(budget,"dependency.digests.root.complete");
        }
    } catch(const ExportLimitError&) {throw;}
    catch(const ValidationError&) {}
    return digests;
}
std::vector<const std::vector<std::string>*> storage_proof_rows(const Project& p,const NativeTaskControl* control) {
    std::vector<const std::vector<std::string>*> rows;
    for(const auto& table:p.extra_tables) {
        if(!table.path.starts_with("evidence/"))continue;
        for(const auto& row:table.rows) {
            task_checkpoint(control);
            if(row.size()==6 && (row[1]=="function-owned-switch-storage-v2" || row[1]=="function-owned-comparison-storage-v1"))
                rows.push_back(&row);
        }
    }
    return rows;
}
StorageSizeUse storage_size_use(const Project& p,std::span<const std::vector<std::string>* const> rows,
    std::span<const ResizedSymbol> resized,const NativeTaskControl* control) {
    struct Envelope { std::uint64_t start,end; };
    std::vector<Envelope> envelopes;
    for(const auto* row:rows) {
        task_checkpoint(control);
        const auto j=Json::parse((*row)[5],nullptr,false);
        if(!j.is_object() || !j.contains("owner_rva") || !j.contains("storage_end"))continue;
        try {
            const auto start=number(j["owner_rva"]),end=number(j["storage_end"]);
            if(start<end)envelopes.push_back({start,end});
        } catch(const ValidationError&) {}
    }
    // Join envelopes that overlap, so the ends are in order too.
    std::ranges::sort(envelopes,{},&Envelope::start);
    std::size_t joined=0;
    for(const auto& next:envelopes) {
        if(joined && next.start<envelopes[joined-1].end)envelopes[joined-1].end=std::max(envelopes[joined-1].end,next.end);
        else envelopes[joined++]=next;
    }
    envelopes.resize(joined);
    const auto within=[&](std::uint64_t at,std::uint64_t size) {
        const auto found=std::ranges::upper_bound(envelopes,at,{},&Envelope::end);
        return found!=envelopes.end() && overlaps(at,size,found->start,found->end);
    };
    std::unordered_map<std::string_view,const ProjectSymbol*> targets;
    for(const auto& change:resized) {
        task_checkpoint(control);
        for(const auto* symbol:{change.before,change.after}) {
            if(symbol->rva && within(symbol->extent_start().value,std::max<std::uint64_t>(symbol->extent_size(),1)))
                return StorageSizeUse::Inside;
        }
        targets.emplace(change.after->id,change.after);
    }
    // The references whose target a digest covers: see select_reference in dependency().
    for(const auto& reference:p.references) {
        task_checkpoint(control);
        const auto target=targets.find(reference.target_id);
        if(target==targets.end())continue;
        if(within(reference.source.value,4) || (reference.observed_target && within(reference.observed_target->value,1)))
            return StorageSizeUse::Referenced;
        if(target->second->rva) {
            const auto at=std::int64_t(target->second->rva->value)+reference.addend;
            if(at>=0 && within(static_cast<std::uint64_t>(at),1))return StorageSizeUse::Referenced;
        }
    }
    return StorageSizeUse::None;
}
struct CompletedSwitchProof {
    std::string model_key;
    std::vector<Parsed> roots;
    bool image_complete = false;
    std::size_t charged = 0;
};
struct SwitchProofReuseState {
    const SwitchProofBudget* budget = nullptr;
    const NativeTaskControl* control = nullptr;
    std::thread::id thread;
    std::string image_sha256;
    std::uint32_t image_base = 0, image_size = 0;
    SwitchProofReusePolicy policy;
    std::vector<std::shared_ptr<const CompletedSwitchProof>> entries;
};
void enable_switch_proof_reuse(SwitchProofBudget& budget, const PeImage& image, const SwitchProofReusePolicy& policy) {
    task_checkpoint(budget.control);
    need(switch_proof_budget_active(budget), "Reusing verification results requires the work limit for the active request");
    need(!budget.reuse, "Reusing verification results cannot replace an active request");
    need(policy == SwitchProofReusePolicy{}, "Verification reuse settings differ from the service defaults");
    budget.memory(sizeof(SwitchProofReuseState) + 1024, true);
    auto state = std::make_shared<SwitchProofReuseState>();
    state->budget = &budget; state->control = budget.control; state->thread = std::this_thread::get_id();
    state->image_sha256 = image.sha256(); state->image_base = image.image_base(); state->image_size = image.image_size();
    state->policy = policy; state->entries.reserve(4); budget.reuse = std::move(state);
}
namespace {
void reuse_context(const SwitchProofBudget& budget, const Project& p, const PeImage* image) {
    if (!budget.reuse) return;
    const auto& state = *budget.reuse;
    need(state.budget == &budget && switch_proof_budget_active(budget) && state.control == budget.control
        && state.thread == std::this_thread::get_id(), "Verification results were reused outside the original request or thread");
    need(state.policy == SwitchProofReusePolicy{}, "Verification reuse settings changed");
    need(p.image.sha256 == state.image_sha256 && p.image.image_base == state.image_base && p.image.image_size == state.image_size,
        "Reusing verification results requires the same original image");
    if (image) need(image->sha256() == state.image_sha256 && image->image_base() == state.image_base
        && image->image_size() == state.image_size, "The supplied image differs from the one previously verified");
    task_checkpoint(budget.control);
}
std::shared_ptr<const CompletedSwitchProof> completed(const SwitchProofBudget& budget, std::string_view key) {
    if (!budget.reuse) return {};
    for (const auto& entry : budget.reuse->entries) if (entry->model_key == key) return entry;
    return {};
}
class OwnedProofBytes {
public:
    explicit OwnedProofBytes(SwitchProofBudget& budget, std::size_t initial = 0) : budget_(budget), bytes_(initial) {}
    void add(std::size_t bytes) {
        task_checkpoint(budget_.control);
        if (bytes > std::numeric_limits<std::size_t>::max() - bytes_) throw SwitchProofLimit("Ownership verification counts overflowed");
        bytes_ += bytes;
    }
    void array(std::size_t count, std::size_t width) {
        if (count > std::numeric_limits<std::size_t>::max() / width) throw SwitchProofLimit("Ownership verification counts overflowed");
        add(count * width);
    }
    void text(const std::string& text) { add(text.capacity()); add(1); }
    void ids(const std::vector<StableId>& ids) {
        array(ids.capacity(), sizeof(StableId));
        for (const auto& id : ids) { budget_.step(); text(id); }
    }
    void set(const std::set<StableId>& ids) {
        // MSVC tree node links/color/alignment plus allocation headroom; include
        // the sentinel and each owned string, not merely descriptor text bytes.
        add(sizeof(StableId) + 64);
        for (const auto& id : ids) { budget_.step(); add(sizeof(StableId) + 64); text(id); }
    }
    std::size_t size() const { return bytes_; }
private:
    SwitchProofBudget& budget_;
    std::size_t bytes_;
};
std::size_t owned_storage_bytes(const FunctionSwitchStorage& storage, SwitchProofBudget& budget) {
    OwnedProofBytes bytes(budget, sizeof(FunctionSwitchStorage));
    bytes.text(storage.evidence_id); bytes.text(storage.function_id); bytes.text(storage.contribution_id); bytes.text(storage.dependency_digest);
    bytes.array(storage.unresolved_calls.capacity(), sizeof(Rva));
    bytes.array(storage.ranges.capacity(), sizeof(FunctionStorageRange));
    for (const auto& range : storage.ranges) { bytes.text(range.symbol_id); bytes.ids(range.reference_ids); }
    bytes.array(storage.tables.capacity(), sizeof(FunctionSwitchTable));
    for (const auto& table : storage.tables) { bytes.text(table.symbol_id); bytes.ids(table.dispatch_ids); bytes.ids(table.entry_ids); }
    bytes.ids(storage.internal_symbol_ids);
    return bytes.size();
}
std::size_t owned_parsed_bytes(const Parsed& root, SwitchProofBudget& budget) {
    // Native descriptors are bounded to4096 bytes. This retains the established
    // conservative JSON node/string expansion, independently of native ID lists.
    OwnedProofBytes bytes(budget, sizeof(Parsed) + 4096u * 64 + 16384);
    bytes.add(owned_storage_bytes(root.storage, budget) - sizeof(FunctionSwitchStorage));
    bytes.set(root.fields); bytes.set(root.identities);
    bytes.array(root.lookups.capacity(), sizeof(SwitchLookup));
    for (const auto& lookup : root.lookups) { bytes.text(lookup.reference_id); bytes.array(lookup.bytes.capacity(), sizeof(std::byte)); }
    return bytes.size();
}
std::size_t owned_roots_bytes(const std::vector<Parsed>& roots, SwitchProofBudget& budget) {
    OwnedProofBytes bytes(budget);
    bytes.array(roots.capacity(), sizeof(Parsed));
    for (const auto& root : roots) bytes.add(owned_parsed_bytes(root, budget) - sizeof(Parsed));
    return bytes.size();
}
void retain_completed(SwitchProofBudget& budget, std::string_view key, std::vector<Parsed>&& roots, bool image_complete) {
    task_checkpoint(budget.control);
    if (!budget.reuse) return;
    auto& entries = budget.reuse->entries;
    auto found = std::ranges::find_if(entries, [&](const auto& entry) { return entry->model_key == key; });
    if (found == entries.end() && entries.size() == 4) return; // Conservative miss rather than unbounded retention.
    OwnedProofBytes ownership(budget, sizeof(CompletedSwitchProof) + 64);
    ownership.add(key.size()); ownership.add(1);
    ownership.add(owned_roots_bytes(roots, budget));
    switch_proof_phase(budget, "reuse.retain.begin");
    budget.memory(ownership.size(), true);
    auto entry = std::make_shared<const CompletedSwitchProof>(CompletedSwitchProof{std::string(key), std::move(roots), image_complete, ownership.size()});
    task_checkpoint(budget.control);
    if (found == entries.end()) { entries.push_back(std::move(entry)); return; }
    auto replaced = std::exchange(*found, std::move(entry));
    // An upgrade supersedes the structural proof. Its bytes stop being held only
    // when no one else keeps it alive, and only then does its charge leave.
    if (replaced.use_count() == 1) budget.retained -= replaced->charged;
}
void validate_features(const auto& p,const NativeTaskControl* control) {
    bool v2=false,comparison=false,classification=false;std::set<std::string_view> owners,subjects;
    for(const auto& doc:p.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
        task_checkpoint(control);
        if(row.size()<2 || (!row[1].starts_with("function-owned-switch-storage-v") && !row[1].starts_with("function-owned-comparison-storage-v") && !row[1].starts_with("reference-source-classification-v")))continue;
        need(row.size()==6,"Invalid ownership verification record");
        for(const auto& cell:row)if(cell.size()>4096)throw SwitchProofLimit("The switch storage fields exceeded their byte limit");
        need(row[1]==kind || row[1]==comparison_kind || row[1]=="reference-source-classification-v1","unknown reserved ownership version");
        if(row[1]=="reference-source-classification-v1")need(subjects.insert(row[2]).second,"duplicate reference classification");
        else need(owners.insert(row[2]).second,"duplicate owner in verification records");
        v2|=row[1]==kind;comparison|=row[1]==comparison_kind;classification|=row[1]=="reference-source-classification-v1";
    }
    for(const auto& [name,version]:p.required_features) {
        task_checkpoint(control);
        need(p.schema_version>=3 && ((name=="function-owned-switch-storage" && version==2)
            || (name=="function-owned-comparison-storage" && version==1) || (name=="reference-source-classification" && version==1) || (name=="replicated-definitions" && version==1) || (name=="ordinary-data-view" && version==1) || (name==toolchain_feature && supported_toolchain_version(version)) || (name=="absolute-references" && version==1) || (name=="post-link-patches" && version==1) || (name=="grouped-section-names" && version==1) || (name=="generated-symbol-roles" && version==1) || (name=="library-modules" && version==1) || (name=="weak-externals" && version==1) || (name=="create-module" && version==1) || (name=="claims-and-grades" && version==1) || (name=="symbol-lead" && version==1) || (name==comparison_calls_feature && version==1)),
             "unsupported required feature name/version/schema");
    }
    auto f=p.required_features.find("function-owned-switch-storage");
    if(f!=p.required_features.end())need(p.schema_version>=3 && f->second==2,"unsupported required switch-storage feature version/schema");
    if(v2)need(p.schema_version>=3 && f!=p.required_features.end() && f->second==2,"v2 requires project schema 3 and required feature version 2");
    auto classification_feature=p.required_features.find("reference-source-classification");
    if(classification)need(p.schema_version>=3 && classification_feature!=p.required_features.end() && classification_feature->second==1,
        "source classification requires schema 3 and feature version 1");
    auto comparison_feature=p.required_features.find("function-owned-comparison-storage");
    if(comparison)need(p.schema_version>=3 && comparison_feature!=p.required_features.end() && comparison_feature->second==1,
        "comparison v1 requires project schema 3 and required feature version 1");
}
}
void validate_switch_storage_features(const Project& p,const NativeTaskControl* control) {
    validate_features(p,control);
}
void validate_switch_storage_features(const ProjectReadView& p,const NativeTaskControl* control) {
    task_checkpoint(control);
    if(!p.structurally_validated())throw ValidationError("Storage features require a validated mapping");
    validate_features(ProjectReadFields(p),control);
}
namespace {
auto admitted_storage_rows(const auto& p,const NativeTaskControl* control) {
    std::vector<const std::vector<std::string>*> rows;
    for(const auto& doc:p.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows){task_checkpoint(control);if(row.size()==6 && (row[1]==kind || row[1]==comparison_kind))rows.push_back(&row);}
    if(rows.empty())return rows;
    // Every invocation retains its feature, complete roster and envelope admission. The number of owners isn't
    // bounded: each one's own proof is, and check and export re-prove only what changed.
    for(auto row:rows){task_checkpoint(control);need(csv_size(*row)<=4096,"The encoded verification CSV row exceeds 4,096 bytes");auto j=parse((*row)[5],control);
        need(j.is_object() && j.contains("owner_rva") && j.contains("storage_end"),"missing owner envelope fields");
        auto start=number(j.at("owner_rva")),end=number(j.at("storage_end"));need(end>start && end-start<=65536,"invalid owner envelope");}
    return rows;
}
}
std::vector<FunctionSwitchStorage> function_switch_storage_v2(const Project& p,const PeImage* image,std::string_view module,const NativeTaskControl* control) {
    SwitchProofBudget local;auto& budget=acquire_switch_proof_budget(local,control);control=budget.control;
    reuse_context(budget,p,image);
    task_checkpoint(control);validate_switch_storage_features(p,control);
    const auto rows=admitted_storage_rows(p,control);
    if(rows.empty())return {};
    // A stored digest that still matches says the proof's inputs are those it was proved on (check, export).
    const bool trust_digests=image && reuse_unchanged_storage_proofs();
    if(trust_digests)need(image->sha256()==p.image.sha256 && image->image_base()==p.image.image_base
        && image->image_size()==p.image.image_size,"original image identity differs");
    const bool reusable=budget.reuse && module.empty();
    auto selection=SupportingSelection::Scan;
    const auto key=reusable?switch_proof_input_key(p,budget):std::string{};
    auto previous=reusable?completed(budget,key):std::shared_ptr<const CompletedSwitchProof>{};
    std::vector<Parsed> prepared;
    std::unique_ptr<Index> index;
    if(previous) {
        need(previous->roots.size()==rows.size(),"The verification completed for a different set of owners");
        for(std::size_t i=0;i<rows.size();++i)
            need(previous->roots[i].storage.evidence_id==(*rows[i])[0] && previous->roots[i].storage.function_id==(*rows[i])[2],
                "The verification completed for a different owner or record");
        if(image && !trust_digests && !previous->image_complete) {
            ++budget.reuse_upgrades;
            const auto copy_bytes=owned_roots_bytes(previous->roots,budget);
            switch_proof_phase(budget,"reuse.upgrade.copy.begin");
            budget.memory(copy_bytes);
            prepared=previous->roots;
            budget.owner_steps=0;index=make_index(p,budget,image);
            (void)shared_selection(*index,rows.size(),budget);
        } else {
            ++budget.reuse_hits;
            // Index's cross-family boundary is not part of the reusable result.
            (void)reference_source_classifications(p,image,control);
        }
    } else {
        if(reusable)++budget.reuse_misses;
        budget.owner_steps=0;index=make_index(p,budget,image);
        selection=shared_selection(*index,rows.size(),budget,reusable && !image);
        if(reusable) {budget.memory(rows.size()*sizeof(Parsed));prepared.reserve(rows.size());}
    }
    if(image && index && index->reference_candidates && (module.empty() || std::ranges::any_of(rows,[&](const auto* row) {
        const auto owner=index->symbols.find((*row)[2]);
        if(owner==index->symbols.end())return false;
        const auto contribution=index->contributions.find((*owner)->contribution_id);
        return contribution!=index->contributions.end() && (*contribution)->module_id==module;
    })))index->reference_candidates->prepare_image(*image,index->compiler.get(),budget);
    if(reusable)budget.memory(sizeof(std::set<StableId>)+sizeof(StableId)+64);
    std::vector<FunctionSwitchStorage> result;std::set<StableId> identities;
    std::vector<std::pair<std::uint64_t,std::uint64_t>> owner_ranges;
    if(reusable) {
        budget.memory(rows.size()*sizeof(FunctionSwitchStorage)*2,true);result.reserve(rows.size());
        budget.memory(rows.size()*sizeof(std::pair<std::uint64_t,std::uint64_t>));owner_ranges.reserve(rows.size());
    }
    for(std::size_t i=0;i<rows.size();++i) {
        budget.owner_steps=0;auto row=rows[i];
        // A root's parse and proof state die with this iteration, unless its parsed
        // relation is kept for reuse, so one root's staging does not bound the next.
        std::optional<ScopedSwitchProofStaging> root_staging;
        if(!reusable)root_staging.emplace(budget);
        std::optional<Parsed> computed;
        const Parsed* value=nullptr;
        if(previous)value=prepared.empty()?&previous->roots[i]:&prepared[i];
        else {computed.emplace(relation(*index,(*row)[2],(*row)[0],(*row)[5],budget));value=&*computed;}
        const auto& s=value->storage;need(s.comparison_only==((*row)[1]==comparison_kind),"The verification record kind differs from its stored type");
        for(const auto& [start,end]:owner_ranges)need(!overlaps(s.start.value,s.storage_end-s.start.value,start,end),"owner envelopes overlap");
        owner_ranges.push_back({s.start.value,s.storage_end});
        for(const auto& id:value->identities) {
            if(reusable) {
                budget.step();OwnedProofBytes node(budget,sizeof(StableId)+64);node.text(id);budget.memory(node.size());
            }
            need(identities.insert(id).second,"internal storage has multiple owners");
        }
        if(!previous && s.dependency_digest!=dependency(*index,*value,budget,selection))stale_digest(*index,*row,s.start);
        if(!module.empty() && index->get(index->contributions,s.contribution_id).module_id!=module)continue;
        if(image && !trust_digests && (!previous || !previous->image_complete)) {
            switch_proof_phase(budget,"v2.owner.image.proof");
            semantic(*index,previous?prepared[i]:*computed,*image,budget);
        }
        if(reusable) {
            const auto copy_bytes=owned_storage_bytes(s,budget);
            switch_proof_phase(budget,"reuse.output.copy.begin");
            budget.memory(copy_bytes,true);result.push_back(s);
            if(!previous)prepared.push_back(std::move(*computed));
        } else {
            // Preserve the8467 non-reuse path: the parsed storage is moved, not
            // deep-copied into an additional unaccounted owner.
            budget.memory(sizeof(FunctionSwitchStorage)+4096,true);result.push_back(std::move(computed->storage));
        }
    }
    task_checkpoint(control);
    if(reusable && (!previous || (image && !trust_digests && !previous->image_complete))) {
        previous.reset();
        retain_completed(budget,key,std::move(prepared),image && !trust_digests);
    }
    switch_proof_phase(budget,image?"v2.image.complete":"v2.structural.complete");
    task_checkpoint(control);return result;
}
namespace {
using AddressRange=std::pair<std::uint64_t,std::uint64_t>;
struct ResolvedTarget {
    std::optional<std::uint32_t> rva,absolute;
    bool operator==(const ResolvedTarget&) const=default;
};
ResolvedTarget resolved_target(const NativeLookup<ProjectSymbol>& symbols,const NativeLookup<Contribution>& contributions,const ProjectReference& ref) {
    if(ref.target_id.starts_with("anchor:")) {
        const auto found=contributions.find(std::string_view(ref.target_id).substr(7));
        if(found!=contributions.end())return {(*found)->rva.value,{}};
        return {};
    }
    const auto found=symbols.find(ref.target_id);
    if(found==symbols.end())return {};
    return {(*found)->rva?std::optional<std::uint32_t>((*found)->rva->value):std::nullopt,(*found)->absolute_value};
}
bool same_reference_facts(const ProjectReference& a,const ProjectReference& b) {
    return a.contribution_id==b.contribution_id && a.source==b.source && a.kind==b.kind && a.target_id==b.target_id
        && a.addend==b.addend && a.observed_target==b.observed_target && a.state==b.state
        && a.observed_absolute_value==b.observed_absolute_value;
}
std::map<StableId,const std::vector<std::string>*> classification_rows(const Project& p,SwitchProofBudget& budget) {
    std::map<StableId,const std::vector<std::string>*> rows;
    for(const auto& doc:p.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
        budget.step();
        if(row.size()!=6 || row[1]!="reference-source-classification-v1")continue;
        budget.memory(sizeof(StableId)+64+row[2].size()+1);
        rows.emplace(row[2],&row);
    }
    return rows;
}
// A root's digest covers the records it frames. Its image proof reads three more
// things, so an unchanged row with a fresh digest cannot vouch for them:
//   - every reference whose original bytes decode into the envelope, wherever
//     that reference is and whatever it targets;
//   - the anchor contribution of a framed `anchor:` target, which frames only its
//     spelling;
//   - the source classification of a reference, through its evidence row.
// This records where each changed reference points in the old and new models, and
// the extent of each moved record, as sorted disjoint address ranges. A root is
// replayed when one reaches its envelope. Unchanged references read the same bytes
// and targets as they did, and the structural pass re-ran every relation.
std::vector<AddressRange> changed_address_ranges(const Project& before,const Index& index,const PeImage& image,SwitchProofBudget& budget) {
    const Project& p=index.p;
    ScopedSwitchProofStartup startup(budget);
    std::vector<AddressRange> touched;
    {
        ScopedSwitchProofStaging transient(budget);
        NativeLookup<ProjectSymbol> old_symbols;NativeLookup<Contribution> old_contributions;NativeLookup<ProjectReference> old_refs;
        old_symbols.build(before.symbols,budget,"duplicate mapping symbol identity");
        old_contributions.build(before.contributions,budget,"duplicate mapping allocation ID");
        old_refs.build(before.references,budget,"duplicate mapping relocation ID");
        const auto add=[&](std::uint64_t start,std::uint64_t size) {
            if(touched.size()==touched.capacity())budget.memory((touched.size()+1)*2*sizeof(AddressRange));
            // A record's size is not bounded here, and the lookup needs ordered ends.
            const auto extent=std::max<std::uint64_t>(size,1);
            const auto limit=std::numeric_limits<std::uint64_t>::max();
            touched.emplace_back(start,extent>limit-start?limit:start+extent);
        };
        const auto add_declared=[&](const ProjectReference& ref,const ResolvedTarget& target) {
            add(ref.source.value,4);
            if(ref.observed_target)add(ref.observed_target->value,1);
            if(target.rva) {
                const auto at=std::int64_t(*target.rva)+ref.addend;
                if(at>=0 && at<=UINT32_MAX)add(static_cast<std::uint64_t>(at),1);
            }
        };
        std::set<StableId> reclassified;
        {
            const auto old_rows=classification_rows(before,budget);
            const auto new_rows=classification_rows(p,budget);
            const auto compare=[&](const auto& rows,const auto& others) {
                for(const auto& [id,row]:rows) {
                    budget.step();const auto other=others.find(id);
                    if(other!=others.end() && *other->second==*row)continue;
                    budget.memory(sizeof(StableId)+64+id.size()+1);reclassified.insert(id);
                }
            };
            compare(old_rows,new_rows);compare(new_rows,old_rows);
        }
        for(const auto& ref:p.references) {
            budget.step();
            // Every image proof makes this check of every reference, with this refusal.
            (void)index.value_anchor(ref);
            const auto old=old_refs.find(ref.id);
            const auto target=resolved_target(index.symbols,index.contributions,ref);
            if(old!=old_refs.end()) {
                const auto old_target=resolved_target(old_symbols,old_contributions,**old);
                if(same_reference_facts(**old,ref) && old_target==target && !reclassified.contains(ref.id))continue;
                add_declared(**old,old_target);
            }
            add_declared(ref,target);
            if(!image.file_offset(ref.source,4))continue;
            ScopedSwitchProofStaging read(budget);
            const auto bytes=read_storage_proof_bytes(image,index.compiler.get(),ref.source,4,budget);
            std::uint32_t encoded=0;
            for(unsigned i=0;i<4;++i)encoded|=std::to_integer<std::uint32_t>(bytes[i])<<(8*i);
            const auto actual=encoded_destination(ref,encoded,image);
            if(actual>=0 && actual<=UINT32_MAX)add(static_cast<std::uint64_t>(actual),1);
        }
        for(const auto& ref:before.references) {
            budget.step();
            if(!index.refs.contains(ref.id))add_declared(ref,resolved_target(old_symbols,old_contributions,ref));
        }
        const auto add_symbol=[&](const ProjectSymbol& symbol){if(symbol.rva)add(symbol.extent_start().value,symbol.size ? symbol.extent_size() : 1);};
        for(const auto& symbol:p.symbols) {
            budget.step();
            const auto old=old_symbols.find(symbol.id);
            if(old!=old_symbols.end()) {
                const auto& was=**old;
                if(was.contribution_id==symbol.contribution_id && was.rva==symbol.rva && was.size==symbol.size && was.lead==symbol.lead && was.kind==symbol.kind
                    && was.binding==symbol.binding && was.absolute_value==symbol.absolute_value)continue;
                add_symbol(was);
            }
            add_symbol(symbol);
        }
        for(const auto& symbol:before.symbols){budget.step();if(!index.symbols.contains(symbol.id))add_symbol(symbol);}
        for(const auto& contribution:p.contributions) {
            budget.step();
            const auto old=old_contributions.find(contribution.id);
            if(old!=old_contributions.end()) {
                const auto& was=**old;
                if(was.rva==contribution.rva && was.size==contribution.size && was.kind==contribution.kind
                    && was.module_id==contribution.module_id && was.section_id==contribution.section_id)continue;
                add(was.rva.value,was.size);
            }
            add(contribution.rva.value,contribution.size);
        }
        for(const auto& contribution:before.contributions) {
            budget.step();if(!index.contributions.contains(contribution.id))add(contribution.rva.value,contribution.size);
        }
        budget.step(touched.size()*(1+std::bit_width(touched.size())));
        std::ranges::sort(touched);
        auto last=touched.begin();
        for(auto at=touched.begin();at!=touched.end();++at) {
            task_checkpoint(budget.control);
            if(at==last)continue;
            if(at->first<=(last)->second)last->second=std::max(last->second,at->second);
            else *++last=*at;
        }
        if(!touched.empty())touched.erase(last+1,touched.end());
    }
    // The ranges outlive the staging scope that charged them.
    budget.memory(touched.capacity()*sizeof(AddressRange));
    return touched;
}
bool reaches_envelope(const std::vector<AddressRange>& touched,std::uint64_t start,std::uint64_t end) {
    const auto at=std::ranges::upper_bound(touched,start,{},&AddressRange::second);
    return at!=touched.end() && at->first<end;
}
}
SwitchAdoptionReplay replay_changed_switch_storage_v2(const Project& before,const Project& candidate,const PeImage& image,const NativeTaskControl* control) {
    SwitchProofBudget local;auto& budget=acquire_switch_proof_budget(local,control);control=budget.control;
    reuse_context(budget,candidate,&image);
    task_checkpoint(control);validate_switch_storage_features(candidate,control);
    need(image.sha256()==candidate.image.sha256 && image.image_base()==candidate.image.image_base
        && image.image_size()==candidate.image.image_size,"original image identity differs");
    const auto rows=admitted_storage_rows(candidate,control);
    if(rows.empty())return {};
    SwitchAdoptionReplay result;
    // An invocation that shares a proof ledger keeps its completed whole-model states.
    if(budget.reuse) {
        result.replayed=function_switch_storage_v2(candidate,&image,"",control).size();
        return result;
    }
    budget.owner_steps=0;
    const auto index=make_index(candidate,budget,&image);
    const auto feature=[](const Project& p,const char* name) {
        const auto found=p.required_features.find(name);
        return found==p.required_features.end()?0u:found->second;
    };
    // Every root's image proof reads each of these.
    const bool whole_model=before.image.id!=candidate.image.id || before.image.sha256!=candidate.image.sha256
        || before.image.image_base!=candidate.image.image_base || before.image.image_size!=candidate.image.image_size
        || before.schema_version!=candidate.schema_version
        || feature(before,"absolute-references")!=feature(candidate,"absolute-references")
        || feature(before,"post-link-patches")!=feature(candidate,"post-link-patches")
        || (feature(candidate,"post-link-patches")
            && compiler_proof_declaration_digest(before,control)!=compiler_proof_declaration_digest(candidate,control));
    std::vector<AddressRange> touched;
    if(!whole_model)touched=changed_address_ranges(before,*index,image,budget);
    std::map<StableId,const std::vector<std::string>*> reviewed;
    std::vector<const std::vector<std::string>*> selected;
    {
    ScopedSwitchProofStartup startup(budget);
    for(const auto& doc:before.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
        budget.step();
        if(row.size()!=6 || (row[1]!=kind && row[1]!=comparison_kind))continue;
        budget.memory(sizeof(StableId)+64+row[0].size()+1);
        reviewed.emplace(row[0],&row);
    }
    budget.memory(rows.size()*sizeof(const std::vector<std::string>*));
    selected.reserve(rows.size());
    for(const auto* row:rows) {
        budget.step();
        ScopedSwitchProofStaging transient(budget);
        budget.memory((*row)[5].size()*64+16384);
        const auto j=parse((*row)[5],control);
        const auto start=number(j.at("owner_rva")),end=number(j.at("storage_end"));
        const auto same=reviewed.find((*row)[0]);
        if(whole_model || same==reviewed.end() || *same->second!=*row || reaches_envelope(touched,start,end))
            selected.push_back(row);
    }
    }
    result.replayed=selected.size();result.reused=rows.size()-selected.size();
    switch_proof_phase(budget,"adoption.selection.complete");
    const auto selection=shared_selection(*index,selected.size(),budget);
    if(index->reference_candidates)index->reference_candidates->prepare_image(image,index->compiler.get(),budget);
    for(const auto* row:selected) {
        budget.owner_steps=0;
        ScopedSwitchProofStaging root_staging(budget);
        switch_proof_phase(budget,"adoption.replay.root");
        auto parsed=relation(*index,(*row)[2],(*row)[0],(*row)[5],budget);
        need(parsed.storage.comparison_only==((*row)[1]==comparison_kind),"The verification record kind differs from its stored type");
        if(parsed.storage.dependency_digest!=dependency(*index,parsed,budget,selection))stale_digest(*index,*row,parsed.storage.start);
        semantic(*index,parsed,image,budget);
    }
    switch_proof_phase(budget,"adoption.replay.complete");
    task_checkpoint(control);return result;
}
namespace {
std::optional<StableId> declared_storage_owner(const ProjectReadFields& fields,std::string_view selected,SwitchProofBudget& budget) {
    // Without an ID index, index once rather than scanning per evidence row:
    // a scan per owner row exhausts the owner budget in large projects.
    std::unordered_map<std::string_view,const ProjectSymbol*> by_id;
    if(!fields.symbols.has_id_index()) {
        budget.step(fields.symbols.size());
        budget.memory(fields.symbols.size()*64);
        by_id.reserve(fields.symbols.size());
        for(const auto& s:fields.symbols)by_id.emplace(s.id,&s);
    }
    const auto symbol=[&](std::string_view id)->const ProjectSymbol* {
        budget.step();
        if(fields.symbols.has_id_index())return fields.symbols.find_id(id);
        const auto found=by_id.find(id);
        return found==by_id.end()?nullptr:found->second;
    };
    const auto* member=symbol(selected);
    if(!member || member->kind!=SymbolKind::Data || !member->rva || !member->size || !*member->size)return {};
    std::optional<StableId> owner;
    for(const auto& doc:fields.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
        budget.step();
        if(row.size()!=6 || (row[1]!=kind && row[1]!=comparison_kind))continue;
        const auto* function=symbol(row[2]);
        if(!function || function->contribution_id!=member->contribution_id || !function->rva
            || function->rva->value>member->rva->value)continue;
        budget.memory(row[5].size()*64+16384);
        const auto j=parse(row[5],budget.control);
        bool contains=false;
        for(const auto& table:j.at("tables")) {
            budget.step();contains|=table.at("symbol").get_ref<const std::string&>()==selected;
            if(table.contains("selectors"))for(const auto& selector:table.at("selectors")) {
                budget.step();contains|=selector.at("symbol").get_ref<const std::string&>()==selected;
            }
        }
        if(j.contains("aliases"))for(const auto& alias:j.at("aliases")){budget.step();contains|=alias.get_ref<const std::string&>()==selected;}
        if(!contains)continue;
        need(!owner || *owner==row[2],"The storage member has several owners in the mapping");owner=row[2];
    }
    return owner;
}
}
void verify_function_storage_with_bytes(const ProjectReadView& supplied,const PeImage& image,
    const std::shared_ptr<const PostLinkPatchSet>& supplied_bytes,std::size_t working_bytes,
    const NativeTaskControl* requested) {
    const auto model=supplied;
    const auto bytes=supplied_bytes;
    SwitchProofBudget local;auto& budget=acquire_switch_proof_budget(local,requested);
    ScopedSwitchProofBudget scope(budget);
    NativeTaskControl silent;
    if(budget.control)silent.stop_token=budget.control->stop_token;
    struct Admission {
        SwitchProofBudget& budget;std::size_t previous;const NativeTaskControl* control;
        ~Admission(){budget.staging_limit=previous;budget.control=control;}
    } admission{budget,budget.staging_limit,budget.control};
    budget.control=&silent;
    budget.staging_limit=std::min(budget.staging_limit,working_bytes);
    task_checkpoint(budget.control);validate_switch_storage_features(model,budget.control);
    const ProjectReadFields fields(model);
    need(image.sha256()==fields.image.sha256 && image.image_base()==fields.image.image_base
        && image.image_size()==fields.image.image_size,"original image identity differs");
    need(fields.required_features.contains("post-link-patches")==bool(bytes),"storage compiler basis differs");
    if(bytes)need(bytes->image_sha256()==image.sha256(),"storage compiler source identity differs");
    const auto rows=admitted_storage_rows(fields,budget.control);
    if(rows.empty())return;
    budget.owner_steps=0;budget.memory(sizeof(BasicIndex<ProjectReadFields>)+64);
    BasicIndex<ProjectReadFields> index(fields,budget,&image,&model,&bytes);
    const auto selection=shared_selection(index,rows.size(),budget);
    if(index.reference_candidates)index.reference_candidates->prepare_image(image,index.compiler.get(),budget);
    // Structural validation already checked ownership. Repeat the full native
    // relation/dependency/semantics for every root, not only the selected symbol.
    for(const auto* row:rows) {
        budget.owner_steps=0;
        ScopedSwitchProofStaging root_staging(budget);
        try {
            auto parsed=relation(index,(*row)[2],(*row)[0],(*row)[5],budget);
            need(parsed.storage.comparison_only==((*row)[1]==comparison_kind),"The verification record kind differs from its stored type");
            if(parsed.storage.dependency_digest!=dependency(index,parsed,budget,selection))stale_digest(index,*row,parsed.storage.start);
            semantic(index,parsed,image,budget);
        } catch(const ExportLimitError&) { throw; }
        catch(const ValidationError& error) {
            throw ValidationError("Compiler-byte storage owner "+(*row)[2]+" (evidence "+(*row)[0]+"): "+error.what());
        }
    }
    task_checkpoint(budget.control);
}
std::optional<FunctionSwitchStorage> function_storage_layout(const ProjectReadView& model,const PeImage& image,
    std::string_view owner,const NativeTaskControl* control,const std::shared_ptr<const PostLinkPatchSet>* supplied,
    std::set<StableId,std::less<>>* named_symbols) {
    SwitchProofBudget local;auto& budget=acquire_switch_proof_budget(local,control);control=budget.control;
    ScopedSwitchProofBudget scope(budget);
    task_checkpoint(control);validate_switch_storage_features(model,control);
    const ProjectReadFields fields(model);
    need(image.sha256()==fields.image.sha256 && image.image_base()==fields.image.image_base
        && image.image_size()==fields.image.image_size,"original image identity differs");
    const auto rows=admitted_storage_rows(fields,control);
    const std::vector<std::string>* selected=nullptr;
    for(const auto* row:rows)if((*row)[2]==owner)selected=row;
    if(supplied)need(bool(*supplied)==fields.required_features.contains("post-link-patches")
        && (!*supplied || (*supplied)->image_sha256()==image.sha256()),"selected storage source differs");
    if(!selected)return {};
    // Other roots already carry structural validation. This selected root still
    // runs the native relation, declaration-bound dependency and chosen-byte proof
    // over the original image geometry.
    // As in the preview, the indexes over the whole model are charged to the invocation, so the
    // owner limit pays only for this owner's own proof, whatever the size of the mapping.
    budget.owner_steps=0;budget.memory(sizeof(BasicIndex<ProjectReadFields>)+64);
    BasicIndex<ProjectReadFields> index(fields,budget,&image,&model,supplied);
    const auto selection=shared_selection(index,1,budget);
    auto parsed=relation(index,(*selected)[2],(*selected)[0],(*selected)[5],budget);
    need(parsed.storage.comparison_only==((*selected)[1]==comparison_kind),"The verification record kind differs from its stored type");
    if(parsed.storage.dependency_digest!=dependency(index,parsed,budget,selection,nullptr,named_symbols))
        stale_digest(index,*selected,parsed.storage.start);
    semantic(index,parsed,image,budget);
    budget.memory(sizeof(FunctionSwitchStorage)+4096,true);task_checkpoint(control);
    return std::move(parsed.storage);
}
FunctionStorageReads::FunctionStorageReads(const ProjectReadView& model,const PeImage& image,const NativeTaskControl* control)
    : model_(model),image_(image) {
    // The checks every read repeats before it selects a root.
    try {
        validate_switch_storage_features(model_,control);
        const ProjectReadFields fields(model_);
        if(image.sha256()!=fields.image.sha256 || image.image_base()!=fields.image.image_base
            || image.image_size()!=fields.image.image_size)return;
        (void)admitted_storage_rows(fields,control);
        std::set<StableId,std::less<>> owners,members;
        for(const auto& doc:fields.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
            task_checkpoint(control);
            if(row.size()!=6 || (row[1]!=kind && row[1]!=comparison_kind))continue;
            owners.insert(row[2]);
            const auto j=parse(row[5],control);
            for(const auto& table:j.at("tables")) {
                members.insert(table.at("symbol").get<std::string>());
                if(table.contains("selectors"))for(const auto& selector:table.at("selectors"))
                    members.insert(selector.at("symbol").get<std::string>());
            }
            if(j.contains("aliases"))for(const auto& alias:j.at("aliases"))members.insert(alias.get<std::string>());
        }
        owners_=std::move(owners);members_=std::move(members);indexed_=true;
    } catch(const ValidationError&) {
    } catch(const Json::exception&) {
    }
}
namespace {
bool invocation_active() {
    SwitchProofBudget local;
    return &acquire_switch_proof_budget(local,nullptr)!=&local;
}
}
const FunctionStorageReads::Read& FunctionStorageReads::owner_read(std::string_view id,const NativeTaskControl* control) {
    auto found=owner_reads_.find(id);
    if(found!=owner_reads_.end())return found->second;
    Read read;
    read.steps=read.unreset_owner_steps=read.staging_peak=read.retained=std::numeric_limits<std::size_t>::max();
    const auto plain=[&] {
        try {
            read.layout=function_storage_layout(model_,image_,id,control);
        } catch(const ValidationError&) {
            read.refusal=std::current_exception();
        }
    };
    if(invocation_active()) plain();
    else {
        // A read without an active invocation proves in its own budget; scoping
        // that budget here only makes its usage visible. One owner step marks
        // whether the proof reset the owner count; a success with one step less
        // in hand is the same success, and any refusal is read again plainly.
        SwitchProofBudget budget;budget.control=control;budget.owner_steps=1;
        bool measured=true;
        try {
            ScopedSwitchProofBudget scope(budget);
            read.layout=function_storage_layout(model_,image_,id,control);
        } catch(const ValidationError&) {
            measured=false;
        }
        if(measured) {
            read.steps=budget.steps;read.staging_peak=budget.staging_peak;read.retained=budget.retained;
            // After a reset the counts agree; only steps before it add up. Shared index
            // work is charged to no owner, so it is left out of both counts.
            const auto charged=budget.steps-budget.shared_steps;
            read.unreset_owner_steps=budget.owner_steps==charged+1?charged:charged-budget.owner_steps;
        } else plain();
    }
    return owner_reads_.emplace(StableId(id),std::move(read)).first->second;
}
std::optional<FunctionSwitchStorage> FunctionStorageReads::owner(std::string_view id,const NativeTaskControl* control) {
    if(indexed_ && !owners_.contains(id))return {};
    const auto& read=owner_read(id,control);
    if(read.refusal)std::rethrow_exception(read.refusal);
    return read.layout;
}
std::optional<std::optional<FunctionSwitchStorage>> FunctionStorageReads::shared_member(std::string_view id,
    const NativeTaskControl* control) {
    if(!indexed_ || invocation_active())return std::nullopt;
    // function_storage_member_layout without its checks already run at indexing:
    // the owner search, then the owner proof in the same budget.
    SwitchProofBudget budget;budget.control=control;
    std::optional<StableId> parent;
    try {
        ScopedSwitchProofBudget scope(budget);
        const ProjectReadFields fields(model_);
        parent=declared_storage_owner(fields,id,budget);
    } catch(const ValidationError&) {
        return std::nullopt;
    }
    if(!parent)return std::optional<FunctionSwitchStorage>{};
    const auto& read=owner_read(*parent,control);
    const auto within=[](std::size_t used,std::size_t more,std::size_t limit){return used<=limit && more<=limit-used;};
    if(read.refusal || !within(budget.steps,read.steps,budget.aggregate_step_limit) || !within(budget.owner_steps,read.unreset_owner_steps,262144)
        || !within(budget.staging,read.staging_peak,budget.staging_admission())
        || !within(budget.retained,read.retained,64u*1024*1024))
        return std::nullopt;
    need(read.layout && std::ranges::find(read.layout->internal_symbol_ids,id)!=read.layout->internal_symbol_ids.end(),
        "The selected ID has no verified storage in the mapping");
    return read.layout;
}
std::optional<FunctionSwitchStorage> FunctionStorageReads::member(std::string_view id,const NativeTaskControl* control) {
    if(indexed_ && !members_.contains(id))return {};
    auto found=member_reads_.find(id);
    if(found==member_reads_.end()) {
        Read read;
        try {
            if(auto shared=shared_member(id,control))read.layout=std::move(*shared);
            else read.layout=function_storage_member_layout(model_,image_,id,control);
        } catch(const ValidationError&) {
            read.refusal=std::current_exception();
        }
        found=member_reads_.emplace(StableId(id),std::move(read)).first;
    }
    if(found->second.refusal)std::rethrow_exception(found->second.refusal);
    return found->second.layout;
}
std::optional<FunctionSwitchStorage> function_storage_member_layout(const ProjectReadView& model,const PeImage& image,
    std::string_view member,const NativeTaskControl* control) {
    SwitchProofBudget local;auto& budget=acquire_switch_proof_budget(local,control);control=budget.control;
    ScopedSwitchProofBudget scope(budget);task_checkpoint(control);validate_switch_storage_features(model,control);
    const ProjectReadFields fields(model);
    need(image.sha256()==fields.image.sha256 && image.image_base()==fields.image.image_base
        && image.image_size()==fields.image.image_size,"original image identity differs");
    const auto parent=declared_storage_owner(fields,member,budget);
    if(!parent)return {};
    // Metadata locates an exact declared ID; the parent still receives its full
    // native dependency/image proof, sharing this invocation's work ledger.
    auto result=function_storage_layout(model,image,*parent,control);
    need(result && std::ranges::find(result->internal_symbol_ids,member)!=result->internal_symbol_ids.end(),
        "The selected ID has no verified storage in the mapping");
    return result;
}
SwitchReproofResult reprove_switch_storage_v2(const Project& before,const Project& post,const PeImage& image,
    std::span<const SwitchReproofRoot> selected,SwitchProofBudget& budget) {
    ScopedSwitchProofBudget scope(budget);
    task_checkpoint(budget.control);
    need(!selected.empty(),"reproof requires existing strict v2 or comparison v1 roots");
    validate_switch_storage_features(before,budget.control);
    validate_switch_storage_features(post,budget.control);
    using Row=std::vector<std::string>;
    const auto roots=[&](const Project& p) {
        std::map<StableId,const Row*> result;
        for(const auto& doc:p.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows) {
            task_checkpoint(budget.control);
            if(row.size()!=6 || (row[1]!=kind && row[1]!=comparison_kind))continue;
            need(csv_size(row)<=4096,"The encoded verification CSV row exceeds 4,096 bytes");
            const auto j=parse(row[5],budget.control);
            need(j.is_object() && j.contains("owner_rva") && j.contains("storage_end"),"missing owner envelope fields");
            const auto start=number(j.at("owner_rva")),end=number(j.at("storage_end"));
            need(end>start && end-start<=65536,"invalid owner envelope");
            const bool comparison=row[1]==comparison_kind;
            need(j.contains("contract")==comparison,"The verification record kind differs from its stored type");
            if(comparison)need(j["contract"]==std::string(comparison_kind),"unknown comparison ownership contract");
            budget.memory(sizeof(Row*)+row[0].size()+128);
            need(result.emplace(row[0],&row).second,"duplicate reproof evidence identity");
        }
        return result;
    };
    const auto old_roots=roots(before),post_roots=roots(post);
    need(old_roots.size()==post_roots.size(),"The preceding operations changed the set of saved records to recheck");
    for(const auto& [id,row]:old_roots) {
        task_checkpoint(budget.control);
        const auto found=post_roots.find(id);
        need(found!=post_roots.end() && *found->second==*row,"The preceding operations changed a saved record to recheck");
    }
    std::set<StableId> selected_evidence,selected_owners;
    for(const auto& root:selected) {
        budget.owner_steps=0;budget.step();
        need(selected_evidence.insert(root.evidence_id).second && selected_owners.insert(root.owner_id).second,
            "An owner or verification record was selected twice for rechecking");
        const auto found=old_roots.find(root.evidence_id);
        need(found!=old_roots.end() && (*found->second)[2]==root.owner_id,"The owner and verification record selected for rechecking disagree");
        auto proposal=parse(root.detail,budget.control),old=parse((*found->second)[5],budget.control);
        need(proposal.is_object() && proposal.contains("dependency_digest") && proposal["dependency_digest"].is_string()
            && proposal["dependency_digest"].get<std::string>().empty(),"reproof requires empty dependency_digest placeholder");
        proposal.erase("dependency_digest");old.erase("dependency_digest");
        need(proposal==old,"Rechecking cannot change how the saved records depend on one another");
        budget.memory(root.detail.size()*64+16384);
    }
    reuse_context(budget,before,&image);reuse_context(budget,post,&image);
    std::shared_ptr<const CompletedSwitchProof> before_proof;
    std::string post_key;
    if(budget.reuse) {
        before_proof=completed(budget,switch_proof_input_key(before,budget));
        if(before_proof && !before_proof->image_complete)before_proof.reset();
        post_key=switch_proof_input_key(post,budget);
    }
    std::unique_ptr<Index> old_index;
    auto old_selection=SupportingSelection::Scan;
    budget.owner_steps=0;
    if(!before_proof) {
        old_index=make_index(before,budget,&image);
        old_selection=shared_selection(*old_index,old_roots.size(),budget);
    }
    budget.memory(sizeof(Index));Index post_index(post,budget,&image);
    // On a small model, only this exact completed BEFORE image proof admits indexed
    // POST closure; single-owner/non-reuse paths never inherit its startup work.
    const auto selection=shared_selection(post_index,old_roots.size(),budget,bool(before_proof));
    struct PostOutcome { Parsed parsed;std::string digest; };
    budget.memory(sizeof(std::pair<const StableId,PostOutcome>)+64);
    std::map<StableId,PostOutcome> selected_post;
    SwitchReproofResult result;
    // Old digest reuse is permitted only by a completed whole-BEFORE image
    // proof. POST outcomes remain owned, local dataflow on this exact model.
    for(const auto& [id,row]:old_roots) {
        budget.owner_steps=0;
        std::string old_digest;
        if(before_proof) {
            const auto found=std::ranges::find_if(before_proof->roots,[&](const auto& root){return root.storage.evidence_id==id;});
            need(found!=before_proof->roots.end() && found->storage.function_id==(*row)[2]
                && found->storage.comparison_only==((*row)[1]==comparison_kind),"completed BEFORE root differs");
            old_digest=found->storage.dependency_digest;++budget.reuse_before;
        } else {
            const auto old=relation(*old_index,(*row)[2],id,(*row)[5],budget);
            need(old.storage.comparison_only==((*row)[1]==comparison_kind),"The verification record kind differs from its stored type");
            old_digest=dependency(*old_index,old,budget,old_selection);
        }
        budget.owner_steps=0;
        auto after=relation(post_index,(*row)[2],id,(*row)[5],budget);
        need(after.storage.comparison_only==((*row)[1]==comparison_kind),"The verification record kind differs from its stored type");
        auto post_digest=dependency(post_index,after,budget,selection);
        if(old_digest!=post_digest) {
            budget.memory(sizeof(StableId)+id.size(),true);
            result.affected_evidence_ids.push_back(id);
            need(selected_evidence.contains(id),"affected strict v2 or comparison v1 root was not selected for reproof");
        }
        if(selected_evidence.contains(id)) {
            OwnedProofBytes node(budget,sizeof(std::pair<const StableId,PostOutcome>)+64);
            node.text(id);node.text(post_digest);node.add(owned_parsed_bytes(after,budget)-sizeof(Parsed));
            budget.memory(node.size());
            selected_post.emplace(id,PostOutcome{std::move(after),std::move(post_digest)});
        }
    }
    switch_proof_phase(budget,"reproof.closure.complete");
    if(budget.reuse)need(switch_proof_input_key(post,budget)==post_key,"POST model changed during reproof closure");
    for(const auto& root:selected) {
        budget.owner_steps=0;
        auto& outcome=selected_post.at(root.evidence_id);
        auto& parsed=outcome.parsed;
        // Selection topology/raw values were checked above; the only proposed
        // difference is the mandatory empty digest placeholder.
        parsed.json["dependency_digest"]="";parsed.storage.dependency_digest.clear();
        semantic(post_index,parsed,image,budget);++budget.reuse_post;
        parsed.json["dependency_digest"]=outcome.digest;
        auto ready=parsed.json.dump();auto row=*post_roots.at(root.evidence_id);row[5]=ready;
        need(csv_size(row)<=4096,"The encoded verification CSV row exceeds 4,096 bytes");
        need(parse(ready,budget.control)==parsed.json,"Normalizing the verification output changed the relation");
        budget.memory(sizeof(SwitchReproofRoot)+root.owner_id.size()+root.evidence_id.size()+ready.size(),true);
        result.updates.push_back({root.owner_id,root.evidence_id,std::move(ready)});
    }
    switch_proof_phase(budget,"reproof.selected.image.complete");
    task_checkpoint(budget.control);return result;
}
} // namespace detail

std::string prepare_function_switch_storage_v2(const Project& p,const PeImage& image,std::string_view owner,std::string_view text,const NativeTaskControl* control) {
    detail::SwitchProofBudget local;auto& budget=detail::acquire_switch_proof_budget(local,control);control=budget.control;
    budget.owner_steps=0;detail::task_checkpoint(control);
    detail::validate_switch_storage_features(p,control);
    budget.memory(sizeof(Index));Index index(p,budget,&image);const auto selection=shared_selection(index,1,budget);
    auto parsed=relation(index,owner,"preview",text,budget);
    need(!parsed.storage.comparison_only,"strict v2 preview cannot reinterpret a comparison contract");
    need(parsed.storage.dependency_digest.empty(),"preview requires empty dependency_digest placeholder");
    semantic(index,parsed,image,budget);parsed.json["dependency_digest"]=dependency(index,parsed,budget,selection);
    auto ready=parsed.json.dump();std::vector<std::string> row={std::string(36,'e'),std::string(kind),std::string(owner),std::string(36,'s'),"1",ready};
    need(csv_size(row)<=4096,"The encoded verification CSV row exceeds 4,096 bytes");
    // Reuse the byte proof tied to these immutable inputs: serialization must not
    // change any descriptor. Adoption/check/export independently replay it again.
    need(parse(ready,control)==parsed.json,"Normalizing the preview output changed the relation");
    detail::task_checkpoint(control);return ready;
}
std::string prepare_function_comparison_storage_v1(const Project& p,const PeImage& image,std::string_view owner,
    std::string_view text,const NativeTaskControl* control) {
    detail::SwitchProofBudget local;auto& budget=detail::acquire_switch_proof_budget(local,control);control=budget.control;
    budget.owner_steps=0;detail::task_checkpoint(control);
    detail::validate_switch_storage_features(p,control);
    budget.memory(sizeof(Index));Index index(p,budget,&image);const auto selection=shared_selection(index,1,budget);
    auto parsed=relation(index,owner,"preview",text,budget);
    need(parsed.storage.comparison_only,"Supply the versioned comparison descriptor to preview it");
    need(parsed.storage.dependency_digest.empty(),"preview requires empty dependency_digest placeholder");
    semantic(index,parsed,image,budget);parsed.json["dependency_digest"]=dependency(index,parsed,budget,selection);
    auto ready=parsed.json.dump();std::vector<std::string> row={std::string(36,'e'),std::string(comparison_kind),std::string(owner),std::string(36,'s'),"1",ready};
    need(csv_size(row)<=4096,"The encoded verification CSV row exceeds 4,096 bytes");
    need(parse(ready,control)==parsed.json,"Normalizing the preview output changed the relation");
    detail::task_checkpoint(control);return ready;
}
} // namespace diffzilla
