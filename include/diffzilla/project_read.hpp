#pragma once
#include "diffzilla/project_revision.hpp"
#include <array>
#include <functional>
#include <iterator>
#include <limits>
#include <span>
#include <ranges>
#include <type_traits>

namespace diffzilla {
namespace detail { struct ProjectReadAccess; struct ProjectRevisionMemo; }
enum class RecordKeyKind { None, Id, Path };

// An owning immutable row view. Iterators borrow the retained row storage.
// Contiguous compatibility rows and native chunks share the same read interface.
template<class T> class ProjectRecords : public std::ranges::view_interface<ProjectRecords<T>> {
public:
    class const_iterator {
        std::array<const void*,2*std::numeric_limits<std::size_t>::digits> pending_{};
        std::size_t pending_size_=0,position_=0;
        const void* source_=nullptr;
        const T* current_=nullptr;
        const T* limit_=nullptr;
        void (*advance_)(const_iterator&)=nullptr;
        friend class ProjectRecords;
        friend struct detail::ProjectReadAccess;
    public:
        using value_type=T;
        using reference=const T&;
        using pointer=const T*;
        using difference_type=std::ptrdiff_t;
        using iterator_category=std::forward_iterator_tag;
        const_iterator()=default;
        reference operator*() const noexcept { return *current_; }
        pointer operator->() const noexcept { return current_; }
        const_iterator& operator++() noexcept {
            ++position_;
            if(++current_==limit_) {
                if(advance_) advance_(*this);
                else { current_=nullptr;limit_=nullptr; }
            }
            return *this;
        }
        const_iterator operator++(int) noexcept { auto old=*this;++*this;return old; }
        bool operator==(const const_iterator& other) const noexcept { return source_==other.source_ && position_==other.position_; }
    };
private:
    struct Operations {
        void (*begin)(const void*,std::size_t,const_iterator&);
        const T& (*at)(const void*,std::size_t);
        const T* (*find)(const void*,std::string_view);
        RecordKeyKind kind;
        bool contiguous;
    };
    std::shared_ptr<const void> owner_;
    // Compatibility spans can keep a whole Project alive after family replacement.
    const Project* project_owner_ = nullptr;
    const void* source_=nullptr;
    std::size_t size_=0;
    const Operations* operations_=nullptr;
    friend struct detail::ProjectReadAccess;
public:
    ProjectRecords() noexcept=default;
    ProjectRecords(const ProjectRecords&) noexcept=default;
    ProjectRecords& operator=(const ProjectRecords&) noexcept=default;
    ProjectRecords(ProjectRecords&& other) noexcept { swap(other); }
    ProjectRecords& operator=(ProjectRecords&& other) noexcept {
        if(this!=&other) { ProjectRecords value(std::move(other));swap(value); }return *this;
    }
    void swap(ProjectRecords& other) noexcept {
        owner_.swap(other.owner_);
        std::swap(project_owner_, other.project_owner_);
        std::swap(source_, other.source_);
        std::swap(size_, other.size_);
        std::swap(operations_, other.operations_);
    }
    std::size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return !size_; }
    const T& at(std::size_t index) const {
        if(index>=size_) throw std::out_of_range("Project record index exceeds view size");
        return operations_->at(source_,index);
    }
    const T& operator[](std::size_t index) const { return at(index); }
    const T& front() const { return at(0); }
    const T& back() const { return at(size_-1); }
    bool has_id_index() const noexcept { return operations_ && operations_->kind==RecordKeyKind::Id; }
    bool has_key_index() const noexcept { return operations_ && operations_->find; }
    const T* find_key(std::string_view key) const {
        if(!has_key_index()) throw ValidationError("Project row view has no key index");
        return operations_->find(source_,key);
    }
    const T* find_id(std::string_view id) const {
        if(!has_id_index()) throw ValidationError("Project row view has no stable-ID index");
        return find_key(id);
    }
    const_iterator begin() const {
        const_iterator value;value.source_=source_;
        if(size_) operations_->begin(source_,size_,value);
        return value;
    }
    const_iterator end() const noexcept { const_iterator value;value.source_=source_;value.position_=size_;return value; }
};
struct ProjectReadWork { std::uint64_t legacy_materializations=0; };

// Rows found by name, in record order within one name.
struct ProjectNameIndex {
    std::vector<std::pair<std::string_view,const ProjectSymbol*>> symbols;
    std::vector<std::pair<std::string_view,const std::vector<std::string>*>> aliases;
    std::vector<std::pair<std::string_view,const FoldMember*>> fold_members;
    std::vector<std::pair<std::string_view,std::string_view>> enabled_emissions; // Unit, member.
    // Only in the fixed index, which has every row. Placed symbols by the module of their contribution;
    // symbols and contributions by stable ID, for rows that have no ID index of their own; symbols that
    // evidence says own comparison or switch storage.
    std::vector<std::pair<std::string_view,const ProjectSymbol*>> symbols_by_module;
    std::vector<std::pair<std::string_view,const ProjectSymbol*>> symbol_ids;
    std::vector<std::pair<std::string_view,const Contribution*>> contribution_ids;
    std::vector<std::string_view> storage_evidence_symbols;
    // Fold groups that an enabled emission's member belongs to, by the group's contribution.
    std::vector<std::pair<std::string_view,const FoldGroup*>> active_fold_groups;
    // The other families by stable ID, for the same reason as symbol_ids.
    std::vector<std::pair<std::string_view,const ProjectReference*>> reference_ids;
    std::vector<std::pair<std::string_view,const OpaqueType*>> type_ids;
    std::vector<std::pair<std::string_view,const FoldGroup*>> fold_group_ids;
    std::vector<std::pair<std::string_view,const FoldMember*>> fold_member_ids;
    std::vector<std::pair<std::string_view,const FoldEmission*>> fold_emission_ids;
    // Weak aliases the link sees: a module-scoped weak-external-v1 record whose module owns no contributions (a
    // library member such as OLDNAMES.LIB's open.obj). Sorted by alias name. The fixed index has every one; a
    // filtered index has those whose alias name passes.
    struct LinkAlias {
        std::string name;
        StableId default_id;
        std::string default_name;
        StableId module_id;
    };
    std::vector<LinkAlias> link_aliases;
};
template<class T> auto rows_named(const std::vector<std::pair<std::string_view,T>>& rows,std::string_view name) {
    return std::ranges::equal_range(rows,name,{},[](const auto& row) { return row.first; });
}
// One row by stable ID: through the rows' own index, else the project's fixed index (pass the
// view's own family with the index from the same view), else by reading the rows.
template<class T> constexpr bool name_indexed_by_id=std::is_same_v<T,ProjectSymbol>||std::is_same_v<T,Contribution>
    ||std::is_same_v<T,ProjectReference>||std::is_same_v<T,OpaqueType>||std::is_same_v<T,FoldGroup>
    ||std::is_same_v<T,FoldMember>||std::is_same_v<T,FoldEmission>;
template<class T> const T* find_by_id(const ProjectNameIndex* index,const ProjectRecords<T>& rows,std::string_view id) {
    if(rows.has_id_index()) return rows.find_id(id);
    if constexpr(name_indexed_by_id<T>) if(index) {
        const auto& ids=[&]() -> const std::vector<std::pair<std::string_view,const T*>>& {
            if constexpr(std::is_same_v<T,ProjectSymbol>) return index->symbol_ids;
            else if constexpr(std::is_same_v<T,Contribution>) return index->contribution_ids;
            else if constexpr(std::is_same_v<T,ProjectReference>) return index->reference_ids;
            else if constexpr(std::is_same_v<T,OpaqueType>) return index->type_ids;
            else if constexpr(std::is_same_v<T,FoldGroup>) return index->fold_group_ids;
            else if constexpr(std::is_same_v<T,FoldMember>) return index->fold_member_ids;
            else return index->fold_emission_ids;
        }();
        const auto found=rows_named(ids,id);
        return found.empty() ? nullptr : found.begin()->second;
    }
    for(const auto& row:rows) if(row.id==id) return &row;
    return nullptr;
}

// A retained, structurally validated model read capability. seal() is an
// explicit copying conversion; retained compatibility rows stay contiguous.
// materialize() explicitly creates the mutable legacy Project representation.
class ProjectReadView {
    struct HeaderOperations {
        const std::string& (*id)(const void*);
        const std::string& (*name)(const void*);
        const ProjectImage& (*image)(const void*);
        const std::filesystem::path& (*root)(const void*);
        const ProjectOriginFiles& (*files)(const void*);
        const std::string& (*digest)(const void*);
        unsigned (*schema)(const void*);
        const std::map<std::string,unsigned>& (*features)(const void*);
        const std::string& (*toolchain)(const void*);
        const DiffConfiguration& (*diff_configuration)(const void*);
        const std::string& (*mapping_digest)(const void*);
    };
    struct Counters;
    std::shared_ptr<const void> header_owner_;
    const void* header_=nullptr;
    const HeaderOperations* header_operations_=nullptr;
    const Project* contiguous_=nullptr;
    std::optional<ProjectRevision> revision_;
    std::shared_ptr<Counters> counters_;
    std::shared_ptr<detail::ProjectRevisionMemo> memo_;
    bool validated_=false;
    ProjectRecords<LogicalSection> sections_;
    ProjectRecords<Module> modules_;
    ProjectRecords<Contribution> contributions_;
    ProjectRecords<ProjectSymbol> symbols_;
    ProjectRecords<ProjectReference> references_;
    ProjectRecords<OpaqueType> types_;
    ProjectRecords<Diagnostic> diagnostics_;
    ProjectRecords<CsvDocument> extra_tables_;
    ProjectRecords<FoldGroup> fold_groups_;
    ProjectRecords<FoldMember> fold_members_;
    ProjectRecords<ComparisonUnit> comparison_units_;
    ProjectRecords<FoldEmission> fold_emissions_;
    ProjectRecords<FoldReferenceChoice> fold_choices_;
    void require_source() const;
    friend struct detail::ProjectReadAccess;
public:
    ProjectReadView() noexcept=default;
    ProjectReadView(const ProjectReadView&) noexcept=default;
    ProjectReadView& operator=(const ProjectReadView&) noexcept=default;
    ProjectReadView(ProjectReadView&&) noexcept;
    ProjectReadView& operator=(ProjectReadView&&) noexcept;
    void swap(ProjectReadView&) noexcept;
    static ProjectReadView retain(ProjectRevision);
    static ProjectReadView seal(ProjectRevision);
    bool valid() const noexcept { return header_!=nullptr; }
    bool structurally_validated() const noexcept { return valid() && validated_; }
    const Project* contiguous_project() const noexcept { return contiguous_; }
    const ProjectRevision* contiguous_revision() const noexcept { return revision_?&*revision_:nullptr; }
    const std::string& id() const { require_source();return header_operations_->id(header_); }
    const std::string& name() const { require_source();return header_operations_->name(header_); }
    const ProjectImage& image() const { require_source();return header_operations_->image(header_); }
    const std::filesystem::path& root() const { require_source();return header_operations_->root(header_); }
    const ProjectOriginFiles& files() const { require_source();return header_operations_->files(header_); }
    const std::string& digest() const { require_source();return header_operations_->digest(header_); }
    unsigned schema_version() const { require_source();return header_operations_->schema(header_); }
    const std::map<std::string,unsigned>& required_features() const { require_source();return header_operations_->features(header_); }
    const std::string& toolchain() const { require_source();return header_operations_->toolchain(header_); }
    const DiffConfiguration& diff_configuration() const { require_source();return header_operations_->diff_configuration(header_); }
    const std::string& mapping_digest() const { require_source();return header_operations_->mapping_digest(header_); }
    ProjectRecords<LogicalSection> sections() const noexcept { return sections_; }
    ProjectRecords<Module> modules() const noexcept { return modules_; }
    ProjectRecords<Contribution> contributions() const noexcept { return contributions_; }
    ProjectRecords<ProjectSymbol> symbols() const noexcept { return symbols_; }
    ProjectRecords<ProjectReference> references() const noexcept { return references_; }
    ProjectRecords<OpaqueType> types() const noexcept { return types_; }
    ProjectRecords<Diagnostic> diagnostics() const noexcept { return diagnostics_; }
    ProjectRecords<CsvDocument> extra_tables() const noexcept { return extra_tables_; }
    ProjectRecords<FoldGroup> fold_groups() const noexcept { return fold_groups_; }
    ProjectRecords<FoldMember> fold_members() const noexcept { return fold_members_; }
    ProjectRecords<ComparisonUnit> comparison_units() const noexcept { return comparison_units_; }
    ProjectRecords<FoldEmission> fold_emissions() const noexcept { return fold_emissions_; }
    ProjectRecords<FoldReferenceChoice> fold_choices() const noexcept { return fold_choices_; }
    Project materialize() const;
    ProjectReadWork work_stats() const noexcept;
    // Built once for these rows and shared by the views holding them. Null when some of the rows are
    // borrowed from a project that can still change in place, since the index would go stale.
    std::shared_ptr<const ProjectNameIndex> fixed_name_index() const;
    // Only the rows whose name passes, read now. For a borrowed view, or a few names.
    ProjectNameIndex name_index_where(const std::function<bool(std::string_view)>& keep) const;
};
// Implemented by diffzilla_project. Reads/recovery/validation retain the existing
// metadata rules; private parsed rows move directly into owning native tables.
ProjectReadView load_project_read_view(const std::filesystem::path&, const NativeTaskControl* = nullptr);
}
