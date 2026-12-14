#pragma once
#include "diffzilla/project_read.hpp"
#include "indexed_record_table.hpp"
#include <array>
#include <atomic>
#include <mutex>
namespace diffzilla::diff { struct ProjectReplicaRoutes; }
namespace diffzilla::detail {
// Descendant revisions can find live routes by input digest without keeping each other's records alive.
struct ReplicaRouteRetention {
    std::timed_mutex mutex;
    std::array<std::shared_ptr<const diff::ProjectReplicaRoutes>, 2> recent;
    std::array<std::multimap<std::string, std::weak_ptr<const diff::ProjectReplicaRoutes>>, 2> by_input;
};
struct ProjectRevisionMemo {
    ProjectRevisionMemo() = default;
    explicit ProjectRevisionMemo(std::shared_ptr<ReplicaRouteRetention> cache) : replica_cache(std::move(cache)) {}
    std::shared_ptr<ReplicaRouteRetention> replica_cache = std::make_shared<ReplicaRouteRetention>();
    std::array<std::shared_ptr<const diff::ProjectReplicaRoutes>, 2> replica_routes;
    std::array<std::atomic<std::weak_ptr<const diff::ProjectReplicaRoutes>>, 2> replica_routes_in_use;
};
// The mappings this thread has materialized from any view. Work that runs on one thread compares it before and
// after; the count every copy of a view shares also counts other threads.
std::uint64_t materializations_on_this_thread() noexcept;
class ParsedProjectInput;
class ProjectReadBackingSink;
struct ProjectReadFields {
    const std::string& id;
    const std::string& name;
    const ProjectImage& image;
    const std::filesystem::path& root;
    const ProjectOriginFiles& files;
    const std::string& digest;
    unsigned schema_version;
    const std::map<std::string,unsigned>& required_features;
    const std::string& toolchain;
    const DiffConfiguration& diff_configuration;
    const std::string& mapping_digest;
    ProjectRecords<LogicalSection> sections;
    ProjectRecords<Module> modules;
    ProjectRecords<Contribution> contributions;
    ProjectRecords<ProjectSymbol> symbols;
    ProjectRecords<ProjectReference> references;
    ProjectRecords<OpaqueType> types;
    ProjectRecords<Diagnostic> diagnostics;
    ProjectRecords<CsvDocument> extra_tables;
    ProjectRecords<FoldGroup> fold_groups;
    ProjectRecords<FoldMember> fold_members;
    ProjectRecords<ComparisonUnit> comparison_units;
    ProjectRecords<FoldEmission> fold_emissions;
    ProjectRecords<FoldReferenceChoice> fold_choices;
    explicit ProjectReadFields(const ProjectReadView& view)
        : id(view.id()),name(view.name()),image(view.image()),root(view.root()),files(view.files()),
          digest(view.digest()),schema_version(view.schema_version()),required_features(view.required_features()),
          toolchain(view.toolchain()),diff_configuration(view.diff_configuration()),mapping_digest(view.mapping_digest()),
          sections(view.sections()),
          modules(view.modules()),
          contributions(view.contributions()),
          symbols(view.symbols()),
          references(view.references()),
          types(view.types()),
          diagnostics(view.diagnostics()),
          extra_tables(view.extra_tables()),
          fold_groups(view.fold_groups()),
          fold_members(view.fold_members()),
          comparison_units(view.comparison_units()),
          fold_emissions(view.fold_emissions()),
          fold_choices(view.fold_choices()) {}
};
struct ProjectReadAccess {
    template<class T> static bool is_contiguous(const ProjectRecords<T>& rows) noexcept {
        return rows.operations_ && rows.operations_->contiguous;
    }
    template<class T> static const T* contiguous_data(const ProjectRecords<T>& rows) noexcept {
        return is_contiguous(rows)?static_cast<const T*>(rows.source_):nullptr;
    }
    template<class T> static bool same_rows(const ProjectRecords<T>& a,const ProjectRecords<T>& b) noexcept {
        return a.source_==b.source_ && a.size_==b.size_ && a.operations_==b.operations_;
    }
    // Identity proves unchanged contents only for retained immutable rows:
    // borrowed mutable inputs can change in place at the same address.
    template<class T> static bool same_retained_rows(const ProjectRecords<T>& a,const ProjectRecords<T>& b) noexcept {
        return same_rows(a,b) && retained(a);
    }
    template<class T> static bool retained(const ProjectRecords<T>& rows) noexcept { return bool(rows.owner_); }
    struct WeakRows {
        std::weak_ptr<const void> owner;
        const void* source=nullptr;
        const void* operations=nullptr;
        std::size_t size=0;
        template<class T> bool matches(const ProjectRecords<T>& rows) const noexcept {
            const auto locked=owner.lock();
            return locked && locked==rows.owner_ && source==rows.source_ && operations==rows.operations_ && size==rows.size_;
        }
    };
    template<class T> static WeakRows weak_rows(const ProjectRecords<T>& rows) noexcept {
        return {rows.owner_,rows.source_,rows.operations_,rows.size_};
    }
    // A revision's header and every family without keeping them alive. It matches a later view only while the
    // same immutable records are still alive, so the address cannot have been reused by a different revision.
    // Empty families match any empty family.
    struct WeakSource {
        std::weak_ptr<const void> header_owner;
        const void* header=nullptr;
        const void* header_operations=nullptr;
        std::array<WeakRows,13> rows;
        bool valid=false;
        bool matches(const ProjectReadView& view) const noexcept {
            if (!valid || !view.valid()) return false;
            const auto owner=header_owner.lock();
            if (!owner || owner!=view.header_owner_ || header!=view.header_ || header_operations!=view.header_operations_)
                return false;
            std::size_t at=0;
            bool same=true;
            for_each_family(view,[&](const auto& family) {
                const auto& weak=rows[at++];
                same=same && ((!weak.size && !family.size_) || weak.matches(family));
            });
            return same;
        }
    };
    // Empty unless the header and every nonempty family are retained immutable records.
    static WeakSource weak_source(const ProjectReadView& view) noexcept {
        WeakSource out;
        if (!view.valid() || !view.header_owner_) return out;
        bool retained_rows=true;
        std::size_t at=0;
        for_each_family(view,[&](const auto& family) {
            retained_rows=retained_rows && (!family.size_ || retained(family));
            out.rows[at++]=weak_rows(family);
        });
        if (!retained_rows) return {};
        out.header_owner=view.header_owner_;
        out.header=view.header_;
        out.header_operations=view.header_operations_;
        out.valid=true;
        return out;
    }
    template<class F> static void for_each_family(const ProjectReadView& v,F&& f) {
        f(v.sections_);f(v.modules_);f(v.contributions_);f(v.symbols_);f(v.references_);f(v.types_);f(v.diagnostics_);
        f(v.extra_tables_);f(v.fold_groups_);f(v.fold_members_);f(v.comparison_units_);f(v.fold_emissions_);f(v.fold_choices_);
    }
    static bool same_retained_header(const ProjectReadView& a,const ProjectReadView& b) noexcept {
        return a.header_owner_ && b.header_owner_ && a.header_==b.header_ && a.header_operations_==b.header_operations_;
    }
    static const std::shared_ptr<ProjectRevisionMemo>& memo(const ProjectReadView& view) noexcept {
        return view.memo_;
    }
    static bool same_source(const ProjectReadView& a,const ProjectReadView& b) noexcept {
        return a.valid() && b.valid() && a.header_==b.header_ && a.header_operations_==b.header_operations_
            && same_rows(a.sections_,b.sections_)
            && same_rows(a.modules_,b.modules_)
            && same_rows(a.contributions_,b.contributions_)
            && same_rows(a.symbols_,b.symbols_)
            && same_rows(a.references_,b.references_)
            && same_rows(a.types_,b.types_)
            && same_rows(a.diagnostics_,b.diagnostics_)
            && same_rows(a.extra_tables_,b.extra_tables_)
            && same_rows(a.fold_groups_,b.fold_groups_)
            && same_rows(a.fold_members_,b.fold_members_)
            && same_rows(a.comparison_units_,b.comparison_units_)
            && same_rows(a.fold_emissions_,b.fold_emissions_)
            && same_rows(a.fold_choices_,b.fold_choices_)
            ;
    }
    static void visit_backing(const ProjectReadView&, ProjectReadBackingSink&, const NativeTaskControl*);
    static ProjectReadView borrow(const Project&);
    static ProjectReadView retain(ProjectRevision);
    static ProjectReadView seal(ProjectRevision);
    static ProjectReadView adopt(ParsedProjectInput, const NativeTaskControl*);

    // Revision editing. Families are replaced independently; any replacement
    // makes the view non-contiguous while unchanged families keep their owners.
    template<class T> static ProjectRecords<T>& family(ProjectReadView&) noexcept;
    template<class T> static const ProjectRecords<T>& family(const ProjectReadView&) noexcept;
    static void detach_contiguous(ProjectReadView&);
    // The Project must never escape: it owns the header and any family spans taken from it.
    static void set_header(ProjectReadView&, std::shared_ptr<const Project>);
    // Give the Project that owns the rows, when one does, so its memory can be measured.
    template<class T> static ProjectRecords<T> owned_rows(std::span<const T>, std::shared_ptr<const void> owner,
                                                          const Project* project_owner = nullptr);
    template<class T> static ProjectRecords<T> indexed_rows(std::shared_ptr<const IndexedRecordTable<T>>);
    // Null unless the rows are a stable-ID native table.
    template<class T> static const IndexedRecordTable<T>* indexed_storage(const ProjectRecords<T>&) noexcept;
    // A validated revision over a private immutable model that never escaped.
    static ProjectRevision revision(std::shared_ptr<const Project>) noexcept;
    // The retained contiguous revision's owner, or null for table-backed views.
    static std::shared_ptr<const Project> revision_project(const ProjectReadView& view) noexcept {
        return view.revision_ ? view.revision_->project_ : nullptr;
    }
private:
    template<class T,class Storage,RecordKeyKind Kind> static const typename ProjectRecords<T>::Operations& native_operations();
    template<class Header> static const ProjectReadView::HeaderOperations& headers();
    template <class T>
    static ProjectRecords<T> span(std::span<const T>, std::shared_ptr<const void> = {}, const Project* = nullptr);
    template <class T>
    static void visit_family_backing(const ProjectRecords<T>&, ProjectReadBackingSink&, const NativeTaskControl*);
    template<class T,class Storage,RecordKeyKind Kind> static ProjectRecords<T> native(std::shared_ptr<const Storage>);
    template<class T> static void descend(const void*,typename ProjectRecords<T>::const_iterator&);
    template<class T> static void advance(typename ProjectRecords<T>::const_iterator&);
};
}
