#include "native_project_input.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/project_read.hpp"
#include "project_read_access.hpp"
#include "project_read_backing.hpp"
#include "indexed_record_table.hpp"
#include "json.hpp"
#include <atomic>
#include <algorithm>
#include <mutex>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {
// Holds the rows it points into, so an address can't be reused by other rows while the entry lives.
struct NameIndexEntry {
    ProjectRecords<ProjectSymbol> symbols;
    ProjectRecords<CsvDocument> tables;
    ProjectRecords<FoldMember> members;
    ProjectRecords<FoldEmission> emissions;
    ProjectRecords<Contribution> contributions;
    ProjectRecords<FoldGroup> groups;
    ProjectRecords<ProjectReference> references;
    ProjectRecords<OpaqueType> types;
    std::shared_ptr<const ProjectNameIndex> index;
};
bool has_replica_feature(const std::map<std::string, unsigned>& features)
{
    return std::ranges::any_of(features, [](const auto& feature) { return feature.first == "replicated-definitions"; });
}
thread_local std::uint64_t thread_materializations = 0;
}
namespace detail {
std::uint64_t materializations_on_this_thread() noexcept { return thread_materializations; }
}
// Copies of a view share this, including the edited revisions made from it, which hold other rows.
struct ProjectReadView::Counters {
    std::atomic<std::uint64_t> materializations{0};
    std::mutex names_mutex;
    std::vector<NameIndexEntry> names;
};
namespace {
struct ReadHeader {
    std::string id,name;
    ProjectImage image;
    std::filesystem::path root;
    ProjectOriginFiles files;
    std::string digest;
    unsigned schema_version;
    std::map<std::string,unsigned> required_features;
    std::string toolchain;
    DiffConfiguration diff_configuration;
    std::string mapping_digest;
    explicit ReadHeader(const Project& p):id(p.id),name(p.name),image(p.image),root(p.root),files(p.files),digest(p.digest),
        schema_version(p.schema_version),required_features(p.required_features),toolchain(p.toolchain),
        diff_configuration(p.diff_configuration),mapping_digest(p.mapping_digest) {}
    explicit ReadHeader(Project&& p):id(std::move(p.id)),name(std::move(p.name)),image(std::move(p.image)),
        root(std::move(p.root)),files(std::move(p.files)),digest(std::move(p.digest)),schema_version(p.schema_version),
        required_features(std::move(p.required_features)),toolchain(std::move(p.toolchain)),
        diff_configuration(std::move(p.diff_configuration)),mapping_digest(std::move(p.mapping_digest)) {}
};
[[maybe_unused]] auto backing_schema(const ReadHeader& value)
{
    const auto& [id, name, image, root, files, digest, schema, features, toolchain, settings, mapping] = value;
    return std::tie(id, name, image, root, files, digest, schema, features, toolchain, settings, mapping);
}
[[maybe_unused]] auto backing_schema(const detail::ProjectReadFields& value)
{
    const auto& [id, name, image, root, files, digest, schema, features, toolchain, settings, mapping, sections,
                 modules, contributions, symbols, references, types, diagnostics, extra, groups, members, units,
                 emissions, choices] = value;
    return std::tie(id, name, image, root, files, digest, schema, features, toolchain, settings, mapping, sections,
                    modules, contributions, symbols, references, types, diagnostics, extra, groups, members, units,
                    emissions, choices);
}
struct DocumentKey { std::string_view operator()(const CsvDocument& table) const noexcept { return table.path; } };
}
namespace detail {
template<class Header> const ProjectReadView::HeaderOperations& ProjectReadAccess::headers() {
    static const ProjectReadView::HeaderOperations operations{
        [](const void* p)->const std::string& { return static_cast<const Header*>(p)->id; },
        [](const void* p)->const std::string& { return static_cast<const Header*>(p)->name; },
        [](const void* p)->const ProjectImage& { return static_cast<const Header*>(p)->image; },
        [](const void* p)->const std::filesystem::path& { return static_cast<const Header*>(p)->root; },
        [](const void* p)->const ProjectOriginFiles& { return static_cast<const Header*>(p)->files; },
        [](const void* p)->const std::string& { return static_cast<const Header*>(p)->digest; },
        [](const void* p)->unsigned { return static_cast<const Header*>(p)->schema_version; },
        [](const void* p)->const std::map<std::string,unsigned>& { return static_cast<const Header*>(p)->required_features; },
        [](const void* p)->const std::string& { return static_cast<const Header*>(p)->toolchain; },
        [](const void* p)->const DiffConfiguration& { return static_cast<const Header*>(p)->diff_configuration; },
        [](const void* p)->const std::string& { return static_cast<const Header*>(p)->mapping_digest; }
    };
    return operations;
}
template <class T>
ProjectRecords<T> ProjectReadAccess::span(std::span<const T> rows, std::shared_ptr<const void> owner,
                                          const Project* project_owner)
{
    using View=ProjectRecords<T>;
    static const typename View::Operations operations{
        [](const void* p,std::size_t size,typename View::const_iterator& cursor) {
            cursor.current_=static_cast<const T*>(p);cursor.limit_=cursor.current_+size;
        },
        [](const void* p,std::size_t index)->const T& { return static_cast<const T*>(p)[index]; },
        nullptr,RecordKeyKind::None,true
    };
    View result;
    result.owner_ = std::move(owner);
    result.project_owner_ = project_owner;
    result.source_ = rows.data();
    result.size_ = rows.size();
    result.operations_ = &operations;
    return result;
}
template<class T> void ProjectReadAccess::descend(const void* token,typename ProjectRecords<T>::const_iterator& cursor) {
    const auto* node=static_cast<const typename RecordTableAccess::Node<T>*>(token);
    while(!node->leaf()) {
        cursor.pending_[cursor.pending_size_++]=node->children().right.get();node=node->children().left.get();
    }
    cursor.current_=node->rows().data();cursor.limit_=cursor.current_+node->rows().size();
}
template<class T> void ProjectReadAccess::advance(typename ProjectRecords<T>::const_iterator& cursor) {
    if(cursor.pending_size_) descend<T>(cursor.pending_[--cursor.pending_size_],cursor);
    else { cursor.current_=nullptr;cursor.limit_=nullptr; }
}
template<class T,class Storage,RecordKeyKind Kind> const typename ProjectRecords<T>::Operations& ProjectReadAccess::native_operations() {
    using View=ProjectRecords<T>;
    static const typename View::Operations operations{
        [](const void* p,std::size_t,typename View::const_iterator& cursor) {
            const auto& source=*static_cast<const Storage*>(p);
            const auto& rows=[&]() -> const RecordTable<T>& {
                if constexpr(requires { source.records(); }) return source.records();else return source;
            }();
            if(const auto* root=RecordTableAccess::root(rows)) descend<T>(root,cursor);
            cursor.advance_=&advance<T>;
        },
        [](const void* p,std::size_t index)->const T& { return static_cast<const Storage*>(p)->at(index); },
        []() -> const T*(*)(const void*,std::string_view) {
            if constexpr(Kind!=RecordKeyKind::None)
                return +[](const void* p,std::string_view key)->const T* { return static_cast<const Storage*>(p)->find(key); };
            else return nullptr;
        }(),Kind,false
    };
    return operations;
}
template<class T,class Storage,RecordKeyKind Kind> ProjectRecords<T> ProjectReadAccess::native(std::shared_ptr<const Storage> storage) {
    ProjectRecords<T> result;result.source_=storage.get();result.size_=storage->size();result.owner_=std::move(storage);
    result.operations_=&native_operations<T,Storage,Kind>();return result;
}
template<class T> ProjectRecords<T>& ProjectReadAccess::family(ProjectReadView& view) noexcept {
    if constexpr(std::is_same_v<T,LogicalSection>) return view.sections_;
    else if constexpr(std::is_same_v<T,Module>) return view.modules_;
    else if constexpr(std::is_same_v<T,Contribution>) return view.contributions_;
    else if constexpr(std::is_same_v<T,ProjectSymbol>) return view.symbols_;
    else if constexpr(std::is_same_v<T,ProjectReference>) return view.references_;
    else if constexpr(std::is_same_v<T,OpaqueType>) return view.types_;
    else if constexpr(std::is_same_v<T,Diagnostic>) return view.diagnostics_;
    else if constexpr(std::is_same_v<T,CsvDocument>) return view.extra_tables_;
    else if constexpr(std::is_same_v<T,FoldGroup>) return view.fold_groups_;
    else if constexpr(std::is_same_v<T,FoldMember>) return view.fold_members_;
    else if constexpr(std::is_same_v<T,ComparisonUnit>) return view.comparison_units_;
    else if constexpr(std::is_same_v<T,FoldEmission>) return view.fold_emissions_;
    else return view.fold_choices_;
}
template<class T> const ProjectRecords<T>& ProjectReadAccess::family(const ProjectReadView& view) noexcept {
    return family<T>(const_cast<ProjectReadView&>(view));
}
void ProjectReadAccess::detach_contiguous(ProjectReadView& view) {
    if (view.memo_) view.memo_=std::make_shared<ProjectRevisionMemo>(view.memo_->replica_cache);
    view.contiguous_=nullptr;view.revision_.reset();
}
void ProjectReadAccess::set_header(ProjectReadView& view,std::shared_ptr<const Project> project) {
    if (!has_replica_feature(project->required_features)) view.memo_.reset();
    else if (view.memo_)
        view.memo_=std::make_shared<ProjectRevisionMemo>(view.memo_->replica_cache);
    else view.memo_=std::make_shared<ProjectRevisionMemo>();
    view.header_=project.get();view.header_operations_=&headers<Project>();view.header_owner_=std::move(project);
}
template<class T> ProjectRecords<T> ProjectReadAccess::owned_rows(std::span<const T> rows,std::shared_ptr<const void> owner,const Project* project_owner) {
    return span<T>(rows,std::move(owner),project_owner);
}
template<class T> ProjectRecords<T> ProjectReadAccess::indexed_rows(std::shared_ptr<const IndexedRecordTable<T>> table) {
    return native<T,IndexedRecordTable<T>,RecordKeyKind::Id>(std::move(table));
}
template<class T> const IndexedRecordTable<T>* ProjectReadAccess::indexed_storage(const ProjectRecords<T>& rows) noexcept {
    return rows.operations_==&native_operations<T,IndexedRecordTable<T>,RecordKeyKind::Id>()
        ? static_cast<const IndexedRecordTable<T>*>(rows.source_) : nullptr;
}
ProjectRevision ProjectReadAccess::revision(std::shared_ptr<const Project> project) noexcept { return ProjectRevision(std::move(project)); }
#define DIFFZILLA_READ_FAMILY(T) \
    template ProjectRecords<T>& ProjectReadAccess::family<T>(ProjectReadView&) noexcept; \
    template const ProjectRecords<T>& ProjectReadAccess::family<T>(const ProjectReadView&) noexcept; \
    template ProjectRecords<T> ProjectReadAccess::owned_rows<T>(std::span<const T>,std::shared_ptr<const void>,const Project*);
#define DIFFZILLA_READ_INDEXED(T) DIFFZILLA_READ_FAMILY(T) \
    template ProjectRecords<T> ProjectReadAccess::indexed_rows<T>(std::shared_ptr<const IndexedRecordTable<T>>); \
    template const IndexedRecordTable<T>* ProjectReadAccess::indexed_storage<T>(const ProjectRecords<T>&) noexcept;
DIFFZILLA_READ_INDEXED(LogicalSection)
DIFFZILLA_READ_INDEXED(Module) DIFFZILLA_READ_INDEXED(Contribution) DIFFZILLA_READ_INDEXED(ProjectSymbol)
    DIFFZILLA_READ_INDEXED(ProjectReference) DIFFZILLA_READ_INDEXED(OpaqueType) DIFFZILLA_READ_FAMILY(Diagnostic)
        DIFFZILLA_READ_FAMILY(CsvDocument) DIFFZILLA_READ_INDEXED(FoldGroup) DIFFZILLA_READ_INDEXED(FoldMember)
            DIFFZILLA_READ_INDEXED(ComparisonUnit) DIFFZILLA_READ_INDEXED(FoldEmission)
                DIFFZILLA_READ_INDEXED(FoldReferenceChoice)
#undef DIFFZILLA_READ_INDEXED
#undef DIFFZILLA_READ_FAMILY
                    namespace
{
    template <bool Payload, class T>
    void backing_tree(const RecordTable<T>& table, ProjectReadBackingSink& sink, const NativeTaskControl* control)
    {
        const auto visit = [&](const auto& self, const auto* node) -> void {
            if (!node)
                return;
            task_checkpoint(control);
            using Node = std::remove_cvref_t<decltype(*node)>;
            std::uint64_t bytes = sizeof(Node) + 64; // Shared control/alignment convention.
            if (node->leaf()) {
                const auto capacity = node->rows().capacity();
                if (capacity > (UINT64_MAX - bytes) / sizeof(T))
                    throw ValidationError("Project backing charge overflow");
                bytes += capacity * sizeof(T);
            }
            if (!sink.block(node, bytes))
                return;
            if (node->leaf()) {
                if constexpr (Payload)
                    for (const auto& row : node->rows()) {
                        task_checkpoint(control);
                        sink.record(row);
                    }
            } else {
                self(self, node->children().left.get());
                self(self, node->children().right.get());
            }
        };
        visit(visit, RecordTableAccess::root(table));
    }
}
template <class T>
void ProjectReadAccess::visit_family_backing(const ProjectRecords<T>& rows, ProjectReadBackingSink& sink,
                                             const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (!rows.owner_ || !rows.operations_)
        throw ValidationError("Project backing charge requires owning record storage");
    if (rows.operations_->contiguous) {
        // A span may retain a whole legacy Project, including rows no longer
        // visible in the current revision. Never charge just the visible span.
        if (!rows.project_owner_)
            throw ValidationError("Project record backing provider is unknown");
        if (sink.block(rows.project_owner_, sizeof(Project) + 64))
            sink.model(*rows.project_owner_);
        return;
    }
    const auto indexed = [&]<class Storage, RecordKeyKind Kind>() {
        if (rows.operations_ != &native_operations<T, Storage, Kind>())
            return false;
        const auto& source = *static_cast<const Storage*>(rows.source_);
        if (sink.block(rows.source_, sizeof(Storage) + 64)) {
            backing_tree<true>(source.records(), sink, control);
            // Keys, locators and parent edges are non-owning. Charge their
            // actual trees/capacities, without following borrowed row pointers.
            backing_tree<false>(source.identity_entries(), sink, control);
            backing_tree<false>(source.parent_entries(), sink, control);
        }
        return true;
    };
    if constexpr (std::is_same_v<T, Diagnostic>) {
        using Storage = RecordTable<T>;
        if (rows.operations_ != &native_operations<T, Storage, RecordKeyKind::None>())
            throw ValidationError("Project record backing provider is unknown");
        if (sink.block(rows.source_, sizeof(Storage) + 64))
            backing_tree<true>(*static_cast<const Storage*>(rows.source_), sink, control);
    } else if constexpr (std::is_same_v<T, CsvDocument>) {
        if (!indexed.template operator()<IndexedRecordTable<T, DocumentKey>, RecordKeyKind::Path>())
            throw ValidationError("Project record backing provider is unknown");
    } else if (!indexed.template operator()<IndexedRecordTable<T>, RecordKeyKind::Id>())
        throw ValidationError("Project record backing provider is unknown");
}
void ProjectReadAccess::visit_backing(const ProjectReadView& view, ProjectReadBackingSink& sink,
                                      const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (!view.structurally_validated() || !view.header_owner_)
        throw ValidationError("Project backing charge requires an owning validated source");
    if (view.header_operations_ == &headers<Project>()) {
        if (sink.block(view.header_, sizeof(Project) + 64))
            sink.model(*static_cast<const Project*>(view.header_));
    } else if (view.header_operations_ == &headers<ReadHeader>()) {
        if (sink.block(view.header_, sizeof(ReadHeader) + 64))
            sink.header(view);
    } else
        throw ValidationError("Project header backing provider is unknown");
    if (view.counters_)
        (void)sink.block(view.counters_.get(), sizeof(ProjectReadView::Counters) + 64);
    visit_family_backing(view.sections_, sink, control);
    visit_family_backing(view.modules_, sink, control);
    visit_family_backing(view.contributions_, sink, control);
    visit_family_backing(view.symbols_, sink, control);
    visit_family_backing(view.references_, sink, control);
    visit_family_backing(view.types_, sink, control);
    visit_family_backing(view.diagnostics_, sink, control);
    visit_family_backing(view.extra_tables_, sink, control);
    visit_family_backing(view.fold_groups_, sink, control);
    visit_family_backing(view.fold_members_, sink, control);
    visit_family_backing(view.comparison_units_, sink, control);
    visit_family_backing(view.fold_emissions_, sink, control);
    visit_family_backing(view.fold_choices_, sink, control);
}
ProjectReadView ProjectReadAccess::borrow(const Project& project) {
    ProjectReadView result;result.header_=&project;result.header_operations_=&headers<Project>();result.contiguous_=&project;
    result.counters_=std::make_shared<ProjectReadView::Counters>();
    result.sections_=span<LogicalSection>(project.sections);
    result.modules_=span<Module>(project.modules);
    result.contributions_=span<Contribution>(project.contributions);
    result.symbols_=span<ProjectSymbol>(project.symbols);
    result.references_=span<ProjectReference>(project.references);
    result.types_=span<OpaqueType>(project.types);
    result.diagnostics_=span<Diagnostic>(project.diagnostics);
    result.extra_tables_=span<CsvDocument>(project.extra_tables);
    result.fold_groups_=span<FoldGroup>(project.fold_groups);
    result.fold_members_=span<FoldMember>(project.fold_members);
    result.comparison_units_=span<ComparisonUnit>(project.comparison_units);
    result.fold_emissions_=span<FoldEmission>(project.fold_emissions);
    result.fold_choices_=span<FoldReferenceChoice>(project.fold_choices);
    return result;
}
ProjectReadView ProjectReadAccess::retain(ProjectRevision revision) {
    const auto& project=revision.project();std::shared_ptr<const void> owner=revision.project_;
    auto result=borrow(project);result.header_owner_=owner;result.revision_=std::move(revision);result.validated_=true;
    if (has_replica_feature(project.required_features)) result.memo_=std::make_shared<ProjectRevisionMemo>();
    result.sections_ = span<LogicalSection>(project.sections, owner, &project);
    result.modules_ = span<Module>(project.modules, owner, &project);
    result.contributions_ = span<Contribution>(project.contributions, owner, &project);
    result.symbols_ = span<ProjectSymbol>(project.symbols, owner, &project);
    result.references_ = span<ProjectReference>(project.references, owner, &project);
    result.types_ = span<OpaqueType>(project.types, owner, &project);
    result.diagnostics_ = span<Diagnostic>(project.diagnostics, owner, &project);
    result.extra_tables_ = span<CsvDocument>(project.extra_tables, owner, &project);
    result.fold_groups_ = span<FoldGroup>(project.fold_groups, owner, &project);
    result.fold_members_ = span<FoldMember>(project.fold_members, owner, &project);
    result.comparison_units_ = span<ComparisonUnit>(project.comparison_units, owner, &project);
    result.fold_emissions_ = span<FoldEmission>(project.fold_emissions, owner, &project);
    result.fold_choices_ = span<FoldReferenceChoice>(project.fold_choices, owner, &project);
    return result;
}
ProjectReadView ProjectReadAccess::seal(ProjectRevision revision) {
    const auto& project=revision.project();ProjectReadView result;
    auto header=std::make_shared<const ReadHeader>(project);result.header_=header.get();result.header_owner_=std::move(header);
    result.header_operations_=&headers<ReadHeader>();result.validated_=true;result.counters_=std::make_shared<ProjectReadView::Counters>();
    if (has_replica_feature(project.required_features)) result.memo_=std::make_shared<ProjectRevisionMemo>();
    result.sections_=native<LogicalSection,IndexedRecordTable<LogicalSection>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<LogicalSection>>(IndexedRecordTable<LogicalSection>::seal(project.sections)));
    result.modules_=native<Module,IndexedRecordTable<Module>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<Module>>(IndexedRecordTable<Module>::seal(project.modules)));
    result.contributions_=native<Contribution,IndexedRecordTable<Contribution>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<Contribution>>(IndexedRecordTable<Contribution>::seal(project.contributions)));
    result.symbols_=native<ProjectSymbol,IndexedRecordTable<ProjectSymbol>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<ProjectSymbol>>(IndexedRecordTable<ProjectSymbol>::seal(project.symbols)));
    result.references_=native<ProjectReference,IndexedRecordTable<ProjectReference>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<ProjectReference>>(IndexedRecordTable<ProjectReference>::seal(project.references)));
    result.types_=native<OpaqueType,IndexedRecordTable<OpaqueType>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<OpaqueType>>(IndexedRecordTable<OpaqueType>::seal(project.types)));
    result.diagnostics_=native<Diagnostic,RecordTable<Diagnostic>,RecordKeyKind::None>(std::make_shared<const RecordTable<Diagnostic>>(RecordTable<Diagnostic>::seal(project.diagnostics)));
    result.extra_tables_=native<CsvDocument,IndexedRecordTable<CsvDocument,DocumentKey>,RecordKeyKind::Path>(std::make_shared<const IndexedRecordTable<CsvDocument,DocumentKey>>(IndexedRecordTable<CsvDocument,DocumentKey>::seal(project.extra_tables)));
    result.fold_groups_=native<FoldGroup,IndexedRecordTable<FoldGroup>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<FoldGroup>>(IndexedRecordTable<FoldGroup>::seal(project.fold_groups)));
    result.fold_members_=native<FoldMember,IndexedRecordTable<FoldMember>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<FoldMember>>(IndexedRecordTable<FoldMember>::seal(project.fold_members)));
    result.comparison_units_=native<ComparisonUnit,IndexedRecordTable<ComparisonUnit>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<ComparisonUnit>>(IndexedRecordTable<ComparisonUnit>::seal(project.comparison_units)));
    result.fold_emissions_=native<FoldEmission,IndexedRecordTable<FoldEmission>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<FoldEmission>>(IndexedRecordTable<FoldEmission>::seal(project.fold_emissions)));
    result.fold_choices_=native<FoldReferenceChoice,IndexedRecordTable<FoldReferenceChoice>,RecordKeyKind::Id>(std::make_shared<const IndexedRecordTable<FoldReferenceChoice>>(IndexedRecordTable<FoldReferenceChoice>::seal(project.fold_choices)));
    return result;
}
ProjectReadView ProjectReadAccess::adopt(ParsedProjectInput input, const NativeTaskControl* control) {
    task_progress(control, "native-model-build", 0, 13);
    auto& project = input.project_;
    ProjectReadView result;
    auto header = std::make_shared<const ReadHeader>(std::move(project));
    result.header_ = header.get(); result.header_owner_ = std::move(header);
    result.header_operations_ = &headers<ReadHeader>(); result.counters_ = std::make_shared<ProjectReadView::Counters>();
    if (has_replica_feature(result.required_features())) result.memo_=std::make_shared<ProjectRevisionMemo>();
    const auto checkpoint = [&] { task_checkpoint(control); };
    const auto indexed = [&]<class T, class Key>(std::vector<T>& rows, Key key) {
        using Storage = IndexedRecordTable<T, Key>;
        auto records = RecordTableAccess::consume(std::move(rows), checkpoint);
        return std::make_shared<const Storage>(Storage::from_owned_records(std::move(records), std::move(key), checkpoint));
    };
    result.sections_ = native<LogicalSection, IndexedRecordTable<LogicalSection>, RecordKeyKind::Id>(indexed(project.sections, RecordIdentity{}));
    task_progress(control, "native-model-build", 1, 13);
    result.modules_ = native<Module, IndexedRecordTable<Module>, RecordKeyKind::Id>(indexed(project.modules, RecordIdentity{}));
    task_progress(control, "native-model-build", 2, 13);
    result.contributions_ = native<Contribution, IndexedRecordTable<Contribution>, RecordKeyKind::Id>(indexed(project.contributions, RecordIdentity{}));
    task_progress(control, "native-model-build", 3, 13);
    result.symbols_ = native<ProjectSymbol, IndexedRecordTable<ProjectSymbol>, RecordKeyKind::Id>(indexed(project.symbols, RecordIdentity{}));
    task_progress(control, "native-model-build", 4, 13);
    result.references_ = native<ProjectReference, IndexedRecordTable<ProjectReference>, RecordKeyKind::Id>(indexed(project.references, RecordIdentity{}));
    task_progress(control, "native-model-build", 5, 13);
    result.types_ = native<OpaqueType, IndexedRecordTable<OpaqueType>, RecordKeyKind::Id>(indexed(project.types, RecordIdentity{}));
    task_progress(control, "native-model-build", 6, 13);
    result.diagnostics_ = native<Diagnostic, RecordTable<Diagnostic>, RecordKeyKind::None>(
        std::make_shared<const RecordTable<Diagnostic>>(RecordTableAccess::consume(std::move(project.diagnostics), checkpoint)));
    task_progress(control, "native-model-build", 7, 13);
    result.extra_tables_ = native<CsvDocument, IndexedRecordTable<CsvDocument, DocumentKey>, RecordKeyKind::Path>(indexed(project.extra_tables, DocumentKey{}));
    task_progress(control, "native-model-build", 8, 13);
    result.fold_groups_ = native<FoldGroup, IndexedRecordTable<FoldGroup>, RecordKeyKind::Id>(indexed(project.fold_groups, RecordIdentity{}));
    task_progress(control, "native-model-build", 9, 13);
    result.fold_members_ = native<FoldMember, IndexedRecordTable<FoldMember>, RecordKeyKind::Id>(indexed(project.fold_members, RecordIdentity{}));
    task_progress(control, "native-model-build", 10, 13);
    result.comparison_units_ = native<ComparisonUnit, IndexedRecordTable<ComparisonUnit>, RecordKeyKind::Id>(indexed(project.comparison_units, RecordIdentity{}));
    task_progress(control, "native-model-build", 11, 13);
    result.fold_emissions_ = native<FoldEmission, IndexedRecordTable<FoldEmission>, RecordKeyKind::Id>(indexed(project.fold_emissions, RecordIdentity{}));
    task_progress(control, "native-model-build", 12, 13);
    result.fold_choices_ = native<FoldReferenceChoice, IndexedRecordTable<FoldReferenceChoice>, RecordKeyKind::Id>(indexed(project.fold_choices, RecordIdentity{}));
    task_progress(control, "native-model-build", 13, 13);
    result.validated_ = true;
    return result;
}

}
void ProjectReadView::require_source() const { if(!header_) throw ValidationError("project read view was moved from"); }
ProjectReadView::ProjectReadView(ProjectReadView&& other) noexcept { swap(other); }
ProjectReadView& ProjectReadView::operator=(ProjectReadView&& other) noexcept {
    if(this!=&other) { ProjectReadView value(std::move(other));swap(value); }return *this;
}
void ProjectReadView::swap(ProjectReadView& other) noexcept {
    header_owner_.swap(other.header_owner_);std::swap(header_,other.header_);std::swap(header_operations_,other.header_operations_);
    std::swap(contiguous_,other.contiguous_);revision_.swap(other.revision_);counters_.swap(other.counters_);memo_.swap(other.memo_);std::swap(validated_,other.validated_);
    sections_.swap(other.sections_);
    modules_.swap(other.modules_);
    contributions_.swap(other.contributions_);
    symbols_.swap(other.symbols_);
    references_.swap(other.references_);
    types_.swap(other.types_);
    diagnostics_.swap(other.diagnostics_);
    extra_tables_.swap(other.extra_tables_);
    fold_groups_.swap(other.fold_groups_);
    fold_members_.swap(other.fold_members_);
    comparison_units_.swap(other.comparison_units_);
    fold_emissions_.swap(other.fold_emissions_);
    fold_choices_.swap(other.fold_choices_);
}
ProjectReadView ProjectReadView::retain(ProjectRevision revision) { return detail::ProjectReadAccess::retain(std::move(revision)); }
ProjectReadView ProjectReadView::seal(ProjectRevision revision) { return detail::ProjectReadAccess::seal(std::move(revision)); }
Project ProjectReadView::materialize() const {
    require_source();counters_->materializations.fetch_add(1,std::memory_order_relaxed);++thread_materializations;
    if(contiguous_) return *contiguous_;
    Project result;result.id=id();result.name=name();result.image=image();result.root=root();result.files=files();result.digest=digest();
    result.schema_version=schema_version();result.required_features=required_features();
    result.toolchain=toolchain();result.diff_configuration=diff_configuration();result.mapping_digest=mapping_digest();
    result.sections.assign(sections_.begin(),sections_.end());
    result.modules.assign(modules_.begin(),modules_.end());
    result.contributions.assign(contributions_.begin(),contributions_.end());
    result.symbols.assign(symbols_.begin(),symbols_.end());
    result.references.assign(references_.begin(),references_.end());
    result.types.assign(types_.begin(),types_.end());
    result.diagnostics.assign(diagnostics_.begin(),diagnostics_.end());
    result.extra_tables.assign(extra_tables_.begin(),extra_tables_.end());
    result.fold_groups.assign(fold_groups_.begin(),fold_groups_.end());
    result.fold_members.assign(fold_members_.begin(),fold_members_.end());
    result.comparison_units.assign(comparison_units_.begin(),comparison_units_.end());
    result.fold_emissions.assign(fold_emissions_.begin(),fold_emissions_.end());
    result.fold_choices.assign(fold_choices_.begin(),fold_choices_.end());
    return result;
}
ProjectNameIndex ProjectReadView::name_index_where(const std::function<bool(std::string_view)>& keep) const
{
    require_source();
    ProjectNameIndex index;
    const auto by_name = [](auto& rows) {
        std::ranges::stable_sort(rows, {}, [](const auto& row) { return row.first; });
    };
    for (const auto& symbol : symbols_)
        if (keep(symbol.name)) index.symbols.emplace_back(symbol.name, &symbol);
    by_name(index.symbols);
    for (const auto& table : extra_tables_) {
        if (!table.path.starts_with("aliases/")) continue;
        for (const auto& row : table.rows)
            if (row.size() == 5 && !row[1].empty() && keep(row[2])) index.aliases.emplace_back(row[2], &row);
    }
    by_name(index.aliases);
    for (const auto& member : fold_members_)
        if (keep(member.name)) index.fold_members.emplace_back(member.name, &member);
    by_name(index.fold_members);
    for (const auto& emission : fold_emissions_)
        if (emission.enabled) index.enabled_emissions.emplace_back(emission.unit_id, emission.member_id);
    std::ranges::sort(index.enabled_emissions);
    // Library aliases. Validation has checked these records; one that does not read is left out here.
    for (const auto& table : extra_tables_) {
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows) {
            if (row.size() != 6 || row[1] != "weak-external-v1") continue;
            const auto detail = nlohmann::json::parse(row[5], nullptr, false);
            if (!detail.is_object()) continue;
            const auto field = [&](const char* key) {
                const auto at = detail.find(key);
                return at != detail.end() && at->is_string() ? at->get<std::string>() : std::string{};
            };
            if (field("unit_kind") != "module" || field("fallback_kind") != "symbol") continue;
            auto name = field("name");
            if (name.empty() || !keep(name)) continue;
            index.link_aliases.push_back({std::move(name), row[2], {}, field("unit")});
        }
    }
    if (!index.link_aliases.empty()) {
        // A module that owns contributions is an object of the program; its declarations stay with its own fields.
        std::unordered_set<std::string_view> modules, owners;
        for (const auto& alias : index.link_aliases) modules.insert(alias.module_id);
        for (const auto& contribution : contributions_)
            if (modules.contains(contribution.module_id)) owners.insert(contribution.module_id);
        std::erase_if(index.link_aliases, [&](const auto& alias) { return owners.contains(alias.module_id); });
        std::unordered_map<std::string, const std::string*> defaults;
        for (const auto& alias : index.link_aliases) defaults.emplace(alias.default_id, nullptr);
        for (const auto& symbol : symbols_)
            if (const auto at = defaults.find(symbol.id); at != defaults.end() && symbol.rva) at->second = &symbol.name;
        std::erase_if(index.link_aliases, [&](auto& alias) {
            const auto* name = defaults.at(alias.default_id);
            if (!name) return true;
            alias.default_name = *name;
            return false;
        });
        std::ranges::stable_sort(index.link_aliases, {}, &ProjectNameIndex::LinkAlias::name);
    }
    return index;
}
std::shared_ptr<const ProjectNameIndex> ProjectReadView::fixed_name_index() const
{
    require_source();
    using Access = detail::ProjectReadAccess;
    if (!Access::retained(symbols_) || !Access::retained(extra_tables_) || !Access::retained(fold_members_)
        || !Access::retained(fold_emissions_) || !Access::retained(contributions_) || !Access::retained(fold_groups_)
        || !Access::retained(references_) || !Access::retained(types_)) return nullptr;
    std::lock_guard lock(counters_->names_mutex);
    auto& names = counters_->names;
    for (const auto& entry : names)
        if (Access::same_retained_rows(entry.symbols, symbols_) && Access::same_retained_rows(entry.tables, extra_tables_)
            && Access::same_retained_rows(entry.members, fold_members_) && Access::same_retained_rows(entry.emissions, fold_emissions_)
            && Access::same_retained_rows(entry.contributions, contributions_) && Access::same_retained_rows(entry.groups, fold_groups_)
            && Access::same_retained_rows(entry.references, references_) && Access::same_retained_rows(entry.types, types_))
            return entry.index;
    auto whole = name_index_where([](std::string_view) { return true; });
    std::unordered_map<std::string_view, std::string_view> module_of;
    for (const auto& contribution : contributions_) module_of.emplace(contribution.id, contribution.module_id);
    for (const auto& symbol : symbols_) {
        if (!symbol.rva) continue;
        if (const auto owner = module_of.find(symbol.contribution_id); owner != module_of.end())
            whole.symbols_by_module.emplace_back(owner->second, &symbol);
    }
    std::ranges::stable_sort(whole.symbols_by_module, {}, [](const auto& row) { return row.first; });
    whole.symbol_ids.reserve(symbols_.size());
    for (const auto& symbol : symbols_) whole.symbol_ids.emplace_back(symbol.id, &symbol);
    std::ranges::stable_sort(whole.symbol_ids, {}, [](const auto& row) { return row.first; });
    whole.contribution_ids.reserve(contributions_.size());
    for (const auto& contribution : contributions_) whole.contribution_ids.emplace_back(contribution.id, &contribution);
    std::ranges::stable_sort(whole.contribution_ids, {}, [](const auto& row) { return row.first; });
    for (const auto& table : extra_tables_) {
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows)
            if (row.size() == 6 && (row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1"))
                whole.storage_evidence_symbols.push_back(row[2]);
    }
    std::ranges::sort(whole.storage_evidence_symbols);
    std::unordered_map<std::string_view, std::string_view> group_of;
    for (const auto& member : fold_members_) group_of.emplace(member.id, member.group_id);
    std::unordered_set<std::string_view> active;
    for (const auto& emission : fold_emissions_)
        if (emission.enabled)
            if (const auto group = group_of.find(emission.member_id); group != group_of.end()) active.insert(group->second);
    for (const auto& group : fold_groups_)
        if (active.contains(group.id)) whole.active_fold_groups.emplace_back(group.contribution_id, &group);
    std::ranges::stable_sort(whole.active_fold_groups, {}, [](const auto& row) { return row.first; });
    const auto by_id = [](const auto& rows, auto& out) {
        out.reserve(rows.size());
        for (const auto& row : rows) out.emplace_back(row.id, &row);
        std::ranges::stable_sort(out, {}, [](const auto& row) { return row.first; });
    };
    by_id(references_, whole.reference_ids);
    by_id(types_, whole.type_ids);
    by_id(fold_groups_, whole.fold_group_ids);
    by_id(fold_members_, whole.fold_member_ids);
    by_id(fold_emissions_, whole.fold_emission_ids);
    auto index = std::make_shared<const ProjectNameIndex>(std::move(whole));
    // An edit session alternates between a revision and its draft at most.
    if (names.size() >= 2) names.erase(names.begin());
    names.push_back({symbols_, extra_tables_, fold_members_, fold_emissions_, contributions_, fold_groups_, references_, types_, index});
    return index;
}
ProjectReadWork ProjectReadView::work_stats() const noexcept { return {counters_?counters_->materializations.load(std::memory_order_relaxed):0}; }
}
