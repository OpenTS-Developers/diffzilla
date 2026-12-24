#include "diffzilla/query.hpp"
#include "query_records.hpp"
#include "project_read_access.hpp"
#include "diffzilla/scan.hpp"
#include "code_layout.hpp"
#include "diffzilla/allocation.hpp"

#include <algorithm>
#include <atomic>
#include <array>
#include <charconv>
#include <limits>
#include <numeric>
#include <mutex>
#include <tuple>
#include <unordered_map>

namespace diffzilla {
namespace {

constexpr std::uint64_t rva_end = std::uint64_t{1} << 32;

[[noreturn]] void invalid(std::string message)
{
    throw QueryError(QueryErrorCode::InvalidQuery, std::move(message));
}

template<class Function> decltype(auto) validated(Function function)
{
    try { return function(); }
    catch (const QueryError&) { throw; }
    catch (const ValidationError& error) { throw QueryError(QueryErrorCode::ValidationFailed, error.what()); }
}

void check_page(PageRequest page)
{
    if (!page.limit || page.limit > catalog_page_limit)
        invalid("Catalog page limit must be between 1 and 256");
}

void check_address(const AddressFilter& filter)
{
    const auto begin = filter.begin ? filter.begin->value : 0;
    const auto end = filter.end.value_or(rva_end);
    if (end > rva_end || end <= begin) invalid("Catalog address range must be nonempty and fit RVA coordinates");
    if (filter.known == false && (filter.begin || filter.end))
        invalid("Unknown addresses cannot be filtered by an address range");
}

bool matches_address(std::optional<Rva> address, const AddressFilter& filter)
{
    if (filter.known && address.has_value() != *filter.known) return false;
    if (!filter.begin && !filter.end) return true;
    return address && address->value >= (filter.begin ? filter.begin->value : 0)
        && std::uint64_t{address->value} < filter.end.value_or(rva_end);
}

char folded(char value)
{
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

bool contains(std::string_view value, std::string_view needle)
{
    return std::search(value.begin(), value.end(), needle.begin(), needle.end(),
                       [](char a, char b) { return folded(a) == folded(b); }) != value.end()
        || needle.empty();
}

bool matches_id(std::string_view value, std::string_view filter)
{
    return filter.empty() || value == filter;
}

template<class T> using Index = detail::QueryRecordIndex<T>;
using detail::index_query_records;

template<class T> const T* find(const Index<T>& index, std::string_view id)
{
    const auto entry = index.find(id);
    return entry == index.end() ? nullptr : entry->second;
}

template<class T> void check_id(const Index<T>& index, std::string_view id, std::string_view kind)
{
    if (!id.empty() && !index.contains(id))
        throw QueryError(QueryErrorCode::NotFound, std::string(kind) + " not found: " + std::string(id));
}

std::size_t order_index(CatalogOrder order, bool names, bool addresses)
{
    switch (order) {
    case CatalogOrder::Id: return 0;
    case CatalogOrder::Name:
        if (names) return 1;
        break;
    case CatalogOrder::Address:
        if (addresses) return 2;
        break;
    }
    invalid("Catalog order is not supported for this record kind");
}

template<class T> using OrderedRecords = detail::QueryOrderedRecords<T>;

template<class T, class Predicate>
CatalogPage<T> filtered_page(const std::vector<const T*>& values, PageRequest request, Predicate matches)
{
    check_page(request);
    CatalogPage<T> result;
    result.offset = request.offset;
    result.entries.reserve(std::min(request.limit, values.size()));
    for (const auto* value : values) {
        if (!matches(*value)) continue;
        if (result.total >= request.offset && result.entries.size() < request.limit)
            result.entries.push_back(*value);
        ++result.total;
    }
    if (request.offset > result.total) invalid("Catalog page offset exceeds its total");
    if (request.offset < result.total && result.entries.size() < result.total - request.offset)
        result.next_offset = request.offset + result.entries.size();
    return result;
}


// One immutable prepared result per catalog. A page retains the result while a
// concurrent different query replaces the cache. Failed preparation preserves
// the last published result; arbitrary caller predicates bypass this cache.
template<class Key, class Value> class PreparedQueryCache {
    struct State { Key key; Value value; };
    mutable std::mutex mutex_;
    mutable std::shared_ptr<const State> state_;
public:
    template<class Factory> std::shared_ptr<const Value> get(Key key, Factory&& factory) const
    {
        std::lock_guard lock(mutex_);
        auto result = state_;
        if (!result || !(result->key == key)) {
            auto value = factory();
            result = std::make_shared<const State>(State{std::move(key), std::move(value)});
            state_ = result;
        }
        const auto* value = &result->value;
        return {std::move(result), value};
    }
};

struct QueryWork {
    std::atomic<std::uint64_t> rows{0}, preparations{0}, identities{0};
    void prepared(std::size_t count) noexcept {
        rows.fetch_add(count, std::memory_order_relaxed);
        preparations.fetch_add(1, std::memory_order_relaxed);
    }
};

template<class Query> Query normalized_query(Query query)
{
    if constexpr (requires { query.name; })
        for (auto& ch : query.name) ch = folded(ch);
    if constexpr (requires { query.message; })
        for (auto& ch : query.message) ch = folded(ch);
    return query;
}

template<class T, class Predicate>
std::vector<const T*> prepare_rows(const std::vector<const T*>& rows, Predicate matches, QueryWork& work)
{
    std::vector<const T*> result;
    for (const auto* row : rows) if (matches(*row)) result.push_back(row);
    work.prepared(rows.size());
    return result;
}

template<class T> CatalogPage<T> prepared_page(const std::vector<const T*>& rows, PageRequest page)
{
    check_page(page);
    if (page.offset > rows.size()) invalid("Catalog page offset exceeds its total");
    CatalogPage<T> result;
    result.total = rows.size(); result.offset = page.offset;
    const auto count = std::min(page.limit, rows.size() - page.offset);
    result.entries.reserve(count);
    for (std::size_t i = 0; i != count; ++i) result.entries.push_back(*rows[page.offset + i]);
    if (count < rows.size() - page.offset) result.next_offset = page.offset + count;
    return result;
}

std::string_view cell(const MetadataRecord& record, std::string_view column)
{
    const auto found = record.fields.find(std::string(column));
    return found == record.fields.end() ? std::string_view{} : std::string_view{found->second};
}

Rva range_start(const MetadataRecord& record)
{
    auto text = cell(record, "start");
    if (text.empty())
        throw QueryError(QueryErrorCode::ValidationFailed, "Range metadata has an empty start address: " + record.id);
    int base = 10;
    if (text.starts_with("0x")) { text.remove_prefix(2); base = 16; }
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
        throw QueryError(QueryErrorCode::ValidationFailed, "Range metadata has an invalid start address: " + record.id);
    return Rva{value};
}

std::vector<std::size_t> metadata_columns(const auto& table, MetadataKind kind)
{
    const auto& schema = metadata_schema(kind);
    std::vector<std::size_t> columns;
    columns.reserve(schema.header.size());
    for (const auto& name : schema.header) {
        const auto column = std::ranges::find(table.header, name);
        if (column == table.header.end()) invalid("Metadata table lacks column " + name + ": " + table.path);
        columns.push_back(static_cast<std::size_t>(column - table.header.begin()));
    }
    return columns;
}

template<class ProjectType> void validate_metadata_shape(const ProjectType& project)
{
    for (const auto& table : project.extra_tables) {
        const auto kind = metadata_kind(table.path);
        if (!kind) continue;
        const auto columns = metadata_columns(table, *kind);
        for (const auto& row : table.rows)
            for (const auto column : columns)
                if (column >= row.size()) invalid("Metadata row lacks a declared column: " + table.path);
    }
}

template<class ProjectType> std::vector<MetadataRecord> metadata_records(const ProjectType& project, MetadataKind requested)
{
    std::vector<MetadataRecord> result;
    for (const auto& table : project.extra_tables) {
        const auto kind = metadata_kind(table.path);
        if (!kind || *kind != requested) continue;
        const auto& schema = metadata_schema(*kind);
        const auto columns = metadata_columns(table, *kind);
        for (std::size_t row = 0; row < table.rows.size(); ++row) {
            MetadataRecord record;
            record.kind = *kind; record.path = table.path; record.row = row;
            for (std::size_t c = 0; c < columns.size(); ++c) {
                if (columns[c] >= table.rows[row].size()) invalid("Metadata row lacks a declared column: " + table.path);
                record.fields.emplace(schema.header[c], table.rows[row][columns[c]]);
            }
            record.id = cell(record, "id");
            result.push_back(std::move(record));
        }
    }
    return result;
}

// Independent immutable caches publish once; a failed preparation remains retryable.
template<class T> class QueryCapability {
public:
    template<class Factory> const T& get(Factory&& factory) const
    {
        std::call_once(once_, [&] { value_ = factory(); });
        return *value_;
    }
private:
    mutable std::once_flag once_;
    mutable std::unique_ptr<T> value_;
};

template<class ProjectType> std::vector<ModuleSummary> summarize_read_modules(const ProjectType& project);

struct ModuleCatalog {
    std::vector<ModuleSummary> summaries;
    OrderedRecords<ModuleSummary> order;
    template<class ProjectType> explicit ModuleCatalog(const ProjectType& project)
        : summaries(summarize_read_modules(project)),
          order(summaries, [](const auto& v) { return std::string_view{v.name}; },
                [](const auto& v) { return v.first_address; }) {}
};

struct MetadataCatalog {
    std::vector<MetadataRecord> records;
    std::vector<const MetadataRecord*> order;
    template<class ProjectType> MetadataCatalog(const ProjectType& project, MetadataKind kind) : records(metadata_records(project, kind))
    {
        order.reserve(records.size());
        for (const auto& value : records) order.push_back(&value);
        std::ranges::sort(order, [](const auto* a, const auto* b) {
            return std::tie(a->kind, a->id, a->path, a->row) < std::tie(b->kind, b->id, b->path, b->row);
        });
    }
};

std::string trimmed(std::string_view name)
{
    constexpr std::string_view whitespace = " \t\r\n\f\v";
    const auto begin = name.find_first_not_of(whitespace);
    if (begin == name.npos) return {};
    return std::string(name.substr(begin, name.find_last_not_of(whitespace) - begin + 1));
}

void check_symbol_kind(SymbolKind kind)
{
    if (kind != SymbolKind::Data && kind != SymbolKind::Function) invalid("Unknown symbol kind");
}
void check_binding(SymbolBinding binding)
{
    if (binding != SymbolBinding::Local && binding != SymbolBinding::External) invalid("Unknown symbol binding");
}
void check_storage(SectionKind kind)
{
    if (kind != SectionKind::Code && kind != SectionKind::ReadOnlyData
        && kind != SectionKind::Data && kind != SectionKind::Bss) invalid("Unknown storage kind");
}
void check_state(ReferenceState state)
{
    if (state != ReferenceState::Accepted && state != ReferenceState::Unresolved
        && state != ReferenceState::Rejected) invalid("Unknown reference state");
}

} // namespace

QueryError::QueryError(QueryErrorCode code, std::string message)
    : ValidationError(std::move(message)), code_(code)
{
}

void verify_project_image(const ProjectImage& expected, const PeImage& image)
{
    if (image.sha256() != expected.sha256 || image.image_base() != expected.image_base
        || image.image_size() != expected.image_size)
        throw QueryError(QueryErrorCode::ImageMismatch, "Executable hash or PE identity does not match this project");
}

namespace {
template<class ProjectType> std::vector<ModuleSummary> summarize_read_modules(const ProjectType& project)
{
    std::vector<ModuleSummary> result;
    result.reserve(project.modules.size());
    std::unordered_map<std::string_view, std::size_t> positions;
    for (const auto& module : project.modules) {
        positions.emplace(module.id, result.size());
        result.push_back({module.id, module.name, module.object_path, module.file});
    }
    for (const auto& contribution : project.contributions) {
        const auto found = positions.find(contribution.module_id);
        if (found == positions.end()) continue;
        auto& summary = result[found->second];
        ++summary.allocation_count;
        if (contribution.size > std::numeric_limits<std::uint64_t>::max() - summary.allocated_bytes) {
            summary.allocated_bytes_overflow = true;
            summary.allocated_bytes = std::numeric_limits<std::uint64_t>::max();
        } else summary.allocated_bytes += contribution.size;
        if (!summary.first_address || contribution.rva.value < summary.first_address->value)
            summary.first_address = contribution.rva;
    }
    std::ranges::sort(result, [](const auto& a, const auto& b) {
        return std::tie(a.name, a.id) < std::tie(b.name, b.id);
    });
    return result;
}
}
std::vector<ModuleSummary> summarize_modules(const Project& project) { return summarize_read_modules(project); }
std::vector<ModuleSummary> summarize_modules(const ProjectReadView& model)
{
    return summarize_read_modules(detail::ProjectReadFields(model));
}


struct ProjectQueries::Impl {
    ProjectReadView model;
    const detail::ProjectReadFields project;
    const PeImage* image;
    QueryCapability<Index<Module>> module_ids;
    QueryCapability<Index<LogicalSection>> section_ids;
    QueryCapability<Index<Contribution>> contribution_ids;
    QueryCapability<Index<ProjectSymbol>> symbol_ids;
    QueryCapability<Index<OpaqueType>> type_ids;
    QueryCapability<Index<ProjectReference>> reference_ids;
    QueryCapability<ModuleCatalog> module_catalog;
    QueryCapability<OrderedRecords<LogicalSection>> section_catalog;
    QueryCapability<OrderedRecords<Contribution>> contribution_catalog;
    QueryCapability<OrderedRecords<ProjectSymbol>> symbol_catalog;
    QueryCapability<OrderedRecords<OpaqueType>> type_catalog;
    QueryCapability<std::vector<const Diagnostic*>> diagnostic_catalog;
    std::array<QueryCapability<MetadataCatalog>, 4> metadata_catalogs;
    QueryCapability<Listing> reference_listing;
    mutable QueryWork work;
    PreparedQueryCache<ModuleQuery, std::vector<const ModuleSummary*>> prepared_modules;
    PreparedQueryCache<SectionQuery, std::vector<const LogicalSection*>> prepared_sections;
    PreparedQueryCache<ContributionQuery, std::vector<const Contribution*>> prepared_contributions;
    PreparedQueryCache<SymbolQuery, std::vector<const ProjectSymbol*>> prepared_symbols;
    PreparedQueryCache<TypeQuery, std::vector<const OpaqueType*>> prepared_types;
    PreparedQueryCache<DiagnosticQuery, std::vector<const Diagnostic*>> prepared_diagnostics;
    PreparedQueryCache<MetadataQuery, std::vector<const MetadataRecord*>> prepared_metadata;
    PreparedQueryCache<ReferenceCatalogQuery, ListingQueryHandle> prepared_references;


    explicit Impl(ProjectReadView source, const PeImage* bytes)
        : model(std::move(source)), project(model), image(bytes)
    {
        if (!model.structurally_validated()) validate_metadata_shape(project);
        if (image) verify_project_image(project.image, *image);
        if (!model.structurally_validated()) {
            if (!model.contiguous_project()) throw ValidationError("unvalidated model read view has no legacy input");
            validate_structure(*model.contiguous_project());
        }
    }

    template<class Records> auto prepare_ids(const Records& records) const
    {
        using T=std::ranges::range_value_t<const Records>;
        auto result = std::make_unique<Index<T>>(index_query_records(records));
        if (!result->uses_retained_index()) work.identities.fetch_add(records.size(), std::memory_order_relaxed);
        return result;
    }

    const Index<Module>& modules() const
    { return module_ids.get([&] { return prepare_ids(project.modules); }); }
    const Index<LogicalSection>& sections() const
    { return section_ids.get([&] { return prepare_ids(project.sections); }); }
    const Index<Contribution>& contributions() const
    { return contribution_ids.get([&] { return prepare_ids(project.contributions); }); }
    const Index<ProjectSymbol>& symbols() const
    { return symbol_ids.get([&] { return prepare_ids(project.symbols); }); }
    const Index<OpaqueType>& types() const
    { return type_ids.get([&] { return prepare_ids(project.types); }); }

    const Index<ProjectReference>& references() const
    { return reference_ids.get([&] { return prepare_ids(project.references); }); }
    void check_reference(std::string_view id) const { if (!id.empty()) check_id(references(), id, "Reference"); }

    void check_module(std::string_view id) const { if (!id.empty()) check_id(modules(), id, "Module"); }
    void check_section(std::string_view id) const { if (!id.empty()) check_id(sections(), id, "Section"); }
    void check_contribution(std::string_view id) const { if (!id.empty()) check_id(contributions(), id, "Contribution"); }
    void check_symbol(std::string_view id) const { if (!id.empty()) check_id(symbols(), id, "Symbol"); }
    void check_type(std::string_view id) const { if (!id.empty()) check_id(types(), id, "Type"); }

    const ModuleCatalog& ordered_modules() const
    { return module_catalog.get([&] { return std::make_unique<ModuleCatalog>(project); }); }
    const OrderedRecords<LogicalSection>& ordered_sections() const
    {
        return section_catalog.get([&] { return std::make_unique<OrderedRecords<LogicalSection>>(project.sections,
            [](const auto& v) { return std::string_view{v.name}; }, [](const auto& v) { return std::optional<Rva>{v.start}; }); });
    }
    const OrderedRecords<Contribution>& ordered_contributions() const
    {
        return contribution_catalog.get([&] { return std::make_unique<OrderedRecords<Contribution>>(project.contributions,
            [](const auto& v) { return std::string_view{v.id}; }, [](const auto& v) { return std::optional<Rva>{v.rva}; }); });
    }
    const OrderedRecords<ProjectSymbol>& ordered_symbols() const
    {
        return symbol_catalog.get([&] { return std::make_unique<OrderedRecords<ProjectSymbol>>(project.symbols,
            [](const auto& v) { return std::string_view{v.name}; }, [](const auto& v) { return v.rva; }); });
    }
    const OrderedRecords<OpaqueType>& ordered_types() const
    {
        return type_catalog.get([&] { return std::make_unique<OrderedRecords<OpaqueType>>(project.types,
            [](const auto& v) { return std::string_view{v.name}; }, [](const auto&) { return std::optional<Rva>{}; }); });
    }
    const std::vector<const Diagnostic*>& ordered_diagnostics() const
    {
        return diagnostic_catalog.get([&] {
            auto result = std::make_unique<std::vector<const Diagnostic*>>();
            result->reserve(project.diagnostics.size());
            for (const auto& value : project.diagnostics) result->push_back(&value);
            std::ranges::stable_sort(*result, [](const auto* a, const auto* b) {
                return std::tie(a->module_id, a->entity_id, a->code, a->severity, a->message)
                    < std::tie(b->module_id, b->entity_id, b->code, b->severity, b->message);
            });
            return result;
        });
    }
    const MetadataCatalog& ordered_metadata(MetadataKind kind) const
    { return metadata_catalogs[static_cast<std::size_t>(kind)].get([&] { return std::make_unique<MetadataCatalog>(project, kind); }); }
    const Listing& listing() const
    {
        return reference_listing.get([&] { return std::make_unique<Listing>(model,image); });
    }

    const Contribution* owner(std::string_view id) const { return find(contributions(), id); }
    void check_scope(std::string_view module, std::string_view section, std::string_view contribution = {}) const
    { check_module(module); check_section(section); check_contribution(contribution); }
    bool matches_scope(std::string_view owner_id, std::string_view module, std::string_view section) const
    {
        if (module.empty() && section.empty()) return true;
        const auto* value = owner(owner_id);
        return value && matches_id(value->module_id, module) && matches_id(value->section_id, section);
    }
};

ProjectQueries::ProjectQueries(const Project& project, const PeImage* image)
    : impl_(validated([&] { return std::make_unique<Impl>(detail::ProjectReadAccess::borrow(project), image); }))
{
}
ProjectQueries::ProjectQueries(ProjectRevision revision, const PeImage* image)
    : impl_(validated([&] { return std::make_unique<Impl>(ProjectReadView::retain(std::move(revision)), image); }))
{
}
ProjectQueries::ProjectQueries(ProjectReadView model, const PeImage* image)
    : impl_(validated([&] { return std::make_unique<Impl>(std::move(model),image); }))
{
}
ProjectQueries::~ProjectQueries() = default;
CatalogWorkStats ProjectQueries::work_stats() const noexcept
{
    return {impl_->work.rows.load(std::memory_order_relaxed), impl_->work.preparations.load(std::memory_order_relaxed),
            impl_->work.identities.load(std::memory_order_relaxed)};
}

CatalogPage<ModuleSummary> ProjectQueries::modules(const ModuleQuery& query, PageRequest page) const
{
    impl_->check_module(query.id); check_address(query.address);
    const auto order = order_index(query.order, true, true);
    check_page(page);
    if (query.id.empty() && query.name.empty() && !query.address.known && !query.address.begin && !query.address.end)
        return prepared_page(impl_->ordered_modules().order.for_order(order), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.id, query.id) && contains(value.name, query.name)
            && matches_address(value.first_address, query.address);
    };
    const auto rows = impl_->prepared_modules.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_modules().order.for_order(order), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<LogicalSection> ProjectQueries::sections(const SectionQuery& query, PageRequest page) const
{
    impl_->check_section(query.id); check_address(query.address);
    const auto order = order_index(query.order, true, true);
    check_page(page);
    if (query.id.empty() && query.name.empty() && !query.address.known && !query.address.begin && !query.address.end)
        return prepared_page(impl_->ordered_sections().for_order(order), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.id, query.id) && contains(value.name, query.name)
            && matches_address(value.start, query.address);
    };
    const auto rows = impl_->prepared_sections.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_sections().for_order(order), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<Contribution> ProjectQueries::contributions(const ContributionQuery& query, PageRequest page) const
{
    impl_->check_contribution(query.id);
    impl_->check_scope(query.module_id, query.section_id); check_address(query.address);
    if (query.kind) check_storage(*query.kind);
    const auto order = order_index(query.order, false, true);
    check_page(page);
    if (query.id.empty() && query.module_id.empty() && query.section_id.empty() && !query.kind && !query.address.known && !query.address.begin && !query.address.end)
        return prepared_page(impl_->ordered_contributions().for_order(order), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.id, query.id) && matches_id(value.module_id, query.module_id)
            && matches_id(value.section_id, query.section_id) && (!query.kind || value.kind == *query.kind)
            && matches_address(value.rva, query.address);
    };
    const auto rows = impl_->prepared_contributions.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_contributions().for_order(order), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<ProjectSymbol> ProjectQueries::symbols(const SymbolQuery& query, PageRequest page,
                                                   const std::function<bool(const ProjectSymbol&)>& predicate) const
{
    impl_->check_symbol(query.id); impl_->check_type(query.type_id);
    impl_->check_scope(query.module_id, query.section_id, query.contribution_id); check_address(query.address);
    if (query.kind) check_symbol_kind(*query.kind);
    if (query.binding) check_binding(*query.binding);
    const auto order = order_index(query.order, true, true);
    check_page(page);
    if (query.id.empty() && query.module_id.empty() && query.section_id.empty() && query.contribution_id.empty()
        && query.type_id.empty() && query.name.empty() && !query.kind && !query.binding && !query.unassigned
        && !query.address.known && !query.address.begin && !query.address.end && !predicate)
        return prepared_page(impl_->ordered_symbols().for_order(order), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.id, query.id) && matches_id(value.contribution_id, query.contribution_id)
            && matches_id(value.type_id, query.type_id)
            && impl_->matches_scope(value.contribution_id, query.module_id, query.section_id)
            && (contains(value.name, query.name) || contains(value.display_name, query.name))
            && (!query.kind || value.kind == *query.kind) && (!query.binding || value.binding == *query.binding)
            && (!query.unassigned || value.contribution_id.empty() == *query.unassigned)
            && matches_address(value.rva, query.address) && (!predicate || predicate(value));
    };
    if (predicate) {
        const auto& rows = impl_->ordered_symbols().for_order(order);
        impl_->work.rows.fetch_add(rows.size(), std::memory_order_relaxed);
        return filtered_page(rows, page, matches);
    }
    const auto rows = impl_->prepared_symbols.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_symbols().for_order(order), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<OpaqueType> ProjectQueries::types(const TypeQuery& query, PageRequest page) const
{
    impl_->check_type(query.id);
    const auto order = order_index(query.order, true, false);
    check_page(page);
    if (query.id.empty() && query.name.empty() && query.bundle.empty())
        return prepared_page(impl_->ordered_types().for_order(order), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.id, query.id) && contains(value.name, query.name)
            && (query.bundle.empty() || value.bundle == query.bundle);
    };
    const auto rows = impl_->prepared_types.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_types().for_order(order), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<ListingReferenceInfo> ProjectQueries::references(const ReferenceCatalogQuery& query, PageRequest page) const
{
    check_page(page); check_address(query.address);
    impl_->check_scope(query.module_id, query.section_id, query.contribution_id);
    impl_->check_reference(query.id);
    if (query.state) check_state(*query.state);
    if (query.kind && *query.kind != RelocationKind::Dir32 && *query.kind != RelocationKind::Rel32)
        invalid("Unknown relocation kind");
    ReferenceQuery relation;
    relation.mode = ReferenceQueryMode::SourceFieldsTouching; relation.end = rva_end;
    if (query.relation) relation = *query.relation;
    impl_->check_module(relation.source_module_id);
    if (relation.state) check_state(*relation.state);
    const auto predicate = [&](const ProjectReference& value) {
        if (!matches_id(value.id, query.id) || !matches_id(value.contribution_id, query.contribution_id)
            || !matches_id(value.target_id, query.target_id)
            || !impl_->matches_scope(value.contribution_id, query.module_id, query.section_id)
            || (query.state && value.state != *query.state) || (query.kind && value.kind != *query.kind)
            || !matches_address(value.source, query.address)) return false;
        if (query.name.empty() || contains(value.id, query.name) || contains(value.target_id, query.name)
            || contains(value.provenance, query.name)) return true;
        const auto* target = find(impl_->symbols(), value.target_id);
        if (target && (contains(target->name, query.name) || contains(target->display_name, query.name))) return true;
        const auto* owner = impl_->owner(value.contribution_id);
        const auto* module = owner ? find(impl_->modules(), owner->module_id) : nullptr;
        return module && contains(module->name, query.name);
    };
    try {
        const auto handle = impl_->prepared_references.get(normalized_query(query), [&] {
            std::size_t visited = 0;
            auto result = impl_->listing().query_references(relation, [&](const ProjectReference& value) {
                ++visited; return predicate(value);
            });
            impl_->work.prepared(visited);
            return result;
        });
        auto result = impl_->listing().reference_page(*handle, page.offset, page.limit);
        return {result.total, result.offset, std::move(result.entries), result.next_offset};
    } catch (const QueryError&) { throw; }
    catch (const ValidationError& error) { throw QueryError(QueryErrorCode::InvalidQuery, error.what()); }
}

CatalogPage<Diagnostic> ProjectQueries::diagnostics(const DiagnosticQuery& query, PageRequest page) const
{
    impl_->check_module(query.module_id);
    if (query.severity && *query.severity != Severity::Warning && *query.severity != Severity::Error)
        invalid("Unknown diagnostic severity");
    check_page(page);
    if (query.entity_id.empty() && query.module_id.empty() && query.code.empty() && query.message.empty() && !query.severity)
        return prepared_page(impl_->ordered_diagnostics(), page);
    const auto matches = [&](const auto& value) {
        return matches_id(value.entity_id, query.entity_id) && matches_id(value.module_id, query.module_id)
            && (query.code.empty() || value.code == query.code) && contains(value.message, query.message)
            && (!query.severity || value.severity == *query.severity);
    };
    const auto rows = impl_->prepared_diagnostics.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_diagnostics(), matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

CatalogPage<MetadataRecord> ProjectQueries::metadata(const MetadataQuery& query, PageRequest page) const
{
    if (query.kind != MetadataKind::Source && query.kind != MetadataKind::Alias
        && query.kind != MetadataKind::Evidence && query.kind != MetadataKind::Range)
        invalid("Unknown metadata kind");
    if (!query.source_id.empty() && query.kind == MetadataKind::Source)
        invalid("Source metadata has no source field");
    if (!query.entity_id.empty() && query.kind != MetadataKind::Alias && query.kind != MetadataKind::Evidence)
        invalid("Only alias and evidence metadata has an entity field");
    if ((!query.module_id.empty() || !query.section_id.empty()) && query.kind != MetadataKind::Range)
        invalid("Only range metadata has module and section fields");
    const bool address_filter = query.address.known.has_value() || query.address.begin || query.address.end;
    if (address_filter && query.kind != MetadataKind::Range)
        invalid("Only range metadata has an address field");
    check_address(query.address);
    impl_->check_scope(query.module_id, query.section_id);
    check_page(page);
    if (query.id.empty() && query.name.empty() && query.source_id.empty() && query.entity_id.empty()
        && query.module_id.empty() && query.section_id.empty() && !query.address.known && !query.address.begin && !query.address.end)
        return prepared_page(impl_->ordered_metadata(query.kind).order, page);
    const auto matches = [&](const auto& value) {
        if (value.kind != query.kind || !matches_id(value.id, query.id)
            || !matches_id(cell(value, "source"), query.source_id)
            || !matches_id(cell(value, query.kind == MetadataKind::Alias ? "symbol" : "entity"), query.entity_id)
            || !matches_id(cell(value, "module"), query.module_id)
            || !matches_id(cell(value, "section"), query.section_id)) return false;
        if (address_filter && !matches_address(range_start(value), query.address)) return false;
        if (query.name.empty()) return true;
        for (const auto& [column, text] : value.fields) if (contains(text, query.name)) return true;
        return false;
    };
    const auto rows = impl_->prepared_metadata.get(normalized_query(query), [&] {
        return prepare_rows(impl_->ordered_metadata(query.kind).order, matches, impl_->work);
    });
    return prepared_page(*rows, page);
}

ReferenceBindingInspection inspect_reference_binding(const Listing& listing, std::string_view id)
{
    auto facts = validated([&] { return listing.reference(id); });
    if (!facts) throw QueryError(QueryErrorCode::NotFound, "Reference not found: " + std::string(id));
    ReferenceBindingInspection result; result.facts = std::move(*facts);
    if (result.facts.reference.state != ReferenceState::Accepted)
        result.rebind_problem = "Only accepted bound references can be rebound";
    else if ((!result.facts.anchor || !result.facts.intended_target) && (!result.facts.absolute_anchor || !result.facts.absolute_intended))
        result.rebind_problem = "The current binding has no valid known image target";
    return result;
}

namespace {
// Contiguous Projects and retained read views share one inspection body.
template<class Model> ReferenceInspection inspect_reference_model(const Model& project, const Listing& listing,
                                                                  std::string_view id, const PeImage* image)
{
    if (image) verify_project_image(project.image, *image);
    auto binding = inspect_reference_binding(listing, id);
    ReferenceInspection result;
    result.facts = std::move(binding.facts); result.rebind_problem = std::move(binding.rebind_problem);
    const auto& reference = result.facts.reference;
    const auto owner = std::ranges::find(project.contributions, reference.contribution_id, &Contribution::id);
    if (owner == project.contributions.end()) result.source_label = "Unassigned source";
    else {
        result.source_offset = std::int64_t{reference.source.value} - owner->rva.value;
        result.source_label = owner->id;
    }
    result.provenance_label = reference.provenance.empty() ? "No source recorded" : reference.provenance;
    const auto separator = reference.provenance.rfind(':');
    const auto source_id = reference.provenance.substr(0, separator);
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Source) continue;
        const auto id_column = std::ranges::find(table.header, "id");
        const auto label_column = std::ranges::find(table.header, "label");
        if (id_column == table.header.end() || label_column == table.header.end()) continue;
        const auto id_index = static_cast<std::size_t>(id_column - table.header.begin());
        const auto label_index = static_cast<std::size_t>(label_column - table.header.begin());
        for (const auto& row : table.rows) {
            if (id_index >= row.size() || label_index >= row.size() || row[id_index] != source_id) continue;
            result.provenance_label = row[label_index];
            if (separator != std::string::npos)
                result.provenance_label += " record " + reference.provenance.substr(separator + 1);
            break;
        }
    }
    if (image && image->file_offset(reference.source, 4)) {
        const auto bytes = image->read(reference.source, 4);
        std::uint32_t field = 0;
        for (unsigned i = 0; i < 4; ++i) field |= std::to_integer<std::uint32_t>(bytes[i]) << (8 * i);
        result.original_field = field;
        if (result.facts.absolute_anchor || reference.observed_absolute_value) result.absolute_image_target = field;
        else result.image_target = Rva{reference.kind == RelocationKind::Dir32
            ? field - image->image_base() : reference.source.value + 4u + field};
    }
    return result;
}
} // namespace

ReferenceInspection inspect_project_reference(const Project& project, const Listing& listing,
                                               std::string_view id, const PeImage* image)
{
    return inspect_reference_model(project, listing, id, image);
}

ReferenceInspection inspect_project_reference(const ProjectReadView& model, const Listing& listing,
                                               std::string_view id, const PeImage* image)
{
    return inspect_reference_model(detail::ProjectReadFields(model), listing, id, image);
}

namespace {
// Contribution inspection reads only the listing built over the same revision.
ContributionInspection inspect_contribution(const Listing& listing, std::string_view id)
{
    auto facts = validated([&] { return listing.contribution(id); });
    if (!facts) throw QueryError(QueryErrorCode::NotFound, "Contribution not found: " + std::string(id));
    ContributionInspection result;
    result.facts = std::move(*facts);
    result.next = validated([&] { return listing.contribution_starting_at(result.facts.end); });
    if (result.next) {
        const auto& owner = result.facts.contribution;
        const auto& next = *result.next;
        result.mergeable = next.module_id == owner.module_id && next.section_id == owner.section_id && next.kind == owner.kind;
    }
    return result;
}
} // namespace

ContributionInspection inspect_project_contribution(const ProjectReadView&, const Listing& listing, std::string_view id)
{
    return inspect_contribution(listing, id);
}

SymbolInspection inspect_project_symbol(const Project& project, const Listing& listing, std::string_view id)
{
    const auto symbol = std::ranges::find(project.symbols, id, &ProjectSymbol::id);
    if (symbol == project.symbols.end())
        throw QueryError(QueryErrorCode::NotFound, "Symbol not found: " + std::string(id));
    SymbolInspection result;
    result.symbol = *symbol;
    if (!symbol->contribution_id.empty())
        result.owner = validated([&] { return listing.contribution(symbol->contribution_id); });
    const auto type = std::ranges::find(project.types, symbol->type_id, &OpaqueType::id);
    if (type != project.types.end()) result.type = *type;
    const auto counts = validated([&] { return listing.symbol_reference_counts(symbol->id); });
    result.bound_references = counts.bound;
    result.foreign_accepted_references = counts.foreign_accepted;
    return result;
}

ContributionInspection inspect_project_contribution(const Project&, const Listing& listing,
                                                     std::string_view id)
{
    return inspect_contribution(listing, id);
}

ProjectReference preview_reference_rebind(const Project& project, std::string_view reference_id,
                                          std::string_view target_id)
{
    if (std::ranges::find(project.references, reference_id, &ProjectReference::id) == project.references.end())
        throw QueryError(QueryErrorCode::NotFound, "Reference not found: " + std::string(reference_id));
    try { return rebind_project_reference(project, reference_id, target_id); }
    catch (const ValidationError& error) { throw QueryError(QueryErrorCode::ValidationFailed, error.what()); }
}

ProjectReference rebound_project_reference(const Listing& listing, std::string_view reference_id,
                                           std::string_view target_id)
{
    auto result = validated([&] { return listing.rebound_reference(reference_id, target_id); });
    if (!result) throw QueryError(QueryErrorCode::NotFound, "Reference not found: " + std::string(reference_id));
    return std::move(*result);
}

ListingRebindPreview preview_reference_rebind(const Listing& listing, std::string_view reference_id,
                                              std::string_view target_id)
{
    auto result = validated([&] { return listing.preview_rebind(reference_id, target_id); });
    if (!result) throw QueryError(QueryErrorCode::NotFound, "Reference not found: " + std::string(reference_id));
    return std::move(*result);
}

DefineResult define_project_record(ProjectEditor& editor, const DefineDescriptor& definition, const PeImage* image)
{
    const auto name = trimmed(definition.name);
    if (definition.end <= definition.start.value || definition.end > rva_end)
        throw QueryError(QueryErrorCode::InvalidDefinition, "A symbol must cover at least one byte within RVA coordinates");
    if (name.empty()) throw QueryError(QueryErrorCode::InvalidDefinition, "Enter a name before creating the symbol");
    try {
        check_symbol_kind(definition.kind); check_binding(definition.binding); check_storage(definition.storage);
    } catch (const QueryError& error) { throw QueryError(QueryErrorCode::InvalidDefinition, error.what()); }
    DefineResult result;
    const auto label = (definition.kind == SymbolKind::Function ? "Define function " : "Define data ") + name;
    try {
        result.changed = editor.apply(label, [&](Project& draft) {
            Contribution allocation;
            allocation.module_id = definition.module_id; allocation.section_id = definition.section_id;
            allocation.rva = definition.start; allocation.size = definition.end - definition.start.value;
            allocation.kind = definition.storage;
            result.contribution_id = create_contribution(draft, std::move(allocation));
            ProjectSymbol symbol;
            symbol.name = name; symbol.contribution_id = result.contribution_id; symbol.rva = definition.start;
            symbol.binding = definition.binding; symbol.kind = definition.kind; symbol.size = definition.size;
            result.symbol_id = create_symbol(draft, std::move(symbol));
            check_allocation_changes(editor.draft(), draft, definition.deliberate
                ? std::vector<StableId>{result.contribution_id} : std::vector<StableId>{});
        }, nullptr, image);
    } catch (const ValidationError& error) { throw QueryError(QueryErrorCode::ValidationFailed, error.what()); }
    return result;
}

DefineResult promote_function_proposal(ProjectEditor& editor, const PeImage& image,
                                      const ReviewedFunctionDefinition& review, const NativeTaskControl* control)
{
    const auto& definition = review.definition;
    verify_project_image(editor.draft().image, image);
    if (review.existing_symbol_id) {
        const auto existing = std::ranges::find(editor.draft().symbols, *review.existing_symbol_id, &ProjectSymbol::id);
        if (existing == editor.draft().symbols.end() || existing->kind != SymbolKind::Function
            || !existing->contribution_id.empty() || existing->rva != std::optional<Rva>{review.proposal.entry})
            throw QueryError(QueryErrorCode::InvalidDefinition, "Existing symbol must be an ownerless Function at the discovered entry");
    }
    const auto current = discover_function(editor.draft(), image, review.proposal.entry, review.proposal.limits, control);
    if (current != review.proposal) throw QueryError(QueryErrorCode::InvalidDefinition, "Discovery proposal is stale; discover and review it again");
    if (!current.existing_owner.empty()) throw QueryError(QueryErrorCode::InvalidDefinition, "Reviewed discovery does not resize or duplicate an existing owner");
    if (definition.kind != SymbolKind::Function || definition.storage != SectionKind::Code
        || definition.start != current.primary.start || definition.end < current.primary.end
        || definition.end <= definition.start.value || definition.end > image.image_size()
        || trimmed(definition.name).empty())
        throw QueryError(QueryErrorCode::InvalidDefinition, "Reviewed primary must contain the discovered inline Code/table layout");
    if ((!current.complete || !current.safe_layout || current.membership_ambiguous || definition.end != current.primary.end)
        && !review.review_uncertainty)
        throw QueryError(QueryErrorCode::InvalidDefinition, "Review uncertain membership, gaps, exits or an edited size before continuing");
    std::vector<FunctionProposal> detached;
    for (const auto root : review.detached_roots) {
        if (std::ranges::find(current.detached, root) == current.detached.end())
            throw QueryError(QueryErrorCode::InvalidDefinition, "Detached root was not proposed by current analysis");
        auto extra = discover_function(editor.draft(), image, root, current.limits, control);
        if (!extra.existing_owner.empty() || !extra.safe_layout || !extra.complete)
            throw QueryError(QueryErrorCode::InvalidDefinition, "Detached candidate has no verified unowned allocation layout");
        detached.push_back(std::move(extra));
    }
    DefineResult result;
    result.changed = editor.apply("Define reviewed function " + trimmed(definition.name), [&](Project& draft) {
        detail::task_checkpoint(control);
        std::vector<StableId> allocations;
        const auto create = [&](const DiscoverySpan& span) {
            Contribution c;
            c.module_id = definition.module_id; c.section_id = definition.section_id;
            if (span.start != definition.start) {
                std::vector<StableId> sections;
                for (const auto& section : draft.sections)
                    if (span.start.value >= section.start.value && span.end <= section.end) sections.push_back(section.id);
                if (sections.size() != 1) throw QueryError(QueryErrorCode::InvalidDefinition, "Detached layout requires one unambiguous logical section");
                c.section_id = sections[0];
            }
            c.rva = span.start; c.size = span.end - span.start.value; c.kind = SectionKind::Code;
            auto id = create_contribution(draft, std::move(c)); allocations.push_back(id); return id;
        };
        result.contribution_id = create({definition.start, definition.end});
        for (const auto& extra : detached) (void)create(extra.primary);
        if (review.existing_symbol_id) {
            auto symbol = *std::ranges::find(draft.symbols, *review.existing_symbol_id, &ProjectSymbol::id);
            symbol.contribution_id = result.contribution_id;
            update_symbol(draft, symbol);
            result.symbol_id = symbol.id;
        } else {
            ProjectSymbol symbol;
            symbol.name = trimmed(definition.name); symbol.contribution_id = result.contribution_id;
            symbol.rva = definition.start; symbol.kind = SymbolKind::Function; symbol.binding = definition.binding;
            symbol.size = definition.size;
            result.symbol_id = create_symbol(draft, std::move(symbol));
        }
        check_allocation_changes(editor.draft(), draft);
        if (review.existing_symbol_id) {
            for (auto& reference : draft.references) {
                detail::task_checkpoint(control);
                if (!reference.contribution_id.empty() || !image.file_offset(reference.source, 4)) continue;
                std::vector<StableId> owners;
                for (const auto& id : allocations) {
                    const auto& owner = *std::ranges::find(draft.contributions, id, &Contribution::id);
                    if (reference.source.value >= owner.rva.value
                        && std::uint64_t{reference.source.value} + 4 <= std::uint64_t{owner.rva.value} + owner.size)
                        owners.push_back(id);
                }
                if (owners.size() == 1) reference.contribution_id = owners[0];
            }
        }
        for (const auto& id : allocations) {
            ScanScope scope; scope.contribution_id = id;
            (void)scan_references(draft, image, scope, control);
        }
        const auto hazards = detail::code_layout_diagnostics(draft, image, definition.module_id, control);
        for (const auto& hazard : hazards) {
            if (std::ranges::find(allocations, hazard.entity_id) != allocations.end()
                && (hazard.code == "code-short-edge" || hazard.code == "code-fallthrough"))
                throw QueryError(QueryErrorCode::InvalidDefinition, hazard.message);
        }
        detail::task_checkpoint(control);
    }, control, &image);
    return result;
}

} // namespace diffzilla
