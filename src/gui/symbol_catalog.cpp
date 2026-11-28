#include "project_data_problem.hpp"
#include "symbol_catalog.hpp"
#include <algorithm>
#include <numeric>

namespace diffzilla::gui {
SymbolCatalogIndex::SymbolCatalogIndex(std::span<const ProjectSymbol> symbols,
                                       std::span<const CatalogEntry> rows, std::span<const QString> folded)
    : rows_(rows), folded_(folded)
{
    bind(symbols);
}

SymbolCatalogIndex::SymbolCatalogIndex(const ProjectRecords<ProjectSymbol>& symbols,
                                       std::span<const CatalogEntry> rows, std::span<const QString> folded)
    : rows_(rows), folded_(folded)
{
    bind(symbols);
}

template<class Symbols> void SymbolCatalogIndex::bind(const Symbols& symbols)
{
    if (symbols.size() != rows_.size() || folded_.size() != rows_.size())
        throw QueryError(QueryErrorCode::ValidationFailed, project_data_problem("Symbol catalog revision arrays differ"));
    // Rows copy each symbol's ID and address; verified once, they order the index.
    std::size_t i = 0;
    for (const auto& symbol : symbols) {
        if (symbol.id != rows_[i].id || symbol.rva != rows_[i].rva)
            throw QueryError(QueryErrorCode::ValidationFailed, project_data_problem("Symbol catalog revision identities differ"));
        ++i;
    }
    order_.resize(rows_.size()); std::iota(order_.begin(), order_.end(), std::size_t{0});
    // Match the native SymbolQuery default, CatalogOrder::Address: known
    // addresses first, then RVA and stable ID. Presentation names do not sort it.
    std::ranges::sort(order_, [&](auto a, auto b) {
        const auto left = rows_[a].rva, right = rows_[b].rva;
        if (left.has_value() != right.has_value()) return left.has_value();
        if (left && left->value != right->value) return left->value < right->value;
        return rows_[a].id < rows_[b].id;
    });
}

CatalogPage<CatalogEntry> SymbolCatalogIndex::page(const QString& search, const StableId& module,
                                                  bool ownerless, bool functions, PageRequest request)
{
    if (!request.limit || request.limit > catalog_page_limit)
        throw QueryError(QueryErrorCode::InvalidQuery, internal_error("Catalog page limit must be between 1 and 256"));
    Key key{search.toCaseFolded(), module, ownerless, functions};
    if (!prepared_ || *prepared_ != key) {
        std::vector<std::size_t> matches;
        const auto& needle = std::get<0>(key);
        for (const auto index : order_) {
            ++examined_;
            const auto& row = rows_[index];
            if ((!module.empty() && row.module_id != module) || (ownerless && !row.ownerless)
                || (functions && !row.function) || !folded_[index].contains(needle)) continue;
            matches.push_back(index);
        }
        matches_ = std::move(matches); prepared_ = std::move(key);
    }
    if (request.offset > matches_.size())
        throw QueryError(QueryErrorCode::InvalidQuery, internal_error("Catalog page offset exceeds its total"));
    CatalogPage<CatalogEntry> result;
    result.offset = request.offset; result.total = matches_.size();
    const auto count = std::min(request.limit, result.total - request.offset);
    result.entries.reserve(count);
    for (std::size_t i = 0; i < count; ++i) result.entries.push_back(rows_[matches_[request.offset + i]]);
    if (request.offset + count < result.total) result.next_offset = request.offset + count;
    return result;
}

} // namespace diffzilla::gui
