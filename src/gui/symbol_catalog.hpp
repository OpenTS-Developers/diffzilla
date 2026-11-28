#pragma once

#include "session.hpp"
#include "diffzilla/project_read.hpp"
#include <map>
#include <span>
#include <tuple>

namespace diffzilla::gui {

// Borrows one immutable revision's presentation rows and normalized text. The
// caller must destroy this index before replacing either array. Only the most
// recent filter is retained, so paging never grows a cache of old searches.
class SymbolCatalogIndex {
public:
    SymbolCatalogIndex(std::span<const ProjectSymbol> symbols, std::span<const CatalogEntry> rows,
                       std::span<const QString> folded);
    SymbolCatalogIndex(const ProjectRecords<ProjectSymbol>& symbols, std::span<const CatalogEntry> rows,
                       std::span<const QString> folded);
    CatalogPage<CatalogEntry> page(const QString& search, const StableId& module,
                                  bool ownerless, bool functions, PageRequest request);
    std::uint64_t examined() const noexcept { return examined_; }
private:
    template<class Symbols> void bind(const Symbols& symbols);
    using Key = std::tuple<QString, StableId, bool, bool>;
    std::span<const CatalogEntry> rows_;
    std::span<const QString> folded_;
    std::vector<std::size_t> order_, matches_;
    std::optional<Key> prepared_;
    std::uint64_t examined_ = 0;
};

} // namespace diffzilla::gui
