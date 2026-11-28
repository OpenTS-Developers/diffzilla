#include "diffzilla/query.hpp"
#include "query_records.hpp"
#include "record_table_experiment.hpp"
#include "record_table.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <iostream>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string>

namespace {
using namespace diffzilla;
thread_local std::size_t copies = 0;
struct CountedSymbol : ProjectSymbol {
    CountedSymbol() = default;
    CountedSymbol(const CountedSymbol& other) : ProjectSymbol(other) { ++copies; }
    CountedSymbol(CountedSymbol&&) noexcept = default;
    CountedSymbol& operator=(const CountedSymbol&) = default;
    CountedSymbol& operator=(CountedSymbol&&) noexcept = default;
};
using Paged = experiment::RecordTable<CountedSymbol>;
static_assert(detail::StableRecordRange<std::vector<CountedSymbol>, CountedSymbol>);
static_assert(detail::StableRecordRange<std::span<const CountedSymbol>, CountedSymbol>);
static_assert(detail::StableRecordRange<Paged, CountedSymbol>);
using Values = decltype(std::views::transform(std::declval<std::vector<CountedSymbol>&>(),
    [](const CountedSymbol& row) { return CountedSymbol{row}; }));
static_assert(!detail::StableRecordRange<Values, CountedSymbol>);
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
std::vector<CountedSymbol> fixture(unsigned size)
{
    std::vector<CountedSymbol> rows;
    rows.reserve(size);
    for (unsigned i = 0; i < size; ++i) {
        CountedSymbol row;
        row.id = std::string(40, 'i') + std::to_string(size - i);
        row.name = std::string(40, 'n') + std::to_string(i % 7);
        if (i % 3) row.rva = Rva{i % 97};
        rows.push_back(std::move(row));
    }
    return rows;
}
template<class Records> void check(const Records& rows, const std::vector<CountedSymbol>& expected)
{
    copies = 0;
    benchmark::begin_allocations();
    const auto index = detail::index_query_records(rows);
    const detail::QueryOrderedRecords<CountedSymbol> ordered(rows,
        [](const CountedSymbol& row) { return std::string_view{row.name}; },
        [](const CountedSymbol& row) { return row.rva; });
    for (unsigned order = 0; order != 3; ++order) ordered.for_order(order);
    const auto allocations = benchmark::end_allocations();
    require(copies == 0, "Read helpers copied record payloads");
    require(allocations.requested_bytes <= 256 * rows.size() + 65536,
        "Read helpers allocated beyond pointer/index traffic bound");
    require(index.size() == expected.size(), "Identity index lost a record");
    auto record = std::ranges::begin(rows);
    for (std::size_t i = 0; i < expected.size(); ++i, ++record) {
        const auto found = index.find(expected[i].id);
        require(found != index.end() && found->second == std::addressof(*record),
            "Identity index did not borrow the exact backend record");
    }
    require(index.find("missing") == index.end(), "Missing identity was invented");
    std::vector<std::size_t> oracle(expected.size());
    std::iota(oracle.begin(), oracle.end(), 0);
    for (unsigned order = 0; order != 3; ++order) {
        std::sort(oracle.begin(), oracle.end(), [&](auto left, auto right) {
            const auto& a = expected[left]; const auto& b = expected[right];
            if (order == 1 && a.name != b.name) return a.name < b.name;
            if (order == 2) {
                if (a.rva.has_value() != b.rva.has_value()) return a.rva.has_value();
                if (a.rva && a.rva->value != b.rva->value) return a.rva->value < b.rva->value;
            }
            return a.id < b.id;
        });
        require(ordered.for_order(order).size() == expected.size(), "Ordering lost a record");
        for (std::size_t i = 0; i < oracle.size(); ++i)
            require(ordered.for_order(order)[i]->id == expected[oracle[i]].id,
                "Ordering differs from independent string/index oracle");
    }
    std::cout << "Read backend rows=" << rows.size() << " record_copies=" << copies
              << " requested_bytes=" << allocations.requested_bytes << '\n';
}
}
int main()
{
    try {
        for (unsigned count : {0u, 1u, 127u, 128u, 129u, 4096u, 65536u}) {
            auto input = fixture(count);
            check(input, input);
            check(detail::RecordTable<CountedSymbol>::seal(input), input);
            check(std::span<const CountedSymbol>{input}, input);
            auto table = Paged::seal(input);
            check(table, input);
            CountedSymbol inserted; inserted.id = "inserted-" + std::to_string(count);
            inserted.name = "Inserted"; inserted.rva = Rva{5};
            auto grown = detail::RecordTable<CountedSymbol>::seal(input).insert(count / 2, inserted);
            auto grown_expected = input; grown_expected.insert(grown_expected.begin() + count / 2, inserted);
            check(grown, grown_expected);
            check(grown.erase(count / 2), input);
            if (!count) continue;
            const auto retained = table;
            CountedSymbol changed = input[count / 2]; changed.name = "Changed";
            table = table.replace(count / 2, changed);
            auto expected = input; expected[count / 2] = changed;
            check(table, expected);
            auto owned = detail::RecordTable<CountedSymbol>::seal(input);
            const auto retained_owned = owned;
            owned = owned.replace(count / 2, changed);
            check(owned, expected);
            owned = {};
            check(retained_owned, input);
            auto moved_expected = input;
            std::rotate(moved_expected.begin(), moved_expected.begin() + 1, moved_expected.end());
            check(retained_owned.move(0, count - 1), moved_expected);
            table = {};
            check(retained, input);
        }
        std::cout << "Stable record-range ordering and identity contracts passed\n";
        return 0;
    } catch (const std::exception& error) {
        benchmark::end_allocations();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
