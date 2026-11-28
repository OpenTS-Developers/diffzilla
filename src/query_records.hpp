#pragma once
#include <algorithm>
#include <array>
#include <concepts>
#include <memory>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <ranges>
#include <optional>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace diffzilla::detail {
// The caller retains unchanged storage for every prepared index/order. Reject
// value/proxy ranges: these results hold borrowed record pointers and IDs.
template<class Records, class T>
concept StableRecordRange = std::ranges::sized_range<const Records>
    && std::ranges::forward_range<const Records>
    && std::same_as<std::ranges::range_reference_t<const Records>, const T&>;

template<class T> class QueryRecordIndex {
    using Map = std::unordered_map<std::string_view, const T*>;
    std::optional<Map> fallback_;
    std::function<const T*(std::string_view)> lookup_;
    std::size_t size_ = 0;
public:
    struct const_iterator {
        std::pair<std::string_view,const T*> value{};
        const auto* operator->() const noexcept { return &value; }
        const auto& operator*() const noexcept { return value; }
        bool operator==(const const_iterator& other) const noexcept { return value.second==other.value.second; }
    };
    QueryRecordIndex() = default;
    QueryRecordIndex(const QueryRecordIndex&) = delete;
    QueryRecordIndex& operator=(const QueryRecordIndex&) = delete;
    QueryRecordIndex(QueryRecordIndex&&) = default;
    QueryRecordIndex& operator=(QueryRecordIndex&&) = default;
    template<class Records> static QueryRecordIndex prepare(const Records& records) {
        QueryRecordIndex result;
        if constexpr(requires(std::string_view id) {
            { records.has_id_index() } -> std::same_as<bool>;
            { records.find_id(id) } -> std::same_as<const T*>;
        }) {
            if(records.has_id_index()) {
                result.lookup_=[source=std::views::all(records)](std::string_view id) { return source.find_id(id); };
                result.size_=records.size();return result;
            }
        }
        result.fallback_.emplace();result.fallback_->reserve(std::ranges::size(records));
        for(const auto& record:records) result.fallback_->emplace(std::string_view{record.id},std::addressof(record));
        result.size_=result.fallback_->size();return result;
    }
    bool uses_retained_index() const noexcept { return static_cast<bool>(lookup_); }
    std::size_t size() const noexcept { return size_; }
    const_iterator find(std::string_view id) const {
        if(lookup_) {
            if(const auto* value=lookup_(id)) return {{std::string_view{value->id},value}};
        } else if(fallback_) {
            const auto found=fallback_->find(id);
            if(found!=fallback_->end()) return {{found->first,found->second}};
        }
        return {};
    }
    const_iterator end() const noexcept { return {}; }
    bool contains(std::string_view id) const { return find(id)!=end(); }
};

template<class Records>
    requires StableRecordRange<Records, std::ranges::range_value_t<const Records>>
auto index_query_records(const Records& records)
{
    using T = std::ranges::range_value_t<const Records>;
    return QueryRecordIndex<T>::prepare(records);
}

template<class T> class QueryOrderedRecords {
    using Rows = std::vector<const T*>;
    std::function<Rows(std::size_t)> prepare_;
    mutable std::mutex mutex_;
    mutable std::array<std::unique_ptr<const Rows>, 3> prepared_;
public:
    // Selectors and source storage remain stable for this object's lifetime.
    // Copy view wrappers; borrow owning containers through a reference view.
    template<class Records, class Name, class Address>
        requires StableRecordRange<Records, T>
    QueryOrderedRecords(const Records& values, Name name, Address address)
        : prepare_([source = std::views::all(values), name = std::move(name),
                    address = std::move(address)](std::size_t order) mutable {
            Rows rows;
            rows.reserve(std::ranges::size(source));
            for (const auto& value : source) rows.push_back(std::addressof(value));
            if (order == 0) {
                std::ranges::stable_sort(rows, {}, [](const T* value) { return std::string_view{value->id}; });
            } else if (order == 1) {
                std::ranges::stable_sort(rows, [&](const T* a, const T* b) {
                    return std::tuple{name(*a), std::string_view{a->id}}
                        < std::tuple{name(*b), std::string_view{b->id}};
                });
            } else {
                std::ranges::stable_sort(rows, [&](const T* a, const T* b) {
                    const auto left = address(*a), right = address(*b);
                    return std::tuple{!left.has_value(), left ? left->value : 0, std::string_view{a->id}}
                        < std::tuple{!right.has_value(), right ? right->value : 0, std::string_view{b->id}};
                });
            }
            return rows;
        }) {}

    const Rows& for_order(std::size_t order) const
    {
        if (order >= prepared_.size()) throw std::out_of_range("Unknown catalog record order");
        std::lock_guard lock(mutex_);
        auto& rows = prepared_[order];
        // Preparation failure leaves this slot empty and every prior order intact.
        if (!rows) rows = std::make_unique<const Rows>(prepare_(order));
        return *rows;
    }
};

} // namespace diffzilla::detail
