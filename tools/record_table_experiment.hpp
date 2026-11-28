#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace diffzilla::experiment {
// Private immutable update-only storage experiment. Not a production model.
// Iterators borrow the table, as ordinary container iterators do.
template<class T> class RecordTable {
    static constexpr std::size_t leaf_bits = 7, branch_bits = 5;
    static constexpr std::size_t leaf_size = 1u << leaf_bits, branches = 1u << branch_bits;
    struct Node {
        std::array<std::shared_ptr<const Node>, branches> children{};
        std::vector<T> rows;
    };
    using Owner = std::shared_ptr<const Node>;
    Owner root_;
    std::size_t size_ = 0;
    unsigned depth_ = 0;
    static const Node* leaf(const Node* node, unsigned depth, std::size_t index) {
        while (depth) {
            const auto shift = leaf_bits + branch_bits * (--depth);
            node = node->children[(index >> shift) & (branches - 1)].get();
        }
        return node;
    }
    static Owner replaced(const Owner& previous, unsigned depth, std::size_t index, T value) {
        auto next = std::make_shared<Node>(*previous);
        if (!depth) next->rows[index & (leaf_size - 1)] = std::move(value);
        else {
            const auto child = (index >> (leaf_bits + branch_bits * (depth - 1))) & (branches - 1);
            next->children[child] = replaced(previous->children[child], depth - 1, index, std::move(value));
        }
        return next;
    }
public:
    RecordTable() = default;
    RecordTable(const RecordTable&) = default;
    RecordTable& operator=(const RecordTable&) = default;
    RecordTable(RecordTable&& other) noexcept
        : root_(std::move(other.root_)), size_(std::exchange(other.size_, 0)),
          depth_(std::exchange(other.depth_, 0)) {}
    RecordTable& operator=(RecordTable&& other) noexcept {
        if (this != &other) {
            root_ = std::move(other.root_);
            size_ = std::exchange(other.size_, 0);
            depth_ = std::exchange(other.depth_, 0);
        }
        return *this;
    }
    static RecordTable seal(std::span<const T> input) {
        RecordTable table;
        table.size_ = input.size();
        std::vector<Owner> level;
        for (std::size_t offset = 0; offset < input.size();) {
            const auto count = std::min(leaf_size, input.size() - offset);
            auto node = std::make_shared<Node>();
            node->rows.assign(input.begin() + offset, input.begin() + offset + count);
            level.push_back(std::move(node));
            offset += count;
        }
        while (level.size() > 1) {
            std::vector<Owner> parents;
            for (std::size_t offset = 0; offset < level.size();) {
                auto node = std::make_shared<Node>();
                const auto count = std::min(branches, level.size() - offset);
                for (std::size_t i = 0; i < count; ++i) node->children[i] = level[offset + i];
                parents.push_back(std::move(node));
                offset += count;
            }
            level = std::move(parents);
            ++table.depth_;
        }
        if (!level.empty()) table.root_ = std::move(level.front());
        return table;
    }
    std::size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return !size_; }
    const T& at(std::size_t index) const {
        if (index >= size_) throw std::out_of_range("Record index exceeds table size");
        return leaf(root_.get(), depth_, index)->rows[index & (leaf_size - 1)];
    }
    RecordTable replace(std::size_t index, T value) const {
        if (index >= size_) throw std::out_of_range("Record index exceeds table size");
        auto result = *this;
        result.root_ = replaced(root_, depth_, index, std::move(value));
        return result;
    }
    class const_iterator {
        const Node* root_ = nullptr;
        unsigned depth_ = 0;
        std::size_t index_ = 0;
        mutable const Node* cached_ = nullptr;
        mutable std::size_t cached_block_ = static_cast<std::size_t>(-1);
    public:
        using value_type = T;
        using reference = const T&;
        using pointer = const T*;
        using difference_type = std::ptrdiff_t;
        using iterator_category = std::forward_iterator_tag;
        const_iterator() = default;
        const_iterator(const Node* root, unsigned depth, std::size_t index)
            : root_(root), depth_(depth), index_(index) {}
        reference operator*() const {
            const auto block = index_ >> leaf_bits;
            if (block != cached_block_) {
                cached_ = leaf(root_, depth_, index_);
                cached_block_ = block;
            }
            return cached_->rows[index_ & (leaf_size - 1)];
        }
        pointer operator->() const { return &**this; }
        const_iterator& operator++() { ++index_; return *this; }
        const_iterator operator++(int) { auto previous = *this; ++*this; return previous; }
        bool operator==(const const_iterator& other) const noexcept {
            return root_ == other.root_ && index_ == other.index_;
        }
    };
    const_iterator begin() const { return {root_.get(), depth_, 0}; }
    const_iterator end() const { return {root_.get(), depth_, size_}; }
};

// Independent immutable flat-vector control: identical semantics, full copies.
template<class T> class FlatTable {
    std::shared_ptr<const std::vector<T>> rows_;
    const std::vector<T>& values() const {
        static const std::vector<T> empty;
        return rows_ ? *rows_ : empty;
    }
public:
    static FlatTable seal(std::span<const T> input) {
        FlatTable table;
        table.rows_ = std::make_shared<const std::vector<T>>(input.begin(), input.end());
        return table;
    }
    std::size_t size() const noexcept { return values().size(); }
    bool empty() const noexcept { return values().empty(); }
    const T& at(std::size_t index) const { return values().at(index); }
    FlatTable replace(std::size_t index, T value) const {
        if (index >= size()) throw std::out_of_range("Record index exceeds table size");
        auto rows = std::make_shared<std::vector<T>>(values());
        (*rows)[index] = std::move(value);
        FlatTable result;
        result.rows_ = std::move(rows);
        return result;
    }
    auto begin() const { return values().begin(); }
    auto end() const { return values().end(); }
};
}
