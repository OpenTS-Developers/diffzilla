#pragma once
#include <algorithm>
#include <array>
#include <iterator>
#include <limits>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <utility>
#include <variant>
#include <vector>

namespace diffzilla::detail {
struct RecordTableInspection;
struct RecordTableAccess;

// An owning immutable view. Copies retain storage; iterators borrow that storage.
// Updates return new roots and never change references into retained roots.
// This is record storage, not a validated Project capability.
template<class T> class [[nodiscard]] RecordTable : public std::ranges::view_interface<RecordTable<T>> {
    static constexpr std::size_t chunk_size = 128;
    struct Node;
    using Owner = std::shared_ptr<const Node>;
    struct Children { Owner left, right; };
    struct Node {
        std::variant<std::vector<T>, Children> value;
        std::size_t count;
        unsigned height;
        const T* last;
        explicit Node(std::vector<T> rows)
            : value(std::in_place_index<0>, std::move(rows)),
              count(std::get<0>(value).size()), height(1), last(&std::get<0>(value).back()) {}
        Node(Owner left, Owner right)
            : value(std::in_place_index<1>, Children{left, right}),
              count(left->count + right->count), height(1 + std::max(left->height, right->height)), last(right->last) {}
        bool leaf() const noexcept { return value.index() == 0; }
        const std::vector<T>& rows() const { return std::get<0>(value); }
        const Children& children() const { return std::get<1>(value); }
    };
    Owner root_;
    static unsigned height(const Owner& node) noexcept { return node ? node->height : 0; }
    static Owner branch(Owner left, Owner right) {
        if (!left) return right;
        if (!right) return left;
        return std::make_shared<const Node>(std::move(left), std::move(right));
    }
    static Owner balance(Owner left, Owner right) {
        if (height(left) > height(right) + 1) {
            const auto& a = left->children();
            if (height(a.left) >= height(a.right))
                return branch(a.left, branch(a.right, std::move(right)));
            const auto& b = a.right->children();
            return branch(branch(a.left, b.left), branch(b.right, std::move(right)));
        }
        if (height(right) > height(left) + 1) {
            const auto& a = right->children();
            if (height(a.right) >= height(a.left))
                return branch(branch(std::move(left), a.left), a.right);
            const auto& b = a.left->children();
            return branch(branch(std::move(left), b.left), branch(b.right, a.right));
        }
        return branch(std::move(left), std::move(right));
    }
    // Only private producer buffers may use this path. Public sealing still
    // copies, because moving cannot revoke escaped mutable string/vector aliases.
    template<class Checkpoint> static Owner consumed(std::span<T> rows, Checkpoint& checkpoint) {
        checkpoint();
        if (rows.empty()) return {};
        if (rows.size() <= chunk_size)
            return std::make_shared<const Node>(std::vector<T>(
                std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end())));
        const auto chunks = 1 + (rows.size() - 1) / chunk_size;
        const auto middle = (chunks / 2) * chunk_size;
        return branch(consumed(rows.first(middle), checkpoint), consumed(rows.subspan(middle), checkpoint));
    }
    static Owner sealed(std::span<const T> rows) {
        if (rows.empty()) return {};
        if (rows.size() <= chunk_size)
            return std::make_shared<const Node>(std::vector<T>(rows.begin(), rows.end()));
        const auto chunks = 1 + (rows.size() - 1) / chunk_size;
        const auto middle = (chunks / 2) * chunk_size;
        return branch(sealed(rows.first(middle)), sealed(rows.subspan(middle)));
    }
    static Owner replaced(const Owner& node, std::size_t index, T value) {
        if (node->leaf()) {
            auto rows = node->rows();
            rows[index] = std::move(value);
            return std::make_shared<const Node>(std::move(rows));
        }
        const auto& children = node->children();
        if (index < children.left->count)
            return branch(replaced(children.left, index, std::move(value)), children.right);
        return branch(children.left, replaced(children.right, index - children.left->count, std::move(value)));
    }
    static Owner inserted(const Owner& node, std::size_t index, T value) {
        if (!node) {
            std::vector<T> rows;
            rows.push_back(std::move(value));
            return std::make_shared<const Node>(std::move(rows));
        }
        if (node->leaf()) {
            auto rows = node->rows();
            rows.insert(rows.begin() + static_cast<std::ptrdiff_t>(index), std::move(value));
            if (rows.size() <= chunk_size) return std::make_shared<const Node>(std::move(rows));
            const auto middle = rows.size() / 2;
            std::vector<T> left, right;
            left.reserve(middle); right.reserve(rows.size() - middle);
            std::move(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(middle), std::back_inserter(left));
            std::move(rows.begin() + static_cast<std::ptrdiff_t>(middle), rows.end(), std::back_inserter(right));
            return branch(std::make_shared<const Node>(std::move(left)), std::make_shared<const Node>(std::move(right)));
        }
        const auto& children = node->children();
        if (index < children.left->count)
            return balance(inserted(children.left, index, std::move(value)), children.right);
        return balance(children.left, inserted(children.right, index - children.left->count, std::move(value)));
    }
    static Owner erased(const Owner& node, std::size_t index) {
        if (node->leaf()) {
            if (node->count == 1) return {};
            auto rows = node->rows();
            rows.erase(rows.begin() + static_cast<std::ptrdiff_t>(index));
            return std::make_shared<const Node>(std::move(rows));
        }
        const auto& children = node->children();
        if (index < children.left->count)
            return balance(erased(children.left, index), children.right);
        return balance(children.left, erased(children.right, index - children.left->count));
    }
    explicit RecordTable(Owner root) noexcept : root_(std::move(root)) {}
    friend struct RecordTableInspection;
    friend struct RecordTableAccess;
public:
    RecordTable() = default;
    RecordTable(const RecordTable&) noexcept = default;
    RecordTable& operator=(const RecordTable&) noexcept = default;
    RecordTable(RecordTable&&) noexcept = default;
    RecordTable& operator=(RecordTable&&) noexcept = default;
    static RecordTable seal(std::span<const T> rows) { return RecordTable(sealed(rows)); }
    std::size_t size() const noexcept { return root_ ? root_->count : 0; }
    bool empty() const noexcept { return !root_; }
    bool same_storage(const RecordTable& other) const noexcept { return root_ == other.root_; }
    const T& at(std::size_t index) const {
        if (index >= size()) throw std::out_of_range("Record index exceeds table size");
        const auto* node = root_.get();
        while (!node->leaf()) {
            const auto& children = node->children();
            if (index < children.left->count) node = children.left.get();
            else { index -= children.left->count; node = children.right.get(); }
        }
        return node->rows()[index];
    }
    // Predicate must describe a true prefix followed by a false suffix.
    // Cached subtree boundaries avoid repeated indexed walks or linear scans.
    template<class Predicate> std::size_t partition_point(Predicate predicate) const {
        const auto* node = root_.get();
        if (!node) return 0;
        std::size_t offset = 0;
        while (!node->leaf()) {
            const auto& children = node->children();
            if (predicate(*children.left->last)) { offset += children.left->count; node = children.right.get(); }
            else node = children.left.get();
        }
        std::size_t first = 0, last = node->count;
        while (first < last) {
            const auto middle = first + (last - first) / 2;
            if (predicate(node->rows()[middle])) first = middle + 1;
            else last = middle;
        }
        return offset + first;
    }
    const T& front() const { return at(0); }
    const T& back() const { return at(size() - 1); }
    RecordTable replace(std::size_t index, T value) const {
        if (index >= size()) throw std::out_of_range("Replacement index exceeds table size");
        return RecordTable(replaced(root_, index, std::move(value)));
    }
    RecordTable insert(std::size_t index, T value) const {
        if (index > size()) throw std::out_of_range("Insertion index exceeds table size");
        if (size() == std::numeric_limits<std::size_t>::max()) throw std::length_error("Record table size limit reached");
        return RecordTable(inserted(root_, index, std::move(value)));
    }
    RecordTable erase(std::size_t index) const {
        if (index >= size()) throw std::out_of_range("Erasure index exceeds table size");
        return RecordTable(erased(root_, index));
    }
    // 'to' is the final index after moving one existing record.
    RecordTable move(std::size_t from, std::size_t to) const {
        if (from >= size() || to >= size()) throw std::out_of_range("Move index exceeds table size");
        if (from == to) return *this;
        T value = at(from);
        return erase(from).insert(to, std::move(value));
    }
    class const_iterator {
        // An AVL tree with at most SIZE_MAX leaves has height below twice
        // size_t's bit width. Pending right subtrees make traversal linear.
        std::array<const Node*, 2 * std::numeric_limits<std::size_t>::digits> pending_{};
        std::size_t pending_size_ = 0, position_ = 0;
        const Node* root_ = nullptr;
        const T* current_ = nullptr;
        const T* end_ = nullptr;
        void descend(const Node* node) noexcept {
            while (!node->leaf()) {
                const auto& children = node->children();
                pending_[pending_size_++] = children.right.get();
                node = children.left.get();
            }
            current_ = node->rows().data(); end_ = current_ + node->rows().size();
        }
        friend class RecordTable;
        const_iterator(const Node* root, bool end) noexcept : position_(end && root ? root->count : 0), root_(root) {
            if (root && !end) descend(root);
        }
    public:
        using value_type = T;
        using reference = const T&;
        using pointer = const T*;
        using difference_type = std::ptrdiff_t;
        using iterator_category = std::forward_iterator_tag;
        const_iterator() = default;
        reference operator*() const noexcept { return *current_; }
        pointer operator->() const noexcept { return current_; }
        const_iterator& operator++() noexcept {
            ++position_;
            if (++current_ == end_) {
                if (pending_size_) descend(pending_[--pending_size_]);
                else { current_ = nullptr; end_ = nullptr; }
            }
            return *this;
        }
        const_iterator operator++(int) noexcept { auto old = *this; ++*this; return old; }
        bool operator==(const const_iterator& other) const noexcept { return root_ == other.root_ && position_ == other.position_; }
    };
    const_iterator begin() const noexcept { return {root_.get(), false}; }
    const_iterator end() const noexcept { return {root_.get(), true}; }
};
}
