#pragma once
#include "record_table.hpp"
#include <concepts>
#include <functional>
#include <queue>
#include <string_view>
#include <type_traits>

namespace diffzilla::detail {
// Structural access for revision indexes. Tokens borrow the retained table root.
// Consumption is restricted to private buffers with no escaped mutable aliases.
struct RecordTableAccess {
    template<class T> using Node = typename RecordTable<T>::Node;
    template<class T, class Checkpoint> static RecordTable<T> consume(std::vector<T> rows, Checkpoint checkpoint) {
        static_assert(std::is_nothrow_move_constructible_v<T>);
        return RecordTable<T>(RecordTable<T>::consumed(std::span<T>{rows}, checkpoint));
    }
    template<class T> static const Node<T>* root(const RecordTable<T>& table) noexcept { return table.root_.get(); }
    template<class T, class Visitor> static void visit(const RecordTable<T>& table, Visitor visitor) {
        std::vector<const Node<T>*> pending;
        if (root(table)) pending.push_back(root(table));
        while (!pending.empty()) {
            const auto* node = pending.back(); pending.pop_back(); visitor(node);
            if (!node->leaf()) {
                pending.push_back(node->children().right.get());
                pending.push_back(node->children().left.get());
            }
        }
    }
    // Pairs rows at equal positions of two versions of one table, skipping
    // subtrees they share. Returns false when the shapes differ; a caller
    // must then compare the tables row by row (rows visited so far are void).
    template<class T, class Visit> static bool zip_changed(const RecordTable<T>& before, const RecordTable<T>& after, Visit&& visit) {
        const auto zip = [&](const auto& self, const Node<T>* x, const Node<T>* y, std::size_t offset) -> bool {
            if (x == y) return true;
            if (!x || !y || x->count != y->count || x->leaf() != y->leaf()) return false;
            if (x->leaf()) {
                const auto& a = x->rows();
                const auto& b = y->rows();
                for (std::size_t k = 0; k < a.size(); ++k) if (&a[k] != &b[k]) visit(offset + k, a[k], b[k]);
                return true;
            }
            const auto& xc = x->children();
            const auto& yc = y->children();
            if (xc.left->count != yc.left->count) return false;
            return self(self, xc.left.get(), yc.left.get(), offset)
                && self(self, xc.right.get(), yc.right.get(), offset + xc.left->count);
        };
        return zip(zip, root(before), root(after), 0);
    }
    template<class T> struct Difference {
        std::vector<const Node<T>*> retired, created;
        std::size_t examined = 0;
    };
    // Match shared subtrees by identity, with both frontiers processed from
    // greatest height downward. Rotations can move a shared subtree to another
    // position; comparing equal numeric positions would miss that sharing.
    template<class T> static Difference<T> difference(const RecordTable<T>& before, const RecordTable<T>& after) {
        Difference<T> result;
        if (before.same_storage(after)) return result;
        using N = Node<T>;
        struct ByHeight { bool operator()(const N* a, const N* b) const noexcept { return a->height < b->height; } };
        using Pending = std::priority_queue<const N*, std::vector<const N*>, ByHeight>;
        Pending old_nodes, new_nodes;
        if (root(before)) old_nodes.push(root(before));
        if (root(after)) new_nodes.push(root(after));
        const auto expand = [](Pending& pending, const N* node) {
            if (!node->leaf()) { pending.push(node->children().left.get()); pending.push(node->children().right.get()); }
        };
        while (!old_nodes.empty() || !new_nodes.empty()) {
            const auto height = std::max(old_nodes.empty() ? 0u : old_nodes.top()->height,
                                         new_nodes.empty() ? 0u : new_nodes.top()->height);
            std::vector<const N*> old_level, new_level;
            while (!old_nodes.empty() && old_nodes.top()->height == height) { old_level.push_back(old_nodes.top()); old_nodes.pop(); }
            while (!new_nodes.empty() && new_nodes.top()->height == height) { new_level.push_back(new_nodes.top()); new_nodes.pop(); }
            result.examined += old_level.size() + new_level.size();
            std::sort(old_level.begin(), old_level.end(), std::less<const N*>{});
            std::sort(new_level.begin(), new_level.end(), std::less<const N*>{});
            std::size_t a = 0, b = 0;
            while (a < old_level.size() || b < new_level.size()) {
                if (a < old_level.size() && b < new_level.size() && old_level[a] == new_level[b]) { ++a; ++b; }
                else if (b == new_level.size() || (a < old_level.size() && std::less<const N*>{}(old_level[a], new_level[b]))) {
                    const auto* node = old_level[a++]; result.retired.push_back(node); expand(old_nodes, node);
                } else {
                    const auto* node = new_level[b++]; result.created.push_back(node); expand(new_nodes, node);
                }
            }
        }
        return result;
    }
};

// Sorted persistent records provide an associative index without copying its
// entire backing table. Key lookup follows one tree path; updates also copy one chunk.
// Borrowed keys/values must remain valid under the caller's retained revision.
template<class Key, class Value> class RecordIndex {
public:
    struct Entry { Key key; Value value; };
private:
    RecordTable<Entry> entries_;
    std::size_t lower_bound(const Key& key) const {
        return entries_.partition_point([&](const Entry& entry) { return std::less<Key>{}(entry.key, key); });
    }
public:
    static RecordIndex seal(std::vector<Entry> entries) {
        std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) { return std::less<Key>{}(a.key, b.key); });
        for (std::size_t i = 1; i < entries.size(); ++i)
            if (!std::less<Key>{}(entries[i-1].key, entries[i].key)) throw std::invalid_argument("Duplicate index key");
        RecordIndex result; result.entries_ = RecordTable<Entry>::seal(entries); return result;
    }
    // Entries are freshly prepared index data, never caller-owned record rows.
    template<class Checkpoint> static RecordIndex consume(std::vector<Entry> entries, Checkpoint checkpoint) {
        checkpoint();
        std::size_t comparisons = 0;
        std::sort(entries.begin(), entries.end(), [&](const Entry& a, const Entry& b) {
            if (++comparisons % 256 == 0) checkpoint();
            return std::less<Key>{}(a.key, b.key);
        });
        for (std::size_t i = 1; i < entries.size(); ++i) {
            if (i % 256 == 0) checkpoint();
            if (!std::less<Key>{}(entries[i-1].key, entries[i].key)) throw std::invalid_argument("Duplicate index key");
        }
        RecordIndex result; result.entries_ = RecordTableAccess::consume(std::move(entries), checkpoint); return result;
    }
    std::size_t size() const noexcept { return entries_.size(); }
    const auto& entries() const noexcept { return entries_; }
    const Value* find(const Key& key) const {
        const auto position = lower_bound(key);
        if (position == size() || std::less<Key>{}(key, entries_.at(position).key)) return nullptr;
        return &entries_.at(position).value;
    }
    RecordIndex put(Key key, Value value) const {
        const auto position = lower_bound(key);
        RecordIndex result;
        // Rebind the key as well as its value. Equal string_view contents may
        // refer to a retired leaf and cannot keep their old character pointer.
        if (position < size() && !std::less<Key>{}(key, entries_.at(position).key))
            result.entries_ = entries_.replace(position, Entry{std::move(key), std::move(value)});
        else result.entries_ = entries_.insert(position, Entry{std::move(key), std::move(value)});
        return result;
    }
    RecordIndex erase(const Key& key) const {
        const auto position = lower_bound(key);
        if (position == size() || std::less<Key>{}(key, entries_.at(position).key)) return *this;
        RecordIndex result; result.entries_ = entries_.erase(position); return result;
    }
};

struct RecordIdentity {
    template<class T> std::string_view operator()(const T& row) const noexcept { return row.id; }
};
struct IndexedTableInspection;

template<class T, class KeyOf = RecordIdentity>
    requires std::semiregular<KeyOf> && std::same_as<std::invoke_result_t<const KeyOf&, const T&>, std::string_view>
class [[nodiscard]] IndexedRecordTable : public std::ranges::view_interface<IndexedRecordTable<T, KeyOf>> {
    using Nodes = RecordTableAccess;
    using Node = typename Nodes::Node<T>;
    struct Locator { const Node* leaf; std::size_t slot; };
    using IdIndex = RecordIndex<std::string_view, Locator>;
    using ParentIndex = RecordIndex<const Node*, const Node*>;
    // Index keys borrow these rows. No index owns a model/editor parent chain.
    RecordTable<T> records_;
    IdIndex ids_;
    ParentIndex parents_;
    [[no_unique_address]] KeyOf key_{};
public:
    struct Work { std::size_t nodes_examined = 0, records_indexed = 0, identity_updates = 0, parent_updates = 0, rank_steps = 0; };
private:
    Work work_;
    std::size_t rank(std::string_view id, Work* work) const {
        const auto* location = ids_.find(id);
        if (!location) throw std::out_of_range("Record ID does not exist");
        const auto* child = location->leaf;
        std::size_t result = location->slot, steps = 0;
        while (child != Nodes::root(records_)) {
            if (++steps > 2 * std::numeric_limits<std::size_t>::digits) throw std::logic_error("Invalid parent index cycle");
            const auto* parent_entry = parents_.find(child);
            if (!parent_entry) throw std::logic_error("Missing record parent edge");
            const auto* parent = *parent_entry;
            const auto& branches = parent->children();
            if (child == branches.right.get()) result += branches.left->count;
            else if (child != branches.left.get()) throw std::logic_error("Invalid record parent edge");
            child = parent;
        }
        if (work) work->rank_steps += steps;
        return result;
    }
    IndexedRecordTable refreshed(RecordTable<T> records, Work work) const {
        const auto difference = Nodes::difference(records_, records);
        IndexedRecordTable result;
        result.records_ = std::move(records); result.ids_ = ids_; result.parents_ = parents_; result.key_ = key_;
        result.work_ = work; result.work_.nodes_examined = difference.examined;
        std::vector<typename IdIndex::Entry> fresh;
        for (const auto* node : difference.created) {
            if (node->leaf()) {
                const auto& rows = node->rows();
                for (std::size_t slot = 0; slot < rows.size(); ++slot) {
                    fresh.push_back({key_(rows[slot]), {node, slot}}); ++result.work_.records_indexed;
                }
            } else {
                const auto& children = node->children();
                result.parents_ = result.parents_.put(children.left.get(), node);
                result.parents_ = result.parents_.put(children.right.get(), node);
                result.work_.parent_updates += 2;
            }
        }
        // Remove retired entries after creating edges: no retired node can be
        // a surviving child. Root collapse can promote an unchanged old child.
        for (const auto* node : difference.retired) { result.parents_ = result.parents_.erase(node); ++result.work_.parent_updates; }
        if (Nodes::root(result.records_)) { result.parents_ = result.parents_.erase(Nodes::root(result.records_)); ++result.work_.parent_updates; }
        std::sort(fresh.begin(), fresh.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
        for (std::size_t i = 1; i < fresh.size(); ++i)
            if (fresh[i-1].key == fresh[i].key) throw std::logic_error("Duplicate updated record ID");
        for (const auto* node : difference.retired) if (node->leaf()) {
            for (const auto& old : node->rows()) {
                ++result.work_.records_indexed;
                const auto id = key_(old);
                const auto found = std::lower_bound(fresh.begin(), fresh.end(), id,
                    [](const auto& entry, std::string_view value) { return entry.key < value; });
                if (found == fresh.end() || found->key != id) { result.ids_ = result.ids_.erase(id); ++result.work_.identity_updates; }
            }
        }
        for (const auto& entry : fresh) { result.ids_ = result.ids_.put(entry.key, entry.value); ++result.work_.identity_updates; }
        return result;
    }
    template<class Value> IndexedRecordTable replaced_value(std::string_view id, Value&& value) const {
        if (key_(value) != id) throw std::invalid_argument("Replacement cannot change record ID");
        Work work; const auto index = rank(id, &work);
        return refreshed(records_.replace(index, std::forward<Value>(value)), work);
    }
    template<class Value> IndexedRecordTable inserted_value(std::size_t index, Value&& value) const {
        if (key_(value).empty() || ids_.find(key_(value))) throw std::invalid_argument("Empty or duplicate record ID");
        return refreshed(records_.insert(index, std::forward<Value>(value)), Work{});
    }
    template<bool ConsumeIndexes, class Checkpoint>
    static IndexedRecordTable build_records(RecordTable<T> records, KeyOf key, Checkpoint checkpoint) {
        if constexpr (ConsumeIndexes) checkpoint();
        IndexedRecordTable result; result.records_ = std::move(records); result.key_ = std::move(key);
        std::vector<typename IdIndex::Entry> ids;
        std::vector<typename ParentIndex::Entry> parents;
        ids.reserve(result.size());
        Nodes::visit(result.records_, [&](const Node* node) {
            if constexpr (ConsumeIndexes) checkpoint();
            ++result.work_.nodes_examined;
            if (node->leaf()) {
                const auto& rows = node->rows();
                for (std::size_t slot = 0; slot < rows.size(); ++slot) {
                    const auto id = result.key_(rows[slot]);
                    if (id.empty()) throw std::invalid_argument("Record ID is empty");
                    ids.push_back({id, {node, slot}}); ++result.work_.records_indexed;
                }
            } else {
                parents.push_back({node->children().left.get(), node});
                parents.push_back({node->children().right.get(), node});
            }
        });
        result.work_.identity_updates = ids.size(); result.work_.parent_updates = parents.size();
        if constexpr (ConsumeIndexes) {
            result.ids_ = IdIndex::consume(std::move(ids), checkpoint);
            result.parents_ = ParentIndex::consume(std::move(parents), checkpoint);
        } else {
            result.ids_ = IdIndex::seal(std::move(ids)); result.parents_ = ParentIndex::seal(std::move(parents));
        }
        return result;
    }
    friend struct IndexedTableInspection;
public:
    IndexedRecordTable() = default;
    static IndexedRecordTable from_records(RecordTable<T> records, KeyOf key = {}) {
        return build_records<false>(std::move(records), std::move(key), [] {});
    }
    // Takes already-owned immutable rows and fresh index preparation buffers.
    template<class Checkpoint> static IndexedRecordTable from_owned_records(
        RecordTable<T> records, KeyOf key, Checkpoint checkpoint) {
        return build_records<true>(std::move(records), std::move(key), std::move(checkpoint));
    }
    static IndexedRecordTable seal(std::span<const T> input, KeyOf key = {}) { return from_records(RecordTable<T>::seal(input), std::move(key)); }
    std::size_t size() const noexcept { return records_.size(); }
    bool empty() const noexcept { return records_.empty(); }
    const auto& records() const noexcept { return records_; }
    // Non-owning index entries borrow the record tree; expose their backing
    // for conservative retained-storage accounting, without copying indexes.
    const auto& identity_entries() const noexcept { return ids_.entries(); }
    const auto& parent_entries() const noexcept { return parents_.entries(); }
    const Work& last_work() const noexcept { return work_; }
    const T& at(std::size_t index) const { return records_.at(index); }
    const T* find(std::string_view id) const {
        const auto* location = ids_.find(id);
        return location ? &location->leaf->rows().at(location->slot) : nullptr;
    }
    std::size_t position(std::string_view id) const { return rank(id, nullptr); }
    // Bind values first and consume them only after resolving the ID. A call
    // such as replace(value.id, std::move(value)) must not move the ID early.
    IndexedRecordTable replace(std::string_view id, const T& value) const { return replaced_value(id, value); }
    IndexedRecordTable replace(std::string_view id, T&& value) const { return replaced_value(id, std::move(value)); }
    IndexedRecordTable insert(std::size_t index, const T& value) const { return inserted_value(index, value); }
    IndexedRecordTable insert(std::size_t index, T&& value) const { return inserted_value(index, std::move(value)); }
    IndexedRecordTable erase(std::string_view id) const {
        Work work; const auto index = rank(id, &work); return refreshed(records_.erase(index), work);
    }
    IndexedRecordTable move(std::string_view id, std::size_t to) const {
        Work work; const auto from = rank(id, &work);
        if (to >= size()) throw std::out_of_range("Move index exceeds table size");
        if (from == to) { auto result = *this; result.work_ = {}; return result; }
        return refreshed(records_.move(from, to), work);
    }
    auto begin() const noexcept { return records_.begin(); }
    auto end() const noexcept { return records_.end(); }
};
}
