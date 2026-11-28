#pragma once
#include "project_read_access.hpp"
#include "diffzilla/task.hpp"

namespace diffzilla::detail {
// Retain immutable rows and their logical order. Native chunks need one pointer
// per row for constant-time positional consumers; contiguous inputs need none.
// This lookup belongs to the exact table version and cannot follow a mutation.
template<class T> class PositionedRecords {
    ProjectRecords<T> rows_;
    const T* contiguous_=nullptr;
    bool uses_contiguous_=false;
    std::vector<const T*> positions_;
public:
    explicit PositionedRecords(ProjectRecords<T> rows,const NativeTaskControl* control=nullptr)
        : rows_(std::move(rows)),contiguous_(ProjectReadAccess::contiguous_data(rows_)),
          uses_contiguous_(ProjectReadAccess::is_contiguous(rows_)) {
        if(uses_contiguous_) return;
        task_checkpoint(control);positions_.reserve(rows_.size());
        std::size_t position=0;
        for(const auto& row:rows_) {
            if(position++%256==0) task_checkpoint(control);
            positions_.push_back(&row);
        }
        task_checkpoint(control);
    }
    const T& operator[](std::size_t index) const noexcept {
        return uses_contiguous_?contiguous_[index]:*positions_[index];
    }
    std::size_t size() const noexcept { return rows_.size(); }
    bool empty() const noexcept { return rows_.empty(); }
    auto begin() const { return rows_.begin(); }
    auto end() const noexcept { return rows_.end(); }
    std::size_t prepared_rows() const noexcept { return positions_.size(); }
    std::size_t storage_bytes() const noexcept { return positions_.capacity()*sizeof(const T*); }
    const ProjectRecords<T>& records() const noexcept { return rows_; }
};
}
