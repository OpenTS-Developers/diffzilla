#pragma once
#include "session.hpp"
#include <QObject>
#include <QThread>
namespace diffzilla::gui
{
// GUI-thread lifetime for a review launched from one captured image finding.
// Preparation may be busy without changing the draft. Apply consumes the scope
// before dispatch, so the resulting revision change cannot cancel its own edit.
class ImageReviewScope final : public QObject
{
    Q_OBJECT
  public:
    ImageReviewScope(ImageContextCapture source, QObject* parent) : QObject(parent), source_(std::move(source))
    {
        setObjectName("imageReviewScope");
    }
    const ImageContextCapture& source() const noexcept { return source_; }
    bool valid() const noexcept { return state_ == State::Reviewing; }
    bool consume()
    {
        Q_ASSERT(QThread::currentThread() == thread());
        if (!valid())
            return false;
        state_ = State::Consumed;
        return true;
    }
    void revoke()
    {
        Q_ASSERT(QThread::currentThread() == thread());
        if (!valid())
            return;
        state_ = State::Revoked;
        emit invalidated();
    }
  signals:
    void invalidated();

  private:
    enum class State { Reviewing, Consumed, Revoked };
    State state_ = State::Reviewing;
    ImageContextCapture source_;
};
} // namespace diffzilla::gui
