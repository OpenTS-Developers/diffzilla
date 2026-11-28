#include "gui_reference_fixture.hpp"
#include "project_transaction.hpp"

#include <QEvent>
#include <QElapsedTimer>
#include <QSettings>
#include <QSignalSpy>
#include <QTest>
#include <QTimer>

#include <set>

namespace {
using namespace reference_test;

ReferenceQueryRequest incoming()
{
    return {{ReferenceSubjectKind::Address, {}, Rva{0x2040}}, ReferenceMatch::Resolved};
}

void wait_query(Session& session)
{
    require(QTest::qWaitFor([&] { return !session.reference_page().pending && session.reference_page().request_id != 0; }, 10000),
        "Reference query did not finish");
    require(session.reference_page().problem.isEmpty(), "Reference query reported a problem");
}

void request_page(Session& session, std::size_t offset)
{
    QSignalSpy delivered(&session, &Session::referencePageChanged);
    const auto request = session.reference_page().request_id;
    require(session.request_reference_page(offset), "Reference page request was rejected");
    require(QTest::qWaitFor([&] {
        return delivered.count() != 0 && session.reference_page().request_id == request
            && session.reference_page().offset == offset && !session.reference_page().pending;
    }, 10000), "Reference page was not delivered at the requested offset");
    require(session.reference_page().problem.isEmpty(), "Reference page reported a problem");
}

class ReferenceSessionTests final : public QObject {
    Q_OBJECT
    QTemporaryDir settings_;
    std::unique_ptr<Fixture> fixture_;
private slots:
    void initTestCase()
    {
        QVERIFY(settings_.isValid());
        qunsetenv("DIFFZILLA_IMAGE");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("gui-reference-session-tests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings_.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings_.path());
        fixture_ = std::make_unique<Fixture>();
    }

    void command_facts_preserve_reference_semantics()
    {
        try {
            Session session; QSignalSpy errors(&session, &Session::errorOccurred);
            session.open(fixture_->project_path, fixture_->image_path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().has_image && !session.busy(), 10000);
            for (const auto* id : {"r-first", "r-second", "r-call", "r-rejected", "r-unresolved", "r-anchor"}) {
                session.inspect_reference(id);
                QTRY_VERIFY_WITH_TIMEOUT(!session.reference_pending() && session.reference() && session.reference()->reference.id == id, 10000);
                const auto full = *session.reference(); QVERIFY(full.presentation_ready);
                session.inspect_reference_commands(id);
                QTRY_VERIFY_WITH_TIMEOUT(!session.reference_pending() && session.reference() && session.reference()->request_id != full.request_id, 10000);
                const auto partial = *session.reference(); QVERIFY(!partial.presentation_ready);
                const auto& a = full.reference; const auto& b = partial.reference;
                QVERIFY(std::tie(a.id,a.contribution_id,a.source,a.kind,a.target_id,a.addend,a.observed_target,a.state,a.provenance,a.file,a.line)
                    == std::tie(b.id,b.contribution_id,b.source,b.kind,b.target_id,b.addend,b.observed_target,b.state,b.provenance,b.file,b.line));
                QCOMPARE(partial.anchor, full.anchor); QCOMPARE(partial.intended, full.intended); QCOMPARE(partial.problem, full.problem);
                QCOMPARE(partial.generation, session.info().generation);
                QVERIFY(partial.owner.isEmpty() && partial.target_name.isEmpty() && partial.source_label.isEmpty()
                    && partial.provenance_label.isEmpty() && partial.full_signature.isEmpty() && partial.raw_target_name.isEmpty()
                    && !partial.image_target);
            }
            session.inspect_reference("r-first"); session.inspect_reference_commands("r-second");
            QTRY_VERIFY_WITH_TIMEOUT(!session.reference_pending() && session.reference() && session.reference()->reference.id == "r-second", 10000);
            QVERIFY(!session.reference()->presentation_ready);
            session.inspect_reference_commands("r-first"); session.clear_reference();
            QVERIFY(!session.reference_pending() && !session.reference());
            session.inspect_reference_commands("missing-reference");
            QTRY_VERIFY_WITH_TIMEOUT(!session.reference_pending() && errors.count() == 1, 10000);
            QVERIFY(!session.reference()); QVERIFY(!session.info().dirty);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void bounded_pages_filters_and_explicit_overlap_choice()
    {
        try {
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred);
            session.open(fixture_->project_path, fixture_->image_path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().has_image && !session.busy(), 10000);
            session.query_references(incoming()); wait_query(session);
            QCOMPARE(session.reference_page().total, incoming_count);
            const auto request = session.reference_page().request_id;
            std::set<StableId> ids;
            std::optional<std::pair<std::uint32_t, StableId>> previous;
            for (std::size_t offset = 0; offset < incoming_count; offset += 256) {
                request_page(session, offset);
                const auto& page = session.reference_page();
                QCOMPARE(page.request_id, request);
                QCOMPARE(page.offset, offset);
                QVERIFY(!page.rows.empty() && page.rows.size() <= 256);
                for (const auto& row : page.rows) {
                    const auto key = std::pair(row.reference.source.value, row.reference.id);
                    QVERIFY(!previous || *previous < key); previous = key;
                    QVERIFY(ids.insert(row.reference.id).second);
                    QCOMPARE(row.intended, std::optional<Rva>{Rva{0x2040}});
                }
            }
            QCOMPARE(ids.size(), incoming_count);
            QVERIFY(ids.contains(pointer_id(pointer_count - 1)) && ids.contains("r-second") && ids.contains("r-alias"));
            request_page(session, 0);
            QCOMPARE(session.reference_page().rows.front().reference.id, std::string("r-second"));
            {
                WorkerGate pages(session);
                QTRY_VERIFY_WITH_TIMEOUT(pages.entered(), 3000);
                QSignalSpy delivered(&session, &Session::referencePageChanged);
                QVERIFY(session.request_reference_page(256));
                QVERIFY(session.request_reference_page(256));
                QVERIFY(session.request_reference_page(256));
                auto drained = std::make_shared<std::atomic_bool>(false);
                session.enqueue([drained] { *drained = true; });
                pages.release();
                QTRY_VERIFY_WITH_TIMEOUT(drained->load(), 3000);
                QCoreApplication::sendPostedEvents(&session, QEvent::MetaCall);
                QTRY_COMPARE_WITH_TIMEOUT(session.reference_page().offset, std::size_t{256}, 3000);
                QCOMPARE(delivered.count(), 1);
            }
            auto query = incoming(); query.search = "Other";
            session.query_references(query); wait_query(session);
            QCOMPARE(session.reference_page().total, std::size_t{2});
            query = incoming(); query.state = ReferenceState::Rejected;
            session.query_references(query); wait_query(session);
            QCOMPARE(session.reference_page().total, std::size_t{1});
            QCOMPARE(session.reference_page().rows.front().reference.id, std::string("r-rejected"));
            query = {{ReferenceSubjectKind::Contribution, "c-code", Rva{0x1000}}, ReferenceMatch::Owned};
            query.state = ReferenceState::Unresolved;
            session.query_references(query); wait_query(session);
            QCOMPARE(session.reference_page().total, std::size_t{1});
            QCOMPARE(session.reference_page().rows.front().reference.id, std::string("r-unresolved"));
            query.state.reset(); query.search = "__diffzilla_anchor_c-array";
            session.query_references(query); wait_query(session);
            QCOMPARE(session.reference_page().total, std::size_t{1});
            QCOMPARE(session.reference_page().rows.front().reference.id, std::string("r-anchor"));
            QCOMPARE(session.reference_page().rows.front().reference.target_id, std::string("anchor:c-array"));
            session.inspect_contribution(Rva{0x2094});
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
            QCOMPARE(session.contribution_view().owner_total, std::size_t{2});
            QVERIFY(!session.contribution_view().contribution);
            session.inspect_contribution(Rva{0x2094}, "c-overlap-b");
            QTRY_VERIFY_WITH_TIMEOUT(!session.contribution_view().pending, 10000);
            QVERIFY(session.contribution_view().contribution);
            QCOMPARE(session.contribution_view().contribution->id, std::string("c-overlap-b"));
            QCOMPARE(errors.count(), 0);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void superseded_worker_queries_leave_the_gui_responsive()
    {
        try {
            Session session;
            session.open(fixture_->project_path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            WorkerGate gate(session);
            QTRY_VERIFY_WITH_TIMEOUT(gate.entered(), 3000);
            unsigned ticks = 0;
            QTimer timer; timer.setInterval(1);
            connect(&timer, &QTimer::timeout, this, [&] { ++ticks; }); timer.start();
            session.query_references(incoming());
            const auto discarded = session.reference_page().request_id;
            QVERIFY(session.reference_page().pending && session.reference_page().rows.empty());
            auto current = incoming(); current.search = text(pointer_id(pointer_count - 1));
            session.query_references(current);
            const auto wanted = session.reference_page().request_id;
            QVERIFY(wanted != discarded);
            QTRY_VERIFY_WITH_TIMEOUT(ticks >= 3, 1000);
            gate.release(); wait_query(session);
            QCOMPARE(session.reference_page().request_id, wanted);
            QCOMPARE(session.reference_page().total, std::size_t{1});
            QCOMPARE(session.reference_page().rows.front().reference.id, pointer_id(pointer_count - 1));
            WorkerGate cleared(session);
            QTRY_VERIFY_WITH_TIMEOUT(cleared.entered(), 3000);
            session.request_reference_page(0);
            session.clear_reference_query();
            cleared.release();
            auto drained = std::make_shared<std::atomic_bool>(false);
            session.enqueue([drained] { *drained = true; });
            QTRY_VERIFY_WITH_TIMEOUT(drained->load(), 3000);
            QTest::qWait(20);
            QCOMPARE(session.reference_page().request_id, std::uint64_t{0});
            QVERIFY(session.reference_page().rows.empty());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void opening_survives_brief_lock_contention_without_blocking_the_gui()
    {
        try {
            const auto path = fixture_->editable_copy("brief-open-contention");
            const auto before = load_project_snapshot(native_path(path));
            auto lock = std::make_unique<detail::ProjectTransaction>(native_path(path),
                [&] { return before.project().files.materialize(); }, [](const detail::ProjectFiles&) {});
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred);
            bool released = false;
            unsigned ticks = 0;
            QTimer heartbeat; heartbeat.setInterval(1);
            connect(&heartbeat, &QTimer::timeout, this, [&] { ++ticks; }); heartbeat.start();
            QTimer::singleShot(50, &session, [&] { lock.reset(); released = true; });
            session.open(path);
            QTRY_VERIFY_WITH_TIMEOUT((session.info().loaded && !session.busy()) || !errors.isEmpty(), 5000);
            QVERIFY2(errors.isEmpty(), qPrintable(errors.isEmpty() ? QString{} : errors.at(0).at(0).toString()));
            QVERIFY(released && ticks > 0 && session.info().loaded && !session.busy());
            QCOMPARE(session.info().digest, text(before.project().digest));
            QVERIFY(!session.info().dirty && !session.info().can_undo);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void shutdown_interrupts_pending_lock_admission()
    {
        try {
            const auto path = fixture_->editable_copy("shutdown-open-contention");
            const auto before = load_project_snapshot(native_path(path));
            auto lock = std::make_unique<detail::ProjectTransaction>(native_path(path),
                [&] { return before.project().files.materialize(); }, [](const detail::ProjectFiles&) {});
            auto session = std::make_unique<Session>();
            session->set_performance_tracing(true);
            QSignalSpy started(session.get(), &Session::requestStarted);
            session->open(path);
            if (started.isEmpty()) QVERIFY(started.wait(5000));
            QTest::qWait(10);
            QVERIFY(session->busy());
            QElapsedTimer timer; timer.start();
            session.reset();
            const auto elapsed = timer.elapsed();
            qInfo("Shutdown during held-lock admission: %lld ms", static_cast<long long>(elapsed));
            QVERIFY2(elapsed < 100, qPrintable(QStringLiteral("Warm held-lock shutdown took %1ms").arg(elapsed)));
            lock.reset();
            QCOMPARE(load_project_snapshot(native_path(path)).project().files, before.project().files);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void persistent_lock_contention_preserves_the_loaded_revision()
    {
        try {
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred);
            session.open(fixture_->project_path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            QCOMPARE(errors.count(), 0);
            const auto original = session.info();
            const auto path = fixture_->editable_copy("persistent-open-contention");
            const auto before = load_project_snapshot(native_path(path));
            auto lock = std::make_unique<detail::ProjectTransaction>(native_path(path),
                [&] { return before.project().files.materialize(); }, [](const detail::ProjectFiles&) {});
            session.open(path);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !errors.isEmpty(), 5000);
            QCOMPARE(errors.count(), 1);
            QVERIFY(errors.at(0).at(0).toString().contains("project is busy"));
            QCOMPARE(session.info().root, original.root);
            QCOMPARE(session.info().generation, original.generation);
            QCOMPARE(session.info().digest, original.digest);
            QVERIFY(session.info().loaded && !session.info().dirty);
            lock.reset();
            QCOMPARE(load_project_snapshot(native_path(path)).project().files, before.project().files);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void rebind_changes_identity_membership_but_preserves_resolved_membership()
    {
        try {
            const auto path = fixture_->editable_copy("rebind-copy");
            Session session;
            QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
            session.open(path);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 10000);
            const ReferenceQueryRequest bound{{ReferenceSubjectKind::Symbol, "s-next", Rva{0x2040}}, ReferenceMatch::Bound};
            session.query_references(bound, "r-second"); wait_query(session);
            QCOMPARE(session.reference_page().total, incoming_count - 1);
            QVERIFY(session.reference_page().selected_index.has_value());
            session.rebind("r-second", "s-array");
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 10000);
            session.query_references(bound, "r-second"); wait_query(session);
            QCOMPARE(session.reference_page().total, incoming_count - 2);
            QVERIFY(session.reference_page().selection_missing);
            session.query_references(incoming(), "r-second"); wait_query(session);
            QCOMPARE(session.reference_page().total, incoming_count);
            QVERIFY(session.reference_page().selected_index.has_value() && !session.reference_page().selection_missing);
            const auto found = std::ranges::find(session.reference_page().rows, "r-second", [](const auto& row) { return row.reference.id; });
            QVERIFY(found != session.reference_page().rows.end());
            QCOMPARE(found->reference.target_id, std::string("s-array"));
            QCOMPARE(found->reference.addend, std::int64_t{0x40});
            QCOMPARE(found->intended, std::optional<Rva>{Rva{0x2040}});
            session.save("Rebind reference browser fixture");
            QTRY_VERIFY_WITH_TIMEOUT(saved.count() == 1 && !session.busy() && !session.info().dirty, 10000);
            QVERIFY(!saved.at(0).at(0).toString().isEmpty());
            Session reopened;
            QSignalSpy reopened_errors(&reopened, &Session::errorOccurred);
            reopened.open(path);
            QTRY_VERIFY_WITH_TIMEOUT((reopened.info().loaded && !reopened.busy()) || !reopened_errors.isEmpty(), 10000);
            QVERIFY2(reopened_errors.isEmpty(), qPrintable(reopened_errors.isEmpty() ? QString{} : reopened_errors.at(0).at(0).toString()));
            QVERIFY(reopened.info().loaded && !reopened.busy());
            reopened.query_references(incoming(), "r-second"); wait_query(reopened);
            QCOMPARE(reopened.reference_page().total, incoming_count);
            reopened.query_references(bound, "r-second"); wait_query(reopened);
            QCOMPARE(reopened.reference_page().total, incoming_count - 2);
            QVERIFY(reopened.reference_page().selection_missing);
            session.undo();
            QTRY_VERIFY_WITH_TIMEOUT(session.info().dirty && !session.busy(), 10000);
            session.query_references(bound, "r-second"); wait_query(session);
            QCOMPARE(session.reference_page().total, incoming_count - 1);
            QVERIFY(session.reference_page().selected_index.has_value());
            QCOMPARE(errors.count(), 0);
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
};
} // namespace
QTEST_MAIN(ReferenceSessionTests)
#include "gui_reference_session_tests.moc"
