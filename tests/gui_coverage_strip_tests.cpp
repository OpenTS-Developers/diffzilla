#include "gui/image_coverage_strip.hpp"
#include "gui/theme.hpp"
#include <QApplication>
#include <QHelpEvent>
#include <QJsonObject>
#include <QKeyEvent>
#include <QSignalSpy>
#include <QWheelEvent>
#include <QtTest>
#include <array>
#include <random>
using namespace diffzilla::gui;
namespace
{
QJsonObject range(quint64 start, quint64 size, const QString& state)
{
    return {{"rva", static_cast<qint64>(start)}, {"size", static_cast<qint64>(size)}, {"state", state}};
}
QPoint center_of(const ImageCoverageStrip& strip, int x)
{
    return {strip.strip_rect().left() + x, strip.strip_rect().center().y()};
}
} // namespace
class GuiCoverageStripTests final : public QObject
{
    Q_OBJECT
  private slots:
    void colors_gaps_and_geometry()
    {
        ImageCoverageStrip strip;
        strip.resize(600, strip.sizeHint().height());
        strip.show();
        QVERIFY(strip.set_ranges(
            {range(0, 10, "matched"), range(10, 1, "differing"), range(20, 5, "excluded"), range(25, 5, "mapped")}));
        QCOMPARE(strip.view_start(), std::uint64_t(0));
        QCOMPARE(strip.view_end(), std::uint64_t(30));
        const auto rect = strip.strip_rect();
        QCOMPARE(rect.width(), 600);
        for (int x = 0; x < rect.width(); ++x) {
            const auto expected = x < 200 ? 0 : x < 220 ? 1 : x < 400 ? -1 : x < 500 ? 2 : 3;
            QCOMPARE(strip.range_at(center_of(strip, x)), expected);
        }
        QCOMPARE(strip.range_at(rect.topLeft() - QPoint(1, 0)), -1);
        QCOMPARE(strip.range_at(rect.bottomRight() + QPoint(1, 0)), -1);
        const auto image = strip.grab().toImage();
        const auto sample = [&](int x) {
            const auto point = center_of(strip, x);
            return image.pixelColor(static_cast<int>(point.x() * image.devicePixelRatio()),
                                    static_cast<int>(point.y() * image.devicePixelRatio()));
        };
        const auto& colors = ui::colors();
        QCOMPARE(sample(100), colors.coverage_matching.color());
        QCOMPARE(sample(210), colors.coverage_differing.color());
        QCOMPARE(sample(450), colors.coverage_excluded.color());
        QCOMPARE(sample(550), colors.coverage_mapped.color());
    }
    void the_legend_totals_come_from_the_bytes_in_each_state()
    {
        ImageCoverageStrip strip;
        QSignalSpy changed(&strip, &ImageCoverageStrip::rangesChanged);
        QVERIFY(strip.set_ranges(
            {range(0, 10, "matched"), range(10, 1, "differing"), range(20, 5, "excluded"), range(25, 5, "unresolved"), range(30, 4, "unconfirmed")}));
        QCOMPARE(changed.count(), 1);
        // In the strip's state order: matching, size unconfirmed, excluded, mapped, unmapped, incomplete, differing.
        const std::array<std::uint64_t, 7> bytes{10, 4, 5, 0, 0, 5, 1};
        QVERIFY(strip.state_bytes() == bytes);
        QVERIFY(!strip.set_ranges({range(0, 10, "no such state")}));
        QCOMPARE(changed.count(), 2);
        QVERIFY(strip.state_bytes() == (std::array<std::uint64_t, 7>{}));
    }
    void compressed_pixels_match_independent_interval_oracle()
    {
        std::mt19937 random(0x5CA1AB1E);
        const std::array<QString, 5> names{"matching", "excluded", "mapped", "unmapped", "differing"};
        ImageCoverageStrip strip;
        strip.show();
        for (int attempt = 0; attempt < 100; ++attempt) {
            QJsonArray input;
            std::array<int, 64> rows;
            rows.fill(-1);
            std::vector<unsigned> ranks;
            for (int byte = 0; byte < 64; ++byte) {
                if (byte != 0 && byte != 63 && random() % 4 == 0)
                    continue;
                const auto state = random() % 5;
                rows[byte] = static_cast<int>(ranks.size());
                ranks.push_back(state + 1);
                input.append(range(byte, 1, names[state]));
            }
            const auto width = 1 + random() % 180;
            strip.resize(static_cast<int>(width), strip.sizeHint().height());
            QCoreApplication::processEvents();
            QVERIFY(strip.set_ranges(input));
            for (unsigned pixel = 0; pixel < width; ++pixel) {
                int best = -1;
                unsigned rank = 0;
                for (unsigned byte = 0; byte < 64; ++byte)
                    if (rows[byte] >= 0 && byte * width < (pixel + 1) * 64 && (byte + 1) * width > pixel * 64 &&
                        ranks[rows[byte]] > rank) {
                        best = rows[byte];
                        rank = ranks[best];
                    }
                QCOMPARE(strip.range_at(center_of(strip, static_cast<int>(pixel))), best);
            }
        }
    }
    void tiny_difference_full_address_space_and_zoom()
    {
        ImageCoverageStrip strip;
        strip.resize(616, strip.sizeHint().height());
        strip.show();
        QVERIFY(strip.set_ranges({range(0, 0x7fffffff, "matching"), range(0x7fffffff, 1, "differing"),
                                  range(0x80000000, 0x80000000, "matching")}));
        QCOMPARE(strip.view_end(), std::uint64_t(1) << 32);
        bool visible = false;
        for (int x = 0; x < strip.strip_rect().width(); ++x)
            visible |= strip.range_at(center_of(strip, x)) == 1;
        QVERIFY(visible);
        strip.set_selected(1);
        QTest::keyClick(&strip, Qt::Key_S);
        QCOMPARE(strip.view_start(), std::uint64_t(0x7fffffff));
        QCOMPARE(strip.view_end(), std::uint64_t(0x80000000));
        for (int x = 0; x < strip.strip_rect().width(); ++x)
            QCOMPARE(strip.range_at(center_of(strip, x)), 1);
        QTest::keyClick(&strip, Qt::Key_0);
        QCOMPARE(strip.view_start(), std::uint64_t(0));
        QCOMPARE(strip.view_end(), std::uint64_t(1) << 32);
        QTest::keyClick(&strip, Qt::Key_End);
        QCOMPARE(strip.selected(), 2);
        QTest::keyClick(&strip, Qt::Key_Plus);
        QVERIFY(strip.view_end() > strip.view_start());
        QVERIFY(strip.view_end() <= (std::uint64_t(1) << 32));
        // Switching raw/effective partitions preserves this viewport.
        const auto begin = strip.view_start(), end = strip.view_end();
        QVERIFY(strip.set_ranges({range(0, 0x7fffffff, "matched"), range(0x7fffffff, 1, "excluded"),
                                  range(0x80000000, 0x80000000, "matched")}));
        QCOMPARE(strip.view_start(), begin);
        QCOMPARE(strip.view_end(), end);
        const auto pos = strip.strip_rect().center();
        QWheelEvent wheel(pos, strip.mapToGlobal(pos), QPoint(), QPoint(0, 120), Qt::NoButton, Qt::ControlModifier,
                          Qt::NoScrollPhase, false);
        QApplication::sendEvent(&strip, &wheel);
        QVERIFY(wheel.isAccepted());
        QVERIFY(strip.view_end() - strip.view_start() < end - begin);
    }
    void selection_navigation_and_reentrant_destruction()
    {
        ImageCoverageStrip strip;
        strip.resize(616, strip.sizeHint().height());
        strip.show();
        QVERIFY(strip.set_ranges({range(0x1000, 10, "matching"), range(0x1010, 10, "differing")}));
        QSignalSpy selected(&strip, &ImageCoverageStrip::rangeSelected);
        QSignalSpy activated(&strip, &ImageCoverageStrip::rangeActivated);
        QTest::mouseClick(&strip, Qt::LeftButton, Qt::NoModifier, center_of(strip, 25));
        QCOMPARE(strip.selected(), 0);
        QCOMPARE(selected.count(), 1);
        QCOMPARE(activated.count(), 0); // Selection stays usable for stale captures.
        strip.set_navigation_enabled(true);
        QTest::keyClick(&strip, Qt::Key_End);
        QCOMPARE(strip.selected(), 1);
        QCOMPARE(activated.count(), 0);
        QTest::keyClick(&strip, Qt::Key_Return);
        QCOMPARE(activated.count(), 1);
        QCOMPARE(activated.at(0).at(0).toInt(), 1);
        QTest::keyClick(&strip, Qt::Key_Left);
        QCOMPARE(strip.selected(), 0);
        QTest::keyClick(&strip, Qt::Key_Left);
        QCOMPARE(strip.selected(), 0);
        strip.set_navigation_enabled(false);
        QTest::keyClick(&strip, Qt::Key_Return);
        QCOMPARE(activated.count(), 1);
        auto* doomed = new ImageCoverageStrip;
        QVERIFY(doomed->set_ranges({range(0, 1, "matching")}));
        doomed->set_selected(0);
        doomed->set_navigation_enabled(true);
        bool survived = false;
        connect(doomed, &ImageCoverageStrip::rangeSelected, doomed, [doomed] { delete doomed; });
        connect(doomed, &ImageCoverageStrip::rangeActivated, &strip, [&] { survived = true; });
        QKeyEvent press(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
        QApplication::sendEvent(doomed, &press);
        QVERIFY(!survived);
    }
    void admission_and_no_partial_display()
    {
        ImageCoverageStrip strip;
        strip.resize(616, strip.sizeHint().height());
        strip.show();
        const QJsonArray good{range(0x1000, 10, "matching")};
        for (const auto& bad : std::vector<QJsonArray>{{range(0x1000, 0, "matching")},
                                                       {range(0xffffffff, 2, "matching")},
                                                       {range(0, 1, "surprise")},
                                                       {range(10, 10, "mapped"), range(19, 1, "unmapped")},
                                                       {QJsonObject{{"rva", 0.5}, {"size", 1}, {"state", "mapped"}}}}) {
            QVERIFY(strip.set_ranges(good));
            QVERIFY(!strip.set_ranges(bad));
            QCOMPARE(strip.view_end(), std::uint64_t(0));
            QCOMPARE(strip.selected(), -1);
            QCOMPARE(strip.range_at(strip.strip_rect().center()), -1);
        }
        QJsonArray oversized;
        for (int i = 0; i < 200001; ++i)
            oversized.append(range(i, 1, "matching"));
        QVERIFY(!strip.set_ranges(oversized));
        oversized.removeLast();
        QVERIFY(strip.set_ranges(oversized));
        QTest::keyClick(&strip, Qt::Key_End);
        QCOMPARE(strip.selected(), 199999);
        strip.zoom_to_selected();
        QCOMPARE(strip.view_start(), std::uint64_t(199999));
        QCOMPARE(strip.range_at(strip.strip_rect().center()), 199999);
        QVERIFY(strip.set_ranges({}));
        QVERIFY(strip.set_ranges(good));
        QCOMPARE(strip.view_start(), std::uint64_t(0x1000));
        QCOMPARE(strip.view_end(), std::uint64_t(0x100a));
    }
};
QTEST_MAIN(GuiCoverageStripTests)
#include "gui_coverage_strip_tests.moc"
