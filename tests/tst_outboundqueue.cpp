/**
 * @file tst_outboundqueue.cpp
 * @brief A connection's own handler never waits for its peer; the rest of an answer is handed over instead.
 *
 * Over a socket pair whose far end reads nothing, so the near end's buffer
 * fills as a peer that has stopped reading would leave it.
 */

#include <QtTest>

#include "src/network/OutboundQueue.h"

#include <sys/socket.h>

#include <chrono>
#include <memory>

using synapsys::network::OutboundQueue;

class TestOutboundQueue : public QObject {
    Q_OBJECT

private:
    /** @brief A queue on one end of a socket pair, and the other end, which nobody reads. */
    struct Pair {
        std::shared_ptr<OutboundQueue> queue;
        int peer = -1;

        ~Pair() { if (peer >= 0) ::close(peer); }
    };

    static std::unique_ptr<Pair> makePair() {
        int fds[2] = { -1, -1 };
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return nullptr;

        // Small buffers, so a few frames are enough to be far behind.
        const int small = 16 * 1024;
        ::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
        ::setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));

        auto pair = std::make_unique<Pair>();
        pair->peer = fds[1];
        pair->queue = std::make_shared<OutboundQueue>(std::make_shared<synapsys::model::SocketHandle>(fds[0]),
                                                      [](OutboundQueue*) {});
        pair->queue->setLoggedIn(true);
        return pair;
    }

    /** @brief Queues frames until the queue is past the owner's mark. */
    static void fillPastTheMark(OutboundQueue& queue) {
        const QByteArray frame(256 * 1024, 'x');
        while (!queue.ahead()) {
            QByteArray copy = frame;
            QVERIFY(queue.enqueue(Magic::None, std::move(copy)));
        }
    }

private slots:
    void theOwnerDoesNotWaitForAPeerThatStoppedReading() {
        auto pair = makePair();
        QVERIFY(pair);
        OutboundQueue::OwnerScope owner(pair->queue.get());

        fillPastTheMark(*pair->queue);
        QVERIFY(OutboundQueue::ownerAhead());

        // It used to wait here for up to the stall budget.
        const auto started = std::chrono::steady_clock::now();
        QVERIFY(pair->queue->settle(Magic::None));
        QVERIFY(std::chrono::steady_clock::now() - started < std::chrono::milliseconds(500));
    }

    void theRestOfAnAnswerIsTakenOnlyWhileAhead() {
        auto pair = makePair();
        QVERIFY(pair);
        OutboundQueue::OwnerScope owner(pair->queue.get());

        int ran = 0;
        QVERIFY(!OutboundQueue::finishLaterIfAhead([&ran] { ++ran; }));
        QVERIFY(!pair->queue->takeLater());

        fillPastTheMark(*pair->queue);
        QVERIFY(OutboundQueue::finishLaterIfAhead([&ran] { ++ran; }));

        OutboundQueue::Later rest = pair->queue->takeLater();
        QVERIFY(rest);
        QVERIFY(!pair->queue->takeLater());
        rest();
        QCOMPARE(ran, 1);
    }

    void onlyTheConnectionsOwnThreadHandsOver() {
        auto pair = makePair();
        QVERIFY(pair);
        fillPastTheMark(*pair->queue);

        // A broadcast or a relay is no answer of this connection's.
        QVERIFY(!OutboundQueue::ownerAhead());
        QVERIFY(!OutboundQueue::finishLaterIfAhead([] {}));
        QVERIFY(!pair->queue->takeLater());
    }

    void anEndedConnectionDropsWhatWasHandedOver() {
        auto pair = makePair();
        QVERIFY(pair);
        OutboundQueue::OwnerScope owner(pair->queue.get());
        fillPastTheMark(*pair->queue);

        auto alive = std::make_shared<int>(0);
        std::weak_ptr<int> watch = alive;
        QVERIFY(OutboundQueue::finishLaterIfAhead([alive] {}));
        alive.reset();
        QVERIFY(!watch.expired());

        pair->queue->close();
        QVERIFY(watch.expired());
        QVERIFY(!pair->queue->takeLater());

        // Over: taken, so the handler stops, and dropped.
        QVERIFY(OutboundQueue::finishLaterIfAhead([] {}));
        QVERIFY(!pair->queue->takeLater());
    }

    void readingCatchesTheOwnerUp() {
        auto pair = makePair();
        QVERIFY(pair);
        OutboundQueue::OwnerScope owner(pair->queue.get());
        fillPastTheMark(*pair->queue);

        // The peer reads; the reactor's flush() writes on as room appears.
        char buffer[65536];
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (pair->queue->pendingBytes() > OutboundQueue::kOwnerCaughtUpBytes
               && std::chrono::steady_clock::now() < deadline) {
            (void)::recv(pair->peer, buffer, sizeof(buffer), MSG_DONTWAIT);
            pair->queue->flush();
        }

        QVERIFY(pair->queue->pendingBytes() <= OutboundQueue::kOwnerCaughtUpBytes);
        QVERIFY(!OutboundQueue::ownerAhead());
    }

    void aLastNoticeLeavesBeforeTheSocketIsShut() {
        auto pair = makePair();
        QVERIFY(pair);
        fillPastTheMark(*pair->queue);

        // Whoever ends it does not wait, and nothing after the notice is taken.
        const auto started = std::chrono::steady_clock::now();
        pair->queue->endAfterFlush(std::chrono::milliseconds(OutboundQueue::kFinalFlushMs));
        QVERIFY(std::chrono::steady_clock::now() - started < std::chrono::milliseconds(100));
        QVERIFY(pair->queue->ending());
        QVERIFY(!pair->queue->enqueue(Magic::None, QByteArray("late")));

        // A reading peer gets all of it, then the end.
        char buffer[65536];
        qint64 got = 0;
        const qint64 expected = static_cast<qint64>(pair->queue->pendingBytes());
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        for (;;) {
            pair->queue->flush();
            const long n = ::recv(pair->peer, buffer, sizeof(buffer), MSG_DONTWAIT);
            if (n == 0) break;
            if (n > 0) got += n;
            QVERIFY2(std::chrono::steady_clock::now() < deadline, "the socket was never shut");
        }
        QVERIFY(got >= expected);
    }

    void aLastNoticeNobodyTakesEndsWithTheBudget() {
        auto pair = makePair();
        QVERIFY(pair);
        fillPastTheMark(*pair->queue);

        pair->queue->endAfterFlush(std::chrono::milliseconds(0));
        QVERIFY(pair->queue->expireIfStalled(std::chrono::steady_clock::now(), 60));
        QCOMPARE(pair->queue->pendingBytes(), std::size_t(0));
    }

    void aPeerThatLeftEndsWithoutAWarning() {
        auto pair = makePair();
        QVERIFY(pair);
        ::close(pair->peer);
        pair->peer = -1;

        QTest::failOnWarning(QRegularExpression(QStringLiteral("Dropping socket")));
        QVERIFY(!pair->queue->enqueue(Magic::None, QByteArray(64, 'x')));
    }

    void aPeerThatStoppedReadingEndsWithAWarning() {
        auto pair = makePair();
        QVERIFY(pair);
        fillPastTheMark(*pair->queue);

        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("^Dropping socket \\d+: its peer is not reading")));
        QVERIFY(pair->queue->expireIfStalled(std::chrono::steady_clock::now() + std::chrono::hours(1), 1));
    }
};

QTEST_GUILESS_MAIN(TestOutboundQueue)
#include "tst_outboundqueue.moc"
