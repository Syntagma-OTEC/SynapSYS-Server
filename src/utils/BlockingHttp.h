/**
 * @file BlockingHttp.h
 * @brief Waits for network replies on a thread that runs no event loop of its own.
 */
#pragma once

#include <QEventLoop>
#include <QNetworkReply>
#include <QTimer>
#include <QVector>

namespace synapsys::utils {
    /** @brief Runs a local loop until every reply finished or @p deadlineMs passed; one over @p maxBytes is aborted. @return Which went over the cap. */
    inline QVector<bool> awaitReplies(const QVector<QNetworkReply*>& replies, qint64 maxBytes, int deadlineMs) {
        QVector<bool> tooLarge(replies.size(), false);
        QEventLoop loop;
        int pending = 0;

        // Tied to the loop, so nothing connected here outlives the wait.
        for (int i = 0; i < replies.size(); ++i) {
            QNetworkReply* reply = replies[i];
            if (reply->isFinished()) continue;
            ++pending;
            QObject::connect(reply, &QNetworkReply::downloadProgress, &loop, [&tooLarge, i, reply, maxBytes](qint64 got, qint64 total) {
                if (got > maxBytes || total > maxBytes) {
                    tooLarge[i] = true;
                    reply->abort();
                }
            });
            QObject::connect(reply, &QNetworkReply::finished, &loop, [&pending, &loop] {
                if (--pending == 0) loop.quit();
            });
        }
        if (pending == 0) return tooLarge;

        QTimer::singleShot(deadlineMs, &loop, &QEventLoop::quit);
        loop.exec();
        return tooLarge;
    }
}
