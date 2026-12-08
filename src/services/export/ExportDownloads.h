/** @file ExportDownloads.h @brief Members' own data exports: built when asked, kept sealed until fetched, deleted after seven days. */
#pragma once

#include "src/utils/SecretBuffer.h"

#include <QByteArray>
#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QThreadPool>

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace synapsys::model { struct ServerContext; }

namespace synapsys::services {

    /** @brief One export per account, built one at a time on a thread of their own, fetched with ATTACH_FETCH by its id. */
    class ExportDownloads {
    public:
        /** @brief What a request was answered. */
        enum class Answer { Ready, Building, Started, TooSoon };

        /** @brief Deletes the sealed exports an earlier run left: their keys went with it. */
        explicit ExportDownloads(model::ServerContext& ctx);

        /** @brief Waits for the build under way, then deletes every export. */
        ~ExportDownloads();

        ExportDownloads(const ExportDownloads&) = delete;
        ExportDownloads& operator=(const ExportDownloads&) = delete;

        /** @brief The account's ready export (@p ready), the one building, or a new build; TooSoon within a day of its last (@p retryAfter). */
        Answer request(uint64_t userId, QJsonObject* ready, int* retryAfter);

        /** @return Record @p index of the account's ready export @p id as an ATTACH_FETCH answer; empty when it is none of theirs. */
        QJsonObject chunk(uint64_t userId, const QString& id, int index);

        /** @brief Deletes the account's export @p id. @return Whether it was one. */
        bool release(uint64_t userId, const QString& id);

        /** @brief Deletes whatever the account has, built or building, as when it is deleted. */
        void forget(uint64_t userId);

    private:
        /** @brief One account's export. */
        struct Entry {
            QString id;                             ///< 32 hex characters, unlike any attachment's in use.
            std::shared_ptr<utils::SecretBuffer> key; ///< Shared with the build, which may outlive a forget().
            std::string path;                       ///< Empty while building.
            qint64 size = 0;
            int chunkCount = 0;
            QDateTime expiresAt;
        };

        void build(uint64_t userId, QString id, std::shared_ptr<utils::SecretBuffer> key);
        QJsonObject readyJson(const Entry& entry) const;
        void drop(std::map<uint64_t, Entry>::iterator it);

        model::ServerContext& ctx_;
        std::mutex mutex_;
        std::map<uint64_t, Entry> entries_;
        QThreadPool builds_;
    };

}
