/**
 * @file SyncStore.h
 * @brief The sync log's tables: each request's reads and writes, in one transaction per request.
 * @author SashexSRB
 *
 * Three tables, all sealed (migration 44): sync_log, the entries; sync_log_pins,
 * the DM attachments the log keeps; sync_log_state, one row per account with
 * the next sequence number, the history switch, the bytes counted against
 * the cap and the compaction lease. Every write locks the account's state row
 * first, so the writes of one account, from any of its connections on any
 * thread, are taken one after another, and sequence numbers are handed out
 * and committed in order.
 *
 * The rules themselves are SyncRules.h's; this only reads what they need and
 * writes what they allow. The attachments the pins name live in MongoDB and
 * are the handler's to keep or let go of, before or after these run, under the
 * account's pin stripe (lockSyncPins() in SyncHandler.h).
 */

#pragma once

#include "src/rules/SyncRules.h"
#include "src/store/sql/SqlStore.h"
#include "src/store/sql/UserDatabase.h"

#include <QByteArray>
#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace synapsys::controller::sync {

    using services::UserDatabase;

    /** @brief An entry to store, read and with its pins checked. */
    struct StoreEntry {
        const EntryIn* in = nullptr;   ///< The entry as read; never one with an error.
        QVector<PinRef> pins;          ///< The pins the account may take, with their files' sizes.
    };

    /** @brief How one entry of an append ended. */
    struct EntryResult {
        enum class Code { Stored, Exists, LogFull, Disabled, NoCompaction };
        Code code = Code::LogFull;
        qint64 seq = 0;          ///< Its sequence number, once stored.
        QStringList pinned;      ///< The pins this entry added.
        QStringList kept;        ///< Those of its pins the account had already.
    };

    /** @brief How an append ended. */
    struct AppendResult {
        bool ok = false;                 ///< false: nothing was written.
        QVector<EntryResult> results;    ///< One per entry given.
        QStringList unpinned;            ///< Pins let go of to make room, for the handler to release.
        qint64 used = 0;                 ///< Bytes counted against the cap now.
        bool enabled = true;             ///< The history switch.
    };

    /** @brief One entry as a read hands it back. */
    struct ReadEntry {
        qint64 seq = 0;
        quint32 skv = 0;
        QByteArray tag;
        int kind = 0;
        QByteArray sealed;
        QString device;          ///< The device that wrote it.
    };

    /** @brief A read. */
    struct ReadResult {
        bool ok = false;
        QVector<ReadEntry> entries;
        bool more = false;       ///< Entries past the last one handed back.
        qint64 upto = 0;         ///< The last sequence number looked at, left-out entries included; the reader moves on to it.
        qint64 used = 0;
        bool enabled = true;
    };

    /** @brief A compaction's start. */
    struct BeginResult {
        bool ok = false;
        QString error;           ///< BUSY, or empty.
        QString compactionId;
        qint64 untilMs = 0;      ///< When the lease lapses unless a page or the commit comes first.
        int retryAfterSeconds = 0; ///< For BUSY: when the running lease lapses at the latest.
    };

    /** @brief A compaction's commit. */
    struct CommitResult {
        bool ok = false;
        QString error;           ///< NO_COMPACTION or INVALID_FORMAT, or empty.
        qint64 used = 0;
        int deleted = 0;         ///< Entries the pages replaced.
        QStringList unpinned;    ///< Pins let go of, for the handler to release.
        QVector<qint64> pageSeqs; ///< The pages' sequence numbers as committed, in their order: fresh, past the log's end.
    };

    /** @brief The history switch, set. */
    struct SwitchResult {
        bool ok = false;
        bool changed = false;
        bool enabled = true;
        qint64 used = 0;
        QStringList unpinned;    ///< Every pin, once switched off, for the handler to release.
    };

    /**
     * @brief The sync log's reads and writes, on the users database's connections.
     *
     * Holds nothing of its own: any number of them may run at once, each
     * borrowing a pooled connection per request.
     */
    class SyncStore : services::SqlStore {
    public:
        explicit SyncStore(UserDatabase& db) : SqlStore(db.pool(), kLogPrefix) {}

        /**
         * @brief Stores what of an append may be stored, in order, and makes room by letting go of the oldest pins.
         * @param userId The account.
         * @param deviceId The writing device, from its binding.
         * @param entries The entries that read, each with the pins the account may take.
         * @param cap The cap in bytes.
         * @param nowMs Now.
         */
        AppendResult append(uint64_t userId, const QString& deviceId, const QVector<StoreEntry>& entries, qint64 cap, qint64 nowMs);

        /**
         * @brief Hands back the committed entries after @p afterSeq, in order, a page at a time.
         *
         * An entry whose row or bytes do not carry the server's seal is left
         * out, as if it were not there: the account's devices see a gap.
         */
        ReadResult read(uint64_t userId, qint64 afterSeq, int maxEntries);

        /** @brief Starts a compaction for @p deviceId: one per account, the lease for kLeaseMs. */
        BeginResult begin(uint64_t userId, const QString& deviceId, qint64 nowMs);

        /** @brief Replaces the entries up to commit.uptoSeq by the compaction's pages, at once. */
        CommitResult commit(uint64_t userId, const QString& deviceId, const Commit& commit, qint64 nowMs);

        /** @brief Sets the history switch; off deletes every message entry and every pin. */
        SwitchResult setEnabled(uint64_t userId, bool enabled, qint64 nowMs);

        /**
         * @brief Which of @p ids the account's log holds a pin for, among the rows that carry their seal.
         * @return Them; nullopt on a SQL error, when nothing may be let go of.
         */
        std::optional<QSet<QString>> heldPins(uint64_t userId, const QStringList& ids);

        /**
         * @brief Deletes the pages of compactions whose lease lapsed, and their leases, for up to @p limit accounts.
         *
         * Any write of the account does the same; this is for accounts that
         * write nothing for a while.
         *
         * @return How many accounts were settled.
         */
        int settleLapsedLeases(qint64 nowMs, int limit);

    private:
        static constexpr const char* kLogPrefix = "sync log:";
    };

}
