/**
 * @file KeyLog.h
 * @brief The key log (17b-2): every DM identity key and device list the server hands out, in an append-only Merkle log.
 *
 * A server that wanted to read someone's messages could hand one asker a key
 * of its own making and everyone else the real one. The log makes that
 * visible: every identity key stored (first keys, Start over) and every
 * device list accepted is a leaf, never removed, and every answer that hands
 * one out proves it is in the log under a head the server signed. Clients
 * keep the heads they saw and check each new one extends the last; two that
 * do not (two different roots for one size, both signed) prove the server
 * showed different people different logs. KeyLogMath.h has the tree.
 *
 * Storage (migration 46), all sealed rows: keylog_leaves (one per leaf, its
 * bytes and hash), keylog_nodes (every perfect subtree, so a proof is
 * O(log n) reads) and keylog_heads (the signed heads). A leaf is appended in
 * the transaction that writes its key or list, as the last step before the
 * commit, under one writer lock held to the end of the commit (Append): a key
 * is never on file without its leaf, and leaves get their indexes in commit
 * order. Heads are signed only on a thread of their own, at most once a
 * second: after appends, and as soon as the second is up when an answer needs
 * one that covers its leaf (the answer waits for it, briefly). A head is
 * served only once the integrity anchor's file holds it, synced to disk, so a
 * crash cannot take back a head someone saw. A log found shorter than the
 * anchored head, or with another root at that size, is held: its tables go
 * read-only, it signs nothing and serves only the head it had stored, until
 * the operator accepts it.
 *
 * At every start (unless held), each identity and device list on file that
 * the log does not hold as its account's newest leaf of that kind goes in, in
 * account order, identity first: at the first start, all of them.
 *
 * Thread-safe.
 */

#pragma once

#include "KeyLogMath.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QPair>
#include <QSqlDatabase>
#include <QString>
#include <QStringList>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace synapsys::network { class ServerIdentity; }

namespace synapsys::services {

    class UserDatabase;

    /**
     * @class KeyLog
     * @brief The log's state, its appends, its signed heads and its proofs.
     */
    class KeyLog {
    public:
        /** @brief Gap between two signed heads while appends come in. */
        static constexpr int kHeadEveryMs = 1000;

        /** @brief Longest an answer waits for a head that covers its leaf. */
        static constexpr int kHeadWaitMs = 1500;

        /** @brief Heads kept in keylog_heads: the newest. Clients ask for the latest and prove older ones by size. */
        static constexpr int kHeadsKept = 16;

        /**
         * @struct Head
         * @brief A signed tree head.
         */
        struct Head {
            uint64_t size = 0;      ///< Leaves it covers; 0 for none signed yet.
            QByteArray root;        ///< The tree's root, 32 bytes.
            qint64 timestampMs = 0; ///< When it was signed.
            QByteArray signature;   ///< The server identity's signature over network::keyLogHeadMessage().

            /** @brief {size, root, timestamp, signature}: size a number, root and signature base64, timestamp decimal ms. */
            QJsonObject toJson() const;
        };

        KeyLog(UserDatabase& database, const network::ServerIdentity& identity);
        ~KeyLog();

        KeyLog(const KeyLog&) = delete;
        KeyLog& operator=(const KeyLog&) = delete;

        /**
         * @brief Reads the log, checks it against the anchor, adds what it lacks, signs a head, starts the signer.
         *
         * After the databases and the anchor are open and the identity is
         * loaded; before any connection.
         *
         * @param freshSchema the migrations created the schema at this start.
         * @return false if the server must not start; @p why says why.
         */
        bool start(bool freshSchema, QString* why);

        /** @brief Stops the signer thread; a last head is signed if appends are waiting for one. */
        void stop();

        /**
         * @class Append
         * @brief Leaves added inside a write's transaction, under the writer lock, to the end of its commit.
         *
         * Taken as the write's last step before its commit, after every other
         * row it writes, so nothing that waits for the lock holds a row it
         * needs. Use: add...(), sealed(), commit the transaction, committed().
         * Without committed() (rolled back or failed), the log reads its edge
         * again at the next append.
         */
        class Append {
        public:
            explicit Append(KeyLog& log);
            ~Append();
            Append(const Append&) = delete;
            Append& operator=(const Append&) = delete;

            /** @return false on a bad key or a SQL error; the caller rolls back. */
            bool addIdentity(QSqlDatabase& db, uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey);

            /** @return false on a bad list or a SQL error; the caller rolls back. */
            bool addDeviceList(QSqlDatabase& db, uint64_t userId, quint32 version, const QStringList& deviceIds,
                               const QByteArray& listSignature);

            /** @return false if the rows added could not be sealed; the caller rolls back. */
            bool sealed(QSqlDatabase& db);

            /** @brief The transaction committed: the leaves are the log's now. */
            void committed();

        private:
            bool add(QSqlDatabase& db, keylog::Kind kind, uint64_t userId, const QByteArray& leafBytes, qint64 timestampMs);

            KeyLog& log_;
            std::unique_lock<std::mutex> lock_;
            keylog::Frontier pending_;
            uint64_t firstNew_ = 0;
            bool ready_ = false;
            bool done_ = false;
        };

        /** @brief The latest signed head; size 0 while the log is empty. */
        Head latestHead();

        /**
         * @brief The `log` an answer that hands out @p userId's identity keys carries; empty if there is none to give.
         *
         * {index, leafTimestamp, sth, proof}: the leaf of exactly these keys,
         * and its inclusion proof under a head that covers it.
         */
        QJsonObject identityProof(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey);

        /** @brief As identityProof(), for @p userId's device list. */
        QJsonObject deviceListProof(uint64_t userId, quint32 version, const QStringList& deviceIds, const QByteArray& listSignature);

        /**
         * @brief Both `log`s of a prekey bundle, the identity's and the list's, under one head.
         * @return {identity log, list log}; either empty if there is none to give.
         */
        std::pair<QJsonObject, QJsonObject> bundleProofs(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey,
                                                         quint32 version, const QStringList& deviceIds, const QByteArray& listSignature);

        /**
         * @brief The consistency proof between two heads' sizes.
         * @return nullopt unless 0 < @p from < @p to <= the latest head's size, or on a read error.
         */
        std::optional<QList<QByteArray>> consistency(uint64_t from, uint64_t to);

    private:
        using Clock = std::chrono::steady_clock;

        struct LeafRow {
            uint64_t index = 0;
            qint64 timestampMs = 0;
            QByteArray hash;  ///< The leaf row's leaf_hash.
        };

        /** @param locking read with shared locks: inside a writer's transaction, whose snapshot may predate leaves since committed. */
        bool loadFrontier(QSqlDatabase& db, keylog::Frontier* out, bool locking);
        std::optional<QByteArray> rootAt(QSqlDatabase& db, uint64_t size);
        bool readNodes(QSqlDatabase& db, const QList<keylog::NodeRef>& refs, QHash<QPair<int, quint64>, QByteArray>* out,
                       bool locking = false);
        std::optional<QList<QByteArray>> proofWith(QSqlDatabase& db, const std::function<std::optional<QList<QByteArray>>(const keylog::NodeSource&)>& make);
        std::optional<LeafRow> findLeaf(keylog::Kind kind, uint64_t userId,
                                        const std::function<QByteArray(qint64 timestampMs)>& bytesAt);
        std::optional<LeafRow> findIdentityLeaf(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey);
        std::optional<LeafRow> findListLeaf(uint64_t userId, quint32 version, const QStringList& deviceIds, const QByteArray& listSignature);
        QJsonObject proofFor(const LeafRow& leaf);
        QJsonObject proofFor(const LeafRow& leaf, const Head& head);
        bool reconcile(QSqlDatabase& db, QString* why);
        bool loadLatestHead(QSqlDatabase& db);

        /** @brief The edge as committed now; read again from the DB if an append did not say it committed. */
        bool currentFrontier(keylog::Frontier* out);

        /**
         * @brief Signs a head over the edge as committed now, if it grew past the latest, and serves it once it is pinned.
         *
         * Only on the signer thread, or in start() and stop() while there is none. Nothing while the log is held.
         */
        bool signHead();

        /** @brief Keeps @p head in keylog_heads and lets go of all but the newest kHeadsKept. A failure is only warned of. */
        void storeHead(const Head& head);

        /** @brief Pins @p head in the anchor, its file synced; false if it must not be served. Signer only (or start/stop). */
        bool pinDurably(const Head& head);

        /** @brief Makes @p head the one served, and wakes the answers waiting for one. */
        void publish(const Head& head);

        /** @brief A head covering leaf @p index: the latest, or the signer's next if it comes within kHeadWaitMs. */
        std::optional<Head> headCovering(uint64_t index);

        void signerLoop();

        UserDatabase& db_;
        const network::ServerIdentity& identity_;

        std::mutex writerMutex_;         ///< The one writer; frontier_, reload_. Taken after a DB connection, never before.
        keylog::Frontier frontier_;      ///< As committed.
        bool reload_ = false;            ///< An append did not say it committed: the edge is read again.
        bool started_ = false;
        bool freshSchema_ = false;       ///< The schema was made at this start.

        std::mutex headMutex_;           ///< latest_, closed_.
        std::condition_variable headReady_;  ///< latest_ moved, or the log stopped.
        Head latest_;                    ///< The head served: pinned in the anchor's file.
        bool closed_ = false;            ///< Stopped: nobody waits for a head any more.

        // The signer's own (start() and stop() while it does not run).
        bool pinned_ = false;            ///< A head went to the anchor since start.
        Clock::time_point lastSigned_{}; ///< The last head signed or tried.

        std::mutex wakeMutex_;           ///< Taken after headMutex_ or writerMutex_ when both are held.
        std::condition_variable wake_;
        bool dirty_ = false;             ///< Appends since the latest head.
        Clock::time_point dirtySince_{}; ///< The first of them.
        int wanted_ = 0;                 ///< Answers waiting for a head.
        bool repin_ = false;             ///< The operator accepted the log: the latest head is pinned again.
        bool stopping_ = false;
        std::thread signer_;
    };

} // namespace synapsys::services
