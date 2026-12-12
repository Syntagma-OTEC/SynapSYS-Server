/**
 * @file PlexusStore.h
 * @brief The three Plexus tables: links, their queues, blocked servers.
 *
 * Every row is sealed (RowSeal.h) in the transaction that writes it; a row that fails its seal is treated as not
 * there, and a queue body is checked against its sealed hash when read. PlexusLinks decides and writes link rows
 * whole. Thread-safe as the pool is; calls return false on any failure, a busy pool included, and never throw.
 */

#pragma once

#include "src/store/sql/SqlStore.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <functional>
#include <vector>

namespace synapsys::services {

    namespace plexus {

        /** @brief One row of plexus_links. */
        struct LinkRow {
            quint64 id = 0;                ///< link_id, a snowflake.
            QByteArray fingerprint;        ///< The pinned identity fingerprint, 32 raw bytes.
            QString alias;                 ///< This server's name for it.
            QString address;               ///< As typed.
            QString state;                 ///< The last state recorded.
            bool paused = false;
            bool autoPaused = false;       ///< Paused by its strikes, not by hand.
            QByteArray pendingFingerprint; ///< The key it presented instead, until approved; empty for none.
            QString lastError;             ///< The last dial's failure, empty when none.
            qint64 stateSinceMs = 0;
            QStringList features;          ///< Agreed at the last hello.
            int linkVersion = 0;           ///< Agreed at the last hello; 0 before one.
            QByteArray peerKey;            ///< Its identity key once seen, 32 bytes; empty before.
            QByteArray txEpoch;            ///< Names this side's queue towards it, 16 bytes.
            quint64 txNextSeq = 1;         ///< The number the next item gets.
            QByteArray rxEpoch;            ///< Its queue's epoch as last seen; empty before.
            quint64 rxLastSeq = 0;         ///< The last item taken from it under rxEpoch.
            qint64 createdAtMs = 0;
            int peerMaxFileMb = 0;         ///< The largest file it takes, as its last hello said; 0 before one.
            QString peerName;              ///< Its server name as it last said (srv/profile/v1), cleaned; empty for none.
            QString peerIconHash;          ///< The hash of its icon as this server rebuilt it; empty for none.
        };

        /** @brief One row of plexus_blocked_servers. */
        struct BlockedRow {
            QByteArray fingerprint;  ///< 32 raw bytes.
            QString alias;           ///< Its alias when blocked, empty if it had none.
            qint64 sinceMs = 0;
            bool sealed = true;      ///< false: it failed its seal and is kept anyway, as a block fails closed; sealed again by the next block.
        };

        /** @brief One queued item. */
        struct QueueItem {
            quint64 seq = 0;
            QString kind;
            QByteArray body;
            qint64 createdAtMs = 0;
            qint64 expiresAtMs = 0;
            quint64 ownerUserId = 0;  ///< The member it was queued for; 0 for none.
        };

        /** @brief What one link's queue holds. */
        struct QueueStats {
            qint64 count = 0;
            qint64 bytes = 0;
            qint64 oldestCreatedMs = 0; ///< 0 when empty.
        };

        /** @brief Reads and writes the Plexus tables. */
        class Store : SqlStore {
        public:
            explicit Store(ConnectionPool& pool);

            /** @brief Every link row that holds its seal; false if the table could not be read. */
            bool loadLinks(std::vector<LinkRow>* out);

            /** @brief Every blocked server whose row holds its seal. */
            bool loadBlocked(std::vector<BlockedRow>* out);

            /** @brief Adds a link row. */
            bool insertLink(const LinkRow& row);

            /** @brief Writes every column of a link row as @p row has it. */
            bool saveLink(const LinkRow& row);

            /** @brief Deletes a link's queue, then its row, in one transaction. */
            bool deleteLink(quint64 id);

            /** @brief Adds a blocked server, or writes over one whose row failed its seal. */
            bool insertBlocked(const BlockedRow& row);

            /** @brief Deletes a blocked server. */
            bool deleteBlocked(const QByteArray& fingerprint);

            /** @brief Adds @p item to the queue of @p link and writes @p link (its tx_next_seq moved on) in one transaction. */
            bool enqueue(const LinkRow& link, const QueueItem& item);

            /** @brief Makes the next item of a batch, in order inside its transaction; false aborts it. enqueueBatch() sets seq, times and owner. */
            using ItemMaker = std::function<bool(int index, QString* kind, QByteArray* body)>;

            /**
             * @brief Adds @p count items made by @p make to @p link's queue, all or none, and writes @p link (tx_next_seq already past the batch).
             * Each body is made just before it is written, so file chunks are held one at a time. Refused whole over
             * @p maxBytes of bodies or with any body over @p maxItemBytes.
             */
            bool enqueueBatch(const LinkRow& link, quint64 firstSeq, int count, qint64 createdAtMs, qint64 expiresAtMs,
                              quint64 ownerUserId, qint64 maxBytes, int maxItemBytes, const ItemMaker& make, qint64* bytes);

            /** @brief Deletes the items of @p linkId queued for @p ownerUserId whose kind starts with one of @p prefixes. */
            bool deleteOwned(quint64 linkId, quint64 ownerUserId, const QStringList& prefixes, int* deleted);

            /** @brief Deletes every item of @p kind on @p linkId for @p ownerUserId (0: owned by nobody) whose body @p match takes. */
            bool deleteOwnedMatching(quint64 linkId, quint64 ownerUserId, const QString& kind,
                                     const std::function<bool(const QByteArray&)>& match, int* deleted);

            /** @brief Body bytes of items of @p kind (empty: any) queued on @p linkId, of those @p ownerUserId's, and their count. */
            bool kindBytes(quint64 linkId, const QString& kind, quint64 ownerUserId, qint64* linkBytes, qint64* ownerBytes,
                           qint64* ownerItems = nullptr);

            /** @brief Writes a linked server's icon (base64 of a PNG, empty for none) over its row; the caller then saves the row. */
            bool savePeerIcon(quint64 linkId, const QByteArray& iconBase64);

            /** @brief A linked server's icon, if it matches the hash its sealed row names. */
            bool peerIcon(quint64 linkId, const QString& hash, QByteArray* iconBase64);

            /**
             * @brief The items of @p linkId after @p afterSeq, in order, at most @p limit.
             * An item failing its seal is left out and its number goes to @p broken, for dropBroken(), so it cannot stop the queue behind it.
             */
            bool readQueue(quint64 linkId, quint64 afterSeq, int limit, std::vector<QueueItem>* out,
                           std::vector<quint64>* broken = nullptr);

            /** @brief Deletes the items of @p linkId numbered @p seqs that failed their seal when read. */
            bool dropBroken(quint64 linkId, const std::vector<quint64>& seqs);

            /** @brief Seqs and body sizes after @p afterSeq, at most @p limit, bodies unread: the sender picks what fits its window first. */
            bool readQueueSizes(quint64 linkId, quint64 afterSeq, int limit, std::vector<std::pair<quint64, qint64>>* out);

            /** @brief Deletes every item of @p linkId whose kind starts with one of @p prefixes (a few short ASCII ones, such as "dm/"). */
            bool deleteKinds(quint64 linkId, const QStringList& prefixes);

            /** @brief Deletes every item of @p linkId up to @p upTo: the other side took them. */
            bool deleteUpTo(quint64 linkId, quint64 upTo);

            /**
             * @brief Reads (bodies too, for the expiry hook) and deletes in one transaction the items after @p afterSeq expired by @p nowMs, oldest first.
             * A row failing its seal or body hash is deleted but not given out; @p removed counts every row deleted.
             */
            bool takeExpired(quint64 linkId, qint64 nowMs, quint64 afterSeq, int limit, std::vector<QueueItem>* out, int* removed);

            /** @brief How many items @p linkId holds and its oldest item's time, without adding up bytes. */
            bool head(quint64 linkId, qint64* count, qint64* oldestCreatedMs);

            /** @brief How many items and bytes @p linkId holds, and its oldest item's time. */
            bool stats(quint64 linkId, QueueStats* out);
        };

    }
}
