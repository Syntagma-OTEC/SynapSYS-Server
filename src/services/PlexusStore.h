/**
 * @file PlexusStore.h
 * @brief The three Plexus tables (migration 47): links, their queues, blocked servers.
 *
 * Every row is sealed (RowSeal.h) in the transaction that writes it, and
 * every read checks the seal: a row the server did not write is treated as
 * not there. A queue item's body is sealed by its hash, which is checked when
 * the body is read. Nothing here decides anything; PlexusLinks does, and holds
 * the links in memory, so a link row is always written whole from there.
 *
 * Thread-safe as the pool is: each call borrows a connection. Calls return
 * false on any failure, a pool that stays busy included, and never throw.
 */

#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <vector>

namespace synapsys::services {

    class UserDatabase;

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
        };

        /** @brief One row of plexus_blocked_servers. */
        struct BlockedRow {
            QByteArray fingerprint;  ///< 32 raw bytes.
            QString alias;           ///< Its alias when blocked, empty if it had none.
            qint64 sinceMs = 0;
        };

        /** @brief One queued item. */
        struct QueueItem {
            quint64 seq = 0;
            QString kind;
            QByteArray body;
            qint64 createdAtMs = 0;
            qint64 expiresAtMs = 0;
        };

        /** @brief What one link's queue holds. */
        struct QueueStats {
            qint64 count = 0;
            qint64 bytes = 0;
            qint64 oldestCreatedMs = 0; ///< 0 when empty.
        };

        /**
         * @class Store
         * @brief Reads and writes the Plexus tables.
         */
        class Store {
        public:
            explicit Store(UserDatabase& database) : db_(database) {}

            /** @brief Every link row that holds its seal. @return false if the table could not be read. */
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

            /**
             * @brief Adds @p item to the queue of @p link and writes @p link (its tx_next_seq moved on) in one transaction.
             */
            bool enqueue(const LinkRow& link, const QueueItem& item);

            /**
             * @brief The items of @p linkId after @p afterSeq, in order, at most @p limit.
             *
             * An item whose row or body fails its seal is left out, as not there.
             */
            bool readQueue(quint64 linkId, quint64 afterSeq, int limit, std::vector<QueueItem>* out);

            /**
             * @brief Deletes every item of @p linkId whose kind starts with one of @p prefixes (17g-2: a link's new key is another server).
             * @param prefixes A few short ASCII prefixes of kinds, such as "dm/".
             */
            bool deleteKinds(quint64 linkId, const QStringList& prefixes);

            /** @brief Deletes every item of @p linkId up to @p upTo: the other side took them. */
            bool deleteUpTo(quint64 linkId, quint64 upTo);

            /**
             * @brief Takes out the items of @p linkId that expired by @p nowMs, those after @p afterSeq only.
             *
             * Read (bodies too, for the expiry hook) and deleted in one
             * transaction, at most @p limit of them, oldest first. A row that
             * fails its seal or its body's hash is deleted too but not given
             * out: @p removed counts every row deleted.
             */
            bool takeExpired(quint64 linkId, qint64 nowMs, quint64 afterSeq, int limit, std::vector<QueueItem>* out, int* removed);

            /** @brief How many items @p linkId holds and its oldest item's time, without adding up bytes. */
            bool head(quint64 linkId, qint64* count, qint64* oldestCreatedMs);

            /** @brief How many items and bytes @p linkId holds, and its oldest item's time. */
            bool stats(quint64 linkId, QueueStats* out);

        private:
            UserDatabase& db_;
        };

    }
}
