/**
 * @file PlexusDmStore.h
 * @brief The tables of cross-server DMs (migration 48): conversations with people on linked servers, item ids taken,
 *        linked servers' key log heads, and the mailbox rows that came over a link.
 *
 * Every row of the three new tables is sealed (RowSeal.h) in the transaction
 * that writes it, and every read checks the seal: a row the server did not
 * write is treated as not there. Nothing here decides anything; PlexusDm does.
 *
 * Thread-safe as the pool is: each call borrows a connection. Calls return
 * false (or an empty result) on any failure, a pool that stays busy included,
 * and never throw.
 */

#pragma once

#include "../rules/PlexusDmRules.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

class QSqlDatabase;

namespace synapsys::services {

    class UserDatabase;

    namespace plexusdm {

        /** @brief A linked server's heads as this server holds them: the one it verified, and a fork's evidence. */
        struct Heads {
            std::optional<Sth> current;
            std::optional<Sth> forkHeld;   ///< The head held when the contradiction came.
            std::optional<Sth> forkHeard;  ///< The head that contradicted it.

            bool forked() const { return forkHeld.has_value() && forkHeard.has_value(); }
        };

        /** @brief One control held for a device, as it came over a link. */
        struct RemoteControl {
            uint64_t toUserId = 0;
            QString toDeviceId;
            QString fromDeviceId;
            QString kind;           ///< REQUEST, ACCEPT, REJECT, END or EDIT.
            QJsonObject payload;    ///< The frame as the device gets it, without its mailbox row.
            quint64 rowId = 0;      ///< Set when held; 0 when the device's mailbox had no room.
        };

        /** @brief One message held for a device, as it came over a link. */
        struct RemoteMessage {
            uint64_t toUserId = 0;
            QString toDeviceId;
            QString fromDeviceId;
            QString ciphertext;
            QString nonce;
            qint64 timestampMs = 0;
            Key key;
            QString sendId;
            quint64 rowId = 0;      ///< Set when held; 0 when the device's mailbox had no room.
        };

        /** @brief What a delivery did. */
        enum class Delivered {
            Done,       ///< Recorded, with every row that had room.
            Duplicate,  ///< The item's id was taken before: nothing recorded, nothing to deliver again.
            Skipped,    ///< The step in its transaction said no (no such request any more): nothing recorded.
            Failed,     ///< Nothing recorded; the item comes again.
        };

        /** @brief What a change of the pair, made in the delivery's transaction, says. */
        enum class Step { Go, Skip, Fail };

        /** @brief Such a change; runs after the item's id is recorded, before the rows are held. */
        using PairStep = std::function<Step(QSqlDatabase&)>;

        /** @brief Reads and writes the tables of cross-server DMs. */
        class Store {
        public:
            explicit Store(UserDatabase& database) : db_(database) {}

            // --- Conversations -----------------------------------------------------------------------

            /** @return What this server holds of the pair; nothing there (or a row failing its seal) reads as not there. */
            PairRow pair(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId);

            /**
             * @brief Records a request between the pair: requested, by this server's member (@p byLocal) or the other person.
             *
             * A new request over an accepted conversation starts over, as a
             * local one does (a re-key).
             */
            bool request(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool byLocal);

            /** @brief Marks the pair accepted, if it was requested by @p requestedByLocal's side. @return false if not. */
            bool accept(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool requestedByLocal);

            /**
             * @brief Drops the pair's row.
             * @param onlyRequestByRemote Only a request the remote person made and nobody answered (a silent delete).
             * @return Whether a row went.
             */
            bool drop(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool onlyRequestByRemote = false);

            /** @return This server's members with an accepted conversation with @p remoteUserId over @p linkId; at most a few thousand. */
            QSet<uint64_t> acceptedMembers(quint64 linkId, uint64_t remoteUserId);

            /** @return Per link, the remote people @p localUserId has an accepted conversation with; at most a few thousand. */
            QHash<quint64, QList<uint64_t>> acceptedPartners(uint64_t localUserId);

            /** @brief request(), inside the caller's transaction. */
            static bool requestIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool byLocal);

            /** @brief accept(), inside the caller's transaction. @return Go when it changed the row, Skip when there was none to change. */
            static Step acceptIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool requestedByLocal);

            /** @brief drop(), inside the caller's transaction. @return Go when a row went, Skip when there was none. */
            static Step dropIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool onlyRequestByRemote = false);

            /** @brief Everything kept for one link: conversations, heads, item ids, mailbox rows that came over it. */
            bool dropLink(quint64 linkId);

            // --- Heads -------------------------------------------------------------------------------

            /** @return The heads held for @p linkId; rows failing their seal are left out. */
            Heads heads(quint64 linkId);

            /** @brief Keeps @p sth as the head verified for @p linkId. */
            bool saveCurrent(quint64 linkId, const Sth& sth);

            /** @brief Keeps both heads of a contradiction as evidence; the first stays if one is kept already. */
            bool saveFork(quint64 linkId, const Sth& held, const Sth& heard);

            // --- Sends waiting for an answer ----------------------------------------------------------

            /** @brief One send queued for a linked server, not answered yet. */
            struct Sent {
                QByteArray sendId;
                uint64_t fromUserId = 0;
                uint64_t toUserId = 0;
            };

            /** @brief Records a send queued for @p linkId (a request per device carries one first message: kept once). */
            bool recordSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId);

            /** @brief Takes the send out if it is one of ours for exactly that pair. @return Whether it was. */
            bool takeSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId);

            /** @return Whether the send is one of ours for exactly that pair, without taking it (an expiry keeps it). */
            bool hasSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId);

            /** @return The sends of @p linkId not answered yet, at most @p limit. */
            std::vector<Sent> sentFor(quint64 linkId, int limit);

            /** @brief Forgets the sends recorded before @p beforeMs. @return How many went, -1 on failure. */
            int pruneSent(qint64 beforeMs);

            /** @brief Forgets the requests from other servers left unanswered since before @p beforeMs. @return How many went, -1 on failure. */
            int pruneRemoteRequests(qint64 beforeMs);

            // --- Statuses held for one's own devices ------------------------------------------------------

            /** @brief Deletes the statuses held for @p deviceId about @p sendId (base64): a newer one replaces them. */
            bool dropHeldStatus(uint64_t userId, const QString& deviceId, const QString& sendId);

            // --- Item ids ----------------------------------------------------------------------------

            /** @brief Forgets the item ids taken before @p beforeMs. @return How many went, -1 on failure. */
            int pruneSeen(qint64 beforeMs);

            /**
             * @brief Records the item @p itemId of @p linkId and holds @p controls and @p messages, in one transaction.
             *
             * The id first: one taken before makes it a Duplicate and
             * nothing is written. Each row is held within its device's
             * bounds (and one remote sender's share of them); one with no
             * room keeps rowId 0 and the rest go on. @p step, when given,
             * changes the pair in the same transaction (a request recorded,
             * a request accepted, a conversation ended): Skip there rolls
             * everything back, the item's id included. Live delivery is the
             * caller's, after this returns.
             *
             * @param remoteUserId The sender on the other server, whose share of each mailbox is bounded.
             */
            Delivered deliver(quint64 linkId, const QByteArray& itemId, uint64_t remoteUserId,
                              std::vector<RemoteControl>& controls, std::vector<RemoteMessage>& messages,
                              const PairStep& step = PairStep());

            /** @brief Records only the item id: for an item that delivers nothing held. Duplicate as deliver(). */
            Delivered markSeen(quint64 linkId, const QByteArray& itemId);

            // --- Blocks, profiles, forgetting --------------------------------------------------------

            /** @return This server's members with any conversation row with @p remoteUserId over @p linkId; a few thousand at most. */
            QSet<uint64_t> membersWithRow(quint64 linkId, uint64_t remoteUserId);

            /** @return Of those, the ones a profile may be kept for: rows they began or accepted (profileShown()). */
            QSet<uint64_t> profileMembers(quint64 linkId, uint64_t remoteUserId);

            /** @return Per link, the people there @p localUserId has an accepted conversation with (where profile changes go). */
            QHash<quint64, QList<uint64_t>> profilePartners(uint64_t localUserId);

            /** @return Every link @p localUserId has anything kept for: conversations, sent profiles, sends waiting for an answer. */
            QSet<quint64> linksOfMember(uint64_t localUserId);

            /**
             * @brief Forgets one person there, in one transaction: the item's id (when given), every conversation with them,
             *        what came from them in the mailboxes, sends to them waiting for an answer, their profile; then holds
             *        @p controls (the endings that tell members).
             *
             * Member and operator blocks of them stay.
             */
            Delivered forgetRemote(quint64 linkId, const QByteArray& itemId, uint64_t remoteUserId, std::vector<RemoteControl>& controls);

            /** @brief A member's block of a person there. */
            struct MemberBlock {
                quint64 linkId = 0;
                uint64_t remoteUserId = 0;
                qint64 atMs = 0;
            };

            /** @return Whether @p localUserId blocked @p remoteUserId over @p linkId; a row failing its seal is no block. */
            bool memberBlocked(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId);

            /** @return The members among @p members who blocked @p remoteUserId over @p linkId. */
            QSet<uint64_t> membersBlocking(quint64 linkId, uint64_t remoteUserId);

            /** @brief Most blocks of people on linked servers one member's list reads: the shared cap (BlockSet::kMaxPerUser). */
            static constexpr int kMaxMemberBlocks = 1000;

            /** @return Every block @p localUserId made of people on linked servers, newest first; at most kMaxMemberBlocks. */
            std::vector<MemberBlock> memberBlocks(uint64_t localUserId);

            /**
             * @brief Blocks: the row, and in the same transaction what came from them for the member (mailbox rows) and
             *        their open request to the member. An accepted conversation stays.
             * @param atMs Set to when the block was made; the old time when it was there already.
             * @return false on a write error.
             */
            bool addMemberBlock(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, qint64* atMs);

            /** @brief Lifts a block. @return false on a write error; true when there was none. */
            bool removeMemberBlock(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId);

            /** @brief A person there the operator blocked, by the server's fingerprint. */
            struct BlockedUser {
                QByteArray fingerprint;
                uint64_t remoteUserId = 0;
                QString name;
                QString alias;
                qint64 sinceMs = 0;
            };

            /** @brief Every operator block whose row holds its seal, at most @p limit. */
            bool loadBlockedUsers(std::vector<BlockedUser>* out, int limit);
            bool insertBlockedUser(const BlockedUser& row);
            bool deleteBlockedUser(const QByteArray& fingerprint, uint64_t remoteUserId);

            /** @brief A remote person's profile as this server keeps it. */
            struct Profile {
                uint64_t remoteUserId = 0;
                QString username;
                QString displayName;
                QString avatarHash;
                QString bio;           ///< profile/v1, as cleaned here; empty for none.
                QString customStatus;  ///< profile/v1, as cleaned here.
                QString bannerHash;    ///< profile/v1: the banner as rebuilt here, by its hash.
            };

            /** @return The profile kept for @p remoteUserId over @p linkId; nothing when none holds its seal. */
            std::optional<Profile> profile(quint64 linkId, uint64_t remoteUserId);

            /** @return The profiles kept over @p linkId for @p remoteUserIds that @p requester began or accepted a conversation with. */
            std::vector<Profile> profilesFor(uint64_t requester, quint64 linkId, const QList<uint64_t>& remoteUserIds);

            /** @return The id of the person over @p linkId whose kept profile has @p username; 0 for none. @p matches: how many rows have it. */
            uint64_t remoteUserNamed(quint64 linkId, const QString& username, int* matches);

            /** @return How many people on linked servers @p localUserId blocked. */
            int memberBlockCount(uint64_t localUserId);

            /** @return Whether the item @p itemId of @p linkId was taken before (its id recorded). */
            bool seen(quint64 linkId, const QByteArray& itemId);

            /** @return (link, person there) of every conversation @p localUserId began or accepted; at most a few thousand. */
            std::vector<std::pair<quint64, uint64_t>> pairsOfMember(uint64_t localUserId);

            /** @brief Keeps a profile (avatar and banner as this server rebuilt them, their hashes as members ask for them). */
            bool saveProfile(quint64 linkId, const Profile& profile, const QByteArray& avatarBase64, const QByteArray& bannerBase64);

            /** @brief Forgets a kept profile. */
            bool dropProfile(quint64 linkId, uint64_t remoteUserId);

            /** @brief Forgets the profile of a person nobody here has a conversation with any more. */
            bool dropProfileIfUnused(quint64 linkId, uint64_t remoteUserId);

            /**
             * @return Avatars (hash -> base64) of people on linked servers among @p hashes, only of those @p requester began
             *         or accepted a conversation with; each checked against its sealed hash.
             */
            QHash<QString, QString> avatarsFor(uint64_t requester, const QSet<QString>& hashes);

            /** @return The hash of the profile last sent for @p userId over @p linkId; empty for none. */
            QByteArray profileSent(quint64 linkId, uint64_t userId);
            bool recordProfileSent(quint64 linkId, uint64_t userId, const QByteArray& hash);

        private:
            UserDatabase& db_;
        };
    }
}
