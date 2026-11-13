/**
 * @file PlexusDm.h
 * @brief Cross-server DMs (17g-2a): direct messages between members of linked servers, over the Plexus link queue.
 *
 * A remote person is (their server's identity key, their userId). Each
 * server enforces the gate for its own members both ways and keeps what it
 * needs of a conversation (dm_remote_sessions); the other server is never
 * trusted, every item it sends is read as if hostile (PlexusDmRules.h).
 *
 * The home server of a sender (A) checks the sender, the sender's own
 * device list and conversation row, makes the copies for the sender's own
 * devices, and queues the item; it answers the client at once (queued) and
 * tells it later what became of the send (PLEXUS_DM_STATUS, also held in the
 * sender's control mailbox): delivered, expired or refused. It keeps nothing
 * of the other person beyond the queued items, which go when acknowledged or
 * expired: no bundles, lists, identity, profile or plaintext, and the names
 * typed in a lookup are never logged.
 *
 * The recipient's server (B) checks its member's "requests from other
 * servers" setting, its rate limits, its own conversation row and the
 * member's device list, holds the message in each device's mailbox, pushes it
 * live, and answers done or refused. An item comes at most once to a member:
 * its id is recorded in the transaction that holds what it delivers.
 *
 * Keys: a lookup by name or a fetch by id goes to B, which answers with its
 * own signed answer, as a local one, under its key log head H, with
 * consistency proofs from the asker's known head and from A's witness (B's
 * head as A last verified it) to H. A checks H's signature with the key it
 * pinned, keeps H once it extends the witness, and hands the client B's
 * answer with the witness and both proofs. Strangers never get one-time
 * prekeys, and "not found" is one answer for every reason.
 *
 * Heads: each side sends its head when the link comes up and when it grows
 * (at most once a minute, at least every ten). A head that contradicts the
 * one held (the same size, another root; or a larger one no consistency
 * proof carries) keeps both as evidence, warns, is audited
 * (plexus.peer_log_forked), shows as logForked, and refuses key fetches from
 * that server from then on; messages in conversations already open go on.
 *
 * Threads: item handlers run on the link's receiving worker, the expiry hook
 * and tick() on the link layer's tick thread, the home-side calls on client
 * workers. Memory state is under one mutex, never held across a database
 * call, an enqueue or a send.
 */

#pragma once

#include "PlexusDmRules.h"
#include "PlexusDmStore.h"
#include "PlexusLinks.h"
#include "RateLimiter.h"

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <tuple>
#include <utility>

namespace synapsys::network { class ServerIdentity; }

namespace synapsys::services {

    class UserDatabase;
    class KeyLog;

    /**
     * @class PlexusDm
     * @brief The service: the item kinds, the home side's sends and questions, heads, waits.
     */
    class PlexusDm {
    public:
        /** @brief What the service needs of the connections and the audit log; set by the server's wiring. */
        struct Host {
            /** @brief Sends a frame to one device's connection; false when it has none. */
            std::function<bool(uint64_t userId, const QString& deviceId, quint32 magic, quint8 status, const QJsonObject& payload)> toDevice;

            /** @brief Sends a frame to every session of these accounts; how many took it. */
            std::function<int(const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload)> toAccounts;

            /** @brief Tells every member online the linked servers changed (PLEXUS_PEERS_CHANGED). */
            std::function<void()> peersChanged;

            /** @brief Records an audit entry as the console. */
            std::function<void(const QString& action, const QJsonObject& details)> audit;
        };

        /** @brief One linked server as a frame is routed to it. */
        struct Route {
            quint64 linkId = 0;
            QByteArray fingerprint;   ///< Raw.
            QString server;           ///< As the wire names it: 64 lower-case hex digits.
            QString alias;
            QByteArray peerKey;       ///< Pinned by the fingerprint; empty before the first hello.
            bool up = false;
            bool dm = false;          ///< The link agreed on dm/v1.
            bool forked = false;      ///< Its key log contradicted itself.
        };

        /** @brief A key question from a member's device. */
        struct Question {
            uint64_t userId = 0;
            QString deviceId;
            quint32 answerMagic = 0;      ///< PREKEY_BUNDLE_RESPONSE, DM_IDENTITY_RESPONSE, DEVICE_LIST_FETCH_RESPONSE or PLEXUS_DM_LOOKUP_RESPONSE.
            plexusdm::Want want = plexusdm::Want::Bundle;
            bool byName = false;
            QString name;
            uint64_t targetUserId = 0;
            uint64_t knownSize = 0;
        };

        /** @brief A send or an edit from a member's device. */
        struct Send {
            uint64_t fromUserId = 0;
            QString fromDeviceId;
            uint64_t toUserId = 0;
            QByteArray sendId;
            qint64 timestampMs = 0;
            plexusdm::Envelope envelope;   ///< With the sender's own devices' keys.
            QString edit;                  ///< The edited message's id; empty for a send.
        };

        /** @brief A refusal of a send, with what the client needs to try again. */
        struct Refusal {
            QString error;                  ///< Empty: queued.
            std::optional<quint32> ownListVersion;
        };

        PlexusDm(UserDatabase& database, PlexusLinks& links, KeyLog* keyLog, const network::ServerIdentity& identity,
                 RateLimiter& chatLimiter, Host host);
        ~PlexusDm();

        PlexusDm(const PlexusDm&) = delete;
        PlexusDm& operator=(const PlexusDm&) = delete;

        /** @brief Registers the item kinds and hooks with the links; before they start. Reads which links forked. */
        void start();

        /** @brief Second Apoptosis or shutdown: nothing more is queued or answered. */
        void stop();

        // --- What members see --------------------------------------------------------------------------

        /** @return The route to the server with raw fingerprint @p fingerprint; nothing when it is not a link (or is blocked). */
        std::optional<Route> route(const QByteArray& fingerprint) const;

        /** @return {alias, fingerprint, serverKey, up, dm, logForked} for every link whose key is known and not blocked. */
        QJsonArray peersJson() const;

        /** @return {server (64 hex), alias} of a link, for a frame rebuilt from a mailbox row; nothing for a link gone. */
        std::optional<std::pair<QString, QString>> label(quint64 linkId) const;

        /** @return The head of @p route's server as this server verified it; nothing before one. */
        std::optional<plexusdm::Sth> heldHead(const Route& route);

        // --- The home side ----------------------------------------------------------------------------

        /**
         * @brief Sends a key question to @p route's server.
         * @return An error to answer at once (NOT_SUPPORTED, PEER_UNREACHABLE, PEER_LOG_FORKED, RATE_LIMITED,
         *         SERVER_BUSY, SERVER_ERROR); empty when queued: the answer goes to the asking device later.
         */
        QString ask(const Route& route, const Question& question);

        /** @brief Asks @p route's server for a consistency proof between two of its heads; as ask(). */
        QString askConsistency(const Route& route, uint64_t userId, const QString& deviceId, uint64_t from, uint64_t to);

        /**
         * @brief A request to a person there (or a device session of an accepted conversation).
         * @param item Its fields as the client's frame gave them; ids and the sender are set here.
         * @return Empty when queued; else NOT_SUPPORTED, NO_DM_SESSION, RATE_LIMITED, DEVICE_NOT_LINKED, DEVICES_CHANGED,
         *         PEER_UNREACHABLE (its queue is full) or SERVER_ERROR.
         */
        Refusal request(const Route& route, plexusdm::RequestItem item);

        /** @brief Accepts the request of a person there. @return Empty when queued or when there was nothing to accept. */
        QString accept(const Route& route, uint64_t fromUserId, const QString& fromName, const QString& fromDeviceId, uint64_t toUserId,
                       const QString& toDeviceId);

        /** @brief Refuses a request: for reason KEYS it is told; otherwise the request is dropped here, silently. */
        QString reject(const Route& route, uint64_t fromUserId, const QString& fromDeviceId, uint64_t toUserId, const QString& toDeviceId,
                       bool keys);

        /** @brief Ends a conversation with a person there: told to them, and to the sender's other devices. */
        QString end(const Route& route, uint64_t fromUserId, const QString& fromDeviceId, uint64_t toUserId);

        /** @brief A message or an edit; copies for the sender's own devices made here. */
        Refusal send(const Route& route, const Send& send);

        /** @brief A member's device list changed: told to the people on linked servers they talk with. */
        void announceDeviceList(uint64_t userId, quint32 version);

        // --- Test hooks --------------------------------------------------------------------------------

        /** @brief PLEXUS_TEST_HOOKS only: the time to live of message and request items, 0 for the queue's own. */
        void setTestTtl(qint64 ms) { testTtlMs_.store(ms); }

    private:
        using Item = PlexusLinks::Item;
        using Handled = PlexusLinks::Handled;

        /** @brief A question waiting for its answer. */
        struct Pending {
            quint64 linkId = 0;
            QString server;                     ///< The server asked, as the wire names it, and its alias: what the answer is named by.
            QString alias;
            bool consistency = false;
            Question question;
            uint64_t from = 0, to = 0;          ///< A consistency question's sizes.
            std::optional<plexusdm::Sth> witness; ///< The other server's head as this one held it when asked: what the answer is proven from.
            qint64 deadlineMs = 0;              ///< Steady clock.
        };

        /** @brief What is being checked of a link's heads, and what was last sent to it. */
        struct HeadState {
            std::optional<plexusdm::Sth> heard;   ///< A larger head waiting for its consistency proof.
            QByteArray questionId;
            qint64 askedAtMs = 0;                 ///< Steady clock: when the proof was last asked for.
            int attempts = 0;                     ///< How often it was asked for.
            quint64 sentSize = 0;
            qint64 sentAtMs = 0;                  ///< Steady clock; 0 before the first.
            bool wasUp = false;
        };

        // The item kinds, on the receiving worker.
        Handled onKeys(const Item& item);
        Handled onKeysAnswer(const Item& item);
        Handled onRequest(const Item& item);
        Handled onAccept(const Item& item);
        Handled onReject(const Item& item);
        Handled onEnd(const Item& item);
        Handled onMessage(const Item& item);
        Handled onDone(const Item& item);
        Handled onRefused(const Item& item);
        Handled onDevChange(const Item& item);
        Handled onHead(const Item& item);
        Handled onConsQuestion(const Item& item);
        Handled onConsAnswer(const Item& item);

        void onExpired(const PlexusLinks::Expired& expired);

        /** @brief A link is about to go or take a new key: its sends waiting for an answer are noted, to be told of after. */
        void linkDropping(quint64 linkId);

        /** @brief The send an item of ours was, if it was one: {from, to, sendId}. */
        static std::optional<std::tuple<uint64_t, uint64_t, QByteArray>> sendOf(const QString& kind, const QByteArray& body);
        void tick();
        void peersChanged();
        void linkDropped(quint64 linkId, bool removed);

        /** @brief The answer B gives to a key question it answers: B's signed answer, as the local one, or empty. */
        QJsonObject keysAnswer(plexusdm::Want want, uint64_t target, bool spendOneTimeKeys);

        /** @brief Answers a waiting question on its device's connection. */
        void answer(const Pending& pending, quint8 status, const QJsonObject& payload);

        /** @brief Answers a waiting question with an error. */
        void fail(const Pending& pending, const QString& error);

        /** @brief A head of @p route's server, verified: kept, proof asked for, or a fork recorded. @return false for a fork. */
        bool heardHead(const Route& route, const plexusdm::Sth& heard, const std::optional<QList<QByteArray>>& proofFromHeld,
                       uint64_t proofFrom);

        /** @brief Records a fork: both heads kept, warned, audited, shown. */
        void forked(const Route& route, const plexusdm::Sth& held, const plexusdm::Sth& heard);

        /** @brief Tells the sender's devices what became of a send, and holds it in their control mailboxes. */
        void status(const Route& route, uint64_t fromUserId, uint64_t toUserId, const QByteArray& sendId, const QString& state,
                    const QString& error = QString(), std::optional<quint32> listVersion = std::nullopt);

        /**
         * @brief Holds a control for one of this server's own devices (a copy, an ending, a status) and pushes it.
         * @param fromDeviceId The member's device it comes from; for a status, the device it is for.
         */
        void holdOwn(uint64_t userId, const QString& deviceId, const QString& fromDeviceId, const QString& kind, quint32 magic,
                     const QJsonObject& payload);

        /** @brief Pushes held or live controls and messages that came over a link. */
        bool pushControl(const plexusdm::RemoteControl& c, quint32 magic);
        bool pushMessage(const Route& route, uint64_t fromUserId, const plexusdm::RemoteMessage& m);

        /** @brief Queues an item, with the time to live the kind has. */
        PlexusLinks::Enqueued enqueue(const Route& route, const QString& kind, const QByteArray& body, qint64 ttlMs = 0);

        /** @brief A done (or a refusal) for a send, back to its sender's server. */
        void receipt(const Route& route, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId);
        void refuse(const Route& route, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId, const QString& error,
                    std::optional<quint32> listVersion = std::nullopt);

        /** @brief The route an item came over; nothing for a link gone or without dm/v1. */
        std::optional<Route> routeOf(const Item& item) const;

        /** @brief Whether a refilling budget has room for @p key, spending one. */
        static bool spend(RateLimiter& limiter, const QString& key);

        /** @brief Whether the first message's own copies were made already for this send (a request per device carries it). */
        bool firstCopiesMade(uint64_t userId, const QByteArray& sendId);

        /** @brief Whether @p key is new within kRequestBurstMs: a request per device of one person counts once. */
        bool firstInBurst(const QString& key);

        /** @brief Marks a link's key log unproven (its proof never came) or proven again, telling members of a change. */
        void setUnproven(const Route& route, bool unproven);

        UserDatabase& db_;
        PlexusLinks& links_;
        KeyLog* keyLog_;
        const network::ServerIdentity& identity_;
        RateLimiter& chatLimiter_;
        Host host_;
        plexusdm::Store store_;

        std::atomic<bool> stopped_{false};
        std::atomic<qint64> testTtlMs_{0};

        mutable std::mutex mutex_;
        QHash<QByteArray, Pending> pending_;
        QHash<uint64_t, int> pendingPerUser_;
        std::map<quint64, HeadState> heads_;
        QSet<quint64> forked_;
        QSet<quint64> unproven_;                ///< Links whose larger head no proof carried after kConsAttempts questions.
        std::map<quint64, std::pair<std::pair<QString, QString>, std::vector<plexusdm::Store::Sent>>> dropping_;  ///< Noted before a link goes.
        QHash<QString, qint64> burst_;
        std::deque<QString> burstOrder_;
        std::deque<QString> recentFirst_;
        QSet<QString> recentFirstSet_;
        qint64 lastPruneMs_ = 0;

        // The budgets (PlexusDmRules.h): at this server for remote accounts and links, and for its own senders.
        RateLimiter lookupsPerRemote_;
        RateLimiter requestsPerRemote_;
        RateLimiter keysPerRemote_;
        RateLimiter devicesPerRemote_;
        RateLimiter lookupsPerLink_;
        RateLimiter requestsPerLink_;
        RateLimiter keysPerLink_;
        RateLimiter lookupsOut_;
        RateLimiter requestsOut_;
        RateLimiter oneTimeKeysPerTarget_;
        RateLimiter requestsPerMember_;
        RateLimiter rejectsPerRemote_;
        RateLimiter receiptsPerLink_;
    };

}
