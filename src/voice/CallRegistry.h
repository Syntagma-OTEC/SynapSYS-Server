#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <functional>
#include <mutex>
#include <optional>
#include <vector>

namespace synapsys::services {

    /** @brief A connection's socket, as CallSocket has it. */
    using CallSocket = int;

    /**
     * @brief Who is in which call, the tickets on their way there, each call's key, and who a moderator muted.
     *
     * A call is a voice or streaming channel's; an account is in at most one.
     * Membership lives in memory only: after a restart, nobody is in a call,
     * and LiveKit's rooms empty as their clients find this server gone.
     * Muting and deafening by a moderator hold for every call; CallService
     * keeps them in call_moderation and loads them here at startup.
     *
     * Each call has a key its members encrypt every frame with. It is made
     * when the call starts and replaced whenever someone leaves, so whoever
     * left cannot follow what is said after; the index moves round LiveKit's
     * key ring, so frames still on their way under the old key are read.
     *
     * Thread-safe; every method takes one lock for its whole work.
     */
    class CallRegistry {
    public:
        /** @brief Most people in one call: a stage room's audience of 200 and the speakers on top. */
        static constexpr int kMaxMembers = 250;

        /** @brief How long after its ticket a join is accepted, in milliseconds: the ticket's minute and a minute more. */
        static constexpr qint64 kTicketGraceMs = 120 * 1000;

        /** @brief How many key indices LiveKit's key ring holds. */
        static constexpr int kKeyRingSize = 16;

        /** @brief The length of a call key, in bytes. */
        static constexpr int kKeyBytes = 32;

        /** @brief Most whisper targets of each kind at once: one per whisper key. */
        static constexpr int kMaxWhisperTargets = 5;

        /** @brief How someone talks now: to their room, or as a held key says. */
        enum class Talk : quint8 { Normal, Priority, Whisper, Broadcast };

        /**
         * @brief Whom a member's microphone reaches and whom they hear; what CALL_ROUTE tells them.
         *
         * Each list is sorted and never holds the member themselves.
         */
        struct Route {
            std::vector<uint64_t> audience;    ///< May hear them.
            std::vector<uint64_t> sources;     ///< They may hear.
            std::vector<uint64_t> whisperers;  ///< Of the sources, those whispering to them.
            std::vector<uint64_t> priority;    ///< Priority speakers of their room, holding the key.

            bool operator==(const Route& o) const {
                return audience == o.audience && sources == o.sources && whisperers == o.whisperers && priority == o.priority;
            }
        };

        /** @brief One person in a call. */
        struct Member {
            uint64_t userId = 0;
            CallSocket socket = -1;  ///< The connection that joined; its end ends the call for them.
            bool muted = false;             ///< By themselves.
            bool deafened = false;          ///< By themselves.
            quint8 sources = 0;             ///< What LiveKit was last told they may send (LiveKit::Source bits).
            bool canSubscribe = true;       ///< What LiveKit was last told about hearing the rest.
            uint64_t roomId = 0;            ///< 0: the lobby.
            Talk talk = Talk::Normal;
            std::vector<uint64_t> whisperUsers;  ///< While whispering: to these people,
            std::vector<uint64_t> whisperRooms;  ///< and to everyone in these rooms.
            Route route;                    ///< As last sent to them.
            bool routed = false;            ///< Whether a route was sent to them at all.
            bool voice = true;              ///< Talking along; false: watching a streaming channel, microphone off.
            bool screen = false;            ///< Showing a screen or a window (streaming channels; in a voice channel, to their room).
            bool camera = false;            ///< Showing their camera (streaming channels).
            QString title;                  ///< Their stream's title; may be empty.
            qint64 liveSinceMs = 0;         ///< When they went live; 0 while they are not.
            uint64_t watching = 0;          ///< In a voice room: whose screen they watch; 0 for none.

            // In a stage room. Every change of room clears these.
            bool onStage = false;           ///< Heard by the room; off it, the audience only listens.
            bool stageByRole = false;       ///< On stage for a speaker role they hold, not brought up by a moderator.
            bool keptDown = false;          ///< Sent or gone down: not taken up by their role again until they come back.
            qint64 handSinceMs = 0;         ///< When they raised a hand; 0 for none.

            bool live() const { return screen || camera; }
        };

        /** @brief How a move went. */
        enum class Move { Moved, AlreadyThere, NotInCall, Full };

        /** @brief A call's key. */
        struct Key {
            QByteArray bytes;
            int index = 0;
        };

        /** @brief Who is left in a call someone has gone from, and its new key; channelId 0 when they were in none. */
        struct Departure {
            uint64_t channelId = 0;
            Key key;                         ///< Empty when nobody is left.
            std::vector<uint64_t> remaining;
        };

        /** @brief What a ticket let its holder send and receive. */
        struct Grant {
            quint8 sources = 0;
            bool canSubscribe = true;
            bool voice = true;  ///< Joined to talk, not only to watch.
        };

        /** @brief A moderator's mute and deafen on an account. */
        struct Moderation {
            bool muted = false;
            bool deafened = false;
            uint64_t setBy = 0;  ///< Who set it, as call_moderation keeps it; 0 when unmoderated.
        };

        CallRegistry() = default;

        CallRegistry(const CallRegistry&) = delete;
        CallRegistry& operator=(const CallRegistry&) = delete;

        /** @brief Remembers a ticket @p userId was given for @p channelId, replacing any earlier one. */
        void issueTicket(uint64_t userId, uint64_t channelId, const Grant& grant, qint64 nowMs);

        /**
         * @return What @p userId's ticket for @p channelId granted, if they hold one young enough to join
         *         with; nothing otherwise. The ticket is used up either way.
         */
        std::optional<Grant> takeTicket(uint64_t userId, uint64_t channelId, qint64 nowMs);

        /** @return How many are in @p channelId's call. */
        int size(uint64_t channelId) const;

        /** @return The channel whose call @p userId is in, or 0. */
        uint64_t callOf(uint64_t userId) const;

        /**
         * @brief Puts @p member in @p channelId's call, out of any other first.
         * @param key Set to the call's key.
         * @param left Set to the call they were in before, if another.
         * @return false when the call is full and they were not in it already.
         */
        bool join(uint64_t channelId, const Member& member, Key& key, Departure& left);

        /**
         * @brief Takes @p userId out of their call.
         * @param onlySocket Only if they joined from this connection; -1 for any.
         */
        Departure leave(uint64_t userId, CallSocket onlySocket = -1);

        /** @return The channel of their call, or 0 when they are in none. */
        uint64_t setSelf(uint64_t userId, bool muted, bool deafened);

        /** @brief Records what LiveKit now lets @p userId send and receive. */
        void setGrants(uint64_t userId, quint8 sources, bool canSubscribe);

        /** @return The channel of their call, or 0 when they are in none. */
        uint64_t setVoice(uint64_t userId, bool voice);

        /**
         * @brief What @p userId shows in their call; neither ends their stream.
         * @return The channel of their call, or 0 when they are in none.
         */
        uint64_t setStream(uint64_t userId, bool screen, bool camera, const QString& title, qint64 nowMs);

        /**
         * @brief Puts someone on a stage or takes them off it; either way their hand comes down.
         * @param byRole Up for a speaker role they hold; ignored going down.
         * @param keptDown Going down: whether their role takes them up again before they leave the room.
         * @return Their call, 0 when they are in none.
         */
        uint64_t setStage(uint64_t userId, bool onStage, bool byRole, bool keptDown);

        /** @return Whether whose screen @p userId watches changed to @p watched (0: none). */
        bool setWatching(uint64_t userId, uint64_t watched);

        /**
         * @brief Starts @p userId's screen for their voice room, if they are still in @p roomId and nobody else shows one there.
         * @return Whether it started; checked and set under one lock, so a room never gets two.
         */
        bool startRoomScreen(uint64_t userId, uint64_t roomId, qint64 nowMs);

        /** @return Who other than @p except shows a screen in @p roomId of @p channelId's call; 0 for nobody. */
        uint64_t roomSharer(uint64_t channelId, uint64_t roomId, uint64_t except) const;

        /**
         * @brief Puts someone on the stage of room @p roomId unless it holds @p maxSpeakers already; the count and the seat
         *        are one step, so concurrent callers cannot overfill it.
         * @param bypass Takes a seat even on a full stage (the owner).
         * @return false when someone is not in that room of that call, or the stage is full; they are then unchanged.
         */
        bool trySetStage(uint64_t userId, uint64_t channelId, uint64_t roomId, int maxSpeakers, bool byRole, bool bypass);

        /** @brief Raises or lowers someone's hand. @return Their call, 0 when they are in none. */
        uint64_t setHand(uint64_t userId, qint64 sinceMs);

        /** @return How many are on the stage of a room. */
        int stageCount(uint64_t channelId, uint64_t roomId) const;

        /** @return How many in @p channelId's call show a screen or a camera. */
        int liveCount(uint64_t channelId) const;

        /**
         * @brief Moves @p userId into room @p roomId of their call, @p channelId.
         * @param limit The room's people limit; 0 for none. Someone moved by a moderator passes 0.
         * @param audienceOnly Count only those not on a stage against @p limit (a stage room's limit is its audience's).
         */
        Move move(uint64_t userId, uint64_t channelId, uint64_t roomId, int limit, bool audienceOnly = false);

        /** @return How many are in room @p roomId of @p channelId's call. */
        int roomSize(uint64_t channelId, uint64_t roomId) const;

        /** @brief Moves everyone in room @p roomId of @p channelId's call to the lobby; returns who moved. */
        std::vector<uint64_t> emptyRoom(uint64_t channelId, uint64_t roomId);

        /**
         * @brief Sets how @p userId talks; whisper targets are kept only with Talk::Whisper.
         * @return The channel of their call, or 0 when they are in none.
         */
        uint64_t setTalk(uint64_t userId, Talk talk, const std::vector<uint64_t>& users, const std::vector<uint64_t>& rooms);

        /**
         * @brief Works out every route in @p channelId's call again (see Route).
         * @param blocked Whether two people are blocked either way; a whisper never reaches such a pair. Optional.
         * @return The members whose route changed, or was never sent, with the new one; it counts as sent.
         */
        std::vector<std::pair<uint64_t, Route>> reroute(uint64_t channelId,
                                                        const std::function<bool(uint64_t, uint64_t)>& blocked = {});

        /** @return Everyone in @p channelId's call, oldest first. */
        std::vector<Member> members(uint64_t channelId) const;

        /** @return @p userId in their call, if they are in one. */
        std::optional<Member> member(uint64_t userId) const;

        /** @return Every call there is, by channel. */
        std::vector<std::pair<uint64_t, std::vector<Member>>> calls() const;

        /** @return The current key of @p channelId's call; empty when there is no call. */
        Key key(uint64_t channelId) const;

        /** @return What moderators have done to @p userId's sound. */
        Moderation moderation(uint64_t userId) const;

        /** @brief Sets a moderator's mute and deafen on @p userId; neither forgets them. */
        void setModeration(uint64_t userId, const Moderation& m);

        /** @brief Forgets @p userId's moderation, as the database does with the account. */
        void forget(uint64_t userId);

    private:
        /** @brief What a change of room ends: their place on a stage and their hand. */
        static void clearStage(Member& m);

        /** @brief Ends a room's screen share and the watching of one, as a change of room does. */
        static void leaveRoomShare(Member& m);

        /** @brief Someone's entry in their call; null when they are in none. Caller holds mutex_. */
        Member* memberLocked(uint64_t userId);

        /** @brief Applies @p fn to someone's entry under the lock. @return Their call, 0 when they are in none. */
        template <typename Fn>
        uint64_t withMember(uint64_t userId, Fn fn);

        /** @brief How many in a call meet @p pred; 0 when there is no call. */
        template <typename Pred>
        int countIn(uint64_t channelId, Pred pred) const;

        struct Ticket {
            uint64_t channelId = 0;
            qint64 issuedMs = 0;
            Grant grant;
        };

        struct Call {
            std::vector<Member> members;
            Key key;
        };

        /** @return A fresh key at @p index. */
        static Key freshKey(int index);

        /** @brief leave() under the lock. */
        Departure leaveLocked(uint64_t userId, CallSocket onlySocket);

        mutable std::mutex mutex_;
        QHash<uint64_t, Call> calls_;
        QHash<uint64_t, uint64_t> callOf_;
        QHash<uint64_t, Ticket> tickets_;
        mutable std::mutex moderationMutex_;  ///< Guards moderation_ alone, never held with mutex_.
        QHash<uint64_t, Moderation> moderation_;
    };

}
