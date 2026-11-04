#pragma once

#include <QHash>
#include <QSet>
#include <QString>
#include <QVector>
#include <mutex>
#include <optional>
#include <vector>

namespace synapsys::services {

    /**
     * @class VoiceRooms
     * @brief The rooms of each voice channel, and the channel's voice settings.
     *
     * Every voice channel has a lobby, room 0, which is not stored and has no
     * settings. Rooms sit one level under it. Permanent rooms are kept in
     * voice_rooms by CallService and loaded here; temporary ones live here
     * only, as calls do, and go some minutes after their last person left.
     *
     * Who is in which room is CallRegistry's; this holds what a room is.
     * Thread-safe; every method takes one lock for its whole work.
     */
    class VoiceRooms {
    public:
        /** @brief Most rooms in one channel, permanent and temporary together. */
        static constexpr int kMaxRooms = 25;

        /** @brief The highest people limit; 0 is none. */
        static constexpr int kMaxLimit = 99;

        /** @brief The longest room name, in characters. */
        static constexpr int kMaxNameLength = 48;

        /** @brief Most roles a room can be kept to, or give the stage to. */
        static constexpr int kMaxRoles = 10;

        /** @brief Most people on a stage room's stage at once, and how many it starts with. */
        static constexpr int kMaxSpeakers = 8;
        static constexpr int kDefaultSpeakers = 6;

        /** @brief The largest audience a stage room may have. */
        static constexpr int kMaxAudience = 200;

        /** @brief How long an empty temporary room stays, in milliseconds. */
        static constexpr qint64 kTemporaryGraceMs = 5 * 60 * 1000;

        /** @brief The bitrate a channel starts at, in kbps. */
        static constexpr int kDefaultBitrate = 96;

        /** @brief The most people live at once in a streaming channel. */
        static constexpr int kMaxStreams = 16;

        /** @brief The highest picture a streaming channel allows. */
        enum VideoCap : int { Video720p30 = 0, Video1080p30 = 1, Video1080p60 = 2 };

        /** @brief A voice or streaming channel's settings; rooms are voice channels' only. */
        struct Settings {
            int bitrateKbps = kDefaultBitrate;
            bool temporaryRooms = true;      ///< Whether Create rooms may add temporary ones.
            int maxRooms = kMaxRooms;        ///< 1 to kMaxRooms.
            int defaultLimit = 0;            ///< What a new room's people limit starts at.
            int videoCap = Video1080p60;     ///< A VideoCap.
            int maxStreams = kMaxStreams;    ///< 1 to kMaxStreams people live at once.

            bool operator==(const Settings& o) const {
                return bitrateKbps == o.bitrateKbps && temporaryRooms == o.temporaryRooms && maxRooms == o.maxRooms
                    && defaultLimit == o.defaultLimit && videoCap == o.videoCap && maxStreams == o.maxStreams;
            }
        };

        /** @brief One room. */
        struct Room {
            uint64_t id = 0;
            uint64_t channelId = 0;
            QString name;
            int limit = 0;                   ///< 0: no limit.
            QVector<quint64> roles;          ///< Empty: everyone who may connect, unless rolesGone.
            bool rolesGone = false;          ///< Every role it was kept to was deleted: only managers may enter, until it is saved again.
            bool pushToTalkOnly = false;
            bool temporary = false;
            uint64_t createdBy = 0;
            int position = 0;                ///< Order among the permanent ones.

            // A stage: speakers, heard by everyone in the room, and an audience that only listens. Its limit is the
            // audience's, 1 to kMaxAudience; the speakers come on top of it.
            bool stage = false;
            QVector<quint64> speakerRoles;   ///< Whoever holds one goes on stage on joining, with Speak.
            int maxSpeakers = kDefaultSpeakers;  ///< 1 to kMaxSpeakers.
            bool hands = true;               ///< Whether the audience may raise a hand.

            /** @return How many people it holds at most; 0 for no limit. */
            int capacity() const { return stage ? limit + maxSpeakers : limit; }
        };

        VoiceRooms() = default;

        VoiceRooms(const VoiceRooms&) = delete;
        VoiceRooms& operator=(const VoiceRooms&) = delete;

        /** @return Whether @p kbps is one of the bitrates a channel may have. */
        static bool validBitrate(int kbps);

        /** @return Whether @p s is within its bounds. */
        static bool validSettings(const Settings& s);

        /** @return Empty, or why @p room cannot be kept: INVALID_NAME, INVALID_LIMIT, TOO_MANY_ROLES, INVALID_SPEAKERS. */
        static QString checkRoom(const Room& room);

        /** @return @p channelId's settings; the defaults when none were set. */
        Settings settings(uint64_t channelId) const;

        void setSettings(uint64_t channelId, const Settings& s);

        /** @return @p channelId's rooms: the permanent ones by position, then the temporary ones by age. */
        std::vector<Room> rooms(uint64_t channelId) const;

        /** @return Room @p roomId of @p channelId, if it has one by that id. */
        std::optional<Room> room(uint64_t channelId, uint64_t roomId) const;

        /** @return How many rooms @p channelId has. */
        int count(uint64_t channelId) const;

        /** @return The next position for a permanent room of @p channelId. */
        int nextPosition(uint64_t channelId) const;

        /** @brief Adds @p room, or replaces the one with its id. A new temporary room counts as empty from @p nowMs. */
        void put(const Room& room, qint64 nowMs = 0);

        /** @return Whether @p channelId had room @p roomId, which is gone now. */
        bool remove(uint64_t channelId, uint64_t roomId);

        /** @brief Forgets @p channelId's rooms and settings. */
        void dropChannel(uint64_t channelId);

        /** @return Every channel with rooms or settings of its own. */
        std::vector<uint64_t> channels() const;

        /**
         * @brief Which of @p channelId's rooms have people in them now.
         *
         * A temporary room counts as empty from the first time it is seen so,
         * and its time starts again once someone is in it.
         */
        void noteOccupied(uint64_t channelId, const QSet<uint64_t>& occupied, qint64 nowMs);

        /** @return The temporary rooms empty for kTemporaryGraceMs by @p nowMs; they are still here. */
        std::vector<Room> expired(qint64 nowMs) const;

    private:
        struct Channel {
            Settings settings;
            bool ownSettings = false;
            std::vector<Room> rooms;
        };

        mutable std::mutex mutex_;
        QHash<uint64_t, Channel> channels_;
        QHash<uint64_t, qint64> emptySince_;  ///< Temporary rooms with nobody in them, by room id.
    };

}
