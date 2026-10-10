/**
 * @file ReflexEngine.h
 * @brief Runs the server's reflexes: hears what happens, and takes their steps on its own threads.
 * @author SashexSRB
 *
 * Handlers tell the engine what happened once their change is done: a member
 * joined, left, was given a role or lost one. The engine keeps every reflex in
 * memory, filed by what sets it off, so an event looks only at the reflexes
 * waiting for it. A run is queued to the engine's own two threads, never taken
 * in the handler that heard the event.
 *
 * A reflex acts with the permissions of whoever saved it last. They are
 * checked when it is saved and again on every run, against the saver's roles
 * as they are then: a saver who left, was banned or lost what a step needs
 * pauses the reflex with the reason, until someone saves it again.
 *
 * Nothing a reflex does sets a reflex off: its role changes are not reported
 * as events, so reflexes cannot set each other off in a loop.
 */
#pragma once

#include "../../model/Reflex.h"
#include "../../services/MessageDatabase.h"
#include "../../services/RateLimiter.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QThreadPool>

#include <atomic>
#include <deque>
#include <optional>
#include <shared_mutex>

namespace synapsys::model { struct ServerContext; }

namespace synapsys::controller {

    class ReflexEngine {
    public:
        /** @brief Runs waiting at most; past that a run is dropped, as the server is too busy. */
        static constexpr int kMaxQueued = 256;

        /** @brief Runs of all reflexes together in a minute; past that runs are dropped. */
        static constexpr int kServerRunsPerMinute = 600;

        explicit ReflexEngine(model::ServerContext& ctx);
        ~ReflexEngine();

        ReflexEngine(const ReflexEngine&) = delete;
        ReflexEngine& operator=(const ReflexEngine&) = delete;

        /** @brief Reads every reflex and the roles still to be taken back; once, at startup. */
        void load();

        /** @brief Lets the runs under way finish and takes no more; before the services they use go. */
        void stop();

        // --- Events, from any thread, after the change is done ---

        /** @brief A member made an account. */
        void memberJoined(uint64_t userId);

        /**
         * @brief A member left: deleted their account, or had it deleted, or was banned.
         * @param userId Who.
         * @param username Their username, read before the account went.
         * @param displayName Their display name, likewise; empty for none.
         * @param announce false when they asked to leave no trace, so nothing names them.
         * @param banned Whether they were banned, for the reason their reflexes pause.
         */
        void memberLeft(uint64_t userId, const QString& username, const QString& displayName, bool announce, bool banned);

        /** @brief A person gave a member a role, or took one; never a reflex. */
        void roleChanged(uint64_t userId, quint64 roleId, bool given);

        // --- Managing them, from a handler; the caller has checked Manage Reflexes ---

        /** @return Every reflex not deleted, without its message texts. */
        QJsonArray summaries() const;

        /** @return Whether every reflex is paused at once. */
        bool pausedAll() const { return pausedAll_.load(); }

        /** @return One reflex's definition and summary; nothing for one that is not there. */
        std::optional<std::pair<QJsonObject, QJsonObject>> get(uint64_t id) const;

        /** @brief What a save came to: the id, or why it was refused and where. */
        struct SaveResult {
            uint64_t id = 0;
            QString error;
            QJsonObject details;   ///< where, permission, role or channel, for the refusal.
        };

        /**
         * @brief Makes or changes a reflex, checking it against what the saver may do.
         * @param actorId The saver, from now on the one it acts as.
         * @param id The reflex; 0 to make one.
         * @param definition As the client sent it.
         * @param enabled Whether it is on.
         * @param picture A PNG as base64, "" for the standard one, nullopt to keep it.
         */
        SaveResult save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                        const std::optional<QString>& picture);

        /** @return Empty when deleted; else NOT_FOUND. */
        QString remove(uint64_t actorId, uint64_t id);

        /** @return Empty when switched; else NOT_FOUND. Switching one on lifts its pause. */
        QString setEnabled(uint64_t actorId, uint64_t id, bool enabled);

        /** @brief Pauses or resumes every reflex at once. */
        void setPausedAll(uint64_t actorId, bool paused);

        // --- For what reflexes posted ---

        /** @brief The name and picture hash a reflex posts under. */
        struct Persona {
            QString name;
            QString picture;
        };

        /** @return The persona of a reflex, deleted ones too; empty for one never known. */
        Persona personaOf(uint64_t id) const;

        /** @return The reflexes' pictures among these hashes, for the avatar request. */
        QHash<QString, QString> picturesByHash(const QSet<QString>& hashes) const;

    private:
        struct Event {
            model::reflex::Trigger trigger = model::reflex::Trigger::MemberJoin;
            uint64_t userId = 0;
            quint64 roleId = 0;
            QString username;
            QString displayName;
        };

        struct Entry {
            services::MessageDatabase::ReflexRecord rec;
            std::optional<model::reflex::Definition> def;  ///< nullopt when the stored one no longer opens.
            QString personaName;
            QString pictureHash;
            int failures = 0;
            std::deque<qint64> recentRuns;                ///< Run starts in the last minute.
            qint64 lastOverall = 0;                       ///< For a cooldown on the whole reflex.
            QHash<uint64_t, qint64> lastByMember;         ///< For a cooldown per member.
        };

        /** @brief Hands an event to the reflexes waiting for it. */
        void dispatch(const Event& event);

        /** @brief Takes one run's steps, on an engine thread. */
        void run(uint64_t id, const Event& event);

        /** @brief Why a run cannot start for the saver as they are now; empty if it may. */
        QString saverRefusal(uint64_t saver, QJsonObject& args, bool& skip) const;

        /** @brief Pauses a reflex, keeps that, tells the managers and the audit log. */
        void pause(uint64_t id, const QString& reason, const QJsonObject& args, qint64 untilMs);

        /** @brief Keeps a reflex's record as the engine has it now. */
        void persist(uint64_t id);

        /** @brief Sends the summaries to every manager online. */
        void broadcastChanged();

        /** @brief Sends a frame to every manager online. */
        void sendToManagers(quint32 magic, const QJsonObject& body);

        /** @brief A role given for a while is taken back when the time is up. */
        void armWait(const services::MessageDatabase::ReflexWait& wait);

        /** @brief The summary of one reflex, under the lock. */
        QJsonObject summaryOf(const Entry& e) const;

        /** @brief Checks the definition against the server and what the saver may do; empty if it passes. */
        QString checkAgainstServer(uint64_t saver, const model::reflex::Definition& d, QJsonObject& details) const;

        model::ServerContext& ctx_;
        mutable std::shared_mutex mutex_;
        QHash<uint64_t, Entry> entries_;
        std::atomic<bool> pausedAll_{ false };
        std::atomic<bool> stopping_{ false };
        std::atomic<int> queued_{ 0 };
        services::RateLimiter serverBudget_;
        QThreadPool pool_;
    };
}
