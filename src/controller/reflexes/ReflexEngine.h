/**
 * @file ReflexEngine.h
 * @brief Runs the server's reflexes: hears what happens, and takes their steps on its own threads.
 * @author SashexSRB
 *
 * Handlers tell the engine what happened once their change is done: a member
 * joined, left, was given a role or lost one. People use commands and
 * actions, which the engine checks and runs. It keeps every reflex in
 * memory, filed by what sets it off, and a run is queued to the engine's own
 * two threads, never taken in the handler that heard of it.
 *
 * A reflex acts with the permissions of whoever saved it last. They are
 * checked when it is saved and again on every run, against the saver's roles
 * as they are then: a saver who left, was banned or lost what a step needs
 * pauses the reflex with the reason, until someone saves it again. Whoever
 * uses a command needs only to be allowed the command, not what it does.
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

        // --- Commands and actions, for anyone, from a handler ---

        /** @return The commands @p userId may use in a channel: name, description, options. */
        QJsonArray commandsFor(uint64_t userId, uint64_t channelId) const;

        /** @return The actions @p userId may use: {messages: [{id, label}], members: [...]}. */
        QJsonObject actionsFor(uint64_t userId) const;

        /** @brief Why a use was refused; empty error when it was taken. */
        struct UseResult {
            QString error;
            QString option;          ///< The option it is about, for INVALID_OPTION and OPTION_REQUIRED.
            int retryAfterSeconds = 0;
        };

        /** @brief Runs a command, every option checked by its rules. */
        UseResult runCommand(uint64_t userId, uint64_t channelId, const QString& name, const QJsonObject& options);

        /** @brief Runs an action on a message (@p messageId) or a member (@p targetId). */
        UseResult runAction(uint64_t userId, uint64_t id, uint64_t messageId, uint64_t targetId);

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
         * @param confirmEveryone The saver was asked, and agreed, that anyone may use it though it hands out roles.
         */
        SaveResult save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                        const std::optional<QString>& picture, bool confirmEveryone);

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
        /** @brief What set a run off, and what it knows. */
        struct Event {
            model::reflex::Trigger trigger = model::reflex::Trigger::MemberJoin;
            uint64_t memberId = 0;           ///< The member it is about.
            QString memberUsername;
            QString memberDisplay;
            uint64_t actorId = 0;            ///< Who used a command or an action.
            QString actorUsername;
            QString actorDisplay;
            quint64 roleId = 0;              ///< Role given or taken.
            uint64_t channelId = 0;          ///< Where a command or a message action was used.
            model::reflex::Values options;   ///< A command's option values, by "option.<name>…".
            QHash<QString, uint64_t> optionMembers;  ///< A member option's account, by "option.<name>".
            QString invocationName;          ///< The command, or the action's label.
            QString invocationArgs;          ///< "option: value · …", plain.
            uint64_t messageId = 0;          ///< A message action's message.
            QString messageText;             ///< Its words, plain, cut short.
        };

        struct Entry {
            services::MessageDatabase::ReflexRecord rec;
            std::optional<model::reflex::Definition> def;  ///< nullopt when the stored one no longer opens.
            QString personaName;
            QString pictureHash;
            int failures = 0;
            std::deque<qint64> recentRuns;                ///< Run starts in the last minute.
            qint64 lastOverall = 0;                       ///< For a cooldown on the whole reflex.
            QHash<uint64_t, qint64> lastByMember;         ///< For a cooldown per member, or per person using it.
        };

        /** @brief How a run is going: what it has, what it has done. */
        struct Run;

        /** @brief Hands an event to the reflexes waiting for it. */
        void dispatch(const Event& event);

        /** @brief Queues one run; false when the server is too busy. */
        bool queue(uint64_t id, const Event& event);

        /** @brief Takes one run's steps, on an engine thread. */
        void run(uint64_t id, const Event& event);

        /** @brief Takes some steps in order; false when the run must stop, the reflex being paused. */
        bool runSteps(const std::vector<model::reflex::Step>& steps, Run& run, int depth);

        /** @brief Takes one step. */
        bool runStep(const model::reflex::Step& step, Run& run, int depth);

        /** @return Whether a condition holds for this run. */
        bool holds(const model::reflex::Condition& c, const Run& run) const;

        /** @return The account a subject names in this run; 0 for none. */
        static uint64_t subjectOf(const QString& subject, const Event& event);

        /** @return The values a run fills in its messages. */
        model::reflex::Values valuesFor(const Event& event) const;

        /** @return Whether @p userId may use what a reflex offers: holds one of its roles. */
        bool mayUse(const model::reflex::Definition& d, uint64_t userId) const;

        /** @brief Counts a use against the reflex's cooldown and rate; the error when it may not run now. */
        UseResult admit(uint64_t id, uint64_t personId);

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
        QString checkAgainstServer(uint64_t saver, uint64_t id, const model::reflex::Definition& d, bool confirmEveryone,
                                   QJsonObject& details) const;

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
