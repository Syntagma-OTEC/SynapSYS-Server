/**
 * @file ReflexEngine.h
 * @brief Runs the server's reflexes: hears what happens, and takes their steps on its own threads.
 * @author SashexSRB
 *
 * Handlers tell the engine what happened once their change is done: a member
 * joined, left, was given a role or lost one, wrote a message or reacted to
 * one. People use commands and actions, which the engine checks and runs, and
 * schedules come round on the Scheduler. It keeps every reflex in memory, and
 * a run is queued to the engine's own two threads, never taken in the handler
 * that heard of it.
 *
 * A reflex acts with the permissions of whoever saved it last. They are
 * checked when it is saved and again on every run, against the saver's roles
 * as they are then: a saver who left, was banned or lost what a step needs
 * pauses the reflex with the reason, until someone saves it again. Whoever
 * uses a command needs only to be allowed the command, not what it does.
 *
 * Nothing a reflex does sets a reflex off: its role changes are not reported
 * as events, its posts don't pass the chat handler, and the events it makes
 * are marked and never counted by a reflex watching a calendar, so reflexes
 * cannot set each other off in a loop.
 *
 * The engine's work is in three files: ReflexEngine.cpp hears and manages,
 * ReflexRunner.cpp takes the steps (waits, history and dry runs included),
 * ReflexAdmin.cpp answers the managers (tests, versions, schedules, values).
 */
#pragma once

#include "src/reflexes/ReflexMatcher.h"
#include "src/reflexes/ReflexValues.h"
#include "src/model/Reflex.h"
#include "src/model/User.h"
#include "src/store/mongo/MessageDatabase.h"
#include "src/services/RateLimiter.h"
#include "src/utils/SecretBuffer.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QThreadPool>

#include <array>
#include <atomic>
#include <deque>
#include <mutex>
#include <memory>
#include <optional>
#include <shared_mutex>

namespace synapsys::model { struct ServerContext; }

namespace synapsys::controller {

    /** @brief The scheduler's key for taking back a role a reflex gave for a while: one per member and role. */
    inline QString reflexWaitKey(uint64_t userId, uint64_t roleId) {
        return QStringLiteral("reflex-wait:%1:%2").arg(userId).arg(roleId);
    }

    class ReflexEngine {
    public:
        /** @brief Runs waiting at most; past that a run is dropped, as the server is too busy. */
        static constexpr int kMaxQueued = 256;

        /** @brief Of those, kept for what people use: messages heard are queued only below the rest. */
        static constexpr int kKeptForUses = 64;

        /** @brief Runs of all reflexes together in a minute; past that runs are dropped. */
        static constexpr int kServerRunsPerMinute = 600;

        /**
         * @brief Of those, what members set off themselves: commands, actions, presses, picks, messages and
         *        reactions. The rest is kept for protection, schedules and joins, whatever members do.
         */
        static constexpr int kMemberRunsPerMinute = 450;

        /** @brief Presses and picks one member makes in a minute, across every post. */
        static constexpr int kPressesPerMemberPerMinute = 20;

        /**
         * @brief Runs one member may set off in a minute across every reflex (commands, actions, words, reactions,
         *        protection), past that theirs are dropped or answered BUSY, whatever the others do.
         */
        static constexpr int kRunsPerMemberPerMinute = 40;

        /**
         * @brief Runs one member may set off in one reflex by what they write or react with, in a minute; their
         *        excess is dropped without a word. It is under rx::kRunsPerMinute, so one member never fills
         *        what pauses a reflex for everyone: it takes several at once.
         */
        static constexpr int kRunsPerActorPerMinute = 8;

        /** @brief Runs one person may have waiting in one reflex: a wait or a form they set off. */
        static constexpr int kMaxWaitingPerPerson = 3;

        /** @brief How long a member's saved values are kept after they leave, in days. */
        static constexpr int kKeepLeaversDays = 30;

        explicit ReflexEngine(model::ServerContext& ctx);
        ~ReflexEngine();

        ReflexEngine(const ReflexEngine&) = delete;
        ReflexEngine& operator=(const ReflexEngine&) = delete;

        /** @brief Reads the saved values, every reflex, the runs waiting and the roles to take back; once, at startup. */
        void load();

        /** @brief Lets the runs under way finish and takes no more; before the services they use go. */
        void stop();

        /** @brief Zeroes the tag and definition keys, from any thread; called by stop() and by Second Apoptosis (KeyRegistry). */
        void wipeKeys();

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

        /** @brief A banned member was let back in: what reflexes remember of them counts again. */
        void memberUnbanned(uint64_t userId);

        /** @brief A person gave a member a role, or took one; never a reflex. */
        void roleChanged(uint64_t userId, quint64 roleId, bool given);

        /**
         * @brief A member picked a role for themselves in a Roles channel, or dropped one.
         *
         * Besides roleChanged(), which every role change is: this is for
         * reflexes that listen to the page itself.
         */
        void rolePicked(uint64_t userId, quint64 roleId, uint64_t channelId, bool picked);

        /**
         * @brief A member added a list item, moved one to another column, or moved one into the last column.
         *
         * Only what members do by hand: an item a reflex makes or moves sets nothing off, so no reflex can feed itself.
         */
        void listItem(model::reflex::Trigger trigger, uint64_t userId, uint64_t channelId, uint64_t itemId, const QString& column);

        /** @brief A post set for later went out, as its author: its title is read off the handler's thread. */
        void postPublished(uint64_t authorId, uint64_t channelId, uint64_t messageId, const QString& sealedContent);

        /** @brief A member wrote a message in a channel: its words are read off the handler's thread, and only if a reflex listens there. */
        void messagePosted(uint64_t authorId, uint64_t channelId, uint64_t messageId, const QString& sealedContent);

        /** @brief A member added a reaction to a message. */
        void reactionAdded(uint64_t userId, uint64_t channelId, uint64_t messageId, const QString& key);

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
            QJsonObject details;   ///< where, permission, role, channel or usedBy, for the refusal.
        };

        /**
         * @brief Makes or changes a reflex, checking it against what the saver may do.
         * @param actorId The saver, from now on the one it acts as.
         * @param id The reflex; 0 to make one.
         * @param definition As the client sent it.
         * @param enabled Whether it is on.
         * @param picture A PNG as base64, "" for the standard one, nullopt to keep it.
         * @param confirmEveryone The saver was asked, and agreed, that anyone may use it though it hands out roles.
         * @param restoredFrom The version it brings back, for the audit log and the versions; 0 for a save.
         */
        SaveResult save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                        const std::optional<QString>& picture, bool confirmEveryone, int restoredFrom = 0);

        /** @return Empty when deleted; else NOT_FOUND. */
        QString remove(uint64_t actorId, uint64_t id);

        /**
         * @brief Hands a channel a reflex made to the administrators for good: no reflex may delete or lock it after.
         * @return Empty when done; else NOT_FOUND (no such channel, or none a reflex holds) or FORBIDDEN (no Manage Channels there).
         */
        QString takeOver(uint64_t actorId, uint64_t channelId);

        /**
         * @brief Switches a reflex on or off. Switching one on lifts its pause, and is checked as a save is:
         *        NEEDS_CONFIRM unless @p confirmEveryone, when it would let anyone hand out roles.
         * @return Its error empty when switched.
         */
        SaveResult setEnabled(uint64_t actorId, uint64_t id, bool enabled, bool confirmEveryone);

        /** @brief Pauses or resumes every reflex at once, and every run waiting. */
        void setPausedAll(uint64_t actorId, bool paused);

        // --- Test runs, history, schedules and versions (ReflexAdmin.cpp) ---

        /**
         * @brief Runs a definition dry, as it would run now: nothing is posted, given or kept, and waits are skipped.
         * @param actorId Who tests it, as the one it would act as.
         * @param id The reflex it is, so a command is not taken by itself; 0 for a new one.
         * @param definition As the editor has it, saved or not.
         * @param pretend What set it off: {member?, options?, text?, channel?}.
         * @param refused Why it could not be run, as a save would be refused.
         * @return One line for what set it off, each condition and each step: {where, step?, what, args, text?, ok}.
         */
        QJsonArray test(uint64_t actorId, uint64_t id, const QJsonObject& definition, const QJsonObject& pretend, SaveResult& refused);

        /** @return Its last runs, the newest first. */
        QJsonArray history(uint64_t id) const;

        /** @return Empty when the run stopped waiting; else NOT_FOUND. */
        QString stopRun(uint64_t actorId, uint64_t id, uint64_t runId);

        /** @return Empty when what set a run off was queued again; else why not. */
        QString runAgain(uint64_t actorId, uint64_t id, uint64_t runId);

        /** @return Empty when a schedule was queued now; else why not. */
        QString runNow(uint64_t actorId, uint64_t id);

        /** @return Its versions, the newest first, without their definitions. */
        QJsonArray versions(uint64_t id) const;

        /** @return One version: {definition, enabled}; nullopt for none. */
        std::optional<QJsonObject> version(uint64_t id, int n) const;

        /** @brief Saves a version again, as a new one, under the restorer and on the same terms as Save. */
        SaveResult restore(uint64_t actorId, uint64_t id, int n, bool confirmEveryone);

        // --- Saved values (ReflexAdmin.cpp) ---

        /** @return Every saved value: {id, key, kind, scope, min, max, start, count, usedBy}. */
        QJsonArray savedValues() const;

        /** @return A saved value's entries: {user, number | lines, changedMs, byReflex, byHand}; nullopt for none. */
        std::optional<QJsonArray> valueEntries(uint64_t id) const;

        /** @brief Makes a saved value, or changes its range. Its key, kind and scope stay what they were made. */
        SaveResult saveValue(uint64_t actorId, uint64_t id, const QJsonObject& value);

        /** @brief Deletes a saved value no reflex uses; one in use is refused, naming them. */
        SaveResult deleteValue(uint64_t actorId, uint64_t id);

        /** @brief Changes an entry by hand: {number} sets it, {removeLine} takes a line out, {reset} clears it. */
        QString setValue(uint64_t actorId, uint64_t id, uint64_t member, const QJsonObject& change);

        // --- Buttons and forms, for anyone, from a handler (ReflexActions.cpp) ---

        /** @brief A press of a post's button: checked, the post decided if it decides, the button's steps run. */
        UseResult press(uint64_t userId, uint64_t messageId, int button);

        /**
         * @brief A pick from a post's dropdown of roles: @p roles is what they want of its roles now. One at a time,
         *        it swaps; several, the newly picked are given and the unpicked taken. Run as the saver's role steps.
         */
        UseResult pick(uint64_t userId, uint64_t messageId, const QVector<quint64>& roles);

        /** @brief A form's answers, from whom it asked: the run carries on with them. */
        QString answerForm(uint64_t userId, uint64_t runId, const QJsonArray& answers);

        /** @brief The form was closed unanswered: its run ends there. */
        QString cancelForm(uint64_t userId, uint64_t runId);

        /** @return Posts with buttons, by message id: those decided, with who decided and how. */
        QHash<uint64_t, QJsonObject> postStates(const std::vector<uint64_t>& messageIds) const;

        /** @brief Calendar events were made, changed or removed: when the next one starts is looked at again. */
        void eventsChanged();

        // --- For what reflexes posted ---

        /** @brief The name and picture hash a reflex posts under. */
        struct Persona {
            QString name;
            QString picture;
        };

        /** @return The persona of a reflex, deleted ones too; empty for one never known. */
        Persona personaOf(uint64_t id) const;

        /** @return A reflex's name as it is now; empty for none. */
        QString nameOf(uint64_t id) const;

        /** @return The reflexes' pictures among these hashes, for the avatar request. */
        QHash<QString, QString> picturesByHash(const QSet<QString>& hashes) const;

    private:
        /** @brief What set a run off, and what it knows. */
        struct Event {
            model::reflex::Trigger trigger = model::reflex::Trigger::MemberJoin;
            uint64_t memberId = 0;           ///< The member it is about.
            QString memberUsername;
            QString memberDisplay;
            uint64_t actorId = 0;            ///< Who used a command or an action, wrote the message, reacted.
            QString actorUsername;
            QString actorDisplay;
            quint64 roleId = 0;              ///< Role given or taken.
            uint64_t channelId = 0;          ///< Where it happened.
            model::reflex::Values options;   ///< A command's option values, by "option.<name>…".
            QHash<QString, uint64_t> optionMembers;  ///< A member option's account, by "option.<name>".
            QString invocationName;          ///< The command, or the action's label.
            QString invocationArgs;          ///< "option: value · …", plain.
            uint64_t messageId = 0;          ///< The message it is about.
            QString messageText;             ///< Its words, plain, cut short.
            model::reflex::Values extra;     ///< Values of its own: a count, a calendar event's, a form's answers.
            bool pressed = false;            ///< A button's press: the actor pressed it.
            uint64_t postChannelId = 0;      ///< A press: where the post is.
            uint64_t postMessageId = 0;      ///< A press: the post.
            uint64_t itemId = 0;             ///< A list item added, moved or done.
            QString itemColumn;              ///< The column it went into, by id.

            QJsonObject toJson() const;
            static Event fromJson(const QJsonObject& o);
        };

        /** @brief A definition as read once, shared by every run and look at it instead of copied. */
        using Def = std::shared_ptr<const model::reflex::Definition>;

        struct Entry {
            services::MessageDatabase::ReflexRecord rec;
            Def def;                                      ///< null when the stored one no longer opens.
            QString personaName;
            QString pictureHash;
            int failures = 0;
            std::deque<qint64> recentRuns;                ///< Run starts in the last minute.
            QHash<uint64_t, std::deque<qint64>> recentByActor;   ///< The same, by the member whose words or reaction set it off.
            int recentByActorKept = 0;                    ///< How many were left after the last prune.
            qint64 lastOverall = 0;                       ///< For a cooldown on the whole reflex.
            QHash<uint64_t, qint64> lastByMember;         ///< For a cooldown per member, or per person using it.
            int lastByMemberKept = 0;                     ///< How many were left after the last prune.
        };

        /** @brief A run waiting on the Scheduler, by its id. */
        struct Waiting {
            uint64_t reflex = 0;
            qint64 dueMs = 0;
            uint64_t person = 0;   ///< Who set it off, or whom its form asks; 0 for nobody.
            bool form = false;     ///< It waits for a form's answers.
        };

        /** @brief A post with buttons or a dropdown, as kept beside its message. */
        struct Posted {
            services::MessageDatabase::ReflexRow row;
            uint64_t channel = 0;
            Def def;                 ///< The definition it was posted with; null when it no longer reads.
            QJsonArray path;         ///< Where in it the post's step is.
            QJsonObject event;       ///< What set the run off that posted it.
            QJsonObject decided;     ///< Who decided it and how; empty while it is not.
        };

        /** @brief What a step check found on the way, for the confirmation a save asks. */
        struct StepCheck {
            bool handsOutRoles = false;   ///< A step gives roles or moderates.
            bool anyonePresses = false;   ///< Something that does so anyone may press or pick.
        };

        /** @brief The message reflexes: their words in one automaton, the rest by where they listen. */
        struct MessageIndex {
            reflexes::Matcher matcher;
            QVector<uint64_t> owners;          ///< The matcher's owner index → reflex.
            QVector<uint64_t> anyWords;        ///< Reflexes that listen to every message.
            QHash<uint64_t, QVector<quint64>> channels;   ///< Where each listens; empty for everywhere.
            QVector<uint64_t> protection;      ///< Reflexes that count floods, mentions or links.
            bool needsText = false;            ///< Whether any of them reads the words: a flood is only counted.
        };

        /** @brief How a run is going: what it has, what it has done. */
        struct Run;

        /** @brief Where a run goes after a list of steps or one step. */
        enum class Flow { Go, Stop, Waited };

        // --- ReflexEngine.cpp ---

        /** @brief Hands an event to the reflexes waiting for it. */
        void dispatch(const Event& event);
        /** @return The event of @p trigger naming @p userId once a live reflex @p listens; nullopt otherwise, or while stopped or paused. */
        template <typename Listens> std::optional<Event> heardBy(model::reflex::Trigger trigger, uint64_t userId, Listens listens) const;

        /** @brief Queues one run; false when the server is too busy. */
        bool queue(uint64_t id, const Event& event);

        /** @return Whether @p userId holds one of @p roles (@everyone is anyone); the owner and Administrators always may. */
        bool mayUse(const QVector<quint64>& roles, uint64_t userId) const;

        /**
         * @brief Counts a use against the reflex's cooldown and rate; the error when it may not run now.
         * @param budgetOnly A press or a pick: only the server's budget, as they are counted per member (admitPress).
         */
        UseResult admit(uint64_t id, uint64_t personId, bool budgetOnly = false);

        /** @brief A press or a pick: once per post every few seconds and so many a minute per member, then admit(). */
        UseResult admitPress(uint64_t reflex, uint64_t userId, uint64_t messageId);

        /**
         * @brief Reads a command's options into an event, every one by its rules.
         * @param viewerId Whose sight a channel option is checked against: the user, or for a test the tester.
         * @param lenient For a test: a required option left out is shown by its name, not refused.
         */
        bool readOptions(const model::reflex::Definition& def, uint64_t userId, uint64_t viewerId, const QJsonObject& options,
                         Event& event, UseResult& refused, bool lenient) const;

        /** @return An account's public fields, from the members kept in memory; empty for none. */
        model::User memberOf(uint64_t userId) const;

        /** @return Whether a reflex's saver may see a channel: what it hears and quotes is only what they could read. */
        bool saverSees(uint64_t id, uint64_t channelId) const;

        /** @brief A message's words, for a quote; empty when it doesn't open. */
        QString quoteOfMessage(uint64_t channelId, const QString& sealed) const;

        /** @brief Pauses a reflex, keeps that, tells the managers and the audit log. */
        void pause(uint64_t id, const QString& reason, const QJsonObject& args, qint64 untilMs);

        /** @brief Keeps a reflex's record as the engine has it now: whole after a save, else only what runs change. */
        void persist(uint64_t id, bool whole = false);

        /** @brief Tells everyone what changed, a moment later, however many changes come at once (broadcastNow). */
        void broadcastChanged();

        /** @brief Sends the summaries to every manager online, and each person online what they may use. */
        void broadcastNow();

        /**
         * @brief Sends a frame to every manager online.
         * @param channel A channel it names: a manager who can't see it gets the frame without args.channel.
         */
        void sendToManagers(quint32 magic, const QJsonObject& body, uint64_t channel = 0);

        /** @brief A role given for a while is taken back when the time is up. */
        void armWait(const services::MessageDatabase::ReflexWait& wait);

        /** @brief The summary of one reflex, under the lock. */
        QJsonObject summaryOf(const Entry& e) const;

        /** @brief Checks the definition against the server and what the saver may do; empty if it passes. */
        QString checkAgainstServer(uint64_t saver, uint64_t id, const model::reflex::Definition& d, bool confirmEveryone,
                                   QJsonObject& details) const;

        /** @brief Checks steps as a save does, as the saver now; empty if they pass. */
        QString checkSteps(uint64_t saver, const model::reflex::Definition& d, const std::vector<model::reflex::Step>& steps,
                           const QString& base, StepCheck& found, QJsonObject& details) const;

        /** @brief Checks a condition's roles and channels as a save does; empty if it passes. */
        QString checkCondition(const model::reflex::Condition& c, const QString& at, QJsonObject& details) const;

        /** @brief Checks that the saver may give and take a dropdown's role, as a save does; empty if they may. */
        QString checkMenuRole(uint64_t saver, quint64 roleId, QJsonObject& details) const;

        /** @brief Reads a definition as Save does: names cleaned, the shape and the persona checked. */
        std::optional<model::reflex::Definition> readDefinition(const QJsonObject& definition, SaveResult& refused) const;

        /** @brief The message reflexes indexed again, after any of them changed; under no lock. */
        void rebuildMessageIndex();

        /** @brief Why a run cannot start for the saver as they are now; empty if it may. */
        QString saverRefusal(uint64_t saver, QJsonObject& args, bool& skip) const;
        /** @return Whether reflex @p id's saver may act now; if not, it is paused (a time-out only skips). */
        bool saverActs(uint64_t id, uint64_t saver);

        // --- ReflexRunner.cpp ---

        /** @brief Takes one run's steps, on an engine thread. */
        void run(uint64_t id, const Event& event);

        /** @brief Takes up a run that waited, where it stopped, with the steps it started with. */
        void resume(uint64_t runId, const std::optional<model::reflex::Values>& answers = std::nullopt);

        /** @brief Takes steps in order from where @p resume says, if it says. */
        Flow runList(const std::vector<model::reflex::Step>& steps, Run& run, int depth, const QVector<int>& resume);

        /** @brief Takes one step. */
        Flow runStep(const model::reflex::Step& step, Run& run, int depth);

        /** @brief Takes the conditions and steps of a run that has its definition, event and values. */
        void execute(Run& run, const QVector<int>& resume);

        /** @return Whether a condition holds for this run. */
        bool holds(const model::reflex::Condition& c, Run& run);

        /** @return The account a subject names in this run; 0 for none. */
        static uint64_t subjectOf(const QString& subject, const Event& event);

        /** @return The values a run fills in its messages. */
        model::reflex::Values valuesFor(const Event& event) const;

        /** @brief Puts a saved value's key, as it is now, into the run's values. */
        void fillSaved(const QString& key, Run& run) const;

        /** @brief Fills a template in, saved values read as they are now; nullopt when it can't be. */
        std::optional<QString> renderFor(const QString& text, Run& run, bool ping, bool plain = false) const;

        /** @brief Keeps a run in its reflex's history. */
        void recordRun(const Run& run, const QString& state);

        /** @brief Arms a run waiting, at its time. */
        void armRun(uint64_t runId, qint64 dueMs);
        /** @brief Writes a waiting run's row and arms it; the place kept for it is given back when it cannot be written. */
        void putByWaiting(services::MessageDatabase::ReflexRow row);

        // --- ReflexActions.cpp ---
        Flow runMore(const model::reflex::Step& step, Run& run, int depth);

        // --- ReflexChannels.cpp: the channels reflexes make, and the ones they close ---

        /** @brief A channel a reflex made: who it was made for, and when it closes by itself. Kept in the Made rows. */
        struct Made {
            uint64_t channel = 0;
            uint64_t reflex = 0;
            uint64_t member = 0;       ///< Whom it was made for.
            qint64 at = 0;
            int idleDays = 0;          ///< It closes after so many days without a message; 0 for never.
            qint64 deleteAt = 0;       ///< A close step set a time; 0 for none.
        };

        /** @return A Made as its stored row says. */
        Made madeFrom(const services::MessageDatabase::ReflexRow& row) const;

        Flow runCreateChannel(const model::reflex::Step& step, Run& run);
        Flow runDeleteChannel(const model::reflex::Step& step, Run& run);

        /** @return The channel a step names by where the run is ("here") or by what it made ("new"); 0 when there is none. */
        uint64_t placeChannel(const model::reflex::Step& step, const Run& run) const;

        /** @brief Puts a run's made channel back among its values, for one that waited. */
        void restoreMade(Run& run) const;

        std::optional<Made> madeRow(uint64_t channelId) const;
        void saveMade(const Made& made);

        /** @brief Closes a channel a reflex made, as @p actorId: gone with what was said in it. @return Whether it went. */
        bool closeMade(const Made& made, uint64_t actorId, const QString& why);

        /** @brief Every minute: closes what is due or has been quiet too long, and forgets rows of channels that are gone. */
        void armMadeSweep();
        void sweepMade();

        /** @return A post as kept, in either shape; nullopt when there is none. */
        std::optional<Posted> readPost(uint64_t messageId) const;
        /** @return The post @p messageId where @p userId sees it and may act now; otherwise @p refused says why. */
        std::optional<Posted> usablePost(uint64_t userId, uint64_t messageId, UseResult& refused) const;
        /** @brief The saver a post's reflex acts as now; NOT_FOUND when it is gone or off, PAUSED when they may not act. */
        UseResult actingSaver(uint64_t reflex, uint64_t& saver);
        /** @return What a press or a pick of a post sets off, by @p userId. */
        Event presserEvent(const Posted& posted, uint64_t userId, uint64_t messageId) const;
        /** @return Whether reflex @p run.id is here and on; its saver, persona and picture then go into @p run. */
        bool actAs(Run& run) const;

        /** @return A definition posts were made with, read once and kept a while; null when it can't be read. */
        Def postDefinition(uint64_t defId, uint64_t reflex) const;

        /** @brief Keeps the definition a post is made with, once for every post made with it. @return Its id. */
        uint64_t keepPostDefinition(uint64_t reflex, const QJsonObject& definition);

        /** @brief Takes a post's decision off again: what it was to run did not. */
        void undecide(uint64_t channelId, uint64_t messageId);

        /** @return The lock a post is decided under: one of a few, by its id. */
        std::mutex& postLock(uint64_t messageId) { return postLocks_[messageId % postLocks_.size()]; }

        /** @brief Seals and opens a post's decision. */
        QString sealDecided(const QJsonObject& decided, uint64_t messageId) const;
        QJsonObject openDecided(const QString& sealed, uint64_t messageId) const;
        bool postLook(Run& run, const model::reflex::Step& step, uint64_t channelId, const QString& text, bool answer);
        void pushPostState(uint64_t channelId, uint64_t messageId, const QJsonObject& state);
        void protect(uint64_t id, const Event& message, const QString& plain);
        void joinWave(const Event& join);
        void armUndo(uint64_t rowId, qint64 dueMs);
        void undo(uint64_t rowId);
        void armEvents();
        using OccurrenceVisitor = std::function<void(uint64_t id, quint64 calendar, const model::events::EventInfo& info, qint64 start, qint64 lead,
                                                     const QString& key)>;
        /** @brief Each occurrence (keyed reflex:event:start) from @p now to a watching reflex's lead plus @p beyond, in calendars its saver sees; false when none watches. */
        bool eachOccurrence(qint64 now, qint64 beyond, const OccurrenceVisitor& each);

        /** @brief Takes a member's names out of every run, wait and post kept: they asked to leave no trace. */
        void forgetNames(uint64_t userId);

        /** @brief Reads which calendar occurrences were already reminded of, from the runs kept. */
        void rememberFiredEvents();
        void eventsDue();
        void runPress(uint64_t messageId, int button, Event event, Def def, QJsonArray path, bool deciding);
        void runPick(uint64_t messageId, std::vector<model::reflex::Step> steps, Event event, Def def);

        /** @brief Ends a run that waits before its time, and its history says why. */
        void endWaiting(uint64_t runId, const QString& state, const QString& reason, const QJsonObject& args = {});
        QString form(uint64_t userId, uint64_t runId, const std::optional<QJsonArray>& answers);
        Flow failRun(Run& run, const QString& reason, const QJsonObject& args = {});
        void noteRun(Run& run, const char* what, const QJsonObject& args, const QString& text = QString(), bool ok = true);
        Flow haltRun(Run& run, const QString& reason, const QJsonObject& args);
        /** @brief Why a run ends at its step, noted in a dry run's account as @p noted unless null. */
        void markEnd(Run& run, const QString& reason, const QJsonObject& args, const char* noted);

        // --- ReflexAdmin.cpp ---

        /** @brief Arms a schedule's next run; or forgets it, for one off or no longer a schedule. */
        void armSchedule(uint64_t id);

        /** @brief Keeps a new version of a reflex, with what changed since the last. */
        void addVersion(uint64_t id, uint64_t saver, const QJsonObject& definition, bool enabled, const QJsonArray& changes);

        /** @brief Holds the pictures and videos a reflex's kept versions show, and lets the rest go; all of them once it is deleted. */
        void holdMedia(uint64_t id);

        /** @return What changed between two definitions, as short codes the client words. */
        static QJsonArray changesBetween(const QJsonObject& before, const QJsonObject& after);

        /** @brief Loads the saved values and their entries, and hooks their writes up. */
        void loadValues();

        /** @brief Forgets the values of members who left a month ago, every day. */
        void armValuePurge();

        /** @brief Seals a run's or a version's words for keeping; opens them again. */
        QString sealRow(const QJsonObject& data, uint64_t rowId) const;
        QJsonObject openRow(const QString& sealed, uint64_t rowId) const;

        /** @return A run in the history, opened, in either shape: {trigger, member, actor, state, ..., event}. */
        QJsonObject openRun(const services::MessageDatabase::ReflexRow& row) const;

        /** @brief Keeps a run in the history, sealed whole, with the tags of whom it names. */
        void saveRun(uint64_t runId, uint64_t reflex, qint64 at, const QJsonObject& data);

        /** @brief Reads the key the tags of accounts are made with, or makes one; once, at startup. */
        void loadTagKey();

        /** @return An account's keyed tag: rows that name it are found by it, and it says nothing without the key. */
        QString tagOf(uint64_t account) const;

        /** @return The tags of everyone an event names, and of @p also. */
        QStringList peopleOf(const QJsonObject& event, uint64_t also = 0) const;

        /** @brief Brings rows kept in the first shape to the present one; once, at startup, before anyone connects. */
        void migrateRows();
        model::ServerContext& ctx_;
        mutable std::shared_mutex mutex_;
        QHash<uint64_t, Entry> entries_;
        QHash<uint64_t, Waiting> waiting_;          ///< Under mutex_.
        std::shared_ptr<const MessageIndex> messageIndex_;   ///< Under mutex_; swapped whole.
        reflexes::ValueStore values_;
        std::atomic<bool> pausedAll_{ false };
        std::atomic<bool> stopping_{ false };
        std::atomic<int> queued_{ 0 };
        services::RateLimiter serverBudget_;

        // Lock order: manageMutex_ -> persistMutex_ / indexMutex_ -> mutex_; usesMutex_ -> mutex_ (admitPress).
        // A post's lock is held only around the database and the queue (and postDefsMutex_ and the value store,
        // which take nothing further). None of them is taken while mutex_ is held, and RoleService, the
        // database and the client state come after all of them.
        services::RateLimiter memberBudget_;                    ///< What members set off themselves, within serverBudget_.
        std::array<std::mutex, 16> postLocks_;                  ///< Around deciding a post, by its id.
        std::mutex persistMutex_;                               ///< Around writing a reflex's record.
        std::mutex indexMutex_;                                 ///< Around building the message index.
        std::mutex manageMutex_;                                ///< Around saving, switching or deleting a reflex, or a saved value.
        std::mutex madeMutex_;                                  ///< Around making a channel: the caps are counted and the row kept under it.
        QHash<uint64_t, qint64> lastMade_;                      ///< Member → when a reflex last made a channel for them.
        std::mutex memberUsesMutex_;                            ///< Around the runs below; taken inside mutex_, takes nothing.
        QHash<uint64_t, std::deque<qint64>> memberUses_;        ///< Member → runs they set off in the last minute, any reflex.
        int memberUsesKept_ = 0;                                ///< How many were left after the last prune.
        std::mutex usesMutex_;                                  ///< Around the presses below.
        QHash<QPair<uint64_t, uint64_t>, qint64> lastPress_;    ///< (post, presser) → when.
        QHash<uint64_t, std::deque<qint64>> memberPresses_;     ///< Member → their presses and picks in the last minute.
        int pressesKept_ = 0;                                   ///< How many of both were left after the last prune.
        mutable std::mutex postDefsMutex_;                      ///< Around the definitions below.
        mutable QHash<uint64_t, Def> postDefs_;                 ///< Definitions posts were made with, read; a few.
        QHash<uint64_t, qint64> postDefsWritten_;               ///< When each was last kept, so it is kept once a while.
        mutable std::shared_mutex keysMutex_;                   ///< Held shared while a key below is used, alone while it is set or wiped.
        utils::SecretBuffer tagKey_{ crypto_generichash_KEYBYTES };   ///< For tagOf(); set once in load(); empty when none opens.
        utils::SecretBuffer defKey_{ crypto_generichash_KEYBYTES };   ///< For keepPostDefinition(): tagKey_, or one for this run without it.
        int keyRegistration_ = 0;                               ///< Its wipeKeys() in KeyRegistry, for Second Apoptosis.
        std::atomic<bool> changedQueued_{ false };              ///< A broadcastNow() is on its way.
        std::mutex windowsMutex_;                               ///< Around the windows below.
        QHash<QString, std::deque<qint64>> floodWindows_;       ///< "reflex:member:channel" → message times.
        int floodWindowsKept_ = 0;                              ///< How many were left after the last prune.
        QHash<uint64_t, std::deque<QPair<qint64, uint64_t>>> joinWindows_;   ///< reflex → (when, who) joined.
        std::atomic<bool> eventsLookQueued_{ false };           ///< A look at the calendars is queued and not yet begun.
        std::mutex eventsMutex_;
        QSet<QString> firedOccurrences_;                        ///< "reflex:event:start" run already; under eventsMutex_.
        QHash<QString, qint64> eventRetryAt_;                   ///< Same keys: when a run that was refused may be tried again; under eventsMutex_.
        QThreadPool pool_;
    };
}
