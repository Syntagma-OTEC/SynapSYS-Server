/**
 * @file ChannelDirectory.h
 * @brief Which channels there are, who sees and may write in each, the rules gate, and the channel tree.
 * @author SashexSRB
 */

#pragma once

#include "src/app/ServerState.h"
#include "src/shared/SecureLayer.h"
#include "src/store/mongo/MessageDatabase.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace synapsys::services { class RoleService; }

namespace synapsys::controller {
    /** @brief The channel cache and every access answer read from it; owned by MessageController, which changes the channels. */
    class ChannelDirectory {
    public:
        /** @brief Reads the channels, then starts the thread that sends channel trees. */
        ChannelDirectory(model::ServerState& ctx, services::MessageDatabase& db);
        /** @brief Lets go of RoleService's hook, then stops the tree thread. */
        ~ChannelDirectory();

        ChannelDirectory(const ChannelDirectory&) = delete;
        ChannelDirectory& operator=(const ChannelDirectory&) = delete;

        /** @brief Stops the tree thread after the round it is sending; asks after this are dropped. Safe to call twice. */
        void stopTreePushes();

        /** @brief The role service, once it exists (must outlive this); channels waiting for their category's overwrites get them here. */
        void setRoles(services::RoleService& roles);

        /** @brief Reloads the channels from the database; the tree is read again when next wanted. */
        void refresh();

        /** @brief Reads the rules and the agreements, at start. */
        void loadRules();

        /** @return The category a channel is in; 0 for an unknown channel. */
        uint64_t categoryOf(uint64_t channelId);
        /** @return The reflex that made a channel; 0 for one nobody made for it (an ordinary one, or one taken over). */
        uint64_t reflexOf(uint64_t channelId);
        /** @brief Notes that a reflex made a channel, or with @p reflex 0 that it no longer holds it; the tree is read again. */
        void setReflexChannel(uint64_t channelId, uint64_t reflex);
        /** @return What kind a channel is; text for an unknown channel, which no check lets through anyway. */
        model::ChannelType channelType(uint64_t channelId);
        /** @return Whether @p channelId is a top-level channel of @p type. */
        bool channelOfType(uint64_t channelId, model::ChannelType type);
        /** @return Every top-level channel of @p type. */
        std::vector<uint64_t> channelsOfType(model::ChannelType type);
        /** @return The channel a thread belongs to; 0 for a channel, or for nothing known. */
        uint64_t parentOf(uint64_t channelId);
        /** @return The channel whose permissions hold in @p channelId: its own, or for a thread its channel's. */
        uint64_t permissionsFrom(uint64_t channelId) {
            const uint64_t parent = parentOf(channelId);
            return parent != 0 ? parent : channelId;
        }
        /** @return Whether a channel with this id exists. */
        bool channelExists(uint64_t channelId);
        /** @return channelExists(), or a channel or thread document there whose seal fails: not served, but not gone. */
        bool channelDocumentExists(uint64_t channelId);
        /** @return Every channel there is. */
        std::vector<uint64_t> allChannels();
        /** @return Every channel that is not a thread: the places access is decided for. */
        std::vector<uint64_t> topLevelChannels();
        /** @return The channels in a category, threads apart, in no particular order. */
        std::vector<uint64_t> channelsIn(uint64_t categoryId);
        /** @return Whether a user's tree shows a category, as structureFor() decides it. */
        bool showsCategory(uint64_t userId, uint64_t categoryId);

        /** @return Whether @p userId holds View Channel in @p channelId; cached per account under the roles' and channels' generations. */
        bool canView(uint64_t userId, uint64_t channelId);
        /** @return Which of @p userIds see @p channelId, a thread by its channel, from the sets canView() reads. */
        QSet<uint64_t> whoSees(const std::vector<uint64_t>& userIds, uint64_t channelId);
        /** @return Whether @p userId is let into @p channelId when it is a private thread (always for anything else); its channel is not asked. */
        bool letsIn(uint64_t userId, uint64_t channelId);
        /** @return Whether @p userId is let into @p thread, as letsIn() but from the thread as read. */
        bool letsIn(uint64_t userId, const model::Thread& thread);
        /** @return Whether @p userId is in a private thread's @p audience of channel @p parent, or manages private threads there. */
        bool admits(uint64_t userId, const services::MessageDatabase::ThreadAudience& audience, uint64_t parent, uint64_t category);
        /** @return Whether @p channelId is a private thread. */
        bool isPrivateThread(uint64_t channelId);
        /** @return Whether @p userId sees @p channelId and may write in it: View Channel and Send Messages there. */
        bool canSendIn(uint64_t userId, uint64_t channelId);

        /** @brief Who sees a channel, as MAGIC_CHANNEL_VIEWERS_RESPONSE tells it: {all: true}, {viewers: [...]} or {hidden: [...]}; kept until anything changes. */
        QJsonObject channelViewers(uint64_t channelId, uint64_t membersAt, const std::function<std::vector<uint64_t>()>& members);
        /** @brief The answer to who sees a private thread: those of @p memberIds let in. */
        QJsonObject privateThreadViewers(uint64_t threadId, const std::vector<uint64_t>& memberIds);

        /** @brief Members who see a channel, or see it and may write in it. */
        enum class Reach { Reads, Writes };
        /** @brief Those of @p members within @p reach of @p channelId, lowest id first; one answer per channel until anything changes. */
        std::shared_ptr<const std::vector<uint64_t>> membersWho(Reach reach, uint64_t channelId, uint64_t membersAt,
                                                                const std::function<std::vector<uint64_t>()>& members);

        /** @brief Where the rules stand: their channel, version, and the version members must have agreed to. */
        struct RulesState { uint64_t channel = 0; int version = 0; int required = 0; };
        RulesState rulesState();
        /** @return Whether @p userId may not write until they agree to the rules (owners and channel managers never). */
        bool mustAgreeToRules(uint64_t userId);
        /** @return @p permissions as they stand for @p userId: without what writes, while they must agree to the rules. */
        quint64 gatedByRules(uint64_t userId, quint64 permissions);
        /** @brief Saves a new version; see MessageDatabase::saveRules(). */
        services::MessageDatabase::RulesRecord saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree);
        /** @brief Notes that @p userId agreed to @p version. */
        void agreeToRules(uint64_t userId, int version);
        /** @return The version @p userId last agreed to; 0 for none. */
        int agreedVersion(uint64_t userId);
        /** @return How many have agreed to the version that last asked. */
        int agreedCount();
        /** @brief Forgets an account's agreement: the account is gone. */
        void forgetRuleAgreement(uint64_t userId);
        /** @return Whether the rules went with one of @p removed, their channel; they and every agreement are forgotten if so. */
        bool dropRulesIn(const std::vector<uint64_t>& removed);

        /** @return The whole tree, unfiltered (for the console and callers that filter it); read again after each change. */
        QJsonArray wholeTree();
        /** @return The tree as @p userId sees it, with their permission set and the overwrites on each channel and the threads it shows. */
        QJsonArray structureFor(uint64_t userId);
        /** @brief Sends every client its tree again, from the tree thread, kTreeFoldMs after the first ask; asks meanwhile fold in. */
        void broadcastChannelStructure();

        /** @brief Held across a thread's write and its entry below, so a slower reload never installs an older picture. */
        [[nodiscard]] std::unique_lock<std::mutex> holdReloads() { return std::unique_lock<std::mutex>(channelRefreshMutex_); }
        /** @brief Enters a thread just made in @p channelId, under holdReloads(). */
        void addThread(uint64_t id, uint64_t channelId, std::shared_ptr<const services::MessageDatabase::ThreadAudience> audience);
        /** @brief Forgets a thread just deleted, under holdReloads(). */
        void dropThread(uint64_t id);
        /** @return A thread's audience before @p now replaced it, under holdReloads(); nothing for a thread not known. */
        std::optional<std::shared_ptr<const services::MessageDatabase::ThreadAudience>> setAudience(
            uint64_t id, std::shared_ptr<const services::MessageDatabase::ThreadAudience> now);

    private:
        QJsonArray filteredTree(const QJsonArray& whole, uint64_t userId);
        static QJsonArray withThreads(QJsonArray tree, const std::vector<model::Thread>& threads);
        /** @return What sets one account's tree apart from another's: held roles, the rules, member overwrites, a timeout. */
        QString treeKey(uint64_t userId);
        /** @return The channels whose threads live in their own place (forums, lists, media), not in the tree. */
        std::vector<uint64_t> threadsApart();
        void pushTreesNow();
        void runTreePushes();

        /** @brief Told by RoleService that one account's held roles changed: forgets only its answers; viewer answers are patched. */
        void holdersChanged(uint64_t userId);
        bool seesNow(uint64_t userId, uint64_t from, uint64_t category);
        bool managesPrivateThreads(uint64_t userId, uint64_t parent, uint64_t category);
        /** @return A private thread's audience, with its channel and that channel's category; null for anything else. */
        std::shared_ptr<const services::MessageDatabase::ThreadAudience> audienceOf(uint64_t channelId, uint64_t* parent = nullptr,
                                                                                   uint64_t* category = nullptr);
        /** @brief Notes what was worked out, unless the roles, the channels or the account's held roles changed since. */
        void rememberSeen(uint64_t userId, uint64_t from, bool sees, uint64_t rolesAt, uint64_t channelsAt, uint64_t holderAt);

        model::ServerState& context;
        services::MessageDatabase& msgDb;
        services::RoleService* roles_ = nullptr;

        /** @brief Every channel with its category and kind, so permission checks never read Mongo; reloaded on every change. */
        QHash<uint64_t, services::MessageDatabase::ChannelPlace> channels_;
        std::mutex channelCacheMutex_;
        /** @brief Which reflex made each channel it did; under channelCacheMutex_. */
        QHash<uint64_t, uint64_t> reflexMade_;
        /** @brief Held across a reload's read and its swap, and see holdReloads(); taken before channelCacheMutex_. */
        std::mutex channelRefreshMutex_;
        /** @brief Moved on, under channelCacheMutex_, with every change to the channels (threads apart). */
        std::atomic<uint64_t> channelsGeneration_{0};

        /** @brief A channelViewers() answer, its ids kept so one member's role change patches it (holdersAt) instead of starting over. */
        struct ViewerAnswer {
            uint64_t rolesAt = 0;
            uint64_t channelsAt = 0;
            uint64_t membersAt = 0;
            uint64_t holdersAt = 0;        ///< holdersAt_ when it was last brought up to date.
            bool listsViewers = false;     ///< listed are those who see it; else those who do not.
            QSet<uint64_t> listed;
            QJsonObject answer;
        };
        QHash<uint64_t, ViewerAnswer> viewerAnswers_;
        std::mutex viewerAnswersMutex_;
        /** @brief The JSON for an answer: {all: true}, {viewers: [...]} or {hidden: [...]}. */
        static QJsonObject viewersJson(const ViewerAnswer& answer);

        /** @brief A membersWho() answer and the generations it was worked out at. */
        struct MembersAnswer {
            uint64_t rolesAt = 0;
            uint64_t channelsAt = 0;
            uint64_t membersAt = 0;
            uint64_t holdersAt = 0;
            std::shared_ptr<const std::vector<uint64_t>> ids;
        };
        QHash<uint64_t, MembersAnswer> readerAnswers_;
        QHash<uint64_t, MembersAnswer> writerAnswers_;
        std::mutex membersAnswersMutex_;

        /** @brief Whether one account sees each channel asked about, and the generations that was worked out at; filled as broadcasts ask. */
        struct VisibleChannels {
            uint64_t roles = 0;
            uint64_t channels = 0;
            QHash<uint64_t, bool> sees;
        };
        QHash<uint64_t, VisibleChannels> visible_;
        /** @brief Guards visible_ and the held-role log; after RoleService's writers' lock, never held while either is asked. */
        std::mutex visibleMutex_;
        /** @brief How many single accounts' held roles have changed so far. */
        uint64_t holdersAt_ = 0;
        /** @brief Per account, holdersAt_ as of its last change; what visible_ was worked out at is checked against it. */
        QHash<uint64_t, uint64_t> holderChangedAt_;
        /** @brief The latest changes, as (holdersAt_, account), oldest first; at most kHolderLog. */
        std::deque<std::pair<uint64_t, uint64_t>> holderLog_;
        /** @brief Changes remembered for patching viewer answers; an answer older than these starts over. */
        static constexpr std::size_t kHolderLog = 4096;

        /** @brief The whole tree as last read, while treeKnown_; treeGeneration_ moves on with every change, so a racing read is not kept. */
        QJsonArray tree_;
        bool treeKnown_ = false;
        uint64_t treeGeneration_ = 0;
        std::mutex treeMutex_;
        /** @brief Whether a round of trees is wanted, and whether the tree thread is to stop. */
        bool treesWanted_ = false;
        bool treesStop_ = false;
        std::mutex treesMutex_;
        std::condition_variable treesAsked_;
        /** @brief How long asks gather before a round of trees goes out. */
        static constexpr int kTreeFoldMs = 100;

        /** @brief Where the rules stand, and who agreed to what; kept with the database. */
        RulesState rules_;
        QHash<uint64_t, int> agreed_;
        std::mutex rulesMutex_;

        /** @brief Sends the trees; started last in the constructor, joined in the destructor. */
        std::thread treePusher_;
    };
}
