#include "src/channels/ChannelDirectory.h"
#include "src/model/Message.h"
#include "src/services/RoleService.h"
#include "src/shared/SecureProtocol.h"

#include <QDebug>
#include <QJsonDocument>
#include <algorithm>
#include <chrono>
#include <iostream>

using synapsys::controller::ChannelDirectory;
using namespace synapsys::model;
namespace model = synapsys::model;
namespace services = synapsys::services;

ChannelDirectory::ChannelDirectory(model::ServerState& ctx, services::MessageDatabase& db) : context(ctx), msgDb(db) {
    refresh();
    for (const auto& row : msgDb.reflexRows(services::MessageDatabase::ReflexRows::Made)) reflexMade_.insert(row.id, row.owner);

    // Last; it waits for the first ask.
    treePusher_ = std::thread([this] { runTreePushes(); });
}

ChannelDirectory::~ChannelDirectory() {
    // First, while everything it touches is whole: it waits for a role change in flight to finish telling this.
    if (roles_) roles_->setHoldersChanged({});

    stopTreePushes();
}

void ChannelDirectory::stopTreePushes() {
    {
        std::lock_guard<std::mutex> lock(treesMutex_);
        treesStop_ = true;
    }
    treesAsked_.notify_one();
    if (treePusher_.joinable()) treePusher_.join();
}

void ChannelDirectory::refresh() {
    // The tree is read again when next wanted, whatever is read here.
    {
        std::lock_guard<std::mutex> lock(treeMutex_);
        ++treeGeneration_;
        treeKnown_ = false;
    }

    // Read and installed under one lock: two reloads on two workers would
    // otherwise be able to install in the wrong order, and a channel moved
    // out of a category would keep that category's audience.
    std::lock_guard<std::mutex> refresh(channelRefreshMutex_);
    QHash<uint64_t, services::MessageDatabase::ChannelPlace> fresh = msgDb.channelPlaces();

    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels_ = std::move(fresh);
    channelsGeneration_.fetch_add(1, std::memory_order_release);
}

void ChannelDirectory::setRoles(services::RoleService& roles) {
    roles_ = &roles;
    roles_->setHoldersChanged([this](uint64_t userId) { holdersChanged(userId); });
    roles_->foldPendingChannels([this](uint64_t channel) { return categoryOf(channel); });
}

void ChannelDirectory::holdersChanged(uint64_t userId) {
    // Called with RoleService's writers' lock held, after the change is in
    // memory: whatever is worked out from here on sees it.
    std::lock_guard<std::mutex> lock(visibleMutex_);
    const uint64_t at = ++holdersAt_;
    holderChangedAt_.insert(userId, at);

    holderLog_.emplace_back(at, userId);
    if (holderLog_.size() > kHolderLog) holderLog_.pop_front();

    // Only theirs: everyone else sees what they saw.
    visible_.remove(userId);
}

uint64_t ChannelDirectory::categoryOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).category;
}

uint64_t ChannelDirectory::reflexOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return reflexMade_.value(channelId, 0);
}

void ChannelDirectory::setReflexChannel(uint64_t channelId, uint64_t reflex) {
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        if (reflex == 0) reflexMade_.remove(channelId);
        else reflexMade_.insert(channelId, reflex);
    }

    // The tree says which channels a reflex made; it is read again when next wanted.
    std::lock_guard<std::mutex> lock(treeMutex_);
    ++treeGeneration_;
    treeKnown_ = false;
}

model::ChannelType ChannelDirectory::channelType(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).type;
}

bool ChannelDirectory::channelOfType(uint64_t channelId, model::ChannelType type) {
    return channelId != 0 && channelExists(channelId) && parentOf(channelId) == 0 && channelType(channelId) == type;
}

std::vector<uint64_t> ChannelDirectory::allChannels() {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels.reserve(static_cast<size_t>(channels_.size()));
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it) channels.push_back(it.key());
    return channels;
}

std::vector<uint64_t> ChannelDirectory::topLevelChannels() {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->parent == 0) channels.push_back(it.key());
    return channels;
}

std::vector<uint64_t> ChannelDirectory::channelsIn(uint64_t categoryId) {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    // Threads carry their parent's category in the cache but are not in it
    // themselves: judged as a channel, one would be judged by the
    // category's set, not by its parent's.
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->category == categoryId && it->parent == 0) channels.push_back(it.key());
    return channels;
}

bool ChannelDirectory::showsCategory(uint64_t userId, uint64_t categoryId) {
    if (!roles_ || categoryId == 0) return false;

    const std::vector<uint64_t> channels = channelsIn(categoryId);
    for (uint64_t channel : channels)
        if (hasPermission(roles_->channelPermissions(userId, channel, categoryId), ViewChannel)) return true;
    if (!channels.empty()) return false;

    const quint64 serverPerms = roles_->serverPermissions(userId);
    const bool manages = hasPermission(serverPerms, ManagePermissions) || hasPermission(serverPerms, ManageChannels);
    return manages && hasPermission(roles_->channelPermissions(userId, 0, categoryId), ViewChannel);
}

bool ChannelDirectory::canView(uint64_t userId, uint64_t channelId) {
    return whoSees({ userId }, channelId).contains(userId);
}

std::shared_ptr<const services::MessageDatabase::ThreadAudience> ChannelDirectory::audienceOf(uint64_t channelId, uint64_t* parent,
                                                                                              uint64_t* category) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    const auto it = channels_.constFind(channelId);
    if (it == channels_.constEnd() || !it->audience) return nullptr;
    if (parent) *parent = it->parent;
    if (category) *category = it->category;
    return it->audience;
}

bool ChannelDirectory::admits(uint64_t userId, const services::MessageDatabase::ThreadAudience& audience, uint64_t parent,
                               uint64_t category) {
    if (userId == audience.starter || audience.members.contains(userId)) return true;
    if (!roles_) return false;

    const QVector<quint64> held = roles_->rolesOf(userId);
    for (quint64 role : audience.roles)
        if (held.contains(role)) return true;

    // Asked last: it is the dearest to work out, and the rarest reason.
    return managesPrivateThreads(userId, parent, category);
}

bool ChannelDirectory::managesPrivateThreads(uint64_t userId, uint64_t parent, uint64_t category) {
    if (!roles_) return false;

    // Remembered with what an account sees, under the same generations, in a key of its own: the top bit says
    // it is this and not a channel's id. Read before anything is looked up, as whoSees() does.
    constexpr uint64_t kManagesKey = 1ULL << 63;
    const uint64_t key = parent | kManagesKey;
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);
    uint64_t holderAt = 0;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        const auto it = visible_.constFind(userId);
        if (it != visible_.constEnd() && it->roles == rolesAt && it->channels == channelsAt) {
            const auto known = it->sees.constFind(key);
            if (known != it->sees.constEnd()) return *known;
        }
        holderAt = holderChangedAt_.value(userId);
    }

    const bool manages = hasPermission(roles_->channelPermissions(userId, parent, category), ManagePrivateThreads);

    std::lock_guard<std::mutex> lock(visibleMutex_);
    rememberSeen(userId, key, manages, rolesAt, channelsAt, holderAt);
    return manages;
}

bool ChannelDirectory::letsIn(uint64_t userId, uint64_t channelId) {
    uint64_t parent = 0, category = 0;
    const auto audience = audienceOf(channelId, &parent, &category);
    return !audience || admits(userId, *audience, parent, category);
}

bool ChannelDirectory::letsIn(uint64_t userId, const model::Thread& thread) {
    if (!thread.isPrivate) return true;
    const services::MessageDatabase::ThreadAudience audience{ thread.createdBy, thread.roles, thread.members };
    return admits(userId, audience, thread.channelId, categoryOf(thread.channelId));
}

bool ChannelDirectory::isPrivateThread(uint64_t channelId) {
    return audienceOf(channelId) != nullptr;
}

bool ChannelDirectory::seesNow(uint64_t userId, uint64_t from, uint64_t category) {
    return hasPermission(roles_->channelPermissions(userId, from, category), ViewChannel);
}

void ChannelDirectory::rememberSeen(uint64_t userId, uint64_t from, bool sees, uint64_t rolesAt, uint64_t channelsAt,
                                     uint64_t holderAt) {
    // Worked out across a change: not kept, and worked out again next time.
    if (roles_->rolesGeneration() != rolesAt || channelsGeneration_.load(std::memory_order_acquire) != channelsAt) return;
    if (holderChangedAt_.value(userId) != holderAt) return;

    VisibleChannels& known = visible_[userId];
    if (known.roles != rolesAt || known.channels != channelsAt) known = VisibleChannels{ rolesAt, channelsAt, {} };
    known.sees.insert(from, sees);
}

bool ChannelDirectory::canSendIn(uint64_t userId, uint64_t channelId) {
    if (!roles_) return false;

    uint64_t category = 0, from = channelId;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        auto it = channels_.constFind(channelId);
        if (it == channels_.constEnd()) return false;
        category = it->category;
        if (it->parent != 0) from = it->parent;
    }

    const quint64 perms = roles_->channelPermissions(userId, from, category);
    return hasPermission(perms, ViewChannel) && hasPermission(perms, SendMessages);
}

QJsonArray ChannelDirectory::wholeTree() {
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(treeMutex_);
        if (treeKnown_) return tree_;
        generation = treeGeneration_;
    }

    const QJsonArray fresh = msgDb.getChannelStructure();

    // Kept only if the structure did not change while it was read.
    std::lock_guard<std::mutex> lock(treeMutex_);
    if (generation == treeGeneration_) {
        tree_ = fresh;
        treeKnown_ = true;
    }
    return fresh;
}

QString ChannelDirectory::treeKey(uint64_t userId) {
    QVector<quint64> held = roles_ ? roles_->rolesOf(userId) : QVector<quint64>{};
    std::sort(held.begin(), held.end());

    QStringList parts;
    parts.reserve(held.size() + 2);
    for (quint64 role : held) parts << QString::number(role);
    parts << (mustAgreeToRules(userId) ? QStringLiteral("held") : QStringLiteral("free"));

    // Someone a category or channel names as a member sees a tree of their
    // own, shared with whoever is named the same way: by what it says, not
    // by whom, so a private channel's ten members are one tree, not ten.
    const QString named = roles_ ? roles_->memberOverwritesKey(userId) : QString();
    if (!named.isEmpty()) parts << QStringLiteral("member:") + named;

    // And someone timed out, whose permissions everywhere are cut down to reading.
    if (roles_ && roles_->isTimedOut(userId)) parts << QStringLiteral("out");
    return parts.join(u',');
}

std::vector<uint64_t> ChannelDirectory::threadsApart() {
    // A forum's posts, a list's items and a media channel's keep their threads in their own place, not in the tree.
    std::vector<uint64_t> apart = channelsOfType(model::ChannelType::Forum);
    for (const model::ChannelType type : { model::ChannelType::List, model::ChannelType::Media }) {
        const std::vector<uint64_t> more = channelsOfType(type);
        apart.insert(apart.end(), more.begin(), more.end());
    }
    return apart;
}

namespace {
    /** @return The channels of @p tree where the account it was made for manages private threads. */
    void addManagedChannels(const QJsonArray& tree, std::vector<uint64_t>& into) {
        for (const QJsonValue& cat : tree)
            for (const QJsonValue& ch : cat.toObject()["channels"].toArray()) {
                const QJsonObject o = ch.toObject();
                if (hasPermission(o["permissions"].toString().toULongLong(), ManagePrivateThreads))
                    into.push_back(o["id"].toString().toULongLong());
            }
    }
}

QJsonArray ChannelDirectory::structureFor(uint64_t userId) {
    const QJsonArray whole = wholeTree();
    if (!roles_) return whole;

    // The threads the channel list shows them, under their channels; a forum's posts are in the forum.
    // Read from the channels their tree holds only, so the cap counts what they may see.
    const QJsonArray tree = filteredTree(whole, userId);
    std::vector<uint64_t> shown;
    for (const QJsonValue& cat : tree)
        for (const QJsonValue& ch : cat.toObject()["channels"].toArray())
            shown.push_back(ch.toObject()["id"].toString().toULongLong());
    // Private threads they are not let into are left out by the read, so another's cannot fill their cap.
    services::MessageDatabase::ThreadViewers viewers;
    viewers.users = { userId };
    for (quint64 role : roles_->rolesOf(userId)) viewers.roles.push_back(role);
    addManagedChannels(tree, viewers.managedIn);

    std::vector<model::Thread> threads = msgDb.threadsShownTo(userId, threadsApart(), shown, viewers);
    threads.erase(std::remove_if(threads.begin(), threads.end(), [&](const model::Thread& t) { return !letsIn(userId, t); }),
                  threads.end());
    return withThreads(tree, threads);
}

QJsonArray ChannelDirectory::filteredTree(const QJsonArray& whole, uint64_t userId) {
    // The overwrite tables are for whoever may change them; to everyone
    // else they are a map of who is kept out of what.
    const quint64 serverPerms = roles_->serverPermissions(userId);
    const bool manages = hasPermission(serverPerms, ManagePermissions) || hasPermission(serverPerms, ManageChannels);

    QJsonArray out;
    for (const QJsonValue& catVal : whole) {
        QJsonObject cat = catVal.toObject();
        const uint64_t catId = cat["id"].toString().toULongLong();

        QJsonArray visible;
        for (const QJsonValue& chVal : cat["channels"].toArray()) {
            QJsonObject ch = chVal.toObject();
            const uint64_t chId = ch["id"].toString().toULongLong();
            // Nothing to do with messages where there are none.
            const quint64 perms = gatedByRules(userId, model::permissionsIn(model::storedChannelType(ch["type"].toString()),
                                                                            roles_->channelPermissions(userId, chId, catId)));
            if (!hasPermission(perms, ViewChannel)) continue;
            ch["permissions"] = QString::number(perms);
            ch["overwrites"]  = manages ? roles_->overwritesJson(chId, false) : QJsonArray();
            if (manages) {
                ch["synced"] = roles_->synced(chId);
                if (const uint64_t reflex = reflexOf(chId); reflex != 0) ch["reflex"] = QString::number(reflex);
            }

            // Slow mode and a lock, for everyone who sees the channel: their
            // client says why it waits or why it cannot write.
            const QJsonObject moderation = roles_->moderationJson(chId);
            for (auto it = moderation.constBegin(); it != moderation.constEnd(); ++it) ch.insert(it.key(), it.value());
            visible.append(ch);
        }
        // An empty category is shown to whoever may fill it and could see
        // what they put there. One whose channels are all hidden stays out,
        // name and all.
        const bool empty = cat["channels"].toArray().isEmpty();
        if (visible.isEmpty()
            && !(empty && manages && hasPermission(roles_->channelPermissions(userId, 0, catId), ViewChannel))) continue;

        cat["channels"]   = visible;
        cat["overwrites"] = manages ? roles_->overwritesJson(catId, true) : QJsonArray();
        out.append(cat);
    }
    return out;
}

QJsonArray ChannelDirectory::withThreads(QJsonArray tree, const std::vector<model::Thread>& threads) {
    if (threads.empty()) return tree;

    QHash<uint64_t, QJsonArray> byChannel;
    for (const model::Thread& t : threads) byChannel[t.channelId].append(t.toJson());

    for (qsizetype c = 0; c < tree.size(); ++c) {
        QJsonObject cat = tree[c].toObject();
        QJsonArray channels = cat["channels"].toArray();
        bool changed = false;

        for (qsizetype i = 0; i < channels.size(); ++i) {
            QJsonObject ch = channels[i].toObject();
            const auto it = byChannel.constFind(ch["id"].toString().toULongLong());
            if (it == byChannel.constEnd()) continue;

            ch["threads"] = *it;
            channels[i] = ch;
            changed = true;
        }

        if (!changed) continue;
        cat["channels"] = channels;
        tree[c] = cat;
    }
    return tree;
}

std::shared_ptr<const std::vector<uint64_t>> ChannelDirectory::membersWho(Reach reach, uint64_t channelId, uint64_t membersAt,
                                                                           const std::function<std::vector<uint64_t>()>& members) {
    if (!roles_) return std::make_shared<const std::vector<uint64_t>>();
    QHash<uint64_t, MembersAnswer>& answers = reach == Reach::Writes ? writerAnswers_ : readerAnswers_;

    // Read first, as channelViewers() does: an answer worked out across a change is not kept.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);
    uint64_t holdersAt = 0;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        holdersAt = holdersAt_;
    }

    {
        std::lock_guard<std::mutex> lock(membersAnswersMutex_);
        const auto it = answers.constFind(channelId);
        if (it != answers.constEnd() && it->rolesAt == rolesAt && it->channelsAt == channelsAt
            && it->membersAt == membersAt && it->holdersAt == holdersAt)
            return it->ids;
    }

    // Who sees it in one step, then who of them may write; a member's roles change
    // starts it over, which is rare next to how often a poll is opened.
    const std::vector<uint64_t> everyone = members();
    const QSet<uint64_t> seeing = whoSees(everyone, channelId);
    auto ids = std::make_shared<std::vector<uint64_t>>();
    ids->reserve(static_cast<size_t>(seeing.size()));
    for (uint64_t id : seeing)
        if (reach == Reach::Reads || canSendIn(id, channelId)) ids->push_back(id);
    std::sort(ids->begin(), ids->end());

    // Kept only if nothing moved meanwhile, and starts over past a bound.
    static constexpr qsizetype kMaxKept = 1024;
    std::lock_guard<std::mutex> lock(membersAnswersMutex_);
    uint64_t holdersNow = 0;
    {
        std::lock_guard<std::mutex> held(visibleMutex_);
        holdersNow = holdersAt_;
    }
    if (roles_->rolesGeneration() == rolesAt && channelsGeneration_.load(std::memory_order_acquire) == channelsAt && holdersNow == holdersAt) {
        if (answers.size() >= kMaxKept) answers.clear();
        answers.insert(channelId, MembersAnswer{ rolesAt, channelsAt, membersAt, holdersAt, ids });
    }
    return ids;
}

QJsonObject ChannelDirectory::viewersJson(const ViewerAnswer& answer) {
    if (!answer.listsViewers && answer.listed.isEmpty()) return QJsonObject{ {"all", true} };

    QJsonArray ids;
    for (uint64_t id : answer.listed) ids.append(QString::number(id));
    return QJsonObject{ {answer.listsViewers ? QStringLiteral("viewers") : QStringLiteral("hidden"), ids} };
}

QJsonObject ChannelDirectory::channelViewers(uint64_t channelId, uint64_t membersAt,
                                              const std::function<std::vector<uint64_t>()>& members) {
    if (!roles_) return {};

    // Read first, as whoSees() does: an answer worked out across a change is not kept.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);

    std::optional<ViewerAnswer> kept;
    {
        std::lock_guard<std::mutex> lock(viewerAnswersMutex_);
        const auto it = viewerAnswers_.constFind(channelId);
        if (it != viewerAnswers_.constEnd() && it->rolesAt == rolesAt && it->channelsAt == channelsAt && it->membersAt == membersAt)
            kept = *it;
    }

    // Who had their held roles changed since it was worked out, if that is still on record.
    uint64_t holdersAt = 0;
    std::vector<uint64_t> changed;
    bool onRecord = false;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        holdersAt = holdersAt_;
        if (kept && kept->holdersAt == holdersAt) return kept->answer;

        onRecord = kept && !holderLog_.empty() && holderLog_.front().first <= kept->holdersAt + 1;
        if (onRecord) {
            QSet<uint64_t> seen;
            for (auto it = holderLog_.crbegin(); it != holderLog_.crend() && it->first > kept->holdersAt; ++it)
                if (!seen.contains(it->second)) {
                    seen.insert(it->second);
                    changed.push_back(it->second);
                }
        }
    }

    // Patched for each of them, which is what a role picked from a menu
    // costs: one check, not one per member. Past a few, worked out again.
    static constexpr std::size_t kMostPatched = 256;
    ViewerAnswer answer;
    if (onRecord && changed.size() <= kMostPatched) {
        answer = *kept;

        uint64_t from = channelId, category = 0;
        {
            std::lock_guard<std::mutex> lock(channelCacheMutex_);
            const auto it = channels_.constFind(channelId);
            if (it != channels_.constEnd()) {
                category = it->category;
                if (it->parent != 0) {
                    from = it->parent;
                    category = channels_.value(from).category;
                }
            }
        }

        for (uint64_t id : changed) {
            const bool sees = seesNow(id, from, category);

            // {all} is a hidden list with nobody on it; a member who stops
            // seeing it starts one. The lists stay right if not the shortest.
            if (answer.listsViewers == sees) answer.listed.insert(id);
            else answer.listed.remove(id);
        }
        answer.answer = viewersJson(answer);
    } else {
        const std::vector<uint64_t> everyone = members();
        const QSet<uint64_t> seeing = whoSees(everyone, channelId);

        // Whichever says it in fewer ids.
        if (seeing.size() * 2 <= static_cast<qsizetype>(everyone.size()) && seeing.size() != static_cast<qsizetype>(everyone.size())) {
            answer.listsViewers = true;
            answer.listed = seeing;
        } else {
            for (uint64_t id : everyone)
                if (!seeing.contains(id)) answer.listed.insert(id);
        }
        answer.answer = viewersJson(answer);
    }

    answer.rolesAt = rolesAt;
    answer.channelsAt = channelsAt;
    answer.membersAt = membersAt;
    answer.holdersAt = holdersAt;

    // Kept only if nothing moved meanwhile; the table is one entry per channel
    // asked about, threads included, and starts over past a bound. A held
    // role changed meanwhile is after holdersAt, and patched next time.
    static constexpr qsizetype kMaxKept = 4096;
    std::lock_guard<std::mutex> lock(viewerAnswersMutex_);
    if (roles_->rolesGeneration() == rolesAt && channelsGeneration_.load(std::memory_order_acquire) == channelsAt) {
        if (viewerAnswers_.size() >= kMaxKept) viewerAnswers_.clear();
        viewerAnswers_.insert(channelId, answer);
    }
    return answer.answer;
}

QSet<uint64_t> ChannelDirectory::whoSees(const std::vector<uint64_t>& userIds, uint64_t channelId) {
    QSet<uint64_t> yes;
    if (!roles_) return yes;

    // A private thread by whoever sees its channel and is let in; asked of
    // the few its channel's viewers are, and never remembered: who is in it
    // changes on its own.
    uint64_t privateParent = 0, privateCategory = 0;
    if (const auto audience = audienceOf(channelId, &privateParent, &privateCategory)) {
        QSet<uint64_t> seeing = whoSees(userIds, privateParent);
        for (auto it = seeing.begin(); it != seeing.end();)
            it = admits(*it, *audience, privateParent, privateCategory) ? std::next(it) : seeing.erase(it);
        return seeing;
    }

    // Read before anything is looked up: a change made after this is never
    // answered for by what is remembered with these.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);

    // A thread is seen by whoever sees its channel.
    uint64_t from = channelId, category = 0;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        const auto it = channels_.constFind(channelId);
        if (it == channels_.constEnd()) return yes;
        category = it->category;
        if (it->parent != 0) {
            from = it->parent;
            category = channels_.value(from).category;
        }
    }

    // What is remembered and current answers; the rest is worked out outside
    // the lock, each with where its held roles stood before it was.
    std::vector<uint64_t> unknown;
    QHash<uint64_t, uint64_t> holderAt;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        for (uint64_t id : userIds) {
            const auto it = visible_.constFind(id);
            const bool current = it != visible_.constEnd() && it->roles == rolesAt && it->channels == channelsAt;
            const auto seen = current ? it->sees.constFind(from) : QHash<uint64_t, bool>::const_iterator();
            if (current && seen != it->sees.constEnd()) {
                if (*seen) yes.insert(id);
                continue;
            }
            unknown.push_back(id);
            holderAt.insert(id, holderChangedAt_.value(id));
        }
    }
    if (unknown.empty()) return yes;

    QHash<uint64_t, bool> worked;
    for (uint64_t id : unknown) {
        if (worked.contains(id)) continue;
        const bool sees = seesNow(id, from, category);
        worked.insert(id, sees);
        if (sees) yes.insert(id);
    }

    std::lock_guard<std::mutex> lock(visibleMutex_);
    for (auto it = worked.constBegin(); it != worked.constEnd(); ++it)
        rememberSeen(it.key(), from, it.value(), rolesAt, channelsAt, holderAt.value(it.key()));
    return yes;
}

void ChannelDirectory::broadcastChannelStructure() {
    {
        std::lock_guard<std::mutex> lock(treesMutex_);
        treesWanted_ = true;
    }
    treesAsked_.notify_one();
}

void ChannelDirectory::runTreePushes() {
    std::unique_lock<std::mutex> lock(treesMutex_);
    for (;;) {
        treesAsked_.wait(lock, [this] { return treesWanted_ || treesStop_; });
        if (treesStop_) return;

        // Whatever else is asked for meanwhile goes out in this round.
        treesAsked_.wait_for(lock, std::chrono::milliseconds(kTreeFoldMs), [this] { return treesStop_; });
        if (treesStop_) return;
        treesWanted_ = false;

        // An ask during the round sets treesWanted_ again: one more round after this one.
        lock.unlock();
        try {
            pushTreesNow();
        } catch (const std::exception& e) {
            qWarning() << "Sending the channel trees failed:" << e.what();
        } catch (...) {
            qWarning() << "Sending the channel trees failed";
        }
        lock.lock();
    }
}

void ChannelDirectory::pushTreesNow() {
    const auto targets = context.signedInSessions(model::everyone());
    if (targets.empty()) return;

    const QJsonArray whole = wholeTree();
    if (!roles_) {
        const QByteArray json = QJsonDocument(QJsonObject{ {"channels", whole} }).toJson(QJsonDocument::Compact);
        for (const auto& t : targets)
            if (t.channel->layer) t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_CHANNEL_STRUCTURE, 0, json);
        return;
    }

    // Each account's tree first, filtered once per set of held roles: the
    // read below is only of channels one of them sees, and each account is
    // given only threads its own tree shows, so channels hidden from it can
    // never fill its cap.
    struct View {
        QJsonArray tree;
        QSet<uint64_t> channels;     ///< Every channel the tree holds.
        std::vector<int> active;     ///< Threads active now in those channels, in the read's order.
    };
    QHash<QString, View> views;
    std::vector<QString> keys;
    keys.reserve(targets.size());

    std::vector<uint64_t> users;
    users.reserve(targets.size());
    for (const auto& t : targets) {
        users.push_back(t.userId);
        keys.push_back(treeKey(t.userId));
        if (views.contains(keys.back())) continue;

        View view;
        view.tree = filteredTree(whole, t.userId);
        for (const QJsonValue& cat : std::as_const(view.tree))
            for (const QJsonValue& ch : cat.toObject()["channels"].toArray())
                view.channels.insert(ch.toObject()["id"].toString().toULongLong());
        views.insert(keys.back(), std::move(view));
    }
    std::sort(users.begin(), users.end());
    users.erase(std::unique(users.begin(), users.end()), users.end());

    // Every account's threads in one read, each account's picked from it below.
    QSet<uint64_t> seenByAnyone;
    for (const View& view : std::as_const(views)) seenByAnyone.unite(view.channels);
    const std::vector<uint64_t> onlyIn(seenByAnyone.cbegin(), seenByAnyone.cend());
    // The audiences of every account of this round together: a private thread none of them is let into is not read.
    services::MessageDatabase::ThreadViewers viewers;
    viewers.users = users;
    QSet<quint64> heldRoles;
    for (uint64_t user : users)
        for (quint64 role : roles_->rolesOf(user)) heldRoles.insert(role);
    viewers.roles.assign(heldRoles.cbegin(), heldRoles.cend());
    for (const View& view : std::as_const(views)) addManagedChannels(view.tree, viewers.managedIn);

    const std::vector<model::Thread> threads = msgDb.threadsShownToAny(users, threadsApart(), onlyIn, viewers);
    const QDateTime now = QDateTime::currentDateTimeUtc();

    // Split once: a thread active now is shown to everyone who sees its
    // channel, any other only to those following it. Each account's list is
    // the two merged in the read's order, as Thread::shownTo() per account
    // and thread had it, without asking every account about every thread.
    std::vector<int> active;
    QHash<uint64_t, std::vector<int>> followed;

    // A private thread is asked of its own audience, not of every account: the holders of each role, among this
    // round's accounts, and who manages private threads in each channel, are worked out once, not once for each thread.
    QHash<quint64, QVector<uint64_t>> holdersOfRole;
    for (uint64_t user : users)
        for (quint64 role : roles_->rolesOf(user)) holdersOfRole[role].append(user);
    QHash<uint64_t, QVector<uint64_t>> managersIn;
    const auto managersOf = [&](uint64_t channel) -> const QVector<uint64_t>& {
        auto it = managersIn.find(channel);
        if (it == managersIn.end()) {
            QVector<uint64_t> managers;
            const uint64_t category = categoryOf(channel);
            for (uint64_t user : users)
                if (managesPrivateThreads(user, channel, category)) managers.append(user);
            it = managersIn.insert(channel, std::move(managers));
        }
        return *it;
    };

    for (int i = 0; i < static_cast<int>(threads.size()); ++i) {
        const model::Thread& thread = threads[static_cast<size_t>(i)];
        const bool lately = thread.lastActivity.isValid() && thread.lastActivity.secsTo(now) <= model::kThreadActiveSeconds;

        // A private one is each account's own, as a followed one is: only
        // those let in get it, and their lists are keyed by it.
        if (thread.isPrivate) {
            QSet<uint64_t> admitted;
            const auto here = [&users](uint64_t user) { return std::binary_search(users.begin(), users.end(), user); };
            if (here(thread.createdBy)) admitted.insert(thread.createdBy);
            for (quint64 member : thread.members)
                if (here(member)) admitted.insert(member);
            for (quint64 role : thread.roles)
                for (uint64_t holder : holdersOfRole.value(role)) admitted.insert(holder);
            for (uint64_t manager : managersOf(thread.channelId)) admitted.insert(manager);

            for (uint64_t user : admitted) {
                if (!lately && !thread.followers.contains(user)) continue;
                std::vector<int>& list = followed[user];
                if (list.empty() || list.back() != i) list.push_back(i);
            }
            continue;
        }

        if (lately) {
            active.push_back(i);
            continue;
        }

        // Only those this round is for; a thread's followers can be many more.
        for (quint64 follower : thread.followers) {
            if (!std::binary_search(users.begin(), users.end(), static_cast<uint64_t>(follower))) continue;
            std::vector<int>& list = followed[follower];
            if (list.empty() || list.back() != i) list.push_back(i);
        }
    }

    for (View& view : views)
        for (int i : active)
            if (view.channels.contains(threads[static_cast<size_t>(i)].channelId)) view.active.push_back(i);

    // An account's first kMaxShownThreads of the merge, counting only what its
    // tree shows. Two accounts with one tree that follow the same of those
    // see the same list, so that is all its key needs.
    const std::vector<int> nothingFollowed;
    const auto pick = [&](const View& view, const std::vector<int>& own, QString* key, std::vector<model::Thread>* mine) {
        size_t a = 0, f = 0;
        for (int count = 0; count < model::kMaxShownThreads; ++count) {
            while (f < own.size() && !view.channels.contains(threads[static_cast<size_t>(own[f])].channelId)) ++f;

            const bool fromOwn = f < own.size() && (a >= view.active.size() || own[f] < view.active[a]);
            if (!fromOwn && a >= view.active.size()) break;

            const int index = fromOwn ? own[f++] : view.active[a++];
            if (fromOwn && key) *key += QString::number(index) + u',';
            if (mine) mine->push_back(threads[static_cast<size_t>(index)]);
        }
    };

    // Serialised once per tree and list: members who see the same channels
    // and threads get the same bytes.
    QHash<QString, QByteArray> serialised;

    for (size_t i = 0; i < targets.size(); ++i) {
        const auto& t = targets[i];
        const QString& key = keys[i];
        const View& view = *views.constFind(key);

        const auto own = followed.constFind(t.userId);
        const std::vector<int>& theirs = own != followed.constEnd() ? *own : nothingFollowed;

        QString shown = key + u'|';
        if (!theirs.empty()) pick(view, theirs, &shown, nullptr);

        auto json = serialised.constFind(shown);
        if (json == serialised.constEnd()) {
            std::vector<model::Thread> mine;
            pick(view, theirs, nullptr, &mine);
            json = serialised.insert(shown, QJsonDocument(QJsonObject{ {"channels", withThreads(view.tree, mine)} })
                                                .toJson(QJsonDocument::Compact));
        }

        if (!t.channel->layer || !t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_CHANNEL_STRUCTURE, 0, *json))
            std::cerr << "Failed sending the channel tree to socket " << t.channel->socket() << std::endl;
    }
}

uint64_t ChannelDirectory::parentOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).parent;
}

QJsonObject ChannelDirectory::privateThreadViewers(uint64_t threadId, const std::vector<uint64_t>& memberIds) {
    QJsonArray ids;
    for (uint64_t user : whoSees(memberIds, threadId)) ids.append(QString::number(user));
    return QJsonObject{ {"viewers", ids} };
}

bool ChannelDirectory::channelExists(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.contains(channelId);
}

bool ChannelDirectory::channelDocumentExists(uint64_t channelId) {
    return channelExists(channelId) || msgDb.holdsChannelDocument(channelId);
}

void ChannelDirectory::loadRules() {
    RulesState state;
    if (const auto r = msgDb.rules()) {
        state.channel = r->channelId;
        state.version = r->version;
        state.required = r->requiredVersion;
    }

    // Rules whose channel went while the server was down are gone too; one
    // only failing its seal is not gone, and its rules stay for the operator.
    if (state.channel != 0 && msgDb.rulesChannel() != state.channel && !msgDb.holdsChannelDocument(state.channel)) {
        msgDb.removeRules();
        state = RulesState{};
    }

    // A rules channel made before any rules were saved.
    if (state.channel == 0) state.channel = msgDb.rulesChannel();
    const QHash<uint64_t, int> agreed = state.version > 0 ? msgDb.ruleAgreements() : QHash<uint64_t, int>{};

    std::lock_guard<std::mutex> lock(rulesMutex_);
    rules_ = state;
    agreed_ = agreed;
}

ChannelDirectory::RulesState ChannelDirectory::rulesState() {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    // A rules channel made since, with nothing saved yet, is where they will be.
    if (rules_.channel == 0 || !channelExists(rules_.channel)) {
        const uint64_t channel = msgDb.rulesChannel();
        if (channel != rules_.channel) rules_ = RulesState{ channel, 0, 0 };
    }
    return rules_;
}

bool ChannelDirectory::mustAgreeToRules(uint64_t userId) {
    RulesState state;
    int agreed = 0;
    {
        std::lock_guard<std::mutex> lock(rulesMutex_);
        state = rules_;
        agreed = agreed_.value(userId, 0);
    }

    if (state.required <= 0 || state.channel == 0 || agreed >= state.required || !roles_) return false;

    // Those who run the server are not held back by what they wrote.
    if (roles_->isOwner(userId) || model::hasPermission(roles_->serverPermissions(userId), model::ManageChannels)) return false;
    // Nobody is held to rules they cannot read.
    return model::hasPermission(roles_->channelPermissions(userId, state.channel, categoryOf(state.channel)), model::ViewChannel);
}

quint64 ChannelDirectory::gatedByRules(uint64_t userId, quint64 permissions) {
    // Talking and showing count as writing; listening does not, nor does moderating a call.
    constexpr quint64 writes = model::SendMessages | model::AttachFiles | model::MentionEveryone | model::kContentPermissions
                             | (model::kCallPermissions & ~(model::Connect | model::MoveMembers | model::MuteMembers
                                                            | model::DeafenMembers));
    if (!(permissions & writes) || !mustAgreeToRules(userId)) return permissions;
    return permissions & ~(writes | model::Administrator);
}

services::MessageDatabase::RulesRecord ChannelDirectory::saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree) {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    const auto saved = msgDb.saveRules(channelId, content, by, reagree);
    if (rules_.channel != channelId) agreed_.clear();
    rules_ = RulesState{ channelId, saved.version, saved.requiredVersion };

    // Whoever saves them has read them.
    if (reagree) {
        msgDb.agreeToRules(by, saved.version);
        agreed_.insert(by, saved.version);
    }
    return saved;
}

void ChannelDirectory::agreeToRules(uint64_t userId, int version) {
    msgDb.agreeToRules(userId, version);
    std::lock_guard<std::mutex> lock(rulesMutex_);
    agreed_.insert(userId, std::max(version, agreed_.value(userId, 0)));
}

int ChannelDirectory::agreedVersion(uint64_t userId) {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    return agreed_.value(userId, 0);
}

int ChannelDirectory::agreedCount() {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    int n = 0;
    for (int v : std::as_const(agreed_)) n += v >= rules_.required && rules_.required > 0 ? 1 : 0;
    return n;
}

void ChannelDirectory::forgetRuleAgreement(uint64_t userId) {
    msgDb.removeRuleAgreement(userId);
    std::lock_guard<std::mutex> lock(rulesMutex_);
    agreed_.remove(userId);
}

bool ChannelDirectory::dropRulesIn(const std::vector<uint64_t>& removed) {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    if (rules_.channel == 0 || std::find(removed.begin(), removed.end(), rules_.channel) == removed.end()) return false;
    rules_ = RulesState{};
    agreed_.clear();
    return true;
}

std::vector<uint64_t> ChannelDirectory::channelsOfType(model::ChannelType type) {
    std::vector<uint64_t> out;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->type == type && it->parent == 0) out.push_back(it.key());
    return out;
}

void ChannelDirectory::addThread(uint64_t id, uint64_t channelId, std::shared_ptr<const services::MessageDatabase::ThreadAudience> audience) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    const services::MessageDatabase::ChannelPlace parent = channels_.value(channelId);
    channels_.insert(id, { parent.category, parent.type, channelId, std::move(audience) });
}

void ChannelDirectory::dropThread(uint64_t id) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels_.remove(id);
}

std::optional<std::shared_ptr<const services::MessageDatabase::ThreadAudience>> ChannelDirectory::setAudience(
    uint64_t id, std::shared_ptr<const services::MessageDatabase::ThreadAudience> now) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    const auto it = channels_.find(id);
    if (it == channels_.end()) return std::nullopt;
    return std::exchange(it->audience, std::move(now));
}
