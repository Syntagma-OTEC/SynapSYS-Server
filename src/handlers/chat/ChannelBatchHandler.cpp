#include "src/handlers/chat/ChannelBatchHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/base/Timers.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <algorithm>
#include <optional>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QVector>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {

    /** @brief Whether a channel batch operation sets a slow mode or a lock; such a batch holds nothing else. */
    bool isModerationOp(const QJsonValue& op) {
        const QString type = op.toObject()["type"].toString();
        return type == QLatin1String("set_slowmode") || type == QLatin1String("set_lock");
    }

    /** @brief Whether a channel batch operation changes the tree rather than its permissions. */
    bool isStructureOp(const QString& type) {
        return type != QLatin1String("set_permissions") && type != QLatin1String("clear_permissions")
            && type != QLatin1String("sync_permissions") && type != QLatin1String("detach_permissions");
    }

    /** @brief A real id as the protocol sends ids: decimal text, not zero. @return false for anything else. */
    bool positiveId(const QJsonValue& value, uint64_t& id) {
        if (!value.isString()) return false;
        const QString text = value.toString();
        if (text.isEmpty() || text.size() > 20) return false;
        for (const QChar c : text)
            if (c < u'0' || c > u'9') return false;
        bool ok = false;
        id = text.toULongLong(&ok);
        return ok && id != 0;
    }

    /** @brief Whether a string is a client id as the client makes them for items not created yet. */
    bool isClientId(const QJsonValue& value) {
        static const QRegularExpression shape(QStringLiteral("\\Atemp-[A-Za-z0-9_-]{1,59}\\z"));
        return value.isString() && shape.match(value.toString()).hasMatch();
    }

    /** @brief The client ids made so far in one batch, by kind. */
    struct MadeInBatch {
        QSet<QString> categories;
        QSet<QString> channels;
    };

    /** @brief Rebuilds one operation into the only shape the batch applies (the batch never sees what was sent). @return Empty, or the refusal. */
    QString canonicalOp(const QJsonObject& op, MadeInBatch& made, QJsonObject& out) {
        const QString invalid = text(ErrorCode::InvalidFormat);
        const QString type = op["type"].toString();
        out = QJsonObject{ {"type", type} };

        // An existing item by id, or one made earlier in this batch by its
        // client id: one of them, never both, and never a client id unknown here.
        auto target = [&](const QSet<QString>& sameKind, bool allowNew) -> bool {
            const bool hasId = op.contains("id");
            const bool hasClient = op.contains("client_id");
            if (hasId == hasClient) return false;
            if (hasId) {
                uint64_t id = 0;
                if (!positiveId(op["id"], id)) return false;
                out["id"] = QString::number(id);
                return true;
            }
            if (!allowNew || !isClientId(op["client_id"]) || !sameKind.contains(op["client_id"].toString())) return false;
            out["client_id"] = op["client_id"].toString();
            return true;
        };

        auto name = [&]() -> bool {
            if (!op["name"].isString()) return false;
            out["name"] = op["name"].toString();
            return true;
        };

        auto fresh = [&](QSet<QString>& into) -> bool {
            const QString id = op["client_id"].toString();
            if (!isClientId(op["client_id"]) || made.categories.contains(id) || made.channels.contains(id)) return false;
            out["client_id"] = id;
            into.insert(id);
            return true;
        };

        if (type == QLatin1String("create_category")) {
            if (!name() || !fresh(made.categories)) return invalid;
        } else if (type == QLatin1String("create_channel")) {
            // A kind both sides can show and keep; text when none is named.
            if (op.contains("channel_type")) {
                const auto kind = model::channelTypeFromKey(op["channel_type"].toString());
                if (!op["channel_type"].isString() || !kind || !model::canCreateChannelType(*kind)) return invalid;
                out["channel_type"] = model::channelTypeKey(*kind);
            }

            const QJsonValue cat = op["category_id"];
            uint64_t catId = 0;
            if (isClientId(cat) && made.categories.contains(cat.toString())) out["category_id"] = cat.toString();
            else if (positiveId(cat, catId)) out["category_id"] = QString::number(catId);
            else return invalid;
            if (!name() || !fresh(made.channels)) return invalid;
        } else if (type == QLatin1String("update_category") || type == QLatin1String("update_channel")) {
            const bool category = type == QLatin1String("update_category");
            if (!target(category ? made.categories : made.channels, true) || !name()) return invalid;
        } else if (type == QLatin1String("delete_category") || type == QLatin1String("delete_channel")) {
            const bool category = type == QLatin1String("delete_category");
            if (!target(category ? made.categories : made.channels, true)) return invalid;
        } else if (type == QLatin1String("set_permissions") || type == QLatin1String("clear_permissions")) {
            const QString kind = op["kind"].toString();
            if (kind != QLatin1String("channel") && kind != QLatin1String("category")) return invalid;
            out["kind"] = kind;

            // About a role or about a member: one of them, never both.
            if (op.contains("roleId") == op.contains("userId")) return invalid;
            const char* subject = op.contains("userId") ? "userId" : "roleId";
            uint64_t subjectId = 0;
            if (!positiveId(op[subject], subjectId)) return invalid;
            out[subject] = QString::number(subjectId);

            if (!target(kind == QLatin1String("category") ? made.categories : made.channels, true)) return invalid;
            if (type == QLatin1String("set_permissions")) {
                uint64_t allow = 0, deny = 0;
                // Zero is a value here, so these take "0" as well.
                const auto bitsOf = [](const QJsonValue& v, uint64_t& bits) {
                    if (v.isString() && v.toString() == QLatin1String("0")) { bits = 0; return true; }
                    return positiveId(v, bits);
                };
                if (!bitsOf(op["allow"], allow) || !bitsOf(op["deny"], deny)) return invalid;
                out["allow"] = QString::number(allow & kChannelPermissions);
                out["deny"] = QString::number(deny & kChannelPermissions);
                if (op.contains("required") && (!op["required"].isBool() || op.contains("userId") || subjectId == kEveryoneRoleId)) return invalid;
                if (op["required"].toBool()) out["required"] = true;
            }
        } else if (type == QLatin1String("sync_permissions") || type == QLatin1String("detach_permissions")) {
            // Only a channel follows a category or stops following it.
            if (!target(made.channels, true)) return invalid;
        } else if (type == QLatin1String("set_layout")) {
            // Its own shape, checked in full by checkLayout() and the batch.
            out["layout"] = op["layout"];
            if (op.contains("sync")) out["sync"] = op["sync"];
        } else {
            return invalid;
        }
        return {};
    }

    /** @brief Whether the actor sees what a structure operation is about; deleting a category needs every channel in it, or Administrator. @return Empty, or the refusal. */
    QString checkSight(ServerContext& ctx, const QJsonObject& op, uint64_t actorId, quint64 actorPerms) {
        const QString forbidden = text(ErrorCode::Forbidden);
        const QString type = op["type"].toString();
        const uint64_t id = op["id"].toString().toULongLong();
        if (type == QLatin1String("create_channel")) {
            const uint64_t cat = op["category_id"].toString().toULongLong();
            if (!op["category_id"].toString().startsWith(QLatin1String("temp-"))
                && !ctx.messageController.showsCategory(actorId, cat)) return forbidden;
            return {};
        }

        if (id == 0) return {}; // made in this batch, or not about an item

        if (type == QLatin1String("update_channel") || type == QLatin1String("delete_channel")) {
            if (!ctx.messageController.canView(actorId, id)) return forbidden;
        } else if (type == QLatin1String("update_category") || type == QLatin1String("delete_category")) {
            if (!ctx.messageController.showsCategory(actorId, id)) return forbidden;
            if (type == QLatin1String("delete_category") && !(actorPerms & Administrator))
                for (uint64_t channel : ctx.messageController.channelsIn(id))
                    if (!ctx.messageController.canView(actorId, channel)) return forbidden;
        }
        return {};
    }

    /** @brief The permission sets as the batch leaves them, operation by operation, so each is checked against what came before it. */
    class PermissionDraft {
    public:
        PermissionDraft(ServerContext& ctx, uint64_t actorId)
            : ctx_(ctx), actorId_(actorId), roles_(ctx.roles.roles()), actorHeld_(ctx.roles.rolesOf(actorId)),
              actorOwner_(ctx.roles.isOwner(actorId)) {}

        /** @return The set a category holds. */
        QVector<Overwrite> categorySet(const QString& key) {
            const auto it = categories_.constFind(key);
            if (it != categories_.constEnd()) return *it;
            return isNew(key) ? QVector<Overwrite>() : ctx_.roles.overwrites(key.toULongLong(), true);
        }

        /** @return The category a channel is in; empty for one that is not there. */
        QString categoryOf(const QString& channelKey) { return channel(channelKey).category; }

        /** @return Whether a channel follows its category. */
        bool synced(const QString& channelKey) { return channel(channelKey).synced; }

        /** @return The set that applies in a channel. */
        QVector<Overwrite> effective(const QString& channelKey) {
            const Channel& c = channel(channelKey);
            return c.synced ? categorySet(c.category) : c.own;
        }

        /** @return The channel-scoped bits that mean something in a channel of this kind. */
        quint64 meaningful(const QString& channelKey) { return permissionsIn(channel(channelKey).type, kChannelPermissions); }

        /** @return What the actor holds in a category, or in a channel, with @p set applying there. */
        quint64 actorWith(const QVector<Overwrite>& set, const QString& channelKey = QString()) {
            const quint64 perms = model::channelPermissions(roles_, actorHeld_, actorOwner_, actorId_, set);
            if (channelKey.isEmpty()) return perms;
            return ctx_.messageController.gatedByRules(actorId_, permissionsIn(channel(channelKey).type, perms));
        }

        void createCategory(const QString& key) { categories_.insert(key, {}); }

        void createChannel(const QString& key, const QString& categoryKey, ChannelType type) {
            channels_.insert(key, Channel{ categoryKey, true, {}, type });
        }

        /** @brief Puts an entry in, or takes one out with nothing allowed or denied, as the batch will. */
        void setEntry(const QString& key, bool category, const Overwrite& entry) {
            if (category) {
                categories_.insert(key, withEntry(categorySet(key), entry));
                return;
            }

            Channel& c = channel(key);
            const bool clearing = entry.empty();
            if (c.synced) {
                // A clear of nothing leaves a synced channel synced.
                const QVector<Overwrite> from = categorySet(c.category);
                if (clearing && !std::any_of(from.cbegin(), from.cend(), [&](const Overwrite& w) { return w.sameSubject(entry); })) return;
                c.own = from;
                c.synced = false;
            }
            c.own = withEntry(c.own, entry);
        }

        void sync(const QString& key) {
            Channel& c = channel(key);
            c.synced = true;
            c.own.clear();
        }

        void detach(const QString& key) {
            Channel& c = channel(key);
            if (!c.synced) return;
            c.own = categorySet(c.category);
            c.synced = false;
        }

        void move(const QString& key, const QString& toCategory, bool follow) {
            if (follow) sync(key);
            else detach(key);
            channel(key).category = toCategory;
        }

    private:
        struct Channel {
            QString category;            ///< Its key; empty for a channel that is not there.
            bool synced = true;
            QVector<Overwrite> own;
            ChannelType type = ChannelType::Text;
        };

        static bool isNew(const QString& key) { return key.startsWith(QLatin1String("temp-")); }

        Channel& channel(const QString& key) {
            auto it = channels_.find(key);
            if (it != channels_.end()) return *it;

            Channel c;
            if (!isNew(key)) {
                const uint64_t id = key.toULongLong();
                const uint64_t category = ctx_.messageController.categoryOf(id);
                if (category != 0) c.category = QString::number(category);
                c.synced = ctx_.roles.synced(id);
                c.own = ctx_.roles.overwrites(id, false);
                c.type = ctx_.messageController.channelType(id);
            }
            return *channels_.insert(key, c);
        }

        ServerContext& ctx_;
        const uint64_t actorId_;
        const QVector<RoleDef> roles_;
        const QVector<quint64> actorHeld_;
        const bool actorOwner_;
        QHash<QString, QVector<Overwrite>> categories_;
        QHash<QString, Channel> channels_;
    };

    /** @brief Whether the actor may put @p will where @p was applied: every changed entry within reach, every flipped bit held in @p bound. @return Empty, FORBIDDEN or CANNOT_GRANT. */
    QString checkReplace(ServerContext& ctx, uint64_t actorId, const QVector<Overwrite>& was, const QVector<Overwrite>& will,
                         quint64 bound, quint64 meaningful) {
        const int actorTop = ctx.roles.topPosition(actorId);
        const bool actorOwner = ctx.roles.isOwner(actorId);

        QVector<Overwrite> subjects = was;
        for (const Overwrite& w : will)
            if (std::none_of(subjects.cbegin(), subjects.cend(), [&](const Overwrite& s) { return s.sameSubject(w); })) subjects.append(w);

        quint64 changed = 0;
        for (const Overwrite& subject : subjects) {
            const Overwrite a = entryFor(was, subject);
            const Overwrite b = entryFor(will, subject);
            const quint64 flipped = ((a.allow ^ b.allow) | (a.deny ^ b.deny)) & meaningful;
            if (flipped == 0) continue;

            if (subject.member) {
                if (!ctx.roles.canTarget(actorId, subject.id)) return text(ErrorCode::Forbidden);
            } else {
                // An entry for a role that is gone applies to nobody.
                const auto role = ctx.roles.role(subject.id);
                if (role && !role->isEveryone() && !canManageRole(actorTop, actorOwner, *role)) return text(ErrorCode::Forbidden);
            }
            changed |= flipped;
        }
        return canGrant(bound, changed) ? QString() : text(ErrorCode::CannotGrant);
    }

    /** @brief Whether the actor may arrange the tree as a set_layout says; a channel that follows its new category is held to a permission change. @return Empty, or the refusal. */
    QString checkLayout(ServerContext& ctx, const QJsonObject& op, uint64_t actorId, quint64 actorPerms, PermissionDraft& draft) {
        // A tree far larger than any server has, and each entry is a write.
        static constexpr int kMaxLayoutCategories = 500;
        static constexpr int kMaxLayoutChannels = 2000;
        const QString invalid = text(ErrorCode::InvalidFormat);
        const QString forbidden = text(ErrorCode::Forbidden);

        if (!op["layout"].isArray()) return invalid;
        const QJsonArray layout = op["layout"].toArray();
        if (layout.size() > kMaxLayoutCategories) return invalid;

        // The moved channels that are to follow where they go, each a channel the layout moves.
        if (op.contains("sync") && !op["sync"].isArray()) return invalid;
        QSet<QString> following;
        for (const QJsonValue& v : op["sync"].toArray()) {
            uint64_t id = 0;
            if (!(v.isString() && v.toString().startsWith(QLatin1String("temp-"))) && !positiveId(v, id)) return invalid;
            following.insert(id != 0 ? QString::number(id) : v.toString());
        }
        if (following.size() > kMaxLayoutChannels) return invalid;

        struct Move { QString channel, to; };
        QVector<Move> moves;
        QSet<QString> listedChannels;

        int listed = 0;
        for (const QJsonValue& entryVal : layout) {
            if (!entryVal.isObject()) return invalid;
            const QJsonObject entry = entryVal.toObject();
            const QString targetStr = entry["category"].toString();
            if (targetStr.isEmpty() || !entry["channels"].isArray()) return invalid;
            const bool targetNew = targetStr.startsWith(QLatin1String("temp-"));
            uint64_t target = 0;
            if (!targetNew) {
                bool ok = false;
                target = targetStr.toULongLong(&ok);
                if (!ok || target == 0) return invalid;
            }
            const QString targetKey = targetNew ? targetStr : QString::number(target);

            // Nor a category missing from their own tree, even just to order it.
            if (!targetNew && !ctx.messageController.showsCategory(actorId, target)) return forbidden;

            const QJsonArray channels = entry["channels"].toArray();
            listed += channels.size();
            if (listed > kMaxLayoutChannels) return invalid;
            for (const QJsonValue& chVal : channels) {
                if (!chVal.isString()) return invalid;

                const bool channelNew = chVal.toString().startsWith(QLatin1String("temp-"));
                uint64_t channel = 0;
                if (!channelNew) {
                    bool ok = false;
                    channel = chVal.toString().toULongLong(&ok);
                    if (!ok || channel == 0) return invalid;
                }
                const QString channelKey = channelNew ? chVal.toString() : QString::number(channel);
                if (listedChannels.contains(channelKey)) return invalid;
                listedChannels.insert(channelKey);

                const QString from = draft.categoryOf(channelKey);
                if (from.isEmpty()) return invalid;

                // Nobody arranges what they cannot see. One made in this same
                // batch is the actor's own, made with ManageChannels.
                const QVector<Overwrite> was = draft.effective(channelKey);
                const quint64 before = draft.actorWith(was, channelKey);
                if (!channelNew && !hasPermission(before, ViewChannel)) return forbidden;

                if (from == targetKey) {
                    if (following.contains(channelKey)) return invalid;
                    continue;
                }
                moves.append({ channelKey, targetKey });
                if (!following.contains(channelKey)) continue;

                // Following where it goes: a change of what applies there.
                if (!hasPermission(actorPerms, ManagePermissions)) return forbidden;
                if (!targetNew && !hasPermission(draft.actorWith(draft.categorySet(targetKey)), ViewChannel)) return forbidden;

                const QVector<Overwrite> will = draft.categorySet(targetKey);
                const quint64 after = draft.actorWith(will, channelKey);
                const QString refusal = checkReplace(ctx, actorId, was, will, before & after, draft.meaningful(channelKey));
                if (!refusal.isEmpty()) return refusal;
            }
        }

        // Every channel to follow is one this layout moves.
        for (const QString& channel : following)
            if (std::none_of(moves.cbegin(), moves.cend(), [&](const Move& m) { return m.channel == channel; })) return invalid;

        for (const Move& m : moves) draft.move(m.channel, m.to, following.contains(m.channel));
        return {};
    }
}

void ChannelBatchHandler::handleChannelUpdates(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.wellFormed || !r.body.contains("ops") || !r.body["ops"].isArray()) return r.fail(ErrorCode::InvalidFormat);

    // The client only shows channel management to those who may use it.
    // Enforced here, per operation, because the client is not where the
    // structure is protected: the tree needs ManageChannels, an overwrite
    // needs ManagePermissions and a role below the actor or a member they
    // outrank, and may only allow what the actor could do there anyway.
    const uint64_t actorId = r.userId;
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    // A batch ends in a tree for everyone, and each operation is a write.
    static constexpr int kMaxOps = 200;
    const QJsonArray opsArray = r.body["ops"].toArray();
    if (opsArray.size() > kMaxOps) return r.fail(ErrorCode::TooManyOps);

    // An empty batch changes nothing and would still reload the channels and
    // send everyone a tree; and nobody who may change neither spends a write.
    if (opsArray.isEmpty()) return r.fail(ErrorCode::InvalidFormat);
    if (!hasPermission(actorPerms, ManageChannels) && !hasPermission(actorPerms, ManagePermissions)) return r.fail(ErrorCode::Forbidden);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Slow mode and locks change no structure and no overwrite: a batch of
    // them alone, checked and applied on their own.
    const qsizetype moderationOps = std::count_if(opsArray.cbegin(), opsArray.cend(), isModerationOp);
    if (moderationOps != 0) {
        if (moderationOps != opsArray.size()) return r.fail(ErrorCode::InvalidFormat);
        return applyModerationOps(opsArray, r);
    }

    PermissionDraft draft(ctx, actorId);
    bool laidOut = false;
    MadeInBatch made;
    QJsonArray canonical;
    for (const QJsonValue& v : opsArray) {
        QJsonObject op;
        if (!v.isObject()) return r.fail(ErrorCode::InvalidFormat);

        const QString malformed = canonicalOp(v.toObject(), made, op);
        if (!malformed.isEmpty()) return r.fail(malformed);

        canonical.append(op);
        const QString type = op["type"].toString();

        if (isStructureOp(type)) {
            if (!hasPermission(actorPerms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

            // Nobody renames, deletes, picks as the default or adds to what
            // they cannot see. One answer for hidden and missing alike.
            const QString seen = checkSight(ctx, op, actorId, actorPerms);
            if (!seen.isEmpty()) return r.fail(seen);

            if (type == QLatin1String("set_layout")) {
                // One per batch: a second would be checked against where the
                // first had not yet put anything.
                const QString refusal = laidOut ? text(ErrorCode::InvalidFormat) : checkLayout(ctx, op, actorId, actorPerms, draft);
                laidOut = true;
                if (!refusal.isEmpty()) return r.fail(refusal);
            } else if (type == QLatin1String("create_category")) {
                draft.createCategory(op["client_id"].toString());
            } else if (type == QLatin1String("create_channel")) {
                // Made synced with the category it is made in.
                draft.createChannel(op["client_id"].toString(), op["category_id"].toString(),
                                    model::storedChannelType(op["channel_type"].toString()));
            }
            continue;
        }

        if (!hasPermission(actorPerms, ManagePermissions)) return r.fail(ErrorCode::Forbidden);

        // Only somewhere that is there and that the actor sees: a category by
        // the same rule as the tree's, a channel and never a thread, whose
        // overwrites nothing reads. One made earlier in the batch is theirs.
        const bool category = op["kind"].toString() == QLatin1String("category");
        const bool existing = op.contains("id");
        const QString key = existing ? op["id"].toString() : op["client_id"].toString();
        if (existing) {
            const uint64_t id = key.toULongLong();
            const bool there = category
                ? !ctx.messageController.itemName(id, true).isEmpty() && ctx.messageController.showsCategory(actorId, id)
                : ctx.messageController.channelExists(id) && ctx.messageController.parentOf(id) == 0;
            if (!there) return r.fail(ErrorCode::Forbidden);

            // A channel a reflex made has the permissions the reflex gave it, until it is taken over.
            if (!category && ctx.messageController.reflexOf(id) != 0) return r.fail(ErrorCode::ReflexChannel);
        }

        // What applies there now, and what the actor holds with it; somewhere
        // they cannot see is off limits altogether.
        const QVector<Overwrite> was = category ? draft.categorySet(key) : draft.effective(key);
        const quint64 held = category ? draft.actorWith(was) : draft.actorWith(was, key);
        if (existing && !hasPermission(held, ViewChannel)) return r.fail(ErrorCode::Forbidden);
        const quint64 meaningful = category ? kChannelPermissions : draft.meaningful(key);

        if (type == QLatin1String("sync_permissions") || type == QLatin1String("detach_permissions")) {
            if (type == QLatin1String("detach_permissions")) {
                // A copy of what applies: nobody's permissions change.
                draft.detach(key);
                continue;
            }

            // Following the category again changes what applies to everyone
            // the two sets differ on: bounded as a move that follows is.
            const QVector<Overwrite> will = draft.categorySet(draft.categoryOf(key));
            const QString refusal = checkReplace(ctx, actorId, was, will, held & draft.actorWith(will, key), meaningful);
            if (!refusal.isEmpty()) return r.fail(refusal);
            draft.sync(key);
            continue;
        }

        // About whom: a role below the actor's own, or @everyone; or a member
        // they outrank, whose account is there.
        Overwrite entry;
        entry.member = op.contains("userId");
        entry.id = op[entry.member ? "userId" : "roleId"].toString().toULongLong();
        if (entry.member) {
            if (ctx.userDatabase.getUserAnyStatus(entry.id).userId() == 0) return r.fail(ErrorCode::UserNotFound);
            if (!ctx.roles.canTarget(actorId, entry.id)) return r.fail(ErrorCode::Forbidden);
        } else {
            const auto role = ctx.roles.role(entry.id);
            if (!role || role->divider || (!role->isEveryone() && !canManageRole(actorTop, actorOwner, *role)))
                return r.fail(ErrorCode::Forbidden);
        }

        if (type == QLatin1String("set_permissions")) {
            entry.allow = op["allow"].toString().toULongLong() & kChannelPermissions;
            entry.deny  = op["deny"].toString().toULongLong() & kChannelPermissions & ~entry.allow;
            entry.required = op["required"].toBool();
        }

        // What the actor may hand out is bounded by what they hold where the
        // overwrite lands. Every bit the change flips, allowed or denied, set
        // or cleared, is one the actor must hold: taking a permission away
        // from a role above one's own is as much a change as granting.
        const QVector<Overwrite> will = withEntry(was, entry);
        const QString refusal = checkReplace(ctx, actorId, was, will, held, meaningful);
        if (!refusal.isEmpty()) return r.fail(refusal);

        // A target says something about a bounded number of members.
        if (entry.member && (entry.allow != 0 || entry.deny != 0)
            && std::count_if(will.cbegin(), will.cend(), [](const Overwrite& w) { return w.member; }) > kMaxMemberOverwrites)
            return r.fail(ErrorCode::TooManyOverwrites);
        if (entry.required && std::count_if(will.cbegin(), will.cend(), [](const Overwrite& w) { return w.required; }) > kMaxRequiredRoles)
            return r.fail(ErrorCode::TooManyOverwrites);

        draft.setEntry(key, category, entry);
    }

    QHash<QString, uint64_t> tempToReal;
    QString errorReason;
    std::vector<model::AuditEntry> applied;

    // What was checked, not what was sent.
    bool success = ctx.messageController.applyChannelBatch(canonical, tempToReal, errorReason, &applied);
    // Whatever took effect, the part before a failure included.
    for (model::AuditEntry& e : applied) {
        e.actorId = actorId;
        recordAudit(ctx, std::move(e));
    }

    if (success) {
        QJsonObject mappings;
        for (auto it = tempToReal.constBegin(); it != tempToReal.constEnd(); ++it) mappings[it.key()] = QString::number(it.value());
        r.ok({{"success", true}, {"mappings", mappings}});
    } else {
        r.fail(errorReason, {{"success", false}});
    }

    // After the answer, so the admin's client has its mappings before the tree they describe arrives; a batch is
    // not a transaction, so after a failure every tree shows what came before it too.
    ctx.messageController.broadcastChannelStructure();
}

void ChannelBatchHandler::applyModerationOps(const QJsonArray& ops, ClientRequest& r) {
    const uint64_t actorId = r.userId;

    // Every operation is checked before any is applied: a batch that would
    // fail halfway changes nothing.
    struct Change {
        uint64_t channel = 0;
        bool slow = false;
        int seconds = 0;
        bool locked = false;
        int minutes = 0;
        QVector<quint64> exempt;
    };
    QVector<Change> changes;
    changes.reserve(ops.size());

    for (const QJsonValue& v : ops) {
        const QJsonObject op = v.toObject();
        Change c;

        // A channel the actor sees and may manage; never a thread, which has no settings of its own.
        if (!positiveId(op["id"], c.channel)) return r.fail(ErrorCode::InvalidFormat);
        if (!ctx.messageController.channelExists(c.channel) || ctx.messageController.parentOf(c.channel) != 0
            || !ctx.messageController.canView(actorId, c.channel))
            return r.fail(ErrorCode::Forbidden);
        if (!hasPermission(channelPermissions(ctx, actorId, QString::number(c.channel)), ManageChannels))
            return r.fail(ErrorCode::Forbidden);

        c.slow = op["type"].toString() == QLatin1String("set_slowmode");
        if (c.slow) {
            const auto seconds = synapsys::json::intIn(op["seconds"], 0, 6 * 3600);
            if (!seconds || !isSlowModeChoice(*seconds)) return r.fail(ErrorCode::InvalidSlowMode);
            c.seconds = *seconds;
        } else {
            if (!op["locked"].isBool()) return r.fail(ErrorCode::InvalidFormat);
            c.locked = op["locked"].toBool();
            if (c.locked) {
                const auto minutes = synapsys::json::intIn(op["minutes"], 0, kLockMaxMinutes);
                if (!minutes) return r.fail(ErrorCode::InvalidDuration);
                c.minutes = *minutes;

                const QJsonValue exempt = op["exempt"];
                if (!exempt.isUndefined() && !exempt.isArray()) return r.fail(ErrorCode::InvalidFormat);
                const QJsonArray roles = exempt.toArray();
                if (roles.size() > kLockMaxExempt) return r.fail(ErrorCode::TooManyRoles);
                for (const QJsonValue& given : roles) {
                    uint64_t role = 0;
                    if (!positiveId(given, role)) return r.fail(ErrorCode::InvalidFormat);
                    const auto def = ctx.roles.role(role);
                    if (!def || def->divider || def->isEveryone()) return r.fail(ErrorCode::RoleNotFound);
                    if (!c.exempt.contains(role)) c.exempt.append(role);
                }
            }
        }
        changes.append(c);
    }

    for (const Change& c : std::as_const(changes)) {
        const QString name = ctx.messageController.itemName(c.channel, false);

        if (c.slow) {
            const int before = ctx.roles.moderation(c.channel).slowSeconds;
            const QString result = ctx.roles.setSlowMode(c.channel, c.seconds);
            if (!result.isEmpty()) return r.fail(result);
            if (before != c.seconds)
                recordAudit(ctx, actorId, AuditAction::ChannelSlowMode, AuditTarget::Channel, c.channel,
                            { {"name", name}, {"from", before}, {"to", c.seconds} });
            continue;
        }

        const QString key = QStringLiteral("lock:") + QString::number(c.channel);
        if (!c.locked) {
            const bool wasLocked = ctx.roles.moderation(c.channel).lockActive(QDateTime::currentMSecsSinceEpoch());
            const QString result = ctx.roles.setLock(c.channel, false, 0, actorId, {});
            if (!result.isEmpty()) return r.fail(result);
            ctx.services.scheduler.cancel(key);
            if (wasLocked) recordAudit(ctx, actorId, AuditAction::ChannelUnlock, AuditTarget::Channel, c.channel, { {"name", name} });
            continue;
        }

        const qint64 until = c.minutes == 0 ? 0 : QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(c.minutes) * 60 * 1000;
        const QString result = ctx.roles.setLock(c.channel, true, until, actorId, c.exempt);
        if (!result.isEmpty()) return r.fail(result);

        if (until == 0) ctx.services.scheduler.cancel(key);
        else scheduleLockEnd(ctx, c.channel, until);

        QJsonArray exempt;
        for (quint64 role : c.exempt) {
            const auto def = ctx.roles.role(role);
            exempt.append(QJsonObject{ {"id", QString::number(role)}, {"name", def ? def->name : QString()} });
        }
        recordAudit(ctx, actorId, AuditAction::ChannelLock, AuditTarget::Channel, c.channel,
                    { {"name", name}, {"minutes", c.minutes}, {"until", QString::number(until)}, {"exempt", exempt} });
    }

    r.ok({{"success", true}, {"mappings", QJsonObject()}});
    ctx.messageController.broadcastChannelStructure();
}

}
