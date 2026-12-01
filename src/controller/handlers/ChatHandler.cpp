#include "src/controller/handlers/ChatHandler.h"
#include "src/model/Card.h"
#include "src/model/Forum.h"
#include "src/model/Media.h"
#include "src/model/Post.h"

#include "src/controller/handlers/AttachmentHandler.h"
#include "src/shared/NCCrypt.h"
#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/model/ChannelType.h"
#include "src/model/Forward.h"
#include "src/model/Role.h"
#include "src/model/SearchText.h"
#include "src/model/Expressions.h"
#include "src/shared/SecureProtocol.h"

#include <algorithm>
#include <mutex>
#include <cmath>
#include <optional>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QVector>
#include <unordered_set>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {

    /**
     * @brief An id exactly as the server writes ids: decimal digits, no sign,
     *        no space, no leading zero. "07" or " 7" name the same row as "7"
     *        but would key caches, broadcasts and audit entries apart.
     */
    bool isMessageId(const QString& s) {
        if (s.isEmpty() || s.size() > 19 || s.front() == u'0') return false;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return false;

        bool ok = false;
        return s.toLongLong(&ok) > 0 && ok;
    }

    /** @brief Whether a channel batch operation sets a slow mode or a lock; such a batch holds nothing else. */
    bool isModerationOp(const QJsonValue& op) {
        const QString type = op.toObject()["type"].toString();
        return type == QLatin1String("set_slowmode") || type == QLatin1String("set_lock");
    }

    /** @brief A whole number in a JSON number, within bounds. */
    bool wholeNumber(const QJsonValue& value, int min, int max, int& out) {
        if (!value.isDouble()) return false;
        const double d = value.toDouble();
        if (d != static_cast<double>(static_cast<qint64>(d)) || d < min || d > max) return false;
        out = static_cast<int>(d);
        return true;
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

    /**
     * @brief Rewrites one operation into the only shape the batch applies, or refuses it.
     *
     * What is checked before the batch and what the batch then does must
     * name the same thing. So each operation is rebuilt here from the fields
     * that count, an item named by exactly one of a real id or a client id
     * made earlier in the same batch, of the right kind, and the batch is
     * handed what was rebuilt, never what was sent.
     *
     * @param op As sent.
     * @param made Client ids of items made earlier in the batch; extended by creates.
     * @param out Set to the rebuilt operation.
     * @return Empty when it is well formed, otherwise an error code for the client.
     */
    QString canonicalOp(const QJsonObject& op, MadeInBatch& made, QJsonObject& out) {
        const QString invalid = QStringLiteral("INVALID_FORMAT");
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

    /**
     * @brief Whether an actor may see what a structure operation is about.
     *
     * A channel by canView(), a category by being in the actor's own tree.
     * A category is deleted only with every channel in it, so only by
     * someone who sees all of them, or an administrator. Items made in the
     * same batch are the actor's own and pass.
     *
     * @return Empty when allowed, otherwise an error code for the client.
     */
    QString checkSight(ServerContext& ctx, const QJsonObject& op, uint64_t actorId, quint64 actorPerms) {
        const QString forbidden = QStringLiteral("FORBIDDEN");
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

    /**
     * @brief The permission sets as a batch leaves them, operation by operation, for checking the ones after.
     *
     * Each operation is checked against what the batch has done before it,
     * as the batch then applies it: a channel made in a category follows it,
     * a synced channel takes a copy of its category's set when changed, a
     * moved channel keeps its set or follows where it went. Categories and
     * channels are named by id or by client id; what the batch has not
     * touched is read from the server as it is.
     */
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

    /**
     * @brief Whether an actor may put one set where another applied.
     *
     * Every role or member whose entry changes in a bit that means something
     * there must be within the actor's reach: a role below their own top, or
     * @everyone; a member they outrank. And every such bit must be one the
     * actor holds, @p bound being what they hold there.
     *
     * @param ctx The server.
     * @param actorId Who changes it.
     * @param was The set that applied.
     * @param will The set that is to apply.
     * @param bound What the actor holds there; for a change of the whole set, both before and after.
     * @param meaningful The bits that mean something there.
     * @return Empty when allowed, FORBIDDEN or CANNOT_GRANT.
     */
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
                if (!ctx.roles.canTarget(actorId, subject.id)) return QStringLiteral("FORBIDDEN");
            } else {
                // An entry for a role that is gone applies to nobody.
                const auto role = ctx.roles.role(subject.id);
                if (role && !role->isEveryone() && !canManageRole(actorTop, actorOwner, *role)) return QStringLiteral("FORBIDDEN");
            }
            changed |= flipped;
        }
        return canGrant(bound, changed) ? QString() : QStringLiteral("CANNOT_GRANT");
    }

    /**
     * @brief Whether an actor may arrange the tree as one set_layout operation says.
     *
     * Reordering asks for nothing beyond ManageChannels, which the caller has
     * checked, and sight of every category and channel named. A channel moved
     * to another category keeps what applied to it, as a set of its own:
     * nobody's permissions change, so that is a move like any other. One the
     * operation's sync list names follows the category it goes to instead, a
     * permission change in all but name, so it is held to what making that
     * change by hand would be: ManagePermissions, sight of the channel and of
     * where it goes, and every changed entry within reach, flipping only bits
     * the actor holds in the channel both before and after.
     *
     * @param ctx The server.
     * @param op The set_layout operation.
     * @param actorId Who sent it.
     * @param actorPerms Their server-wide permissions.
     * @param draft The sets as the batch leaves them so far; the moves are made in it.
     * @return An error code for the client, empty when allowed.
     */
    QString checkLayout(ServerContext& ctx, const QJsonObject& op, uint64_t actorId, quint64 actorPerms, PermissionDraft& draft) {
        // A tree far larger than any server has, and each entry is a write.
        static constexpr int kMaxLayoutCategories = 500;
        static constexpr int kMaxLayoutChannels = 2000;
        const QString invalid = QStringLiteral("INVALID_FORMAT");
        const QString forbidden = QStringLiteral("FORBIDDEN");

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

    /** @return @p sealed opened with the key of @p channelId; empty when it does not open. */
    QString opened(ServerContext& ctx, uint64_t channelId, const QString& sealed) {
        try {
            NCCrypt crypt(ctx.messageController.channelKey(channelId));
            return QString::fromStdString(crypt.msgDecrypt(sealed.toStdString()));
        } catch (const std::exception&) {
            return QString();
        }
    }

    /**
     * @brief Checks a forward into a channel, and says what to stamp it with.
     *
     * Only the server holds both channels' keys, so only it can tell that the
     * copy is the message it says it is (model/Forward.h): one the author can
     * see, word for word and file for file, its files their own new uploads.
     * One from a direct message cannot be checked against anything; it is
     * stamped as only that, and shows no more.
     *
     * @param asked The request's "forward".
     * @param sealed The copy, as sent.
     * @return The stamp; nothing when it is not a true forward.
     */
    std::optional<QJsonObject> checkedForward(ServerContext& ctx, const QJsonValue& asked, const QString& sealed,
                                              uint64_t channelId, uint64_t authorId, const QVector<QString>& attachmentIds) {
        namespace fwd = synapsys::model::forward;
        if (!asked.isObject() || asked.toObject().size() != 1) return std::nullopt;
        const QJsonObject o = asked.toObject();

        const QString copy = opened(ctx, channelId, sealed);
        const auto written = fwd::header(copy);
        if (!written) return std::nullopt;

        // The ids it names must be the ones the message carries, no more and no fewer.
        const auto namesItsFiles = [&attachmentIds](const QStringList& named) {
            return named.size() == attachmentIds.size()
                && QSet<QString>(named.begin(), named.end()) == QSet<QString>(attachmentIds.begin(), attachmentIds.end());
        };

        if (o.value("dm").toBool(false)) {
            if (!written->dm) return std::nullopt;

            const fwd::Parts parts = fwd::parts(copy);
            QStringList named;
            for (const QStringList& image : parts.images) named << image.value(1);
            for (const QStringList& file : parts.files) named << file.value(2);
            if (!namesItsFiles(named)) return std::nullopt;
            return fwd::stamp(*written);
        }

        // A person's plain message, there to see for the author.
        const QString sourceId = o.value("messageId").toString();
        if (!isMessageId(sourceId)) return std::nullopt;
        const auto source = ctx.messageController.message(sourceId.toULongLong());
        if (!source || source->deleted() || !source->kind().isEmpty() || source->userId() == Message::kReflexAuthorId)
            return std::nullopt;

        const uint64_t sourceChannel = source->channelId().toULongLong();
        if (sourceChannel == 0 || !ctx.messageController.canView(authorId, sourceChannel)) return std::nullopt;

        QStringList named;
        const QString original = opened(ctx, sourceChannel, source->content());
        if (original.isEmpty() || !fwd::isCopyOf(copy, original, &named) || !namesItsFiles(named)) return std::nullopt;

        // Where it came from: this message, or, for a forward of a forward, where that one did.
        fwd::Header from;
        if (const auto earlier = fwd::fromStamp(source->forward())) {
            from = *earlier;
        } else {
            from.channelId = sourceChannel;
            from.messageId = sourceId.toULongLong();
            from.authorId = source->userId();
            from.sentMs = source->timestamp().toMSecsSinceEpoch();
        }
        if (!fwd::agree(from, *written)) return std::nullopt;
        return fwd::stamp(from);
    }

    /** @brief The permission that lets an author delete an item together with others' replies in it. */
    model::Permission takesOthersWith(ServerContext& ctx, uint64_t channel) {
        return ctx.messageController.channelType(channel) == model::ChannelType::Media ? ManageMedia : ManageForumPosts;
    }

    /** @brief Puts the others' threads an author's delete took along on the record, thread by thread. */
    void auditThreadsTaken(ServerContext& ctx, uint64_t actor, const std::vector<model::Thread>& threads) {
        for (const model::Thread& t : threads)
            recordAudit(ctx, actor, model::audit::ThreadDelete, model::AuditTarget::Channel, t.channelId,
                        withThread({ {"name", ctx.messageController.itemName(t.channelId, false)}, {"messages", t.messageCount} }, t));
    }
}

ChatHandler::ChatHandler(ServerContext& context)
    : ctx(context) {}

void ChatHandler::handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    // Every message counts, accepted or not: what is being bounded is how
    // often one account can make the server store and broadcast.
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.chatLimiter.isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", ctx.services.chatLimiter.secondsUntilUnlocked(limiterKey)}});
        return;
    }
    ctx.services.chatLimiter.recordFailure(limiterKey);

    // A forward's header may take it past the usual length (model/Forward.h).
    const bool forwarding = obj.contains("forward");
    const int longest = kMaxChatContentLength + (forwarding ? model::forward::kHeaderMax : 0);
    const QString content = obj["content"].toString();
    if (!isAcceptableChatContent(content, longest)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1,
            {{"error", content.size() > longest ? "MESSAGE_TOO_LONG" : "CONTENT_INVALID"}});
        return;
    }

    // A channel that exists. Anything else would be stored under a name no
    // client can open and broadcast to everyone regardless.
    // The id is stored in the form every other message has it, so "007"
    // and "7" cannot land in two channels.
    const QString givenChannel = obj["channelId"].toString();
    if (!isMessageId(givenChannel) || !ctx.messageController.channelExists(givenChannel.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }
    const QString channelId = QString::number(givenChannel.toULongLong());

    // What this account may do here, decided once and stamped on the message
    // where it matters: the text is opaque, so whether "@everyone" in it is a
    // ping or a word is recorded now rather than guessed at later.
    const uint64_t authorId = static_cast<uint64_t>(client.user.userId());
    const quint64 perms = channelPermissions(ctx, authorId, channelId);
    if (hasPermission(perms, ViewChannel) && ctx.messageController.mustAgreeToRules(authorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "RULES_NOT_AGREED"}});
        return;
    }

    // A post goes in an announcements channel or a forum, and an item in a
    // media channel, by those who may post there; anything else into one goes
    // in the thread of one of its posts or items.
    // Read with value(): the operator would add the key to the request it looks in.
    const QString kind = obj.value("kind").toString();
    const bool post = kind == model::posts::kPost;
    const bool forumPost = kind == model::forum::kForum;
    const bool mediaItem = kind == model::media::kMedia;
    const uint64_t channelNumber = channelId.toULongLong();
    const bool topLevel = ctx.messageController.parentOf(channelNumber) == 0;
    const model::ChannelType type = ctx.messageController.channelType(channelNumber);
    const bool mayWrite = post      ? topLevel && type == model::ChannelType::Announcements && hasPermission(perms, CreateAnnouncements)
                        : forumPost ? topLevel && type == model::ChannelType::Forum && hasPermission(perms, CreateForumPosts)
                        : mediaItem ? topLevel && type == model::ChannelType::Media && hasPermission(perms, CreateMedia)
                                    : hasPermission(perms, SendMessages) && (!topLevel || model::takesChat(type));
    if (!hasPermission(perms, ViewChannel) || !mayWrite || (obj.contains("kind") && !post && !forumPost && !mediaItem)
        || (forwarding && obj.contains("kind"))) {
        // Told why when a time-out or a lock is what stands in the way, so the
        // client can say until when; anything else is just forbidden.
        const QString held = hasPermission(perms, ViewChannel) ? interactionRefusal(ctx, authorId, channelId) : QString();
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", held.isEmpty() ? QStringLiteral("FORBIDDEN") : held}});
        return;
    }

    // A forum post locked, or closed as a duplicate; any other thread archived, or locked: the same gate for every
    // creator of messages in a thread.
    if (const char* closed = threadWriteRefusal(ctx, channelNumber, perms)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", closed}});
        return;
    }

    // An item says what it is, which is all the gallery's filters go by.
    std::optional<model::media::Kind> mediaKind;
    if (mediaItem) {
        mediaKind = model::media::kindFromKey(obj.value("media").toString());
        if (!mediaKind) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "INVALID_FORMAT"}});
            return;
        }
    }

    // A forum post: tags the forum has, at least one when it has any, and a
    // name for the thread its replies go in.
    QStringList forumTags;
    QString forumThreadName;
    if (forumPost) {
        const auto tags = model::forum::tagIdsFrom(obj.value("tags"), model::forum::kMaxTagsPerPost);
        forumThreadName = cleanName(obj.value("threadName").toString());
        if (!tags || !obj.value("threadName").isString() || forumThreadName.isEmpty()
            || forumThreadName.size() > model::kThreadNameMax) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "INVALID_FORMAT"}});
            return;
        }

        const auto settings = ctx.messageController.forumSettings(channelNumber);
        const QStringList offered = settings ? settings->tagIds : QStringList();
        for (const QString& tag : *tags)
            if (!offered.contains(tag)) {
                secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "TAG_UNKNOWN"}});
                return;
            }

        if (!offered.isEmpty() && tags->isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "TAGS_REQUIRED"}});
            return;
        }
        forumTags = *tags;
    }

    // The files the message shows, by id only: their keys are inside the
    // encrypted text. Each must be one of this author's own uploads, not yet
    // sent, so a message cannot claim somebody else's file or keep one alive
    // that another message already owns.
    const QJsonArray named = obj["attachments"].toArray();
    QVector<QString> attachmentIds;
    for (const QJsonValue& v : named) {
        const QString id = v.toString();
        if (!AttachmentHandler::isAttachmentId(id) || attachmentIds.contains(id)) {
            attachmentIds.clear();
            break;
        }
        attachmentIds.append(id);
    }

    if (!attachmentIds.isEmpty() && !hasPermission(perms, AttachFiles)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (attachmentIds.size() != named.size() || attachmentIds.size() > kMaxAttachmentsPerMessage
        || !ctx.messageController.attachments().areUnsentChannelUploads(attachmentIds, authorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }

    // An item carries the files its kind does, and no more.
    if (mediaKind) {
        const auto [least, most] = model::media::fileCount(*mediaKind);
        if (attachmentIds.size() < least || attachmentIds.size() > most) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
            return;
        }
    }

    // A forward is a true copy of something its author can see, or nothing.
    std::optional<QJsonObject> forwardStamp;
    if (forwarding) {
        forwardStamp = checkedForward(ctx, obj.value("forward"), content, channelNumber, authorId, attachmentIds);
        if (!forwardStamp) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "FORWARD_INVALID"}});
            return;
        }
    }

    // The roles it may ping, out of the ones it says it names: each must
    // exist and be mentionable, unless the author may ping everyone here.
    // The text is opaque to the server, so this is the only say it has.
    // A forward pings nobody: its mentions were someone else's.
    static constexpr int kMaxRoleMentions = 20;
    QVector<quint64> mentionRoles;
    const bool mayPingAny = hasPermission(perms, MentionEveryone) && !forwarding;
    for (const QJsonValue& v : forwarding ? QJsonArray() : obj["mentionRoles"].toArray()) {
        if (mentionRoles.size() >= kMaxRoleMentions) break;
        const quint64 id = v.toString().toULongLong();
        if (id == 0 || mentionRoles.contains(id)) continue;
        const auto role = ctx.roles.role(id);
        if (!role || role->isEveryone()) continue;
        if (role->mentionable || mayPingAny) mentionRoles.append(id);
    }

    // Last, once nothing else refuses it: a turn is used up when taken.
    const int slowWait = takeSlowModeTurn(ctx, authorId, channelId, perms);
    if (slowWait > 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "SLOW_MODE"}, {"retryAfterSeconds", slowWait}});
        return;
    }

    Message msg(client.user.username(), content, channelId);
    if (post) msg.setKind(model::posts::kPost, QString());
    if (forumPost) msg.setKind(model::forum::kForum, QString());
    if (mediaKind) msg.setKind(model::media::kMedia, model::media::kindKey(*mediaKind));
    msg.setUserId(authorId);
    msg.setAuthorRole(ctx.roles.topRole(authorId).name);
    msg.setMentionEveryone(mayPingAny);
    msg.setMentionRoles(mentionRoles);
    if (forwardStamp) msg.setForward(*forwardStamp);

    if (forumPost) {
        switch (ctx.messageController.createForumPost(msg, attachmentIds, forumTags, forumThreadName, nullptr)) {
            case MessageController::ForumPostResult::Done:
                break;
            case MessageController::ForumPostResult::AttachmentInvalid:
                secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
                break;
            case MessageController::ForumPostResult::ThreadLimit:
                secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "THREAD_LIMIT"}});
                break;
        }
        return;
    }

    // Two sends can race for one upload; the loser is told, not stored.
    uint64_t made = 0;
    if (!ctx.messageController.handleClientMessage(msg, attachmentIds, &made)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }

    // A post that asks its readers to confirm: who presses Got it is kept from now on.
    if (post && obj.value("confirm").toBool()) ctx.messageController.createPostAck(made, channelId.toULongLong(), authorId);

    // In a private thread, a mention of somebody not let in reaches nobody: the sender is told whom.
    if (!topLevel && !forwarding && ctx.messageController.isPrivateThread(channelNumber))
        tellUnreached(clientSocket, secureLayer, channelNumber, content);

    // What reflexes listen for: a chat message in a channel of its own, not a post, an item, a forward or a thread's.
    const uint64_t where = channelId.toULongLong();
    if (ctx.reflexes && !post && !mediaKind && !forwarding && ctx.messageController.channelExists(where)
        && model::takesChat(ctx.messageController.channelType(where)))
        ctx.reflexes->messagePosted(authorId, where, made, content);
}

uint64_t ChatHandler::readableParent(uint64_t userId, uint64_t channel) {
    const uint64_t parent = ctx.messageController.parentOf(channel);
    return parent != 0 && ctx.messageController.letsIn(userId, channel) ? parent : 0;
}

void ChatHandler::tellUnreached(SocketType clientSocket, SecureLayer* secureLayer, uint64_t threadId, const QString& sealedContent) {
    static const QRegularExpression mention(QStringLiteral("<@([0-9]{1,20})>"));
    static constexpr size_t kMostTold = 20;
    const QString plain = opened(ctx, threadId, sealedContent);

    std::vector<uint64_t> named;
    for (auto it = mention.globalMatch(plain); it.hasNext() && named.size() < kMostTold;) {
        const uint64_t id = it.next().captured(1).toULongLong();
        if (id != 0 && std::find(named.begin(), named.end(), id) == named.end()) named.push_back(id);
    }
    if (named.empty()) return;

    // Those not reached, looked up together from memory: one lookup, not one query for each name.
    const QSet<uint64_t> reached = ctx.messageController.whoSees(named, threadId);
    QSet<uint64_t> notReached;
    for (uint64_t id : named)
        if (!reached.contains(id)) notReached.insert(id);
    if (notReached.isEmpty()) return;

    const QHash<uint64_t, User> known = ctx.userDatabase.getUsersByIds(notReached);
    QJsonArray missed;
    for (uint64_t id : named) {
        const auto it = known.constFind(id);
        if (it != known.constEnd() && it->isActive() && notReached.contains(id)) missed.append(QString::number(id));
    }
    if (missed.isEmpty()) return;

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_UPDATE, 0,
                            {{"op", "unreached"}, {"threadId", QString::number(threadId)}, {"userIds", missed}});
}

void ChatHandler::handleChannelUpdates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("ops") || !doc.object()["ops"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    // The client only shows channel management to those who may use it.
    // Enforced here, per operation, because the client is not where the
    // structure is protected: the tree needs ManageChannels, an overwrite
    // needs ManagePermissions and a role below the actor or a member they
    // outrank, and may only allow what the actor could do there anyway.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    // A batch ends in a tree for everyone, and each operation is a write.
    static constexpr int kMaxOps = 200;
    QJsonArray opsArray = doc.object()["ops"].toArray();
    if (opsArray.size() > kMaxOps) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "TOO_MANY_OPS"}});
        return;
    }

    // An empty batch changes nothing and would still reload the channels and
    // send everyone a tree; and nobody who may change neither spends a write.
    if (opsArray.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    if (!hasPermission(actorPerms, ManageChannels) && !hasPermission(actorPerms, ManagePermissions)) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CHANNEL_RESPONSE)) return;

    // Slow mode and locks change no structure and no overwrite: a batch of
    // them alone, checked and applied on their own.
    const qsizetype moderationOps = std::count_if(opsArray.cbegin(), opsArray.cend(), isModerationOp);
    if (moderationOps != 0) {
        if (moderationOps != opsArray.size()) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
            return;
        }
        applyModerationOps(opsArray, actorId, clientSocket, secureLayer);
        return;
    }

    PermissionDraft draft(ctx, actorId);
    bool laidOut = false;
    MadeInBatch made;
    QJsonArray canonical;
    for (const QJsonValue& v : opsArray) {
        QJsonObject op;
        if (!v.isObject()) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
            return;
        }

        const QString malformed = canonicalOp(v.toObject(), made, op);
        if (!malformed.isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", malformed}});
            return;
        }

        canonical.append(op);
        const QString type = op["type"].toString();

        if (isStructureOp(type)) {
            if (!hasPermission(actorPerms, ManageChannels)) {
                secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
                return;
            }

            // Nobody renames, deletes, picks as the default or adds to what
            // they cannot see. One answer for hidden and missing alike.
            const QString seen = checkSight(ctx, op, actorId, actorPerms);
            if (!seen.isEmpty()) {
                secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", seen}});
                return;
            }

            if (type == QLatin1String("set_layout")) {
                // One per batch: a second would be checked against where the
                // first had not yet put anything.
                const QString refusal = laidOut ? QStringLiteral("INVALID_FORMAT") : checkLayout(ctx, op, actorId, actorPerms, draft);
                laidOut = true;
                if (!refusal.isEmpty()) {
                    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", refusal}});
                    return;
                }
            } else if (type == QLatin1String("create_category")) {
                draft.createCategory(op["client_id"].toString());
            } else if (type == QLatin1String("create_channel")) {
                // Made synced with the category it is made in.
                draft.createChannel(op["client_id"].toString(), op["category_id"].toString(),
                                    model::storedChannelType(op["channel_type"].toString()));
            }
            continue;
        }

        if (!hasPermission(actorPerms, ManagePermissions)) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
            return;
        }

        const auto refuse = [&](const QString& error) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", error}});
        };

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
            if (!there) return refuse(QStringLiteral("FORBIDDEN"));

            // A channel a reflex made has the permissions the reflex gave it, until it is taken over.
            if (!category && ctx.messageController.reflexOf(id) != 0) return refuse(QStringLiteral("REFLEX_CHANNEL"));
        }

        // What applies there now, and what the actor holds with it; somewhere
        // they cannot see is off limits altogether.
        const QVector<Overwrite> was = category ? draft.categorySet(key) : draft.effective(key);
        const quint64 held = category ? draft.actorWith(was) : draft.actorWith(was, key);
        if (existing && !hasPermission(held, ViewChannel)) return refuse(QStringLiteral("FORBIDDEN"));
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
            if (!refusal.isEmpty()) return refuse(refusal);
            draft.sync(key);
            continue;
        }

        // About whom: a role below the actor's own, or @everyone; or a member
        // they outrank, whose account is there.
        Overwrite entry;
        entry.member = op.contains("userId");
        entry.id = op[entry.member ? "userId" : "roleId"].toString().toULongLong();
        if (entry.member) {
            if (ctx.userDatabase.getUserAnyStatus(entry.id).userId() == 0) return refuse(QStringLiteral("USER_NOT_FOUND"));
            if (!ctx.roles.canTarget(actorId, entry.id)) return refuse(QStringLiteral("FORBIDDEN"));
        } else {
            const auto role = ctx.roles.role(entry.id);
            if (!role || role->divider || (!role->isEveryone() && !canManageRole(actorTop, actorOwner, *role)))
                return refuse(QStringLiteral("FORBIDDEN"));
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
        if (!refusal.isEmpty()) return refuse(refusal);

        // A target says something about a bounded number of members.
        if (entry.member && (entry.allow != 0 || entry.deny != 0)
            && std::count_if(will.cbegin(), will.cend(), [](const Overwrite& w) { return w.member; }) > kMaxMemberOverwrites)
            return refuse(QStringLiteral("TOO_MANY_OVERWRITES"));
        if (entry.required && std::count_if(will.cbegin(), will.cend(), [](const Overwrite& w) { return w.required; }) > kMaxRequiredRoles)
            return refuse(QStringLiteral("TOO_MANY_OVERWRITES"));

        draft.setEntry(key, category, entry);
    }

    QHash<QString, uint64_t> tempToReal;
    QString errorReason;
    std::vector<model::AuditEntry> applied;

    // What was checked, not what was sent.
    bool success = ctx.messageController.applyChannelBatch(canonical, tempToReal, errorReason, &applied);
    // Whatever took effect, the part before a failure included.
    for (const model::AuditEntry& e : applied) recordAudit(ctx, actorId, e.action, e.targetKind, e.targetId, e.details);

    QJsonObject res;
    if (success) {
        res["success"] = true;
        QJsonObject mappings;
        for (auto it = tempToReal.constBegin(); it != tempToReal.constEnd(); ++it) {
            mappings[it.key()] = QString::number(it.value());
        }
        res["mappings"] = mappings;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 0, res);

        // After the answer, so the admin's client has its mappings before the
        // tree they describe arrives.
        ctx.messageController.broadcastChannelStructure();
    } else {
        res["success"] = false;
        res["error"] = errorReason;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, res);

        // A batch is not a transaction: whatever came before the operation
        // that failed has been applied, and every tree has to show it.
        ctx.messageController.broadcastChannelStructure();
    }
}

void ChatHandler::applyModerationOps(const QJsonArray& ops, uint64_t actorId, SocketType clientSocket, SecureLayer* secureLayer) {
    const auto refuse = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", error}});
    };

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
        if (!positiveId(op["id"], c.channel)) return refuse(QStringLiteral("INVALID_FORMAT"));
        if (!ctx.messageController.channelExists(c.channel) || ctx.messageController.parentOf(c.channel) != 0
            || !ctx.messageController.canView(actorId, c.channel))
            return refuse(QStringLiteral("FORBIDDEN"));
        if (!hasPermission(channelPermissions(ctx, actorId, QString::number(c.channel)), ManageChannels))
            return refuse(QStringLiteral("FORBIDDEN"));

        c.slow = op["type"].toString() == QLatin1String("set_slowmode");
        if (c.slow) {
            if (!wholeNumber(op["seconds"], 0, 6 * 3600, c.seconds) || !isSlowModeChoice(c.seconds))
                return refuse(QStringLiteral("INVALID_SLOW_MODE"));
        } else {
            if (!op["locked"].isBool()) return refuse(QStringLiteral("INVALID_FORMAT"));
            c.locked = op["locked"].toBool();
            if (c.locked) {
                if (!wholeNumber(op["minutes"], 0, kLockMaxMinutes, c.minutes)) return refuse(QStringLiteral("INVALID_DURATION"));

                const QJsonValue exempt = op["exempt"];
                if (!exempt.isUndefined() && !exempt.isArray()) return refuse(QStringLiteral("INVALID_FORMAT"));
                const QJsonArray roles = exempt.toArray();
                if (roles.size() > kLockMaxExempt) return refuse(QStringLiteral("TOO_MANY_ROLES"));
                for (const QJsonValue& r : roles) {
                    uint64_t role = 0;
                    if (!positiveId(r, role)) return refuse(QStringLiteral("INVALID_FORMAT"));
                    const auto def = ctx.roles.role(role);
                    if (!def || def->divider || def->isEveryone()) return refuse(QStringLiteral("ROLE_NOT_FOUND"));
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
            if (!result.isEmpty()) return refuse(result);
            if (before != c.seconds)
                recordAudit(ctx, actorId, audit::ChannelSlowMode, AuditTarget::Channel, c.channel,
                            { {"name", name}, {"from", before}, {"to", c.seconds} });
            continue;
        }

        const QString key = QStringLiteral("lock:") + QString::number(c.channel);
        if (!c.locked) {
            const bool wasLocked = ctx.roles.moderation(c.channel).lockActive(QDateTime::currentMSecsSinceEpoch());
            const QString result = ctx.roles.setLock(c.channel, false, 0, actorId, {});
            if (!result.isEmpty()) return refuse(result);
            ctx.services.scheduler.cancel(key);
            if (wasLocked) recordAudit(ctx, actorId, audit::ChannelUnlock, AuditTarget::Channel, c.channel, { {"name", name} });
            continue;
        }

        const qint64 until = c.minutes == 0 ? 0 : QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(c.minutes) * 60 * 1000;
        const QString result = ctx.roles.setLock(c.channel, true, until, actorId, c.exempt);
        if (!result.isEmpty()) return refuse(result);

        if (until == 0) ctx.services.scheduler.cancel(key);
        else scheduleLockEnd(ctx, c.channel, until);

        QJsonArray exempt;
        for (quint64 role : c.exempt) {
            const auto def = ctx.roles.role(role);
            exempt.append(QJsonObject{ {"id", QString::number(role)}, {"name", def ? def->name : QString()} });
        }
        recordAudit(ctx, actorId, audit::ChannelLock, AuditTarget::Channel, c.channel,
                    { {"name", name}, {"minutes", c.minutes}, {"until", QString::number(until)}, {"exempt", exempt} });
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 0, {{"success", true}, {"mappings", QJsonObject()}});
    ctx.messageController.broadcastChannelStructure();
}

void ChatHandler::handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("channelId")) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 1, {{"error", "NO_CHANNELID"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString channelId = obj["channelId"].toString();
    QString before = obj["before"].toString();
    // Zero would mean "no limit" to the database.
    const int limit = std::clamp(obj.value("limit").toInt(50), 1, 100);

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CHANNEL_HISTORY)) return;

    // A channel one may not view has no history, as far as they are concerned.
    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 1, {{"channelId", channelId}, {"error", "FORBIDDEN"}});
        return;
    }

    QJsonObject payload;
    payload["channelId"] = channelId;

    const QString around = obj["around"].toString();
    const QString after  = obj["after"].toString();
    std::vector<Message> messages;
    if (isMessageId(around)) {
        // A window with the message in it: as many older as newer, to be
        // paged from in both directions. Up to and including it, then after it.
        const QString through = QString::number(around.toULongLong() + 1);
        messages = ctx.messageController.returnChannelHistory(channelId, through, limit / 2 + 1);
        const bool older = static_cast<int>(messages.size()) == limit / 2 + 1;
        bool newer = false;
        auto later = ctx.messageController.returnMessagesAfter(channelId, around, limit / 2, newer);
        messages.insert(messages.end(), later.begin(), later.end());
        payload["around"] = around;
        payload["hasMore"] = older;
        payload["hasNewer"] = newer;
    } else if (isMessageId(after)) {
        bool newer = false;
        messages = ctx.messageController.returnMessagesAfter(channelId, after, limit, newer);
        payload["after"] = after;
        payload["hasNewer"] = newer;
    } else {
        messages = ctx.messageController.returnChannelHistory(channelId, before, limit);
        payload["hasMore"] = (static_cast<int>(messages.size()) == std::min(limit, 100));
        payload["before"] = before;
    }
    payload["messages"] = messagesToJson(ctx, messages, userId);

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 0, payload);
}

void ChatHandler::handleChannelUnreadQuery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_UNREAD_RESPONSE)) return;

    static constexpr int kMaxChannels   = 200;
    static constexpr int kMaxPerChannel = 100;

    // The whole answer is bounded too, in messages and in bytes, well under
    // what a frame can carry: a channel cut short says "more", as one past
    // kMaxPerChannel does, and the client asks again from there.
    static constexpr int kMaxMessages = 1000;
    static constexpr qsizetype kMaxAnswerBytes = network::kMaxFrameBody / 2;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object()["channels"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QJsonArray requested = doc.object()["channels"].toArray();
    if (requested.size() > kMaxChannels) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 1, {{"error", "TOO_MANY_CHANNELS"}});
        return;
    }

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CHANNEL_UNREAD_RESPONSE)) return;

    QJsonArray result;
    QSet<QString> answered;
    int messagesLeft = kMaxMessages;
    qsizetype bytesLeft = kMaxAnswerBytes;
    for (const QJsonValue& v : requested) {
        const QJsonObject entry = v.toObject();
        const QString channelId = entry["channelId"].toString();
        const QString after     = entry["after"].toString();
        if (!isMessageId(channelId)) continue;

        // Once each: the same channel two hundred times is not two hundred answers.
        if (answered.contains(channelId)) continue;
        answered.insert(channelId);

        QJsonObject out;
        out["channelId"] = channelId;

        // A channel this account may not see answers exactly like one that
        // does not exist, so the answer says nothing about which it is.
        if (!ctx.messageController.canView(userId, channelId.toULongLong())) {
            out["newestId"] = QString();
            out["messages"] = QJsonArray();
            out["more"]     = false;
            result.append(out);
            continue;
        }

        const QString newest = ctx.messageController.returnNewestMessageId(channelId);
        out["newestId"] = newest;

        // No position means the client has never read this channel; it only
        // needs the newest id to start from. Nor is anything read for one
        // read up to its newest message, which is most of them.
        bool more = false;
        std::vector<Message> messages;
        const bool behind = isMessageId(after) && !newest.isEmpty() && newest.toULongLong() > after.toULongLong();
        if (behind && messagesLeft > 0)
            messages = ctx.messageController.returnMessagesAfter(channelId, after, std::min(kMaxPerChannel, messagesLeft), more);
        else if (behind)
            more = true;   // nothing read for want of room

        QJsonArray asJson = messagesToJson(ctx, messages, userId);
        const qsizetype bytes = QJsonDocument(asJson).toJson(QJsonDocument::Compact).size();
        if (bytes > bytesLeft) {
            asJson = QJsonArray();
            more = true;
        } else {
            bytesLeft -= bytes;
            messagesLeft -= static_cast<int>(messages.size());
        }

        out["messages"] = asJson;
        out["more"]     = more;
        result.append(out);
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 0, {{"channels", result}});
}

void ChatHandler::handleChannelViewers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_VIEWERS_RESPONSE)) return;

    const QString channelId = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object().value("channelId").toString();
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_VIEWERS_RESPONSE, 1, {{"channelId", channelId}, {"error", error}});
    };
    if (!isMessageId(channelId)) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CHANNEL_VIEWERS_RESPONSE)) return;

    // One the asker cannot see answers as one that is not there.
    const uint64_t channel = channelId.toULongLong();
    if (!ctx.messageController.canView(userId, channel)) { fail("CHANNEL_NOT_FOUND"); return; }

    // Every account the member list can show; one answer per channel, shared
    // by everyone asking until the roles, the channels or the accounts change.
    // A private thread's is worked out each time: who is in it changes on its own.
    const uint64_t membersAt = ctx.userDatabase.membersGeneration();
    QJsonObject answer = ctx.messageController.isPrivateThread(channel)
        ? ctx.messageController.privateThreadViewers(channel, ctx.userDatabase.memberIds())
        : ctx.messageController.channelViewers(channel, membersAt, [this] { return ctx.userDatabase.memberIds(); });
    answer["status"] = "success";
    answer["channelId"] = channelId;

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_VIEWERS_RESPONSE, 0, answer);
}

void ChatHandler::handleMessageLookup(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MSG_LOOKUP_RESPONSE)) return;

    static constexpr int kMaxIds = 50;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object()["ids"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QJsonArray requested = doc.object()["ids"].toArray();
    if (requested.size() > kMaxIds) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    QVector<int64_t> ids;
    QSet<QString> wanted;
    for (const QJsonValue& v : requested) {
        const QString id = v.toString();
        if (!isMessageId(id) || wanted.contains(id)) continue;
        wanted.insert(id);
        ids.append(id.toLongLong());
    }

    // A message in a channel the asker may not view is reported missing,
    // which is what it is to them; so is a deleted one, whose marker says
    // whose it was and is sent to nobody.
    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_MSG_LOOKUP_RESPONSE)) return;

    auto all = ctx.messageController.returnMessagesByIds(ids);
    std::vector<Message> messages;
    for (auto& msg : all) {
        if (msg.deleted() || !ctx.messageController.canView(userId, msg.channelId().toULongLong())) continue;
        wanted.remove(msg.id());
        messages.push_back(std::move(msg));
    }

    QJsonArray missing;
    for (const QString& id : wanted) missing.append(id);

    QJsonObject payload;
    payload["messages"] = messagesToJson(ctx, messages, userId);
    payload["missing"]  = missing;
    secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 0, payload);
}

void ChatHandler::handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj    = doc.object();
    QString messageId  = obj["messageId"].toString();
    QString newContent = obj["content"].toString();
    QString channelId  = obj["channelId"].toString();

    if (!isMessageId(messageId) || newContent.isEmpty() || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }
    if (!isAcceptableChatContent(newContent)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1,
            {{"error", newContent.size() > kMaxChatContentLength ? "MESSAGE_TOO_LONG" : "CONTENT_INVALID"}});
        return;
    }

    const uint64_t requesterUserId = userIdOn(ctx, clientSocket);
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }

    // An edit is a write and a broadcast, like a message.
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_EDIT)) return;

    // The channel the message is actually in, not the one the request
    // named: the broadcast tells every client where to apply the change.
    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);
    if (actualChannel.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }

    // Only the author edits (the database checks that); and only somewhere
    // they may still see and write. A post, a forum post or a media item
    // only while they may still make one there: rewriting an announcement
    // is announcing.
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    const QString kind = ctx.messageController.getMessageKind(messageId);
    if (kind == QLatin1String("post") || kind == QLatin1String("forum") || kind == QLatin1String("media")) {
        const quint64 creates = createPermission(ctx.messageController.channelType(actualChannel.toULongLong()));
        if (creates != 0 && (perms & creates) != creates) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "FORBIDDEN"}});
            return;
        }
    }

    // A media item's own pictures, changed with it: a cover uploaded for it now, the one it had let go of.
    // At most two of each; the new ones the editor's unsent uploads, the old ones theirs and this item's.
    QVector<QString> adding, dropping;
    auto attachmentIds = [](const QJsonValue& v, QVector<QString>& out) {
        if (v.isUndefined()) return true;
        if (!v.isArray() || v.toArray().size() > 2) return false;
        for (const QJsonValue& x : v.toArray()) {
            if (!AttachmentHandler::isAttachmentId(x.toString())) return false;
            if (!out.contains(x.toString())) out.append(x.toString());
        }
        return true;
    };
    if (!attachmentIds(obj.value("attachments"), adding) || !attachmentIds(obj.value("dropAttachments"), dropping)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    if ((!adding.isEmpty() || !dropping.isEmpty()) && kind != QLatin1String("media")) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!adding.isEmpty() && !ctx.messageController.attachments().areUnsentChannelUploads(adding, requesterUserId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }

    // An item keeps the files its kind carries, as posting makes it: what it has, less what is let go, plus what is
    // added, must still be within them. Counted before anything is written.
    if (!adding.isEmpty() || !dropping.isEmpty()) {
        const std::vector<Message> stored = ctx.messageController.returnMessagesByIds({ messageId.toLongLong() });
        const auto itemKind = stored.empty() ? std::nullopt : model::media::kindFromKey(stored.front().target());
        const int have = ctx.messageController.attachments().countOfMessage(messageId.toULongLong());
        const int letGo = dropping.isEmpty() ? 0
            : ctx.messageController.attachments().countOfMessage(messageId.toULongLong(), dropping, requesterUserId);
        if (!itemKind || have < 0 || letGo < 0) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "ATTACHMENT_INVALID"}});
            return;
        }
        const auto [least, most] = model::media::fileCount(*itemKind);
        const int after = have - letGo + static_cast<int>(adding.size());
        if (after < least || after > most) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "ATTACHMENT_INVALID"}});
            return;
        }
    }

    // The new files are taken first, all or none: one that someone else took meanwhile refuses the whole edit.
    if (!adding.isEmpty() && !ctx.messageController.attachments().bindToMessage(adding, requesterUserId, messageId.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }
    if (!ctx.messageController.editMessage(messageId, newContent, requesterUserId)) {
        // The files taken for it go again, so a failed edit leaves nothing bound to the item.
        if (!adding.isEmpty()) ctx.messageController.attachments().removeOwnedOfMessage(adding, requesterUserId, messageId.toULongLong());
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "EDIT_FAILED"}});
        return;
    }
    if (!dropping.isEmpty()) ctx.messageController.attachments().removeOwnedOfMessage(dropping, requesterUserId, messageId.toULongLong());

    QJsonObject broadcast;
    broadcast["messageId"]  = messageId;
    broadcast["channelId"]  = actualChannel;
    broadcast["content"]    = newContent;
    broadcast["editedAt"]   = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    ctx.messageController.broadcastMessageEdit(broadcast);
}

void ChatHandler::handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj   = doc.object();
    QString messageId = obj["messageId"].toString();
    QString channelId = obj["channelId"].toString();

    if (!isMessageId(messageId) || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t requesterUserId = userIdOn(ctx, clientSocket);
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_DELETE)) return;

    // Author, channel and kind from one read of the message.
    const std::vector<Message> stored = ctx.messageController.returnMessagesByIds({ messageId.toLongLong() });
    const uint64_t authorUserId = stored.empty() ? 0 : stored.front().userId();
    if (authorUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }
    const QString actualChannel = stored.front().channelId();

    // Your own, anywhere you can still see; anyone else's, only where you
    // may manage messages, or the kind of item it is. Identity comes from
    // the connection, authority from the role service.
    const bool isOwnMessage = (authorUserId == requesterUserId);
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    const model::Permission moderates = isOwnMessage ? ManageMessages : moderationFor(stored.front().kind());
    if (!hasPermission(perms, ViewChannel) || (!isOwnMessage && !hasPermission(perms, moderates))
        || !mayModerateAuthor(ctx, requesterUserId, authorUserId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // A forum post or a media item takes its replies or comments with it.
    // Its author takes it alone only while all of those are theirs too;
    // past that it is moderation: it needs the channel's own Manage
    // permission, and goes on the record. A moderator deleting someone
    // else's item already holds that permission. Either way it takes only
    // words the deleter outranks: every starter and author in those threads.
    const uint64_t channelNumber = actualChannel.toULongLong();
    bool mayTake = true;
    std::vector<model::Thread> othersThreads = threadsTakenBy(ctx, requesterUserId, messageId, channelNumber, authorUserId, mayTake);
    if (!mayTake || (isOwnMessage && !othersThreads.empty() && !hasPermission(perms, takesOthersWith(ctx, channelNumber)))) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete, actualChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "DELETE_FAILED"}});
        return;
    }

    // Others' replies gone with one's own post: on the record, thread by thread.
    if (isOwnMessage) auditThreadsTaken(ctx, requesterUserId, othersThreads);

    // Someone else's is moderation; one's own is nobody's business.
    if (!isOwnMessage) {
        const uint64_t place = auditPlaceOf(ctx, actualChannel.toULongLong());
        recordAudit(ctx, requesterUserId, model::audit::MessageDelete, model::AuditTarget::User, authorUserId,
              { {"inChannel", QJsonObject{ {"id", QString::number(place)},
                                           {"name", ctx.messageController.itemName(place, false)} }} });
    }

    QJsonObject broadcast;
    broadcast["messageId"] = messageId;
    broadcast["channelId"] = actualChannel.isEmpty() ? channelId : actualChannel;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastMessageDelete(broadcast);
}

void ChatHandler::handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping) {
     if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    QString channelId = doc.object()["channelId"].toString();
    if (channelId.isEmpty()) return;

    // Dropped past the limit, without an answer: a typing notice is not
    // something a client waits on, and a flood of them is a broadcast flood.
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.typingLimiter.isAllowed(limiterKey)) return;
    ctx.services.typingLimiter.recordFailure(limiterKey);

    // Only where they could actually type: where they see the channel and
    // may write in it, as handleChat() asks. A hidden channel's typing bar
    // is not somewhere to put one's name.
    const uint64_t typist = static_cast<uint64_t>(client.user.userId());
    if (!hasChannelPermission(ctx, typist, channelId, ViewChannel)
        || !hasChannelPermission(ctx, typist, channelId, SendMessages)) return;

    QJsonObject payload;
    // In the form every message has it, so it names the channel and nothing else.
    payload["channelId"] = QString::number(channelId.toULongLong());
    payload["username"]  = client.user.username();
    payload["userId"]    = QString::number(typist);
    payload["isTyping"]  = isTyping;
    ctx.messageController.broadcastTypingStatus(payload);
}

void ChatHandler::handlePinSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PIN_SET_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QJsonObject obj = doc.object();
    const QString messageId = obj.value("messageId").toString();
    if (!doc.isObject() || !isMessageId(messageId) || !obj.value("pinned").isBool()) {
        secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 1, {{"messageId", messageId}, {"error", "MISSING_FIELDS"}});
        return;
    }
    const bool pin = obj.value("pinned").toBool();

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_PIN_SET_RESPONSE)) return;

    // Where the message is now, not where the request says it is.
    const QString where = ctx.messageController.getChannelIdForMessage(messageId);
    const quint64 perms = where.isEmpty() ? 0 : channelPermissions(ctx, actorId, where);
    if (!hasPermission(perms, ViewChannel)) {
        // One unseen is one that is not there, as far as the asker is concerned.
        secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 1, {{"messageId", messageId}, {"error", "MESSAGE_NOT_FOUND"}});
        return;
    }
    if (!hasPermission(perms, PinMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 1, {{"messageId", messageId}, {"error", "FORBIDDEN"}});
        return;
    }

    QString channelId;
    switch (ctx.messageController.setPinned(messageId, pin, actorId, &channelId)) {
        case services::MessageDatabase::PinResult::NotFound:
            secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 1, {{"messageId", messageId}, {"error", "MESSAGE_NOT_FOUND"}});
            return;
        case services::MessageDatabase::PinResult::Unchanged:
            // Already as asked: nothing to tell anyone else.
            secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 0, {{"messageId", messageId}, {"status", "success"}});
            return;
        case services::MessageDatabase::PinResult::Done:
            break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_PIN_SET_RESPONSE, 0, {{"messageId", messageId}, {"status", "success"}});

    QJsonObject told{ {"channelId", channelId}, {"messageId", messageId}, {"pinned", pin} };
    if (pin) {
        told["pinnedBy"] = QString::number(actorId);
        told["pinnedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    }
    ctx.messageController.broadcastToChannel(told, MAGIC_PIN_BROADCAST, channelId.toULongLong());
    if (pin) ctx.messageController.postPinNotice(channelId, actorId, client.user.username(), messageId);

    // Which message, never what it says.
    const uint64_t place = auditPlaceOf(ctx, channelId.toULongLong());
    recordAudit(ctx, actorId, pin ? model::audit::MessagePin : model::audit::MessageUnpin, model::AuditTarget::Channel,
                place, { {"name", ctx.messageController.itemName(place, false)}, {"messageId", messageId} });
}

void ChatHandler::handlePinList(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PIN_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString given = obj.value("channelId").toString();
    if (!isMessageId(given)) {
        secureLayer->sendSecure(clientSocket, MAGIC_PIN_LIST_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }
    const QString channelId = QString::number(given.toULongLong());

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_PIN_LIST_RESPONSE)) return;
    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_PIN_LIST_RESPONSE, 1, {{"channelId", channelId}, {"error", "FORBIDDEN"}});
        return;
    }

    // A page at a time, newest pin first: a channel may pin as many as it
    // likes. The next page starts after the last one of the page before,
    // named by when it was pinned and its id; a first page also says how
    // many there are.
    QDateTime beforeAt;
    QString beforeId;
    if (obj.contains("beforeAt") || obj.contains("beforeId")) {
        beforeAt = QDateTime::fromString(obj.value("beforeAt").toString(), Qt::ISODateWithMs);
        beforeId = obj.value("beforeId").toString();
        if (!beforeAt.isValid() || !isMessageId(beforeId)) {
            secureLayer->sendSecure(clientSocket, MAGIC_PIN_LIST_RESPONSE, 1, {{"channelId", channelId}, {"error", "INVALID_FORMAT"}});
            return;
        }
    }

    static constexpr int kPinPage = 50;
    bool more = false;
    auto messages = ctx.messageController.pinnedMessages(channelId, kPinPage, beforeAt, beforeId, &more);
    QJsonObject answer{
        {"status", "success"},
        {"channelId", channelId},
        {"messages", messagesToJson(ctx, messages, userId)},
        {"more", more},
        {"first", !beforeAt.isValid()},
    };
    if (!beforeAt.isValid()) answer["total"] = ctx.messageController.pinnedCount(channelId);

    secureLayer->sendSecure(clientSocket, MAGIC_PIN_LIST_RESPONSE, 0, answer);
}

void ChatHandler::handleReactionSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REACTION_SET_RESPONSE)) return;
    namespace ex = model::expressions;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString messageId = obj.value("messageId").toString();
    const QString key = obj.value("key").toString();
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["messageId"] = messageId;
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_REACTION_SET_RESPONSE, 1, extra);
    };
    if (!isMessageId(messageId) || !obj.value("on").isBool()) { fail("MISSING_FIELDS"); return; }
    const bool on = obj.value("on").toBool();
    const bool everyones = obj.value("all").toBool(false);
    // Taking one off for everyone needs no more than that it is there to take:
    // an emoji a reaction was made with may be one no longer allowed.
    if (everyones ? (on || key.isEmpty() || key.size() > 64) : !ex::isReactionKey(key)) { fail("BAD_KEY"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_REACTION_SET_RESPONSE)) return;

    if (everyones) {
        handleReactionClear(messageId, key, userId, clientSocket, secureLayer);
        return;
    }
    // Reacting is writing: not before agreeing to the rules.
    if (on && ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }

    // One of the server's emoji, and only while it is there. Taking a
    // reaction back always works, whatever became of its emoji.
    if (on) {
        if (const quint64 custom = ex::customReactionId(key)) {
            const auto kind = ctx.userDatabase.expressionKind(custom);
            if (!kind || *kind != ex::Kind::Emoji) { fail("BAD_KEY"); return; }
        }
    }

    // A message in a channel one cannot see is one that is not there.
    const QString channelId = ctx.messageController.getChannelIdForMessage(messageId);
    if (channelId.isEmpty() || !hasChannelPermission(ctx, userId, channelId, ViewChannel)) {
        fail("MESSAGE_NOT_FOUND");
        return;
    }

    // Adding one is writing; a time-out or a lock stops it. Taking one's own
    // back stays possible: it only removes.
    if (on) {
        const QString held = interactionRefusal(ctx, userId, channelId);
        if (!held.isEmpty()) { fail(held.toLatin1().constData()); return; }
    }

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messageController.setReaction(messageId, key, userId, on, ex::kMaxReactionsPerMessage,
                                                            ex::kMaxOwnReactionsPerMessage, &where);
    if (result == Result::NotFound) { fail("MESSAGE_NOT_FOUND"); return; }
    if (result == Result::Full) { fail("REACTION_LIMIT", QJsonObject{ {"max", ex::kMaxReactionsPerMessage} }); return; }
    if (result == Result::OwnFull) { fail("TOO_MANY_OWN_REACTIONS", QJsonObject{ {"max", ex::kMaxOwnReactionsPerMessage} }); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_REACTION_SET_RESPONSE, 0, { {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key},
        {"userId", QString::number(userId)}, {"on", on} }, MAGIC_REACTION_BROADCAST, where.toULongLong());

    // A reaction added is something reflexes listen for; one taken back is not.
    if (on && ctx.reflexes) ctx.reflexes->reactionAdded(userId, where.toULongLong(), messageId.toULongLong(), key);
}

void ChatHandler::handleReactionClear(const QString& messageId, const QString& key, uint64_t actorId,
                                      SocketType clientSocket, SecureLayer* secureLayer) {
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_REACTION_SET_RESPONSE, 1, {{"messageId", messageId}, {"error", error}});
    };

    // A moderator's, in the message's own channel; one they cannot see is not there.
    const QString channelId = ctx.messageController.getChannelIdForMessage(messageId);
    const quint64 perms = channelId.isEmpty() ? 0 : channelPermissions(ctx, actorId, channelId);
    if (!hasPermission(perms, ViewChannel)) { fail("MESSAGE_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageMessages)) { fail("FORBIDDEN"); return; }

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messageController.clearReaction(messageId, key, &where);
    if (result == Result::NotFound) { fail("MESSAGE_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_REACTION_SET_RESPONSE, 0, { {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key}, {"cleared", true} },
        MAGIC_REACTION_BROADCAST, where.toULongLong());

    // Other people's reactions, taken off: on the record, as other moderation is.
    const uint64_t place = auditPlaceOf(ctx, where.toULongLong());
    recordAudit(ctx, actorId, model::audit::MessageReactionClear, model::AuditTarget::Channel, place,
                { {"name", ctx.messageController.itemName(place, false)}, {"messageId", messageId}, {"key", key} });
}

void ChatHandler::handleSearch(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SEARCH_RESPONSE)) return;

    static constexpr int kMaxChannels = 200;
    static constexpr int kMaxPeople   = 25;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    // Echoed, so the client can tell the answer to its latest query from older ones.
    const int requestId = obj.value("requestId").toInt();
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["requestId"] = requestId;
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_SEARCH_RESPONSE, 1, extra);
    };

    // Ids as the protocol sends them, each a real one, and not too many.
    auto idList = [](const QJsonValue& v, int max, std::vector<uint64_t>& out) {
        if (v.isUndefined() || v.isNull()) return true;
        if (!v.isArray() || v.toArray().size() > max) return false;
        for (const QJsonValue& e : v.toArray()) {
            const QString s = e.toString();
            if (!isMessageId(s)) return false;
            out.push_back(s.toULongLong());
        }
        return true;
    };

    services::SearchIndex::Query query;
    query.text = obj.value("text").toString();
    std::vector<uint64_t> wanted;
    if (query.text.size() > 4 * search::kMaxQueryChars
        || !idList(obj.value("channelIds"), kMaxChannels, wanted)
        || !idList(obj.value("authorIds"), kMaxPeople, query.authors)
        || !idList(obj.value("mentionIds"), kMaxPeople, query.mentions)) {
        fail("BAD_QUERY");
        return;
    }

    query.has = static_cast<uint8_t>(obj.value("has").toInt() & (search::HasLink | search::HasImage
                                                                  | search::HasFile | search::HasVideo));
    if (obj.value("pinned").isBool()) query.pinned = obj.value("pinned").toBool();
    // Milliseconds since the epoch, within what a date can be: anything wider
    // does not fit the integer it becomes.
    const auto millis = [](const QJsonValue& v) -> std::optional<int64_t> {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 1e15) return std::nullopt;
        return static_cast<int64_t>(d);
    };
    if (const auto after = millis(obj.value("after")))   query.afterMs  = *after;
    if (const auto before = millis(obj.value("before"))) query.beforeMs = *before;
    const QString olderThan = obj.value("olderThan").toString();
    if (isMessageId(olderThan)) query.olderThan = olderThan.toULongLong();
    query.limit = search::kPageSize;

    // Something to look for: a query of nothing would list every message.
    const bool filtered = !query.authors.empty() || !query.mentions.empty() || query.has != 0
                       || query.pinned.has_value() || obj.value("after").isDouble() || obj.value("before").isDouble();
    if (search::terms(query.text).isEmpty() && !filtered) {
        fail("EMPTY_QUERY");
        return;
    }

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.searchLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_SEARCH_RESPONSE)) return;

    // Only where they may read, decided now. A channel asked for that they
    // may not read, or that is not there, is the same: nothing is in it.
    // Those asked for, each looked at once; else every channel, and a thread
    // is read where its channel is, so the threads are never listed.
    if (!wanted.empty()) {
        for (uint64_t channel : wanted)
            if (ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
    } else {
        for (uint64_t channel : ctx.messageController.topLevelChannels())
            if (ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
        query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };
    }

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.search(query);
    if (!found) {
        fail("INDEXING", QJsonObject{ {"progress", index.progress()} });
        return;
    }

    sendFound(clientSocket, secureLayer, MAGIC_SEARCH_RESPONSE, requestId, *found, query, userId);
}

void ChatHandler::handleInbox(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INBOX_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    // Echoed, so the client can tell the answer to its latest question from older ones.
    const int requestId = obj.value("requestId").toInt();
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["requestId"] = requestId;
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_INBOX_RESPONSE, 1, extra);
    };

    // Which pings, and the places left out (muted on the asker's device): real ids, not too many.
    const int pings = obj.value("pings").toInt() & search::PingAll;
    const QJsonValue skipped = obj.value("skipChannelIds");
    std::unordered_set<uint64_t> skip;
    if (!skipped.isUndefined() && !skipped.isNull()) {
        if (!skipped.isArray() || skipped.toArray().size() > search::kInboxMaxSkipped) {
            fail("BAD_QUERY");
            return;
        }
        for (const QJsonValue& v : skipped.toArray()) {
            const QString id = v.toString();
            if (!isMessageId(id)) {
                fail("BAD_QUERY");
                return;
            }
            skip.insert(id.toULongLong());
        }
    }
    if (pings == 0) {
        fail("EMPTY_QUERY");
        return;
    }

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.searchLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_INBOX_RESPONSE)) return;

    // Whom it pings: the asker, their roles as the server has them, @everyone.
    services::SearchIndex::Query query;
    services::SearchIndex::Pings wanted;
    if (pings & search::PingYou) wanted.user = userId;
    if (pings & search::PingRoles)
        for (quint64 role : ctx.roles.rolesOf(userId)) wanted.roles.push_back(role);
    wanted.everyone = pings & search::PingEveryone;
    query.pings = std::move(wanted);

    // Never their own, nor anyone they blocked; the last 30 days, a page at a time.
    query.skipAuthors.insert(userId);
    for (const auto& blocked : ctx.services.blocks.blockedBy(userId)) query.skipAuthors.insert(blocked);
    query.afterMs = QDateTime::currentMSecsSinceEpoch() - static_cast<int64_t>(search::kInboxDays) * 24 * 3600 * 1000;

    // Only those since a moment, for how many are new: never further back than the window.
    if (const QJsonValue after = obj.value("after"); after.isDouble()) {
        const double d = after.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 1e15) {
            fail("BAD_QUERY");
            return;
        }
        query.afterMs = std::max<int64_t>(query.afterMs, static_cast<int64_t>(d));
    }
    const QString olderThan = obj.value("olderThan").toString();
    if (isMessageId(olderThan)) query.olderThan = olderThan.toULongLong();
    query.limit = search::kPageSize;

    // Only where they may read, decided now; a skipped channel takes its threads with it.
    for (uint64_t channel : ctx.messageController.topLevelChannels())
        if (!skip.count(channel) && ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
    query.notChannels = skip;
    query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.search(query);
    if (!found) {
        fail("INDEXING", QJsonObject{ {"progress", index.progress()} });
        return;
    }

    // Reminders of posts not yet confirmed, on the first page and newest first: counted with what is new.
    QJsonArray reminders;
    if (query.olderThan == 0) {
        const auto kept = ctx.messageController.postReminders(userId, query.afterMs, search::kPageSize);
        QVector<int64_t> ids;
        for (const auto& r : kept)
            if (!skip.count(r.channelId) && ctx.messageController.canView(userId, r.channelId)) ids.append(static_cast<int64_t>(r.messageId));
        std::vector<Message> posts;
        for (Message& m : ctx.messageController.returnMessagesByIds(ids))
            if (!m.deleted()) posts.push_back(std::move(m));
        const QJsonArray shown = messagesToJson(ctx, posts, userId);
        for (const QJsonValue& v : shown) {
            const QString id = v.toObject().value("id").toString();
            for (const auto& r : kept)
                if (QString::number(r.messageId) == id) reminders.append(QJsonObject{ {"message", v}, {"at", static_cast<double>(r.atMs)} });
        }
    }

    sendFound(clientSocket, secureLayer, MAGIC_INBOX_RESPONSE, requestId, *found, query, userId, reminders);
}

void ChatHandler::sendFound(SocketType clientSocket, SecureLayer* secureLayer, quint32 magic, int requestId,
                            const services::SearchIndex::Result& found, const services::SearchIndex::Query& where,
                            uint64_t userId, const QJsonArray& reminders) {
    // In the order found; any deleted between the query and now are left out.
    QVector<int64_t> ids;
    for (uint64_t id : found.ids) ids.append(static_cast<int64_t>(id));
    std::vector<Message> fetched = ctx.messageController.returnMessagesByIds(ids);
    QHash<QString, size_t> at;
    for (size_t i = 0; i < fetched.size(); ++i) at.insert(fetched[i].id(), i);

    std::vector<Message> messages;
    messages.reserve(fetched.size());
    for (uint64_t id : found.ids) {
        const auto it = at.constFind(QString::number(id));
        if (it == at.constEnd()) continue;
        const Message& m = fetched[*it];
        if (m.deleted() || !where.reads(m.channelId().toULongLong())) continue;
        messages.push_back(m);
    }

    // The threads among the places found, so a result in one opens it: each
    // one's in a channel the asker reads, or it would not have been searched.
    QJsonObject threads;
    for (const Message& m : messages) {
        const uint64_t channel = m.channelId().toULongLong();
        if (threads.contains(m.channelId()) || ctx.messageController.parentOf(channel) == 0) continue;
        if (const auto t = ctx.messageController.thread(channel)) threads[m.channelId()] = t->toJson();
    }

    QJsonObject answer{
        {"requestId", requestId},
        {"status", "success"},
        {"total", static_cast<double>(found.total + static_cast<size_t>(reminders.size()))},
        {"more", found.more},
        {"messages", messagesToJson(ctx, messages, userId)},
        {"threads", threads}
    };
    if (!reminders.isEmpty()) answer["reminders"] = reminders;
    secureLayer->sendSecure(clientSocket, magic, 0, answer);
}

void ChatHandler::handleMessageBulkDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QJsonArray idsArray = obj["messageIds"].toArray();
    if (idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_DELETE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    const uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_BULK_DELETE)) return;

    // Each message is judged in the channel it is actually in; the same
    // channel is asked about once.
    QHash<QString, quint64> permsByChannel;
    auto permsIn = [&](const QString& ch) {
        auto it = permsByChannel.constFind(ch);
        if (it == permsByChannel.constEnd()) it = permsByChannel.insert(ch, channelPermissions(ctx, requesterUserId, ch));
        return *it;
    };

    // The channels that lost something are the ones told, and only those:
    // the request's own idea of the channel is not consulted, so nobody can
    // make one channel's readers reload over a deletion somewhere else.
    QSet<QString> touched;
    QHash<QString, int> othersDeleted;

    // Every author, channel and kind from one read, not three per id.
    QVector<int64_t> wanted;
    QSet<int64_t> seenIds;
    for (const auto& v : idsArray) {
        const QString id = v.toString();
        if (!isMessageId(id) || seenIds.contains(id.toLongLong())) continue;
        seenIds.insert(id.toLongLong());
        wanted.append(id.toLongLong());
    }
    const std::vector<Message> stored = ctx.messageController.returnMessagesByIds(wanted);

    for (const Message& m : stored) {
        const QString messageId = m.id();
        const uint64_t authorUserId = m.userId();
        if (authorUserId == 0) continue;

        const QString channel = m.channelId();
        if (channel.isEmpty()) continue;

        const quint64 perms = permsIn(channel);
        if (!hasPermission(perms, ViewChannel)) continue;
        if (authorUserId != requesterUserId && !hasPermission(perms, moderationFor(m.kind()))) continue;
        if (!mayModerateAuthor(ctx, requesterUserId, authorUserId)) continue;

        // The same rule as deleting one: an author takes a post with others'
        // replies in it only where they could moderate those, a moderator only
        // words they outrank, and an author's is on the record.
        const uint64_t channelNumber = channel.toULongLong();
        bool mayTake = true;
        std::vector<model::Thread> othersThreads = threadsTakenBy(ctx, requesterUserId, messageId, channelNumber, authorUserId, mayTake);
        if (!mayTake) continue;
        if (authorUserId == requesterUserId && !othersThreads.empty() && !hasPermission(perms, takesOthersWith(ctx, channelNumber))) continue;

        if (ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete, channel)) {
            touched.insert(channel);
            if (authorUserId != requesterUserId) ++othersDeleted[channel];
            else auditThreadsTaken(ctx, requesterUserId, othersThreads);
        }
    }

    // One entry per channel, for the messages that were not the requester's own.
    for (auto it = othersDeleted.constBegin(); it != othersDeleted.constEnd(); ++it) {
        const uint64_t place = auditPlaceOf(ctx, it.key().toULongLong());
        recordAudit(ctx, requesterUserId, model::audit::MessageBulkDelete, model::AuditTarget::Channel, place,
              { {"name", ctx.messageController.itemName(place, false)}, {"count", it.value()} });
    }

    for (const QString& channel : touched) {
        QJsonObject broadcast;
        broadcast["channelId"] = channel;
        broadcast["hard"]      = ctx.state.hardDelete;
        ctx.messageController.broadcastBulkDelete(broadcast);
    }
}

void ChatHandler::handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const QString givenTarget = obj["targetChannelId"].toString();
    QJsonArray itemsArray = obj["items"].toArray();
    if (!isMessageId(givenTarget) || itemsArray.isEmpty()) return;

    // Stored in the form every message has it, and only somewhere that exists.
    const QString targetChannelId = QString::number(givenTarget.toULongLong());
    if (!ctx.messageController.channelExists(targetChannelId.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    // Moving is managing messages at both ends, and seeing both: a server-wide
    // Manage Messages survives an overwrite that only hides a channel, and
    // must not carry hidden messages out of it or public ones into it. A
    // channel the mover cannot see answers as one that does not exist.
    const uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_BULK_MOVE)) return;
    if (!ctx.messageController.canView(requesterUserId, targetChannelId.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }
    if (!hasChannelPermission(ctx, requesterUserId, targetChannelId, ManageMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // Into a channel that takes plain messages, or a thread: never in among an
    // announcements channel's posts or a forum's, where nothing shows them.
    const uint64_t target = targetChannelId.toULongLong();
    if (ctx.messageController.parentOf(target) == 0 && !model::takesChat(ctx.messageController.channelType(target))) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // Nor into a thread that is archived, or locked to whoever does not manage it: a move is a write there too.
    if (const char* closed = threadWriteRefusal(ctx, target, channelPermissions(ctx, requesterUserId, targetChannelId))) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", closed}});
        return;
    }

    // The messages as stored, not as the request says they read: re-encoded
    // here under the target channel's key, so that moving never lets anyone
    // put words in somebody else's mouth. The content a client sends is not used.
    QVector<int64_t> ids;
    for (const auto& v : itemsArray) {
        const QString id = v.isObject() ? v.toObject()["messageId"].toString() : QString();
        if (!isMessageId(id)) continue;
        const int64_t asNumber = id.toLongLong();
        if (!ids.contains(asNumber)) ids.append(asNumber);
    }

    std::vector<Message> stored = ctx.messageController.returnMessagesByIds(ids);
    // In the order asked for, so the first one decides the source channel.
    std::sort(stored.begin(), stored.end(), [&ids](const Message& a, const Message& b) {
        return ids.indexOf(a.id().toLongLong()) < ids.indexOf(b.id().toLongLong());
    });

    uint32_t targetKey = 0;
    try { targetKey = ctx.messageController.channelKey(targetChannelId.toULongLong()); }
    catch (const std::exception&) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }

    QVector<QPair<QString, QString>> items; // messageId -> its text under the target channel's key
    QString sourceChannelId;
    uint32_t sourceKey = 0;
    for (const Message& m : stored) {
        if (m.deleted()) continue;
        const QString from = m.channelId();
        if (from.isEmpty() || from == targetChannelId) continue;

        // One source channel per move. The broadcast names a single source,
        // so a batch drawn from several would leave clients showing stale
        // history for all but one of them.
        if (sourceChannelId.isEmpty()) {
            if (!ctx.messageController.canView(requesterUserId, from.toULongLong())) {
                secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "CHANNEL_NOT_FOUND"}});
                return;
            }
            if (!hasChannelPermission(ctx, requesterUserId, from, ManageMessages)) {
                secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
                return;
            }
            try { sourceKey = ctx.messageController.channelKey(from.toULongLong()); }
            catch (const std::exception&) { return; }
            sourceChannelId = from;
        }

        if (from != sourceChannelId) continue;
        // Someone else's only if the mover outranks them, as for a delete.
        if (!mayModerateAuthor(ctx, requesterUserId, m.userId())) continue;

        QString moved;
        try {
            const std::string plain = NCCrypt(sourceKey).msgDecrypt(m.content().toStdString());
            moved = QString::fromStdString(NCCrypt(targetKey).msgEncrypt(plain));
        } catch (const std::exception&) {
            continue;
        }
        if (!isAcceptableChatContent(moved)) continue;
        items.push_back({ m.id(), moved });
    }
    if (items.isEmpty()) return;

    auto movedIds = ctx.messageController.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;

    const uint64_t fromPlace = auditPlaceOf(ctx, sourceChannelId.toULongLong());
    const uint64_t toPlace = auditPlaceOf(ctx, targetChannelId.toULongLong());
    recordAudit(ctx, requesterUserId, model::audit::MessageBulkMove, model::AuditTarget::Channel, fromPlace, {
        {"name", ctx.messageController.itemName(fromPlace, false)},
        {"toChannel", QJsonObject{ {"id", QString::number(toPlace)},
                                   {"name", ctx.messageController.itemName(toPlace, false)} }},
        {"count", static_cast<int>(movedIds.size())},
    });

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}

} // namespace synapsys::controller
