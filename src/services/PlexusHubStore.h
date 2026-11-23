/**
 * @file PlexusHubStore.h
 * @brief Where Plexus Hubs are kept (17g-5): the host's hubs in MongoDB, and what a taking-part server keeps in MariaDB.
 *
 * HostStore: the hubs this server hosts, with everything in them, in sealed
 * MongoDB collections (DocSeal.h): hubs, hub_servers, hub_members,
 * hub_channels, hub_posts, hub_reactions, hub_avatars, hub_cards (every card
 * a member had, by its signing key, so posts signed under a superseded key
 * still verify), and since protocol 65 hub_roles (admins and moderators),
 * hub_bans and hub_modacts (the opIds of acts on a hub, kept nine days so a
 * replay is refused). Replies keep their root in `thread` with a seq of their
 * own; a root counts them in `replies`. Post and edit texts are
 * sealed as channel message texts are (ContentCipher.h), bound to their post.
 * History is read by (hub, ch, seq) descending. A document that fails its seal
 * is treated as not there.
 *
 * LocalStore: the hubs hosted elsewhere this server takes part in or is
 * invited to (plexus_hubs: hub id, name, description, counts, channels, state,
 * mayJoin), and which of its own members joined (plexus_hub_members). Rows
 * are sealed (RowSeal.h); a link removed takes its rows with it, an account
 * deleted takes its member rows (both by ON DELETE CASCADE, migration 50).
 *
 * Neither decides anything (services/PlexusHubs.h does). Every call returns
 * false or an empty result on failure, a database out of reach included, and
 * never throws.
 */

#pragma once

#include "../rules/PlexusHubRules.h"

#include <mongocxx/pool.hpp>

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace synapsys::services {

    class UserDatabase;

    namespace plexushub {

        /** @brief One hub this server hosts. */
        struct Hub {
            QString id;
            QString name;
            QString description;
            uint64_t creator = 0;    ///< The member who created it, its owner (17g-6a); 0 once that account is gone.
            qint64 createdAt = 0;

            // Protocol 68 (17g-6d): moving a hub.
            QString creatorFp;       ///< The creator's server; empty for this one (a hub created here, or moved back).
            QJsonArray hosts;        ///< The former hosts, oldest first, as pages carry them (hosts:[{fp, key, next, time, sig}]).
            bool staged = false;     ///< Copied in by a move that has not switched yet: no read path sees it.
        };

        /** @brief One server of a hosted hub: the host itself, one invited, or one taking part. */
        struct ServerRow {
            QString hub;
            QString fp;              ///< 64 lower-case hex digits.
            QString state;           ///< host, invited or member.
            qint64 since = 0;        ///< When it was invited, or took part.
            bool mayJoin = true;     ///< The host's own row only: whether its members may join.
        };

        /** @brief One member of a hosted hub; a member who left keeps the card, so their posts still verify. */
        struct Member {
            QString hub;
            Card card;
            qint64 joinedAt = 0;
            bool left = false;
        };

        /** @brief One reaction on a post. */
        struct Reaction {
            QString emoji;
            QString fp;
            uint64_t userId = 0;
            QByteArray sig;
            qint64 time = 0;
            bool on = true;          ///< false: taken back; kept (with its time) so an older react cannot be replayed.
        };

        /** @brief One post of a hosted hub, its words opened. */
        struct Post {
            QString hub;
            QString channel;
            qint64 seq = 0;
            QString postId;
            QString fp;
            uint64_t userId = 0;
            qint64 time = 0;
            qint64 stored = 0;
            QString text;
            QByteArray sig;
            QByteArray signPub;      ///< The key that signed it (the author's card then).
            bool edited = false;
            qint64 editTime = 0;
            QString editText;
            QByteArray editSig;
            QByteArray editSignPub;
            bool deleted = false;
            qint64 delTime = 0;
            QByteArray delSig;
            QByteArray delSignPub;

            // Protocol 65.
            QString thread;          ///< A reply's root post; empty for a post of the channel.
            int replyCount = 0;      ///< A root: its replies still there.
            qint64 replyLast = 0;    ///< A root: when its newest reply was stored (ms).
            qint64 replySeq = 0;     ///< A root: the last seq a reply took (never shown).
            bool pinned = false;
            qint64 pinnedAt = 0;     ///< When it was pinned (host's clock, ms): the pins' order.
            qint64 pinTime = 0;      ///< The act time of its last pin change: an older pin or unpin is a replay.
            QByteArray pinSig;       ///< The signature of that change (the same act again is done already).
            bool removed = false;    ///< Taken down by a moderator, or with a ban's removePosts: no words kept.
            qint64 removedTime = 0;
            QString removedByFp;
            uint64_t removedByUserId = 0;
            QByteArray removedSig;   ///< Only when one moderator removed this one post.
            QByteArray removedSignPub;

            // Protocol 68: the fingerprint of the former host each signature was made for; empty = the current host.
            QString hostFp;          ///< The post's own signature.
            QString editHostFp;
            QString delHostFp;
            QString removedHostFp;

            // Protocol 66.
            std::vector<FileRef> files;       ///< As posted (signed with the post); a dropped one stays named here.
            std::vector<FileRef> editFiles;   ///< As the latest edit kept them (signed with the edit).

            /** @return The files clients show now: the edit's, or the post's. */
            const std::vector<FileRef>& shownFiles() const { return edited ? editFiles : files; }

            /** @brief Gone for every client: deleted by its author, or removed. */
            bool gone() const { return deleted || removed; }
        };

        /** @brief A member's role in a hosted hub (protocol 65): admin or moderator; nobody else has a row. */
        struct RoleRow {
            QString hub;
            QString fp;
            uint64_t userId = 0;
            QString role;
            QString byFp;            ///< Who gave it; empty for the host's operator.
            uint64_t byUserId = 0;
            qint64 at = 0;
        };

        /** @brief A ban in a hosted hub (protocol 65). */
        struct BanRow {
            QString hub;
            QString fp;
            uint64_t userId = 0;
            QString byFp;            ///< Who banned; empty for the host's operator.
            uint64_t byUserId = 0;
            qint64 at = 0;
        };

        /** @brief A move of a hosted hub to another host, or of one hosted elsewhere to this server (protocol 68). */
        struct MoveRow {
            QString hub;
            QString role;            ///< old (this server hosts it) or target (it comes here).
            QString peer;            ///< The other end: the target, or the old host (64 hex).
            QString state;           ///< asked, copying, switching; the old host's switched while it finishes the switch.
            QString by;              ///< owner or operator.
            QString byFp;            ///< Who asked: the owner's server, empty for the operator.
            uint64_t byUserId = 0;
            QString name;
            QString description;
            int members = 0;         ///< As the old host announced them (the estimate the target's operator sees).
            int posts = 0;
            qint64 bytes = 0;
            QStringList servers;     ///< The hub's servers but the two ends, as announced.
            QStringList unlinked;    ///< Of those, the ones without a link to the target (they leave at the switch).
            QJsonObject counts;      ///< What the copy holds to: the announced estimate, then the frozen counts.
            qint64 done = 0;         ///< Items and chunks copied so far.
            qint64 total = 0;
            qint64 startedAt = 0;    ///< Wall ms.
            QByteArray moved;        ///< The old host's hub/moved body once switched (sent again after a restart).
        };

        /** @brief Where a hub that left a host lives now: (oldFp, hub) -> newFp, for 30 days (protocol 68). */
        struct Pointer {
            QString oldFp;           ///< The host it left (64 hex; this server's own for a hub it hosted).
            QString hub;
            QString newFp;           ///< Where it went (64 hex).
            qint64 at = 0;           ///< Wall ms.
        };

        /** @brief A member's picture as a host keeps it. */
        struct AvatarDoc {
            QString id;              ///< hub:fp:userId.
            QString fp;
            uint64_t userId = 0;
            QString hash;
            QByteArray data;         ///< Base64 of the picture, as the host rebuilt it.
        };

        /** @brief How much of each kind a hosted hub holds, as a move counts it (protocol 68). */
        struct HubCounts {
            qint64 channels = 0, servers = 0, cards = 0, members = 0, roles = 0, bans = 0, posts = 0, replies = 0, pins = 0, reactions = 0,
                   avatars = 0;
        };

        /** @brief A card as one key of a member named it: (server, account, signing key). */
        using CardKey = std::tuple<QString, uint64_t, QByteArray>;

        /**
         * @return @p p as clients see it (the header's post object), its reactions counted and @p viewer's marked mine.
         * @param viewerFp The viewer's server, empty for nobody (mine all false).
         */
        QJsonObject postJson(const Post& p, const std::vector<Reaction>& reactions, const QString& viewerFp, uint64_t viewerUserId);

        /**
         * @class HostStore
         * @brief The hosted hubs, in MongoDB.
         */
        class HostStore {
        public:
            /** @brief Connects with the message database's settings (MSG_DB_HOST, MSG_DB_NAME) and makes the indexes. */
            HostStore();
            ~HostStore();

            HostStore(const HostStore&) = delete;
            HostStore& operator=(const HostStore&) = delete;

            /** @return Whether MongoDB could be reached at start. */
            bool ready() const { return ready_; }

            // Hubs.
            /**
             * @param ok When given, set to whether the database answered (an empty answer then means none, not a failure).
             * @param withStaged Hubs a move is copying in too (protocol 68); every read path leaves them out.
             */
            std::vector<Hub> hubs(bool* ok = nullptr, bool withStaged = false);
            std::optional<Hub> hub(const QString& id, bool* ok = nullptr, bool withStaged = false);
            bool createHub(const Hub& hub, const ServerRow& host, const Channel& lobby);
            /**
             * @brief Deletes the hub and everything in it.
             * @param keepActs The opIds of acts on it stay until they age out (17g-7): a hub that moved away, or a copy of one
             *        that failed here, may come back within their nine days, and an act on it then is still a replay.
             */
            bool deleteHub(const QString& id, bool keepActs = false);

            // Servers.
            std::vector<ServerRow> servers(const QString& hub, bool* ok = nullptr);
            std::optional<ServerRow> server(const QString& hub, const QString& fp, bool* ok = nullptr);
            bool putServer(const ServerRow& row);
            /** @brief Takes a server out of a hub; its members are marked left (their posts stay). */
            bool removeServer(const QString& hub, const QString& fp);
            /** @return Every hub a server is in (any state). */
            std::vector<ServerRow> serverIn(const QString& fp);
            /**
             * @brief A server took a new key (17g-5: hubs are kept): its rows, members, posts, reactions and pictures go under
             *        its new fingerprint. The caller holds the service's op lock.
             */
            bool renameServer(const QString& oldFp, const QString& newFp);

            // Channels.
            std::vector<Channel> channels(const QString& hub, bool* ok = nullptr);
            std::optional<Channel> channel(const QString& hub, const QString& id, bool* ok = nullptr);
            bool putChannel(const QString& hub, const Channel& channel);
            /** @brief Deletes a channel, its posts and their reactions. */
            bool removeChannel(const QString& hub, const QString& id);
            /** @return Whether a channel holds a post or reply still there (neither deleted nor removed); nothing on failure. */
            std::optional<bool> channelHoldsPosts(const QString& hub, const QString& id);
            /** @return The next seq of a channel, taken (its last moves on); nothing on failure. */
            std::optional<qint64> takeSeq(const QString& hub, const QString& channel);

            // Members.
            int memberCount(const QString& hub);
            /** @return How many joined members each server has in @p hub. */
            QHash<QString, int> membersPerServer(const QString& hub);
            std::optional<Member> member(const QString& hub, const QString& fp, uint64_t userId, bool* ok = nullptr);
            /** @return Joined members, ordered by server then account, from @p offset. */
            std::vector<Member> members(const QString& hub, int offset, int limit);
            /** @return The cards of the given authors, left or not. */
            std::vector<Member> cardsOf(const QString& hub, const QSet<std::pair<QString, uint64_t>>& who);
            /** @return The cards that named these keys of these members, current or superseded. */
            std::vector<Card> cardsByKey(const QString& hub, const std::vector<CardKey>& keys);
            /** @brief Writes a member (a join, or a rejoin over a left one) with the picture @p avatar (empty for none). */
            bool putMember(const Member& member, const QByteArray& avatar);
            bool setLeft(const QString& hub, const QString& fp, uint64_t userId);
            /** @return The joined member of server @p fp whose card names @p username; nothing for none. */
            std::optional<Member> memberNamed(const QString& hub, const QString& fp, const QString& username);
            /** @brief Deletes a member's document (an account deleted at home with its posts) and its picture. */
            bool deleteMember(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Deletes a member's picture. */
            bool deleteAvatar(const QString& hub, const QString& fp, uint64_t userId);
            /** @return How many member documents server @p fp has in @p hub, left ones too; -1 on failure. */
            int memberDocsOf(const QString& hub, const QString& fp);
            /**
             * @brief Deletes up to @p max left members of server @p fp in @p hub that left no trace (no post, reaction, removal or
             *        ban): document, cards and picture.
             * @return How many went; -1 on failure.
             */
            int pruneLeft(const QString& hub, const QString& fp, int max);
            /**
             * @brief Keeps at most @p max cards of a member: beyond that, the oldest that signed no post, edit, deletion or removal
             *        still kept go; the card with key @p keep always stays. A card that signed one is never dropped.
             */
            bool trimCards(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& keep, int max);
            /** @return A member's picture if @p hash is the one kept; nothing otherwise. */
            std::optional<QByteArray> avatar(const QString& hub, const QString& fp, uint64_t userId, const QString& hash);
            /** @return The accounts of server @p fp joined to @p hub (not left). */
            std::vector<uint64_t> memberIdsOf(const QString& hub, const QString& fp);
            /** @return Every hub @p fp's member @p userId is in, left or not. */
            std::vector<QString> hubsOfMember(const QString& fp, uint64_t userId);

            // Posts.
            std::optional<Post> post(const QString& hub, const QString& postId);
            /** @return false when a post of that id is there already, or on failure (@p duplicate tells which). */
            bool insertPost(const Post& post, bool* duplicate);
            /** @brief Writes a post's edit, deletion, removal and pin as @p post has them. */
            bool savePost(const Post& post);
            /**
             * @return Up to @p limit posts of a channel below @p before (0: the newest), newest first; with @p thread, that
             *         thread's replies instead (the channel's own history never holds a reply).
             */
            std::vector<Post> history(const QString& hub, const QString& channel, qint64 before, int limit, const QString& thread = QString());
            /** @return The posts of @p hub with these ids (at most 100), in no order; those not there or failing their seal left out. */
            std::vector<Post> posts(const QString& hub, const std::vector<QString>& postIds);
            /**
             * @brief Calls @p visit for the newest @p limit posts and replies of @p hub still there, oldest of them first, words
             *        opened (the search index's build, protocol 66).
             * @return false when the store could not be read.
             */
            bool eachPostForIndex(const QString& hub, int limit, const std::function<void(const Post&)>& visit);
            /**
             * @brief Deletes every post of an author in @p hub (and the reactions on them); a root others replied under stays as an
             *        unsigned removed stub (by @p hostFp, account 0), so its thread stays readable; threads they replied in are
             *        counted again.
             * @return The channels that lost one.
             */
            QSet<QString> deletePostsOf(const QString& hub, const QString& fp, uint64_t userId, const QString& hostFp);

            // Threads and pins (protocol 65).
            /**
             * @brief Takes a root's next reply seq: its replies' seq, count and last move on (a checked compare-and-set).
             * @param root Set to the root as written.
             */
            std::optional<qint64> takeReplySeq(const QString& hub, const QString& rootPostId, qint64 storedMs, Post* root);
            /** @brief Counts a root's replies that are still there again (after one went). @param root Set to the root as written. */
            bool recountReplies(const QString& hub, const QString& rootPostId, Post* root);
            /** @return Roots of a channel with replies, newest reply first, below @p before (replies.last ms; 0: the newest). */
            std::vector<Post> threads(const QString& hub, const QString& channel, qint64 before, int limit);
            /** @return Pinned posts of a channel, newest pin first, from @p offset. */
            std::vector<Post> pins(const QString& hub, const QString& channel, int offset, int limit);
            /** @return How many posts of a channel are pinned; -1 on failure. */
            int pinCount(const QString& hub, const QString& channel);
            /** @brief What a ban's removePosts did. */
            struct Removal {
                int count = 0;              ///< Posts removed.
                std::vector<Post> shown;    ///< The first kMaxRemoveEvents of them as clients now see them (for events).
                std::vector<Post> roots;    ///< The roots of threads they replied in, counted again.
            };

            /**
             * @brief Marks every post of an author in @p hub removed (a ban's removePosts), in batches, without opening their words:
             *        words, pins, the reactions on them and the author's reactions on others' posts go.
             */
            Removal removePostsOf(const QString& hub, const QString& fp, uint64_t userId, const QString& byFp, uint64_t byUserId,
                                            qint64 time);

            // Roles, bans, acts on hubs (protocol 65).
            std::vector<RoleRow> roles(const QString& hub);
            std::optional<RoleRow> role(const QString& hub, const QString& fp, uint64_t userId);
            bool putRole(const RoleRow& row);
            bool deleteRole(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Drops the roles of every member of server @p fp in @p hub (the server left). */
            bool deleteRolesOf(const QString& hub, const QString& fp);
            /** @return The hub's bans, newest first, at most @p limit from @p offset (protocol 69: the roles answer's bansOffset). */
            std::vector<BanRow> bans(const QString& hub, int limit, int offset = 0);
            /** @return How many bans the hub holds; -1 on failure. */
            int banCount(const QString& hub);
            /** @return The ban of (fp, userId), with who set it; nothing for none or on failure (@p ok). */
            std::optional<BanRow> ban(const QString& hub, const QString& fp, uint64_t userId, bool* ok = nullptr);
            /** @return Whether (fp, userId) is banned; nothing on failure. */
            std::optional<bool> banned(const QString& hub, const QString& fp, uint64_t userId);
            bool putBan(const BanRow& row);
            bool deleteBan(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Drops every ban of (fp, userId) in every hub hosted here (the account is deleted). */
            bool deleteBansOf(const QString& fp, uint64_t userId);
            /**
             * @brief Looks up an act's opId and, with @p keep, keeps it (with the hash of its signature) for kModActLifeMs.
             * @return 1 when it is new (kept, with @p keep), 0 when the same act was kept already, -1 when the opId was taken by
             *         another act, -2 on failure.
             */
            int modAct(const QString& hub, const QString& opId, const QByteArray& sig, qint64 at, bool keep);
            /** @brief Drops kept opIds older than @p before (ms). */
            void sweepModActs(qint64 before);

            // Reactions.
            /** @return The reactions on these posts that are on, by postId (a reply's seq is its thread's, so never by seq). */
            std::map<QString, std::vector<Reaction>> reactions(const QString& hub, const std::vector<QString>& postIds);
            /** @return A member's reaction (on or taken back) with one emoji on a post; nothing when there was none; -1 time on failure. */
            std::optional<Reaction> reaction(const Post& post, const QString& fp, uint64_t userId, const QString& emoji, bool* failed);
            /** @brief Writes a member's reaction with one emoji on a post, on or taken back, over the one before. */
            bool putReaction(const Post& post, const Reaction& reaction);
            /** @return How many distinct emoji a post carries (reactions on); -1 on failure. */
            int distinctEmoji(const Post& post);
            /** @return How many reaction documents (on or taken back) one member keeps on a post; -1 on failure. */
            int reactionDocsOf(const Post& post, const QString& fp, uint64_t userId);
            /** @brief Drops reactions taken back with an act time before @p before (ms): a react older than that is refused anyway. */
            void sweepTakenBack(qint64 before);
            bool deleteReactionsOf(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Deletes every reaction on a post (a deleted post keeps none). */
            bool deleteReactionsOn(const Post& post);

            // Moving a hub (protocol 68).
            std::vector<MoveRow> moves(bool* ok = nullptr);
            bool putMove(const MoveRow& row);
            bool deleteMove(const QString& hub);
            std::vector<Pointer> pointers(bool* ok = nullptr);
            bool putPointer(const Pointer& p);
            bool deletePointer(const QString& oldFp, const QString& hub);
            /** @brief Drops pointers older than @p before (ms). @return How many went. */
            int sweepPointers(qint64 before);

            /** @return How much of each kind @p hub holds; nothing on failure. */
            std::optional<HubCounts> counts(const QString& hub);
            /** @return The documents a hub keeps for its files' estimate: posts and replies. -1 on failure. */
            qint64 postCount(const QString& hub);

            /**
             * @brief One page of a hub's documents in their id order, after @p after (empty: from the first), for a move's copy.
             * @param last Set to the id of the last one read (the next page's @p after), empty when none was.
             * @return false when the store could not be read.
             */
            bool cardsPage(const QString& hub, const QString& after, int limit, std::vector<Card>* out, QString* last);
            bool membersPage(const QString& hub, const QString& after, int limit, std::vector<Member>* out, QString* last);
            bool bansPage(const QString& hub, const QString& after, int limit, std::vector<BanRow>* out, QString* last);
            bool postsPage(const QString& hub, const QString& after, int limit, std::vector<Post>* out, QString* last);
            /** @param out (postId, reaction) pairs, taken back ones too. */
            bool reactionsPage(const QString& hub, const QString& after, int limit, std::vector<std::pair<QString, Reaction>>* out, QString* last);
            /** @return The first picture of @p hub whose id is @p from or after it (@p inclusive) or after it; nothing for none, or on failure (@p ok). */
            std::optional<AvatarDoc> avatarFrom(const QString& hub, const QString& from, bool inclusive, bool* ok);

            /** @brief A hub a move copies in: kept apart (staged) until openStaged(). */
            bool createStaged(const Hub& hub);
            /** @brief The switch: the staged hub becomes a hub hosted here, with its former hosts @p hosts. */
            bool openStaged(const QString& id, const QJsonArray& hosts);
            /** @brief The hub's owner after its creator's account went (0 for none). */
            bool setCreator(const QString& id, const QString& fp, uint64_t userId);
            /**
             * @brief Writes a copied channel as it was, its last seq too. Channel ids are one namespace for every hub here: a
             *        channel of that id in another hub is never touched (false).
             */
            bool importChannel(const QString& hub, const Channel& channel);
            /** @return Whether a channel of @p id belongs to a hub other than @p hub here (a move's id collision); nothing on failure. */
            std::optional<bool> channelHeldElsewhere(const QString& id, const QString& hub);
            /** @brief Writes a copied card (current or superseded). */
            bool importCard(const QString& hub, const Card& card);
            /** @brief Writes a copied member document (its picture apart: importAvatar()). */
            bool importMember(const Member& member);
            /** @brief Writes a copied post whole: words, edit, deletion or removal, thread, replies, pin, files, hosts. */
            bool importPost(const Post& post);
            bool importAvatar(const QString& hub, const QString& fp, uint64_t userId, const QString& hash, const QByteArray& data);

        private:
            void ensureIndexes();

            std::unique_ptr<mongocxx::pool> pool_;
            std::string dbName_;
            bool ready_ = false;
        };

        /** @brief A hub hosted elsewhere this server takes part in, or is invited to. */
        struct Taken {
            quint64 linkId = 0;
            QString hub;
            QString state;          ///< invited or member.
            QString name;
            QString description;
            int servers = 0;
            int members = 0;
            QJsonArray channels;
            bool mayJoin = true;
            qint64 invitedAt = 0;
            qint64 updatedAt = 0;
            QString cardKeys;       ///< hex BLAKE2b-256(own key || host key) the members' cards were issued under; empty before one.
        };

        /** @brief A member of this server in a hub hosted elsewhere. */
        struct LocalMember {
            quint64 linkId = 0;
            QString hub;
            uint64_t userId = 0;
            QString state;          ///< joining or joined.
            qint64 at = 0;
            QByteArray signPub;     ///< The identity signing key the member's card names (32 bytes); empty before one.
        };

        /**
         * @class LocalStore
         * @brief What this server keeps of hubs hosted elsewhere, in MariaDB.
         */
        class LocalStore {
        public:
            explicit LocalStore(UserDatabase& database) : db_(database) {}

            std::vector<Taken> taken();
            std::optional<Taken> taken(quint64 linkId, const QString& hub);
            bool putTaken(const Taken& t);
            /** @brief Drops a hub and this server's members in it. */
            bool dropTaken(quint64 linkId, const QString& hub);
            /** @return How many hubs are taken part in (state member); -1 on failure. */
            int countTaken();
            /** @return How many invites from @p linkId wait for an answer; -1 on failure. */
            int countInvites(quint64 linkId);

            std::vector<LocalMember> members(quint64 linkId, const QString& hub);
            std::optional<LocalMember> member(quint64 linkId, const QString& hub, uint64_t userId);
            bool putMember(const LocalMember& m);
            bool dropMember(quint64 linkId, const QString& hub, uint64_t userId);
            /** @return Every hub hosted elsewhere @p userId joined or is joining. */
            std::vector<LocalMember> membershipsOf(uint64_t userId);

        private:
            UserDatabase& db_;
        };

    }
}
