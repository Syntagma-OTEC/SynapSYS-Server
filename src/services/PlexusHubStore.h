/**
 * @file PlexusHubStore.h
 * @brief Where Plexus Hubs are kept (17g-5): the host's hubs in MongoDB, and what a taking-part server keeps in MariaDB.
 *
 * HostStore: the hubs this server hosts, with everything in them, in sealed
 * MongoDB collections (DocSeal.h): hubs, hub_servers, hub_members,
 * hub_channels, hub_posts, hub_reactions, hub_avatars, hub_cards (every card
 * a member had, by its signing key, so posts signed under a superseded key
 * still verify). Post and edit texts are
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

#include "PlexusHubRules.h"

#include <mongocxx/pool.hpp>

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>

#include <cstdint>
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
            uint64_t creator = 0;    ///< The member of this server who created it: its only hub admin in 17g-5.
            qint64 createdAt = 0;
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
            std::vector<Hub> hubs();
            std::optional<Hub> hub(const QString& id);
            bool createHub(const Hub& hub, const ServerRow& host, const Channel& lobby);
            /** @brief Deletes the hub and everything in it. */
            bool deleteHub(const QString& id);

            // Servers.
            std::vector<ServerRow> servers(const QString& hub);
            std::optional<ServerRow> server(const QString& hub, const QString& fp);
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
            std::vector<Channel> channels(const QString& hub);
            std::optional<Channel> channel(const QString& hub, const QString& id);
            bool putChannel(const QString& hub, const Channel& channel);
            /** @brief Deletes a channel, its posts and their reactions. */
            bool removeChannel(const QString& hub, const QString& id);
            /** @return The next seq of a channel, taken (its last moves on); nothing on failure. */
            std::optional<qint64> takeSeq(const QString& hub, const QString& channel);

            // Members.
            int memberCount(const QString& hub);
            /** @return How many joined members each server has in @p hub. */
            QHash<QString, int> membersPerServer(const QString& hub);
            std::optional<Member> member(const QString& hub, const QString& fp, uint64_t userId);
            /** @return Joined members, ordered by server then account, from @p offset. */
            std::vector<Member> members(const QString& hub, int offset, int limit);
            /** @return The cards of the given authors, left or not. */
            std::vector<Member> cardsOf(const QString& hub, const QSet<std::pair<QString, uint64_t>>& who);
            /** @return The cards that named these keys of these members, current or superseded. */
            std::vector<Card> cardsByKey(const QString& hub, const std::vector<CardKey>& keys);
            /** @brief Writes a member (a join, or a rejoin over a left one) with the picture @p avatar (empty for none). */
            bool putMember(const Member& member, const QByteArray& avatar);
            bool setLeft(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Deletes a member's document (an account deleted at home with its posts) and its picture. */
            bool deleteMember(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Deletes a member's picture. */
            bool deleteAvatar(const QString& hub, const QString& fp, uint64_t userId);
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
            /** @brief Writes a post's edit or deletion as @p post has it. */
            bool savePost(const Post& post);
            /** @return Up to @p limit posts of a channel below @p before (0: the newest), newest first. */
            std::vector<Post> history(const QString& hub, const QString& channel, qint64 before, int limit);
            /** @brief Deletes every post of an author in @p hub (and the reactions on them). @return The channels that lost one. */
            QSet<QString> deletePostsOf(const QString& hub, const QString& fp, uint64_t userId);

            // Reactions.
            /** @return The reactions on these posts of one channel that are on, by seq. */
            std::map<qint64, std::vector<Reaction>> reactions(const QString& hub, const QString& channel, const std::vector<qint64>& seqs);
            /** @return A member's reaction (on or taken back) with one emoji on a post; nothing when there was none; -1 time on failure. */
            std::optional<Reaction> reaction(const Post& post, const QString& fp, uint64_t userId, const QString& emoji, bool* failed);
            /** @brief Writes a member's reaction with one emoji on a post, on or taken back, over the one before. */
            bool putReaction(const Post& post, const Reaction& reaction);
            /** @return How many distinct emoji a post carries (reactions on); -1 on failure. */
            int distinctEmoji(const Post& post);
            bool deleteReactionsOf(const QString& hub, const QString& fp, uint64_t userId);
            /** @brief Deletes every reaction on a post (a deleted post keeps none). */
            bool deleteReactionsOn(const Post& post);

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
