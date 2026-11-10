/**
 * @file ChannelType.h
 * @brief What kind of channel a channel is, and what each kind may hold.
 * @author SashexSRB
 *
 * Every channel has one type, chosen when it is made and kept for good. A
 * text channel holds messages; each other kind holds what it is for. A
 * channel stored before there were types is a text channel.
 *
 * Not every kind can be made yet: each becomes available once both sides
 * know how to show and keep it. Voice and streaming can be made, placed and
 * given permissions now, and open on a page saying they come later.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include "Role.h"

#include <QString>
#include <QVector>

#include <optional>

namespace synapsys::model {

    /** @brief The kinds of channel there are. */
    enum class ChannelType : quint8 {
        Text,          ///< Messages.
        Announcements, ///< Posts from those allowed to post.
        Forum,         ///< Posts, each with its replies.
        List,          ///< Items to track.
        Docs,          ///< Pages.
        Media,         ///< Pictures, videos and links.
        Calendar,      ///< Events.
        Scheduling,    ///< Finding when people are free.
        Rules,         ///< The server's rules.
        Voice,         ///< Talking; later.
        Streaming,     ///< Screens and cameras, with voice and a chat beside them.
        Roles,         ///< Roles members pick for themselves, in groups; no messages.
    };

    /** @return Every kind, in the order they are offered. */
    inline const QVector<ChannelType>& allChannelTypes() {
        static const QVector<ChannelType> all = {
            ChannelType::Text, ChannelType::Announcements, ChannelType::Forum, ChannelType::List,
            ChannelType::Docs, ChannelType::Media, ChannelType::Calendar, ChannelType::Scheduling,
            ChannelType::Rules, ChannelType::Roles, ChannelType::Voice, ChannelType::Streaming,
        };
        return all;
    }

    /** @return The name a kind is stored and sent by. */
    inline QString channelTypeKey(ChannelType t) {
        switch (t) {
            case ChannelType::Text:          return QStringLiteral("text");
            case ChannelType::Announcements: return QStringLiteral("announcements");
            case ChannelType::Forum:         return QStringLiteral("forum");
            case ChannelType::List:          return QStringLiteral("list");
            case ChannelType::Docs:          return QStringLiteral("docs");
            case ChannelType::Media:         return QStringLiteral("media");
            case ChannelType::Calendar:      return QStringLiteral("calendar");
            case ChannelType::Scheduling:    return QStringLiteral("scheduling");
            case ChannelType::Rules:         return QStringLiteral("rules");
            case ChannelType::Voice:         return QStringLiteral("voice");
            case ChannelType::Streaming:     return QStringLiteral("streaming");
            case ChannelType::Roles:         return QStringLiteral("roles");
        }
        return QStringLiteral("text");
    }

    /** @return The kind @p key names, or nothing for a name that is none. */
    inline std::optional<ChannelType> channelTypeFromKey(const QString& key) {
        for (ChannelType t : allChannelTypes())
            if (channelTypeKey(t) == key) return t;
        return std::nullopt;
    }

    /**
     * @return The kind a stored or received channel is: what @p key names,
     *         and text for a channel from before types, which has none.
     */
    inline ChannelType storedChannelType(const QString& key) {
        return channelTypeFromKey(key).value_or(ChannelType::Text);
    }

    /** @return Whether channels of kind @p t can be made now. */
    inline bool canCreateChannelType(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Forum
            || t == ChannelType::List || t == ChannelType::Docs || t == ChannelType::Media || t == ChannelType::Calendar
            || t == ChannelType::Scheduling
            || t == ChannelType::Rules || t == ChannelType::Roles || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @return Whether a channel of kind @p t holds messages: read, reacted to, pinned, searched.
     *
     * An announcements channel's messages are its posts, each with a thread
     * for its comments; a forum's likewise, each with a thread for its replies;
     * a media channel's are its pictures, videos and links, each with a thread
     * for its comments. A voice channel keeps a chat below its rooms, a streaming
     * channel one beside its streams.
     */
    inline bool holdsMessages(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Forum
            || t == ChannelType::Media || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @return Whether a channel of kind @p t is shown as its messages, one after another: text,
     *         announcements, and a voice or streaming channel's chat. A forum and a media channel hold messages
     *         too, but show them as posts and a gallery, from requests of their own.
     */
    inline bool listsMessages(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Voice
            || t == ChannelType::Streaming;
    }

    /**
     * @return Whether anyone may write a message straight into a channel of kind @p t:
     *         text, a voice or streaming channel's chat, and cards. An announcements channel or a forum takes posts, a media channel
     *         items; their threads take comments and replies.
     */
    inline bool takesChat(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @return The call permissions that mean something in a channel of kind @p t.
     *
     * A voice channel is sound only, with rooms: screens and cameras belong
     * to streaming channels, which have no rooms and so none of the ways of
     * talking across them. Other kinds hold no calls.
     */
    inline quint64 callPermissionsIn(ChannelType t) {
        switch (t) {
            case ChannelType::Voice:
                return kCallPermissions & ~Camera;  // A screen is shared with one's room; cameras stay in streaming channels.
            case ChannelType::Streaming:
                return Connect | Speak | UseVoiceActivity | MoveMembers | MuteMembers | DeafenMembers | ShareScreen | Camera;
            default:
                return 0;
        }
    }

    /** @return Whether a channel of kind @p t holds calls. */
    inline bool holdsCalls(ChannelType t) {
        return t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @brief What @p held comes to in a channel of kind @p t.
     *
     * A call permission counts only in the kinds callPermissionsIn() gives it to.
     *
     * A channel without messages lets nobody send, attach, ping, pin or
     * move messages there, whatever roles say, administrators included.
     * Administrator stands for every bit in hasPermission(), so it goes too;
     * what it allows is already spelled out bit by bit in what a channel's
     * permissions are worked out to, and the rest of that stays.
     *
     * A docs channel keeps attaching, its pages carry files, and sending:
     * commenting on a page and suggesting a change to it. A list keeps
     * all but pinning: its items' comments are threads of its, which take
     * what any thread takes, and voting is sending. A calendar keeps sending,
     * moderating and attaching, as a list does: an event's discussion is a
     * thread of it, and a moderator must be able to clear it up. A scheduling
     * channel keeps sending: saying when one is free is what it is there.
     */
    inline quint64 permissionsIn(ChannelType t, quint64 held) {
        held &= ~(kCallPermissions & ~callPermissionsIn(t));
        if (holdsMessages(t)) return held;

        quint64 messaging = SendMessages | AttachFiles | MentionEveryone | ManageMessages | PinMessages;
        if (t == ChannelType::Docs) messaging &= ~(AttachFiles | SendMessages);
        if (t == ChannelType::List) messaging = PinMessages;
        if (t == ChannelType::Calendar) messaging = PinMessages | MentionEveryone;
        if (t == ChannelType::Scheduling) messaging &= ~SendMessages;

        return held & ~(messaging | Administrator);
    }

    /** @return What starting an item takes in a channel of kind @p t; 0 for a kind that holds none. */
    inline quint64 createPermission(ChannelType t) {
        switch (t) {
            case ChannelType::Announcements: return CreateAnnouncements;
            case ChannelType::Forum:         return CreateForumPosts;
            case ChannelType::List:          return CreateListItems;
            case ChannelType::Docs:          return CreatePages;
            case ChannelType::Media:         return CreateMedia;
            case ChannelType::Calendar:
            case ChannelType::Scheduling:    return CreateEvents;
            default:                         return 0;
        }
    }

    /** @return What changing, deleting or settling other people's items takes in a channel of kind @p t; 0 for none. */
    inline quint64 managePermission(ChannelType t) {
        switch (t) {
            case ChannelType::Announcements: return ManageAnnouncements;
            case ChannelType::Forum:         return ManageForumPosts;
            case ChannelType::List:          return ManageListItems;
            case ChannelType::Docs:          return ManagePages;
            case ChannelType::Media:         return ManageMedia;
            case ChannelType::Calendar:
            case ChannelType::Scheduling:    return ManageEvents;
            default:                         return 0;
        }
    }
}
