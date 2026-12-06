/**
 * @file ChannelType.h
 * @brief What kind of channel a channel is, and what each kind may hold.
 * @author SashexSRB
 *
 * A channel's type is fixed when it is made; one stored without a type is a text channel. Kept byte-identical on both sides.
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
        Voice,         ///< Talking, in rooms.
        Streaming,     ///< Screens and cameras, with voice and a chat beside them.
        Roles,         ///< Roles members pick for themselves, in groups; no messages.
    };

    /** @brief Every kind, in the order they are offered. */
    inline const QVector<ChannelType>& allChannelTypes() {
        static const QVector<ChannelType> all = {
            ChannelType::Text, ChannelType::Announcements, ChannelType::Forum, ChannelType::List,
            ChannelType::Docs, ChannelType::Media, ChannelType::Calendar, ChannelType::Scheduling,
            ChannelType::Rules, ChannelType::Roles, ChannelType::Voice, ChannelType::Streaming,
        };
        return all;
    }

    /** @brief The name a kind is stored and sent by. */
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

    /** @brief The kind @p key names, or nothing for a name that is none. */
    inline std::optional<ChannelType> channelTypeFromKey(const QString& key) {
        for (ChannelType t : allChannelTypes())
            if (channelTypeKey(t) == key) return t;
        return std::nullopt;
    }

    /** @brief The kind a stored or received channel is: what @p key names, or text for one stored without a type. */
    inline ChannelType storedChannelType(const QString& key) {
        return channelTypeFromKey(key).value_or(ChannelType::Text);
    }

    /** @brief Whether channels of kind @p t can be made. */
    inline bool canCreateChannelType(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Forum
            || t == ChannelType::List || t == ChannelType::Docs || t == ChannelType::Media || t == ChannelType::Calendar
            || t == ChannelType::Scheduling
            || t == ChannelType::Rules || t == ChannelType::Roles || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @brief Whether a channel of kind @p t holds messages: read, reacted to, pinned, searched.
     * Announcements, forum posts and media items are messages, each with a thread for its comments or replies.
     * A voice channel keeps a chat below its rooms, a streaming channel one beside its streams.
     */
    inline bool holdsMessages(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Forum
            || t == ChannelType::Media || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @brief Whether a channel of kind @p t is shown as its messages, one after another: text, announcements, call chats.
     * A forum and a media channel hold messages too, but show them as posts and a gallery, from requests of their own.
     */
    inline bool listsMessages(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Voice
            || t == ChannelType::Streaming;
    }

    /**
     * @brief Whether anyone may write a message straight into a channel of kind @p t: text, call chats, and cards.
     * Announcements and forums take posts, media channels items; their threads take comments and replies.
     */
    inline bool takesChat(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @brief The call permissions that mean something in a channel of kind @p t.
     * Voice is sound with rooms; cameras belong to streaming channels, which have no rooms and so no talk across them. Other kinds hold no calls.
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

    /** @brief Whether a channel of kind @p t holds calls. */
    inline bool holdsCalls(ChannelType t) {
        return t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @brief What @p held comes to in a channel of kind @p t.
     * Call bits count only where callPermissionsIn() gives them. Without messages, nobody keeps the messaging bits or
     * Administrator (read as every bit); an administrator's other bits stay, already expanded by serverPermissions().
     * Kept there: docs send and attach (comments, suggestions, page files); lists all but pinning (item threads, votes);
     * calendars all but pinning and pings (event threads need moderating); scheduling sends (saying when one is free).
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

    /** @brief What starting an item takes in a channel of kind @p t; 0 for a kind that holds none. */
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

    /** @brief What changing, deleting or settling other people's items takes in a channel of kind @p t; 0 for none. */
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
