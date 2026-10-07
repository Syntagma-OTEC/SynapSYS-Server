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
        Streaming,     ///< Showing a screen; later.
    };

    /** @return Every kind, in the order they are offered. */
    inline const QVector<ChannelType>& allChannelTypes() {
        static const QVector<ChannelType> all = {
            ChannelType::Text, ChannelType::Announcements, ChannelType::Forum, ChannelType::List,
            ChannelType::Docs, ChannelType::Media, ChannelType::Calendar, ChannelType::Scheduling,
            ChannelType::Rules, ChannelType::Voice, ChannelType::Streaming,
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
            || t == ChannelType::List || t == ChannelType::Docs || t == ChannelType::Media || t == ChannelType::Rules
            || t == ChannelType::Voice || t == ChannelType::Streaming;
    }

    /**
     * @return Whether a channel of kind @p t holds messages: read, reacted to, pinned, searched.
     *
     * An announcements channel's messages are its posts, each with a thread
     * for its comments; a forum's likewise, each with a thread for its replies;
     * a media channel's are its pictures, videos and links, each with a thread
     * for its comments.
     */
    inline bool holdsMessages(ChannelType t) {
        return t == ChannelType::Text || t == ChannelType::Announcements || t == ChannelType::Forum
            || t == ChannelType::Media;
    }

    /**
     * @return Whether anyone may write a message straight into a channel of kind @p t:
     *         text, and cards. An announcements channel or a forum takes posts, a media channel
     *         items; their threads take comments and replies.
     */
    inline bool takesChat(ChannelType t) {
        return t == ChannelType::Text;
    }

    /**
     * @brief What @p held comes to in a channel of kind @p t.
     *
     * A channel without messages lets nobody send, attach, ping, pin or
     * move messages there, whatever roles say, administrators included.
     * Administrator stands for every bit in hasPermission(), so it goes too;
     * what it allows is already spelled out bit by bit in what a channel's
     * permissions are worked out to, and the rest of that stays.
     *
     * A docs channel keeps two of them: its pages carry files, and whoever
     * manages messages there deletes pages that are not theirs. A list keeps
     * all but pinning: its items' comments are threads of its, which take
     * what any thread takes, and voting is sending.
     */
    inline quint64 permissionsIn(ChannelType t, quint64 held) {
        if (holdsMessages(t)) return held;

        quint64 messaging = SendMessages | AttachFiles | MentionEveryone | ManageMessages | PinMessages;
        if (t == ChannelType::Docs) messaging &= ~(AttachFiles | ManageMessages);
        if (t == ChannelType::List) messaging = PinMessages;

        return held & ~(messaging | Administrator);
    }
}
