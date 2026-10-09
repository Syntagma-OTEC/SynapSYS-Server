/**
 * @file Expressions.h
 * @brief A server's own emoji and stickers, and what a message may be reacted with.
 * @author SashexSRB
 *
 * Emoji and stickers are pictures a server keeps for everyone on it:
 * uploaded by those who may manage them, used by anybody. A picture is
 * fetched like an avatar, by the SHA-256 of its stored text, and kept by the
 * client under that name.
 *
 * A message names one by id, with its name beside it for when it is gone:
 * <emoji:id:name> anywhere in the text, <sticker:id:name> as the whole of it.
 * The name is only what is shown in its place; the id is what counts, so a
 * rename shows in every message at once.
 *
 * A reaction is an emoji: one written as text, checked to be made of the
 * characters emoji are made of and nothing else, or one of the server's,
 * as "c:" and its id.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <QVector>
#include <cstdint>
#include <optional>

namespace synapsys::model::expressions {

    /** @brief What a picture is for. Stored as its number. */
    enum class Kind : std::uint8_t {
        Emoji   = 0, ///< In text and as a reaction.
        Sticker = 1, ///< A message of its own.
    };

    /** @brief The largest an emoji may be, either way, in pixels. */
    inline constexpr int kEmojiEdge = 128;
    /** @brief The largest a sticker may be, either way, in pixels. */
    inline constexpr int kStickerEdge = 320;
    /** @brief The most an emoji's picture may take, as stored. */
    inline constexpr qint64 kMaxEmojiBytes = 256 * 1024;
    /** @brief The most a sticker's picture may take, as stored. */
    inline constexpr qint64 kMaxStickerBytes = 512 * 1024;

    /** @brief The settings that say how many of each a server may keep. */
    inline const QString kMaxStillEmojiSetting    = QStringLiteral("maxEmoji");
    inline const QString kMaxAnimatedEmojiSetting = QStringLiteral("maxAnimatedEmoji");
    inline const QString kMaxStickersSetting      = QStringLiteral("maxStickers");

    /** @brief The most kinds of reaction one message may have. */
    inline constexpr int kMaxReactionsPerMessage = 20;

    /** @brief Different reactions one member may put on one message: half the room, so one cannot take it all. */
    inline constexpr int kMaxOwnReactionsPerMessage = 10;

    /** @return The largest edge of @p kind. */
    inline int edgeOf(Kind kind) { return kind == Kind::Emoji ? kEmojiEdge : kStickerEdge; }
    /** @return The largest picture of @p kind, in bytes. */
    inline qint64 maxBytesOf(Kind kind) { return kind == Kind::Emoji ? kMaxEmojiBytes : kMaxStickerBytes; }

    /** @return The protocol's name for @p kind. */
    inline QString kindName(Kind kind) { return kind == Kind::Emoji ? QStringLiteral("emoji") : QStringLiteral("sticker"); }

    /** @return The kind the protocol names, or nothing. */
    inline std::optional<Kind> kindFromName(const QString& name) {
        if (name == QLatin1String("emoji")) return Kind::Emoji;
        if (name == QLatin1String("sticker")) return Kind::Sticker;
        return std::nullopt;
    }

    /** @brief A name: two to thirty-two letters, digits and underscores, as :name: is typed. */
    inline bool isValidName(const QString& name) {
        static const QRegularExpression re(QStringLiteral("\\A[A-Za-z0-9_]{2,32}\\z"));
        return re.match(name).hasMatch();
    }

    /** @brief One of a server's emoji or stickers, as the protocol carries it. */
    struct Expression {
        quint64 id = 0;
        Kind    kind = Kind::Emoji;
        bool    animated = false;
        QString name;
        QString hash;          ///< Of the picture: what it is fetched by.
        quint64 createdBy = 0; ///< Who uploaded it; 0 once their account is gone.

        QJsonObject toJson() const {
            return QJsonObject{ {"id", QString::number(id)}, {"kind", kindName(kind)}, {"animated", animated},
                                {"name", name}, {"hash", hash}, {"createdBy", QString::number(createdBy)} };
        }

        /** @return Nothing if it does not say what it needs to. */
        static std::optional<Expression> fromJson(const QJsonObject& o) {
            Expression e;
            e.id = o.value("id").toString().toULongLong();
            const auto kind = kindFromName(o.value("kind").toString());
            e.animated = o.value("animated").toBool();
            e.name = o.value("name").toString();
            e.hash = o.value("hash").toString();
            e.createdBy = o.value("createdBy").toString().toULongLong();

            static const QRegularExpression hex(QStringLiteral("\\A[0-9a-f]{64}\\z"));
            if (e.id == 0 || !kind || !isValidName(e.name) || !hex.match(e.hash).hasMatch()) return std::nullopt;
            e.kind = *kind;
            return e;
        }
    };

    /** @return The text a message carries for an emoji. */
    inline QString emojiToken(quint64 id, const QString& name) {
        return QStringLiteral("<emoji:%1:%2>").arg(id).arg(name);
    }
    /** @return The text a message carries for a sticker. */
    inline QString stickerToken(quint64 id, const QString& name) {
        return QStringLiteral("<sticker:%1:%2>").arg(id).arg(name);
    }
    /** @brief An emoji in text: its id, then its name. */
    inline const QRegularExpression& emojiTokenPattern() {
        static const QRegularExpression re(QStringLiteral("<emoji:([0-9]{1,20}):([A-Za-z0-9_]{2,32})>"));
        return re;
    }
    /** @brief A sticker, the whole of a message: its id, then its name. */
    inline const QRegularExpression& stickerTokenPattern() {
        static const QRegularExpression re(QStringLiteral("\\A<sticker:([0-9]{1,20}):([A-Za-z0-9_]{2,32})>\\z"));
        return re;
    }

    // --- Reactions ---

    /** @return The key a reaction with a server's emoji has. */
    inline QString customReactionKey(quint64 id) { return QStringLiteral("c:%1").arg(id); }

    /** @return The server emoji a key names, or 0 for one written as text. */
    inline quint64 customReactionId(const QString& key) {
        if (!key.startsWith(QLatin1String("c:")) || key.size() > 22) return 0;
        bool ok = false;
        const quint64 id = key.mid(2).toULongLong(&ok);
        return ok && QString::number(id) == key.mid(2) ? id : 0;
    }

    /**
     * @brief Whether @p key is an emoji written as text.
     *
     * Made of the code points emoji are: the pictographic blocks, the
     * symbols and arrows that have emoji forms, skin tones, flags and tags,
     * joined by zero-width joiners and variation selectors. Digits, # and *
     * only as keycaps. Nothing that is a letter, a space or a control.
     *
     * Tag characters only where a flag of a region takes them: straight
     * after the black flag, lower-case letters and digits, ended by the
     * cancel tag. Anywhere else they are invisible text riding along.
     */
    inline bool isEmojiReaction(const QString& key) {
        if (key.isEmpty() || key.size() > 64) return false;
        const QVector<uint> points = key.toUcs4();
        if (points.size() > 16) return false;

        bool picture = false, keycap = false, ascii = false;
        uint previous = 0;
        int tags = 0;   // tags since the black flag, while a flag's are being read
        for (const uint c : points) {
            const bool tag = c >= 0xE0020 && c <= 0xE007F;
            if (tag) {
                const bool flagTag = (c >= 0xE0061 && c <= 0xE007A) || (c >= 0xE0030 && c <= 0xE0039);
                const bool opens = previous == 0x1F3F4 && flagTag;
                if (c == 0xE007F) {
                    if (tags == 0) return false;
                    tags = 0;
                } else if (opens || (tags > 0 && flagTag && tags < 7)) {
                    ++tags;
                } else {
                    return false;
                }
                previous = c;
                continue;
            }
            if (tags > 0) return false;   // a flag's tags not ended
            previous = c;

            const bool joiner = c == 0x200D || c == 0xFE0E || c == 0xFE0F;
            if (c == 0x20E3) { keycap = true; continue; }
            if (joiner) continue;
            if ((c >= '0' && c <= '9') || c == '#' || c == '*') { ascii = true; continue; }

            const bool pictographic =
                   (c >= 0x1F000 && c <= 0x1FAFF)   // pictographs, emoticons, transport, flags, skin tones
                || (c >= 0x2600 && c <= 0x27BF)     // symbols, dingbats
                || (c >= 0x2300 && c <= 0x23FF)     // technical: watches, hourglasses
                || (c >= 0x2190 && c <= 0x21FF)     // arrows
                || (c >= 0x2900 && c <= 0x297F)     // more arrows
                || (c >= 0x2B00 && c <= 0x2BFF)     // stars, squares, circles
                || (c >= 0x25A0 && c <= 0x25FF)     // geometric shapes
                || c == 0x00A9 || c == 0x00AE || c == 0x203C || c == 0x2049 || c == 0x2122 || c == 0x2139
                || c == 0x24C2 || c == 0x3030 || c == 0x303D || c == 0x3297 || c == 0x3299;
            if (!pictographic) return false;
            picture = true;
        }

        if (tags > 0) return false;
        if (ascii) return keycap;
        return picture;
    }

    /** @brief Whether @p key may be reacted with: an emoji as text, or a server's by id. */
    inline bool isReactionKey(const QString& key) {
        return customReactionId(key) != 0 || isEmojiReaction(key);
    }
}
