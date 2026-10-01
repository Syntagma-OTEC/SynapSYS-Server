/**
 * @file SecureProtocol.h
 * @brief Defines packet headers, magic constants, and secure request serialization for the client-server protocol.
 * @author SashexSRB
 *
 * Contains request/response magic numbers, layer flags, AEAD nonce size, and helper structs for sending and
 * receiving encrypted requests. Kept byte-identical between the server and the client.
 */

#pragma once

#include <QByteArray>
#include <QDataStream>
#include <QtGlobal>
#include <QIODevice>
#include <cstring>
#include <QtEndian>

// ============================================================================
// Protocol magic values
//
// Layout: 0x[DIR][CATEGORY][SEQ_HI][SEQ_LO]
//   DIR      - 0x00 = client -> server request
//              0x10 = server -> client response / push
//              0x20 = server -> ALL clients broadcast (reserved, see below)
//   CATEGORY - one byte per feature area (see list below)
//   SEQ      - 2-byte sequence number, unique within DIR+CATEGORY
//
// Categories:
//   0x01 auth             0x06 presence          0xBB backup recovery
//   0x02 registration     0x07 typing            0xCC message edit/delete
//   0x03 profile/account  0x08 system/errors     0xDD user management (admin)
//   0x04 chat/messaging   0xAA recovery (seed)   0xEE DM / E2E crypto
//   0x05 channels         0xFA avatars
//   0x09 attachments      0x0A GIF search        0x0B roles and invites
// ============================================================================

// --- Auth (0x01) ------------------------------------------------------------
#define MAGIC_LOGIN                     0x00010001  // client -> server
#define MAGIC_LOGIN_RESPONSE            0x10010001  // server -> client
#define MAGIC_LOGOUT                    0x00010002  // client -> server

// --- Registration (0x02) -----------------------------------------------------
#define MAGIC_REGISTER                  0x00020001  // client -> server
#define MAGIC_REGISTER_RESPONSE         0x10020001  // server -> client

// --- Profile / account (0x03) ------------------------------------------------
#define MAGIC_UPDATE                    0x00030001  // client -> server, text-based profile update
#define MAGIC_UPDATE_BIN                0x00030002  // client -> server, binary (avatar, etc.)
#define MAGIC_UPDATE_RESPONSE           0x10030001  // server -> client, result of either update above
#define MAGIC_ACCOUNT_DELETE            0x00030003  // client -> server, {current, removeMessages, removeMetadata}: delete this account
#define MAGIC_ACCOUNT_DELETE_RESPONSE   0x10030003  // server -> client, {status} or {error}; the session is logged out after success

// --- Chat / messaging (0x04) --------------------------------------------------
#define MAGIC_CHAT_SEND                 0x00040001  // client -> server, send a message
#define MAGIC_CHAT_MESSAGE              0x10040001  // server -> client, single incoming message
#define MAGIC_CHAT_HISTORY              0x10040002  // server -> client, recent history push after login
#define MAGIC_CHANNEL_HISTORY           0x10040003  // server -> client, message history for a channel

// --- Channels (0x05) ----------------------------------------------------------
#define MAGIC_CHANNEL_UPDATE            0x00050001  // client -> server
#define MAGIC_CHANNEL_UNREAD_QUERY      0x00050002  // client -> server, per channel: what arrived after a given message. Nothing is stored
#define MAGIC_CHANNEL_RESPONSE          0x10050001  // server -> client
#define MAGIC_CHANNEL_UNREAD_RESPONSE   0x10050002  // server -> client, newest id and the messages after the given one, per channel
#define MAGIC_CHANNEL_STRUCTURE         0x10050003  // server -> logged-in clients, the channel tree with keys, after it changed

// --- Presence (0x06) -----------------------------------------------------------
#define MAGIC_USER_LIST_UPDATE          0x10060001  // server -> client, active/inactive users list
#define MAGIC_USER_STATUS_UPDATE        0x10060002  // server -> client, join/leave/online/offline

// --- Typing indicators (0x07) ---------------------------------------------------
#define MAGIC_TYPING_START              0x00070001  // client -> server
#define MAGIC_TYPING_STOP               0x00070002  // client -> server
#define MAGIC_TYPING_INDICATOR          0x10070001  // server -> client, relayed to other participants

// --- System / errors (0x08) -----------------------------------------------------
#define MAGIC_SYSTEM_MESSAGE            0x10080001  // server -> client, announcements, etc.
#define MAGIC_ERROR                     0xFFFFFFFF  // generic fatal error / kick (sentinel, kept outside scheme)
#define MAGIC_ERROR_UNREACHABLE         0xFFFFFFFE  // server unreachable (sentinel, kept outside scheme)

// --- Attachments (0x09) --------------------------------------------------------
// A file crosses as an opaque blob, encrypted on the client under a key of its
// own that travels only inside the message naming it, so the server stores
// bytes it cannot read. Uploads and downloads go in numbered chunks, each one
// answered, so no single frame is large and a transfer can show progress.
#define MAGIC_ATTACH_BEGIN               0x00090001  // client -> server, {ref, size, scope: "channel"|"dm", toUserId}
#define MAGIC_ATTACH_BEGIN_RESPONSE      0x10090001  // server -> client, {ref, attachmentId, chunkSize, chunkCount} or {ref, error}
#define MAGIC_ATTACH_CHUNK               0x00090002  // client -> server, {attachmentId, index, data}
#define MAGIC_ATTACH_CHUNK_RESPONSE      0x10090002  // server -> client, {attachmentId, index}, plus stored: true after the last; or {attachmentId, error}
#define MAGIC_ATTACH_FETCH               0x00090003  // client -> server, {attachmentId, index}
#define MAGIC_ATTACH_FETCH_RESPONSE      0x10090003  // server -> client, {attachmentId, index, chunkCount, size, data} or {attachmentId, error}
#define MAGIC_ATTACH_RELEASE             0x00090004  // client -> server, {attachmentId}: a DM file now held by its recipient, or an upload that will not be sent

// --- GIF search (0x0A) ----------------------------------------------------------
// Through the server, which holds the provider's key: the provider sees one
// server rather than every user's searches and address, and only ever hands
// out files it listed itself. A GIF that is sent becomes an attachment, so
// nobody who sees it in a message contacts the provider at all.
#define MAGIC_GIF_SEARCH                 0x000A0001  // client -> server, {ref, q, page}; an empty q is trending
#define MAGIC_GIF_SEARCH_RESPONSE        0x100A0001  // server -> client, {ref, q, page, hasNext, results: [{id, title, width, height, size, previewWidth, previewHeight}]} or {ref, error}
#define MAGIC_GIF_MEDIA                  0x000A0002  // client -> server, {ids: [...], full}: previews, or the file to send
#define MAGIC_GIF_MEDIA_RESPONSE         0x100A0002  // server -> client, one per id: {id, full, data} or {id, full, error}

// --- Roles and invites (0x0B) --------------------------------------------------
// Roles are defined in Role.h. The server pushes the whole list after login
// and again to everyone whenever it changes; the client never asks for it.
#define MAGIC_ROLE_MANAGE                0x000B0001  // client -> server, {action: create|update|delete|reorder, ...}
#define MAGIC_ROLE_MANAGE_RESPONSE       0x100B0001  // server -> client, {status, roleId} or {error}
#define MAGIC_ROLE_LIST                  0x100B0002  // server -> client, {roles: [RoleDef...]}
#define MAGIC_INVITE_CREATE              0x000B0003  // client -> server, {hours}
#define MAGIC_INVITE_CREATE_RESPONSE     0x100B0003  // server -> client, {code, expiresAt} or {error}
#define MAGIC_AUDIT_LOG_REQUEST          0x000B0004  // client -> server, {ref?, before?, limit?, group?, action?, actorId?}; View Audit Log only
#define MAGIC_AUDIT_LOG_RESPONSE         0x100B0004  // server -> client, {ref, entries: [...], hasMore} or {ref, error}

// --- Message edit/delete (0xCC) --------------------------------------------------
#define MAGIC_MSG_EDIT                   0x00CC0001  // client -> server
#define MAGIC_MSG_DELETE                 0x00CC0002  // client -> server
#define MAGIC_MSG_EDIT_BROADCAST         0x20CC0001  // server -> clients
#define MAGIC_MSG_DELETE_BROADCAST       0x20CC0002  // server -> clients
#define MAGIC_MSG_BULK_DELETE            0x00CC0003  // client -> server
#define MAGIC_MSG_BULK_MOVE              0x00CC0004  // client -> server
#define MAGIC_MSG_BULK_DELETE_BROADCAST  0x20CC0003  // server -> clients
#define MAGIC_MSG_BULK_MOVE_BROADCAST    0x20CC0004  // server -> clients
#define MAGIC_MSG_LOOKUP                 0x00CC0005  // client -> server, messages by id, for reply previews
#define MAGIC_MSG_LOOKUP_RESPONSE        0x10CC0005  // server -> client

// --- Recovery: seed phrase flow (0xAA) ---------------------------------------------
#define MAGIC_RECOVERY_REQUEST           0x00AA0001  // client requests challenge by account ID
#define MAGIC_RECOVERY_VERIFY            0x00AA0002  // client sends signed challenge + new password hash
#define MAGIC_RECOVERY_CHALLENGE         0x10AA0001  // server sends 32-byte random challenge
#define MAGIC_RECOVERY_RESPONSE          0x10AA0002  // server confirms recovery ok/fail
#define MAGIC_RECOVERY_PROVISION         0x00AA0003  // client -> server, authenticated: set the recovery key, issue fresh backup codes
#define MAGIC_RECOVERY_PROVISION_RESPONSE 0x10AA0003 // server -> client, the new plaintext backup codes

// --- Recovery: backup code flow (0xBB) -----------------------------------------------
#define MAGIC_BACKUP_RECOVERY            0x00BB0001  // client -> server
#define MAGIC_BACKUP_RECOVERY_RESPONSE   0x10BB0001  // server -> client
#define MAGIC_BACKUP_REGENERATE          0x00BB0002  // client -> server, authenticated: issue a fresh set
#define MAGIC_BACKUP_REGENERATE_RESPONSE 0x10BB0002  // server -> client, the new plaintext codes

// --- User management, admin only (0xDD) -----------------------------------------------
#define MAGIC_USER_MGMT_ACTION           0x00DD0001  // client -> server, kick/ban/unban/delete/add_role/remove_role, {action, userId, roleId?}
#define MAGIC_USER_MGMT_ACTION_RESPONSE  0x10DD0001  // server -> acting admin

// --- DM / E2E crypto (0xEE) --------------------------------------------------------
// Key upload / lookup
#define MAGIC_DM_KEY_UPLOAD               0x00EE0001  // client uploads its DM public key after login
#define MAGIC_DM_KEY_REQUEST              0x00EE0002  // client asks for another user's DM public key
#define MAGIC_DM_KEY_RESPONSE             0x10EE0002  // server -> client

// PreKey management
#define MAGIC_PREKEY_UPLOAD               0x00EE0003  // upload signed prekey + one-time prekeys
#define MAGIC_PREKEY_BUNDLE_REQUEST       0x00EE0004  // request another user's prekey bundle
#define MAGIC_PREKEY_COUNT                0x00EE0005  // request remaining one-time prekey count
#define MAGIC_PREKEY_BUNDLE_RESPONSE      0x10EE0004  // identity key, signed prekey, signature, one-time prekey

// Identity
#define MAGIC_DM_IDENTITY_REQUEST         0x00EE0006  // client -> server
#define MAGIC_DM_IDENTITY_RESPONSE        0x10EE0006  // server -> client

// Direct messages
#define MAGIC_DM_MESSAGE_SEND             0x00EE0008  // client -> server
#define MAGIC_DM_MESSAGE_RECEIVE          0x10EE0008  // server -> recipient
#define MAGIC_DM_MESSAGE_SEND_RESPONSE    0x10EE0009  // server -> sender, delivery ack (was 0x00.., fixed direction)
#define MAGIC_DM_MAILBOX_PREF_UPDATE      0x00EE000A  // client -> server

// DM session lifecycle
#define MAGIC_DM_REQUEST                  0x00EE000B  // client -> server, request to open a DM session
#define MAGIC_DM_REQUEST_ACCEPT           0x00EE000C  // client -> server, accept an incoming DM request
#define MAGIC_DM_REQUEST_REJECT           0x00EE000D  // client -> server, reject an incoming DM request
#define MAGIC_DM_SESSION_END              0x00EE000E  // client -> server, close a DM session

// DM message edit/delete
#define MAGIC_DM_MESSAGE_EDIT             0x00EE000F  // client -> server
#define MAGIC_DM_MESSAGE_EDIT_RECEIVE     0x10EE000F  // server -> recipient
#define MAGIC_DM_MESSAGE_DELETE           0x00EE0010  // client -> server
#define MAGIC_DM_MESSAGE_DELETE_RECEIVE   0x10EE0010  // server -> recipient

// Global broadcast (distinct DIR tier: goes to every connected client, not just one)
#define MAGIC_SERVER_BROADCAST            0x20EE0001  // server -> all clients

// --- Avatars (0xFA) ---------------------------------------------------------
// The roster names avatars by content hash instead of carrying them. A client
// asks here for the images behind hashes it has never seen; everything it has
// seen before it already holds on disk.
#define MAGIC_AVATAR_REQUEST              0x00FA0001  // client -> server, {"hashes":[...]}
#define MAGIC_AVATAR_RESPONSE             0x10FA0001  // server -> client, {"avatars":{hash: base64}}


/**
 * @brief Maximum size for ChaCha20-Poly1305 AEAD nonce.
 */
constexpr int AEAD_NONCE_SIZE = 24;
/**
 * @brief Layer flags for encryption layers.
 *
 * Can be combined as a bitmask.
 */
enum LayerFlags : quint8 {
    LAYER_NONE = 0x00,
    LAYER_AEAD = 0x01,
    LAYER_PGP =  0x02
};

namespace synapsys::network {

    /** @brief Version of the handshake and framing both sides implement. */
    constexpr quint8 kProtocolVersion = 2;

    /**
     * @brief Largest body a frame may declare.
     *
     * Bounds the header arithmetic before it is trusted: a body size near the
     * top of the 32-bit range is not a large frame, it is an attack on the
     * parser.
     */
    constexpr quint32 kMaxFrameBody = 16u * 1024u * 1024u;

    /**
     * @brief Appends @p field to @p out with a 32-bit big-endian length in front.
     *
     * Every transcript that is signed or fed to a KDF is framed this way, so
     * two fields of varying length cannot be split differently by the two
     * sides and still concatenate to the same bytes.
     *
     * @param out Buffer being built.
     * @param field Bytes to append.
     */
    inline void appendFramed(QByteArray& out, const QByteArray& field) {
        quint32 length = qToBigEndian(static_cast<quint32>(field.size()));
        out.append(reinterpret_cast<const char*>(&length), sizeof(length));
        out.append(field);
    }

    /**
     * @brief The bytes the server signs during the handshake.
     *
     * Covers both ephemeral public keys, so a peer cannot swap the client's
     * half without the signature failing, and the client's nonce, so a
     * signature cannot be replayed from an earlier connection.
     *
     * @param clientNonce The 32 random bytes the client opened with.
     * @param clientPublicKey The client's ephemeral X25519 public key.
     * @param serverPublicKey The server's ephemeral X25519 public key.
     * @param serverName The name the server presents, as UTF-8.
     * @param iconHash Hash of the server icon, empty for none.
     * @param protocolVersion The version the server announces, so a relay
     *        cannot announce a lower one in its place.
     * @return The transcript to sign or verify.
     */
    inline QByteArray handshakeTranscript(const QByteArray& clientNonce,
                                          const QByteArray& clientPublicKey,
                                          const QByteArray& serverPublicKey,
                                          const QByteArray& serverName,
                                          const QByteArray& iconHash,
                                          quint8 protocolVersion = kProtocolVersion) {
        QByteArray out = QByteArrayLiteral("SynapSYS-handshake-v2");
        appendFramed(out, QByteArray(1, static_cast<char>(protocolVersion)));
        appendFramed(out, clientNonce);
        appendFramed(out, clientPublicKey);
        appendFramed(out, serverPublicKey);
        appendFramed(out, serverName);
        appendFramed(out, iconHash);
        return out;
    }

    /**
     * @struct RequestHeader
     * @brief Represents the header of a secure request.
     *
     * Contains magic number, status, body size, encryption flags, and AEAD nonce.
     */
    struct RequestHeader {
        quint32 magic;                  ///< Request type (login, chat, register...)
        quint8  status;                 ///< Status code for request or response
        quint32 bodySize;				///< Size of encrypted body in bytes
        quint8  flags;					///< Applied encryption layers (LayerFlags bitmask)
        quint8  nonce[AEAD_NONCE_SIZE];	///< Nonce used for AEAD encryption

        /**
         * @brief Default constructor initializes all fields to zero.
         */
        RequestHeader() : magic(0), status(0), bodySize(0), flags(0) {
            memset(nonce, 0, AEAD_NONCE_SIZE);
        }
    };

    /**
     * @struct SecureRequest
     * @brief Represents a complete encrypted request with header and body.
     */
    struct SecureRequest {
        RequestHeader header;   ///< Request header
        QByteArray body;        ///< Encrypted payload

        /** @brief Bytes of header in front of the nonce: magic, status, bodySize, flags. */
        static constexpr int kHeaderSize = sizeof(quint32) + sizeof(quint8) + sizeof(quint32) + sizeof(quint8);

        /**
         * @brief The header fields exactly as they go on the wire.
         *
         * This is what the AEAD binds as associated data, so a relay that
         * changes any of them produces a frame that will not open.
         *
         * @param magic Request type.
         * @param status Status byte.
         * @param bodySize Length of the encrypted body.
         * @param flags Layer flags.
         * @return The ten header bytes, big-endian.
         */
        static QByteArray headerBytes(quint32 magic, quint8 status, quint32 bodySize, quint8 flags) {
            QByteArray out(kHeaderSize, 0);
            uchar* p = reinterpret_cast<uchar*>(out.data());
            qToBigEndian<quint32>(magic, p);
            p[4] = status;
            qToBigEndian<quint32>(bodySize, p + 5);
            p[9] = flags;
            return out;
        }

        /**
         * @brief Serializes the SecureRequest to a QByteArray for sending over a socket.
         * @return QByteArray containing serialized header + nonce + encrypted body.
         */
        QByteArray serialize() const {
            RequestHeader temp = header;
            temp.bodySize = body.size();
            QByteArray data;

            QDataStream out(&data, QIODevice::WriteOnly);
            out.setVersion(QDataStream::Qt_6_2);

            out << temp.magic
                << temp.status
                << temp.bodySize
                << temp.flags;

            out.writeRawData(reinterpret_cast<const char*>(header.nonce), AEAD_NONCE_SIZE);
            out.writeRawData(body.constData(), body.size());
            return data;
        }

        /**
         * @brief Parses one SecureRequest starting at a given offset in buffer,
         *        without mutating the buffer.
         *
         * Used to drain several complete requests out of one TCP read without
         * paying for a QByteArray::remove() shift after every single message:
         * callers loop advancing `offset` themselves and do one remove() at the end.
         *
         * @param buffer Buffer containing (potentially several) requests. Not modified.
         * @param offset Byte offset to start parsing at.
         * @param req Output request, populated on success.
         * @param bytesConsumed Set to the byte length of the parsed request on
         *        success. Set to -1 if the header declares a body larger than
         *        @ref kMaxFrameBody, which no amount of further input can fix:
         *        the caller must drop the connection.
         * @return true if a full request was found at offset; false if not enough data yet.
         */
        static bool deserializeAt(const QByteArray& buffer, int offset, SecureRequest& req, int& bytesConsumed) {
            bytesConsumed = 0;
            if (offset < 0 || offset > buffer.size()) return false;

            const qint64 available = static_cast<qint64>(buffer.size()) - offset;
            if (available < kHeaderSize + AEAD_NONCE_SIZE) return false; // header + nonce

            const uchar* data = reinterpret_cast<const uchar*>(buffer.constData()) + offset;

            // Field order and big-endian encoding must exactly match serialize()'s
            // QDataStream output (QDataStream defaults to BigEndian).
            quint32 magic    = qFromBigEndian<quint32>(data + 0);
            quint8  status   = data[4];
            quint32 bodySize = qFromBigEndian<quint32>(data + 5);
            quint8  flags    = data[9];

            // Checked in 64 bits, before the cast: a body size in the top half
            // of the range would otherwise go negative and pass the check below.
            if (bodySize > kMaxFrameBody) {
                bytesConsumed = -1;
                return false;
            }

            const qint64 frameSize = static_cast<qint64>(kHeaderSize) + AEAD_NONCE_SIZE + bodySize;
            if (available < frameSize) return false; // full body not yet available

            req.header.magic    = magic;
            req.header.status   = status;
            req.header.bodySize = bodySize;
            req.header.flags    = flags;
            memcpy(req.header.nonce, data + kHeaderSize, AEAD_NONCE_SIZE);

            req.body = buffer.mid(offset + kHeaderSize + AEAD_NONCE_SIZE, static_cast<int>(bodySize));

            bytesConsumed = static_cast<int>(frameSize);
            return true;
        }

        /**
         * @brief Attempts to deserialize a single SecureRequest from the front of a buffer,
         *        removing the consumed bytes. Unchanged signature and behaviour: kept for any
         *        existing single-message call sites (and to stay compatible with any
         *        server-side copy of this header that calls it directly).
         * @param buffer QByteArray containing incoming data (may contain multiple requests).
         * @param req Output SecureRequest object populated if a full request is present.
         * @return True if a full request was deserialized; false if not enough data yet.
         */
        static bool deserialize(QByteArray &buffer, SecureRequest &req) {
            int consumed = 0;
            if (!deserializeAt(buffer, 0, req, consumed)) return false;
            buffer.remove(0, consumed);
            return true;
        }
    };
}
