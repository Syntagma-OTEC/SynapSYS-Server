/**
 * @file SecureProtocol.h
 * @brief Defines packet headers, magic constants, and secure request serialization for the client-server protocol.
 * @author SashexSRB
 *
 * Contains request/response magic numbers, layer flags, AEAD nonce size, and helper structs for sending and
 * receiving encrypted requests.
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

// --- Chat / messaging (0x04) --------------------------------------------------
#define MAGIC_CHAT_SEND                 0x00040001  // client -> server, send a message
#define MAGIC_CHAT_MESSAGE              0x10040001  // server -> client, single incoming message
#define MAGIC_CHAT_HISTORY              0x10040002  // server -> client, recent history push after login
#define MAGIC_CHANNEL_HISTORY           0x10040003  // server -> client, message history for a channel

// --- Channels (0x05) ----------------------------------------------------------
#define MAGIC_CHANNEL_UPDATE            0x00050001  // client -> server
#define MAGIC_CHANNEL_RESPONSE          0x10050001  // server -> client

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

// --- Message edit/delete (0xCC) --------------------------------------------------
#define MAGIC_MSG_EDIT                   0x00CC0001  // client -> server
#define MAGIC_MSG_DELETE                 0x00CC0002  // client -> server
#define MAGIC_MSG_EDIT_BROADCAST         0x20CC0001  // server -> clients
#define MAGIC_MSG_DELETE_BROADCAST       0x20CC0002  // server -> clients
#define MAGIC_MSG_BULK_DELETE            0x00CC0003  // client -> server
#define MAGIC_MSG_BULK_MOVE              0x00CC0004  // client -> server
#define MAGIC_MSG_BULK_DELETE_BROADCAST  0x20CC0003  // server -> clients
#define MAGIC_MSG_BULK_MOVE_BROADCAST    0x20CC0004  // server -> clients

// --- Recovery: seed phrase flow (0xAA) ---------------------------------------------
#define MAGIC_RECOVERY_REQUEST           0x00AA0001  // client requests challenge by account ID
#define MAGIC_RECOVERY_VERIFY            0x00AA0002  // client sends signed challenge + new password hash
#define MAGIC_RECOVERY_CHALLENGE         0x10AA0001  // server sends 32-byte random challenge
#define MAGIC_RECOVERY_RESPONSE          0x10AA0002  // server confirms recovery ok/fail

// --- Recovery: backup code flow (0xBB) -----------------------------------------------
#define MAGIC_BACKUP_RECOVERY            0x00BB0001  // client -> server
#define MAGIC_BACKUP_RECOVERY_RESPONSE   0x10BB0001  // server -> client
#define MAGIC_BACKUP_REGENERATE          0x00BB0002  // client -> server, authenticated: issue a fresh set
#define MAGIC_BACKUP_REGENERATE_RESPONSE 0x10BB0002  // server -> client, the new plaintext codes

// --- User management, admin only (0xDD) -----------------------------------------------
#define MAGIC_USER_MGMT_ACTION           0x00DD0001  // client -> server, promote/demote/kick/ban/unban/delete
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
         * @param bytesConsumed Set to the byte length of the parsed request on success.
         * @return true if a full request was found at offset; false if not enough data yet.
         */
        static bool deserializeAt(const QByteArray& buffer, int offset, SecureRequest& req, int& bytesConsumed) {
            constexpr int kHeaderSize = sizeof(quint32) + sizeof(quint8) + sizeof(quint32) + sizeof(quint8); // magic+status+bodySize+flags = 10

            if (buffer.size() - offset < kHeaderSize + AEAD_NONCE_SIZE) return false; // header + nonce

            const uchar* data = reinterpret_cast<const uchar*>(buffer.constData()) + offset;

            // Field order and big-endian encoding must exactly match serialize()'s
            // QDataStream output (QDataStream defaults to BigEndian).
            quint32 magic    = qFromBigEndian<quint32>(data + 0);
            quint8  status   = data[4];
            quint32 bodySize = qFromBigEndian<quint32>(data + 5);
            quint8  flags    = data[9];

            if (buffer.size() - offset < kHeaderSize + AEAD_NONCE_SIZE + static_cast<int>(bodySize)) return false; // full body not yet available

            req.header.magic    = magic;
            req.header.status   = status;
            req.header.bodySize = bodySize;
            req.header.flags    = flags;
            memcpy(req.header.nonce, data + kHeaderSize, AEAD_NONCE_SIZE);

            req.body = buffer.mid(offset + kHeaderSize + AEAD_NONCE_SIZE, bodySize);

            bytesConsumed = kHeaderSize + AEAD_NONCE_SIZE + static_cast<int>(bodySize);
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
