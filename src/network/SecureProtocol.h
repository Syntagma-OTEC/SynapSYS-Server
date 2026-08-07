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

// Requests (client → server)
#define MAGIC_LOGIN             0x00099586
#define MAGIC_LOGOUT            0x00995975
#define MAGIC_REGISTER          0x43582534
#define MAGIC_UPDATE            0x07103153      // text-based profile update
#define MAGIC_UPDATE_BIN        0x07103154      // binary (avatar, etc.)
#define MAGIC_CHAT_SEND         0x00003615      // renamed for clarity: client sends message
#define MAGIC_CHANNEL_UPDATE    0x03616639

// Responses & server-initiated pushes (server → client)
#define MAGIC_LOGIN_RESPONSE    0x10099586
#define MAGIC_REGISTER_RESPONSE 0x53582534
#define MAGIC_UPDATE_RESPONSE   0x17103153
#define MAGIC_CHANNEL_RESPONSE  0x13616639

#define MAGIC_CHAT_MESSAGE      0x10003615      // single incoming chat message (from other user)
#define MAGIC_CHAT_HISTORY      0x10003618      // full/recent history push after login
#define MAGIC_CHANNEL_HISTORY   0xCAFE0002      // for message history per channel
#define MAGIC_USER_LIST_UPDATE  0x10003619      // active/inactive users list
#define MAGIC_USER_STATUS_UPDATE 0x127A3153     // join/leave/online/offline notifications
#define MAGIC_SYSTEM_MESSAGE    0x10262537      // server announcements, errors, etc.
#define MAGIC_ERROR             0xFFFFFFFF      // generic fatal error / kick
#define MAGIC_ERROR_UNREACHABLE 0xFFFFFFFE      // server unreachable

// Optional future extensions
#define MAGIC_TYPING_START      0x1000361A
#define MAGIC_TYPING_STOP       0x1000361B
#define MAGIC_TYPING_INDICATOR  0x1000361C
#define MAGIC_PROFILE_UPDATE    0x1000361D      // server pushed profile change

// Message edit/delete (client → server)
#define MAGIC_MSG_EDIT                  0x00CC0001
#define MAGIC_MSG_DELETE                0x00CC0002

// Message edit/delete broadcast (server → clients)
#define MAGIC_MSG_EDIT_BROADCAST        0x10CC0001
#define MAGIC_MSG_DELETE_BROADCAST      0x10CC0002

// Recovery flow (client → server)
#define MAGIC_RECOVERY_REQUEST      0x00AA0001  // client requests challenge by account ID
#define MAGIC_RECOVERY_VERIFY       0x00AA0002  // client sends signed challenge + new password hash

// Recovery flow (server → client)
#define MAGIC_RECOVERY_CHALLENGE    0x10AA0001  // server sends 32-byte random challenge
#define MAGIC_RECOVERY_RESPONSE     0x10AA0002  // server confirms recovery ok or fail

// Backup code recovery (client → server)
#define MAGIC_BACKUP_RECOVERY           0x00BB0001

// Backup code recovery response (server → client)
#define MAGIC_BACKUP_RECOVERY_RESPONSE  0x10BB0001

// User management (client → server) — admin only
#define MAGIC_USER_MGMT_ACTION          0x00DD0001  // promote/demote/kick/ban/unban/delete

// User management action result (server → the acting admin)
#define MAGIC_USER_MGMT_ACTION_RESPONSE 0x10DD0001

// Requests (client → server)
#define MAGIC_DM_KEY_UPLOAD     0x00EE0001  // client uploads its DM public key after login
#define MAGIC_DM_KEY_REQUEST    0x00EE0002  // client asks for another user's DM public key by username

// Responses (server → client)
#define MAGIC_DM_KEY_RESPONSE   0x10EE0002

// PreKey management (client → server)
#define MAGIC_PREKEY_UPLOAD          0x00EE0003  // upload signed prekey + one-time prekeys
#define MAGIC_PREKEY_BUNDLE_REQUEST  0x00EE0004  // request another user's prekey bundle
#define MAGIC_PREKEY_COUNT           0x00EE0005  // request remaining one-time prekey count

// PreKey management (server → client)
#define MAGIC_PREKEY_BUNDLE_RESPONSE 0x10EE0004  // returns identity key, signed prekey, signature, one-time prekey

#define MAGIC_DM_IDENTITY_REQUEST 0x00EE0006
#define MAGIC_DM_IDENTITY_RESPONSE 0x10EE0006
#define MAGIC_DM_HANDSHAKE_INIT 0x00EE0007

#define MAGIC_DM_MESSAGE_SEND 0x00EE0008
#define MAGIC_DM_MESSAGE_RECEIVE 0x10EE0008

#define MAGIC_DM_MESSAGE_SEND_RESPONSE 0x00EE0009
#define MAGIC_DM_MAILBOX_PREF_UPDATE 0x00EE000A

#define MAGIC_SERVER_BROADCAST 0x20EE0001 // Server broadcasts to all users.

/**
 * @brief Maximum size for ChaCha20-Poly1305 AEAD nonce.
 */
constexpr int AEAD_NONCE_SIZE = 24;

namespace synapsys::network {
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
         * paying for a QByteArray::remove() shift after every single message —
         * callers loop advancing `offset` themselves and do one remove() at the end.
         *
         * @param buffer Buffer containing (potentially several) requests. Not modified.
         * @param offset Byte offset to start parsing at.
         * @param req Output request, populated on success.
         * @param bytesConsumed Set to the byte length of the parsed request on success.
         * @return true if a full request was found at offset; false if not enough data yet.
         */
        static bool deserializeAt(const QByteArray &buffer, int offset, SecureRequest &req, int &bytesConsumed) {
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
         *        removing the consumed bytes. Unchanged signature/behavior — kept for any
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
