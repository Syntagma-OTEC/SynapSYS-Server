/**
 * @file CodesHandler.h
 * @brief Recovery on any device: a backup code opening its wrap, and a device giving the codes their wraps.
 * @author SashexSRB
 *
 * A backup code can carry a wrap of the account's code key, made on a device
 * under a key only that code gives, and the account a wrap of its keyring
 * under the code key. The server keeps them and cannot open them. Typed on a
 * device that is not linked, a code hands back its wrap, the keyring wrap and
 * an admit token, with which that device adds itself to the device list once
 * (DeviceHandler::handlePublish). The rules are CodeRules.h's.
 */

#pragma once

#include "src/rules/CodeRules.h"
#include "src/handlers/base/FrameHandler.h"

#include <QString>
#include <QVector>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_BACKUP_CODE_OPEN, MAGIC_CODE_WRAPS_SET and MAGIC_KEYRING_SET. */
    class CodesHandler : public FramesOf<CodesHandler> {
    public:
        using FramesOf::FramesOf;

        /**
         * @brief Spends one backup code to open its wrap, for a device signed in with the password.
         *
         * From a device that is not linked (a linked one is refused before
         * anything is counted). Counted like a recovery, per address and per
         * account, whatever comes of it.
         *
         * @param message {verifier}.
         */
        void handleOpen(const std::string& message, SocketType clientSocket, Client& client, const QString& peerIp,
                        SecureLayer* secureLayer);

        /**
         * @brief Gives the current set of codes its wraps, once; from a linked device.
         *
         * Only to the set the device made: the set id it names (setIdOf()
         * over its own verifiers' digests) must be the one on file.
         *
         * @param message {setId, wraps: [{salt, blob}] x8, keyring: {version, blob}}.
         */
        void handleWrapsSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Replaces the keyring wrap with a newer version; from a linked device.
         * @param message {version, blob}.
         */
        void handleKeyringSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A backup-code verifier.
            { MAGIC_BACKUP_CODE_OPEN, MAGIC_BACKUP_CODE_OPEN_RESPONSE, 4 * KiB,  Access::LoggedIn, on<&CodesHandler::handleOpen> },
            // Eight verifiers with their code and keyring wraps (48 KiB of base64), a recovery key, the password.
            { MAGIC_CODE_WRAPS_SET,   MAGIC_CODE_WRAPS_SET_RESPONSE,   96 * KiB, Access::LoggedIn, on<&CodesHandler::handleWrapsSet> },
            { MAGIC_KEYRING_SET,      MAGIC_KEYRING_SET_RESPONSE,      96 * KiB, Access::LoggedIn, on<&CodesHandler::handleKeyringSet> },
        };
    };

    /** @brief Where a connection stands with its account's device list. */
    struct ListStanding {
        bool hasList = false;  ///< The account has a list on file.
        bool linked = false;   ///< The connection is Linked and a device that list holds now.
    };

    /**
     * @brief Reads the account's list for @p client: whether it has one, and holds the connection's device.
     *
     * The state alone is not enough: a device removed since its hello is
     * still bound Linked until its connection ends.
     */
    ListStanding listStanding(ServerContext& ctx, const Client& client);

    /**
     * @brief Whether @p client may write its account's codes with @p writer (rules/CodeSet.h writerRefusal()).
     *
     * Asked before the password, so a device that may not write learns
     * nothing of it; the write asks again in its transaction, on the
     * locked account row, which is what decides.
     *
     * @return Empty when it may; DEVICE_NOT_LINKED otherwise.
     */
    QString codesWriterRefusal(ServerContext& ctx, const Client& client, codes::Writer writer);

    /** @brief The connection as the writes of the codes name their author: its device, bound or claimed, and whether it is Linked. */
    inline services::UserDatabase::CodesAuthor codesAuthorOf(const Client& client) {
        return services::UserDatabase::CodesAuthor{ client.deviceId, client.deviceState == model::DeviceState::Linked };
    }

    /** @brief Wraps as read, as the database stores them. */
    inline QVector<services::UserDatabase::CodeWrap> storedWraps(const QVector<codes::Wrap>& wraps) {
        QVector<services::UserDatabase::CodeWrap> out;
        out.reserve(wraps.size());
        for (const codes::Wrap& w : wraps) out.append({ w.salt, w.blob });
        return out;
    }

    /** @brief A keyring wrap as read, as the database stores it. */
    inline services::UserDatabase::KeyringWrap storedKeyring(const codes::Keyring& keyring) {
        services::UserDatabase::KeyringWrap out;
        out.found = true;
        out.version = keyring.version;
        out.blob = keyring.blob;
        return out;
    }

    /** @brief What a code that opened its wrap answers, added to @p out. */
    inline void addOpening(QJsonObject& out, const services::UserDatabase::CodeOpening& opening) {
        codes::addOpening(out, opening.slot, codes::Wrap{ opening.wrap.salt, opening.wrap.blob },
                          codes::Keyring{ opening.keyring.version, opening.keyring.blob }, opening.admit);
    }

}
