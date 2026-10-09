/**
 * @file LoginCredential.h
 * @brief What a password and a backup code become before they leave the device.
 *
 * Kept identical in the client and the server, like SecureProtocol.h: the
 * server derives the bootstrapped owner's credential with it, and the tests
 * derive theirs.
 *
 * The login credential is Argon2id over the password, salted with the
 * account's own salt mixed with the server's identity key. What one server is
 * sent therefore logs in nowhere else, not even to an account with the same
 * name and password on another server, and a server that has it still pays
 * an Argon2 for every guess at the password behind it.
 *
 * A backup code is generated on the device and never sent. What the server
 * holds and is sent is a verifier, Argon2id over the code; the local vault is
 * wrapped under a secret derived from the code under another domain, so the
 * server never learns anything that opens it.
 * @author SashexSRB
 */

#pragma once

#include "../network/SecureProtocol.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <sodium.h>
#include <stdexcept>

namespace synapsys::auth {

    /** @brief Bytes in an account's login salt; sent as twice as many hex characters. */
    constexpr int kLoginSaltBytes = 16;

    /** @brief Bytes in a login credential or a backup-code verifier. */
    constexpr int kCredentialBytes = 32;

    /** @brief How many backup codes make a set. */
    constexpr int kBackupCodeCount = 8;

    /** @brief Characters in a backup code, not counting the dashes it is shown with. */
    constexpr int kBackupCodeLength = 12;

    /** @brief The characters a backup code is made of: no I, L, O or U, which are misread. */
    inline const char* backupCodeAlphabet() { return "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; }

    namespace detail {
        /** @brief Overwrites a buffer that held a secret. */
        inline void wipe(QByteArray& bytes) {
            if (bytes.isEmpty()) return;
            bytes.detach();
            sodium_memzero(bytes.data(), static_cast<size_t>(bytes.size()));
            bytes.clear();
        }

        /**
         * @brief Argon2id at the interactive limits, into kCredentialBytes.
         * @throws std::runtime_error if libsodium fails, which is running out of memory.
         */
        inline QByteArray argon2id(const QByteArray& secret, const unsigned char* salt) {
            if (sodium_init() < 0) throw std::runtime_error("libsodium init failed");

            QByteArray out(kCredentialBytes, Qt::Uninitialized);
            if (crypto_pwhash(reinterpret_cast<unsigned char*>(out.data()), static_cast<unsigned long long>(out.size()),
                              secret.constData(), static_cast<unsigned long long>(secret.size()), salt,
                              crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                              crypto_pwhash_ALG_ARGON2ID13) != 0)
                throw std::runtime_error("Argon2id failed (out of memory?)");
            return out;
        }
    }

    /**
     * @brief Whether @p text is shaped like a login salt: 32 hex characters.
     * @param text The salt as sent.
     */
    inline bool isLoginSalt(const QString& text) {
        if (text.size() != 2 * kLoginSaltBytes) return false;
        for (const QChar c : text)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    /** @brief Bytes naming a device's chain of resume tokens; sent as twice as many hex characters. */
    constexpr int kResumeChainBytes = 16;

    /** @brief Bytes of a resume token's secret; sent as twice as many hex characters. */
    constexpr int kResumeSecretBytes = 32;

    /**
     * @brief Whether @p text is shaped like a resume token: 96 lowercase hex characters.
     *
     * A resume token logs a device back in without its password, once: each
     * use hands back the next. The first 32 characters name the device's
     * chain of tokens, the other 64 are the secret.
     *
     * @param text The token as sent.
     */
    inline bool isResumeToken(const QString& text) {
        if (text.size() != 2 * (kResumeChainBytes + kResumeSecretBytes)) return false;
        for (const QChar c : text)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /** @return A fresh random login salt, as lowercase hex. */
    inline QString newLoginSalt() {
        if (sodium_init() < 0) throw std::runtime_error("libsodium init failed");
        QByteArray salt(kLoginSaltBytes, Qt::Uninitialized);
        randombytes_buf(salt.data(), static_cast<size_t>(salt.size()));
        return QString::fromLatin1(salt.toHex());
    }

    /**
     * @brief The login credential for one password on one server.
     *
     * The password is taken exactly as typed, not trimmed: every place that
     * asks for it has to hand it over the same way.
     *
     * @param password The password.
     * @param saltHex The account's login salt.
     * @param serverIdentityKey The server's Ed25519 identity key, as pinned.
     * @return 64 lowercase hex characters.
     * @throws std::invalid_argument for a malformed salt or key.
     * @throws std::runtime_error if Argon2id fails.
     */
    inline QString loginCredential(const QString& password, const QString& saltHex, const QByteArray& serverIdentityKey) {
        if (!isLoginSalt(saltHex)) throw std::invalid_argument("not a login salt");
        if (serverIdentityKey.size() != crypto_sign_PUBLICKEYBYTES) throw std::invalid_argument("not an identity key");
        if (sodium_init() < 0) throw std::runtime_error("libsodium init failed");

        // The account's salt alone would let a server hand out another
        // server's salt and be sent that server's credential. Mixed with the
        // identity key the handshake proved, it cannot.
        static const QByteArray tag("SynapSYS-login-v2", 18);   // with its terminating zero
        const QByteArray salt = QByteArray::fromHex(saltHex.toLatin1());

        unsigned char mixed[crypto_pwhash_SALTBYTES];
        crypto_generichash_state state;
        crypto_generichash_init(&state, nullptr, 0, sizeof(mixed));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(tag.constData()), static_cast<unsigned long long>(tag.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(serverIdentityKey.constData()), static_cast<unsigned long long>(serverIdentityKey.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(salt.constData()), static_cast<unsigned long long>(salt.size()));
        crypto_generichash_final(&state, mixed, sizeof(mixed));

        QByteArray secret = password.toUtf8();
        QByteArray out;
        try {
            out = detail::argon2id(secret, mixed);
        } catch (...) {
            detail::wipe(secret);
            throw;
        }
        detail::wipe(secret);

        const QString hex = QString::fromLatin1(out.toHex());
        detail::wipe(out);
        return hex;
    }

    /**
     * @brief A backup code as typed, in the one form it is checked in.
     *
     * Case, spaces and dashes do not matter, and the letters the alphabet
     * leaves out are read as the digits they look like.
     *
     * @param typed The code as the user entered it.
     * @return The kBackupCodeLength characters, or an empty string if it is not a code of this kind.
     */
    inline QString normalizedBackupCode(const QString& typed) {
        QString out;
        out.reserve(kBackupCodeLength);

        for (QChar c : typed) {
            if (c == u'-' || c.isSpace()) continue;
            c = c.toUpper();
            if (c == u'O') c = u'0';
            else if (c == u'I' || c == u'L') c = u'1';
            if (c.unicode() > 0x7F || !QByteArray(backupCodeAlphabet()).contains(static_cast<char>(c.unicode()))) return {};
            out += c;
            if (out.size() > kBackupCodeLength) return {};
        }
        return out.size() == kBackupCodeLength ? out : QString();
    }

    /**
     * @brief A fresh set of backup codes, shown as XXXX-XXXX-XXXX.
     * @return kBackupCodeCount codes of 60 random bits each.
     */
    inline QStringList newBackupCodes() {
        if (sodium_init() < 0) throw std::runtime_error("libsodium init failed");

        const char* alphabet = backupCodeAlphabet();
        QStringList codes;
        while (codes.size() < kBackupCodeCount) {
            QString code;
            for (int i = 0; i < kBackupCodeLength; ++i) {
                if (i > 0 && i % 4 == 0) code += u'-';
                code += QLatin1Char(alphabet[randombytes_uniform(32)]);
            }
            if (!codes.contains(code)) codes << code;
        }
        return codes;
    }

    /**
     * @brief What the server is sent and keeps for one backup code.
     *
     * Argon2id with a fixed salt: the code is 60 random bits, so a salt has
     * nothing to protect beyond making one server's set unlike another's,
     * and the account id it could have used is not chosen yet when the first
     * set is made.
     *
     * @param code A code of this kind, as typed or as generated.
     * @return 64 lowercase hex characters, or an empty string if @p code is not a code of this kind.
     * @throws std::runtime_error if Argon2id fails.
     */
    inline QString backupCodeVerifier(const QString& code) {
        const QString normal = normalizedBackupCode(code);
        if (normal.isEmpty()) return {};

        static const unsigned char salt[crypto_pwhash_SALTBYTES] = {
            'S', 'y', 'n', 'a', 'p', 'S', 'Y', 'S', '-', 'b', 'a', 'c', 'k', 'u', 'p', '2'
        };

        QByteArray secret = normal.toLatin1();
        QByteArray out;
        try {
            out = detail::argon2id(secret, salt);
        } catch (...) {
            detail::wipe(secret);
            throw;
        }
        detail::wipe(secret);

        const QString hex = QString::fromLatin1(out.toHex());
        detail::wipe(out);
        return hex;
    }

    /**
     * @brief What the recovery key signs to prove a seed-phrase recovery.
     *
     * Under its own domain, and naming the server, the account, the
     * challenge and the credential being set, each framed with its length,
     * so that a signature is good for this one recovery and nothing else the
     * key might ever sign.
     *
     * @param serverIdentityKey The server's identity key.
     * @param accountId The account being recovered.
     * @param challenge The server's random challenge.
     * @param newSaltHex The login salt being set.
     * @param newCredentialHex The login credential being set.
     */
    inline QByteArray recoveryMessage(const QByteArray& serverIdentityKey, const QString& accountId,
                                      const QByteArray& challenge, const QString& newSaltHex,
                                      const QString& newCredentialHex) {
        using synapsys::network::appendFramed;

        QByteArray message = QByteArrayLiteral("SynapSYS-recovery-v2");
        appendFramed(message, serverIdentityKey);
        appendFramed(message, accountId.toUpper().toLatin1());
        appendFramed(message, challenge);
        appendFramed(message, QByteArray::fromHex(newSaltHex.toLatin1()));
        appendFramed(message, QByteArray::fromHex(newCredentialHex.toLatin1()));
        return message;
    }

}
