#include "src/services/ServerKeyStartup.h"
#include "src/services/ServerKey.h"
#include "src/services/ApoptosisSwitch.h"
#include "src/services/SecondApoptosis.h"
#include "src/services/FieldCipher.h"
#include "src/services/ContentCipher.h"
#include "src/services/StorageEraser.h"
#include "src/utils/PassphraseInput.h"
#include "src/utils/dotenv.h"

#include <sodium.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::serverkey {

namespace {
    using utils::SecretBuffer;
    namespace input = utils::passphrase;

    constexpr const char* kEnvFile = ".env";
    constexpr const char* kLegacyKey = "DATA_KEY_B64";

    /** @brief The key file this start wrote, for discardIfCreatedThisStart(); empty when it opened one. */
    std::string g_createdThisStart;

    // The identity file: magic, nonce, and the 32-byte Ed25519 seed sealed with
    // XChaCha20-Poly1305 under a key made from the data key, the magic bound in.
    constexpr const char* kSeedKey = "SERVER_IDENTITY_SEED_B64";
    constexpr std::array<unsigned char, 8> kIdentityMagic = { 'S', 'Y', 'N', 'I', 'D', 'T', 0x00, 0x01 };
    constexpr char kIdentityContext[crypto_kdf_CONTEXTBYTES + 1] = "SynIdent";
    constexpr std::uint64_t kIdentitySubkey = 1;
    constexpr std::size_t kSeedBytes = crypto_sign_SEEDBYTES;
    constexpr std::size_t kIdentityNonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kIdentitySealedBytes = kSeedBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t kIdentityFileBytes = kIdentityMagic.size() + kIdentityNonceBytes + kIdentitySealedBytes;

    /** @brief The identity file this start wrote, for discardIfCreatedThisStart(); empty when it opened one. */
    std::string g_identityCreatedThisStart;

    /** @brief The .env still sets the seed this start sealed (or found sealed): finishIdentityMove() takes it out. */
    bool g_identityMovedFromEnv = false;

    /** @brief Whether the last unlockAtStart() ended because Second Apoptosis fired; see firedAtStart(). */
    bool g_firedAtStart = false;

    // Colors only for a person at a terminal: cyan for who is speaking, green for the prompt.
    const char* cyan()  { return input::interactive() ? "\033[36m" : ""; }
    const char* green() { return input::interactive() ? "\033[32m" : ""; }
    const char* plain() { return input::interactive() ? "\033[0m" : ""; }

    /** @brief A secret file is this user's own and nobody else's, as the .env must be; @p holds says what it holds. */
    bool fileIsPrivate(const std::string& file, const char* holds) {
        struct stat st{};
        if (::lstat(file.c_str(), &st) != 0) return true;

        const char* why = S_ISLNK(st.st_mode)                  ? "is a symbolic link"
                        : st.st_uid != ::geteuid()             ? "belongs to another user"
                        : (st.st_mode & (S_IRWXG | S_IRWXO))   ? "is readable by other users"
                                                               : nullptr;
        if (!why) return true;

        std::cerr << "FATAL: " << file << " " << why << ". It holds " << holds << ".\n"
                     "       Keep it as this user's own, mode 600: chmod 600 " << file << "\n";
        return false;
    }

    /** @brief Whether a line of the .env sets @p key, with or without "export". */
    bool setsKey(const std::string& line, const char* key) {
        std::size_t i = line.find_first_not_of(" \t");
        if (i == std::string::npos) return false;
        if (line.compare(i, 7, "export ") == 0) i = line.find_first_not_of(" \t", i + 7);
        if (i == std::string::npos) return false;
        const std::size_t length = std::strlen(key);
        if (line.compare(i, length, key) != 0) return false;
        const std::size_t after = line.find_first_not_of(" \t", i + length);
        return after != std::string::npos && line[after] == '=';
    }

    void wipe(std::string& s) {
        if (!s.empty()) sodium_memzero(s.data(), s.size());
        s.clear();
    }

    /** @brief The key file is this user's own and nobody else's. */
    bool keyFileIsPrivate(const std::string& file) {
        return fileIsPrivate(file, "the server key, wrapped under the passphrase");
    }

    /** @brief Takes the line setting @p key out of the .env, all or nothing. */
    bool removeEnvLine(const char* key) {
        // Read straight into one buffer of the right size, wiped afterwards: a
        // stream would leave copies of the key in memory it frees unwiped.
        std::string text;
        {
            const int fd = ::open(kEnvFile, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) return false;
            struct stat st{};
            if (::fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 1024 * 1024) { ::close(fd); return false; }
            text.resize(static_cast<std::size_t>(st.st_size));
            std::size_t got = 0;
            while (got < text.size()) {
                const ssize_t n = ::read(fd, text.data() + got, text.size() - got);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                got += static_cast<std::size_t>(n);
            }
            ::close(fd);
            text.resize(got);
        }

        std::string kept;
        kept.reserve(text.size());
        std::size_t start = 0;
        while (start < text.size()) {
            std::size_t end = text.find('\n', start);
            const bool last = end == std::string::npos;
            if (last) end = text.size();
            std::string line = text.substr(start, end - start);
            if (!setsKey(line, key)) {
                kept += line;
                if (!last) kept += '\n';
            }
            wipe(line);
            start = end + 1;
        }
        wipe(text);

        const std::string temp = std::string(kEnvFile) + ".new";
        ::unlink(temp.c_str());
        const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) { wipe(kept); return false; }

        bool ok = true;
        const char* p = kept.data();
        std::size_t left = kept.size();
        while (ok && left > 0) {
            const ssize_t n = ::write(fd, p, left);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ok = false; break; }
            p += n;
            left -= static_cast<std::size_t>(n);
        }
        ok = ok && ::fsync(fd) == 0;
        ::close(fd);
        wipe(kept);

        if (!ok || ::rename(temp.c_str(), kEnvFile) != 0) { ::unlink(temp.c_str()); return false; }

        const int dir = ::open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir >= 0) { ::fsync(dir); ::close(dir); }
        return true;
    }

    /** @brief Decodes DATA_KEY_B64 into @p key. */
    bool decodeLegacyKey(const std::string& b64, SecretBuffer& key) {
        std::size_t length = 0;
        key.clear();
        if (sodium_base642bin(key.data(), key.capacity(), b64.c_str(), b64.size(), nullptr, &length, nullptr,
                              sodium_base64_VARIANT_ORIGINAL) != 0
            || length != kKeyBytes) {
            key.clear();
            return false;
        }
        key.setSize(kKeyBytes);
        return true;
    }

    /** @brief Says why reading stopped, for a read that did not end with a passphrase. */
    void reportRead(input::Read read) {
        switch (read) {
            case input::Read::Ended:
                std::cerr << "FATAL: no passphrase. Start the server from a terminal, or give the passphrase\n"
                             "       as the first line of its standard input.\n";
                break;
            case input::Read::TooLong:
                std::cerr << "FATAL: the passphrase is longer than " << kMaxPassphraseBytes << " bytes.\n";
                break;
            case input::Read::Interrupted:
                std::cerr << "Stopped.\n";
                break;
            case input::Read::Ok:
                break;
        }
    }

    /** @brief Asks for a passphrase that opens the key file. */
    bool openExisting(const std::string& file, SecretBuffer& key) {
        std::cout << "Data is encrypted. Type the server passphrase to start." << std::endl;

        // Read here, before Server::run checks the setting: an invalid value
        // arms nothing, and the server stops on it there anyway.
        const bool codeArmed = apoptosis::parse(dotenv::config.get<std::string>("SYNAPSYS_APOPTOSIS", "")).value_or(false)
                               && secondapoptosis::isSet();

        SecretBuffer passphrase(kMaxPassphraseBytes);
        const int tries = input::interactive() ? 3 : 1;
        for (int attempt = 1; attempt <= tries; ++attempt) {
            const std::string prompt = std::string(green()) + "Passphrase: " + plain();
            const input::Read read = input::read(prompt.c_str(), passphrase);
            if (read != input::Read::Ok) { reportRead(read); return false; }

            // Both checks every time while the code is armed, so neither answer
            // comes back sooner than the other.
            const auto started = std::chrono::steady_clock::now();
            const Result result = unlock(file, passphrase, key);
            const bool codeMatched = codeArmed && secondapoptosis::matches(passphrase);
            passphrase.clear();

            // Second Apoptosis: the key file goes, and the start ends the way
            // wrong passphrases end it. A passphrase that opens the key always
            // wins, as a password does at sign-in.
            const bool fired = codeMatched && result != Result::Ok;
            if (fired) {
                const auto oneTry = std::chrono::steady_clock::now() - started;
                key.clear();
                if (secondapoptosis::fire()) g_firedAtStart = true;
                std::cerr << "Wrong passphrase, or the key file was altered." << std::endl;

                // The tries left are asked for as before and take as long, so
                // whoever watches sees an ordinary wrong passphrase. Not while
                // the databases are to be dropped: that is not to wait.
                if (!storageeraser::dropEnabled()) {
                    for (++attempt; attempt <= tries; ++attempt) {
                        const input::Read again = input::read(prompt.c_str(), passphrase);
                        passphrase.clear();
                        if (again != input::Read::Ok) { reportRead(again); return false; }
                        std::this_thread::sleep_for(oneTry);
                        std::cerr << "Wrong passphrase, or the key file was altered." << std::endl;
                    }
                }
                std::cerr << "FATAL: the key file did not open.\n";
                return false;
            }

            if (result == Result::Ok) return true;
            if (result != Result::WrongPassphrase) {
                std::cerr << "FATAL: " << file << ": " << describe(result) << ".\n";
                return false;
            }
            std::cerr << "Wrong passphrase, or the key file was altered." << std::endl;
        }

        std::cerr << "FATAL: the key file did not open.\n";
        return false;
    }

    /** @brief Asks for a new passphrase, twice at a terminal, and wraps @p key under it. */
    bool createNew(const std::string& file, const SecretBuffer& key) {
        SecretBuffer passphrase(kMaxPassphraseBytes);
        SecretBuffer again(kMaxPassphraseBytes);

        const int tries = input::interactive() ? 3 : 1;
        for (int attempt = 1; attempt <= tries; ++attempt) {
            const std::string first = std::string(green()) + "New passphrase: " + plain();
            input::Read read = input::read(first.c_str(), passphrase);
            if (read != input::Read::Ok) { reportRead(read); return false; }

            if (passphrase.size() < kMinPassphraseBytes) {
                std::cerr << "At least " << kMinPassphraseBytes << " characters." << std::endl;
                continue;
            }

            // A code left from before would destroy this key at the next start.
            if (secondapoptosis::matches(passphrase)) {
                passphrase.clear();
                std::cerr << "It must differ from the Second Apoptosis code." << std::endl;
                continue;
            }

            if (input::interactive()) {
                const std::string second = std::string(green()) + "Again: " + plain();
                read = input::read(second.c_str(), again);
                if (read != input::Read::Ok) { reportRead(read); return false; }
                const bool same = again.sameAs(passphrase);
                again.clear();
                if (!same) {
                    std::cerr << "The two do not match." << std::endl;
                    continue;
                }
            }

            const Result result = create(file, passphrase, key);
            passphrase.clear();
            if (result != Result::Ok) {
                std::cerr << "FATAL: " << file << ": " << describe(result) << ".\n";
                return false;
            }
            return true;
        }

        std::cerr << "FATAL: no passphrase was set.\n";
        return false;
    }
}

bool unlockAtStart() {
    const std::string file = path();
    if (!keyFileIsPrivate(file)) return false;
    if (!secondapoptosis::fileIsPrivate()) return false;

    struct stat st{};
    const bool haveFile = ::lstat(file.c_str(), &st) == 0;
    std::string legacy = dotenv::config.get<std::string>(kLegacyKey, "");

    if (haveFile && !legacy.empty()) {
        wipe(legacy);
        dotenv::config.forget(kLegacyKey);
        std::cerr << "FATAL: the data key is in " << file << " now, under the passphrase, but " << kLegacyKey << "\n"
                     "       is still in the .env in the clear. Remove that line from .env, then start again.\n";
        return false;
    }

    std::cout << cyan() << "SynapSYS Server " << SYNAPSYS_VERSION << plain() << std::endl;

    SecretBuffer key(kKeyBytes);
    bool moved = false;
    if (haveFile) {
        if (!openExisting(file, key)) return false;
    } else {
        if (!legacy.empty()) {
            moved = true;
            const bool decoded = decodeLegacyKey(legacy, key);
            wipe(legacy);
            dotenv::config.forget(kLegacyKey);
            if (!decoded) {
                std::cerr << "FATAL: " << kLegacyKey << " is malformed: it must be 32 bytes, base64-encoded.\n";
                return false;
            }
            std::cout << "The data key moves out of the .env into " << file << ", wrapped under a passphrase\n"
                         "you choose now. It is asked for at every start; without it, nothing on this server\n"
                         "can be read. At least " << kMinPassphraseBytes << " characters." << std::endl;
        } else {
            randombytes_buf(key.data(), kKeyBytes);
            key.setSize(kKeyBytes);
            std::cout << "First start: choose a server passphrase. It opens the server key at every start;\n"
                         "without it, nothing on this server can be read. At least " << kMinPassphraseBytes
                      << " characters." << std::endl;
        }

        if (!createNew(file, key)) return false;

        // Only a key made just now: one moved from the .env is the real one.
        if (!moved) g_createdThisStart = file;

        std::cout << "[INFO] Server key written to " << file << std::endl;
    }

    // The old line goes once the wrapped copy is safely on disk, and the
    // server does not start while it is still there.
    if (moved) {
        if (!removeEnvLine(kLegacyKey)) {
            std::cerr << "FATAL: the data key is in " << file << " now, but " << kLegacyKey << " could not be taken\n"
                         "       out of the .env. Remove that line by hand, then start again.\n";
            return false;
        }
        std::cout << "[INFO] " << kLegacyKey << " taken out of the .env. Copies of the old .env, in backups\n"
                     "       or elsewhere, still hold it: delete them." << std::endl;
    }

    FieldCipher::installDataKey(key.data());
    content::install(key.data());
    key.clear();
    return true;
}

void discardIfCreatedThisStart() {
    // An identity sealed this start under a key that turns out to be the wrong
    // one: its seed is still in the .env, or was a new one nobody has seen.
    if (!g_identityCreatedThisStart.empty()) {
        ::unlink(g_identityCreatedThisStart.c_str());
        g_identityCreatedThisStart.clear();
    }

    if (g_createdThisStart.empty()) return;

    // It wraps a key nothing was sealed with: removing it loses nothing.
    ::unlink(g_createdThisStart.c_str());
    g_createdThisStart.clear();
}

bool identitySeedAtStart(SecretBuffer& seed) {
    seed.clear();
    if (seed.capacity() < kSeedBytes) return false;

    const std::string file = identityFilePath();
    if (!fileIsPrivate(file, "the server's identity key, sealed under the server key")) return false;

    // A seed the .env still sets: from before the identity was sealed.
    SecretBuffer fromEnv(kSeedBytes);
    {
        std::string text = dotenv::config.get<std::string>(kSeedKey, "");
        if (!text.empty()) {
            std::size_t length = 0;
            const bool decoded = sodium_base642bin(fromEnv.data(), kSeedBytes, text.data(), text.size(), nullptr,
                                                   &length, nullptr, sodium_base64_VARIANT_ORIGINAL) == 0
                              && length == kSeedBytes;
            wipe(text);
            if (!decoded) {
                std::cerr << "FATAL: " << kSeedKey << " in the .env is malformed." << std::endl;
                return false;
            }
            fromEnv.setSize(kSeedBytes);
        }
    }

    SecretBuffer wrapKey(kKeyBytes);
    if (!FieldCipher::deriveFromDataKey(kIdentityContext, kIdentitySubkey, wrapKey.data())) {
        std::cerr << "FATAL: the server identity was needed before the server key was open." << std::endl;
        return false;
    }
    wrapKey.setSize(kKeyBytes);

    std::array<unsigned char, kIdentityFileBytes> bytes{};
    const unsigned char* nonce = bytes.data() + kIdentityMagic.size();
    const unsigned char* body = nonce + kIdentityNonceBytes;

    const Result read = readPrivateFile(file, bytes.data(), bytes.size());
    if (read == Result::Ok) {
        unsigned long long length = 0;
        const bool opened = sodium_memcmp(bytes.data(), kIdentityMagic.data(), kIdentityMagic.size()) == 0
                         && crypto_aead_xchacha20poly1305_ietf_decrypt(seed.data(), &length, nullptr, body, kIdentitySealedBytes,
                                                                        bytes.data(), kIdentityMagic.size(), nonce, wrapKey.data()) == 0
                         && length == kSeedBytes;
        if (!opened) {
            seed.clear();
            std::cerr << "FATAL: " << file << " does not open with this server's key. It was sealed under another\n"
                         "       key file, or is damaged. Put back the key file it belongs with; or, to give this server\n"
                         "       a new identity, move it away and start again: every device will be warned that the\n"
                         "       server's identity changed." << std::endl;
            return false;
        }
        seed.setSize(kSeedBytes);

        // A move that did not finish: the .env's line goes once the server is up.
        if (fromEnv.size() == kSeedBytes) {
            if (sodium_memcmp(fromEnv.data(), seed.data(), kSeedBytes) != 0) {
                seed.clear();
                std::cerr << "FATAL: " << kSeedKey << " in the .env is another identity than the one sealed in\n"
                             "       " << file << ". Remove the line from the .env to keep the sealed one." << std::endl;
                return false;
            }
            g_identityMovedFromEnv = true;
        }
        return true;
    }
    if (read != Result::Missing) {
        std::cerr << "FATAL: " << file << ": " << describe(read) << "." << std::endl;
        return false;
    }

    // None yet: the .env's moved in, or a new one.
    if (fromEnv.size() == kSeedBytes) std::memcpy(seed.data(), fromEnv.data(), kSeedBytes);
    else randombytes_buf(seed.data(), kSeedBytes);
    seed.setSize(kSeedBytes);

    std::memcpy(bytes.data(), kIdentityMagic.data(), kIdentityMagic.size());
    randombytes_buf(bytes.data() + kIdentityMagic.size(), kIdentityNonceBytes);
    unsigned long long sealedLength = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(bytes.data() + kIdentityMagic.size() + kIdentityNonceBytes, &sealedLength,
                                               seed.data(), kSeedBytes, bytes.data(), kIdentityMagic.size(), nullptr,
                                               nonce, wrapKey.data());

    if (const Result written = writePrivateFile(file, bytes.data(), bytes.size(), false);
        sealedLength != kIdentitySealedBytes || written != Result::Ok) {
        seed.clear();
        std::cerr << "FATAL: the server identity could not be written to " << file << ": " << describe(written) << "." << std::endl;
        return false;
    }

    g_identityCreatedThisStart = file;
    g_identityMovedFromEnv = fromEnv.size() == kSeedBytes;
    std::cout << "[INFO] Server identity " << (g_identityMovedFromEnv ? "moved from the .env into " : "made and sealed in ")
              << file << std::endl;
    return true;
}

bool finishIdentityMove() {
    // Kept from here on: a later failure no longer discards it.
    g_identityCreatedThisStart.clear();
    if (!g_identityMovedFromEnv) return true;

    if (!removeEnvLine(kSeedKey)) {
        std::cerr << "FATAL: the server identity is sealed in " << identityFilePath() << " now, but " << kSeedKey << "\n"
                     "       could not be taken out of the .env. Remove that line by hand, then start again." << std::endl;
        return false;
    }
    g_identityMovedFromEnv = false;
    std::cout << "[INFO] " << kSeedKey << " taken out of the .env. Copies of the old .env, in backups\n"
                 "       or elsewhere, still hold it: delete them." << std::endl;
    return true;
}

bool firedAtStart() {
    return g_firedAtStart;
}

}
