#include "src/security/ServerKey.h"
#include "src/utils/dotenv.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::serverkey {

namespace {
    using utils::SecretBuffer;

    constexpr std::array<unsigned char, 8> kMagic = { 'S', 'Y', 'N', 'K', 'E', 'Y', 0x00, 0x01 };

    constexpr std::size_t kSaltBytes   = crypto_pwhash_SALTBYTES;
    constexpr std::size_t kNonceBytes  = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kHeaderBytes = kMagic.size() + 8 + 8 + kSaltBytes;
    constexpr std::size_t kSealedBytes = kKeyBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t kFileBytes   = kHeaderBytes + kNonceBytes + kSealedBytes;
    static_assert(kFileBytes == 112, "the key file layout is documented as 112 bytes");

    // What a file may ask for before it is believed: enough to be a real
    // Argon2 run, never so much that a damaged file makes the server swap.
    constexpr std::uint64_t kMaxOps    = 32;
    constexpr std::uint64_t kMaxMemory = 4ull * 1024 * 1024 * 1024;

    void putLe64(unsigned char* out, std::uint64_t v) {
        for (int i = 0; i < 8; ++i) out[i] = static_cast<unsigned char>(v >> (8 * i));
    }

    std::uint64_t getLe64(const unsigned char* in) {
        std::uint64_t v = 0;
        for (int i = 7; i >= 0; --i) v = (v << 8) | in[i];
        return v;
    }

    /** @brief The key a passphrase and salt make, under the given Argon2 settings. */
    Result deriveWrapKey(const SecretBuffer& passphrase, const unsigned char* salt,
                         std::uint64_t ops, std::uint64_t memory, SecretBuffer& wrapKey) {
        wrapKey.clear();
        if (crypto_pwhash(wrapKey.data(), kKeyBytes,
                          reinterpret_cast<const char*>(passphrase.data()), passphrase.size(),
                          salt, ops, static_cast<std::size_t>(memory), crypto_pwhash_ALG_ARGON2ID13) != 0) {
            wrapKey.clear();
            return Result::NoMemory;
        }
        wrapKey.setSize(kKeyBytes);
        return Result::Ok;
    }

    /** @brief A complete key file wrapping @p key under @p passphrase, with a fresh salt and nonce. */
    Result seal(const SecretBuffer& passphrase, const SecretBuffer& key, std::array<unsigned char, kFileBytes>& file) {
        if (key.size() != kKeyBytes) return Result::Damaged;

        const std::uint64_t ops = crypto_pwhash_OPSLIMIT_MODERATE;
        const std::uint64_t memory = crypto_pwhash_MEMLIMIT_MODERATE;

        unsigned char* p = file.data();
        std::memcpy(p, kMagic.data(), kMagic.size());
        putLe64(p + kMagic.size(), ops);
        putLe64(p + kMagic.size() + 8, memory);
        unsigned char* salt  = p + kMagic.size() + 16;
        unsigned char* nonce = p + kHeaderBytes;
        unsigned char* body  = nonce + kNonceBytes;
        randombytes_buf(salt, kSaltBytes);
        randombytes_buf(nonce, kNonceBytes);

        SecretBuffer wrapKey(kKeyBytes);
        if (const Result r = deriveWrapKey(passphrase, salt, ops, memory, wrapKey); r != Result::Ok) return r;

        unsigned long long sealedLength = 0;
        crypto_aead_xchacha20poly1305_ietf_encrypt(body, &sealedLength, key.data(), key.size(),
                                                   p, kHeaderBytes, nullptr, nonce, wrapKey.data());
        return sealedLength == kSealedBytes ? Result::Ok : Result::Damaged;
    }

    /** @brief Writes all of @p data, through EINTR and short writes. */
    bool writeAll(int fd, const unsigned char* data, std::size_t length) {
        while (length > 0) {
            const ssize_t n = ::write(fd, data, length);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            data += n;
            length -= static_cast<std::size_t>(n);
        }
        return true;
    }

    /** @brief Syncs the directory a file is in, so a rename into it survives a crash. */
    void syncDirectoryOf(const std::string& file) {
        const auto slash = file.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : file.substr(0, slash));
        const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return;
        ::fsync(fd);
        ::close(fd);
    }

    /**
     * @brief Puts @p bytes at @p file, all or nothing.
     * @param replace Rename over an existing file; otherwise refuse to, atomically.
     */
    Result writeAtomically(const std::string& file, const unsigned char* data, std::size_t length, bool replace) {
        const std::string temp = file + ".new";
        ::unlink(temp.c_str());

        // The server's own alone from the first byte, whatever the umask.
        const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return Result::WriteFailed;

        const bool written = writeAll(fd, data, length) && ::fsync(fd) == 0;
        ::close(fd);
        if (!written) { ::unlink(temp.c_str()); return Result::WriteFailed; }

        if (replace) {
            if (::rename(temp.c_str(), file.c_str()) != 0) { ::unlink(temp.c_str()); return Result::WriteFailed; }
        } else {
            // link() fails when the name is taken, where rename() would replace it.
            const bool linked = ::link(temp.c_str(), file.c_str()) == 0;
            const bool taken = !linked && errno == EEXIST;
            ::unlink(temp.c_str());
            if (!linked) return taken ? Result::Exists : Result::WriteFailed;
        }

        syncDirectoryOf(file);
        return Result::Ok;
    }

    Result readExactly(const std::string& file, unsigned char* out, std::size_t length) {
        const int fd = ::open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return errno == ENOENT ? Result::Missing : Result::Unreadable;

        struct stat st{};
        if (::fstat(fd, &st) != 0) { ::close(fd); return Result::Unreadable; }
        if (!S_ISREG(st.st_mode) || st.st_size != static_cast<off_t>(length)) { ::close(fd); return Result::Damaged; }

        std::size_t got = 0;
        while (got < length) {
            const ssize_t n = ::read(fd, out + got, length - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += static_cast<std::size_t>(n);
        }
        ::close(fd);
        return got == length ? Result::Ok : Result::Unreadable;
    }

    Result readFile(const std::string& file, std::array<unsigned char, kFileBytes>& bytes) {
        return readExactly(file, bytes.data(), bytes.size());
    }

    Result writeAtomically(const std::string& file, const std::array<unsigned char, kFileBytes>& bytes, bool replace) {
        return writeAtomically(file, bytes.data(), bytes.size(), replace);
    }
}

const char* describe(Result result) {
    switch (result) {
        case Result::Ok:              return "done";
        case Result::Missing:         return "there is no key file";
        case Result::Exists:          return "a key file is already there";
        case Result::WrongPassphrase: return "wrong passphrase, or the key file was altered";
        case Result::Damaged:         return "the key file is not one this server can read";
        case Result::Unreadable:      return "the key file could not be read";
        case Result::WriteFailed:     return "the key file could not be written";
        case Result::NoMemory:        return "not enough memory to check the passphrase";
    }
    return "unknown error";
}

std::string path() {
    return dotenv::config.get<std::string>("SERVER_KEY_FILE", "server.key");
}

std::string identityFilePath() {
    const std::string named = dotenv::config.get<std::string>("SERVER_IDENTITY_FILE", "");
    if (!named.empty()) return named;

    const std::string key = path();
    const auto slash = key.find_last_of('/');
    return slash == std::string::npos ? std::string("server.identity") : key.substr(0, slash + 1) + "server.identity";
}

Result unlock(const std::string& file, const SecretBuffer& passphrase, SecretBuffer& key) {
    key.clear();
    if (key.capacity() < kKeyBytes) return Result::Damaged;

    std::array<unsigned char, kFileBytes> bytes{};
    if (const Result r = readFile(file, bytes); r != Result::Ok) return r;

    const unsigned char* p = bytes.data();
    if (sodium_memcmp(p, kMagic.data(), kMagic.size()) != 0) return Result::Damaged;

    const std::uint64_t ops = getLe64(p + kMagic.size());
    const std::uint64_t memory = getLe64(p + kMagic.size() + 8);
    if (ops < crypto_pwhash_OPSLIMIT_MIN || ops > kMaxOps
        || memory < crypto_pwhash_MEMLIMIT_MIN || memory > kMaxMemory) return Result::Damaged;

    const unsigned char* salt  = p + kMagic.size() + 16;
    const unsigned char* nonce = p + kHeaderBytes;
    const unsigned char* body  = nonce + kNonceBytes;

    SecretBuffer wrapKey(kKeyBytes);
    if (const Result r = deriveWrapKey(passphrase, salt, ops, memory, wrapKey); r != Result::Ok) return r;

    unsigned long long opened = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(key.data(), &opened, nullptr, body, kSealedBytes,
                                                   p, kHeaderBytes, nonce, wrapKey.data()) != 0
        || opened != kKeyBytes) {
        key.clear();
        return Result::WrongPassphrase;
    }
    key.setSize(kKeyBytes);
    return Result::Ok;
}

Result create(const std::string& file, const SecretBuffer& passphrase, const SecretBuffer& key) {
    struct stat st{};
    if (::lstat(file.c_str(), &st) == 0) return Result::Exists;

    std::array<unsigned char, kFileBytes> bytes{};
    if (const Result r = seal(passphrase, key, bytes); r != Result::Ok) return r;
    return writeAtomically(file, bytes, false);
}

Result rewrap(const std::string& file, const SecretBuffer& current, const SecretBuffer& next) {
    SecretBuffer key(kKeyBytes);
    if (const Result r = unlock(file, current, key); r != Result::Ok) return r;

    std::array<unsigned char, kFileBytes> bytes{};
    if (const Result r = seal(next, key, bytes); r != Result::Ok) return r;
    return writeAtomically(file, bytes, true);
}

Result erase(const std::string& file) {
    const int fd = ::open(file.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) return Result::Missing;

    // Random rather than zeros, over every byte the file has, whatever its size.
    bool overwritten = false;
    if (fd >= 0) {
        struct stat st{};
        if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
            std::array<unsigned char, 4096> noise{};
            off_t left = st.st_size;
            overwritten = true;
            while (overwritten && left > 0) {
                const std::size_t chunk = static_cast<std::size_t>(std::min<off_t>(left, noise.size()));
                randombytes_buf(noise.data(), chunk);
                overwritten = writeAll(fd, noise.data(), chunk);
                left -= static_cast<off_t>(chunk);
            }
            overwritten = overwritten && ::fsync(fd) == 0;
            sodium_memzero(noise.data(), noise.size());
        }
        ::close(fd);
    }

    const bool removed = ::unlink(file.c_str()) == 0 || errno == ENOENT;
    ::unlink((file + ".new").c_str());
    syncDirectoryOf(file);

    return overwritten && removed ? Result::Ok : Result::WriteFailed;
}

Result readPrivateFile(const std::string& file, unsigned char* out, std::size_t length) {
    return readExactly(file, out, length);
}

Result writePrivateFile(const std::string& file, const unsigned char* data, std::size_t length, bool replace) {
    return writeAtomically(file, data, length, replace);
}

}
