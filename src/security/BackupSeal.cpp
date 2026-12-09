#include "src/security/BackupSeal.h"
#include "src/security/ServerKey.h"
#include "src/security/ServerKeyStartup.h"
#include "src/utils/PassphraseInput.h"

#include <sodium.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace synapsys::services::backupseal {

namespace {

    using utils::SecretBuffer;
    namespace input = utils::passphrase;
    using Stream = crypto_secretstream_xchacha20poly1305_state;

    // The format's name and version; with the sealed file key after it, the associated data of every record.
    constexpr std::array<unsigned char, 8> kMagic = { 'S', 'Y', 'N', 'B', 'A', 'K', 0x00, 0x01 };
    constexpr std::size_t kSealedKeyBytes = crypto_box_SEALBYTES + crypto_secretstream_xchacha20poly1305_KEYBYTES;
    constexpr std::size_t kHeadBytes = kMagic.size() + kSealedKeyBytes;
    constexpr std::size_t kRecordOverhead = crypto_secretstream_xchacha20poly1305_ABYTES;

    // Reads until @p want bytes or the end; @p got says how many came. @return false on a read error.
    bool readFull(int fd, unsigned char* buf, std::size_t want, std::size_t& got) {
        got = 0;
        while (got < want) {
            const ssize_t n = ::read(fd, buf + got, want - got);
            if (n == 0) return true;
            if (n < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            got += static_cast<std::size_t>(n);
        }
        return true;
    }

    bool writeAll(int fd, const unsigned char* buf, std::size_t size) {
        while (size > 0) {
            const ssize_t n = ::write(fd, buf, size);
            if (n < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            buf += n;
            size -= static_cast<std::size_t>(n);
        }
        return true;
    }

    bool fail(std::string* why, const char* what) {
        if (why) *why = what;
        return false;
    }

    /** @brief Opens the wrapped secret key: three tries at a terminal, one otherwise; never Second Apoptosis. */
    bool unlockSecret(const std::string& file, SecretBuffer& secret) {
        SecretBuffer passphrase(serverkey::kMaxPassphraseBytes);
        const int tries = input::interactive() ? 3 : 1;
        for (int attempt = 1; attempt <= tries; ++attempt) {
            if (input::read("Backup key passphrase: ", passphrase) != input::Read::Ok) return false;
            const serverkey::Result result = serverkey::unlock(file, passphrase, secret);
            passphrase.clear();
            if (result == serverkey::Result::Ok) return true;
            std::cerr << file << ": " << serverkey::describe(result) << ".\n";
            if (result != serverkey::Result::WrongPassphrase) return false;
        }
        return false;
    }
}

bool seal(const unsigned char* publicKey, int in, int out, std::string* why) {
    SecretBuffer fileKey(crypto_secretstream_xchacha20poly1305_KEYBYTES);
    crypto_secretstream_xchacha20poly1305_keygen(fileKey.data());
    fileKey.setSize(fileKey.capacity());

    // The head: the magic, then the file key sealed to the public key; it is every record's associated data.
    std::array<unsigned char, kHeadBytes> head{};
    std::memcpy(head.data(), kMagic.data(), kMagic.size());
    if (crypto_box_seal(head.data() + kMagic.size(), fileKey.data(), fileKey.size(), publicKey) != 0)
        return fail(why, "the public key is not usable");

    Stream stream;
    std::array<unsigned char, crypto_secretstream_xchacha20poly1305_HEADERBYTES> streamHeader{};
    crypto_secretstream_xchacha20poly1305_init_push(&stream, streamHeader.data(), fileKey.data());
    fileKey.clear();
    if (!writeAll(out, head.data(), head.size()) || !writeAll(out, streamHeader.data(), streamHeader.size()))
        return fail(why, "the sealed backup could not be written");

    // One record read ahead, so the last one is known and carries the final tag; empty input is one empty record.
    std::vector<unsigned char> current(kRecordBytes), next(kRecordBytes), sealed(kRecordBytes + kRecordOverhead);
    std::size_t have = 0;
    std::size_t nextHave = 0;
    bool ok = readFull(in, current.data(), kRecordBytes, have);
    while (ok) {
        bool last = have < kRecordBytes;
        if (!last) {
            ok = readFull(in, next.data(), kRecordBytes, nextHave);
            last = nextHave == 0;
        }
        if (!ok) break;

        unsigned long long sealedSize = 0;
        crypto_secretstream_xchacha20poly1305_push(&stream, sealed.data(), &sealedSize, current.data(), have, head.data(), head.size(),
                                                   last ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : 0);
        if (!writeAll(out, sealed.data(), static_cast<std::size_t>(sealedSize))) {
            sodium_memzero(&stream, sizeof stream);
            return fail(why, "the sealed backup could not be written");
        }
        if (last) break;
        current.swap(next);
        have = nextHave;
    }
    sodium_memzero(&stream, sizeof stream);
    return ok || fail(why, "the backup could not be read");
}

bool open(const SecretBuffer& secretKey, int in, int out, std::string* why) {
    std::array<unsigned char, kHeadBytes> head{};
    std::array<unsigned char, crypto_secretstream_xchacha20poly1305_HEADERBYTES> streamHeader{};
    std::size_t got = 0;
    if (!readFull(in, head.data(), head.size(), got) || got != head.size()
        || std::memcmp(head.data(), kMagic.data(), kMagic.size()) != 0)
        return fail(why, "not a sealed backup of this kind");

    // The file key, opened with the secret key and the public key that belongs to it.
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> publicKey{};
    crypto_scalarmult_base(publicKey.data(), secretKey.data());
    SecretBuffer fileKey(crypto_secretstream_xchacha20poly1305_KEYBYTES);
    if (crypto_box_seal_open(fileKey.data(), head.data() + kMagic.size(), kSealedKeyBytes, publicKey.data(), secretKey.data()) != 0)
        return fail(why, "this key does not open this backup");
    fileKey.setSize(fileKey.capacity());

    Stream stream;
    if (!readFull(in, streamHeader.data(), streamHeader.size(), got) || got != streamHeader.size()
        || crypto_secretstream_xchacha20poly1305_init_pull(&stream, streamHeader.data(), fileKey.data()) != 0)
        return fail(why, "the backup is cut short");
    fileKey.clear();

    // Each record checked before a byte of it is written; the final tag must come, and nothing after it.
    std::vector<unsigned char> sealed(kRecordBytes + kRecordOverhead), plain(kRecordBytes);
    const char* problem = nullptr;
    for (unsigned char tag = 0; tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL;) {
        if (!readFull(in, sealed.data(), sealed.size(), got)) { problem = "the backup could not be read"; break; }
        if (got < kRecordOverhead) { problem = "the backup is cut short"; break; }

        unsigned long long plainSize = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(&stream, plain.data(), &plainSize, &tag, sealed.data(), got,
                                                       head.data(), head.size()) != 0) {
            problem = "the backup was changed or is damaged";
            break;
        }
        if (!writeAll(out, plain.data(), static_cast<std::size_t>(plainSize))) { problem = "the opened backup could not be written"; break; }
        if (tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL && got < sealed.size()) { problem = "the backup is cut short"; break; }
    }
    sodium_memzero(&stream, sizeof stream);
    sodium_memzero(plain.data(), plain.size());
    if (problem) return fail(why, problem);

    unsigned char extra = 0;
    if (!readFull(in, &extra, 1, got) || got != 0) return fail(why, "the backup has data after its end");
    return true;
}

int makeKeysCommand(const std::string& file) {
    if (::access(file.c_str(), F_OK) == 0) {
        std::cerr << "FATAL: " << file << " exists; a new key pair never replaces one.\n";
        return 1;
    }

    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> publicKey{};
    SecretBuffer secret(crypto_box_SECRETKEYBYTES);
    crypto_box_keypair(publicKey.data(), secret.data());
    secret.setSize(secret.capacity());

    std::cerr << "The passphrase opens the secret key in " << file << ", and with it every backup.\n"
                 "Keep the file and the passphrase away from the server.\n";
    if (!serverkey::askNewPassphrase(file, secret)) return 1;

    std::array<char, 2 * crypto_box_PUBLICKEYBYTES + 1> hex{};
    sodium_bin2hex(hex.data(), hex.size(), publicKey.data(), publicKey.size());
    std::cout << "BACKUP_PUBLIC_KEY=" << hex.data() << "\n";
    return 0;
}

int sealCommand(const std::string& publicKeyHex) {
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> publicKey{};
    std::size_t length = 0;
    if (sodium_hex2bin(publicKey.data(), publicKey.size(), publicKeyHex.c_str(), publicKeyHex.size(), nullptr, &length, nullptr) != 0
        || length != publicKey.size()) {
        std::cerr << "FATAL: the public key is 64 hexadecimal characters.\n";
        return 1;
    }

    std::string why;
    if (seal(publicKey.data(), STDIN_FILENO, STDOUT_FILENO, &why)) return 0;
    std::cerr << "FATAL: " << why << ".\n";
    return 1;
}

int openCommand(const std::string& keyFile, const std::string& inPath, const std::string& outPath) {
    const int in = ::open(inPath.c_str(), O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        std::cerr << "FATAL: " << inPath << ": " << std::strerror(errno) << ".\n";
        return 1;
    }
    const bool toFile = outPath != "-";
    const int out = toFile ? ::open(outPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : STDOUT_FILENO;
    if (out < 0) {
        std::cerr << "FATAL: " << outPath << ": " << std::strerror(errno) << ".\n";
        ::close(in);
        return 1;
    }

    SecretBuffer secret(serverkey::kKeyBytes);
    std::string why = "the backup key did not open";
    bool opened = unlockSecret(keyFile, secret) && open(secret, in, out, &why);
    secret.clear();
    ::close(in);
    if (toFile && ::close(out) != 0 && opened) {
        opened = false;
        why = "the opened backup could not be written";
    }
    if (opened) return 0;

    // What was written of a backup that failed is never left to be mistaken for the whole.
    if (toFile) ::unlink(outPath.c_str());
    std::cerr << "FATAL: " << why << ".\n";
    return 1;
}

}
