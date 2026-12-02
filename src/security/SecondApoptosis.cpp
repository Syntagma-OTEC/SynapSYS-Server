#include "src/security/SecondApoptosis.h"
#include "src/security/ServerKey.h"
#include "src/utils/dotenv.h"

#include <sodium.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::secondapoptosis {

namespace {
    using utils::SecretBuffer;

    /** @brief Room for the longest hash crypto_pwhash_str writes, its terminator included. */
    using HashText = std::array<char, crypto_pwhash_STRBYTES>;

    std::string directoryOf(const std::string& file) {
        const auto slash = file.find_last_of('/');
        return slash == std::string::npos ? "." : (slash == 0 ? "/" : file.substr(0, slash));
    }

    void syncDirectoryOf(const std::string& file) {
        const int fd = ::open(directoryOf(file).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return;
        ::fsync(fd);
        ::close(fd);
    }

    bool writeAll(int fd, const char* data, std::size_t length) {
        while (length > 0) {
            const ssize_t n = ::write(fd, data, length);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            data += n;
            length -= static_cast<std::size_t>(n);
        }
        return true;
    }

    /** @brief Reads the hash, terminated. False when there is none or it cannot be one. */
    bool readHash(HashText& hash) {
        hash.fill(0);
        const int fd = ::open(path().c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return false;

        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
            || st.st_size <= 0 || st.st_size >= static_cast<off_t>(hash.size())) {
            ::close(fd);
            return false;
        }

        std::size_t got = 0;
        const auto want = static_cast<std::size_t>(st.st_size);
        while (got < want) {
            const ssize_t n = ::read(fd, hash.data() + got, want - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += static_cast<std::size_t>(n);
        }
        ::close(fd);

        if (got != want || std::memchr(hash.data(), 0, got) != nullptr) { hash.fill(0); return false; }
        return std::strncmp(hash.data(), crypto_pwhash_STRPREFIX, std::strlen(crypto_pwhash_STRPREFIX)) == 0;
    }
}

std::string path() {
    const std::string configured = dotenv::config.get<std::string>("SECOND_APOPTOSIS_FILE", "");
    if (!configured.empty()) return configured;
    return directoryOf(serverkey::path()) + "/second-apoptosis";
}

bool isSet() {
    HashText hash;
    return readHash(hash);
}

bool fileIsPrivate() {
    const std::string file = path();
    struct stat st{};
    if (::lstat(file.c_str(), &st) != 0) return true;

    const char* why = S_ISLNK(st.st_mode)                  ? "is a symbolic link"
                    : st.st_uid != ::geteuid()             ? "belongs to another user"
                    : (st.st_mode & (S_IRWXG | S_IRWXO))   ? "is readable by other users"
                                                           : nullptr;
    if (!why) return true;
    std::cerr << "FATAL: " << file << " " << why << ". It holds the hash of a console code.\n"
                 "       Keep it as this user's own, mode 600: chmod 600 " << file << "\n";
    return false;
}

bool set(const SecretBuffer& code) {
    if (code.size() < kMinCodeBytes) return false;

    HashText hash{};
    if (crypto_pwhash_str(hash.data(), reinterpret_cast<const char*>(code.data()), code.size(),
                          crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE) != 0)
        return false;

    // A new file, synced, then renamed over the old one: a crash leaves one
    // code or the other, never half of either.
    const std::string file = path();
    const std::string temp = file + ".new";
    ::unlink(temp.c_str());

    const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;

    const bool written = writeAll(fd, hash.data(), std::strlen(hash.data())) && ::fsync(fd) == 0;
    ::close(fd);
    sodium_memzero(hash.data(), hash.size());

    if (!written || ::rename(temp.c_str(), file.c_str()) != 0) {
        ::unlink(temp.c_str());
        return false;
    }

    syncDirectoryOf(file);
    return true;
}

bool matches(const SecretBuffer& code) {
    HashText hash;
    if (!readHash(hash)) return false;

    const bool same = crypto_pwhash_str_verify(hash.data(), reinterpret_cast<const char*>(code.data()),
                                               code.size()) == 0;
    sodium_memzero(hash.data(), hash.size());
    return same;
}

bool fire() {
    // The key first: from the moment its file is gone, the data is unreadable.
    const std::string key = serverkey::path();
    serverkey::erase(key);

    struct stat st{};
    const bool gone = ::lstat(key.c_str(), &st) != 0 && errno == ENOENT;

    // The identity was sealed under that key: unopenable now, and in the way
    // of a new server started here. Its secret key in memory is wiped by the
    // caller.
    serverkey::erase(serverkey::identityFilePath());

    // The code is no use without the key, and says nothing anyone needs.
    const std::string file = path();
    ::unlink(file.c_str());
    ::unlink((file + ".new").c_str());
    syncDirectoryOf(file);

    return gone;
}

}
