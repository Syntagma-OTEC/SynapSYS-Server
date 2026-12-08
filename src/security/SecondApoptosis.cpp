#include "src/security/SecondApoptosis.h"
#include "src/security/ServerKey.h"
#include "src/utils/dotenv.h"

#include <QDir>
#include <sodium.h>

#include <array>
#include <cerrno>
#include <cstring>

#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::secondapoptosis {

namespace {
    using utils::SecretBuffer;
    namespace privatefile = security::privatefile;

    /** @brief Room for the longest hash crypto_pwhash_str writes, its terminator included. */
    using HashText = std::array<char, crypto_pwhash_STRBYTES>;

    /** @brief Reads the hash, terminated. False when there is none or it cannot be one. */
    bool readHash(HashText& hash) {
        hash.fill(0);
        std::size_t got = 0;
        if (privatefile::read(path(), hash.data(), hash.size() - 1, &got) != privatefile::Status::Ok || got == 0
            || std::memchr(hash.data(), 0, got) != nullptr) { hash.fill(0); return false; }
        return std::strncmp(hash.data(), crypto_pwhash_STRPREFIX, std::strlen(crypto_pwhash_STRPREFIX)) == 0;
    }
}

std::string path() {
    const std::string configured = dotenv::config.get<std::string>("SECOND_APOPTOSIS_FILE", "");
    if (!configured.empty()) return configured;
    return serverkey::besideKey("second-apoptosis");
}

bool isSet() {
    HashText hash;
    return readHash(hash);
}

bool set(const SecretBuffer& code) {
    if (code.size() < kMinCodeBytes) return false;

    HashText hash{};
    if (crypto_pwhash_str(hash.data(), reinterpret_cast<const char*>(code.data()), code.size(),
                          crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE) != 0)
        return false;

    // Synced and renamed over the old one: a crash leaves one code or the other, never half.
    const bool written = privatefile::write(path(), hash.data(), std::strlen(hash.data()), privatefile::Mode::Replace) == privatefile::Status::Ok;
    sodium_memzero(hash.data(), hash.size());
    return written;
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

    // Sealed under that key, the identity is unopenable and in a new server's way. The caller wipes its key in memory.
    serverkey::erase(serverkey::identityFilePath());

    // Data exports are members' data in the clear, which no key wipe reaches.
    QDir(QString::fromStdString(serverkey::besideKey(serverkey::kExportsFolder))).removeRecursively();

    // The code is no use without the key, and says nothing anyone needs.
    const std::string file = path();
    ::unlink(file.c_str());
    ::unlink((file + ".new").c_str());
    privatefile::syncDirectoryOf(file);

    return gone;
}

}
