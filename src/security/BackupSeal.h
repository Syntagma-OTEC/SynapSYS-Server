/** @file BackupSeal.h @brief Seals a backup to a public key, so a server that makes backups cannot open them; one secret key opens them. */
#pragma once

#include "src/utils/SecretBuffer.h"

#include <cstddef>
#include <string>

namespace synapsys::services::backupseal {

    /** @brief Plain bytes in each sealed record; the last record may hold fewer. */
    inline constexpr std::size_t kRecordBytes = 64 * 1024;

    /** @brief Seals what is read from @p in to the public key @p publicKey (32 bytes), written to @p out. @return false with @p why on failure. */
    bool seal(const unsigned char* publicKey, int in, int out, std::string* why);

    /** @brief Opens a sealed backup from @p in with @p secretKey (32 bytes) into @p out, writing only records that opened. @return false with @p why on failure. */
    bool open(const utils::SecretBuffer& secretKey, int in, int out, std::string* why);

    /** @brief --backup-keys: a new key pair, the secret wrapped under a passphrase in @p file, the public key printed. @return The exit code. */
    int makeKeysCommand(const std::string& file);

    /** @brief --seal-backup: standard input sealed to @p publicKeyHex on standard output. @return The exit code. */
    int sealCommand(const std::string& publicKeyHex);

    /** @brief --open-backup: @p inPath opened with the key in @p keyFile into @p outPath ("-" for standard output). @return The exit code. */
    int openCommand(const std::string& keyFile, const std::string& inPath, const std::string& outPath);

}
