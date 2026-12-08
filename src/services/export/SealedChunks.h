/** @file SealedChunks.h @brief A file sealed in records of a fixed size under a key held in memory: written in order, read one record at a time. */
#pragma once

#include <QByteArray>
#include <QIODevice>

#include <sodium.h>

#include <string>

namespace synapsys::services::sealedchunks {

    /** @brief What sealing adds to a record: its nonce and its tag. */
    inline constexpr int kOverhead = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES;

    /** @brief Seals what is written to it onto @p out, @p chunk bytes to a record, each bound to its index; finish() seals the last. */
    class Writer : public QIODevice {
    public:
        Writer(QIODevice& out, const unsigned char* key, int chunk);

        /** @brief Seals what is left as the last, shorter record. @return false when a write failed. */
        bool finish();

    protected:
        qint64 readData(char*, qint64) override { return -1; }
        qint64 writeData(const char* data, qint64 length) override {
            if (failed_) return -1;
            pending_.append(data, length);
            int at = 0;
            while (pending_.size() - at >= chunk_) {
                if (!seal(pending_.constData() + at, chunk_)) return -1;
                at += chunk_;
            }
            pending_.remove(0, at);
            return length;
        }

    private:
        bool seal(const char* data, int length);

        QIODevice& out_;
        const unsigned char* key_;
        int chunk_;
        QByteArray pending_;
        quint64 index_ = 0;
        bool failed_ = false;
    };

    /** @return The archive's size behind a sealed file of @p sealedSize bytes. */
    qint64 plainSize(qint64 sealedSize, int chunk);

    /** @return Record @p index of the file at @p path, opened; empty when it is missing or does not open. */
    QByteArray read(const std::string& path, const unsigned char* key, int chunk, int index);

}
