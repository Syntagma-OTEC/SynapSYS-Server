#include "src/services/export/SealedChunks.h"

#include <QFile>
#include <QtEndian>

namespace synapsys::services::sealedchunks {

namespace {

    // The record's index as its additional data, so records cannot be moved.
    QByteArray indexBytes(quint64 index) {
        QByteArray bytes(8, '\0');
        qToLittleEndian(index, bytes.data());
        return bytes;
    }

}

Writer::Writer(QIODevice& out, const unsigned char* key, int chunk) : out_(out), key_(key), chunk_(chunk) {
    open(QIODevice::WriteOnly);
}

bool Writer::finish() {
    if (!failed_ && !pending_.isEmpty()) seal(pending_.constData(), int(pending_.size()));
    pending_.clear();
    return !failed_;
}

bool Writer::seal(const char* data, int length) {
    QByteArray record(kOverhead + length, Qt::Uninitialized);
    auto* nonce = reinterpret_cast<unsigned char*>(record.data());
    randombytes_buf(nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);

    const QByteArray ad = indexBytes(index_++);
    crypto_aead_xchacha20poly1305_ietf_encrypt(nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, nullptr,
                                               reinterpret_cast<const unsigned char*>(data), quint64(length),
                                               reinterpret_cast<const unsigned char*>(ad.constData()), quint64(ad.size()),
                                               nullptr, nonce, key_);
    if (out_.write(record) != record.size()) failed_ = true;
    return !failed_;
}

qint64 plainSize(qint64 sealedSize, int chunk) {
    const qint64 records = (sealedSize + chunk + kOverhead - 1) / (chunk + kOverhead);
    return sealedSize - records * kOverhead;
}

QByteArray read(const std::string& path, const unsigned char* key, int chunk, int index) {
    QFile file(QString::fromStdString(path));
    if (index < 0 || !file.open(QIODevice::ReadOnly) || !file.seek(qint64(index) * (chunk + kOverhead))) return {};
    const QByteArray record = file.read(chunk + kOverhead);
    if (record.size() <= kOverhead) return {};

    QByteArray plain(record.size() - kOverhead, Qt::Uninitialized);
    const auto* nonce = reinterpret_cast<const unsigned char*>(record.constData());
    const QByteArray ad = indexBytes(quint64(index));
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(reinterpret_cast<unsigned char*>(plain.data()), nullptr, nullptr,
                                                   nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
                                                   quint64(record.size() - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES),
                                                   reinterpret_cast<const unsigned char*>(ad.constData()), quint64(ad.size()),
                                                   nonce, key) != 0)
        return {};
    return plain;
}

}
