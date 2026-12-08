/** @file Zip.h @brief A zip archive of stored entries: the writer both programs use for a data export, and a reader of its own archives. */
#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QIODevice>
#include <QString>
#include <QVector>
#include <QtEndian>

#include <array>
#include <optional>

namespace synapsys::zip {

    /** @return The CRC-32 of @p size bytes at @p data, continued from @p crc. */
    inline quint32 crc32(const char* data, qint64 size, quint32 crc = 0) {
        static const std::array<quint32, 256> table = [] {
            std::array<quint32, 256> t{};
            for (quint32 i = 0; i < 256; ++i) {
                quint32 c = i;
                for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                t[i] = c;
            }
            return t;
        }();
        crc = ~crc;
        for (qint64 i = 0; i < size; ++i) crc = table[(crc ^ quint8(data[i])) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }

    namespace detail {
        inline constexpr quint32 kLocal = 0x04034b50, kDescriptor = 0x08074b50, kCentral = 0x02014b50;
        inline constexpr quint32 kEnd = 0x06054b50, kEnd64 = 0x06064b50, kLocator64 = 0x07064b50;
        inline constexpr quint32 kMax32 = 0xFFFFFFFFu;
        inline constexpr quint16 kFlags = 0x0808;   // sizes after the data, UTF-8 names
        inline constexpr quint16 kVersion = 45;     // ZIP64
        inline constexpr quint16 kMadeBy = 0x0300 | kVersion;   // Unix, so unzip keeps UTF-8 names as they are
        inline constexpr quint32 kFileMode = 0100644u << 16;

        inline void put16(QByteArray& out, quint16 v) { char b[2]; qToLittleEndian(v, b); out.append(b, 2); }
        inline void put32(QByteArray& out, quint32 v) { char b[4]; qToLittleEndian(v, b); out.append(b, 4); }
        inline void put64(QByteArray& out, quint64 v) { char b[8]; qToLittleEndian(v, b); out.append(b, 8); }
        inline quint16 get16(const char* p) { return qFromLittleEndian<quint16>(p); }
        inline quint32 get32(const char* p) { return qFromLittleEndian<quint32>(p); }
        inline quint64 get64(const char* p) { return qFromLittleEndian<quint64>(p); }
    }

    /** @brief Writes stored entries one after another; nothing seeks back, so any device that takes writes will do. */
    class ZipWriter {
    public:
        /** @brief Writes onto @p out; every entry carries @p time as its modification time. */
        explicit ZipWriter(QIODevice& out, const QDateTime& time = QDateTime::currentDateTime()) : out_(out) {
            const QDate d = time.date();
            const QTime t = time.time();
            dosDate_ = quint16(((qMax(d.year(), 1980) - 1980) << 9) | (d.month() << 5) | d.day());
            dosTime_ = quint16((t.hour() << 11) | (t.minute() << 5) | (t.second() / 2));
        }

        /** @brief Starts an entry named @p name (forward slashes); its bytes follow through write(). */
        bool begin(const QString& name) {
            if (open_ || failed_) return false;
            Entry e;
            e.name = name.toUtf8();
            e.offset = written_;

            QByteArray h;
            detail::put32(h, detail::kLocal);
            detail::put16(h, detail::kVersion);
            detail::put16(h, detail::kFlags);
            detail::put16(h, 0);   // stored
            detail::put16(h, dosTime_);
            detail::put16(h, dosDate_);
            detail::put32(h, 0);
            detail::put32(h, detail::kMax32);
            detail::put32(h, detail::kMax32);
            detail::put16(h, quint16(e.name.size()));
            detail::put16(h, 20);
            h += e.name;
            detail::put16(h, 1);   // ZIP64 extra: the sizes follow in the descriptor
            detail::put16(h, 16);
            detail::put64(h, 0);
            detail::put64(h, 0);

            entries_.append(e);
            open_ = true;
            return send(h);
        }

        /** @brief Adds @p bytes to the open entry. */
        bool write(const QByteArray& bytes) {
            if (!open_) return false;
            Entry& e = entries_.last();
            e.crc = crc32(bytes.constData(), bytes.size(), e.crc);
            e.size += bytes.size();
            return send(bytes);
        }

        /** @brief Closes the open entry with its descriptor. */
        bool end() {
            if (!open_) return false;
            open_ = false;
            const Entry& e = entries_.last();
            QByteArray d;
            detail::put32(d, detail::kDescriptor);
            detail::put32(d, e.crc);
            detail::put64(d, e.size);
            detail::put64(d, e.size);
            return send(d);
        }

        /** @brief One whole entry at once. */
        bool add(const QString& name, const QByteArray& bytes) { return begin(name) && write(bytes) && end(); }

        /** @brief Writes the central directory; the archive is complete when this returns true. */
        bool finish() {
            if (open_ || failed_) return false;
            const quint64 start = written_;
            QByteArray c;
            for (const Entry& e : entries_) {
                const bool bigSize = e.size >= detail::kMax32, bigOffset = e.offset >= detail::kMax32;
                QByteArray extra;
                if (bigSize) { detail::put64(extra, e.size); detail::put64(extra, e.size); }
                if (bigOffset) detail::put64(extra, e.offset);

                detail::put32(c, detail::kCentral);
                detail::put16(c, detail::kMadeBy);
                detail::put16(c, detail::kVersion);
                detail::put16(c, detail::kFlags);
                detail::put16(c, 0);
                detail::put16(c, dosTime_);
                detail::put16(c, dosDate_);
                detail::put32(c, e.crc);
                detail::put32(c, bigSize ? detail::kMax32 : quint32(e.size));
                detail::put32(c, bigSize ? detail::kMax32 : quint32(e.size));
                detail::put16(c, quint16(e.name.size()));
                detail::put16(c, quint16(extra.isEmpty() ? 0 : extra.size() + 4));
                detail::put16(c, 0);
                detail::put16(c, 0);
                detail::put16(c, 0);
                detail::put32(c, detail::kFileMode);
                detail::put32(c, bigOffset ? detail::kMax32 : quint32(e.offset));
                c += e.name;
                if (!extra.isEmpty()) { detail::put16(c, 1); detail::put16(c, quint16(extra.size())); c += extra; }
            }
            const quint64 size = quint64(c.size());
            const quint64 count = quint64(entries_.size());
            const bool big = count >= 0xFFFF || start >= detail::kMax32 || size >= detail::kMax32;

            if (big) {
                const quint64 end64 = start + size;
                detail::put32(c, detail::kEnd64);
                detail::put64(c, 44);
                detail::put16(c, detail::kVersion);
                detail::put16(c, detail::kVersion);
                detail::put32(c, 0);
                detail::put32(c, 0);
                detail::put64(c, count);
                detail::put64(c, count);
                detail::put64(c, size);
                detail::put64(c, start);
                detail::put32(c, detail::kLocator64);
                detail::put32(c, 0);
                detail::put64(c, end64);
                detail::put32(c, 1);
            }
            detail::put32(c, detail::kEnd);
            detail::put16(c, 0);
            detail::put16(c, 0);
            detail::put16(c, big ? 0xFFFF : quint16(count));
            detail::put16(c, big ? 0xFFFF : quint16(count));
            detail::put32(c, big ? detail::kMax32 : quint32(size));
            detail::put32(c, big ? detail::kMax32 : quint32(start));
            detail::put16(c, 0);
            return send(c);
        }

    private:
        struct Entry {
            QByteArray name;
            quint64 offset = 0;
            quint64 size = 0;
            quint32 crc = 0;
        };

        bool send(const QByteArray& bytes) {
            if (failed_) return false;
            if (out_.write(bytes) != bytes.size()) { failed_ = true; return false; }
            written_ += quint64(bytes.size());
            return true;
        }

        QIODevice& out_;
        QVector<Entry> entries_;
        quint64 written_ = 0;
        quint16 dosDate_ = 0, dosTime_ = 0;
        bool open_ = false;
        bool failed_ = false;
    };

    /** @brief One stored entry of an archive ZipWriter made. */
    struct ZipEntry {
        QString name;
        quint64 dataOffset = 0;
        quint64 size = 0;
        quint32 crc = 0;
    };

    /** @return The entries of the ZipWriter archive on @p in (a seekable device), or nothing for anything else. */
    inline std::optional<QVector<ZipEntry>> zipEntries(QIODevice& in) {
        using namespace detail;
        const qint64 total = in.size();
        if (total < 22 || !in.seek(total - 22)) return std::nullopt;
        const QByteArray end = in.read(22);
        if (end.size() != 22 || get32(end.constData()) != kEnd) return std::nullopt;

        quint64 count = get16(end.constData() + 10), size = get32(end.constData() + 12), start = get32(end.constData() + 16);
        if (count == 0xFFFF || size == kMax32 || start == kMax32) {
            if (total < 22 + 20 + 56 || !in.seek(total - 22 - 20)) return std::nullopt;
            const QByteArray loc = in.read(20);
            if (loc.size() != 20 || get32(loc.constData()) != kLocator64 || !in.seek(qint64(get64(loc.constData() + 8)))) return std::nullopt;
            const QByteArray e64 = in.read(56);
            if (e64.size() != 56 || get32(e64.constData()) != kEnd64) return std::nullopt;
            count = get64(e64.constData() + 32);
            size = get64(e64.constData() + 40);
            start = get64(e64.constData() + 48);
        }
        if (start + size > quint64(total) || !in.seek(qint64(start))) return std::nullopt;
        const QByteArray dir = in.read(qint64(size));
        if (quint64(dir.size()) != size) return std::nullopt;

        QVector<ZipEntry> out;
        qsizetype p = 0;
        for (quint64 i = 0; i < count; ++i) {
            if (p + 46 > dir.size() || get32(dir.constData() + p) != kCentral || get16(dir.constData() + p + 10) != 0) return std::nullopt;
            const char* h = dir.constData() + p;
            const int nameLen = get16(h + 28), extraLen = get16(h + 30), noteLen = get16(h + 32);
            if (p + 46 + nameLen + extraLen + noteLen > dir.size()) return std::nullopt;

            ZipEntry e;
            e.crc = get32(h + 16);
            e.size = get32(h + 24);
            quint64 offset = get32(h + 42);
            e.name = QString::fromUtf8(h + 46, nameLen);
            const char* x = h + 46 + nameLen;
            for (int q = 0; q + 4 <= extraLen;) {
                const int id = get16(x + q), len = get16(x + q + 2);
                const char* v = x + q + 4;
                if (id == 1) {
                    int at = 0;
                    if (e.size == kMax32 && at + 16 <= len) { e.size = get64(v + at); at += 16; }
                    if (offset == kMax32 && at + 8 <= len) offset = get64(v + at);
                }
                q += 4 + len;
            }
            if (!in.seek(qint64(offset))) return std::nullopt;
            const QByteArray local = in.read(30);
            if (local.size() != 30 || get32(local.constData()) != kLocal) return std::nullopt;
            e.dataOffset = offset + 30 + get16(local.constData() + 26) + get16(local.constData() + 28);
            if (e.dataOffset + e.size > start) return std::nullopt;

            out.append(e);
            p += 46 + nameLen + extraLen + noteLen;
        }
        return out;
    }

}
