/**
 * @file GifSanitizer.h
 * @brief Rebuilds an uploaded GIF from the blocks a picture needs, without decoding it.
 * @author SashexSRB
 *
 * Never decoded: there is no GIF encoder here, and decoding bytes a user chose is what PNG-only stills avoid.
 * Walked block by block, every length checked against what is left; only the header, colour tables, frame timing,
 * loop count and frame data are kept, within a dimension and frame cap. Clients still decode it under their own limits.
 */

#pragma once

#include <QByteArray>

namespace synapsys::gif {

    /** @brief Most frames a stored GIF may have. */
    inline constexpr int kMaxFrames = 1000;

    /** @return Whether @p bytes start like a GIF. */
    inline bool looksLikeGif(const QByteArray& bytes) {
        return bytes.startsWith("GIF87a") || bytes.startsWith("GIF89a");
    }

    namespace detail {
        inline int u8(const QByteArray& d, qsizetype i) { return static_cast<unsigned char>(d[i]); }
        inline int le16(const QByteArray& d, qsizetype i) { return u8(d, i) | (u8(d, i + 1) << 8); }

        /** @brief Steps over a sub-block chain from @p pos, copying it to @p out if given; false if it runs past the end unterminated. */
        inline bool subBlocks(const QByteArray& d, qsizetype& pos, QByteArray* out) {
            while (true) {
                if (pos >= d.size()) return false;
                const int len = u8(d, pos);
                if (len == 0) {
                    if (out) out->append('\0');
                    ++pos;
                    return true;
                }
                if (pos + 1 + len > d.size()) return false;
                if (out) out->append(d.constData() + pos, 1 + len);
                pos += 1 + len;
            }
        }
    }

    /**
     * @brief Checks a GIF and writes it out again from the blocks it is allowed to keep.
     * @p out: left alone on failure. @return false unless @p in is a whole, well-formed GIF within @p maxWidth by @p maxHeight.
     */
    inline bool sanitize(const QByteArray& in, int maxWidth, int maxHeight, QByteArray& out) {
        using namespace detail;
        if (in.size() < 14 || !looksLikeGif(in)) return false;

        const int width = le16(in, 6), height = le16(in, 8);
        if (width < 1 || height < 1 || width > maxWidth || height > maxHeight) return false;

        QByteArray result;
        result.reserve(in.size());
        result.append("GIF89a", 6);

        // Logical screen: size, flags, background, aspect; then the global colour table.
        const int screenFlags = u8(in, 10);
        qsizetype pos = 13;
        result.append(in.constData() + 6, 7);
        if (screenFlags & 0x80) {
            const qsizetype table = 3 * (qsizetype(1) << ((screenFlags & 0x07) + 1));
            if (pos + table > in.size()) return false;
            result.append(in.constData() + pos, table);
            pos += table;
        }

        int frames = 0;
        bool loopWritten = false;

        while (true) {
            if (pos >= in.size()) return false;            // no trailer
            const int introducer = u8(in, pos);

            if (introducer == 0x3B) {                      // trailer: anything after it is dropped
                if (frames == 0) return false;
                result.append('\x3B');
                out = result;
                return true;
            }

            if (introducer == 0x21) {                      // an extension
                if (pos + 2 > in.size()) return false;
                const int label = u8(in, pos + 1);
                pos += 2;

                if (label == 0xF9) {                       // graphic control: timing, disposal, transparency
                    if (pos + 6 > in.size() || u8(in, pos) != 4 || u8(in, pos + 5) != 0) return false;
                    result.append("\x21\xF9", 2);
                    result.append(in.constData() + pos, 6);
                    pos += 6;
                    continue;
                }

                if (label == 0xFF && pos + 12 <= in.size() && u8(in, pos) == 11) {
                    const QByteArray id = in.mid(pos + 1, 11);
                    pos += 12;

                    // Only the loop count is kept, rewritten in its one form: a 3-byte sub-block, 1, little-endian count.
                    if ((id == "NETSCAPE2.0" || id == "ANIMEXTS1.0") && !loopWritten
                        && pos + 5 <= in.size() && u8(in, pos) == 3 && u8(in, pos + 1) == 1) {
                        result.append("\x21\xFF\x0BNETSCAPE2.0\x03\x01", 16);
                        result.append(in.constData() + pos + 2, 2);
                        result.append('\0');
                        loopWritten = true;
                        pos += 4;
                    }

                    if (!subBlocks(in, pos, nullptr)) return false;
                    continue;
                }

                // Comments, plain text, any other application's data: stepped over, not kept.
                if (!subBlocks(in, pos, nullptr)) return false;
                continue;
            }

            if (introducer == 0x2C) {                      // a frame
                if (pos + 10 > in.size()) return false;
                const int left = le16(in, pos + 1), top = le16(in, pos + 3);
                const int w = le16(in, pos + 5), h = le16(in, pos + 7);
                const int flags = u8(in, pos + 9);
                if (w < 1 || h < 1 || left + w > width || top + h > height) return false;
                if (++frames > kMaxFrames) return false;

                result.append(in.constData() + pos, 10);
                pos += 10;
                if (flags & 0x80) {
                    const qsizetype table = 3 * (qsizetype(1) << ((flags & 0x07) + 1));
                    if (pos + table > in.size()) return false;
                    result.append(in.constData() + pos, table);
                    pos += table;
                }

                if (pos >= in.size()) return false;
                const int minCodeSize = u8(in, pos);
                if (minCodeSize < 2 || minCodeSize > 8) return false;
                result.append(char(minCodeSize));
                ++pos;
                if (!subBlocks(in, pos, &result)) return false;
                continue;
            }

            return false;                                  // not a GIF block
        }
    }
}
