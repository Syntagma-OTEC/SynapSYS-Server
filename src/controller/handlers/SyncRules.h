/**
 * @file SyncRules.h
 * @brief The rules of the sync log that need no database: entry shapes and sizes, caps, tags, compaction and pins.
 * @author SashexSRB
 *
 * Header-only and free of server state, so each rule is tested on its own
 * (tests/tst_syncrules.cpp). The handler reads what it needs from the
 * database and the connection, then asks these.
 *
 * The sync log is an account's own record of what its devices keep: sealed
 * entries the server stores and hands back in order, without being able to
 * open them. Each entry is sealed under a key only the account's devices
 * hold, padded to one of a few sizes, so the server learns how many there
 * are and roughly how large, and nothing of what they say.
 */

#pragma once

#include "DeviceRules.h"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>

namespace synapsys::controller::sync {

    // --- Sizes ---------------------------------------------------------------

    /**
     * @brief The sizes a sealed entry's plaintext is padded to: 256 B up to 1 MiB, each four times the last.
     *
     * Up to 1 MiB, so an append of them in base64 stays inside the 4 MiB any request may declare.
     */
    inline constexpr std::array<qint64, 7> kBuckets{ 256, 1024, 4096, 16384, 65536, 262144, 1048576 };

    /** @brief What sealing adds to the padded plaintext: the 24-byte nonce in front, the 16-byte tag behind. */
    inline constexpr qint64 kSealOverhead = 24 + 16;

    /** @brief Largest sealed entry, decoded. */
    inline constexpr qint64 kMaxBlobBytes = kBuckets.back() + kSealOverhead;

    /** @brief Bytes of an entry's tag: a keyed BLAKE2b-256 of what the entry is about. */
    inline constexpr int kTagBytes = 32;

    /** @brief Most entries one append carries. */
    inline constexpr int kMaxEntriesPerAppend = 64;

    /** @brief Most sealed bytes one append carries, decoded: what a 4 MiB request holds in base64, beside its JSON. */
    inline constexpr qint64 kMaxAppendBytes = 2816ll * 1024;

    /** @brief Most attachments one entry pins. */
    inline constexpr int kMaxPinsPerEntry = 16;

    /** @brief Most pins one append names in all, each a lookup of the file. */
    inline constexpr int kMaxPinsPerAppend = 256;

    /** @brief Most entries one read hands back. */
    inline constexpr int kMaxReadEntries = 256;

    /**
     * @brief Most sealed bytes one read hands back, decoded; a single larger entry still goes alone.
     *
     * With the one larger entry that may still go, a page is under 4 MiB in
     * base64: well under the 8 MiB a connection may have waiting.
     */
    inline constexpr qint64 kReadPageBytes = 2ll * 1024 * 1024;

    /** @brief The highest sequence number taken from a client: what a JSON number holds exactly. */
    inline constexpr qint64 kMaxSeq = (1ll << 53) - 1;

    /** @brief An SK version: from 1, as the account keys count them. */
    inline constexpr quint32 kMaxSkVersion = 0x7FFFFFFF;

    // --- Kinds -----------------------------------------------------------------

    /** @brief What an entry is, as far as the server needs to know: caps and the history switch. */
    enum class Kind : quint8 {
        Item      = 1, ///< A setting or a piece of state: kept whatever the switch says.
        Message   = 2, ///< A kept message, an edit or a deletion of one: only while the switch is on.
        Snapshot  = 3, ///< A page of a compaction, written by the device holding the lease.
        Tombstone = 4, ///< A deletion with nothing else in it.
    };

    /** @brief Whether @p k is one of the kinds. */
    inline bool isKind(int k) { return k >= 1 && k <= 4; }

    /**
     * @brief Whether a sealed entry has a size the client's padding makes: a bucket plus the seal.
     * @param bytes Its decoded size.
     */
    inline bool isSealedSize(qint64 bytes) {
        return std::any_of(kBuckets.cbegin(), kBuckets.cend(), [bytes](qint64 b) { return b + kSealOverhead == bytes; });
    }

    /**
     * @brief Whether @p s is an id of 32 lower-case hex digits: an attachment's, a compaction's, a catch-up pair's.
     * @param s What the client sent.
     */
    inline bool isHexId(const QString& s) { return devices::isDeviceId(s); }

    /**
     * @brief A sequence number the client sent, as a number or a string of digits.
     * @param v The value.
     * @return It, or nothing if it is neither, negative, fractional or past kMaxSeq.
     */
    inline std::optional<qint64> seqIn(const QJsonValue& v) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (d < 0 || d > static_cast<double>(kMaxSeq) || d != static_cast<double>(static_cast<qint64>(d))) return std::nullopt;
            return static_cast<qint64>(d);
        }
        if (!v.isString()) return std::nullopt;
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 16) return std::nullopt;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return std::nullopt;
        const qint64 n = s.toLongLong();
        if (n > kMaxSeq) return std::nullopt;
        return n;
    }

    // --- Appending ---------------------------------------------------------------

    /** @brief One entry of an append, read. */
    struct EntryIn {
        quint32 skv = 0;          ///< The SK version that sealed it.
        QByteArray tag;           ///< kTagBytes.
        bool once = false;        ///< Refused if an entry with the same tag and once is on file.
        Kind kind = Kind::Item;
        QByteArray blob;          ///< The sealed bytes.
        QStringList pins;         ///< Attachments it asks to keep, each once.
        QString compactionId;     ///< For a snapshot page: the compaction it belongs to, if it says.
        QString error;            ///< Empty when it reads; INVALID_FORMAT otherwise, and nothing else is set.
    };

    /**
     * @brief Reads one entry: {skv, tag, once, kind, blob, pins?, compactionId?}.
     *
     * The blob must be a bucket plus the seal; pins only on a message or a
     * snapshot page, and a compaction id only on a page, which is never once.
     *
     * @param v The entry.
     * @return It; error set if it does not read.
     */
    inline EntryIn parseEntry(const QJsonValue& v) {
        EntryIn e;
        const auto bad = [&e] {
            EntryIn out;
            out.error = QStringLiteral("INVALID_FORMAT");
            return out;
        };
        if (!v.isObject()) return bad();
        const QJsonObject o = v.toObject();

        const auto skv = devices::unsignedIn(o.value("skv"), kMaxSkVersion);
        if (!skv || *skv == 0) return bad();
        e.skv = *skv;

        const QString tag = o.value("tag").toString();
        if (!devices::isBase64Of(tag, kTagBytes)) return bad();
        e.tag = QByteArray::fromBase64(tag.toLatin1());

        if (o.contains("once") && !o.value("once").isBool()) return bad();
        e.once = o.value("once").toBool(false);

        const auto kind = devices::unsignedIn(o.value("kind"), 255);
        if (!kind || !isKind(static_cast<int>(*kind))) return bad();
        e.kind = static_cast<Kind>(*kind);
        if (e.kind == Kind::Snapshot && e.once) return bad();

        const QString blob = o.value("blob").toString();
        if (!devices::isBase64UpTo(blob, static_cast<int>(kMaxBlobBytes))) return bad();
        e.blob = QByteArray::fromBase64(blob.toLatin1());
        if (!isSealedSize(e.blob.size())) return bad();

        if (o.contains("pins")) {
            if (e.kind != Kind::Message && e.kind != Kind::Snapshot) return bad();
            const QJsonValue pins = o.value("pins");
            if (!pins.isArray() || pins.toArray().size() > kMaxPinsPerEntry) return bad();
            QSet<QString> seen;
            for (const QJsonValue& p : pins.toArray()) {
                const QString id = p.toString();
                if (!p.isString() || !isHexId(id) || seen.contains(id)) return bad();
                seen.insert(id);
                e.pins << id;
            }
        }

        if (o.contains("compactionId")) {
            e.compactionId = o.value("compactionId").toString();
            if (e.kind != Kind::Snapshot || !isHexId(e.compactionId)) return bad();
        }
        return e;
    }

    /**
     * @brief Reads an append's entries; a frame that does not read at all is refused whole.
     * @param obj The request: {entries: [...]}.
     * @param out One per entry, each with its own error if it does not read.
     * @return Empty when the frame reads; INVALID_FORMAT for no array, none, too many, too many bytes or pins.
     */
    inline QString parseAppend(const QJsonObject& obj, QVector<EntryIn>* out) {
        out->clear();
        const QJsonValue entries = obj.value("entries");
        if (!entries.isArray()) return QStringLiteral("INVALID_FORMAT");
        const QJsonArray array = entries.toArray();
        if (array.isEmpty() || array.size() > kMaxEntriesPerAppend) return QStringLiteral("INVALID_FORMAT");

        qint64 total = 0;
        qsizetype pins = 0;
        for (const QJsonValue& v : array) {
            out->append(parseEntry(v));
            total += out->back().blob.size();
            pins += out->back().pins.size();
        }
        if (total > kMaxAppendBytes || pins > kMaxPinsPerAppend) {
            out->clear();
            return QStringLiteral("INVALID_FORMAT");
        }
        return QString();
    }

    /**
     * @brief Which once entries of an append are refused as EXISTS.
     *
     * A once entry whose tag is on file in a once entry, or came earlier in
     * this same append in one, is refused. Entries that are not once never
     * are, and never stop another: an item may be written again and again.
     *
     * @param entries The append's entries; those with an error count for nothing.
     * @param onFile The tags of once entries already on file, among those the append names.
     * @return One flag per entry: true for EXISTS.
     */
    inline QVector<bool> onceConflicts(const QVector<EntryIn>& entries, const QSet<QByteArray>& onFile) {
        QVector<bool> out(entries.size(), false);
        QSet<QByteArray> seen = onFile;
        for (qsizetype i = 0; i < entries.size(); ++i) {
            const EntryIn& e = entries[i];
            if (!e.error.isEmpty() || !e.once) continue;
            if (seen.contains(e.tag)) out[i] = true;
            else seen.insert(e.tag);
        }
        return out;
    }

    // --- Caps ---------------------------------------------------------------------

    /** @brief MAX_SYNC_LOG_MB's bounds and default. */
    inline constexpr int kMinLogMb = 16;
    inline constexpr int kMaxLogMb = 16384;
    inline constexpr int kDefaultLogMb = 1024;

    /**
     * @brief The cap per account in bytes, from MAX_SYNC_LOG_MB as configured, held to 16..16384 MB.
     * @param configuredMb The .env value.
     */
    inline qint64 capBytesFromMb(int configuredMb) {
        return static_cast<qint64>(std::clamp(configuredMb, kMinLogMb, kMaxLogMb)) * 1024 * 1024;
    }

    /** @brief One of the account's pins, oldest first in a list of them. */
    struct PinRef {
        QString attachmentId;
        qint64 size = 0;
    };

    /** @brief What making room for an entry takes. */
    struct Room {
        bool fits = false; ///< Whether it fits, once the pins below are let go.
        int unpin = 0;     ///< How many of the oldest pins go first; 0 when it does not fit.
        qint64 freed = 0;  ///< Their bytes.
    };

    /**
     * @brief Whether an entry fits under the cap, and how many of the oldest pins go to make it fit.
     *
     * What counts is the entries on file and the attachments pinned, by
     * size. Past the cap the oldest pins go first, but only when that is
     * enough: an entry refused anyway takes nothing with it. Entries are
     * never deleted to make room; the account's devices compact instead.
     *
     * @param used Bytes counted now.
     * @param cap The cap.
     * @param incoming The entry's sealed size and the sizes of the attachments it newly pins.
     * @param oldestPins The account's pins, oldest first; those this entry pins are not among them.
     */
    inline Room makeRoom(qint64 used, qint64 cap, qint64 incoming, const QVector<PinRef>& oldestPins) {
        Room room;
        if (incoming < 0 || used < 0) return room;
        if (used + incoming <= cap) {
            room.fits = true;
            return room;
        }

        qint64 freed = 0;
        int n = 0;
        for (const PinRef& p : oldestPins) {
            freed += std::max<qint64>(0, p.size);
            ++n;
            if (used - freed + incoming <= cap) {
                room.fits = true;
                room.unpin = n;
                room.freed = freed;
                return room;
            }
        }
        return room;
    }

    /**
     * @brief Whether a compaction's page fits: pages count apart from the cap while it runs, up to the cap again.
     *
     * A log that is full is the reason to compact, so its pages cannot wait
     * for room under the cap; they may take as much again, and only for as
     * long as the compaction runs. Its commit deletes what they replace.
     *
     * @param pendingBytes The compaction's pages so far.
     * @param cap The cap.
     * @param incoming This page's sealed size.
     */
    inline bool pageFits(qint64 pendingBytes, qint64 cap, qint64 incoming) {
        return pendingBytes >= 0 && incoming >= 0 && pendingBytes + incoming <= cap;
    }

    /**
     * @brief How many of the next entries one read hands back.
     *
     * Up to kReadPageBytes of sealed bytes and @p maxEntries entries; the
     * first always, however large, so no entry is ever out of reach.
     *
     * @param sizes The next entries' sizes, in order.
     * @param maxEntries The most asked for.
     */
    inline int entriesForPage(const QVector<qint64>& sizes, int maxEntries) {
        qint64 total = 0;
        int n = 0;
        for (const qint64 s : sizes) {
            if (n >= maxEntries) break;
            if (n > 0 && total + s > kReadPageBytes) break;
            total += s;
            ++n;
        }
        return n;
    }

    /** @brief What one read hands back, decided from the next entries' sequence numbers and sizes alone. */
    struct PagePlan {
        QVector<qint64> seqs; ///< Exactly the entries to fetch, in order.
        qint64 upto = 0;      ///< The last sequence number looked at: the reader's cursor may move this far.
        bool more = false;    ///< Entries past upto.
    };

    /**
     * @brief Plans a read: which entries go, and how far the reader may move on.
     *
     * The entries are fetched by exactly these numbers, so nothing written
     * between the two queries joins the page. upto is the last of them even
     * when some do not carry their seal and are left out, so a page of only
     * such entries still moves the reader past them; with none, it stays at
     * @p afterSeq.
     *
     * @param seqs The next entries' sequence numbers, in order; one more than asked shows whether there are more.
     * @param sizes Their sizes, one per number.
     * @param maxEntries The most asked for.
     * @param afterSeq Where the read starts.
     */
    inline PagePlan planPage(const QVector<qint64>& seqs, const QVector<qint64>& sizes, int maxEntries, qint64 afterSeq) {
        PagePlan plan;
        plan.upto = afterSeq;
        if (seqs.size() != sizes.size()) return plan;

        const int n = entriesForPage(sizes, maxEntries);
        plan.seqs = seqs.mid(0, n);
        plan.more = seqs.size() > n;
        if (n > 0) plan.upto = std::max(afterSeq, seqs[n - 1]);
        return plan;
    }

    // --- Compaction ------------------------------------------------------------------

    /** @brief How long a compaction holds the account's lease after its start or its last page. */
    inline constexpr qint64 kLeaseMs = 10 * 60 * 1000;

    /** @brief Most pages one compaction commits: a cap's worth at the largest page. */
    inline constexpr int kMaxCommitPages = 16384;

    /** @brief Most pins one commit lets go of. */
    inline constexpr int kMaxCommitUnpins = 16384;

    /** @brief Accounts, or pinned files, one step of the periodic sweep takes at once. */
    inline constexpr int kSweepBatch = 500;

    /** @brief The account's compaction lease, as sync_log_state holds it. */
    struct Lease {
        QString id;          ///< 32 hex digits; empty for none.
        QString device;      ///< The device holding it.
        qint64 untilMs = 0;  ///< When it lapses.

        /** @brief Whether a compaction runs at @p nowMs. */
        bool held(qint64 nowMs) const { return !id.isEmpty() && untilMs > nowMs; }

        /** @brief Whether a lease was taken and has lapsed: its pages are to go. */
        bool lapsed(qint64 nowMs) const { return !id.isEmpty() && untilMs <= nowMs; }
    };

    /**
     * @brief Whether @p device may start a compaction now.
     *
     * One per account: another device's running lease is BUSY. The same
     * device starting again gives up its own running one, whose pages go.
     *
     * @return Empty when it may; BUSY otherwise.
     */
    inline QString mayBegin(const Lease& lease, const QString& device, qint64 nowMs) {
        if (lease.held(nowMs) && lease.device != device) return QStringLiteral("BUSY");
        return QString();
    }

    /**
     * @brief Whether a snapshot page may be appended by @p device: only the lease holder, only while it runs.
     * @param compactionId The id the page names, or empty if it names none.
     * @return Empty when it may; NO_COMPACTION otherwise.
     */
    inline QString mayAppendPage(const Lease& lease, const QString& device, qint64 nowMs, const QString& compactionId) {
        if (!lease.held(nowMs) || lease.device != device) return QStringLiteral("NO_COMPACTION");
        if (!compactionId.isEmpty() && compactionId != lease.id) return QStringLiteral("NO_COMPACTION");
        return QString();
    }

    /** @brief A commit, read. */
    struct Commit {
        QString compactionId;
        qint64 uptoSeq = 0;
        QVector<qint64> pageSeqs; ///< Sorted, each once.
        QStringList unpin;        ///< Attachments the fold dropped, each once.
    };

    /**
     * @brief Reads a commit: {compactionId, uptoSeq, pageSeqs: [...], unpin?: [...]}.
     * @return Empty when it reads; INVALID_FORMAT otherwise.
     */
    inline QString parseCommit(const QJsonObject& obj, Commit* out) {
        out->compactionId = obj.value("compactionId").toString();
        if (!isHexId(out->compactionId)) return QStringLiteral("INVALID_FORMAT");

        const auto upto = seqIn(obj.value("uptoSeq"));
        if (!upto || *upto == 0) return QStringLiteral("INVALID_FORMAT");
        out->uptoSeq = *upto;

        const QJsonValue pages = obj.value("pageSeqs");
        if (!pages.isArray() || pages.toArray().isEmpty() || pages.toArray().size() > kMaxCommitPages)
            return QStringLiteral("INVALID_FORMAT");
        out->pageSeqs.clear();
        for (const QJsonValue& v : pages.toArray()) {
            const auto seq = seqIn(v);
            if (!seq || *seq == 0) return QStringLiteral("INVALID_FORMAT");
            out->pageSeqs << *seq;
        }
        std::sort(out->pageSeqs.begin(), out->pageSeqs.end());
        if (std::adjacent_find(out->pageSeqs.cbegin(), out->pageSeqs.cend()) != out->pageSeqs.cend())
            return QStringLiteral("INVALID_FORMAT");

        out->unpin.clear();
        if (obj.contains("unpin")) {
            const QJsonValue unpin = obj.value("unpin");
            if (!unpin.isArray() || unpin.toArray().size() > kMaxCommitUnpins) return QStringLiteral("INVALID_FORMAT");
            QSet<QString> seen;
            for (const QJsonValue& v : unpin.toArray()) {
                const QString id = v.toString();
                if (!v.isString() || !isHexId(id) || seen.contains(id)) return QStringLiteral("INVALID_FORMAT");
                seen.insert(id);
                out->unpin << id;
            }
        }
        return QString();
    }

    /**
     * @brief Whether a commit may replace the entries up to uptoSeq by its pages.
     *
     * Only the device holding the lease, under the lease's id, while it
     * runs. Every page must be one this compaction uploaded and has not
     * committed; every page lies past uptoSeq, so the pages outlive what
     * they replace; and uptoSeq is a number the log has handed out.
     *
     * @param commit The commit, read.
     * @param pending The seqs of the pages this compaction uploaded, sorted.
     * @param nextSeq The account's next sequence number.
     * @return Empty when it may; NO_COMPACTION or INVALID_FORMAT.
     */
    inline QString checkCommit(const Lease& lease, const QString& device, qint64 nowMs, const Commit& commit,
                               const QVector<qint64>& pending, qint64 nextSeq) {
        if (!lease.held(nowMs) || lease.device != device || lease.id != commit.compactionId)
            return QStringLiteral("NO_COMPACTION");
        if (commit.pageSeqs.isEmpty() || commit.uptoSeq >= nextSeq || commit.uptoSeq >= commit.pageSeqs.front())
            return QStringLiteral("INVALID_FORMAT");
        for (const qint64 seq : commit.pageSeqs)
            if (!std::binary_search(pending.cbegin(), pending.cend(), seq)) return QStringLiteral("INVALID_FORMAT");
        return QString();
    }

    /**
     * @brief How far a commit moves its pages: from where they were uploaded to fresh numbers past the log's end.
     *
     * Readers skip uncommitted pages, so their cursors may already be past
     * the numbers the pages were uploaded under; committed under fresh ones,
     * every reader still reaches them. Each page moves by the same amount,
     * which keeps their order and puts the first at @p nextSeq.
     *
     * @param pageSeqs The pages, sorted.
     * @param nextSeq The account's next sequence number.
     * @return What is added to each page's number; 0 for none.
     */
    inline qint64 pageShift(const QVector<qint64>& pageSeqs, qint64 nextSeq) {
        if (pageSeqs.isEmpty() || pageSeqs.front() >= nextSeq) return 0;
        return nextSeq - pageSeqs.front();
    }

    // --- Pins --------------------------------------------------------------------------

    /** @brief What the server knows of an attachment an entry asks to pin. */
    struct AttachmentFacts {
        bool found = false;   ///< On file and not expired.
        bool dm = false;      ///< A direct-message file.
        uint64_t owner = 0;   ///< Who sent it.
        uint64_t recipient = 0; ///< Whom it was for.
    };

    /**
     * @brief Whether an account may pin an attachment: a direct-message file it sent or received.
     *
     * A channel file, another conversation's file, or one gone already is
     * not pinned; the entry is stored without it, and the answer names it.
     */
    inline bool mayPin(const AttachmentFacts& a, uint64_t userId) {
        return userId != 0 && a.found && a.dm && (a.owner == userId || a.recipient == userId);
    }

    /**
     * @brief The oldest pins an append may let go of to make room: none this same append keeps or adds.
     *
     * A pin an earlier entry of the frame was told it keeps, or has just
     * taken, stays; otherwise the answer would name a pin as kept that the
     * same frame let go of.
     *
     * @param oldest The account's pins, oldest first.
     * @param keep The pins this append reported kept or added so far.
     */
    template <typename Pins>
    inline QVector<PinRef> trimCandidates(const Pins& oldest, const QSet<QString>& keep) {
        QVector<PinRef> out;
        for (const PinRef& p : oldest)
            if (!keep.contains(p.attachmentId)) out << p;
        return out;
    }

    /**
     * @brief Of the files MongoDB keeps for an account, those its log holds no pin for: they are let go of.
     *
     * Asked with the SQL pins read after the write, so a file the log holds
     * is never let go of, whoever took it: the append's release and the
     * periodic sweep both ask this.
     *
     * @param ids Files kept for the account in MongoDB, or about to be let go of.
     * @param held Those of them the account's sync_log_pins holds.
     */
    inline QStringList pinsNotHeld(const QStringList& ids, const QSet<QString>& held) {
        QStringList out;
        QSet<QString> seen;
        for (const QString& id : ids) {
            if (held.contains(id) || seen.contains(id)) continue;
            seen.insert(id);
            out << id;
        }
        return out;
    }

    // --- Budgets -------------------------------------------------------------------------

    /**
     * @struct ByteBudget
     * @brief A bucket of bytes that refills at a steady rate: how much one device may append.
     */
    struct ByteBudget {
        qint64 capacity = 0;    ///< Most it holds.
        qint64 perSecond = 0;   ///< What comes back each second.
        qint64 tokens = 0;      ///< What it holds now.
        qint64 lastMs = 0;      ///< When it was last filled.

        /** @brief A full bucket. */
        static ByteBudget full(qint64 capacity, qint64 perSecond, qint64 nowMs) { return { capacity, perSecond, capacity, nowMs }; }

        /** @brief Fills it for the time gone by. */
        void refill(qint64 nowMs) {
            if (nowMs <= lastMs) return;
            const qint64 add = (nowMs - lastMs) * perSecond / 1000;
            if (add <= 0) return;
            tokens = std::min(capacity, tokens + add);
            lastMs = nowMs;
        }

        /** @brief Spends @p bytes if they are there; nothing otherwise. */
        bool take(qint64 bytes, qint64 nowMs) {
            refill(nowMs);
            if (bytes > tokens) return false;
            tokens -= bytes;
            return true;
        }

        /** @brief Whole seconds until @p bytes are there, at least 1. */
        int secondsUntil(qint64 bytes) const {
            if (perSecond <= 0) return 60;
            const qint64 missing = std::max<qint64>(0, bytes - tokens);
            return static_cast<int>(std::clamp<qint64>((missing + perSecond - 1) / perSecond, 1, 3600));
        }
    };

    /** @brief One device's append budget: a burst of 64 MiB, then 8 MiB a second. */
    inline constexpr qint64 kAppendBurstBytes = 64ll * 1024 * 1024;
    inline constexpr qint64 kAppendBytesPerSecond = 8ll * 1024 * 1024;

    // --- Catch-up between devices ------------------------------------------------------------

    /** @brief Largest catch-up payload, decoded. */
    inline constexpr qint64 kPeerMaxPayloadBytes = 256 * 1024;

    /** @brief Most catch-up payloads one way the receiving side has not acknowledged. */
    inline constexpr int kPeerWindow = 8;

    /** @brief Most bytes one catch-up carries, both ways together. */
    inline constexpr quint64 kPeerMaxBytes = 4ull * 1024 * 1024 * 1024;

    /** @brief How long one catch-up may run. */
    inline constexpr qint64 kPeerPairMs = 2 * 60 * 60 * 1000;

    /** @brief Most catch-ups one account runs at once: one for each ordered pair of five devices. */
    inline constexpr int kMaxPairsPerAccount = 20;

    /** @brief Most catch-ups one connection is part of at once. */
    inline constexpr int kMaxPairsPerConnection = 8;

    /**
     * @brief A reason a client may pass on: a short word in capitals, or ENDED.
     * @param v What it sent.
     */
    inline QString reasonIn(const QJsonValue& v) {
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 32) return QStringLiteral("ENDED");
        for (const QChar c : s)
            if (!((c >= u'A' && c <= u'Z') || c == u'_')) return QStringLiteral("ENDED");
        return s;
    }

    /**
     * @brief Whether one device may offer catch-up to another of the same account.
     * @param list The account's list now.
     * @param self The offering device.
     * @param to The device offered to.
     * @return Empty when it may; NOT_ALLOWED otherwise.
     */
    inline QString mayOffer(const QStringList& list, const QString& self, const QString& to) {
        if (self == to || !list.contains(self) || !list.contains(to)) return QStringLiteral("NOT_ALLOWED");
        return QString();
    }

}
