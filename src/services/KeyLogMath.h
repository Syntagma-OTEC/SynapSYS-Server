/**
 * @file KeyLogMath.h
 * @brief The key log's Merkle tree: leaf bytes, hashing, roots, and inclusion and consistency proofs (17b-2).
 *
 * The shape is RFC 6962's (and RFC 9162's), with BLAKE2b-256 in place of
 * SHA-256: a leaf hashes as 0x00 || its bytes, a node as 0x01 || left ||
 * right, and a tree of n leaves splits at the largest power of two below n.
 * Proofs list their hashes from the leaf (or the smaller tree) upwards, as
 * the RFC's PATH and PROOF do, and are checked by the RFC's verification
 * algorithms. Pure: the tree's perfect subtrees come from a NodeSource, which
 * the server reads from keylog_nodes and a test keeps in memory.
 *
 * A perfect subtree is named by its level and index: level L, index k covers
 * the leaves [k * 2^L, (k + 1) * 2^L). Every left part the RFC's recursion
 * makes is one of them, so a proof needs O(log n) of them, and a range that
 * is not perfect is put together from perfect ones.
 */

#pragma once

#include "../network/SecureProtocol.h"

#include <sodium.h>

#include <QByteArray>
#include <QList>
#include <QStringList>

#include <cstdint>
#include <functional>
#include <optional>

namespace synapsys::services::keylog {

    /** @brief Bytes in every hash of the tree. */
    inline constexpr int kHashBytes = 32;

    /** @brief A leaf's kind, the first field of its bytes. */
    enum class Kind : quint8 {
        Identity = 1,    ///< An account's DM identity keys.
        DeviceList = 2,  ///< An account's signed device list.
    };

    /** @brief BLAKE2b-256 of @p a followed by @p b (and @p c), unkeyed. */
    inline QByteArray blake256(const QByteArray& a, const QByteArray& b = QByteArray(), const QByteArray& c = QByteArray()) {
        QByteArray out(kHashBytes, '\0');
        crypto_generichash_state state;
        crypto_generichash_init(&state, nullptr, 0, kHashBytes);
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(a.constData()), static_cast<unsigned long long>(a.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(b.constData()), static_cast<unsigned long long>(b.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(c.constData()), static_cast<unsigned long long>(c.size()));
        crypto_generichash_final(&state, reinterpret_cast<unsigned char*>(out.data()), kHashBytes);
        return out;
    }

    /** @brief A leaf's hash: BLAKE2b-256(0x00 || leaf bytes). */
    inline QByteArray leafHash(const QByteArray& leafBytes) {
        return blake256(QByteArray(1, '\x00'), leafBytes);
    }

    /** @brief A node's hash: BLAKE2b-256(0x01 || left || right). */
    inline QByteArray nodeHash(const QByteArray& left, const QByteArray& right) {
        return blake256(QByteArray(1, '\x01'), left, right);
    }

    // --- Leaf bytes ---------------------------------------------------------

    /** @brief Milliseconds in a day. */
    inline constexpr qint64 kDayMs = 86400000;

    /**
     * @brief The time a leaf records for @p ms: the start (00:00:00.000 UTC) of its day; 0 for anything before 1970.
     *
     * The log is public to every member, so it shows only the day an account
     * set or reset its keys or changed its devices, not the moment.
     */
    inline qint64 dayOf(qint64 ms) {
        return ms <= 0 ? 0 : ms - ms % kDayMs;
    }

    /**
     * @brief The bytes of an identity leaf.
     *
     * "SynapSYS/keylog/leaf/v1", then framed (network::appendFramed()): the
     * kind as one byte, the account's decimal id, the X25519 key, the
     * Ed25519 key (32 raw bytes each), and the leaf's time in decimal ms.
     */
    inline QByteArray identityLeaf(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey, qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS/keylog/leaf/v1");
        network::appendFramed(out, QByteArray(1, static_cast<char>(Kind::Identity)));
        network::appendFramed(out, QByteArray::number(static_cast<qulonglong>(userId)));
        network::appendFramed(out, dhPublicKey);
        network::appendFramed(out, signPublicKey);
        network::appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /**
     * @brief The bytes of a device-list leaf.
     *
     * As identityLeaf(), with the list in place of the keys: its decimal
     * version, the decimal count of its ids, each id (32 lower-case hex
     * digits, sorted), then the identity key's signature (64 raw bytes).
     */
    inline QByteArray deviceListLeaf(uint64_t userId, quint32 version, const QStringList& deviceIds, const QByteArray& listSignature,
                                     qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS/keylog/leaf/v1");
        network::appendFramed(out, QByteArray(1, static_cast<char>(Kind::DeviceList)));
        network::appendFramed(out, QByteArray::number(static_cast<qulonglong>(userId)));
        network::appendFramed(out, QByteArray::number(version));
        network::appendFramed(out, QByteArray::number(deviceIds.size()));
        for (const QString& id : deviceIds) network::appendFramed(out, id.toLatin1());
        network::appendFramed(out, listSignature);
        network::appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    // --- Tree shape ---------------------------------------------------------

    /** @brief The largest power of two strictly below @p n; @p n is at least 2. */
    inline uint64_t splitBelow(uint64_t n) {
        uint64_t k = 1;
        while ((k << 1) < n) k <<= 1;
        return k;
    }

    /** @brief Whether @p n is a power of two (and not 0). */
    inline bool isPowerOfTwo(uint64_t n) { return n != 0 && (n & (n - 1)) == 0; }

    /** @brief The level of a perfect subtree of @p n leaves. */
    inline int levelOf(uint64_t n) {
        int level = 0;
        while ((uint64_t(1) << level) < n) ++level;
        return level;
    }

    /** @brief Where a perfect subtree is: its level and its index on that level. */
    struct NodeRef {
        int level = 0;
        uint64_t index = 0;
        bool operator==(const NodeRef& o) const { return level == o.level && index == o.index; }
    };

    /** @brief The hash of a perfect subtree, or nullopt if it cannot be had. */
    using NodeSource = std::function<std::optional<QByteArray>(int level, uint64_t index)>;

    /**
     * @brief MTH(D[begin:end]): the hash of the leaves [begin, end), from perfect subtrees.
     *
     * A perfect, aligned range is one lookup; any other splits as the RFC
     * splits it. nullopt for an empty range or a lookup that failed.
     */
    inline std::optional<QByteArray> subtreeHash(uint64_t begin, uint64_t end, const NodeSource& source) {
        if (end <= begin) return std::nullopt;
        const uint64_t n = end - begin;
        if (isPowerOfTwo(n) && begin % n == 0) return source(levelOf(n), begin / n);
        if (n == 1) return source(0, begin);

        const uint64_t k = isPowerOfTwo(n) ? n / 2 : splitBelow(n);
        const auto left = subtreeHash(begin, begin + k, source);
        if (!left) return std::nullopt;
        const auto right = subtreeHash(begin + k, end, source);
        if (!right) return std::nullopt;
        return nodeHash(*left, *right);
    }

    /** @brief The root of a tree of @p size leaves; nullopt for none. */
    inline std::optional<QByteArray> rootOf(uint64_t size, const NodeSource& source) {
        return subtreeHash(0, size, source);
    }

    namespace detail {
        inline bool path(uint64_t m, uint64_t begin, uint64_t end, const NodeSource& source, QList<QByteArray>* out) {
            const uint64_t n = end - begin;
            if (n <= 1) return true;
            const uint64_t k = splitBelow(n);
            if (m < k) {
                if (!path(m, begin, begin + k, source, out)) return false;
                const auto right = subtreeHash(begin + k, end, source);
                if (!right) return false;
                out->append(*right);
            } else {
                if (!path(m - k, begin + k, end, source, out)) return false;
                const auto left = subtreeHash(begin, begin + k, source);
                if (!left) return false;
                out->append(*left);
            }
            return true;
        }

        inline bool subproof(uint64_t m, uint64_t begin, uint64_t end, bool whole, const NodeSource& source, QList<QByteArray>* out) {
            const uint64_t n = end - begin;
            if (m == n) {
                if (whole) return true;
                const auto all = subtreeHash(begin, end, source);
                if (!all) return false;
                out->append(*all);
                return true;
            }
            const uint64_t k = splitBelow(n);
            if (m <= k) {
                if (!subproof(m, begin, begin + k, whole, source, out)) return false;
                const auto right = subtreeHash(begin + k, end, source);
                if (!right) return false;
                out->append(*right);
            } else {
                if (!subproof(m - k, begin + k, end, false, source, out)) return false;
                const auto left = subtreeHash(begin, begin + k, source);
                if (!left) return false;
                out->append(*left);
            }
            return true;
        }
    }

    /**
     * @brief The inclusion proof of leaf @p index in a tree of @p size leaves (RFC 6962 PATH).
     * @return The hashes from the leaf's sibling upwards; nullopt if @p index is not below @p size or a lookup failed.
     */
    inline std::optional<QList<QByteArray>> inclusionProof(uint64_t index, uint64_t size, const NodeSource& source) {
        if (index >= size) return std::nullopt;
        QList<QByteArray> out;
        if (!detail::path(index, 0, size, source, &out)) return std::nullopt;
        return out;
    }

    /**
     * @brief The consistency proof between trees of @p from and @p to leaves (RFC 6962 PROOF).
     * @return The hashes in the RFC's order; nullopt unless 0 < from < to, or if a lookup failed.
     */
    inline std::optional<QList<QByteArray>> consistencyProof(uint64_t from, uint64_t to, const NodeSource& source) {
        if (from == 0 || from >= to) return std::nullopt;
        QList<QByteArray> out;
        if (!detail::subproof(from, 0, to, true, source, &out)) return std::nullopt;
        return out;
    }

    /**
     * @brief Which perfect subtrees @p ask looks up, in the order it asks.
     *
     * Which ones a proof needs depends only on its sizes, not on any hash,
     * so the server reads them all in one query: once here with a source
     * that only notes them, then again with what it read.
     */
    inline QList<NodeRef> nodesNeeded(const std::function<void(const NodeSource&)>& ask) {
        QList<NodeRef> refs;
        ask([&refs](int level, uint64_t index) -> std::optional<QByteArray> {
            const NodeRef ref{ level, index };
            if (!refs.contains(ref)) refs.append(ref);
            return QByteArray(kHashBytes, '\0');
        });
        return refs;
    }

    // --- Verification (RFC 9162 2.1.3.2 and 2.1.4.2) ------------------------

    /** @brief Whether @p proof shows @p leaf at @p index in the tree of @p size leaves with @p root. */
    inline bool verifyInclusion(uint64_t index, uint64_t size, const QByteArray& leaf, const QList<QByteArray>& proof,
                                const QByteArray& root) {
        if (index >= size || leaf.size() != kHashBytes || root.size() != kHashBytes) return false;

        uint64_t fn = index;
        uint64_t sn = size - 1;
        QByteArray r = leaf;
        for (const QByteArray& p : proof) {
            if (sn == 0 || p.size() != kHashBytes) return false;
            if ((fn & 1) || fn == sn) {
                r = nodeHash(p, r);
                if (!(fn & 1)) {
                    while (!(fn & 1) && fn != 0) {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            } else {
                r = nodeHash(r, p);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && sodium_memcmp(r.constData(), root.constData(), kHashBytes) == 0;
    }

    /** @brief Whether @p proof shows the tree of @p from leaves with @p fromRoot is the start of the one of @p to with @p toRoot. */
    inline bool verifyConsistency(uint64_t from, uint64_t to, const QByteArray& fromRoot, const QByteArray& toRoot,
                                  const QList<QByteArray>& proof) {
        if (from == 0 || from >= to || fromRoot.size() != kHashBytes || toRoot.size() != kHashBytes || proof.isEmpty()) return false;
        for (const QByteArray& p : proof)
            if (p.size() != kHashBytes) return false;

        QList<QByteArray> path = proof;
        if (isPowerOfTwo(from)) path.prepend(fromRoot);

        uint64_t fn = from - 1;
        uint64_t sn = to - 1;
        while (fn & 1) {
            fn >>= 1;
            sn >>= 1;
        }

        QByteArray fr = path.first();
        QByteArray sr = path.first();
        for (qsizetype i = 1; i < path.size(); ++i) {
            const QByteArray& c = path[i];
            if (sn == 0) return false;
            if ((fn & 1) || fn == sn) {
                fr = nodeHash(c, fr);
                sr = nodeHash(c, sr);
                if (!(fn & 1)) {
                    while (!(fn & 1) && fn != 0) {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            } else {
                sr = nodeHash(sr, c);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && sodium_memcmp(fr.constData(), fromRoot.constData(), kHashBytes) == 0
            && sodium_memcmp(sr.constData(), toRoot.constData(), kHashBytes) == 0;
    }

    // --- Proofs the server hands out ----------------------------------------

    /** @brief The perfect subtrees checkedInclusionProof() reads: the proof's, and the leaf's own (level 0). */
    inline QList<NodeRef> inclusionRefs(uint64_t index, uint64_t size) {
        QList<NodeRef> refs = nodesNeeded([&](const NodeSource& noting) { inclusionProof(index, size, noting); });
        const NodeRef own{ 0, index };
        if (index < size && !refs.contains(own)) refs.append(own);
        return refs;
    }

    /**
     * @brief The inclusion proof of @p leaf at @p index under the head of @p size leaves and @p root, checked first.
     *
     * The level-0 subtree at @p index must be @p leaf (the leaf row's hash)
     * and the proof must lead from it to @p root. A subtree that does not
     * fit (a row put back from another state of the log, say) gives nullopt:
     * no proof at all, rather than one no client can verify.
     */
    inline std::optional<QList<QByteArray>> checkedInclusionProof(uint64_t index, uint64_t size, const QByteArray& leaf,
                                                                  const QByteArray& root, const NodeSource& source) {
        if (index >= size || leaf.size() != kHashBytes || root.size() != kHashBytes) return std::nullopt;

        const auto own = source(0, index);
        if (!own || own->size() != kHashBytes || sodium_memcmp(own->constData(), leaf.constData(), kHashBytes) != 0) return std::nullopt;

        auto proof = inclusionProof(index, size, source);
        if (!proof || !verifyInclusion(index, size, leaf, *proof, root)) return std::nullopt;
        return proof;
    }

    // --- The right edge, as appends grow it ---------------------------------

    /**
     * @struct Frontier
     * @brief The tree's right edge: its size and the roots of its perfect subtrees, largest first.
     *
     * One peak per set bit of the size. Enough to append a leaf and to work
     * out the root, without reading anything else.
     */
    struct Frontier {
        uint64_t size = 0;
        QList<QByteArray> peaks;

        /** @brief The tree's root; empty while it has no leaves. */
        QByteArray root() const {
            if (peaks.isEmpty()) return {};
            QByteArray r = peaks.last();
            for (qsizetype i = peaks.size() - 2; i >= 0; --i) r = nodeHash(peaks[i], r);
            return r;
        }

        /** @brief Where each peak is, largest first, as the size says. */
        static QList<NodeRef> peakRefs(uint64_t size) {
            QList<NodeRef> out;
            uint64_t start = 0;
            for (int level = 63; level >= 0; --level) {
                const uint64_t width = uint64_t(1) << level;
                if (!(size & width)) continue;
                out.append({ level, start >> level });
                start += width;
            }
            return out;
        }

        /**
         * @brief Appends a leaf, noting every perfect subtree it completes.
         * @param leaf The leaf's hash.
         * @param made Gets each new subtree, level 0 (the leaf itself) first, with its hash.
         */
        void append(const QByteArray& leaf, QList<QPair<NodeRef, QByteArray>>* made) {
            QByteArray cur = leaf;
            uint64_t index = size;
            int level = 0;
            if (made) made->append({ NodeRef{ 0, index }, cur });
            while (index & 1) {
                cur = nodeHash(peaks.takeLast(), cur);
                ++level;
                index >>= 1;
                if (made) made->append({ NodeRef{ level, index }, cur });
            }
            peaks.append(cur);
            ++size;
        }
    };

    /**
     * @brief The first subtree on @p level that appending the leaves [@p firstNew, @p size) made.
     *
     * The subtree at level L, index k is made by leaf (k + 1) * 2^L - 1, so
     * those made are every index from the one returned on: nothing made
     * later is there yet. nullopt if they made none on that level.
     */
    inline std::optional<uint64_t> firstMadeAt(int level, uint64_t firstNew, uint64_t size) {
        if (level < 0 || level > 63 || firstNew >= size) return std::nullopt;
        const uint64_t width = uint64_t(1) << level;
        const uint64_t first = firstNew / width + 1;  // ceil((firstNew + 1) / width): the smallest k + 1
        const uint64_t last = size / width;           // the largest k + 1
        if (first > last) return std::nullopt;
        return first - 1;
    }

} // namespace synapsys::services::keylog
