/**
 * @file tst_keylog.cpp
 * @brief The key log's tree (17b-2): leaf bytes, hashing, roots, inclusion and consistency proofs, signed heads.
 *
 * The vectors were worked out apart from this code, by a straight transcription
 * of RFC 6962's MTH, PATH and PROOF over BLAKE2b-256 (Python's hashlib): the
 * leaves are "leaf-0", "leaf-1", ... Every size from 1 to 33 is then proven
 * both ways, against tampering too, and the tree built from perfect subtrees
 * is checked against the plain recursion.
 */

#include <QtTest>

#include "src/security/integrity/KeyLogMath.h"
#include "src/shared/SecureProtocol.h"

#include <sodium.h>

#include <map>

namespace keylog = synapsys::services::keylog;

namespace {
    QByteArray leafBytes(int i) { return QByteArrayLiteral("leaf-") + QByteArray::number(i); }

    /** @brief A tree in memory: every perfect subtree its appends made, as keylog_nodes holds them. */
    struct Store {
        keylog::Frontier frontier;
        std::map<std::pair<int, uint64_t>, QByteArray> nodes;

        void append(const QByteArray& bytes) {
            QList<QPair<keylog::NodeRef, QByteArray>> made;
            frontier.append(keylog::leafHash(bytes), &made);
            for (const auto& [ref, hash] : made) nodes[{ ref.level, ref.index }] = hash;
        }

        keylog::NodeSource source() const {
            return [this](int level, uint64_t index) -> std::optional<QByteArray> {
                const auto it = nodes.find({ level, index });
                if (it == nodes.end()) return std::nullopt;
                return it->second;
            };
        }
    };

    Store storeOf(int n) {
        Store s;
        for (int i = 0; i < n; ++i) s.append(leafBytes(i));
        return s;
    }

    /** @brief RFC 6962's MTH straight from the leaves, for comparison. */
    QByteArray naiveRoot(int begin, int end) {
        const int n = end - begin;
        if (n == 1) return keylog::leafHash(leafBytes(begin));
        const int k = int(keylog::splitBelow(uint64_t(n)));
        return keylog::nodeHash(naiveRoot(begin, begin + k), naiveRoot(begin + k, end));
    }

    QByteArray hex(const char* text) { return QByteArray::fromHex(text); }

    QList<QByteArray> hexList(std::initializer_list<const char*> items) {
        QList<QByteArray> out;
        for (const char* i : items) out << hex(i);
        return out;
    }

    int ceilLog2(uint64_t n) {
        int l = 0;
        while ((uint64_t(1) << l) < n) ++l;
        return l;
    }
}

class TestKeyLog : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        QVERIFY(sodium_init() >= 0);
    }

    void hashesAreDomainSeparated() {
        QCOMPARE(keylog::leafHash(QByteArray()).toHex(),
                 QByteArray("03170a2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314"));

        // A leaf and a node over the same bytes never hash alike.
        const QByteArray a(32, 'a'), b(32, 'b');
        QVERIFY(keylog::nodeHash(a, b) != keylog::leafHash(a + b));
        QVERIFY(keylog::nodeHash(a, b) != keylog::nodeHash(b, a));
        QCOMPARE(keylog::nodeHash(a, b).size(), keylog::kHashBytes);
    }

    void rootsMatchVectors() {
        const std::map<int, const char*> roots{
            { 1, "a5cb1c72689aab7acbf03cc4d7a3ae52a770ef186014d84433eb9c321b7e8761" },
            { 2, "e10d915faab406689186e0251e9bd5cc53b2b9525c1ea544c86e5fe57ece8bf6" },
            { 3, "55d054ebeb3152b0ccc9ee37e2bf2565344fc079e77b61dc0509c7c1d91dd9f5" },
            { 4, "9b67219ecc791ef35c029c4436abd0d1c503594645413284119a3472eca180a1" },
            { 5, "9c479a1682024f7632444814bfd09270da9b382047184a2ece72fb3ca875fc7b" },
            { 7, "94503b729fb0bc5d2da8a069ed93325165b5f4d827e7dbdb2326b406c223a5c2" },
            { 8, "3652fddd513cb064cdb413d7150a25c002d3a9cae4a707e1db2e3738f9efdc0e" },
            { 33, "72691cfd06bc0f7e215438759a377739db3f225e202a32b24c723a1d93d70cf7" },
        };
        const Store s = storeOf(33);
        for (const auto& [n, root] : roots) {
            QCOMPARE(keylog::rootOf(uint64_t(n), s.source())->toHex(), QByteArray(root));
            QCOMPARE(storeOf(n).frontier.root().toHex(), QByteArray(root));
        }
        QVERIFY(!keylog::rootOf(0, s.source()));
    }

    void perfectSubtreesMatchTheRecursion() {
        // Any range, aligned or not, from perfect subtrees only.
        const Store s = storeOf(33);
        for (int begin = 0; begin < 33; ++begin)
            for (int end = begin + 1; end <= 33; ++end)
                QCOMPARE(*keylog::subtreeHash(uint64_t(begin), uint64_t(end), s.source()), naiveRoot(begin, end));
    }

    void frontierPeaksAreStoredSubtrees() {
        for (int n = 1; n <= 33; ++n) {
            const Store s = storeOf(n);
            const QList<keylog::NodeRef> refs = keylog::Frontier::peakRefs(uint64_t(n));
            QCOMPARE(refs.size(), s.frontier.peaks.size());
            for (qsizetype i = 0; i < refs.size(); ++i)
                QCOMPARE(s.nodes.at({ refs[i].level, refs[i].index }), s.frontier.peaks[i]);
            QCOMPARE(s.frontier.root(), naiveRoot(0, n));
        }
        QVERIFY(keylog::Frontier::peakRefs(0).isEmpty());
        QVERIFY(keylog::Frontier().root().isEmpty());
    }

    void madeSubtreesAreARangePerLevel() {
        // What KeyLog seals after an append: per level, every index from firstMadeAt() on.
        for (int before = 0; before <= 33; ++before) {
            for (int after = before + 1; after <= before + 9; ++after) {
                Store s = storeOf(before);
                std::map<int, std::vector<uint64_t>> made;
                for (int i = before; i < after; ++i) {
                    QList<QPair<keylog::NodeRef, QByteArray>> list;
                    s.frontier.append(keylog::leafHash(leafBytes(i)), &list);
                    for (const auto& item : list) made[item.first.level].push_back(item.first.index);
                }
                for (int level = 0; level < 8; ++level) {
                    const auto first = keylog::firstMadeAt(level, uint64_t(before), uint64_t(after));
                    const auto it = made.find(level);
                    if (it == made.end()) {
                        QVERIFY(!first);
                        continue;
                    }
                    QVERIFY(first.has_value());
                    QCOMPARE(*first, it->second.front());
                    for (size_t j = 0; j < it->second.size(); ++j) QCOMPARE(it->second[j], *first + j);
                    QCOMPARE(it->second.back(), uint64_t(after) / (uint64_t(1) << level) - 1);
                }
            }
        }
        QVERIFY(!keylog::firstMadeAt(0, 5, 5));
    }

    void inclusionProofMatchesVector() {
        const Store s = storeOf(7);
        const auto proof = keylog::inclusionProof(5, 7, s.source());
        QVERIFY(proof.has_value());
        QCOMPARE(*proof, hexList({ "b72fae58de8300ed518470e34c6ae5f0a50a5a5b5e87427d89745275055140c1",
                                   "3224d19bc5022df21801c70e3251020930f02b9ffcb6aa5f214dd22626db0226",
                                   "9b67219ecc791ef35c029c4436abd0d1c503594645413284119a3472eca180a1" }));
        QVERIFY(!keylog::inclusionProof(7, 7, s.source()));
    }

    void consistencyProofsMatchVectors() {
        const Store s = storeOf(7);
        QCOMPARE(*keylog::consistencyProof(3, 7, s.source()),
                 hexList({ "277bbdc3998670f097757b59f628efc73ea0fe4a4295e1eabe598971b3549599",
                           "402526e3c32fba77e9a003811a4aa67c84e93df216cf6beaaab7604c5f66e9aa",
                           "e10d915faab406689186e0251e9bd5cc53b2b9525c1ea544c86e5fe57ece8bf6",
                           "287189aa6f5816bf1fb665286f6350521a548bab741dd09027c945e7aa6cbb37" }));
        QCOMPARE(*keylog::consistencyProof(4, 7, s.source()),
                 hexList({ "287189aa6f5816bf1fb665286f6350521a548bab741dd09027c945e7aa6cbb37" }));
        QVERIFY(!keylog::consistencyProof(0, 7, s.source()));
        QVERIFY(!keylog::consistencyProof(7, 7, s.source()));
        QVERIFY(!keylog::consistencyProof(8, 7, s.source()));
    }

    void everyInclusionProofVerifies() {
        const Store s = storeOf(33);
        for (uint64_t n = 1; n <= 33; ++n) {
            const QByteArray root = *keylog::rootOf(n, s.source());
            for (uint64_t m = 0; m < n; ++m) {
                const QByteArray leaf = keylog::leafHash(leafBytes(int(m)));
                const auto proof = keylog::inclusionProof(m, n, s.source());
                QVERIFY(proof.has_value());
                QVERIFY(proof->size() <= ceilLog2(n));
                QVERIFY2(keylog::verifyInclusion(m, n, leaf, *proof, root), qPrintable(QStringLiteral("%1 in %2").arg(m).arg(n)));

                // Another leaf, index or root, an index past the size, or any hash of the proof changed: refused.
                // (The size is not pinned by the proof and root alone: the signed head binds it.)
                QVERIFY(!keylog::verifyInclusion(m, n, keylog::leafHash("other"), *proof, root));
                if (n > 1) QVERIFY(!keylog::verifyInclusion((m + 1) % n, n, leaf, *proof, root));
                QVERIFY(!keylog::verifyInclusion(m, m, leaf, *proof, root));
                QVERIFY(!keylog::verifyInclusion(m, n, leaf, *proof, keylog::leafHash("root")));
                for (qsizetype i = 0; i < proof->size(); ++i) {
                    QList<QByteArray> bad = *proof;
                    bad[i][0] = char(bad[i][0] ^ 1);
                    QVERIFY(!keylog::verifyInclusion(m, n, leaf, bad, root));
                }
                if (!proof->isEmpty()) {
                    QList<QByteArray> shorter = *proof;
                    shorter.removeLast();
                    QVERIFY(!keylog::verifyInclusion(m, n, leaf, shorter, root));
                }
                QList<QByteArray> longer = *proof;
                longer << root;
                QVERIFY(!keylog::verifyInclusion(m, n, leaf, longer, root));
            }
        }
    }

    void everyConsistencyProofVerifies() {
        const Store s = storeOf(33);
        for (uint64_t n = 2; n <= 33; ++n) {
            const QByteArray newRoot = *keylog::rootOf(n, s.source());
            for (uint64_t m = 1; m < n; ++m) {
                const QByteArray oldRoot = *keylog::rootOf(m, s.source());
                const auto proof = keylog::consistencyProof(m, n, s.source());
                QVERIFY(proof.has_value());
                QVERIFY(proof->size() <= ceilLog2(n) + 1);
                QVERIFY2(keylog::verifyConsistency(m, n, oldRoot, newRoot, *proof), qPrintable(QStringLiteral("%1 to %2").arg(m).arg(n)));

                // A forked log: another root at either end, swapped ends, or a hash changed.
                QVERIFY(!keylog::verifyConsistency(m, n, keylog::leafHash("fork"), newRoot, *proof));
                QVERIFY(!keylog::verifyConsistency(m, n, oldRoot, keylog::leafHash("fork"), *proof));
                QVERIFY(!keylog::verifyConsistency(m, n, newRoot, oldRoot, *proof));
                if (m + 1 < n) QVERIFY(!keylog::verifyConsistency(m + 1, n, oldRoot, newRoot, *proof));
                for (qsizetype i = 0; i < proof->size(); ++i) {
                    QList<QByteArray> bad = *proof;
                    bad[i][31] = char(bad[i][31] ^ 0x80);
                    QVERIFY(!keylog::verifyConsistency(m, n, oldRoot, newRoot, bad));
                }
                QVERIFY(!keylog::verifyConsistency(m, n, oldRoot, newRoot, {}));
            }
        }
        QVERIFY(!keylog::verifyConsistency(3, 3, QByteArray(32, 'x'), QByteArray(32, 'x'), { QByteArray(32, 'x') }));
    }

    void nodesNeededAreFewPerfectSubtreesInsideTheTree() {
        // What one query reads for a proof: perfect subtrees inside the head's size, O(log n) of them.
        const Store s = storeOf(33);
        for (uint64_t n = 1; n <= 33; ++n) {
            for (uint64_t m = 0; m < n; ++m) {
                const QList<keylog::NodeRef> refs = keylog::nodesNeeded([&](const keylog::NodeSource& src) {
                    keylog::inclusionProof(m, n, src);
                });
                QVERIFY(refs.size() <= 2 * ceilLog2(n) + 1);
                for (const keylog::NodeRef& r : refs) {
                    QVERIFY(((r.index + 1) << r.level) <= n);
                    QVERIFY(s.nodes.count({ r.level, r.index }) == 1);
                }
            }
            for (uint64_t m = 1; m < n; ++m) {
                const QList<keylog::NodeRef> refs = keylog::nodesNeeded([&](const keylog::NodeSource& src) {
                    keylog::consistencyProof(m, n, src);
                });
                for (const keylog::NodeRef& r : refs) QVERIFY(((r.index + 1) << r.level) <= n);
            }
        }

        // A subtree missing from the store: no proof, no root.
        Store gap = storeOf(8);
        gap.nodes.erase({ 2, 0 });
        QVERIFY(!keylog::inclusionProof(7, 8, gap.source()));
        QVERIFY(keylog::rootOf(8, gap.source()).has_value());
        gap.nodes.erase({ 3, 0 });
        QVERIFY(!keylog::rootOf(8, gap.source()));
    }

    void leafBytesMatchVectors() {
        QByteArray dh, sign;
        for (int i = 0; i < 32; ++i) dh.append(char(i));
        for (int i = 32; i < 64; ++i) sign.append(char(i));
        const QByteArray identity = keylog::identityLeaf(42, dh, sign, 1700000000000);
        QCOMPARE(identity.toHex(),
                 QByteArray("53796e61705359532f6b65796c6f672f6c6561662f7631000000010100000002343200000020000102030405060708090a0b0c0d0e0f"
                            "101112131415161718191a1b1c1d1e1f00000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                            "0000000d31373030303030303030303030"));
        QCOMPARE(keylog::leafHash(identity).toHex(), QByteArray("1acc277e49286d1d1c13dc0fbda324aec10e97589fdc17afc83fab27f302d61a"));

        QByteArray listSig;
        for (int i = 0; i < 64; ++i) listSig.append(char(i));
        const QByteArray list = keylog::deviceListLeaf(42, 3, { "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210" },
                                                       listSig, 1700000000001);
        QCOMPARE(keylog::leafHash(list).toHex(), QByteArray("00acd5867cbfd8645be6dbd16ed7bc866f6d4a9e300d10738504535cf86d3736"));

        // Every field counts: the kind, the account, the time.
        QVERIFY(keylog::identityLeaf(43, dh, sign, 1700000000000) != identity);
        QVERIFY(keylog::identityLeaf(42, dh, sign, 1700000000001) != identity);
        QVERIFY(keylog::identityLeaf(42, sign, dh, 1700000000000) != identity);
    }

    void headSignatureVerifies() {
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], seed[crypto_sign_SEEDBYTES];
        for (unsigned i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<unsigned char>(i * 7);
        crypto_sign_seed_keypair(pk, sk, seed);
        const QByteArray serverKey(reinterpret_cast<const char*>(pk), sizeof(pk));

        const Store s = storeOf(5);
        const QByteArray root = s.frontier.root();
        const QByteArray message = synapsys::network::keyLogHeadMessage(serverKey, 5, root, 1700000000123);
        QVERIFY(message.startsWith("SynapSYS/keylog/sth/v1"));

        QByteArray sig(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(sig.data()), nullptr,
                             reinterpret_cast<const unsigned char*>(message.constData()), static_cast<unsigned long long>(message.size()), sk);

        const auto verifies = [&](const QByteArray& m) {
            return crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(sig.constData()),
                                               reinterpret_cast<const unsigned char*>(m.constData()),
                                               static_cast<unsigned long long>(m.size()), pk) == 0;
        };
        QVERIFY(verifies(message));

        // Another size, root, time or server: not this head.
        QVERIFY(!verifies(synapsys::network::keyLogHeadMessage(serverKey, 6, root, 1700000000123)));
        QVERIFY(!verifies(synapsys::network::keyLogHeadMessage(serverKey, 5, storeOf(4).frontier.root(), 1700000000123)));
        QVERIFY(!verifies(synapsys::network::keyLogHeadMessage(serverKey, 5, root, 1700000000124)));
        QVERIFY(!verifies(synapsys::network::keyLogHeadMessage(QByteArray(32, '\x01'), 5, root, 1700000000123)));
    }

    void leafTimesAreDays() {
        // 2023-11-14 22:13:20.000 UTC → 2023-11-14 00:00:00.000 UTC.
        QCOMPARE(keylog::dayOf(1700000000000), qint64(1699920000000));
        QCOMPARE(keylog::dayOf(1699920000000), qint64(1699920000000));
        QCOMPARE(keylog::dayOf(1699920000000 + keylog::kDayMs - 1), qint64(1699920000000));
        QCOMPARE(keylog::dayOf(1699920000000 + keylog::kDayMs), qint64(1699920000000 + keylog::kDayMs));
        QCOMPARE(keylog::dayOf(0), qint64(0));
        QCOMPARE(keylog::dayOf(-1), qint64(0));

        // Midnight UTC of the same day, wherever the server runs.
        for (const qint64 ms : { qint64(1), qint64(951782400123), qint64(1767225599999), QDateTime::currentMSecsSinceEpoch() }) {
            const QDateTime day = QDateTime::fromMSecsSinceEpoch(keylog::dayOf(ms), QTimeZone::utc());
            QCOMPARE(day.time(), QTime(0, 0));
            QCOMPARE(day.date(), QDateTime::fromMSecsSinceEpoch(ms, QTimeZone::utc()).date());
        }
    }

    void checkedProofsRefuseSubtreesThatDoNotFit() {
        const Store s = storeOf(33);
        for (uint64_t n = 1; n <= 33; ++n) {
            const QByteArray root = *keylog::rootOf(n, s.source());
            for (uint64_t m = 0; m < n; ++m) {
                const QByteArray leaf = keylog::leafHash(leafBytes(int(m)));

                // One read covers it: the proof's subtrees and the leaf's own.
                const QList<keylog::NodeRef> refs = keylog::inclusionRefs(m, n);
                QVERIFY(refs.contains(keylog::NodeRef{ 0, m }));
                Store only;
                for (const keylog::NodeRef& r : refs) only.nodes[{ r.level, r.index }] = s.nodes.at({ r.level, r.index });
                const auto proof = keylog::checkedInclusionProof(m, n, leaf, root, only.source());
                QVERIFY(proof.has_value());
                QCOMPARE(*proof, *keylog::inclusionProof(m, n, s.source()));

                // The leaf row's hash not the stored leaf subtree, another root, or a subtree changed: no proof.
                QVERIFY(!keylog::checkedInclusionProof(m, n, keylog::leafHash("other"), root, only.source()));
                QVERIFY(!keylog::checkedInclusionProof(m, n, leaf, keylog::leafHash("root"), only.source()));
                for (const keylog::NodeRef& r : refs) {
                    Store changed = only;
                    changed.nodes[{ r.level, r.index }][0] ^= 1;
                    QVERIFY2(!keylog::checkedInclusionProof(m, n, leaf, root, changed.source()),
                             qPrintable(QStringLiteral("%1 in %2, subtree %3/%4").arg(m).arg(n).arg(r.level).arg(r.index)));
                    Store missing = only;
                    missing.nodes.erase({ r.level, r.index });
                    QVERIFY(!keylog::checkedInclusionProof(m, n, leaf, root, missing.source()));
                }
            }
        }
        QVERIFY(!keylog::checkedInclusionProof(5, 5, keylog::leafHash(leafBytes(5)), *keylog::rootOf(5, s.source()), s.source()));
    }

    void bundleProofsShareOneHead() {
        // A prekey bundle's identity and list leaves, proven under the head that covers the later one.
        const Store s = storeOf(21);
        for (const auto& [identity, list] : { std::pair<uint64_t, uint64_t>{ 3, 20 }, { 20, 3 }, { 0, 0 }, { 7, 8 } }) {
            const uint64_t size = std::max(identity, list) + 1;
            const QByteArray root = *keylog::rootOf(size, s.source());
            const auto a = keylog::checkedInclusionProof(identity, size, keylog::leafHash(leafBytes(int(identity))), root, s.source());
            const auto b = keylog::checkedInclusionProof(list, size, keylog::leafHash(leafBytes(int(list))), root, s.source());
            QVERIFY(a && b);
            QVERIFY(keylog::verifyInclusion(identity, size, keylog::leafHash(leafBytes(int(identity))), *a, root));
            QVERIFY(keylog::verifyInclusion(list, size, keylog::leafHash(leafBytes(int(list))), *b, root));
        }
    }
};

QTEST_APPLESS_MAIN(TestKeyLog)
#include "tst_keylog.moc"
