/**
 * @file ReflexValues.h
 * @brief What reflexes remember between runs: saved values, their entries, and the ranks of the numbers.
 * @author SashexSRB
 *
 * Every entry is kept in memory and written through a hook as it changes. A
 * number kept per member also has an order-statistic tree (a red-black tree
 * that counts each subtree), keyed by (−value, member): a member's rank is the
 * count of keys before the first one with their value, so ties share a rank,
 * and the top N is a walk from the front. Each is O(log n), against a sort of
 * every member on every question. A number back at its start is no entry at
 * all: members at the start aren't listed, as the board has it.
 *
 * Writes go out after the lock is let go, so readers never wait on the
 * database: each change is queued under the lock, in the order it was made,
 * and one writer at a time takes the queue and writes it in that order.
 * Lock order: mutex_ -> pendingMutex_, and writeMutex_ -> pendingMutex_;
 * writeMutex_ is never held while mutex_ is taken.
 */
#pragma once

#include "../../model/Reflex.h"

#include <QHash>
#include <QPair>
#include <QStringList>
#include <QVector>

#include <ext/pb_ds/assoc_container.hpp>
#include <ext/pb_ds/tree_policy.hpp>

#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <utility>
#include <vector>

namespace synapsys::controller::reflexes {

    class ValueStore {
    public:
        /** @brief A saved value, by its id. */
        struct Definition {
            uint64_t id = 0;
            model::reflex::SavedValue value;
            qint64 createdMs = 0;
        };

        /** @brief One member's, or the server's (member 0): a number or lines, and who changed it last. */
        struct Entry {
            qint64 number = 0;
            QStringList lines;
            qint64 changedMs = 0;
            uint64_t byReflex = 0;     ///< The reflex that changed it last; 0 when it was by hand.
            uint64_t byHand = 0;       ///< Who changed it by hand last; 0 when a reflex did.
            qint64 leftAt = 0;         ///< When the member left; 0 while they are here.
        };

        /** @brief Writes an entry as it is now; null when it is gone. */
        using Persist = std::function<void(uint64_t value, uint64_t member, const Entry* entry)>;

        void setPersist(Persist persist) { persist_ = std::move(persist); }

        // --- Saved values ---

        /** @brief Adds a saved value, or changes its range; entries outside a new range are brought into it. */
        void putDefinition(const Definition& d);

        /** @brief Forgets a saved value and all its entries. */
        void removeDefinition(uint64_t id);

        std::optional<Definition> definition(uint64_t id) const;
        std::optional<Definition> byKey(const QString& key) const;
        QVector<Definition> definitions() const;

        /** @return Every saved value, by key, as reading a reflex needs them. */
        model::reflex::Catalog catalog() const;

        /** @return How many entries a value has: members with a value, or the server's one. */
        int entryCount(uint64_t value) const;

        // --- Reading ---

        /** @brief Puts an entry as it was kept, writing nothing; at startup. */
        void load(uint64_t value, uint64_t member, const Entry& entry);

        /** @return A number; its start when it has no entry. */
        qint64 number(uint64_t value, uint64_t member) const;

        QStringList lines(uint64_t value, uint64_t member) const;

        /** @return A member's place among those with a value, ties sharing one; nullopt for none. */
        std::optional<int> rank(uint64_t value, uint64_t member) const;

        /** @return The first @p n members and their numbers, the highest first. */
        QVector<QPair<uint64_t, qint64>> top(uint64_t value, int n) const;

        /** @return Every entry of a value. */
        QVector<QPair<uint64_t, Entry>> entries(uint64_t value) const;

        // --- Changing ---

        /**
         * @brief Adds to a number, or sets it, kept within its range.
         * @return The number now.
         */
        qint64 change(uint64_t value, uint64_t member, bool setTo, qint64 amount, uint64_t byReflex, uint64_t byHand, qint64 nowMs);

        /** @return Empty when added; LIST_FULL when the list has its 1000 lines; NOT_FOUND. */
        QString addLine(uint64_t value, uint64_t member, const QString& line, uint64_t byReflex, uint64_t byHand, qint64 nowMs);

        /** @return Whether a line was there to remove. */
        bool removeLine(uint64_t value, uint64_t member, int index, uint64_t byHand, qint64 nowMs);

        /** @brief Back to its start: no entry. @return Whether there was one. */
        bool reset(uint64_t value, uint64_t member);

        /** @brief A member left: their entries are kept a while, out of the ranks. */
        void markLeft(uint64_t member, qint64 nowMs);

        /** @brief A member who left is back, unbanned: their entries count again, in the ranks. */
        void markBack(uint64_t member);

        /** @brief Forgets the entries of members who left before @p beforeMs. @return How many. */
        int purgeLeft(qint64 beforeMs);

        /** @brief An account left no trace: entries it changed by hand no longer say so. */
        void forgetHand(uint64_t member);

    private:
        using RankTree = __gnu_pbds::tree<std::pair<qint64, uint64_t>, __gnu_pbds::null_type, std::less<std::pair<qint64, uint64_t>>,
                                          __gnu_pbds::rb_tree_tag, __gnu_pbds::tree_order_statistics_node_update>;

        struct Value {
            Definition definition;
            QHash<uint64_t, Entry> entries;
            RankTree ranks;    ///< A number per member: (−number, member) for every member here with an entry.
        };

        /** @brief A write waiting to go out: an entry as it is now, or none when it is gone. */
        struct Write {
            uint64_t value = 0;
            uint64_t member = 0;
            std::optional<Entry> entry;
        };

        /** @brief Keeps an entry, or its absence, and the ranks, and queues the write; under the lock. */
        void store(Value& v, uint64_t member, const Entry* entry);

        /** @brief Queues a write; under the lock, so the queue is in the order of the changes. */
        void queueWrite(uint64_t value, uint64_t member, const Entry* entry);

        /** @brief Writes what is queued, in order; called with no lock held. */
        void flush();

        /** @brief The catalog again, after a saved value came or went; under the lock. */
        void rebuildCatalog();

        mutable std::shared_mutex mutex_;
        QHash<uint64_t, Value> values_;
        model::reflex::Catalog catalog_;   ///< Every saved value by key; a copy is shared, not copied.
        Persist persist_;

        /** @brief How often one write is tried before it is dropped, and how many may wait for the database. */
        static constexpr int kWriteTries = 5;
        static constexpr size_t kMaxPending = 100000;

        std::mutex pendingMutex_;          ///< Around pending_.
        std::vector<Write> pending_;
        std::mutex writeMutex_;            ///< One writer at a time; around headFailures_.
        int headFailures_ = 0;             ///< Flushes in a row the first waiting write has failed.
    };
}
