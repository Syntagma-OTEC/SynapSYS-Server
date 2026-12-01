#include "src/controller/reflexes/ReflexValues.h"

#include <QDebug>

#include <algorithm>
#include <iterator>
#include <mutex>

namespace synapsys::controller::reflexes {

    namespace rx = synapsys::model::reflex;

    namespace {
        bool ranked(const rx::SavedValue& v) { return v.number && v.perMember; }
    }

    void ValueStore::store(Value& v, uint64_t member, const Entry* entry) {
        // Out of the ranks as it was, into them as it is.
        if (ranked(v.definition.value)) {
            if (const auto it = v.entries.constFind(member); it != v.entries.constEnd() && it->leftAt == 0)
                v.ranks.erase({ -it->number, member });
            if (entry && entry->leftAt == 0) v.ranks.insert({ -entry->number, member });
        }

        if (entry) v.entries.insert(member, *entry);
        else v.entries.remove(member);
        queueWrite(v.definition.id, member, entry);
    }

    void ValueStore::queueWrite(uint64_t value, uint64_t member, const Entry* entry) {
        if (!persist_) return;
        std::lock_guard queued(pendingMutex_);
        pending_.push_back(Write{ value, member, entry ? std::optional<Entry>(*entry) : std::nullopt });
    }

    void ValueStore::flush() {
        if (!persist_) return;

        // Whoever writes takes everything queued so far: a change queued before another is never written after it.
        std::lock_guard writing(writeMutex_);
        std::vector<Write> batch;
        {
            std::lock_guard queued(pendingMutex_);
            batch.swap(pending_);
        }

        // A write that fails (the database dropped for a moment) stays queued with everything after it, ahead of
        // what was queued meanwhile, and is tried again at the next flush: the numbers members see and the ones
        // kept do not drift apart, and the run that changed the value goes on. One that keeps failing is dropped.
        size_t done = 0;
        try {
            for (; done < batch.size(); ++done) {
                const Write& w = batch[done];
                persist_(w.value, w.member, w.entry ? &*w.entry : nullptr);
                headFailures_ = 0;
            }
        } catch (const std::exception& e) {
            if (++headFailures_ >= kWriteTries) {
                qWarning() << "A saved value's write failed" << kWriteTries << "times and was dropped:" << e.what();
                headFailures_ = 0;
                ++done;
            } else {
                qWarning() << "A saved value could not be written, it is tried again:" << e.what();
            }

            std::lock_guard queued(pendingMutex_);
            pending_.insert(pending_.begin(), std::make_move_iterator(batch.begin() + static_cast<std::ptrdiff_t>(done)),
                            std::make_move_iterator(batch.end()));

            // Bounded however long the database stays away: the oldest go first.
            if (pending_.size() > kMaxPending) {
                qWarning() << "Too many saved-value writes waiting;" << pending_.size() - kMaxPending << "of the oldest were dropped";
                pending_.erase(pending_.begin(), pending_.end() - static_cast<std::ptrdiff_t>(kMaxPending));
            }
        }
    }

    void ValueStore::rebuildCatalog() {
        catalog_.clear();
        for (const Value& v : values_) catalog_.insert(v.definition.value.key, v.definition.value);
    }

    // --- Saved values ---

    void ValueStore::putDefinition(const Definition& d) {
        {
            std::unique_lock lock(mutex_);
            Value& v = values_[d.id];
            const bool known = v.definition.id != 0;
            v.definition = d;
            rebuildCatalog();
            if (!known) return;

            // A narrower range brings what is outside it in; a number at its start is no entry.
            const auto members = v.entries.keys();
            for (uint64_t member : members) {
                Entry e = v.entries.value(member);
                if (!d.value.number) continue;
                const qint64 kept = std::clamp(e.number, d.value.min, d.value.max);
                if (kept == e.number) continue;
                e.number = kept;
                store(v, member, kept == d.value.start ? nullptr : &e);
            }
        }
        flush();
    }

    void ValueStore::removeDefinition(uint64_t id) {
        {
            std::unique_lock lock(mutex_);
            const auto it = values_.find(id);
            if (it == values_.end()) return;
            for (auto e = it->entries.constBegin(); e != it->entries.constEnd(); ++e) queueWrite(id, e.key(), nullptr);
            values_.erase(it);
            rebuildCatalog();
        }
        flush();
    }

    std::optional<ValueStore::Definition> ValueStore::definition(uint64_t id) const {
        std::shared_lock lock(mutex_);
        const auto it = values_.constFind(id);
        return it == values_.constEnd() ? std::nullopt : std::optional<Definition>(it->definition);
    }

    std::optional<ValueStore::Definition> ValueStore::byKey(const QString& key) const {
        std::shared_lock lock(mutex_);
        for (const Value& v : values_)
            if (v.definition.value.key == key) return v.definition;
        return std::nullopt;
    }

    QVector<ValueStore::Definition> ValueStore::definitions() const {
        std::shared_lock lock(mutex_);
        QVector<Definition> out;
        for (const Value& v : values_) out.append(v.definition);
        std::sort(out.begin(), out.end(), [](const Definition& a, const Definition& b) { return a.createdMs < b.createdMs; });
        return out;
    }

    rx::Catalog ValueStore::catalog() const {
        // Kept as saved values come and go: a copy shares it, so a render or a press never builds one.
        std::shared_lock lock(mutex_);
        return catalog_;
    }

    int ValueStore::entryCount(uint64_t value) const {
        std::shared_lock lock(mutex_);
        const auto it = values_.constFind(value);
        return it == values_.constEnd() ? 0 : static_cast<int>(it->entries.size());
    }

    // --- Reading ---

    void ValueStore::load(uint64_t value, uint64_t member, const Entry& entry) {
        // As it was kept: nothing to write.
        std::unique_lock lock(mutex_);
        const auto it = values_.find(value);
        if (it == values_.end()) return;
        if (ranked(it->definition.value) && entry.leftAt == 0) it->ranks.insert({ -entry.number, member });
        it->entries.insert(member, entry);
    }

    qint64 ValueStore::number(uint64_t value, uint64_t member) const {
        std::shared_lock lock(mutex_);
        const auto it = values_.constFind(value);
        if (it == values_.constEnd()) return 0;
        const auto e = it->entries.constFind(member);
        return e == it->entries.constEnd() ? it->definition.value.start : e->number;
    }

    QStringList ValueStore::lines(uint64_t value, uint64_t member) const {
        std::shared_lock lock(mutex_);
        const auto it = values_.constFind(value);
        if (it == values_.constEnd()) return {};
        return it->entries.value(member).lines;
    }

    std::optional<int> ValueStore::rank(uint64_t value, uint64_t member) const {
        std::shared_lock lock(mutex_);
        const auto it = values_.constFind(value);
        if (it == values_.constEnd() || !ranked(it->definition.value)) return std::nullopt;
        const auto e = it->entries.constFind(member);
        if (e == it->entries.constEnd() || e->leftAt != 0) return std::nullopt;

        // Those ahead are those with more: everything before the first key of this value.
        return static_cast<int>(it->ranks.order_of_key({ -e->number, 0 })) + 1;
    }

    QVector<QPair<uint64_t, qint64>> ValueStore::top(uint64_t value, int n) const {
        std::shared_lock lock(mutex_);
        QVector<QPair<uint64_t, qint64>> out;
        const auto it = values_.constFind(value);
        if (it == values_.constEnd() || !ranked(it->definition.value)) return out;
        for (auto r = it->ranks.begin(); r != it->ranks.end() && out.size() < n; ++r) out.append({ r->second, -r->first });
        return out;
    }

    QVector<QPair<uint64_t, ValueStore::Entry>> ValueStore::entries(uint64_t value) const {
        std::shared_lock lock(mutex_);
        QVector<QPair<uint64_t, Entry>> out;
        const auto it = values_.constFind(value);
        if (it == values_.constEnd()) return out;
        for (auto e = it->entries.constBegin(); e != it->entries.constEnd(); ++e) out.append({ e.key(), e.value() });
        return out;
    }

    // --- Changing ---

    qint64 ValueStore::change(uint64_t value, uint64_t member, bool setTo, qint64 amount, uint64_t byReflex, uint64_t byHand,
                              qint64 nowMs) {
        qint64 now = 0;
        {
            std::unique_lock lock(mutex_);
            const auto it = values_.find(value);
            if (it == values_.end() || !it->definition.value.number) return 0;
            const rx::SavedValue& d = it->definition.value;

            Entry e = it->entries.value(member, Entry{ d.start, {}, 0, 0, 0, 0 });
            const qint64 was = it->entries.contains(member) ? e.number : d.start;

            // Within its range however large the sum: both are at most a billion either way.
            now = std::clamp(setTo ? amount : was + amount, d.min, d.max);
            e.number = now;
            e.changedMs = nowMs;
            e.byReflex = byReflex;
            e.byHand = byHand;
            store(*it, member, now == d.start ? nullptr : &e);
        }
        flush();
        return now;
    }

    QString ValueStore::addLine(uint64_t value, uint64_t member, const QString& line, uint64_t byReflex, uint64_t byHand, qint64 nowMs) {
        {
            std::unique_lock lock(mutex_);
            const auto it = values_.find(value);
            if (it == values_.end() || it->definition.value.number) return QStringLiteral("NOT_FOUND");
            Entry e = it->entries.value(member);
            if (e.lines.size() >= rx::kMaxLines) return QStringLiteral("LIST_FULL");
            e.lines.append(line.left(rx::kMaxLineLength));
            e.changedMs = nowMs;
            e.byReflex = byReflex;
            e.byHand = byHand;
            store(*it, member, &e);
        }
        flush();
        return {};
    }

    bool ValueStore::removeLine(uint64_t value, uint64_t member, int index, uint64_t byHand, qint64 nowMs) {
        {
            std::unique_lock lock(mutex_);
            const auto it = values_.find(value);
            if (it == values_.end() || !it->entries.contains(member)) return false;
            Entry e = it->entries.value(member);
            if (index < 0 || index >= e.lines.size()) return false;
            e.lines.removeAt(index);
            e.changedMs = nowMs;
            e.byReflex = 0;
            e.byHand = byHand;
            store(*it, member, e.lines.isEmpty() ? nullptr : &e);
        }
        flush();
        return true;
    }

    bool ValueStore::reset(uint64_t value, uint64_t member) {
        {
            std::unique_lock lock(mutex_);
            const auto it = values_.find(value);
            if (it == values_.end() || !it->entries.contains(member)) return false;
            store(*it, member, nullptr);
        }
        flush();
        return true;
    }

    void ValueStore::markLeft(uint64_t member, qint64 nowMs) {
        {
            std::unique_lock lock(mutex_);
            for (Value& v : values_) {
                const auto e = v.entries.constFind(member);
                if (e == v.entries.constEnd() || e->leftAt != 0) continue;
                Entry left = *e;
                left.leftAt = nowMs;
                store(v, member, &left);
            }
        }
        flush();
    }

    void ValueStore::markBack(uint64_t member) {
        {
            std::unique_lock lock(mutex_);
            for (Value& v : values_) {
                const auto e = v.entries.constFind(member);
                if (e == v.entries.constEnd() || e->leftAt == 0) continue;
                Entry back = *e;
                back.leftAt = 0;
                store(v, member, &back);
            }
        }
        flush();
    }

    int ValueStore::purgeLeft(qint64 beforeMs) {
        int purged = 0;
        {
            std::unique_lock lock(mutex_);
            for (Value& v : values_) {
                QVector<uint64_t> gone;
                for (auto e = v.entries.constBegin(); e != v.entries.constEnd(); ++e)
                    if (e->leftAt != 0 && e->leftAt < beforeMs) gone.append(e.key());
                for (uint64_t member : gone) store(v, member, nullptr);
                purged += static_cast<int>(gone.size());
            }
        }
        flush();
        return purged;
    }

    void ValueStore::forgetHand(uint64_t member) {
        if (member == 0) return;
        {
            std::unique_lock lock(mutex_);
            for (Value& v : values_) {
                QVector<uint64_t> theirs;
                for (auto e = v.entries.constBegin(); e != v.entries.constEnd(); ++e)
                    if (e->byHand == member) theirs.append(e.key());
                for (uint64_t whose : theirs) {
                    Entry e = v.entries.value(whose);
                    e.byHand = 0;
                    store(v, whose, &e);
                }
            }
        }
        flush();
    }
}
