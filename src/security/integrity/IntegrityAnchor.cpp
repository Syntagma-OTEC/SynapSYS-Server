#include "src/security/integrity/IntegrityAnchor.h"

#include "src/security/FieldCipher.h"
#include "src/security/ServerKey.h"

#include <sodium.h>

#include <QDateTime>
#include <QDebug>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <memory>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <unordered_map>

namespace synapsys::services::anchor {

namespace {
    /** @brief crypto_kdf context of the anchor's key, as the seals'; a subkey of its own. */
    constexpr char kContext[crypto_kdf_CONTEXTBYTES + 1] = "SynInteg";
    constexpr uint64_t kAnchorSubkey = 3;

    constexpr auto kCheckpointEvery = std::chrono::seconds(60);
    constexpr auto kScrubEvery = std::chrono::hours(6);
    /** @brief How long a write may stay open before its journal entry counts as one that never committed. */
    constexpr int64_t kCarryMs = 120000;
    constexpr size_t kVersionsKept = 200000;

    constexpr char kAnchorMagic[] = "SynapSYS integrity anchor v1\n";

    // ------------------------------------------------------------------
    // Key
    // ------------------------------------------------------------------

    struct Key {
        std::shared_mutex mutex;
        unsigned char* bytes = nullptr;
        bool wiped = false;
    };
    Key& key() { static Key k; return k; }

    /** @brief A keyed BLAKE2b of @p input under the anchor's key; empty without one. */
    std::string keyed(const std::string& input) {
        constexpr size_t n = FieldCipher::kKeyBytes;
        unsigned char derived[n];
        const unsigned char* k = nullptr;
        std::shared_lock<std::shared_mutex> lock(key().mutex);
        if (key().wiped) return {};
        if (key().bytes) {
            k = key().bytes;
        } else {
            if (!FieldCipher::deriveFromDataKey(kContext, kAnchorSubkey, derived)) return {};
            k = derived;
        }
        std::string out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(input.data()), input.size(), k, n);
        sodium_memzero(derived, sizeof(derived));
        return out;
    }

    // ------------------------------------------------------------------
    // Bytes
    // ------------------------------------------------------------------

    void putU64(std::string& out, uint64_t v) {
        for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<char>((v >> shift) & 0xff));
    }
    void putStr(std::string& out, const std::string& s) {
        putU64(out, s.size());
        out += s;
    }

    /** @brief Reads what put*() wrote; any short read leaves @c ok false. */
    struct Reader {
        const std::string& data;
        size_t at = 0;
        bool ok = true;
        uint64_t u64() {
            if (at + 8 > data.size()) { ok = false; return 0; }
            uint64_t v = 0;
            for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<unsigned char>(data[at + i]);
            at += 8;
            return v;
        }
        std::string str() {
            const uint64_t n = u64();
            if (!ok || n > data.size() - at) { ok = false; return {}; }
            std::string s = data.substr(at, n);
            at += n;
            return s;
        }
        char byte() {
            if (at >= data.size()) { ok = false; return 0; }
            return data[at++];
        }
    };

    std::string blake(const std::string& bytes) {
        std::string out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), nullptr, 0);
        return out;
    }

    std::string besideKey(const char* name) {
        const std::string keyFile = serverkey::path();
        const auto slash = keyFile.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : keyFile.substr(0, slash));
        return dir + "/" + name;
    }

    std::string dirOf(const std::string& path) {
        const auto slash = path.find_last_of('/');
        return slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    }

    void syncDir(const std::string& path) {
        if (const int d = ::open(dirOf(path).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); d >= 0) {
            ::fsync(d);
            ::close(d);
        }
    }

    bool readFile(const std::string& path, std::string* out, bool* found) {
        *found = false;
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return errno == ENOENT;
        *found = true;
        char buffer[65536];
        ssize_t n = 0;
        while ((n = ::read(fd, buffer, sizeof(buffer))) > 0) out->append(buffer, static_cast<size_t>(n));
        ::close(fd);
        return n == 0;
    }

    /** @brief Writes @p bytes whole beside the old file, then moves it in place, synced. */
    bool writeWhole(const std::string& path, const std::string& bytes) {
        const std::string temp = path + ".new";
        const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        size_t done = 0;
        while (done < bytes.size()) {
            const ssize_t w = ::write(fd, bytes.data() + done, bytes.size() - done);
            if (w <= 0) break;
            done += static_cast<size_t>(w);
        }
        const bool ok = done == bytes.size() && ::fsync(fd) == 0;
        ::close(fd);
        if (!ok || ::rename(temp.c_str(), path.c_str()) != 0) {
            ::unlink(temp.c_str());
            return false;
        }
        syncDir(path);
        return true;
    }

    // ------------------------------------------------------------------
    // Records
    // ------------------------------------------------------------------

    struct Record {
        uint64_t seq = 0;
        int64_t atMs = 0;
        Change change;
    };

    std::string encodeRecord(const Record& r) {
        std::string body;
        putU64(body, r.seq);
        putU64(body, static_cast<uint64_t>(r.atMs));
        body.push_back(static_cast<char>(r.change.store));
        putStr(body, r.change.collection);
        putStr(body, r.change.id);
        putStr(body, r.change.oldBucket);
        putStr(body, r.change.oldSeal);
        putStr(body, r.change.newBucket);
        putStr(body, r.change.newSeal);
        std::string out;
        putU64(out, body.size());
        out += body;
        out += blake(body);  // A record cut short by a crash is told from a whole one.
        return out;
    }

    /** @brief The whole records of a journal file; a torn last one is left out. */
    std::vector<Record> decodeRecords(const std::string& data) {
        std::vector<Record> out;
        Reader at{ data };
        while (at.at < data.size()) {
            const size_t start = at.at;
            const uint64_t n = at.u64();
            if (!at.ok || n > data.size() - at.at || data.size() - at.at - n < crypto_generichash_BYTES) break;
            const std::string body = data.substr(at.at, n);
            const std::string sum = data.substr(at.at + n, crypto_generichash_BYTES);
            if (sum != blake(body)) break;
            at.at += n + crypto_generichash_BYTES;
            Reader b{ body };
            Record r;
            r.seq = b.u64();
            r.atMs = static_cast<int64_t>(b.u64());
            r.change.store = static_cast<Store>(b.byte());
            r.change.collection = b.str();
            r.change.id = b.str();
            r.change.oldBucket = b.str();
            r.change.oldSeal = b.str();
            r.change.newBucket = b.str();
            r.change.newSeal = b.str();
            if (!b.ok) break;
            out.push_back(std::move(r));
            (void)start;
        }
        return out;
    }

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------

    struct Sum {
        uint64_t lanes[4] = { 0, 0, 0, 0 };
        int64_t count = 0;
        void add(const uint64_t e[4]) { for (int i = 0; i < 4; ++i) lanes[i] += e[i]; ++count; }
        void sub(const uint64_t e[4]) { for (int i = 0; i < 4; ++i) lanes[i] -= e[i]; --count; }
        bool operator==(const Sum& o) const {
            return count == o.count && std::equal(std::begin(lanes), std::end(lanes), std::begin(o.lanes));
        }
        bool empty() const { return count == 0 && lanes[0] == 0 && lanes[1] == 0 && lanes[2] == 0 && lanes[3] == 0; }
    };

    /** @brief How a part differs, kept for /integrity show. */
    struct Difference {
        int64_t anchored = 0, found = 0;
    };

    /**
     * @brief A collection's lock: writes share it, a scrub takes it whole, and a scrub waiting goes first.
     *
     * A lock that lets readers in while a writer waits would never let a
     * scrub of a busy collection (messages) start.
     */
    class Gate {
    public:
        void lockShared() {
            std::unique_lock<std::mutex> lock(mutex_);
            changed_.wait(lock, [this] { return !exclusive_ && waiting_ == 0; });
            ++shared_;
        }
        void unlockShared() {
            std::lock_guard<std::mutex> lock(mutex_);
            if (--shared_ == 0) changed_.notify_all();
        }
        void lock() {
            std::unique_lock<std::mutex> lock(mutex_);
            ++waiting_;
            changed_.wait(lock, [this] { return !exclusive_ && shared_ == 0; });
            --waiting_;
            exclusive_ = true;
        }
        void unlock() {
            std::lock_guard<std::mutex> lock(mutex_);
            exclusive_ = false;
            changed_.notify_all();
        }
    private:
        std::mutex mutex_;
        std::condition_variable changed_;
        int shared_ = 0, waiting_ = 0;
        bool exclusive_ = false;
    };

    struct Journal {
        std::mutex mutex;
        std::condition_variable written;
        int fd = -1;
        std::string path;
        std::string buffer;
        uint64_t nextSeq = 1;
        uint64_t bufferedThrough = 0;  ///< Seq of the last record buffered.
        uint64_t syncedThrough = 0;    ///< Every record up to here is on disk...
        uint64_t failedThrough = 0;    ///< ...but these, whose write failed and was cut off again.
        bool flushing = false;
    };

    /** @brief A document read back older than the server wrote it, to be read again by the next checkpoint. */
    struct Suspect {
        std::string collection, bucket, id;
        int64_t written = 0;
    };

    struct State {
        std::mutex mutex;  ///< sums, readOnly, differences, repin, settledThrough, carried
        std::map<Part, Sum> sums;
        std::set<Part> readOnly;
        std::set<std::string> readOnlyChannels;
        std::map<Part, Difference> differences;
        std::set<std::pair<Store, std::string>> repin;
        uint64_t settledThrough = 0;
        std::vector<Record> carried;  ///< MariaDB writes that may still commit, with their own seqs.
        std::map<Store, StoreAccess> stores;
        QString lastScrub;
        uint64_t keyLogSize = 0;     ///< The key log's latest head: its size and root.
        std::string keyLogRoot;
        bool keyLogMoved = false;    ///< Moved since the anchor file was last written.
        std::optional<std::pair<uint64_t, std::string>> keyLogAtOpen;  ///< What the anchor file held at open().
        bool keyLogHeld = false;     ///< The log lost the anchored head; its tables wait for the operator.
        bool made = false;     ///< An anchor file was read this run.
        bool ready = false;    ///< The anchor holds the databases: checkpoints may settle into it.
        bool foreign = false;  ///< The anchor file there is not this server's.

        std::mutex notifyMutex;
        std::function<void(const std::vector<Part>&)> notify;

        std::mutex settleMutex;  ///< One checkpoint, scrub or accept at a time.
        std::mutex fileMutex;    ///< One write of the anchor file at a time, from its snapshot to its end.
        std::function<void()> keyLogAccepted;  ///< Under notifyMutex.
        std::mutex threadMutex;
        std::condition_variable wake;
        std::atomic<bool> stopping{false};
        bool scrubAsked = false;
        std::thread checkpointer, scrubber;

        std::mutex versionMutex;
        std::unordered_map<std::string, int64_t> versions;
        std::vector<Suspect> suspects;

        std::mutex outcomeMutex;
        std::unordered_map<uint64_t, bool> outcomes;  ///< MongoDB writes, by seq: written or not.

        std::mutex guardMutex;
        std::map<std::string, std::unique_ptr<Gate>> guards;
    };
    State& state() { static State s; return s; }
    Journal& journalState() { static Journal j; return j; }

    Gate& gateOf(const std::string& collection) {
        State& s = state();
        std::lock_guard<std::mutex> lock(s.guardMutex);
        auto& g = s.guards[collection];
        if (!g) g = std::make_unique<Gate>();
        return *g;
    }

    QString q(const std::string& s) { return QString::fromStdString(s); }

    /**
     * @brief Where the anchor's lines go: the console once the server hands it over, kept until then.
     *
     * The first scrub starts before the console does, and a line logged then
     * would be lost: the operator must see what it found.
     */
    struct Say {
        std::mutex mutex;
        std::function<void(const std::string&)> line;
        std::vector<std::string> waiting;
    };
    Say& sayer() { static Say s; return s; }

    void say(const std::string& line) {
        Say& s = sayer();
        std::function<void(const std::string&)> to;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            if (!s.line) {
                if (s.waiting.size() < 200) s.waiting.push_back(line);
                return;
            }
            to = s.line;
        }
        to(line);
    }

    void notifyReadOnly(const std::vector<Part>& parts) {
        if (parts.empty()) return;
        std::function<void(const std::vector<Part>&)> notify;
        {
            std::lock_guard<std::mutex> lock(state().notifyMutex);
            notify = state().notify;
        }
        if (!notify) return;
        try {
            notify(parts);
        } catch (const std::exception& e) {
            say(std::string("[WARN] [INTEGRITY] Telling of read-only parts failed: ") + e.what());
        }
    }

    /** @brief Marks @p part read-only; true if it was not yet. The caller holds the state's mutex. */
    bool markReadOnlyLocked(State& s, const Part& part) {
        if (!s.readOnly.insert(part).second) return false;
        if (!part.bucket.empty()) s.readOnlyChannels.insert(part.bucket);
        return true;
    }

    void rebuildChannelsLocked(State& s) {
        s.readOnlyChannels.clear();
        for (const Part& p : s.readOnly)
            if (!p.bucket.empty()) s.readOnlyChannels.insert(p.bucket);
    }

    std::optional<bool> outcomeOf(uint64_t seq) {
        State& s = state();
        std::lock_guard<std::mutex> lock(s.outcomeMutex);
        const auto it = s.outcomes.find(seq);
        if (it == s.outcomes.end()) return std::nullopt;
        return it->second;
    }

    // ------------------------------------------------------------------
    // Anchor file
    // ------------------------------------------------------------------

    struct Snapshot {
        std::map<Part, Sum> sums;
        uint64_t settledThrough = 0;
        std::vector<Record> carried;
        std::set<std::pair<Store, std::string>> repin;
        uint64_t keyLogSize = 0;
        std::string keyLogRoot;
    };

    std::string encodeAnchor(const Snapshot& a) {
        std::string body = kAnchorMagic;
        putU64(body, a.settledThrough);
        putU64(body, a.sums.size());
        for (const auto& [part, sum] : a.sums) {
            body.push_back(static_cast<char>(part.store));
            putStr(body, part.collection);
            putStr(body, part.bucket);
            putU64(body, static_cast<uint64_t>(sum.count));
            for (uint64_t lane : sum.lanes) putU64(body, lane);
        }
        // MariaDB writes still open, and what is to be added up afresh: kept across a crash too.
        std::string carried;
        for (const Record& r : a.carried) carried += encodeRecord(r);
        putStr(body, carried);
        putU64(body, a.repin.size());
        for (const auto& [store, collection] : a.repin) {
            body.push_back(static_cast<char>(store));
            putStr(body, collection);
        }
        // The key log's latest head, last: an anchor written before it has none.
        putU64(body, a.keyLogSize);
        putStr(body, a.keyLogRoot);
        const std::string seal = keyed("SynapSYS-anchor-file-v1" + body);
        if (seal.empty()) return {};
        return body + seal;
    }

    /** @return false if @p data is not an anchor this server wrote. */
    bool decodeAnchor(const std::string& data, Snapshot* a) {
        const size_t magic = std::strlen(kAnchorMagic);
        if (data.size() < magic + crypto_generichash_BYTES || data.compare(0, magic, kAnchorMagic) != 0) return false;
        const std::string body = data.substr(0, data.size() - crypto_generichash_BYTES);
        const std::string seal = data.substr(data.size() - crypto_generichash_BYTES);
        const std::string want = keyed("SynapSYS-anchor-file-v1" + body);
        if (want.size() != seal.size() || sodium_memcmp(want.data(), seal.data(), seal.size()) != 0) return false;
        Reader r{ body };
        r.at = magic;
        a->settledThrough = r.u64();
        const uint64_t n = r.u64();
        for (uint64_t i = 0; i < n && r.ok; ++i) {
            Part p;
            p.store = static_cast<Store>(r.byte());
            p.collection = r.str();
            p.bucket = r.str();
            Sum s;
            s.count = static_cast<int64_t>(r.u64());
            for (uint64_t& lane : s.lanes) lane = r.u64();
            a->sums[p] = s;
        }
        a->carried = decodeRecords(r.str());
        const uint64_t repins = r.u64();
        for (uint64_t i = 0; i < repins && r.ok; ++i) {
            const auto store = static_cast<Store>(r.byte());
            a->repin.insert({ store, r.str() });
        }
        if (r.ok && r.at < body.size()) {
            a->keyLogSize = r.u64();
            a->keyLogRoot = r.str();
        }
        return r.ok;
    }

    Snapshot snapshotLocked(const State& s) {
        return Snapshot{ s.sums, s.settledThrough, s.carried, s.repin, s.keyLogSize, s.keyLogRoot };
    }

    bool saveAnchor(const Snapshot& a) {
        const std::string bytes = encodeAnchor(a);
        if (bytes.empty()) return false;
        return writeWhole(besideKey(anchorFileName()), bytes);
    }

    bool saveState() {
        State& s = state();
        std::lock_guard<std::mutex> file(s.fileMutex);
        Snapshot a;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            a = snapshotLocked(s);
        }
        return saveAnchor(a);
    }

    // ------------------------------------------------------------------
    // Journal
    // ------------------------------------------------------------------

    bool openJournalFile(Journal& j) {
        j.fd = ::open(j.path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (j.fd >= 0) syncDir(j.path);
        return j.fd >= 0;
    }

    /** @brief Writes and syncs what is buffered; the caller holds j.mutex and gets it back. */
    void flushLocked(Journal& j, std::unique_lock<std::mutex>& lock) {
        while (!j.buffer.empty()) {
            if (j.flushing) {
                j.written.wait(lock);
                continue;
            }
            j.flushing = true;
            std::string out;
            out.swap(j.buffer);
            const uint64_t through = j.bufferedThrough;
            const int fd = j.fd;
            lock.unlock();
            // One sync for every writer waiting: group commit. A write that
            // fails is cut off again, so no torn record hides those after it.
            const off_t end = fd >= 0 ? ::lseek(fd, 0, SEEK_END) : -1;
            size_t done = 0;
            while (fd >= 0 && done < out.size()) {
                const ssize_t w = ::write(fd, out.data() + done, out.size() - done);
                if (w <= 0) break;
                done += static_cast<size_t>(w);
            }
            const bool ok = fd >= 0 && done == out.size() && ::fdatasync(fd) == 0;
            if (!ok && fd >= 0 && end >= 0 && ::ftruncate(fd, end) == 0) ::fdatasync(fd);
            lock.lock();
            j.flushing = false;
            if (ok) j.syncedThrough = std::max(j.syncedThrough, through);
            else j.failedThrough = std::max(j.failedThrough, through);
            j.written.notify_all();
        }
    }

    std::vector<Record> readRecords(const std::string& path) {
        std::string data;
        bool found = false;
        readFile(path, &data, &found);
        return decodeRecords(data);
    }

    std::string encodeAll(const std::vector<Record>& records) {
        std::string out;
        for (const Record& r : records) out += encodeRecord(r);
        return out;
    }

    /** @brief Every record now in the live journal, read without stopping it. */
    std::vector<Record> peekJournal() {
        Journal& j = journalState();
        {
            std::unique_lock<std::mutex> lock(j.mutex);
            flushLocked(j, lock);
        }
        return readRecords(j.path);
    }

    /**
     * @brief Moves what the live journal holds into the file to settle, and empties it.
     * @return The file to settle; nullopt if it could not be written (the live journal is then left as it was).
     */
    std::optional<std::string> rotateJournal() {
        Journal& j = journalState();
        std::unique_lock<std::mutex> lock(j.mutex);
        flushLocked(j, lock);
        while (j.flushing) j.written.wait(lock);
        const std::string settling = j.path + ".settling";
        // Whole records only, from both: a torn one in either hides nothing after it.
        std::vector<Record> all = readRecords(settling);
        for (Record& r : readRecords(j.path)) all.push_back(std::move(r));
        if (!writeWhole(settling, encodeAll(all))) return std::nullopt;
        if (j.fd < 0 || ::ftruncate(j.fd, 0) != 0 || ::fsync(j.fd) != 0) {
            // The records are in both now; settling them twice is kept off by settledThrough.
            ::close(j.fd);
            ::unlink(j.path.c_str());
            openJournalFile(j);
        }
        return settling;
    }

    /** @brief Appends @p records with new seqs, synced; false (nothing journaled) if the disk refused. */
    bool appendRecords(std::vector<Record>& records) {
        Journal& j = journalState();
        std::unique_lock<std::mutex> lock(j.mutex);
        if (j.fd < 0 && !openJournalFile(j)) return false;
        const int64_t now = QDateTime::currentMSecsSinceEpoch();
        for (Record& r : records) {
            r.seq = j.nextSeq++;
            if (r.atMs == 0) r.atMs = now;
            j.buffer += encodeRecord(r);
            j.bufferedThrough = r.seq;
        }
        const uint64_t mine = j.bufferedThrough;
        while (j.syncedThrough < mine && j.failedThrough < mine) {
            if (!j.flushing) flushLocked(j, lock);
            else j.written.wait(lock);
        }
        return j.syncedThrough >= mine && !(j.failedThrough >= mine && j.failedThrough > j.syncedThrough);
    }

    // ------------------------------------------------------------------
    // Settling
    // ------------------------------------------------------------------

    /** @brief Folds one change into @p sums: its old seal out of its part, its new one into its part. */
    void fold(std::map<Part, Sum>& sums, const Change& c, bool undo = false) {
        uint64_t e[4];
        const auto out = [&](const std::string& bucket, const std::string& seal) {
            if (seal.empty()) return;
            detail::element(c.store, seal, e);
            Sum& sum = sums[Part{ c.store, c.collection, bucket }];
            undo ? sum.add(e) : sum.sub(e);
        };
        const auto in = [&](const std::string& bucket, const std::string& seal) {
            if (seal.empty()) return;
            detail::element(c.store, seal, e);
            Sum& sum = sums[Part{ c.store, c.collection, bucket }];
            undo ? sum.sub(e) : sum.add(e);
        };
        out(c.oldBucket, c.oldSeal);
        in(c.newBucket, c.newSeal);
    }

    using Group = std::vector<const Record*>;

    /** @brief Records by key, each key's in seq order. */
    std::map<std::tuple<Store, std::string, std::string>, Group> groupByKey(const std::vector<const Record*>& records) {
        std::map<std::tuple<Store, std::string, std::string>, Group> out;
        for (const Record* r : records) out[{ r->change.store, r->change.collection, r->change.id }].push_back(r);
        for (auto& [key, group] : out)
            std::sort(group.begin(), group.end(), [](const Record* a, const Record* b) { return a->seq < b->seq; });
        return out;
    }

    /**
     * @brief Which records of @p group took the key to @p now, from where the anchor has it.
     *
     * The anchor has the key at the first record's old seal: records are
     * settled in seq order, and one kept for later keeps its seq. A MongoDB
     * write that said what became of it is taken at its word.
     */
    std::vector<const Record*> committed(const Group& group, const std::optional<std::string>& now, bool* found) {
        if (group.front()->change.store == Store::Mongo) {
            std::vector<const Record*> out;
            bool known = true;
            for (const Record* r : group) {
                const auto o = outcomeOf(r->seq);
                if (!o) { known = false; break; }
                if (*o) out.push_back(r);
            }
            if (known) {
                *found = true;
                return out;
            }
        }
        std::vector<std::pair<std::string, std::string>> chain;
        for (const Record* r : group) chain.emplace_back(r->change.oldSeal, r->change.newSeal);
        const std::vector<size_t> idx = detail::path(group.front()->change.oldSeal, now.value_or(std::string()), chain, found);
        std::vector<const Record*> out;
        for (size_t i : idx) out.push_back(group[i]);
        return out;
    }

    /** @brief What a checkpoint (or the start after a crash) makes of the journal; nothing changes until it is saved. */
    struct Settled {
        Snapshot next;
        std::vector<uint64_t> done;  ///< MongoDB seqs whose outcome can be forgotten.
    };

    /**
     * @brief Works out the anchor after @p mine (seq order, kept records among them).
     *
     * @param later records of the live journal, which may already have moved
     *        the keys on: read for the path, folded next time.
     * @param running keep MariaDB records that may still commit, as a
     *        checkpoint does while the server runs; at start nothing is open.
     * @return false if a database could not be read: the anchor stays as it was.
     */
    bool settle(const std::vector<Record>& mine, const std::vector<Record>& later, bool running, Settled* out) {
        State& s = state();
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            out->next = snapshotLocked(s);
        }
        out->next.carried.clear();
        const int64_t now = QDateTime::currentMSecsSinceEpoch();

        std::vector<const Record*> all;
        std::set<uint64_t> ours;
        for (const Record& r : mine) { all.push_back(&r); ours.insert(r.seq); }
        for (const Record& r : later) all.push_back(&r);

        for (const auto& [key, group] : groupByKey(all)) {
            const auto& [store, collection, id] = key;
            if (!std::any_of(group.begin(), group.end(), [&](const Record* r) { return ours.count(r->seq); })) continue;
            const auto access = s.stores.find(store);
            if (access == s.stores.end() || !access->second.current) return false;

            bool found = false;
            std::optional<std::string> current;
            // A MongoDB key whose writes all said what became of them needs no read; any other is read.
            const bool known = store == Store::Mongo
                && std::all_of(group.begin(), group.end(), [](const Record* r) { return outcomeOf(r->seq).has_value(); });
            if (!known) current = access->second.current(collection, id);  // Throws if the database cannot say.
            const std::vector<const Record*> path = committed(group, current, &found);
            std::set<uint64_t> used;
            for (const Record* r : path) used.insert(r->seq);
            for (const Record* r : path)
                if (ours.count(r->seq)) fold(out->next.sums, r->change);

            // A MariaDB write that has not committed yet, from the key's present seal: kept, seq and all.
            if (running && store == Store::Sql) {
                const std::string at = current.value_or(std::string());
                for (const Record* r : group)
                    if (ours.count(r->seq) && !used.count(r->seq) && r->change.oldSeal == at && now - r->atMs < kCarryMs)
                        out->next.carried.push_back(*r);
            }
            for (const Record* r : group)
                if (ours.count(r->seq) && store == Store::Mongo) out->done.push_back(r->seq);
        }
        for (auto it = out->next.sums.begin(); it != out->next.sums.end();)
            it = it->second.empty() ? out->next.sums.erase(it) : std::next(it);
        for (const Record& r : mine) out->next.settledThrough = std::max(out->next.settledThrough, r.seq);
        return true;
    }

    /**
     * @brief Writes the anchor file if the key log's head moved since it was last written.
     * @return false if it could not be written; it is then still to be written.
     */
    bool saveKeyLogHead() {
        State& s = state();
        std::lock_guard<std::mutex> file(s.fileMutex);

        // Cleared only under the file's lock: whoever sees it clear knows the file holds the head.
        Snapshot a;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            if (!s.keyLogMoved) return true;
            a = snapshotLocked(s);
            s.keyLogMoved = false;
        }
        if (saveAnchor(a)) return true;

        std::lock_guard<std::mutex> lock(s.mutex);
        s.keyLogMoved = true;
        return false;
    }

    /** @brief Takes @p settled as the anchor: saved first, then in memory. */
    bool adopt(const Settled& settled) {
        State& s = state();
        Snapshot next = settled.next;

        // Saved and taken in one go: a key log head written meanwhile must not save the sums from before.
        std::unique_lock<std::mutex> file(s.fileMutex);
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            next.repin = s.repin;  // Asked for meanwhile: kept.
            next.keyLogSize = s.keyLogSize;
            next.keyLogRoot = s.keyLogRoot;
            s.keyLogMoved = false;
        }
        if (!saveAnchor(next)) {
            {
                std::lock_guard<std::mutex> lock(s.mutex);
                s.keyLogMoved = true;
            }
            say("[WARN] [INTEGRITY] The anchor file could not be written; the journal is settled again at the next checkpoint");
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            s.sums = std::move(next.sums);
            s.settledThrough = next.settledThrough;
            s.carried = std::move(next.carried);
        }
        file.unlock();

        std::lock_guard<std::mutex> lock(s.outcomeMutex);
        for (uint64_t seq : settled.done) s.outcomes.erase(seq);
        return true;
    }

    /** @brief The records to settle from @p path: newer than the anchor, with the kept ones, in seq order. */
    std::vector<Record> toSettle(const std::string& path) {
        State& s = state();
        std::vector<Record> out;
        uint64_t through = 0;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            through = s.settledThrough;
            out = s.carried;
        }
        for (Record& r : readRecords(path))
            if (r.seq > through) out.push_back(std::move(r));
        std::sort(out.begin(), out.end(), [](const Record& a, const Record& b) { return a.seq < b.seq; });
        return out;
    }

    /** @brief MongoDB writes journaled but not yet said of: waited for, by holding each such collection once. */
    void waitForWritesInFlight(const std::vector<Record>& records) {
        std::set<std::string> collections;
        for (const Record& r : records)
            if (r.change.store == Store::Mongo && !outcomeOf(r.seq)) collections.insert(r.change.collection);
        for (const std::string& c : collections) {
            Gate& g = gateOf(c);
            g.lock();
            g.unlock();
        }
    }

    /** @brief Reads again each document read back older than written: its part is read-only if it still is. */
    void checkSuspects() {
        State& s = state();
        std::vector<Suspect> suspects;
        {
            std::lock_guard<std::mutex> lock(s.versionMutex);
            suspects.swap(s.suspects);
        }
        const auto access = s.stores.find(Store::Mongo);
        if (suspects.empty() || access == s.stores.end() || !access->second.version) return;
        std::vector<Part> fresh;
        for (const Suspect& x : suspects) {
            std::optional<int64_t> v;
            try {
                v = access->second.version(x.collection, x.id);
            } catch (const std::exception&) {
                std::lock_guard<std::mutex> lock(s.versionMutex);
                s.suspects.push_back(x);  // Asked again next time.
                continue;
            }
            if (!v || *v >= x.written) continue;
            const Part part{ Store::Mongo, x.collection, x.bucket };
            std::lock_guard<std::mutex> lock(s.mutex);
            if (markReadOnlyLocked(s, part)) fresh.push_back(part);
        }
        for (const Part& p : fresh)
            say("[WARN] [INTEGRITY] A document of " + p.describe().toStdString()
                + " was put back to an older version than the server wrote. It is read-only until the operator accepts it.");
        notifyReadOnly(fresh);
    }

    /** @brief Settles the journal so far into the anchor file; once the anchor holds the databases. */
    bool checkpoint() {
        State& s = state();
        checkSuspects();
        std::lock_guard<std::mutex> lock(s.settleMutex);
        {
            std::lock_guard<std::mutex> l(s.mutex);
            if (!s.ready) return true;  // The first pin settles what came before it.
        }
        const auto settling = rotateJournal();
        if (!settling) {
            say("[WARN] [INTEGRITY] The journal could not be set aside to settle; it is tried again in a minute");
            return false;
        }
        const std::vector<Record> records = toSettle(*settling);

        // A new head of the key log with nothing else to settle is written all the same.
        if (records.empty() && !saveKeyLogHead())
            say("[WARN] [INTEGRITY] The anchor file could not be written; the key log's head is written at the next checkpoint");

        if (!records.empty()) {
            waitForWritesInFlight(records);
            Settled settled;
            try {
                if (!settle(records, peekJournal(), true, &settled)) return false;
            } catch (const std::exception& e) {
                say(std::string("[WARN] [INTEGRITY] A database could not be read to settle the journal: ") + e.what());
                return false;
            }
            if (!adopt(settled)) return false;
        }
        ::unlink(settling->c_str());
        syncDir(*settling);
        return true;
    }

    // ------------------------------------------------------------------
    // Scrub
    // ------------------------------------------------------------------

    /** @brief What a scrub does with a collection: compare it, or take what it holds (all of it, or some parts). */
    struct Pin {
        bool all = false;
        std::set<std::string> buckets;  ///< Only these parts, when not all.
        bool any() const { return all || !buckets.empty(); }
        bool covers(const std::string& bucket) const { return all || buckets.count(bucket); }
    };

    /**
     * @brief Adds up one collection or table and compares it with the anchor, or pins it.
     * @return false if the database could not be read; *differs gets the parts that differ.
     */
    bool scrubCollection(Store store, const std::string& collection, const Pin& pin, std::vector<Part>* differs) {
        State& s = state();
        const auto access = s.stores.find(store);
        if (access == s.stores.end()) return false;

        // MongoDB: nobody writes to it while it is added up. MariaDB: the scan's own locks do that.
        Gate* gate = store == Store::Mongo ? &gateOf(collection) : nullptr;
        if (gate) gate->lock();
        struct Release {
            Gate* g;
            ~Release() { if (g) g->unlock(); }
        } release{ gate };

        // What the journal holds open for it, asked for once the collection was read, in the same view.
        std::vector<Record> pending;
        const auto pendingIds = [&] {
            std::vector<Record> live = peekJournal();
            {
                std::lock_guard<std::mutex> lock(s.mutex);
                for (const Record& r : s.carried) live.push_back(r);
            }
            std::set<std::string> ids;
            for (Record& r : live)
                if (r.change.store == store && r.change.collection == collection) {
                    ids.insert(r.change.id);
                    pending.push_back(std::move(r));
                }
            return std::vector<std::string>(ids.begin(), ids.end());
        };

        std::map<Part, Sum> found;
        std::vector<std::optional<std::string>> status;
        std::vector<std::string> ids;
        const auto asked = [&] {
            ids = pendingIds();
            return ids;
        };
        const bool read = access->second.scan(collection, asked, [&](const std::string& bucket, const std::string& seal) {
            uint64_t e[4];
            detail::element(store, seal, e);
            found[Part{ store, collection, bucket }].add(e);
        }, &status);
        if (!read || status.size() != ids.size()) return false;

        std::vector<const Record*> pointers;
        for (const Record& r : pending) pointers.push_back(&r);
        const auto groups = groupByKey(pointers);

        std::map<Part, Sum> expected, pinned = found;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            for (const auto& [part, sum] : s.sums)
                if (part.store == store && part.collection == collection) expected[part] = sum;
        }
        for (const auto& [key, group] : groups) {
            const size_t i = static_cast<size_t>(std::lower_bound(ids.begin(), ids.end(), std::get<2>(key)) - ids.begin());
            bool ok = false;
            for (const Record* r : committed(group, i < status.size() ? status[i] : std::nullopt, &ok)) {
                fold(expected, r->change);
                fold(pinned, r->change, true);  // What is there, less what the journal has yet to settle into it.
            }
        }

        std::vector<Part> newlyReadOnly;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            std::set<Part> parts;
            for (const auto& [part, sum] : expected) parts.insert(part);
            for (const auto& [part, sum] : found) parts.insert(part);
            for (const auto& [part, sum] : s.sums)
                if (part.store == store && part.collection == collection) parts.insert(part);
            for (const Part& part : parts) {
                if (pin.covers(part.bucket)) {
                    const auto p = pinned.find(part);
                    if (p == pinned.end() || p->second.empty()) s.sums.erase(part);
                    else s.sums[part] = p->second;
                    s.readOnly.erase(part);
                    s.differences.erase(part);
                    continue;
                }
                const Sum want = expected.count(part) ? expected.at(part) : Sum{};
                const Sum have = found.count(part) ? found.at(part) : Sum{};
                if (want == have) continue;
                differs->push_back(part);
                s.differences[part] = { want.count, have.count };
                if (markReadOnlyLocked(s, part)) newlyReadOnly.push_back(part);
            }
            rebuildChannelsLocked(s);
        }
        release.g = nullptr;
        if (gate) gate->unlock();

        for (const Part& part : newlyReadOnly) {
            Difference d;
            {
                std::lock_guard<std::mutex> lock(s.mutex);
                d = s.differences[part];
            }
            say("[WARN] [INTEGRITY] " + part.describe().toStdString() + " differs from what the server wrote ("
                + std::to_string(d.anchored) + " expected, " + std::to_string(d.found) + " there): rows or documents were"
                " deleted, put back or added outside it. It is read-only until the operator accepts it (/integrity shows it).");
        }
        notifyReadOnly(newlyReadOnly);
        return true;
    }

    /**
     * @brief A checkpoint, then every collection of every store added up: compared, or pinned where asked.
     * @param pins by collection, what to take as it stands instead of comparing.
     */
    std::vector<Part> scrubAll(bool pinAll, const std::map<std::pair<Store, std::string>, Pin>& pins, bool* ok) {
        State& s = state();
        *ok = checkpoint();
        std::lock_guard<std::mutex> lock(s.settleMutex);
        std::set<std::pair<Store, std::string>> repin;
        {
            std::lock_guard<std::mutex> l(s.mutex);
            repin = s.repin;
        }
        std::vector<Part> differs;
        bool complete = true;
        for (const auto& [store, access] : s.stores) {
            for (const std::string& collection : access.collections()) {
                if (s.stopping.load()) {
                    complete = false;
                    break;
                }
                Pin pin;
                pin.all = pinAll || repin.count({ store, collection });
                if (const auto it = pins.find({ store, collection }); it != pins.end()) {
                    pin.all = pin.all || it->second.all;
                    pin.buckets = it->second.buckets;
                }
                bool read = false;
                try {
                    read = scrubCollection(store, collection, pin, &differs);
                } catch (const std::exception& e) {
                    say(std::string("[WARN] [INTEGRITY] ") + collection + " could not be read for the scrub: " + e.what());
                }
                if (!read) {
                    complete = false;
                    say("[WARN] [INTEGRITY] " + collection + " could not be read for the scrub");
                    continue;  // Its repin, if any, stays asked for.
                }
                if (pin.all) {
                    std::lock_guard<std::mutex> l(s.mutex);
                    s.repin.erase({ store, collection });
                }
            }
        }
        {
            std::lock_guard<std::mutex> l(s.mutex);
            if (pinAll && complete) s.ready = true;
            s.lastScrub = QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
                        + (differs.empty() ? QStringLiteral(", all parts agree") : QStringLiteral(", %1 part(s) differ").arg(differs.size()));
        }
        // Not saved before the anchor first holds the databases: a crash then just pins again.
        bool ready = false;
        {
            std::lock_guard<std::mutex> l(s.mutex);
            ready = s.ready;
        }
        if (ready && !saveState()) *ok = false;
        if (!complete) *ok = false;
        return differs;
    }

    void lowerPriority() {
        // Below the workers that serve: a long scrub never slows anyone down.
        ::setpriority(PRIO_PROCESS, static_cast<id_t>(::syscall(SYS_gettid)), 10);
    }
}


// ----------------------------------------------------------------------
// Parts
// ----------------------------------------------------------------------

bool Part::operator<(const Part& o) const {
    return std::tie(store, collection, bucket) < std::tie(o.store, o.collection, o.bucket);
}

bool Part::operator==(const Part& o) const {
    return store == o.store && collection == o.collection && bucket == o.bucket;
}

QString Part::describe() const {
    if (store == Store::Sql) return QStringLiteral("table %1").arg(q(collection));
    if (bucket.empty()) return QStringLiteral("collection %1").arg(q(collection));
    return QStringLiteral("channel %1 in %2").arg(q(bucket), q(collection));
}

// ----------------------------------------------------------------------
// Keys and ids
// ----------------------------------------------------------------------

bool prepareKeys() {
    constexpr size_t n = FieldCipher::kKeyBytes;
    std::unique_lock<std::shared_mutex> lock(key().mutex);
    if (key().bytes) return true;
    auto* bytes = static_cast<unsigned char*>(sodium_malloc(n));
    if (!bytes) return false;
    if (!FieldCipher::deriveFromDataKey(kContext, kAnchorSubkey, bytes)) {
        sodium_free(bytes);
        return false;
    }
    sodium_mprotect_readonly(bytes);
    key().bytes = bytes;
    return true;
}

void wipeKeys() {
    std::unique_lock<std::shared_mutex> lock(key().mutex);
    key().wiped = true;
    if (key().bytes) {
        sodium_free(key().bytes);
        key().bytes = nullptr;
    }
}

std::string encodeSqlKey(const std::vector<std::pair<char, std::string>>& typedValues) {
    std::string out;
    for (const auto& [type, value] : typedValues) {
        out.push_back(type);
        putStr(out, value);
    }
    return out;
}

std::vector<std::pair<char, std::string>> decodeSqlKey(const std::string& id) {
    std::vector<std::pair<char, std::string>> out;
    Reader r{ id };
    while (r.at < id.size() && r.ok) {
        const char type = r.byte();
        std::string value = r.str();
        if (r.ok) out.emplace_back(type, std::move(value));
    }
    return out;
}

namespace detail {

void element(Store store, const std::string& seal, uint64_t lanes[4]) {
    std::string input = "SynapSYS-anchor-v1";
    input.push_back(static_cast<char>(store));
    input += seal;
    const std::string h = keyed(input);
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        if (h.size() == crypto_generichash_BYTES)
            for (int b = 0; b < 8; ++b) v = (v << 8) | static_cast<unsigned char>(h[static_cast<size_t>(i * 8 + b)]);
        lanes[i] = v;
    }
}

std::vector<size_t> path(const std::string& from, const std::string& to,
                         const std::vector<std::pair<std::string, std::string>>& chain, bool* found) {
    // The longest run of steps, in journal order, from where the anchor has
    // the key to where it is now. Few steps per key between checkpoints: a
    // search through all of them is cheap.
    std::vector<size_t> best, cur;
    bool any = false;
    std::function<void(const std::string&, size_t)> walk = [&](const std::string& at, size_t next) {
        if (at == to && (!any || cur.size() > best.size())) {
            best = cur;
            any = true;
        }
        for (size_t i = next; i < chain.size(); ++i) {
            if (chain[i].first != at) continue;
            cur.push_back(i);
            walk(chain[i].second, i + 1);
            cur.pop_back();
        }
    };
    if (chain.size() <= 24) walk(from, 0);
    else {
        // A very busy key: straight through, step after step.
        std::string at = from;
        for (size_t i = 0; i < chain.size(); ++i)
            if (chain[i].first == at) { cur.push_back(i); at = chain[i].second; if (at == to) { best = cur; any = true; } }
        if (from == to && !any) any = true, best.clear();
    }
    *found = any;
    return best;
}

} // namespace detail


// ----------------------------------------------------------------------
// Running
// ----------------------------------------------------------------------

bool open(QString* why) {
    State& s = state();
    Journal& j = journalState();

    std::string data;
    bool found = false;
    if (!readFile(besideKey(anchorFileName()), &data, &found)) {
        *why = QStringLiteral("the anchor file %1 could not be read").arg(q(besideKey(anchorFileName())));
        return false;
    }
    if (found) {
        Snapshot a;
        if (decodeAnchor(data, &a)) {
            std::lock_guard<std::mutex> lock(s.mutex);
            s.sums = std::move(a.sums);
            s.settledThrough = a.settledThrough;
            s.carried = std::move(a.carried);
            s.repin = std::move(a.repin);
            s.keyLogSize = a.keyLogSize;
            s.keyLogRoot = a.keyLogRoot;
            if (a.keyLogSize > 0) s.keyLogAtOpen = std::make_pair(a.keyLogSize, a.keyLogRoot);
            s.made = true;
        } else {
            // Said at start(), once the databases had their say: data under another key is
            // what the operator should hear about first.
            s.foreign = true;
        }
    }

    // What the last run journaled waits to be settled at start(); this run writes after it.
    j.path = besideKey(journalFileName());
    uint64_t maxSeq = s.settledThrough;
    std::vector<Record> leftover = readRecords(j.path + ".settling");
    for (Record& r : readRecords(j.path)) leftover.push_back(std::move(r));
    for (const Record& r : leftover) maxSeq = std::max(maxSeq, r.seq);
    for (const Record& r : s.carried) maxSeq = std::max(maxSeq, r.seq);
    j.nextSeq = maxSeq + 1;
    if (!leftover.empty() || found) {
        if (!writeWhole(j.path + ".settling", encodeAll(leftover))) {
            *why = QStringLiteral("the journal %1 could not be set aside").arg(q(j.path));
            return false;
        }
    }
    ::unlink(j.path.c_str());
    if (!openJournalFile(j)) {
        *why = QStringLiteral("the journal %1 could not be opened").arg(q(j.path));
        return false;
    }
    return true;
}

void registerStore(Store store, StoreAccess access) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.settleMutex);
    s.stores[store] = std::move(access);
}

bool start(QString* why) {
    State& s = state();
    if (s.foreign) {
        *why = QStringLiteral("the anchor file %1 is not one this server wrote. If it was replaced on purpose, remove it: "
                              "the next start pins the databases as they stand.").arg(q(besideKey(anchorFileName())));
        return false;
    }
    const std::string settling = journalState().path + ".settling";
    {
        // What a crash left: settled now, against the databases, with nothing in flight.
        std::lock_guard<std::mutex> lock(s.settleMutex);
        if (s.made) {
            const std::vector<Record> records = toSettle(settling);
            Settled settled;
            try {
                if (!settle(records, {}, false, &settled)) {
                    *why = QStringLiteral("a database could not be read to settle the last run's journal");
                    return false;
                }
            } catch (const std::exception& e) {
                *why = QStringLiteral("a database could not be read to settle the last run's journal: %1").arg(QString::fromUtf8(e.what()));
                return false;
            }
            if (!adopt(settled)) {
                *why = QStringLiteral("the anchor file could not be written");
                return false;
            }
            std::lock_guard<std::mutex> l(s.mutex);
            s.ready = true;
        }
        ::unlink(settling.c_str());
        syncDir(settling);
    }

    const bool first = !s.made;
    s.checkpointer = std::thread([] {
        State& st = state();
        std::unique_lock<std::mutex> lock(st.threadMutex);
        while (!st.stopping.load()) {
            st.wake.wait_for(lock, kCheckpointEvery, [&] { return st.stopping.load(); });
            if (st.stopping.load()) break;
            lock.unlock();
            try {
                if (!checkpoint()) say("[WARN] [INTEGRITY] A checkpoint of the anchor failed; it is tried again in a minute");
            } catch (const std::exception& e) {
                say(std::string("[WARN] [INTEGRITY] A checkpoint of the anchor failed: ") + e.what());
            }
            lock.lock();
        }
    });
    s.scrubber = std::thread([first] {
        lowerPriority();
        State& st = state();
        bool pinFirst = first;
        bool firstRound = true;
        std::unique_lock<std::mutex> lock(st.threadMutex);
        while (!st.stopping.load()) {
            // A pin that did not finish is tried again in a minute, not in six hours.
            const auto wait = pinFirst && !firstRound ? std::chrono::duration_cast<std::chrono::milliseconds>(kCheckpointEvery)
                                                      : std::chrono::duration_cast<std::chrono::milliseconds>(kScrubEvery);
            if (!firstRound) st.wake.wait_for(lock, wait, [&] { return st.stopping.load() || st.scrubAsked; });
            if (st.stopping.load()) break;
            st.scrubAsked = false;
            lock.unlock();
            bool ok = false;
            try {
                // No anchor yet: what is there now is pinned, as the seals were at their first start.
                const auto differs = scrubAll(pinFirst, {}, &ok);
                if (pinFirst && ok) {
                    say("[INFO] Integrity anchor made from the databases as they stand");
                    pinFirst = false;
                } else if (!pinFirst && ok && differs.empty()) {
                    say("[INFO] Integrity scrub done: every part agrees with the anchor");
                }
            } catch (const std::exception& e) {
                say(std::string("[WARN] [INTEGRITY] The scrub failed: ") + e.what());
            }
            firstRound = false;
            lock.lock();
        }
    });
    return true;
}

void stop() {
    State& s = state();
    {
        std::lock_guard<std::mutex> lock(s.threadMutex);
        s.stopping.store(true);
    }
    s.wake.notify_all();
    if (s.checkpointer.joinable()) s.checkpointer.join();
    if (s.scrubber.joinable()) s.scrubber.join();
    bool ready = false;
    {
        std::lock_guard<std::mutex> lock(s.mutex);
        ready = s.ready;
    }
    if (ready && !key().wiped && !s.stores.empty()) {
        try {
            checkpoint();
        } catch (const std::exception&) {
            // The next start settles the journal instead.
        }
    }
}

bool journal(const std::vector<Change>& changes, std::vector<uint64_t>* seqs) {
    if (seqs) seqs->clear();
    if (changes.empty()) return true;
    {
        std::shared_lock<std::shared_mutex> lock(key().mutex);
        if (key().wiped) return false;
    }
    std::vector<Record> records;
    records.reserve(changes.size());
    for (const Change& c : changes) {
        if (c.oldSeal == c.newSeal && c.oldBucket == c.newBucket) continue;
        Record r;
        r.change = c;
        records.push_back(std::move(r));
    }
    if (records.empty()) return true;
    if (!appendRecords(records)) return false;
    if (seqs)
        for (const Record& r : records) seqs->push_back(r.seq);
    return true;
}

void outcome(const std::vector<uint64_t>& seqs, bool written) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.outcomeMutex);
    for (uint64_t seq : seqs) s.outcomes[seq] = written;
}

WriteGuard::WriteGuard(const std::string& collection) : lock_(&gateOf(collection)) {
    static_cast<Gate*>(lock_)->lockShared();
}

WriteGuard::~WriteGuard() {
    static_cast<Gate*>(lock_)->unlockShared();
}

bool readOnly(const Part& part) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return s.readOnly.count(part) > 0 || (!part.bucket.empty() && s.readOnlyChannels.count(part.bucket) > 0);
}

bool mongoReadOnly(const std::string& collection, const std::string& bucket) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (s.readOnly.empty()) return false;
    if (!bucket.empty()) return s.readOnlyChannels.count(bucket) > 0;
    return s.readOnly.count(Part{ Store::Mongo, collection, std::string() }) > 0;
}

bool sqlReadOnly(const std::string& table) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return !s.readOnly.empty() && s.readOnly.count(Part{ Store::Sql, table, std::string() }) > 0;
}

std::vector<Part> readOnlyParts() {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return { s.readOnly.begin(), s.readOnly.end() };
}

void setConsole(std::function<void(const std::string& line)> line) {
    Say& s = sayer();
    std::vector<std::string> waiting;
    {
        std::lock_guard<std::mutex> lock(s.mutex);
        s.line = std::move(line);
        waiting.swap(s.waiting);
    }
    if (s.line)
        for (const std::string& l : waiting) s.line(l);
}

void onReadOnly(std::function<void(const std::vector<Part>& parts)> notify) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.notifyMutex);
    s.notify = std::move(notify);
}

void noteVersion(const std::string& collection, const std::string& id, int64_t version) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.versionMutex);
    if (s.versions.size() >= kVersionsKept) s.versions.clear();  // Cheap and rare: the scrub catches what this forgets.
    int64_t& kept = s.versions[collection + '\x1f' + id];
    kept = std::max(kept, version);
}

void forgetVersion(const std::string& collection, const std::string& id) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.versionMutex);
    s.versions.erase(collection + '\x1f' + id);
}

bool rolledBack(const std::string& collection, const std::string& bucket, const std::string& id, int64_t version) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.versionMutex);
    const auto it = s.versions.find(collection + '\x1f' + id);
    if (it == s.versions.end() || it->second <= version) return false;
    // A write may have landed between this read and now: the checkpoint reads it again before anything is said.
    if (s.suspects.size() < 10000) s.suspects.push_back({ collection, bucket, id, it->second });
    return false;
}

std::vector<Part> scrubNow() {
    bool ok = false;
    return scrubAll(false, {}, &ok);
}

bool accept(const std::vector<Part>& parts, QString* why) {
    std::map<std::pair<Store, std::string>, Pin> pins;
    for (const Part& p : parts) {
        Pin& pin = pins[{ p.store, p.collection }];
        if (p.bucket.empty() && p.store == Store::Sql) pin.all = true;
        else pin.buckets.insert(p.bucket);
    }
    {
        // What was noted of versions no longer holds for what is taken as it stands.
        State& s = state();
        std::lock_guard<std::mutex> lock(s.versionMutex);
        s.versions.clear();
        s.suspects.clear();
    }
    bool ok = false;
    scrubAll(parts.empty(), pins, &ok);
    if (!ok) {
        *why = QStringLiteral("a database could not be read; nothing is certain to be accepted");
        return false;
    }

    // The key log taken as it stands, all three tables of it: the head it lost is no longer the one to keep.
    const bool keyLogTaken = parts.empty() || std::any_of(parts.begin(), parts.end(), [](const Part& p) {
        return p.store == Store::Sql && p.collection.rfind("keylog_", 0) == 0;
    });
    if (keyLogTaken) {
        State& s = state();
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            const bool stillReadOnly = std::any_of(s.readOnly.begin(), s.readOnly.end(), [](const Part& p) {
                return p.store == Store::Sql && p.collection.rfind("keylog_", 0) == 0;
            });
            if (stillReadOnly) return true;
            if (s.keyLogHeld) {
                s.keyLogHeld = false;
                s.keyLogSize = 0;
                s.keyLogRoot.clear();
                s.keyLogMoved = true;
            }
        }

        // The log pins its latest head again now, rather than at its next append.
        std::function<void()> accepted;
        {
            std::lock_guard<std::mutex> lock(s.notifyMutex);
            accepted = s.keyLogAccepted;
        }
        if (accepted) accepted();
    }
    return true;
}

void pinKeyLogHead(uint64_t size, const std::string& root, bool replace) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (s.keyLogHeld) return;
    if (!replace && size <= s.keyLogSize) return;
    s.keyLogSize = size;
    s.keyLogRoot = root;
    s.keyLogMoved = true;
}

bool writeKeyLogHead(uint64_t size, const std::string& root, bool replace) {
    State& s = state();
    {
        std::lock_guard<std::mutex> lock(s.mutex);
        if (s.keyLogHeld) return false;
        if (replace || size > s.keyLogSize) {
            s.keyLogSize = size;
            s.keyLogRoot = root;
            s.keyLogMoved = true;
        }

        // No anchor yet: its first write takes the head along.
        if (!s.ready) return true;
    }

    // Written now unless the file holds it, or a larger one, already.
    return saveKeyLogHead();
}

bool keyLogHeld() {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return s.keyLogHeld;
}

void onKeyLogAccepted(std::function<void()> accepted) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.notifyMutex);
    s.keyLogAccepted = std::move(accepted);
}

std::optional<std::pair<uint64_t, std::string>> pinnedKeyLogHead() {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return s.keyLogAtOpen;
}

void holdKeyLog(const std::vector<Part>& parts, const std::string& why) {
    State& s = state();
    std::vector<Part> fresh;
    {
        std::lock_guard<std::mutex> lock(s.mutex);
        s.keyLogHeld = true;
        for (const Part& part : parts)
            if (markReadOnlyLocked(s, part)) fresh.push_back(part);
        rebuildChannelsLocked(s);
    }

    say("[WARN] [INTEGRITY] " + why + " The key log is read-only until the operator accepts it (/integrity shows it): "
        "until then new DM setups (first keys, Start over) and device-list changes are refused.");
    notifyReadOnly(fresh);
}

void repin(Store store, const std::string& collection) {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    s.repin.insert({ store, collection });
}

QStringList report() {
    State& s = state();
    QStringList out;
    std::lock_guard<std::mutex> lock(s.mutex);
    out << QStringLiteral("Last scrub: %1").arg(s.lastScrub.isEmpty() ? QStringLiteral("not yet") : s.lastScrub);
    if (s.readOnly.empty()) out << QStringLiteral("Nothing is read-only.");
    for (const Part& p : s.readOnly) {
        const auto d = s.differences.find(p);
        if (d == s.differences.end()) {
            out << QStringLiteral("Read-only: %1 (a document was put back to an older version)").arg(p.describe());
            continue;
        }
        const int64_t gone = d->second.anchored - d->second.found;
        out << QStringLiteral("Read-only: %1 (%2 row(s) or document(s) expected, %3 there%4)")
                   .arg(p.describe()).arg(d->second.anchored).arg(d->second.found)
                   .arg(gone > 0 ? QStringLiteral(": some deleted") : gone < 0 ? QStringLiteral(": some added")
                                                                              : QStringLiteral(": some changed or put back"));
    }
    return out;
}

} // namespace synapsys::services::anchor
