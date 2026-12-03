#include "src/security/KeyRegistry.h"

#include <algorithm>
#include <atomic>
#include <mutex>
#include <vector>

namespace synapsys::security {

namespace {
    struct Entry {
        int id;
        KeyHolder holder;
        KeyRegistry::Wipe wipe;
        void* context;
    };

    struct State {
        std::mutex mutex;
        std::vector<Entry> entries;
        int next = 1;
        std::atomic<bool> fired{ false };
    };
    State& state() { static State s; return s; }
}

int KeyRegistry::add(KeyHolder holder, Wipe wipe, void* context) {
    std::lock_guard<std::mutex> lock(state().mutex);
    if (state().fired.load()) wipe(context);
    const int id = state().next++;
    auto& entries = state().entries;
    entries.insert(std::upper_bound(entries.begin(), entries.end(), holder, [](KeyHolder h, const Entry& e) { return h < e.holder; }),
                   { id, holder, wipe, context });
    return id;
}

void KeyRegistry::remove(int id) {
    std::lock_guard<std::mutex> lock(state().mutex);
    auto& entries = state().entries;
    entries.erase(std::remove_if(entries.begin(), entries.end(), [id](const Entry& e) { return e.id == id; }), entries.end());
}

void KeyRegistry::wipeAll() {
    std::lock_guard<std::mutex> lock(state().mutex);
    state().fired.store(true);
    for (const Entry& e : state().entries) e.wipe(e.context);
}

bool KeyRegistry::fired() { return state().fired.load(); }

}
