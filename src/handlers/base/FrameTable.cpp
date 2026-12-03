#include "src/handlers/base/FrameTable.h"

#include <algorithm>
#include <cassert>

namespace synapsys::controller {

namespace {
    bool before(const FrameTable::Route& route, quint32 magic) { return route.spec->magic < magic; }
}

void FrameTable::add(const FrameSpec* rows, std::size_t count, void* owner) {
    for (std::size_t i = 0; i < count; ++i) {
        const auto at = std::lower_bound(rows_.begin(), rows_.end(), rows[i].magic, before);
        // One row a frame: a second would leave which one admits and runs it to the order of the handlers.
        assert(at == rows_.end() || at->spec->magic != rows[i].magic);
        if (at == rows_.end() || at->spec->magic != rows[i].magic) rows_.insert(at, Route{ &rows[i], owner });
    }
}

const FrameTable::Route* FrameTable::find(quint32 magic) const {
    const auto at = std::lower_bound(rows_.begin(), rows_.end(), magic, before);
    return at != rows_.end() && at->spec->magic == magic ? &*at : nullptr;
}

}
