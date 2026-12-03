#include "src/handlers/base/FrameTable.h"

#include <algorithm>
#include <cassert>

namespace synapsys::controller {

void FrameTable::add(const FrameSpec* rows, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        const auto at = std::lower_bound(rows_.begin(), rows_.end(), rows[i].magic,
                                         [](const FrameSpec* r, quint32 magic) { return r->magic < magic; });
        // One row a frame: a second would leave which one admits it to the order of the handlers.
        assert(at == rows_.end() || (*at)->magic != rows[i].magic);
        if (at == rows_.end() || (*at)->magic != rows[i].magic) rows_.insert(at, &rows[i]);
    }
}

const FrameSpec* FrameTable::find(quint32 magic) const {
    const auto at = std::lower_bound(rows_.begin(), rows_.end(), magic, [](const FrameSpec* r, quint32 m) { return r->magic < m; });
    return at != rows_.end() && (*at)->magic == magic ? *at : nullptr;
}

}
