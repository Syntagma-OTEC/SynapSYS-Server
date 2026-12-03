/** @file KeyRegistry.h @brief Every key the server holds in memory, wiped together by Second Apoptosis in a fixed order. */
#pragma once

namespace synapsys::security {

    /** @brief Who holds keys, in the order Second Apoptosis wipes them. */
    enum class KeyHolder { Content, Fields, Credentials, Rows, Documents, Anchor, Reflexes };

    /** @brief The wipes of every key holder; a holder added after the fire is wiped at once. */
    class KeyRegistry {
    public:
        using Wipe = void (*)(void* context);

        /** @brief Adds a holder's wipe. @return An id for remove(). */
        static int add(KeyHolder holder, Wipe wipe, void* context = nullptr);

        /** @brief Drops the wipe of a holder that is going away. */
        static void remove(int id);

        /** @brief Second Apoptosis: every wipe, by KeyHolder order, then in the order they were added. */
        static void wipeAll();

        static bool fired();
    };

}
