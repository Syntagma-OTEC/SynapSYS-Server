/**
 * @file ReflexMatcher.h
 * @brief Finds which reflexes' words a message holds, all of them in one pass.
 * @author SashexSRB
 *
 * An Aho-Corasick automaton over every message reflex's words: one walk, linear in the message and the matches.
 * Words are plain text, never patterns, so no message can make matching slow. Comparison is folded.
 */
#pragma once

#include <QString>
#include <QVector>

#include <cstdint>
#include <unordered_map>
#include <vector>

namespace synapsys::controller::reflexes {

    /** @return Text as words are compared: case-folded, accents dropped, spaces collapsed. */
    QString foldForMatching(const QString& text);

    class Matcher {
    public:
        /** @brief Adds a word, folded here, for @p owner (the caller's reflex index); @p wholeWord: not inside another. build() makes it count. */
        void add(const QString& word, int owner, bool wholeWord);

        /** @brief Links the automaton; after adding, before matching. */
        void build();

        /** @return Every owner with a word in @p folded text (from foldForMatching()), each once. */
        QVector<int> match(const QString& folded) const;

        bool empty() const { return nodes_.size() <= 1; }

    private:
        struct Hit {
            int owner = 0;
            int length = 0;
            bool wholeWord = false;
        };

        struct Node {
            std::unordered_map<char16_t, int> next;
            int fail = 0;
            int outputLink = -1;     ///< The nearest node down the fail chain that ends a word; -1 for none.
            std::vector<Hit> hits;   ///< Words ending here.
        };

        std::vector<Node> nodes_{ Node{} };
    };
}
