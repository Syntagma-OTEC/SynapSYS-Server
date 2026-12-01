#include "src/controller/reflexes/ReflexMatcher.h"

#include <QSet>

#include <deque>

namespace synapsys::controller::reflexes {

    QString foldForMatching(const QString& text) {
        // Accents apart from their letters, then dropped; case folded; every run of space one space.
        const QString decomposed = text.normalized(QString::NormalizationForm_KD);
        QString out;
        out.reserve(decomposed.size());
        bool space = false;
        for (const QChar c : decomposed) {
            if (c.category() == QChar::Mark_NonSpacing || c.category() == QChar::Mark_Enclosing) continue;
            if (c.isSpace()) {
                space = !out.isEmpty();
                continue;
            }
            if (space) out += QLatin1Char(' ');
            space = false;
            out += c;
        }
        return out.toCaseFolded();
    }

    void Matcher::add(const QString& word, int owner, bool wholeWord) {
        const QString folded = foldForMatching(word);
        if (folded.isEmpty()) return;

        int at = 0;
        for (const QChar c : folded) {
            const char16_t key = c.unicode();
            const auto it = nodes_[at].next.find(key);
            if (it != nodes_[at].next.end()) {
                at = it->second;
                continue;
            }
            nodes_.push_back(Node{});
            const int made = static_cast<int>(nodes_.size()) - 1;
            nodes_[at].next.emplace(key, made);
            at = made;
        }
        nodes_[at].hits.push_back(Hit{ owner, static_cast<int>(folded.size()), wholeWord });
    }

    void Matcher::build() {
        // Breadth first: a node's fail link is the longest proper suffix that is also a prefix.
        std::deque<int> queue;
        for (const auto& [key, child] : nodes_[0].next) {
            nodes_[child].fail = 0;
            queue.push_back(child);
        }

        while (!queue.empty()) {
            const int at = queue.front();
            queue.pop_front();
            for (const auto& [key, child] : nodes_[at].next) {
                int f = nodes_[at].fail;
                while (f != 0 && !nodes_[f].next.count(key)) f = nodes_[f].fail;
                const auto it = nodes_[f].next.find(key);
                nodes_[child].fail = it != nodes_[f].next.end() && it->second != child ? it->second : 0;
                const int fail = nodes_[child].fail;
                nodes_[child].outputLink = !nodes_[fail].hits.empty() ? fail : nodes_[fail].outputLink;
                queue.push_back(child);
            }
        }
    }

    QVector<int> Matcher::match(const QString& folded) const {
        QVector<int> found;
        QSet<int> seen;
        const auto isWordChar = [&](int i) {
            return i >= 0 && i < folded.size() && folded.at(i).isLetterOrNumber();
        };
        const auto report = [&](const Node& node, int end) {
            for (const Hit& h : node.hits) {
                if (seen.contains(h.owner)) continue;
                const int start = end - h.length + 1;
                if (h.wholeWord && (isWordChar(start - 1) || isWordChar(end + 1))) continue;
                seen.insert(h.owner);
                found.append(h.owner);
            }
        };

        int at = 0;
        for (int i = 0; i < folded.size(); ++i) {
            const char16_t key = folded.at(i).unicode();
            while (at != 0 && !nodes_[at].next.count(key)) at = nodes_[at].fail;
            const auto it = nodes_[at].next.find(key);
            at = it != nodes_[at].next.end() ? it->second : 0;

            // Every word ending here: this node's, and those down its output links.
            for (int n = at; n > 0; n = nodes_[n].outputLink)
                if (!nodes_[n].hits.empty()) report(nodes_[n], i);
        }
        return found;
    }
}
