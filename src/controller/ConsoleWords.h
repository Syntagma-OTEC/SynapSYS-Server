/**
 * @file ConsoleWords.h
 * @brief The words of a console command with "quoted names" kept whole (17h-fix): /plexus hub accept "Workbench Hub".
 * @author SashexSRB
 *
 * The console splits a line at its spaces. A name with spaces in it, such as a
 * hub's, is typed in double quotes and comes back here as one word, without
 * the quotes. A quote left open takes the rest of the line.
 */

#pragma once

#include <QString>
#include <QStringList>

#include <functional>
#include <optional>

namespace synapsys::controller::console {

    /** @return @p args (the line split at its spaces) with each "quoted name" joined back into one word. */
    inline QStringList quotedWords(const QStringList& args) {
        QStringList out;
        QString open;
        bool quoting = false;

        for (const QString& arg : args) {
            if (!quoting) {
                // A word that starts a quote: whole when it also ends it ("Name"), else the start of a name.
                if (arg.startsWith(QLatin1Char('"'))) {
                    if (arg.size() >= 2 && arg.endsWith(QLatin1Char('"'))) {
                        out << arg.mid(1, arg.size() - 2);
                        continue;
                    }
                    open = arg.mid(1);
                    quoting = true;
                    continue;
                }
                out << arg;
                continue;
            }

            // Inside a quote: up to the word that ends it.
            if (arg.endsWith(QLatin1Char('"'))) {
                open += QLatin1Char(' ') + arg.left(arg.size() - 1);
                out << open;
                open.clear();
                quoting = false;
                continue;
            }
            open += QLatin1Char(' ') + arg;
        }

        if (quoting) out << open;
        return out;
    }

    /**
     * @brief The longest leading run of @p words that names something, leaving at least @p after words behind it.
     *
     * For a name typed without quotes before other words: "/plexus hub invite Workbench Hub basalt".
     *
     * @param names Whether a text names exactly one thing.
     * @return How many words name it; empty when none do.
     */
    inline std::optional<int> leadingName(const QStringList& words, int after, const std::function<bool(const QString&)>& names) {
        for (int n = int(words.size()) - after; n >= 1; --n)
            if (names(words.mid(0, n).join(QLatin1Char(' ')))) return n;
        return std::nullopt;
    }

}
