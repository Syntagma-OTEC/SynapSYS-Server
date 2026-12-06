/**
 * @file dotenv.h
 * @author SashexSRB
 */

#pragma once

#include <fstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <sstream>
#include <cstdlib>
#include <algorithm>
#include <cctype>

namespace dotenv {
    /** @brief Loads and manages the settings in an .env file. */
    class Config {
        /** @brief The loaded values. */
        std::unordered_map<std::string, std::string> vars;

        /** @brief Keys given to forget(), which a later load() leaves out. */
        std::unordered_set<std::string> forgotten;

        /** @brief Overwrites a string's characters before it is let go, through a volatile pointer so the compiler cannot skip the writes. */
        static void wipe(std::string& s) {
            volatile char* p = s.data();
            for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
        }

        /** @brief Narrows [@p b, @p e) of @p s past whitespace at both ends, without a copy. */
        static void trim(const std::string& s, std::size_t& b, std::size_t& e) {
            while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
            while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
        }

    public:
        /** @brief Loads a .env file; '#' lines and lines without '=' are skipped, surrounding double quotes removed. @return false if it cannot be opened. */
        bool load(const std::string& path = ".env") {
            // Unbuffered, read whole into one string and wiped after: no copy of a secret outlives the call.
            std::ifstream file;
            file.rdbuf()->pubsetbuf(nullptr, 0);
            file.open(path, std::ios::binary | std::ios::ate);
            if (!file.is_open() || file.tellg() < 0) return false;
            std::string text(static_cast<std::size_t>(file.tellg()), '\0');
            file.seekg(0).read(text.data(), static_cast<std::streamsize>(text.size()));
            text.resize(static_cast<std::size_t>(file.gcount()));

            for (std::size_t at = 0; at < text.size();) {
                std::size_t b = at, e = std::min(text.find('\n', at), text.size());
                at = e + 1;
                trim(text, b, e);
                const std::size_t eq = text.find('=', b);
                if (b == e || text[b] == '#' || eq >= e) continue;

                std::size_t ke = eq, vb = eq + 1;
                trim(text, b, ke);
                trim(text, vb, e);
                if (e - vb >= 2 && text[vb] == '"' && text[e - 1] == '"') { ++vb; --e; }

                // Never into the environment: the user's other processes and every child could read the seed and data key.
                const std::string key = text.substr(b, ke - b);
                if (forgotten.count(key) != 0) continue;
                wipe(vars[key]);
                vars[key].assign(text, vb, e - vb);
            }
            wipe(text);
            return true;
        }

        /**
         * @brief Blanks and drops a value, and keeps a later load() from reading it again.
         * For secrets once their keys are derived; several services reload the file as they start.
         */
        void forget(const std::string& key) {
            auto it = vars.find(key);
            if (it != vars.end()) {
                wipe(it->second);
                vars.erase(it);
            }
            forgotten.insert(key);
        }

        /** @brief Returns the value of a setting as a string, or nullopt when it is missing. */
        std::optional<std::string> get(const std::string& key) const {
            auto it = vars.find(key);
            if (it != vars.end()) return it->second;
            return std::nullopt;
        }

        /** @brief Returns a setting converted to T, or @p defaultValue when missing or unparsable; a bool takes true, false, 1 or 0 in any case. */
        template<typename T>
        T get(const std::string& key, T defaultValue) const {
            auto opt = get(key);
            if (!opt)
                return defaultValue;

            if constexpr (std::is_same_v<T, std::string>) {
                return *opt;
            }

            if constexpr (std::is_same_v<T, bool>) {
                std::string valLower = *opt;
                std::transform(valLower.begin(), valLower.end(), valLower.begin(), ::tolower);

                if (valLower == "true" || valLower == "1")
                    return true;
                if (valLower == "false" || valLower == "0")
                    return false;

                return defaultValue;
            }

            std::istringstream iss(*opt);
            T value;
            iss >> value;

            if (iss.fail())
                return defaultValue;

            return value;
        }
    };

    /** @brief The process-wide settings. */
    inline Config config;

} // namespace dotenv
