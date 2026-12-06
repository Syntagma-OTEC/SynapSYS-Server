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

        /** @brief Trims whitespace from both ends of a string. */
        static inline std::string trim(const std::string& s) {
            size_t start = s.find_first_not_of(" \t\r\n");
            size_t end = s.find_last_not_of(" \t\r\n");
            if (start == std::string::npos) return "";
            return s.substr(start, end - start + 1);
        }

    public:
        /** @brief Loads a .env file; '#' lines and lines without '=' are skipped, surrounding double quotes removed. @return false if it cannot be opened. */
        bool load(const std::string& path = ".env") {
            std::ifstream file(path);
            if (!file.is_open()) return false;

            std::string line;
            while (std::getline(file, line)) {
                line = trim(line);
                if (line.empty() || line[0] == '#') continue;

                auto pos = line.find('=');
                if (pos == std::string::npos) continue;

                std::string key = trim(line.substr(0, pos));
                std::string value = trim(line.substr(pos + 1));

                if (!value.empty() && value.front() == '"' && value.back() == '"')
                    value = value.substr(1, value.size() - 2);

                // Never put into the environment: other processes of the same user can read it, every child
                // inherits it, and this file holds the identity seed and the data key.
                if (forgotten.count(key) == 0) vars[key] = value;
                wipe(value);
                wipe(line);
            }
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
