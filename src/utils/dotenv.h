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
    /**
     * @class Config
     * @brief Loads and manages environment variables from an .env file.
     *
     * Supports string retrieval, type conversion, default fallbacks, and sets OS environment variables
     * for compatibility with standard getenv() calls.
     */
    class Config {
        /**
         * @brief Internal storage for key-value pairs.
         */
        std::unordered_map<std::string, std::string> vars;

        /**
         * @brief Keys given to forget(), which a later load() leaves out.
         */
        std::unordered_set<std::string> forgotten;

        /**
         * @brief Overwrites a string's characters before it is let go.
         *
         * Through a volatile pointer, so the compiler cannot decide that
         * writes to memory about to be freed are not worth doing.
         *
         * @param s The string to blank.
         */
        static void wipe(std::string& s) {
            volatile char* p = s.data();
            for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
        }

        /**
         * @brief Trims whitespace from both ends of a string.
         * @param s Input string.
         * @return Trimmed string.
         */
        static inline std::string trim(const std::string& s) {
            size_t start = s.find_first_not_of(" \t\r\n");
            size_t end = s.find_last_not_of(" \t\r\n");
            if (start == std::string::npos) return "";
            return s.substr(start, end - start + 1);
        }

    public:
        /**
         * @brief Loads a .env file and sets environment variables.
         * @param path Path to the .env file (default is ".env").
         * @retval true File successfully loaded.
         * @retval false File loading unsuccessful.
         *
         * @note Lines starting with '#' are ignored. Surrounding quotes on values are removed.
         * @note Each variable is also set as an OS environment variable for compatibility.
         */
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

                // Kept here and nowhere else. The environment is readable by
                // every process of the same user and inherited by any child,
                // and this file holds the identity seed and the data key.
                if (forgotten.count(key) == 0) vars[key] = value;
                wipe(value);
                wipe(line);
            }
            return true;
        }

        /**
         * @brief Blanks and drops a value, and keeps a later load() from reading it again.
         *
         * For secrets, once whatever needed them has derived its keys. Several
         * services reload the file as they start, so erasing alone would not
         * be enough.
         *
         * @param key Name of the variable.
         */
        void forget(const std::string& key) {
            auto it = vars.find(key);
            if (it != vars.end()) {
                wipe(it->second);
                vars.erase(it);
            }
            forgotten.insert(key);
        }

        /**
         * @brief Returns the value of an environment variable as a string.
         * @param key Name of the variable.
         * @retval std::optional<std::string> Value is present.
         * @retval std::nullopt No values present.
         */
        std::optional<std::string> get(const std::string& key) const {
            auto it = vars.find(key);
            if (it != vars.end()) return it->second;
            return std::nullopt;
        }

        /**
         * @brief Returns the value of an environment variable with type conversion and default fallback.
         * @tparam T Desired type (e.g., int, double, bool, std::string).
         * @param key Name of the variable.
         * @param defaultValue Value to return if the variable is missing or cannot be parsed.
         * @return Variable value converted to type T, or default value on failure.
         *
         * @note Supports bool parsing from "true"/"false"/"1"/"0".
         */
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

    /**
     * @brief Singleton instance of Config for global access.
     */
    inline Config config;

} // namespace dotenv
