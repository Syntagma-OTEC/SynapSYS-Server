/** @file SealFlagFile.h @brief A seal flag file beside the key file: a header, the sealed database's id, one line per table or collection. */
#pragma once

#include <string>
#include <vector>

namespace synapsys::security {

    class SealFlagFile {
    public:
        SealFlagFile(const char* name, const char* header) : name_(name), header_(header) {}

        std::string path() const;

        /** @return false if it is there but cannot be read or is not one this server wrote; @p found says whether it is there. */
        bool read(std::string* instance, std::vector<std::string>* lines, bool* found) const;

        /** @brief Writes the file whole beside the old one, then moves it in place, synced with its directory. */
        bool write(const std::string& instance, const std::vector<std::string>& lines) const;

        /** @brief A new database id: 32 random hex digits. */
        static std::string newInstance();

    private:
        const char* name_;
        const char* header_;
    };

}
