#include "src/security/integrity/SealFlagFile.h"
#include "src/security/PrivateFile.h"
#include "src/security/ServerKey.h"

#include <sodium.h>

namespace synapsys::security {

namespace {
    constexpr std::size_t kInstanceHex = 32;
}

std::string SealFlagFile::path() const { return services::serverkey::besideKey(name_); }

bool SealFlagFile::read(std::string* instance, std::vector<std::string>* lines, bool* found) const {
    std::string text;
    const privatefile::Status status = privatefile::read(path(), &text, 1 << 20);
    *found = status != privatefile::Status::Missing;
    if (!*found) return true;
    if (status != privatefile::Status::Ok) return false;

    std::vector<std::string> all;
    for (std::size_t start = 0; start < text.size();) {
        const std::size_t nl = text.find('\n', start);
        all.push_back(text.substr(start, nl == std::string::npos ? std::string::npos : nl - start));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    if (all.size() < 2 || all[0] != header_ || all[1].rfind("instance ", 0) != 0 || all[1].size() != 9 + kInstanceHex) return false;

    *instance = all[1].substr(9);
    for (std::size_t i = 2; i < all.size(); ++i)
        if (!all[i].empty()) lines->push_back(std::move(all[i]));
    return true;
}

bool SealFlagFile::write(const std::string& instance, const std::vector<std::string>& lines) const {
    std::string text = std::string(header_) + "\ninstance " + instance + "\n";
    for (const std::string& line : lines) text += line + "\n";
    return privatefile::write(path(), text.data(), text.size(), privatefile::Mode::Truncate) == privatefile::Status::Ok;
}

std::string SealFlagFile::newInstance() {
    unsigned char id[kInstanceHex / 2];
    randombytes_buf(id, sizeof(id));
    char hex[kInstanceHex + 1];
    sodium_bin2hex(hex, sizeof(hex), id, sizeof(id));
    return hex;
}

}
