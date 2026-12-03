/** @file PrivateFile.h @brief Small files only the server's user may read: written all or nothing, read bounded, never through a link. */
#pragma once

#include <cstddef>
#include <string>

namespace synapsys::security::privatefile {

    enum class Status { Ok, Missing, Exists, Damaged, Unreadable, Failed };

    /** @brief How write() opens its temp file and puts it in place; every file is mode 600. */
    enum class Mode {
        Truncate, ///< Opens the temp file whether or not one is left over, then renames it over the file.
        Replace,  ///< A temp file of its own (O_EXCL), renamed over the file.
        Create    ///< A temp file of its own, linked in; Exists when the name is taken.
    };

    std::string directoryOf(const std::string& file);

    /** @brief Syncs the directory @p file is in, so a rename into it survives a crash. */
    void syncDirectoryOf(const std::string& file);

    /** @brief Writes all of @p data, through EINTR and short writes. */
    bool writeAll(int fd, const void* data, std::size_t length);

    /** @brief Puts @p data at @p file all or nothing, synced with its directory. @return Ok, Exists (Create) or Failed. */
    Status write(const std::string& file, const void* data, std::size_t length, Mode mode);

    /** @brief Reads a regular file of at most @p capacity bytes. @return Ok, Missing, Unreadable, or Damaged when larger or not a file. */
    Status read(const std::string& file, void* out, std::size_t capacity, std::size_t* length);

    /** @brief read() of exactly @p length bytes; Damaged for any other size. */
    Status readExactly(const std::string& file, void* out, std::size_t length);

    /** @brief read() into @p out, sized to the file. */
    Status read(const std::string& file, std::string* out, std::size_t capacity);

    /** @brief Whether @p file is missing or this user's own, mode 600 and no link; else a FATAL line naming what it @p holds. */
    bool isPrivate(const std::string& file, const char* holds);

}
