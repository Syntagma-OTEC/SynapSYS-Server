#include "src/security/PrivateFile.h"

#include <cerrno>
#include <iostream>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::security::privatefile {

namespace {
    /** @brief Opens @p file to read, no link followed, a FIFO never waited on; @p size is its size when it is a regular file. */
    Status openRegular(const std::string& file, int* fd, std::size_t* size) {
        *fd = ::open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (*fd < 0) return errno == ENOENT ? Status::Missing : Status::Unreadable;

        struct stat st{};
        if (::fstat(*fd, &st) != 0) { ::close(*fd); return Status::Unreadable; }
        if (!S_ISREG(st.st_mode) || st.st_size < 0) { ::close(*fd); return Status::Damaged; }
        *size = static_cast<std::size_t>(st.st_size);
        return Status::Ok;
    }

    Status readAll(int fd, char* out, std::size_t length) {
        std::size_t got = 0;
        while (got < length) {
            const ssize_t n = ::read(fd, out + got, length - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += static_cast<std::size_t>(n);
        }
        ::close(fd);
        return got == length ? Status::Ok : Status::Unreadable;
    }
}

std::string directoryOf(const std::string& file) {
    const auto slash = file.find_last_of('/');
    return slash == std::string::npos ? "." : (slash == 0 ? "/" : file.substr(0, slash));
}

void syncDirectoryOf(const std::string& file) {
    const int fd = ::open(directoryOf(file).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    ::fsync(fd);
    ::close(fd);
}

bool writeAll(int fd, const void* data, std::size_t length) {
    const auto* p = static_cast<const char*>(data);
    while (length > 0) {
        const ssize_t n = ::write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        length -= static_cast<std::size_t>(n);
    }
    return true;
}

Status write(const std::string& file, const void* data, std::size_t length, Mode mode) {
    const std::string temp = file + ".new";
    int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC;
    if (mode == Mode::Truncate) {
        flags |= O_TRUNC;
    } else {
        ::unlink(temp.c_str());
        flags |= O_EXCL;
    }

    // The server's own alone from the first byte, whatever the umask.
    const int fd = ::open(temp.c_str(), flags, 0600);
    if (fd < 0) return Status::Failed;

    const bool written = writeAll(fd, data, length) && ::fsync(fd) == 0;
    ::close(fd);
    if (!written) { ::unlink(temp.c_str()); return Status::Failed; }

    if (mode != Mode::Create) {
        if (::rename(temp.c_str(), file.c_str()) != 0) { ::unlink(temp.c_str()); return Status::Failed; }
    } else {
        // link() fails when the name is taken, where rename() would replace it.
        const bool linked = ::link(temp.c_str(), file.c_str()) == 0;
        const bool taken = !linked && errno == EEXIST;
        ::unlink(temp.c_str());
        if (!linked) return taken ? Status::Exists : Status::Failed;
    }

    syncDirectoryOf(file);
    return Status::Ok;
}

Status read(const std::string& file, void* out, std::size_t capacity, std::size_t* length) {
    int fd = -1;
    *length = 0;
    if (const Status s = openRegular(file, &fd, length); s != Status::Ok) return s;
    if (*length > capacity) { ::close(fd); return Status::Damaged; }
    return readAll(fd, static_cast<char*>(out), *length);
}

Status readExactly(const std::string& file, void* out, std::size_t length) {
    std::size_t got = 0;
    const Status s = read(file, out, length, &got);
    return s == Status::Ok && got != length ? Status::Damaged : s;
}

Status read(const std::string& file, std::string* out, std::size_t capacity) {
    int fd = -1;
    std::size_t length = 0;
    if (const Status s = openRegular(file, &fd, &length); s != Status::Ok) return s;
    if (length > capacity) { ::close(fd); return Status::Damaged; }
    out->resize(length);
    return readAll(fd, out->data(), length);
}

bool isPrivate(const std::string& file, const char* holds) {
    struct stat st{};
    if (::lstat(file.c_str(), &st) != 0) return true;

    const char* why = S_ISLNK(st.st_mode)                  ? "is a symbolic link"
                    : st.st_uid != ::geteuid()             ? "belongs to another user"
                    : (st.st_mode & (S_IRWXG | S_IRWXO))   ? "is readable by other users"
                                                           : nullptr;
    if (!why) return true;

    std::cerr << "FATAL: " << file << " " << why << ". It holds " << holds << ".\n"
                 "       Keep it as this user's own, mode 600: chmod 600 " << file << "\n";
    return false;
}

}
