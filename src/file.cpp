#include "file.h"

#include <chrono>
#include <thread>

#include "format.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace astra {

void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

File::~File() {
    try {
        close();
    } catch (...) {
    }
}

#ifdef _WIN32

namespace {
std::wstring widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) fail(Error::ARG, "path is not valid UTF-8");
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

// windows locks are mandatory, so lock a byte we never read
constexpr DWORD LOCK_HI = 0x7fffffff;
}

void File::open(const std::string& path, bool create, bool& created) {
    if (h_) fail(Error::STATE, "file already open");
    created = false;
    std::wstring w = widen(path);
    HANDLE h = CreateFileW(w.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE && create && GetLastError() == ERROR_FILE_NOT_FOUND) {
        h = CreateFileW(w.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            created = true;
        } else if (GetLastError() == ERROR_FILE_EXISTS) {
            h = CreateFileW(w.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
    }
    if (h == INVALID_HANDLE_VALUE) fail(Error::IO, "cannot open database file");
    h_ = h;
    path_ = path;
}

void File::close() {
    if (!h_) return;
    if (held_ != NONE) unlock();
    CloseHandle(static_cast<HANDLE>(h_));
    h_ = nullptr;
}

void File::read_at(uint64_t off, void* buf, size_t n) const {
    auto* p = static_cast<uint8_t*>(buf);
    while (n) {
        OVERLAPPED ov = {};
        ov.Offset = static_cast<DWORD>(off);
        ov.OffsetHigh = static_cast<DWORD>(off >> 32);
        DWORD want = n > 0x40000000 ? 0x40000000 : static_cast<DWORD>(n);
        DWORD got = 0;
        if (!ReadFile(static_cast<HANDLE>(h_), p, want, &got, &ov)) {
            if (GetLastError() == ERROR_HANDLE_EOF) fail(Error::CORRUPT, "database is damaged: file is too short");
            fail(Error::IO, "read failed");
        }
        if (got == 0) fail(Error::CORRUPT, "database is damaged: file is too short");
        p += got;
        off += got;
        n -= got;
    }
}

void File::write_at(uint64_t off, const void* buf, size_t n) {
    auto* p = static_cast<const uint8_t*>(buf);
    while (n) {
        OVERLAPPED ov = {};
        ov.Offset = static_cast<DWORD>(off);
        ov.OffsetHigh = static_cast<DWORD>(off >> 32);
        DWORD want = n > 0x40000000 ? 0x40000000 : static_cast<DWORD>(n);
        DWORD put = 0;
        if (!WriteFile(static_cast<HANDLE>(h_), p, want, &put, &ov) || put == 0) fail(Error::IO, "write failed");
        p += put;
        off += put;
        n -= put;
    }
}

void File::sync() {
    if (!FlushFileBuffers(static_cast<HANDLE>(h_))) fail(Error::IO, "flush to disk failed");
}

uint64_t File::size() const {
    LARGE_INTEGER s;
    if (!GetFileSizeEx(static_cast<HANDLE>(h_), &s)) fail(Error::IO, "cannot read file size");
    return static_cast<uint64_t>(s.QuadPart);
}

void File::lock(Lock kind, int timeout_ms) {
    if (kind == NONE) return unlock();
    if (held_ != NONE) fail(Error::STATE, "lock already held");
    auto start = std::chrono::steady_clock::now();
    DWORD flags = LOCKFILE_FAIL_IMMEDIATELY | (kind == EXCLUSIVE ? LOCKFILE_EXCLUSIVE_LOCK : 0);
    for (int spin = 0;; spin++) {
        OVERLAPPED ov = {};
        ov.Offset = 0;
        ov.OffsetHigh = LOCK_HI;
        if (LockFileEx(static_cast<HANDLE>(h_), flags, 0, 1, 0, &ov)) {
            held_ = kind;
            return;
        }
        if (GetLastError() != ERROR_LOCK_VIOLATION) fail(Error::IO, "lock failed");
        auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        if (waited >= timeout_ms) fail(Error::BUSY, "database is busy, try again");
        sleep_ms(spin < 20 ? 1 : 5);
    }
}

void File::unlock() {
    if (held_ == NONE) return;
    OVERLAPPED ov = {};
    ov.Offset = 0;
    ov.OffsetHigh = LOCK_HI;
    UnlockFileEx(static_cast<HANDLE>(h_), 0, 1, 0, &ov);
    held_ = NONE;
}

#else

namespace {
int open_existing(const char* p) { return ::open(p, O_RDWR | O_CLOEXEC | O_NOFOLLOW); }

void sync_parent_dir(const std::string& path) {
    std::string dir = ".";
    auto slash = path.find_last_of('/');
    if (slash == 0) dir = "/";
    else if (slash != std::string::npos) dir = path.substr(0, slash);
    int d = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (d >= 0) {
        ::fsync(d);
        ::close(d);
    }
}
}

void File::open(const std::string& path, bool create, bool& created) {
    if (fd_ >= 0) fail(Error::STATE, "file already open");
    if (path.empty() || path.find('\0') != std::string::npos) fail(Error::ARG, "invalid path");
    created = false;
    int fd = open_existing(path.c_str());
    if (fd < 0 && errno == ENOENT && create) {
        fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            created = true;
            sync_parent_dir(path);
        } else if (errno == EEXIST) {
            fd = open_existing(path.c_str());
        }
    }
    if (fd < 0) {
        if (errno == ELOOP) fail(Error::ARG, "database path is a symlink");
        fail(Error::IO, std::string("cannot open database file: ") + std::strerror(errno));
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        fail(Error::ARG, "database path is not a regular file");
    }
    fd_ = fd;
    path_ = path;
}

void File::close() {
    if (fd_ < 0) return;
    if (held_ != NONE) unlock();
    ::close(fd_);
    fd_ = -1;
}

void File::read_at(uint64_t off, void* buf, size_t n) const {
    auto* p = static_cast<uint8_t*>(buf);
    while (n) {
        ssize_t r = ::pread(fd_, p, n, static_cast<off_t>(off));
        if (r < 0) {
            if (errno == EINTR) continue;
            fail(Error::IO, std::string("read failed: ") + std::strerror(errno));
        }
        if (r == 0) fail(Error::CORRUPT, "database is damaged: file is too short");
        p += r;
        off += static_cast<uint64_t>(r);
        n -= static_cast<size_t>(r);
    }
}

void File::write_at(uint64_t off, const void* buf, size_t n) {
    auto* p = static_cast<const uint8_t*>(buf);
    while (n) {
        ssize_t r = ::pwrite(fd_, p, n, static_cast<off_t>(off));
        if (r < 0) {
            if (errno == EINTR) continue;
            fail(Error::IO, std::string("write failed: ") + std::strerror(errno));
        }
        if (r == 0) fail(Error::IO, "write failed: disk full?");
        p += r;
        off += static_cast<uint64_t>(r);
        n -= static_cast<size_t>(r);
    }
}

void File::sync() {
#if defined(__APPLE__)
    if (fcntl(fd_, F_FULLFSYNC) == 0) return;
    if (::fsync(fd_) != 0) fail(Error::IO, "flush to disk failed");
#elif defined(__linux__)
    if (::fdatasync(fd_) != 0) fail(Error::IO, "flush to disk failed");
#else
    if (::fsync(fd_) != 0) fail(Error::IO, "flush to disk failed");
#endif
}

uint64_t File::size() const {
    struct stat st;
    if (fstat(fd_, &st) != 0) fail(Error::IO, "cannot read file size");
    return static_cast<uint64_t>(st.st_size);
}

void File::lock(Lock kind, int timeout_ms) {
    if (kind == NONE) return unlock();
    if (held_ != NONE) fail(Error::STATE, "lock already held");
    auto start = std::chrono::steady_clock::now();
    int op = (kind == EXCLUSIVE ? LOCK_EX : LOCK_SH) | LOCK_NB;
    for (int spin = 0;; spin++) {
        if (::flock(fd_, op) == 0) {
            held_ = kind;
            return;
        }
        if (errno == EINTR) continue;
        if (errno != EWOULDBLOCK) fail(Error::IO, std::string("lock failed: ") + std::strerror(errno));
        auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        if (waited >= timeout_ms) fail(Error::BUSY, "database is busy, try again");
        sleep_ms(spin < 20 ? 1 : 5);
    }
}

void File::unlock() {
    if (held_ == NONE) return;
    ::flock(fd_, LOCK_UN);
    held_ = NONE;
}

#endif

}