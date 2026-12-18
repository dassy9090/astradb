#include "readers.h"

#include <atomic>
#include <cstring>

#include "crypto.h"
#include "format.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace astra {

namespace {

constexpr uint64_t MAGIC = 0x5244525452534154ull;   // "TASTRDRR"
constexpr uint32_t SLOTS = 1024;
constexpr size_t SLOT_SIZE = 64;
constexpr size_t HDR = 64;
constexpr size_t SIZE = HDR + SLOTS * SLOT_SIZE;
constexpr uint64_t LOCK_BASE = 1ull << 30;   // lock bytes live past the end of the file

static_assert(sizeof(std::atomic<uint64_t>) == 8, "atomic size");
static_assert(std::atomic<uint64_t>::is_always_lock_free, "need lock free 64 bit atomics");

std::atomic<uint64_t>& word(uint8_t* base, size_t off) {
    return *reinterpret_cast<std::atomic<uint64_t>*>(base + off);
}
size_t owner_at(uint32_t s) { return HDR + s * SLOT_SIZE; }
size_t txn_at(uint32_t s) { return HDR + s * SLOT_SIZE + 8; }
size_t pid_at(uint32_t s) { return HDR + s * SLOT_SIZE + 16; }

uint64_t my_pid() {
#ifdef _WIN32
    return GetCurrentProcessId();
#else
    return static_cast<uint64_t>(getpid());
#endif
}

}  // namespace

ReaderTable::~ReaderTable() { close(); }

#ifdef _WIN32

void ReaderTable::open(const std::string& db_path) {
    std::string p = db_path + "-readers";
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p.data(), static_cast<int>(p.size()), nullptr, 0);
    if (n <= 0) fail(Error::ARG, "path is not valid UTF-8");
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p.data(), static_cast<int>(p.size()), &w[0], n);

    HANDLE h = CreateFileW(w.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) fail(Error::IO, "cannot open the readers file");
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        fail(Error::IO, "cannot read the readers file size");
    }
    HANDLE m = CreateFileMappingW(h, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(SIZE), nullptr);
    void* v = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, SIZE) : nullptr;
    if (!v) {
        if (m) CloseHandle(m);
        CloseHandle(h);
        fail(Error::IO, "cannot map the readers file");
    }
    h_ = h;
    map_ = m;
    base_ = static_cast<uint8_t*>(v);
    uint64_t zero = 0;
    word(base_, 0).compare_exchange_strong(zero, MAGIC);
    if (word(base_, 0).load() != MAGIC) {
        close();
        fail(Error::CORRUPT, "readers file is not ours");
    }
}

void ReaderTable::close() noexcept {
    if (!base_) return;
    if (slot_ >= 0) {
        word(base_, txn_at(slot_)).store(0);
        uint64_t t = token_;
        word(base_, owner_at(slot_)).compare_exchange_strong(t, 0);
        unlock(static_cast<uint32_t>(slot_));
        slot_ = -1;
    }
    UnmapViewOfFile(base_);
    CloseHandle(static_cast<HANDLE>(map_));
    CloseHandle(static_cast<HANDLE>(h_));
    base_ = nullptr;
    map_ = nullptr;
    h_ = nullptr;
}

bool ReaderTable::try_lock(uint32_t slot) {
    OVERLAPPED ov = {};
    uint64_t off = LOCK_BASE + slot;
    ov.Offset = static_cast<DWORD>(off);
    ov.OffsetHigh = static_cast<DWORD>(off >> 32);
    return LockFileEx(static_cast<HANDLE>(h_), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov) != 0;
}

void ReaderTable::unlock(uint32_t slot) noexcept {
    OVERLAPPED ov = {};
    uint64_t off = LOCK_BASE + slot;
    ov.Offset = static_cast<DWORD>(off);
    ov.OffsetHigh = static_cast<DWORD>(off >> 32);
    UnlockFileEx(static_cast<HANDLE>(h_), 0, 1, 0, &ov);
}

#else

void ReaderTable::open(const std::string& db_path) {
    std::string p = db_path + "-readers";
    int fd = ::open(p.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) fail(Error::IO, "cannot open the readers file");
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        fail(Error::ARG, "readers file is not a regular file");
    }
    if (static_cast<uint64_t>(st.st_size) < SIZE && ftruncate(fd, static_cast<off_t>(SIZE)) != 0) {
        ::close(fd);
        fail(Error::IO, "cannot size the readers file");
    }
    void* v = mmap(nullptr, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (v == MAP_FAILED) {
        ::close(fd);
        fail(Error::IO, "cannot map the readers file");
    }
    fd_ = fd;
    base_ = static_cast<uint8_t*>(v);
    uint64_t zero = 0;
    word(base_, 0).compare_exchange_strong(zero, MAGIC);
    if (word(base_, 0).load() != MAGIC) {
        close();
        fail(Error::CORRUPT, "readers file is not ours");
    }
}

void ReaderTable::close() noexcept {
    if (!base_) return;
    if (slot_ >= 0) {
        word(base_, txn_at(slot_)).store(0);
        uint64_t t = token_;
        word(base_, owner_at(slot_)).compare_exchange_strong(t, 0);
        unlock(static_cast<uint32_t>(slot_));
        slot_ = -1;
    }
    munmap(base_, SIZE);
    ::close(fd_);
    base_ = nullptr;
    fd_ = -1;
}

bool ReaderTable::try_lock(uint32_t slot) {
    struct flock fl;
    std::memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = static_cast<off_t>(LOCK_BASE + slot);
    fl.l_len = 1;
#ifdef F_OFD_SETLK
    return fcntl(fd_, F_OFD_SETLK, &fl) == 0;   // per handle, like flock
#else
    return fcntl(fd_, F_SETLK, &fl) == 0;
#endif
}

void ReaderTable::unlock(uint32_t slot) noexcept {
    struct flock fl;
    std::memset(&fl, 0, sizeof fl);
    fl.l_type = F_UNLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = static_cast<off_t>(LOCK_BASE + slot);
    fl.l_len = 1;
#ifdef F_OFD_SETLK
    fcntl(fd_, F_OFD_SETLK, &fl);
#else
    fcntl(fd_, F_SETLK, &fl);
#endif
}

#endif

// The owner holds a lock on its slot byte for as long as it lives.
// If we can take that lock, the owner is gone.
bool ReaderTable::alive(uint32_t slot) {
#if !defined(_WIN32) && !defined(F_OFD_SETLK)
    // plain fcntl locks never conflict inside one process
    if (word(base_, pid_at(slot)).load() == my_pid()) return true;
#endif
    if (!try_lock(slot)) return true;
    uint64_t owner = word(base_, owner_at(slot)).load();
    if (owner != 0) {
        word(base_, txn_at(slot)).store(0);
        word(base_, owner_at(slot)).compare_exchange_strong(owner, 0);
    }
    unlock(slot);
    return false;
}

bool ReaderTable::claim() {
    while (token_ == 0) random_bytes(reinterpret_cast<uint8_t*>(&token_), sizeof token_);
    for (uint32_t s = 0; s < SLOTS; s++) {
        if (word(base_, owner_at(s)).load() != 0) continue;
        if (!try_lock(s)) continue;
        uint64_t zero = 0;
        if (word(base_, owner_at(s)).compare_exchange_strong(zero, token_)) {
            word(base_, txn_at(s)).store(0);
            word(base_, pid_at(s)).store(my_pid());
            slot_ = static_cast<int32_t>(s);
            return true;
        }
        unlock(s);
    }
    return false;
}

void ReaderTable::publish(uint64_t txn) {
    if (!base_) fail(Error::STATE, "readers table is not open");
    if (slot_ < 0 && !claim()) {
        oldest(UINT64_MAX);   // sweeps dead slots
        if (!claim()) fail(Error::BUSY, "too many open readers");
    }
    word(base_, txn_at(static_cast<uint32_t>(slot_))).store(txn);
}

void ReaderTable::clear() noexcept {
    if (base_ && slot_ >= 0) word(base_, txn_at(static_cast<uint32_t>(slot_))).store(0);
}

uint64_t ReaderTable::oldest(uint64_t upper) {
    if (!base_) fail(Error::STATE, "readers table is not open");
    uint64_t m = upper;
    for (uint32_t s = 0; s < SLOTS; s++) {
        if (word(base_, owner_at(s)).load() == 0) continue;
        if (static_cast<int32_t>(s) != slot_ && !alive(s)) continue;
        uint64_t t = word(base_, txn_at(s)).load();
        if (t != 0 && t < m) m = t;
    }
    return m;
}

}
