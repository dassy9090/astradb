#include "log.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "format.h"
#include "net.h"
#include "proto.h"

namespace astra {

namespace {

constexpr size_t HDR = 20;   // len, lsn, epoch
constexpr size_t MIN_REC = 16 + NONCE + TAG;

void pread_all(int fd, void* buf, size_t n, uint64_t off) {
    auto* p = static_cast<uint8_t*>(buf);
    while (n) {
        ssize_t r = ::pread(fd, p, n, static_cast<off_t>(off));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) fail(Error::CORRUPT, "log record is cut short");
        p += r;
        off += static_cast<uint64_t>(r);
        n -= static_cast<size_t>(r);
    }
}

void pwrite_all(int fd, const void* buf, size_t n, uint64_t off) {
    auto* p = static_cast<const uint8_t*>(buf);
    while (n) {
        ssize_t r = ::pwrite(fd, p, n, static_cast<off_t>(off));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) fail(Error::IO, std::string("log write failed: ") + std::strerror(errno));
        p += r;
        off += static_cast<uint64_t>(r);
        n -= static_cast<size_t>(r);
    }
}

void sync_dir(const std::string& dir) {
    int d = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (d >= 0) {
        ::fsync(d);
        ::close(d);
    }
}

std::string seg_name(uint64_t first) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%020llu.alog", static_cast<unsigned long long>(first));
    return buf;
}

}  // namespace

Log::Seg::~Seg() {
    if (fd >= 0) ::close(fd);
}

Log::Log(const std::string& dir, const uint8_t db_key[32], uint64_t segment_bytes)
    : dir_(dir), seg_bytes_(segment_bytes) {
    uint8_t k[32];
    net::hmac256(std::string(reinterpret_cast<const char*>(db_key), 32), "astradb log key v1", k);
    aead_.reset(new Aead(k));
    secure_zero(k, sizeof k);
}

Log::~Log() = default;

void Log::open() {
    std::lock_guard<std::mutex> l(m_);
    if (::mkdir(dir_.c_str(), 0700) != 0 && errno != EEXIST) fail(Error::IO, "cannot create log dir " + dir_);
    struct stat st;
    if (lstat(dir_.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) fail(Error::ARG, "log dir is not a directory: " + dir_);

    std::vector<uint64_t> firsts;
    DIR* d = opendir(dir_.c_str());
    if (!d) fail(Error::IO, "cannot read log dir " + dir_);
    while (dirent* e = readdir(d)) {
        std::string n = e->d_name;
        if (n.size() != 25 || n.compare(20, 5, ".alog") != 0) continue;
        if (n.find_first_not_of("0123456789") != 20) continue;
        firsts.push_back(std::stoull(n.substr(0, 20)));
    }
    closedir(d);
    std::sort(firsts.begin(), firsts.end());

    segs_.clear();
    for (size_t i = 0; i < firsts.size(); i++) {
        auto s = std::make_shared<Seg>();
        s->first = firsts[i];
        s->path = dir_ + "/" + seg_name(firsts[i]);
        s->fd = ::open(s->path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (s->fd < 0) fail(Error::IO, "cannot open " + s->path);
        load(s, i + 1 == firsts.size());
        if (!segs_.empty()) {
            const Seg& prev = *segs_.back();
            if (prev.first + prev.offs.size() != s->first) corrupt("log has a gap between segments");
        }
        segs_.push_back(s);
    }
    next_ = segs_.empty() ? 1 : segs_.back()->first + segs_.back()->offs.size();
}

void Log::load(const std::shared_ptr<Seg>& s, bool last) {
    struct stat st;
    if (fstat(s->fd, &st) != 0) fail(Error::IO, "cannot stat " + s->path);
    uint64_t end = static_cast<uint64_t>(st.st_size), off = 0;
    std::string rec;
    while (off < end) {
        bool good = false;
        uint64_t len = 0;
        if (end - off >= HDR) {
            uint8_t h[HDR];
            pread_all(s->fd, h, HDR, off);
            len = get32(h);
            uint64_t lsn = get64(h + 4), epoch = get64(h + 12);
            if (len >= MIN_REC && len <= proto::MAX_FRAME + MIN_REC && end - off >= 4 + len &&
                lsn == s->first + s->offs.size()) {
                rec.resize(4 + len);
                pread_all(s->fd, &rec[0], rec.size(), off);
                auto* p = reinterpret_cast<const uint8_t*>(rec.data());
                size_t clen = len - 16 - NONCE - TAG;
                std::string plain(clen, '\0');
                good = aead_->open(p + HDR, p, HDR, p + HDR + NONCE, clen, p + HDR + NONCE + clen,
                                   reinterpret_cast<uint8_t*>(&plain[0]));
                if (good) {
                    s->offs.push_back(off);
                    s->epochs.push_back(epoch);
                }
            }
        }
        if (!good) {
            // a torn record can only be the very last thing written
            if (!last) corrupt(("log segment is damaged: " + s->path).c_str());
            if (ftruncate(s->fd, static_cast<off_t>(off)) != 0 || fdatasync(s->fd) != 0)
                fail(Error::IO, "cannot cut the torn log tail");
            end = off;
            break;
        }
        off += 4 + len;
    }
    s->size = end;
}

std::shared_ptr<Log::Seg> Log::new_seg(uint64_t first) {
    auto s = std::make_shared<Seg>();
    s->first = first;
    s->path = dir_ + "/" + seg_name(first);
    s->fd = ::open(s->path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (s->fd < 0) fail(Error::IO, "cannot create " + s->path + ": " + std::strerror(errno));
    sync_dir(dir_);
    return s;
}

uint64_t Log::first() {
    std::lock_guard<std::mutex> l(m_);
    for (const auto& s : segs_) {
        if (!s->offs.empty()) return s->first;
    }
    return 0;
}

uint64_t Log::last() {
    std::lock_guard<std::mutex> l(m_);
    return next_ - 1;
}

uint64_t Log::bytes() {
    std::lock_guard<std::mutex> l(m_);
    uint64_t t = 0;
    for (const auto& s : segs_) t += s->size;
    return t;
}

void Log::flush() {
    std::lock_guard<std::mutex> l(m_);
    if (!segs_.empty() && fdatasync(segs_.back()->fd) != 0) throw Error(Error::CORRUPT, "log flush failed");
}

void Log::append(uint64_t lsn, uint64_t epoch, const std::string& payload, bool flush) {
    std::lock_guard<std::mutex> l(m_);
    if (lsn != next_) fail(Error::STATE, "log sequence out of order");
    if (payload.size() > proto::MAX_FRAME) fail(Error::ARG, "log record too large");
    if (segs_.empty() || segs_.back()->size >= seg_bytes_) {
        if (!segs_.empty() && segs_.back()->offs.empty()) {
            // an empty segment left by a failed write is reused as is
        } else {
            if (!segs_.empty() && fdatasync(segs_.back()->fd) != 0) fail(Error::IO, "log flush failed");
            segs_.push_back(new_seg(lsn));
        }
    }
    Seg& s = *segs_.back();

    std::string rec(HDR + NONCE + payload.size() + TAG, '\0');
    auto* p = reinterpret_cast<uint8_t*>(&rec[0]);
    put32(p, static_cast<uint32_t>(rec.size() - 4));
    put64(p + 4, lsn);
    put64(p + 12, epoch);
    random_bytes(p + HDR, NONCE);
    aead_->seal(p + HDR, p, HDR, reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), p + HDR + NONCE,
                p + HDR + NONCE + payload.size());
    try {
        pwrite_all(s.fd, rec.data(), rec.size(), s.size);
        if (flush && fdatasync(s.fd) != 0) fail(Error::IO, "log flush failed");
    } catch (...) {
        if (ftruncate(s.fd, static_cast<off_t>(s.size)) != 0) {
            // the record may or may not be there now; only a restart can tell
            throw Error(Error::CORRUPT, "log write failed and could not be undone");
        }
        throw;
    }
    s.offs.push_back(s.size);
    s.epochs.push_back(epoch);
    s.size += rec.size();
    next_++;
    cv_.notify_all();
}

bool Log::locate(uint64_t lsn, std::shared_ptr<Seg>& seg, uint64_t& off, uint64_t& epoch) {
    for (const auto& s : segs_) {
        if (lsn >= s->first && lsn < s->first + s->offs.size()) {
            seg = s;
            off = s->offs[lsn - s->first];
            epoch = s->epochs[lsn - s->first];
            return true;
        }
    }
    return false;
}

bool Log::epoch_of(uint64_t lsn, uint64_t& epoch) {
    std::lock_guard<std::mutex> l(m_);
    std::shared_ptr<Seg> s;
    uint64_t off;
    return locate(lsn, s, off, epoch);
}

bool Log::read(uint64_t lsn, uint64_t& epoch, std::string& payload) {
    std::shared_ptr<Seg> s;
    uint64_t off;
    {
        std::lock_guard<std::mutex> l(m_);
        if (!locate(lsn, s, off, epoch)) return false;
    }
    uint8_t h[HDR];
    pread_all(s->fd, h, HDR, off);
    uint32_t len = get32(h);
    if (len < MIN_REC || get64(h + 4) != lsn) corrupt("log index points at the wrong record");
    std::string rec(4 + len, '\0');
    pread_all(s->fd, &rec[0], rec.size(), off);
    auto* p = reinterpret_cast<const uint8_t*>(rec.data());
    size_t clen = len - 16 - NONCE - TAG;
    payload.assign(clen, '\0');
    if (!aead_->open(p + HDR, p, HDR, p + HDR + NONCE, clen, p + HDR + NONCE + clen,
                     reinterpret_cast<uint8_t*>(&payload[0])))
        corrupt("log record failed its integrity check");
    return true;
}

void Log::reset(uint64_t next_lsn) {
    std::lock_guard<std::mutex> l(m_);
    for (const auto& s : segs_) ::unlink(s->path.c_str());
    segs_.clear();
    sync_dir(dir_);
    next_ = next_lsn;
    cv_.notify_all();
}

void Log::prune(uint64_t keep_bytes, uint64_t keep_from) {
    std::lock_guard<std::mutex> l(m_);
    uint64_t total = 0;
    for (const auto& s : segs_) total += s->size;
    while (segs_.size() > 1 && total > keep_bytes) {
        const auto& f = segs_.front();
        if (f->first + f->offs.size() > keep_from) break;
        ::unlink(f->path.c_str());
        total -= f->size;
        segs_.pop_front();
    }
}

bool Log::wait_past(uint64_t lsn, int timeout_ms) {
    std::unique_lock<std::mutex> l(m_);
    return cv_.wait_for(l, std::chrono::milliseconds(timeout_ms), [&] { return next_ > lsn + 1; });
}

void Log::wake() { cv_.notify_all(); }

}  // namespace astra