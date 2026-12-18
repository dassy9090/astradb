#pragma once

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "crypto.h"

namespace astra {

// append only, encrypted record of every commit. 
// the primary writes here
// before the database, so a crash can be replayed and replicas can follow


class Log {
public:
    Log(const std::string& dir, const uint8_t db_key[32], uint64_t segment_bytes);
    ~Log();
    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    void open();
    uint64_t first();          // oldest lsn kept, 0 when empty
    uint64_t last();           // newest lsn, or next - 1 when empty
    void append(uint64_t lsn, uint64_t epoch, const std::string& payload, bool flush = true);
    void flush();
    bool read(uint64_t lsn, uint64_t& epoch, std::string& payload);
    bool epoch_of(uint64_t lsn, uint64_t& epoch);
    void reset(uint64_t next_lsn);
    void prune(uint64_t keep_bytes, uint64_t keep_from);
    bool wait_past(uint64_t lsn, int timeout_ms);
    void wake();
    uint64_t bytes();

private:
    struct Seg {
        uint64_t first = 0;
        std::string path;
        int fd = -1;
        uint64_t size = 0;
        std::vector<uint64_t> offs;
        std::vector<uint64_t> epochs;
        ~Seg();
    };

    void load(const std::shared_ptr<Seg>& s, bool last);
    std::shared_ptr<Seg> new_seg(uint64_t first);
    bool locate(uint64_t lsn, std::shared_ptr<Seg>& seg, uint64_t& off, uint64_t& epoch);

    std::string dir_;
    uint64_t seg_bytes_;
    std::unique_ptr<Aead> aead_;
    std::mutex m_;
    std::condition_variable cv_;
    std::deque<std::shared_ptr<Seg>> segs_;
    uint64_t next_ = 1;
};

}  // namespace astra
