#pragma once

#include <cstdint>
#include <string>

namespace astra {

// Shared table of open read snapshots, kept in "<db>-readers".
// A writer may only reuse pages freed at or before the oldest snapshot.
class ReaderTable {
public:
    ReaderTable() = default;
    ~ReaderTable();
    ReaderTable(const ReaderTable&) = delete;
    ReaderTable& operator=(const ReaderTable&) = delete;

    void open(const std::string& db_path);
    void close() noexcept;
    void publish(uint64_t txn);
    void clear() noexcept;
    uint64_t oldest(uint64_t upper);

private:
    bool claim();
    bool try_lock(uint32_t slot);
    void unlock(uint32_t slot) noexcept;
    bool alive(uint32_t slot);

#ifdef _WIN32
    void* h_ = nullptr;
    void* map_ = nullptr;
#else
    int fd_ = -1;
#endif
    uint8_t* base_ = nullptr;
    int32_t slot_ = -1;
    uint64_t token_ = 0;
};

}
