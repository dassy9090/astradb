#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace astra {

class File {
public:
    File() = default;
    ~File();
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    void open(const std::string& path, bool create, bool& created);
    void close();

    void read_at(uint64_t off, void* buf, size_t n) const;
    void write_at(uint64_t off, const void* buf, size_t n);
    void sync();
    uint64_t size() const;

    enum Lock { NONE, SHARED, EXCLUSIVE };
    void lock(Lock kind, int timeout_ms);
    void unlock();
    Lock held() const { return held_; }

    const std::string& path() const { return path_; }

private:
#ifdef _WIN32
    void* h_ = nullptr;
#else
    int fd_ = -1;
#endif
    Lock held_ = NONE;
    std::string path_;
};

void sleep_ms(int ms);

}
