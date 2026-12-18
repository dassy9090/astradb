#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

namespace astra {

constexpr uint32_t PAGE = 4096;
constexpr uint32_t NONCE = 12;
constexpr uint32_t TAG = 16;
constexpr uint32_t BODY = PAGE - NONCE - TAG;
constexpr uint32_t FORMAT_VERSION = 1;

constexpr uint64_t PG_HEADER = 0;
constexpr uint64_t PG_META_A = 1;
constexpr uint64_t PG_META_B = 2;
constexpr uint64_t PG_FIRST_DATA = 3;
constexpr uint64_t MAX_PAGES = 1ull << 36;

constexpr size_t MAX_KEY = 512;
constexpr size_t MAX_TABLE = 64;
constexpr size_t MAX_VALUE = 16u * 1024 * 1024;
constexpr size_t INLINE_MAX = 1024;
constexpr int MAX_DEPTH = 24;

constexpr char HEADER_MAGIC[8] = {'A', 'S', 'T', 'R', 'A', 'D', 'B', '1'};
constexpr uint64_t META_MAGIC = 0x4154454d41525453ull;

class Error : public std::runtime_error {
public:
    enum Code {
        IO = -1,
        CORRUPT = -2,
        BADKEY = -3,
        BUSY = -4,
        ARG = -5,
        STATE = -6,
        NOMEM = -7,
        FULL = -8,
        CONFLICT = -9,
    };
    Error(Code c, const std::string& msg) : std::runtime_error(msg), code(c) {}
    Code code;
};

[[noreturn]] inline void fail(Error::Code c, const std::string& msg) { throw Error(c, msg); }
[[noreturn]] inline void corrupt(const char* what) { throw Error(Error::CORRUPT, std::string("database is damaged: ") + what); }

inline void put16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
inline void put32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = uint8_t(v >> (8 * i));
}
inline void put64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = uint8_t(v >> (8 * i));
}
inline uint16_t get16(const uint8_t* p) { return uint16_t(p[0] | (p[1] << 8)); }
inline uint32_t get32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
inline uint64_t get64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    void need(size_t k) const {
        if (k > n_ - pos_) corrupt("page entry runs past the end");
    }
    uint8_t u8() { need(1); return p_[pos_++]; }
    uint16_t u16() { need(2); uint16_t v = get16(p_ + pos_); pos_ += 2; return v; }
    uint32_t u32() { need(4); uint32_t v = get32(p_ + pos_); pos_ += 4; return v; }
    uint64_t u64() { need(8); uint64_t v = get64(p_ + pos_); pos_ += 8; return v; }
    std::string bytes(size_t k) {
        need(k);
        std::string s(reinterpret_cast<const char*>(p_ + pos_), k);
        pos_ += k;
        return s;
    }
    size_t pos() const { return pos_; }
private:
    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
};

class Writer {
public:
    Writer(uint8_t* p, size_t n) : p_(p), n_(n) {}
    void need(size_t k) const {
        if (k > n_ - pos_) fail(Error::STATE, "internal: page overflow while encoding");
    }
    void u8(uint8_t v) { need(1); p_[pos_++] = v; }
    void u16(uint16_t v) { need(2); put16(p_ + pos_, v); pos_ += 2; }
    void u32(uint32_t v) { need(4); put32(p_ + pos_, v); pos_ += 4; }
    void u64(uint64_t v) { need(8); put64(p_ + pos_, v); pos_ += 8; }
    void bytes(const std::string& s) {
        need(s.size());
        if (!s.empty()) std::memcpy(p_ + pos_, s.data(), s.size());
        pos_ += s.size();
    }
    void raw(const uint8_t* d, size_t k) {
        need(k);
        if (k) std::memcpy(p_ + pos_, d, k);
        pos_ += k;
    }
    size_t pos() const { return pos_; }
private:
    uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
};

}
