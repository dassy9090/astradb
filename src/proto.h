#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "format.h"

namespace astra {
namespace proto {

constexpr uint32_t MAX_FRAME = 80u * 1024 * 1024;
constexpr size_t MAX_OPS = 10000;
constexpr size_t MAX_CONDS = 100000;
constexpr char MAGIC[6] = {'A', 'S', 'T', 'R', 'A', '1'};

enum Type : uint8_t {
    HELLO = 1,
    AUTH = 2,
    AUTH_OK = 3,
    GET = 10,
    HAS = 11,
    COUNT = 12,
    SCAN = 13,
    TABLES = 14,
    READ_BEGIN = 15,
    READ_END = 16,
    WRITE = 20,
    CHECK = 30,
    BACKUP = 31,
    STATUS = 32,
    PROMOTE = 33,
    SUBSCRIBE = 40,
    ENTRY = 41,
    ACK = 42,
    RESYNC = 43,
    SNAPSHOT = 44,
    SNAP_TABLE = 45,
    SNAP_ROWS = 46,
    SNAP_END = 47,
    HEARTBEAT = 48,
};

enum Status : uint8_t { OK = 0, NOTFOUND = 1, CONFLICT = 2, NOT_PRIMARY = 3, ERR = 255 };
enum Role : uint8_t { PRIMARY = 1, REPLICA = 2 };
enum AuthKind : uint8_t { AUTH_USER = 0, AUTH_ADMIN = 1, AUTH_REPLICA = 2 };
enum OpType : uint8_t { OP_PUT = 1, OP_DEL = 2, OP_CREATE = 3, OP_DROP = 4 };
enum CondType : uint8_t { C_VALUE = 1, C_ABSENT = 2, C_COUNT = 3, C_SCAN = 4, C_TABLES = 5, C_TABLE = 6 };

// tables under this prefix belong to the server
inline bool reserved(const std::string& table) { return table.compare(0, 6, "_astra") == 0; }

class Out {
public:
    void u8(uint8_t v) { b_.push_back(static_cast<char>(v)); }
    void u32(uint32_t v) {
        uint8_t t[4];
        put32(t, v);
        b_.append(reinterpret_cast<char*>(t), 4);
    }
    void u64(uint64_t v) {
        uint8_t t[8];
        put64(t, v);
        b_.append(reinterpret_cast<char*>(t), 8);
    }
    void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }
    void str(const std::string& s) {
        if (s.size() > MAX_FRAME) fail(Error::ARG, "field too large");
        u32(static_cast<uint32_t>(s.size()));
        b_.append(s);
    }
    void raw(const void* p, size_t n) { b_.append(static_cast<const char*>(p), n); }
    const std::string& data() const { return b_; }
    std::string& data() { return b_; }
    size_t size() const { return b_.size(); }

private:
    std::string b_;
};

class In {
public:
    explicit In(const std::string& s) : p_(reinterpret_cast<const uint8_t*>(s.data())), n_(s.size()) {}
    uint8_t u8() {
        need(1);
        return p_[pos_++];
    }
    uint32_t u32() {
        need(4);
        uint32_t v = get32(p_ + pos_);
        pos_ += 4;
        return v;
    }
    uint64_t u64() {
        need(8);
        uint64_t v = get64(p_ + pos_);
        pos_ += 8;
        return v;
    }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    std::string str(size_t max) {
        uint32_t len = u32();
        if (len > max) bad();
        need(len);
        std::string s(reinterpret_cast<const char*>(p_ + pos_), len);
        pos_ += len;
        return s;
    }
    void raw(void* out, size_t n) {
        need(n);
        std::memcpy(out, p_ + pos_, n);
        pos_ += n;
    }
    bool done() const { return pos_ == n_; }
    void end() const {
        if (!done()) bad();
    }

private:
    [[noreturn]] static void bad() { fail(Error::ARG, "malformed message"); }
    void need(size_t k) const {
        if (k > n_ - pos_) bad();
    }
    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
};

struct Op {
    uint8_t type = OP_PUT;
    std::string table, key, value;
};

// what a transaction saw, checked again on the primary before its writes land
struct Cond {
    uint8_t type = C_VALUE;
    std::string table, key, start, end;
    uint32_t limit = 0;
    uint8_t reverse = 0, keys_only = 0;
    uint64_t count = 0;
    std::string hash;
};

inline void put_op(Out& o, const Op& op) {
    o.u8(op.type);
    o.str(op.table);
    if (op.type == OP_PUT || op.type == OP_DEL) o.str(op.key);
    if (op.type == OP_PUT) o.str(op.value);
}

inline Op get_op(In& in) {
    Op op;
    op.type = in.u8();
    if (op.type < OP_PUT || op.type > OP_DROP) fail(Error::ARG, "malformed message");
    op.table = in.str(MAX_TABLE);
    if (op.type == OP_PUT || op.type == OP_DEL) op.key = in.str(MAX_KEY);
    if (op.type == OP_PUT) op.value = in.str(MAX_VALUE);
    return op;
}

inline void put_cond(Out& o, const Cond& c) {
    o.u8(c.type);
    if (c.type != C_TABLES) o.str(c.table);
    switch (c.type) {
    case C_VALUE:
        o.str(c.key);
        o.str(c.hash);
        break;
    case C_ABSENT:
        o.str(c.key);
        break;
    case C_COUNT:
        o.u64(c.count);
        break;
    case C_SCAN:
        o.str(c.start);
        o.str(c.end);
        o.u32(c.limit);
        o.u8(c.reverse);
        o.u8(c.keys_only);
        o.str(c.hash);
        break;
    case C_TABLES:
        o.str(c.hash);
        break;
    case C_TABLE:
        o.u8(c.count ? 1 : 0);
        break;
    }
}

inline Cond get_cond(In& in) {
    Cond c;
    c.type = in.u8();
    if (c.type < C_VALUE || c.type > C_TABLE) fail(Error::ARG, "malformed message");
    if (c.type != C_TABLES) c.table = in.str(MAX_TABLE);
    switch (c.type) {
    case C_VALUE:
        c.key = in.str(MAX_KEY);
        c.hash = in.str(32);
        break;
    case C_ABSENT:
        c.key = in.str(MAX_KEY);
        break;
    case C_COUNT:
        c.count = in.u64();
        break;
    case C_SCAN:
        c.start = in.str(MAX_KEY);
        c.end = in.str(MAX_KEY);
        c.limit = in.u32();
        c.reverse = in.u8();
        c.keys_only = in.u8();
        c.hash = in.str(32);
        break;
    case C_TABLES:
        c.hash = in.str(32);
        break;
    case C_TABLE: {
        uint8_t e = in.u8();
        if (e > 1) fail(Error::ARG, "malformed message");
        c.count = e;
        break;
    }
    }
    return c;
}

// one hash for a scan result or a table list, built the same way on both sides
inline void hash_item(std::string& acc, const std::string& k, const std::string* v) {
    uint8_t t[4];
    put32(t, static_cast<uint32_t>(k.size()));
    acc.append(reinterpret_cast<char*>(t), 4);
    acc.append(k);
    if (v) {
        put32(t, static_cast<uint32_t>(v->size()));
        acc.append(reinterpret_cast<char*>(t), 4);
        acc.append(*v);
    }
}

}  // namespace proto
}  // namespace astra
