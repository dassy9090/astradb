#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace astra {

using KV = std::pair<std::string, std::string>;

struct CheckReport {
    bool ok = true;
    uint64_t pages = 0;
    uint64_t tree_pages = 0;
    uint64_t overflow_pages = 0;
    uint64_t freelist_pages = 0;
    uint64_t free_pages = 0;
    uint64_t leaked_pages = 0;
    uint64_t tables = 0;
    uint64_t records = 0;
    uint64_t last_txn = 0;
    std::vector<std::string> problems;
};

// what the c api talks to: a local file (db) or an astrad server (remote)
class Store {
public:
    virtual ~Store() = default;

    virtual void begin(bool write) = 0;
    virtual void commit() = 0;
    virtual void rollback() noexcept = 0;
    virtual bool in_txn() const = 0;
    virtual bool in_write() const = 0;

    virtual bool get(const std::string& table, const std::string& key, std::string& out) = 0;
    virtual bool has(const std::string& table, const std::string& key) = 0;
    virtual void put(const std::string& table, const std::string& key, const std::string& value) = 0;
    virtual bool del(const std::string& table, const std::string& key) = 0;
    virtual uint64_t count(const std::string& table) = 0;
    virtual std::vector<KV> scan(const std::string& table, const std::string& start, const std::string& end,
                                 size_t limit, bool reverse, bool keys_only) = 0;
    virtual std::vector<std::string> tables() = 0;
    virtual void create_table(const std::string& table) = 0;
    virtual bool drop(const std::string& table) = 0;

    virtual CheckReport check() = 0;
    virtual void backup(const std::string& path, const uint8_t new_key[32]) = 0;
};

}  // namespace astra
