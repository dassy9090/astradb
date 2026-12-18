#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "net.h"
#include "proto.h"
#include "store.h"

namespace astra {

struct RemoteOptions {
    std::vector<std::string> servers;
    std::string token;
    std::string tls_ca;
    bool tls = false;           // also for loopback tcp
    bool admin = false;
    bool any_role = false;      // reads from a replica are fine
    int timeout_ms = 5000;
};

class Remote : public Store {
public:
    explicit Remote(const RemoteOptions& opt);
    ~Remote() override;
    Remote(const Remote&) = delete;
    Remote& operator=(const Remote&) = delete;

    void begin(bool write) override;
    void commit() override;
    void rollback() noexcept override;
    bool in_txn() const override { return mode_ != NONE; }
    bool in_write() const override { return mode_ == WRITE; }

    bool get(const std::string& table, const std::string& key, std::string& out) override;
    bool has(const std::string& table, const std::string& key) override;
    void put(const std::string& table, const std::string& key, const std::string& value) override;
    bool del(const std::string& table, const std::string& key) override;
    uint64_t count(const std::string& table) override;
    std::vector<KV> scan(const std::string& table, const std::string& start, const std::string& end, size_t limit,
                         bool reverse, bool keys_only) override;
    std::vector<std::string> tables() override;
    void create_table(const std::string& table) override;
    bool drop(const std::string& table) override;

    CheckReport check() override;
    void backup(const std::string& path, const uint8_t new_key[32]) override;

private:
    enum Mode { NONE, READ, WRITE };

    struct Row {
        bool live = false;
        std::string value;
    };
    struct TableBuf {
        bool reset = false;      // dropped in this transaction, the server's rows no longer count
        int exists = -1;         // -1 ask the server, 0 no, 1 yes
        std::map<std::string, Row> rows;
    };

    void connect();
    void ensure_conn();
    proto::In call(const proto::Out& req, std::string& buf, uint8_t& status, bool retry);
    void add_op(proto::Op op);
    void add_cond(proto::Cond c);
    void need_snapshot();
    void end_snapshot() noexcept;
    void clear_txn() noexcept;
    void write_now(const proto::Op& op, uint8_t* result);
    static void check_name(const std::string& t);

    bool srv_get(const std::string& t, const std::string& k, std::string* out);
    bool base_has(const std::string& t, const std::string& k);
    bool srv_table_exists(const std::string& t);
    bool visible_has(const std::string& t, const std::string& k);
    std::vector<std::string> srv_tables();
    uint64_t srv_count(const std::string& t);
    std::vector<KV> srv_scan(const std::string& t, const std::string& start, const std::string& end, uint32_t limit,
                             bool reverse, bool keys_only);

    RemoteOptions opt_;
    SSL_CTX* tls_ = nullptr;
    std::unique_ptr<net::Conn> conn_;
    Mode mode_ = NONE;
    bool snap_ = false;
    std::map<std::string, TableBuf> buf_;
    std::vector<proto::Op> ops_;
    std::vector<proto::Cond> conds_;
    std::map<std::pair<std::string, std::string>, int> base_;   // 0 absent, 1 present, 2 present and value pinned
    std::map<std::string, bool> table_base_;
    size_t ops_bytes_ = 0;
};

}  // namespace astra
