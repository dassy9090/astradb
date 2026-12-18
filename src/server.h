#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "db.h"
#include "log.h"
#include "net.h"
#include "proto.h"
#include "session.h"

namespace astra {

struct ServerConfig {
    std::string db_path;
    uint8_t key[32] = {};
    std::vector<std::string> listen;
    std::string tls_cert, tls_key, tls_ca;
    Tokens tokens;
    std::string log_dir;
    uint64_t log_keep_bytes = 1024ull << 20;
    uint8_t role = proto::PRIMARY;
    std::vector<std::string> peers;
    int sync_replicas = 0;
    int sync_timeout_ms = 2000;
    int read_handles = 32;
    int max_conns = 1024;
    int idle_timeout_ms = 600000;
    int read_hold_ms = 60000;
    uint64_t request_mem_bytes = 1ull << 30;   // shared by large incoming requests
};

class Server {
public:
    explicit Server(const ServerConfig& cfg);
    ~Server();
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    void run();               // returns after stop()
    void stop() noexcept;

private:
    struct Pending {
        std::vector<proto::Op> ops;
        std::vector<proto::Cond> conds;
        size_t bytes = 0;
        bool done = false;
        uint8_t status = proto::OK;
        int code = 0;
        std::string msg;
        std::vector<uint8_t> results;
        uint64_t lsn = 0;
    };

    // a fixed set of read handles shared by every connection
    class Pool {
    public:
        void fill(const std::string& path, const uint8_t key[32], int n);
        Db* take(int timeout_ms);
        void give(Db* db);
        void drain();
        size_t size() const { return all_.size(); }

    private:
        std::mutex m_;
        std::condition_variable cv_;
        std::vector<std::unique_ptr<Db>> all_;
        std::vector<Db*> free_;
        bool draining_ = false;
    };

    class Lease;

    struct Replica {
        std::string peer;
        uint64_t acked = 0;
    };

    // connections
    void accept_loop(const std::vector<int>& fds);
    void serve(net::Conn& c);
    void serve_client(net::Conn& c, uint8_t kind);
    void handle_read(net::Conn& c, Db& db, proto::In& in, uint8_t type, proto::Out& out);
    void handle_write(proto::In& in, proto::Out& out);
    void handle_admin(net::Conn& c, uint8_t type, proto::In& in, proto::Out& out, uint8_t kind);
    static void err_reply(proto::Out& out, int code, const std::string& msg);

    // writes
    void writer_loop();
    void run_batch(std::vector<std::shared_ptr<Pending>>& batch);
    bool try_batch(std::vector<std::shared_ptr<Pending>>& batch);
    static uint8_t exec(Db& db, const proto::Op& op);
    static std::string scan_hash(const std::vector<KV>& rows, bool keys_only);
    static std::vector<std::string> user_tables(Db& db);
    void set_fatal(const std::string& why);
    void status_reply(proto::Out& out);
    bool cond_holds(Db& db, const proto::Cond& c);
    void apply(Db& db, const std::string& payload, uint64_t lsn, uint64_t epoch);
    void set_sys(Db& db, uint64_t lsn, uint64_t epoch);
    void load_sys();
    void redo();
    void wait_replicas(uint64_t lsn);

    // replication
    void serve_replica(net::Conn& c);
    void send_snapshot(net::Conn& c, uint64_t& lsn);
    void follow_loop();
    void follow_once(const std::string& addr);
    void load_snapshot(net::Conn& c, uint64_t lsn, uint64_t epoch);
    void peer_loop();
    bool peer_status(const std::string& addr, uint8_t& role, uint64_t& epoch, uint64_t& lsn);
    uint64_t promote();
    void demote(const std::string& to);
    void persist_role();
    void prune_log();

    std::unique_ptr<Db> open_db(const std::string& path, bool create);
    void say(const std::string& msg);

    ServerConfig cfg_;
    SSL_CTX* tls_server_ = nullptr;
    SSL_CTX* tls_client_ = nullptr;

    std::unique_ptr<Db> writer_;
    std::mutex wmu_;          // writer_, sys state, role changes
    std::unique_ptr<Log> log_;
    Pool pool_;

    std::atomic<uint8_t> role_{proto::PRIMARY};
    std::atomic<uint64_t> epoch_{1};
    std::atomic<uint64_t> lsn_{0};        // last applied
    std::atomic<bool> fatal_{false};
    std::atomic<bool> split_{false};  // another primary in the same epoch
    std::string fatal_why_;
    std::string id_;
    uint64_t commits_ = 0;
    std::atomic<int64_t> last_warn_{0};

    std::mutex qmu_;
    std::condition_variable qcv_;     // writer wakeups
    std::condition_variable dcv_;     // finished batches
    std::deque<std::shared_ptr<Pending>> queue_;

    std::mutex rmu_;
    std::condition_variable rcv_;
    std::map<uint64_t, Replica> replicas_;
    uint64_t next_replica_ = 1;

    std::mutex fmu_;
    std::condition_variable fcv_;
    std::string follow_;              // primary we follow, empty when primary
    net::Conn* follow_conn_ = nullptr;

    bool take_mem(int64_t n);
    void give_mem(int64_t n);
    std::mutex memmu_;
    std::condition_variable memcv_;
    int64_t mem_free_ = 0;

    std::atomic<bool> stop_{false};
    std::atomic<int> conns_{0};
    std::mutex cmu_;
    std::condition_variable ccv_;
    std::set<net::Conn*> live_;
    std::mutex logmu_;
};

}  // namespace astra
