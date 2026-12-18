#include "server.h"

#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <iostream>

namespace astra {

namespace {

const std::string SYS = "_astra.sys";
constexpr uint8_t ENTRY_OPS = 1;
constexpr size_t BATCH_BYTES = 48u << 20;
constexpr size_t BATCH_REQS = 1000;

std::string enc64(uint64_t v) {
    std::string s(8, '\0');
    put64(reinterpret_cast<uint8_t*>(&s[0]), v);
    return s;
}

uint64_t dec64(const std::string& s) {
    if (s.size() != 8) corrupt("server record has the wrong size");
    return get64(reinterpret_cast<const uint8_t*>(s.data()));
}

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void user_table(const std::string& t) {
    Db::check_table_name(t);
    if (proto::reserved(t)) fail(Error::ARG, "table names starting with _astra are kept for the server");
}

}  // namespace

class Server::Lease {
public:
    Lease(Pool& p, int ms) : p_(p), db_(p.take(ms)) {}
    ~Lease() { p_.give(db_); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    Db& operator*() { return *db_; }
    Db* operator->() { return db_; }

private:
    Pool& p_;
    Db* db_;
};

void Server::Pool::fill(const std::string& path, const uint8_t key[32], int n) {
    Options o;
    o.create = false;
    o.readonly = true;
    std::vector<std::unique_ptr<Db>> made;
    for (int i = 0; i < n; i++) made.emplace_back(new Db(path, key, o));
    std::lock_guard<std::mutex> l(m_);
    for (auto& d : made) {
        free_.push_back(d.get());
        all_.push_back(std::move(d));
    }
    draining_ = false;
    cv_.notify_all();
}

Db* Server::Pool::take(int timeout_ms) {
    std::unique_lock<std::mutex> l(m_);
    if (!cv_.wait_for(l, std::chrono::milliseconds(timeout_ms), [&] { return !draining_ && !free_.empty(); }))
        fail(Error::BUSY, "server is busy, try again");
    Db* d = free_.back();
    free_.pop_back();
    return d;
}

void Server::Pool::give(Db* db) {
    if (!db) return;
    if (db->in_txn()) db->rollback();
    std::lock_guard<std::mutex> l(m_);
    free_.push_back(db);
    cv_.notify_all();
}

void Server::Pool::drain() {
    std::unique_lock<std::mutex> l(m_);
    draining_ = true;
    cv_.wait(l, [&] { return free_.size() == all_.size(); });
    free_.clear();
    all_.clear();
}

Server::Server(const ServerConfig& cfg) : cfg_(cfg) {
    mem_free_ = static_cast<int64_t>(std::max<uint64_t>(cfg_.request_mem_bytes, proto::MAX_FRAME));
    uint8_t rnd[8];
    random_bytes(rnd, sizeof rnd);
    static const char hex[] = "0123456789abcdef";
    for (uint8_t b : rnd) {
        id_.push_back(hex[b >> 4]);
        id_.push_back(hex[b & 15]);
    }
    try {
        if (!cfg_.tls_cert.empty()) tls_server_ = net::server_tls(cfg_.tls_cert, cfg_.tls_key);
        if (!cfg_.tls_ca.empty() || !cfg_.tls_cert.empty()) tls_client_ = net::client_tls(cfg_.tls_ca);
        writer_ = open_db(cfg_.db_path, true);
        log_.reset(new Log(cfg_.log_dir, cfg_.key, 64ull << 20));
        log_->open();
        load_sys();
        redo();
        pool_.fill(cfg_.db_path, cfg_.key, cfg_.read_handles);
    } catch (...) {
        net::free_tls(tls_server_);
        net::free_tls(tls_client_);
        throw;
    }
}

Server::~Server() {
    pool_.drain();
    writer_.reset();
    net::free_tls(tls_server_);
    net::free_tls(tls_client_);
    secure_zero(cfg_.key, sizeof cfg_.key);
}

std::unique_ptr<Db> Server::open_db(const std::string& path, bool create) {
    Options o;
    o.create = create;
    o.timeout_ms = 10000;
    return std::unique_ptr<Db>(new Db(path, cfg_.key, o));
}

void Server::say(const std::string& msg) {
    char ts[32];
    std::time_t t = std::time(nullptr);
    std::tm tm;
    gmtime_r(&t, &tm);
    std::strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
    std::lock_guard<std::mutex> l(logmu_);
    std::cerr << ts << " astrad: " << msg << std::endl;
}

void Server::set_fatal(const std::string& why) {
    if (!fatal_.exchange(true)) {
        fatal_why_ = why;
        say("writes are stopped: " + why + " (restart astrad to recover from the log)");
    }
}

void Server::load_sys() {
    uint64_t lsn = 0, epoch = 1;
    uint8_t role = cfg_.role;
    std::string v;
    writer_->begin(false);
    try {
        if (writer_->get(SYS, "lsn", v)) lsn = dec64(v);
        if (writer_->get(SYS, "epoch", v)) epoch = dec64(v);
        if (writer_->get(SYS, "role", v)) {
            if (v.size() != 1 || (v[0] != proto::PRIMARY && v[0] != proto::REPLICA)) corrupt("bad role record");
            role = static_cast<uint8_t>(v[0]);
        }
        writer_->commit();
    } catch (...) {
        writer_->rollback();
        throw;
    }
    lsn_ = lsn;
    epoch_ = epoch;
    role_ = role;
}

void Server::set_sys(Db& db, uint64_t lsn, uint64_t epoch) {
    db.put(SYS, "lsn", enc64(lsn));
    db.put(SYS, "epoch", enc64(epoch));
}

void Server::persist_role() {
    writer_->begin(true);
    try {
        writer_->put(SYS, "role", std::string(1, static_cast<char>(role_.load())));
        writer_->commit();
    } catch (...) {
        writer_->rollback();
        throw;
    }
}

uint8_t Server::exec(Db& db, const proto::Op& op) {
    switch (op.type) {
    case proto::OP_PUT:
        db.put(op.table, op.key, op.value);
        return 1;
    case proto::OP_DEL:
        return db.del(op.table, op.key) ? 1 : 0;
    case proto::OP_CREATE:
        db.create_table(op.table);
        return 1;
    case proto::OP_DROP:
        return db.drop(op.table) ? 1 : 0;
    }
    corrupt("unknown operation in a write");
}

void Server::apply(Db& db, const std::string& payload, uint64_t lsn, uint64_t epoch) {
    proto::In in(payload);
    uint8_t kind = in.u8();
    if (kind == ENTRY_OPS) {
        uint32_t n = in.u32();
        for (uint32_t i = 0; i < n; i++) exec(db, proto::get_op(in));
    } else if (kind != 2) {
        corrupt("unknown log entry");
    }
    in.end();
    set_sys(db, lsn, epoch);
}

void Server::redo() {
    uint64_t at = lsn_, first = log_->first(), last = log_->last();
    if (last < at) {
        say("log ends before the database, starting a new log at " + std::to_string(at + 1));
        log_->reset(at + 1);
        return;
    }
    if (last == at) return;
    if (first == 0 || first > at + 1) fail(Error::CORRUPT, "log is missing writes the database never got");
    for (uint64_t l = at + 1; l <= last; l++) {
        uint64_t ep;
        std::string payload;
        if (!log_->read(l, ep, payload)) corrupt("log entry vanished during replay");
        writer_->begin(true);
        try {
            apply(*writer_, payload, l, ep);
            writer_->commit();
        } catch (...) {
            writer_->rollback();
            throw;
        }
        lsn_ = l;
        epoch_ = std::max(epoch_.load(), ep);
    }
    say("replayed " + std::to_string(last - at) + " writes from the log");
}

std::string Server::scan_hash(const std::vector<KV>& rows, bool keys_only) {
    std::string acc;
    for (const auto& r : rows) proto::hash_item(acc, r.first, keys_only ? nullptr : &r.second);
    return net::sha256(acc);
}

std::vector<std::string> Server::user_tables(Db& db) {
    std::vector<std::string> out;
    for (auto& t : db.tables()) {
        if (!proto::reserved(t)) out.push_back(std::move(t));
    }
    return out;
}

bool Server::cond_holds(Db& db, const proto::Cond& c) {
    switch (c.type) {
    case proto::C_VALUE: {
        std::string v;
        if (!db.get(c.table, c.key, v)) return false;
        return c.hash.empty() || net::sha256(v) == c.hash;
    }
    case proto::C_ABSENT:
        return !db.has(c.table, c.key);
    case proto::C_COUNT:
        return db.count(c.table) == c.count;
    case proto::C_SCAN:
        try {
            auto rows = db.scan(c.table, c.start, c.end, c.limit, c.reverse != 0, c.keys_only != 0);
            return scan_hash(rows, c.keys_only != 0) == c.hash;
        } catch (const Error& e) {
            if (e.code == Error::ARG) return false;
            throw;
        }
    case proto::C_TABLES: {
        std::string acc;
        for (const auto& t : user_tables(db)) proto::hash_item(acc, t, nullptr);
        return net::sha256(acc) == c.hash;
    }
    case proto::C_TABLE:
        return db.table_exists(c.table) == (c.count != 0);
    }
    return false;
}

// false: something below the requests broke, the caller may retry them one by one
bool Server::try_batch(std::vector<std::shared_ptr<Pending>>& batch) {
    std::lock_guard<std::mutex> l(wmu_);
    for (auto& p : batch) {
        p->results.clear();
        p->status = proto::OK;
    }
    if (role_ != proto::PRIMARY || split_) {
        for (auto& p : batch) p->status = proto::NOT_PRIMARY;
        return true;
    }
    if (fatal_) {
        for (auto& p : batch) {
            p->status = proto::ERR;
            p->code = Error::STATE;
            p->msg = "writes are stopped: " + fatal_why_;
        }
        return true;
    }

    Db& db = *writer_;
    uint64_t lsn = lsn_ + 1, epoch = epoch_;
    proto::Out ops;
    uint32_t nops = 0;
    try {
        db.begin(true);
        for (auto& p : batch) {
            bool ok = true;
            for (const auto& c : p->conds) {
                if (!cond_holds(db, c)) {
                    ok = false;
                    break;
                }
            }
            if (!ok) {
                p->status = proto::CONFLICT;
                continue;
            }
            for (const auto& op : p->ops) {
                p->results.push_back(exec(db, op));
                proto::put_op(ops, op);
                nops++;
            }
        }
        if (nops == 0) {
            db.rollback();
            return true;
        }
        set_sys(db, lsn, epoch);
    } catch (const Error& e) {
        db.rollback();
        if (batch.size() > 1) return false;
        batch[0]->status = proto::ERR;
        batch[0]->code = e.code;
        batch[0]->msg = e.what();
        return true;
    }

    proto::Out payload;
    payload.u8(ENTRY_OPS);
    payload.u32(nops);
    payload.raw(ops.data().data(), ops.size());
    try {
        log_->append(lsn, epoch, payload.data());
    } catch (const Error& e) {
        db.rollback();
        if (e.code == Error::CORRUPT) set_fatal(e.what());
        for (auto& p : batch) {
            p->status = proto::ERR;
            p->code = Error::IO;
            p->msg = std::string("could not write the log: ") + e.what();
        }
        return true;
    }

    try {
        db.commit();
    } catch (const Error& e) {
        db.rollback();
        // the log already has it, so play it again from there
        try {
            db.begin(true);
            apply(db, payload.data(), lsn, epoch);
            db.commit();
        } catch (const Error& e2) {
            db.rollback();
            set_fatal(std::string("a logged write could not be applied: ") + e2.what());
            for (auto& p : batch) {
                if (p->status != proto::OK) continue;
                p->status = proto::ERR;
                p->code = Error::IO;
                p->msg = "the write is in the log and will be applied when astrad restarts";
            }
            return true;
        }
    }
    lsn_ = lsn;
    for (auto& p : batch) {
        if (p->status == proto::OK) p->lsn = lsn;
    }
    if (++commits_ % 64 == 0) prune_log();
    return true;
}

void Server::run_batch(std::vector<std::shared_ptr<Pending>>& batch) {
    if (try_batch(batch)) return;
    for (auto& p : batch) {
        std::vector<std::shared_ptr<Pending>> one{p};
        try_batch(one);
    }
}

void Server::writer_loop() {
    for (;;) {
        std::vector<std::shared_ptr<Pending>> batch;
        {
            std::unique_lock<std::mutex> l(qmu_);
            qcv_.wait(l, [&] { return stop_ || !queue_.empty(); });
            if (queue_.empty()) return;
            size_t bytes = 0;
            while (!queue_.empty() && batch.size() < BATCH_REQS) {
                const auto& p = queue_.front();
                if (!batch.empty() && bytes + p->bytes > BATCH_BYTES) break;
                bytes += p->bytes;
                batch.push_back(p);
                queue_.pop_front();
            }
        }
        try {
            run_batch(batch);
        } catch (const std::exception& e) {
            for (auto& p : batch) {
                p->status = proto::ERR;
                p->code = Error::IO;
                p->msg = e.what();
            }
        }
        {
            std::lock_guard<std::mutex> l(qmu_);
            for (auto& p : batch) p->done = true;
        }
        dcv_.notify_all();
    }
}

void Server::wait_replicas(uint64_t lsn) {
    std::unique_lock<std::mutex> l(rmu_);
    bool ok = rcv_.wait_for(l, std::chrono::milliseconds(cfg_.sync_timeout_ms), [&] {
        int n = 0;
        for (const auto& r : replicas_) {
            if (r.second.acked >= lsn) n++;
        }
        return n >= cfg_.sync_replicas || stop_;
    });
    l.unlock();
    if (!ok) {
        int64_t t = now_ms(), prev = last_warn_;
        if (t - prev > 10000 && last_warn_.compare_exchange_strong(prev, t))
            say("replicas did not confirm write " + std::to_string(lsn) + " in time, going on without them");
    }
}

void Server::err_reply(proto::Out& out, int code, const std::string& msg) {
    out = proto::Out();
    out.u8(proto::ERR);
    out.i32(code);
    out.str(msg.size() > 1000 ? msg.substr(0, 1000) : msg);
}

void Server::handle_write(proto::In& in, proto::Out& out) {
    auto p = std::make_shared<Pending>();
    uint32_t n = in.u32();
    if (n > proto::MAX_OPS) fail(Error::ARG, "more than 10000 writes in one transaction");
    p->ops.reserve(n);
    for (uint32_t i = 0; i < n; i++) {
        proto::Op op = proto::get_op(in);
        user_table(op.table);
        if (op.type == proto::OP_PUT || op.type == proto::OP_DEL) Db::check_key(op.key);
        p->bytes += op.table.size() + op.key.size() + op.value.size() + 16;
        p->ops.push_back(std::move(op));
    }
    uint32_t nc = in.u32();
    if (nc > proto::MAX_CONDS) fail(Error::ARG, "transaction read too many things to check");
    p->conds.reserve(nc);
    for (uint32_t i = 0; i < nc; i++) {
        proto::Cond c = proto::get_cond(in);
        if (c.type != proto::C_TABLES) user_table(c.table);
        if (c.type == proto::C_VALUE || c.type == proto::C_ABSENT) Db::check_key(c.key);
        if (c.type == proto::C_SCAN) {
            if (!c.start.empty()) Db::check_key(c.start);
            if (!c.end.empty()) Db::check_key(c.end);
            if (c.limit == 0 || c.limit > 100000) fail(Error::ARG, "bad scan limit");
        }
        p->conds.push_back(std::move(c));
    }
    in.end();

    if (role_ != proto::PRIMARY) {
        out.u8(proto::NOT_PRIMARY);
        return;
    }
    {
        std::unique_lock<std::mutex> l(qmu_);
        if (stop_) fail(Error::STATE, "server is shutting down");
        queue_.push_back(p);
        qcv_.notify_one();
        dcv_.wait(l, [&] { return p->done; });
    }
    if (p->status == proto::OK && p->lsn && cfg_.sync_replicas > 0) wait_replicas(p->lsn);

    switch (p->status) {
    case proto::OK:
        out.u8(proto::OK);
        out.u32(static_cast<uint32_t>(p->results.size()));
        for (uint8_t r : p->results) out.u8(r);
        break;
    case proto::CONFLICT:
    case proto::NOT_PRIMARY:
        out.u8(p->status);
        break;
    default:
        err_reply(out, p->code, p->msg);
    }
}

void Server::handle_read(net::Conn&, Db& db, proto::In& in, uint8_t type, proto::Out& out) {
    switch (type) {
    case proto::GET: {
        std::string t = in.str(MAX_TABLE), k = in.str(MAX_KEY), v;
        in.end();
        user_table(t);
        if (db.get(t, k, v)) {
            out.u8(proto::OK);
            out.str(v);
        } else {
            out.u8(proto::NOTFOUND);
        }
        break;
    }
    case proto::HAS: {
        std::string t = in.str(MAX_TABLE), k = in.str(MAX_KEY);
        in.end();
        user_table(t);
        out.u8(db.has(t, k) ? proto::OK : proto::NOTFOUND);
        break;
    }
    case proto::COUNT: {
        std::string t = in.str(MAX_TABLE);
        in.end();
        user_table(t);
        uint64_t n = db.count(t);
        out.u8(proto::OK);
        out.u64(n);
        break;
    }
    case proto::SCAN: {
        std::string t = in.str(MAX_TABLE), start = in.str(MAX_KEY), end = in.str(MAX_KEY);
        uint32_t limit = in.u32();
        uint8_t reverse = in.u8(), keys_only = in.u8();
        in.end();
        user_table(t);
        auto rows = db.scan(t, start, end, limit, reverse != 0, keys_only != 0);
        out.u8(proto::OK);
        out.u32(static_cast<uint32_t>(rows.size()));
        for (const auto& r : rows) {
            out.str(r.first);
            if (!keys_only) out.str(r.second);
        }
        break;
    }
    case proto::TABLES: {
        in.end();
        auto names = user_tables(db);
        out.u8(proto::OK);
        out.u32(static_cast<uint32_t>(names.size()));
        for (const auto& n : names) out.str(n);
        break;
    }
    default:
        fail(Error::ARG, "unknown request");
    }
}

void Server::status_reply(proto::Out& out) {
    out.u8(proto::OK);
    out.u8(role_);
    out.u64(epoch_);
    out.u64(lsn_);
    out.u64(log_->first());
    out.u64(log_->last());
    out.str(id_);
    out.u8(split_ ? 1 : 0);
    {
        std::lock_guard<std::mutex> l(fmu_);
        out.str(follow_);
    }
    std::lock_guard<std::mutex> l(rmu_);
    out.u32(static_cast<uint32_t>(replicas_.size()));
    for (const auto& r : replicas_) {
        out.str(r.second.peer);
        out.u64(r.second.acked);
    }
}

void Server::handle_admin(net::Conn&, uint8_t type, proto::In& in, proto::Out& out, uint8_t kind) {
    if (kind != proto::AUTH_ADMIN) fail(Error::BADKEY, "this needs the admin token");
    switch (type) {
    case proto::STATUS:
        in.end();
        status_reply(out);
        break;
    case proto::CHECK: {
        in.end();
        auto db = open_db(cfg_.db_path, false);
        CheckReport r = db->check();
        out.u8(proto::OK);
        out.u8(r.ok ? 1 : 0);
        for (uint64_t v : {r.pages, r.tree_pages, r.overflow_pages, r.freelist_pages, r.free_pages, r.leaked_pages,
                           r.tables, r.records, r.last_txn})
            out.u64(v);
        size_t n = std::min<size_t>(r.problems.size(), 1000);
        out.u32(static_cast<uint32_t>(n));
        for (size_t i = 0; i < n; i++) out.str(r.problems[i]);
        break;
    }
    case proto::BACKUP: {
        std::string path = in.str(4096);
        uint8_t has_key = in.u8();
        uint8_t key[32];
        if (has_key) in.raw(key, sizeof key);
        in.end();
        if (path.empty() || path[0] != '/' || path.find('\0') != std::string::npos)
            fail(Error::ARG, "backup path must be absolute");
        auto db = open_db(cfg_.db_path, false);
        try {
            db->backup(path, has_key ? key : cfg_.key);
        } catch (...) {
            secure_zero(key, sizeof key);
            throw;
        }
        secure_zero(key, sizeof key);
        out.u8(proto::OK);
        break;
    }
    case proto::PROMOTE: {
        in.end();
        uint64_t e = (role_ == proto::PRIMARY && !split_) ? epoch_.load() : promote();
        out.u8(proto::OK);
        out.u64(e);
        break;
    }
    default:
        fail(Error::ARG, "unknown request");
    }
}

bool Server::take_mem(int64_t n) {
    std::unique_lock<std::mutex> l(memmu_);
    if (!memcv_.wait_for(l, std::chrono::seconds(10), [&] { return mem_free_ >= n || stop_; }) || stop_) return false;
    mem_free_ -= n;
    return true;
}

void Server::give_mem(int64_t n) {
    if (!n) return;
    {
        std::lock_guard<std::mutex> l(memmu_);
        mem_free_ += n;
    }
    memcv_.notify_all();
}

void Server::serve_client(net::Conn& c, uint8_t kind) {
    Db* held = nullptr;
    int64_t held_at = 0;
    auto release = [&] {
        if (held) {
            pool_.give(held);
            held = nullptr;
        }
    };
    std::string req;
    try {
        while (!stop_) {
            int wait = cfg_.idle_timeout_ms;
            if (held) {
                int64_t left = cfg_.read_hold_ms - (now_ms() - held_at);
                if (left <= 0) break;   // the client sees the drop on its next call
                wait = static_cast<int>(std::min<int64_t>(left, wait));
            }
            if (!c.readable(wait)) {
                if (held) continue;
                break;
            }
            uint32_t len;
            if (!c.recv_len(len, proto::MAX_FRAME)) break;
            int64_t big = len > (1u << 20) ? static_cast<int64_t>(len) : 0;
            if (big && !take_mem(big)) break;   // the bytes are still in the pipe, so hang up
            struct Mem {
                Server* s;
                int64_t n;
                ~Mem() { s->give_mem(n); }
            } mem{this, big};
            c.recv_body(req, len);
            proto::Out out;
            try {
                proto::In in(req);
                uint8_t type = in.u8();
                switch (type) {
                case proto::GET:
                case proto::HAS:
                case proto::COUNT:
                case proto::SCAN:
                case proto::TABLES:
                    if (held) {
                        handle_read(c, *held, in, type, out);
                    } else {
                        Lease db(pool_, 10000);
                        handle_read(c, *db, in, type, out);
                    }
                    break;
                case proto::READ_BEGIN:
                    in.end();
                    if (held) fail(Error::STATE, "a read snapshot is already open");
                    held = pool_.take(10000);
                    held_at = now_ms();
                    try {
                        held->begin(false);
                    } catch (...) {
                        release();
                        throw;
                    }
                    out.u8(proto::OK);
                    break;
                case proto::READ_END:
                    in.end();
                    release();
                    out.u8(proto::OK);
                    break;
                case proto::WRITE:
                    handle_write(in, out);
                    break;
                case proto::STATUS:
                case proto::CHECK:
                case proto::BACKUP:
                case proto::PROMOTE:
                    handle_admin(c, type, in, out, kind);
                    break;
                default:
                    fail(Error::ARG, "unknown request");
                }
            } catch (const Error& e) {
                err_reply(out, e.code, e.what());
            } catch (const std::bad_alloc&) {
                err_reply(out, Error::NOMEM, "server is out of memory");
            }
            c.send(out.data());
            if (big) std::string().swap(req);
        }
    } catch (...) {
        release();
        throw;
    }
    release();
}

void Server::serve(net::Conn& c) {
    try {
        c.tls_accept(tls_server_);
        uint8_t kind = server_handshake(c, role_, epoch_, cfg_.tokens);
        c.set_timeout(30000);
        if (kind == proto::AUTH_REPLICA)
            serve_replica(c);
        else
            serve_client(c, kind);
    } catch (const Error& e) {
        if (e.code == Error::BADKEY) {
            int64_t t = now_ms(), prev = last_warn_;
            if (t - prev > 1000 && last_warn_.compare_exchange_strong(prev, t)) say("bad token from " + c.peer());
        }
    } catch (...) {
    }
}

void Server::accept_loop(const std::vector<int>& fds) {
    std::vector<pollfd> pfds(fds.size());
    for (size_t i = 0; i < fds.size(); i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
    }
    while (!stop_) {
        for (auto& p : pfds) p.revents = 0;
        int r = poll(pfds.data(), pfds.size(), 500);
        if (r <= 0) continue;
        for (auto& p : pfds) {
            if (!(p.revents & POLLIN)) continue;
            std::unique_ptr<net::Conn> c = net::accept_conn(p.fd, 10000);
            if (!c) continue;
            if (conns_.load() >= cfg_.max_conns) continue;   // dropped
            conns_++;
            net::Conn* raw = c.release();
            try {
                std::thread([this, raw] {
                    std::unique_ptr<net::Conn> own(raw);
                    {
                        std::lock_guard<std::mutex> l(cmu_);
                        live_.insert(raw);
                    }
                    if (!stop_) serve(*own);
                    {
                        std::lock_guard<std::mutex> l(cmu_);
                        live_.erase(raw);
                    }
                    own.reset();
                    // notify under the lock: once it is released the server may be gone
                    std::lock_guard<std::mutex> l(cmu_);
                    conns_--;
                    ccv_.notify_all();
                }).detach();
            } catch (...) {
                delete raw;
                std::lock_guard<std::mutex> l(cmu_);
                conns_--;
                ccv_.notify_all();
            }
        }
    }
}

}  // namespace astra
