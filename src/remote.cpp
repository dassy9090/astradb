#include "remote.h"

#include <algorithm>
#include <set>

#include "crypto.h"
#include "db.h"
#include "session.h"

namespace astra {

namespace {

constexpr size_t MAX_TXN_BYTES = proto::MAX_FRAME - (1u << 20);

bool in_range(const std::string& k, const std::string& start, const std::string& end) {
    if (!start.empty() && k < start) return false;
    if (!end.empty() && !(k < end)) return false;
    return true;
}

Error::Code code_of(int c) { return c < 0 && c >= Error::CONFLICT ? static_cast<Error::Code>(c) : Error::IO; }

}  // namespace

Remote::Remote(const RemoteOptions& opt) : opt_(opt) {
    if (opt_.servers.empty()) fail(Error::ARG, "no server given");
    if (opt_.token.size() < 32) fail(Error::ARG, "token is too short");
    bool need_tls = false;
    for (const auto& s : opt_.servers) {
        net::Addr a = net::parse_addr(s);
        if (!a.unix_sock && (opt_.tls || !net::is_loopback(a))) need_tls = true;
    }
    try {
        if (need_tls || !opt_.tls_ca.empty()) tls_ = net::client_tls(opt_.tls_ca);
        connect();
    } catch (...) {
        net::free_tls(tls_);
        secure_zero(&opt_.token[0], opt_.token.size());
        throw;
    }
}

Remote::~Remote() {
    end_snapshot();
    conn_.reset();
    net::free_tls(tls_);
    if (!opt_.token.empty()) secure_zero(&opt_.token[0], opt_.token.size());
}

void Remote::connect() {

    conn_.reset(); // clear 

    std::string why;
    
    for (const auto& s : opt_.servers) {
        try {
            net::Addr a = net::parse_addr(s);
            SSL_CTX* ctx = (!a.unix_sock && (opt_.tls || !net::is_loopback(a))) ? tls_ : nullptr;
            std::unique_ptr<net::Conn> c = net::dial(a, ctx, opt_.timeout_ms);
            uint8_t role;
            uint64_t epoch;
            client_handshake(*c, opt_.admin ? proto::AUTH_ADMIN : proto::AUTH_USER, opt_.token, role, epoch);
            if (role != proto::PRIMARY && !opt_.any_role) {
                why += s + " is a replica; ";
                continue;
            }
            conn_ = std::move(c);
            return;
        } catch (const Error& e) {
            if (e.code == Error::BADKEY) throw;
            why += s + ": " + e.what() + "; ";
        }
    }
    if (why.size() > 2) why.resize(why.size() - 2);
    fail(Error::IO, "could not reach a primary (" + why + ")");
}

void Remote::ensure_conn() {
    if (!conn_) connect();
}

proto::In Remote::call(const proto::Out& req, std::string& buf, uint8_t& status, bool retry) {
    uint8_t type = static_cast<uint8_t>(req.data()[0]);
    if (conn_ && conn_->closed_by_peer()) {
        // the server dropped us while idle; a snapshot we held is gone with it
        conn_.reset();
        bool had = snap_;
        snap_ = false;
        if (had && type != proto::WRITE) fail(Error::IO, "lost the server in the middle of a transaction");
    }
    for (int attempt = 0;; attempt++) {
        bool fresh = !conn_;
        ensure_conn();
        try {
            conn_->send(req.data());
            if (!conn_->recv(buf, proto::MAX_FRAME)) fail(Error::IO, "server closed the connection");
            break;
        } catch (const Error& e) {
            conn_.reset();
            snap_ = false;
            if (e.code != Error::IO || !retry || fresh || attempt > 0) throw;
        }
    }
    proto::In in(buf);
    status = in.u8();
    if (status == proto::ERR) {
        int code = in.i32();
        std::string msg = in.str(1000);
        throw Error(code_of(code), msg);
    }
    return in;
}

void Remote::check_name(const std::string& t) {
    Db::check_table_name(t);
    if (proto::reserved(t)) fail(Error::ARG, "table names starting with _astra are kept for the server");
}

void Remote::need_snapshot() {
    if (mode_ == NONE || snap_) return;
    proto::Out r;
    r.u8(proto::READ_BEGIN);
    std::string buf;
    uint8_t st;
    (void)call(r, buf, st, true);
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    snap_ = true;
}

void Remote::end_snapshot() noexcept {
    if (!snap_) return;
    snap_ = false;
    if (!conn_) return;
    try {
        proto::Out r;
        r.u8(proto::READ_END);
        std::string buf;
        conn_->send(r.data());
        if (!conn_->recv(buf, 1024)) conn_.reset();
    } catch (...) {
        conn_.reset();
    }
}

void Remote::clear_txn() noexcept {
    mode_ = NONE;
    buf_.clear();
    ops_.clear();
    conds_.clear();
    base_.clear();
    table_base_.clear();
    ops_bytes_ = 0;
}

void Remote::add_op(proto::Op op) {
    size_t sz = op.table.size() + op.key.size() + op.value.size() + 16;
    if (ops_.size() >= proto::MAX_OPS) fail(Error::ARG, "more than 10000 writes in one transaction");
    if (ops_bytes_ + sz > MAX_TXN_BYTES) fail(Error::ARG, "transaction is over 79 MB");
    ops_.push_back(std::move(op));
    ops_bytes_ += sz;
}

void Remote::add_cond(proto::Cond c) {
    if (mode_ != WRITE) return;
    if (conds_.size() >= proto::MAX_CONDS) fail(Error::ARG, "transaction read too many things");
    conds_.push_back(std::move(c));
}

void Remote::begin(bool write) {
    if (mode_ != NONE) fail(Error::STATE, "a transaction is already open");
    clear_txn();
    mode_ = write ? WRITE : READ;
}

void Remote::commit() {
    if (mode_ == NONE) fail(Error::STATE, "no transaction is open");
    if (mode_ == WRITE && !ops_.empty()) {
        proto::Out r;
        r.u8(proto::WRITE);
        r.u32(static_cast<uint32_t>(ops_.size()));
        for (const auto& op : ops_) proto::put_op(r, op);
        r.u32(static_cast<uint32_t>(conds_.size()));
        for (const auto& c : conds_) proto::put_cond(r, c);
        std::string buf;
        uint8_t st = proto::ERR;
        try {
            try {
                call(r, buf, st, false);
            } catch (const Error& e) {
                if (e.code == Error::IO && !conn_)
                    throw Error(Error::IO, std::string("lost the server while committing, the write may or may not "
                                                       "have gone through: ") + e.what());
                throw;
            }
            if (st == proto::CONFLICT)
                fail(Error::CONFLICT, "another write changed what this transaction read; run it again");
            if (st == proto::NOT_PRIMARY) {
                conn_.reset();
                snap_ = false;
                fail(Error::BUSY, "that server is no longer the primary, nothing was written");
            }
            if (st != proto::OK) fail(Error::IO, "unexpected reply");
        } catch (...) {
            end_snapshot();
            clear_txn();
            throw;
        }
    }
    end_snapshot();
    clear_txn();
}

void Remote::rollback() noexcept {
    end_snapshot();
    clear_txn();
}

void Remote::write_now(const proto::Op& op, uint8_t* result) {
    proto::Out r;
    r.u8(proto::WRITE);
    r.u32(1);
    proto::put_op(r, op);
    r.u32(0);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, false);
    if (st == proto::NOT_PRIMARY) {
        conn_.reset();
        fail(Error::BUSY, "that server is no longer the primary, nothing was written");
    }
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    uint32_t n = in.u32();
    if (n != 1) fail(Error::IO, "unexpected reply");
    uint8_t res = in.u8();
    in.end();
    if (result) *result = res;
}

// ---- server reads; in a write transaction each one is remembered for the commit check

bool Remote::srv_get(const std::string& t, const std::string& k, std::string* out) {
    need_snapshot();
    proto::Out r;
    r.u8(out ? proto::GET : proto::HAS);
    r.str(t);
    r.str(k);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, !snap_);
    bool found = st == proto::OK;
    if (!found && st != proto::NOTFOUND) fail(Error::IO, "unexpected reply");
    if (found && out) *out = in.str(MAX_VALUE);
    in.end();

    if (mode_ == WRITE) {
        auto key = std::make_pair(t, k);
        auto it = base_.find(key);
        int want = !found ? 0 : out ? 2 : 1;
        if (it == base_.end() || (want == 2 && it->second == 1)) {
            proto::Cond c;
            c.table = t;
            c.key = k;
            if (found) {
                c.type = proto::C_VALUE;
                if (out) c.hash = net::sha256(*out);
            } else {
                c.type = proto::C_ABSENT;
            }
            add_cond(std::move(c));
            base_[key] = want;
        }
    }
    return found;
}

bool Remote::base_has(const std::string& t, const std::string& k) {
    auto it = base_.find(std::make_pair(t, k));
    if (it != base_.end()) return it->second > 0;
    return srv_get(t, k, nullptr);
}

bool Remote::visible_has(const std::string& t, const std::string& k) {
    auto it = buf_.find(t);
    if (it != buf_.end()) {
        auto r = it->second.rows.find(k);
        if (r != it->second.rows.end()) return r->second.live;
        if (it->second.reset) return false;
    }
    return base_has(t, k);
}

std::vector<std::string> Remote::srv_tables() {
    need_snapshot();
    proto::Out r;
    r.u8(proto::TABLES);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, !snap_);
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    uint32_t n = in.u32();
    std::vector<std::string> names;
    for (uint32_t i = 0; i < n; i++) names.push_back(in.str(MAX_TABLE));
    in.end();
    return names;
}

bool Remote::srv_table_exists(const std::string& t) {
    auto it = table_base_.find(t);
    if (it != table_base_.end()) return it->second;
    auto names = srv_tables();
    bool yes = std::find(names.begin(), names.end(), t) != names.end();
    proto::Cond c;
    c.type = proto::C_TABLE;
    c.table = t;
    c.count = yes ? 1 : 0;
    add_cond(std::move(c));
    table_base_[t] = yes;
    return yes;
}

uint64_t Remote::srv_count(const std::string& t) {
    need_snapshot();
    proto::Out r;
    r.u8(proto::COUNT);
    r.str(t);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, !snap_);
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    uint64_t n = in.u64();
    in.end();
    proto::Cond c;
    c.type = proto::C_COUNT;
    c.table = t;
    c.count = n;
    add_cond(std::move(c));
    return n;
}

std::vector<KV> Remote::srv_scan(const std::string& t, const std::string& start, const std::string& end,
                                 uint32_t limit, bool reverse, bool keys_only) {
    need_snapshot();
    proto::Out r;
    r.u8(proto::SCAN);
    r.str(t);
    r.str(start);
    r.str(end);
    r.u32(limit);
    r.u8(reverse ? 1 : 0);
    r.u8(keys_only ? 1 : 0);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, !snap_);
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    uint32_t n = in.u32();
    if (n > limit) fail(Error::IO, "server sent too many rows");
    std::vector<KV> rows;
    rows.reserve(n);
    for (uint32_t i = 0; i < n; i++) {
        std::string k = in.str(MAX_KEY);
        std::string v = keys_only ? std::string() : in.str(MAX_VALUE);
        rows.emplace_back(std::move(k), std::move(v));
    }
    in.end();
    if (mode_ == WRITE) {
        std::string acc;
        for (const auto& row : rows) proto::hash_item(acc, row.first, keys_only ? nullptr : &row.second);
        proto::Cond c;
        c.type = proto::C_SCAN;
        c.table = t;
        c.start = start;
        c.end = end;
        c.limit = limit;
        c.reverse = reverse ? 1 : 0;
        c.keys_only = keys_only ? 1 : 0;
        c.hash = net::sha256(acc);
        add_cond(std::move(c));
    }
    return rows;
}

// ---- public calls

bool Remote::get(const std::string& table, const std::string& key, std::string& out) {
    check_name(table);
    Db::check_key(key);
    if (mode_ == WRITE) {
        auto it = buf_.find(table);
        if (it != buf_.end()) {
            auto r = it->second.rows.find(key);
            if (r != it->second.rows.end()) {
                if (!r->second.live) return false;
                out = r->second.value;
                return true;
            }
            if (it->second.reset) return false;
        }
    }
    return srv_get(table, key, &out);
}

bool Remote::has(const std::string& table, const std::string& key) {
    check_name(table);
    Db::check_key(key);
    if (mode_ == WRITE) return visible_has(table, key);
    return srv_get(table, key, nullptr);
}

void Remote::put(const std::string& table, const std::string& key, const std::string& value) {
    check_name(table);
    Db::check_key(key);
    if (value.size() > MAX_VALUE) fail(Error::ARG, "value is over 16 MB");
    proto::Op op;
    op.type = proto::OP_PUT;
    op.table = table;
    op.key = key;
    op.value = value;
    if (mode_ == READ) fail(Error::STATE, "this transaction is read only");
    if (mode_ == NONE) {
        write_now(op, nullptr);
        return;
    }
    add_op(std::move(op));
    TableBuf& tb = buf_[table];
    Row& row = tb.rows[key];
    row.live = true;
    row.value = value;
    tb.exists = 1;
}

bool Remote::del(const std::string& table, const std::string& key) {
    check_name(table);
    Db::check_key(key);
    proto::Op op;
    op.type = proto::OP_DEL;
    op.table = table;
    op.key = key;
    if (mode_ == READ) fail(Error::STATE, "this transaction is read only");
    if (mode_ == NONE) {
        uint8_t res = 0;
        write_now(op, &res);
        return res != 0;
    }
    bool existed = visible_has(table, key);
    add_op(std::move(op));
    Row& row = buf_[table].rows[key];
    row.live = false;
    row.value.clear();
    return existed;
}

uint64_t Remote::count(const std::string& table) {
    check_name(table);
    if (mode_ != WRITE) return srv_count(table);
    auto it = buf_.find(table);
    if (it == buf_.end()) return srv_count(table);
    TableBuf& tb = it->second;
    int64_t n = tb.reset ? 0 : static_cast<int64_t>(srv_count(table));
    for (const auto& r : tb.rows) {
        bool before = !tb.reset && base_has(table, r.first);
        if (r.second.live && !before) n++;
        if (!r.second.live && before) n--;
    }
    return n < 0 ? 0 : static_cast<uint64_t>(n);
}

std::vector<KV> Remote::scan(const std::string& table, const std::string& start, const std::string& end, size_t limit,
                             bool reverse, bool keys_only) {
    check_name(table);
    if (!start.empty()) Db::check_key(start);
    if (!end.empty()) Db::check_key(end);
    if (limit == 0 || limit > 100000) fail(Error::ARG, "limit must be 1 to 100000");
    if (mode_ != WRITE) return srv_scan(table, start, end, static_cast<uint32_t>(limit), reverse, keys_only);

    auto it = buf_.find(table);
    std::vector<std::pair<std::string, const Row*>> mine;
    if (it != buf_.end()) {
        for (const auto& r : it->second.rows) {
            if (in_range(r.first, start, end)) mine.emplace_back(r.first, &r.second);
        }
    }
    bool empty_range = !start.empty() && !end.empty() && !(start < end);
    if (mine.empty() && (it == buf_.end() || !it->second.reset))
        return srv_scan(table, start, end, static_cast<uint32_t>(limit), reverse, keys_only);

    std::map<std::string, std::string> merged;
    bool cut = false;
    std::string edge;
    if ((it == buf_.end() || !it->second.reset) && !empty_range) {
        size_t want = std::min<size_t>(limit + mine.size(), 100000);
        auto rows = srv_scan(table, start, end, static_cast<uint32_t>(want), reverse, keys_only);
        if (rows.size() == want && !rows.empty()) {
            cut = true;
            edge = rows.back().first;
        }
        for (auto& r : rows) merged.emplace(std::move(r.first), std::move(r.second));
    }
    for (const auto& m : mine) {
        // past the last row the server sent, there may be rows we never saw
        if (cut && (reverse ? m.first < edge : edge < m.first)) continue;
        if (m.second->live)
            merged[m.first] = keys_only ? std::string() : m.second->value;
        else
            merged.erase(m.first);
    }

    std::vector<KV> out;
    if (reverse) {
        for (auto r = merged.rbegin(); r != merged.rend() && out.size() < limit; ++r) out.emplace_back(r->first, r->second);
    } else {
        for (auto r = merged.begin(); r != merged.end() && out.size() < limit; ++r) out.emplace_back(r->first, r->second);
    }
    return out;
}

std::vector<std::string> Remote::tables() {
    auto names = srv_tables();
    if (mode_ != WRITE) return names;
    std::string acc;
    for (const auto& n : names) proto::hash_item(acc, n, nullptr);
    proto::Cond c;
    c.type = proto::C_TABLES;
    c.hash = net::sha256(acc);
    add_cond(std::move(c));

    std::set<std::string> all(names.begin(), names.end());
    for (const auto& b : buf_) {
        if (b.second.exists == 1) all.insert(b.first);
        if (b.second.exists == 0) all.erase(b.first);
    }
    return std::vector<std::string>(all.begin(), all.end());
}

void Remote::create_table(const std::string& table) {
    check_name(table);
    proto::Op op;
    op.type = proto::OP_CREATE;
    op.table = table;
    if (mode_ == READ) fail(Error::STATE, "this transaction is read only");
    if (mode_ == NONE) {
        write_now(op, nullptr);
        return;
    }
    add_op(std::move(op));
    buf_[table].exists = 1;
}

bool Remote::drop(const std::string& table) {
    check_name(table);
    proto::Op op;
    op.type = proto::OP_DROP;
    op.table = table;
    if (mode_ == READ) fail(Error::STATE, "this transaction is read only");
    if (mode_ == NONE) {
        uint8_t res = 0;
        write_now(op, &res);
        return res != 0;
    }
    TableBuf& tb = buf_[table];
    bool existed = tb.exists != -1 ? tb.exists == 1 : srv_table_exists(table);
    add_op(std::move(op));
    tb.reset = true;
    tb.rows.clear();
    tb.exists = 0;
    return existed;
}

CheckReport Remote::check() {
    if (mode_ != NONE) fail(Error::STATE, "finish the transaction first");
    proto::Out r;
    r.u8(proto::CHECK);
    std::string buf;
    uint8_t st;
    proto::In in = call(r, buf, st, true);
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    CheckReport rep;
    rep.ok = in.u8() != 0;
    rep.pages = in.u64();
    rep.tree_pages = in.u64();
    rep.overflow_pages = in.u64();
    rep.freelist_pages = in.u64();
    rep.free_pages = in.u64();
    rep.leaked_pages = in.u64();
    rep.tables = in.u64();
    rep.records = in.u64();
    rep.last_txn = in.u64();
    uint32_t n = in.u32();
    for (uint32_t i = 0; i < n; i++) rep.problems.push_back(in.str(4096));
    in.end();
    return rep;
}

void Remote::backup(const std::string& path, const uint8_t new_key[32]) {
    if (mode_ != NONE) fail(Error::STATE, "finish the transaction first");
    proto::Out r;
    r.u8(proto::BACKUP);
    r.str(path);
    r.u8(new_key ? 1 : 0);
    if (new_key) r.raw(new_key, 32);
    std::string buf;
    uint8_t st = proto::ERR;
    try {
        call(r, buf, st, false);
    } catch (...) {
        secure_zero(&r.data()[0], r.size());
        throw;
    }
    secure_zero(&r.data()[0], r.size());
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
}

}  // namespace astra
