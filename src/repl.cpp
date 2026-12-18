#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "server.h"

namespace astra {

namespace {

const std::string SYS = "_astra.sys";
constexpr size_t ROWS_CHUNK = 4u << 20;
constexpr size_t APPLY_BYTES = 32u << 20;

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint8_t expect_ok(proto::In& in) {
    uint8_t s = in.u8();
    if (s == proto::ERR) {
        int code = in.i32();
        std::string msg = in.str(1000);
        throw Error(code < 0 && code >= Error::CONFLICT ? static_cast<Error::Code>(code) : Error::IO, msg);
    }
    if (s == proto::NOT_PRIMARY) fail(Error::STATE, "that server is not the primary");
    if (s != proto::OK) fail(Error::IO, "unexpected reply");
    return s;
}

void sync_parent(const std::string& path) {
    std::string dir = path.substr(0, path.find_last_of('/') + 1);
    if (dir.empty()) dir = ".";
    int d = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (d >= 0) {
        ::fsync(d);
        ::close(d);
    }
}

}  // namespace

// ---- primary side

void Server::send_snapshot(net::Conn& c, uint64_t& lsn) {
    auto db = open_db(cfg_.db_path, false);
    db->begin(false);
    try {
        std::string v;
        uint64_t slsn = 0, sep = 1;
        if (db->get(SYS, "lsn", v)) {
            if (v.size() != 8) corrupt("bad lsn record");
            slsn = get64(reinterpret_cast<const uint8_t*>(v.data()));
        }
        if (db->get(SYS, "epoch", v)) {
            if (v.size() != 8) corrupt("bad epoch record");
            sep = get64(reinterpret_cast<const uint8_t*>(v.data()));
        }
        proto::Out h;
        h.u8(proto::SNAPSHOT);
        h.u64(slsn);
        h.u64(sep);
        c.send(h.data());

        for (const auto& t : user_tables(*db)) {
            proto::Out tt;
            tt.u8(proto::SNAP_TABLE);
            tt.str(t);
            c.send(tt.data());

            proto::Out rows;
            uint32_t n = 0;
            auto flush = [&] {
                if (!n) return;
                proto::Out f;
                f.u8(proto::SNAP_ROWS);
                f.u32(n);
                f.raw(rows.data().data(), rows.size());
                c.send(f.data());
                rows = proto::Out();
                n = 0;
            };
            db->each(t, [&](const std::string& k, const std::string& val) {
                rows.str(k);
                rows.str(val);
                n++;
                if (rows.size() >= ROWS_CHUNK) flush();
                return !stop_.load();
            });
            flush();
            if (stop_) fail(Error::STATE, "server is shutting down");
        }
        proto::Out e;
        e.u8(proto::SNAP_END);
        c.send(e.data());
        db->commit();
        lsn = slsn;
    } catch (...) {
        db->rollback();
        throw;
    }
}

void Server::serve_replica(net::Conn& c) {
    std::string req;
    if (!c.recv(req, 1024)) return;
    proto::In in(req);
    uint8_t type = in.u8();
    if (type == proto::STATUS) {
        in.end();
        proto::Out out;
        status_reply(out);
        c.send(out.data());
        return;
    }
    if (type != proto::SUBSCRIBE) fail(Error::ARG, "replicas may only subscribe");
    uint64_t have = in.u64(), have_epoch = in.u64();
    in.end();

    if (role_ != proto::PRIMARY) {
        proto::Out o;
        o.u8(proto::NOT_PRIMARY);
        c.send(o.data());
        return;
    }

    // a new replica always starts from a full copy: the file may hold rows
    // from before astrad ever ran, and those are in no log
    uint64_t ep = 0;
    bool stream = have > 0 && have <= lsn_.load() && log_->epoch_of(have, ep) && ep == have_epoch;

    uint64_t id;
    {
        std::lock_guard<std::mutex> l(rmu_);
        id = next_replica_++;
        Replica r;
        r.peer = c.peer();
        r.acked = stream ? have : 0;
        replicas_[id] = r;
    }
    struct Drop {
        Server* s;
        uint64_t id;
        ~Drop() {
            std::lock_guard<std::mutex> l(s->rmu_);
            s->replicas_.erase(id);
        }
    } drop{this, id};

    proto::Out o;
    o.u8(proto::OK);
    o.u8(stream ? 0 : 1);
    c.send(o.data());
    say("replica " + c.peer() + (stream ? " following from " + std::to_string(have + 1) : " needs a full copy"));

    uint64_t next = have + 1;
    if (!stream) {
        uint64_t at = 0;
        send_snapshot(c, at);
        next = at + 1;
    }

    uint64_t acked = next - 1;
    int64_t last_sent = now_ms();
    std::string msg, payload;
    while (!stop_ && role_ == proto::PRIMARY) {
        while (c.readable(0)) {
            if (!c.recv(msg, 64)) return;
            proto::In a(msg);
            if (a.u8() != proto::ACK) fail(Error::ARG, "replica sent something odd");
            uint64_t got = a.u64();
            a.end();
            if (got >= next) fail(Error::ARG, "replica acked a write it was never sent");
            acked = got;
            {
                std::lock_guard<std::mutex> l(rmu_);
                replicas_[id].acked = got;
            }
            rcv_.notify_all();
        }

        if (next <= log_->last()) {
            uint64_t e;
            if (!log_->read(next, e, payload)) {
                say("replica " + c.peer() + " fell behind the kept log, it will get a full copy");
                return;
            }
            proto::Out f;
            f.u8(proto::ENTRY);
            f.u64(next);
            f.u64(e);
            f.str(payload);
            c.send(f.data());
            next++;
            last_sent = now_ms();
            continue;
        }
        if (acked + 1 < next) {
            c.readable(2);
            continue;
        }
        log_->wait_past(next - 1, 1000);
        if (now_ms() - last_sent >= 1000) {
            proto::Out hb;
            hb.u8(proto::HEARTBEAT);
            hb.u64(lsn_);
            c.send(hb.data());
            last_sent = now_ms();
        }
    }
}

// ---- replica side

void Server::load_snapshot(net::Conn& c, uint64_t lsn, uint64_t epoch) {
    std::string tmp = cfg_.db_path + ".resync";
    ::unlink(tmp.c_str());
    ::unlink((tmp + "-readers").c_str());
    say("copying the whole database from the primary");
    {
        Options o;
        o.create = true;
        o.must_create = true;
        o.timeout_ms = 10000;
        std::unique_ptr<Db> ndb(new Db(tmp, cfg_.key, o));
        std::string msg, table;
        size_t pending = 0;
        uint64_t rows = 0;
        ndb->begin(true);
        try {
            for (;;) {
                if (stop_) fail(Error::STATE, "server is shutting down");
                if (!c.recv(msg, proto::MAX_FRAME + 64)) fail(Error::IO, "primary closed during the copy");
                proto::In in(msg);
                uint8_t type = in.u8();
                if (type == proto::SNAP_END) {
                    in.end();
                    break;
                }
                if (type == proto::SNAP_TABLE) {
                    table = in.str(MAX_TABLE);
                    in.end();
                    Db::check_table_name(table);
                    if (proto::reserved(table)) fail(Error::ARG, "primary sent a server table");
                    ndb->create_table(table);
                    continue;
                }
                if (type != proto::SNAP_ROWS || table.empty()) fail(Error::ARG, "primary sent something odd");
                uint32_t n = in.u32();
                for (uint32_t i = 0; i < n; i++) {
                    std::string k = in.str(MAX_KEY), v = in.str(MAX_VALUE);
                    pending += k.size() + v.size();
                    ndb->put(table, k, v);
                    rows++;
                }
                in.end();
                if (pending >= APPLY_BYTES) {
                    ndb->commit();
                    ndb->begin(true);
                    pending = 0;
                }
            }
            set_sys(*ndb, lsn, epoch);
            ndb->put(SYS, "role", std::string(1, static_cast<char>(proto::REPLICA)));
            ndb->commit();
        } catch (...) {
            ndb->rollback();
            ndb.reset();
            ::unlink(tmp.c_str());
            ::unlink((tmp + "-readers").c_str());
            throw;
        }
        say("copied " + std::to_string(rows) + " rows");
    }

    std::lock_guard<std::mutex> l(wmu_);
    if (role_ != proto::REPLICA) {
        ::unlink(tmp.c_str());
        ::unlink((tmp + "-readers").c_str());
        fail(Error::STATE, "promoted during the copy");
    }
    pool_.drain();
    writer_.reset();
    int rc = std::rename(tmp.c_str(), cfg_.db_path.c_str());
    int err = errno;
    ::unlink((tmp + "-readers").c_str());
    if (rc == 0) sync_parent(cfg_.db_path);
    try {
        writer_ = open_db(cfg_.db_path, false);
        pool_.fill(cfg_.db_path, cfg_.key, cfg_.read_handles);
    } catch (const std::exception& e) {
        set_fatal(std::string("could not reopen the database after a copy: ") + e.what());
        throw;
    }
    if (rc != 0) fail(Error::IO, std::string("could not swap in the copy: ") + std::strerror(err));
    lsn_ = lsn;
    epoch_ = epoch;
    log_->reset(lsn + 1);
}

void Server::follow_once(const std::string& addr) {
    std::unique_ptr<net::Conn> c = net::dial(net::parse_addr(addr), tls_client_, 10000);
    uint8_t prole;
    uint64_t pepoch;
    client_handshake(*c, proto::AUTH_REPLICA, cfg_.tokens.replica, prole, pepoch);
    if (prole != proto::PRIMARY) fail(Error::STATE, addr + " is not a primary");

    {
        std::lock_guard<std::mutex> l(fmu_);
        if (follow_ != addr || role_ != proto::REPLICA) return;
        follow_conn_ = c.get();
    }
    struct Unhook {
        Server* s;
        ~Unhook() {
            std::lock_guard<std::mutex> l(s->fmu_);
            s->follow_conn_ = nullptr;
        }
    } unhook{this};

    proto::Out sub;
    sub.u8(proto::SUBSCRIBE);
    sub.u64(lsn_);
    sub.u64(epoch_);
    c->send(sub.data());

    std::string msg;
    if (!c->recv(msg, 1024)) fail(Error::IO, "primary closed the connection");
    {
        proto::In in(msg);
        expect_ok(in);
        uint8_t mode = in.u8();
        in.end();
        if (mode == 1) {
            if (!c->recv(msg, 64)) fail(Error::IO, "primary closed the connection");
            proto::In h(msg);
            if (h.u8() != proto::SNAPSHOT) fail(Error::ARG, "expected a snapshot");
            uint64_t slsn = h.u64(), sep = h.u64();
            h.end();
            load_snapshot(*c, slsn, sep);
            proto::Out ack;
            ack.u8(proto::ACK);
            ack.u64(lsn_);
            c->send(ack.data());
        }
    }
    say("following " + addr + " from " + std::to_string(lsn_ + 1));

    {
        std::lock_guard<std::mutex> l(wmu_);
        if (log_->last() != lsn_) log_->reset(lsn_ + 1);
    }

    struct Item {
        uint64_t lsn, epoch;
        std::string payload;
    };
    std::vector<Item> batch;
    while (!stop_) {
        {
            std::lock_guard<std::mutex> l(fmu_);
            if (follow_ != addr || role_ != proto::REPLICA) return;
        }
        if (!c->readable(15000)) fail(Error::IO, "primary went quiet");

        batch.clear();
        size_t bytes = 0;
        uint64_t expect = lsn_ + 1;
        do {
            if (!c->recv(msg, proto::MAX_FRAME + 64)) fail(Error::IO, "primary closed the connection");
            proto::In in(msg);
            uint8_t type = in.u8();
            if (type == proto::HEARTBEAT) {
                in.u64();
                in.end();
                continue;
            }
            if (type != proto::ENTRY) fail(Error::ARG, "primary sent something odd");
            Item it;
            it.lsn = in.u64();
            it.epoch = in.u64();
            it.payload = in.str(proto::MAX_FRAME);
            in.end();
            if (it.lsn != expect) fail(Error::ARG, "primary skipped a write");
            expect++;
            bytes += it.payload.size();
            batch.push_back(std::move(it));
        } while (batch.size() < 1000 && bytes < APPLY_BYTES && c->readable(0));
        if (batch.empty()) continue;

        {
            std::lock_guard<std::mutex> l(wmu_);
            if (role_ != proto::REPLICA) return;
            for (const auto& it : batch) log_->append(it.lsn, it.epoch, it.payload, false);
            log_->flush();
            writer_->begin(true);
            try {
                for (const auto& it : batch) apply(*writer_, it.payload, it.lsn, it.epoch);
                writer_->commit();
            } catch (...) {
                writer_->rollback();
                set_fatal("could not apply a write from the primary");
                throw;
            }
            lsn_ = batch.back().lsn;
            epoch_ = batch.back().epoch;
            if (++commits_ % 64 == 0) prune_log();
        }
        proto::Out ack;
        ack.u8(proto::ACK);
        ack.u64(lsn_);
        c->send(ack.data());
    }
}

void Server::follow_loop() {
    while (!stop_) {
        std::string target;
        {
            std::unique_lock<std::mutex> l(fmu_);
            fcv_.wait_for(l, std::chrono::seconds(1),
                          [&] { return stop_ || (role_ == proto::REPLICA && !follow_.empty()); });
            if (stop_) return;
            if (role_ != proto::REPLICA || follow_.empty() || fatal_) continue;
            target = follow_;
        }
        try {
            follow_once(target);
        } catch (const std::exception& e) {
            if (!stop_) say("replication from " + target + " stopped: " + e.what());
        }
        std::unique_lock<std::mutex> l(fmu_);
        fcv_.wait_for(l, std::chrono::seconds(1), [&] { return stop_.load(); });
    }
}

// ---- peers and failover

bool Server::peer_status(const std::string& addr, uint8_t& role, uint64_t& epoch, uint64_t& lsn) {
    try {
        std::unique_ptr<net::Conn> c = net::dial(net::parse_addr(addr), tls_client_, 3000);
        uint8_t r;
        uint64_t e;
        client_handshake(*c, proto::AUTH_REPLICA, cfg_.tokens.replica, r, e);
        proto::Out q;
        q.u8(proto::STATUS);
        c->send(q.data());
        std::string msg;
        if (!c->recv(msg, 1u << 20)) return false;
        proto::In in(msg);
        expect_ok(in);
        role = in.u8();
        epoch = in.u64();
        lsn = in.u64();
        in.u64();
        in.u64();
        std::string id = in.str(64);
        if (id == id_) return false;   // that is us
        return role == proto::PRIMARY || role == proto::REPLICA;
    } catch (...) {
        return false;
    }
}

void Server::demote(const std::string& to) {
    {
        std::lock_guard<std::mutex> l(wmu_);
        if (role_ != proto::PRIMARY) return;
        role_ = proto::REPLICA;
        split_ = false;
        try {
            persist_role();
        } catch (const std::exception& e) {
            say(std::string("could not save the new role: ") + e.what());
        }
    }
    {
        std::lock_guard<std::mutex> l(fmu_);
        follow_ = to;
    }
    fcv_.notify_all();
    log_->wake();
    say(to + " is primary in a newer epoch, this server now follows it");
}

uint64_t Server::promote() {
    uint64_t top = epoch_;
    for (const auto& p : cfg_.peers) {
        uint8_t r;
        uint64_t e, l;
        if (peer_status(p, r, e, l)) top = std::max(top, e);
    }
    {
        std::lock_guard<std::mutex> l(fmu_);
        follow_.clear();
        if (follow_conn_) follow_conn_->shutdown();
    }
    std::lock_guard<std::mutex> l(wmu_);
    if (fatal_) fail(Error::STATE, "cannot promote: " + fatal_why_);
    uint64_t ne = top + 1, lsn = lsn_ + 1;
    if (log_->last() != lsn_) log_->reset(lsn_ + 1);
    std::string payload(1, '\x02');
    writer_->begin(true);
    try {
        set_sys(*writer_, lsn, ne);
        writer_->put(SYS, "role", std::string(1, static_cast<char>(proto::PRIMARY)));
        log_->append(lsn, ne, payload);
        writer_->commit();
    } catch (...) {
        writer_->rollback();
        throw;
    }
    lsn_ = lsn;
    epoch_ = ne;
    role_ = proto::PRIMARY;
    split_ = false;
    say("promoted to primary, epoch " + std::to_string(ne));
    return ne;
}

void Server::peer_loop() {
    bool first = true;
    bool warned = false;
    while (!stop_) {
        if (!first) {
            std::unique_lock<std::mutex> l(fmu_);
            fcv_.wait_for(l, std::chrono::seconds(3), [&] { return stop_.load(); });
            if (stop_) return;
        }
        first = false;
        if (cfg_.peers.empty()) continue;

        std::string best;
        uint64_t best_epoch = 0;
        for (const auto& p : cfg_.peers) {
            uint8_t r;
            uint64_t e, l;
            if (!peer_status(p, r, e, l) || r != proto::PRIMARY) continue;
            if (e > best_epoch) {
                best = p;
                best_epoch = e;
            }
        }

        if (role_ == proto::PRIMARY) {
            if (!best.empty() && best_epoch > epoch_) {
                demote(best);
            } else if (!best.empty() && best_epoch == epoch_) {
                if (!split_) say("another primary in the same epoch at " + best + ", writes are held until one is promoted");
                split_ = true;
            } else {
                split_ = false;
            }
            continue;
        }

        if (best.empty() || best_epoch < epoch_) {
            if (!warned) say("no primary found among the peers yet");
            warned = true;
            continue;
        }
        warned = false;
        std::lock_guard<std::mutex> l(fmu_);
        if (follow_ != best) {
            follow_ = best;
            if (follow_conn_) follow_conn_->shutdown();
            fcv_.notify_all();
        }
    }
}

void Server::prune_log() {
    uint64_t keep_from = lsn_ + 1;
    {
        std::lock_guard<std::mutex> l(rmu_);
        for (const auto& r : replicas_) keep_from = std::min(keep_from, r.second.acked + 1);
    }
    log_->prune(cfg_.log_keep_bytes, keep_from);
    if (log_->bytes() > cfg_.log_keep_bytes * 4) log_->prune(cfg_.log_keep_bytes, UINT64_MAX);
}

// ---- lifecycle

void Server::run() {
    std::vector<int> fds;
    std::vector<std::string> socks;
    try {
        for (const auto& s : cfg_.listen) {
            net::Addr a = net::parse_addr(s);
            if (!a.unix_sock && !tls_server_ && !net::is_loopback(a))
                fail(Error::ARG, "listening on " + s + " needs tls_cert and tls_key");
            fds.push_back(net::listen_on(a));
            if (a.unix_sock) socks.push_back(a.path);
        }
    } catch (...) {
        for (int fd : fds) ::close(fd);
        throw;
    }

    say(std::string("ready as ") + (role_ == proto::PRIMARY ? "primary" : "replica") + ", epoch " +
        std::to_string(epoch_) + ", at write " + std::to_string(lsn_));
    std::thread writer([this] { writer_loop(); });
    std::thread follower([this] { follow_loop(); });
    std::thread peers([this] { peer_loop(); });

    accept_loop(fds);

    for (int fd : fds) ::close(fd);
    for (const auto& p : socks) ::unlink(p.c_str());
    {
        std::lock_guard<std::mutex> l(cmu_);
        for (net::Conn* c : live_) c->shutdown();
    }
    {
        std::lock_guard<std::mutex> l(fmu_);
        if (follow_conn_) follow_conn_->shutdown();
    }
    qcv_.notify_all();
    fcv_.notify_all();
    rcv_.notify_all();
    log_->wake();
    writer.join();
    follower.join();
    peers.join();
    std::unique_lock<std::mutex> l(cmu_);
    ccv_.wait(l, [&] { return conns_.load() == 0; });
    say("stopped");
}

void Server::stop() noexcept {
    stop_ = true;
    qcv_.notify_all();
    fcv_.notify_all();
    rcv_.notify_all();
}

}  // namespace astra
